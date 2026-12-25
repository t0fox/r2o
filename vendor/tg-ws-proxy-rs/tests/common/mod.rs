//! Общие приспособления для интеграционных тестов.
//!
//! Большинство подсистем проверяются путем указания им локального поддельного HTTP.
//! CONNECT proxy и утверждая по полученной линии `CONNECT` — что
//! доказывает, что путь кода достиг исходящего соединителя и запросил
//! правильную цель, без необходимости реального доступа к сети.
//!
//! Каждый тестовый двоичный файл использует только подмножество этих помощников, поэтому неиспользуемые
//! ожидается в любом конкретном ящике.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use tg_ws_proxy_rs::config::Config;
use tg_ws_proxy_rs::crypto::{ProtoTag, generate_client_handshake};
use tg_ws_proxy_rs::pool::WsPool;
use tg_ws_proxy_rs::proxy::handle_client_with_runtime;
use tg_ws_proxy_rs::runtime::Runtime;

/// Сколько времени может пройти вспомогательная задача, прежде чем тест будет считаться зависшим.
pub const TASK_TIMEOUT: Duration = Duration::from_secs(5);

/// Как долго [`rejecting_http_proxy_requests`] продолжает слушать после последнего
/// соединение до принятия решения о завершении резервной цепочки.
const QUIET_PERIOD: Duration = Duration::from_millis(300);

/// Та же идея для [`stalling_http_proxy_requests`], но он должен пережить
/// тайм-аут соединения, каждая остановленная попытка сгорает до прихода следующей.
const STALL_QUIET_PERIOD: Duration = Duration::from_millis(1500);

/// Установите поставщика шифрования Rusls для всего процесса.
///
/// Требуется для любого теста, выполняющего подтверждение связи TLS; безопасно звонить из
/// несколько тестов в одном двоичном файле.
pub fn install_rustls_provider() {
    let _ = tg_ws_proxy_rs::ring_provider().install_default();
}

/// Поддельный прокси-сервер HTTP, который отвечает на один `CONNECT` с помощью `407` и сообщает
/// строку запроса он увидел.
///
/// Намеренно обслуживает ровно одно соединение и никогда не разрешается без него,
/// поэтому тест также может использовать его, чтобы доказать, что *ничего* не было дозвонено.
pub async fn rejecting_http_proxy() -> (SocketAddr, JoinHandle<String>) {
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        let (mut inbound, _) = proxy.accept().await.unwrap();
        let request = read_http_connect_request(&mut inbound).await;
        reject(&mut inbound).await;

        request
    });

    (proxy_addr, proxy_task)
}

/// Принять один туннель HTTP CONNECT, захватить первый туннелированный запрос HTTP,
/// затем отклоните обновление WebSocket.
pub async fn capturing_http_tunnel() -> (SocketAddr, JoinHandle<(String, String)>) {
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        let (mut inbound, _) = proxy.accept().await.unwrap();
        let connect = read_http_connect_request(&mut inbound).await;
        inbound.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        let request = read_http_connect_request(&mut inbound).await;
        inbound
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();

        (connect, request)
    });

    (proxy_addr, proxy_task)
}

/// То же, что и [`rejecting_http_proxy`], но *каждый* `CONNECT` сообщает о запасном варианте.
/// цепь изготовлена, поэтому тест может подтвердить полную форму цепи.
///
/// Продолжает слушать до тех пор, пока в цепочке не наступит тишина для [`QUIET_PERIOD`].
/// чем останавливаться на ожидаемом счетчике — в противном случае возвращаемая длина будет равна
/// исправлено этим приспособлением, и `assert_eq!(requests.len(), n)` никогда не выйдет из строя.
/// Цепочка, в которой одна попытка делается слишком часто, тогда так же заметна, как и та, которая
/// делает одного слишком мало.
pub async fn rejecting_http_proxy_requests() -> (SocketAddr, JoinHandle<Vec<String>>) {
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        let mut requests = Vec::new();
        // Выделите обычный щедрый бюджет на первую попытку, а затем только на
        // период затишья между последующими.
        let mut budget = TASK_TIMEOUT;

        while let Ok(Ok((mut inbound, _))) = tokio::time::timeout(budget, proxy.accept()).await {
            requests.push(read_http_connect_request(&mut inbound).await);
            reject(&mut inbound).await;
            budget = QUIET_PERIOD;
        }

        requests
    });

    (proxy_addr, proxy_task)
}

/// Подобно [`rejecting_http_proxy_requests`], но оставляет каждый `CONNECT`, чей
/// target содержит `stall_target`, висящий без ответа, поэтому вызывающий
/// вместо отказа происходит соединение *таймаут*.
///
/// Это различие имеет значение для кода маршрутизации: в случае отказа указывается адрес.
/// ответил, тайм-аут говорит, что он недоступен — только последний рассматривается как
/// заблокированный IP. Все остальное немедленно отклоняется, поэтому остальная часть
/// Резервная цепочка по-прежнему работает на полной скорости.
pub async fn stalling_http_proxy_requests(
    stall_target: &'static str,
) -> (SocketAddr, JoinHandle<Vec<String>>) {
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        let mut requests = Vec::new();
        // Удерживается открытым (не опускается) на протяжении всего выполнения: закрытие зависшего сокета
        // будет отображаться как ошибка соединения, а не как тайм-аут.
        let mut stalled = Vec::new();
        let mut budget = TASK_TIMEOUT;

        while let Ok(Ok((mut inbound, _))) = tokio::time::timeout(budget, proxy.accept()).await {
            let request = read_http_connect_request(&mut inbound).await;
            if request.contains(stall_target) {
                stalled.push(inbound);
            } else {
                reject(&mut inbound).await;
            }
            requests.push(request);
            // Достаточно долго, чтобы пережить тайм-аут соединения и застопорившуюся попытку
            // ждет до начала следующего.
            budget = STALL_QUIET_PERIOD;
        }

        requests
    });

    (proxy_addr, proxy_task)
}

async fn reject(inbound: &mut TcpStream) {
    inbound
        .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
        .await
        .unwrap();
}

/// Поддельный прокси-сервер HTTP, который принимает один `CONNECT`, а затем объединяет
/// подключение через `target`.
pub async fn tunneling_http_proxy(target: SocketAddr) -> (SocketAddr, JoinHandle<String>) {
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        let (mut inbound, _) = proxy.accept().await.unwrap();
        let request = read_http_connect_request(&mut inbound).await;
        inbound.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();

        let outbound = TcpStream::connect(target).await.unwrap();
        let (mut ri, mut wi) = inbound.split();
        let (mut ro, mut wo) = tokio::io::split(outbound);
        // Завершайте половину записи, как только её источник достигнет EOF, чтобы закрытие
        // распространялось до конца. Один `tokio::io::copy` только сбрасывает буфер и
        // оставил бы пира, читающего до EOF, ждать вечно.
        let _ = tokio::join!(
            async {
                let _ = tokio::io::copy(&mut ri, &mut wo).await;
                let _ = wo.shutdown().await;
            },
            async {
                let _ = tokio::io::copy(&mut ro, &mut wi).await;
                let _ = wi.shutdown().await;
            }
        );

        request
    });

    (proxy_addr, proxy_task)
}

/// Прочтите рукопожатие клиента и ответьте на последующий `req_pq_multi` с помощью
/// Фрейм `resPQ` — что делает работающий восходящий прокси-сервер MTProto и что
/// Для зонда `--check` теперь требуется один.
///
/// Шифры создаются здесь, а не берутся со стороны клиента крейта.
/// Цель: прибор анализирует рукопожатие и строит `clt_dec`/`clt_enc`
/// как это делает настоящий сервер, то есть замененный шифр или неправильное смещение конструктора
/// здесь происходит сбой, а не только в реальной сети.
pub async fn answer_res_pq(stream: &mut TcpStream, secret: &[u8]) {
    let mut init = [0u8; tg_ws_proxy_rs::crypto::HANDSHAKE_LEN];
    stream.read_exact(&mut init).await.unwrap();
    let info =
        tg_ws_proxy_rs::crypto::parse_handshake(&init, secret).expect("client handshake parses");
    let relay_init = tg_ws_proxy_rs::crypto::generate_relay_init(info.proto, info.dc_id as i16);
    let mut ciphers =
        tg_ws_proxy_rs::crypto::build_connection_ciphers(&info.prekey_and_iv, secret, &relay_init);

    // Весь 44-байтовый запрос: если оставить его хвост непрочитанным, это приведет к сбросу
    // соединение, когда прибор закрывается, и отбрасывать ответ, все еще находящийся в
    // буфер приема зонда.
    let mut request = [0u8; 44];
    stream.read_exact(&mut request).await.unwrap();
    tg_ws_proxy_rs::crypto::apply_keystream(&mut ciphers.clt_dec, &mut request);
    assert_eq!(
        &request[4..12],
        &[0u8; 8],
        "no session key in a req_pq_multi"
    );
    assert_eq!(
        &request[24..28],
        &0xbe7e_8ef1u32.to_le_bytes(),
        "the request is a req_pq_multi"
    );

    let mut reply = [0u8; 28];
    // Реальный кадр имеет свою длину: 4 байта префикса, затем 24 байта.
    // пакет, который отправляет это устройство.
    reply[..4].copy_from_slice(&24u32.to_le_bytes());
    reply[24..28].copy_from_slice(&0x0516_2463u32.to_le_bytes());
    tg_ws_proxy_rs::crypto::apply_keystream(&mut ciphers.clt_enc, &mut reply);
    stream.write_all(&reply).await.unwrap();
}

/// Сервер, принимающий одно соединение, читает 64-байтовую обфускацию MTProto.
/// рукопожатие и ответ с помощью `resPQ` — минимум восходящего прокси MTProto
/// необходимо сделать, чтобы датчик `--check` прошел.
pub async fn mtproto_acceptor(secret: Vec<u8>) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        answer_res_pq(&mut stream, &secret).await;
    });

    (addr, task)
}

/// Сервер, который принимает рукопожатие, а затем хранит молчание, как восходящий
/// чей собственный маршрут к дата-центру не работает, делает это. Зонд, который отправляет только
/// отличить его от рабочего невозможно.
pub async fn silent_mtproto_acceptor() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut handshake = [0u8; 64];
        stream.read_exact(&mut handshake).await.unwrap();

        // Держите соединение открытым, не отвечая, и слейте все, что
        // зонд отправляет до тех пор, пока не сдастся и не закроется.
        let mut buf = vec![0u8; 1024];
        while let Ok(n) = stream.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    });

    (addr, task)
}

/// Как [`mtproto_acceptor`], но продолжает читать после рукопожатия и
/// сообщает, сколько байтов полезной нагрузки ретранслировал прокси-сервер до того, как клиент ушел
/// away.
pub async fn counting_mtproto_acceptor() -> (SocketAddr, JoinHandle<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut handshake = [0u8; 64];
        stream.read_exact(&mut handshake).await.unwrap();

        let mut relayed = 0usize;
        let mut buf = vec![0u8; 8192];
        while let Ok(n) = stream.read(&mut buf).await {
            if n == 0 {
                break;
            }
            relayed += n;
        }

        relayed
    });

    (addr, task)
}

pub async fn read_http_connect_request(stream: &mut TcpStream) -> String {
    let mut request = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        let n = stream.read(&mut buf).await.unwrap();
        assert!(n > 0, "proxy client closed before sending a full request");
        request.extend_from_slice(&buf[..n]);
        if request.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }

    String::from_utf8_lossy(&request).to_string()
}

pub async fn await_proxy_request(proxy_task: JoinHandle<String>) -> String {
    await_task(proxy_task).await
}

pub async fn await_proxy_requests(proxy_task: JoinHandle<Vec<String>>) -> Vec<String> {
    await_task(proxy_task).await
}

pub async fn await_unit_task(task: JoinHandle<()>) {
    await_task(task).await;
}

pub async fn await_task<T>(task: JoinHandle<T>) -> T {
    tokio::time::timeout(TASK_TIMEOUT, task)
        .await
        .expect("test helper task timed out")
        .expect("test helper task panicked")
}

/// Проведите одно полное клиентское соединение через прокси: подключитесь, отправьте действительный
/// Подтвердите соединение MTProto для DC 2 и оставайтесь на связи до тех пор, пока не закончится его резервная цепочка.
pub async fn run_proxy_once(config: Config) {
    run_proxy_once_for_dc(config, 2).await;
}

/// То же, что и [`run_proxy_once`], но позволяет вызывающему абоненту выбрать DC, чтобы проверить, что
/// коснитесь состояния глобального времени восстановления с помощью кнопки DC (например, переднего времени восстановления при сбое)
/// не сталкивайтесь с другими тестами, использующими один и тот же тестовый двоичный процесс.
pub async fn run_proxy_once_for_dc(config: Config, dc: i16) {
    let secret = config.secret_bytes();
    let (mut client, handler) = start_proxy_connection(config).await;

    let (handshake, _, _) = generate_client_handshake(&secret, dc, ProtoTag::PaddedIntermediate);
    client.write_all(&handshake).await.unwrap();
    await_proxy_handler(handler).await;
}

/// Подключите клиентский сокет обратной связи к порожденному `handle_client_with_runtime`.
/// задача, построенная на основе `config`, оставляя клиентскую сторону вызывающей стороне.
///
/// Тесты, которые должны говорить что-то кроме простого рукопожатия MTProto.
/// (например, входящий камуфляж FakeTLS) сами управляют клиентской стороной.
pub async fn start_proxy_connection(config: Config) -> (TcpStream, JoinHandle<()>) {
    let (client, handler) = proxy_connection(config, handle_client_with_runtime).await;
    (client, tokio::spawn(handler))
}

/// Одна и та же проводка для любой точки входа слушателя, например.
/// `inbound::socks::handle_client`, returning the handler unspawned so a test
/// также можно измерить.
pub async fn proxy_connection<F, H>(config: Config, entry: F) -> (TcpStream, H)
where
    F: FnOnce(TcpStream, SocketAddr, Arc<Config>, Arc<WsPool>, Arc<Runtime>) -> H,
{
    let outbound = config.outbound_connector().unwrap();
    let runtime = Arc::new(
        Runtime::new(outbound)
            .with_cf_ips(config.cf_ips.clone())
            .with_cf_http_fallback(config.cf_http_fallback)
            .with_cf_fail_cooldown(Duration::from_secs(config.cf_fail_cooldown))
            .with_fronting(config.fronting_domain.clone()),
    );
    let pool = Arc::new(WsPool::with_runtime(
        0,
        Duration::from_secs(config.pool_max_age),
        Arc::clone(&runtime),
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr);
    let accept = listener.accept();
    let (client, accepted) = tokio::join!(client, accept);
    let (server, peer) = accepted.unwrap();

    let handler = entry(server, peer, Arc::new(config), pool, runtime);
    (client.unwrap(), handler)
}

/// Подождите, пока обработчик прокси-соединения выполнит свою резервную цепочку до конца.
pub async fn await_proxy_handler(handler: JoinHandle<()>) {
    tokio::time::timeout(Duration::from_secs(5), handler)
        .await
        .expect("proxy handler timed out")
        .expect("proxy handler panicked");
}

/// Источник TLS/H2 достигается через поддельный прокси-сервер CONNECT. Захватывает циферблат
/// цель, TLS SNI и каждый запрос HTTP; перекликается с телами POST. Продолжаем принимать
/// Видимое количество позволяет тестам маршрутизации доказать мультиплексирование между собственными клиентами.
pub async fn h2_echo_proxy() -> (
    SocketAddr,
    tokio::sync::mpsc::UnboundedReceiver<String>,
    JoinHandle<()>,
) {
    install_rustls_provider();
    let cert = rcgen::generate_simple_self_signed(vec!["kws2.h2.example".into()]).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
        tg_ws_proxy_rs::ring_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("rustls: поддерживаемые версии TLS")
    .with_no_client_auth()
    .with_single_cert(
        vec![rustls_pki_types::CertificateDer::from(
            cert.serialize_der().unwrap(),
        )],
        rustls_pki_types::PrivatePkcs8KeyDer::from(cert.serialize_private_key_der()).into(),
    )
    .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let tx = tx.clone();
            let acceptor = acceptor.clone();
            connections.spawn(async move {
                tx.send(read_http_connect_request(&mut socket).await)
                    .unwrap();
                socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                let tls = acceptor.accept(socket).await.unwrap();
                tx.send(format!("SNI {}", tls.get_ref().1.server_name().unwrap()))
                    .unwrap();
                let mut h2 = h2::server::handshake(tls).await.unwrap();
                let mut requests = tokio::task::JoinSet::new();
                while let Some(Ok((request, mut respond))) = h2.accept().await {
                    tx.send(format!("{} {}", request.method(), request.uri()))
                        .unwrap();
                    requests.spawn(async move {
                        if request.method() == http::Method::HEAD {
                            respond
                                .send_response(
                                    http::Response::builder().status(405).body(()).unwrap(),
                                    true,
                                )
                                .unwrap();
                            return;
                        }
                        let mut recv = request.into_body();
                        let mut data = Vec::new();
                        while let Some(chunk) = recv.data().await {
                            let chunk = chunk.unwrap();
                            data.extend_from_slice(&chunk);
                            recv.flow_control().release_capacity(chunk.len()).unwrap();
                        }
                        let response = http::Response::builder()
                            .header("content-length", data.len())
                            .body(())
                            .unwrap();
                        let mut stream = respond.send_response(response, false).unwrap();
                        stream.send_data(bytes::Bytes::from(data), true).unwrap();
                    });
                }
            });
        }
    });
    (addr, rx, task)
}
