use super::*;

use clap::Parser;

use crate::crypto::{HANDSHAKE_LEN, build_connection_ciphers};

#[test]
fn client_handler_future_stays_compact() {
    fn handler_size<F>(
        _: impl Fn(TcpStream, SocketAddr, Arc<Config>, Arc<WsPool>, Arc<Runtime>) -> F,
    ) -> usize {
        std::mem::size_of::<F>()
    }

    let future_size = handler_size(handle_client_with_runtime);
    assert!(
        future_size <= 4 * 1024,
        "the per-client future grew to {future_size} bytes"
    );
}

#[test]
fn session_long_bridges_only_retain_download_state() {
    fn size<P, F>(_: fn(ClientReader, ClientWriter, P) -> F) -> usize {
        std::mem::size_of::<F>()
    }

    for (name, bytes) in [("WS", size(bridge_ws)), ("TCP/MTProxy", size(bridge_relay))] {
        assert!(bytes <= 4096, "{name} bridge grew to {bytes} bytes");
    }
}

#[test]
fn balanced_rotates_the_starting_domain() {
    let counter = AtomicUsize::new(0);
    let workers = vec![
        "w1.example.workers.dev".to_string(),
        "w2.example.workers.dev".to_string(),
        "w3.example.workers.dev".to_string(),
    ];

    assert_eq!(
        domain_order(&workers, balance_offset(&workers, true, &counter)).collect::<Vec<_>>(),
        [
            "w1.example.workers.dev",
            "w2.example.workers.dev",
            "w3.example.workers.dev"
        ]
    );
    assert_eq!(
        domain_order(&workers, balance_offset(&workers, true, &counter)).collect::<Vec<_>>(),
        [
            "w2.example.workers.dev",
            "w3.example.workers.dev",
            "w1.example.workers.dev"
        ]
    );
    assert_eq!(
        domain_order(&workers, balance_offset(&workers, true, &counter)).collect::<Vec<_>>(),
        [
            "w3.example.workers.dev",
            "w1.example.workers.dev",
            "w2.example.workers.dev"
        ]
    );
}

#[test]
fn balanced_leaves_short_lists_untouched() {
    let counter = AtomicUsize::new(0);
    let single = vec!["only.example".to_string()];

    assert_eq!(balance_offset(&[], true, &counter), 0);
    assert_eq!(balance_offset(&single, true, &counter), 0);
    // Список, который нельзя вращать, также не должен использовать счетчик.
    assert_eq!(counter.load(Ordering::Relaxed), 0);
}

#[test]
fn domain_order_borrows_without_cloning() {
    let counter = AtomicUsize::new(0);
    let domains = vec!["a.example".to_string(), "b.example".to_string()];

    let ordered =
        domain_order(&domains, balance_offset(&domains, false, &counter)).collect::<Vec<_>>();
    assert!(std::ptr::eq(ordered[0], domains[0].as_str()));
    assert!(std::ptr::eq(ordered[1], domains[1].as_str()));
    assert_eq!(counter.load(Ordering::Relaxed), 0);
}

#[test]
fn cooldown_is_tracked_per_key() {
    let cooldowns: CooldownMap<String> = CooldownMap::new();

    assert!(!cooldowns.active("w1.example.workers.dev"));

    cooldowns.set(
        "w1.example.workers.dev".to_string(),
        Duration::from_secs(60),
    );
    assert!(cooldowns.active("w1.example.workers.dev"));
    assert!(!cooldowns.active("w2.example.workers.dev"));

    cooldowns.clear("w1.example.workers.dev");
    assert!(!cooldowns.active("w1.example.workers.dev"));
}

#[test]
fn cooldown_expires_once_the_window_passes() {
    let cooldowns: CooldownMap<(u32, bool)> = CooldownMap::new();

    cooldowns.set((2, false), Duration::ZERO);

    assert!(!cooldowns.active(&(2, false)));
}

#[test]
fn cooldown_keys_include_the_media_flag() {
    let cooldowns: CooldownMap<(u32, bool)> = CooldownMap::new();

    cooldowns.set((2, false), Duration::from_secs(60));

    assert!(cooldowns.active(&(2, false)));
    // Флаг носителя является частью ключа — время восстановления, не связанное с носителем, не
    // должно просачиваться в корзину носителя для того же DC.
    assert!(!cooldowns.active(&(2, true)));
}

#[test]
fn upstream_key_joins_host_and_port() {
    assert_eq!(upstream_key("proxy.example", 443), "proxy.example:443");
}

#[test]
fn human_bytes_scales_through_the_units() {
    assert_eq!(human_bytes(0), "0.0B");
    assert_eq!(human_bytes(1023), "1023.0B");
    assert_eq!(human_bytes(1024), "1.0KB");
    assert_eq!(human_bytes(1024 * 1024), "1.0MB");
    assert_eq!(human_bytes(3 * 1024 * 1024 * 1024), "3.0GB");
}

#[tokio::test]
async fn an_aborted_direction_still_reports_the_bytes_it_moved() {
    let bytes_up = Arc::new(StdMutex::new(0));
    let mut bytes_down = 0;
    let upload = tokio::spawn({
        let mut bytes = UploadCounter::new(Arc::clone(&bytes_up));
        async move {
            bytes.add(4096);
            tokio::task::yield_now().await;
            BridgeEnd::ClientClosed
        }
    });
    let download = async {
        bytes_down += 1024;
        std::future::pending::<()>().await;
        bytes_down += 999_999;
        BridgeEnd::UpstreamClosed
    };

    let closed_by = join_bridge(AbortOnDrop(upload), download).await;

    assert_eq!((*bytes_up.lock().unwrap(), bytes_down), (4096, 1024));
    // Первым завершилось направление выгрузки: клиент закрыл соединение.
    assert!(matches!(closed_by, BridgeEnd::ClientClosed));
}

#[tokio::test]
async fn dropping_a_bridge_before_its_first_poll_cancels_the_upload() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).await.unwrap();
    let (inbound, label) = listener.accept().await.unwrap();
    let outbound = TcpStream::connect(addr).await.unwrap();
    let (mut upstream, _) = listener.accept().await.unwrap();
    let (reader, writer) = inbound.into_split();
    let (rem_reader, rem_writer) = outbound.into_split();
    let (tg_enc, tg_dec) = build_raw_ciphers(&generate_relay_init(ProtoTag::Intermediate, 2));
    drop(bridge_relay(
        ClientReader::new(reader, None),
        ClientWriter::new(writer, false),
        RelayParams {
            label,
            rem_reader,
            rem_writer,
            ciphers: BridgeCiphers {
                clt_dec: ClientCipher(None),
                clt_enc: ClientCipher(None),
                tg_enc,
                tg_dec,
            },
            faketls: false,
            kind: "TCP",
            dc: 2,
            is_media: false,
            observer: None,
        },
    ));
    // Держите клиента открытым. Только отмена может освободить автора загрузки.
    let n = tokio::time::timeout(Duration::from_secs(2), upstream.read(&mut [0]))
        .await
        .expect("unpolled bridge leaked an upload task")
        .unwrap();
    assert_eq!(n, 0);
    drop(client);
}

#[tokio::test]
async fn cancelling_a_bridge_cancels_its_upload() {
    let (sender, dropped) = tokio::sync::oneshot::channel::<()>();
    let upload = tokio::spawn(async move {
        let _sender = sender;
        std::future::pending::<BridgeEnd>().await
    });
    let mut bridge = Box::pin(join_bridge(
        AbortOnDrop(upload),
        std::future::pending::<BridgeEnd>(),
    ));
    assert!(futures_util::poll!(bridge.as_mut()).is_pending());
    drop(bridge);

    assert!(
        tokio::time::timeout(Duration::from_secs(2), dropped)
            .await
            .expect("the cancelled bridge left the upload running")
            .is_err()
    );
}

#[tokio::test]
async fn the_side_that_stops_first_is_the_one_reported() {
    // Сеанс, в котором ничего не передается, выглядит одинаково, вне зависимости от того, на какой
    // стороне повесили трубку; это то, что отличает тайм-аут на стороне клиента от восходящего
    // потока, который отключил нас сразу после рукопожатия.
    let upload = tokio::spawn(std::future::pending::<BridgeEnd>());
    let download = async { BridgeEnd::UpstreamClosed };
    assert!(matches!(
        join_bridge(AbortOnDrop(upload), download).await,
        BridgeEnd::UpstreamClosed
    ));

    let upload = tokio::spawn(async { BridgeEnd::UpstreamSendError });
    let download = std::future::pending::<BridgeEnd>();
    assert!(matches!(
        join_bridge(AbortOnDrop(upload), download).await,
        BridgeEnd::UpstreamSendError
    ));
}

// ─── WebSocket кадр ────────────────────────────────────────────────────

/// Соедините полезную нагрузку одного клиента через `bridge_ws` и сообщите размер каждого сообщения
/// WebSocket, полученного восходящим потоком.
///
/// Оба конца представляют собой простой TCP: тестируемое решение о кадрировании происходит над
/// транспортом, поэтому обертывание потока в `MaybeTlsStream::Plain` выполняет тот же код, что и
/// реальное соединение TLS.
async fn upstream_frame_sizes(framing: WsFraming, payload: &[u8]) -> Vec<usize> {
    use tokio::net::TcpListener;
    use tokio_tungstenite::{MaybeTlsStream, accept_async, client_async};

    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let sizes = tokio::spawn(async move {
        let (stream, _) = upstream.accept().await.unwrap();
        let mut ws = accept_async(stream).await.unwrap();
        let mut sizes = Vec::new();

        while let Some(Ok(message)) = ws.next().await {
            match message {
                Message::Binary(data) => sizes.push(data.len()),
                Message::Close(_) => break,
                _ => {}
            }
        }

        sizes
    });

    let tcp = TcpStream::connect(upstream_addr).await.unwrap();
    let (ws, _) = client_async(
        "ws://127.0.0.1/apiws",
        MaybeTlsStream::Plain(crate::tls_split::SplitTcpStream::new(
            tcp,
            crate::tls_split::TlsSplitMode::Off,
        )),
    )
    .await
    .unwrap();

    // Клиентская половина моста, пригнанная из этого теста.
    let clients = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let clients_addr = clients.local_addr().unwrap();
    let mut client = TcpStream::connect(clients_addr).await.unwrap();
    let (server, _) = clients.accept().await.unwrap();
    let (reader, writer) = server.into_split();

    let relay_init = generate_relay_init(ProtoTag::PaddedIntermediate, 2);
    let c = build_connection_ciphers(&[0u8; 48], &[0u8; 32], &relay_init);
    let ciphers = BridgeCiphers {
        clt_dec: ClientCipher(Some(c.clt_dec)),
        clt_enc: ClientCipher(Some(c.clt_enc)),
        tg_enc: c.tg_enc,
        tg_dec: c.tg_dec,
    };

    let bridge = tokio::spawn(async move {
        bridge_ws(
            ClientReader::new(reader, None),
            ClientWriter::new(writer, false),
            WsBridgeParams {
                label: "127.0.0.1:1".parse().unwrap(),
                ws,
                framing,
                relay_init,
                ciphers: Some(ciphers),
                proto: ProtoTag::PaddedIntermediate,
                dc: 2,
                is_media: false,
                observer: None,
            },
        )
        .await;
    });

    client.write_all(payload).await.unwrap();
    drop(client);
    bridge.await.unwrap();

    sizes.await.unwrap()
}

#[tokio::test]
async fn a_worker_tunnel_never_emits_an_oversized_frame() {
    // Регрессия для ошибки загрузки в восходящем направлении исправлена   в версии 1.9.1:
    // выравнивание пакетов в рабочем туннеле создает одно сообщение WebSocket на пакет MTProto, а
    // пакеты загрузки мультимедиа проходят мимо ограничения 1 сообщения MiB Cloudflare, что
    // приводит к разрыву соединения в середине передачи. Туннель представляет собой необработанный
    // сокет TCP на дальнем конце, поэтому вместо этого он разбивается на фрагменты операций чтения
    // клиента — и инициализация реле по-прежнему выходит как собственный первый кадр.
    const CF_MESSAGE_CAP: usize = 1024 * 1024;
    let payload = vec![0xA5; 3 * CF_MESSAGE_CAP];

    let sizes = upstream_frame_sizes(WsFraming::Tunnel, &payload).await;

    assert_eq!(sizes.first(), Some(&HANDSHAKE_LEN));
    assert!(
        sizes[1..].iter().all(|size| *size <= CLIENT_READ_BUF_SIZE),
        "a tunnel frame must not exceed one client read: {sizes:?}"
    );
    assert_eq!(
        sizes[1..].iter().sum::<usize>(),
        payload.len(),
        "every byte the client sent has to reach the upstream: {sizes:?}"
    );
}

// ─── Прикрепленная лестница и охлаждаемый `--dc-ip` ─────────────────────────────────

// `WS_FAIL` и `IP_FAIL` — это глобальные карты процесса, общие для каждого теста в этом двоичном
// файле, поэтому каждый лестничный тест использует свой собственный номер DC (неканонические
// тестовые DC) и свой собственный IP-адрес, чтобы предотвратить одновременные запуски в libtest от
// уничтожения состояния друг друга.
const LADDER_DC_STEP_OVER: u32 = 201;
const LADDER_IP_STEP_OVER: &str = "192.0.2.10"; // RFC 5737

const LADDER_DC_NO_LATER_RUNG: u32 = 202;
const LADDER_IP_NO_LATER_RUNG: &str = "192.0.2.11";

const LADDER_DC_RE_PROBE: u32 = 203;
const LADDER_IP_RE_PROBE: &str = "127.0.0.1";

fn ladder_config(extra: &[&str]) -> Config {
    let mut args = vec![
        "tg-ws-proxy",
        "--secret",
        "00112233445566778899aabbccddeeff",
        // Дозвон по скрытому адресу должен быть ограничен тестом, а не десятью секундами по
        // умолчанию.
        "--ws-connect-timeout",
        "1",
        "--pool-size",
        "0",
        "--no-outbound-proxy",
    ];
    args.extend_from_slice(extra);
    Config::try_parse_from(args).unwrap()
}

fn ladder_route<'a>(
    config: &'a Config,
    runtime: &'a Arc<Runtime>,
    pool: &'a Arc<WsPool>,
    dc: u32,
) -> Route<'a> {
    Route {
        label: "127.0.0.1:1".parse().unwrap(),
        config,
        runtime,
        pool,
        timeouts: Timeouts::from_config(config),
        dc,
        is_media: false,
        media: media_tag(false),
        dc_idx: dc as i16,
        proto: ProtoTag::Intermediate,
        #[cfg(target_os = "linux")]
        intercepted_tcp: None,
    }
}

#[tokio::test]
async fn a_pinned_ladder_steps_over_a_cooled_dc_ip() {
    // Значок заменяет лестницу по умолчанию, а пропуск восстановления находится в лестнице по
    // умолчанию. Без него `--pinned-upstream ws,…` повторно набирает адрес, время ожидания которого
    // уже истекло на каждом клиенте холодного пула, и каждый из них ожидает `--ws-connect-timeout`
    // один раз для каждой записи `kws`, прежде чем следующая цепочка контакта получит ход.
    let config = ladder_config(&[]);
    let runtime = Arc::new(Runtime::new(OutboundConnector::direct()));
    let pool = Arc::new(WsPool::with_runtime(
        0,
        Duration::from_secs(55),
        Arc::clone(&runtime),
    ));
    let route = ladder_route(&config, &runtime, &pool, LADDER_DC_STEP_OVER);
    let ws_fail_key = (LADDER_DC_STEP_OVER, false);

    WS_FAIL.clear(&ws_fail_key);
    IP_FAIL.set(LADDER_IP_STEP_OVER.to_string(), Duration::from_secs(60));

    let upstream = route
        .pinned_ladder(
            &[UpstreamTier::Ws, UpstreamTier::Tcp],
            Some(LADDER_IP_STEP_OVER),
        )
        .await;

    // Циферблат - это то, что активирует `WS_FAIL`, поэтому если оставить это ясно, это будет
    // доказательством того, что охлажденный адрес никогда не достиг разъема - тот же сигнал,
    // который несет линия журнала "пропуск прямого WS", без необходимости в сети.
    let dialled_the_cooled_ip = WS_FAIL.active(&ws_fail_key);
    IP_FAIL.clear(LADDER_IP_STEP_OVER);

    assert!(
        matches!(upstream, Some(Upstream::Tcp(_))),
        "the rung after the skipped one is the one that connects"
    );
    assert!(
        !dialled_the_cooled_ip,
        "the pinned ladder dialled the cooled {LADDER_IP_STEP_OVER} again"
    );
}

#[tokio::test]
async fn a_pin_with_no_later_rung_dials_its_cooled_dc_ip_anyway() {
    // Перешагнул, а не списал: время восстановления стоит соблюдать только тогда, когда может
    // подключиться более поздняя ступень. Пин, предназначенный только для `ws`, не имеет более
    // поздней цепочки, поэтому охлажденный адрес — единственный выход для клиента, и обреченная
    // попытка лучше разрыва соединения.
    let config = ladder_config(&[]);
    let runtime = Arc::new(Runtime::new(OutboundConnector::direct()));
    let pool = Arc::new(WsPool::with_runtime(
        0,
        Duration::from_secs(55),
        Arc::clone(&runtime),
    ));
    let route = ladder_route(&config, &runtime, &pool, LADDER_DC_NO_LATER_RUNG);
    let ws_fail_key = (LADDER_DC_NO_LATER_RUNG, false);

    WS_FAIL.clear(&ws_fail_key);
    IP_FAIL.set(LADDER_IP_NO_LATER_RUNG.to_string(), Duration::from_secs(60));

    let upstream = route
        .pinned_ladder(&[UpstreamTier::Ws], Some(LADDER_IP_NO_LATER_RUNG))
        .await;

    let dialled_the_cooled_ip = WS_FAIL.active(&ws_fail_key);
    WS_FAIL.clear(&ws_fail_key);
    IP_FAIL.clear(LADDER_IP_NO_LATER_RUNG);

    assert!(upstream.is_none(), "a pin has nothing to fall back to");
    assert!(
        dialled_the_cooled_ip,
        "the only rung was skipped, which leaves the client nowhere to go"
    );
}

#[tokio::test]
async fn a_pinned_ladder_re_probes_a_cooled_dc_ip_when_every_rung_fails() {
    // Другая половина правила: пропуск не должен становиться тупиком на оставшуюся часть кулдауна.
    // `--mtproto-proxy` на закрытом локальном порту выходит из строя без сети, как это происходит с
    // мертвым восходящим потоком, поэтому последнее, что остается в лестнице, — это адрес, через
    // который он перешагнул — и запрос на него — это то, что поддерживает самовосстановление
    // времени восстановления, поскольку только успешное прямое соединение очищает его.
    let config = ladder_config(&[
        "--mtproto-proxy",
        "127.0.0.1:1:00112233445566778899aabbccddeeff",
    ]);
    let runtime = Arc::new(Runtime::new(OutboundConnector::direct()));
    let pool = Arc::new(WsPool::with_runtime(
        0,
        Duration::from_secs(55),
        Arc::clone(&runtime),
    ));
    let route = ladder_route(&config, &runtime, &pool, LADDER_DC_RE_PROBE);
    let ws_fail_key = (LADDER_DC_RE_PROBE, false);

    WS_FAIL.clear(&ws_fail_key);
    IP_FAIL.set(LADDER_IP_RE_PROBE.to_string(), Duration::from_secs(60));

    let upstream = route
        .pinned_ladder(
            &[UpstreamTier::Ws, UpstreamTier::Mtproto],
            Some(LADDER_IP_RE_PROBE),
        )
        .await;

    let re_probed_the_cooled_ip = WS_FAIL.active(&ws_fail_key);
    WS_FAIL.clear(&ws_fail_key);
    IP_FAIL.clear(LADDER_IP_RE_PROBE);

    assert!(upstream.is_none(), "nothing in the pin can connect");
    assert!(
        re_probed_the_cooled_ip,
        "the cooled address was never asked again, so nothing can clear it"
    );
}

#[tokio::test]
async fn pinned_mtproto_proxies_try_ready_endpoints_before_cooling_ones() {
    let cooling = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ready = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cooling_addr = cooling.local_addr().unwrap();
    let ready_addr = ready.local_addr().unwrap();
    let secret = "00112233445566778899aabbccddeeff";
    let config = ladder_config(&[
        "--mtproto-proxy",
        &format!("{cooling_addr}:{secret}"),
        "--mtproto-proxy",
        &format!("{ready_addr}:{secret}"),
    ]);
    let runtime = Arc::new(Runtime::new(OutboundConnector::direct()));
    let pool = Arc::new(WsPool::new(0, Duration::from_secs(55)));
    let route = ladder_route(&config, &runtime, &pool, 2);
    UPSTREAM_FAIL.set(cooling_addr.to_string(), Duration::from_secs(60));

    let tiers = [UpstreamTier::Mtproto];
    let Some(Upstream::Mtproto(conn)) = route.pinned_ladder(&tiers, None).await else {
        panic!("the ready MTProto upstream should connect");
    };
    assert_eq!(conn.reader.peer_addr().unwrap(), ready_addr);
    assert!(UPSTREAM_FAIL.active(cooling_addr.to_string().as_str()));
    drop(conn);

    UPSTREAM_FAIL.set(ready_addr.to_string(), Duration::from_secs(60));
    let conn = route.upstream_proxies("default", false).await;
    assert!(
        conn.is_none(),
        "only the last pinned tier can retry a cooling proxy"
    );
    let Some(Upstream::Mtproto(conn)) = route.pinned_ladder(&tiers, None).await else {
        panic!("the pinned tier should retry its cooling upstreams");
    };
    assert_eq!(conn.reader.peer_addr().unwrap(), cooling_addr);
    assert!(!UPSTREAM_FAIL.active(cooling_addr.to_string().as_str()));
    UPSTREAM_FAIL.clear(ready_addr.to_string().as_str());
}

#[tokio::test]
async fn faketls_client_init_record_layout() {
    let init = [0x42; 64];
    let mut wire = Vec::new();
    write_tls_client_init(&mut wire, &init).await.unwrap();

    assert_eq!(
        &wire[..11],
        &[0x14, 0x03, 0x03, 0, 1, 1, 0x17, 0x03, 0x03, 0, 64]
    );
    assert_eq!(&wire[11..], &init);
}

#[tokio::test]
async fn outbound_faketls_sends_client_ccs_before_the_mtproto_init() {
    use crate::faketls::{
        TLS_MAX_RECORD_PAYLOAD, build_faketls_server_hello, parse_faketls_client_hello,
        read_tls_record_bytes,
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let key = "00112233445566778899aabbccddeeff";
    let config = ladder_config(&[
        "--mtproto-proxy",
        &format!("{addr}:ee{key}{}", hex::encode("example.net")),
    ]);
    let proxy = &config.mtproto_proxies[0];
    let outbound = OutboundConnector::direct();
    let dial = connect_mtproto_upstream(
        proxy,
        2,
        ProtoTag::PaddedIntermediate,
        Duration::from_secs(2),
        &outbound,
    );
    let peer = async {
        let (mut socket, _) = listener.accept().await.unwrap();
        let record = read_tls_record_bytes(&mut socket, TLS_MAX_RECORD_PAYLOAD)
            .await
            .unwrap()
            .unwrap();
        let hello = parse_faketls_client_hello(&record, proxy.secret_key()).unwrap();
        socket
            .write_all(&build_faketls_server_hello(proxy.secret_key(), &hello))
            .await
            .unwrap();
        let mut ccs = [0; 6];
        socket.read_exact(&mut ccs).await.unwrap();
        assert_eq!(ccs, [0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);

        let mut init = [0; 64];
        assert_eq!(read_tls_appdata(&mut socket, &mut init).await.unwrap(), 64);
        let handshake = crate::crypto::parse_handshake(&init, proxy.secret_key()).unwrap();
        assert_eq!(handshake.dc_id, 2);
    };

    let (connection, ()) =
        tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(dial, peer) })
            .await
            .unwrap();
    assert!(connection.is_some());
}

// ─── Фоновый зонд охлажденного `--dc-ip` ──────────────────────────────

/// Исходящий прокси-сервер HTTP, который подсчитывает соединения CONNECT и либо удерживает их
/// открытыми без единого слова (темный адрес, насколько может судить дозвонщик), либо отклоняет их,
/// то есть адрес, который отвечает.
async fn probe_outbound(answer: bool) -> (Arc<Runtime>, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let dials = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&dials);
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            seen.fetch_add(1, Ordering::SeqCst);
            if answer {
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request).await;
                let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
            } else {
                held.push(stream);
            }
        }
    });

    let outbound = OutboundConnector::from_config(Some(&format!("http://{addr}")), None, false);
    (Arc::new(Runtime::new(outbound.unwrap())), dials)
}

fn probe(runtime: &Arc<Runtime>, ip: &str, cooldown: Duration) -> IpProbe {
    IpProbe {
        runtime: Arc::clone(runtime),
        ip: ip.to_string(),
        dc: 2,
        is_media: false,
        skip_tls_verify: false,
        connect_timeout: Duration::from_millis(500),
        cooldown,
    }
}

#[tokio::test]
async fn a_queued_refill_rechecks_the_ip_cooldown_without_another_pool_lookup() {
    const IP: &str = "192.0.2.23";
    let (runtime, dials) = probe_outbound(true).await;
    let pool = Arc::new(WsPool::with_runtime(1, Duration::from_secs(60), runtime));
    assert!(pool.get(2, false, IP, true, true).await.is_none());
    // Пополнение поставлено в очередь в этой теме. Другой контроллер домена, использующий этот
    // адрес, может сообщить о тайм-ауте, прежде чем задача получит возможность начать набор номера.
    IP_FAIL.set(IP.to_string(), Duration::from_secs(60));
    tokio::time::timeout(Duration::from_secs(2), async {
        while Arc::strong_count(&pool) > 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("refill did not finish");
    IP_FAIL.clear(IP);
    assert_eq!(dials.load(Ordering::SeqCst), 0);
}

async fn probe_finished(ip: &str) -> bool {
    for _ in 0..60 {
        if !IP_PROBES.lock().unwrap().contains(ip) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test]
async fn a_cooled_dc_ip_stays_cooled_while_the_probe_finds_it_dark() {
    // #148: раньше время восстановления просто заканчивалось, и следующий клиент набирал адрес по
    // полному таймауту соединения. Запись теперь переживает окно до тех пор, пока зонд не получит
    // ответ, а зонд, время которого истекло, снова повторно активирует его.
    const IP: &str = "192.0.2.20";
    let (runtime, dials) = probe_outbound(false).await;
    let cooldown = Duration::from_millis(200);

    probe(&runtime, IP, cooldown).arm();
    // Второй тайм-аут, пока ожидает первый зонд, не должен начинать другой.
    probe(&runtime, IP, cooldown).arm();

    // Середина исследования: после минимального времени восстановления, прежде чем соединение за
    // 500 мс прервется.
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert!(
        IP_FAIL.active(IP),
        "a client could dial the address mid-probe"
    );
    assert_eq!(dials.load(Ordering::SeqCst), 1, "one probe per address");

    // Зонд сдался примерно через 700 мс и снова поставил вход на охрану.
    tokio::time::sleep(Duration::from_millis(550)).await;
    assert!(IP_FAIL.active(IP), "a dark address came back by itself");

    // Прямое соединение клиента с очисткой записи завершает проверку.
    IP_FAIL.clear(IP);
    assert!(probe_finished(IP).await, "the probe outlived its entry");
}

#[tokio::test]
async fn a_cooled_dc_ip_that_answers_the_probe_comes_back() {
    // Любой ответ очищает его, точно так же, как в `direct_ws`: только коннект, у которого
    // кончились часы, говорит, что самого адреса нет.
    const IP: &str = "192.0.2.21";
    let (runtime, dials) = probe_outbound(true).await;

    probe(&runtime, IP, Duration::from_millis(50)).arm();

    assert!(probe_finished(IP).await, "the probe never finished");
    assert!(dials.load(Ordering::SeqCst) >= 1);
    assert!(
        !IP_FAIL.active(IP),
        "an address that answered stayed cooled"
    );
}

#[tokio::test]
async fn a_zero_ip_fail_cooldown_starts_no_probe() {
    // `--ip-fail-cooldown 0` отключает пропуск. Удерживание записи в течение льготного периода
    // зонда автоматически включит его снова.
    const IP: &str = "192.0.2.22";
    let (runtime, dials) = probe_outbound(false).await;

    probe(&runtime, IP, Duration::ZERO).arm();

    assert!(!IP_FAIL.active(IP));
    assert!(!IP_PROBES.lock().unwrap().contains(IP));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(dials.load(Ordering::SeqCst), 0);
}

// ─── Запасные части для пула под `--cf-balance` ──────────────────────────────────────

#[test]
fn a_balanced_cf_proxy_spare_is_dialled_at_the_kws_record() {
    // #161: с `--cf-balance` запасной домен получается из ротации, которая удерживает пустые зоны.
    // Пул набирает его как есть, поэтому каждый сбалансированный резерв отправляется в вершину зоны
    // — там нет записи, 530 от Cloudflare, и половина запросов `/apiws` в аналитике репортера
    // терпят неудачу.
    let config = ladder_config(&[
        "--cf-domain",
        "a.example",
        "--cf-domain",
        "b.example",
        "--cf-balance",
    ]);
    let runtime = Arc::new(Runtime::new(OutboundConnector::direct()));
    let pool = Arc::new(WsPool::with_runtime(
        0,
        Duration::from_secs(55),
        Arc::clone(&runtime),
    ));
    let route = ladder_route(&config, &runtime, &pool, 203);
    let counter = AtomicUsize::new(0);

    let picks: Vec<_> = (0..2)
        .map(|_| {
            route
                .cf_target(
                    CfTier::Proxy,
                    "",
                    "kws203.a.example",
                    &config.cf_domains,
                    &counter,
                )
                .domain
        })
        .collect();
    assert_eq!(picks, ["kws203.a.example", "kws203.b.example"]);

    // Рабочий набирается под своим именем; нет записей для расширения.
    let workers = vec!["w.example".to_string()];
    let worker = route.cf_target(
        CfTier::Worker,
        "149.154.167.51",
        "w.example",
        &workers,
        &counter,
    );
    assert_eq!(worker.domain, "w.example");
}

#[test]
fn an_unbalanced_cf_proxy_spare_keeps_the_record_that_answered() {
    let config = ladder_config(&["--cf-domain", "a.example", "--cf-domain", "b.example"]);
    let runtime = Arc::new(Runtime::new(OutboundConnector::direct()));
    let pool = Arc::new(WsPool::with_runtime(
        0,
        Duration::from_secs(55),
        Arc::clone(&runtime),
    ));
    let route = ladder_route(&config, &runtime, &pool, 2);

    let target = route.cf_target(
        CfTier::Proxy,
        "",
        "kws2.b.example",
        &config.cf_domains,
        &AtomicUsize::new(0),
    );
    assert_eq!(target.domain, "kws2.b.example");
}

// ─── Переоткрытие Worker-туннеля ─────────────────────────────────────────────

#[derive(Debug)]
struct TestReconnectRouter {
    streams: StdMutex<std::collections::VecDeque<TgWsStream>>,
}

impl crate::router::RouterPolicy for TestReconnectRouter {
    fn interception_ip(&self) -> Option<std::net::IpAddr> {
        None
    }

    fn original_destination(&self, _: &TcpStream) -> Option<SocketAddr> {
        None
    }

    fn intercepted_route(
        &self,
        _: SocketAddr,
        _: &mut [u8; 64],
    ) -> Option<crate::router::InterceptedRoute> {
        None
    }

    fn dc_destination(&self, _: u32, _: bool) -> Option<SocketAddr> {
        None
    }

    fn select_upstream(
        &self,
        _: RouteRequest,
    ) -> futures_util::future::BoxFuture<'_, Option<RouterUpstream>> {
        Box::pin(async { None })
    }

    fn reconnect_ws(
        &self,
        _: RouteRequest,
    ) -> futures_util::future::BoxFuture<'_, Option<TgWsStream>> {
        Box::pin(async move { self.streams.lock().unwrap().pop_front() })
    }
}

struct TestObserver;

impl WsObserver for TestObserver {
    fn start(&self, _: ProtoTag, _: Option<AesCtr256>) {}
    fn upload(&self, _: usize) {}
    fn download(&self, _: &[u8]) {}
    fn client_write_resumed(&self) {}
    fn finished(&self, _: BridgeEnd) {}
    fn wait_for_stall(&self) -> futures_util::future::BoxFuture<'_, ()> {
        Box::pin(std::future::pending())
    }
}

fn intermediate_packet(payload_len: usize, fill: u8) -> Vec<u8> {
    let mut packet = (payload_len as u32).to_le_bytes().to_vec();
    packet.resize(4 + payload_len, fill);
    packet
}

async fn accept_worker_ws(
    listener: &tokio::net::TcpListener,
) -> tokio_tungstenite::WebSocketStream<TcpStream> {
    let (tcp, _) = listener.accept().await.unwrap();
    tokio_tungstenite::accept_async(tcp).await.unwrap()
}

async fn connect_worker_ws(addr: SocketAddr) -> TgWsStream {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (ws, _) = tokio_tungstenite::client_async(
        "ws://127.0.0.1/apiws",
        tokio_tungstenite::MaybeTlsStream::Plain(crate::tls_split::SplitTcpStream::new(
            tcp,
            crate::tls_split::TlsSplitMode::Off,
        )),
    )
    .await
    .unwrap();
    ws
}

async fn read_worker_binary(ws: &mut tokio_tungstenite::WebSocketStream<TcpStream>) -> Vec<u8> {
    loop {
        match ws.next().await.unwrap().unwrap() {
            Message::Binary(data) => return data.to_vec(),
            Message::Ping(_) | Message::Pong(_) => continue,
            other => panic!("неожиданное сообщение Worker: {other:?}"),
        }
    }
}

#[tokio::test]
async fn worker_tunnel_reopens_at_mtproto_packet_boundary() {
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let clients = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let clients_addr = clients.local_addr().unwrap();

    // Клиентская сторона: обычный TCP и обфускация obfuscated2 без секрета.
    let client_init = generate_relay_init(ProtoTag::Intermediate, 2);
    let (mut client_out, mut client_in) = build_raw_ciphers(&client_init);
    let (bridge_dec, bridge_enc) = build_raw_ciphers(&client_init);
    let client = TcpStream::connect(clients_addr).await.unwrap();
    let (server_tcp, peer) = clients.accept().await.unwrap();
    let (reader, writer) = server_tcp.into_split();

    // A и B вместе превышают порог 16 байт, C остаётся на границе пакета
    // и должен быть доставлен уже после переоткрытия.
    let packet_a = intermediate_packet(6, 0xa1);
    let packet_b = intermediate_packet(6, 0xb2);
    let packet_c = intermediate_packet(6, 0xc3);
    let packet_d = intermediate_packet(6, 0xd4);
    let packet_u1 = intermediate_packet(6, 0x11);
    let expected_response: Vec<u8> = [
        packet_a.as_slice(),
        packet_b.as_slice(),
        packet_c.as_slice(),
        packet_d.as_slice(),
    ]
    .concat();
    let expected_u1 = packet_u1.clone();

    let server = tokio::spawn(async move {
        let mut worker1 = accept_worker_ws(&upstream).await;
        // Второе соединение принимаем сразу: тест открывает оба WebSocket до
        // запуска моста, а рукопожатие требует работающего accept на сервере.
        let mut worker2 = accept_worker_ws(&upstream).await;
        let init1 = read_worker_binary(&mut worker1).await;
        assert_eq!(init1.len(), HANDSHAKE_LEN);
        let (mut worker1_dec, mut worker1_enc) = build_raw_ciphers(&init1[..].try_into().unwrap());
        let uploaded = read_worker_binary(&mut worker1).await;
        let mut uploaded_plain = uploaded;
        worker1_dec.apply_keystream(&mut uploaded_plain);
        assert_eq!(uploaded_plain, expected_u1);

        let mut response = [
            packet_a.as_slice(),
            packet_b.as_slice(),
            packet_c.as_slice(),
        ]
        .concat();
        worker1_enc.apply_keystream(&mut response);
        worker1
            .send(Message::Binary(response.into()))
            .await
            .unwrap();
        // Держим первое соединение открытым, пока мост не переоткроет туннель.
        while let Some(Ok(message)) = worker1.next().await {
            if matches!(message, Message::Close(_)) {
                break;
            }
        }

        let init2 = read_worker_binary(&mut worker2).await;
        assert_eq!(init2.len(), HANDSHAKE_LEN);
        assert_ne!(
            init1, init2,
            "новое соединение должно иметь новый relay init"
        );
        let (_worker2_dec, mut worker2_enc) = build_raw_ciphers(&init2[..].try_into().unwrap());
        let mut response = packet_d.clone();
        worker2_enc.apply_keystream(&mut response);
        worker2
            .send(Message::Binary(response.into()))
            .await
            .unwrap();
        // Не закрываем соединение, пока тест не прочитает ответ.
        std::future::pending::<()>().await;
    });

    let ws1 = connect_worker_ws(upstream_addr).await;
    let ws2 = connect_worker_ws(upstream_addr).await;

    let router = Arc::new(TestReconnectRouter {
        streams: StdMutex::new(std::collections::VecDeque::from([ws2])),
    });
    let bridge = tokio::spawn(bridge_reconnecting_tunnel(ReconnectingTunnelParams {
        label: peer,
        reader: ClientReader::new(reader, None),
        writer: ClientWriter::new(writer, false),
        router,
        request: RouteRequest {
            peer,
            destination: upstream_addr,
            dc: 2,
            media: false,
            intercepted: false,
            worker_port: WorkerPort::Standard,
        },
        clt_dec: bridge_dec,
        clt_enc: bridge_enc,
        proto: ProtoTag::Intermediate,
        dc: 2,
        dc_idx: 2,
        is_media: false,
        chunk_bytes: 16,
        ws: ws1,
        observer: Arc::new(TestObserver),
    }));

    let (mut client_read, mut client_write) = client.into_split();
    let mut encrypted_u1 = packet_u1.clone();
    client_out.apply_keystream(&mut encrypted_u1);
    client_write.write_all(&encrypted_u1).await.unwrap();

    let mut received = vec![0u8; expected_response.len()];
    tokio::time::timeout(
        Duration::from_secs(5),
        client_read.read_exact(&mut received),
    )
    .await
    .expect("туннель не переоткрылся и не доставил все пакеты")
    .unwrap();
    client_in.apply_keystream(&mut received);
    assert_eq!(received, expected_response);

    drop(client_write);
    bridge.abort();
    server.abort();
}

#[test]
fn tunnel_packet_tracker_reads_extended_abridged_header_in_one_fragment() {
    let mut tracker = TunnelPacketTracker::new(ProtoTag::Abridged);
    let words = 200usize;
    let mut packet = vec![0x7f];
    packet.extend_from_slice(&(words as u32).to_le_bytes()[..3]);
    packet.extend(std::iter::repeat_n(0x5a, words * 4));

    // Заголовок и начало длинного пакета приходят одним фрагментом:
    // трекер не должен терять три байта расширенной длины.
    let cut = 37;
    assert_eq!(tracker.scan_to_boundary(&packet[..cut], 0), None);
    assert!(!tracker.at_boundary());
    assert_eq!(
        tracker.scan_to_boundary(&packet[cut..], 0),
        Some(packet.len() - cut)
    );
    assert!(tracker.at_boundary());

    let mut whole = TunnelPacketTracker::new(ProtoTag::Abridged);
    assert_eq!(whole.scan_all(&packet), (packet.len(), 1));
    assert!(whole.at_boundary());
}

#[tokio::test]
async fn tunnel_packet_tracker_finds_boundaries_across_fragments() {
    let mut tracker = TunnelPacketTracker::new(ProtoTag::Intermediate);
    let p1 = intermediate_packet(4, 1);
    let p2 = intermediate_packet(5, 2);
    let joined = [&p1[..2], &p1[2..], &p2[..3], &p2[3..]].concat();
    assert_eq!(tracker.scan_to_boundary(&joined, 0), Some(p1.len()));
    assert!(tracker.at_boundary());
    // Граница после p2 находится за пределами первого пакета.
    assert_eq!(
        tracker.scan_to_boundary(&joined[p1.len()..], 0),
        Some(p2.len())
    );
    assert!(tracker.at_boundary());
    assert_eq!(tracker.scan_all(&p1), (p1.len(), 1));
}
