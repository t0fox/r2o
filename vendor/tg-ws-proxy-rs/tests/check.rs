use std::net::SocketAddr;

use clap::Parser;
use tokio::task::JoinHandle;

use tg_ws_proxy_rs::check::run_check_with_outbound;
use tg_ws_proxy_rs::config::Config;

mod common;

use common::{
    await_proxy_request, await_task, await_unit_task, mtproto_acceptor, rejecting_http_proxy,
    silent_mtproto_acceptor, tunneling_http_proxy,
};

/// Создайте конфигурацию `--check`, которая маршрутизируется через `proxy_addr` и отключает
/// обнаружение прокси-сервера среды, поэтому на тест не влияет хост
/// Настройки `HTTPS_PROXY`/`NO_PROXY`.
fn check_config(proxy_addr: &str, extra: &[&str]) -> Config {
    let mut args = vec![
        "tg-ws-proxy",
        "--check",
        "--outbound-proxy",
        proxy_addr,
        "--no-outbound-proxy",
        "--no-proxy",
        "",
        "--cf-connect-timeout",
        "2",
        "--upstream-connect-timeout",
        "2",
    ];
    args.extend_from_slice(extra);

    // Та же нормализация, что и двоичный файл, применяется перед запуском проверки.
    Config::try_parse_from(args).unwrap().with_defaults()
}

#[tokio::test]
async fn check_reports_success_when_there_is_nothing_configured() {
    let config = Config::try_parse_from(["tg-ws-proxy", "--check"]).unwrap();
    let outbound = config.outbound_connector().unwrap();

    assert!(run_check_with_outbound(&config, &outbound, None).await);
}

#[tokio::test]
async fn check_cf_domain_honors_disabled_tls() {
    let (proxy_addr, proxy_task) = rejecting_http_proxy().await;
    let config = check_config(
        &format!("http://{proxy_addr}"),
        &["--cf-domain", "example.net", "--cf-disable-tls"],
    );
    let outbound = config.outbound_connector().unwrap();

    assert!(!run_check_with_outbound(&config, &outbound, None).await);
    let request = await_proxy_request(proxy_task).await;
    assert!(request.starts_with("CONNECT kws2.example.net:80 HTTP/1.1"));
}

#[tokio::test]
async fn check_keeps_domain_and_result_together_when_the_dial_logs_a_warning() {
    let (proxy_addr, proxy_task) = rejecting_http_proxy().await;
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_tg-ws-proxy"))
            .env_clear()
            .args([
                "--check",
                "--cf-domain",
                "example.net",
                "--cf-disable-tls",
                "--outbound-proxy",
                &format!("http://{proxy_addr}"),
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    await_proxy_request(proxy_task).await;
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.lines().any(|line| {
            line.trim_start().starts_with("kws2.example.net ") && line.contains("... [FAIL]")
        }),
        "{stdout}"
    );
}

#[tokio::test]
async fn check_cf_worker_probes_the_dc2_tunnel_through_the_outbound_proxy() {
    let (proxy_addr, proxy_task) = rejecting_http_proxy().await;
    let config = check_config(
        &format!("http://{proxy_addr}"),
        &["--cf-worker-domain", "https://worker.example.dev/"],
    );
    let outbound = config.outbound_connector().unwrap();

    assert!(!run_check_with_outbound(&config, &outbound, None).await);
    // Схема и конечная косая черта нормализуются перед соединением.
    let request = await_proxy_request(proxy_task).await;
    assert!(request.starts_with("CONNECT worker.example.dev:443 HTTP/1.1"));
}

#[tokio::test]
async fn check_upstream_mtproto_uses_outbound_proxy() {
    let (proxy_addr, proxy_task) = rejecting_http_proxy().await;
    let config = check_config(
        &format!("http://{proxy_addr}"),
        &[
            "--mtproto-proxy",
            "upstream.example:443:00112233445566778899aabbccddeeff",
        ],
    );
    let outbound = config.outbound_connector().unwrap();

    assert!(!run_check_with_outbound(&config, &outbound, None).await);
    let request = await_proxy_request(proxy_task).await;
    assert!(request.starts_with("CONNECT upstream.example:443 HTTP/1.1"));
}

#[tokio::test]
async fn check_upstream_mtproto_successfully_tunnels_through_proxy() {
    let (upstream, upstream_task) = mtproto_acceptor(upstream_secret_bytes()).await;
    let (proxy_addr, proxy_task) = tunneling_http_proxy(upstream).await;
    let config = check_config(
        &format!("http://{proxy_addr}"),
        &[
            "--mtproto-proxy",
            "upstream.example:443:00112233445566778899aabbccddeeff",
        ],
    );
    let outbound = config.outbound_connector().unwrap();

    assert!(run_check_with_outbound(&config, &outbound, None).await);
    let request = await_proxy_request(proxy_task).await;
    assert!(request.starts_with("CONNECT upstream.example:443 HTTP/1.1"));
    await_unit_task(upstream_task).await;
}

/// 16 байт `--mtproto-proxy` представлены в шестнадцатеричном виде ниже в декодированном виде — секрет.
/// восходящий прибор должен проанализировать рукопожатие.
fn upstream_secret_bytes() -> Vec<u8> {
    vec![
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ]
}

#[tokio::test]
async fn check_upstream_mtproto_fails_when_it_never_answers() {
    // Восходящий поток, который принимает рукопожатие, а затем ничего не говорит, как один
    // чей собственный маршрут к дата-центру не работает, делает это. Прежде чем зонд прочтет
    // ответ прошел, и это именно то слабое место, которое это связывает.
    let (upstream, upstream_task) = silent_mtproto_acceptor().await;
    let (proxy_addr, proxy_task) = tunneling_http_proxy(upstream).await;
    let config = check_config(
        &format!("http://{proxy_addr}"),
        &[
            "--mtproto-proxy",
            "upstream.example:443:00112233445566778899aabbccddeeff",
        ],
    );
    let outbound = config.outbound_connector().unwrap();

    assert!(!run_check_with_outbound(&config, &outbound, None).await);
    await_proxy_request(proxy_task).await;
    await_unit_task(upstream_task).await;
}

#[tokio::test]
async fn check_fails_fast_on_an_invalid_upstream_secret() {
    // `--mtproto-proxy` проверяет шестнадцатеричный код во время анализа, поэтому
    // секрет никогда не должен дойти до зонда.
    let parsed = Config::try_parse_from([
        "tg-ws-proxy",
        "--check",
        "--mtproto-proxy",
        "upstream.example:443:not-hex",
    ]);

    assert!(parsed.is_err());
}

/// Конфигурация `--check --check-listener` с таймаутом каждого соединения в секунду,
/// поэтому зонд, который должен сдаться, стоит секунды, а не сумму
/// значения по умолчанию и отключено обнаружение прокси-сервера, чтобы среда хоста не могла
/// изменить результат.
fn listener_config(extra: &[&str]) -> Config {
    let mut args = vec![
        "tg-ws-proxy",
        "--check",
        "--check-listener",
        "--no-outbound-proxy",
        "--handshake-timeout",
        "1",
        "--ws-connect-timeout",
        "1",
        "--cf-connect-timeout",
        "1",
        "--upstream-connect-timeout",
        "1",
        "--tcp-fallback-timeout",
        "1",
    ];
    args.extend_from_slice(extra);
    Config::try_parse_from(args).unwrap().with_defaults()
}

/// Фальшивый слушатель, говорящий с сервером половину транспорта с ящиком
/// собственный анализ и построение шифрования: он читает рукопожатие клиента,
/// расшифровывает запрос с помощью `clt_dec` и отвечает с помощью кадра `resPQ`
/// зашифрован с помощью `clt_enc`.
///
/// Вот что делает поездку туда и обратно. Перепутанный `enc`/`dec`, ошибка.
/// смещение конструктора или неправильно сформированный запрос завершается сбоем здесь, а не только на
/// настоящая сеть.
async fn res_pq_listener(secret: Vec<u8>) -> (SocketAddr, JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        common::answer_res_pq(&mut stream, &secret).await;
    });

    (addr, task)
}

/// Слушатель, который отвечает с помощью `resPQ`, является пропуском — зонд туда и обратно.
/// существует для.
#[tokio::test]
async fn check_listener_reports_ok_when_the_listener_answers() {
    let config = listener_config(&["--secret", "00112233445566778899aabbccddeeff"]);
    let (addr, server) = res_pq_listener(config.secret_bytes()).await;
    let outbound = config.outbound_connector().unwrap();

    assert!(run_check_with_outbound(&config, &outbound, Some(addr)).await);
    await_task(server).await;
}

/// Слушатель, который принимает соединение и никогда не отвечает, является неудачником:
/// рукопожатие, которое было просто принято, не является рабочим прокси.
#[tokio::test]
async fn check_listener_fails_when_nothing_answers() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let held = tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.unwrap();
        // Держите соединение открытым, чтобы у зонда был тайм-аут, а не
        // читая конец.
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
    });

    let config = listener_config(&["--secret", "00112233445566778899aabbccddeeff"]);
    let outbound = config.outbound_connector().unwrap();

    assert!(!run_check_with_outbound(&config, &outbound, Some(addr)).await);
    held.abort();
}

/// Прослушиватель FakeTLS скорее пропускается, чем выходит из строя — простой зонд не может
/// поговорите с ним - но прогон, единственный зонд которого был пропущен, ничего не подтвердил,
/// поэтому он не должен сообщать об успехе.
#[tokio::test]
async fn check_listener_skips_a_faketls_listener_and_fails_the_run() {
    let config = listener_config(&[
        "--listen-faketls-domain",
        "www.example.com",
        "--secret",
        "ee00112233445566778899aabbccddeeff7777772e6578616d706c652e636f6d",
    ]);
    let outbound = config.outbound_connector().unwrap();
    // Никогда не набирается: ветвь FakeTLS определяется до подключения зонда.
    let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();

    assert!(!run_check_with_outbound(&config, &outbound, Some(addr)).await);
}
