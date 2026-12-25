use std::time::Duration;

use clap::Parser;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use tg_ws_proxy_rs::config::Config;
use tg_ws_proxy_rs::crypto::{ProtoTag, generate_client_handshake};
use tg_ws_proxy_rs::faketls::{
    TLS_MAX_RECORD_PAYLOAD, build_faketls_client_hello, drain_faketls_server_hello,
    sign_faketls_client_hello, write_tls_appdata,
};
use tg_ws_proxy_rs::proxy::split_mtproto_init_and_pending;

mod common;

use common::{
    await_proxy_handler, await_proxy_request, await_proxy_requests, rejecting_http_proxy,
    rejecting_http_proxy_requests, run_proxy_once, run_proxy_once_for_dc,
    stalling_http_proxy_requests, start_proxy_connection,
};

const SECRET: &str = "00112233445566778899aabbccddeeff";

// Время восстановления после сбоя в восходящем направлении представляет собой глобальную карту процесса, определяемую `host:port`,
// и каждый тест в этом двоичном файле разделяет его. Тесты, которым нужен вышестоящий уровень
// фактически быть предпринята попытка, поэтому каждый использует свое собственное имя хоста, поэтому
// родственный тест, проваливший восходящий тест, не может заставить этот пропустить уровень и
// Вместо этого перейдите к TCP.
const UPSTREAM_FULL_RECORD: &str = "upstream-full-record.example";
const UPSTREAM_OVERSIZED: &str = "upstream-oversized.example";

// ─── Кадр входящего рукопожатия ─────────────────────────────────────────────

#[test]
fn split_mtproto_init_keeps_coalesced_appdata_payload() {
    // Некоторые клиенты отправляют инициализацию MTProto и первую полезную нагрузку в одном и том же TLS.
    // запись AppData; слушатель должен сохранить лишние байты.
    let mut data = Vec::new();
    data.extend(0u8..64);
    data.extend_from_slice(b"first payload bytes");

    let (handshake, pending) =
        split_mtproto_init_and_pending(&data).expect("coalesced init + payload");

    assert_eq!(handshake, core::array::from_fn(|i| i as u8));
    assert_eq!(pending, b"first payload bytes");
}

#[test]
fn split_mtproto_init_accepts_exactly_64_bytes() {
    // Обычный случай — это ровно один 64-байтовый пакет инициализации обфускации MTProto.
    let data: Vec<u8> = (0u8..64).collect();

    let (handshake, pending) = split_mtproto_init_and_pending(&data).expect("exact init");

    assert_eq!(handshake, core::array::from_fn(|i| i as u8));
    assert!(pending.is_empty());
}

#[test]
fn split_mtproto_init_rejects_short_input() {
    // Менее 64 байт не может быть полной инициализацией обфускации MTProto.
    let data: Vec<u8> = (0u8..63).collect();

    assert!(split_mtproto_init_and_pending(&data).is_none());
    assert!(split_mtproto_init_and_pending(&[]).is_none());
}

#[tokio::test]
async fn a_rejected_handshake_drains_until_the_client_is_idle() {
    // Сканер не должен ничего узнать после завершения соединения: после
    // при плохом рукопожатии прослушиватель использует тот же интервал простоя, что и сеанс.
    let config = Config::try_parse_from([
        "tg-ws-proxy",
        "--secret",
        SECRET,
        "--handshake-timeout",
        "1",
        "--client-idle-timeout",
        "2",
        "--no-outbound-proxy",
    ])
    .unwrap();
    let (mut client, handler) = start_proxy_connection(config).await;
    client.write_all(&[0x5a; 64]).await.unwrap();

    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_millis(1500), client.read(&mut byte)).await;
    assert!(read.is_err(), "the listener answered or closed: {read:?}");
    assert!(!handler.is_finished());

    client.write_all(b"still connected").await.unwrap();
    let read = tokio::time::timeout(Duration::from_secs(1), client.read(&mut byte)).await;
    assert!(read.is_err(), "activity should extend the idle deadline");
    let n = tokio::time::timeout(Duration::from_secs(3), client.read(&mut byte))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0);
    await_proxy_handler(handler).await;
}

// ─── Запасная цепочка ────────────────────────────────────────────────────────

/// Создайте конфигурацию обслуживания (не `--check`), маршрутизируемую через `proxy_addr`, с
/// Обнаружение прокси-сервера среды отключено, поэтому собственный `HTTPS_PROXY` хоста /
/// `NO_PROXY` не ​​может повлиять на тест.
fn proxy_config(proxy_addr: &str, extra: &[&str]) -> Config {
    let mut args = vec![
        "tg-ws-proxy",
        "--secret",
        SECRET,
        "--outbound-proxy",
        proxy_addr,
        "--no-outbound-proxy",
        "--no-proxy",
        "",
        "--handshake-timeout",
        "2",
        "--cf-connect-timeout",
        "2",
        "--upstream-connect-timeout",
        "2",
        "--tcp-fallback-timeout",
        "2",
    ];
    args.extend_from_slice(extra);

    Config::try_parse_from(args).unwrap()
}

/// `CONNECT` нацелен на резервную цепочку, для которой запрошен исходящий прокси, в
/// порядок — наблюдаемая форма лестницы.
fn connect_targets(requests: &[String]) -> Vec<&str> {
    requests
        .iter()
        .filter_map(|request| request.split_whitespace().nth(1))
        .collect()
}

#[tokio::test]
async fn pending_upstream_setup_ends_on_client_disconnect_or_idle_timeout() {
    for (tier, disconnect) in [("cfproxy", true), ("cfproxy", false), ("tcp", true)] {
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = proxy_config(
            &format!("http://{}", proxy.local_addr().unwrap()),
            &["--cf-domain", "pending.example", "--pinned-upstream", tier],
        );
        config.cf_connect_timeout = 60;
        config.tcp_fallback_timeout = 60;
        config.client_idle_timeout = if disconnect { 0 } else { 1 };
        let secret = config.secret_bytes();
        let (mut client, handler) = start_proxy_connection(config).await;
        let (handshake, _, _) = generate_client_handshake(&secret, 2, ProtoTag::Intermediate);
        client.write_all(&handshake).await.unwrap();
        let (mut outbound, _) = tokio::time::timeout(common::TASK_TIMEOUT, proxy.accept())
            .await
            .unwrap()
            .unwrap();
        let request = common::read_http_connect_request(&mut outbound).await;
        let target = if tier == "tcp" {
            tg_ws_proxy_rs::config::default_dc_ip(2).unwrap()
        } else {
            "pending.example"
        };
        assert!(request.contains(target), "{request}");
        if disconnect {
            drop(client);
        }
        await_proxy_handler(handler).await;
        assert_eq!(outbound.read(&mut [0]).await.unwrap(), 0);
    }
}

#[tokio::test]
async fn proxy_upstream_fallback_uses_outbound_proxy() {
    let (proxy_addr, proxy_task) = rejecting_http_proxy_requests().await;
    let config = proxy_config(
        &format!("http://{proxy_addr}"),
        &["--mtproto-proxy", &format!("upstream.example:443:{SECRET}")],
    );

    run_proxy_once(config).await;

    let requests = await_proxy_requests(proxy_task).await;
    assert!(
        requests
            .iter()
            .any(|request| request.starts_with("CONNECT upstream.example:443 HTTP/1.1")),
        "expected upstream fallback CONNECT, got {requests:?}"
    );
}

#[tokio::test]
async fn proxy_tcp_fallback_uses_outbound_proxy() {
    let (proxy_addr, proxy_task) = rejecting_http_proxy().await;
    let config = proxy_config(&format!("http://{proxy_addr}"), &[]);

    run_proxy_once(config).await;

    // Нет --dc-ip и не настроены уровни CF/восходящего потока, поэтому DC 2 падает прямо
    // через встроенный резервный IP-адрес.
    let request = await_proxy_request(proxy_task).await;
    assert!(request.starts_with("CONNECT 149.154.167.51:443 HTTP/1.1"));
}

#[tokio::test]
async fn cf_proxy_is_retried_fresh_on_every_connection_no_cooldown() {
    // Регрессионный тест для проблемы № 81: время восстановления для каждого DC используется для блокировки *каждого*
    // Домен CF для контроллера домена после одной неудачной попытки, поэтому при
    // --cf-balance/--default-domains (много доменов) один нестабильный домен может
    // полностью выбить CF на --cf-fail-cooldown секунд, заставляя каждого
    // подключение в этом окне прямо к (часто обреченному) запасному варианту TCP.
    // `_cfproxy_fallback` восходящего tg-ws-proxy не имеет такого времени восстановления.
    // all — каждое соединение повторяет попытку каждого настроенного домена заново — поэтому мы
    // теперь сопоставьте это. С одним настроенным доменом CF (его запись kwsN попыталась
    // дважды) и без --dc-ip/upstream-proxy, каждый из двух отдельных клиентов
    // соединения должны независимо попробовать обе попытки CF, прежде чем падать
    // до TCP: 3 CONNECT на одно соединение, всего 6.
    // Старое поведение с ограничением времени восстановления давало только 4 (соединение 2).
    // пропускает CF и сразу переходит к единственной попытке возврата к TCP).
    let (proxy_addr, proxy_task) = rejecting_http_proxy_requests().await;
    let make_config = || {
        proxy_config(
            &format!("http://{proxy_addr}"),
            &["--cf-domain", "example.net"],
        )
    };

    run_proxy_once(make_config()).await;
    run_proxy_once(make_config()).await;

    let requests = await_proxy_requests(proxy_task).await;
    assert_eq!(
        requests.len(),
        6,
        "expected both connections to retry CF fresh (2 CF attempts + TCP \
         fallback each), got {requests:?}"
    );
}

#[tokio::test]
async fn cf_http_fallback_retries_plaintext_only_after_timeout_and_opt_in() {
    for (enabled, stall, expected) in [
        (true, "kws2.fallback.example:443", vec!["443", "80"]),
        (false, "kws2.fallback.example:443", vec!["443"]),
        (true, "unused", vec!["443", "443"]),
    ] {
        let (addr, task) = stalling_http_proxy_requests(stall).await;
        let mut config = proxy_config(
            &format!("http://{addr}"),
            &[
                "--cf-domain",
                "fallback.example",
                "--pinned-upstream",
                "cfproxy",
            ],
        );
        config.cf_http_fallback = enabled;
        config.cf_connect_timeout = 1;
        run_proxy_once(config).await;
        let requests = await_proxy_requests(task).await;
        let targets = connect_targets(&requests);
        let ports: Vec<_> = targets
            .iter()
            .map(|t| t.strip_prefix("kws2.fallback.example:").unwrap())
            .collect();
        assert_eq!(ports, expected);
    }
}

#[tokio::test]
async fn worker_quota_is_shared_across_dcs_even_with_a_single_pinned_worker() {
    use tg_ws_proxy_rs::server;
    use tokio::net::{TcpListener, TcpStream};

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = proxy_config(
        &format!("http://{}", proxy.local_addr().unwrap()),
        &[
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--pool-size",
            "0",
            "--pinned-upstream",
            "cfworker",
            "--cf-worker-domain",
            "quota.example",
            "--cf-disable-tls",
            "--cf-ip",
            "192.0.2.3,192.0.2.4",
        ],
    );
    let (listen_tx, listen_rx) = tokio::sync::oneshot::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(server::run_with_listen(
        config,
        async {
            let _ = stop_rx.await;
        },
        |info| {
            let _ = listen_tx.send(info);
        },
    ));
    let addr = tokio::time::timeout(common::TASK_TIMEOUT, listen_rx)
        .await
        .unwrap()
        .unwrap()
        .addr;
    let origin = tokio::spawn(async move {
        let (mut tunnel, _) = proxy.accept().await.unwrap();
        let _ = common::read_http_connect_request(&mut tunnel).await;
        tunnel.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        let upgrade = common::read_http_connect_request(&mut tunnel).await;
        assert!(upgrade.to_ascii_lowercase().contains("host: quota.example"));
        tunnel
            .write_all(
                b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 120\r\nContent-Length: 0\r\n\r\n",
            )
            .await
            .unwrap();
        proxy
    });
    for dc in [2, -4] {
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (init, _, _) =
            generate_client_handshake(&hex::decode(SECRET).unwrap(), dc, ProtoTag::Intermediate);
        client.write_all(&init).await.unwrap();
        let mut buf = [0];
        let count = tokio::time::timeout(common::TASK_TIMEOUT, client.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(count, 0);
    }
    let proxy = origin.await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), proxy.accept())
            .await
            .is_err()
    );
    stop_tx.send(()).unwrap();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn cf_tiers_use_plaintext_without_changing_the_tcp_fallback() {
    // Резервный порядок Python для контроллера домена без --dc-ip — Worker, затем CF.
    // прокси, то TCP: 1+2+1=4 ПОДКЛЮЧАЕТСЯ.
    let (proxy_addr, proxy_task) = rejecting_http_proxy_requests().await;
    let config = proxy_config(
        &format!("http://{proxy_addr}"),
        &[
            "--cf-worker-domain",
            "worker.example.dev",
            "--cf-domain",
            "example.net",
            "--cf-disable-tls",
        ],
    );

    run_proxy_once(config).await;

    let requests = await_proxy_requests(proxy_task).await;
    assert_eq!(
        connect_targets(&requests),
        [
            "worker.example.dev:80",
            "kws2.example.net:80",
            "kws2.example.net:80",
            "149.154.167.51:443",
        ]
    );
}

// ─── Закреплен для каждого класса в восходящем порядке ────────────────────────────────────────

#[tokio::test]
async fn pinned_media_upstream_bypasses_cf_for_media_connections() {
    // Рукопожатие СМИ имеет отрицательный индекс DC, а --pinned-media-upstream
    // владеет своей лестницей: при закрепленном `tcp` настроенный уровень CF не должен даже
    // будет предпринята попытка подключения к среде передачи данных.
    let (proxy_addr, proxy_task) = rejecting_http_proxy_requests().await;
    let config = proxy_config(
        &format!("http://{proxy_addr}"),
        &[
            "--cf-domain",
            "media-pin.example.net",
            "--pinned-media-upstream",
            "tcp",
        ],
    );

    run_proxy_once_for_dc(config, -2).await;

    let requests = await_proxy_requests(proxy_task).await;
    assert_eq!(connect_targets(&requests), ["149.154.167.51:443"]);
}

#[tokio::test]
async fn pinned_media_upstream_leaves_non_media_connections_on_the_default_ladder() {
    let (proxy_addr, proxy_task) = rejecting_http_proxy_requests().await;
    let config = proxy_config(
        &format!("http://{proxy_addr}"),
        &[
            "--cf-worker-domain",
            "worker-medpin.example.dev",
            "--cf-domain",
            "medpin.example.net",
            "--pinned-media-upstream",
            "tcp",
        ],
    );

    // DC 2 с положительным индексом: немедиа, поэтому применяется порядок по умолчанию —
    // Worker, оба варианта домена CF, затем резервный вариант TCP.
    run_proxy_once_for_dc(config, 2).await;

    let requests = await_proxy_requests(proxy_task).await;
    assert_eq!(
        connect_targets(&requests),
        [
            "worker-medpin.example.dev:443",
            "kws2.medpin.example.net:443",
            "kws2.medpin.example.net:443",
            "149.154.167.51:443",
        ]
    );
}

#[tokio::test]
async fn media_connections_inherit_a_non_media_only_pin() {
    // --pinned-upstream без --pinned-media-upstream также должен закреплять носитель:
    // если позволить средствам массовой информации вернуться к лестнице по умолчанию, это отменит выход
    // решение, принятое оператором с помощью одного флага.
    let (proxy_addr, proxy_task) = rejecting_http_proxy_requests().await;
    let config = proxy_config(
        &format!("http://{proxy_addr}"),
        &[
            "--cf-domain",
            "inherit.example.net",
            "--pinned-upstream",
            "tcp",
        ],
    );

    run_proxy_once_for_dc(config, -2).await;

    let requests = await_proxy_requests(proxy_task).await;
    assert_eq!(connect_targets(&requests), ["149.154.167.51:443"]);
}

#[tokio::test]
async fn pinned_upstream_reorders_the_ladder_for_non_media_connections() {
    let (proxy_addr, proxy_task) = rejecting_http_proxy_requests().await;
    let config = proxy_config(
        &format!("http://{proxy_addr}"),
        &[
            "--cf-worker-domain",
            "worker-pin.example.dev",
            "--cf-domain",
            "pin.example.net",
            // Порядок по умолчанию: Рабочий → CF; булавка переворачивает его.
            "--pinned-upstream",
            "cfproxy,cfworker,tcp",
        ],
    );

    run_proxy_once(config).await;

    let requests = await_proxy_requests(proxy_task).await;
    assert_eq!(
        connect_targets(&requests),
        [
            "kws2.pin.example.net:443",
            "kws2.pin.example.net:443",
            "worker-pin.example.dev:443",
            "149.154.167.51:443",
        ]
    );
}

#[tokio::test]
async fn a_pinned_ladder_with_no_working_tier_drops_the_connection() {
    // `mtproto` закреплен, но --mtproto-proxy не ​​настроен: ничего исходящего
    // могут быть предприняты, и незарегистрированные уровни (CF, TCP) не должны спасать
    // соединение — закрепление является явным согласием. Зонд некоторое время слушает
    // окно, а не ждать общего прибора, который заблокировал бы его
    // весь период затишья в ожидании первого CONNECT, который никогда не должен появиться.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let probe = tokio::spawn(async move {
        match tokio::time::timeout(Duration::from_millis(500), listener.accept()).await {
            Ok(Ok((mut stream, _))) => common::read_http_connect_request(&mut stream).await,
            Ok(Err(e)) => panic!("accept failed: {e}"),
            Err(_) => String::new(),
        }
    });

    let config = proxy_config(
        &format!("http://{proxy_addr}"),
        &[
            "--cf-domain",
            "unused.example.net",
            "--pinned-media-upstream",
            "mtproto",
        ],
    );

    run_proxy_once_for_dc(config, -2).await;

    let request = common::await_task(probe).await;
    assert!(
        request.is_empty(),
        "expected no outbound attempt, got {request:?}"
    );
}

#[tokio::test]
async fn a_single_tier_pin_redials_the_worker_through_its_cooldown() {
    // Один неудачный рабочий набирает оружие CF_WORKER_FAIL за все время восстановления.
    // окно. В лестнице по умолчанию, которая дает только более быстрый шаг к следующему
    // ступенька, но вывод только для `cfworker` не ​​имеет следующей ступени: вторая
    // соединение должно снова дозвониться до Worker, а не сбрасывать его каждый раз.
    // соединение при «каждом закрепленном восходящем канале не удалось» для всего окна.
    let (proxy_addr, proxy_task) = rejecting_http_proxy_requests().await;
    let make_config = || {
        proxy_config(
            &format!("http://{proxy_addr}"),
            &[
                "--pinned-upstream",
                "cfworker",
                "--cf-worker-domain",
                "worker-cooldown.example.dev",
            ],
        )
    };

    run_proxy_once(make_config()).await;
    run_proxy_once(make_config()).await;

    let requests = await_proxy_requests(proxy_task).await;
    let worker_dials = requests
        .iter()
        .filter(|r| r.contains("worker-cooldown.example.dev"))
        .count();
    assert_eq!(
        worker_dials, 2,
        "both connections must dial the pinned Worker: {requests:?}"
    );
}

#[tokio::test]
async fn a_pinned_cooldown_still_steps_over_when_a_later_tier_remains() {
    // Обход последней инстанции не должен обезвреживать цель восстановления: с помощью
    // более поздний уровень в контакте, более ранняя ступень остается
    // Подсказка «предпочитаю перешагнуть». Соединение 1 дозванивается до Рабочего (не удается,
    // включает перезарядку), затем восходящий поток. Соединение 2 пропускает охлажденный
    // Рабочий и идет прямо вверх по течению — это его последняя надежда, поэтому он
    // набирается, хотя соединение 1 только что активировало время восстановления.
    let (proxy_addr, proxy_task) = rejecting_http_proxy_requests().await;
    let make_config = || {
        proxy_config(
            &format!("http://{proxy_addr}"),
            &[
                "--pinned-upstream",
                "cfworker,mtproto",
                "--cf-worker-domain",
                "worker-hint.example.dev",
                "--mtproto-proxy",
                &format!("upstream-hint.example:443:{SECRET}"),
            ],
        )
    };

    run_proxy_once(make_config()).await;
    run_proxy_once(make_config()).await;

    let requests = await_proxy_requests(proxy_task).await;
    assert_eq!(
        connect_targets(&requests),
        [
            "worker-hint.example.dev:443",
            "upstream-hint.example:443",
            "upstream-hint.example:443",
        ],
        "cooldown must step over the Worker but force the last tier: {requests:?}"
    );
}

#[tokio::test]
async fn cf_ip_does_not_cool_an_edge_for_an_http_proxy_error() {
    let (proxy_addr, proxy_task) = rejecting_http_proxy_requests().await;
    let config = proxy_config(
        &format!("http://{proxy_addr}"),
        &[
            "--cf-domain",
            "cfip.example.net",
            "--cf-ip",
            "203.0.113.10,198.51.100.20",
        ],
    );

    run_proxy_once(config).await;

    let requests = await_proxy_requests(proxy_task).await;
    let targets = connect_targets(&requests);
    assert_eq!(targets.len(), 5, "unexpected fallback shape: {targets:?}");
    assert_eq!(
        targets.iter().filter(|&&t| t == "203.0.113.10:443").count(),
        2
    );
    assert_eq!(
        targets
            .iter()
            .filter(|&&t| t == "198.51.100.20:443")
            .count(),
        2
    );
    assert_eq!(targets.last(), Some(&"149.154.167.51:443"));
    assert!(
        targets
            .iter()
            .all(|target| !target.contains("cfip.example.net")),
        "--cf-ip must never fall back to DNS: {targets:?}"
    );
}

#[tokio::test]
async fn cf_ip_bypasses_dns_and_tries_every_edge_for_the_worker() {
    let (proxy_addr, proxy_task) = rejecting_http_proxy_requests().await;
    let config = proxy_config(
        &format!("http://{proxy_addr}"),
        &[
            "--cf-worker-domain",
            "worker-cfip.example.dev",
            "--cf-ip",
            "203.0.113.11,198.51.100.21",
        ],
    );

    run_proxy_once(config).await;

    let requests = await_proxy_requests(proxy_task).await;
    let targets = connect_targets(&requests);
    assert_eq!(targets.len(), 3, "unexpected fallback shape: {targets:?}");
    assert!(targets[..2].contains(&"203.0.113.11:443"));
    assert!(targets[..2].contains(&"198.51.100.21:443"));
    assert_eq!(targets.last(), Some(&"149.154.167.51:443"));
    assert!(
        targets
            .iter()
            .all(|target| !target.contains("worker-cfip.example.dev")),
        "--cf-ip must never fall back to DNS: {targets:?}"
    );
}

#[tokio::test]
async fn cf_priority_tries_the_cf_proxy_before_the_direct_websocket() {
    // Если установлен --dc-ip, прямой путь WS обычно идет первым; --cf-priority
    // меняет это, и уровень CF не повторяется после сбоя WS.
    let (proxy_addr, proxy_task) = rejecting_http_proxy_requests().await;
    let config = proxy_config(
        &format!("http://{proxy_addr}"),
        &[
            "--cf-priority",
            "--cf-domain",
            "example.net",
            "--dc-ip",
            "2:149.154.167.220",
            "--ws-connect-timeout",
            "2",
        ],
    )
    .with_defaults();

    run_proxy_once(config).await;

    let requests = await_proxy_requests(proxy_task).await;
    assert_eq!(
        connect_targets(&requests),
        [
            // Сначала CF, это дважды рекорд...
            "kws2.example.net:443",
            "kws2.example.net:443",
            // ...затем прямая попытка WS на обоих именах хостов Telegram...
            "149.154.167.220:443",
            "149.154.167.220:443",
            // ... и, наконец, запасной вариант TCP. CF второй раз не пробовал.
            "149.154.167.51:443",
        ]
    );
}

#[tokio::test]
async fn cf_priority_tries_the_cf_worker_before_the_direct_websocket() {
    // Регрессия для #93: раньше --cf-priority охватывал только --cf-domain, поэтому
    // При установке только для рабочих по-прежнему оплачивался полный тайм-аут прямого WS на каждом
    // соединение до достижения одного работающего уровня.
    let (proxy_addr, proxy_task) = rejecting_http_proxy_requests().await;
    // Домен специально задан в форме URL: нормализация происходит один раз.
    // при запуске сейчас, поэтому именно это сохраняет путь маршрутизации.
    let config = proxy_config(
        &format!("http://{proxy_addr}"),
        &[
            "--cf-priority",
            "--cf-worker-domain",
            "https://worker-priority.example.dev/apiws",
            "--dc-ip",
            "2:149.154.167.221",
            "--ws-connect-timeout",
            "2",
        ],
    )
    .with_defaults();

    run_proxy_once(config).await;

    let requests = await_proxy_requests(proxy_task).await;
    assert_eq!(
        connect_targets(&requests),
        [
            // Рабочий на первом месте...
            "worker-priority.example.dev:443",
            // ...затем прямая попытка WS на обоих именах хостов Telegram...
            "149.154.167.221:443",
            "149.154.167.221:443",
            // ...и, наконец, TCP. Второй раз Работника не судят.
            "149.154.167.51:443",
        ]
    );
}

#[tokio::test]
async fn fronting_domain_is_applied_from_the_first_attempt() {
    // #111: при установленном --fronting-domain первый ClientHello с прямым WS должен
    // уже носят фронтальный SNI — реактивный «фронт только после реального»
    // Тайм-аут SNI» в обе стороны приводит к утечке данных из Telegram.org в сеть, которая его проверяет
    // на виду. Наблюдается через исходящий прокси-сервер по количеству попыток:
    // старый реактивный путь набрал IP-адрес DC с настоящим SNI, а затем один раз
    // более решительный после того, как рукопожатие застопорилось; фронтальный набирает один раз, и
    // остановленное соединение также завершает обход имени хоста (#148).
    const DC_IP: &str = "149.154.167.220";
    let (proxy_addr, proxy_task) = stalling_http_proxy_requests(DC_IP).await;
    let config = proxy_config(
        &format!("http://{proxy_addr}"),
        &[
            "--dc-ip",
            &format!("3:{DC_IP}"),
            "--fronting-domain",
            "front.example.org",
            "--ws-connect-timeout",
            "1",
        ],
    );

    // DC 3, поэтому состояние перезарядки WS_FAIL этого теста не может конфликтовать с
    // родственные тесты в этом двоичном файле, которые совместно используют карты всего процесса.
    run_proxy_once_for_dc(config, 3).await;

    let requests = await_proxy_requests(proxy_task).await;
    let dc_dials = connect_targets(&requests)
        .iter()
        .filter(|target| **target == format!("{DC_IP}:443"))
        .count();
    assert_eq!(
        dc_dials, 1,
        "expected a single dial with no reactive retry, got {requests:?}"
    );
}

#[tokio::test]
async fn a_dc_ip_that_timed_out_is_skipped_on_the_next_connection() {
    // Заблокированный DPI IP-адрес DC требует полного тайм-аута соединения за попытку. Платит
    // что при каждом подключении Telegram остается в покое
    // «Соединение...» — когда время ожидания адреса истекает, последующие соединения прекращаются.
    // прямо на уровни, которые еще могут достичь Telegram.
    //
    // Здесь каждый уровень мертв, и это тот случай, который не должен превращаться в
    // блокировка на один час: если больше ничего не осталось, адрес проверяется повторно, поэтому
    // время восстановления, установленное мимолетным сбоем, все еще может быть очищено соединением
    // это работает.
    const DEAD_IP: &str = "149.154.175.101";
    let (proxy_addr, proxy_task) = stalling_http_proxy_requests(DEAD_IP).await;
    let make_config = || {
        proxy_config(
            &format!("http://{proxy_addr}"),
            &[
                "--cf-worker-domain",
                "worker-ipfail.example.dev",
                "--dc-ip",
                &format!("3:{DEAD_IP}"),
                "--ws-connect-timeout",
                "1",
                "--ws-fail-probe-timeout",
                "1",
                "--cf-fail-cooldown",
                "0",
            ],
        )
    };

    run_proxy_once_for_dc(make_config(), 3).await;
    run_proxy_once_for_dc(make_config(), 3).await;

    let requests = await_proxy_requests(proxy_task).await;
    assert_eq!(
        connect_targets(&requests),
        [
            // Первое соединение один раз проверяет IP-адрес DC — второе имя хоста.
            // разделяет адрес, поэтому его соединение будет зависать таким же образом...
            DEAD_IP,
            // ...затем возвращается к Worker и, наконец, к TCP.
            "worker-ipfail.example.dev:443",
            "149.154.175.100:443",
            // Второй идет первым к Рабочему, минуя адрес...
            "worker-ipfail.example.dev:443",
            // ...и исследует его повторно только потому, что больше ничего не осталось на
            // короткие часы восстановления, а не полный тайм-аут соединения.
            DEAD_IP,
            "149.154.175.100:443",
        ]
        .map(|target| if target == DEAD_IP {
            format!("{DEAD_IP}:443")
        } else {
            target.to_string()
        })
    );
}

#[tokio::test]
async fn a_client_with_the_wrong_secret_is_dropped_without_dialling_out() {
    let (proxy_addr, proxy_task) = rejecting_http_proxy().await;
    let config = proxy_config(&format!("http://{proxy_addr}"), &[]);

    let (mut client, handler) = start_proxy_connection(config).await;
    // Рукопожатие, созданное с другим секретом, не должно анализироваться.
    let wrong_secret = hex::decode("ffeeddccbbaa99887766554433221100").unwrap();
    let (handshake, _, _) =
        generate_client_handshake(&wrong_secret, 2, ProtoTag::PaddedIntermediate);
    client.write_all(&handshake).await.unwrap();
    drop(client);

    await_proxy_handler(handler).await;

    // Сканер сливается молча: на исходящие ничего не набиралось.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), proxy_task)
            .await
            .is_err(),
        "a bad handshake must not trigger an outbound connection"
    );
}

#[tokio::test]
async fn inbound_faketls_handshake_is_accepted_and_routed() {
    let domain = "example.com";
    let (proxy_addr, proxy_task) = rejecting_http_proxy().await;
    let config = proxy_config(
        &format!("http://{proxy_addr}"),
        &["--listen-faketls-domain", domain],
    );
    let secret = config.secret_bytes();

    let (client, handler) = start_proxy_connection(config).await;
    let (mut reader, mut writer) = tokio::io::split(client);

    // Озвучьте клиенту половину камуфляжа FakeTLS: подписанный ClientHello,
    // затем настоящая инициализация MTProto внутри записи данных приложения.
    let mut client_hello = build_faketls_client_hello(domain);
    sign_faketls_client_hello(&mut client_hello, &secret);
    writer.write_all(&client_hello).await.unwrap();

    assert!(
        drain_faketls_server_hello(&mut reader).await,
        "proxy did not answer with a valid FakeTLS ServerHello"
    );

    let (handshake, _, _) = generate_client_handshake(&secret, 2, ProtoTag::PaddedIntermediate);
    write_tls_appdata(&mut writer, &handshake).await.unwrap();

    await_proxy_handler(handler).await;

    // Замаскированное рукопожатие было развернуто и разложено, как и любое другое.
    let request = await_proxy_request(proxy_task).await;
    assert!(request.starts_with("CONNECT 149.154.167.51:443 HTTP/1.1"));
}

/// Проведите клиент FakeTLS через рукопожатие и верните две половинки,
/// готов к этапу данных.
async fn faketls_client_handshake(
    client: tokio::net::TcpStream,
    domain: &str,
    secret: &[u8],
) -> (
    tokio::io::ReadHalf<tokio::net::TcpStream>,
    tokio::io::WriteHalf<tokio::net::TcpStream>,
) {
    let (mut reader, mut writer) = tokio::io::split(client);

    let mut client_hello = build_faketls_client_hello(domain);
    sign_faketls_client_hello(&mut client_hello, secret);
    writer.write_all(&client_hello).await.unwrap();

    assert!(
        drain_faketls_server_hello(&mut reader).await,
        "proxy did not answer with a valid FakeTLS ServerHello"
    );

    let (handshake, _, _) = generate_client_handshake(secret, 2, ProtoTag::PaddedIntermediate);
    write_tls_appdata(&mut writer, &handshake).await.unwrap();

    (reader, writer)
}

#[tokio::test]
async fn inbound_faketls_relays_a_maximum_size_application_data_record() {
    // Чтение клиента представляет собой целую запись TLS, а `read_tls_appdata` сигнализирует о
    // запись, не помещающаяся в буфер, как `Ok(0)` — неотличима от
    // EOF на мостик. Полноразмерная запись (и одна, охватывающая две записи)
    // поэтому все равно необходимо ретранслировать, а не молча завершать сеанс.
    let domain = "example.com";
    let (upstream_addr, upstream_task) = common::counting_mtproto_acceptor().await;
    let (proxy_addr, proxy_task) = common::tunneling_http_proxy(upstream_addr).await;
    let config = proxy_config(
        &format!("http://{proxy_addr}"),
        &[
            "--listen-faketls-domain",
            domain,
            "--mtproto-proxy",
            &format!("{UPSTREAM_FULL_RECORD}:443:{SECRET}"),
        ],
    );
    let secret = config.secret_bytes();

    let (client, handler) = start_proxy_connection(config).await;
    let (reader, mut writer) = faketls_client_handshake(client, domain, &secret).await;

    // Одна запись максимального размера, а затем полезная нагрузка, охватывающая две записи.
    let full_record = vec![0xa5u8; TLS_MAX_RECORD_PAYLOAD];
    let spanning = vec![0x5au8; TLS_MAX_RECORD_PAYLOAD + 1024];
    write_tls_appdata(&mut writer, &full_record).await.unwrap();
    write_tls_appdata(&mut writer, &spanning).await.unwrap();
    drop(writer);
    drop(reader);

    await_proxy_handler(handler).await;

    let relayed = common::await_task(upstream_task).await;
    assert_eq!(
        relayed,
        full_record.len() + spanning.len(),
        "the proxy dropped part of the client's application data"
    );
    let request = await_proxy_request(proxy_task).await;
    assert!(request.starts_with(&format!("CONNECT {UPSTREAM_FULL_RECORD}:443 HTTP/1.1")));
}

#[tokio::test]
async fn inbound_faketls_tolerates_a_slightly_oversized_record() {
    // Защита регрессии: `read_tls_appdata` сообщает о любой записи, превышающей
    // буфер чтения как `Ok(0)`, поэтому клиент, который выдает запись выше RFC
    // максимум используется для завершения сеанса автоматически. Буфер чтения клиента
    // сохраняет тот же допуск, который уже принимает входящее рукопожатие.
    let domain = "example.com";
    let oversized_len = TLS_MAX_RECORD_PAYLOAD + 100;

    let (upstream_addr, upstream_task) = common::counting_mtproto_acceptor().await;
    let (proxy_addr, proxy_task) = common::tunneling_http_proxy(upstream_addr).await;
    let config = proxy_config(
        &format!("http://{proxy_addr}"),
        &[
            "--listen-faketls-domain",
            domain,
            "--mtproto-proxy",
            &format!("{UPSTREAM_OVERSIZED}:443:{SECRET}"),
        ],
    );
    let secret = config.secret_bytes();

    let (client, handler) = start_proxy_connection(config).await;
    let (reader, mut writer) = faketls_client_handshake(client, domain, &secret).await;

    // Свернуто вручную, потому что `write_tls_appdata` правильно разделяет RFC
    // максимум и никогда не будет создавать запись слишком большого размера.
    let mut record = vec![0x17, 0x03, 0x03];
    record.extend_from_slice(&(oversized_len as u16).to_be_bytes());
    record.extend(std::iter::repeat_n(0x33u8, oversized_len));
    writer.write_all(&record).await.unwrap();
    drop(writer);
    drop(reader);

    await_proxy_handler(handler).await;

    let relayed = common::await_task(upstream_task).await;
    assert_eq!(
        relayed, oversized_len,
        "an oversized record was treated as EOF instead of being relayed"
    );
    let request = await_proxy_request(proxy_task).await;
    assert!(request.starts_with(&format!("CONNECT {UPSTREAM_OVERSIZED}:443 HTTP/1.1")));
}

#[tokio::test]
async fn inbound_faketls_rejects_a_client_hello_for_another_hostname() {
    let (proxy_addr, proxy_task) = rejecting_http_proxy().await;
    let config = proxy_config(
        &format!("http://{proxy_addr}"),
        &["--listen-faketls-domain", "example.com"],
    );
    let secret = config.secret_bytes();

    let (mut client, handler) = start_proxy_connection(config).await;

    let mut client_hello = build_faketls_client_hello("not-the-configured.example");
    sign_faketls_client_hello(&mut client_hello, &secret);
    client.write_all(&client_hello).await.unwrap();
    drop(client);

    await_proxy_handler(handler).await;

    // По умолчанию маскирование отключено: исходящего соединения вообще нет.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), proxy_task)
            .await
            .is_err(),
        "an SNI mismatch must not trigger an outbound connection"
    );
}

#[tokio::test]
async fn inbound_faketls_masks_a_client_hello_for_another_hostname() {
    let (proxy_addr, proxy_task) = rejecting_http_proxy().await;
    let config = proxy_config(
        &format!("http://{proxy_addr}"),
        &["--listen-faketls-domain", "example.com", "--faketls-mask"],
    );
    let secret = config.secret_bytes();

    let (mut client, handler) = start_proxy_connection(config).await;

    let mut client_hello = build_faketls_client_hello("not-the-configured.example");
    sign_faketls_client_hello(&mut client_hello, &secret);
    client.write_all(&client_hello).await.unwrap();
    drop(client);

    await_proxy_handler(handler).await;

    // Единственное исходящее соединение — это настроенный сайт FakeTLS, поэтому
    // пробер видит этот сайт, а не прокси, и никогда не достигает Telegram.
    let request = tokio::time::timeout(Duration::from_secs(5), proxy_task)
        .await
        .expect("a mismatched hello is relayed to the FakeTLS site")
        .unwrap();
    assert!(
        request.starts_with("CONNECT example.com:443 "),
        "unexpected outbound request: {request}"
    );
}

#[tokio::test]
async fn media_h2_shares_tls_across_clients_and_preserves_cf_ip_host() {
    use cipher::StreamCipher;
    use std::sync::Arc;
    use tg_ws_proxy_rs::{pool::WsPool, runtime::Runtime};

    let (addr, mut events, origin) = common::h2_echo_proxy().await;
    let config = proxy_config(
        &format!("http://{addr}"),
        &[
            "--cf-domain",
            "h2.example",
            "--cf-ip",
            "192.0.2.170",
            "--pinned-media-upstream",
            "cfproxy",
            "--danger-accept-invalid-certs",
        ],
    );
    let runtime = Arc::new(
        Runtime::new(config.outbound_connector().unwrap()).with_cf_ips(config.cf_ips.clone()),
    );
    let pool = Arc::new(WsPool::with_runtime(
        0,
        Duration::from_secs(55),
        runtime.clone(),
    ));
    for byte in [7, 8] {
        let runtime = runtime.clone();
        let pool = pool.clone();
        let (mut client, handler) =
            common::proxy_connection(config.clone(), move |socket, peer, config, _, _| {
                tg_ws_proxy_rs::proxy::handle_client_with_runtime(
                    socket, peer, config, pool, runtime,
                )
            })
            .await;
        let handler = tokio::spawn(handler);
        let (handshake, mut enc, mut dec) =
            generate_client_handshake(&hex::decode(SECRET).unwrap(), -2, ProtoTag::Intermediate);
        client.write_all(&handshake).await.unwrap();
        let mut packet = vec![40, 0, 0, 0];
        packet.extend_from_slice(&[byte; 40]);
        enc.apply_keystream(&mut packet);
        client.write_all(&packet).await.unwrap();
        let mut reply = [0; 44];
        tokio::time::timeout(common::TASK_TIMEOUT, client.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        dec.apply_keystream(&mut reply);
        assert_eq!(&reply[..4], &[40, 0, 0, 0]);
        assert_eq!(&reply[4..], &[byte; 40]);
        drop(client);
        await_proxy_handler(handler).await;
    }
    let mut captured = Vec::new();
    while let Ok(event) = events.try_recv() {
        captured.push(event);
    }
    assert_eq!(
        captured.len(),
        5,
        "one CONNECT, one TLS handshake, one HEAD, two POSTs: {captured:?}"
    );
    assert!(captured[0].starts_with("CONNECT 192.0.2.170:443 "));
    assert_eq!(captured[1], "SNI kws2.h2.example");
    assert_eq!(
        &captured[2..],
        &[
            "HEAD https://kws2.h2.example/api",
            "POST https://kws2.h2.example/api",
            "POST https://kws2.h2.example/api",
        ]
    );
    drop(pool);
    drop(runtime);
    origin.abort();
}

#[tokio::test]
async fn h2_failure_falls_back_to_ws_and_opt_out_skips_h2() {
    for (dc, extra, expected, port) in [
        (-2, vec![], 3, 443),
        (-2, vec!["--no-h2"], 2, 443),
        (2, vec![], 2, 443),
        (-2, vec!["--cf-disable-tls"], 2, 80),
    ] {
        let (addr, task) = rejecting_http_proxy_requests().await;
        let mut args = vec![
            "--cf-domain",
            "h2-fallback.example",
            "--pinned-upstream",
            "cfproxy",
        ];
        args.extend(extra);
        let config = proxy_config(&format!("http://{addr}"), &args);
        run_proxy_once_for_dc(config, dc).await;
        let requests = await_proxy_requests(task).await;
        assert_eq!(
            connect_targets(&requests),
            vec![format!("kws2.h2-fallback.example:{port}"); expected]
        );
    }
}
