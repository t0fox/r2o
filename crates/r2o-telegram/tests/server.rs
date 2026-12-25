use std::time::Duration;

use r2o_telegram::config::Config;
use r2o_telegram::server;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test]
async fn writes_health_file_before_listener_is_ready() {
    let temp = std::env::temp_dir().join(format!(
        "r2o-tg-health-server-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&temp).unwrap();
    let health_path = temp.join("r2o-telegram.health");
    let stats_path = temp.join("stats.sock");
    let port = free_port();
    let config = Config::try_from_cli_line(&format!(
        "--host 127.0.0.1 --port {port} --quiet --health-file {} --stats-socket-path {}",
        health_path.display(),
        stats_path.display()
    ))
    .unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let (listen_tx, listen_rx) = tokio::sync::oneshot::channel();

    let task = tokio::spawn(async move {
        server::run_with_listen(
            config,
            async move {
                let _ = shutdown_rx.await;
            },
            move |info| {
                let _ = listen_tx.send(info.addr);
            },
        )
        .await
    });

    let address = tokio::time::timeout(Duration::from_secs(5), listen_rx)
        .await
        .expect("listener не начал принимать подключения")
        .expect("callback прослушивания завершился без адреса");
    assert_eq!(address.port(), port);

    // Файл обязан существовать уже к моменту готовности listener: иначе
    // watchdog с коротким интервалом успеет перезапустить живой процесс.
    let line = std::fs::read_to_string(&health_path).expect("heartbeat-файл не создан");
    let fields: Vec<&str> = line.trim_end().split(' ').collect();
    assert_eq!(fields.len(), 11, "{line:?}");
    assert_eq!(fields[0], "R2OH1");
    assert_eq!(fields[1], std::process::id().to_string());
    assert!(fields[2].parse::<u64>().unwrap() > 0);
    assert!(fields[3].parse::<u64>().unwrap() > 0);
    assert!(!fields[4].is_empty());
    assert_eq!(fields[7], "-");
    assert_eq!(fields[9], "1", "ready должен быть 1");
    assert_eq!(fields[10], "0", "external у local-режима всегда 0");

    shutdown_tx.send(()).unwrap();
    task.await
        .expect("задача сервера завершилась аварийно")
        .expect("сервер вернул ошибку при остановке");
    std::fs::remove_dir_all(&temp).unwrap();
}

#[tokio::test]
async fn connection_limit_and_buffer_stats_match_contract() {
    let temp = std::env::temp_dir().join(format!(
        "r2o-tg-limits-server-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&temp).unwrap();
    let stats_path = temp.join("stats.sock");
    let port = free_port();
    let config = Config::try_from_cli_line(&format!(
        "--host 127.0.0.1 --port {port} --quiet --stats-socket-path {}",
        stats_path.display()
    ))
    .unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let (listen_tx, listen_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        server::run_with_listen(
            config,
            async move {
                let _ = shutdown_rx.await;
            },
            move |info| {
                let _ = listen_tx.send(info.addr);
            },
        )
        .await
    });
    let _address = tokio::time::timeout(Duration::from_secs(5), listen_rx)
        .await
        .expect("listener не начал принимать подключения")
        .expect("callback прослушивания завершился без адреса");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let snapshot = loop {
        match r2o_telegram::stats::read_socket(&stats_path).await {
            Ok(snapshot) => break snapshot,
            Err(_) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(error) => panic!("stats-сокет не ответил: {error}"),
        }
    };
    let snapshot: serde_json::Value = serde_json::from_slice(&snapshot).unwrap();
    assert_eq!(
        snapshot["max_connections"],
        r2o_telegram::limits::R2O_CONFIGURED_MAX_CONNECTIONS
    );
    assert!(snapshot["buffer_bytes_current"].is_u64());
    assert!(snapshot["buffer_bytes_peak"].is_u64());
    assert!(
        snapshot["buffer_bytes_peak"].as_u64().unwrap()
            >= snapshot["buffer_bytes_current"].as_u64().unwrap()
    );
    assert!(snapshot["buffer_bytes_limit"].as_u64().unwrap() > 0);
    assert_eq!(snapshot["route_cooldown_ms"], 30_000);
    assert_eq!(
        snapshot["max_wss_connections"],
        r2o_telegram::limits::R2O_CONFIGURED_MAX_CONNECTIONS
    );
    assert!(snapshot["active_wss_connections"].is_u64());
    assert!(snapshot["connections_started"].is_u64());
    assert!(snapshot["wss_attempts"].is_u64());
    assert!(snapshot["wss_failures"].is_u64());
    assert!(snapshot["wss_responses"].is_u64());
    assert!(snapshot["cf_wss_responses"].is_u64());
    assert!(snapshot["client_response_latency_total"].is_u64());
    assert!(snapshot["client_response_latency_samples"].is_u64());
    assert!(snapshot["client_response_latency_last_us"].is_u64());
    assert!(snapshot["client_response_latency_p50_us"].is_u64());
    assert!(snapshot["client_response_latency_p95_us"].is_u64());
    assert!(snapshot["last_success_dc"].is_u64());
    assert!(snapshot["last_failure_dc"].is_u64());

    shutdown_tx.send(()).unwrap();
    task.await
        .expect("задача сервера завершилась аварийно")
        .expect("сервер вернул ошибку при остановке");
    std::fs::remove_dir_all(&temp).unwrap();
}

#[tokio::test]
async fn implicit_transparent_listener_binds_then_stops_cleanly() {
    let port = free_port();
    let config =
        Config::try_from_cli_line(&format!("--host 127.0.0.1 --port {port} --quiet")).unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let (listen_tx, listen_rx) = tokio::sync::oneshot::channel();

    let task = tokio::spawn(async move {
        server::run_with_listen(
            config,
            async move {
                let _ = shutdown_rx.await;
            },
            move |info| {
                let _ = listen_tx.send(info.addr);
            },
        )
        .await
    });

    let address = tokio::time::timeout(Duration::from_secs(5), listen_rx)
        .await
        .expect("listener не начал принимать подключения")
        .expect("callback прослушивания завершился без адреса");
    assert_eq!(address.port(), port);
    tokio::net::TcpStream::connect(address)
        .await
        .expect("listener должен принимать TCP подключения");

    shutdown_tx.send(()).unwrap();
    task.await
        .expect("задача сервера завершилась аварийно")
        .expect("сервер вернул ошибку при остановке");

    tokio::net::TcpListener::bind(address)
        .await
        .expect("порт должен освободиться после остановки");
}
