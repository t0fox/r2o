#![allow(deprecated)]
// rustls 0.23.49: R2O сознательно использует ring без пост-квантовых алгоритмов
//! tg-ws-proxy-rs — прокси-мост Telegram MTProto через WebSocket
//!
//! Прослушивает соединения Telegram Desktop MTProto и перенаправляет их через туннели WebSocket на
//! серверы DC Telegram, минуя сети, которые блокируют прямой трафик Telegram TCP.
//!
//! # Архитектура
//!
//! ```
//! Telegram Desktop → MTProto (TCP 1443) → tg-ws-proxy-rs → WS (TLS 443) → DC Telegram
//! ```
//!
//! См. [`tg_ws_proxy_rs::proxy`] для получения информации о логике обработки соединений и
//! [`tg_ws_proxy_rs::crypto`] для получения подробной информации об обфускации MTProto.

use std::io::IsTerminal as _;

use tg_ws_proxy_rs::config::Config;
use tg_ws_proxy_rs::server::{self, RunError};

#[tokio::main]
async fn main() {
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("failed to install rustls ring CryptoProvider");

    let config = Config::from_args();
    if config.print_links {
        match server::connection_links(&config) {
            Ok(links) => links.iter().for_each(|link| println!("{link}")),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        return;
    }
    init_logging(&config);

    #[cfg(target_os = "linux")]
    let result = if config.interception_port().is_some() && !config.check {
        use tokio::signal::unix::{SignalKind, signal};
        let (Ok(mut interrupt), Ok(mut terminate)) = (
            signal(SignalKind::interrupt()),
            signal(SignalKind::terminate()),
        ) else {
            eprintln!("cannot register transparent proxy shutdown signals");
            std::process::exit(1);
        };
        server::run(config, async move {
            tokio::select! {
                _ = interrupt.recv() => {}
                _ = terminate.recv() => {}
            }
        })
        .await
    } else {
        server::run(config, std::future::pending()).await
    };
    #[cfg(not(target_os = "linux"))]
    let result = server::run(config, std::future::pending()).await;
    match result {
        Ok(()) => {}
        Err(RunError::CheckFailed) => std::process::exit(1),
        Err(RunError::InvalidOutbound(e)) => {
            eprintln!("invalid outbound proxy config: {e}");
            std::process::exit(2);
        }
        // Bind и InvalidListenAddress являются обычными ошибками пользователя: сообщение «порт уже
        // используется» не должно доходить до пользователя в виде паники с прикрепленным
        // предложением RUST_BACKTRACE.
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}

fn init_logging(config: &Config) {
    let log_level = if config.quiet {
        "off"
    } else if config.verbose {
        "debug"
    } else {
        "info"
    };

    let env_filter =
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| log_level.into());

    if let Some(ref path) = config.log_file {
        // Вывод файла: всегда отключайте цветовые коды ANSI в файлах журналов.
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap_or_else(|e| panic!("cannot open log file '{}': {}", path, e));
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_ansi(false)
            .with_writer(file)
            .init();
    } else {
        // Вывод консоли: цветовые коды ANSI не   отображаются правильно на консолях Windows, в
        // которых отсутствует поддержка обработки виртуального терминала, поэтому отключите их там.
        // Также отключите, когда stderr не является терминалом (например, вывод передается по
        // конвейеру или перенаправляется).
        let use_ansi = std::io::stderr().is_terminal() && !cfg!(windows);
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_ansi(use_ansi)
            .init();
    }
}
