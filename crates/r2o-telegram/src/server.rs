#![allow(deprecated)]
// rustls 0.23.49: R2O сознательно использует ring без пост-квантовых алгоритмов
//! Публичная обёртка запуска Telegram-прокси R2O.
//!
//! Основной цикл приёма соединений и маршрутизация находятся во встроенном
//! движке `tg-ws-proxy-rs`; модуль сохраняет прежний API `run`/`run_with_listen`
//! и тип ошибки для CLI и интеграционных тестов.

use std::future::Future;
use std::net::SocketAddr;

#[derive(Debug)]
pub enum RunError {
    InvalidListenAddress(String),
    CaBundle(String),
    Upstream(String),
    ResourceLimits {
        fd_limit: usize,
        memory_budget_bytes: usize,
        configured_max: usize,
    },
    Bind {
        addr: SocketAddr,
        source: std::io::Error,
    },
    AcceptRecovery {
        addr: SocketAddr,
        source: std::io::Error,
    },
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidListenAddress(address) => {
                write!(f, "неверный адрес прослушивания: {address}")
            }
            Self::Upstream(error) => write!(f, "Telegram: {error}"),
            Self::CaBundle(error) => {
                write!(f, "не удалось загрузить доверенные сертификаты: {error}")
            }
            Self::ResourceLimits {
                fd_limit,
                memory_budget_bytes,
                configured_max,
            } => write!(
                f,
                "безопасный предел соединений равен нулю (fd={fd_limit}, память={memory_budget_bytes} байт, configured={configured_max})"
            ),
            Self::Bind { addr, source } => {
                write!(f, "не удалось начать прослушивание {addr}: {source}")
            }
            Self::AcceptRecovery { addr, source } => {
                write!(f, "не удалось восстановить accept() на {addr}: {source}")
            }
        }
    }
}

impl std::error::Error for RunError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Bind { source, .. } | Self::AcceptRecovery { source, .. } => Some(source),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ListenInfo {
    pub addr: SocketAddr,
}

pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

pub async fn run(
    config: crate::config::Config,
    shutdown: impl Future<Output = ()> + Send,
) -> Result<(), RunError> {
    crate::upstream::run(config, shutdown).await
}

pub async fn run_with_listen(
    config: crate::config::Config,
    shutdown: impl Future<Output = ()> + Send,
    on_listen: impl FnOnce(ListenInfo) + Send,
) -> Result<(), RunError> {
    crate::upstream::run_with_listen(config, shutdown, move |info| {
        on_listen(ListenInfo { addr: info.addr });
    })
    .await
}
