mod cf_h2;
pub mod check;
pub mod config;
pub mod crypto;
pub mod default_domains;
pub mod faketls;
pub mod inbound;
pub mod limits;
pub mod outbound;
pub mod pool;
pub mod proxy;
pub mod router;
pub mod runtime;
pub mod server;
pub mod splitter;
pub mod tls_split;
#[cfg(target_os = "linux")]
mod transparent;
pub mod ws_client;

/// Возвращает криптопровайдер ring для TLS-конфигураций R2O.
pub fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::provider()
}
