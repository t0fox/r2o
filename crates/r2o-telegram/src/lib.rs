pub mod bridge;
pub mod cf_domain_pool;
mod cf_h2;
pub mod cf_proxy_doh;
pub mod cli;
pub mod config;
pub mod crypto;
pub mod dc_discovery;
pub mod dc_map;
pub mod default_domains;
pub mod diagnostics;
pub mod doh_wire;
pub mod health;
pub mod identity;
pub mod limits;
pub mod list_update;
pub mod memory_budget;
pub mod meta_dns;
pub mod meta_edge;
mod meta_knowledge;
pub mod outbound;
pub(crate) mod response_observer;
pub mod routing;
pub mod runtime;
pub mod server;
pub mod splitter;
pub mod stats;
mod system_dns;
pub mod tls_split;
pub mod transparent;
pub mod transparent_proxy;
mod upstream;
pub mod ws_client;

/// Возвращает криптопровайдер ring для TLS-конфигураций R2O.
pub fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::provider()
}
