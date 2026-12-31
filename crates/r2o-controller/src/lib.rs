// Расширенный диагностический JSON в стиле R2O требует большего лимита макроса.
#![recursion_limit = "256"]

pub mod ask;
pub mod asn_db;
pub mod catalog;
pub mod classify;
pub mod classify_json;
mod classify_measured;
pub mod compose;
pub mod detect_cli;
pub mod diagnostics;
pub mod direct_protection;
pub mod discovery;
pub mod discovery_context;
pub mod dns_health;
pub mod domain;
pub mod early_catalog;
pub mod ech;
pub mod fetch;
pub mod geneva;
pub mod geneva_compile;
#[cfg(test)]
mod geneva_corpus;
#[cfg(test)]
mod geneva_library;
mod groups;
pub mod hello;
pub mod http_search;
pub mod https_probe;
pub mod live;
pub mod network_scope;
pub mod now_ms;
pub use r2o_core::plan_text;
pub mod portable_atomic;
pub mod quic_props;
pub mod quic_replay;
pub mod r2o_fallback;
pub mod r2o_late_rx;
pub mod r2o_quic_deny;
pub mod r2o_quic_http3;
pub mod r2o_resource;
pub mod r2o_resource_limit;
pub mod r2o_rx_volume;
pub mod r2o_tls;
pub mod r2o_volume;
#[cfg(target_os = "linux")]
mod raw_probe;
pub mod sched_log;

/// C не-Linux `r2o_raw_pending_count` (`detect/raw.c:1333`): очередь
/// отложенных снятий RST на этой платформе не ведётся.
#[cfg(not(target_os = "linux"))]
pub(crate) fn rst_pending_count() -> usize {
    0
}
pub mod recv_ttl;
pub mod response;
pub mod route_scope;
pub mod tcp_order;
pub mod tcp_profile;
pub mod tls12;
pub mod trigger;
pub mod verify;
pub mod voice_discovery;
pub mod voice_measure;
pub mod voice_targets;
pub mod volume_network;

pub mod raw_discovery;

/// Возвращает криптопровайдер ring для TLS-конфигураций R2O.
pub fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::provider()
}
