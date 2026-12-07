pub mod capture;
#[cfg(target_os = "linux")]
pub mod client_tls;
#[cfg(target_os = "linux")]
pub mod conntrack;
#[cfg(target_os = "linux")]
pub mod control;
pub mod early_tcp;
pub mod engine;
pub mod error_text;
pub mod flow_capacity;
pub mod flow_journal;
pub mod hold;
pub mod http_replace;
pub mod http_trace;
pub mod netlink;
#[cfg(target_os = "linux")]
pub mod nfqueue;
#[cfg(target_os = "linux")]
pub mod platform;
#[cfg(target_os = "linux")]
pub mod proc_nat;
#[cfg(target_os = "linux")]
pub mod r2o_conntrack_gate;
pub mod r2o_icmp_guard;
pub mod r2o_quic;
pub mod r2o_route;
pub mod r2o_udp_hold;
pub mod r2o_udp_sessions;
pub mod r2o_voice;
#[cfg(target_os = "linux")]
pub mod raw;
pub mod reason_stats;
pub mod scheduler;
pub mod session_stats;
mod tcp_state;
pub mod tls_record;
#[cfg(target_os = "linux")]
pub mod tls_record_runtime;

pub mod raw_discovery;

/// Нижняя оценка зарезервированной памяти под пары ключей и значений.
pub fn diagnostic_map_slot_bytes<K, V, S>(table: &std::collections::HashMap<K, V, S>) -> usize {
    table
        .capacity()
        .saturating_mul(std::mem::size_of::<(K, V)>())
}
