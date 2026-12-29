//! Сетевая память и ранний выбор плана для небольших объёмных обрывов.
//!
//! Каталог R2O хранит планы и границу обрыва для уже измеренных целей. Если
//! новая цель ещё не имеет своей привязки, но её адрес относится к той же
//! сети (`/24` для IPv4, `/48` для IPv6) или к той же автономной системе из
//! необязательного локального индекса `ip2asn.bin`, ранняя подготовка TCP
//! может предложить знакомый план на этом SYN до ClientHello. Каждый новый
//! адрес подтверждается собственной HTTPS-пробой; подтверждённые записи
//! хранятся в ограниченной истории и периодически перепроверяются фоном.

pub use crate::asn_db::r2o_volume_network_asn_refresh;
use crate::asn_db::{R2oAsnDatabase, asn_database_snapshot};
use crate::catalog::{
    Binding, BoxRecord, Catalog, GroupKey, Plan, Signal, cluster_id_for_endpoint,
    legacy_cluster_id_for_endpoint,
};
use crate::network_scope::{
    R2O_NETWORK_ID_UNKNOWN, r2o_client_profile, r2o_network_id_for_endpoint, r2o_network_id_for_ip,
};
use r2o_core::control;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

pub const R2O_VOLUME_NETWORK_MAX_KB: i32 = 64;
pub const R2O_VOLUME_NETWORK_TARGET_KB: i32 = 16;
pub const R2O_VOLUME_NETWORK_TTL_SECS: i64 = 6 * 3600;
pub const R2O_VOLUME_NETWORK_HISTORY_CAP: usize = 64;
/// Ограниченная очередь наблюдений, ожидающих определения сети после
/// холодного старта network_scope.
pub const R2O_VOLUME_NETWORK_PENDING_NETWORK_CAP: usize = 64;
pub const R2O_VOLUME_NETWORK_OBSERVATION_CAP: usize = 64;
pub const R2O_VOLUME_NETWORK_CATALOG_INDEX_CAP: usize = 256;
pub const R2O_VOLUME_NETWORK_RETRY_BASE_SECS: i64 = 10 * 60;
pub const R2O_VOLUME_NETWORK_OBSERVATION_RETRY_SECS: i64 = 30;
pub const R2O_VOLUME_NETWORK_OBSERVATION_MAX_FAILURES: u8 = 5;
const R2O_VOLUME_NETWORK_OBSERVATION_TOMBSTONE_SECS: i64 = 3600;

const VOLUME_SIGNAL_KINDS: [&str; 3] = ["volume", "rx-volume", "rx-volume-wire"];
fn is_zero_u8(value: &u8) -> bool {
    *value == 0
}
fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}
fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}
pub const R2O_VOLUME_DOMAIN_UNKNOWN: u8 = 0;
pub const R2O_VOLUME_DOMAIN_HTTP_BODY: u8 = 1;
pub const R2O_VOLUME_DOMAIN_TLS_WIRE: u8 = 2;

pub fn r2o_volume_domain_code(domain: Option<crate::r2o_volume::R2oVolumeRxDomain>) -> u8 {
    match domain {
        Some(crate::r2o_volume::R2oVolumeRxDomain::HttpBody) => R2O_VOLUME_DOMAIN_HTTP_BODY,
        Some(crate::r2o_volume::R2oVolumeRxDomain::TlsWire) => R2O_VOLUME_DOMAIN_TLS_WIRE,
        None => R2O_VOLUME_DOMAIN_UNKNOWN,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oVolumeNetworkPlan {
    pub plan_id: String,
    pub plan_text: String,
    pub shape: u8,
    pub tcp_profile: u8,
    pub volume_kb: i32,
    /// 0 — неизвестно, 1 — HTTP Body, 2 — TLS Wire.
    pub volume_domain: u8,
    /// Фактическая подтверждённая граница обрыва в байтах (0 — оценка по `volume_kb`).
    pub cut_bytes: u64,
    pub range_bytes: Option<u64>,
    pub probe_path: String,
    pub matched_asn: bool,
    /// План уже проверен HTTPS-пробой на исходном адресе.
    pub verified: bool,
    /// План подтверждён именно для запрошенных имени, адреса и формы.
    /// Для нового адреса всегда false: он требует собственной проверки.
    pub same_target: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default)]
pub struct R2oVolumeNetworkRecord {
    pub host: String,
    pub endpoint: String,
    pub family: u8,
    pub shape: u8,
    pub tcp_profile: u8,
    pub probe_path: String,
    pub plan_id: String,
    pub plan_text: String,
    pub volume_kb: i32,
    /// 0 — неизвестно, 1 — HTTP Body, 2 — TLS Wire.
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub volume_domain: u8,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub cut_bytes: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub range_bytes: u32,
    /// Сеть, в которой подтверждён план; 0 — wildcard для старых состояний.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub network_id: u64,
    pub confirmed: i64,
    pub checked: i64,
    pub failures: u8,
    pub successes: u32,
    pub last_success: i64,
    /// 1 — TCP stall, 2 — RST после приложения, 3 — RX-доказательство, 4 — каталог.
    pub kind: u8,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default)]
pub struct R2oVolumeNetworkObservation {
    pub host: String,
    pub endpoint: String,
    pub family: u8,
    pub shape: u8,
    pub tcp_profile: u8,
    pub probe_path: String,
    pub volume_kb: i32,
    /// 0 — неизвестно, 1 — HTTP Body, 2 — TLS Wire.
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub volume_domain: u8,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub cut_bytes: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub range_bytes: u32,
    /// Сеть, в которой наблюдался обрыв; 0 — wildcard для старых состояний.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub network_id: u64,
    pub seen: i64,
    /// Время подтверждения обрыва объёмным измерением; 0 — только оценка события.
    pub evidence: i64,
    pub checked: i64,
    pub failures: u8,
    pub searches: u8,
    pub cursor: u16,
    /// Длина списка генератора и маска уже проверенных в текущем цикле
    /// исходных индексов (не более 64 вариантов; генератор даёт до 10).
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub generated_len: u8,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub generated_probed: u64,
    pub kind: u8,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default)]
pub struct R2oVolumeNetworkHistory {
    pub records: Vec<R2oVolumeNetworkRecord>,
    pub observations: Vec<R2oVolumeNetworkObservation>,
    /// Наблюдения, полученные до определения текущей сети. Хранятся только в
    /// памяти и переносятся в observations после прогрева network_scope, если
    /// поколение WAN не изменилось.
    #[serde(skip)]
    pending_network: VecDeque<PendingNetworkObservation>,
}

impl Default for R2oVolumeNetworkHistory {
    fn default() -> Self {
        Self {
            records: Vec::new(),
            observations: Vec::new(),
            pending_network: VecDeque::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PendingNetworkObservation {
    host: String,
    endpoint: SocketAddr,
    shape: u8,
    tcp_profile: u8,
    probe_path: String,
    volume_kb: i32,
    volume_domain: u8,
    cut_bytes: u32,
    range_bytes: u32,
    now_secs: i64,
    proven: bool,
    kind: u8,
    generation: u64,
}

#[derive(Clone, Debug)]
struct R2oVolumeNetworkCatalogSource {
    host: Arc<str>,
    endpoint: SocketAddr,
    volume_kb: i32,
    volume_domain: u8,
    confirmed: i64,
    successes: u32,
    plan_id: Arc<str>,
    plan_text: Arc<str>,
    probe_path: Arc<str>,
    key: GroupKey,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct R2oVolumeNetworkExactName {
    name: Arc<str>,
    family: u8,
    port: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct R2oVolumeNetworkExactAddr {
    address: IpAddr,
    family: u8,
    port: u16,
}

#[derive(Clone, Debug, Default)]
pub struct R2oVolumeNetworkCatalogIndex {
    sources: Vec<R2oVolumeNetworkCatalogSource>,
    /// Точные именные и адресные привязки: их ранний preflight не трогает.
    exact_names: Vec<R2oVolumeNetworkExactName>,
    exact_addrs: Vec<R2oVolumeNetworkExactAddr>,
    early: crate::early_catalog::R2oEarlyTcpCatalogIndex,
}

impl R2oVolumeNetworkCatalogIndex {
    /// Индекс строится только при изменении каталога. Строки планов и имена
    /// разделяются через `Arc`, поэтому поиск не копирует их на каждый SYN.
    pub fn from_catalog(catalog: &Catalog) -> Self {
        let mut sources = Vec::new();
        let mut exact_names = Vec::new();
        let mut exact_addrs = Vec::new();
        for record in &catalog.boxes {
            let volume = volume_cut_info(&record.fingerprint.signals);
            for binding in &record.bindings {
                if binding.enabled
                    && binding.level >= 3
                    && !binding.plan_id.is_empty()
                    && binding_transport(binding) == 6
                {
                    let family = binding_family(binding);
                    if binding.kind == "name" {
                        exact_names.push(R2oVolumeNetworkExactName {
                            name: Arc::from(binding.target.to_ascii_lowercase()),
                            family,
                            port: binding.port,
                        });
                    } else if binding.kind == "addr" {
                        if let Ok(address) = binding.target.parse::<IpAddr>() {
                            exact_addrs.push(R2oVolumeNetworkExactAddr {
                                address,
                                family,
                                port: binding.port,
                            });
                        }
                    }
                }
                let Some((volume_kb, volume_domain)) = volume else {
                    continue;
                };
                if !binding.enabled
                    || binding.level < 3
                    || binding_transport(binding) != 6
                    || binding.port > 0 && binding.port != 443
                    || binding.confirmed <= 0
                {
                    continue;
                }
                let Some(endpoint) = binding_endpoint(binding) else {
                    continue;
                };
                let Some(shape) = tcp_shape(binding.shape) else {
                    continue;
                };
                let Some(plan) = matching_plan(record, binding) else {
                    continue;
                };
                let host: Arc<str> = if binding.kind == "name" {
                    Arc::from(binding.target.as_str())
                } else {
                    Arc::from("")
                };
                let endpoint_text = endpoint.to_string();
                let key = volume_scope_key(
                    &endpoint_text,
                    shape,
                    binding.tcp_profile,
                    binding_family(binding),
                );
                sources.push(R2oVolumeNetworkCatalogSource {
                    host,
                    endpoint,
                    volume_kb,
                    volume_domain,
                    confirmed: binding.confirmed,
                    successes: binding.successes.max(0) as u32,
                    plan_id: Arc::from(plan.id.as_str()),
                    plan_text: Arc::from(plan.text.as_str()),
                    probe_path: Arc::from(binding.probe_path.as_str()),
                    key,
                });
            }
        }
        exact_names.sort_unstable_by(|left, right| {
            (left.name.as_ref(), left.family, left.port).cmp(&(
                right.name.as_ref(),
                right.family,
                right.port,
            ))
        });
        exact_names.dedup();
        exact_addrs.sort_unstable_by_key(|entry| (entry.family, entry.address, entry.port));
        exact_addrs.dedup();
        if sources.len() > R2O_VOLUME_NETWORK_CATALOG_INDEX_CAP {
            sources.sort_unstable_by_key(|source| std::cmp::Reverse(source.confirmed));
            sources.truncate(R2O_VOLUME_NETWORK_CATALOG_INDEX_CAP);
        }
        Self {
            sources,
            exact_names,
            exact_addrs,
            early: crate::early_catalog::R2oEarlyTcpCatalogIndex::from_catalog(catalog),
        }
    }

    pub fn early_catalog(&self) -> &crate::early_catalog::R2oEarlyTcpCatalogIndex {
        &self.early
    }

    /// Индекс содержит источник, для которого сеть ещё не определена.
    /// Такой индекс нельзя фиксировать как текущий: после прогрева кеша
    /// маршрутов его нужно перестроить, чтобы не закрепить неизвестную сеть.
    pub fn has_unknown_network_ids(&self) -> bool {
        self.sources
            .iter()
            .any(|source| source.key.network_id == R2O_NETWORK_ID_UNKNOWN)
    }

    pub fn has_exact_binding(&self, host: &str, endpoint: SocketAddr) -> bool {
        let family = if endpoint.is_ipv4() { 4 } else { 6 };
        if !self.exact_names.is_empty() && !host.is_empty() {
            let host = host.to_ascii_lowercase();
            let start = self
                .exact_names
                .partition_point(|entry| entry.name.as_ref() < host.as_str());
            if self.exact_names[start..]
                .iter()
                .take_while(|entry| entry.name.as_ref() == host.as_str())
                .any(|entry| {
                    entry.family == family && (entry.port == 0 || entry.port == endpoint.port())
                })
            {
                return true;
            }
        }
        self.exact_addrs.iter().any(|entry| {
            entry.family == family
                && entry.address == endpoint.ip()
                && (entry.port == 0 || entry.port == endpoint.port())
        })
    }

    pub fn len(&self) -> usize {
        self.sources.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }

    pub fn memory_bytes(&self) -> usize {
        self.sources.capacity() * std::mem::size_of::<R2oVolumeNetworkCatalogSource>()
            + self
                .sources
                .iter()
                .map(|source| {
                    source.host.len()
                        + source.plan_id.len()
                        + source.plan_text.len()
                        + source.probe_path.len()
                })
                .sum::<usize>()
            + self.exact_names.capacity() * std::mem::size_of::<R2oVolumeNetworkExactName>()
            + self
                .exact_names
                .iter()
                .map(|entry| entry.name.len())
                .sum::<usize>()
            + self.exact_addrs.capacity() * std::mem::size_of::<R2oVolumeNetworkExactAddr>()
            + self.early.memory_bytes()
    }
}

/// Запись/наблюдение, относящееся к другой известной сети, не переносит
/// доверие на текущий WAN; нулевой network_id — совместимость старых state,
/// а неизвестная текущая сеть не совпадает с известными записями.
fn volume_network_scope_fits(saved: u64, current: u64) -> bool {
    saved == 0 || (saved != R2O_NETWORK_ID_UNKNOWN && current != 0 && saved == current)
}

fn volume_scope_key(endpoint_text: &str, shape: u8, tcp_profile: u8, family: u8) -> GroupKey {
    GroupKey {
        transport: 6,
        family,
        shape,
        network_id: r2o_network_id_for_endpoint(endpoint_text),
        client_profile: r2o_client_profile(tcp_profile),
        cluster_id: cluster_id_for_endpoint(endpoint_text, "tls", shape, tcp_profile),
        cluster_id_legacy: legacy_cluster_id_for_endpoint(endpoint_text, "tls", shape, tcp_profile),
        ..GroupKey::default()
    }
}

fn asn_number(database: Option<&R2oAsnDatabase>, address: IpAddr) -> Option<u32> {
    database?.lookup(address).filter(|asn| *asn != 0)
}

fn same_neighbourhood(first: IpAddr, second: IpAddr) -> bool {
    match (first, second) {
        (IpAddr::V4(first), IpAddr::V4(second)) => first.octets()[..3] == second.octets()[..3],
        (IpAddr::V6(first), IpAddr::V6(second)) => first.octets()[..6] == second.octets()[..6],
        _ => false,
    }
}

fn volume_cut_info(signals: &[Signal]) -> Option<(i32, u8)> {
    signals
        .iter()
        .filter(|signal| {
            VOLUME_SIGNAL_KINDS.contains(&signal.kind.as_str())
                && signal.volume > 0
                && signal.volume <= R2O_VOLUME_NETWORK_MAX_KB
        })
        .min_by_key(|signal| signal.volume.abs_diff(R2O_VOLUME_NETWORK_TARGET_KB))
        .map(|signal| {
            let domain = match signal.kind.as_str() {
                "rx-volume" => R2O_VOLUME_DOMAIN_HTTP_BODY,
                "rx-volume-wire" => R2O_VOLUME_DOMAIN_TLS_WIRE,
                _ => R2O_VOLUME_DOMAIN_UNKNOWN,
            };
            (signal.volume, domain)
        })
}

fn binding_transport(binding: &Binding) -> u8 {
    if binding.transport == 0 {
        6
    } else {
        binding.transport
    }
}

fn binding_family(binding: &Binding) -> u8 {
    if binding.family == 0 {
        4
    } else {
        binding.family
    }
}

fn tcp_shape(shape: u8) -> Option<u8> {
    if shape == 0 {
        return Some(control::SHAPE_MODERN);
    }
    let base = control::r2o_link_shape_tcp_base(shape);
    if !matches!(
        base,
        control::SHAPE_MODERN | control::SHAPE_LEGACY | control::SHAPE_ECH_TCP
    ) {
        return None;
    }
    Some(shape)
}

fn binding_endpoint(binding: &Binding) -> Option<SocketAddr> {
    if binding.kind == "addr" {
        let address = binding.target.parse::<IpAddr>().ok()?;
        return Some(SocketAddr::new(
            address,
            if binding.port == 0 { 443 } else { binding.port },
        ));
    }
    binding.endpoint.parse::<SocketAddr>().ok()
}

fn matching_plan<'a>(record: &'a BoxRecord, binding: &Binding) -> Option<&'a Plan> {
    record
        .plans
        .iter()
        .find(|plan| plan.id == binding.plan_id && plan.enabled && plan.proto == "tls")
}

struct VolumeDestination<'a> {
    host: &'a str,
    endpoint: SocketAddr,
    endpoint_text: String,
    family: u8,
    target_shape: Option<u8>,
    target_profile: Option<u8>,
    network_id: u64,
    asn: Option<u32>,
}

struct VolumeCandidateView<'a> {
    host: &'a str,
    endpoint: SocketAddr,
    family: u8,
    shape: u8,
    tcp_profile: u8,
    plan_id: &'a str,
    plan_text: &'a str,
    asn: Option<u32>,
    volume_kb: i32,
    volume_domain: u8,
    cut_bytes: u32,
    range_bytes: u32,
    probe_path: &'a str,
    confirmed: i64,
    failures: u8,
    successes: u32,
    last_success: i64,
    verified: bool,
    kind: u8,
    key: GroupKey,
}

type VolumeScore = (u8, u8, u8, u8, u8, u8, i64, i32, i32);

#[allow(clippy::too_many_arguments)]
fn consider_volume_candidate(
    destination: &VolumeDestination<'_>,
    candidate: VolumeCandidateView<'_>,
    best: &mut Option<(VolumeScore, R2oVolumeNetworkPlan)>,
) {
    if candidate.family != destination.family
        || candidate.endpoint.port() != destination.endpoint.port()
        || candidate.confirmed <= 0
        || candidate.plan_id.is_empty()
        || candidate.plan_text.is_empty()
    {
        return;
    }
    let destination_shape = destination.target_shape.unwrap_or(candidate.shape);
    let destination_profile = destination
        .target_profile
        .map(r2o_client_profile)
        .unwrap_or(0);
    let destination_key = GroupKey {
        transport: 6,
        family: destination.family,
        shape: destination_shape,
        network_id: destination.network_id,
        client_profile: destination_profile,
        ..GroupKey::default()
    };
    if !candidate.key.base_scope_fits(&destination_key) {
        return;
    }
    let prefix = same_neighbourhood(destination.endpoint.ip(), candidate.endpoint.ip());
    let cluster_match = candidate.key.cluster_id != 0
        && candidate.key.cluster_id
            == cluster_id_for_endpoint(
                &destination.endpoint_text,
                "tls",
                candidate.shape,
                candidate.tcp_profile,
            );
    let matched_asn = matches!(
        (destination.asn, candidate.asn),
        (Some(left), Some(right)) if left == right
    );
    if !prefix && !matched_asn {
        return;
    }
    let exact_target = !candidate.host.is_empty()
        && candidate.host.eq_ignore_ascii_case(destination.host)
        && candidate.endpoint == destination.endpoint
        && candidate.shape == destination_shape
        && (destination.target_profile.is_none_or(|profile| {
            profile == 0 || candidate.tcp_profile == 0 || candidate.tcp_profile == profile
        }));
    let domain_score =
        if !candidate.host.is_empty() && candidate.host.eq_ignore_ascii_case(destination.host) {
            2
        } else if !candidate.host.is_empty()
            && crate::discovery::cdn_node_cluster(&candidate.host)
                == crate::discovery::cdn_node_cluster(destination.host)
            && crate::discovery::cdn_node_cluster(destination.host).is_some()
        {
            1
        } else {
            0
        };
    let locality = if candidate.endpoint == destination.endpoint {
        4
    } else if prefix || cluster_match {
        3
    } else {
        2
    };
    let kind_rank = match candidate.kind {
        3 | 4 => 2,
        2 => 1,
        _ => 0,
    };
    let activity = candidate.last_success.max(candidate.confirmed);
    let score: VolumeScore = (
        u8::from(exact_target),
        domain_score,
        locality,
        u8::from(candidate.verified),
        kind_rank,
        candidate.successes.min(4) as u8,
        activity,
        -(candidate.volume_kb.abs_diff(R2O_VOLUME_NETWORK_TARGET_KB) as i32),
        -i32::from(candidate.failures),
    );
    if best
        .as_ref()
        .is_some_and(|(best_score, _)| *best_score >= score)
    {
        return;
    }
    *best = Some((
        score,
        R2oVolumeNetworkPlan {
            plan_id: candidate.plan_id.to_owned(),
            plan_text: candidate.plan_text.to_owned(),
            shape: candidate.shape,
            tcp_profile: candidate.tcp_profile,
            volume_kb: candidate.volume_kb,
            volume_domain: candidate.volume_domain,
            cut_bytes: if candidate.cut_bytes > 0 {
                u64::from(candidate.cut_bytes)
            } else {
                u64::from(candidate.volume_kb.max(1) as u32).saturating_mul(1024)
            },
            range_bytes: (candidate.range_bytes > 0).then_some(u64::from(candidate.range_bytes)),
            probe_path: candidate.probe_path.to_owned(),
            matched_asn,
            verified: candidate.verified,
            same_target: exact_target,
        },
    ));
}

fn select_plan_indexed(
    index: &R2oVolumeNetworkCatalogIndex,
    history: Option<&R2oVolumeNetworkHistory>,
    host: &str,
    endpoint: SocketAddr,
    target_shape: Option<u8>,
    target_profile: Option<u8>,
    now_secs: i64,
    exact_binding: bool,
    asn_database: Option<&R2oAsnDatabase>,
) -> Option<R2oVolumeNetworkPlan> {
    let family = if endpoint.is_ipv4() { 4 } else { 6 };
    if exact_binding || now_secs <= 0 {
        return None;
    }
    let destination = VolumeDestination {
        host,
        endpoint,
        endpoint_text: endpoint.to_string(),
        family,
        target_shape,
        target_profile,
        network_id: r2o_network_id_for_ip(endpoint.ip()),
        asn: asn_number(asn_database, endpoint.ip()),
    };
    let has_tombstones = history.is_some_and(|history| {
        history.records.iter().any(|record| {
            record.failures >= 3
                && volume_network_scope_fits(record.network_id, destination.network_id)
        })
    });
    let mut best: Option<(VolumeScore, R2oVolumeNetworkPlan)> = None;
    if let Some(history) = history {
        for record in &history.records {
            if record.failures >= 3
                || record.confirmed <= 0
                || now_secs.saturating_sub(record.confirmed) > R2O_VOLUME_NETWORK_TTL_SECS
                || !volume_network_scope_fits(record.network_id, destination.network_id)
            {
                continue;
            }
            let Ok(endpoint) = record.endpoint.parse::<SocketAddr>() else {
                continue;
            };
            let Some(shape) = tcp_shape(record.shape) else {
                continue;
            };
            let record_family = if record.family == 0 {
                if endpoint.is_ipv4() { 4 } else { 6 }
            } else {
                record.family
            };
            if record_family != family {
                continue;
            }
            let mut key =
                volume_scope_key(&record.endpoint, shape, record.tcp_profile, record_family);
            key.network_id = record.network_id;
            consider_volume_candidate(
                &destination,
                VolumeCandidateView {
                    host: &record.host,
                    endpoint,
                    family: record_family,
                    shape,
                    tcp_profile: record.tcp_profile,
                    plan_id: &record.plan_id,
                    plan_text: &record.plan_text,
                    asn: asn_number(asn_database, endpoint.ip()),
                    volume_kb: record.volume_kb,
                    volume_domain: record.volume_domain,
                    cut_bytes: record.cut_bytes,
                    range_bytes: record.range_bytes,
                    probe_path: &record.probe_path,
                    confirmed: record.confirmed,
                    failures: record.failures,
                    successes: record.successes,
                    last_success: record.last_success,
                    verified: true,
                    kind: record.kind,
                    key,
                },
                &mut best,
            );
        }
    }
    for source in &index.sources {
        if now_secs.saturating_sub(source.confirmed) > R2O_VOLUME_NETWORK_TTL_SECS {
            continue;
        }
        if has_tombstones
            && history.is_some_and(|history| {
                history.records.iter().any(|record| {
                    record.failures >= 3
                        && record.plan_id == source.plan_id.as_ref()
                        && record.endpoint.parse::<SocketAddr>().ok() == Some(source.endpoint)
                        && volume_network_scope_fits(record.network_id, destination.network_id)
                })
            })
        {
            continue;
        }
        consider_volume_candidate(
            &destination,
            VolumeCandidateView {
                host: &source.host,
                endpoint: source.endpoint,
                family: source.key.family,
                shape: source.key.shape,
                tcp_profile: source.key.client_profile as u8,
                plan_id: &source.plan_id,
                plan_text: &source.plan_text,
                asn: asn_number(asn_database, source.endpoint.ip()),
                volume_kb: source.volume_kb,
                volume_domain: source.volume_domain,
                cut_bytes: 0,
                range_bytes: 0,
                probe_path: &source.probe_path,
                confirmed: source.confirmed,
                failures: 0,
                successes: source.successes,
                last_success: source.confirmed,
                verified: false,
                kind: 4,
                key: source.key.clone(),
            },
            &mut best,
        );
    }
    best.map(|(_, plan)| plan)
}

pub fn r2o_volume_network_plan_with_history_index(
    index: &R2oVolumeNetworkCatalogIndex,
    history: Option<&R2oVolumeNetworkHistory>,
    host: &str,
    endpoint: SocketAddr,
    target_shape: Option<u8>,
    target_profile: Option<u8>,
    now_secs: i64,
    exact_binding: bool,
) -> Option<R2oVolumeNetworkPlan> {
    let database = asn_database_snapshot();
    select_plan_indexed(
        index,
        history,
        host,
        endpoint,
        target_shape,
        target_profile,
        now_secs,
        exact_binding,
        database.as_deref(),
    )
}

#[cfg(test)]
fn select_plan(
    catalog: &Catalog,
    history: Option<&R2oVolumeNetworkHistory>,
    host: &str,
    endpoint: SocketAddr,
    now_secs: i64,
    asn_database: Option<&R2oAsnDatabase>,
) -> Option<R2oVolumeNetworkPlan> {
    let index = R2oVolumeNetworkCatalogIndex::from_catalog(catalog);
    let exact = index.has_exact_binding(host, endpoint);
    select_plan_indexed(
        &index,
        history,
        host,
        endpoint,
        None,
        None,
        now_secs,
        exact,
        asn_database,
    )
}

/// Выбрать подтверждённый план небольшого объёмного обрыва для соседней сети.
pub fn r2o_volume_network_plan(
    catalog: &Catalog,
    host: &str,
    endpoint: SocketAddr,
    now_secs: i64,
) -> Option<R2oVolumeNetworkPlan> {
    let index = R2oVolumeNetworkCatalogIndex::from_catalog(catalog);
    let exact = index.has_exact_binding(host, endpoint);
    r2o_volume_network_plan_with_history_index(
        &index, None, host, endpoint, None, None, now_secs, exact,
    )
}

pub fn r2o_volume_network_plan_with_history(
    catalog: &Catalog,
    history: Option<&R2oVolumeNetworkHistory>,
    host: &str,
    endpoint: SocketAddr,
    now_secs: i64,
) -> Option<R2oVolumeNetworkPlan> {
    let index = R2oVolumeNetworkCatalogIndex::from_catalog(catalog);
    let exact = index.has_exact_binding(host, endpoint);
    r2o_volume_network_plan_with_history_index(
        &index, history, host, endpoint, None, None, now_secs, exact,
    )
}

/// Сгенерировать варианты сетевого плана без привязки к имени: приманка
/// ClientHello, MD5-фальшивка и разрез payload_start. План не требует SNI и
/// подходит для произвольного адреса; ID выводится из программы и формы.
pub fn r2o_volume_network_plan_candidates(
    family: u8,
    shape: u8,
    _tcp_profile: u8,
    send_cap: usize,
) -> Vec<(String, String)> {
    let Some(shape) = tcp_shape(shape) else {
        return Vec::new();
    };
    let base = control::r2o_link_shape_tcp_base(shape);
    if !matches!(family, 4 | 6)
        || !matches!(
            base,
            control::SHAPE_MODERN | control::SHAPE_LEGACY | control::SHAPE_ECH_TCP
        )
    {
        return Vec::new();
    }
    let mut out = Vec::new();
    for decoy_index in 0..2 {
        let Some(decoy) = crate::r2o_rx_volume::r2o_rx_volume_name(decoy_index)
            .or_else(|| (decoy_index == 0).then_some("hcaptcha.com"))
        else {
            continue;
        };
        let Ok(hello) = crate::hello::r2o_rx_fake_client_hello(decoy) else {
            continue;
        };
        if send_cap != 0 && (hello.len() > send_cap || send_cap - hello.len() < 132) {
            continue;
        }
        let mut payload = String::with_capacity(hello.len() * 2);
        for byte in &hello {
            use std::fmt::Write as _;
            let _ = write!(payload, "{byte:02x}");
        }
        let tlsmod = if base == control::SHAPE_LEGACY {
            ""
        } else {
            " tlsmod=rnd,dupsid"
        };
        for split in [2usize, 1, 3, 4, 5] {
            let template = format!(
                "r2o-plan 1 12\nid 00000000000000000000000000000000\nproto tcp tls\nwire detect-tcp-v1\nsegment 1400\npayload 1 {payload}\npoison 1 md5\nfake payload=1 poison=1 repeats=8 gap_us=0 place=before{tlsmod}\nsplit payload_start +{split}\norder forward\n"
            );
            let Ok(id_hex) = crate::discovery::stable_plan_id_for_text(family, shape, &template)
            else {
                continue;
            };
            let Some(id_bytes) = r2o_hex_plan_id(&id_hex) else {
                continue;
            };
            let Ok(text) = crate::discovery::plan_text_for_trial(&template, id_bytes) else {
                continue;
            };
            out.push((id_hex, text));
        }
    }
    out
}

/// Те же варианты плана с ограниченным кешем по семейству, форме и
/// доступному окну отправки. Генерация включает сборку ClientHello и
/// стабильных ID, поэтому фоновый поиск не должен повторять её на каждой
/// итерации для одного и того же потока.
pub fn r2o_volume_network_plan_candidates_cached(
    family: u8,
    shape: u8,
    tcp_profile: u8,
    send_cap: usize,
) -> Arc<Vec<(String, String)>> {
    static CACHE: OnceLock<Mutex<Vec<((u8, u8, u8, usize), Arc<Vec<(String, String)>>)>>> =
        OnceLock::new();
    let key = (family, shape, tcp_profile, send_cap);
    let cache = CACHE.get_or_init(|| Mutex::new(Vec::new()));
    {
        let guard = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((_, plans)) = guard.iter().find(|(entry, _)| *entry == key) {
            return Arc::clone(plans);
        }
    }
    let plans = Arc::new(r2o_volume_network_plan_candidates(
        family,
        shape,
        tcp_profile,
        send_cap,
    ));
    let mut guard = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, cached)) = guard.iter().find(|(entry, _)| *entry == key) {
        return Arc::clone(cached);
    }
    if guard.len() >= 16 {
        guard.remove(0);
    }
    guard.push((key, Arc::clone(&plans)));
    plans
}

fn r2o_hex_plan_id(hex: &str) -> Option<[u8; 16]> {
    if hex.len() != 32 {
        return None;
    }
    let mut id = [0_u8; 16];
    for (index, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(id)
}

impl R2oVolumeNetworkHistory {
    fn sanitized(mut history: Self) -> Self {
        history.records.retain(|record| {
            !record.endpoint.is_empty()
                && !record.plan_id.is_empty()
                && !record.plan_text.is_empty()
                && record.failures <= 3
        });
        if history.records.len() > R2O_VOLUME_NETWORK_HISTORY_CAP {
            history
                .records
                .sort_by_key(|record| std::cmp::Reverse(record.confirmed));
            history.records.truncate(R2O_VOLUME_NETWORK_HISTORY_CAP);
        }
        history.observations.retain(|observation| {
            !observation.host.is_empty()
                && observation.endpoint.parse::<SocketAddr>().is_ok()
                && observation.shape != 0
                && observation.volume_kb > 0
                && observation.failures <= R2O_VOLUME_NETWORK_OBSERVATION_MAX_FAILURES
        });
        history
            .observations
            .truncate(R2O_VOLUME_NETWORK_OBSERVATION_CAP);
        history
    }

    pub fn load(path: &Path) -> Self {
        let parse = |path: &Path| {
            let bytes = fs::read(path).ok()?;
            serde_json::from_slice::<Self>(&bytes).ok()
        };
        if let Some(history) = parse(path) {
            return Self::sanitized(history);
        }
        // Аварийное восстановление: если основной файл не записан целиком,
        // пробуем атомарный временный файл предыдущего сохранения.
        let pending = path.with_extension("json.pending");
        if let Some(history) = parse(&pending) {
            let _ = fs::rename(&pending, path);
            return Self::sanitized(history);
        }
        Self::default()
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let temp = path.with_extension("json.pending");
        let bytes = serde_json::to_vec(self).map_err(io::Error::other)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)?;
        #[cfg(unix)]
        if let Ok(directory) = std::fs::File::open(parent) {
            let _ = directory.sync_all();
        }
        Ok(())
    }

    /// Записать наблюдение клиентского обрыва около 16 КБ. Оценка события
    /// сохраняется сразу, а `proven` отмечает подтверждение объёмным замером.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_client_stall(
        &mut self,
        host: &str,
        endpoint: SocketAddr,
        shape: u8,
        tcp_profile: u8,
        probe_path: &str,
        volume_kb: i32,
        now_secs: i64,
        proven: bool,
    ) -> bool {
        self.observe_client_stall_kind(
            host,
            endpoint,
            shape,
            tcp_profile,
            probe_path,
            volume_kb,
            now_secs,
            proven,
            1,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn observe_client_stall_kind(
        &mut self,
        host: &str,
        endpoint: SocketAddr,
        shape: u8,
        tcp_profile: u8,
        probe_path: &str,
        volume_kb: i32,
        now_secs: i64,
        proven: bool,
        kind: u8,
    ) -> bool {
        self.observe_client_stall_boundary(
            host,
            endpoint,
            shape,
            tcp_profile,
            probe_path,
            volume_kb,
            R2O_VOLUME_DOMAIN_UNKNOWN,
            0,
            0,
            now_secs,
            proven,
            kind,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn observe_client_stall_boundary(
        &mut self,
        host: &str,
        endpoint: SocketAddr,
        shape: u8,
        tcp_profile: u8,
        probe_path: &str,
        volume_kb: i32,
        volume_domain: u8,
        cut_bytes: u32,
        range_bytes: u32,
        now_secs: i64,
        proven: bool,
        kind: u8,
    ) -> bool {
        let Ok(host) = crate::domain::normalize(host) else {
            return false;
        };
        if host.parse::<IpAddr>().is_ok()
            || endpoint.port() != 443
            || now_secs <= 0
            || volume_kb <= 0
        {
            return false;
        }
        let Some(shape) = tcp_shape(shape) else {
            return false;
        };
        let volume_kb = volume_kb.clamp(1, R2O_VOLUME_NETWORK_MAX_KB);
        let _ = self.resolve_pending_network_at(now_secs);
        let network_id = r2o_network_id_for_ip(endpoint.ip());
        if network_id == 0 || network_id == R2O_NETWORK_ID_UNKNOWN {
            return self.enqueue_pending_network(PendingNetworkObservation {
                host,
                endpoint,
                shape,
                tcp_profile,
                probe_path: probe_path.to_owned(),
                volume_kb,
                volume_domain,
                cut_bytes,
                range_bytes,
                now_secs,
                proven,
                kind,
                generation: crate::route_scope::r2o_route_scope_generation(),
            });
        }
        self.apply_observation(
            &host,
            endpoint,
            shape,
            tcp_profile,
            probe_path,
            volume_kb,
            volume_domain,
            cut_bytes,
            range_bytes,
            now_secs,
            proven,
            kind,
            network_id,
        )
    }

    fn enqueue_pending_network(&mut self, pending: PendingNetworkObservation) -> bool {
        if let Some(existing) = self.pending_network.iter_mut().find(|item| {
            item.host.eq_ignore_ascii_case(&pending.host)
                && item.endpoint == pending.endpoint
                && item.shape == pending.shape
        }) {
            *existing = pending;
            return true;
        }
        while self.pending_network.len() >= R2O_VOLUME_NETWORK_PENDING_NETWORK_CAP {
            let Some(index) = self
                .pending_network
                .iter()
                .enumerate()
                .min_by_key(|(_, item)| item.now_secs)
                .map(|(index, _)| index)
            else {
                break;
            };
            self.pending_network.remove(index);
        }
        self.pending_network.push_back(pending);
        true
    }

    pub fn has_pending_network(&self) -> bool {
        !self.pending_network.is_empty()
    }

    /// Перенести наблюдения, ожидавшие определения сети, если сеть уже
    /// известна, поколение WAN не изменилось и TTL не истёк. Наблюдения
    /// другого поколения и сети отбрасываются. Очередь разбирается на месте,
    /// без `mem::take` и пересборки на каждом событии.
    pub fn resolve_pending_network(&mut self) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs() as i64);
        self.resolve_pending_network_at(now)
    }

    pub fn resolve_pending_network_at(&mut self, now_secs: i64) -> bool {
        if self.pending_network.is_empty() {
            return false;
        }
        let generation = crate::route_scope::r2o_route_scope_generation();
        let mut changed = false;
        let mut index = 0;
        while index < self.pending_network.len() {
            let item = &self.pending_network[index];
            let expired = now_secs > 0
                && item.now_secs > 0
                && now_secs.saturating_sub(item.now_secs) > R2O_VOLUME_NETWORK_TTL_SECS;
            if item.generation != generation || expired || item.endpoint.port() != 443 {
                self.pending_network.remove(index);
                changed = true;
                continue;
            }
            let network_id = r2o_network_id_for_ip(item.endpoint.ip());
            if network_id == 0 || network_id == R2O_NETWORK_ID_UNKNOWN {
                index += 1;
                continue;
            }
            let item = self
                .pending_network
                .remove(index)
                .expect("pending network observation");
            changed |= self.apply_observation(
                &item.host,
                item.endpoint,
                item.shape,
                item.tcp_profile,
                &item.probe_path,
                item.volume_kb,
                item.volume_domain,
                item.cut_bytes,
                item.range_bytes,
                item.now_secs,
                item.proven,
                item.kind,
                network_id,
            );
        }
        changed
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_observation(
        &mut self,
        host: &str,
        endpoint: SocketAddr,
        shape: u8,
        tcp_profile: u8,
        probe_path: &str,
        volume_kb: i32,
        volume_domain: u8,
        cut_bytes: u32,
        range_bytes: u32,
        now_secs: i64,
        proven: bool,
        kind: u8,
        network_id: u64,
    ) -> bool {
        let family = if endpoint.is_ipv4() { 4 } else { 6 };
        let endpoint_text = endpoint.to_string();
        if self.records.iter().any(|record| {
            record.host.eq_ignore_ascii_case(host)
                && record.endpoint == endpoint_text
                && record.shape == shape
                && record.failures < 3
                && record.confirmed > 0
                && now_secs.saturating_sub(record.confirmed) <= R2O_VOLUME_NETWORK_TTL_SECS
                && volume_network_scope_fits(record.network_id, network_id)
        }) {
            return false;
        }
        if let Some(index) = self.observations.iter().position(|observation| {
            observation.host.eq_ignore_ascii_case(host)
                && observation.endpoint == endpoint_text
                && observation.shape == shape
                && volume_network_scope_fits(observation.network_id, network_id)
        }) {
            let mut changed = false;
            let previous_checked = self.observations[index].checked;
            let observation = &mut self.observations[index];
            if observation.seen < now_secs {
                observation.seen = now_secs;
                changed = true;
            }
            if observation.family != family {
                observation.family = family;
                changed = true;
            }
            let previous_network = observation.network_id;
            if network_id != 0 && previous_network != network_id {
                observation.network_id = network_id;
                observation.checked = 0;
                observation.failures = 0;
                observation.searches = 0;
                observation.cursor = 0;
                observation.generated_len = 0;
                observation.generated_probed = 0;
                if previous_network != 0 || network_id == R2O_NETWORK_ID_UNKNOWN {
                    observation.evidence = 0;
                    observation.cut_bytes = 0;
                    observation.range_bytes = 0;
                    observation.volume_domain = R2O_VOLUME_DOMAIN_UNKNOWN;
                }
                changed = true;
            }
            if tcp_profile != 0 && observation.tcp_profile != tcp_profile {
                observation.tcp_profile = tcp_profile;
                changed = true;
            }
            if kind != 0 && observation.kind != kind {
                observation.kind = kind;
                changed = true;
            }
            if !probe_path.is_empty()
                && observation.probe_path != probe_path
                && (observation.probe_path.is_empty() || observation.probe_path == "/" || proven)
            {
                observation.probe_path = probe_path.to_owned();
                changed = true;
            }
            if proven {
                if observation.volume_kb != volume_kb {
                    observation.volume_kb = volume_kb;
                    changed = true;
                }
                if observation.volume_domain != volume_domain {
                    observation.volume_domain = volume_domain;
                    changed = true;
                }
                if observation.cut_bytes != cut_bytes {
                    observation.cut_bytes = cut_bytes;
                    changed = true;
                }
                if observation.range_bytes != range_bytes {
                    observation.range_bytes = range_bytes;
                    changed = true;
                }
                if observation.evidence < now_secs {
                    observation.evidence = now_secs;
                    changed = true;
                }
                if observation.failures >= R2O_VOLUME_NETWORK_OBSERVATION_MAX_FAILURES
                    && now_secs.saturating_sub(previous_checked)
                        >= R2O_VOLUME_NETWORK_OBSERVATION_TOMBSTONE_SECS
                {
                    observation.failures = 0;
                    observation.checked = 0;
                    observation.cursor = 0;
                    observation.generated_len = 0;
                    observation.generated_probed = 0;
                    changed = true;
                }
            } else if observation.evidence == 0 && observation.volume_kb != volume_kb {
                observation.volume_kb = volume_kb;
                changed = true;
            }
            return changed;
        }
        while self.observations.len() >= R2O_VOLUME_NETWORK_OBSERVATION_CAP {
            let Some((index, _)) = self
                .observations
                .iter()
                .enumerate()
                .min_by_key(|(_, observation)| (observation.evidence > 0, observation.seen))
            else {
                break;
            };
            self.observations.remove(index);
        }
        self.observations.push(R2oVolumeNetworkObservation {
            host: host.to_owned(),
            endpoint: endpoint_text,
            family,
            shape,
            tcp_profile,
            probe_path: probe_path.to_owned(),
            volume_kb,
            volume_domain: if proven { volume_domain } else { 0 },
            cut_bytes: if proven { cut_bytes } else { 0 },
            range_bytes: if proven { range_bytes } else { 0 },
            network_id,
            seen: now_secs,
            evidence: if proven { now_secs } else { 0 },
            checked: 0,
            failures: 0,
            searches: 0,
            cursor: 0,
            generated_len: 0,
            generated_probed: 0,
            kind,
        });
        true
    }

    #[allow(clippy::too_many_arguments)]
    pub fn observe_volume_evidence(
        &mut self,
        host: &str,
        endpoint: SocketAddr,
        shape: u8,
        tcp_profile: u8,
        probe_path: &str,
        cut_kb: i32,
        now_secs: i64,
    ) -> bool {
        self.observe_client_stall_kind(
            host,
            endpoint,
            shape,
            tcp_profile,
            probe_path,
            cut_kb,
            now_secs,
            true,
            3,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn observe_volume_evidence_with_boundary(
        &mut self,
        host: &str,
        endpoint: SocketAddr,
        shape: u8,
        tcp_profile: u8,
        probe_path: &str,
        cut_kb: i32,
        volume_domain: u8,
        cut_bytes: u64,
        range_bytes: Option<u64>,
        now_secs: i64,
    ) -> bool {
        self.observe_client_stall_boundary(
            host,
            endpoint,
            shape,
            tcp_profile,
            probe_path,
            cut_kb,
            volume_domain,
            cut_bytes.min(u64::from(u32::MAX)) as u32,
            range_bytes.unwrap_or(0).min(u64::from(u32::MAX)) as u32,
            now_secs,
            true,
            3,
        )
    }

    fn observation_due(observation: &R2oVolumeNetworkObservation, now_secs: i64) -> bool {
        if observation.evidence <= 0
            || observation.failures >= R2O_VOLUME_NETWORK_OBSERVATION_MAX_FAILURES
            || now_secs < observation.evidence
            || now_secs.saturating_sub(observation.evidence) > R2O_VOLUME_NETWORK_TTL_SECS
        {
            return false;
        }
        if observation.network_id != 0 {
            let Ok(endpoint) = observation.endpoint.parse::<SocketAddr>() else {
                return false;
            };
            if !volume_network_scope_fits(
                observation.network_id,
                r2o_network_id_for_ip(endpoint.ip()),
            ) {
                return false;
            }
        }
        if observation.checked <= 0 {
            return true;
        }
        let wait = R2O_VOLUME_NETWORK_OBSERVATION_RETRY_SECS
            .saturating_mul(1_i64 << u32::from(observation.failures.min(4)))
            .min(R2O_VOLUME_NETWORK_TTL_SECS / 2);
        now_secs.saturating_sub(observation.checked) >= wait
    }

    pub fn pending_observations(&mut self, now_secs: i64) -> Vec<R2oVolumeNetworkObservation> {
        let _ = self.resolve_pending_network_at(now_secs);
        let mut due: Vec<_> = self
            .observations
            .iter()
            .filter(|observation| Self::observation_due(observation, now_secs))
            .cloned()
            .collect();
        due.sort_by_key(|observation| observation.checked);
        due
    }

    pub fn next_pending_observation(
        &mut self,
        now_secs: i64,
    ) -> Option<&R2oVolumeNetworkObservation> {
        let _ = self.resolve_pending_network_at(now_secs);
        self.observations
            .iter()
            .filter(|observation| Self::observation_due(observation, now_secs))
            .min_by_key(|observation| observation.checked)
    }

    pub fn begin_observation_search(
        &mut self,
        host: &str,
        endpoint: SocketAddr,
        shape: u8,
        now_secs: i64,
    ) -> bool {
        let endpoint_text = endpoint.to_string();
        let network_id = r2o_network_id_for_ip(endpoint.ip());
        let Some(observation) = self.observations.iter_mut().find(|observation| {
            observation.host.eq_ignore_ascii_case(host)
                && observation.endpoint == endpoint_text
                && observation.shape == shape
                && volume_network_scope_fits(observation.network_id, network_id)
        }) else {
            return false;
        };
        observation.checked = now_secs.max(1);
        observation.searches = observation.searches.saturating_add(1);
        true
    }

    pub fn observation_scope_fits(&self, observation: &R2oVolumeNetworkObservation) -> bool {
        observation
            .endpoint
            .parse::<SocketAddr>()
            .is_ok_and(|endpoint| {
                volume_network_scope_fits(
                    observation.network_id,
                    r2o_network_id_for_ip(endpoint.ip()),
                )
            })
    }

    pub fn record_scope_fits(&self, record: &R2oVolumeNetworkRecord) -> bool {
        record.endpoint.parse::<SocketAddr>().is_ok_and(|endpoint| {
            volume_network_scope_fits(record.network_id, r2o_network_id_for_ip(endpoint.ip()))
        })
    }

    /// Отметить неудачный поиск после фактически выполненных проб. Курсор
    /// двигается отдельно — только по исходным индексам реально проверенных
    /// сгенерированных вариантов; если проб не было, вызывающий использует
    /// [`Self::skip_observation_search`].
    pub fn fail_observation_search(
        &mut self,
        host: &str,
        endpoint: SocketAddr,
        shape: u8,
        now_secs: i64,
    ) -> bool {
        let endpoint_text = endpoint.to_string();
        let network_id = r2o_network_id_for_ip(endpoint.ip());
        let Some(observation) = self.observations.iter_mut().find(|observation| {
            observation.host.eq_ignore_ascii_case(host)
                && observation.endpoint == endpoint_text
                && observation.shape == shape
                && volume_network_scope_fits(observation.network_id, network_id)
        }) else {
            return false;
        };
        observation.checked = now_secs.max(1);
        observation.failures = observation
            .failures
            .saturating_add(1)
            .min(R2O_VOLUME_NETWORK_OBSERVATION_MAX_FAILURES);
        true
    }

    /// Сохранить прогресс по фактически проверенным сгенерированным
    /// вариантам. Следующий поиск начнётся с исходного индекса после
    /// последнего проверенного, поэтому отмена, перепланирование и
    /// возобновление не пропускают и не повторяют варианты.
    pub fn note_observation_search_progress(
        &mut self,
        host: &str,
        endpoint: SocketAddr,
        shape: u8,
        probed_generated: &[u16],
        generator_len: u16,
    ) -> bool {
        let Some(last) = probed_generated.last().copied() else {
            return false;
        };
        if generator_len == 0 {
            return false;
        }
        let endpoint_text = endpoint.to_string();
        let network_id = r2o_network_id_for_ip(endpoint.ip());
        let Some(observation) = self.observations.iter_mut().find(|observation| {
            observation.host.eq_ignore_ascii_case(host)
                && observation.endpoint == endpoint_text
                && observation.shape == shape
                && volume_network_scope_fits(observation.network_id, network_id)
        }) else {
            return false;
        };
        let len = generator_len.min(64) as u8;
        let mut changed = false;
        if observation.generated_len != len {
            observation.generated_len = len;
            observation.generated_probed = 0;
            changed = true;
        }
        let mut mask = observation.generated_probed;
        for &index in probed_generated {
            if index < u16::from(len) {
                let bit = 1_u64 << index;
                if mask & bit == 0 {
                    mask |= bit;
                    changed = true;
                }
            }
        }
        let full = len == 64 && mask == u64::MAX
            || len < 64 && mask & ((1_u64 << len) - 1) == (1_u64 << len) - 1;
        if full {
            mask = 0;
            changed = true;
        }
        if observation.generated_probed != mask {
            observation.generated_probed = mask;
            changed = true;
        }
        let next = last.wrapping_add(1);
        if observation.cursor != next {
            observation.cursor = next;
            changed = true;
        }
        changed
    }

    /// Отложить наблюдение, для которого не удалось построить задачу без
    /// фактической пробы: выдержка растёт, но курсор не сдвигается.
    pub fn skip_observation_search(
        &mut self,
        host: &str,
        endpoint: SocketAddr,
        shape: u8,
        now_secs: i64,
    ) -> bool {
        let endpoint_text = endpoint.to_string();
        let network_id = r2o_network_id_for_ip(endpoint.ip());
        let Some(observation) = self.observations.iter_mut().find(|observation| {
            observation.host.eq_ignore_ascii_case(host)
                && observation.endpoint == endpoint_text
                && observation.shape == shape
                && volume_network_scope_fits(observation.network_id, network_id)
        }) else {
            return false;
        };
        observation.checked = now_secs.max(1);
        observation.failures = observation
            .failures
            .saturating_add(1)
            .min(R2O_VOLUME_NETWORK_OBSERVATION_MAX_FAILURES);
        true
    }

    #[allow(clippy::too_many_arguments)]
    pub fn complete_observation_search(
        &mut self,
        host: &str,
        endpoint: SocketAddr,
        shape: u8,
        tcp_profile: u8,
        plan_id: &str,
        plan_text: &str,
        now_secs: i64,
    ) -> bool {
        if plan_id.is_empty() || plan_text.is_empty() || now_secs <= 0 {
            return false;
        }
        let endpoint_text = endpoint.to_string();
        let network_id = r2o_network_id_for_ip(endpoint.ip());
        let Some(index) = self.observations.iter().position(|observation| {
            observation.host.eq_ignore_ascii_case(host)
                && observation.endpoint == endpoint_text
                && observation.shape == shape
                && volume_network_scope_fits(observation.network_id, network_id)
        }) else {
            return false;
        };
        let observation = self.observations.remove(index);
        let probe_path = if observation.probe_path.is_empty() {
            "/".to_owned()
        } else {
            observation.probe_path
        };
        let host = crate::domain::normalize(host).unwrap_or(observation.host);
        let profile = if tcp_profile != 0 {
            tcp_profile
        } else {
            observation.tcp_profile
        };
        if let Some(record) = self.records.iter_mut().find(|record| {
            record.endpoint == endpoint_text
                && record.plan_id == plan_id
                && volume_network_scope_fits(record.network_id, observation.network_id)
        }) {
            record.host = host;
            record.family = observation.family;
            record.shape = shape;
            record.tcp_profile = profile;
            record.probe_path = probe_path;
            record.plan_text = plan_text.to_owned();
            record.volume_kb = observation.volume_kb;
            record.volume_domain = observation.volume_domain;
            record.cut_bytes = observation.cut_bytes;
            record.range_bytes = observation.range_bytes;
            if observation.network_id != 0 {
                record.network_id = observation.network_id;
            }
            record.confirmed = now_secs;
            record.checked = now_secs;
            record.failures = 0;
            record.successes = record.successes.saturating_add(1);
            record.last_success = now_secs;
            record.kind = observation.kind;
        } else {
            self.records.push(R2oVolumeNetworkRecord {
                host,
                endpoint: endpoint_text,
                family: observation.family,
                shape,
                tcp_profile: profile,
                probe_path,
                plan_id: plan_id.to_owned(),
                plan_text: plan_text.to_owned(),
                volume_kb: observation.volume_kb,
                volume_domain: observation.volume_domain,
                cut_bytes: observation.cut_bytes,
                range_bytes: observation.range_bytes,
                network_id: observation.network_id,
                confirmed: now_secs,
                checked: now_secs,
                failures: 0,
                successes: 1,
                last_success: now_secs,
                kind: observation.kind,
            });
        }
        if self.records.len() > R2O_VOLUME_NETWORK_HISTORY_CAP {
            self.records
                .sort_by_key(|record| std::cmp::Reverse(record.confirmed));
            self.records.truncate(R2O_VOLUME_NETWORK_HISTORY_CAP);
        }
        true
    }

    pub fn prune_observations(&mut self, now_secs: i64) -> bool {
        let _ = self.resolve_pending_network_at(now_secs);
        let generation = crate::route_scope::r2o_route_scope_generation();
        let pending_before = self.pending_network.len();
        self.pending_network.retain(|item| {
            item.generation == generation
                && now_secs.saturating_sub(item.now_secs) <= R2O_VOLUME_NETWORK_TTL_SECS
        });
        let before = self.observations.len();
        self.observations.retain(|observation| {
            let age = now_secs.saturating_sub(observation.seen.max(observation.evidence));
            if observation.evidence <= 0 {
                age <= R2O_VOLUME_NETWORK_OBSERVATION_TOMBSTONE_SECS
            } else {
                age <= R2O_VOLUME_NETWORK_TTL_SECS
            }
        });
        before != self.observations.len() || pending_before != self.pending_network.len()
    }

    /// Добавить в историю подтверждённые небольшие обрывы из каталога.
    pub fn merge_catalog(&mut self, catalog: &Catalog, now_secs: i64) -> bool {
        let index = R2oVolumeNetworkCatalogIndex::from_catalog(catalog);
        self.merge_catalog_index(&index, now_secs)
    }

    /// Слить заранее построенный индекс каталога без повторного обхода каталога.
    pub fn merge_catalog_index(
        &mut self,
        index: &R2oVolumeNetworkCatalogIndex,
        _now_secs: i64,
    ) -> bool {
        let mut changed = false;
        for source in &index.sources {
            if source.host.is_empty() || source.host.parse::<IpAddr>().is_ok() {
                continue;
            }
            let key_endpoint = source.endpoint.to_string();
            if let Some(existing) = self.records.iter_mut().find(|record| {
                record.endpoint == key_endpoint
                    && record.plan_id == source.plan_id.as_ref()
                    && record.network_id == source.key.network_id
            }) {
                if existing.plan_text != source.plan_text.as_ref()
                    || existing.shape != source.key.shape
                    || existing.tcp_profile != source.key.client_profile as u8
                    || existing.probe_path != source.probe_path.as_ref()
                    || existing.volume_kb != source.volume_kb
                    || existing.volume_domain != source.volume_domain
                    || existing.host != source.host.as_ref()
                    || existing.family != source.key.family
                {
                    existing.plan_text.clear();
                    existing.plan_text.push_str(&source.plan_text);
                    existing.shape = source.key.shape;
                    existing.tcp_profile = source.key.client_profile as u8;
                    existing.probe_path.clear();
                    existing.probe_path.push_str(&source.probe_path);
                    existing.volume_kb = source.volume_kb;
                    existing.volume_domain = source.volume_domain;
                    existing.host.clear();
                    existing.host.push_str(&source.host);
                    existing.family = source.key.family;
                    changed = true;
                }
                if existing.successes < source.successes {
                    existing.successes = source.successes;
                    changed = true;
                }
                if source.confirmed > existing.confirmed {
                    existing.confirmed = source.confirmed;
                    changed = true;
                }
                continue;
            }
            let new_record = R2oVolumeNetworkRecord {
                host: source.host.to_string(),
                endpoint: key_endpoint,
                family: source.key.family,
                shape: source.key.shape,
                tcp_profile: source.key.client_profile as u8,
                probe_path: source.probe_path.to_string(),
                plan_id: source.plan_id.to_string(),
                plan_text: source.plan_text.to_string(),
                volume_kb: source.volume_kb,
                volume_domain: source.volume_domain,
                cut_bytes: 0,
                range_bytes: 0,
                network_id: source.key.network_id,
                confirmed: source.confirmed,
                checked: 0,
                failures: 0,
                successes: source.successes,
                last_success: source.confirmed,
                kind: 4,
            };
            if self.records.len() < R2O_VOLUME_NETWORK_HISTORY_CAP {
                self.records.push(new_record);
                changed = true;
                continue;
            }
            let Some((worst_index, _)) = self
                .records
                .iter()
                .enumerate()
                .filter(|(_, record)| record.failures < 3)
                .min_by(|(_, left), (_, right)| {
                    (
                        left.confirmed,
                        left.endpoint.as_str(),
                        left.plan_id.as_str(),
                    )
                        .cmp(&(
                            right.confirmed,
                            right.endpoint.as_str(),
                            right.plan_id.as_str(),
                        ))
                })
            else {
                continue;
            };
            let worst = &self.records[worst_index];
            let new_key = (
                new_record.confirmed,
                new_record.endpoint.as_str(),
                new_record.plan_id.as_str(),
            );
            let worst_key = (
                worst.confirmed,
                worst.endpoint.as_str(),
                worst.plan_id.as_str(),
            );
            if new_key > worst_key {
                self.records[worst_index] = new_record;
                changed = true;
            }
        }
        changed
    }

    fn record_due(record: &R2oVolumeNetworkRecord, now_secs: i64) -> bool {
        if record.host.is_empty()
            || record.host.parse::<IpAddr>().is_ok()
            || record.endpoint.parse::<SocketAddr>().is_err()
            || record.failures >= 3
        {
            return false;
        }
        if record.network_id != 0 {
            let Ok(endpoint) = record.endpoint.parse::<SocketAddr>() else {
                return false;
            };
            if !volume_network_scope_fits(record.network_id, r2o_network_id_for_ip(endpoint.ip())) {
                return false;
            }
        }
        if record.checked <= 0 {
            return true;
        }
        let wait = if record.failures == 0 {
            R2O_VOLUME_NETWORK_TTL_SECS / 2
        } else {
            R2O_VOLUME_NETWORK_RETRY_BASE_SECS
                .saturating_mul(1_i64 << u32::from(record.failures.saturating_sub(1).min(2)))
                .min(R2O_VOLUME_NETWORK_TTL_SECS / 2)
        };
        now_secs.saturating_sub(record.checked) >= wait
    }

    pub fn refresh_due(&self, now_secs: i64) -> Vec<R2oVolumeNetworkRecord> {
        let mut due: Vec<_> = self
            .records
            .iter()
            .filter(|record| Self::record_due(record, now_secs))
            .cloned()
            .collect();
        due.sort_by_key(|record| record.checked);
        due
    }

    pub fn next_refresh_due(&self, now_secs: i64) -> Option<&R2oVolumeNetworkRecord> {
        self.records
            .iter()
            .filter(|record| Self::record_due(record, now_secs))
            .min_by_key(|record| record.checked)
    }

    pub fn has_fresh_records(&self, now_secs: i64) -> bool {
        now_secs > 0
            && self.records.iter().any(|record| {
                let Ok(endpoint) = record.endpoint.parse::<SocketAddr>() else {
                    return false;
                };
                record.failures < 3
                    && record.confirmed > 0
                    && now_secs.saturating_sub(record.confirmed) <= R2O_VOLUME_NETWORK_TTL_SECS
                    && !record.plan_id.is_empty()
                    && !record.plan_text.is_empty()
                    && tcp_shape(record.shape).is_some()
                    && volume_network_scope_fits(
                        record.network_id,
                        r2o_network_id_for_ip(endpoint.ip()),
                    )
            })
    }

    /// Префиксы подтверждённых сетей для ограниченного раннего удержания SYN.
    /// Глобального режима для произвольных адресов больше нет.
    pub fn active_prefixes(&self, now_secs: i64) -> Vec<(IpAddr, u8)> {
        let mut prefixes = Vec::new();
        if now_secs <= 0 {
            return prefixes;
        }
        for record in &self.records {
            if record.failures >= 3
                || record.confirmed <= 0
                || now_secs.saturating_sub(record.confirmed) > R2O_VOLUME_NETWORK_TTL_SECS
                || record.plan_id.is_empty()
                || record.plan_text.is_empty()
            {
                continue;
            }
            let Ok(endpoint) = record.endpoint.parse::<SocketAddr>() else {
                continue;
            };
            if tcp_shape(record.shape).is_none()
                || !volume_network_scope_fits(
                    record.network_id,
                    r2o_network_id_for_ip(endpoint.ip()),
                )
            {
                continue;
            }
            let (address, bits) = match endpoint.ip() {
                IpAddr::V4(ip) => (
                    IpAddr::V4(std::net::Ipv4Addr::from(u32::from(ip) & 0xffff_ff00)),
                    24,
                ),
                IpAddr::V6(ip) => {
                    let octets = ip.octets();
                    let mut prefix = [0_u8; 16];
                    prefix[..6].copy_from_slice(&octets[..6]);
                    (IpAddr::V6(std::net::Ipv6Addr::from(prefix)), 48)
                }
            };
            if !prefixes.contains(&(address, bits)) {
                prefixes.push((address, bits));
            }
        }
        prefixes
    }

    pub fn finish_check(&mut self, endpoint: &str, plan_id: &str, now_secs: i64, ok: bool) -> bool {
        let Some(index) = self.records.iter().position(|record| {
            record.endpoint == endpoint
                && record.plan_id == plan_id
                && record.endpoint.parse::<SocketAddr>().is_ok_and(|address| {
                    volume_network_scope_fits(
                        record.network_id,
                        r2o_network_id_for_ip(address.ip()),
                    )
                })
        }) else {
            return false;
        };
        if ok {
            let record = &mut self.records[index];
            record.checked = now_secs;
            record.confirmed = now_secs;
            record.last_success = now_secs;
            record.successes = record.successes.saturating_add(1);
            record.failures = 0;
        } else {
            self.records[index].checked = now_secs;
            self.records[index].failures = self.records[index].failures.saturating_add(1).min(3);
            // Не удаляем запись полностью: иначе тот же план из каталога был бы
            // снова добавлен как новый. Три неудачи оставляют надгробие.
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{BoxRecord, Fingerprint, Plan, Signal};
    use std::io::Cursor;

    fn catalog(volume: i32, endpoint: &str, confirmed: i64) -> Catalog {
        let plan = Plan {
            id: "11111111111111111111111111111111".into(),
            proto: "tls".into(),
            text: "r2o-plan 1 14\nid 11111111111111111111111111111111\nproto tcp tls\nwire detect-tcp-v1\ninput tls-sni\nsegment 1400\nsplit sni_middle +0\norder forward\n".into(),
            added: confirmed,
            successes: 4,
            enabled: true,
        };
        let endpoint_address: SocketAddr = endpoint.parse().unwrap();
        let binding = Binding {
            kind: "name".into(),
            target: "measured.example".into(),
            plan_id: plan.id.clone(),
            level: 5,
            confirmed,
            successes: 4,
            enabled: true,
            port: 443,
            endpoint: endpoint.into(),
            transport: 6,
            family: if endpoint_address.is_ipv4() { 4 } else { 6 },
            shape: control::SHAPE_MODERN,
            tcp_profile: 2,
            ..Default::default()
        };
        Catalog {
            boxes: vec![BoxRecord {
                id: "volume".into(),
                created: confirmed,
                updated: confirmed,
                fingerprint: Fingerprint {
                    method: 1,
                    signals: vec![Signal {
                        kind: "rx-volume-wire".into(),
                        volume,
                        seen: 1,
                        ..Default::default()
                    }],
                },
                plans: vec![plan],
                bindings: vec![binding],
            }],
            ..Default::default()
        }
    }

    #[test]
    fn small_cut_plan_is_offered_to_neighbour_address_without_exact_binding() {
        let now = 1_000_000;
        let catalog = catalog(16, "198.51.100.10:443", now);
        let plan = r2o_volume_network_plan(
            &catalog,
            "new.example",
            "198.51.100.20:443".parse().unwrap(),
            now + 30,
        )
        .expect("соседний адрес должен получить план");
        assert_eq!(plan.plan_id, "11111111111111111111111111111111");
        assert_eq!(plan.volume_kb, 16);
        assert_eq!(plan.shape, control::SHAPE_MODERN);
        assert!(!plan.matched_asn);
        assert!(!plan.verified);
        assert!(
            r2o_volume_network_plan(
                &catalog,
                "new.example",
                "198.51.101.20:443".parse().unwrap(),
                now + 30,
            )
            .is_none()
        );
    }

    #[test]
    fn large_and_expired_and_exact_entries_are_not_reused() {
        let now = 1_000_000;
        let endpoint: SocketAddr = "198.51.100.20:443".parse().unwrap();
        let large = catalog(512, "198.51.100.10:443", now);
        assert!(r2o_volume_network_plan(&large, "new.example", endpoint, now).is_none());
        let expired = catalog(
            16,
            "198.51.100.10:443",
            now - R2O_VOLUME_NETWORK_TTL_SECS - 1,
        );
        assert!(r2o_volume_network_plan(&expired, "new.example", endpoint, now).is_none());
        let exact = catalog(16, "198.51.100.20:443", now);
        assert!(r2o_volume_network_plan(&exact, "measured.example", endpoint, now + 1).is_none());
    }

    #[test]
    fn asn_database_matches_addresses_from_different_prefixes() {
        let now = 1_000_000;
        let catalog = catalog(16, "198.51.100.10:443", now);
        let database = R2oAsnDatabase::from_reader(Cursor::new(
            "198.51.100.0\t198.51.100.255\t64500\tZZ\tTEST-NET\n203.0.113.0\t203.0.113.255\t64500\tZZ\tTEST-NET\n",
        ))
        .unwrap();
        let plan = select_plan(
            &catalog,
            None,
            "new.example",
            "203.0.113.20:443".parse().unwrap(),
            now + 30,
            Some(&database),
        )
        .expect("общая ASN должна связать разные подсети");
        assert!(plan.matched_asn);
    }

    #[test]
    fn history_extends_and_expires_network_plan_after_background_check() {
        let now = 1_000_000;
        let catalog = catalog(16, "198.51.100.10:443", now);
        let mut history = R2oVolumeNetworkHistory::default();
        assert!(history.merge_catalog(&catalog, now));
        assert_eq!(history.records.len(), 1);
        assert_eq!(history.refresh_due(now).len(), 1);
        let endpoint: SocketAddr = "198.51.100.20:443".parse().unwrap();
        let verified = r2o_volume_network_plan_with_history(
            &catalog,
            Some(&history),
            "new.example",
            endpoint,
            now + 10,
        )
        .expect("история должна дать план");
        assert!(verified.verified);
        // После фоновой проверки срок источника продлевается.
        assert!(history.finish_check(
            "198.51.100.10:443",
            "11111111111111111111111111111111",
            now + 20,
            true
        ));
        assert!(history.records[0].checked == now + 20);
        assert!(history.refresh_due(now + 5).is_empty());
        assert!(
            history
                .refresh_due(now + 20 + R2O_VOLUME_NETWORK_TTL_SECS / 2)
                .len()
                == 1
        );
        assert!(
            r2o_volume_network_plan_with_history(
                &catalog,
                Some(&history),
                "new.example",
                endpoint,
                now + R2O_VOLUME_NETWORK_TTL_SECS - 1,
            )
            .is_some()
        );
        assert!(
            r2o_volume_network_plan_with_history(
                &catalog,
                Some(&history),
                "new.example",
                endpoint,
                now + 20 + R2O_VOLUME_NETWORK_TTL_SECS + 1,
            )
            .is_none()
        );
    }

    #[test]
    fn repeated_background_failures_tombstone_catalog_source() {
        let now = 1_000_000;
        let catalog = catalog(16, "198.51.100.10:443", now);
        let mut history = R2oVolumeNetworkHistory::default();
        assert!(history.merge_catalog(&catalog, now));
        for attempt in 1..=3 {
            assert!(history.finish_check(
                "198.51.100.10:443",
                "11111111111111111111111111111111",
                now + attempt * 600,
                false
            ));
        }
        assert_eq!(history.records[0].failures, 3);
        assert!(!history.has_fresh_records(now + 2_000));
        assert!(history.refresh_due(now + 10_000).is_empty());
        assert!(!history.merge_catalog(&catalog, now + 20_000));
        assert_eq!(history.records[0].failures, 3);
        assert!(
            r2o_volume_network_plan_with_history(
                &catalog,
                Some(&history),
                "new.example",
                "198.51.100.20:443".parse().unwrap(),
                now + 30,
            )
            .is_none()
        );
    }

    #[test]
    fn observation_cursor_advances_only_by_actually_probed_candidates() {
        use crate::network_scope::r2o_network_scope_set_test_override;

        let now = 1_000_000;
        let endpoint: SocketAddr = "198.51.100.10:443".parse().unwrap();
        r2o_network_scope_set_test_override(Some(0x1234_5678_9abc_def1));
        let mut history = R2oVolumeNetworkHistory::default();
        assert!(history.observe_volume_evidence(
            "cursor.example",
            endpoint,
            control::SHAPE_MODERN,
            2,
            "/",
            16,
            now,
        ));
        assert!(history.begin_observation_search(
            "cursor.example",
            endpoint,
            control::SHAPE_MODERN,
            now + 1,
        ));
        assert_eq!(history.observations[0].cursor, 0);
        assert!(history.skip_observation_search(
            "cursor.example",
            endpoint,
            control::SHAPE_MODERN,
            now + 2,
        ));
        assert_eq!(
            history.observations[0].cursor, 0,
            "отсутствие задачи без пробы не сдвигает курсор"
        );
        assert_eq!(history.observations[0].failures, 1);
        // Проверка только каталожного кандидата и неуспех без сгенерированных
        // индексов не двигают курсор генератора.
        assert!(history.fail_observation_search(
            "cursor.example",
            endpoint,
            control::SHAPE_MODERN,
            now + 3,
        ));
        assert_eq!(history.observations[0].cursor, 0);
        assert_eq!(history.observations[0].failures, 2);
        // Исходные индексы генератора: после проверки 7 и 8 следующий старт — 9,
        // независимо от числа каталожных кандидатов перед ними.
        assert!(history.note_observation_search_progress(
            "cursor.example",
            endpoint,
            control::SHAPE_MODERN,
            &[7, 8],
            10,
        ));
        assert_eq!(
            history.observations[0].cursor, 9,
            "курсор становится следующим исходным индексом генератора"
        );
        assert_eq!(
            history.observations[0].generated_probed,
            (1_u64 << 7) | (1_u64 << 8)
        );
        assert!(!history.note_observation_search_progress(
            "cursor.example",
            endpoint,
            control::SHAPE_MODERN,
            &[],
            10,
        ));
        assert!(!history.note_observation_search_progress(
            "cursor.example",
            endpoint,
            control::SHAPE_MODERN,
            &[8],
            10,
        ));
        assert_eq!(history.observations[0].cursor, 9);
        assert!(history.note_observation_search_progress(
            "cursor.example",
            endpoint,
            control::SHAPE_MODERN,
            &[9, 0, 1, 2, 3, 4, 5, 6],
            10,
        ));
        assert_eq!(
            history.observations[0].cursor, 7,
            "после полного цикла курсор и маска готовы к новому кругу"
        );
        assert_eq!(history.observations[0].generated_probed, 0);
        assert!(history.note_observation_search_progress(
            "cursor.example",
            endpoint,
            control::SHAPE_MODERN,
            &[u16::MAX],
            10,
        ));
        assert_eq!(
            history.observations[0].cursor, 0,
            "перенос через границу u16 сохраняет циклический порядок"
        );
        r2o_network_scope_set_test_override(None);
    }

    #[test]
    fn observation_roundtrip_creates_ech_network_record_for_neighbour() {
        let now = 1_000_000;
        let endpoint: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let mut history = R2oVolumeNetworkHistory::default();
        assert!(history.observe_client_stall(
            "observed.example",
            endpoint,
            control::SHAPE_ECH_TS,
            2,
            "/asset.css",
            16,
            now,
            false,
        ));
        assert!(history.pending_observations(now).is_empty());
        assert!(history.observe_volume_evidence(
            "observed.example",
            endpoint,
            control::SHAPE_ECH_TS,
            2,
            "/asset.css",
            16,
            now + 5,
        ));
        let pending = history.pending_observations(now + 6);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].evidence, now + 5);
        assert!(history.begin_observation_search(
            "observed.example",
            endpoint,
            control::SHAPE_ECH_TS,
            now + 6,
        ));
        assert_eq!(
            history.observations[0].cursor, 0,
            "постановка задачи не сдвигает курсор до фактической проверки"
        );
        let plans = r2o_volume_network_plan_candidates(4, control::SHAPE_ECH_TS, 2, 1492);
        assert!(!plans.is_empty());
        let (plan_id, plan_text) = &plans[0];
        assert!(history.complete_observation_search(
            "observed.example",
            endpoint,
            control::SHAPE_ECH_TS,
            2,
            plan_id,
            plan_text,
            now + 30,
        ));
        assert!(history.observations.is_empty());
        assert_eq!(history.records.len(), 1);
        assert_eq!(history.records[0].shape, control::SHAPE_ECH_TS);
        let catalog = Catalog::default();
        let selected = r2o_volume_network_plan_with_history(
            &catalog,
            Some(&history),
            "neighbour.example",
            "198.51.100.20:443".parse().unwrap(),
            now + 31,
        )
        .expect("ECH-запись должна переноситься на соседний адрес");
        assert_eq!(selected.shape, control::SHAPE_ECH_TS);
        assert!(selected.verified);
    }

    #[test]
    fn observation_failures_back_off_and_expire() {
        let now = 1_000_000;
        let endpoint: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let mut history = R2oVolumeNetworkHistory::default();
        assert!(history.observe_volume_evidence(
            "observed.example",
            endpoint,
            control::SHAPE_MODERN,
            2,
            "/",
            16,
            now,
        ));
        assert_eq!(history.pending_observations(now).len(), 1);
        assert!(history.begin_observation_search(
            "observed.example",
            endpoint,
            control::SHAPE_MODERN,
            now + 1,
        ));
        assert!(history.pending_observations(now + 30).is_empty());
        assert_eq!(history.pending_observations(now + 31).len(), 1);
        assert!(history.fail_observation_search(
            "observed.example",
            endpoint,
            control::SHAPE_MODERN,
            now + 2,
        ));
        assert_eq!(
            history.observations[0].cursor, 0,
            "неуспех без сгенерированных индексов не двигает курсор"
        );
        assert!(history.pending_observations(now + 61).is_empty());
        assert_eq!(history.pending_observations(now + 62).len(), 1);
        for attempt in 1..R2O_VOLUME_NETWORK_OBSERVATION_MAX_FAILURES {
            assert!(history.begin_observation_search(
                "observed.example",
                endpoint,
                control::SHAPE_MODERN,
                now + 100 + i64::from(attempt),
            ));
            assert!(history.fail_observation_search(
                "observed.example",
                endpoint,
                control::SHAPE_MODERN,
                now + 100 + i64::from(attempt),
            ));
        }
        assert_eq!(
            history.observations[0].failures,
            R2O_VOLUME_NETWORK_OBSERVATION_MAX_FAILURES
        );
        assert!(history.pending_observations(now + 10_000).is_empty());
        assert!(
            !history.prune_observations(now + R2O_VOLUME_NETWORK_OBSERVATION_TOMBSTONE_SECS + 1)
        );
        assert!(history.prune_observations(now + R2O_VOLUME_NETWORK_TTL_SECS + 1));
        assert!(history.observations.is_empty());
    }

    #[test]
    fn observation_tombstone_restarts_only_after_proven_pause() {
        let now = 1_000_000;
        let endpoint: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let mut history = R2oVolumeNetworkHistory::default();
        assert!(history.observe_volume_evidence(
            "observed.example",
            endpoint,
            control::SHAPE_MODERN,
            2,
            "/",
            16,
            now,
        ));
        for attempt in 0..R2O_VOLUME_NETWORK_OBSERVATION_MAX_FAILURES {
            assert!(history.begin_observation_search(
                "observed.example",
                endpoint,
                control::SHAPE_MODERN,
                now + i64::from(attempt) + 1,
            ));
            assert!(history.fail_observation_search(
                "observed.example",
                endpoint,
                control::SHAPE_MODERN,
                now + i64::from(attempt) + 1,
            ));
        }
        let later = now
            + R2O_VOLUME_NETWORK_OBSERVATION_MAX_FAILURES as i64
            + R2O_VOLUME_NETWORK_OBSERVATION_TOMBSTONE_SECS
            + 10;
        assert!(history.observe_client_stall(
            "observed.example",
            endpoint,
            control::SHAPE_MODERN,
            2,
            "/",
            16,
            later,
            false,
        ));
        assert!(history.pending_observations(later).is_empty());
        let after_pause = later + 10;
        assert!(history.observe_volume_evidence(
            "observed.example",
            endpoint,
            control::SHAPE_MODERN,
            2,
            "/asset.css",
            20,
            after_pause,
        ));
        assert_eq!(history.observations[0].failures, 0);
        assert_eq!(history.observations[0].cursor, 0);
        assert_eq!(history.observations[0].probe_path, "/asset.css");
        assert_eq!(history.pending_observations(after_pause).len(), 1);
    }

    #[test]
    fn unproven_observation_expires_without_search() {
        let now = 1_000_000;
        let endpoint: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let mut history = R2oVolumeNetworkHistory::default();
        assert!(history.observe_client_stall(
            "observed.example",
            endpoint,
            control::SHAPE_MODERN,
            2,
            "/",
            16,
            now,
            false,
        ));
        assert!(history.pending_observations(now).is_empty());
        assert!(!history.prune_observations(now + R2O_VOLUME_NETWORK_OBSERVATION_TOMBSTONE_SECS));
        assert!(
            history.prune_observations(now + R2O_VOLUME_NETWORK_OBSERVATION_TOMBSTONE_SECS + 1)
        );
        assert!(history.observations.is_empty());
    }

    #[test]
    fn network_plan_candidates_are_valid_for_all_shapes_including_ech() {
        for shape in [
            control::SHAPE_MODERN,
            control::SHAPE_LEGACY,
            control::SHAPE_ECH_TCP,
            control::SHAPE_ECH_TS,
        ] {
            let plans = r2o_volume_network_plan_candidates(4, shape, 2, 1492);
            assert_eq!(plans.len(), 10, "shape {shape}");
            let mut ids = std::collections::HashSet::new();
            for (id, text) in plans {
                assert!(text.contains("poison 1 md5"));
                assert!(!text.contains("input tls-sni"));
                if shape != control::SHAPE_LEGACY {
                    assert!(text.contains("tlsmod=rnd,dupsid"));
                }
                let compiled = crate::plan_text::compile_plan(&text).unwrap();
                let plan = compiled.plan();
                let compiled_id: String =
                    plan.id.iter().map(|byte| format!("{byte:02x}")).collect();
                assert_eq!(id, compiled_id);
                assert!(ids.insert(id));
                r2o_datapath::engine::validate_runtime_plan(plan).unwrap();
            }
        }
        assert!(r2o_volume_network_plan_candidates(5, control::SHAPE_ECH_TCP, 2, 0).is_empty());
        assert!(r2o_volume_network_plan_candidates(4, control::SHAPE_ECH_TCP, 2, 64).is_empty());
        let v4 = r2o_volume_network_plan_candidates(4, control::SHAPE_MODERN, 2, 1492);
        let v6 = r2o_volume_network_plan_candidates(6, control::SHAPE_MODERN, 2, 1492);
        assert_eq!(v6.len(), 10);
        assert_ne!(v4[0].0, v6[0].0);
    }

    #[test]
    fn catalog_index_merge_caps_history_without_false_changes() {
        let now = 1_000_000;
        let mut catalog = Catalog::default();
        for index in 0..70_u32 {
            let plan_id = format!("{:032x}", index + 1);
            let endpoint =
                SocketAddr::from((std::net::Ipv4Addr::from(0xc633_6400_u32 + index + 1), 443));
            let host = format!("h{index}.example");
            catalog.boxes.push(BoxRecord {
                id: format!("volume-{index}").into(),
                created: now + i64::from(index),
                updated: now + i64::from(index),
                fingerprint: Fingerprint {
                    method: 1,
                    signals: vec![Signal {
                        kind: "rx-volume".into(),
                        volume: 16,
                        seen: 1,
                        ..Default::default()
                    }],
                },
                plans: vec![Plan {
                    id: plan_id.clone().into(),
                    proto: "tls".into(),
                    text: format!(
                        "r2o-plan 1 14\nid {plan_id}\nproto tcp tls\nwire detect-tcp-v1\ninput tls-sni\nsegment 1400\nsplit sni_middle +0\norder forward\n"
                    )
                    .into(),
                    added: now,
                    successes: 1,
                    enabled: true,
                }],
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: host.into(),
                    plan_id: plan_id.into(),
                    level: 5,
                    confirmed: now + i64::from(index),
                    successes: 1,
                    enabled: true,
                    port: 443,
                    endpoint: endpoint.to_string().into(),
                    transport: 6,
                    family: 4,
                    shape: control::SHAPE_MODERN,
                    tcp_profile: 2,
                    ..Default::default()
                }],
            });
        }
        let index = R2oVolumeNetworkCatalogIndex::from_catalog(&catalog);
        assert_eq!(index.len(), 70);
        assert!(index.has_exact_binding("H0.EXAMPLE", "198.51.100.1:443".parse().unwrap()));
        assert!(!index.has_exact_binding("H0.EXAMPLE", "198.51.100.1:8443".parse().unwrap()));
        assert!(!index.has_exact_binding("H0.EXAMPLE", "[2001:db8::1]:443".parse().unwrap()));
        assert!(!index.has_exact_binding("other.example", "198.51.100.1:443".parse().unwrap()));
        let mut history = R2oVolumeNetworkHistory::default();
        assert!(history.merge_catalog_index(&index, now));
        assert_eq!(history.records.len(), R2O_VOLUME_NETWORK_HISTORY_CAP);
        assert!(!history.merge_catalog_index(&index, now + 1));
        assert!(!history.merge_catalog(&catalog, now + 2));
    }

    #[test]
    fn active_prefixes_are_limited_to_confirmed_networks() {
        let now = 1_000_000;
        let mut history = R2oVolumeNetworkHistory::default();
        for (host, endpoint) in [
            ("one.example", "198.51.100.10:443"),
            ("two.example", "198.51.100.20:443"),
            ("three.example", "198.51.101.10:443"),
            ("six-a.example", "[2001:db8:1::10]:443"),
            ("six-b.example", "[2001:db8:1::20]:443"),
            ("six-c.example", "[2001:db8:2::10]:443"),
        ] {
            assert!(history.observe_volume_evidence(
                host,
                endpoint.parse().unwrap(),
                control::SHAPE_MODERN,
                2,
                "/",
                16,
                now,
            ));
            let endpoint = endpoint.parse::<SocketAddr>().unwrap();
            let plans = r2o_volume_network_plan_candidates(
                if endpoint.is_ipv4() { 4 } else { 6 },
                control::SHAPE_MODERN,
                2,
                0,
            );
            assert!(history.complete_observation_search(
                host,
                endpoint,
                control::SHAPE_MODERN,
                2,
                &plans[0].0,
                &plans[0].1,
                now + 1,
            ));
        }
        let prefixes = history.active_prefixes(now + 2);
        assert!(prefixes.contains(&("198.51.100.0".parse().unwrap(), 24)));
        assert!(prefixes.contains(&("198.51.101.0".parse().unwrap(), 24)));
        assert!(prefixes.contains(&("2001:db8:1::".parse().unwrap(), 48)));
        assert!(prefixes.contains(&("2001:db8:2::".parse().unwrap(), 48)));
        assert_eq!(prefixes.len(), 4);
        assert!(
            history
                .active_prefixes(now + 2 + R2O_VOLUME_NETWORK_TTL_SECS + 1)
                .is_empty()
        );
    }

    #[test]
    fn new_neighbour_plan_is_not_same_target() {
        let now = 1_000_000;
        let catalog = catalog(16, "198.51.100.10:443", now);
        let mut history = R2oVolumeNetworkHistory::default();
        assert!(history.merge_catalog(&catalog, now));
        let neighbour = r2o_volume_network_plan_with_history(
            &catalog,
            Some(&history),
            "new.example",
            "198.51.100.20:443".parse().unwrap(),
            now + 1,
        )
        .unwrap();
        assert!(neighbour.verified);
        assert!(!neighbour.same_target);
        let same = r2o_volume_network_plan_with_history(
            &Catalog::default(),
            Some(&history),
            "measured.example",
            "198.51.100.10:443".parse().unwrap(),
            now + 1,
        )
        .unwrap();
        assert!(same.same_target);
    }

    #[test]
    fn history_roundtrips_observations_and_loads_legacy_file() {
        let now = 1_000_000;
        let mut history = R2oVolumeNetworkHistory::default();
        assert!(history.observe_volume_evidence(
            "observed.example",
            "198.51.100.10:443".parse().unwrap(),
            control::SHAPE_ECH_TS,
            2,
            "/asset.css",
            16,
            now,
        ));
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "r2o-volume-network-{}-{unique}.json",
            std::process::id()
        ));
        history.save(&path).unwrap();
        assert_eq!(R2oVolumeNetworkHistory::load(&path), history);
        std::fs::write(&path, b"{\"records\":[]}").unwrap();
        let legacy = R2oVolumeNetworkHistory::load(&path);
        assert!(legacy.records.is_empty());
        assert!(legacy.observations.is_empty());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn volume_history_scope_does_not_transfer_between_networks() {
        assert!(volume_network_scope_fits(0, 42));
        assert!(volume_network_scope_fits(42, 42));
        assert!(!volume_network_scope_fits(41, 42));
        assert!(!volume_network_scope_fits(42, 0));
        let now = 1_000_000;
        let endpoint: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let mut history = R2oVolumeNetworkHistory::default();
        assert!(history.observe_volume_evidence(
            "scope.example",
            endpoint,
            control::SHAPE_MODERN,
            2,
            "/",
            16,
            now,
        ));
        let plans = r2o_volume_network_plan_candidates(4, control::SHAPE_MODERN, 2, 0);
        assert!(history.complete_observation_search(
            "scope.example",
            endpoint,
            control::SHAPE_MODERN,
            2,
            &plans[0].0,
            &plans[0].1,
            now + 1,
        ));
        let current = r2o_network_id_for_ip(endpoint.ip());
        if current != 0 {
            history.records[0].network_id = current;
            assert!(
                select_plan_indexed(
                    &R2oVolumeNetworkCatalogIndex::default(),
                    Some(&history),
                    "scope.example",
                    endpoint,
                    None,
                    None,
                    now + 10,
                    false,
                    None,
                )
                .is_some()
            );
            history.records[0].network_id = current.wrapping_add(1);
            assert!(
                select_plan_indexed(
                    &R2oVolumeNetworkCatalogIndex::default(),
                    Some(&history),
                    "scope.example",
                    endpoint,
                    None,
                    None,
                    now + 10,
                    false,
                    None,
                )
                .is_none(),
                "подтверждение из другой сети не выбирается"
            );
        }
    }

    #[test]
    fn unknown_network_marker_neither_activates_nor_transfers_state() {
        use crate::network_scope::R2O_NETWORK_ID_UNKNOWN;

        assert!(volume_network_scope_fits(0, 42));
        assert!(volume_network_scope_fits(0, R2O_NETWORK_ID_UNKNOWN));
        assert!(volume_network_scope_fits(42, 42));
        assert!(!volume_network_scope_fits(41, 42));
        assert!(!volume_network_scope_fits(42, 0));
        assert!(!volume_network_scope_fits(42, R2O_NETWORK_ID_UNKNOWN));
        assert!(!volume_network_scope_fits(
            R2O_NETWORK_ID_UNKNOWN,
            R2O_NETWORK_ID_UNKNOWN
        ));
        assert!(!volume_network_scope_fits(R2O_NETWORK_ID_UNKNOWN, 42));

        let now = 1_000_000;
        let catalog = catalog(16, "198.51.100.10:443", now);
        let mut history = R2oVolumeNetworkHistory::default();
        assert!(history.merge_catalog(&catalog, now));
        assert_eq!(history.records.len(), 1);
        let current = history.records[0].network_id;
        assert_ne!(current, 0);
        assert_ne!(current, R2O_NETWORK_ID_UNKNOWN);
        assert!(history.has_fresh_records(now + 1));
        assert!(!history.active_prefixes(now + 1).is_empty());
        assert_eq!(history.refresh_due(now + 1).len(), 1);

        let endpoint: SocketAddr = "198.51.100.20:443".parse().unwrap();
        let select_history = |history: &R2oVolumeNetworkHistory| {
            select_plan_indexed(
                &R2oVolumeNetworkCatalogIndex::default(),
                Some(history),
                "new.example",
                endpoint,
                None,
                None,
                now + 10,
                false,
                None,
            )
            .is_some()
        };

        let other = current.wrapping_add(1);
        history.records[0].network_id = other;
        assert!(!history.has_fresh_records(now + 1));
        assert!(history.active_prefixes(now + 1).is_empty());
        assert!(history.refresh_due(now + 1).is_empty());
        assert!(!select_history(&history));

        history.records[0].network_id = R2O_NETWORK_ID_UNKNOWN;
        assert!(!history.has_fresh_records(now + 1));
        assert!(history.active_prefixes(now + 1).is_empty());
        assert!(history.refresh_due(now + 1).is_empty());
        assert!(!select_history(&history));

        history.records[0].network_id = 0;
        assert!(history.has_fresh_records(now + 1));
        assert!(!history.active_prefixes(now + 1).is_empty());
        assert!(history.refresh_due(now + 1).len() == 1);
        assert!(select_history(&history), "старый state с нулём совместим");
    }

    #[test]
    fn catalog_merge_and_index_keep_unknown_and_other_network_scoped() {
        use crate::network_scope::R2O_NETWORK_ID_UNKNOWN;

        let now = 1_000_000;
        let catalog = catalog(16, "198.51.100.10:443", now);
        let mut history = R2oVolumeNetworkHistory::default();
        assert!(history.merge_catalog(&catalog, now));
        let current = history.records[0].network_id;
        assert_ne!(current, 0);
        assert_ne!(current, R2O_NETWORK_ID_UNKNOWN);

        let mut other_index = R2oVolumeNetworkCatalogIndex::from_catalog(&catalog);
        let other = current.wrapping_add(1);
        other_index.sources[0].key.network_id = other;
        assert!(!other_index.has_unknown_network_ids());
        assert!(history.merge_catalog_index(&other_index, now + 1));
        assert_eq!(history.records.len(), 2);
        assert!(
            history
                .records
                .iter()
                .any(|record| record.network_id == current)
        );
        assert!(
            history
                .records
                .iter()
                .any(|record| record.network_id == other)
        );
        assert!(
            !history.merge_catalog_index(&other_index, now + 2),
            "повторное слияние не дублирует запись другой сети"
        );

        let mut unknown_index = R2oVolumeNetworkCatalogIndex::from_catalog(&catalog);
        unknown_index.sources[0].key.network_id = R2O_NETWORK_ID_UNKNOWN;
        assert!(
            unknown_index.has_unknown_network_ids(),
            "неизвестную сеть нельзя фиксировать в индексе"
        );
    }

    #[test]
    fn pending_network_observation_survives_cold_cache_and_checks_generation() {
        use crate::network_scope::r2o_network_scope_set_test_override;

        let now = 1_000_000;
        let endpoint: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let known = 0x1234_5678_9abc_def1;
        r2o_network_scope_set_test_override(Some(R2O_NETWORK_ID_UNKNOWN));
        let mut history = R2oVolumeNetworkHistory::default();
        assert!(history.observe_volume_evidence(
            "cold.example",
            endpoint,
            control::SHAPE_MODERN,
            2,
            "/",
            16,
            now,
        ));
        assert!(history.observations.is_empty());
        assert!(history.has_pending_network());
        assert_eq!(history.pending_network.len(), 1);
        assert!(history.pending_observations(now).is_empty());
        r2o_network_scope_set_test_override(Some(known));
        let pending = history.pending_observations(now);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].network_id, known);
        assert!(!history.has_pending_network());

        r2o_network_scope_set_test_override(Some(R2O_NETWORK_ID_UNKNOWN));
        assert!(history.observe_volume_evidence(
            "other.example",
            endpoint,
            control::SHAPE_MODERN,
            2,
            "/",
            16,
            now + 10,
        ));
        let generation = crate::route_scope::r2o_route_scope_generation();
        history.pending_network[0].generation = generation.wrapping_add(1);
        r2o_network_scope_set_test_override(Some(known));
        assert!(history.resolve_pending_network_at(now + 10));
        assert!(!history.has_pending_network());
        assert!(
            history
                .observations
                .iter()
                .all(|observation| observation.host != "other.example"),
            "наблюдение другого поколения WAN не переносится"
        );
        r2o_network_scope_set_test_override(None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pending_network_observation_real_cache_unknown_to_known_checks_ttl_and_scope() {
        use crate::network_scope::{R2O_NETWORK_ID_UNKNOWN, r2o_network_scope_test_seed_cache};

        let endpoint: SocketAddr = "198.51.100.212:443".parse().unwrap();
        let ip = endpoint.ip();
        let known = 0x5555_6666_7777_8888;
        let now = 1_000_000;
        r2o_network_scope_test_seed_cache(ip, R2O_NETWORK_ID_UNKNOWN);
        let mut history = R2oVolumeNetworkHistory::default();
        assert!(history.observe_volume_evidence(
            "real-volume.example",
            endpoint,
            control::SHAPE_MODERN,
            2,
            "/",
            16,
            now,
        ));
        assert!(history.observations.is_empty());
        assert_eq!(history.pending_network.len(), 1);
        assert!(
            !history.resolve_pending_network_at(now),
            "пока сеть неизвестна, очередь сохраняется без изменений"
        );
        assert_eq!(history.pending_network.len(), 1);
        r2o_network_scope_test_seed_cache(ip, known);
        assert!(history.resolve_pending_network_at(now + 1));
        assert!(!history.has_pending_network());
        assert_eq!(history.observations.len(), 1);
        assert_eq!(history.observations[0].network_id, known);

        // TTL: просроченное наблюдение не переносится в новую сеть.
        r2o_network_scope_test_seed_cache(ip, R2O_NETWORK_ID_UNKNOWN);
        assert!(history.observe_volume_evidence(
            "expired-volume.example",
            endpoint,
            control::SHAPE_MODERN,
            2,
            "/",
            16,
            now + 10,
        ));
        r2o_network_scope_test_seed_cache(ip, known);
        assert!(history.resolve_pending_network_at(now + 10 + R2O_VOLUME_NETWORK_TTL_SECS + 1));
        assert!(!history.has_pending_network());
        assert!(
            history
                .observations
                .iter()
                .all(|observation| observation.host != "expired-volume.example")
        );

        // Чужое поколение и неверная область endpoint отбрасываются.
        r2o_network_scope_test_seed_cache(ip, R2O_NETWORK_ID_UNKNOWN);
        assert!(history.observe_volume_evidence(
            "stale-volume.example",
            endpoint,
            control::SHAPE_MODERN,
            2,
            "/",
            16,
            now + 20,
        ));
        let generation = crate::route_scope::r2o_route_scope_generation();
        history.pending_network[0].generation = generation.wrapping_add(1);
        r2o_network_scope_test_seed_cache(ip, R2O_NETWORK_ID_UNKNOWN);
        assert!(history.observe_volume_evidence(
            "bad-scope-volume.example",
            endpoint,
            control::SHAPE_MODERN,
            2,
            "/",
            16,
            now + 20,
        ));
        if let Some(last) = history.pending_network.back_mut() {
            last.endpoint.set_port(8443);
        }
        r2o_network_scope_test_seed_cache(ip, known);
        assert!(history.resolve_pending_network_at(now + 21));
        assert!(!history.has_pending_network());
        assert!(
            history
                .observations
                .iter()
                .all(|observation| observation.host != "stale-volume.example"
                    && observation.host != "bad-scope-volume.example")
        );
    }

    #[test]
    fn existing_volume_record_is_not_reused_for_another_network() {
        use crate::network_scope::r2o_network_scope_set_test_override;

        let now = 1_000_000;
        let catalog = catalog(16, "198.51.100.10:443", now);
        let current = 0x1234_5678_9abc_def1;
        r2o_network_scope_set_test_override(Some(current));
        let mut history = R2oVolumeNetworkHistory::default();
        assert!(history.merge_catalog(&catalog, now));
        assert_eq!(history.records.len(), 1);
        r2o_network_scope_set_test_override(Some(current.wrapping_add(1)));
        assert!(history.observe_volume_evidence(
            "measured.example",
            "198.51.100.10:443".parse().unwrap(),
            control::SHAPE_MODERN,
            2,
            "/",
            16,
            now + 1,
        ));
        assert!(
            history
                .observations
                .iter()
                .any(|observation| observation.host == "measured.example"),
            "запись другой сети не подавляет наблюдение текущей"
        );
        r2o_network_scope_set_test_override(None);
    }

    #[test]
    fn legacy_zero_boundary_fields_stay_compact_in_state() {
        let record: R2oVolumeNetworkRecord = serde_json::from_str(
            r#"{"host":"old.example","endpoint":"198.51.100.1:443","volume_kb":16}"#,
        )
        .unwrap();
        assert_eq!(
            (record.volume_domain, record.cut_bytes, record.range_bytes),
            (0, 0, 0)
        );
        assert_eq!(record.network_id, 0);
        let encoded = serde_json::to_string(&record).unwrap();
        assert!(!encoded.contains("volume_domain"));
        assert!(!encoded.contains("cut_bytes"));
        assert!(!encoded.contains("range_bytes"));
        assert!(!encoded.contains("network_id"));
        let known = R2oVolumeNetworkRecord {
            volume_domain: 2,
            cut_bytes: 17_000,
            range_bytes: 24_576,
            ..record
        };
        let encoded = serde_json::to_string(&known).unwrap();
        assert!(encoded.contains("\"volume_domain\":2"));
        assert!(encoded.contains("\"cut_bytes\":17000"));
        let back: R2oVolumeNetworkRecord = serde_json::from_str(&encoded).unwrap();
        assert_eq!(
            (back.volume_domain, back.cut_bytes, back.range_bytes),
            (2, 17_000, 24_576)
        );
    }
}
