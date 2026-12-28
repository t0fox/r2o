//! Сетевая память и ранний выбор плана для небольших объёмных обрывов.
//!
//! Каталог R2O хранит планы и границу обрыва для уже измеренных целей. Если
//! новая цель ещё не имеет своей привязки, но её адрес относится к той же
//! сети (`/24` для IPv4, `/48` для IPv6) или к той же автономной системе из
//! необязательной базы `ip2asn-combined.tsv`, ранняя подготовка TCP может
//! проверить знакомый план на этом SYN до ClientHello. Подтверждённые записи
//! хранятся в ограниченной истории и периодически перепроверяются фоном.

use crate::catalog::{Binding, BoxRecord, Catalog, Plan, Signal};
use r2o_core::control;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const R2O_VOLUME_NETWORK_MAX_KB: i32 = 64;
pub const R2O_VOLUME_NETWORK_TARGET_KB: i32 = 16;
pub const R2O_VOLUME_NETWORK_TTL_SECS: i64 = 6 * 3600;
pub const R2O_VOLUME_NETWORK_HISTORY_CAP: usize = 64;
pub const R2O_VOLUME_NETWORK_RETRY_BASE_SECS: i64 = 10 * 60;

const VOLUME_SIGNAL_KINDS: [&str; 3] = ["volume", "rx-volume", "rx-volume-wire"];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oVolumeNetworkPlan {
    pub plan_id: String,
    pub plan_text: String,
    pub shape: u8,
    pub tcp_profile: u8,
    pub volume_kb: i32,
    pub matched_asn: bool,
    /// План уже хранится в сетевой истории и проверен HTTPS-пробой,
    /// поэтому его можно назначить новому адресу без отдельной пробы.
    pub verified: bool,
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
    pub confirmed: i64,
    pub checked: i64,
    pub failures: u8,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default)]
pub struct R2oVolumeNetworkHistory {
    pub records: Vec<R2oVolumeNetworkRecord>,
}

struct VolumeSource {
    host: String,
    endpoint: SocketAddr,
    family: u8,
    shape: u8,
    tcp_profile: u8,
    probe_path: String,
    plan_id: String,
    plan_text: String,
    volume_kb: i32,
    confirmed: i64,
    failures: u8,
    verified: bool,
}

static ASN_DATABASE: OnceLock<Option<asn_db2::Database>> = OnceLock::new();

fn asn_database_path() -> PathBuf {
    if let Some(path) = std::env::var_os("R2O_ASN_DB").filter(|value| !value.is_empty()) {
        return PathBuf::from(path);
    }
    let state = std::env::var_os("STATE_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("R2O_DIR")
                .filter(|value| !value.is_empty())
                .map(|root| PathBuf::from(root).join("state"))
        })
        .unwrap_or_else(|| PathBuf::from("/opt/r2o/state"));
    state.join("ip2asn-combined.tsv")
}

fn asn_database() -> Option<&'static asn_db2::Database> {
    ASN_DATABASE
        .get_or_init(|| {
            let path = asn_database_path();
            let explicit = std::env::var_os("R2O_ASN_DB").is_some();
            let file = match File::open(&path) {
                Ok(file) => file,
                Err(error) => {
                    if explicit {
                        eprintln!(
                            "r2o-controller: база ASN {} не открыта: {error}",
                            path.display()
                        );
                    }
                    return None;
                }
            };
            match asn_db2::Database::from_reader(BufReader::new(file)) {
                Ok(database) => Some(database),
                Err(error) => {
                    eprintln!(
                        "r2o-controller: база ASN {} не разобрана: {error}",
                        path.display()
                    );
                    None
                }
            }
        })
        .as_ref()
}

fn asn_number(database: Option<&asn_db2::Database>, address: IpAddr) -> Option<u32> {
    let entry = database?.lookup(address)?;
    let asn = match entry {
        asn_db2::IpEntry::V4(entry) => entry.as_number,
        asn_db2::IpEntry::V6(entry) => entry.as_number,
    };
    (asn != 0).then_some(asn)
}

fn same_neighbourhood(first: IpAddr, second: IpAddr) -> bool {
    match (first, second) {
        (IpAddr::V4(first), IpAddr::V4(second)) => first.octets()[..3] == second.octets()[..3],
        (IpAddr::V6(first), IpAddr::V6(second)) => first.octets()[..6] == second.octets()[..6],
        _ => false,
    }
}

fn volume_cut_kb(signals: &[Signal]) -> Option<i32> {
    signals
        .iter()
        .filter(|signal| {
            VOLUME_SIGNAL_KINDS.contains(&signal.kind.as_str())
                && signal.volume > 0
                && signal.volume <= R2O_VOLUME_NETWORK_MAX_KB
        })
        .map(|signal| signal.volume)
        .min_by_key(|volume| volume.abs_diff(R2O_VOLUME_NETWORK_TARGET_KB))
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
    let base = control::r2o_link_shape_tcp_base(shape);
    if !matches!(base, control::SHAPE_MODERN | control::SHAPE_LEGACY) {
        return None;
    }
    Some(if shape == 0 {
        control::SHAPE_MODERN
    } else {
        shape
    })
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

fn has_exact_binding(catalog: &Catalog, host: &str, endpoint: SocketAddr, family: u8) -> bool {
    catalog.boxes.iter().any(|record| {
        record.bindings.iter().any(|binding| {
            binding.enabled
                && binding.level >= 3
                && !binding.plan_id.is_empty()
                && binding_transport(binding) == 6
                && binding_family(binding) == family
                && (binding.port == 0 || binding.port == endpoint.port())
                && ((binding.kind == "name" && binding.target.eq_ignore_ascii_case(host))
                    || (binding.kind == "addr"
                        && binding
                            .target
                            .parse::<IpAddr>()
                            .is_ok_and(|address| address == endpoint.ip())))
        })
    })
}

fn matching_plan<'a>(record: &'a BoxRecord, binding: &Binding) -> Option<&'a Plan> {
    record
        .plans
        .iter()
        .find(|plan| plan.id == binding.plan_id && plan.enabled && plan.proto == "tls")
}

fn catalog_sources(catalog: &Catalog) -> Vec<VolumeSource> {
    let mut sources = Vec::new();
    for record in &catalog.boxes {
        let Some(volume_kb) = volume_cut_kb(&record.fingerprint.signals) else {
            continue;
        };
        for binding in &record.bindings {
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
            let host = if binding.kind == "name" {
                binding.target.to_string()
            } else {
                String::new()
            };
            sources.push(VolumeSource {
                host,
                endpoint,
                family: binding_family(binding),
                shape,
                tcp_profile: binding.tcp_profile,
                probe_path: binding.probe_path.to_string(),
                plan_id: plan.id.to_string(),
                plan_text: plan.text.to_string(),
                volume_kb,
                confirmed: binding.confirmed,
                failures: 0,
                verified: false,
            });
        }
    }
    sources
}

fn history_sources(history: Option<&R2oVolumeNetworkHistory>, now_secs: i64) -> Vec<VolumeSource> {
    let Some(history) = history else {
        return Vec::new();
    };
    history
        .records
        .iter()
        .filter_map(|record| {
            if record.failures >= 3
                || record.confirmed <= 0
                || now_secs <= 0
                || now_secs.saturating_sub(record.confirmed) > R2O_VOLUME_NETWORK_TTL_SECS
                || record.plan_id.is_empty()
                || record.plan_text.is_empty()
            {
                return None;
            }
            let endpoint = record.endpoint.parse::<SocketAddr>().ok()?;
            let family = if endpoint.is_ipv4() { 4 } else { 6 };
            if record.family != 0 && record.family != family {
                return None;
            }
            let shape = tcp_shape(record.shape)?;
            Some(VolumeSource {
                host: record.host.clone(),
                endpoint,
                family,
                shape,
                tcp_profile: record.tcp_profile,
                probe_path: record.probe_path.clone(),
                plan_id: record.plan_id.clone(),
                plan_text: record.plan_text.clone(),
                volume_kb: record.volume_kb,
                confirmed: record.confirmed,
                failures: record.failures,
                verified: true,
            })
        })
        .collect()
}

fn select_plan(
    catalog: &Catalog,
    history: Option<&R2oVolumeNetworkHistory>,
    host: &str,
    endpoint: SocketAddr,
    now_secs: i64,
    asn_database: Option<&asn_db2::Database>,
) -> Option<R2oVolumeNetworkPlan> {
    let family = if endpoint.is_ipv4() { 4 } else { 6 };
    if has_exact_binding(catalog, host, endpoint, family) {
        return None;
    }
    let destination_asn = asn_number(asn_database, endpoint.ip());
    let suppressed: HashSet<(SocketAddr, String)> = history
        .map(|history| {
            history
                .records
                .iter()
                .filter(|record| record.failures >= 3)
                .filter_map(|record| {
                    Some((
                        record.endpoint.parse::<SocketAddr>().ok()?,
                        record.plan_id.clone(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    let mut sources = history_sources(history, now_secs);
    sources.extend(catalog_sources(catalog));
    let mut best: Option<((u8, u8, i32, i64, i32), R2oVolumeNetworkPlan)> = None;
    let mut seen = HashSet::new();
    for source in sources {
        let key = (source.endpoint, source.plan_id.clone());
        if suppressed.contains(&key) || !seen.insert(key) {
            continue;
        }
        if source.family != family
            || source.endpoint.port() != endpoint.port()
            || source.confirmed <= 0
            || now_secs <= 0
            || now_secs.saturating_sub(source.confirmed) > R2O_VOLUME_NETWORK_TTL_SECS
        {
            continue;
        }
        let stored_asn = asn_number(asn_database, source.endpoint.ip());
        let matched_asn = matches!(
            (destination_asn, stored_asn),
            (Some(left), Some(right)) if left == right
        );
        let prefix = source.endpoint.is_ipv4() == endpoint.is_ipv4()
            && same_neighbourhood(endpoint.ip(), source.endpoint.ip());
        if !matched_asn && !prefix {
            continue;
        }
        let score = (
            u8::from(source.verified),
            if matched_asn { 2 } else { 1 },
            -(source.volume_kb.abs_diff(R2O_VOLUME_NETWORK_TARGET_KB) as i32),
            source.confirmed,
            -i32::from(source.failures),
        );
        let candidate = R2oVolumeNetworkPlan {
            plan_id: source.plan_id,
            plan_text: source.plan_text,
            shape: source.shape,
            tcp_profile: source.tcp_profile,
            volume_kb: source.volume_kb,
            matched_asn,
            verified: source.verified,
        };
        if best
            .as_ref()
            .is_none_or(|(best_score, _)| score > *best_score)
        {
            best = Some((score, candidate));
        }
    }
    best.map(|(_, plan)| plan)
}

/// Выбрать подтверждённый план небольшого объёмного обрыва для соседней сети.
pub fn r2o_volume_network_plan(
    catalog: &Catalog,
    host: &str,
    endpoint: SocketAddr,
    now_secs: i64,
) -> Option<R2oVolumeNetworkPlan> {
    select_plan(catalog, None, host, endpoint, now_secs, asn_database())
}

pub fn r2o_volume_network_plan_with_history(
    catalog: &Catalog,
    history: Option<&R2oVolumeNetworkHistory>,
    host: &str,
    endpoint: SocketAddr,
    now_secs: i64,
) -> Option<R2oVolumeNetworkPlan> {
    select_plan(catalog, history, host, endpoint, now_secs, asn_database())
}

impl R2oVolumeNetworkHistory {
    pub fn load(path: &Path) -> Self {
        let Ok(bytes) = fs::read(path) else {
            return Self::default();
        };
        let Ok(mut history) = serde_json::from_slice::<Self>(&bytes) else {
            return Self::default();
        };
        history.records.retain(|record| {
            !record.endpoint.is_empty()
                && !record.plan_id.is_empty()
                && !record.plan_text.is_empty()
                && record.failures <= 3
        });
        history.records.truncate(R2O_VOLUME_NETWORK_HISTORY_CAP);
        history
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let temp = path.with_extension("json.pending");
        let bytes = serde_json::to_vec(self).map_err(io::Error::other)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&temp, path)
    }

    /// Добавить в историю подтверждённые небольшие обрывы из каталога.
    pub fn merge_catalog(&mut self, catalog: &Catalog, _now_secs: i64) -> bool {
        let mut changed = false;
        for source in catalog_sources(catalog) {
            if source.host.is_empty() || source.host.parse::<IpAddr>().is_ok() {
                continue;
            }
            let key_endpoint = source.endpoint.to_string();
            if let Some(existing) = self
                .records
                .iter_mut()
                .find(|record| record.endpoint == key_endpoint && record.plan_id == source.plan_id)
            {
                if existing.plan_text != source.plan_text
                    || existing.shape != source.shape
                    || existing.tcp_profile != source.tcp_profile
                    || existing.probe_path != source.probe_path
                    || existing.volume_kb != source.volume_kb
                    || existing.host != source.host
                {
                    existing.plan_text = source.plan_text;
                    existing.shape = source.shape;
                    existing.tcp_profile = source.tcp_profile;
                    existing.probe_path = source.probe_path;
                    existing.volume_kb = source.volume_kb;
                    existing.host = source.host;
                    changed = true;
                }
                if source.confirmed > existing.confirmed {
                    existing.confirmed = source.confirmed;
                    changed = true;
                }
                continue;
            }
            self.records.push(R2oVolumeNetworkRecord {
                host: source.host,
                endpoint: key_endpoint,
                family: source.family,
                shape: source.shape,
                tcp_profile: source.tcp_profile,
                probe_path: source.probe_path,
                plan_id: source.plan_id,
                plan_text: source.plan_text,
                volume_kb: source.volume_kb,
                confirmed: source.confirmed,
                // Новый источник сразу попадает в очередь фоновой проверки.
                checked: 0,
                failures: 0,
            });
            changed = true;
        }
        if self.records.len() > R2O_VOLUME_NETWORK_HISTORY_CAP {
            self.records
                .sort_by_key(|record| std::cmp::Reverse(record.confirmed));
            self.records.truncate(R2O_VOLUME_NETWORK_HISTORY_CAP);
            changed = true;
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

    pub fn has_fresh_records(&self, now_secs: i64) -> bool {
        !history_sources(Some(self), now_secs).is_empty()
    }

    pub fn finish_check(&mut self, endpoint: &str, plan_id: &str, now_secs: i64, ok: bool) -> bool {
        let Some(index) = self
            .records
            .iter()
            .position(|record| record.endpoint == endpoint && record.plan_id == plan_id)
        else {
            return false;
        };
        if ok {
            let record = &mut self.records[index];
            record.checked = now_secs;
            record.confirmed = now_secs;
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
        let database = asn_db2::Database::from_reader(std::io::Cursor::new(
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
}
