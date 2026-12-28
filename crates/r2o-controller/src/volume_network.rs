//! Перенос подтверждённого объёмного обрыва около 16 КБ на соседние адреса сети.
//!
//! Каталог R2O хранит планы и границу обрыва для уже измеренных целей. Если
//! новая цель ещё не имеет своей привязки, но её адрес относится к той же
//! сети (`/24` для IPv4, `/48` для IPv6) или к той же автономной системе из
//! необязательной базы `ip2asn-combined.tsv`, ранняя подготовка TCP может
//! проверить знакомый план на этом SYN до ClientHello.

use crate::catalog::{Binding, Catalog, Plan};
use r2o_core::control;
use std::fs::File;
use std::io::BufReader;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::OnceLock;

pub const R2O_VOLUME_NETWORK_MAX_KB: i32 = 64;
pub const R2O_VOLUME_NETWORK_TARGET_KB: i32 = 16;
pub const R2O_VOLUME_NETWORK_TTL_SECS: i64 = 6 * 3600;

const VOLUME_SIGNAL_KINDS: [&str; 3] = ["volume", "rx-volume", "rx-volume-wire"];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oVolumeNetworkPlan {
    pub plan_id: String,
    pub plan_text: String,
    pub shape: u8,
    pub tcp_profile: u8,
    pub volume_kb: i32,
    pub matched_asn: bool,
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

fn volume_cut_kb(box_signals: &[crate::catalog::Signal]) -> Option<i32> {
    box_signals
        .iter()
        .filter(|signal| {
            VOLUME_SIGNAL_KINDS.contains(&signal.kind.as_str())
                && signal.volume > 0
                && signal.volume <= R2O_VOLUME_NETWORK_MAX_KB
        })
        .map(|signal| signal.volume)
        .min_by_key(|volume| volume.abs_diff(R2O_VOLUME_NETWORK_TARGET_KB))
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

fn tcp_shape(binding: &Binding) -> Option<u8> {
    let base = control::r2o_link_shape_tcp_base(binding.shape);
    if !matches!(base, control::SHAPE_MODERN | control::SHAPE_LEGACY) {
        return None;
    }
    Some(if binding.shape == 0 {
        control::SHAPE_MODERN
    } else {
        binding.shape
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

fn matching_plan<'a>(record: &'a crate::catalog::BoxRecord, binding: &Binding) -> Option<&'a Plan> {
    record
        .plans
        .iter()
        .find(|plan| plan.id == binding.plan_id && plan.enabled && plan.proto == "tls")
}

/// Выбрать подтверждённый план небольшого объёмного обрыва для соседней сети.
pub fn r2o_volume_network_plan(
    catalog: &Catalog,
    host: &str,
    endpoint: SocketAddr,
    now_secs: i64,
) -> Option<R2oVolumeNetworkPlan> {
    r2o_volume_network_plan_with_asn(catalog, host, endpoint, now_secs, asn_database())
}

fn r2o_volume_network_plan_with_asn(
    catalog: &Catalog,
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
    let mut best: Option<((u8, i32, i32, i64, i32), R2oVolumeNetworkPlan)> = None;
    for record in &catalog.boxes {
        let Some(volume_kb) = volume_cut_kb(&record.fingerprint.signals) else {
            continue;
        };
        for binding in &record.bindings {
            if !binding.enabled
                || binding.level < 3
                || binding_transport(binding) != 6
                || binding_family(binding) != family
                || (binding.port != 0 && binding.port != endpoint.port())
                || binding.confirmed <= 0
                || now_secs <= 0
                || now_secs.saturating_sub(binding.confirmed) > R2O_VOLUME_NETWORK_TTL_SECS
            {
                continue;
            }
            let Some(stored_endpoint) = binding_endpoint(binding) else {
                continue;
            };
            let stored_asn = asn_number(asn_database, stored_endpoint.ip());
            let matched_asn = matches!(
                (destination_asn, stored_asn),
                (Some(left), Some(right)) if left == right
            );
            let prefix = stored_endpoint.is_ipv4() == endpoint.is_ipv4()
                && same_neighbourhood(endpoint.ip(), stored_endpoint.ip());
            if !matched_asn && !prefix {
                continue;
            }
            let Some(shape) = tcp_shape(binding) else {
                continue;
            };
            let Some(plan) = matching_plan(record, binding) else {
                continue;
            };
            let score = (
                if matched_asn { 2 } else { 1 },
                binding.level,
                binding.successes.max(0),
                binding.confirmed,
                -(volume_kb.abs_diff(R2O_VOLUME_NETWORK_TARGET_KB) as i32),
            );
            let candidate = R2oVolumeNetworkPlan {
                plan_id: plan.id.to_string(),
                plan_text: plan.text.to_string(),
                shape,
                tcp_profile: binding.tcp_profile,
                volume_kb,
                matched_asn,
            };
            if best
                .as_ref()
                .is_none_or(|(best_score, _)| score > *best_score)
            {
                best = Some((score, candidate));
            }
        }
    }
    best.map(|(_, plan)| plan)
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
        let plan = r2o_volume_network_plan_with_asn(
            &catalog,
            "new.example",
            "198.51.100.20:443".parse().unwrap(),
            now + 30,
            None,
        )
        .expect("соседний адрес должен получить план");
        assert_eq!(plan.plan_id, "11111111111111111111111111111111");
        assert_eq!(plan.volume_kb, 16);
        assert_eq!(plan.shape, control::SHAPE_MODERN);
        assert!(!plan.matched_asn);
        assert!(
            r2o_volume_network_plan_with_asn(
                &catalog,
                "new.example",
                "198.51.101.20:443".parse().unwrap(),
                now + 30,
                None,
            )
            .is_none()
        );
    }

    #[test]
    fn large_and_expired_and_exact_entries_are_not_reused() {
        let now = 1_000_000;
        let endpoint: SocketAddr = "198.51.100.20:443".parse().unwrap();
        let large = catalog(512, "198.51.100.10:443", now);
        assert!(
            r2o_volume_network_plan_with_asn(&large, "new.example", endpoint, now, None).is_none()
        );
        let expired = catalog(
            16,
            "198.51.100.10:443",
            now - R2O_VOLUME_NETWORK_TTL_SECS - 1,
        );
        assert!(
            r2o_volume_network_plan_with_asn(&expired, "new.example", endpoint, now, None)
                .is_none()
        );
        let exact = catalog(16, "198.51.100.20:443", now);
        assert!(
            r2o_volume_network_plan_with_asn(&exact, "measured.example", endpoint, now + 1, None)
                .is_none()
        );
    }

    #[test]
    fn asn_database_matches_addresses_from_different_prefixes() {
        let now = 1_000_000;
        let catalog = catalog(16, "198.51.100.10:443", now);
        let database = asn_db2::Database::from_reader(std::io::Cursor::new(
            "198.51.100.0\t198.51.100.255\t64500\tZZ\tTEST-NET\n203.0.113.0\t203.0.113.255\t64500\tZZ\tTEST-NET\n",
        ))
        .unwrap();
        let plan = r2o_volume_network_plan_with_asn(
            &catalog,
            "new.example",
            "203.0.113.20:443".parse().unwrap(),
            now + 30,
            Some(&database),
        )
        .expect("общая ASN должна связать разные подсети");
        assert!(plan.matched_asn);
    }
}
