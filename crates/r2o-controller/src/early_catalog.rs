//! Компактный индекс каталога для раннего TCP-preflight.
//!
//! Строится при изменении поколения каталога и позволяет на первом SYN
//! просматривать только совместимые sibling-привязки нужного регистрируемого
//! домена вместо полного обхода коробок, планов и наблюдений.

use crate::catalog::Catalog;
use crate::domain::registrable_domain;
use arcstr::ArcStr;
use compact_str::CompactString;
use r2o_core::control::{SHAPE_ECH_TCP, SHAPE_LEGACY, SHAPE_MODERN, r2o_link_shape_tcp_base};
use std::collections::HashMap;

pub const R2O_EARLY_TCP_INDEX_CAP: usize = 1024;

#[derive(Clone, Debug)]
pub struct R2oEarlyTcpSiblingBinding {
    pub target: ArcStr,
    pub target_lower: ArcStr,
    pub plan_id: ArcStr,
    pub plan_text: ArcStr,
    pub family: u8,
    pub port: u16,
    pub shape: u8,
    pub tcp_profile: u8,
    pub verified_by: u8,
    pub successes: i32,
    pub confirmed: i64,
    pub probe_path: CompactString,
}

#[derive(Clone, Debug)]
pub struct R2oEarlyTcpObservation {
    pub name: ArcStr,
    pub plan_id: ArcStr,
    pub shape: u8,
    pub transport: u8,
    pub family: u8,
    pub evidence: u8,
    pub source: u8,
    pub verified_by: u8,
    pub last_success: i64,
    pub network_id: u64,
    pub client_profile: u16,
    pub probe_path: CompactString,
}

#[derive(Clone, Debug, Default)]
pub struct R2oEarlyTcpCatalogIndex {
    siblings_by_suffix: HashMap<String, Vec<R2oEarlyTcpSiblingBinding>>,
    observations: Vec<R2oEarlyTcpObservation>,
    observations_by_name: HashMap<String, Vec<usize>>,
}

impl R2oEarlyTcpCatalogIndex {
    pub fn from_catalog(catalog: &Catalog) -> Self {
        let mut collected = Vec::new();
        let mut sequence = 0_usize;
        for record in &catalog.boxes {
            for binding in &record.bindings {
                if !binding.enabled
                    || binding.level < 3
                    || binding.kind != "name"
                    || (binding.transport != 0 && binding.transport != 6)
                    || binding.port > 443
                    || binding.port != 0 && binding.port != 443
                    || binding.recheck_since.is_some()
                    || !binding.ech_origin.is_empty()
                {
                    continue;
                }
                let Some(suffix) = registrable_domain(&binding.target) else {
                    continue;
                };
                let Some(plan) = record
                    .plans
                    .iter()
                    .find(|plan| plan.id == binding.plan_id && plan.enabled && plan.proto == "tls")
                else {
                    continue;
                };
                let shape = if binding.shape == 0 {
                    SHAPE_MODERN
                } else if matches!(
                    r2o_link_shape_tcp_base(binding.shape),
                    SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP
                ) {
                    binding.shape
                } else {
                    continue;
                };
                let family = if binding.family == 0 {
                    4
                } else {
                    binding.family
                };
                if !matches!(family, 4 | 6) {
                    continue;
                }
                let target_lower = ArcStr::from(binding.target.to_ascii_lowercase());
                collected.push((
                    suffix,
                    sequence,
                    R2oEarlyTcpSiblingBinding {
                        target: binding.target.clone(),
                        target_lower,
                        plan_id: plan.id.clone(),
                        plan_text: plan.text.clone(),
                        family,
                        port: binding.port,
                        shape,
                        tcp_profile: binding.tcp_profile,
                        verified_by: binding.verified_by,
                        successes: binding.successes,
                        confirmed: binding.confirmed,
                        probe_path: binding.probe_path.clone(),
                    },
                ));
                sequence += 1;
            }
        }
        if collected.len() > R2O_EARLY_TCP_INDEX_CAP {
            collected.sort_by_key(|(_, sequence, binding)| {
                (std::cmp::Reverse(binding.confirmed), *sequence)
            });
            collected.truncate(R2O_EARLY_TCP_INDEX_CAP);
        }
        let mut siblings_by_suffix: HashMap<String, Vec<R2oEarlyTcpSiblingBinding>> =
            HashMap::new();
        for (suffix, _, binding) in collected {
            siblings_by_suffix.entry(suffix).or_default().push(binding);
        }
        let mut observations = Vec::new();
        let mut observations_by_name: HashMap<String, Vec<usize>> = HashMap::new();
        if let Some(state) = catalog.domain_state.as_ref() {
            for observation in &state.observations {
                let index = observations.len();
                let name_lower = observation.name.to_ascii_lowercase();
                observations.push(R2oEarlyTcpObservation {
                    name: observation.name.clone(),
                    plan_id: observation.plan_id.clone(),
                    shape: observation.key.shape,
                    transport: observation.key.transport,
                    family: observation.key.family,
                    evidence: observation.evidence,
                    source: observation.source,
                    verified_by: observation.verified_by,
                    last_success: observation.last_success,
                    network_id: observation.key.network_id,
                    client_profile: observation.key.client_profile,
                    probe_path: observation.key.probe_path.clone(),
                });
                observations_by_name
                    .entry(name_lower)
                    .or_default()
                    .push(index);
            }
        }
        Self {
            siblings_by_suffix,
            observations,
            observations_by_name,
        }
    }

    /// Соседние именные привязки того же регистрируемого домена.
    pub fn siblings_for(&self, host: &str) -> &[R2oEarlyTcpSiblingBinding] {
        let Some(suffix) = registrable_domain(host) else {
            return &[];
        };
        self.siblings_by_suffix
            .get(&suffix)
            .map_or(&[], Vec::as_slice)
    }

    fn observations_for_name(
        &self,
        name_lower: &str,
    ) -> impl Iterator<Item = &R2oEarlyTcpObservation> {
        self.observations_by_name
            .get(name_lower)
            .into_iter()
            .flatten()
            .filter_map(|index| self.observations.get(*index))
    }

    pub fn target_observation(
        &self,
        host_lower: &str,
        plan_id: &str,
        family: u8,
        network_id: u64,
        client_profile: u16,
        probe_path: &str,
    ) -> Option<&R2oEarlyTcpObservation> {
        let probe_path = normalized_probe_path(probe_path);
        self.observations_for_name(host_lower)
            .filter(|observation| {
                early_observation_scope_matches(
                    observation,
                    family,
                    network_id,
                    client_profile,
                    probe_path,
                ) && observation.plan_id.as_str() == plan_id
                    && observation.evidence & 1 != 0
                    && observation.evidence & (2 | 4) == 0
            })
            .max_by_key(|observation| {
                (
                    u8::from(early_group_shape_fits(
                        r2o_link_shape_tcp_base(observation.shape),
                        SHAPE_MODERN,
                    )),
                    observation.source,
                    early_verified_by_rank(observation.verified_by),
                    observation.last_success,
                )
            })
    }

    pub fn binding_observation(
        &self,
        name_lower: &str,
        plan_id: &str,
    ) -> Option<&R2oEarlyTcpObservation> {
        self.observations_for_name(name_lower)
            .find(|observation| observation.plan_id.as_str() == plan_id)
    }

    pub fn sibling_count(&self) -> usize {
        self.siblings_by_suffix.values().map(Vec::len).sum()
    }

    pub fn memory_bytes(&self) -> usize {
        self.siblings_by_suffix
            .iter()
            .map(|(suffix, bindings)| {
                suffix.len()
                    + bindings.capacity() * std::mem::size_of::<R2oEarlyTcpSiblingBinding>()
                    + bindings
                        .iter()
                        .map(|binding| {
                            binding.target.len()
                                + binding.target_lower.len()
                                + binding.plan_id.len()
                                + binding.plan_text.len()
                                + binding.probe_path.len()
                        })
                        .sum::<usize>()
            })
            .sum::<usize>()
            + self.observations.capacity() * std::mem::size_of::<R2oEarlyTcpObservation>()
            + self
                .observations
                .iter()
                .map(|observation| {
                    observation.name.len()
                        + observation.plan_id.len()
                        + observation.probe_path.len()
                })
                .sum::<usize>()
            + self
                .observations_by_name
                .iter()
                .map(|(name, indexes)| {
                    name.len() + indexes.capacity() * std::mem::size_of::<usize>()
                })
                .sum::<usize>()
    }
}

fn normalized_probe_path(path: &str) -> &str {
    if path.is_empty() { "/" } else { path }
}

/// Наблюдение каталога подтверждает доверие только в совместимой области:
/// известная сеть и профиль клиента должны совпадать (нулевые значения —
/// совместимость старых записей), ресурс проверки — тот же.
fn early_observation_scope_matches(
    observation: &R2oEarlyTcpObservation,
    family: u8,
    network_id: u64,
    client_profile: u16,
    probe_path: &str,
) -> bool {
    (observation.transport == 6 || observation.transport == 0)
        && (observation.family == family || observation.family == 0)
        && (observation.network_id == 0
            || (observation.network_id != crate::network_scope::R2O_NETWORK_ID_UNKNOWN
                && network_id != 0
                && observation.network_id == network_id))
        && (observation.client_profile == 0
            || (client_profile != 0 && observation.client_profile == client_profile))
        && normalized_probe_path(&observation.probe_path) == probe_path
}

fn early_group_shape_fits(saved: u8, observed: u8) -> bool {
    saved == 0
        || observed == 0
        || saved == observed
        || (crate::discovery::is_ech_shape(saved) && crate::discovery::is_ech_shape(observed))
}

fn early_verified_by_rank(verified_by: u8) -> u8 {
    match verified_by {
        3 => 3,
        2 => 2,
        0 => 0,
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{Binding, BoxRecord, Catalog, DomainObservation, GroupKey, Plan};
    use r2o_core::control::SHAPE_HTTP;

    fn catalog() -> Catalog {
        let plan = Plan {
            id: "11111111111111111111111111111111".into(),
            proto: "tls".into(),
            text: "r2o-plan 1 14\n".into(),
            enabled: true,
            ..Default::default()
        };
        Catalog {
            boxes: vec![BoxRecord {
                id: "box".into(),
                fingerprint: Default::default(),
                plans: vec![plan],
                bindings: vec![
                    Binding {
                        kind: "name".into(),
                        target: "rr1---sn-test.googlevideo.com".into(),
                        plan_id: "11111111111111111111111111111111".into(),
                        level: 3,
                        confirmed: 100,
                        successes: 3,
                        enabled: true,
                        transport: 6,
                        family: 4,
                        shape: SHAPE_MODERN,
                        ..Default::default()
                    },
                    Binding {
                        kind: "name".into(),
                        target: "rr2---sn-test.googlevideo.com".into(),
                        plan_id: "11111111111111111111111111111111".into(),
                        level: 3,
                        confirmed: 50,
                        successes: 1,
                        enabled: true,
                        transport: 6,
                        family: 4,
                        shape: SHAPE_MODERN,
                        ..Default::default()
                    },
                    Binding {
                        kind: "name".into(),
                        target: "other.example.com".into(),
                        plan_id: "11111111111111111111111111111111".into(),
                        level: 3,
                        confirmed: 60,
                        enabled: true,
                        transport: 6,
                        family: 4,
                        shape: SHAPE_MODERN,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }],
            domain_state: Some(crate::catalog::DomainState {
                observations: vec![DomainObservation {
                    name: "rr3---sn-test.googlevideo.com".into(),
                    plan_id: "11111111111111111111111111111111".into(),
                    key: GroupKey {
                        transport: 6,
                        family: 4,
                        shape: SHAPE_MODERN,
                        ..Default::default()
                    },
                    evidence: 1,
                    source: 3,
                    verified_by: 3,
                    last_success: 120,
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn sibling_index_filters_by_suffix_and_profiles() {
        let index = R2oEarlyTcpCatalogIndex::from_catalog(&catalog());
        assert_eq!(index.sibling_count(), 3);
        let siblings = index.siblings_for("rr4---sn-test.googlevideo.com");
        assert_eq!(siblings.len(), 2);
        assert!(siblings.iter().all(|b| b.family == 4));
        assert_eq!(index.siblings_for("example.com").len(), 1);
        assert!(index.siblings_for("unknown.invalid").is_empty());
        let target = index
            .target_observation(
                "rr3---sn-test.googlevideo.com",
                "11111111111111111111111111111111",
                4,
                0,
                0,
                "/",
            )
            .expect("наблюдение цели");
        assert_eq!(target.source, 3);
        assert!(
            index
                .binding_observation("other.example.com", "11111111111111111111111111111111")
                .is_none()
        );
    }

    #[test]
    fn target_observation_does_not_transfer_trust_between_networks_profiles_or_paths() {
        let mut catalog = catalog();
        {
            let state = catalog.domain_state.as_mut().unwrap();
            state.observations[0].key.network_id = 42;
            state.observations[0].key.client_profile = 2;
            state.observations[0].key.probe_path = "/asset.css".into();
        }
        let index = R2oEarlyTcpCatalogIndex::from_catalog(&catalog);
        let lookup = |network, profile, path| {
            index
                .target_observation(
                    "rr3---sn-test.googlevideo.com",
                    "11111111111111111111111111111111",
                    4,
                    network,
                    profile,
                    path,
                )
                .is_some()
        };
        assert!(lookup(42, 2, "/asset.css"));
        assert!(
            !lookup(43, 2, "/asset.css"),
            "другая сеть не наследует доверие"
        );
        assert!(
            !lookup(0, 2, "/asset.css"),
            "неизвестная сеть не подтверждает чужую"
        );
        assert!(
            !lookup(
                crate::network_scope::R2O_NETWORK_ID_UNKNOWN,
                2,
                "/asset.css"
            ),
            "отдельный маркер неизвестной сети не подтверждает чужую"
        );
        {
            let state = catalog.domain_state.as_mut().unwrap();
            state.observations[0].key.network_id = crate::network_scope::R2O_NETWORK_ID_UNKNOWN;
        }
        let unknown_index = R2oEarlyTcpCatalogIndex::from_catalog(&catalog);
        assert!(
            !unknown_index
                .target_observation(
                    "rr3---sn-test.googlevideo.com",
                    "11111111111111111111111111111111",
                    4,
                    crate::network_scope::R2O_NETWORK_ID_UNKNOWN,
                    2,
                    "/asset.css",
                )
                .is_some(),
            "неизвестная сеть не наследует доверие даже от другой неизвестной"
        );
        {
            let state = catalog.domain_state.as_mut().unwrap();
            state.observations[0].key.network_id = 42;
        }
        assert!(
            !lookup(42, 1, "/asset.css"),
            "другой профиль не наследует доверие"
        );
        assert!(!lookup(42, 0, "/asset.css"));
        assert!(!lookup(42, 2, "/"), "другой ресурс требует своей проверки");
        {
            let state = catalog.domain_state.as_mut().unwrap();
            state.observations[0].key.network_id = 0;
            state.observations[0].key.client_profile = 0;
            state.observations[0].key.probe_path = "".into();
        }
        let legacy = R2oEarlyTcpCatalogIndex::from_catalog(&catalog);
        assert!(
            legacy
                .target_observation(
                    "rr3---sn-test.googlevideo.com",
                    "11111111111111111111111111111111",
                    4,
                    42,
                    2,
                    "/",
                )
                .is_some(),
            "старые наблюдения с нулевыми сетью/профилем остаются совместимыми"
        );
    }

    #[test]
    fn sibling_index_skips_disabled_and_incompatible_shapes() {
        let mut catalog = catalog();
        catalog.boxes[0].bindings[0].enabled = false;
        catalog.boxes[0].bindings[1].shape = SHAPE_HTTP;
        let index = R2oEarlyTcpCatalogIndex::from_catalog(&catalog);
        assert_eq!(index.siblings_for("rr4---sn-test.googlevideo.com").len(), 0);
    }
}
