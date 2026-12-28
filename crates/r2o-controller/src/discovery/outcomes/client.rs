use super::{Outcomes, ProbeScope, fresh, plan_key};
use crate::{catalog::Catalog, discovery::DiscoveryTarget};
use r2o_core::control::{
    AppliedEvent, ClientTlsEvent, ClientTlsLevel as Level, ClientTlsPath as Path, KEY_LEN,
    SHAPE_LEGACY, SHAPE_MODERN, r2o_link_shape_tcp_base, r2o_link_shape_tcp_profile,
};
use serde::{Deserialize, Serialize};
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

const FLOW_CAPACITY: usize = 48;
const FLOW_TTL: Duration = Duration::from_secs(30);
const STRIKE_CAPACITY: usize = 16;
const STRIKE_TTL: u64 = 10 * 60;

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub(super) struct Strike {
    pub target: u64,
    // NonZeroU64 даёт Option<Strike> нишу и уменьшает строку истории на 8 байт.
    pub at: NonZeroU64,
    #[serde(skip)]
    execution: u64,
}

impl Strike {
    pub(super) fn fresh(self, now: u64) -> bool {
        now.checked_sub(self.at.get())
            .is_some_and(|age| age <= STRIKE_TTL)
    }

    pub(super) fn affects(self, target: u64, now: u64) -> bool {
        self.target == target && self.fresh(now)
    }
}

struct Flow {
    applied: AppliedEvent,
    at: Instant,
    catalog_generation: u64,
    lost: usize,
    level: Option<Level>,
    superseded: bool,
}

#[derive(Default)]
pub(super) struct ClientFlows {
    flows: Vec<Flow>,
    retired_through: u64,
    diagnostics: ClientDiagnostics,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct ClientDiagnostics {
    pub tracked: usize,
    pub applied_only: u64,
    pub recheck: u64,
    pub transport_ack: u64,
    pub encrypted_record: u64,
    pub explicit_peer_alert: u64,
    pub server_hello: u64,
    pub suppressed_preferences: u64,
    pub last: Option<ClientDiagnostic>,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct ClientDiagnostic {
    pub level: &'static str,
    pub path: &'static str,
    pub reason: &'static str,
}

impl ClientDiagnostics {
    fn count(&mut self, level: Level) -> &mut u64 {
        match level {
            Level::Applied => &mut self.applied_only,
            Level::Recheck => &mut self.recheck,
            Level::Ack => &mut self.transport_ack,
            Level::EncryptedRecord => &mut self.encrypted_record,
            Level::FatalAlert => &mut self.explicit_peer_alert,
            Level::ServerHello => &mut self.server_hello,
        }
    }
}

pub fn applies_to_client_tls(event: &AppliedEvent) -> bool {
    event.key[37] == 6
        && event.execution_id != 0
        && event.plan_id != [0; 16]
        && event.trial_id == [0; 16]
        && event.binding.is_known()
        && !event.binding.temporary
        && event.binding.kind == 1
        && event.binding.family == event.key[0]
        && matches!(
            r2o_link_shape_tcp_base(event.binding.shape),
            SHAPE_MODERN | SHAPE_LEGACY
        )
}

impl Outcomes {
    pub fn client_applied(
        &mut self,
        applied: &AppliedEvent,
        catalog_generation: u64,
        lost: usize,
        now: Instant,
    ) {
        if !applies_to_client_tls(applied) || applied.execution_id <= self.client.retired_through {
            return;
        }
        let client = &mut self.client;
        client.flows.retain(|flow| {
            let keep = now.saturating_duration_since(flow.at) <= FLOW_TTL;
            if !keep {
                client.retired_through = client.retired_through.max(flow.applied.execution_id);
            }
            keep
        });
        if applied.execution_id <= client.retired_through {
            return;
        }
        let row = Flow {
            applied: applied.clone(),
            at: now,
            catalog_generation,
            lost,
            level: None,
            superseded: false,
        };
        if let Some(previous) = client
            .flows
            .iter_mut()
            .find(|flow| flow.applied.key == applied.key)
        {
            if previous.applied.execution_id < applied.execution_id {
                *previous = row;
            }
        } else if client.flows.len() < FLOW_CAPACITY {
            if client.flows.is_empty() {
                client.flows.reserve_exact(FLOW_CAPACITY);
            }
            client.flows.push(row);
        } else if let Some(oldest) = client.flows.iter_mut().min_by_key(|flow| flow.at) {
            client.retired_through = client.retired_through.max(oldest.applied.execution_id);
            *oldest = row;
        }
    }

    pub fn client_new_hello(&mut self, key: &[u8; KEY_LEN]) {
        if let Some(flow) = self
            .client
            .flows
            .iter_mut()
            .find(|flow| &flow.applied.key == key)
        {
            flow.superseded = true;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn client_evidence(
        &mut self,
        event: ClientTlsEvent,
        target: Option<DiscoveryTarget>,
        catalog: &Catalog,
        catalog_generation: u64,
        lost: usize,
        now: Instant,
        wall: u64,
    ) -> &'static str {
        let Some(flow) = self.client.flows.iter_mut().find(|flow| {
            flow.applied.key == event.key
                && flow.applied.execution_id == event.execution_id
                && flow.applied.binding.generation == event.generation
                && flow.applied.binding.epoch == event.epoch
                && !flow.superseded
                && now.saturating_duration_since(flow.at) <= FLOW_TTL
        }) else {
            return "unmatched-execution";
        };
        if flow.level.is_some_and(|level| level >= event.level) {
            return "duplicate-or-weaker";
        }
        let diagnostics = &mut self.client.diagnostics;
        let previous = flow.level.replace(event.level);
        if let Some(previous) = previous {
            let count = diagnostics.count(previous);
            *count = count.saturating_sub(1);
        }
        let count = diagnostics.count(event.level);
        *count = count.saturating_add(1);
        let applied = flow.applied.clone();
        let catalog_unchanged = flow.catalog_generation == catalog_generation;
        let uninterrupted = flow.lost == lost;
        let reason = match event.level {
            Level::ServerHello if previous == Some(Level::FatalAlert) => {
                for entry in &mut self.entries {
                    if entry
                        .client_strike
                        .is_some_and(|strike| strike.execution == event.execution_id)
                    {
                        entry.client_strike = None;
                        self.dirty = true;
                    }
                }
                "later-server-hello"
            }
            Level::Applied => "execution-only",
            Level::Recheck => "recheck-only",
            Level::Ack => "transport-only",
            Level::EncryptedRecord => "encrypted-content-unknown",
            Level::ServerHello => "handshake-progress",
            Level::FatalAlert if !uninterrupted => "observations-lost",
            Level::FatalAlert if !catalog_unchanged => "catalog-changed",
            Level::FatalAlert => match event.path {
                Path::Unknown => "unknown-client-path",
                Path::Different => "different-client-path",
                Path::Comparable(path) if event.target_digest != [0; 16] && target.is_some() => {
                    self.reconcile_client_alert(&applied, target, catalog, path, wall)
                }
                Path::Comparable(_) => "unbound-client-target",
            },
        };
        self.client.diagnostics.last = Some(ClientDiagnostic {
            level: match event.level {
                Level::Applied => "applied",
                Level::Recheck => "recheck",
                Level::Ack => "tcp-ack",
                Level::EncryptedRecord => "encrypted-tls-record",
                Level::FatalAlert => "fatal-tls-alert",
                Level::ServerHello => "server-hello",
            },
            path: match event.path {
                Path::Unknown => "unknown",
                Path::Different => "different",
                Path::Comparable(_) => "comparable",
            },
            reason,
        });
        reason
    }

    fn reconcile_client_alert(
        &mut self,
        applied: &AppliedEvent,
        target: Option<DiscoveryTarget>,
        catalog: &Catalog,
        path: [u8; 16],
        wall: u64,
    ) -> &'static str {
        let Some(target) = target.filter(|target| {
            target.family == applied.binding.family
                && target.shape == r2o_link_shape_tcp_base(applied.binding.shape)
                && target.tcp_profile() != 0
                && target.tcp_profile() == r2o_link_shape_tcp_profile(applied.binding.shape)
                && target.address_key().is_none()
        }) else {
            return "unknown-client-profile";
        };
        let Ok(endpoint) = target.endpoint.parse::<std::net::SocketAddr>() else {
            return "unknown-client-profile";
        };
        let id = applied
            .plan_id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let Some(plan) = catalog.boxes.iter().find_map(|box_record| {
            // Привязка настоящего имени и ее программа должны принадлежать этому ящику.
            if !box_record.bindings.iter().any(|binding| {
                binding.enabled
                    && binding.level >= 3
                    && binding.recheck_since.is_none()
                    && binding.kind == "name"
                    && binding.target == target.host
                    && binding.family == target.family
                    && binding.transport == 6
                    && (binding.port == 0 || binding.port == endpoint.port())
                    && r2o_link_shape_tcp_base(binding.shape) == target.shape
                    && crate::discovery::binding_matches_tcp_profile(binding, target.tcp_profile())
                    && binding.plan_id == id
            }) {
                return None;
            }
            box_record
                .plans
                .iter()
                .find(|plan| plan.enabled && plan.id == id)
        }) else {
            return "no-current-owner";
        };
        let scope = ProbeScope {
            path,
            port: endpoint.port(),
            family: target.family,
            shape: target.shape,
            profile: target.tcp_profile(),
        };
        let key = plan_key(&plan.id);
        let program = super::program_key(&plan.text);
        let legacy = plan_key(&plan.text);
        let Some(index) = self.entries.iter().position(|entry| {
            entry.scope == scope
                && entry.plan == key
                && (entry.program == program || entry.program == legacy)
                && fresh(entry.success_at, wall)
        }) else {
            return "no-comparable-local-success";
        };
        let mut active = 0;
        for entry in &mut self.entries {
            if entry.client_strike.is_some_and(|strike| strike.fresh(wall)) {
                active += 1;
            } else {
                entry.client_strike = None;
            }
        }
        if self.entries[index].client_strike.is_none()
            && active >= STRIKE_CAPACITY
            && let Some(oldest) = self
                .entries
                .iter_mut()
                .filter(|entry| entry.client_strike.is_some())
                .min_by_key(|entry| entry.client_strike.unwrap().at)
        {
            oldest.client_strike = None;
        }
        self.entries[index].client_strike = Some(Strike {
            target: super::target_key(&target),
            at: NonZeroU64::new(wall.max(1)).expect("метка времени страйка ненулевая"),
            execution: applied.execution_id,
        });
        self.client.diagnostics.suppressed_preferences = self
            .client
            .diagnostics
            .suppressed_preferences
            .saturating_add(1);
        self.dirty = true;
        "preference-withdrawn"
    }
}

impl ClientFlows {
    pub(super) fn diagnostics(&self) -> ClientDiagnostics {
        ClientDiagnostics {
            tracked: self.flows.len(),
            ..self.diagnostics
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{Binding, BoxRecord, Plan};
    use crate::discovery::outcomes::{Completion, Observation, Persistence, ResultKind};

    const PLAN_ID: [u8; 16] = [0xbb; 16];
    const NOW: u64 = 1000;
    const TEXT: &str = "r2o-plan 1 15\nid bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\nproto tcp tls\nsplit hello_middle +0\n";

    fn fixture(
        family: u8,
        shape: u8,
    ) -> (Outcomes, Catalog, DiscoveryTarget, ProbeScope, AppliedEvent) {
        let target = DiscoveryTarget {
            host: "one.example.com".into(),
            endpoint: if family == 4 {
                "198.51.100.2:443"
            } else {
                "[2001:db8::2]:443"
            }
            .into(),
            family,
            shape,
            tcp_profile: 1,
        };
        let mut key = [0; KEY_LEN];
        key[0] = family;
        key[1] = 1;
        key[17] = 2;
        key[33..35].copy_from_slice(&443_u16.to_be_bytes());
        key[35..37].copy_from_slice(&45933_u16.to_be_bytes());
        key[37] = 6;
        let applied = AppliedEvent {
            key,
            plan_id: PLAN_ID,
            trial_id: [0; 16],
            execution_id: 1,
            binding: r2o_core::control::BindingContext {
                generation: 2,
                epoch: [3; 16],
                kind: 1,
                family,
                shape: r2o_core::control::r2o_link_shape_tcp_context(shape, 1),
                temporary: false,
            },
        };
        let id = PLAN_ID
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let catalog = Catalog {
            boxes: vec![BoxRecord {
                plans: vec![Plan {
                    id: id.as_str().into(),
                    text: TEXT.into(),
                    enabled: true,
                    ..Default::default()
                }],
                bindings: vec![Binding {
                    target: target.host.clone(),
                    plan_id: id.as_str().into(),
                    kind: "name".into(),
                    enabled: true,
                    level: 3,
                    family,
                    shape,
                    tcp_profile: 1,
                    transport: 6,
                    port: 443,
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        let scope = ProbeScope {
            path: [9; 16],
            port: 443,
            family,
            shape,
            profile: 1,
        };
        let mut outcomes = Outcomes::default();
        Completion::new(Observation {
            scope: Some(scope),
            plan: plan_key(&id),
            program: super::super::program_key(TEXT),
            target: super::super::target_key(&target),
            evidence: super::super::Evidence::new(ResultKind::Application, true, true),
            probes: 2,
            elapsed: Duration::from_millis(80),
        })
        .commit(&mut outcomes, NOW);
        (outcomes, catalog, target, scope, applied)
    }

    fn evidence(applied: &AppliedEvent, level: Level, path: Path) -> ClientTlsEvent {
        ClientTlsEvent {
            key: applied.key,
            execution_id: applied.execution_id,
            generation: applied.binding.generation,
            epoch: applied.binding.epoch,
            level,
            path,
            target_digest: [1; 16],
        }
    }

    fn rank(outcomes: &Outcomes, target: &DiscoveryTarget, scope: ProbeScope) -> u32 {
        outcomes
            .ranking(scope, super::super::target_key(target), NOW + 1)
            .for_plan(
                &PLAN_ID
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>(),
                TEXT,
            )
    }

    #[test]
    fn client_tls_changes_only_the_matching_local_preference_and_can_correct_it() {
        for family in [4, 6] {
            for shape in [SHAPE_LEGACY, SHAPE_MODERN] {
                let (mut outcomes, catalog, target, scope, applied) = fixture(family, shape);
                let now = Instant::now();
                outcomes.client_applied(&applied, 3, 0, now);
                let baseline = rank(&outcomes, &target, scope);
                assert!(baseline > 0);
                let observe = |outcomes: &mut Outcomes, level, path, generation| {
                    let event = ClientTlsEvent {
                        generation,
                        ..evidence(&applied, level, path)
                    };
                    outcomes.client_evidence(
                        event,
                        Some(target.clone()),
                        &catalog,
                        3,
                        0,
                        now,
                        NOW + 1,
                    )
                };
                assert_eq!(
                    observe(&mut outcomes, Level::Applied, Path::Unknown, 2),
                    "execution-only"
                );
                assert_eq!(
                    observe(&mut outcomes, Level::Ack, Path::Unknown, 2),
                    "transport-only"
                );
                assert_eq!(
                    observe(&mut outcomes, Level::EncryptedRecord, Path::Unknown, 2),
                    "encrypted-content-unknown"
                );
                assert_eq!(rank(&outcomes, &target, scope), baseline);
                assert_eq!(
                    observe(
                        &mut outcomes,
                        Level::FatalAlert,
                        Path::Comparable(scope.path),
                        1
                    ),
                    "unmatched-execution"
                );
                assert_eq!(
                    observe(
                        &mut outcomes,
                        Level::FatalAlert,
                        Path::Comparable(scope.path),
                        2
                    ),
                    "preference-withdrawn"
                );
                assert_eq!(rank(&outcomes, &target, scope), 0);
                let other = DiscoveryTarget {
                    host: "two.example.com".into(),
                    ..target.clone()
                };
                assert_eq!(rank(&outcomes, &other, scope), baseline);
                assert_eq!(
                    observe(
                        &mut outcomes,
                        Level::FatalAlert,
                        Path::Comparable(scope.path),
                        2
                    ),
                    "duplicate-or-weaker"
                );
                assert_eq!(outcomes.diagnostics().client.explicit_peer_alert, 1);
                assert_eq!(
                    observe(&mut outcomes, Level::ServerHello, Path::Unknown, 2),
                    "later-server-hello"
                );
                assert_eq!(rank(&outcomes, &target, scope), baseline);
                assert_eq!(outcomes.diagnostics().client.explicit_peer_alert, 0);
                assert_eq!(outcomes.diagnostics().client.server_hello, 1);
                assert_eq!(outcomes.diagnostics().application, 1);
            }
        }
    }

    #[test]
    fn client_alert_without_matching_path_generation_or_observations_keeps_rank() {
        for (path, loss, revision, expected) in [
            (Path::Unknown, 0, 3, "unknown-client-path"),
            (Path::Different, 0, 3, "different-client-path"),
            (
                Path::Comparable([8; 16]),
                0,
                3,
                "no-comparable-local-success",
            ),
            (Path::Comparable([9; 16]), 1, 3, "observations-lost"),
            (Path::Comparable([9; 16]), 0, 4, "catalog-changed"),
        ] {
            let (mut outcomes, catalog, target, scope, applied) = fixture(4, SHAPE_MODERN);
            let now = Instant::now();
            outcomes.client_applied(&applied, 3, 0, now);
            let event = evidence(&applied, Level::FatalAlert, path);
            assert_eq!(
                outcomes.client_evidence(
                    event,
                    Some(target.clone()),
                    &catalog,
                    revision,
                    loss,
                    now,
                    NOW
                ),
                expected
            );
            assert!(rank(&outcomes, &target, scope) > 0);
        }
    }

    #[test]
    fn client_alert_does_not_transfer_across_profile_or_incompatible_targets() {
        let (_, _, target, _, _) = fixture(4, SHAPE_MODERN);
        let cases = [
            (
                DiscoveryTarget {
                    tcp_profile: 2,
                    ..target.clone()
                },
                "unknown-client-profile",
            ),
            (
                DiscoveryTarget {
                    host: "two.example.com".into(),
                    ..target.clone()
                },
                "no-current-owner",
            ),
            (
                DiscoveryTarget {
                    host: "198.51.100.2".into(),
                    endpoint: "198.51.100.2:443".into(),
                    ..target.clone()
                },
                "unknown-client-profile",
            ),
            (
                DiscoveryTarget {
                    endpoint: "198.51.100.99:443".into(),
                    ..target.clone()
                },
                "preference-withdrawn",
            ),
        ];
        for (other, expected) in cases {
            let (mut outcomes, catalog, target, scope, applied) = fixture(4, SHAPE_MODERN);
            let now = Instant::now();
            outcomes.client_applied(&applied, 3, 0, now);
            let baseline = rank(&outcomes, &target, scope);
            assert!(baseline > 0);
            let event = evidence(&applied, Level::FatalAlert, Path::Comparable(scope.path));
            assert_eq!(
                outcomes.client_evidence(event, Some(other.clone()), &catalog, 3, 0, now, NOW + 1),
                expected
            );
            assert_eq!(
                rank(&outcomes, &target, scope),
                baseline,
                "чужой профиль, имя или endpoint не должен снимать опыт исходной цели"
            );
            if other.endpoint != target.endpoint {
                assert_eq!(
                    rank(&outcomes, &other, scope),
                    0,
                    "подтверждённый обрыв относится только к своему endpoint"
                );
            }
        }
    }

    #[test]
    fn client_outcome_ignores_reused_key_late_and_evicted_executions() {
        let (mut outcomes, catalog, target, scope, mut applied) = fixture(4, SHAPE_LEGACY);
        let now = Instant::now();
        outcomes.client_applied(&applied, 3, 0, now);
        let old = evidence(&applied, Level::FatalAlert, Path::Comparable(scope.path));
        outcomes.client_new_hello(&old.key);
        outcomes.client_applied(&applied, 3, 0, now);
        assert_eq!(
            outcomes.client_evidence(old, Some(target.clone()), &catalog, 3, 0, now, NOW),
            "unmatched-execution"
        );
        for n in 2..=FLOW_CAPACITY as u64 + 3 {
            applied.execution_id = n;
            applied.key[36] = n as u8;
            outcomes.client_applied(&applied, 3, 0, now + Duration::from_millis(n));
        }
        assert_eq!(outcomes.diagnostics().client.tracked, FLOW_CAPACITY);
        applied.key = old.key;
        applied.execution_id = old.execution_id;
        outcomes.client_applied(&applied, 3, 0, now + Duration::from_secs(1));
        assert_eq!(
            outcomes.client_evidence(old, Some(target.clone()), &catalog, 3, 0, now, NOW),
            "unmatched-execution"
        );
        assert!(rank(&outcomes, &target, scope) > 0);
        eprintln!(
            "client TLS controller row={} bytes, max rows={} bytes",
            std::mem::size_of::<Flow>(),
            FLOW_CAPACITY * std::mem::size_of::<Flow>()
        );
    }

    #[test]
    fn client_strike_survives_restart_with_expiry_and_is_ignored_by_legacy_ranking() {
        let (mut outcomes, catalog, target, scope, applied) = fixture(6, SHAPE_MODERN);
        let now = Instant::now();
        let dir = std::env::temp_dir().join(format!("r2o-client-strike-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let catalog_file = dir.join("catalog.json");
        let (mut persistence, _) = Persistence::load(&catalog_file, None, now);
        outcomes.client_applied(&applied, 3, 0, now);
        let event = evidence(&applied, Level::FatalAlert, Path::Comparable(scope.path));
        assert_eq!(
            outcomes.client_evidence(event, Some(target.clone()), &catalog, 3, 0, now, NOW + 1),
            "preference-withdrawn"
        );
        persistence
            .save(&std::sync::Mutex::new(outcomes), now, NOW + 1, true)
            .unwrap();
        let (_, restored) = Persistence::load(&catalog_file, None, now);
        assert_eq!(rank(&restored, &target, scope), 0);
        let rank_after_ttl = restored.ranking(
            scope,
            super::super::target_key(&target),
            NOW + STRIKE_TTL + 2,
        );
        assert!(
            rank_after_ttl.for_plan(
                &PLAN_ID
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>(),
                TEXT
            ) > 0
        );
        assert_eq!(restored.diagnostics().client.tracked, 0);
        let mut old = restored;
        let mut stored = serde_json::to_value(&old.entries).unwrap();
        for entry in stored.as_array_mut().unwrap() {
            entry.as_object_mut().unwrap().remove("client_strike");
        }
        old.entries = serde_json::from_value(stored).unwrap();
        assert!(rank(&old, &target, scope) > 0);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
