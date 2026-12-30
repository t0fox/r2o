//! Узкая защита подтверждённого прямого доступа от автоматических планов.
//!
//! Правило: если полный прямой ответ уже работает (200/3xx или полный
//! 4xx/5xx/CAPTCHA), автоматический подбор для этой точной области не нужен.
//! Защита хранится в ограниченном состоянии процесса и в `DIRECT_CLEAR`
//! каталога; при появлении нового доказанного блока она снимается.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use r2o_core::control::SHAPE_QUIC;
use r2o_core::direct_guard::{
    DirectClass, DirectGuard, GuardScope, ProbeObservation, classify_probe,
};

use crate::catalog::{
    Catalog, DomainObservation, GroupKey, cluster_id_for_endpoint, legacy_cluster_id_for_endpoint,
};
use crate::discovery::DiscoveryTarget;
use crate::fetch::FetchResult;
use crate::network_scope::{
    R2O_NETWORK_ID_UNKNOWN, r2o_client_profile, r2o_network_id_for_endpoint,
};

const DOMAIN_DIRECT_CLEAR: u8 = 2;

fn transport_for_shape(shape: u8) -> u8 {
    if shape == SHAPE_QUIC { 17 } else { 6 }
}

fn proto_for_target(target: &DiscoveryTarget) -> &'static str {
    if target.shape == SHAPE_QUIC {
        "quic"
    } else {
        "tls"
    }
}

/// Ключ области `GroupKey` для цели Discovery.
fn target_group_key(target: &DiscoveryTarget) -> GroupKey {
    let proto = proto_for_target(target);
    GroupKey {
        transport: transport_for_shape(target.shape),
        family: target.family,
        shape: target.shape,
        probe_path: Default::default(),
        ech_origin: Default::default(),
        network_id: r2o_network_id_for_endpoint(&target.endpoint),
        client_profile: r2o_client_profile(target.tcp_profile()),
        cluster_id: cluster_id_for_endpoint(
            &target.endpoint,
            proto,
            target.shape,
            target.tcp_profile(),
        ),
        cluster_id_legacy: legacy_cluster_id_for_endpoint(
            &target.endpoint,
            proto,
            target.shape,
            target.tcp_profile(),
        ),
    }
}

/// Область защиты для цели Discovery.
fn guard_scope(target: &DiscoveryTarget) -> GuardScope {
    let key = target_group_key(target);
    GuardScope::new(
        target.host.as_ref(),
        target.family,
        key.transport,
        target.shape,
        target.tcp_profile(),
        key.network_id,
        key.cluster_id,
        key.cluster_id_legacy,
    )
}

fn observation_matches_target(observation: &DomainObservation, target: &DiscoveryTarget) -> bool {
    if !observation.name.eq_ignore_ascii_case(&target.host) {
        return false;
    }
    let query = target_group_key(target);
    observation.key.execution_scope_fits(&query)
}

/// Подтверждённый прямой проход в `DIRECT_CLEAR` для точной области цели.
fn catalog_direct_clear(catalog: &Catalog, target: &DiscoveryTarget) -> bool {
    catalog.domain_state.as_ref().is_some_and(|state| {
        state.observations.iter().any(|observation| {
            observation.evidence & DOMAIN_DIRECT_CLEAR != 0
                && observation_matches_target(observation, target)
        })
    })
}

/// Есть ли в каталоге `DIRECT_CLEAR` для имени и транспорта без привязки к
/// конкретной форме/профилю (ранний выбор до ClientHello).
fn catalog_host_direct_clear(
    catalog: &Catalog,
    host: &str,
    family: u8,
    transport: u8,
    endpoint: &str,
) -> bool {
    let Some(state) = catalog.domain_state.as_ref() else {
        return false;
    };
    let proto = if transport == 17 { "quic" } else { "tls" };
    let network_id = r2o_network_id_for_endpoint(endpoint);
    state.observations.iter().any(|observation| {
        if observation.evidence & DOMAIN_DIRECT_CLEAR == 0
            || !observation.name.eq_ignore_ascii_case(host)
            || observation.key.family != family
            || observation.key.transport != transport
        {
            return false;
        }
        let profile = u8::try_from(observation.key.client_profile).unwrap_or(0);
        let query = GroupKey {
            transport,
            family,
            shape: observation.key.shape,
            probe_path: Default::default(),
            ech_origin: Default::default(),
            network_id,
            client_profile: observation.key.client_profile,
            cluster_id: cluster_id_for_endpoint(endpoint, proto, observation.key.shape, profile),
            cluster_id_legacy: legacy_cluster_id_for_endpoint(
                endpoint,
                proto,
                observation.key.shape,
                profile,
            ),
        };
        observation.key.execution_scope_fits(&query)
    })
}

const DIRECT_BYPASS_CAPACITY: usize = 256;

#[derive(Clone, Debug)]
struct DirectBypassRecord {
    host: Arc<str>,
    family: u8,
    transport: u8,
    shape: u8,
}

#[derive(Default)]
struct DirectProtectionRuntime {
    guard: DirectGuard,
    bypasses: VecDeque<DirectBypassRecord>,
}

fn runtime() -> &'static Mutex<DirectProtectionRuntime> {
    static RUNTIME: OnceLock<Mutex<DirectProtectionRuntime>> = OnceLock::new();
    RUNTIME.get_or_init(|| Mutex::new(DirectProtectionRuntime::default()))
}

/// Монотонное время в миллисекундах от первого обращения.
fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

fn with_runtime<R>(f: impl FnOnce(&mut DirectProtectionRuntime) -> R) -> R {
    let mut runtime = runtime()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    f(&mut runtime)
}

/// Записать прямой исход в ограниченное состояние процесса.
pub fn note_direct_target(target: &DiscoveryTarget, class: DirectClass) {
    let scope = guard_scope(target);
    with_runtime(|runtime| runtime.guard.note_direct(scope, class, now_ms()));
}

/// Запомнить выставленный вручную `SET_BYPASS`, чтобы снять его при
/// подтверждённом новом плане, даже если групповой записи в каталоге нет.
pub fn note_direct_bypass(host: &str, family: u8, transport: u8, shape: u8) {
    let host: Arc<str> = Arc::from(host.trim_end_matches('.').to_ascii_lowercase());
    with_runtime(|runtime| {
        runtime.bypasses.retain(|record| {
            !(record.host.as_ref() == host.as_ref()
                && record.family == family
                && record.transport == transport
                && record.shape == shape)
        });
        runtime.bypasses.push_back(DirectBypassRecord {
            host,
            family,
            transport,
            shape,
        });
        while runtime.bypasses.len() > DIRECT_BYPASS_CAPACITY {
            runtime.bypasses.pop_front();
        }
    });
}

/// Забрать запомненные прямые `SET_BYPASS` совместимой области для снятия
/// перед применением подтверждённого плана.
pub fn take_direct_bypasses(host: &str, family: u8, transport: u8, shapes: &[u8]) -> Vec<u8> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    with_runtime(|runtime| {
        let mut taken = Vec::new();
        runtime.bypasses.retain(|record| {
            let matches = record.host.eq_ignore_ascii_case(&host)
                && record.family == family
                && record.transport == transport
                && shapes.contains(&record.shape);
            if !matches {
                return true;
            }
            if !taken.contains(&record.shape) {
                taken.push(record.shape);
            }
            false
        });
        taken
    })
}

/// Прямой доступ подтверждён для точной области цели (каталог или память).
pub fn target_direct_protected(catalog: &Catalog, target: &DiscoveryTarget) -> bool {
    let scope = guard_scope(target);
    let now = now_ms();
    let runtime_protected = with_runtime(|runtime| runtime.guard.direct_protected(&scope, now));
    runtime_protected || catalog_direct_clear(catalog, target)
}

/// Недавно для этой точной области был доказан блок: защиту прямого пути
/// можно снять, чтобы разрешить плану сохраниться.
pub fn target_direct_blocked(target: &DiscoveryTarget) -> bool {
    let scope = guard_scope(target);
    let now = now_ms();
    with_runtime(|runtime| runtime.guard.direct_state(&scope, now) == Some(DirectClass::Blocked))
}

/// Для раннего SYN/выбора до ClientHello: прямое подтверждение по имени,
/// семейству, транспорту, сети и CDN-кластеру (без переноса на другой CDN).
pub fn host_direct_protected(
    catalog: &Catalog,
    host: &str,
    family: u8,
    transport: u8,
    endpoint: &str,
) -> bool {
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    if catalog_host_direct_clear(catalog, host, family, transport, endpoint) {
        return true;
    }
    let now = now_ms();
    let proto = if transport == 17 { "quic" } else { "tls" };
    let network_id = r2o_network_id_for_endpoint(endpoint);
    with_runtime(|runtime| {
        runtime.guard.direct_protected_matching(now, |scope| {
            if !scope.host().eq_ignore_ascii_case(host)
                || scope.family() != family
                || scope.transport() != transport
            {
                return false;
            }
            let saved_network = scope.network_id();
            if saved_network != 0
                && (network_id == 0
                    || network_id == R2O_NETWORK_ID_UNKNOWN
                    || saved_network == R2O_NETWORK_ID_UNKNOWN
                    || saved_network != network_id)
            {
                return false;
            }
            let shape = scope.shape();
            let profile = scope.tcp_profile();
            let cluster = cluster_id_for_endpoint(endpoint, proto, shape, profile);
            let legacy = legacy_cluster_id_for_endpoint(endpoint, proto, shape, profile);
            if scope.cluster_id() != 0
                && cluster != 0
                && scope.cluster_id() != cluster
                && !(scope.cluster_id_legacy() != 0
                    && (scope.cluster_id_legacy() == cluster
                        || (legacy != 0 && scope.cluster_id_legacy() == legacy)))
                && legacy != scope.cluster_id()
            {
                return false;
            }
            true
        })
    })
}

/// Запись прямого исхода из измеренного `FetchResult`.
pub fn classify_fetch_result(fetch: &FetchResult) -> DirectClass {
    let observation = ProbeObservation {
        tls_verified: fetch.tls.is_some(),
        name_verified: fetch.peer_name_ok == Some(true),
        endpoint_mismatch: false,
        complete: fetch.complete,
        application_verified: fetch.application_verified
            && fetch.dns_probe.is_none()
            && fetch.r2o_volume_observation.body_framing_valid
            && !fetch.r2o_volume_observation.resource_mismatch,
        status: fetch.status,
        challenge: fetch.cloudflare_challenge,
        blocked_response: matches!(
            fetch.http_outcome,
            crate::fetch::R2oFetchHttpOutcome::Blocked
        ),
        legal_denial: matches!(
            fetch.http_outcome,
            crate::fetch::R2oFetchHttpOutcome::LegalDenial
        ),
        local_error: fetch.r2o_volume_observation.local_limit,
        dns_error: fetch.dns_probe.is_some() && !fetch.dns_reply,
        timed_out: fetch.status == 0
            && fetch.reason.as_deref().is_some_and(|reason| {
                let lower = reason.to_ascii_lowercase();
                lower.contains("timeout")
                    || lower.contains("timed out")
                    || lower.contains("тайм-аут")
                    || lower.contains("срок")
            }),
        network_transient: false,
        server_hello: fetch.handshake_verified,
        definite_block: false,
    };
    classify_probe(&observation)
}

/// Убрать сохранённый `DIRECT_CLEAR` для точной области после нового
/// доказанного блока, чтобы план мог снова примениться.
pub fn forget_catalog_direct_clear(catalog: &mut Catalog, target: &DiscoveryTarget) -> bool {
    let Some(state) = catalog.domain_state.as_mut() else {
        return false;
    };
    let before = state.observations.len();
    state.observations.retain(|observation| {
        !(observation.evidence & DOMAIN_DIRECT_CLEAR != 0
            && observation_matches_target(observation, target))
    });
    if state.observations.len() == before {
        return false;
    }
    let _ = state.restore();
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{Catalog, DomainState};
    use r2o_core::control::{SHAPE_ECH_TCP, SHAPE_MODERN};

    fn make_target(host: &str, endpoint: &str, shape: u8, profile: u8) -> DiscoveryTarget {
        DiscoveryTarget {
            host: host.into(),
            endpoint: endpoint.into(),
            family: 4,
            shape,
            tcp_profile: profile,
        }
    }

    fn direct_observation(target: &DiscoveryTarget, at: i64) -> DomainObservation {
        DomainObservation {
            name: target.host.clone(),
            key: target_group_key(target),
            evidence: DOMAIN_DIRECT_CLEAR,
            at,
            ..Default::default()
        }
    }

    #[test]
    fn direct_clear_blocks_exact_scope_but_not_other_profile_or_transport() {
        crate::network_scope::r2o_network_scope_set_test_override(Some(0x1111_2222_3333_4444));
        let target = make_target("direct.example.com", "198.51.100.10:443", SHAPE_MODERN, 2);
        let other_profile = make_target("direct.example.com", "198.51.100.10:443", SHAPE_MODERN, 1);
        let other_host = make_target("other.example.com", "198.51.100.10:443", SHAPE_MODERN, 2);
        let quic = make_target("direct.example.com", "198.51.100.10:443", SHAPE_QUIC, 0);
        let mut catalog = Catalog {
            domain_state: Some(DomainState::default()),
            ..Catalog::default()
        };
        assert!(!catalog_direct_clear(&catalog, &target));
        catalog
            .domain_state
            .as_mut()
            .unwrap()
            .learn(direct_observation(&target, 10))
            .unwrap();
        assert!(catalog_direct_clear(&catalog, &target));
        assert!(!catalog_direct_clear(&catalog, &other_profile));
        assert!(!catalog_direct_clear(&catalog, &other_host));
        assert!(!catalog_direct_clear(&catalog, &quic));
        assert!(host_direct_protected(
            &catalog,
            "direct.example.com",
            4,
            6,
            "198.51.100.10:443"
        ));
        assert!(!host_direct_protected(
            &catalog,
            "direct.example.com",
            4,
            17,
            "198.51.100.10:443"
        ));
        crate::network_scope::r2o_network_scope_set_test_override(None);
    }

    #[test]
    fn ech_and_modern_same_profile_share_direct_guard() {
        crate::network_scope::r2o_network_scope_set_test_override(Some(0x2222_3333_4444_5555));
        let modern = make_target("ech.example.com", "198.51.100.11:443", SHAPE_MODERN, 2);
        let ech = make_target("ech.example.com", "198.51.100.11:443", SHAPE_ECH_TCP, 2);
        let mut catalog = Catalog {
            domain_state: Some(DomainState::default()),
            ..Catalog::default()
        };
        catalog
            .domain_state
            .as_mut()
            .unwrap()
            .learn(direct_observation(&ech, 10))
            .unwrap();
        assert!(catalog_direct_clear(&catalog, &modern));
        assert!(forget_catalog_direct_clear(&mut catalog, &modern));
        assert!(!catalog_direct_clear(&catalog, &ech));
        assert!(!forget_catalog_direct_clear(&mut catalog, &modern));
        crate::network_scope::r2o_network_scope_set_test_override(None);
    }

    #[test]
    fn runtime_guard_clears_protection_on_confirmed_block() {
        crate::network_scope::r2o_network_scope_set_test_override(Some(0x3333_4444_5555_6666));
        let target = make_target("runtime.example.com", "198.51.100.12:443", SHAPE_MODERN, 2);
        note_direct_target(&target, DirectClass::Reachable);
        assert!(with_runtime(|runtime| {
            runtime
                .guard
                .direct_protected(&guard_scope(&target), now_ms())
        }));
        note_direct_target(&target, DirectClass::Blocked);
        assert!(!with_runtime(|runtime| {
            runtime
                .guard
                .direct_protected(&guard_scope(&target), now_ms())
        }));
        assert!(target_direct_blocked(&target));
        crate::network_scope::r2o_network_scope_set_test_override(None);
    }
}
