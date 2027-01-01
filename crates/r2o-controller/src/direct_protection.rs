//! Узкая защита подтверждённого прямого доступа от автоматических планов.
//!
//! Правило: если полный прямой ответ уже работает (200/3xx или полный
//! 4xx/5xx/CAPTCHA), автоматический подбор для этой точной области не нужен.
//! Защита хранится в ограниченном состоянии процесса и в `DIRECT_CLEAR`
//! каталога; при появлении нового доказанного блока она снимается.

use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};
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

/// Область защиты для цели Discovery: точный адрес и порт входят в ключ,
/// CDN-кластер остаётся только подсказкой.
fn guard_scope(target: &DiscoveryTarget) -> GuardScope {
    let key = target_group_key(target);
    GuardScope::new(
        target.host.as_ref(),
        target.endpoint.parse::<std::net::SocketAddr>().ok(),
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
    if !observation.endpoint.is_empty() && observation.endpoint != target.endpoint {
        return false;
    }
    let query = target_group_key(target);
    observation.key.execution_scope_fits(&query)
}

const DIRECT_BYPASS_CAPACITY: usize = 256;

#[derive(Clone, Debug)]
struct DirectBypassRecord {
    scope: GuardScope,
    wire_shape: u8,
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

/// Запомнить выставленный прямой `SET_BYPASS` вместе с точной областью
/// подтверждения: hostname, IP, порт, семейство, транспорт, форма, профиль
/// и WAN. Запись нужна только для снятия по свежему доказательству блока
/// той же области, а не по плану другого endpoint.
pub fn note_direct_bypass(target: &DiscoveryTarget, wire_shape: u8) {
    let scope = guard_scope(target);
    with_runtime(|runtime| {
        runtime.bypasses.retain(|record| {
            !(record.scope.same_exact_scope(&scope) && record.wire_shape == wire_shape)
        });
        runtime
            .bypasses
            .push_back(DirectBypassRecord { scope, wire_shape });
        while runtime.bypasses.len() > DIRECT_BYPASS_CAPACITY {
            runtime.bypasses.pop_front();
        }
    });
}

/// Забрать запомненные прямые `SET_BYPASS` только точной области цели.
/// Вызывается после свежего доказательства блока; совместимые по одному
/// имени, но другие IP/порт/профиль/WAN записи остаются нетронутыми.
pub fn take_direct_bypasses(target: &DiscoveryTarget, shapes: &[u8]) -> Vec<u8> {
    let scope = guard_scope(target);
    with_runtime(|runtime| {
        let mut taken = Vec::new();
        runtime.bypasses.retain(|record| {
            let matches =
                record.scope.same_exact_scope(&scope) && shapes.contains(&record.wire_shape);
            if !matches {
                return true;
            }
            if !taken.contains(&record.wire_shape) {
                taken.push(record.wire_shape);
            }
            false
        });
        taken
    })
}

/// Прямой доступ подтверждён для точной области цели в памяти процесса.
/// Каталожный `DIRECT_CLEAR` остаётся групповым свидетельством и подсказкой,
/// но не защищает новый IP, порт или WAN от свежей проверки.
pub fn target_direct_protected(_catalog: &Catalog, target: &DiscoveryTarget) -> bool {
    let scope = guard_scope(target);
    let now = now_ms();
    with_runtime(|runtime| runtime.guard.direct_protected(&scope, now))
}

/// Недавно для этой точной области был доказан блок: защиту прямого пути
/// можно снять, чтобы разрешить плану сохраниться.
pub fn target_direct_blocked(target: &DiscoveryTarget) -> bool {
    let scope = guard_scope(target);
    let now = now_ms();
    with_runtime(|runtime| runtime.guard.direct_state(&scope, now) == Some(DirectClass::Blocked))
}

/// Последний прямой исход для точной области цели. Нужен для сравнения
/// стадии плана с прямым соединением без расширения области по CDN.
pub fn target_direct_state(target: &DiscoveryTarget) -> Option<DirectClass> {
    let scope = guard_scope(target);
    let now = now_ms();
    with_runtime(|runtime| runtime.guard.direct_state(&scope, now))
}

/// Подтверждённый прямой доступ другого endpoint того же имени/транспорта,
/// формы, профиля и WAN. Широкая автоматическая установка именного плана в
/// этом случае запрещена, чтобы не затронуть рабочий адрес.
pub fn target_direct_conflict(target: &DiscoveryTarget) -> bool {
    let scope = guard_scope(target);
    let now = now_ms();
    with_runtime(|runtime| runtime.guard.other_endpoint_protected(&scope, now))
}

/// Реальное независимое наблюдение другого транспорта (TCP против QUIC) в
/// совместимом контексте имени, endpoint, семейства и WAN. Используется для
/// TransportDivergence вместо повторного использования вердикта текущей пробы.
pub fn other_transport_direct_works(target: &DiscoveryTarget) -> bool {
    let scope = guard_scope(target);
    let now = now_ms();
    with_runtime(|runtime| runtime.guard.other_transport_protected(&scope, now))
}

/// Для раннего SYN/выбора до ClientHello: прямое подтверждение по имени,
/// точному адресу и порту, семейству, транспорту и WAN. Профиль клиента до
/// ClientHello неизвестен, поэтому совпадение любого подтверждённого профиля
/// на этом же endpoint лишь отменяет дополнительный preflight и не меняет
/// базовую SYN-пробу холодного открытия. CDN-кластер не расширяет область.
pub fn host_direct_protected(
    _catalog: &Catalog,
    host: &str,
    family: u8,
    transport: u8,
    endpoint: &str,
) -> bool {
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let Ok(endpoint) = endpoint.parse::<std::net::SocketAddr>() else {
        return false;
    };
    if endpoint.is_ipv4() != (family == 4) {
        return false;
    }
    let now = now_ms();
    let endpoint_text = endpoint.to_string();
    let network_id = r2o_network_id_for_endpoint(&endpoint_text);
    with_runtime(|runtime| {
        runtime.guard.direct_protected_matching(now, |scope| {
            if !scope.host().eq_ignore_ascii_case(host)
                || scope.endpoint() != Some(endpoint)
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
    use r2o_core::control::{SHAPE_ECH_TCP, SHAPE_LEGACY, SHAPE_MODERN};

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

    fn catalog_direct_clear_exists(catalog: &Catalog, target: &DiscoveryTarget) -> bool {
        catalog.domain_state.as_ref().is_some_and(|state| {
            state.observations.iter().any(|observation| {
                observation.evidence & DOMAIN_DIRECT_CLEAR != 0
                    && observation_matches_target(observation, target)
            })
        })
    }

    #[test]
    fn direct_clear_blocks_exact_scope_but_not_other_ip_port_wan_or_profile() {
        crate::network_scope::r2o_network_scope_set_test_override(Some(0x1111_2222_3333_4444));
        let target = make_target("direct.example.com", "198.51.100.10:443", SHAPE_MODERN, 2);
        let other_profile = make_target("direct.example.com", "198.51.100.10:443", SHAPE_MODERN, 1);
        let other_host = make_target("other.example.com", "198.51.100.10:443", SHAPE_MODERN, 2);
        let other_ip = make_target("direct.example.com", "198.51.100.11:443", SHAPE_MODERN, 2);
        let other_port = make_target("direct.example.com", "198.51.100.10:8443", SHAPE_MODERN, 2);
        let quic = make_target("direct.example.com", "198.51.100.10:443", SHAPE_QUIC, 0);
        // Каталожный DIRECT_CLEAR — групповое свидетельство и подсказка, но не
        // точная runtime-защита: после перезапуска или смены IP нужна свежая
        // проверка, поэтому один каталог ничего не блокирует.
        let mut catalog = Catalog {
            domain_state: Some(DomainState::default()),
            ..Catalog::default()
        };
        catalog
            .domain_state
            .as_mut()
            .unwrap()
            .learn(direct_observation(&target, 10))
            .unwrap();
        assert!(!target_direct_protected(&catalog, &target));

        note_direct_target(&target, DirectClass::Reachable);
        assert!(target_direct_protected(&catalog, &target));
        assert!(!target_direct_protected(&catalog, &other_profile));
        assert!(!target_direct_protected(&catalog, &other_host));
        assert!(!target_direct_protected(&catalog, &other_ip));
        assert!(!target_direct_protected(&catalog, &other_port));
        assert!(!target_direct_protected(&catalog, &quic));
        assert!(host_direct_protected(
            &catalog,
            "direct.example.com",
            4,
            6,
            "198.51.100.10:443"
        ));
        // Смена IP/порта не наследует защиту и допускает свежую проверку.
        assert!(!host_direct_protected(
            &catalog,
            "direct.example.com",
            4,
            6,
            "198.51.100.11:443"
        ));
        assert!(!host_direct_protected(
            &catalog,
            "direct.example.com",
            4,
            6,
            "198.51.100.10:8443"
        ));
        assert!(!host_direct_protected(
            &catalog,
            "direct.example.com",
            4,
            17,
            "198.51.100.10:443"
        ));
        // Смена WAN также требует свежей проверки.
        crate::network_scope::r2o_network_scope_set_test_override(Some(0x9999_8888_7777_6666));
        assert!(!target_direct_protected(&catalog, &target));
        assert!(!host_direct_protected(
            &catalog,
            "direct.example.com",
            4,
            6,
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
        note_direct_target(&ech, DirectClass::Working);
        assert!(target_direct_protected(&catalog, &modern));
        assert!(forget_catalog_direct_clear(&mut catalog, &modern));
        assert!(!catalog_direct_clear_exists(&catalog, &ech));
        assert!(!forget_catalog_direct_clear(&mut catalog, &modern));
        // Снятие групповой записи не снимает точную runtime-защиту.
        assert!(target_direct_protected(&catalog, &modern));
        crate::network_scope::r2o_network_scope_set_test_override(None);
    }

    #[test]
    fn other_transport_requires_real_success_in_compatible_context() {
        crate::network_scope::r2o_network_scope_set_test_override(Some(0x4444_5555_6666_7777));
        let tcp = make_target("split.example.com", "198.51.100.20:443", SHAPE_MODERN, 2);
        let quic = make_target("split.example.com", "198.51.100.20:443", SHAPE_QUIC, 0);
        let other_host = make_target("other.example.com", "198.51.100.20:443", SHAPE_QUIC, 0);
        let other_ip = make_target("split.example.com", "198.51.100.21:443", SHAPE_QUIC, 0);
        let other_family = DiscoveryTarget {
            family: 6,
            ..quic.clone()
        };
        assert!(!other_transport_direct_works(&tcp));
        // Реальное рабочее наблюдение TCP не подменяет текущую неудачную
        // QUIC-пробу и наоборот.
        note_direct_target(&quic, DirectClass::Working);
        assert!(other_transport_direct_works(&tcp));
        assert!(!other_transport_direct_works(&quic));
        assert!(other_transport_direct_works(&make_target(
            "split.example.com",
            "198.51.100.20:443",
            SHAPE_LEGACY,
            1
        )));
        note_direct_target(&tcp, DirectClass::Working);
        assert!(other_transport_direct_works(&quic));
        assert!(!other_transport_direct_works(&other_host));
        assert!(!other_transport_direct_works(&other_ip));
        assert!(!other_transport_direct_works(&other_family));
        // Смена WAN инвалидирует независимое наблюдение.
        crate::network_scope::r2o_network_scope_set_test_override(Some(0x7777_6666_5555_4444));
        assert!(!other_transport_direct_works(&tcp));
        assert!(!other_transport_direct_works(&quic));
        crate::network_scope::r2o_network_scope_set_test_override(None);
    }

    #[test]
    fn direct_bypasses_keep_exact_endpoint_profile_and_wan_scope() {
        use r2o_core::control::SHAPE_MODERN_TS;
        crate::network_scope::r2o_network_scope_set_test_override(Some(0x5555_1234_5678_9abc));
        let target = make_target(
            "bypass-scope.example.com",
            "198.51.100.30:443",
            SHAPE_MODERN,
            2,
        );
        note_direct_bypass(&target, SHAPE_MODERN_TS);
        let other_ip = make_target(
            "bypass-scope.example.com",
            "198.51.100.31:443",
            SHAPE_MODERN,
            2,
        );
        let other_port = make_target(
            "bypass-scope.example.com",
            "198.51.100.30:8443",
            SHAPE_MODERN,
            2,
        );
        let other_profile = make_target(
            "bypass-scope.example.com",
            "198.51.100.30:443",
            SHAPE_MODERN,
            1,
        );
        assert!(take_direct_bypasses(&other_ip, &[SHAPE_MODERN_TS]).is_empty());
        assert!(take_direct_bypasses(&other_port, &[SHAPE_MODERN_TS]).is_empty());
        assert!(take_direct_bypasses(&other_profile, &[SHAPE_MODERN_TS]).is_empty());
        assert_eq!(
            take_direct_bypasses(&target, &[SHAPE_MODERN_TS]),
            vec![SHAPE_MODERN_TS]
        );
        assert!(
            take_direct_bypasses(&target, &[SHAPE_MODERN_TS]).is_empty(),
            "снятый bypass не возвращается повторно"
        );

        note_direct_bypass(&target, SHAPE_MODERN_TS);
        crate::network_scope::r2o_network_scope_set_test_override(Some(0x9999_1234_5678_9abc));
        assert!(
            take_direct_bypasses(&target, &[SHAPE_MODERN_TS]).is_empty(),
            "другой WAN не снимает bypass прежней области"
        );
        crate::network_scope::r2o_network_scope_set_test_override(Some(0x5555_1234_5678_9abc));
        assert_eq!(
            take_direct_bypasses(&target, &[SHAPE_MODERN_TS]),
            vec![SHAPE_MODERN_TS]
        );
        crate::network_scope::r2o_network_scope_set_test_override(None);
    }

    #[test]
    fn inconclusive_direct_result_neither_protects_nor_blocks() {
        crate::network_scope::r2o_network_scope_set_test_override(Some(0x2222_aaaa_bbbb_cccc));
        let target = make_target(
            "inconclusive.example.com",
            "198.51.100.32:443",
            SHAPE_MODERN,
            2,
        );
        for class in [
            DirectClass::Inconclusive,
            DirectClass::Incomplete,
            DirectClass::Timeout,
            DirectClass::LocalError,
            DirectClass::DnsFailure,
        ] {
            note_direct_target(&target, class);
            assert!(!target_direct_protected(&Catalog::default(), &target));
            assert!(!target_direct_blocked(&target));
        }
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
