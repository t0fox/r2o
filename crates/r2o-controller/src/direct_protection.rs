//! Интеграция политики [`r2o_core::direct_guard`] с каталогом и целями
//! Discovery.
//!
//! Здесь собраны запросы к `DIRECT_CLEAR`, распознавание сомнительных
//! привязок старого каталога, снимок последнего рабочего состояния и
//! автооткат автоматической привязки. Состояние в памяти ограничено:
//! [`DirectGuard`] и [`LastWorkingStore`] хранят не больше фиксированного
//! числа записей, не пишут на flash и не требуют постоянного опроса.

use std::collections::VecDeque;
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use r2o_core::control::{SHAPE_ECH_TCP, SHAPE_MODERN, SHAPE_QUIC, r2o_link_shape_tcp_base};
use r2o_core::direct_guard::{
    CandidateEvidence, Comparison, DirectClass, DirectGuard, GuardScope, ProbeObservation,
    PromotionDecision, RollbackDecision, classify_probe, compare_direct_plan, evaluate_candidate,
    rollback_decision,
};

use crate::catalog::{
    Binding, Catalog, DomainObservation, GroupKey, cluster_id_for_endpoint,
    legacy_cluster_id_for_endpoint,
};
use crate::discovery::{
    DiscoveryTarget, R2O_INPUT_TRANSFER, bind_confirmed, binding_matches_tcp_profile,
    update_direct_clear_bindings,
};
use crate::fetch::FetchResult;
use crate::network_scope::{
    R2O_NETWORK_ID_UNKNOWN, r2o_client_profile, r2o_network_id_for_endpoint,
};

pub const DOMAIN_DIRECT_CLEAR: u8 = 2;
pub const LAST_WORKING_CAPACITY: usize = 64;
const R2O_VERBY_PROBE_HANDSHAKE: u8 = 5;
const R2O_VERBY_REPLAY_HANDSHAKE: u8 = 6;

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
pub fn target_group_key(target: &DiscoveryTarget) -> GroupKey {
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
pub fn guard_scope(target: &DiscoveryTarget) -> GuardScope {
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

/// Область защиты для имени без измеренной формы/профиля (ранний SYN).
pub fn host_guard_scope(
    host: &str,
    family: u8,
    transport: u8,
    shape: u8,
    tcp_profile: u8,
    endpoint: &str,
) -> GuardScope {
    let proto = if transport == 17 { "quic" } else { "tls" };
    GuardScope::new(
        host,
        family,
        transport,
        shape,
        tcp_profile,
        r2o_network_id_for_endpoint(endpoint),
        cluster_id_for_endpoint(endpoint, proto, shape, tcp_profile),
        legacy_cluster_id_for_endpoint(endpoint, proto, shape, tcp_profile),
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
pub fn catalog_direct_clear(catalog: &Catalog, target: &DiscoveryTarget) -> bool {
    catalog.domain_state.as_ref().is_some_and(|state| {
        state.observations.iter().any(|observation| {
            observation.evidence & DOMAIN_DIRECT_CLEAR != 0
                && observation_matches_target(observation, target)
        })
    })
}

/// Есть ли в каталоге `DIRECT_CLEAR` для имени и транспорта без привязки к
/// конкретной форме/профилю (ранний выбор до ClientHello).
pub fn catalog_host_direct_clear(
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

#[derive(Default)]
pub struct DirectProtectionRuntime {
    pub guard: DirectGuard,
    pub last_working: LastWorkingStore,
}

fn runtime() -> &'static Mutex<DirectProtectionRuntime> {
    static RUNTIME: OnceLock<Mutex<DirectProtectionRuntime>> = OnceLock::new();
    RUNTIME.get_or_init(|| Mutex::new(DirectProtectionRuntime::default()))
}

/// Монотонное время в миллисекундах от первого обращения.
pub fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

/// Текущее время в секундах Unix.
pub fn wall_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn with_runtime<R>(f: impl FnOnce(&mut DirectProtectionRuntime) -> R) -> R {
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

/// Записать прямой исход для имени без точной формы (ранний SYN).
pub fn note_direct_host(
    host: &str,
    family: u8,
    transport: u8,
    shape: u8,
    tcp_profile: u8,
    endpoint: &str,
    class: DirectClass,
) {
    let scope = host_guard_scope(host, family, transport, shape, tcp_profile, endpoint);
    with_runtime(|runtime| runtime.guard.note_direct(scope, class, now_ms()));
}

/// Прямой доступ подтверждён для точной области цели (каталог или память).
pub fn target_direct_protected(catalog: &Catalog, target: &DiscoveryTarget) -> bool {
    let scope = guard_scope(target);
    let now = now_ms();
    let runtime_protected = with_runtime(|runtime| runtime.guard.direct_protected(&scope, now));
    runtime_protected || catalog_direct_clear(catalog, target)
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

/// Классификация ошибки прямого зонда. Одиночная ошибка не доказывает
/// блокировку; локальные/DNS/тайм-ауты отделены от сетевого отказа.
pub fn classify_fetch_error(error: &str) -> DirectClass {
    let lower = error.to_ascii_lowercase();
    if lower.contains("tcp-профиль")
        || lower.contains("метк")
        || lower.contains("локальн")
        || lower.contains("permission")
        || lower.contains("operation not permitted")
        || lower.contains("resource temporarily unavailable")
    {
        return DirectClass::LocalError;
    }
    if lower.contains("резолв")
        || lower.contains("resolve")
        || lower.contains("dns")
        || lower.contains("не удалось определить адрес")
    {
        return DirectClass::DnsFailure;
    }
    if lower.contains("тайм-аут")
        || lower.contains("timeout")
        || lower.contains("timed out")
        || lower.contains("срок")
    {
        return DirectClass::Timeout;
    }
    DirectClass::Inconclusive
}

/// Проверить временного кандидата (этап 3) и сравнить прямой путь с планом
/// (этап 4) через общую политику.
pub fn candidate_decision(evidence: &CandidateEvidence) -> PromotionDecision {
    evaluate_candidate(evidence)
}

pub fn comparison(direct: DirectClass, plan: DirectClass) -> Comparison {
    compare_direct_plan(direct, plan)
}

pub fn rollback_action(
    plan_applied: bool,
    direct: DirectClass,
    confirmed_plan_failure: bool,
) -> RollbackDecision {
    rollback_decision(plan_applied, direct, confirmed_plan_failure)
}

fn normalized_transport(binding: &Binding) -> u8 {
    if binding.transport == 0 {
        6
    } else {
        binding.transport
    }
}

fn normalized_family(binding: &Binding) -> u8 {
    if binding.family == 0 {
        4
    } else {
        binding.family
    }
}

fn shape_compatible(left: u8, right: u8) -> bool {
    if left == 0 || right == 0 {
        return true;
    }
    let left = r2o_link_shape_tcp_base(left);
    let right = r2o_link_shape_tcp_base(right);
    left == right
        || matches!(
            (left, right),
            (SHAPE_MODERN, SHAPE_ECH_TCP) | (SHAPE_ECH_TCP, SHAPE_MODERN)
        )
}

fn binding_endpoint_cluster_fits(binding: &Binding, target: &DiscoveryTarget) -> bool {
    if binding.endpoint.is_empty() || target.endpoint.is_empty() {
        return true;
    }
    let proto = proto_for_target(target);
    let binding_profile = if binding.tcp_profile == 0 {
        target.tcp_profile()
    } else {
        binding.tcp_profile
    };
    let binding_cluster =
        cluster_id_for_endpoint(&binding.endpoint, proto, binding.shape, binding_profile);
    let target_cluster =
        cluster_id_for_endpoint(&target.endpoint, proto, target.shape, target.tcp_profile());
    binding_cluster == 0 || target_cluster == 0 || binding_cluster == target_cluster
}

/// Совпадает ли привязка с точной областью цели без переноса на чужой CDN,
/// профиль, семейство или транспорт.
pub fn binding_matches_target(binding: &Binding, target: &DiscoveryTarget) -> bool {
    if !binding.enabled
        || binding.kind != target.binding_kind()
        || !binding.target.eq_ignore_ascii_case(&target.host)
        || normalized_transport(binding) != transport_for_shape(target.shape)
        || normalized_family(binding) != target.family
        || !shape_compatible(binding.shape, target.shape)
        || !(target.tcp_profile() == 0
            || binding.tcp_profile == 0
            || binding_matches_tcp_profile(binding, target.tcp_profile()))
        || !target_matches_binding_port(binding, target)
        || !binding_endpoint_cluster_fits(binding, target)
    {
        return false;
    }
    true
}

fn target_matches_binding_port(binding: &Binding, target: &DiscoveryTarget) -> bool {
    let Some(endpoint) = target.endpoint.parse::<SocketAddr>().ok() else {
        return binding.port == 0;
    };
    if binding.kind == "addr" {
        binding.port == 0 || binding.port == endpoint.port()
    } else {
        binding.port == 0
    }
}

/// Сомнительная автоматическая привязка старого или нового каталога:
/// предварительный уровень, подтверждение только рукопожатием/повтором,
/// неизвестный TCP-профиль или перенос чужого плана. Возвращает привязку и
/// ключ её состояния для ограничения повторных перепроверок.
pub fn questionable_binding<'a>(
    catalog: &'a Catalog,
    target: &DiscoveryTarget,
) -> Option<(&'a Binding, u64)> {
    for box_record in &catalog.boxes {
        for binding in &box_record.bindings {
            if !binding_matches_target(binding, target) {
                continue;
            }
            // Доверяем без перепроверки только сильной привязке, полученной
            // из прикладного обмена реального клиента, с известным профилем
            // и формой. Всё остальное (включая старые probe/replay записи,
            // перенос и ответы без клиентского замера) перепроверяется один
            // раз на состояние при обращении к ресурсу.
            let strong_client_proof = binding.level >= 3
                && binding.verified_by == 2
                && binding.input == crate::discovery::R2O_INPUT_CLIENT
                && binding.tcp_profile != 0
                && binding.shape != 0
                && binding.confirmed > 0
                && binding.input != R2O_INPUT_TRANSFER
                && binding.recheck_since.is_none();
            let questionable = !strong_client_proof
                || matches!(
                    binding.verified_by,
                    R2O_VERBY_PROBE_HANDSHAKE | R2O_VERBY_REPLAY_HANDSHAKE
                )
                || binding.tcp_profile == 0
                || binding.shape == 0
                || binding.confirmed == 0
                || binding.input == R2O_INPUT_TRANSFER
                || binding.recheck_since.is_some();
            if questionable {
                return Some((binding, binding_state_key(binding)));
            }
        }
    }
    None
}

fn binding_state_key(binding: &Binding) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    binding.plan_id.hash(&mut hasher);
    binding.target.hash(&mut hasher);
    binding.shape.hash(&mut hasher);
    binding.tcp_profile.hash(&mut hasher);
    binding.level.hash(&mut hasher);
    binding.verified_by.hash(&mut hasher);
    binding.input.hash(&mut hasher);
    binding.confirmed.hash(&mut hasher);
    binding.successes.hash(&mut hasher);
    binding.endpoint.hash(&mut hasher);
    hasher.finish()
}

/// Проверить, пора ли один раз перепроверить сомнительную привязку при
/// обращении к ресурсу. Состояние ограничено и не пишется на flash.
pub fn recheck_due(target: &DiscoveryTarget, binding_key: u64, now_ms: u64, ttl_ms: u64) -> bool {
    let scope = guard_scope(target);
    with_runtime(|runtime| {
        runtime
            .guard
            .recheck_due(&scope, binding_key, now_ms, ttl_ms)
    })
}

#[derive(Clone)]
struct LastWorkingEntry {
    scope: GuardScope,
    binding: Option<Binding>,
}

/// Ограниченный снимок предыдущего рабочего состояния автоматической
/// привязки. Хранится только в памяти: после перезапуска каталог сам
/// содержит последнюю подтверждённую запись.
#[derive(Default)]
pub struct LastWorkingStore {
    entries: VecDeque<LastWorkingEntry>,
}

impl LastWorkingStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Запомнить состояние до записи новой автоматической привязки.
    /// `previous = None` означает, что до плана работал прямой путь.
    pub fn remember(&mut self, scope: GuardScope, previous: Option<Binding>) {
        self.entries.retain(|entry| !entry.scope.matches(&scope));
        self.entries.push_back(LastWorkingEntry {
            scope,
            binding: previous,
        });
        while self.entries.len() > LAST_WORKING_CAPACITY {
            self.entries.pop_front();
        }
    }

    pub fn previous(&self, scope: &GuardScope) -> Option<Option<Binding>> {
        self.entries
            .iter()
            .rev()
            .find(|entry| entry.scope.matches(scope))
            .map(|entry| entry.binding.clone())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Результат автоотката автоматических привязок.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RollbackUpdate {
    pub marked: usize,
    pub waiting: usize,
    pub delete_name_shapes: u32,
    pub delete_addr_shapes: u32,
    pub delete_endpoint_shapes: u32,
    pub denied_plans: Vec<String>,
    pub restored_plan: Option<String>,
    pub changed: bool,
}

impl RollbackUpdate {
    pub fn delete_shapes(&self) -> impl Iterator<Item = u8> + '_ {
        (0_u8..=31).filter(move |shape| self.delete_name_shapes & (1_u32 << shape) != 0)
    }

    pub fn delete_addr_shapes(&self) -> impl Iterator<Item = u8> + '_ {
        (0_u8..=31).filter(move |shape| self.delete_addr_shapes & (1_u32 << shape) != 0)
    }

    pub fn delete_endpoint_shapes(&self) -> impl Iterator<Item = u8> + '_ {
        (0_u8..=31).filter(move |shape| self.delete_endpoint_shapes & (1_u32 << shape) != 0)
    }

    pub fn any_change(&self) -> bool {
        self.changed || self.marked != 0 || self.restored_plan.is_some()
    }
}

fn wire_shape_for_binding(binding: &Binding) -> u8 {
    crate::discovery::r2o_binding_wire_shape(binding.shape, binding.transport, binding.tcp_profile)
}

fn plan_exists(catalog: &Catalog, plan_id: &str) -> bool {
    catalog.boxes.iter().any(|record| {
        record
            .plans
            .iter()
            .any(|plan| plan.enabled && plan.id == plan_id)
    })
}

/// Снять ошибочную автоматическую привязку из runtime и каталога.
///
/// Если сохранено предыдущее рабочее состояние с другим планом и он ещё
/// есть в каталоге и не запрещён, привязка восстанавливается на него.
/// Иначе привязка помечается `recheck_since`, снимается с runtime и её план
/// запрещается в `DirectGuard` до новых доказательств. Ручные правила
/// (статический план datapath и пользовательские исключения) не меняются.
#[allow(clippy::too_many_arguments)]
pub fn rollback_automatic_bindings(
    catalog: &mut Catalog,
    target: &DiscoveryTarget,
    bad_plan_id: Option<&str>,
    previous: Option<&Binding>,
    now: i64,
    monotonic_now: Instant,
    guard: &mut DirectGuard,
    scope: &GuardScope,
    now_ms: u64,
) -> RollbackUpdate {
    let mut update = RollbackUpdate::default();
    let bad_plan_id = bad_plan_id.map(str::to_ascii_lowercase);
    let target_transport = transport_for_shape(target.shape);
    let target_base = r2o_link_shape_tcp_base(target.shape);
    let previous_plan = previous.filter(|binding| {
        binding.plan_id != bad_plan_id.as_deref().unwrap_or("")
            && plan_exists(catalog, &binding.plan_id)
            && !guard.plan_denied(scope, &binding.plan_id)
    });
    let target_endpoint_ip = target
        .endpoint
        .parse::<SocketAddr>()
        .ok()
        .map(|endpoint| endpoint.ip());
    for box_index in 0..catalog.boxes.len() {
        let mut box_changed = false;
        let mut binding_index = 0;
        while binding_index < catalog.boxes[box_index].bindings.len() {
            let binding = &catalog.boxes[box_index].bindings[binding_index];
            let same_name_scope = binding.kind == target.binding_kind()
                && binding.target.eq_ignore_ascii_case(&target.host);
            // Адресная привязка endpoint могла быть применена к именованному
            // потоку. Если именно её план подтверждённо не подошёл, снимаем и
            // её, не трогая чужие адреса/планы.
            let same_bad_addr_scope = binding.kind == "addr"
                && bad_plan_id
                    .as_deref()
                    .is_some_and(|plan| binding.plan_id.eq_ignore_ascii_case(plan))
                && target_endpoint_ip
                    .is_some_and(|ip| binding.target.parse::<std::net::IpAddr>().ok() == Some(ip));
            let matches_scope = binding.enabled
                && (same_name_scope || same_bad_addr_scope)
                && normalized_transport(binding) == target_transport
                && normalized_family(binding) == target.family
                && (binding.shape == 0
                    || shape_compatible(binding.shape, target.shape)
                    || r2o_link_shape_tcp_base(binding.shape) == target_base)
                && (target.tcp_profile() == 0
                    || binding.tcp_profile == 0
                    || binding.tcp_profile == target.tcp_profile())
                && target_matches_binding_port(binding, target)
                && binding_endpoint_cluster_fits(binding, target);
            let matches_plan = bad_plan_id
                .as_deref()
                .is_none_or(|plan| binding.plan_id.eq_ignore_ascii_case(plan));
            if !matches_scope || !matches_plan {
                binding_index += 1;
                continue;
            }
            let bad_shape = wire_shape_for_binding(binding);
            let bad_plan = binding.plan_id.to_string();
            let bad_port = binding.port;
            let bad_kind = binding.kind.clone();
            if same_name_scope && let Some(previous) = previous_plan {
                let mut restored = binding.clone();
                restored.plan_id.clone_from(&previous.plan_id);
                restored.shape = previous.shape;
                restored.tcp_profile = previous.tcp_profile;
                restored.level = previous.level.max(2);
                restored.confirmed = previous.confirmed.max(now.max(1));
                restored.successes = previous.successes.max(1);
                restored.enabled = true;
                restored.verified_by = previous.verified_by;
                restored.input = previous.input;
                restored.probe_path = previous.probe_path.clone();
                restored.ech_origin = previous.ech_origin.clone();
                restored.endpoint = if previous.endpoint.is_empty() {
                    binding.endpoint.clone()
                } else {
                    previous.endpoint.clone()
                };
                restored.recheck_since = None;
                restored.recheck_mono = None;
                restored.budget = previous.budget;
                if bad_plan.as_str() != previous.plan_id.as_str() {
                    update.denied_plans.push(bad_plan.clone());
                    guard.deny_plan(scope.clone(), &bad_plan, now_ms);
                }
                let mask = if bad_kind == "addr" {
                    if bad_port != 0 {
                        &mut update.delete_endpoint_shapes
                    } else {
                        &mut update.delete_addr_shapes
                    }
                } else {
                    &mut update.delete_name_shapes
                };
                *mask |= 1_u32 << bad_shape.min(31);
                catalog.boxes[box_index].bindings[binding_index] = restored;
                update.restored_plan = Some(previous.plan_id.to_string());
                update.changed = true;
                box_changed = true;
                binding_index += 1;
                continue;
            }
            if binding.recheck_since.is_some_and(|since| since != 0) {
                update.waiting += 1;
                binding_index += 1;
                continue;
            }
            let binding = &mut catalog.boxes[box_index].bindings[binding_index];
            binding.recheck_since = Some(now.max(1));
            binding.recheck_mono = Some(monotonic_now);
            let mask = if binding.kind == "addr" {
                if binding.port != 0 {
                    &mut update.delete_endpoint_shapes
                } else {
                    &mut update.delete_addr_shapes
                }
            } else {
                &mut update.delete_name_shapes
            };
            *mask |= 1_u32 << bad_shape.min(31);
            update.marked += 1;
            update.changed = true;
            box_changed = true;
            if !bad_plan.is_empty() && !update.denied_plans.contains(&bad_plan) {
                update.denied_plans.push(bad_plan.clone());
                guard.deny_plan(scope.clone(), &bad_plan, now_ms);
            }
            binding_index += 1;
        }
        if box_changed {
            catalog.boxes[box_index].updated = now.max(1);
        }
    }
    update
}

/// Снять прямую защиту с точной области: пометить или удалить совместимые
/// автоматические привязки. Обёртка над существующим
/// [`update_direct_clear_bindings`] с сохранением контракта C.
pub fn mark_direct_clear_bindings(
    catalog: &mut Catalog,
    target: &DiscoveryTarget,
    now: i64,
    monotonic_now: Instant,
) -> crate::discovery::DirectClearBindingUpdate {
    update_direct_clear_bindings(catalog, target, now, monotonic_now)
}

/// Проверить, есть ли у цели разрешённый к сохранению сильный план (не
/// запрещённый после автоотката). Используется селекторами автоматических
/// кандидатов, чтобы плохой план не применился повторно без новых доказательств.
pub fn plan_denied_for_target(target: &DiscoveryTarget, plan_id: &str) -> bool {
    let scope = guard_scope(target);
    with_runtime(|runtime| runtime.guard.plan_denied(&scope, plan_id))
}

/// Снять запрет плана после нового подтверждённого доказательства.
pub fn clear_plan_denial(target: &DiscoveryTarget, plan_id: &str) {
    let scope = guard_scope(target);
    with_runtime(|runtime| runtime.guard.clear_denied_plan(&scope, plan_id));
}

/// Запомнить предыдущее рабочее состояние перед записью автоматической
/// привязки.
pub fn remember_last_working(target: &DiscoveryTarget, previous: Option<Binding>) {
    let scope = guard_scope(target);
    with_runtime(|runtime| runtime.last_working.remember(scope, previous));
}

pub fn last_working_for(target: &DiscoveryTarget) -> Option<Option<Binding>> {
    let scope = guard_scope(target);
    with_runtime(|runtime| runtime.last_working.previous(&scope))
}

/// Найти текущую автоматическую привязку цели, которую заменит новая запись.
pub fn existing_binding_for_target(catalog: &Catalog, target: &DiscoveryTarget) -> Option<Binding> {
    catalog
        .boxes
        .iter()
        .flat_map(|record| &record.bindings)
        .find(|binding| binding_matches_target(binding, target) && binding.level >= 2)
        .cloned()
}

/// Восстановить привязку к предыдущему плану, если он существует и не
/// запрещён, либо вернуть `None`.
pub fn restore_previous_binding(
    catalog: &mut Catalog,
    target: &DiscoveryTarget,
    previous: &Binding,
    now: i64,
) -> Result<(), String> {
    if !plan_exists(catalog, &previous.plan_id) {
        return Err("предыдущий план исчез из каталога".into());
    }
    for box_record in &mut catalog.boxes {
        for binding in &mut box_record.bindings {
            if binding_matches_target(binding, target) {
                binding.plan_id = previous.plan_id.clone();
                binding.shape = previous.shape;
                binding.tcp_profile = previous.tcp_profile;
                binding.level = previous.level.max(2);
                binding.confirmed = previous.confirmed.max(now.max(1));
                binding.successes = previous.successes.max(1);
                binding.enabled = true;
                binding.verified_by = previous.verified_by;
                binding.input = previous.input;
                binding.probe_path = previous.probe_path.clone();
                binding.ech_origin = previous.ech_origin.clone();
                binding.recheck_since = None;
                binding.recheck_mono = None;
                binding.budget = previous.budget;
                box_record.updated = now.max(1);
                return Ok(());
            }
        }
    }
    // Если старая запись была удалена, пересоздаём её через bind_confirmed.
    let source_box = catalog
        .boxes
        .iter()
        .find(|record| {
            record
                .plans
                .iter()
                .any(|plan| plan.id == previous.plan_id && plan.enabled)
        })
        .map(|record| record.id.to_string())
        .ok_or("предыдущий план не найден в коробке каталога")?;
    let (plan_text, proto) = catalog
        .boxes
        .iter()
        .flat_map(|record| &record.plans)
        .find(|plan| plan.id == previous.plan_id && plan.enabled)
        .map(|plan| (plan.text.to_string(), plan.proto.to_string()))
        .ok_or("предыдущий план не найден в каталоге")?;
    bind_confirmed(
        catalog,
        &source_box,
        &previous.plan_id,
        &plan_text,
        &proto,
        &target.host,
        target.binding_kind(),
        transport_for_shape(target.shape),
        target.family,
        previous.shape,
        previous.tcp_profile,
        previous.verified_by,
        previous.input,
        now.max(1),
        previous.port,
        &target.endpoint,
        None,
    )?;
    if let Some(binding) = catalog
        .boxes
        .iter_mut()
        .flat_map(|record| &mut record.bindings)
        .find(|binding| binding_matches_target(binding, target))
    {
        binding.level = previous.level.max(2);
        binding.successes = previous.successes.max(1);
        binding.confirmed = previous.confirmed.max(now.max(1));
        binding.probe_path = previous.probe_path.clone();
        binding.ech_origin = previous.ech_origin.clone();
    }
    Ok(())
}

/// Преобразовать изменение каталога автоотката в команды снятия runtime
/// для имени или адресной цели.
pub fn rollback_delete_commands(
    target: &DiscoveryTarget,
    update: &RollbackUpdate,
) -> Result<Vec<(Vec<u8>, u16)>, &'static str> {
    let mut commands = Vec::new();
    let transport = transport_for_shape(target.shape);
    for shape in update.delete_shapes() {
        if let Some(address) = target.address_key() {
            commands.push((
                r2o_core::control::encode_delete_addr(address, shape)?,
                r2o_core::control::COMMAND_DEL_ADDR,
            ));
        } else {
            commands.push((
                r2o_core::control::encode_delete_name(
                    &target.host,
                    transport,
                    shape,
                    target.family,
                )?,
                r2o_core::control::COMMAND_DEL_NAME,
            ));
        }
    }
    for shape in update.delete_addr_shapes() {
        let address = target
            .address_key()
            .or_else(|| {
                target
                    .endpoint
                    .parse::<SocketAddr>()
                    .ok()
                    .map(|endpoint| endpoint.ip())
            })
            .ok_or("не задан адрес для снятия адресного плана")?;
        commands.push((
            r2o_core::control::encode_delete_addr(address, shape)?,
            r2o_core::control::COMMAND_DEL_ADDR,
        ));
    }
    for shape in update.delete_endpoint_shapes() {
        let endpoint = target
            .endpoint
            .parse::<SocketAddr>()
            .map_err(|_| "не задан endpoint для снятия адресного плана")?;
        commands.push((
            r2o_core::control::encode_delete_endpoint(endpoint, shape)?,
            r2o_core::control::COMMAND_DEL_ENDPOINT,
        ));
    }
    Ok(commands)
}

/// Записать прямой `DIRECT_CLEAR` в `DomainState` для цели через штатный
/// `groups::learn`. Возвращает `true`, если запись изменила состояние.
pub fn record_direct_clear_observation(
    catalog: &mut Catalog,
    target: &DiscoveryTarget,
    now: i64,
) -> Result<bool, crate::catalog::CatalogError> {
    if target.is_excluded()
        || target.host.parse::<std::net::IpAddr>().is_ok()
        || crate::domain::registrable_domain(&target.host).is_none()
    {
        return Ok(false);
    }
    let state = catalog
        .domain_state
        .get_or_insert_with(crate::catalog::DomainState::default);
    state.resolve_pending_network_at(now);
    let key = target_group_key(target);
    if key.network_id == 0 || key.network_id == R2O_NETWORK_ID_UNKNOWN {
        state.defer_network_observation_at(
            DomainObservation {
                name: target.host.clone(),
                plan_id: Default::default(),
                key,
                evidence: DOMAIN_DIRECT_CLEAR,
                at: now.max(1),
                ..Default::default()
            },
            &target.endpoint,
            crate::route_scope::r2o_route_scope_generation(),
            now,
        );
        return Ok(true);
    }
    state.learn(DomainObservation {
        name: target.host.clone(),
        plan_id: Default::default(),
        key,
        evidence: DOMAIN_DIRECT_CLEAR,
        at: now.max(1),
        source: 0,
        verified_by: 0,
        cost_ms: 0,
        probes: 0,
        last_success: 0,
    })
}

/// Совместимость старого каталога: отсутствие новых полей в `Binding` и
/// `DomainObservation` читается как wildcard (`0`) без изменения формата.
pub fn old_catalog_binding_is_compatible(binding: &Binding) -> bool {
    binding.tcp_profile <= 2 && binding.family <= 6 && binding.level >= 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{BoxRecord, Plan};
    use r2o_core::control::SHAPE_ECH_TS;

    const PLAN_TEXT: &str =
        "r2o-plan 1 11\nid 00000000000000000000000000000000\nproto tcp tls\nsplit sni_middle +0\n";

    fn target() -> DiscoveryTarget {
        DiscoveryTarget {
            host: "api16-normal-ycru.tiktokv.com".into(),
            endpoint: "23.216.134.157:443".into(),
            family: 4,
            shape: SHAPE_MODERN,
            tcp_profile: 1,
        }
    }

    fn catalog_with_binding(plan_id: &str, binding: Binding) -> Catalog {
        Catalog {
            boxes: vec![BoxRecord {
                id: "auto-box".into(),
                plans: vec![Plan {
                    id: plan_id.into(),
                    proto: "tls".into(),
                    text: PLAN_TEXT
                        .replace(
                            "id 00000000000000000000000000000000",
                            &format!("id {plan_id}"),
                        )
                        .into(),
                    enabled: true,
                    ..Default::default()
                }],
                bindings: vec![binding],
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn binding(plan_id: &str) -> Binding {
        Binding {
            kind: "name".into(),
            target: "api16-normal-ycru.tiktokv.com".into(),
            plan_id: plan_id.into(),
            level: 3,
            confirmed: 100,
            successes: 2,
            enabled: true,
            transport: 6,
            family: 4,
            shape: SHAPE_MODERN,
            tcp_profile: 1,
            verified_by: 1,
            input: 2,
            endpoint: "23.216.134.157:443".into(),
            ..Default::default()
        }
    }

    #[test]
    fn direct_clear_blocks_exact_scope_but_not_other_cdn_profile_or_protocol() {
        crate::network_scope::r2o_network_scope_set_test_override(Some(0x1234));
        let target = target();
        let mut catalog = Catalog::default();
        assert!(!catalog_direct_clear(&catalog, &target));
        assert!(record_direct_clear_observation(&mut catalog, &target, 10).unwrap());
        assert!(catalog_direct_clear(&catalog, &target));
        // Другой профиль, транспорт, семейство или CDN-кластер не получают защиту.
        let mut other_profile = target.clone();
        other_profile.tcp_profile = 2;
        assert!(!catalog_direct_clear(&catalog, &other_profile));
        // Неизвестный профиль (0) тоже не наследует подтверждение конкретного
        // профиля: cluster_id уже содержит профиль. Старые записи без cluster_id
        // остаются wildcard и читаются как раньше.
        other_profile.tcp_profile = 0;
        assert!(!catalog_direct_clear(&catalog, &other_profile));
        let mut other_host = target.clone();
        other_host.host = "lf16-effectcdn-sg.tiktokcdn.com".into();
        assert!(!catalog_direct_clear(&catalog, &other_host));
        let mut other_endpoint = target.clone();
        other_endpoint.endpoint = "62.115.252.51:443".into();
        assert!(!catalog_direct_clear(&catalog, &other_endpoint));
        let mut other_family = target.clone();
        other_family.family = 6;
        assert!(!catalog_direct_clear(&catalog, &other_family));
        let mut quic = target.clone();
        quic.shape = SHAPE_QUIC;
        assert!(!catalog_direct_clear(&catalog, &quic));
        // ECH-форма той же базовой TLS 1.3 совместима.
        let mut ech = target.clone();
        ech.shape = SHAPE_ECH_TS;
        assert!(catalog_direct_clear(&catalog, &ech));
        // Другая сеть не наследует прямой проход с прежнего Wi-Fi/канала.
        crate::network_scope::r2o_network_scope_set_test_override(Some(0x5678));
        assert!(!catalog_direct_clear(&catalog, &target));
        crate::network_scope::r2o_network_scope_set_test_override(Some(0x1234));
        assert!(catalog_direct_clear(&catalog, &target));
        crate::network_scope::r2o_network_scope_set_test_override(None);
    }

    #[test]
    fn host_direct_clear_is_available_for_early_syn_without_cross_cdn_transfer() {
        crate::network_scope::r2o_network_scope_set_test_override(Some(0x1234));
        let target = target();
        let mut catalog = Catalog::default();
        record_direct_clear_observation(&mut catalog, &target, 10).unwrap();
        assert!(catalog_host_direct_clear(
            &catalog,
            &target.host,
            4,
            6,
            &target.endpoint
        ));
        assert!(!catalog_host_direct_clear(
            &catalog,
            &target.host,
            4,
            6,
            "62.115.252.51:443"
        ));
        assert!(!catalog_host_direct_clear(
            &catalog,
            &target.host,
            4,
            17,
            &target.endpoint
        ));
        crate::network_scope::r2o_network_scope_set_test_override(None);
    }

    #[test]
    fn questionable_old_binding_is_scoped_and_keyed_by_binding_state() {
        let target = target();
        let mut old = binding("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        old.level = 2;
        old.verified_by = R2O_VERBY_REPLAY_HANDSHAKE;
        old.tcp_profile = 0;
        let mut catalog = Catalog {
            boxes: vec![BoxRecord {
                id: "old".into(),
                plans: vec![Plan {
                    id: old.plan_id.clone(),
                    proto: "tls".into(),
                    text: PLAN_TEXT.into(),
                    enabled: true,
                    ..Default::default()
                }],
                bindings: vec![old.clone()],
                ..Default::default()
            }],
            ..Default::default()
        };
        let (found, key) =
            questionable_binding(&catalog, &target).expect("old binding is questionable");
        assert_eq!(found.plan_id, old.plan_id);
        assert!(old_catalog_binding_is_compatible(found));

        // Другое имя/CDN не считает эту привязку своей.
        let mut other = target.clone();
        other.host = "login.tiktok.com".into();
        assert!(questionable_binding(&catalog, &other).is_none());
        // Привязка с измеренным профилем не переносится на другой профиль;
        // старая запись без профиля (0) перепроверяется как wildcard.
        let mut typed = old.clone();
        typed.tcp_profile = 1;
        catalog.boxes[0].bindings[0] = typed;
        other = target.clone();
        other.tcp_profile = 2;
        assert!(questionable_binding(&catalog, &other).is_none());
        catalog.boxes[0].bindings[0] = old.clone();

        // Сильная привязка с прикладным подтверждением реального клиента и
        // измеренным профилем — не сомнительная.
        let mut strong = binding(&old.plan_id);
        strong.verified_by = 2;
        strong.input = crate::discovery::R2O_INPUT_CLIENT;
        catalog.boxes[0].bindings[0] = strong;
        assert!(questionable_binding(&catalog, &target).is_none());

        // Новое состояние привязки даёт другой ключ.
        catalog.boxes[0].bindings[0] = old;
        catalog.boxes[0].bindings[0].successes += 1;
        let (_, new_key) = questionable_binding(&catalog, &target).unwrap();
        assert_ne!(key, new_key);
    }

    #[test]
    fn rollback_removes_bad_auto_binding_and_denies_it_until_new_evidence() {
        let target = target();
        let bad_plan = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let mut catalog = catalog_with_binding(bad_plan, binding(bad_plan));
        let scope = guard_scope(&target);
        let mut guard = DirectGuard::new();
        let update = rollback_automatic_bindings(
            &mut catalog,
            &target,
            Some(bad_plan),
            None,
            100,
            Instant::now(),
            &mut guard,
            &scope,
            1,
        );
        assert_eq!(update.marked, 1);
        assert_eq!(update.denied_plans, vec![bad_plan.to_string()]);
        assert!(update.delete_shapes().count() > 0);
        assert!(catalog.boxes[0].bindings[0].recheck_since.is_some());
        assert!(guard.plan_denied(&scope, bad_plan));
        // Другой профиль не наследует запрет.
        assert!(!guard.plan_denied(
            &host_guard_scope(&target.host, 4, 6, SHAPE_MODERN, 2, &target.endpoint),
            bad_plan
        ));
        // Новое доказательство снимает запрет.
        guard.clear_denied_plan(&scope, bad_plan);
        assert!(!guard.plan_denied(&scope, bad_plan));
    }

    #[test]
    fn rollback_restores_previous_working_plan_in_catalog() {
        let target = target();
        let old_plan = "11111111111111111111111111111111";
        let bad_plan = "22222222222222222222222222222222";
        let mut previous = binding(old_plan);
        previous.successes = 5;
        previous.confirmed = 50;
        let mut bad = binding(bad_plan);
        bad.successes = 1;
        bad.confirmed = 100;
        let mut catalog = catalog_with_binding(bad_plan, bad);
        catalog.boxes[0].plans.insert(
            0,
            Plan {
                id: old_plan.into(),
                proto: "tls".into(),
                text: PLAN_TEXT.into(),
                enabled: true,
                ..Default::default()
            },
        );
        let scope = guard_scope(&target);
        let mut guard = DirectGuard::new();
        let update = rollback_automatic_bindings(
            &mut catalog,
            &target,
            Some(bad_plan),
            Some(&previous),
            200,
            Instant::now(),
            &mut guard,
            &scope,
            2,
        );
        assert_eq!(update.restored_plan.as_deref(), Some(old_plan));
        assert_eq!(update.marked, 0);
        assert_eq!(catalog.boxes[0].bindings[0].plan_id, old_plan);
        assert_eq!(catalog.boxes[0].bindings[0].successes, 5);
        assert!(catalog.boxes[0].bindings[0].recheck_since.is_none());
        assert!(guard.plan_denied(&scope, bad_plan));
        assert!(update.delete_shapes().count() > 0);
    }

    #[test]
    fn rollback_removes_bad_address_binding_and_builds_runtime_delete() {
        let target = target();
        let bad_plan = "cccccccccccccccccccccccccccccccc";
        let mut addr = binding(bad_plan);
        addr.kind = "addr".into();
        addr.target = "23.216.134.157".into();
        addr.port = 443;
        let mut catalog = catalog_with_binding(bad_plan, addr);
        let scope = guard_scope(&target);
        let mut guard = DirectGuard::new();
        let update = rollback_automatic_bindings(
            &mut catalog,
            &target,
            Some(bad_plan),
            None,
            100,
            Instant::now(),
            &mut guard,
            &scope,
            1,
        );
        assert_eq!(update.marked, 1);
        assert!(update.delete_shapes().next().is_none());
        assert!(update.delete_endpoint_shapes().next().is_some());
        assert!(catalog.boxes[0].bindings[0].recheck_since.is_some());
        let commands = rollback_delete_commands(&target, &update).unwrap();
        assert!(
            commands
                .iter()
                .any(|(_, kind)| *kind == r2o_core::control::COMMAND_DEL_ENDPOINT)
        );

        // Адресная привязка без порта снимается DEL_ADDR, а не DEL_NAME.
        let mut catalog = catalog_with_binding(bad_plan, {
            let mut addr = binding(bad_plan);
            addr.kind = "addr".into();
            addr.target = "23.216.134.157".into();
            addr.port = 0;
            addr
        });
        let mut guard = DirectGuard::new();
        let update = rollback_automatic_bindings(
            &mut catalog,
            &target,
            Some(bad_plan),
            None,
            100,
            Instant::now(),
            &mut guard,
            &scope,
            1,
        );
        let commands = rollback_delete_commands(&target, &update).unwrap();
        assert!(
            commands
                .iter()
                .any(|(_, kind)| *kind == r2o_core::control::COMMAND_DEL_ADDR)
        );
        assert!(
            commands
                .iter()
                .all(|(_, kind)| *kind != r2o_core::control::COMMAND_DEL_NAME)
        );
    }

    fn test_fetch() -> crate::fetch::FetchResult {
        crate::fetch::FetchResult {
            address: "23.216.134.157:443".parse().unwrap(),
            local_port: 41000,
            tls: Some("1.3"),
            peer_name_ok: Some(true),
            ech_accepted: None,
            status: 404,
            http_outcome: crate::fetch::R2oFetchHttpOutcome::Neutral,
            cloudflare_challenge: false,
            body_bytes: 144,
            body_expected: Some(144),
            body_has_length: true,
            location: String::new(),
            chunked: false,
            gzip: false,
            complete: true,
            application_verified: false,
            rtc_transport: crate::fetch::R2oRtcTransport::NotMeasured,
            handshake_verified: true,
            connection_close: false,
            dns_probe: None,
            dns_reply: false,
            elapsed: std::time::Duration::from_millis(100),
            reason: None,
            r2o_volume_observation: crate::r2o_volume::R2oVolumeObservation {
                body_framing_valid: true,
                status: 404,
                body_complete: true,
                ..Default::default()
            },
            budget_note: None,
            r2o_resources: Vec::new(),
        }
    }

    #[test]
    fn old_catalog_json_without_new_fields_stays_compatible_and_questionable() {
        crate::network_scope::r2o_network_scope_set_test_override(Some(0x1234));
        let json = r#"{
            "boxes":[{
                "id":"legacy-box",
                "plans":[{
                    "id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "proto":"tls",
                    "text":"r2o-plan 1 11\nid aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nproto tcp tls\nsplit sni_middle +0\n",
                    "enabled":true
                }],
                "bindings":[{
                    "kind":"name",
                    "target":"api16-normal-ycru.tiktokv.com",
                    "plan_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "level":2,
                    "confirmed":"2026-12-29T00:00:00Z",
                    "successes":2,
                    "enabled":true,
                    "transport":6,
                    "family":4,
                    "shape":1,
                    "verified_by":6,
                    "input":2
                }]
            }]
        }"#;
        let mut catalog = Catalog::parse(json.as_bytes()).unwrap();
        let target = target();
        let (binding, key) =
            questionable_binding(&catalog, &target).expect("старая запись сомнительна");
        assert!(old_catalog_binding_is_compatible(binding));
        let mut guard = DirectGuard::new();
        let scope = guard_scope(&target);
        assert!(guard.recheck_due(&scope, key, 10, r2o_core::direct_guard::RECHECK_TTL_MS));
        assert!(!guard.recheck_due(&scope, key, 11, r2o_core::direct_guard::RECHECK_TTL_MS));
        // Подтверждённый прямой доступ снимает старую привязку, не трогая
        // другой CDN/профиль.
        assert!(record_direct_clear_observation(&mut catalog, &target, 20).unwrap());
        assert!(catalog_direct_clear(&catalog, &target));
        let mut other = target.clone();
        other.endpoint = "62.115.252.51:443".into();
        assert!(!catalog_direct_clear(&catalog, &other));
        crate::network_scope::r2o_network_scope_set_test_override(None);
    }

    #[test]
    fn classification_of_fetch_and_errors_excludes_false_triggers() {
        let mut fetch = test_fetch();
        assert_eq!(classify_fetch_result(&fetch), DirectClass::Reachable);
        fetch.status = 403;
        fetch.cloudflare_challenge = true;
        assert_eq!(classify_fetch_result(&fetch), DirectClass::Reachable);
        fetch.cloudflare_challenge = false;
        fetch.http_outcome = crate::fetch::R2oFetchHttpOutcome::Blocked;
        assert_eq!(classify_fetch_result(&fetch), DirectClass::Blocked);
        assert_eq!(
            classify_fetch_error("локальная ошибка"),
            DirectClass::LocalError
        );
        assert_eq!(
            classify_fetch_error("не удалось resolve имя"),
            DirectClass::DnsFailure
        );
        assert_eq!(
            classify_fetch_error("dial tcp: i/o timeout"),
            DirectClass::Timeout
        );
        assert_eq!(
            classify_fetch_error("connection reset"),
            DirectClass::Inconclusive
        );
        assert_eq!(
            comparison(DirectClass::Working, DirectClass::Working),
            Comparison::PreferDirect
        );
        assert_eq!(
            comparison(DirectClass::Reachable, DirectClass::Working),
            Comparison::PreferDirect
        );
        assert_eq!(
            comparison(DirectClass::Blocked, DirectClass::Working),
            Comparison::PreferPlan
        );
        assert_eq!(
            comparison(DirectClass::Timeout, DirectClass::Working),
            Comparison::Inconclusive
        );
        assert_eq!(
            candidate_decision(&CandidateEvidence {
                applied: true,
                server_hello: true,
                useful_exchange: false,
                direct: DirectClass::Blocked,
                plan: DirectClass::TlsOnly,
                plan_failure_confirmed: false,
            }),
            PromotionDecision::KeepTemporary
        );
        assert_eq!(
            rollback_action(true, DirectClass::Reachable, true),
            RollbackDecision::PreferDirect { deny_plan: true }
        );
    }
}
