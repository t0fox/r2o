use crate::catalog::{
    Binding, Catalog, CatalogError, DomainGroup, DomainObservation, R2oFingerprint,
};
use crate::discovery::outcomes::{Diagnostics, Outcomes, PlanFamily, plan_key, program_key};
use crate::discovery::plan_model::{PlanModel, decode_tag};
use serde::Serialize;
use serde_json::value::RawValue;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

const DOMAIN_BLOCKED: u8 = 1;
const DOMAIN_DIRECT_CLEAR: u8 = 2;
const DOMAIN_PLAN_FAILED: u8 = 4;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DnsServiceState {
    #[default]
    Detected,
    Checking,
    DirectOk,
    Failed,
}

/// C `task_state` (`core/sched.c:597-635`). DNS-секция live.json различает
/// только часть состояний, но ячейка задачи ведёт весь набор, чтобы переходы
/// DNS-endpoint не подменялись вычислением из финального outcome.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DnsTaskState {
    #[default]
    Free,
    Queued,
    Asking,
    ShapeWait,
    PropsContact,
    PropsWait,
    Planning,
    TrialSettle,
    Verify,
    VerifyWait,
    Watching,
    Resting,
    VoiceMeasure,
    VoiceTrial,
    VoiceWatch,
    DnsHealth,
}

pub const R2O_VER_NOT_MEASURED: i32 = 0;
pub const R2O_VER_TRANSPORT: i32 = 1;
pub const R2O_VER_HANDSHAKE: i32 = 2;
pub const R2O_VER_APPLICATION: i32 = 3;
pub const R2O_VER_CHALLENGE: i32 = 4;
pub const R2O_VER_BLOCKPAGE: i32 = 5;
pub const R2O_VER_DENIED: i32 = 6;

/// C `r2o_ver_result` в объёме, который читает `write_live_dns_services`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DnsTaskVerify {
    pub level: i32,
    pub status: i32,
    pub dns_reply: bool,
    pub reason: String,
}

/// C `task` (`core/sched.c:646-...`) в объёме DNS-endpoint: поля задачи,
/// которые ведёт планировщик и которые влияют на live-секцию, плюс
/// plan/trial/budget-состояние для честного DNS lifecycle.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DnsTask {
    pub state: DnsTaskState,
    pub name: String,
    pub ip: String,
    pub port: u16,
    pub transport: u8,
    pub family: u8,
    pub dns_protocol: String,
    pub dns_host: String,
    pub doh_path: String,
    pub dns_bootstrap: String,
    pub dns_service_generation: u64,
    pub dns_health_probe: bool,
    /// C `t->plans[]`/`n_plans`/`next_plan`: сколько кандидатов выведено и
    /// какой испытывается следующим.
    pub n_plans: usize,
    pub next_plan: usize,
    /// C `t->ver_plan_id`: id плана, с которым кандидат ушёл на провод.
    pub ver_plan_id: [u8; 16],
    /// C `t->trial_installed`/`trial_acked`: пробный план поставлен/принят.
    pub trial_installed: bool,
    pub trial_acked: bool,
    /// C `t->probes`: сколько сетевых зондов потрачено на этот поиск.
    pub probes: u32,
    /// C `t->budget_pk`: бюджет потока испытания, пакеты.
    pub budget_pk: u32,
    /// C `t->ver_ok`: применение сошлось с потоком зонда.
    pub ver_ok: bool,
    pub ver: DnsTaskVerify,
    /// Счётчик проб этой задачи и срок следующей автоматической проверки.
    pub attempts: u32,
    pub next_check_ms: i64,
    /// Health-флаги задачи (для DNS-health — зеркало ver; writer обязан
    /// брать их из `ver.level`, как C).
    pub tcp_reachable: bool,
    pub tls_handshake: bool,
    pub http_status: i32,
    pub dns_answer: bool,
    /// C `t->started_ms`/`rest_until_ms`/`ver_until_ms`: сроки поиска.
    pub started_ms: i64,
    pub rest_until_ms: i64,
    pub ver_until_ms: i64,
}

impl DnsTask {
    /// C `task_reset`: обнулить ячейку; состояние — T_FREE.
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    pub fn is_free(&self) -> bool {
        self.state == DnsTaskState::Free
    }

    /// Отбор задачи в `write_live_dns_services` (`core/sched.c:6656-6666`).
    pub fn matches_service(&self, service: &r2o_core::dns_config::DnsService) -> bool {
        if self.state == DnsTaskState::Free
            || self.state == DnsTaskState::DnsHealth
            || self.dns_protocol.is_empty()
            || self.dns_protocol != service.protocol
            || self.port != service.port
        {
            return false;
        }
        if self.dns_service_generation != 0
            && (self.dns_host != service.host
                || self.doh_path != service.path
                || self.dns_bootstrap != service.bootstrap_dns)
        {
            return false;
        }
        if !service.sni.is_empty() && self.name.eq_ignore_ascii_case(&service.sni) {
            return true;
        }
        self.name.eq_ignore_ascii_case(&service.host) || self.ip.eq_ignore_ascii_case(&service.host)
    }
}

/// С `dns_service_live` (`core/sched.c:1276-1305`).
#[derive(Clone, Debug)]
pub struct DnsServiceLive {
    pub generation: u64,
    pub profile_id: Option<String>,
    pub ip: String,
    pub applied_plan_id: String,
    pub state: DnsServiceState,
    pub tcp_reachable: bool,
    pub tls_handshake: bool,
    pub http_status: i32,
    pub dns_answer: bool,
    pub plan_applied: bool,
    pub attempts: u32,
    /// Стенные секунды для live.json; None — проверки ещё не было.
    pub checked_at: Option<i64>,
    pub check_elapsed_ms: Option<u64>,
    pub answer_rtt_ms: Option<u64>,
    pub failure: Option<crate::dns_health::DnsHealthFailure>,
    pub consecutive_network_failures: u8,
    pub recovery_retry_at: Option<std::time::Instant>,
    pub recovery_phase: Option<DnsRecoveryPhase>,
    pub verified_recovery: Option<DnsVerifiedRecovery>,
    /// C `dns_service_live.next_check_ms`: монотонные миллисекунды
    /// планировщика; 0 — срок не задан.
    pub next_check_ms: i64,
    pub plan_applied_at: Option<i64>,
    pub reason: String,
    /// Стенные секунды последнего подтверждённого обращения DNS-службы.
    pub router_seen_at: Option<i64>,
    /// Последний запрос к общему слушателю DNS-прокси в стенных секундах.
    pub shared_listener_seen_at: Option<i64>,
    /// Накопленные отправки через маршрутизируемый слушатель DNS-прокси.
    pub requests_sent: Option<u64>,
    /// dnsproxy выбирает upstream параллельно, поэтому запрос нельзя
    /// приписать одному профилю.
    pub parallel: bool,
    pub upstream_active: Option<bool>,
    pub activity_tracked: bool,
    pub inventory_current: bool,
    pub journal_current: bool,
    pub health_current: bool,
    pub last_availability: Option<DnsAvailabilityProof>,
}

#[derive(Clone, Debug)]
pub struct DnsAvailabilityProof {
    pub state: &'static str,
    pub checked_at: i64,
    pub answer_rtt_ms: Option<u64>,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct DnsVerifiedRecovery {
    pub plan_id: String,
    pub checked_at: i64,
    pub rtt_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsRecoveryPhase {
    Discovery,
    Recheck,
}

impl Default for DnsServiceLive {
    fn default() -> Self {
        Self {
            generation: 0,
            profile_id: None,
            ip: String::new(),
            applied_plan_id: String::new(),
            state: DnsServiceState::Detected,
            tcp_reachable: false,
            tls_handshake: false,
            http_status: 0,
            dns_answer: false,
            plan_applied: false,
            attempts: 0,
            checked_at: None,
            check_elapsed_ms: None,
            answer_rtt_ms: None,
            failure: None,
            consecutive_network_failures: 0,
            recovery_retry_at: None,
            recovery_phase: None,
            verified_recovery: None,
            next_check_ms: 0,
            plan_applied_at: None,
            reason: String::new(),
            router_seen_at: None,
            shared_listener_seen_at: None,
            requests_sent: None,
            parallel: false,
            upstream_active: None,
            activity_tracked: false,
            inventory_current: false,
            journal_current: false,
            health_current: false,
            last_availability: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct DiscoveryStatus {
    pub autopick: Value,
    pub probes_used: u64,
    pub client_unfit: u64,
    /// C `s->confirms`: подтверждения за сессию процесса, не число
    /// подтверждённых привязок в каталоге.
    pub confirms: u64,
}

impl Default for DiscoveryStatus {
    fn default() -> Self {
        Self {
            autopick: json!({
                "reason": "нет событий от datapath",
                "target": "",
                "plan_id": "",
                "datapath_events": 0,
                "suspect_events": 0,
                // C печатает last_suspect_transport как есть: до первого
                // подозрения это 0, а не 6.
                "transport": 0,
                "family": 4,
                "cooldown_seconds_left": null,
            }),
            probes_used: 0,
            client_unfit: 0,
            confirms: 0,
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct LiveGroupKey {
    pub suffix: String,
    pub plan_id: String,
    pub transport: u8,
    pub family: u8,
    pub shape: u8,
    pub probe_path: String,
    pub ech_origin: String,
    pub network_id: u64,
    pub client_profile: u16,
}

/// Снимок `installed_area` для live.json.
#[derive(Clone, Debug, Default)]
pub struct LiveAreaState {
    pub kind: u8,
    pub name: String,
    pub transport: u8,
    pub shape: u8,
    pub family: u8,
    pub plan_id: Option<String>,
    pub confirmed: bool,
    pub maybe_active: bool,
    pub remove_pending: bool,
    pub permanent: bool,
    pub retry_count: u32,
    pub reason: String,
    pub reason_code: u32,
    pub detail: String,
}

impl From<&DomainGroup> for LiveGroupKey {
    fn from(group: &DomainGroup) -> Self {
        Self {
            suffix: group.suffix.to_string(),
            plan_id: group.plan_id.to_string(),
            transport: group.key.transport,
            family: group.key.family,
            shape: group.key.shape,
            probe_path: group.key.probe_path.to_string(),
            ech_origin: group.key.ech_origin.to_string(),
            network_id: group.key.network_id,
            client_profile: group.key.client_profile,
        }
    }
}

fn group_plan_available(available: &HashSet<(&str, &str)>, group: &DomainGroup) -> bool {
    let proto = if group.key.transport == 17 {
        "quic"
    } else {
        "tls"
    };
    available.contains(&(group.plan_id.as_str(), proto))
}

fn desired_exception(
    catalog: &Catalog,
    group: &DomainGroup,
    groups: &[DomainGroup],
    observation: &DomainObservation,
) -> bool {
    if !group_exception(catalog, group, observation) {
        return false;
    }
    if observation.evidence & DOMAIN_DIRECT_CLEAR != 0 {
        return true;
    }
    observation.evidence & DOMAIN_PLAN_FAILED != 0
        && !has_confirmed_exact_binding(catalog, observation)
        && groups.iter().any(|candidate| {
            candidate.key.fits(&observation.key)
                && candidate.plan_id == observation.plan_id
                && domain_member(&observation.name, &candidate.suffix)
        })
}

fn group_exception_status(
    catalog: &Catalog,
    group: &DomainGroup,
    groups: &[DomainGroup],
    observations: &[DomainObservation],
    areas: &[LiveAreaState],
) -> (String, String, u32, String) {
    let mut found = false;
    let mut best = 0_u8;
    let mut state = "none".to_owned();
    let mut reason = String::new();
    let mut reason_code = 0;
    let mut detail = String::new();
    for observation in observations
        .iter()
        .filter(|observation| desired_exception(catalog, group, groups, observation))
    {
        found = true;
        // Исключение устанавливается scoped-командой в форме провода с
        // TCP-профилем (контекст 8–13), а группа хранит базовую форму 1/2/6.
        // Сравниваем базовые формы, иначе подтверждённое исключение навсегда
        // остаётся «pending», а группа — «removing» с possibly_active.
        let group_base = r2o_core::control::r2o_link_shape_tcp_base(group.key.shape);
        let installed = areas.iter().find(|area| {
            area.kind == 2
                && area.name == observation.name
                && area.transport == group.key.transport
                && r2o_core::control::r2o_link_shape_tcp_base(area.shape) == group_base
                && area.family == group.key.family
        });
        if let Some(area) = installed
            && area.confirmed
            && !area.remove_pending
        {
            continue;
        }
        let (candidate, rank) = if installed.is_some_and(|area| area.permanent) {
            ("rejected", 3)
        } else if installed.is_some_and(|area| area.retry_count > 0) {
            ("retrying", 2)
        } else {
            ("pending", 1)
        };
        if rank > best {
            best = rank;
            state = candidate.to_owned();
            if let Some(area) = installed {
                reason.clone_from(&area.reason);
                reason_code = area.reason_code;
                detail.clone_from(&area.detail);
            } else {
                reason.clear();
                reason_code = 0;
                detail.clear();
            }
        }
    }
    if found && best == 0 {
        state = "active".to_owned();
    }
    (state, reason, reason_code, detail)
}

pub fn snapshot(
    catalog: &Catalog,
    catalog_path: &Path,
    active_groups: &HashSet<LiveGroupKey>,
    searches: Vec<Value>,
    measurements: Value,
    discovery_status: DiscoveryStatus,
) -> Result<Value, CatalogError> {
    snapshot_with_areas(
        catalog,
        catalog_path,
        active_groups,
        searches,
        measurements,
        discovery_status,
        &[],
    )
}

pub fn snapshot_with_areas(
    catalog: &Catalog,
    catalog_path: &Path,
    active_groups: &HashSet<LiveGroupKey>,
    searches: Vec<Value>,
    measurements: Value,
    discovery_status: DiscoveryStatus,
    areas: &[LiveAreaState],
) -> Result<Value, CatalogError> {
    snapshot_with_areas_and_dns(
        catalog,
        catalog_path,
        active_groups,
        searches,
        measurements,
        discovery_status,
        areas,
        &[],
        &[],
        &[],
    )
}

/// C `json_time`: любое неположительное время пишется как нулевое время Go.
/// Каталог для этого использует отдельный `format_rfc3339`, где эпоха 0 —
/// обычная дата, поэтому переводим только live-поля.
fn c_live_time(value: &Value) -> Value {
    let unix = value
        .as_str()
        .and_then(|text| OffsetDateTime::parse(text, &Rfc3339).ok())
        .map_or(0, |time| time.unix_timestamp());
    if unix <= 0 {
        json!("0001-01-01T00:00:00Z")
    } else {
        value.clone()
    }
}

/// Полный снимок live.json с секцией `dns_services` (R2O current main).
fn live_boxes(catalog: &Catalog) -> Result<(Vec<Value>, u64), CatalogError> {
    let mut boxes = Vec::with_capacity(catalog.boxes.len());
    let mut targets = 0_u64;
    for record in &catalog.boxes {
        let mut value = serde_json::to_value(record)
            .map_err(|error| CatalogError::new(format!("serialize live box: {error}")))?;
        let object = value
            .as_object_mut()
            .ok_or_else(|| CatalogError::new("serialized live box is not an object"))?;
        if let Some(bindings) = object.get_mut("bindings").and_then(Value::as_array_mut) {
            let previous = bindings.len();
            // При откате эти результаты остаются в файле, но движок не применяет такие привязки.
            bindings
                .retain(|binding| !matches!(binding["kind"].as_str(), Some("initial" | "direct")));
            if previous != 0 && bindings.is_empty() {
                continue;
            }
            targets += bindings.len() as u64;
        }
        for key in ["created", "updated"] {
            if let Some(timestamp) = object.get(key) {
                let timestamp = c_live_time(timestamp);
                object.insert(key.into(), timestamp);
            }
        }
        let fingerprint = object
            .remove("fingerprint")
            .unwrap_or_else(|| json!({"signals": []}));
        let mut signals = fingerprint
            .get("signals")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for signal in &mut signals {
            if let Some(signal_object) = signal.as_object_mut() {
                if signal_object
                    .get("human")
                    .and_then(Value::as_str)
                    .is_some_and(|human| !human.is_empty())
                {
                    continue;
                }
                let kind = signal_object
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let volume = signal_object
                    .get("volume")
                    .and_then(Value::as_i64)
                    .unwrap_or(0) as i32;
                let ttl = signal_object
                    .get("ttl")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u8;
                let ttl_delta = signal_object
                    .get("ttl_delta")
                    .and_then(Value::as_i64)
                    .unwrap_or(0) as i32;
                let tos = signal_object
                    .get("tos")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u8;
                let ipid = signal_object
                    .get("ipid")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u16;
                // C `write_live` отдаёт сигнал только как kind/human/seen.
                for key in ["volume", "packets", "ttl", "ttl_delta", "tos", "ipid"] {
                    signal_object.remove(key);
                }
                signal_object.insert(
                    "human".into(),
                    Value::String(signal_human(&kind, volume, ttl, ttl_delta, tos, ipid)),
                );
            }
        }
        for plan in object
            .get_mut("plans")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            if let Some(plan) = plan.as_object_mut() {
                // C `write_live` не пишет added/внутренние поля.
                plan.remove("added");
                let model = PlanModel::from_catalog_text(
                    plan.get("text").and_then(Value::as_str).unwrap_or_default(),
                    plan.get("proto")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                );
                let model = serde_json::to_value(model).unwrap_or(Value::Null);
                plan.insert("model".into(), model);
                plan.insert("human".into(), Value::String(String::new()));
            }
        }
        for binding in object
            .get_mut("bindings")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            if let Some(binding) = binding.as_object_mut() {
                let level = binding.get("level").and_then(Value::as_i64).unwrap_or(0) as i32;
                let recheck = binding
                    .get("recheck_since")
                    .is_some_and(|value| !value.is_null());
                // Профиль TCP и источник подтверждения нужны для карточки плана.
                // Остальные служебные поля привязки в панель не передаём.
                for key in [
                    "input",
                    "probe_path",
                    "ech_origin",
                    "recheck_since",
                    "budget",
                ] {
                    binding.remove(key);
                }
                if let Some(timestamp) = binding.get("confirmed") {
                    let timestamp = c_live_time(timestamp);
                    binding.insert("confirmed".into(), timestamp);
                }
                // C `write_live`: старый файл с transport 0 панель видит
                // как TCP 6; family 0 уже нормализован сериализатором в 4.
                if binding.get("transport").and_then(Value::as_u64) == Some(0) {
                    binding.insert("transport".into(), json!(6));
                }
                binding.insert("level_name".into(), Value::String(level_name(level).into()));
                binding.insert("recheck".into(), Value::Bool(recheck));
            }
        }
        // Общая коробка объединяет цели с разными формами TLS и не имеет
        // одной измеренной приметы. Не выдаём это за классификацию: явно
        // говорим, что поведение соединения не измерено.
        if signals.is_empty() && object.get("id").and_then(Value::as_str) == Some("box-без-приметы")
        {
            let targets = object
                .get("bindings")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let plans = object
                .get("plans")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            signals.push(json!({
                "kind": "aggregate",
                "human": format!(
                    "общая коробка: {targets} целей и {plans} планов; единое поведение соединения не измерено — смотрите привязки и планы"
                ),
                "seen": 1
            }));
        }
        object.insert("signals".into(), Value::Array(signals));
        boxes.push(value);
    }
    Ok((boxes, targets))
}

fn live_groups(
    catalog: &Catalog,
    active_groups: &HashSet<LiveGroupKey>,
    areas: &[LiveAreaState],
) -> Vec<Value> {
    catalog.domain_state.as_ref().map(|state| {
        // Один проход по планам вместо полного поиска по коробкам для каждой группы.
        let mut available_plans = HashSet::new();
        for record in &catalog.boxes {
            for plan in &record.plans {
                if plan.enabled && !plan.text.is_empty() {
                    available_plans.insert((plan.id.as_str(), plan.proto.as_str()));
                }
            }
        }
        state.groups.iter().map(|group| {
            let evidence = state.observations.iter().filter(|observation| group_evidence(group, observation))
                .map(|observation| Value::String(observation.name.to_string())).collect::<Vec<_>>();
            let mut exception_names = HashSet::new();
            let exceptions = state
                .observations
                .iter()
                .filter(|observation| group_exception(catalog, group, observation))
                .filter(|observation| exception_names.insert(observation.name.as_str()))
                .map(|observation| json!({
                    "name": observation.name,
                    "reason": if observation.evidence & DOMAIN_DIRECT_CLEAR != 0 { "Напрямую работает" } else { "Общий план не подошёл" }
                })).collect::<Vec<_>>();
            let (exception_state, exception_reason, exception_reason_code, exception_detail) =
                group_exception_status(
                    catalog,
                    group,
                    &state.groups,
                    &state.observations,
                    areas,
                );
            let exceptions_ready = matches!(exception_state.as_str(), "none" | "active");
            let mut install_state = "pending";
            let mut install_reason = String::new();
            let mut install_reason_code = 0;
            let mut install_detail = String::new();
            let mut active = false;
            let mut possibly_active = false;
            let mut remove_pending = false;
            if !group_plan_available(&available_plans, group) {
                install_state = "rejected";
                install_reason = "plan_unavailable".into();
            } else if let Some(area) = areas.iter().find(|area| {
                area.kind == 1
                    && area.name == group.suffix
                    && area.transport == group.key.transport
                    && area.shape == group.key.shape
                    && area.family == group.key.family
                    && area.plan_id.as_deref().is_none_or(|plan| plan == group.plan_id)
            }) {
                remove_pending = area.remove_pending;
                install_reason.clone_from(&area.reason);
                install_reason_code = area.reason_code;
                install_detail.clone_from(&area.detail);
                if area.permanent {
                    install_state = "rejected";
                } else if area.remove_pending {
                    install_state = if area.retry_count > 0 { "retrying" } else { "removing" };
                } else if area.retry_count > 0 {
                    install_state = "retrying";
                } else if area.confirmed && exceptions_ready {
                    install_state = "active";
                    active = true;
                } else if (area.confirmed || area.maybe_active) && !exceptions_ready {
                    install_state = "removing";
                    install_detail = "Общее правило требуется снять перед установкой исключения".into();
                }
                possibly_active = (area.confirmed || area.maybe_active) && !active;
            }
            if areas.is_empty() {
                active = active_groups.contains(&LiveGroupKey::from(group));
            }
            json!({
                "suffix": group.suffix,
                "transport": group.key.transport,
                "family": group.key.family,
                "shape": group.key.shape,
                "evidence_count": group.evidence_count,
                "plan_id": group.plan_id,
                "probe_path": group.key.probe_path,
                "ech_origin": group.key.ech_origin,
                "install_state": install_state,
                "install_reason": install_reason,
                "install_reason_code": install_reason_code,
                "install_detail": install_detail,
                "exception_install_state": exception_state,
                "exception_install_reason": exception_reason,
                "exception_install_reason_code": exception_reason_code,
                "exception_install_detail": exception_detail,
                "remove_pending": remove_pending,
                "active": active,
                "possibly_active": possibly_active,
                "evidence": evidence,
                "exceptions": exceptions,
            })
        }).collect::<Vec<_>>()
    }).unwrap_or_default()
}

pub fn snapshot_with_areas_and_dns(
    catalog: &Catalog,
    catalog_path: &Path,
    active_groups: &HashSet<LiveGroupKey>,
    searches: Vec<Value>,
    measurements: Value,
    discovery_status: DiscoveryStatus,
    areas: &[LiveAreaState],
    dns_services: &[r2o_core::dns_config::DnsService],
    dns_live: &[DnsServiceLive],
    dns_tasks: &[DnsTask],
) -> Result<Value, CatalogError> {
    let (boxes, targets) = live_boxes(catalog)?;
    let groups = live_groups(catalog, active_groups, areas);
    let dns_services = r2o_live_dns_services(catalog, dns_services, dns_live, dns_tasks);
    Ok(json!({
        "linked": true,
        "link_note": "",
        "catalog_at": catalog_path.to_string_lossy(),
        "boxes": boxes,
        "groups": groups,
        "searches": searches,
        "measurements": measurements,
        "autopick": discovery_status.autopick,
        "targets": targets,
        "confirms": discovery_status.confirms,
        "probes_used": discovery_status.probes_used,
        "client_unfit": discovery_status.client_unfit,
        "dns_services": dns_services,
    }))
}

struct PanelPlan<'a> {
    id: &'a str,
    text: &'a str,
    proto: &'a str,
    enabled: bool,
    family: PlanFamily,
    active_bindings: usize,
    has_history: bool,
}

impl PanelPlan<'_> {
    fn matches_program(&self, program: u64) -> bool {
        program_key(self.text) == program || plan_key(self.text) == program
    }
}

#[derive(Default)]
struct RecipeFamilyStats {
    plans: usize,
    plans_without_history: usize,
    bindings: usize,
    ech_bindings: usize,
    history: usize,
    history_known: usize,
    history_orphan: usize,
    history_modeled: usize,
    recipe_rows: usize,
}

/// Компактная сводка существующих планов, семейств и ограниченной истории.
///
/// Читает уже загруженные `Catalog` и `Outcomes`; не открывает outcomes с диска,
/// не сериализует полный отчёт и не создаёт второй рейтинг. Модель плана
/// выводится из `Plan.text` только для чтения; исполняемый текст и payload в
/// JSON не копируются.
pub struct ExperienceSnapshot {
    history: Vec<crate::discovery::outcomes::HistorySnapshot>,
    diagnostics: crate::discovery::outcomes::Diagnostics,
}

impl ExperienceSnapshot {
    pub fn capture(outcomes: &Outcomes, now: u64) -> Self {
        Self {
            history: outcomes.history_snapshots(now),
            diagnostics: outcomes.diagnostics(),
        }
    }

    pub fn into_json(self, catalog: &Catalog) -> Value {
        recipes_json(catalog, self)
    }
}

fn recipes_json(catalog: &Catalog, snapshot: ExperienceSnapshot) -> Value {
    let ExperienceSnapshot {
        history: history_snapshots,
        diagnostics,
    } = snapshot;
    let mut plans =
        HashMap::with_capacity(catalog.boxes.iter().map(|record| record.plans.len()).sum());
    let mut by_program = HashMap::<u64, Option<u64>>::new();
    let mut families = BTreeMap::<&'static str, RecipeFamilyStats>::new();
    for record in &catalog.boxes {
        for plan in &record.plans {
            let family = PlanModel::catalog_family(&plan.text, &plan.proto);
            let key = plan_key(&plan.id);
            if !history_snapshots.is_empty() {
                by_program
                    .entry(program_key(&plan.text))
                    .and_modify(|candidate| {
                        if *candidate != Some(key) {
                            *candidate = None;
                        }
                    })
                    .or_insert(Some(key));
            }
            plans.insert(
                key,
                PanelPlan {
                    id: &plan.id,
                    text: &plan.text,
                    proto: &plan.proto,
                    enabled: plan.enabled,
                    family,
                    active_bindings: 0,
                    has_history: false,
                },
            );
            let stats = families.entry(family.name()).or_default();
            stats.plans = stats.plans.saturating_add(1);
        }
    }

    let mut total_bindings = 0_usize;
    let mut active_bindings = 0_usize;
    let mut ech_bindings = 0_usize;
    for record in &catalog.boxes {
        for binding in &record.bindings {
            total_bindings = total_bindings.saturating_add(1);
            if !binding.enabled {
                continue;
            }
            active_bindings = active_bindings.saturating_add(1);
            let ech = is_ech_binding(binding);
            if ech {
                ech_bindings = ech_bindings.saturating_add(1);
            }
            let key = plan_key(&binding.plan_id);
            let Some(plan) = plans.get_mut(&key) else {
                continue;
            };
            plan.active_bindings += 1;
            let stats = families.entry(plan.family.name()).or_default();
            stats.bindings = stats.bindings.saturating_add(1);
            if ech {
                stats.ech_bindings = stats.ech_bindings.saturating_add(1);
            }
        }
    }

    // У старой строки после объединения может остаться прежний ID. Программу
    // связываем с каталогом только при однозначном совпадении.
    let owner_key = |plan, program| by_program.get(&program).copied().flatten().unwrap_or(plan);
    let mut unique = HashSet::new();
    let mut fresh = HashSet::new();
    let rows = history_snapshots
        .iter()
        .filter_map(|snapshot| {
            let parameters = snapshot.recipe?;
            let plan = plans
                .get(&snapshot.plan)
                .or_else(|| plans.get(&owner_key(snapshot.plan, snapshot.program)));
            let matching_plan = plan.filter(|plan| plan.matches_program(snapshot.program));
            let family = matching_plan
                .map(|plan| plan.family)
                .or_else(|| decode_tag(snapshot.plan_model).map(|model| model.family));
            let family_name = family.map(PlanFamily::name);
            families
                .entry(family_name.unwrap_or("unknown"))
                .or_default()
                .recipe_rows += 1;
            let state = match plan {
                None => "plan_missing",
                Some(_) if matching_plan.is_none() => "plan_changed",
                Some(plan) if !plan.enabled => "disabled",
                Some(_) if snapshot.vetoed => "vetoed",
                Some(_) if !snapshot.fresh => "stale",
                Some(_) => "confirmed",
            };
            let id = format!("{:016x}", parameters.id());
            unique.insert(id.clone());
            if state == "confirmed" {
                fresh.insert(id.clone());
            }
            Some(json!({
                "id": id,
                "plan_hash": format!("{:016x}", snapshot.plan),
                "program_hash": format!("{:016x}", snapshot.program),
                "plan_id": plan.map(|plan| plan.id),
                "plan_proto": plan.map(|plan| plan.proto),
                "plan_family": family,
                "family": family_name,
                "plan_enabled": plan.map(|plan| plan.enabled),
                "program_match": matching_plan.is_some(),
                "scope": history_scope_json(&snapshot.scope),
                "confirmed_at": (snapshot.success_at != 0).then_some(snapshot.success_at),
                "last_reject_at": (snapshot.rejected_at != 0).then_some(snapshot.rejected_at),
                "successes": snapshot.successes,
                "average_ms": snapshot.average_ms,
                "average_probes": snapshot.average_probes,
                "anchor": parameters.anchor_name(),
                "offset": parameters.offset(),
                "order": parameters.order_name(),
                "pace_us": parameters.pace_us(),
                "descriptor_version": (parameters.id() >> 56) as u8,
                "queue_variant": match parameters.generated() {
                    Some(crate::discovery::generated_recipe::GeneratedRecipe::TcpQueue { index, .. }) => Some(index),
                    _ => None,
                },
                "automatic_reuse": snapshot.scope.shape != crate::discovery::outcomes::GREASE_HISTORY_SHAPE,
                "measured_overlap_bytes": match parameters.generated() {
                    Some(crate::discovery::generated_recipe::GeneratedRecipe::MeasuredOverlap(length)) => Some(length),
                    _ => None,
                },
                "state": state,
            }))
        })
        .collect::<Vec<_>>();

    let mut orphan_records = 0_usize;
    let mut known_plan_records = 0_usize;
    let mut modeled_records = 0_usize;
    let history = history_snapshots
        .into_iter()
        .map(|snapshot| {
            let key = if plans.contains_key(&snapshot.plan) {
                snapshot.plan
            } else {
                owner_key(snapshot.plan, snapshot.program)
            };
            let mut plan = plans.get_mut(&key);
            let known = plan.is_some();
            let program_match = plan.as_deref_mut().is_some_and(|plan| {
                let matches = plan.matches_program(snapshot.program);
                plan.has_history |= matches;
                matches
            });
            let plan = plan.as_deref();
            let matching_plan = plan.filter(|_| program_match);
            if known {
                known_plan_records = known_plan_records.saturating_add(1);
            } else {
                orphan_records = orphan_records.saturating_add(1);
            }
            if snapshot.plan_model != 0 {
                modeled_records = modeled_records.saturating_add(1);
            }
            let decoded = decode_tag(snapshot.plan_model);
            let family = matching_plan
                .map(|plan| plan.family)
                .or_else(|| decoded.map(|model| model.family));
            let family_name = family.map(PlanFamily::name);
            let stats = families
                .entry(family_name.unwrap_or("unknown"))
                .or_default();
            stats.history = stats.history.saturating_add(1);
            if known {
                stats.history_known = stats.history_known.saturating_add(1);
            } else {
                stats.history_orphan = stats.history_orphan.saturating_add(1);
            }
            if snapshot.plan_model != 0 {
                stats.history_modeled = stats.history_modeled.saturating_add(1);
            }
            let state = if !known {
                "plan_missing"
            } else if !program_match {
                "plan_changed"
            } else if plan.is_some_and(|plan| !plan.enabled) {
                "disabled"
            } else if snapshot.rejected_at > snapshot.success_at && snapshot.rejection_fresh {
                "rejected"
            } else if snapshot.fresh {
                "confirmed"
            } else {
                "stale"
            };
            let partial_model = decoded.and_then(|model| serde_json::to_value(model).ok());
            let recipe = snapshot
                .recipe
                .map(|recipe| format!("{:016x}", recipe.id()));
            json!({
                "plan_hash": format!("{:016x}", snapshot.plan),
                "program_hash": format!("{:016x}", snapshot.program),
                "plan_id": plan.map(|plan| plan.id),
                "plan_proto": plan.map(|plan| plan.proto),
                "plan_family": family,
                "family": family_name,
                "family_source": if program_match {
                    Some("plan")
                } else if decoded.is_some() {
                    Some("tag")
                } else {
                    None
                },
                "plan_enabled": plan.map(|plan| plan.enabled),
                "program_match": program_match,
                "bindings": matching_plan.map_or(0, |plan| plan.active_bindings),
                "plan_state": if known { "known" } else { "missing" },
                "plan_model": snapshot.plan_model,
                "model": partial_model,
                "scope": history_scope_json(&snapshot.scope),
                "successes": snapshot.successes,
                "confirmed_at": (snapshot.success_at != 0).then_some(snapshot.success_at),
                "last_reject_at": (snapshot.rejected_at != 0).then_some(snapshot.rejected_at),
                "average_ms": snapshot.average_ms,
                "average_probes": snapshot.average_probes,
                "recipe": recipe,
                "recipe_vetoed": snapshot.vetoed,
                "state": state,
            })
        })
        .collect::<Vec<_>>();

    for plan in plans.values() {
        if !plan.has_history {
            let stats = families.entry(plan.family.name()).or_default();
            stats.plans_without_history = stats.plans_without_history.saturating_add(1);
        }
    }

    let saved_plans = families.values().map(|stats| stats.plans).sum::<usize>();
    let represented_families = families.keys().filter(|name| **name != "unknown").count();
    let (supported_plans, supported_history) = PlanFamily::ALL
        .into_iter()
        .filter(|family| family.supports_recipe())
        .filter_map(|family| families.get(family.name()))
        .fold((0, 0), |(plans, history), stats| {
            (plans + stats.plans, history + stats.history)
        });
    let empty_family = RecipeFamilyStats::default();
    let family_rows = PlanFamily::ALL
        .into_iter()
        .map(Some)
        .chain(families.contains_key("unknown").then_some(None))
        .map(|family| {
            let name = family.map_or("unknown", PlanFamily::name);
            let stats = families.get(name).unwrap_or(&empty_family);
            let observed = family
                .map(|family| diagnostics.families.get(family))
                .filter(|counts| counts.events != 0);
            json!({
                "family": name,
                "history_source": family.map(PlanFamily::history),
                "history_ranking": family.map(PlanFamily::history_ranks_plans),
                "recipe_supported": family.map(PlanFamily::supports_recipe),
                "outcomes": observed,
                "plans": stats.plans,
                "plans_without_history": stats.plans_without_history,
                "bindings": stats.bindings,
                "ech_bindings": stats.ech_bindings,
                "history": stats.history,
                "history_known": stats.history_known,
                "history_orphan": stats.history_orphan,
                "history_modeled": stats.history_modeled,
                "recipe_rows": stats.recipe_rows,
            })
        })
        .collect::<Vec<_>>();
    let recipe_state = if !rows.is_empty() {
        "available"
    } else if diagnostics.recipe.invalid_snapshots != 0
        || diagnostics.recipe.invalid_descriptors != 0
        || diagnostics.recipe.excess_snapshots != 0
        || diagnostics.recipe.duplicate_snapshots != 0
    {
        "invalid_history"
    } else if supported_plans == 0 {
        "no_supported_plans"
    } else if supported_history == 0 {
        "no_supported_history"
    } else if diagnostics.recipe_skipped.missing_client_hello != 0 {
        "missing_client_hello"
    } else if diagnostics.recipe_skipped.invalid_descriptor != 0 {
        "invalid_descriptor"
    } else if diagnostics.recipe_skipped.inapplicable_scope != 0 {
        "inapplicable_scope"
    } else if diagnostics.recipe_skipped.unsupported_tls_mode != 0 {
        "unsupported_tls_mode"
    } else if diagnostics.recipe_skipped.insufficient_evidence != 0 {
        "insufficient_evidence"
    } else if diagnostics.recipe.last_rejection.is_some() {
        "selection_rejected"
    } else {
        "waiting_for_success"
    };
    let state = if history.is_empty() && rows.is_empty() && plans.is_empty() {
        "empty"
    } else {
        "ok"
    };
    json!({
        "schema": 2,
        "state": state,
        "history_records": diagnostics.records,
        "known_plan_records": known_plan_records,
        "orphan_records": orphan_records,
        "modeled_records": modeled_records,
        "saved_plans": saved_plans,
        "saved_bindings": total_bindings,
        "active_bindings": active_bindings,
        "ech_bindings": ech_bindings,
        "represented_families": represented_families,
        "supported_plans": supported_plans,
        "supported_history": supported_history,
        "recipe_state": recipe_state,
        "recipe_rows": rows.len(),
        "unique_recipes": unique.len(),
        "fresh_recipes": fresh.len(),
        "families": family_rows,
        "rows": rows,
        "history": history,
        "diagnostics": panel_diagnostics(&diagnostics),
    })
}

fn is_ech_binding(binding: &Binding) -> bool {
    !binding.ech_origin.is_empty() || crate::discovery::is_ech_shape(binding.shape)
}

fn history_scope_json(scope: &crate::discovery::outcomes::ProbeScope) -> Value {
    let tls_mode = if scope.shape == crate::discovery::outcomes::GREASE_HISTORY_SHAPE {
        "grease"
    } else if crate::discovery::is_ech_shape(scope.shape) {
        "ech"
    } else {
        "plain"
    };
    json!({
        "route": route_hex(&scope.path),
        "port": scope.port,
        "family": scope.family,
        "shape": scope.shape,
        "profile": scope.profile,
        "tls_mode": tls_mode,
    })
}

/// Discovery отключён в этом процессе: истории нет, но это не ошибка панели.
pub fn recipes_disabled() -> Value {
    recipes_without_rows("disabled")
}

fn recipes_without_rows(state: &str) -> Value {
    json!({
        "schema": 2,
        "state": state,
        "history_records": 0,
        "known_plan_records": 0,
        "orphan_records": 0,
        "modeled_records": 0,
        "saved_plans": 0,
        "saved_bindings": 0,
        "active_bindings": 0,
        "ech_bindings": 0,
        "represented_families": 0,
        "supported_plans": 0,
        "supported_history": 0,
        "recipe_state": "empty",
        "recipe_rows": 0,
        "unique_recipes": 0,
        "fresh_recipes": 0,
        "families": [],
        "rows": [],
        "history": [],
        "diagnostics": Value::Null,
    })
}

fn route_hex(path: &[u8; 16]) -> String {
    let mut text = String::with_capacity(path.len() * 2);
    for byte in path {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

fn panel_diagnostics(d: &Diagnostics) -> Value {
    let events = [
        d.application,
        d.handshake,
        d.transport_ack,
        d.protocol_response,
        d.transport_rejected,
        d.rejected,
        d.unknown,
        d.local_error,
        d.cancelled,
    ]
    .into_iter()
    .fold(0_u64, |sum, value| sum.saturating_add(value));
    json!({
        "events": events,
        "application": d.application,
        "handshake": d.handshake,
        "transport_ack": d.transport_ack,
        "protocol_response": d.protocol_response,
        "transport_rejected": d.transport_rejected,
        "rejected": d.rejected,
        "unknown": d.unknown,
        "local_error": d.local_error,
        "cancelled": d.cancelled,
        "applied": d.applied,
        "transport_established": d.transport_established,
        "probes": d.charged_probes,
        "ranked_searches": d.ranked_searches,
        "changed_first": d.changed_first,
        "last_result": d.last_result,
        "last_family": d.last_family,
        "last_found_family": d.last_found_family,
        "recipe_lookups": d.recipe.lookups,
        "recipe_selected": d.recipe.selected,
        "recipe_load_errors": u64::from(d.recipe.invalid_snapshots)
            + u64::from(d.recipe.invalid_descriptors)
            + u64::from(d.recipe.excess_snapshots)
            + u64::from(d.recipe.duplicate_snapshots),
        "history_saves": d.saves,
        "history_save_errors": d.save_errors,
        "recipe_last_rows": d.recipe.last_rows,
        "recipe_last_candidates": d.recipe.last_candidates,
        "recipe_last_applicable": d.recipe.last_applicable,
        "recipe_last_rejection": d.recipe.last_rejection,
        "recipe_rejections": {
            "empty": d.recipe.rejections.empty,
            "unknown_route": d.recipe.rejections.unknown_route,
            "incompatible_scope": d.recipe.rejections.incompatible_scope,
            "no_fresh_success": d.recipe.rejections.no_fresh_success,
            "negative_evidence": d.recipe.rejections.negative_evidence,
            "inapplicable": d.recipe.rejections.inapplicable,
        },
        "recipe_skipped": {
            "unsupported_family": d.recipe_skipped.unsupported_family,
            "missing_client_hello": d.recipe_skipped.missing_client_hello,
            "invalid_descriptor": d.recipe_skipped.invalid_descriptor,
            "inapplicable_scope": d.recipe_skipped.inapplicable_scope,
            "unsupported_tls_mode": d.recipe_skipped.unsupported_tls_mode,
            "insufficient_evidence": d.recipe_skipped.insufficient_evidence,
        },
        "tls_evidence": d.tls_evidence,
        "last_recipe_skip": d.last_recipe_skip,
    })
}

/// C `write_live_dns_services` (`core/sched.c:6652-6745`). Task-ячейка имеет
/// приоритет над health-полями: если для endpoint нашлась не-FREE/не-DNS_HEALTH
/// задача, tcp/tls/http берутся из её ver-результата, а candidate/bypass — из
/// `ver_ok` и DNS-ответа задачи.
fn r2o_live_dns_services(
    catalog: &Catalog,
    services: &[r2o_core::dns_config::DnsService],
    live: &[DnsServiceLive],
    tasks: &[DnsTask],
) -> Vec<Value> {
    // Индекс известных планов строится один раз на снимок вместо полного
    // обхода всех коробок и привязок для каждой DNS-службы.
    let mut known_plans = HashMap::<(&str, u8, u8), &str>::new();
    for record in &catalog.boxes {
        for binding in &record.bindings {
            if binding.enabled && binding.recheck_since.is_none() {
                let transport = if binding.transport == 0 {
                    6
                } else {
                    binding.transport
                };
                let family = if binding.family == 0 {
                    4
                } else {
                    binding.family
                };
                known_plans
                    .entry((binding.target.as_str(), transport, family))
                    .or_insert(binding.plan_id.as_str());
            }
        }
    }
    services
        .iter()
        .enumerate()
        .map(|(index, service)| {
            let default_state;
            let state = match live.get(index) {
                Some(state) => state,
                None => {
                    default_state = DnsServiceLive::default();
                    &default_state
                }
            };
            let resolved_ip = if state.ip.is_empty() {
                if service.host.parse::<std::net::IpAddr>().is_ok() {
                    service.host.clone()
                } else {
                    String::new()
                }
            } else {
                state.ip.clone()
            };
            let transport = service.transport();
            let family = if resolved_ip.contains(':') { 6 } else { 4 };
            let target = if service.sni.is_empty() {
                &service.host
            } else {
                &service.sni
            };
            let known_plan_id = known_plans
                .get(&(target.as_str(), transport, family))
                .map(|plan_id| (*plan_id).to_owned())
                .unwrap_or_default();
            let detected_reason = if state.activity_tracked {
                ""
            } else if !resolved_ip.is_empty() {
                "Адрес DNS-сервера найден. Проверка ожидает очереди."
            } else if service.bootstrap_dns.is_empty() {
                "Для проверки нужен IP DNS-сервера. Bootstrap-адрес отсутствует или не распознан."
            } else {
                "Проверка через настроенный bootstrap-резолвер ожидает очереди."
            };

            let task = tasks
                .iter()
                .find(|candidate| {
                    candidate.matches_service(service)
                        && (candidate.dns_service_generation == 0
                            || (candidate.dns_service_generation == state.generation
                                && candidate.ip == state.ip))
                });
            let mut candidate_plan_applied = false;
            let mut candidate_answer = false;
            let mut answered = state.dns_answer;
            let mut tcp_reachable = state.tcp_reachable;
            let mut tls_handshake = state.tls_handshake;
            let mut http_status = state.http_status;
            let no_route = state.failure == Some(crate::dns_health::DnsHealthFailure::NoRoute);
            if let Some(task) = task
                && !no_route
                && state.state != DnsServiceState::DirectOk
                && state.recovery_phase != Some(DnsRecoveryPhase::Recheck)
            {
                candidate_plan_applied = task.ver_ok;
                answered = answered || task.ver.dns_reply;
                candidate_answer = candidate_plan_applied && task.ver.dns_reply
                    && task.ver.level == R2O_VER_APPLICATION;
                tcp_reachable = task.ver.level >= R2O_VER_TRANSPORT;
                tls_handshake = task.ver.level >= R2O_VER_HANDSHAKE;
                http_status = task.ver.status;
            }

            let recovered = state
                .verified_recovery
                .as_ref()
                .filter(|_| !no_route && state.state != DnsServiceState::DirectOk);
            let (state_name, reason) = if state.state == DnsServiceState::DirectOk {
                ("direct_ok", state.reason.clone())
            } else if no_route {
                ("no_route", state.reason.clone())
            } else if recovered.is_some() {
                (
                    "recovered",
                    "Получен корректный DNS-ответ на повторной проверке установленного плана."
                        .to_owned(),
                )
            } else if let Some(phase) = state.recovery_phase {
                let reason = match phase {
                    DnsRecoveryPhase::Discovery => "Проверяется DNS-сервис через Discovery.",
                    DnsRecoveryPhase::Recheck => {
                        "Проверяем DNS-ответ через установленный адресный план."
                    }
                };
                ("bypass_ok", reason.to_owned())
            } else if candidate_answer {
                let probe = match service.protocol.as_str() {
                    "doh" => "DoH",
                    "dot" => "DoT",
                    "doq" => "DoQ",
                    "doh3" => "DoH3",
                    _ => "DNS",
                };
                (
                    "bypass_ok",
                    format!("Плановый {probe}-зонд получил корректный DNS-ответ; применение к обычному потоку показывается отдельно."),
                )
            } else if state.state == DnsServiceState::Checking {
                ("checking", state.reason.clone())
            } else if task.is_some_and(|task| {
                matches!(
                    task.state,
                    DnsTaskState::Verify | DnsTaskState::VerifyWait | DnsTaskState::TrialSettle
                )
            }) {
                (
                    "checking",
                    if candidate_plan_applied {
                        "План применён к пробному соединению. Корректный DNS-ответ ещё не подтверждён."
                            .to_owned()
                    } else {
                        "Проверяется кандидат.".to_owned()
                    },
                )
            } else if state.plan_applied {
                let reason = if state.state == DnsServiceState::Failed {
                    format!(
                        "Датапат подтвердил план {} на DNS-соединении; DNS-ответ не подтверждён. Автопроверка: {}",
                        state.applied_plan_id,
                        r2o_c_precision(&state.reason, 100)
                    )
                } else {
                    format!(
                        "Датапат подтвердил план {} на DNS-соединении; DNS-ответ отдельно ещё не подтверждён.",
                        state.applied_plan_id
                    )
                };
                ("plan_applied", reason)
            } else if task.is_some_and(|task| task.state == DnsTaskState::Resting) {
                (
                    "no_bypass",
                    task.map(|task| task.ver.reason.clone())
                        .filter(|reason| !reason.is_empty())
                        .unwrap_or_else(|| {
                            "Подбор завершён без подтверждённого плана.".to_owned()
                        }),
                )
            } else if state.state == DnsServiceState::Failed {
                ("failed", state.reason.clone())
            } else if task.is_some() {
                (
                    "checking",
                    "Подозрение передано на проверку.".to_owned(),
                )
            } else {
                ("detected", detected_reason.to_owned())
            };
            let path = service.path.split('?').next().unwrap_or("/").to_owned();
            let mut row = json!({
                "protocol": service.protocol,
                "host": service.host,
                "port": service.port,
                "sni": service.sni,
                "path": path,
                "source": service.source,
                "state": state_name,
                "status_reason": reason,
                "resolved_ip": resolved_ip,
                "checked_at": r2o_live_optional_time(state.checked_at),
                "direct_tcp_reachable": tcp_reachable,
                "direct_tls_handshake": tls_handshake,
                "http_status": http_status,
                "check_attempts": state.attempts,
                "known_plan_id": known_plan_id,
                "applied_plan_id": state.applied_plan_id,
                "plan_applied_at": r2o_live_optional_time(state.plan_applied_at),
                "plan_applied": state.plan_applied,
                "candidate_plan_applied": candidate_plan_applied,
                "dns_answer_via_plan": candidate_answer,
                "dns_answer_confirmed": answered,
            });
            if let Some(profile_id) = &state.profile_id {
                row["profile_id"] = json!(profile_id);
            }
            if state.activity_tracked {
                use crate::dns_health::DnsHealthFailure;

                row["scope"] = json!("router");
                row["configured"] = json!(state.inventory_current.then_some(true));
                row["service_active"] = json!(state.upstream_active);
                row["parallel"] = json!(state.parallel);
                let observed = state.router_seen_at.is_some()
                    || state.requests_sent.is_some_and(|count| count > 0);
                row["usage_observed"] = json!(
                    observed.then_some(true).or_else(|| state.requests_sent.map(|_| false))
                );
                if let Some(sent) = state.requests_sent {
                    row["requests_sent"] = json!(sent);
                }
                if state.shared_listener_seen_at.is_some() {
                    row["shared_listener_observed"] = json!(true);
                }
                row["activity"] = json!(if observed {
                    "observed"
                } else if state.upstream_active == Some(true) {
                    "active"
                } else {
                    "configured"
                });
                let availability = if state.upstream_active != Some(true) {
                    "unknown"
                } else if state.state == DnsServiceState::Checking || state.recovery_phase.is_some() {
                    "checking"
                } else if recovered.is_some() {
                    "recovered"
                } else if !state.health_current {
                    "unknown"
                } else if state.dns_answer {
                    "available"
                } else if matches!(state.failure, Some(DnsHealthFailure::Configuration | DnsHealthFailure::Local)) {
                    "unknown"
                } else {
                    "unavailable"
                };
                row["availability"] = json!(availability);
                if let Some(last) = &state.last_availability {
                    row["last_result"] = json!({
                        "state": last.state,
                        "checked_at": r2o_live_optional_time(Some(last.checked_at)),
                        "answer_rtt_ms": last.answer_rtt_ms,
                        "reason": last.reason,
                    });
                }
            }
            if (family == 6 || state.activity_tracked) && state.router_seen_at.is_some() {
                row["router_seen_at"] = r2o_live_optional_time(state.router_seen_at);
            }
            if let Some(elapsed) = state.check_elapsed_ms {
                row["check_elapsed_ms"] = json!(elapsed);
            }
            if let Some(recovered) = recovered {
                row["checked_at"] = r2o_live_optional_time(Some(recovered.checked_at));
                row["plan_applied_at"] = r2o_live_optional_time(Some(recovered.checked_at));
                row["applied_plan_id"] = json!(recovered.plan_id);
                row["plan_applied"] = json!(true);
                row["dns_answer_via_plan"] = json!(true);
                row["dns_answer_confirmed"] = json!(true);
            }
            if let Some(rtt) = recovered.map_or(state.answer_rtt_ms, |proof| proof.rtt_ms) {
                row["answer_rtt_ms"] = json!(rtt);
            }
            if let Some(failure) = state.failure.clone().filter(|_| recovered.is_none()) {
                row["failure"] = json!(failure.as_str());
            }
            if state.activity_tracked {
                let mut profile = json!({
                    "profile_id": state.profile_id.clone().unwrap_or_else(|| service.profile_id()),
                    "connections": [],
                });
                let fields = row.as_object_mut().expect("DNS connection object");
                for key in [
                    "protocol", "host", "port", "sni", "path", "source", "scope",
                    "configured", "service_active", "parallel", "usage_observed", "requests_sent",
                    "router_seen_at", "shared_listener_observed",
                ] {
                    if let Some(value) = fields.remove(key) {
                        profile[key] = value;
                    }
                }
                fields.remove("profile_id");
                if resolved_ip.parse::<std::net::IpAddr>().is_ok() {
                    row["family"] = json!(family);
                    profile["connections"] = json!([row]);
                } else if !state.reason.is_empty() {
                    profile["status_reason"] = json!(state.reason);
                }
                return profile;
            }
            row
        })
        .collect()
}

/// C `snprintf(..., "%.100s", text)`: точность в байтах, не в символах.
/// C режет сырые байты и может оборвать UTF-8; панель (Go) читает такой
/// JSON с заменой неполной последовательности на U+FFFD. Повторяем именно
/// то, что видит панель, а не сырые байты: Rust-строка обязана быть UTF-8.
fn r2o_c_precision(text: &str, precision: usize) -> std::borrow::Cow<'_, str> {
    if text.len() <= precision {
        return std::borrow::Cow::Borrowed(text);
    }
    std::borrow::Cow::Owned(String::from_utf8_lossy(&text.as_bytes()[..precision]).into_owned())
}

fn r2o_live_optional_time(seconds: Option<i64>) -> Value {
    use time::format_description::well_known::Rfc3339;
    seconds
        .filter(|value| *value > 0)
        .and_then(|value| time::OffsetDateTime::from_unix_timestamp(value).ok())
        .and_then(|value| value.format(&Rfc3339).ok())
        .map(Value::String)
        .unwrap_or(Value::Null)
}

#[derive(Serialize)]
struct LiveCatalogFile<'a> {
    schema: u32,
    revision: &'a str,
    boxes_revision: &'a str,
    linked: bool,
    link_note: &'static str,
    catalog_at: &'a str,
    boxes: &'a RawValue,
    targets: u64,
}

#[derive(Serialize)]
struct LiveStatusFile<'a> {
    schema: u32,
    revision: &'a str,
    boxes_revision: &'a str,
    linked: bool,
    link_note: &'static str,
    catalog_at: &'a str,
    groups: &'a [Value],
    searches: &'a [Value],
    measurements: &'a RawValue,
    autopick: &'a Value,
    targets: u64,
    confirms: u64,
    probes_used: u64,
    client_unfit: u64,
    dns_services: &'a [Value],
    recipes: &'a Value,
    dns_source_status: &'a str,
}

/// Полный legacy-снимок live вместе с метаданными разделённых файлов.
/// `boxes` и `measurements` хранятся как сырой JSON, чтобы периодическая
/// публикация не пересобирала и не сериализовала заново тяжёлые части.
#[derive(Serialize)]
pub struct LiveSnapshotPayload {
    linked: bool,
    link_note: &'static str,
    catalog_at: String,
    boxes: Arc<RawValue>,
    groups: Arc<[Value]>,
    searches: Vec<Value>,
    measurements: Arc<RawValue>,
    autopick: Value,
    targets: u64,
    confirms: u64,
    probes_used: u64,
    client_unfit: u64,
    dns_services: Arc<[Value]>,
    recipes: Value,
    dns_source_status: String,
    #[serde(skip)]
    boxes_revision: String,
    #[serde(skip)]
    revision: String,
}

impl LiveSnapshotPayload {
    fn catalog_file(&self) -> LiveCatalogFile<'_> {
        LiveCatalogFile {
            schema: 1,
            revision: &self.revision,
            boxes_revision: &self.boxes_revision,
            linked: self.linked,
            link_note: self.link_note,
            catalog_at: &self.catalog_at,
            boxes: self.boxes.as_ref(),
            targets: self.targets,
        }
    }

    fn status_file(&self) -> LiveStatusFile<'_> {
        LiveStatusFile {
            schema: 1,
            revision: &self.revision,
            boxes_revision: &self.boxes_revision,
            linked: self.linked,
            link_note: self.link_note,
            catalog_at: &self.catalog_at,
            groups: self.groups.as_ref(),
            searches: &self.searches,
            measurements: self.measurements.as_ref(),
            autopick: &self.autopick,
            targets: self.targets,
            confirms: self.confirms,
            probes_used: self.probes_used,
            client_unfit: self.client_unfit,
            dns_services: self.dns_services.as_ref(),
            recipes: &self.recipes,
            dns_source_status: &self.dns_source_status,
        }
    }
}

struct RevisionWriter(u64);

impl Write for RevisionWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = fnv_update(self.0, bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

const FNV_OFFSET: u64 = 14_695_981_039_346_656_037;
const FNV_PRIME: u64 = 1_099_511_628_211;

fn fnv_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

fn boxes_revision(catalog: &Catalog) -> Result<u64, CatalogError> {
    let mut writer = RevisionWriter(FNV_OFFSET);
    serde_json::to_writer(&mut writer, &catalog.boxes)
        .map_err(|error| CatalogError::new(format!("хеш live-привязок: {error}")))?;
    Ok(writer.0)
}

fn revision_after_boxes(boxes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET;
    hash ^= 1;
    hash = hash.wrapping_mul(FNV_PRIME);
    hash ^= boxes.len() as u64;
    hash = hash.wrapping_mul(FNV_PRIME);
    fnv_update(hash, boxes)
}

fn revision_with_groups(boxes_state: u64, groups: &[u8]) -> String {
    let mut hash = boxes_state;
    hash ^= 2;
    hash = hash.wrapping_mul(FNV_PRIME);
    hash ^= groups.len() as u64;
    hash = hash.wrapping_mul(FNV_PRIME);
    hash = fnv_update(hash, groups);
    format!("{hash:016x}")
}

fn live_groups_fingerprint(
    catalog: &Catalog,
    active_groups: &HashSet<LiveGroupKey>,
    areas: &[LiveAreaState],
    boxes_fingerprint: u64,
) -> u64 {
    let mut hash = R2oFingerprint::new();
    hash.u64(boxes_fingerprint);
    hash.u64(catalog.domain_state_fingerprint());
    hash.u64(active_groups.len() as u64);
    for group in active_groups {
        hash.bytes(group.suffix.as_bytes());
        hash.bytes(group.plan_id.as_bytes());
        hash.u8(group.transport);
        hash.u8(group.family);
        hash.u8(group.shape);
        hash.bytes(group.probe_path.as_bytes());
        hash.bytes(group.ech_origin.as_bytes());
        hash.u64(group.network_id);
        hash.u16(group.client_profile);
    }
    hash.u64(areas.len() as u64);
    for area in areas {
        hash.u8(area.kind);
        hash.bytes(area.name.as_bytes());
        hash.u8(area.transport);
        hash.u8(area.shape);
        hash.u8(area.family);
        match &area.plan_id {
            Some(plan_id) => {
                hash.bool(true);
                hash.bytes(plan_id.as_bytes());
            }
            None => hash.bool(false),
        }
        hash.bool(area.confirmed);
        hash.bool(area.maybe_active);
        hash.bool(area.remove_pending);
        hash.bool(area.permanent);
        hash.u32(area.retry_count);
        hash.bytes(area.reason.as_bytes());
        hash.u32(area.reason_code);
        hash.bytes(area.detail.as_bytes());
    }
    hash.finish()
}

#[derive(Default)]
pub struct LiveSnapshotCache {
    boxes_key: Option<u64>,
    boxes_fingerprint: Option<u64>,
    boxes_generation: u64,
    boxes_revision: String,
    boxes_raw: Option<Arc<RawValue>>,
    boxes_state: u64,
    targets: u64,
    groups_fingerprint: Option<u64>,
    groups_generation: u64,
    groups: Option<Arc<[Value]>>,
    groups_bytes: Vec<u8>,
    revision: String,
}

impl LiveSnapshotCache {
    pub fn boxes_generation(&self) -> u64 {
        self.boxes_generation
    }

    pub fn groups_generation(&self) -> u64 {
        self.groups_generation
    }

    #[allow(clippy::too_many_arguments)]
    pub fn snapshot_payload(
        &mut self,
        catalog: &Catalog,
        catalog_path: &Path,
        active_groups: &HashSet<LiveGroupKey>,
        searches: Vec<Value>,
        measurements: Box<RawValue>,
        discovery_status: DiscoveryStatus,
        areas: &[LiveAreaState],
        dns_services: &[r2o_core::dns_config::DnsService],
        dns_live: &[DnsServiceLive],
        dns_tasks: &[DnsTask],
        recipes: Value,
        dns_source_status: &str,
    ) -> Result<LiveSnapshotPayload, CatalogError> {
        let boxes_fingerprint = catalog.boxes_fingerprint();
        let mut revision_dirty = false;
        if self.boxes_fingerprint != Some(boxes_fingerprint) || self.boxes_raw.is_none() {
            // Полная сериализация выполняется только после фактического
            // изменения структуры boxes, а не на каждом двухсекундном снимке.
            let key = boxes_revision(catalog)?;
            let (boxes, targets) = live_boxes(catalog)?;
            let boxes_json = serde_json::to_string(&boxes).map_err(|error| {
                CatalogError::new(format!("сериализация live-привязок: {error}"))
            })?;
            let raw = RawValue::from_string(boxes_json)
                .map_err(|error| CatalogError::new(format!("кэш live-привязок: {error}")))?;
            let raw: Arc<RawValue> = Arc::from(raw);
            let boxes_state = revision_after_boxes(raw.get().as_bytes());
            self.boxes_revision = format!("{key:016x}");
            self.boxes_raw = Some(raw);
            self.boxes_state = boxes_state;
            self.targets = targets;
            self.boxes_key = Some(key);
            self.boxes_fingerprint = Some(boxes_fingerprint);
            self.boxes_generation = self.boxes_generation.wrapping_add(1);
            revision_dirty = true;
        }
        let groups_fingerprint =
            live_groups_fingerprint(catalog, active_groups, areas, boxes_fingerprint);
        if self.groups_fingerprint != Some(groups_fingerprint) || self.groups.is_none() {
            let groups = live_groups(catalog, active_groups, areas);
            let groups_bytes = serde_json::to_vec(&groups)
                .map_err(|error| CatalogError::new(format!("сериализация live-групп: {error}")))?;
            self.groups = Some(Arc::from(groups));
            self.groups_bytes = groups_bytes;
            self.groups_fingerprint = Some(groups_fingerprint);
            self.groups_generation = self.groups_generation.wrapping_add(1);
            revision_dirty = true;
        }
        if revision_dirty || self.revision.len() != 16 {
            self.revision = revision_with_groups(self.boxes_state, &self.groups_bytes);
        }
        let dns_services = r2o_live_dns_services(catalog, dns_services, dns_live, dns_tasks);
        Ok(LiveSnapshotPayload {
            linked: true,
            link_note: "",
            catalog_at: catalog_path.to_string_lossy().into_owned(),
            boxes: Arc::clone(self.boxes_raw.as_ref().expect("boxes cache initialized")),
            groups: Arc::clone(self.groups.as_ref().expect("groups cache initialized")),
            searches,
            measurements: Arc::from(measurements),
            autopick: discovery_status.autopick,
            targets: self.targets,
            confirms: discovery_status.confirms,
            probes_used: discovery_status.probes_used,
            client_unfit: discovery_status.client_unfit,
            dns_services: Arc::from(dns_services),
            recipes,
            dns_source_status: dns_source_status.to_owned(),
            boxes_revision: self.boxes_revision.clone(),
            revision: self.revision.clone(),
        })
    }
}

enum PendingSnapshot {
    Value(Value),
    Payload(Box<LiveSnapshotPayload>),
}

pub struct SnapshotWriter {
    pending: Arc<Mutex<Option<PendingSnapshot>>>,
    wake: Option<mpsc::SyncSender<()>>,
    worker: Option<std::thread::JoinHandle<()>>,
}

fn snapshot_digest(bytes: &[u8]) -> (u64, usize) {
    (fnv_update(FNV_OFFSET, bytes), bytes.len())
}

fn touch_live_file(path: &Path) -> io::Result<()> {
    let file = OpenOptions::new().write(true).open(path)?;
    let times = fs::FileTimes::new().set_modified(std::time::SystemTime::now());
    file.set_times(times)
}

#[cfg(test)]
static FAIL_LIVE_WRITE: Mutex<Option<PathBuf>> = Mutex::new(None);

#[cfg(test)]
fn fail_next_live_write(path: &Path) {
    *FAIL_LIVE_WRITE.lock().unwrap() = Some(path.to_path_buf());
}

#[cfg(test)]
fn take_failed_live_write(path: &Path) -> bool {
    let mut pending = FAIL_LIVE_WRITE.lock().unwrap();
    if pending.as_deref() == Some(path) {
        *pending = None;
        true
    } else {
        false
    }
}

impl SnapshotWriter {
    pub fn new(path: PathBuf) -> std::io::Result<Self> {
        let (wake, receiver) = mpsc::sync_channel(1);
        let pending = Arc::new(Mutex::new(None));
        let queue = Arc::clone(&pending);
        let worker = std::thread::Builder::new()
            .name("r2o-live".into())
            .spawn(move || {
                let mut written_revision: Option<String> = None;
                let mut written_boxes_revision: Option<String> = None;
                let mut written_status: Option<(u64, usize)> = None;
                let mut written_legacy: Option<(u64, usize)> = None;
                let mut legacy_pending = false;
                while receiver.recv().is_ok() {
                    let snapshot = queue.lock().unwrap().take();
                    let Some(snapshot) = snapshot else { continue };
                    match snapshot {
                        PendingSnapshot::Value(value) => {
                            if let Err(error) = write_snapshot(&path, &value) {
                                eprintln!("ошибка записи live-снимка: {error}");
                            }
                        }
                        PendingSnapshot::Payload(payload) => {
                            let catalog_path = split_catalog_path(&path);
                            let status_path = split_status_path(&path);
                            let result = (|| -> Result<(), CatalogError> {
                                // Каталог переписывается при смене любой из двух
                                // ревизий: revision охватывает boxes+groups, а
                                // boxes_revision учитывает и поля привязки,
                                // которые не попадают в live-снимок. Иначе поле
                                // boxes_revision в статическом файле расходится
                                // со статусом.
                                let catalog_rewritten = written_revision.as_deref()
                                    != Some(payload.revision.as_str())
                                    || written_boxes_revision.as_deref()
                                        != Some(payload.boxes_revision.as_str())
                                    || !catalog_path.is_file();
                                if catalog_rewritten {
                                    let bytes = serde_json::to_vec(&payload.catalog_file())
                                        .map_err(|error| {
                                            CatalogError::new(format!(
                                                "сериализация live-каталога: {error}"
                                            ))
                                        })?;
                                    write_bytes_atomic(&catalog_path, &bytes)?;
                                    written_revision = Some(payload.revision.clone());
                                    written_boxes_revision = Some(payload.boxes_revision.clone());
                                }

                                let status_bytes = serde_json::to_vec(&payload.status_file())
                                    .map_err(|error| {
                                        CatalogError::new(format!(
                                            "сериализация live-статуса: {error}"
                                        ))
                                    })?;
                                let status_digest = snapshot_digest(&status_bytes);
                                let mut status_unchanged =
                                    written_status == Some(status_digest) && status_path.is_file();
                                if status_unchanged && touch_live_file(&status_path).is_err() {
                                    status_unchanged = false;
                                }
                                if !status_unchanged {
                                    write_bytes_atomic(&status_path, &status_bytes)?;
                                    written_status = Some(status_digest);
                                }

                                // Если статус и каталог не изменились и прошлая
                                // полная запись завершилась успешно, legacy-снимок
                                // не пересобираем: обновляем только mtime.
                                // Незавершённая запись сохраняет признак до
                                // успешной публикации полного снимка.
                                if !legacy_pending
                                    && !catalog_rewritten
                                    && status_unchanged
                                    && written_legacy.is_some()
                                    && path.is_file()
                                    && touch_live_file(&path).is_ok()
                                {
                                    return Ok(());
                                }

                                legacy_pending = true;
                                let bytes =
                                    serde_json::to_vec(payload.as_ref()).map_err(|error| {
                                        CatalogError::new(format!(
                                            "сериализация live-снимка: {error}"
                                        ))
                                    })?;
                                let legacy_digest = snapshot_digest(&bytes);
                                if written_legacy == Some(legacy_digest)
                                    && path.is_file()
                                    && touch_live_file(&path).is_ok()
                                {
                                    legacy_pending = false;
                                    return Ok(());
                                }
                                #[cfg(test)]
                                if take_failed_live_write(&path) {
                                    return Err(CatalogError::new(
                                        "тестовая ошибка записи полного live-снимка",
                                    ));
                                }
                                write_bytes_atomic(&path, &bytes)?;
                                written_legacy = Some(legacy_digest);
                                legacy_pending = false;
                                Ok(())
                            })();
                            if let Err(error) = result {
                                eprintln!("ошибка записи live-снимка: {error}");
                            }
                        }
                    }
                }
            })?;
        Ok(Self {
            pending,
            wake: Some(wake),
            worker: Some(worker),
        })
    }

    fn publish_job(&self, job: PendingSnapshot) -> Result<(), CatalogError> {
        *self.pending.lock().unwrap() = Some(job);
        match self
            .wake
            .as_ref()
            .expect("live writer is initialized")
            .try_send(())
        {
            Ok(()) | Err(mpsc::TrySendError::Full(())) => Ok(()),
            Err(mpsc::TrySendError::Disconnected(())) => {
                Err(CatalogError::new("очередь записи live-снимков недоступна"))
            }
        }
    }

    pub fn publish(&self, value: Value) -> Result<(), CatalogError> {
        self.publish_job(PendingSnapshot::Value(value))
    }

    pub fn publish_payload(&self, payload: LiveSnapshotPayload) -> Result<(), CatalogError> {
        self.publish_job(PendingSnapshot::Payload(Box::new(payload)))
    }
}

impl Drop for SnapshotWriter {
    fn drop(&mut self) {
        drop(self.wake.take());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub fn split_catalog_path(path: &Path) -> PathBuf {
    path.with_extension("catalog.json")
}

pub fn split_status_path(path: &Path) -> PathBuf {
    path.with_extension("status.json")
}

fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<(), CatalogError> {
    let file_name = path
        .file_name()
        .ok_or_else(|| CatalogError::new("live path has no file name"))?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| CatalogError::new(format!("system clock: {error}")))?
        .as_nanos();
    let mut temporary_name = file_name.to_os_string();
    temporary_name.push(format!(".new.{}.{}", std::process::id(), nonce));
    let temporary_path: PathBuf = path.with_file_name(temporary_name);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary_path)
        .map_err(|error| CatalogError::new(format!("{}: {error}", temporary_path.display())))?;
    let result = (|| {
        file.write_all(bytes)
            .map_err(|error| CatalogError::new(format!("write live snapshot: {error}")))?;
        drop(file);
        fs::rename(&temporary_path, path)
            .map_err(|error| CatalogError::new(format!("replace live snapshot: {error}")))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary_path);
    }
    result
}

pub fn write_snapshot(path: &Path, value: &Value) -> Result<(), CatalogError> {
    let bytes = serde_json::to_vec(value)
        .map_err(|error| CatalogError::new(format!("serialize live snapshot: {error}")))?;
    write_bytes_atomic(path, &bytes)
}

fn group_evidence(group: &DomainGroup, observation: &DomainObservation) -> bool {
    observation.evidence & DOMAIN_BLOCKED != 0
        && observation.evidence & (DOMAIN_DIRECT_CLEAR | DOMAIN_PLAN_FAILED) == 0
        && observation.name != group.suffix
        && observation.key.fits(&group.key)
        && observation.plan_id == group.plan_id
        && domain_member(&observation.name, &group.suffix)
}

fn group_exception(
    catalog: &Catalog,
    group: &DomainGroup,
    observation: &DomainObservation,
) -> bool {
    let direct_clear = observation.evidence & DOMAIN_DIRECT_CLEAR != 0;
    let failed_group_plan = observation.evidence & DOMAIN_PLAN_FAILED != 0
        && !has_confirmed_exact_binding(catalog, observation);
    (direct_clear || failed_group_plan)
        && observation.key.fits(&group.key)
        && domain_member(&observation.name, &group.suffix)
}

/// Единая реализация C `own_exact_confirmed` (`sched.c:6278-6293`):
/// точное имя, транспорт/семейство и `tcp_context(shape, tcp_profile)`
/// для TCP. Дубль в live.rs раньше расходился с main.rs; оставлен один.
fn has_confirmed_exact_binding(catalog: &Catalog, observation: &DomainObservation) -> bool {
    crate::discovery::has_confirmed_exact_binding(catalog, observation)
}

fn domain_member(name: &str, suffix: &str) -> bool {
    name == suffix
        || name
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn level_name(level: i32) -> &'static str {
    match level {
        1 => "транспорт установился",
        2 => "сервер ответил",
        3 => "обмен прошёл",
        4 => "прикладной обмен в проверенном объёме",
        5 => "подтверждён последующими соединениями",
        _ => "не измерено",
    }
}

fn signal_human(kind: &str, volume: i32, ttl: u8, ttl_delta: i32, tos: u8, ipid: u16) -> String {
    // Wiki: Zapret/Blockcheck.md — «обрыв после 16 КБ» и «соединение сбрасывают»;
    // DPI/googlevideo-pcap-analysis-ttk-october-2026.md — повторные передачи
    // ClientHello; DPI/tspu-tls-ip-filter-tcp-window-october-2026.md — ответ
    // сервера читается только в пределах объявленного TCP-окна.
    // Тексты описывают наблюдаемое поведение соединения, а не называют причину.
    match kind {
        "rst" => format!(
            "соединение сброшено RST, TTL {ttl} (на {ttl_delta} от сервера), ToS 0x{tos:02x}, ip id {ipid} — признак поддельного сброса"
        ),
        "volume" => format!(
            "обрыв на {volume} КБ: соединение открылось, но передача данных прекратилась после {volume} КБ; BlockCheck относит это к классу «обрыв после 16 КБ»"
        ),
        "rx-volume" => format!(
            "ответ оборвался около {volume} КБ: сервер перестал отдавать данные после {volume} КБ — обрыв ответа, а не приветствия"
        ),
        "rx-volume-wire" => format!(
            "TLS-поток оборвался около {volume} КБ: меньший gzip проходит, значит обрыв зависит от объёма TLS-данных"
        ),
        "silent" => "ответа на ClientHello не было: приветствие осталось без ответа".into(),
        "repeat" => "клиент повторяет ClientHello: ServerHello не пришёл, TCP повторяет сегменты — молчаливый обрыв рукопожатия".into(),
        _ => kind.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{
        Binding, BoxRecord, DomainGroup, DomainState, Fingerprint, GroupKey, Plan, Signal,
    };

    fn recipes_snapshot(catalog: &Catalog, outcomes: &Outcomes, now: u64) -> Value {
        ExperienceSnapshot::capture(outcomes, now).into_json(catalog)
    }

    #[test]
    fn catch_all_box_explains_missing_behavior() {
        let catalog = Catalog {
            boxes: vec![BoxRecord {
                id: "box-без-приметы".into(),
                plans: vec![Plan {
                    id: "plan-1".into(),
                    text: "r2o-plan 1 5\nid plan-1\n".into(),
                    enabled: true,
                    ..Plan::default()
                }],
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: "a.example.com".into(),
                    plan_id: "plan-1".into(),
                    level: 3,
                    enabled: true,
                    ..Binding::default()
                }],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        let live = snapshot(
            &catalog,
            std::path::Path::new("/tmp/catalog.json"),
            &std::collections::HashSet::new(),
            Vec::new(),
            json!({}),
            DiscoveryStatus::default(),
        )
        .unwrap();
        let signals = live["boxes"][0]["signals"].as_array().unwrap();
        assert_eq!(signals.len(), 1);
        let human = signals[0]["human"].as_str().unwrap();
        assert!(human.contains("общая коробка"));
        assert!(human.contains("1 целей"));
        assert!(human.contains("1 планов"));
    }

    #[test]
    fn signal_human_explains_wiki_behavior() {
        let volume = signal_human("volume", 16, 0, 0, 0, 0);
        assert!(volume.contains("обрыв на 16 КБ"));
        assert!(volume.contains("BlockCheck"));
        assert!(!volume.contains("DPI"));
        let repeat = signal_human("repeat", 0, 0, 0, 0, 0);
        assert!(repeat.contains("ClientHello"));
        assert!(repeat.contains("ServerHello"));
        assert!(!repeat.contains("DPI"));
        let silent = signal_human("silent", 0, 0, 0, 0, 0);
        assert!(silent.contains("ответа"));
        assert!(!silent.contains("DPI"));
        let response = signal_human("rx-volume", 24, 0, 0, 0, 0);
        assert!(response.contains("оборвался около 24 КБ"));
        assert!(response.contains("ответ"));
        assert!(!response.contains("DPI"));
    }

    #[test]
    fn terminal_totals_cover_all_families_and_keep_proof_levels_separate() {
        use crate::discovery::outcomes::{Evidence, ResultKind};

        let mut outcomes = Outcomes::default();
        let kinds = [
            ("application", ResultKind::Application),
            ("handshake", ResultKind::Handshake),
            ("transport_ack", ResultKind::TransportAck),
            ("protocol_response", ResultKind::ProtocolResponse),
            ("transport_rejected", ResultKind::TransportRejected),
            ("rejected", ResultKind::Rejected),
            ("unknown", ResultKind::Unknown),
            ("local_error", ResultKind::LocalError),
            ("cancelled", ResultKind::Cancelled),
        ];
        for family in PlanFamily::ALL {
            for (_, kind) in kinds {
                outcomes.record_session(family, Evidence::new(kind, false, false), 1);
            }
        }
        let live = recipes_snapshot(&Catalog::default(), &outcomes, 50);
        let families = live["families"].as_array().unwrap();
        assert_eq!(families.len(), PlanFamily::ALL.len());
        assert_eq!(
            live["diagnostics"]["events"],
            PlanFamily::ALL.len() * kinds.len()
        );
        for (key, _) in kinds {
            assert_eq!(live["diagnostics"][key], PlanFamily::ALL.len());
            for row in families {
                assert_eq!(row["outcomes"]["events"], kinds.len());
                assert_eq!(row["outcomes"][key], 1);
            }
        }
        assert_eq!(live["history_records"], 0);
        assert_eq!(live["recipe_rows"], 0);
    }

    #[test]
    fn saved_dns_programs_match_their_protocol_family() {
        let mut catalog = Catalog::default();
        let mut outcomes = Outcomes::default();
        let query_len = crate::dns_health::dns_query_message(0).len();
        for (transport, address) in [(6, "192.0.2.2:53"), (17, "192.0.2.3:53")] {
            let length = if transport == 6 {
                query_len + 2
            } else {
                query_len
            };
            let text = if transport == 6 {
                format!(
                    "r2o-plan 1 1\nid 00000000000000000000000000000000\nproto tcp tls\nsplit payload_start +{}\norder forward\n",
                    length / 2
                )
            } else {
                "r2o-plan 1 7\nid 00000000000000000000000000000000\nproto udp quic\nipfrag 1\n"
                    .into()
            };
            let endpoint = r2o_core::dns_config::PlainDnsEndpoint {
                address: address.parse().unwrap(),
                transport,
            };
            crate::discovery::add_confirmed_dns_endpoint(
                &mut catalog,
                endpoint,
                &text,
                length as u16,
                50,
            )
            .unwrap();
            let (_, saved) = crate::discovery::confirmed_dns_endpoint(&catalog, endpoint).unwrap();
            let model = PlanModel::from_catalog_text(&saved.text, &saved.proto);
            assert_eq!(model.family, PlanFamily::Dns);
            assert_eq!(model.transport, transport);
            outcomes.record_session(
                PlanFamily::Dns,
                crate::discovery::outcomes::Evidence::new(
                    crate::discovery::outcomes::ResultKind::ProtocolResponse,
                    true,
                    transport == 6,
                ),
                0,
            );
        }
        let status = recipes_snapshot(&catalog, &outcomes, 51);
        let dns = status["families"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["family"] == "dns")
            .unwrap();
        assert_eq!(dns["plans"], 2);
        assert_eq!(dns["bindings"], 2);
        assert_eq!(dns["outcomes"]["protocol_response"], 2);
        assert!(outcomes.history_snapshots(51).is_empty());
        assert!(!outcomes.has_recipes());
    }

    #[test]
    fn recipe_summary_reads_the_existing_bounded_index_without_a_second_history() {
        use crate::discovery::outcomes::{
            Completion, Evidence, Observation, ProbeScope, ResultKind,
        };
        use std::time::Duration;

        let plan_text = "r2o-plan 1 5\nid plan-1\nproto tcp tls\nsplit sni_middle +0\n";
        let catalog = Catalog {
            boxes: vec![BoxRecord {
                id: "box-1".into(),
                plans: vec![Plan {
                    id: "plan-1".into(),
                    proto: "tls".into(),
                    text: plan_text.into(),
                    enabled: true,
                    ..Plan::default()
                }],
                bindings: vec![
                    Binding {
                        kind: "name".into(),
                        target: "a.example.com".into(),
                        plan_id: "plan-1".into(),
                        level: 3,
                        enabled: true,
                        transport: 6,
                        family: 4,
                        shape: 1,
                        tcp_profile: 2,
                        ..Binding::default()
                    },
                    Binding {
                        kind: "addr".into(),
                        target: "b.example.com".into(),
                        plan_id: "plan-1".into(),
                        level: 3,
                        enabled: true,
                        transport: 6,
                        family: 4,
                        shape: 6,
                        ech_origin: "witness.example".into(),
                        ..Binding::default()
                    },
                ],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        let recipe: crate::discovery::plan_model::PlanParameters =
            serde_json::from_str("\"010203ffff00ea60\"").unwrap();
        let scope = ProbeScope {
            path: [7; 16],
            port: 443,
            family: 4,
            shape: 1,
            profile: 2,
        };
        let now = 1_700_000_000;
        let mut outcomes = Outcomes::default();
        Completion::new(Observation {
            scope: Some(scope),
            plan: plan_key("plan-1"),
            program: plan_key(plan_text),
            target: 1,
            evidence: Evidence::new(ResultKind::Application, true, true),
            probes: 2,
            elapsed: Duration::from_millis(70),
        })
        .with_recipe(Some(recipe))
        .with_family(PlanFamily::MeasuredSplit)
        .with_plan_model(PlanModel::tag_from_text(plan_text))
        .commit(&mut outcomes, now);

        let live = recipes_snapshot(&catalog, &outcomes, now + 1);
        assert_eq!(live["schema"], 2);
        assert_eq!(live["state"], "ok");
        assert_eq!(live["history_records"], 1);
        assert_eq!(live["saved_plans"], 1);
        assert_eq!(live["saved_bindings"], 2);
        assert_eq!(live["active_bindings"], 2);
        assert_eq!(live["ech_bindings"], 1);
        assert_eq!(live["represented_families"], 1);
        assert_eq!(live["supported_plans"], 1);
        assert_eq!(live["supported_history"], 1);
        assert_eq!(live["recipe_state"], "available");
        assert_eq!(live["unique_recipes"], 1);
        assert_eq!(live["fresh_recipes"], 1);
        let families = live["families"].as_array().unwrap();
        assert_eq!(families.len(), PlanFamily::ALL.len());
        let family = |name: &str| families.iter().find(|row| row["family"] == name).unwrap();
        let split = family("measured_split");
        assert_eq!(split["plans"], 1);
        assert_eq!(split["bindings"], 2);
        assert_eq!(split["ech_bindings"], 1);
        assert_eq!(split["history"], 1);
        assert_eq!(split["history_modeled"], 1);
        assert_eq!(split["plans_without_history"], 0);
        assert_eq!(split["history_source"], "scoped_tcp");
        assert_eq!(split["history_ranking"], true);
        assert_eq!(split["recipe_supported"], true);
        assert_eq!(split["recipe_rows"], 1);
        assert_eq!(split["outcomes"]["events"], 1);
        assert_eq!(split["outcomes"]["applied"], 1);
        assert_eq!(split["outcomes"]["transport_established"], 1);
        assert_eq!(split["outcomes"]["application"], 1);
        assert_eq!(split["outcomes"]["probes"], 2);
        assert_eq!(family("tcp_order")["history_ranking"], false);
        assert_eq!(family("tcp_order")["recipe_supported"], true);
        for name in ["raw", "quic"] {
            assert_eq!(family(name)["history_source"], "runtime_only");
            assert_eq!(family(name)["recipe_supported"], false);
        }
        for name in ["http", "dns", "voice"] {
            assert_eq!(family(name)["history_source"], "separate_protocol");
            assert!(family(name)["outcomes"].is_null());
        }
        assert_eq!(live["rows"][0]["plan_id"], "plan-1");
        assert_eq!(live["rows"][0]["family"], "measured_split");
        assert_eq!(live["rows"][0]["state"], "confirmed");
        assert_eq!(live["rows"][0]["scope"]["family"], 4);
        assert_eq!(live["rows"][0]["scope"]["port"], 443);
        assert_eq!(
            live["rows"][0]["scope"]["route"].as_str().unwrap().len(),
            32
        );
        assert_eq!(live["history"][0]["plan_state"], "known");
        assert_eq!(live["history"][0]["family"], "measured_split");
        assert_eq!(live["history"][0]["family_source"], "plan");
        assert_eq!(live["history"][0]["bindings"], 2);
        assert_ne!(live["history"][0]["plan_model"], 0);
        assert_eq!(live["history"][0]["model"]["family"], "measured_split");
        assert_eq!(live["diagnostics"]["application"], 1);
        assert_eq!(live["diagnostics"]["transport_established"], 1);
        assert_eq!(live["diagnostics"]["events"], 1);

        let mut changed = catalog.clone();
        let mut changed_text = changed.boxes[0].plans[0].text.to_string();
        changed_text.push_str("payload-pad64 2 172 15\n");
        changed.boxes[0].plans[0].text = changed_text.into();
        let changed = recipes_snapshot(&changed, &outcomes, now + 1);
        assert_eq!(changed["rows"][0]["state"], "plan_changed");
        assert_eq!(changed["rows"][0]["family"], "measured_split");
        assert_eq!(changed["history"][0]["state"], "plan_changed");
        assert_eq!(changed["history"][0]["family"], "measured_split");
        assert_eq!(changed["history"][0]["family_source"], "tag");
        assert_eq!(changed["history"][0]["bindings"], 0);
        assert_eq!(changed["fresh_recipes"], 0);

        let no_history = recipes_snapshot(&catalog, &Outcomes::default(), now + 1);
        assert_eq!(no_history["supported_plans"], 1);
        assert_eq!(no_history["supported_history"], 0);
        assert_eq!(no_history["recipe_state"], "no_supported_history");
    }

    #[test]
    fn saved_plans_and_orphan_history_are_visible_without_a_recipe() {
        use crate::discovery::outcomes::{
            Completion, Evidence, Observation, ProbeScope, ResultKind,
        };
        use std::time::Duration;

        let plan_text =
            "r2o-plan 1 5\nproto tcp tls\npayload-pad64 1 3128 15\nfake payload=1 poison=1\n";
        let catalog = Catalog {
            boxes: vec![BoxRecord {
                id: "box-1".into(),
                plans: vec![Plan {
                    id: "plan-1".into(),
                    proto: "tls".into(),
                    text: plan_text.into(),
                    enabled: true,
                    ..Plan::default()
                }],
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: "a.example.com".into(),
                    plan_id: "plan-1".into(),
                    level: 3,
                    enabled: true,
                    transport: 6,
                    family: 4,
                    shape: 1,
                    ..Binding::default()
                }],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        let scope = ProbeScope {
            path: [8; 16],
            port: 443,
            family: 6,
            shape: 1,
            profile: 2,
        };
        let now = 1_700_000_000;
        let mut outcomes = Outcomes::default();
        let quic = "r2o-plan 1 10\nproto udp quic\nquicsplit 1\n";
        Completion::new(Observation {
            scope: Some(scope),
            plan: plan_key("plan-removed"),
            program: plan_key(quic),
            target: 2,
            evidence: Evidence::new(ResultKind::Application, true, true),
            probes: 3,
            elapsed: Duration::from_millis(90),
        })
        .with_plan_model(PlanModel::tag_from_text(quic))
        .commit(&mut outcomes, now);

        let live = recipes_snapshot(&catalog, &outcomes, now + 1);
        assert_eq!(live["state"], "ok");
        assert_eq!(live["saved_plans"], 1);
        assert_eq!(live["supported_plans"], 1);
        assert_eq!(live["supported_history"], 0);
        assert_eq!(live["recipe_state"], "no_supported_history");
        assert_eq!(live["orphan_records"], 1);
        assert_eq!(live["modeled_records"], 1);
        assert_eq!(live["history"][0]["plan_state"], "missing");
        assert_eq!(live["history"][0]["family"], "quic");
        assert_eq!(live["history"][0]["family_source"], "tag");
        assert_eq!(live["history"][0]["model"]["family"], "quic");
        assert_eq!(live["history"][0]["bindings"], 0);
        let quic_family = live["families"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["family"] == "quic")
            .unwrap();
        assert_eq!(quic_family["plans"], 0);
        assert_eq!(quic_family["history"], 1);
        assert_eq!(quic_family["history_orphan"], 1);
        let saved_family = live["families"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["family"] == "composite")
            .unwrap();
        assert_eq!(saved_family["plans"], 1);
        assert_eq!(saved_family["bindings"], 1);
        assert_eq!(saved_family["history"], 0);
        assert_eq!(saved_family["plans_without_history"], 1);

        let empty = recipes_snapshot(&catalog, &Outcomes::default(), now + 1);
        assert_eq!(empty["state"], "ok");
        assert_eq!(empty["history_records"], 0);
        assert_eq!(empty["saved_plans"], 1);
        let stored = empty["families"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["family"] == "composite")
            .unwrap();
        assert_eq!(stored["plans"], 1);
        assert_eq!(stored["plans_without_history"], 1);
        assert_eq!(stored["recipe_supported"], true);
        assert!(stored["outcomes"].is_null());
    }

    #[test]
    fn снимок_коробок_скрывает_привязки_нового_формата_сохраняя_каталог() {
        let binding = |kind: &str| Binding {
            kind: kind.into(),
            target: "fixture.example".into(),
            family: 4,
            ..Binding::default()
        };
        let catalog = Catalog {
            boxes: vec![
                BoxRecord {
                    id: "mixed".into(),
                    bindings: vec![binding("initial"), binding("name"), binding("addr")],
                    ..BoxRecord::default()
                },
                BoxRecord {
                    id: "earlier-direct-checks".into(),
                    bindings: vec![binding("direct")],
                    ..BoxRecord::default()
                },
            ],
            ..Catalog::default()
        };
        let view = snapshot(
            &catalog,
            Path::new("catalog.json"),
            &HashSet::new(),
            Vec::new(),
            json!({}),
            DiscoveryStatus::default(),
        )
        .unwrap();

        let boxes = view["boxes"].as_array().unwrap();
        assert_eq!(boxes.len(), 1);
        assert_eq!(boxes[0]["id"], "mixed");
        assert_eq!(boxes[0]["bindings"].as_array().unwrap().len(), 2);
        assert_eq!(boxes[0]["bindings"][0]["kind"], "name");
        assert_eq!(boxes[0]["bindings"][1]["kind"], "addr");
        assert_eq!(view["targets"], 2);
        assert_eq!(catalog.boxes[0].bindings[0].kind, "initial");
        assert_eq!(catalog.boxes[1].bindings[0].kind, "direct");
    }

    #[test]
    fn snapshot_projects_saved_catalog_and_exact_group_install_status() {
        let key = crate::catalog::GroupKey {
            transport: 6,
            family: 4,
            shape: 1,
            probe_path: "/".into(),
            ech_origin: Default::default(),
            ..Default::default()
        };
        let group = DomainGroup {
            suffix: "example.com".into(),
            plan_id: "plan-1".into(),
            key: key.clone(),
            evidence_count: 1,
            at: 1,
            ..Default::default()
        };
        let catalog = Catalog {
            boxes: vec![BoxRecord {
                id: "box-1".into(),
                fingerprint: Fingerprint {
                    method: 2,
                    signals: vec![Signal {
                        kind: "volume".into(),
                        volume: 40,
                        seen: 2,
                        ..Signal::default()
                    }],
                },
                plans: vec![Plan {
                    id: "plan-1".into(),
                    text: "plan".into(),
                    enabled: true,
                    ..Plan::default()
                }],
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: "a.example.com".into(),
                    plan_id: "plan-1".into(),
                    level: 3,
                    enabled: true,
                    ..Binding::default()
                }],
                ..BoxRecord::default()
            }],
            domain_state: Some(DomainState {
                groups: vec![group.clone()],
                observations: vec![
                    DomainObservation {
                        name: "a.example.com".into(),
                        plan_id: "plan-1".into(),
                        key: key.clone(),
                        evidence: DOMAIN_BLOCKED,
                        at: 1,
                        ..Default::default()
                    },
                    DomainObservation {
                        name: "a.example.com".into(),
                        plan_id: "plan-1".into(),
                        key: key.clone(),
                        evidence: DOMAIN_PLAN_FAILED,
                        at: 2,
                        ..Default::default()
                    },
                    DomainObservation {
                        name: "b.example.com".into(),
                        plan_id: "plan-1".into(),
                        key,
                        evidence: DOMAIN_PLAN_FAILED,
                        at: 3,
                        ..Default::default()
                    },
                ],
                ..DomainState::default()
            }),
            ..Catalog::default()
        };
        let active = HashSet::from([LiveGroupKey::from(&group)]);
        let search = json!({
            "target": "a.example.com",
            "family": 4,
            "transport": 6,
            "ip": "192.0.2.2",
            "port": 443,
            "phase": "проверяем выведенный план",
            "since": "2026-10-24T00:00:00Z",
            "attempts": 1,
            "probes": 3,
            "question": "",
            "candidate": "план поставлен",
            "source": "выведен из замера",
            "plan": "split sni_middle +0 · fake payload=1 poison=1…",
            "application": "точный APPLIED получен",
            "last_result": "план применён; получен полный HTTPS-ответ HTTP 200",
            "shape": 1,
        });
        let live = snapshot(
            &catalog,
            Path::new("/state/catalog.json"),
            &active,
            vec![search],
            json!({"active": 0, "limit": 2, "queued": 0}),
            DiscoveryStatus {
                confirms: 1,
                ..DiscoveryStatus::default()
            },
        )
        .unwrap();
        assert_eq!(live["linked"], true);
        assert_eq!(live["targets"], 1);
        assert_eq!(live["confirms"], 1);
        assert!(
            live["boxes"][0]["signals"][0]["human"]
                .as_str()
                .unwrap()
                .contains("обрыв на 40 КБ")
        );
        assert_eq!(
            live["boxes"][0]["bindings"][0]["level_name"],
            "обмен прошёл"
        );
        assert_eq!(live["groups"][0]["active"], true);
        assert_eq!(live["groups"][0]["evidence"][0], "a.example.com");
        assert_eq!(live["groups"][0]["exceptions"].as_array().unwrap().len(), 1);
        assert_eq!(live["groups"][0]["exceptions"][0]["name"], "b.example.com");
        assert_eq!(live["searches"][0]["phase"], "проверяем выведенный план");
        assert_eq!(live["searches"][0]["attempts"], 1);
        assert_eq!(live["searches"][0]["probes"], 3);
        assert_eq!(
            live["searches"][0]["plan"],
            "split sni_middle +0 · fake payload=1 poison=1…"
        );
        assert_eq!(live["searches"][0]["application"], "точный APPLIED получен");
        assert_eq!(
            live["searches"][0]["last_result"],
            "план применён; получен полный HTTPS-ответ HTTP 200"
        );
        for field in [
            "target",
            "family",
            "transport",
            "ip",
            "port",
            "phase",
            "since",
            "attempts",
            "probes",
            "question",
            "candidate",
            "source",
            "plan",
            "application",
            "last_result",
        ] {
            assert!(live["searches"][0].get(field).is_some(), "missing {field}");
        }
        for field in [
            "reason",
            "target",
            "plan_id",
            "datapath_events",
            "suspect_events",
            "transport",
            "family",
            "cooldown_seconds_left",
        ] {
            assert!(live["autopick"].get(field).is_some(), "missing {field}");
        }
        assert_eq!(live["probes_used"], 0);
        assert_eq!(live["client_unfit"], 0);
        assert_eq!(live["autopick"]["reason"], "нет событий от datapath");
        assert_eq!(live["autopick"]["datapath_events"], 0);
    }

    #[test]
    fn live_group_install_and_exception_states_match_c() {
        let key = crate::catalog::GroupKey {
            transport: 6,
            family: 4,
            shape: 1,
            probe_path: "/".into(),
            ech_origin: Default::default(),
            ..Default::default()
        };
        let group = DomainGroup {
            suffix: "example.com".into(),
            plan_id: "plan-1".into(),
            key: key.clone(),
            evidence_count: 1,
            at: 1,
            ..Default::default()
        };
        let mut catalog = Catalog {
            boxes: vec![BoxRecord {
                plans: vec![Plan {
                    id: "plan-1".into(),
                    proto: "tls".into(),
                    text: "plan".into(),
                    enabled: true,
                    ..Plan::default()
                }],
                ..BoxRecord::default()
            }],
            domain_state: Some(DomainState {
                groups: vec![group.clone()],
                observations: vec![
                    DomainObservation {
                        name: "a.example.com".into(),
                        plan_id: "plan-1".into(),
                        key: key.clone(),
                        evidence: DOMAIN_BLOCKED,
                        at: 1,
                        ..Default::default()
                    },
                    DomainObservation {
                        name: "b.example.com".into(),
                        plan_id: "plan-1".into(),
                        key: key.clone(),
                        evidence: DOMAIN_DIRECT_CLEAR,
                        at: 2,
                        ..Default::default()
                    },
                ],
                ..DomainState::default()
            }),
            ..Catalog::default()
        };
        let group_area =
            |confirmed: bool, retry: u32, reason: &str, permanent: bool| LiveAreaState {
                kind: 1,
                name: "example.com".into(),
                transport: 6,
                shape: 1,
                family: 4,
                plan_id: Some("plan-1".into()),
                confirmed,
                reason: reason.into(),
                retry_count: retry,
                permanent,
                ..LiveAreaState::default()
            };
        let exception_area =
            |confirmed: bool, retry: u32, reason: &str, permanent: bool| LiveAreaState {
                kind: 2,
                name: "b.example.com".into(),
                transport: 6,
                shape: 1,
                family: 4,
                confirmed,
                reason: reason.into(),
                retry_count: retry,
                permanent,
                ..LiveAreaState::default()
            };
        let snapshot = |areas: &[LiveAreaState], catalog: &Catalog| {
            snapshot_with_areas(
                catalog,
                Path::new("/state/catalog.json"),
                &HashSet::new(),
                Vec::new(),
                json!({}),
                DiscoveryStatus::default(),
                areas,
            )
            .unwrap()
        };

        let active = snapshot(
            &[
                group_area(true, 0, "", false),
                exception_area(true, 0, "", false),
            ],
            &catalog,
        );
        assert_eq!(active["groups"][0]["install_state"], "active");
        assert_eq!(active["groups"][0]["exception_install_state"], "active");
        assert_eq!(active["groups"][0]["active"], true);
        assert_eq!(active["groups"][0]["possibly_active"], false);

        let pending_exception = snapshot(
            &[
                group_area(true, 0, "", false),
                exception_area(false, 1, "bad_plan", true),
            ],
            &catalog,
        );
        assert_eq!(
            pending_exception["groups"][0]["exception_install_state"],
            "rejected"
        );
        assert_eq!(pending_exception["groups"][0]["install_state"], "removing");
        assert_eq!(pending_exception["groups"][0]["possibly_active"], true);

        let no_area = snapshot(&[], &catalog);
        assert_eq!(no_area["groups"][0]["install_state"], "pending");

        let removing = snapshot(
            &[
                LiveAreaState {
                    remove_pending: true,
                    ..group_area(true, 0, "", false)
                },
                exception_area(true, 0, "", false),
            ],
            &catalog,
        );
        assert_eq!(removing["groups"][0]["install_state"], "removing");
        assert_eq!(removing["groups"][0]["remove_pending"], true);

        let retrying = snapshot(&[group_area(false, 2, "ack_timeout", false)], &catalog);
        assert_eq!(retrying["groups"][0]["install_state"], "retrying");
        assert_eq!(retrying["groups"][0]["install_reason"], "ack_timeout");

        catalog.boxes[0].plans[0].enabled = false;
        let unavailable = snapshot(&[group_area(true, 0, "", false)], &catalog);
        assert_eq!(unavailable["groups"][0]["install_state"], "rejected");
        assert_eq!(
            unavailable["groups"][0]["install_reason"],
            "plan_unavailable"
        );
    }

    #[test]
    fn live_group_scoped_exception_in_wire_shape_is_active() {
        let key = crate::catalog::GroupKey {
            transport: 6,
            family: 4,
            shape: 1,
            ..Default::default()
        };
        let group = DomainGroup {
            suffix: "example.com".into(),
            plan_id: "plan-1".into(),
            key: key.clone(),
            evidence_count: 1,
            at: 1,
            ..Default::default()
        };
        let catalog = Catalog {
            boxes: vec![BoxRecord {
                plans: vec![Plan {
                    id: "plan-1".into(),
                    proto: "tls".into(),
                    text: "plan".into(),
                    enabled: true,
                    ..Plan::default()
                }],
                ..BoxRecord::default()
            }],
            domain_state: Some(DomainState {
                groups: vec![group],
                observations: vec![
                    DomainObservation {
                        name: "a.example.com".into(),
                        plan_id: "plan-1".into(),
                        key: key.clone(),
                        evidence: DOMAIN_BLOCKED,
                        at: 1,
                        ..Default::default()
                    },
                    DomainObservation {
                        name: "direct.example.com".into(),
                        plan_id: "".into(),
                        key: key.clone(),
                        endpoint: "198.51.100.5:443".into(),
                        evidence: DOMAIN_DIRECT_CLEAR | 16,
                        at: 2,
                        ..Default::default()
                    },
                ],
                ..DomainState::default()
            }),
            ..Catalog::default()
        };
        let group_area = LiveAreaState {
            kind: 1,
            name: "example.com".into(),
            transport: 6,
            shape: 1,
            family: 4,
            plan_id: Some("plan-1".into()),
            confirmed: true,
            ..LiveAreaState::default()
        };
        // Исключение поставлено scoped-командой в форме провода (TLS 1.3 с TCP
        // timestamp, контекст 11), а группа хранит базовую форму 1.
        let exception_area = LiveAreaState {
            kind: 2,
            name: "direct.example.com".into(),
            transport: 6,
            shape: r2o_core::control::SHAPE_MODERN_TS,
            family: 4,
            confirmed: true,
            ..LiveAreaState::default()
        };
        let snapshot = snapshot_with_areas(
            &catalog,
            Path::new("/state/catalog.json"),
            &HashSet::new(),
            Vec::new(),
            json!({}),
            DiscoveryStatus::default(),
            &[group_area, exception_area],
        )
        .unwrap();
        assert_eq!(
            snapshot["groups"][0]["exception_install_state"], "active",
            "scoped-исключение в форме провода должно считаться установленным"
        );
        assert_eq!(snapshot["groups"][0]["install_state"], "active");
        assert_eq!(snapshot["groups"][0]["active"], true);
        assert_eq!(snapshot["groups"][0]["possibly_active"], false);
    }

    #[test]
    fn live_groups_regression() {
        let key = crate::catalog::GroupKey {
            transport: 6,
            family: 4,
            shape: 1,
            probe_path: Default::default(),
            ech_origin: Default::default(),
            ..Default::default()
        };
        let catalog = |plan_enabled: bool| Catalog {
            boxes: vec![BoxRecord {
                plans: vec![Plan {
                    id: "plan-1".into(),
                    proto: "tls".into(),
                    text: "plan".into(),
                    enabled: plan_enabled,
                    successes: 1,
                    ..Plan::default()
                }],
                ..BoxRecord::default()
            }],
            domain_state: Some(DomainState {
                groups: vec![DomainGroup {
                    suffix: "example.com".into(),
                    plan_id: "plan-1".into(),
                    key: key.clone(),
                    evidence_count: 1,
                    at: 1,
                    ..Default::default()
                }],
                observations: vec![
                    DomainObservation {
                        name: "a.example.com".into(),
                        plan_id: "plan-1".into(),
                        key: key.clone(),
                        evidence: DOMAIN_BLOCKED,
                        at: 1,
                        ..Default::default()
                    },
                    DomainObservation {
                        name: "b.example.com".into(),
                        plan_id: "plan-1".into(),
                        key: key.clone(),
                        evidence: DOMAIN_DIRECT_CLEAR,
                        at: 2,
                        ..Default::default()
                    },
                    DomainObservation {
                        name: "example.com".into(),
                        plan_id: "plan-1".into(),
                        key: key.clone(),
                        evidence: DOMAIN_BLOCKED,
                        at: 3,
                        ..Default::default()
                    },
                    DomainObservation {
                        name: "d.example.com".into(),
                        plan_id: "plan-2".into(),
                        key: key.clone(),
                        evidence: DOMAIN_BLOCKED | DOMAIN_PLAN_FAILED,
                        at: 4,
                        ..Default::default()
                    },
                ],
                ..DomainState::default()
            }),
            ..Catalog::default()
        };
        let area = |kind: u8,
                    name: &str,
                    plan_id: Option<&str>,
                    confirmed: bool,
                    maybe_active: bool,
                    remove_pending: bool,
                    permanent: bool,
                    retry_count: u32,
                    reason: &str,
                    reason_code: u32,
                    detail: &str| LiveAreaState {
            kind,
            name: name.into(),
            transport: 6,
            shape: 1,
            family: 4,
            plan_id: plan_id.map(str::to_owned),
            confirmed,
            maybe_active,
            remove_pending,
            permanent,
            retry_count,
            reason: reason.into(),
            reason_code,
            detail: detail.into(),
        };
        let groups = |plan_enabled: bool, areas: &[LiveAreaState]| {
            let catalog = catalog(plan_enabled);
            let live = snapshot_with_areas(
                &catalog,
                Path::new("/state/catalog.json"),
                &HashSet::new(),
                Vec::new(),
                json!({}),
                DiscoveryStatus::default(),
                areas,
            )
            .unwrap();
            live["groups"][0].clone()
        };
        let active_group = area(
            1,
            "example.com",
            Some("plan-1"),
            true,
            false,
            false,
            false,
            0,
            "",
            0,
            "",
        );
        let active_exc = area(
            2,
            "b.example.com",
            None,
            true,
            false,
            false,
            false,
            0,
            "",
            0,
            "",
        );
        let retry_group = area(
            1,
            "example.com",
            Some("plan-1"),
            false,
            true,
            false,
            false,
            2,
            "ack_timeout",
            0,
            "ACK не пришёл",
        );
        let rejected_group = area(
            1,
            "example.com",
            Some("plan-1"),
            false,
            true,
            false,
            true,
            1,
            "bad_plan",
            17,
            "план не разобрался",
        );
        let removing_group = area(
            1,
            "example.com",
            Some("plan-1"),
            true,
            false,
            true,
            false,
            0,
            "",
            0,
            "",
        );
        let removing_retry_group = area(
            1,
            "example.com",
            Some("plan-1"),
            true,
            false,
            true,
            false,
            1,
            "ack_timeout",
            0,
            "",
        );
        let retry_exc = area(
            2,
            "b.example.com",
            None,
            false,
            true,
            false,
            false,
            1,
            "ack_timeout",
            0,
            "ACK не пришёл",
        );
        let rejected_exc = area(
            2,
            "b.example.com",
            None,
            false,
            true,
            false,
            true,
            1,
            "bad_args",
            9,
            "аргументы команды не разобрались",
        );

        let mut scenarios = Vec::new();
        scenarios.push(
            json!({"scenario": "active", "groups": [groups(true, &[active_group.clone(), active_exc.clone()])]}),
        );
        scenarios.push(
            json!({"scenario": "retrying", "groups": [groups(true, &[retry_group, active_exc.clone()])]}),
        );
        scenarios.push(json!({"scenario": "rejected", "groups": [groups(true, &[rejected_group, active_exc.clone()])]}));
        scenarios.push(json!({"scenario": "remove_pending", "groups": [groups(true, &[removing_group, active_exc.clone()])]}));
        scenarios.push(json!({"scenario": "remove_pending_retry", "groups": [groups(true, &[removing_retry_group, active_exc.clone()])]}));
        scenarios.push(json!({"scenario": "exception_retrying", "groups": [groups(true, &[active_group.clone(), retry_exc])]}));
        scenarios.push(json!({"scenario": "exception_rejected", "groups": [groups(true, &[active_group.clone(), rejected_exc])]}));
        scenarios.push(json!({"scenario": "no_area", "groups": [groups(true, &[])]}));
        scenarios.push(json!({"scenario": "plan_unavailable", "groups": [groups(false, &[active_group.clone(), active_exc.clone()])]}));
        let mut no_exc_catalog = catalog(true);
        if let Some(state) = &mut no_exc_catalog.domain_state {
            state.observations.truncate(1);
        }
        let no_exc = snapshot_with_areas(
            &no_exc_catalog,
            Path::new("/state/catalog.json"),
            &HashSet::new(),
            Vec::new(),
            json!({}),
            DiscoveryStatus::default(),
            &[active_group, active_exc],
        )
        .unwrap();
        scenarios
            .push(json!({"scenario": "no_exceptions", "groups": [no_exc["groups"][0].clone()]}));

        assert_eq!(
            scenarios[0]["groups"][0]["evidence"],
            json!(["a.example.com"])
        );
        assert_eq!(scenarios[0]["groups"][0]["install_state"], "active");
        assert_eq!(scenarios[1]["groups"][0]["install_state"], "retrying");
        assert_eq!(scenarios[2]["groups"][0]["install_reason"], "bad_plan");
        assert_eq!(scenarios[4]["groups"][0]["install_state"], "retrying");
        assert_eq!(scenarios[7]["groups"][0]["install_state"], "pending");
        assert_eq!(
            scenarios[8]["groups"][0]["install_reason"],
            "plan_unavailable"
        );
        if let Ok(path) = std::env::var("R2O_LIVE_GROUPS_DIFF_OUTPUT") {
            std::fs::write(path, serde_json::to_string(&scenarios).unwrap()).unwrap();
        }
    }

    #[test]
    fn live_dns_state_machine_maps_current_states() {
        use r2o_core::dns_config::DnsService;

        let service = DnsService {
            protocol: "doh".into(),
            host: "dns.example".into(),
            sni: "dns.example".into(),
            path: "/dns-query".into(),
            bootstrap_dns: String::new(),
            source: "https-dns-proxy".into(),
            port: 443,
            keenetic: None,
        };
        let base = DnsServiceLive {
            generation: 7,
            ip: "198.51.100.80".into(),
            ..DnsServiceLive::default()
        };
        let states = [
            DnsServiceLive {
                state: DnsServiceState::Checking,
                attempts: 2,
                reason: "Автоматически проверяется корректный DNS-ответ endpoint.".into(),
                ..base.clone()
            },
            DnsServiceLive {
                state: DnsServiceState::DirectOk,
                tcp_reachable: true,
                tls_handshake: true,
                http_status: 200,
                dns_answer: true,
                attempts: 1,
                checked_at: Some(1_700_000_000),
                reason: "doh: получен корректный DNS-ответ".into(),
                ..base.clone()
            },
            DnsServiceLive {
                state: DnsServiceState::Failed,
                tcp_reachable: true,
                http_status: 413,
                reason: "HTTP 413: это ошибка endpoint".into(),
                ..base.clone()
            },
            DnsServiceLive {
                plan_applied: true,
                applied_plan_id: "ab".repeat(16),
                plan_applied_at: Some(1_700_000_001),
                ..base.clone()
            },
        ];
        let expected = ["checking", "direct_ok", "failed", "plan_applied"];
        for (live, expected) in states.iter().zip(expected) {
            let snapshot = snapshot_with_areas_and_dns(
                &Catalog::default(),
                Path::new("/state/catalog.json"),
                &HashSet::new(),
                Vec::new(),
                json!({}),
                DiscoveryStatus::default(),
                &[],
                std::slice::from_ref(&service),
                std::slice::from_ref(live),
                &[],
            )
            .unwrap();
            assert_eq!(snapshot["dns_services"][0]["state"], expected);
            assert_eq!(snapshot["dns_services"][0]["resolved_ip"], "198.51.100.80");
        }
        let direct = snapshot_with_areas_and_dns(
            &Catalog::default(),
            Path::new("/state/catalog.json"),
            &HashSet::new(),
            Vec::new(),
            json!({}),
            DiscoveryStatus::default(),
            &[],
            std::slice::from_ref(&service),
            &[states[1].clone()],
            &[],
        )
        .unwrap();
        assert_eq!(
            direct["dns_services"][0]["checked_at"],
            "2023-11-14T22:13:20Z"
        );
        assert_eq!(direct["dns_services"][0]["direct_tcp_reachable"], true);
        assert_eq!(direct["dns_services"][0]["dns_answer_confirmed"], true);
        let applied = snapshot_with_areas_and_dns(
            &Catalog::default(),
            Path::new("/state/catalog.json"),
            &HashSet::new(),
            Vec::new(),
            json!({}),
            DiscoveryStatus::default(),
            &[],
            std::slice::from_ref(&service),
            &[states[3].clone()],
            &[],
        )
        .unwrap();
        assert_eq!(applied["dns_services"][0]["plan_applied"], true);
        assert_eq!(
            applied["dns_services"][0]["plan_applied_at"],
            "2023-11-14T22:13:21Z"
        );
        assert_eq!(
            applied["dns_services"][0]["applied_plan_id"],
            "ab".repeat(16)
        );
    }

    #[test]
    fn dns_live_regression() {
        use crate::catalog::{Binding, BoxRecord, Plan};
        use crate::live::{DnsServiceState, DnsTask, DnsTaskState, DnsTaskVerify};
        use r2o_core::dns_config::DnsService;

        let plan_text = "r2o-plan 1 11\nproto tcp tls\nsplit sni_middle +0\n";
        let plan = |id: &str| Plan {
            id: id.into(),
            proto: "tls".into(),
            text: plan_text.into(),
            enabled: true,
            successes: 1,
            ..Plan::default()
        };
        let binding = |target: &str, plan_id: &str, transport: u8, family: u8| Binding {
            kind: "name".into(),
            target: target.into(),
            plan_id: plan_id.into(),
            level: 3,
            enabled: true,
            transport,
            family,
            shape: 1,
            ..Binding::default()
        };
        let catalog = Catalog {
            boxes: vec![BoxRecord {
                id: "box-dns".into(),
                plans: vec![plan("plan-dns"), plan("plan-dot"), plan("plan-doq")],
                bindings: vec![
                    binding("dns.example", "plan-dns", 6, 4),
                    binding("1.1.1.1", "plan-dot", 6, 4),
                    binding("2001:db8::1", "plan-doq", 17, 6),
                ],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        let services = vec![
            DnsService {
                protocol: "doh".into(),
                host: "dns.example".into(),
                sni: "dns.example".into(),
                path: "/dns-query?token=secret".into(),
                bootstrap_dns: String::new(),
                source: "https-dns-proxy".into(),
                port: 443,
                keenetic: None,
            },
            DnsService {
                protocol: "dot".into(),
                host: "1.1.1.1".into(),
                sni: String::new(),
                path: "/".into(),
                bootstrap_dns: String::new(),
                source: "dnsproxy".into(),
                port: 853,
                keenetic: None,
            },
            DnsService {
                protocol: "doq".into(),
                host: "2001:db8::1".into(),
                sni: String::new(),
                path: "/".into(),
                bootstrap_dns: String::new(),
                source: "doqd".into(),
                port: 853,
                keenetic: None,
            },
        ];
        let mut live = vec![DnsServiceLive::default(); 3];
        for (index, state) in live.iter_mut().enumerate() {
            state.generation = index as u64 + 1;
            if services[index].host.parse::<std::net::IpAddr>().is_ok() {
                state.ip = services[index].host.clone();
            }
        }
        let mut tasks = vec![DnsTask::default(); 64];
        let mut scenarios = Vec::new();
        let mut snapshot = |live: &[DnsServiceLive], tasks: &[DnsTask], name: &str| {
            let snapshot = snapshot_with_areas_and_dns(
                &catalog,
                Path::new("/state/catalog.json"),
                &HashSet::new(),
                Vec::new(),
                json!({}),
                DiscoveryStatus::default(),
                &[],
                &services,
                live,
                tasks,
            )
            .unwrap();
            scenarios.push(json!({
                "scenario": name,
                "dns_services": snapshot["dns_services"],
            }));
        };
        snapshot(&live, &tasks, "configured");

        // DoT: health-проба прямого потока получила ответ.
        live[1].state = DnsServiceState::DirectOk;
        live[1].checked_at = Some(2005);
        live[1].tcp_reachable = true;
        live[1].tls_handshake = true;
        live[1].http_status = 200;
        live[1].dns_answer = true;
        live[1].attempts = 2;
        live[1].reason = "DoT: получен корректный DNS-ответ".into();
        snapshot(&live, &tasks, "dot_health_success");

        // DoQ IPv6: 413, привязка транспорта 17/семейство 6.
        live[2].state = DnsServiceState::Failed;
        live[2].checked_at = Some(2005);
        live[2].tcp_reachable = true;
        live[2].tls_handshake = false;
        live[2].http_status = 413;
        live[2].dns_answer = false;
        live[2].attempts = 3;
        live[2].reason =
            "HTTP 413: это ошибка endpoint, а не доказательство DPI; подбор не запускается.".into();
        snapshot(&live, &tasks, "doq_health_failed");

        // DoH-кандидат применён без DNS-ответа.
        fn reset_live(live: &mut [DnsServiceLive], index: usize) {
            let state = &mut live[index];
            state.state = DnsServiceState::Detected;
            state.tcp_reachable = false;
            state.tls_handshake = false;
            state.http_status = 0;
            state.dns_answer = false;
            state.plan_applied = false;
            state.applied_plan_id.clear();
            state.plan_applied_at = None;
            state.checked_at = None;
            state.attempts = 0;
            state.reason.clear();
        }
        fn set_task(
            task: &mut DnsTask,
            protocol: &str,
            name: &str,
            port: u16,
            ver_ok: bool,
            level: i32,
            status: i32,
            dns_reply: bool,
            reason: &str,
        ) {
            *task = DnsTask {
                state: DnsTaskState::Verify,
                dns_protocol: protocol.into(),
                name: name.into(),
                port,
                ver_ok,
                ver: DnsTaskVerify {
                    level,
                    status,
                    dns_reply,
                    reason: reason.into(),
                },
                ..Default::default()
            };
        }
        reset_live(&mut live, 0);
        set_task(
            &mut tasks[0],
            "doh",
            "dns.example",
            443,
            true,
            crate::live::R2O_VER_APPLICATION,
            200,
            false,
            "Кандидат применён, но DNS-ответ не получен.",
        );
        snapshot(&live, &tasks, "doh_candidate_without_answer");

        // Тот же кандидат с DNS-ответом.
        tasks[0].ver.dns_reply = true;
        snapshot(&live, &tasks, "doh_candidate_bypass");

        // DoQ-кандидат применён без ответа.
        tasks[0] = DnsTask::default();
        set_task(
            &mut tasks[1],
            "doq",
            "2001:db8::1",
            853,
            true,
            crate::live::R2O_VER_APPLICATION,
            200,
            false,
            "DoQ: кандидат применён, DNS-ответ не получен.",
        );
        snapshot(&live, &tasks, "doq_candidate_without_answer");

        // Live plan_applied + T_RESTING candidate без ответа.
        tasks[1] = DnsTask::default();
        reset_live(&mut live, 0);
        live[0].plan_applied = true;
        live[0].plan_applied_at = Some(2005);
        live[0].applied_plan_id = "ab".repeat(16);
        set_task(
            &mut tasks[0],
            "doh",
            "dns.example",
            443,
            true,
            crate::live::R2O_VER_APPLICATION,
            200,
            false,
            "Кандидат применён, но DNS-ответ не получен.",
        );
        tasks[0].state = DnsTaskState::Resting;
        snapshot(&live, &tasks, "doh_plan_applied_task_resting");

        if let Ok(path) = std::env::var("R2O_DNS_LIVE_DIFF_OUTPUT") {
            std::fs::write(path, serde_json::to_string(&scenarios).unwrap()).unwrap();
        }
        assert_eq!(scenarios[0]["dns_services"][0]["known_plan_id"], "plan-dns");
        assert_eq!(scenarios[0]["dns_services"][0]["path"], "/dns-query");
        assert_eq!(scenarios[0]["dns_services"][1]["known_plan_id"], "plan-dot");
        assert_eq!(scenarios[0]["dns_services"][2]["known_plan_id"], "plan-doq");
        assert_eq!(scenarios[1]["dns_services"][1]["state"], "direct_ok");
        assert_eq!(scenarios[2]["dns_services"][2]["state"], "failed");
        assert_eq!(
            scenarios[3]["dns_services"][0]["candidate_plan_applied"],
            true
        );
        assert_eq!(
            scenarios[5]["dns_services"][2]["candidate_plan_applied"],
            true
        );
        assert_eq!(scenarios[6]["dns_services"][0]["state"], "plan_applied");
    }

    #[test]
    fn live_dns_services_section_matches_current_shape() {
        use crate::catalog::{Binding, BoxRecord};
        use r2o_core::dns_config::DnsService;

        let catalog = Catalog {
            boxes: vec![BoxRecord {
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: "dns.example".into(),
                    plan_id: "plan-dns".into(),
                    enabled: true,
                    transport: 6,
                    family: 4,
                    ..Binding::default()
                }],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        let services = vec![
            DnsService {
                protocol: "doh".into(),
                host: "dns.example".into(),
                sni: "dns.example".into(),
                path: "/dns-query?token=secret".into(),
                bootstrap_dns: String::new(),
                source: "https-dns-proxy".into(),
                port: 443,
                keenetic: None,
            },
            DnsService {
                protocol: "dot".into(),
                host: "1.1.1.1".into(),
                sni: String::new(),
                path: "/".into(),
                bootstrap_dns: String::new(),
                source: "dnsproxy".into(),
                port: 853,
                keenetic: None,
            },
            DnsService {
                protocol: "doq".into(),
                host: "2001:db8::1".into(),
                sni: String::new(),
                path: "/".into(),
                bootstrap_dns: String::new(),
                source: "doqd".into(),
                port: 853,
                keenetic: None,
            },
        ];
        let live = snapshot_with_areas_and_dns(
            &catalog,
            Path::new("/state/catalog.json"),
            &HashSet::new(),
            Vec::new(),
            json!({}),
            DiscoveryStatus::default(),
            &[],
            &services,
            &[],
            &[],
        )
        .unwrap();
        let section = live["dns_services"].as_array().unwrap();
        assert_eq!(section.len(), 3);
        assert_eq!(section[0]["protocol"], "doh");
        assert_eq!(section[0]["path"], "/dns-query");
        assert_eq!(section[0]["state"], "detected");
        assert!(
            section[0]["status_reason"]
                .as_str()
                .unwrap()
                .starts_with("Для проверки нужен IP DNS-сервера.")
        );
        assert_eq!(section[0]["known_plan_id"], "plan-dns");
        assert_eq!(section[0]["resolved_ip"], "");
        assert_eq!(section[0]["plan_applied_at"], Value::Null);
        assert_eq!(section[1]["resolved_ip"], "1.1.1.1");
        assert_eq!(section[1]["known_plan_id"], "");
        assert_eq!(section[2]["resolved_ip"], "2001:db8::1");
        assert_eq!(section[2]["port"], 853);
        assert!(section[2].get("router_seen_at").is_none());
        let live_v6 = DnsServiceLive {
            router_seen_at: Some(2000),
            ..DnsServiceLive::default()
        };
        let observed = super::r2o_live_dns_services(&catalog, &services[2..], &[live_v6], &[]);
        assert_eq!(observed[0]["router_seen_at"], "1970-01-01T00:33:20Z");
        let shared = DnsServiceLive {
            activity_tracked: true,
            inventory_current: true,
            upstream_active: Some(true),
            shared_listener_seen_at: Some(2000),
            parallel: true,
            ..DnsServiceLive::default()
        };
        let profiles = super::r2o_live_dns_services(&catalog, &services[1..2], &[shared], &[]);
        assert_eq!(profiles[0]["shared_listener_observed"], true);
        assert_eq!(profiles[0]["parallel"], true);
        assert!(profiles[0]["usage_observed"].is_null());
        assert!(profiles[0].get("requests_sent").is_none());
        // Плоский пустой набор — пустой массив, а не пропущенное поле.
        let empty = snapshot_with_areas_and_dns(
            &Catalog::default(),
            Path::new("/state/catalog.json"),
            &HashSet::new(),
            Vec::new(),
            json!({}),
            DiscoveryStatus::default(),
            &[],
            &[],
            &[],
            &[],
        )
        .unwrap();
        assert_eq!(empty["dns_services"], json!([]));
    }

    #[test]
    fn live_dns_bypass_state_requires_plan_and_dns_answer() {
        use r2o_core::dns_config::DnsService;

        let service = DnsService {
            protocol: "doh".into(),
            host: "dns.example".into(),
            sni: "dns.example".into(),
            path: "/dns-query".into(),
            bootstrap_dns: String::new(),
            source: "https-dns-proxy".into(),
            port: 443,
            keenetic: None,
        };
        let mut live = DnsServiceLive {
            generation: 1,
            ip: "198.51.100.80".into(),
            plan_applied: true,
            applied_plan_id: "ab".repeat(16),
            dns_answer: false,
            check_elapsed_ms: Some(18),
            plan_applied_at: Some(1000),
            ..DnsServiceLive::default()
        };
        let task = DnsTask {
            state: DnsTaskState::Verify,
            name: "dns.example".into(),
            ip: "198.51.100.80".into(),
            port: 443,
            transport: 6,
            family: 4,
            dns_protocol: "doh".into(),
            dns_host: "dns.example".into(),
            doh_path: "/dns-query".into(),
            dns_service_generation: 1,
            ver_ok: true,
            ver: DnsTaskVerify {
                level: R2O_VER_APPLICATION,
                status: 200,
                dns_reply: true,
                reason: "DoH: получен корректный DNS-ответ".into(),
            },
            ..DnsTask::default()
        };
        let snapshot = snapshot_with_areas_and_dns(
            &Catalog::default(),
            Path::new("/state/catalog.json"),
            &HashSet::new(),
            Vec::new(),
            json!({}),
            DiscoveryStatus::default(),
            &[],
            std::slice::from_ref(&service),
            std::slice::from_ref(&live),
            std::slice::from_ref(&task),
        )
        .unwrap();
        assert_eq!(snapshot["dns_services"][0]["state"], "bypass_ok");
        assert_eq!(snapshot["dns_services"][0]["candidate_plan_applied"], true);
        assert_eq!(snapshot["dns_services"][0]["dns_answer_via_plan"], true);
        assert_eq!(snapshot["dns_services"][0]["check_elapsed_ms"], 18);

        for unrelated in [
            DnsTask {
                ip: "198.51.100.81".into(),
                ..task.clone()
            },
            DnsTask {
                dns_service_generation: 2,
                ..task.clone()
            },
            DnsTask {
                doh_path: "/dns-query?other=1".into(),
                ..task.clone()
            },
        ] {
            let rows = super::r2o_live_dns_services(
                &Catalog::default(),
                std::slice::from_ref(&service),
                std::slice::from_ref(&live),
                &[unrelated],
            );
            assert_eq!(rows[0]["state"], "plan_applied");
            assert_eq!(rows[0]["dns_answer_via_plan"], false);
        }

        live.recovery_phase = Some(super::DnsRecoveryPhase::Recheck);
        let rows = super::r2o_live_dns_services(
            &Catalog::default(),
            std::slice::from_ref(&service),
            std::slice::from_ref(&live),
            std::slice::from_ref(&task),
        );
        assert_eq!(rows[0]["state"], "bypass_ok");
        assert_eq!(
            rows[0]["status_reason"],
            "Проверяем DNS-ответ через установленный адресный план."
        );
        assert_eq!(rows[0]["dns_answer_confirmed"], false);
        assert_eq!(rows[0]["dns_answer_via_plan"], false);

        live.state = DnsServiceState::Failed;
        live.failure = Some(crate::dns_health::DnsHealthFailure::NoRoute);
        live.recovery_phase = None;
        live.verified_recovery = Some(super::DnsVerifiedRecovery {
            plan_id: "предыдущий план".into(),
            checked_at: 1,
            rtt_ms: Some(20),
        });
        let rows = super::r2o_live_dns_services(
            &Catalog::default(),
            std::slice::from_ref(&service),
            std::slice::from_ref(&live),
            std::slice::from_ref(&task),
        );
        assert_eq!(rows[0]["state"], "no_route");
        assert_eq!(rows[0]["failure"], "no_route");
        assert_eq!(rows[0]["dns_answer_confirmed"], false);
        assert_eq!(rows[0]["dns_answer_via_plan"], false);
        assert!(rows[0].get("answer_rtt_ms").is_none());

        live.dns_answer = true;
        live.failure = None;
        live.state = DnsServiceState::DirectOk;
        live.recovery_phase = None;
        let rows = super::r2o_live_dns_services(&Catalog::default(), &[service], &[live], &[task]);
        assert_eq!(rows[0]["state"], "direct_ok");
        assert_eq!(rows[0]["dns_answer_via_plan"], false);
    }

    #[test]
    fn live_confirms_counts_session_events_not_catalog_bindings() {
        use crate::catalog::{Binding, BoxRecord};

        let catalog = Catalog {
            boxes: vec![BoxRecord {
                bindings: vec![
                    Binding {
                        kind: "name".into(),
                        target: "a.example.com".into(),
                        plan_id: "plan-1".into(),
                        level: 3,
                        confirmed: 10,
                        successes: 2,
                        enabled: true,
                        transport: 6,
                        family: 4,
                        shape: 1,
                        ..Binding::default()
                    },
                    Binding {
                        kind: "name".into(),
                        target: "b.example.com".into(),
                        plan_id: "plan-1".into(),
                        level: 4,
                        confirmed: 11,
                        successes: 3,
                        enabled: true,
                        transport: 6,
                        family: 4,
                        shape: 1,
                        ..Binding::default()
                    },
                ],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        let snapshot = |confirms| {
            snapshot(
                &catalog,
                Path::new("/state/catalog.json"),
                &HashSet::new(),
                Vec::new(),
                json!({}),
                DiscoveryStatus {
                    confirms,
                    ..DiscoveryStatus::default()
                },
            )
            .unwrap()
        };
        // C `confirms` — счётчик подтверждений за сессию процесса, а не
        // число подтверждённых привязок в каталоге.
        assert_eq!(snapshot(0)["confirms"], 0);
        assert_eq!(snapshot(0)["targets"], 2);
        assert_eq!(snapshot(7)["confirms"], 7);
    }

    #[test]
    fn live_snapshot_regression() {
        use crate::catalog::{Binding, BoxRecord, Fingerprint, GroupKey, Plan, Signal};

        let key = GroupKey {
            transport: 6,
            family: 4,
            shape: 1,
            probe_path: Default::default(),
            ech_origin: Default::default(),
            ..Default::default()
        };
        let catalog = Catalog {
            boxes: vec![
                BoxRecord {
                    id: "box-1".into(),
                    created: 1000,
                    updated: 2000,
                    fingerprint: Fingerprint {
                        method: 2,
                        signals: vec![
                            Signal {
                                kind: "volume".into(),
                                volume: 40,
                                seen: 2,
                                ..Signal::default()
                            },
                            Signal {
                                kind: "rx-volume".into(),
                                volume: 16,
                                seen: 3,
                                packets: 22,
                                ..Signal::default()
                            },
                        ],
                    },
                    plans: vec![
                        Plan {
                            id: "plan-1".into(),
                            proto: "tls".into(),
                            text: "r2o-plan 1 11\nproto tcp tls\nsplit sni_middle +0\n".into(),
                            added: 1100,
                            successes: 5,
                            enabled: true,
                        },
                        Plan {
                            id: "plan-2".into(),
                            proto: "http".into(),
                            text: "r2o-plan 1 5\nproto tcp http\nsegment 1400\n".into(),
                            added: 1200,
                            successes: 1,
                            enabled: true,
                        },
                    ],
                    bindings: vec![
                        Binding {
                            kind: "name".into(),
                            target: "example.com".into(),
                            plan_id: "plan-1".into(),
                            level: 3,
                            confirmed: 1500,
                            successes: 4,
                            enabled: true,
                            transport: 6,
                            family: 4,
                            shape: 1,
                            tcp_profile: 0,
                            verified_by: 1,
                            input: 2,
                            probe_path: "/main.css".into(),
                            budget: 3,
                            ..Binding::default()
                        },
                        Binding {
                            kind: "name".into(),
                            target: "other.example".into(),
                            plan_id: "plan-3".into(),
                            level: 1,
                            confirmed: 1600,
                            successes: 1,
                            enabled: false,
                            transport: 6,
                            family: 6,
                            shape: 0,
                            recheck_since: Some(1700),
                            ..Binding::default()
                        },
                    ],
                    ..BoxRecord::default()
                },
                BoxRecord {
                    id: "box-2".into(),
                    created: 3000,
                    updated: 3000,
                    fingerprint: Fingerprint {
                        method: 2,
                        signals: vec![Signal {
                            kind: "volume".into(),
                            volume: 40,
                            seen: 2,
                            ..Signal::default()
                        }],
                    },
                    plans: vec![Plan {
                        id: "plan-3".into(),
                        proto: "tls".into(),
                        text: "r2o-plan 1 11\nproto tcp tls\nsplit sni_middle +0\n".into(),
                        added: 1100,
                        successes: 2,
                        enabled: false,
                    }],
                    bindings: vec![Binding {
                        kind: "addr".into(),
                        target: "198.51.100.80".into(),
                        plan_id: "plan-3".into(),
                        level: 3,
                        confirmed: 3000,
                        successes: 2,
                        enabled: true,
                        transport: 6,
                        family: 4,
                        shape: 1,
                        ..Binding::default()
                    }],
                    ..BoxRecord::default()
                },
            ],
            domain_state: Some(DomainState {
                groups: vec![DomainGroup {
                    suffix: "example.com".into(),
                    plan_id: "plan-1".into(),
                    key: key.clone(),
                    evidence_count: 2,
                    at: 1500,
                    ..Default::default()
                }],
                observations: vec![
                    DomainObservation {
                        name: "a.example.com".into(),
                        plan_id: "plan-1".into(),
                        key: key.clone(),
                        evidence: DOMAIN_BLOCKED,
                        at: 1400,
                        ..Default::default()
                    },
                    DomainObservation {
                        name: "b.example.com".into(),
                        plan_id: "plan-1".into(),
                        key,
                        evidence: DOMAIN_DIRECT_CLEAR,
                        at: 1450,
                        ..Default::default()
                    },
                ],
                ..DomainState::default()
            }),
            ..Catalog::default()
        };
        let areas = [LiveAreaState {
            kind: 1,
            name: "example.com".into(),
            transport: 6,
            shape: 1,
            family: 4,
            plan_id: Some("plan-1".into()),
            confirmed: true,
            ..LiveAreaState::default()
        }];
        let measurements = json!({
            "active": 1,
            "limit": 3,
            "queued": 0,
            "cores": 4,
            "free_pct": 75,
            "mem_avail_mb": 500,
            "mem_total_mb": 1024,
            "conntrack_pct": 10,
            "limited_by": "процессор",
        });
        let status = DiscoveryStatus {
            autopick: json!({
                "reason": "поиск не активен; ожидается новый сигнал datapath",
                "target": "target.example",
                "plan_id": "",
                "datapath_events": 10,
                "suspect_events": 5,
                "transport": 6,
                "family": 4,
                "cooldown_seconds_left": null,
            }),
            probes_used: 42,
            client_unfit: 3,
            confirms: 7,
        };
        let searches = vec![json!({
            "target": "",
            "family": 0,
            "transport": 0,
            "ip": "",
            "port": 0,
            "phase": "распознаём поведение",
            "since": "1970-01-01T00:33:24Z",
            "attempts": 0,
            "probes": 0,
            "question": "",
            "candidate": "",
            "source": "",
        })];
        let live = snapshot_with_areas(
            &catalog,
            Path::new("catalog.json"),
            &HashSet::new(),
            searches,
            measurements,
            status,
            &areas,
        )
        .unwrap();
        assert_eq!(live["targets"], 3);
        assert_eq!(live["confirms"], 7);
        assert_eq!(live["groups"][0]["exception_install_state"], "pending");
        assert_eq!(live["groups"][0]["install_state"], "removing");
        assert_eq!(live["groups"][0]["active"], false);
        assert_eq!(live["groups"][0]["possibly_active"], true);
        if let Ok(path) = std::env::var("R2O_LIVE_SNAPSHOT_DIFF_OUTPUT") {
            std::fs::write(path, serde_json::to_string(&live).unwrap()).unwrap();
        }
    }

    #[test]
    fn live_snapshot_states_regression() {
        use crate::catalog::{Binding, BoxRecord, Fingerprint, GroupKey, Plan, Signal};
        use std::collections::HashSet;
        use std::path::Path;

        fn status(
            reason: &str,
            target: &str,
            datapath_events: u64,
            suspect_events: u64,
            confirms: u64,
            probes_used: u64,
            client_unfit: u64,
        ) -> DiscoveryStatus {
            DiscoveryStatus {
                autopick: json!({
                    "reason": reason,
                    "target": target,
                    "plan_id": "",
                    "datapath_events": datapath_events,
                    "suspect_events": suspect_events,
                    "transport": if target.is_empty() { 0 } else { 6 },
                    "family": 4,
                    "cooldown_seconds_left": null,
                }),
                probes_used,
                client_unfit,
                confirms,
            }
        }
        let empty_status = || status("нет событий от datapath", "", 0, 0, 0, 0, 0);
        let tasks_status = || {
            status(
                "поиск не активен; ожидается новый сигнал datapath",
                "target.example",
                10,
                5,
                0,
                0,
                0,
            )
        };
        let cooldown_status = || {
            let mut value = status("ожидание cooldown", "target.example", 10, 5, 7, 42, 3);
            value.autopick["cooldown_seconds_left"] = json!(1);
            value
        };
        let known_plan_status = || {
            let mut value = status(
                "используется ранее подтверждённый Plan",
                "target.example",
                10,
                5,
                7,
                42,
                3,
            );
            value.autopick["plan_id"] = json!("plan-1");
            value
        };
        let measurements = || {
            json!({
                "active": 0,
                "limit": 3,
                "queued": 0,
                "cores": 4,
                "free_pct": 75,
                "mem_avail_mb": 500,
                "mem_total_mb": 1024,
                "conntrack_pct": 10,
                "limited_by": "процессор",
            })
        };
        let empty_measurements = || {
            json!({
                "active": 0,
                "limit": 3,
                "queued": 0,
                "cores": null,
                "free_pct": null,
                "mem_avail_mb": null,
                "mem_total_mb": null,
                "conntrack_pct": null,
                "limited_by": null,
            })
        };

        let box_signals = || {
            vec![
                Signal {
                    kind: "rst".into(),
                    ttl: 64,
                    ttl_delta: -3,
                    tos: 0x88,
                    ipid: 1234,
                    seen: 1,
                    ..Signal::default()
                },
                Signal {
                    kind: "volume".into(),
                    volume: 40,
                    seen: 2,
                    ..Signal::default()
                },
                Signal {
                    kind: "rx-volume".into(),
                    volume: 16,
                    packets: 22,
                    seen: 3,
                    ..Signal::default()
                },
                Signal {
                    kind: "rx-volume-wire".into(),
                    volume: 12,
                    seen: 4,
                    ..Signal::default()
                },
                Signal {
                    kind: "silent".into(),
                    seen: 5,
                    ..Signal::default()
                },
                Signal {
                    kind: "repeat".into(),
                    seen: 6,
                    ..Signal::default()
                },
                Signal {
                    kind: "custom-kind".into(),
                    seen: 7,
                    ..Signal::default()
                },
            ]
        };
        let plan = || Plan {
            id: "plan-1".into(),
            proto: "tls".into(),
            text: "r2o-plan 1 11\nproto tcp tls\nsplit sni_middle +0\n".into(),
            added: 1100,
            successes: 5,
            enabled: true,
        };
        let boxes_catalog = || Catalog {
            boxes: vec![BoxRecord {
                id: "box-1".into(),
                created: 1000,
                updated: 2000,
                fingerprint: Fingerprint {
                    method: 2,
                    signals: box_signals(),
                },
                plans: vec![plan()],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        let bindings_catalog = || {
            let mut catalog = boxes_catalog();
            catalog.boxes[0].bindings = vec![
                Binding {
                    kind: "name".into(),
                    target: "perm.example".into(),
                    plan_id: "plan-1".into(),
                    level: 3,
                    confirmed: 1500,
                    successes: 1,
                    enabled: true,
                    transport: 6,
                    family: 4,
                    shape: 1,
                    ..Binding::default()
                },
                Binding {
                    kind: "name".into(),
                    target: "temp.example".into(),
                    plan_id: "plan-1".into(),
                    level: 2,
                    confirmed: 1501,
                    successes: 2,
                    enabled: false,
                    transport: 6,
                    family: 4,
                    shape: 1,
                    recheck_since: Some(1700),
                    ..Binding::default()
                },
                Binding {
                    kind: "name".into(),
                    target: "quic.example".into(),
                    plan_id: "plan-1".into(),
                    level: 3,
                    confirmed: 1502,
                    successes: 3,
                    enabled: true,
                    transport: 17,
                    family: 4,
                    shape: 3,
                    tcp_profile: 2,
                    probe_path: "/p2.css".into(),
                    ech_origin: "edge2.example".into(),
                    budget: 3,
                    ..Binding::default()
                },
                Binding {
                    kind: "addr".into(),
                    target: "addr.example".into(),
                    plan_id: "plan-1".into(),
                    level: 1,
                    confirmed: 1503,
                    successes: 4,
                    enabled: true,
                    transport: 6,
                    family: 6,
                    shape: 2,
                    ..Binding::default()
                },
                Binding {
                    kind: "name".into(),
                    target: "legacy.example".into(),
                    plan_id: "plan-1".into(),
                    level: 0,
                    confirmed: 1504,
                    successes: 5,
                    enabled: true,
                    transport: 0,
                    family: 0,
                    shape: 0,
                    ..Binding::default()
                },
                Binding {
                    kind: "addr".into(),
                    target: "level4.example".into(),
                    plan_id: "plan-1".into(),
                    level: 4,
                    confirmed: 1505,
                    successes: 6,
                    enabled: true,
                    transport: 6,
                    family: 4,
                    shape: 1,
                    ..Binding::default()
                },
                Binding {
                    kind: "addr".into(),
                    target: "level5.example".into(),
                    plan_id: "plan-1".into(),
                    level: 5,
                    confirmed: 1506,
                    successes: 7,
                    enabled: true,
                    transport: 6,
                    family: 4,
                    shape: 1,
                    ..Binding::default()
                },
            ];
            catalog
        };
        let groups_catalog = || {
            let mut catalog = boxes_catalog();
            catalog.boxes[0].bindings = vec![Binding {
                kind: "name".into(),
                target: "target.example".into(),
                plan_id: "plan-1".into(),
                level: 3,
                confirmed: 1500,
                successes: 1,
                enabled: true,
                transport: 6,
                family: 4,
                shape: 1,
                ..Binding::default()
            }];
            let key = GroupKey {
                transport: 6,
                family: 4,
                shape: 1,
                probe_path: Default::default(),
                ech_origin: Default::default(),
                ..Default::default()
            };
            catalog.domain_state = Some(DomainState {
                groups: vec![DomainGroup {
                    suffix: "example.com".into(),
                    plan_id: "plan-1".into(),
                    key: key.clone(),
                    evidence_count: 2,
                    at: 1500,
                    ..Default::default()
                }],
                observations: vec![DomainObservation {
                    name: "a.example.com".into(),
                    plan_id: "plan-1".into(),
                    key,
                    evidence: DOMAIN_BLOCKED,
                    at: 1400,
                    ..Default::default()
                }],
                ..DomainState::default()
            });
            catalog
        };
        let areas = || {
            vec![LiveAreaState {
                kind: 1,
                name: "example.com".into(),
                transport: 6,
                shape: 1,
                family: 4,
                plan_id: Some("plan-1".into()),
                confirmed: true,
                ..LiveAreaState::default()
            }]
        };
        let searches = || Vec::<Value>::new();
        let active_groups = HashSet::new();
        let mut states = Vec::new();

        states.push(
            snapshot_with_areas(
                &Catalog::default(),
                Path::new("catalog.json"),
                &active_groups,
                searches(),
                empty_measurements(),
                empty_status(),
                &[],
            )
            .unwrap(),
        );
        states.push(
            snapshot_with_areas(
                &boxes_catalog(),
                Path::new("catalog.json"),
                &active_groups,
                searches(),
                empty_measurements(),
                empty_status(),
                &[],
            )
            .unwrap(),
        );
        states.push(
            snapshot_with_areas(
                &bindings_catalog(),
                Path::new("catalog.json"),
                &active_groups,
                searches(),
                empty_measurements(),
                empty_status(),
                &[],
            )
            .unwrap(),
        );
        states.push(
            snapshot_with_areas(
                &groups_catalog(),
                Path::new("catalog.json"),
                &active_groups,
                searches(),
                empty_measurements(),
                known_plan_status(),
                &areas(),
            )
            .unwrap(),
        );
        states.push(
            snapshot_with_areas(
                &Catalog::default(),
                Path::new("catalog.json"),
                &active_groups,
                searches(),
                measurements(),
                cooldown_status(),
                &[],
            )
            .unwrap(),
        );
        let task_searches = vec![
            json!({"target":"ask.example","family":4,"transport":6,"ip":"198.51.100.10","port":443,"phase":"распознаём поведение","since":"1970-01-01T00:33:21Z","attempts":0,"probes":3,"question":"вопрос","candidate":"","source":""}),
            json!({"target":"verify.example","family":4,"transport":6,"ip":"198.51.100.11","port":443,"phase":"проверяем готовое узнанной коробки","since":"1970-01-01T00:33:22Z","attempts":1,"probes":3,"question":"","candidate":"план поставлен","source":"готовый план узнанной коробки"}),
            json!({"target":"verifywait.example","family":4,"transport":6,"ip":"198.51.100.12","port":443,"phase":"проверяем выведенный план","since":"1970-01-01T00:33:23Z","attempts":2,"probes":4,"question":"","candidate":"план поставлен","source":"выведен из замера"}),
            json!({"target":"trial.example","family":4,"transport":6,"ip":"198.51.100.13","port":443,"phase":"проверяем выведенный план","since":"1970-01-01T00:33:24Z","attempts":2,"probes":5,"question":"","candidate":"план поставлен","source":"запасной перебор"}),
            json!({"target":"queued.example","family":4,"transport":6,"ip":"198.51.100.14","port":443,"phase":"ожидает безопасного слота замера","since":"1970-01-01T00:33:22Z","attempts":0,"probes":0,"question":"","candidate":"","source":""}),
            json!({"target":"shapewait.example","family":4,"transport":6,"ip":"198.51.100.15","port":443,"phase":"ждём форму приветствия","since":"1970-01-01T00:33:21Z","attempts":0,"probes":1,"question":"","candidate":"","source":""}),
            json!({"target":"propscontact.example","family":4,"transport":6,"ip":"198.51.100.16","port":443,"phase":"спрашиваем коробку о свойствах","since":"1970-01-01T00:33:21Z","attempts":0,"probes":1,"question":"","candidate":"","source":""}),
            json!({"target":"propswait.example","family":4,"transport":6,"ip":"198.51.100.17","port":443,"phase":"спрашиваем коробку о свойствах","since":"1970-01-01T00:33:21Z","attempts":0,"probes":1,"question":"","candidate":"","source":""}),
            json!({"target":"planning.example","family":4,"transport":6,"ip":"198.51.100.18","port":443,"phase":"выводим планы","since":"1970-01-01T00:33:21Z","attempts":0,"probes":2,"question":"","candidate":"","source":""}),
            json!({"target":"voicemeasure.example","family":4,"transport":6,"ip":"198.51.100.19","port":443,"phase":"измеряем живой голосовой поток","since":"1970-01-01T00:33:21Z","attempts":0,"probes":1,"question":"","candidate":"","source":""}),
            json!({"target":"voicetrial.example","family":4,"transport":6,"ip":"198.51.100.20","port":443,"phase":"приём голоса стоит, ждём разговора","since":"1970-01-01T00:33:22Z","attempts":0,"probes":0,"question":"","candidate":"","source":""}),
            json!({"target":"voicewatch.example","family":4,"transport":6,"ip":"198.51.100.21","port":443,"phase":"приём применился к разговору, ждём ответа сервера","since":"1970-01-01T00:33:22Z","attempts":0,"probes":0,"question":"","candidate":"","source":""}),
            json!({"target":"dnshealth.example","family":4,"transport":6,"ip":"198.51.100.22","port":443,"phase":"проверяем DNS-ответ","since":"1970-01-01T00:33:22Z","attempts":0,"probes":1,"question":"","candidate":"","source":""}),
        ];
        states.push(
            snapshot_with_areas(
                &Catalog::default(),
                Path::new("catalog.json"),
                &active_groups,
                task_searches,
                json!({
                    "active": 8,
                    "limit": 3,
                    "queued": 1,
                    "cores": null,
                    "free_pct": null,
                    "mem_avail_mb": null,
                    "mem_total_mb": null,
                    "conntrack_pct": null,
                    "limited_by": null,
                }),
                tasks_status(),
                &[],
            )
            .unwrap(),
        );

        // DNS-состояние: detected (без адреса/с адресом), checking,
        // direct_ok, plan_applied, bypass_ok, no_bypass, не удалось,
        // candidate-without-answer и DoQ IPv6.
        use crate::live::{DnsServiceLive, DnsServiceState, DnsTask, DnsTaskState, DnsTaskVerify};
        use r2o_core::dns_config::DnsService;

        let dns_catalog = Catalog {
            boxes: vec![BoxRecord {
                id: "box-dns".into(),
                plans: vec![
                    Plan {
                        id: "plan-doh".into(),
                        proto: "tls".into(),
                        text: "r2o-plan 1 11\nproto tcp tls\nsplit sni_middle +0\n".into(),
                        added: 0,
                        successes: 0,
                        enabled: true,
                    },
                    Plan {
                        id: "plan-doq".into(),
                        proto: "quic".into(),
                        text: "r2o-plan 2 11\nproto quic h3\nsplit sni_middle +0\n".into(),
                        added: 0,
                        successes: 0,
                        enabled: true,
                    },
                ],
                bindings: vec![
                    Binding {
                        kind: "name".into(),
                        target: "checking.example".into(),
                        plan_id: "plan-doh".into(),
                        level: 3,
                        confirmed: 1500,
                        successes: 1,
                        enabled: true,
                        transport: 6,
                        family: 4,
                        shape: 1,
                        ..Binding::default()
                    },
                    Binding {
                        kind: "name".into(),
                        target: "bypass.example".into(),
                        plan_id: "plan-doh".into(),
                        level: 3,
                        confirmed: 1500,
                        successes: 1,
                        enabled: true,
                        transport: 6,
                        family: 4,
                        shape: 1,
                        ..Binding::default()
                    },
                    Binding {
                        kind: "name".into(),
                        target: "candidate.example".into(),
                        plan_id: "plan-doh".into(),
                        level: 3,
                        confirmed: 1500,
                        successes: 1,
                        enabled: true,
                        transport: 6,
                        family: 4,
                        shape: 1,
                        ..Binding::default()
                    },
                    Binding {
                        kind: "name".into(),
                        target: "2001:db8::1".into(),
                        plan_id: "plan-doq".into(),
                        level: 3,
                        confirmed: 1500,
                        successes: 1,
                        enabled: true,
                        transport: 17,
                        family: 6,
                        shape: 3,
                        ..Binding::default()
                    },
                ],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        let dns_service = |protocol: &str, host: &str, sni: &str, port: u16| DnsService {
            protocol: protocol.into(),
            host: host.into(),
            sni: sni.into(),
            path: "/dns-query".into(),
            bootstrap_dns: String::new(),
            source: "https-dns-proxy".into(),
            port,
            keenetic: None,
        };
        let mut dns_services = vec![
            DnsService {
                path: "/dns-query?token=secret".into(),
                ..dns_service("doh", "detected.example", "detected.example", 443)
            },
            DnsService {
                path: "/".into(),
                source: "dnsproxy".into(),
                ..dns_service("dot", "1.1.1.1", "", 853)
            },
            dns_service("doh", "checking.example", "checking.example", 443),
            dns_service("doh", "direct.example", "direct.example", 443),
            dns_service("doh", "applied.example", "applied.example", 443),
            dns_service("doh", "bypass.example", "bypass.example", 443),
            dns_service("doh", "nobypass.example", "nobypass.example", 443),
            dns_service("doh", "failed.example", "failed.example", 443),
            dns_service("doh", "candidate.example", "candidate.example", 443),
            DnsService {
                path: "/".into(),
                source: "doqd".into(),
                ..dns_service("doq", "2001:db8::1", "", 853)
            },
            dns_service("doh", "appliedfailed.example", "appliedfailed.example", 443),
            dns_service("doh", "split.example", "split.example", 443),
            dns_service("doh", "liveanswer.example", "liveanswer.example", 443),
            dns_service("doh", "noreason.example", "noreason.example", 443),
            dns_service("doh", "taskother.example", "taskother.example", 443),
            dns_service("doh", "verifyplain.example", "verifyplain.example", 443),
        ];
        dns_services[1].path = "/".into();
        dns_services[1].source = "dnsproxy".into();
        dns_services[9].path = "/".into();
        dns_services[9].source = "doqd".into();
        let mut dns_live = vec![DnsServiceLive::default(); dns_services.len()];
        dns_live[1].ip = "1.1.1.1".into();
        dns_live[2].ip = "198.51.100.20".into();
        dns_live[2].state = DnsServiceState::Checking;
        dns_live[2].reason = "Проверяем прямой HTTPS-ответ endpoint.".into();
        dns_live[2].attempts = 2;
        dns_live[2].checked_at = Some(2002);
        dns_live[3].ip = "198.51.100.21".into();
        dns_live[3].state = DnsServiceState::DirectOk;
        dns_live[3].reason = "Прямой HTTPS-ответ endpoint получен.".into();
        dns_live[3].tcp_reachable = true;
        dns_live[3].tls_handshake = true;
        dns_live[3].http_status = 200;
        dns_live[3].dns_answer = true;
        dns_live[3].attempts = 3;
        dns_live[3].checked_at = Some(2002);
        dns_live[4].ip = "198.51.100.22".into();
        dns_live[4].plan_applied = true;
        dns_live[4].applied_plan_id = "a".repeat(32);
        dns_live[4].plan_applied_at = Some(2003);
        dns_live[5].ip = "198.51.100.23".into();
        dns_live[6].ip = "198.51.100.24".into();
        dns_live[7].ip = "198.51.100.25".into();
        dns_live[7].state = DnsServiceState::Failed;
        dns_live[7].reason = "Прямая проверка endpoint не удалась.".into();
        dns_live[7].attempts = 4;
        dns_live[7].checked_at = Some(2003);
        dns_live[8].ip = "198.51.100.26".into();
        dns_live[9].ip = "2001:db8::1".into();
        dns_live[10].ip = "198.51.100.27".into();
        dns_live[10].state = DnsServiceState::Failed;
        dns_live[10].plan_applied = true;
        dns_live[10].applied_plan_id = "b".repeat(32);
        dns_live[10].reason = "abcdefghijklmnopqrstuvwxyz".repeat(5);
        dns_live[10].attempts = 5;
        dns_live[10].checked_at = Some(2004);
        dns_live[10].plan_applied_at = Some(2004);
        dns_live[11].ip = "198.51.100.28".into();
        dns_live[11].state = DnsServiceState::Failed;
        dns_live[11].plan_applied = true;
        dns_live[11].applied_plan_id = "c".repeat(32);
        dns_live[11].reason = format!("{}б", "a".repeat(99));
        dns_live[11].attempts = 6;
        dns_live[11].checked_at = Some(2004);
        dns_live[11].plan_applied_at = Some(2004);
        dns_live[12].ip = "198.51.100.29".into();
        dns_live[12].dns_answer = true;
        dns_live[13].ip = "198.51.100.30".into();
        dns_live[14].ip = "198.51.100.31".into();
        dns_live[15].ip = "198.51.100.32".into();
        let dns_task = |name: &str, ip: &str, state: DnsTaskState| DnsTask {
            state,
            name: name.into(),
            ip: ip.into(),
            port: 443,
            transport: 6,
            family: 4,
            dns_protocol: "doh".into(),
            dns_host: name.into(),
            doh_path: "/dns-query".into(),
            ..DnsTask::default()
        };
        let dns_tasks = vec![
            DnsTask {
                ver_ok: true,
                ver: DnsTaskVerify {
                    level: R2O_VER_APPLICATION,
                    status: 200,
                    dns_reply: true,
                    reason: String::new(),
                },
                ..dns_task("bypass.example", "198.51.100.23", DnsTaskState::Verify)
            },
            DnsTask {
                ver: DnsTaskVerify {
                    reason: "Подбор завершён без подтверждённого плана.".into(),
                    ..DnsTaskVerify::default()
                },
                ..dns_task("nobypass.example", "198.51.100.24", DnsTaskState::Resting)
            },
            DnsTask {
                ver_ok: true,
                ver: DnsTaskVerify {
                    level: R2O_VER_APPLICATION,
                    status: 200,
                    dns_reply: false,
                    reason: String::new(),
                },
                ..dns_task(
                    "candidate.example",
                    "198.51.100.26",
                    DnsTaskState::TrialSettle,
                )
            },
            DnsTask {
                ver_ok: true,
                ver: DnsTaskVerify {
                    level: R2O_VER_APPLICATION,
                    status: 200,
                    dns_reply: false,
                    reason: String::new(),
                },
                ..dns_task("liveanswer.example", "198.51.100.29", DnsTaskState::Verify)
            },
            DnsTask {
                ..dns_task("noreason.example", "198.51.100.30", DnsTaskState::Resting)
            },
            DnsTask {
                ..dns_task("taskother.example", "198.51.100.31", DnsTaskState::Asking)
            },
            DnsTask {
                ..dns_task("verifyplain.example", "198.51.100.32", DnsTaskState::Verify)
            },
        ];
        let dns_searches = vec![
            json!({"target":"bypass.example","family":4,"transport":6,"ip":"198.51.100.23","port":443,"phase":"проверяем готовое узнанной коробки","since":"1970-01-01T00:33:21Z","attempts":1,"probes":2,"question":"","candidate":"план поставлен","source":"готовый план узнанной коробки"}),
            json!({"target":"candidate.example","family":4,"transport":6,"ip":"198.51.100.26","port":443,"phase":"проверяем выведенный план","since":"1970-01-01T00:33:22Z","attempts":1,"probes":1,"question":"","candidate":"план поставлен","source":"выведен из замера"}),
            json!({"target":"liveanswer.example","family":4,"transport":6,"ip":"198.51.100.29","port":443,"phase":"проверяем выведенный план","since":"1970-01-01T00:33:23Z","attempts":1,"probes":1,"question":"","candidate":"план поставлен","source":"выведен из замера"}),
            json!({"target":"taskother.example","family":4,"transport":6,"ip":"198.51.100.31","port":443,"phase":"распознаём поведение","since":"1970-01-01T00:33:23Z","attempts":0,"probes":2,"question":"","candidate":"","source":""}),
            json!({"target":"verifyplain.example","family":4,"transport":6,"ip":"198.51.100.32","port":443,"phase":"проверяем выведенный план","since":"1970-01-01T00:33:23Z","attempts":2,"probes":2,"question":"","candidate":"план поставлен","source":"выведен из замера"}),
        ];
        states.push(
            snapshot_with_areas_and_dns(
                &dns_catalog,
                Path::new("catalog.json"),
                &active_groups,
                dns_searches,
                json!({
                    "active": 5,
                    "limit": 3,
                    "queued": 0,
                    "cores": null,
                    "free_pct": null,
                    "mem_avail_mb": null,
                    "mem_total_mb": null,
                    "conntrack_pct": null,
                    "limited_by": null,
                }),
                empty_status(),
                &[],
                &dns_services,
                &dns_live,
                &dns_tasks,
            )
            .unwrap(),
        );

        // generic T_WATCHING (planned NO/YES, profile binding) и T_RESTING
        // (cooldown, local_error). В searches они не попадают; writer обязан
        // не менять остальные секции и отдать autopick.
        let watch_catalog = || {
            let mut catalog = boxes_catalog();
            catalog.boxes[0].bindings = vec![Binding {
                kind: "name".into(),
                target: "watch.example".into(),
                plan_id: "plan-1".into(),
                level: 3,
                confirmed: 1500,
                successes: 1,
                enabled: true,
                transport: 6,
                family: 4,
                shape: 2,
                tcp_profile: 2,
                probe_path: "/probe.css".into(),
                ech_origin: "edge.example".into(),
                budget: 3,
                ..Binding::default()
            }];
            catalog
        };
        let watch_status = || {
            let mut value = status(
                "используется ранее подтверждённый Plan",
                "watch.example",
                10,
                5,
                0,
                0,
                0,
            );
            value.autopick["plan_id"] = json!("plan-1");
            value
        };
        let watch_noplan_status = || {
            status(
                "используется ранее подтверждённый Plan",
                "watch.example",
                10,
                5,
                0,
                0,
                0,
            )
        };
        let rest_status = || {
            let mut value = status(
                "поиск исчерпан; задача отдыхает",
                "rest.example",
                10,
                5,
                0,
                0,
                0,
            );
            value.autopick["cooldown_seconds_left"] = json!(3);
            value
        };
        let rest_local_status = || {
            let mut value = status(
                "локальная ошибка: рабочий поток не запустился",
                "rest.example",
                10,
                5,
                0,
                0,
                0,
            );
            value.autopick["cooldown_seconds_left"] = json!(3);
            value
        };
        let watch_services = vec![DnsService {
            protocol: "doh".into(),
            host: "watch.example".into(),
            sni: "watch.example".into(),
            path: "/dns-query".into(),
            bootstrap_dns: String::new(),
            source: "https-dns-proxy".into(),
            port: 443,
            keenetic: None,
        }];
        let watch_live = vec![DnsServiceLive {
            ip: "198.51.100.40".into(),
            ..DnsServiceLive::default()
        }];
        let watch_dns_tasks = vec![DnsTask {
            state: DnsTaskState::Watching,
            name: "watch.example".into(),
            ip: "198.51.100.40".into(),
            port: 443,
            transport: 6,
            family: 4,
            dns_protocol: "doh".into(),
            dns_host: "watch.example".into(),
            doh_path: "/dns-query".into(),
            ver_ok: true,
            ver: DnsTaskVerify {
                level: R2O_VER_APPLICATION,
                status: 200,
                dns_reply: false,
                reason: String::new(),
            },
            ..DnsTask::default()
        }];
        states.push(
            snapshot_with_areas_and_dns(
                &watch_catalog(),
                Path::new("catalog.json"),
                &active_groups,
                searches(),
                empty_measurements(),
                watch_status(),
                &[],
                &watch_services,
                &watch_live,
                &watch_dns_tasks,
            )
            .unwrap(),
        );
        states.push(
            snapshot_with_areas(
                &boxes_catalog(),
                Path::new("catalog.json"),
                &active_groups,
                searches(),
                empty_measurements(),
                watch_noplan_status(),
                &[],
            )
            .unwrap(),
        );
        states.push(
            snapshot_with_areas(
                &Catalog::default(),
                Path::new("catalog.json"),
                &active_groups,
                searches(),
                empty_measurements(),
                rest_status(),
                &[],
            )
            .unwrap(),
        );
        states.push(
            snapshot_with_areas(
                &Catalog::default(),
                Path::new("catalog.json"),
                &active_groups,
                searches(),
                empty_measurements(),
                rest_local_status(),
                &[],
            )
            .unwrap(),
        );

        if let Ok(path) = std::env::var("R2O_LIVE_STATES_DIFF_OUTPUT") {
            std::fs::write(path, serde_json::to_string(&states).unwrap()).unwrap();
        }
    }

    #[test]
    fn write_snapshot_atomically_replaces_the_panel_file() {
        let directory = std::env::temp_dir().join(format!(
            "r2o-live-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("live.json");
        write_snapshot(&path, &json!({"linked": true, "searches": []})).unwrap();
        let live: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(live["linked"], true);
        assert!(live["searches"].as_array().unwrap().is_empty());
        let writer = super::SnapshotWriter::new(path.clone()).unwrap();
        for sequence in 0..100 {
            writer.publish(json!({"sequence": sequence})).unwrap();
        }
        drop(writer);
        let latest: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(latest["sequence"], 99);
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    fn split_test_catalog(target: &str) -> Catalog {
        use crate::catalog::{Binding, BoxRecord};

        Catalog {
            boxes: vec![BoxRecord {
                id: "box-1".into(),
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: target.into(),
                    plan_id: "plan-1".into(),
                    level: 3,
                    confirmed: 123,
                    successes: 1,
                    enabled: true,
                    transport: 6,
                    family: 4,
                    shape: 1,
                    ..Binding::default()
                }],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        }
    }

    fn legacy_catalog_revision(boxes: &Value, groups: &Value) -> String {
        let mut hash = 14_695_981_039_346_656_037u64;
        for (index, value) in [boxes, groups].into_iter().enumerate() {
            let raw = serde_json::to_vec(value).unwrap();
            hash ^= (index + 1) as u64;
            hash = hash.wrapping_mul(1_099_511_628_211);
            hash ^= raw.len() as u64;
            hash = hash.wrapping_mul(1_099_511_628_211);
            for byte in raw {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(1_099_511_628_211);
            }
        }
        format!("{hash:016x}")
    }

    fn build_split_payload(
        cache: &mut super::LiveSnapshotCache,
        catalog: &Catalog,
    ) -> super::LiveSnapshotPayload {
        build_split_payload_for(cache, catalog, &HashSet::new())
    }

    fn build_split_payload_for(
        cache: &mut super::LiveSnapshotCache,
        catalog: &Catalog,
        active_groups: &HashSet<LiveGroupKey>,
    ) -> super::LiveSnapshotPayload {
        cache
            .snapshot_payload(
                catalog,
                Path::new("/state/catalog.json"),
                active_groups,
                vec![json!({"target": "search.example"})],
                serde_json::value::to_raw_value(&json!({"active": 0})).unwrap(),
                DiscoveryStatus {
                    confirms: 3,
                    probes_used: 1,
                    client_unfit: 2,
                    ..DiscoveryStatus::default()
                },
                &[],
                &[],
                &[],
                &[],
                json!({"state": "disabled"}),
                "known",
            )
            .unwrap()
    }

    #[test]
    fn live_snapshot_cache_shares_boxes_and_preserves_schema() {
        let catalog = split_test_catalog("example.com");
        let mut cache = super::LiveSnapshotCache::default();
        let first = build_split_payload(&mut cache, &catalog);
        assert_eq!(cache.boxes_generation(), 1);
        assert_eq!(cache.groups_generation(), 1);
        let second = build_split_payload(&mut cache, &catalog);
        assert_eq!(first.revision, second.revision);
        assert_eq!(first.boxes_revision, second.boxes_revision);
        assert!(Arc::ptr_eq(&first.boxes, &second.boxes));
        assert!(Arc::ptr_eq(&first.groups, &second.groups));
        assert_eq!(cache.boxes_generation(), 1);
        assert_eq!(cache.groups_generation(), 1);
        assert_eq!(first.revision.len(), 16);
        assert_eq!(first.targets, 1);

        let legacy = snapshot_with_areas_and_dns(
            &catalog,
            Path::new("/state/catalog.json"),
            &HashSet::new(),
            vec![json!({"target": "search.example"})],
            json!({"active": 0}),
            DiscoveryStatus {
                confirms: 3,
                probes_used: 1,
                client_unfit: 2,
                ..DiscoveryStatus::default()
            },
            &[],
            &[],
            &[],
            &[],
        )
        .unwrap();
        assert_eq!(
            first.revision,
            legacy_catalog_revision(&legacy["boxes"], &legacy["groups"])
        );
        let bytes = serde_json::to_vec(&first).unwrap();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["boxes"], legacy["boxes"]);
        assert_eq!(value["groups"], legacy["groups"]);
        assert_eq!(value["searches"], legacy["searches"]);
        assert_eq!(value["measurements"], legacy["measurements"]);
        assert_eq!(value["autopick"], legacy["autopick"]);
        assert_eq!(value["targets"], legacy["targets"]);
        assert_eq!(value["dns_services"], legacy["dns_services"]);
        assert_eq!(value["recipes"], json!({"state": "disabled"}));
        assert_eq!(value["dns_source_status"], "known");
        assert!(value["boxes"].is_array());

        let changed = split_test_catalog("changed.example");
        let third = build_split_payload(&mut cache, &changed);
        assert_ne!(third.revision, first.revision);
        assert_ne!(third.boxes_revision, first.boxes_revision);
        assert!(!Arc::ptr_eq(&third.boxes, &first.boxes));
        assert_eq!(cache.boxes_generation(), 2);
        assert_eq!(cache.groups_generation(), 2);
        let value: Value = serde_json::from_slice(&serde_json::to_vec(&third).unwrap()).unwrap();
        assert_eq!(
            value["boxes"][0]["bindings"][0]["target"],
            "changed.example"
        );

        // Изменение структурного поля привязки тоже инвалидирует кэш.
        let mut edited = changed.clone();
        edited.boxes[0].bindings[0].target = "edited.example".into();
        let fourth = build_split_payload(&mut cache, &edited);
        assert_ne!(fourth.revision, third.revision);
        assert_ne!(fourth.boxes_revision, third.boxes_revision);
        assert_eq!(cache.boxes_generation(), 3);
    }

    #[test]
    fn snapshot_writer_writes_legacy_and_split_files() {
        let directory = std::env::temp_dir().join(format!(
            "r2o-live-split-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("live4.json");
        let catalog = split_test_catalog("example.com");
        let mut cache = super::LiveSnapshotCache::default();
        let payload = build_split_payload(&mut cache, &catalog);
        let revision = payload.revision.clone();
        let boxes_revision = payload.boxes_revision.clone();
        let writer = super::SnapshotWriter::new(path.clone()).unwrap();
        writer.publish_payload(payload).unwrap();
        drop(writer);

        let legacy: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(legacy["linked"], true);
        assert_eq!(legacy["boxes"][0]["bindings"][0]["target"], "example.com");
        let status_path = super::split_status_path(&path);
        let catalog_path = super::split_catalog_path(&path);
        assert!(status_path.is_file());
        assert!(catalog_path.is_file());
        let status: Value = serde_json::from_slice(&std::fs::read(&status_path).unwrap()).unwrap();
        assert_eq!(status["schema"], 1);
        assert_eq!(status["revision"], revision);
        assert_eq!(status["boxes_revision"], boxes_revision);
        assert!(status.get("boxes").is_none());
        assert_eq!(status["groups"], legacy["groups"]);
        let catalog_file: Value =
            serde_json::from_slice(&std::fs::read(&catalog_path).unwrap()).unwrap();
        assert_eq!(catalog_file["schema"], 1);
        assert_eq!(catalog_file["boxes_revision"], boxes_revision);
        assert_eq!(
            catalog_file["boxes"][0]["bindings"][0]["target"],
            "example.com"
        );
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 3);

        std::fs::remove_file(path).unwrap();
        std::fs::remove_file(status_path).unwrap();
        std::fs::remove_file(catalog_path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn snapshot_writer_refreshes_catalog_revision_when_groups_change() {
        let directory = std::env::temp_dir().join(format!(
            "r2o-live-groups-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("live4.json");
        let status_path = super::split_status_path(&path);
        let catalog_path = super::split_catalog_path(&path);
        let mut catalog = split_test_catalog("example.com");
        let group = DomainGroup {
            suffix: "example.com".into(),
            plan_id: "plan-1".into(),
            key: GroupKey {
                transport: 6,
                family: 4,
                shape: 1,
                ..GroupKey::default()
            },
            evidence_count: 1,
            ..DomainGroup::default()
        };
        let active_key = LiveGroupKey::from(&group);
        catalog.domain_state = Some(DomainState {
            groups: vec![group],
            ..DomainState::default()
        });
        let mut cache = super::LiveSnapshotCache::default();
        let first = build_split_payload_for(&mut cache, &catalog, &HashSet::new());
        let first_revision = first.revision.clone();
        let boxes_revision = first.boxes_revision.clone();
        assert_ne!(
            first_revision,
            build_split_payload_for(
                &mut super::LiveSnapshotCache::default(),
                &catalog,
                &HashSet::from([active_key.clone()])
            )
            .revision
        );

        let writer = super::SnapshotWriter::new(path.clone()).unwrap();
        writer.publish_payload(first).unwrap();
        let wait_for = |predicate: &dyn Fn(&str, &str) -> bool| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            while std::time::Instant::now() < deadline {
                let catalog = std::fs::read_to_string(&catalog_path).unwrap_or_default();
                let status = std::fs::read_to_string(&status_path).unwrap_or_default();
                if predicate(&catalog, &status) {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            panic!("live-снимок не опубликован вовремя");
        };
        wait_for(&|catalog, status| {
            catalog.contains(&format!("\"revision\":\"{first_revision}\""))
                && status.contains(&format!("\"revision\":\"{first_revision}\""))
        });

        let second = build_split_payload_for(&mut cache, &catalog, &HashSet::from([active_key]));
        let second_revision = second.revision.clone();
        assert_ne!(second_revision, first_revision);
        assert_eq!(second.boxes_revision, boxes_revision);
        writer.publish_payload(second).unwrap();
        wait_for(&|catalog, status| {
            catalog.contains(&format!("\"revision\":\"{second_revision}\""))
                && status.contains(&format!("\"revision\":\"{second_revision}\""))
        });
        drop(writer);

        let catalog_file: Value =
            serde_json::from_slice(&std::fs::read(&catalog_path).unwrap()).unwrap();
        let status: Value = serde_json::from_slice(&std::fs::read(&status_path).unwrap()).unwrap();
        assert_eq!(catalog_file["revision"], second_revision);
        assert_eq!(status["revision"], second_revision);
        assert_eq!(catalog_file["boxes_revision"], boxes_revision);
        assert_eq!(status["boxes_revision"], boxes_revision);
        assert_eq!(
            catalog_file["boxes"][0]["bindings"][0]["target"],
            "example.com"
        );
        std::fs::remove_file(path).unwrap();
        std::fs::remove_file(status_path).unwrap();
        std::fs::remove_file(catalog_path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn snapshot_writer_rewrites_catalog_when_only_hidden_binding_fields_change() {
        let directory = std::env::temp_dir().join(format!(
            "r2o-live-hidden-fields-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("live4.json");
        let status_path = super::split_status_path(&path);
        let catalog_path = super::split_catalog_path(&path);
        let mut catalog = split_test_catalog("example.com");
        let mut cache = super::LiveSnapshotCache::default();
        let first = build_split_payload(&mut cache, &catalog);
        let revision = first.revision.clone();
        let mut boxes_revision = first.boxes_revision.clone();
        let writer = super::SnapshotWriter::new(path.clone()).unwrap();
        writer.publish_payload(first).unwrap();
        let wait_for = |revision: &str, boxes_revision: &str| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            while std::time::Instant::now() < deadline {
                let catalog = std::fs::read_to_string(&catalog_path).unwrap_or_default();
                let status = std::fs::read_to_string(&status_path).unwrap_or_default();
                let revision_field = format!("\"revision\":\"{revision}\"");
                let boxes_field = format!("\"boxes_revision\":\"{boxes_revision}\"");
                if catalog.contains(&revision_field)
                    && status.contains(&revision_field)
                    && catalog.contains(&boxes_field)
                    && status.contains(&boxes_field)
                {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            panic!("live-снимок не опубликован вовремя");
        };
        wait_for(&revision, &boxes_revision);

        let mutations: [(&str, fn(&mut crate::catalog::Binding)); 4] = [
            ("budget", |binding| binding.budget = 7),
            ("input", |binding| binding.input = 3),
            ("probe_path", |binding| {
                binding.probe_path = "/probe".into();
            }),
            ("ech_origin", |binding| {
                binding.ech_origin = "ech.example".into();
            }),
        ];
        for (field, apply) in mutations {
            apply(&mut catalog.boxes[0].bindings[0]);
            let payload = build_split_payload(&mut cache, &catalog);
            assert_eq!(
                payload.revision, revision,
                "{field}: revision не должен меняться"
            );
            assert_ne!(
                payload.boxes_revision, boxes_revision,
                "{field}: boxes_revision должен измениться"
            );
            boxes_revision = payload.boxes_revision.clone();
            writer.publish_payload(payload).unwrap();
            wait_for(&revision, &boxes_revision);
        }
        drop(writer);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn snapshot_writer_retries_legacy_after_failed_write_instead_of_touching_stale() {
        let directory = std::env::temp_dir().join(format!(
            "r2o-live-retry-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("live4.json");
        let status_path = super::split_status_path(&path);
        let catalog_path = super::split_catalog_path(&path);
        let wait_contains = |file: &std::path::Path, needle: &str| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            while std::time::Instant::now() < deadline {
                if std::fs::read_to_string(file)
                    .unwrap_or_default()
                    .contains(needle)
                {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            panic!("{} не содержит {needle} вовремя", file.display());
        };

        let mut catalog = split_test_catalog("first.example");
        let mut cache = super::LiveSnapshotCache::default();
        let writer = super::SnapshotWriter::new(path.clone()).unwrap();
        let first = build_split_payload(&mut cache, &catalog);
        writer.publish_payload(first).unwrap();
        wait_contains(&path, "first.example");

        catalog.boxes[0].bindings[0].target = "second.example".into();
        let second = build_split_payload(&mut cache, &catalog);
        let second_revision = second.revision.clone();
        super::fail_next_live_write(&path);
        writer.publish_payload(second).unwrap();
        wait_contains(&catalog_path, "second.example");
        wait_contains(&status_path, &format!("\"revision\":\"{second_revision}\""));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while super::FAIL_LIVE_WRITE.lock().unwrap().is_some() {
            assert!(
                std::time::Instant::now() < deadline,
                "тестовая ошибка записи не была достигнута"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("first.example"),
            "после ошибки на диске остаётся старый полный снимок"
        );

        let retry = build_split_payload(&mut cache, &catalog);
        assert_eq!(retry.revision, second_revision);
        writer.publish_payload(retry).unwrap();
        wait_contains(&path, "second.example");
        assert!(
            !std::fs::read_to_string(&path)
                .unwrap()
                .contains("first.example"),
            "повторная запись должна заменить устаревший полный снимок"
        );
        drop(writer);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
