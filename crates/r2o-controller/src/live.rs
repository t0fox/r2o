use crate::catalog::{
    Binding, BoxRecord, Catalog, CatalogError, DomainGroup, DomainObservation, DomainState, Plan,
    Signal, format_timestamp,
};
use crate::discovery::generated_recipe::GeneratedRecipe;
use crate::discovery::outcomes::{
    Diagnostics, FamilyHistory, FamilyOutcomes, GREASE_HISTORY_SHAPE, HistorySnapshot, Outcomes,
    PlanFamily, ProbeScope, plan_key, program_key,
};
use crate::discovery::plan_model::{DecodedModel, PlanModel, decode_tag};
use r2o_core::live_index::{END_BYTES, LEGACY_STATUS_MAX, LiveIndex};
use serde::{Serialize, Serializer, ser::SerializeMap};
use serde_json::{Value, json};
use std::borrow::Borrow;
use std::collections::{HashMap, HashSet, hash_map::RandomState};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::hash::BuildHasher;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak, mpsc};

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

/// Результаты прямой проверки сервиса DNS для снимка панели.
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

/// C `dns_service_live` (`core/sched.c:1276-1305`).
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
    /// Накопленные отправки через маршрутизируемый слушатель DNS-прокси.
    pub requests_sent: Option<u64>,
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
            requests_sent: None,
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
            suffix: group.suffix.clone(),
            plan_id: group.plan_id.clone(),
            transport: group.key.transport,
            family: group.key.family,
            shape: group.key.shape,
            probe_path: group.key.probe_path.clone(),
            ech_origin: group.key.ech_origin.clone(),
        }
    }
}

fn group_plan_available(catalog: &Catalog, group: &DomainGroup) -> bool {
    let proto = if group.key.transport == 17 {
        "quic"
    } else {
        "tls"
    };
    catalog.boxes.iter().any(|box_record| {
        box_record.plans.iter().any(|plan| {
            plan.enabled && !plan.text.is_empty() && plan.id == group.plan_id && plan.proto == proto
        })
    })
}

struct GroupException<'a> {
    observation: &'a DomainObservation,
    required: bool,
    covered_by_binding: bool,
}

fn group_exceptions<'a>(catalog: &Catalog, state: &'a DomainState) -> Vec<GroupException<'a>> {
    let mut exceptions = Vec::new();
    let mut failed = Vec::new();
    for observation in &state.observations {
        let direct = observation.evidence & DOMAIN_DIRECT_CLEAR != 0;
        if !direct && observation.evidence & DOMAIN_PLAN_FAILED == 0 {
            continue;
        }
        let mut groups = state
            .groups
            .iter()
            .filter(|group| group_contains(group, observation));
        let Some(first) = groups.next() else {
            continue;
        };
        let required = direct
            || first.plan_id == observation.plan_id
            || groups.any(|group| group.plan_id == observation.plan_id);
        if !direct {
            failed.push((observation.name.as_str(), exceptions.len()));
        }
        exceptions.push(GroupException {
            observation,
            required,
            covered_by_binding: false,
        });
    }

    // Проверяем подтверждения за один проход по каталогу. Порядок
    // наблюдений и область привязки остаются такими же, как при одиночном поиске.
    if let [(_, index)] = failed.as_slice() {
        let candidate = &mut exceptions[*index];
        candidate.covered_by_binding =
            crate::discovery::has_confirmed_exact_binding(catalog, candidate.observation);
    } else if !failed.is_empty() {
        failed.sort_unstable_by_key(|&(name, _)| name);
        for binding in catalog.boxes.iter().flat_map(|record| &record.bindings) {
            let target = binding.target.as_str();
            let start = failed.partition_point(|&(name, _)| name < target);
            for &(name, index) in &failed[start..] {
                if name != target {
                    break;
                }
                let candidate = &mut exceptions[index];
                candidate.covered_by_binding = candidate.covered_by_binding
                    || crate::discovery::matches_confirmed_exact_binding(
                        binding,
                        candidate.observation,
                    );
            }
        }
    }
    exceptions.retain(|candidate| !candidate.covered_by_binding);
    exceptions
}

fn group_exception_status<'a>(
    group: &DomainGroup,
    required: impl Iterator<Item = &'a DomainObservation>,
    areas: &[LiveAreaState],
) -> (String, String, u32, String) {
    let mut found = false;
    let mut best = 0_u8;
    let mut state = "none".to_owned();
    let mut reason = String::new();
    let mut reason_code = 0;
    let mut detail = String::new();
    for observation in required {
        found = true;
        let installed = areas.iter().find(|area| {
            area.kind == 2
                && area.name == observation.name
                && area.transport == group.key.transport
                && area.shape == group.key.shape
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

struct LiveTimestamp(i64);

impl Serialize for LiveTimestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut buffer = [0; 20];
        let value = format_timestamp(self.0, &mut buffer).map_err(serde::ser::Error::custom)?;
        // Панель читает неположительное время как нулевое время Go.
        serializer.serialize_str(if self.0 <= 0 {
            "0001-01-01T00:00:00Z"
        } else {
            value
        })
    }
}

struct LiveRows<'a, T, R, S: ?Sized = [T]> {
    rows: &'a S,
    project: fn(&'a T) -> R,
}

impl<'a, T, R, S: ?Sized> LiveRows<'a, T, R, S> {
    fn new(rows: &'a S, project: fn(&'a T) -> R) -> Self {
        Self { rows, project }
    }
}

impl<'a, T: 'a, R: Serialize, S: ?Sized> Serialize for LiveRows<'a, T, R, S>
where
    &'a S: IntoIterator<Item = &'a T>,
{
    fn serialize<W: Serializer>(&self, serializer: W) -> Result<W::Ok, W::Error> {
        serializer.collect_seq(self.rows.into_iter().map(self.project))
    }
}

#[derive(Serialize)]
struct LiveBoxHeader<'a> {
    id: &'a str,
    created: LiveTimestamp,
    updated: LiveTimestamp,
}

#[derive(Serialize)]
struct LiveBox<'a> {
    #[serde(flatten)]
    header: LiveBoxHeader<'a>,
    signals: LiveRows<'a, Signal, LiveSignal<'a>>,
    plans: LiveRows<'a, Plan, LivePlan<'a>>,
    bindings: LiveRows<'a, Binding, LiveBinding<'a>, crate::catalog::CatalogBindings>,
}

impl<'a> From<&'a BoxRecord> for LiveBox<'a> {
    fn from(record: &'a BoxRecord) -> Self {
        Self {
            header: LiveBoxHeader {
                id: &record.id,
                created: LiveTimestamp(record.created),
                updated: LiveTimestamp(record.updated),
            },
            signals: LiveRows::new(&record.fingerprint.signals, |signal| LiveSignal {
                kind: &signal.kind,
                seen: signal.seen,
                human: signal_human(signal),
            }),
            plans: LiveRows::new(&record.plans, |plan| LivePlan {
                id: &plan.id,
                proto: &plan.proto,
                text: &plan.text,
                successes: plan.successes,
                enabled: plan.enabled,
                model: PlanModel::from_catalog_text(&plan.text, &plan.proto),
                human: "",
            }),
            bindings: LiveRows::new(&record.bindings, LiveBinding::from),
        }
    }
}

#[derive(Serialize)]
struct LiveSignal<'a> {
    kind: &'a str,
    seen: i32,
    human: String,
}

#[derive(Serialize)]
struct LivePlan<'a> {
    id: &'a str,
    proto: &'a str,
    text: &'a str,
    successes: i32,
    enabled: bool,
    model: PlanModel<'a>,
    human: &'static str,
}

#[derive(Serialize)]
struct LiveBinding<'a> {
    kind: &'a str,
    target: &'a str,
    plan_id: &'a str,
    level: i32,
    confirmed: LiveTimestamp,
    successes: i32,
    enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    measured_endpoint: Option<&'a std::net::SocketAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dns_query_bytes: Option<u16>,
    #[serde(skip_serializing_if = "str::is_empty")]
    raw_profile: &'a str,
    transport: u8,
    family: u8,
    shape: u8,
    tcp_profile: u8,
    verified_by: u8,
    level_name: &'static str,
    recheck: bool,
}

impl<'a> From<&'a Binding> for LiveBinding<'a> {
    fn from(binding: &'a Binding) -> Self {
        Self {
            kind: &binding.kind,
            target: &binding.target,
            plan_id: &binding.plan_id,
            level: binding.level,
            confirmed: LiveTimestamp(binding.confirmed),
            successes: binding.successes,
            enabled: binding.enabled,
            port: (binding.port != 0).then_some(binding.port),
            measured_endpoint: binding.measured_endpoint.as_deref(),
            dns_query_bytes: (binding.dns_query_bytes != 0).then_some(binding.dns_query_bytes),
            raw_profile: &binding.raw_profile,
            transport: if binding.transport == 0 {
                6
            } else {
                binding.transport
            },
            family: if binding.family == 0 {
                4
            } else {
                binding.family
            },
            shape: binding.shape,
            tcp_profile: binding.tcp_profile,
            verified_by: binding.verified_by,
            level_name: match binding.kind.as_str() {
                "direct" => "Прямой HTTPS проверен",
                "initial" => "Начальный план проверен",
                _ => level_name(binding.level),
            },
            recheck: binding
                .recheck
                .since()
                .is_some_and(|timestamp| timestamp != 0),
        }
    }
}

#[derive(Serialize)]
struct LiveHeader {
    linked: bool,
    link_note: &'static str,
    catalog_at: String,
}

#[derive(Serialize)]
struct LiveStatus {
    groups: Vec<Value>,
    searches: Vec<Value>,
    measurements: Value,
    autopick: Value,
    targets: u64,
    confirms: u64,
    probes_used: u64,
    client_unfit: u64,
    dns_services: Vec<Value>,
}

#[derive(Serialize)]
#[serde(bound(serialize = "C: Borrow<Catalog>"))]
pub struct LiveSnapshot<C> {
    #[serde(flatten)]
    header: LiveHeader,
    #[serde(rename = "boxes", serialize_with = "serialize_live_boxes")]
    catalog: C,
    #[serde(flatten)]
    status: LiveStatus,
}

fn serialize_live_boxes<C: Borrow<Catalog>, S: Serializer>(
    catalog: &C,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    LiveRows::new(&catalog.borrow().boxes, LiveBox::from).serialize(serializer)
}

#[derive(Serialize)]
#[serde(bound(serialize = "C: Borrow<Catalog>, R: Serialize"))]
struct LiveSnapshotWithRecipes<'a, C, R> {
    #[serde(flatten)]
    snapshot: &'a LiveSnapshot<C>,
    recipes: R,
    dns_source_status: Value,
}

#[derive(Serialize)]
struct LiveSnapshotTail<'a, R> {
    #[serde(flatten)]
    status: &'a LiveStatus,
    recipes: R,
    dns_source_status: Value,
}

impl<C: Borrow<Catalog>> LiveSnapshot<C> {
    pub fn encode(self, recipes: Value, dns_source_status: Value) -> Result<Vec<u8>, CatalogError> {
        self.encode_rows(recipes, dns_source_status)
    }

    pub fn encode_experience(
        self,
        experience: ExperienceSnapshot,
        catalog: &Catalog,
        dns_source_status: Value,
    ) -> Result<Vec<u8>, CatalogError> {
        self.encode_rows(
            prepare_recipes(catalog, &experience, &mut RecipeCatalogCache::default()),
            dns_source_status,
        )
    }

    fn encode_rows(
        self,
        recipes: impl Serialize,
        dns_source_status: Value,
    ) -> Result<Vec<u8>, CatalogError> {
        let mut bytes = Vec::with_capacity(128);
        self.write_rows(&mut bytes, recipes, dns_source_status)?;
        Ok(bytes)
    }

    fn write_rows(
        &self,
        writer: impl Write,
        recipes: impl Serialize,
        dns_source_status: Value,
    ) -> Result<(), CatalogError> {
        serde_json::to_writer(
            writer,
            &LiveSnapshotWithRecipes {
                snapshot: self,
                recipes,
                dns_source_status,
            },
        )
        .map_err(|error| CatalogError::new(format!("serialize live snapshot: {error}")))
    }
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
    serde_json::to_value(prepare_snapshot(
        catalog,
        catalog_path,
        active_groups,
        searches,
        measurements,
        discovery_status,
        areas,
        dns_services,
        dns_live,
        dns_tasks,
    ))
    .map_err(|error| CatalogError::new(format!("serialize live snapshot: {error}")))
}

pub fn prepare_snapshot<C: Borrow<Catalog>>(
    catalog: C,
    catalog_path: &Path,
    active_groups: &HashSet<LiveGroupKey>,
    searches: Vec<Value>,
    measurements: Value,
    discovery_status: DiscoveryStatus,
    areas: &[LiveAreaState],
    dns_services: &[r2o_core::dns_config::DnsService],
    dns_live: &[DnsServiceLive],
    dns_tasks: &[DnsTask],
) -> LiveSnapshot<C> {
    let catalog_view = catalog.borrow();
    let groups = catalog_view.domain_state.as_ref().filter(|state| !state.groups.is_empty()).map(|state| {
        let group_exceptions = group_exceptions(catalog_view, state);
        state.groups.iter().map(|group| {
            let evidence = state.observations.iter().filter(|observation| group_evidence(group, observation))
                .map(|observation| Value::String(observation.name.clone())).collect::<Vec<_>>();
            let matching = group_exceptions.iter().filter(|candidate| group_contains(group, candidate.observation));
            let exceptions = matching.clone().map(|candidate| candidate.observation)
                .map(|observation| json!({
                    "name": observation.name,
                    "reason": if observation.evidence & DOMAIN_DIRECT_CLEAR != 0 { "Напрямую работает" } else { "Общий план не подошёл" }
                })).collect::<Vec<_>>();
            let (exception_state, exception_reason, exception_reason_code, exception_detail) =
                group_exception_status(
                    group,
                    matching.filter(|candidate| candidate.required).map(|candidate| candidate.observation),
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
            if !group_plan_available(catalog_view, group) {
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
    }).unwrap_or_default();

    LiveSnapshot {
        header: LiveHeader {
            linked: true,
            link_note: "",
            catalog_at: catalog_path.to_string_lossy().into_owned(),
        },
        status: LiveStatus {
            groups,
            searches,
            measurements,
            autopick: discovery_status.autopick,
            targets: catalog_view
                .boxes
                .iter()
                .map(|record| record.bindings.len() as u64)
                .sum(),
            confirms: discovery_status.confirms,
            probes_used: discovery_status.probes_used,
            client_unfit: discovery_status.client_unfit,
            dns_services: r2o_live_dns_services(catalog_view, dns_services, dns_live, dns_tasks),
        },
        catalog,
    }
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct RecipePlanPosition {
    box_index: usize,
    plan_index: usize,
}

impl RecipePlanPosition {
    fn get(self, catalog: &Catalog) -> &Plan {
        &catalog.boxes[self.box_index].plans[self.plan_index]
    }
}

struct PanelPlan {
    position: RecipePlanPosition,
    canonical_program: Option<u64>,
    family: PlanFamily,
    active_bindings: usize,
}

struct RecipeHistoryPlan {
    position: RecipePlanPosition,
    family: PlanFamily,
    active_bindings: usize,
    program_match: bool,
}

#[derive(Clone, Copy, Default)]
struct RecipeFamilyStats {
    plans: usize,
    plans_without_history: usize,
    saved_bindings: usize,
    bindings: usize,
    regular_enabled_bindings: usize,
    initial_bindings: usize,
    initial_checks: usize,
    ech_bindings: usize,
    history: usize,
    history_known: usize,
    history_orphan: usize,
    history_modeled: usize,
    recipe_rows: usize,
}

#[derive(Clone, Copy, Default)]
struct RecipeCatalogTotals {
    // Индекс 0 отведён истории с неопределённым семейством.
    families: [RecipeFamilyStats; PlanFamily::ALL.len() + 1],
    saved_plans: usize,
    saved_bindings: usize,
    active_bindings: usize,
    ech_bindings: usize,
}

struct RecipeCatalog {
    totals: RecipeCatalogTotals,
    plans: HashMap<u64, PanelPlan>,
    by_program: HashMap<u64, Option<u64>>,
}

type HistoryPlanKey = (u64, u64);

#[derive(Default)]
struct RecipeCatalogCache {
    totals: Option<RecipeCatalogTotals>,
    history_plans: Vec<(HistoryPlanKey, Option<RecipeHistoryPlan>)>,
}

impl RecipeCatalogCache {
    fn lookup(&self, key: HistoryPlanKey) -> Option<&Option<RecipeHistoryPlan>> {
        let index = self
            .history_plans
            .binary_search_by_key(&key, |row| row.0)
            .ok()?;
        Some(&self.history_plans[index].1)
    }

    fn prepare(&mut self, catalog: &Catalog, history: &[HistorySnapshot]) -> RecipeCatalogTotals {
        if history.is_empty() {
            self.history_plans = Vec::new();
        }
        if let Some(totals) = self.totals
            && history
                .iter()
                .all(|row| self.lookup((row.plan, row.program)).is_some())
        {
            return totals;
        }

        let prepared = prepare_recipe_catalog(catalog, !history.is_empty());
        // Размер списка ограничен числом записей опыта. Полные индексы
        // планов нужны только для разрешения новых записей.
        self.history_plans = history
            .iter()
            .map(|row| {
                let key = (row.plan, row.program);
                (key, prepared.history_plan(catalog, key))
            })
            .collect();
        self.history_plans.sort_unstable_by_key(|row| row.0);
        self.history_plans.dedup_by_key(|row| row.0);
        self.totals = Some(prepared.totals);
        prepared.totals
    }
}

impl RecipeCatalog {
    fn history_plan(
        &self,
        catalog: &Catalog,
        (key, program): HistoryPlanKey,
    ) -> Option<RecipeHistoryPlan> {
        // После объединения в истории может остаться прежний ID. По
        // программе выбираем план только при однозначном совпадении.
        let plan = self.plans.get(&key).or_else(|| {
            self.by_program
                .get(&program)
                .copied()
                .flatten()
                .and_then(|owner| self.plans.get(&owner))
        })?;
        let program_match = plan.canonical_program.is_some_and(|canonical| {
            canonical == program || plan_key(&plan.position.get(catalog).text) == program
        });
        Some(RecipeHistoryPlan {
            position: plan.position,
            family: plan.family,
            active_bindings: plan.active_bindings,
            program_match,
        })
    }
}

/// Компактная сводка существующих планов, семейств и ограниченной истории.
///
/// Читает уже загруженные `Catalog` и `Outcomes`; не открывает outcomes с диска,
/// не сериализует полный отчёт и не создаёт второй рейтинг. Модель плана
/// выводится из `Plan.text` только для чтения; исполняемый текст и payload в
/// JSON не копируются.
pub struct ExperienceSnapshot {
    history: Vec<HistorySnapshot>,
    diagnostics: Diagnostics,
}

impl ExperienceSnapshot {
    pub fn capture(outcomes: &Outcomes, now: u64) -> Self {
        Self {
            history: outcomes.history_snapshots(now),
            diagnostics: outcomes.diagnostics(),
        }
    }

    pub fn into_json(self, catalog: &Catalog) -> Value {
        serde_json::to_value(prepare_recipes(
            catalog,
            &self,
            &mut RecipeCatalogCache::default(),
        ))
        .expect("serializable panel experience")
    }
}

// Сохраняем прежний порядок полей в JSON панели.
#[derive(Serialize)]
struct PreparedRecipes<'a> {
    active_bindings: usize,
    diagnostics: PanelDiagnostics<'a>,
    ech_bindings: usize,
    families: Vec<RecipeFamilyRow<'a>>,
    fresh_recipes: usize,
    history: Vec<HistoryRow<'a>>,
    history_records: usize,
    known_plan_records: usize,
    modeled_records: usize,
    orphan_records: usize,
    recipe_rows: usize,
    recipe_state: &'static str,
    represented_families: usize,
    rows: Vec<RecipeRow<'a>>,
    saved_bindings: usize,
    saved_plans: usize,
    schema: u8,
    state: &'static str,
    supported_history: usize,
    supported_plans: usize,
    unique_recipes: usize,
}

#[derive(Serialize)]
struct RecipeFamilyRow<'a> {
    bindings: usize,
    ech_bindings: usize,
    family: &'static str,
    history: usize,
    history_known: usize,
    history_modeled: usize,
    history_orphan: usize,
    history_ranking: Option<bool>,
    history_source: Option<FamilyHistory>,
    initial_bindings: usize,
    initial_checks: usize,
    outcomes: Option<&'a FamilyOutcomes>,
    plans: usize,
    plans_without_history: usize,
    recipe_rows: usize,
    recipe_supported: Option<bool>,
    regular_enabled_bindings: usize,
    saved_bindings: usize,
}

#[derive(Serialize)]
struct HistoryRow<'a> {
    average_ms: u16,
    average_probes: u8,
    bindings: usize,
    confirmed_at: Option<u64>,
    family: Option<&'static str>,
    family_source: Option<&'static str>,
    last_reject_at: Option<u64>,
    model: Option<DecodedModel>,
    plan_enabled: Option<bool>,
    plan_family: Option<PlanFamily>,
    plan_hash: HexId,
    plan_id: Option<&'a str>,
    plan_model: u16,
    plan_proto: Option<&'a str>,
    plan_state: &'static str,
    program_hash: HexId,
    program_match: bool,
    recipe: Option<HexId>,
    recipe_vetoed: bool,
    scope: PanelScope,
    state: &'static str,
    successes: u16,
}

#[derive(Serialize)]
struct RecipeRow<'a> {
    anchor: Option<&'static str>,
    automatic_reuse: bool,
    average_ms: u16,
    average_probes: u8,
    confirmed_at: Option<u64>,
    descriptor_version: u8,
    family: Option<&'static str>,
    id: HexId,
    last_reject_at: Option<u64>,
    measured_overlap_bytes: Option<u16>,
    offset: Option<i16>,
    order: Option<&'static str>,
    pace_us: Option<u16>,
    plan_enabled: Option<bool>,
    plan_family: Option<PlanFamily>,
    plan_hash: HexId,
    plan_id: Option<&'a str>,
    plan_proto: Option<&'a str>,
    program_hash: HexId,
    program_match: bool,
    queue_variant: Option<u8>,
    scope: PanelScope,
    state: &'static str,
    successes: u16,
}

#[derive(Clone, Copy)]
struct HexId(u64);

impl Serialize for HexId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("{:016x}", self.0))
    }
}

#[derive(Clone, Copy, Serialize)]
struct PanelScope {
    family: u8,
    port: u16,
    profile: u8,
    route: RoutePath,
    shape: u8,
    tls_mode: &'static str,
}

impl From<ProbeScope> for PanelScope {
    fn from(scope: ProbeScope) -> Self {
        let tls_mode = if scope.shape == GREASE_HISTORY_SHAPE {
            "grease"
        } else if crate::discovery::is_ech_shape(scope.shape) {
            "ech"
        } else {
            "plain"
        };
        Self {
            family: scope.family,
            port: scope.port,
            profile: scope.profile,
            route: RoutePath(scope.path),
            shape: scope.shape,
            tls_mode,
        }
    }
}

#[derive(Clone, Copy)]
struct RoutePath([u8; 16]);

impl fmt::Display for RoutePath {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(out, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl Serialize for RoutePath {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

fn prepare_recipe_catalog(catalog: &Catalog, with_history: bool) -> RecipeCatalog {
    let saved_plans = catalog.boxes.iter().map(|record| record.plans.len()).sum();
    let mut plans = HashMap::with_capacity(saved_plans);
    let mut totals = RecipeCatalogTotals {
        saved_plans,
        ..RecipeCatalogTotals::default()
    };
    let mut by_program = HashMap::<u64, Option<u64>>::new();
    for (box_index, record) in catalog.boxes.iter().enumerate() {
        for (plan_index, plan) in record.plans.iter().enumerate() {
            let family = PlanModel::catalog_family(&plan.text, &plan.proto);
            let key = plan_key(&plan.id);
            let canonical_program = with_history.then(|| program_key(&plan.text));
            if let Some(program) = canonical_program {
                by_program
                    .entry(program)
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
                    position: RecipePlanPosition {
                        box_index,
                        plan_index,
                    },
                    canonical_program,
                    family,
                    active_bindings: 0,
                },
            );
            let stats = &mut totals.families[family as usize];
            stats.plans = stats.plans.saturating_add(1);
        }
    }

    for record in &catalog.boxes {
        totals.saved_bindings = totals.saved_bindings.saturating_add(record.bindings.len());
        for binding in &record.bindings {
            let initial = binding.kind == "initial";
            let ech = binding.enabled && is_ech_binding(binding);
            if binding.enabled {
                totals.active_bindings = totals.active_bindings.saturating_add(1);
                if ech {
                    totals.ech_bindings = totals.ech_bindings.saturating_add(1);
                }
            }
            let key = plan_key(&binding.plan_id);
            let Some(plan) = plans.get_mut(&key) else {
                continue;
            };
            let stats = &mut totals.families[plan.family as usize];
            stats.saved_bindings = stats.saved_bindings.saturating_add(1);
            if initial {
                stats.initial_bindings = stats.initial_bindings.saturating_add(1);
                stats.initial_checks = stats
                    .initial_checks
                    .saturating_add(binding.successes.max(0) as usize);
            }
            if binding.enabled {
                plan.active_bindings += 1;
                stats.bindings = stats.bindings.saturating_add(1);
                if !initial {
                    stats.regular_enabled_bindings =
                        stats.regular_enabled_bindings.saturating_add(1);
                }
                if ech {
                    stats.ech_bindings = stats.ech_bindings.saturating_add(1);
                }
            }
        }
    }
    for plan in plans.values() {
        let stats = &mut totals.families[plan.family as usize];
        stats.plans_without_history = stats.plans_without_history.saturating_add(1);
    }

    RecipeCatalog {
        totals,
        plans,
        by_program,
    }
}

fn prepare_recipes<'a>(
    catalog: &'a Catalog,
    snapshot: &'a ExperienceSnapshot,
    cache: &mut RecipeCatalogCache,
) -> PreparedRecipes<'a> {
    let ExperienceSnapshot {
        history: history_snapshots,
        diagnostics,
    } = snapshot;
    let mut totals = cache.prepare(catalog, history_snapshots);
    let families = &mut totals.families;

    let mut plans_with_history = HashSet::new();
    let mut unique = HashSet::new();
    let mut fresh = HashSet::new();
    let mut rows = Vec::new();
    let mut history = Vec::with_capacity(history_snapshots.len());
    let mut orphan_records = 0_usize;
    let mut known_plan_records = 0_usize;
    let mut modeled_records = 0_usize;
    for snapshot in history_snapshots {
        let plan = cache
            .lookup((snapshot.plan, snapshot.program))
            .and_then(Option::as_ref);
        let known = plan.is_some();
        let matching_plan = plan.filter(|plan| plan.program_match);
        let program_match = matching_plan.is_some();
        if let Some(plan) = matching_plan
            && plans_with_history.insert(plan.position)
        {
            families[plan.family as usize].plans_without_history -= 1;
        }
        let stored = plan.map(|plan| plan.position.get(catalog));
        let decoded = decode_tag(snapshot.plan_model);
        let family = matching_plan
            .map(|plan| plan.family)
            .or_else(|| decoded.map(|model| model.family));
        let family_name = family.map(PlanFamily::name);
        let stats = &mut families[family.map_or(0, |family| family as usize)];
        stats.history = stats.history.saturating_add(1);
        if known {
            known_plan_records = known_plan_records.saturating_add(1);
            stats.history_known = stats.history_known.saturating_add(1);
        } else {
            orphan_records = orphan_records.saturating_add(1);
            stats.history_orphan = stats.history_orphan.saturating_add(1);
        }
        if snapshot.plan_model != 0 {
            modeled_records = modeled_records.saturating_add(1);
            stats.history_modeled = stats.history_modeled.saturating_add(1);
        }
        let state = match stored {
            None => "plan_missing",
            Some(_) if !program_match => "plan_changed",
            Some(plan) if !plan.enabled => "disabled",
            Some(_) if snapshot.rejected_at > snapshot.success_at && snapshot.rejection_fresh => {
                "rejected"
            }
            Some(_) if snapshot.fresh => "confirmed",
            Some(_) => "stale",
        };
        let scope = PanelScope::from(snapshot.scope);
        let confirmed_at = (snapshot.success_at != 0).then_some(snapshot.success_at);
        let last_reject_at = (snapshot.rejected_at != 0).then_some(snapshot.rejected_at);
        let plan_id = stored.map(|plan| plan.id.as_str());
        let plan_proto = stored.map(|plan| plan.proto.as_str());
        let plan_enabled = stored.map(|plan| plan.enabled);
        let plan_hash = HexId(snapshot.plan);
        let program_hash = HexId(snapshot.program);
        let recipe = snapshot.recipe.map(|parameters| HexId(parameters.id()));
        history.push(HistoryRow {
            average_ms: snapshot.average_ms,
            average_probes: snapshot.average_probes,
            bindings: matching_plan.map_or(0, |plan| plan.active_bindings),
            confirmed_at,
            family: family_name,
            family_source: if program_match {
                Some("plan")
            } else if decoded.is_some() {
                Some("tag")
            } else {
                None
            },
            last_reject_at,
            model: decoded,
            plan_enabled,
            plan_family: family,
            plan_hash,
            plan_id,
            plan_model: snapshot.plan_model,
            plan_proto,
            plan_state: if known { "known" } else { "missing" },
            program_hash,
            program_match,
            recipe,
            recipe_vetoed: snapshot.vetoed,
            scope,
            state,
            successes: snapshot.successes,
        });
        let Some(parameters) = snapshot.recipe else {
            continue;
        };
        stats.recipe_rows += 1;
        let state = match stored {
            None => "plan_missing",
            Some(_) if !program_match => "plan_changed",
            Some(plan) if !plan.enabled => "disabled",
            Some(_) if snapshot.vetoed => "vetoed",
            Some(_) if !snapshot.fresh => "stale",
            Some(_) => "confirmed",
        };
        let id = parameters.id();
        let generated = parameters.generated();
        unique.insert(id);
        if state == "confirmed" {
            fresh.insert(id);
        }
        rows.push(RecipeRow {
            anchor: parameters.anchor_name(),
            automatic_reuse: snapshot.scope.shape != GREASE_HISTORY_SHAPE,
            average_ms: snapshot.average_ms,
            average_probes: snapshot.average_probes,
            confirmed_at,
            descriptor_version: (id >> 56) as u8,
            family: family_name,
            id: HexId(id),
            last_reject_at,
            measured_overlap_bytes: match generated {
                Some(GeneratedRecipe::MeasuredOverlap(length)) => Some(length),
                _ => None,
            },
            offset: parameters.offset(),
            order: parameters.order_name(),
            pace_us: parameters.pace_us(),
            plan_enabled,
            plan_family: family,
            plan_hash,
            plan_id,
            plan_proto,
            program_hash,
            program_match,
            queue_variant: match generated {
                Some(GeneratedRecipe::TcpQueue { index, .. }) => Some(index),
                _ => None,
            },
            scope,
            state,
            successes: snapshot.successes,
        });
    }

    let represented_families = families[1..]
        .iter()
        .filter(|stats| stats.plans != 0 || stats.history != 0)
        .count();
    let (supported_plans, supported_history) = PlanFamily::ALL
        .into_iter()
        .filter(|family| family.supports_recipe())
        .map(|family| &families[family as usize])
        .fold((0, 0), |(plans, history), stats| {
            (plans + stats.plans, history + stats.history)
        });
    let family_rows = PlanFamily::ALL
        .into_iter()
        .map(Some)
        .chain((families[0].history != 0).then_some(None))
        .map(|family| {
            let name = family.map_or("unknown", PlanFamily::name);
            let stats = &families[family.map_or(0, |family| family as usize)];
            let observed = family
                .map(|family| diagnostics.families.get(family))
                .filter(|counts| counts.events != 0);
            RecipeFamilyRow {
                bindings: stats.bindings,
                ech_bindings: stats.ech_bindings,
                family: name,
                history: stats.history,
                history_known: stats.history_known,
                history_modeled: stats.history_modeled,
                history_orphan: stats.history_orphan,
                history_ranking: family.map(PlanFamily::history_ranks_plans),
                history_source: family.map(PlanFamily::history),
                initial_bindings: stats.initial_bindings,
                initial_checks: stats.initial_checks,
                outcomes: observed,
                plans: stats.plans,
                plans_without_history: stats.plans_without_history,
                recipe_rows: stats.recipe_rows,
                recipe_supported: family.map(PlanFamily::supports_recipe),
                regular_enabled_bindings: stats.regular_enabled_bindings,
                saved_bindings: stats.saved_bindings,
            }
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
    let state = if history.is_empty() && totals.saved_plans == 0 {
        "empty"
    } else {
        "ok"
    };
    PreparedRecipes {
        active_bindings: totals.active_bindings,
        diagnostics: PanelDiagnostics(diagnostics),
        ech_bindings: totals.ech_bindings,
        families: family_rows,
        fresh_recipes: fresh.len(),
        history,
        history_records: diagnostics.records,
        known_plan_records,
        modeled_records,
        orphan_records,
        recipe_rows: rows.len(),
        recipe_state,
        represented_families,
        rows,
        saved_bindings: totals.saved_bindings,
        saved_plans: totals.saved_plans,
        schema: 2,
        state,
        supported_history,
        supported_plans,
        unique_recipes: unique.len(),
    }
}

fn is_ech_binding(binding: &Binding) -> bool {
    !binding.ech_origin.is_empty() || crate::discovery::is_ech_shape(binding.shape)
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

struct PanelDiagnostics<'a>(&'a Diagnostics);

impl Serialize for PanelDiagnostics<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let d = self.0;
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
        .fold(0_u64, u64::saturating_add);
        let recipe_load_errors = u64::from(d.recipe.invalid_snapshots)
            + u64::from(d.recipe.invalid_descriptors)
            + u64::from(d.recipe.excess_snapshots)
            + u64::from(d.recipe.duplicate_snapshots);

        // Порядок совпадает с прежним объектом serde_json::Value.
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("application", &d.application)?;
        map.serialize_entry("applied", &d.applied)?;
        map.serialize_entry("cancelled", &d.cancelled)?;
        map.serialize_entry("changed_first", &d.changed_first)?;
        map.serialize_entry("events", &events)?;
        map.serialize_entry("handshake", &d.handshake)?;
        map.serialize_entry("history_save_errors", &d.save_errors)?;
        map.serialize_entry("history_saves", &d.saves)?;
        map.serialize_entry("last_family", &d.last_family)?;
        map.serialize_entry("last_found_family", &d.last_found_family)?;
        map.serialize_entry("last_recipe_skip", &d.last_recipe_skip)?;
        map.serialize_entry("last_result", &d.last_result)?;
        map.serialize_entry("local_error", &d.local_error)?;
        map.serialize_entry("probes", &d.charged_probes)?;
        map.serialize_entry("protocol_response", &d.protocol_response)?;
        map.serialize_entry("ranked_searches", &d.ranked_searches)?;
        map.serialize_entry("recipe_last_applicable", &d.recipe.last_applicable)?;
        map.serialize_entry("recipe_last_candidates", &d.recipe.last_candidates)?;
        map.serialize_entry("recipe_last_rejection", &d.recipe.last_rejection)?;
        map.serialize_entry("recipe_last_rows", &d.recipe.last_rows)?;
        map.serialize_entry("recipe_load_errors", &recipe_load_errors)?;
        map.serialize_entry("recipe_lookups", &d.recipe.lookups)?;
        map.serialize_entry("recipe_rejections", &d.recipe.rejections)?;
        map.serialize_entry("recipe_selected", &d.recipe.selected)?;
        map.serialize_entry("recipe_skipped", &d.recipe_skipped)?;
        map.serialize_entry("rejected", &d.rejected)?;
        map.serialize_entry("tls_evidence", &d.tls_evidence)?;
        map.serialize_entry("transport_ack", &d.transport_ack)?;
        map.serialize_entry("transport_established", &d.transport_established)?;
        map.serialize_entry("transport_rejected", &d.transport_rejected)?;
        map.serialize_entry("unknown", &d.unknown)?;
        map.end()
    }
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
    services
        .iter()
        .enumerate()
        .map(|(index, service)| {
            let state = live.get(index).cloned().unwrap_or_default();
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
            let known_plan_id = catalog
                .boxes
                .iter()
                .flat_map(|box_record| &box_record.bindings)
                .find(|binding| {
                    binding.enabled
                        && binding.recheck.since().is_none()
                        && binding.target == *target
                        && (if binding.transport == 0 {
                            6
                        } else {
                            binding.transport
                        }) == transport
                        && (if binding.family == 0 {
                            4
                        } else {
                            binding.family
                        }) == family
                })
                .map(|binding| binding.plan_id.clone())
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
                let observed = state.router_seen_at.is_some()
                    || state.requests_sent.is_some_and(|count| count > 0);
                row["usage_observed"] = json!(
                    observed.then_some(true).or_else(|| state.requests_sent.map(|_| false))
                );
                if let Some(sent) = state.requests_sent {
                    row["requests_sent"] = json!(sent);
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
            if let Some(failure) = state.failure.filter(|_| recovered.is_none()) {
                row["failure"] = json!(failure.as_str());
            }
            if state.activity_tracked {
                let mut profile = json!({
                    "profile_id": state.profile_id.unwrap_or_else(|| service.profile_id()),
                    "connections": [],
                });
                let fields = row.as_object_mut().expect("DNS connection object");
                for key in [
                    "protocol", "host", "port", "sni", "path", "source", "scope",
                    "configured", "service_active", "usage_observed", "requests_sent", "router_seen_at",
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

struct PendingLiveSnapshot {
    snapshot: LiveSnapshot<Arc<Catalog>>,
    experience: Option<ExperienceSnapshot>,
    dns_source_status: Value,
}

impl PendingLiveSnapshot {
    fn write(
        self,
        path: &Path,
        boxes_revision: u64,
        published: Option<&PublishedBoxes>,
        recipe_catalog: &mut RecipeCatalogCache,
    ) -> Result<Option<PublishedBoxes>, CatalogError> {
        let source = published.and_then(|boxes| boxes.open(path).map(|file| (file, boxes)));
        let (index, file) = write_atomic_snapshot(path, |file| match self.experience {
            Some(experience) => write_live_document(
                file,
                &self.snapshot,
                prepare_recipes(&self.snapshot.catalog, &experience, recipe_catalog),
                self.dns_source_status,
                boxes_revision,
                source,
            ),
            None => write_live_document(
                file,
                &self.snapshot,
                recipes_disabled(),
                self.dns_source_status,
                boxes_revision,
                source,
            ),
        })?;
        Ok(file.and_then(|file| PublishedBoxes::capture(index, &file)))
    }
}

const LIVE_BUFFER_BYTES: usize = 32 * 1024;
const LIVE_REUSE_MIN_BYTES: u64 = 64 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
struct LiveFileStamp {
    device: u64,
    inode: u64,
    len: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl LiveFileStamp {
    #[cfg(unix)]
    fn read(file: &fs::File) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata().ok()?;
        metadata.is_file().then(|| Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            len: metadata.len(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        })
    }

    #[cfg(not(unix))]
    fn read(_file: &fs::File) -> Option<Self> {
        None
    }
}

struct PublishedBoxes {
    index: LiveIndex,
    stamp: LiveFileStamp,
}

impl PublishedBoxes {
    fn capture(index: LiveIndex, file: &fs::File) -> Option<Self> {
        if index.tail_start - index.head_end < LIVE_REUSE_MIN_BYTES {
            return None;
        }
        Some(Self {
            index,
            stamp: LiveFileStamp::read(file)?,
        })
    }

    fn open(&self, path: &Path) -> Option<fs::File> {
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let mut source = options.open(path).ok()?;
        if LiveFileStamp::read(&source)? != self.stamp {
            return None;
        }
        source.seek(SeekFrom::Start(self.index.head_end)).ok()?;
        Some(source)
    }

    fn copy_to(&self, source: fs::File, dest: &mut fs::File) -> bool {
        let length = self.index.tail_start - self.index.head_end;
        let mut reader = source.take(length);
        io::copy(&mut reader, dest).is_ok_and(|written| written == length)
            && LiveFileStamp::read(reader.get_ref()) == Some(self.stamp)
    }
}

fn write_live_document(
    file: &mut fs::File,
    snapshot: &LiveSnapshot<Arc<Catalog>>,
    recipes: impl Serialize,
    dns_source_status: Value,
    boxes_revision: u64,
    source: Option<(fs::File, &PublishedBoxes)>,
) -> Result<LiveIndex, CatalogError> {
    let mut buffer = Vec::with_capacity(LIVE_BUFFER_BYTES);
    // Заголовки и строки кодируются теми же структурами, что и снимок в памяти.
    // Между строками сбрасываем готовые байты и продолжаем тот же JSON-документ.
    append_live_json(&mut buffer, &snapshot.header)?;
    buffer.pop();
    let head_end = buffer.len() as u64;
    let reused = if let Some((source, boxes)) = source {
        flush_live_buffer(file, &mut buffer, 1)?;
        let copied = boxes.copy_to(source, file);
        if !copied {
            // Сбой копирования оставляет только заголовок во временном файле.
            file.set_len(head_end).map_err(snapshot_write_error)?;
            file.seek(SeekFrom::Start(head_end))
                .map_err(snapshot_write_error)?;
        }
        copied
    } else {
        false
    };
    if !reused {
        write_live_boxes(file, &mut buffer, &snapshot.catalog)?;
    }
    let tail_start = file.stream_position().map_err(snapshot_write_error)?;
    drop(buffer);
    {
        let mut tail = io::BufWriter::with_capacity(LIVE_BUFFER_BYTES, &mut *file);
        serde_json::to_writer(
            &mut tail,
            &LiveSnapshotTail {
                status: &snapshot.status,
                recipes,
                dns_source_status,
            },
        )
        .map_err(|error| CatalogError::new(format!("serialize live snapshot: {error}")))?;
        tail.flush().map_err(snapshot_write_error)?;
    }
    let legacy_bytes = file.stream_position().map_err(snapshot_write_error)?;
    // Перед публикацией заменяем начальную скобку хвоста на запятую,
    // чтобы объединить его поля с заголовком и каталогом.
    file.seek(SeekFrom::Start(tail_start))
        .map_err(snapshot_write_error)?;
    file.write_all(b",").map_err(snapshot_write_error)?;
    let limit = LEGACY_STATUS_MAX as u64;
    let index = LiveIndex {
        head_end,
        tail_start,
        boxes_revision,
    };
    // Снимок на границе прежнего лимита остаётся доступен старой панели.
    if legacy_bytes > limit || legacy_bytes + END_BYTES as u64 - 1 <= limit {
        let mut footer = [0; END_BYTES];
        index
            .write_end(&mut footer.as_mut_slice())
            .map_err(snapshot_write_error)?;
        file.seek(SeekFrom::Start(legacy_bytes - 1))
            .map_err(snapshot_write_error)?;
        file.write_all(&footer).map_err(snapshot_write_error)?;
    }
    Ok(index)
}

fn write_live_boxes(
    file: &mut fs::File,
    buffer: &mut Vec<u8>,
    catalog: &Catalog,
) -> Result<(), CatalogError> {
    buffer.extend_from_slice(b",\"boxes\":[");
    for (index, record) in catalog.boxes.iter().enumerate() {
        if index != 0 {
            buffer.push(b',');
        }
        let row = LiveBox::from(record);
        append_live_json(buffer, &row.header)?;
        buffer.pop();
        write_live_items(
            file,
            buffer,
            b",\"signals\":[",
            std::iter::once(row.signals.rows),
            row.signals.project,
        )?;
        write_live_items(
            file,
            buffer,
            b",\"plans\":[",
            std::iter::once(row.plans.rows),
            row.plans.project,
        )?;
        write_live_items(
            file,
            buffer,
            b",\"bindings\":[",
            row.bindings.rows.chunks(),
            row.bindings.project,
        )?;
        buffer.push(b'}');
        flush_live_buffer(file, buffer, LIVE_BUFFER_BYTES)?;
    }
    buffer.push(b']');
    flush_live_buffer(file, buffer, 1)
}

fn write_live_items<'a, T: 'a, R: Serialize>(
    file: &mut fs::File,
    buffer: &mut Vec<u8>,
    prefix: &[u8],
    chunks: impl Iterator<Item = &'a [T]>,
    project: fn(&'a T) -> R,
) -> Result<(), CatalogError> {
    buffer.extend_from_slice(prefix);
    let mut first = true;
    for chunk in chunks {
        for row in chunk {
            if !first {
                buffer.push(b',');
            }
            first = false;
            append_live_json(buffer, &project(row))?;
            flush_live_buffer(file, buffer, LIVE_BUFFER_BYTES)?;
        }
    }
    buffer.push(b']');
    Ok(())
}

fn append_live_json(bytes: &mut Vec<u8>, value: &impl Serialize) -> Result<(), CatalogError> {
    serde_json::to_writer(bytes, value)
        .map_err(|error| CatalogError::new(format!("serialize live snapshot: {error}")))
}

fn flush_live_buffer(
    file: &mut fs::File,
    bytes: &mut Vec<u8>,
    threshold: usize,
) -> Result<(), CatalogError> {
    if bytes.len() >= threshold {
        file.write_all(bytes).map_err(snapshot_write_error)?;
        bytes.clear();
    }
    Ok(())
}

enum PendingSnapshot {
    Encoded(Vec<u8>),
    Live(Box<PendingLiveSnapshot>),
}

impl PendingSnapshot {
    fn write(self, path: &Path, revision: &mut BoxesRevision) -> Result<(), CatalogError> {
        revision.published = match self {
            Self::Encoded(bytes) => {
                write_snapshot_bytes(path, &bytes)?;
                None
            }
            Self::Live(snapshot) => {
                let value = revision.for_catalog(&snapshot.snapshot.catalog);
                snapshot.write(
                    path,
                    value,
                    revision.published.as_ref(),
                    &mut revision.recipe_catalog,
                )?
            }
        };
        Ok(())
    }
}

struct BoxesRevision {
    catalog: Weak<Catalog>,
    value: u64,
    published: Option<PublishedBoxes>,
    recipe_catalog: RecipeCatalogCache,
}

impl BoxesRevision {
    fn for_catalog(&mut self, snapshot: &Arc<Catalog>) -> u64 {
        // Слабая ссылка отличает поколения без удержания прежнего каталога в памяти.
        // При изменении через Arc::make_mut следующее поколение получает новый адрес.
        let catalog = Arc::downgrade(snapshot);
        if !self.catalog.ptr_eq(&catalog) {
            self.catalog = catalog;
            self.value = self.value.wrapping_add(1);
            self.published = None;
            self.recipe_catalog = RecipeCatalogCache::default();
        }
        self.value
    }
}

pub struct SnapshotWriter {
    pending: Arc<Mutex<Option<PendingSnapshot>>>,
    wake: Option<mpsc::SyncSender<()>>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl SnapshotWriter {
    pub fn new(path: PathBuf) -> std::io::Result<Self> {
        let (wake, receiver) = mpsc::sync_channel(1);
        let pending = Arc::new(Mutex::new(None::<PendingSnapshot>));
        let queue = Arc::clone(&pending);
        let worker = std::thread::Builder::new()
            .name("r2o-live".into())
            .spawn(move || {
                let mut revision = BoxesRevision {
                    catalog: Weak::new(),
                    value: RandomState::new().hash_one(()),
                    published: None,
                    recipe_catalog: RecipeCatalogCache::default(),
                };
                while receiver.recv().is_ok() {
                    let snapshot = queue.lock().unwrap().take();
                    if let Some(snapshot) = snapshot
                        && let Err(error) = snapshot.write(&path, &mut revision)
                    {
                        eprintln!("живое состояние панели не записано: {error}");
                    }
                }
            })?;
        Ok(Self {
            pending,
            wake: Some(wake),
            worker: Some(worker),
        })
    }

    pub fn publish(&self, value: Value) -> Result<(), CatalogError> {
        let bytes = serde_json::to_vec(&value)
            .map_err(|error| CatalogError::new(format!("serialize live snapshot: {error}")))?;
        self.publish_encoded(bytes)
    }

    pub fn publish_encoded(&self, bytes: Vec<u8>) -> Result<(), CatalogError> {
        self.enqueue(PendingSnapshot::Encoded(bytes))
    }

    pub fn publish_live(
        &self,
        snapshot: LiveSnapshot<Arc<Catalog>>,
        experience: Option<ExperienceSnapshot>,
        dns_source_status: Value,
    ) -> Result<(), CatalogError> {
        self.enqueue(PendingSnapshot::Live(Box::new(PendingLiveSnapshot {
            snapshot,
            experience,
            dns_source_status,
        })))
    }

    fn enqueue(&self, snapshot: PendingSnapshot) -> Result<(), CatalogError> {
        *self.pending.lock().unwrap() = Some(snapshot);
        match self
            .wake
            .as_ref()
            .expect("запись ещё работает")
            .try_send(())
        {
            Ok(()) | Err(mpsc::TrySendError::Full(())) => Ok(()),
            Err(mpsc::TrySendError::Disconnected(())) => Err(CatalogError::new(
                "поток записи состояния панели остановлен",
            )),
        }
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

pub fn write_snapshot(path: &Path, value: &Value) -> Result<(), CatalogError> {
    let bytes = serde_json::to_vec(value)
        .map_err(|error| CatalogError::new(format!("serialize live snapshot: {error}")))?;
    write_snapshot_bytes(path, &bytes)
}

fn write_snapshot_bytes(path: &Path, bytes: &[u8]) -> Result<(), CatalogError> {
    write_atomic_snapshot(path, |file| {
        file.write_all(bytes).map_err(snapshot_write_error)
    })
    .map(|_| ())
}

fn snapshot_write_error(error: std::io::Error) -> CatalogError {
    CatalogError::new(format!("ошибка записи состояния панели: {error}"))
}

fn write_atomic_snapshot<T>(
    path: &Path,
    write: impl FnOnce(&mut fs::File) -> Result<T, CatalogError>,
) -> Result<(T, Option<fs::File>), CatalogError> {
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
        let value = write(&mut file)?;
        // На Unix после переименования читаем метаданные с того же дескриптора.
        let file = if cfg!(unix) {
            Some(file)
        } else {
            drop(file);
            None
        };
        fs::rename(&temporary_path, path)
            .map_err(|error| CatalogError::new(format!("replace live snapshot: {error}")))?;
        Ok((value, file))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary_path);
    }
    result
}

fn group_evidence(group: &DomainGroup, observation: &DomainObservation) -> bool {
    observation.evidence & DOMAIN_BLOCKED != 0
        && observation.evidence & (DOMAIN_DIRECT_CLEAR | DOMAIN_PLAN_FAILED) == 0
        && observation.name != group.suffix
        && observation.key == group.key
        && observation.plan_id == group.plan_id
        && domain_member(&observation.name, &group.suffix)
}

fn group_contains(group: &DomainGroup, observation: &DomainObservation) -> bool {
    observation.key == group.key && domain_member(&observation.name, &group.suffix)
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

fn signal_human(signal: &Signal) -> String {
    let Signal {
        kind,
        volume,
        ttl,
        ttl_delta,
        tos,
        ipid,
        packets,
        ..
    } = signal;
    match kind.as_str() {
        "rst" => {
            let diagnosis = if signal.rst_peer_mismatch {
                "TCP RST до ServerHello. Защита отметила подозрительный TTL"
            } else {
                "TCP RST до ServerHello. Источник сброса не установлен"
            };
            if *ttl == 0 {
                diagnosis.into()
            } else if *ttl_delta != 0 && *ttl_delta != i32::from(*ttl) {
                format!(
                    "{diagnosis}. TTL {ttl}, разность с сервером {ttl_delta:+}, ToS 0x{tos:02x}, IP ID {ipid}"
                )
            } else {
                format!("{diagnosis}. TTL {ttl}, ToS 0x{tos:02x}, IP ID {ipid}")
            }
        }
        "tls-before-response" => {
            "TCP устанавливается. В повторных прямых пробах TLS-ответ на ClientHello отсутствовал или был некорректен".into()
        }
        "volume" => format!("передача к серверу обрывается около {volume} КБ"),
        "rx-volume" => {
            if *packets > 0 {
                format!("несжатый ответ сервера повторно обрывается около {volume} КБ. Измерено {packets} пакетов ответа")
            } else {
                format!("несжатый ответ сервера повторно обрывается около {volume} КБ")
            }
        }
        "rx-volume-wire" => {
            format!("ответ сервера дважды остановился внутри TLS-записи около {volume} КБ. Меньший ответ со сжатием дошёл целиком")
        }
        "silent" => "после ClientHello не видно ответа сервера".into(),
        "repeat" => "клиент повторил ClientHello, ответа сервера ещё не было видно".into(),
        "код-5" => "TCP RST после начала обмена прикладными данными".into(),
        "код-6" => "после обмена клиент повторял TCP FIN без видимого ответа".into(),
        "код-7" => "QUIC-сервер сначала ответил, затем обратный поток остановился".into(),
        "код-8" => "TCP-обмен начался, затем передача данных остановилась".into(),
        _ => kind.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{Binding, BoxRecord, DomainState, Fingerprint, Plan, Signal};

    fn recipes_snapshot(catalog: &Catalog, outcomes: &Outcomes, now: u64) -> Value {
        ExperienceSnapshot::capture(outcomes, now).into_json(catalog)
    }

    #[test]
    fn диагноз_rst_различает_событие_и_чужого_отправителя() {
        let mut signal = Signal {
            kind: "rst".into(),
            ttl: 127,
            ttl_delta: 52,
            ..Signal::default()
        };
        assert!(signal_human(&signal).contains("Источник сброса не установлен"));
        assert!(signal_human(&signal).contains("до ServerHello"));
        signal.rst_peer_mismatch = true;
        assert!(signal_human(&signal).contains("Защита отметила подозрительный TTL"));
        assert!(signal_human(&signal).contains("разность с сервером +52"));
        signal.ttl_delta = i32::from(signal.ttl);
        assert!(!signal_human(&signal).contains("разность с сервером"));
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
                    Binding {
                        kind: "initial".into(),
                        target: "c.example.com".into(),
                        plan_id: "plan-1".into(),
                        level: 3,
                        successes: 2,
                        port: 443,
                        transport: 6,
                        family: 4,
                        shape: 1,
                        tcp_profile: 2,
                        measured_endpoint: Some(Box::new("192.0.2.3:443".parse().unwrap())),
                        verified_by: 1,
                        ..Binding::default()
                    },
                ]
                .into(),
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
        let prepare = || {
            prepare_snapshot(
                &catalog,
                Path::new("/state/catalog.json"),
                &HashSet::new(),
                vec![],
                json!({}),
                DiscoveryStatus::default(),
                &[],
                &[],
                &[],
                &[],
            )
        };
        let json = prepare().encode(live.clone(), Value::Null).unwrap();
        let streamed = prepare()
            .encode_experience(
                ExperienceSnapshot::capture(&outcomes, now + 1),
                &catalog,
                Value::Null,
            )
            .unwrap();
        assert_eq!(json, streamed);
        assert_eq!(live["schema"], 2);
        assert_eq!(live["state"], "ok");
        assert_eq!(live["history_records"], 1);
        assert_eq!(live["saved_plans"], 1);
        assert_eq!(live["saved_bindings"], 3);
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
        assert_eq!(split["saved_bindings"], 3);
        assert_eq!(split["bindings"], 2);
        assert_eq!(split["regular_enabled_bindings"], 2);
        assert_eq!(split["initial_bindings"], 1);
        assert_eq!(split["initial_checks"], 2);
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
        changed.boxes[0].plans[0]
            .text
            .push_str("payload-pad64 2 172 15\n");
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

        let mut catalog = Arc::new(catalog);
        let mut revision = BoxesRevision {
            catalog: Weak::new(),
            value: 0,
            published: None,
            recipe_catalog: RecipeCatalogCache::default(),
        };
        let render = |revision: &mut BoxesRevision, catalog: &Arc<Catalog>, outcomes: &Outcomes| {
            revision.for_catalog(catalog);
            serde_json::to_value(prepare_recipes(
                catalog,
                &ExperienceSnapshot::capture(outcomes, now + 1),
                &mut revision.recipe_catalog,
            ))
            .unwrap()
        };
        let mut empty = Outcomes::default();
        assert_eq!(render(&mut revision, &catalog, &empty), no_history);
        assert!(revision.recipe_catalog.totals.is_some());
        empty.record_session(
            PlanFamily::MeasuredSplit,
            Evidence::new(ResultKind::Cancelled, false, false),
            1,
        );
        assert_eq!(
            render(&mut revision, &catalog, &empty)["diagnostics"]["cancelled"],
            1
        );
        assert_eq!(render(&mut revision, &catalog, &outcomes), live);
        assert_eq!(render(&mut revision, &catalog, &outcomes), live);

        let mut aliased = ExperienceSnapshot::capture(&outcomes, now + 1);
        let mut legacy = aliased.history[0];
        legacy.plan = plan_key("previous-plan-id");
        aliased.history.push(legacy);
        let aliased = serde_json::to_value(prepare_recipes(
            &catalog,
            &aliased,
            &mut revision.recipe_catalog,
        ))
        .unwrap();
        assert_eq!(aliased["history"][1]["plan_id"], "plan-1");
        assert_eq!(aliased["known_plan_records"], 2);
        assert_eq!(
            aliased["families"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["family"] == "measured_split")
                .unwrap()["plans_without_history"],
            0
        );
        assert_eq!(render(&mut revision, &catalog, &outcomes), live);

        Arc::make_mut(&mut catalog).boxes[0].bindings[1].enabled = false;
        let updated = render(&mut revision, &catalog, &outcomes);
        assert_eq!(updated["history"][0]["bindings"], 1);
        assert_eq!(updated["ech_bindings"], 0);
        assert_eq!(updated, recipes_snapshot(&catalog, &outcomes, now + 1));

        let no_history = recipes_snapshot(&catalog, &Outcomes::default(), now + 1);
        assert_eq!(
            render(&mut revision, &catalog, &Outcomes::default()),
            no_history
        );
        assert!(revision.recipe_catalog.history_plans.is_empty());
        let updated = render(&mut revision, &catalog, &empty);
        assert_eq!(updated["active_bindings"], 1);
        assert_eq!(updated["ech_bindings"], 0);
        assert_eq!(updated, recipes_snapshot(&catalog, &empty, now + 1));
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
                }]
                .into(),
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
    fn encoded_panel_snapshot_keeps_legacy_and_optional_binding_fields() {
        let binding = Binding {
            kind: "name".into(),
            target: "legacy.example".into(),
            plan_id: "plan".into(),
            confirmed: 1,
            input: 1,
            recheck: Some(0).into(),
            ..Binding::default()
        };
        let catalog = Catalog {
            boxes: vec![BoxRecord {
                updated: -1,
                bindings: vec![
                    binding.clone(),
                    Binding {
                        port: 853,
                        dns_query_bytes: 45,
                        raw_profile: "probe".into(),
                        recheck: Some(1).into(),
                        ..binding
                    },
                ]
                .into(),
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        };
        let bytes = prepare_snapshot(
            &catalog,
            Path::new("/state/catalog.json"),
            &HashSet::new(),
            vec![],
            json!({}),
            DiscoveryStatus::default(),
            &[],
            &[],
            &[],
            &[],
        )
        .encode(recipes_disabled(), json!({"configured": 0}))
        .unwrap();
        let snapshot: Value = serde_json::from_slice(&bytes).unwrap();
        let box_state = &snapshot["boxes"][0];
        assert_eq!(box_state["updated"], "0001-01-01T00:00:00Z");
        let legacy = &box_state["bindings"][0];
        assert_eq!(legacy["confirmed"], "1970-01-01T00:00:01Z");
        assert_eq!(legacy["transport"], 6);
        assert_eq!(legacy["family"], 4);
        assert_eq!(legacy["recheck"], false);
        for field in [
            "port",
            "dns_query_bytes",
            "raw_profile",
            "input",
            "recheck_since",
        ] {
            assert!(legacy.get(field).is_none());
        }
        let optional = &box_state["bindings"][1];
        assert_eq!(optional["port"], 853);
        assert_eq!(optional["dns_query_bytes"], 45);
        assert_eq!(optional["raw_profile"], "probe");
        assert_eq!(optional["recheck"], true);
        assert_eq!(snapshot["dns_source_status"]["configured"], 0);
    }

    #[test]
    fn snapshot_projects_saved_catalog_and_exact_group_install_status() {
        let key = crate::catalog::GroupKey {
            transport: 6,
            family: 4,
            shape: 1,
            probe_path: "/".into(),
            ech_origin: String::new(),
        };
        let group = DomainGroup {
            suffix: "example.com".into(),
            plan_id: "plan-1".into(),
            key: key.clone(),
            evidence_count: 1,
            at: 1,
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
                }]
                .into(),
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
                    },
                    DomainObservation {
                        name: "a.example.com".into(),
                        plan_id: "plan-1".into(),
                        key: key.clone(),
                        evidence: DOMAIN_PLAN_FAILED,
                        at: 2,
                    },
                    DomainObservation {
                        name: "b.example.com".into(),
                        plan_id: "plan-1".into(),
                        key,
                        evidence: DOMAIN_PLAN_FAILED,
                        at: 3,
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
        assert_eq!(
            live["boxes"][0]["signals"][0]["human"],
            "передача к серверу обрывается около 40 КБ"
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
            ech_origin: String::new(),
        };
        let group = DomainGroup {
            suffix: "example.com".into(),
            plan_id: "plan-1".into(),
            key: key.clone(),
            evidence_count: 1,
            at: 1,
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
                    },
                    DomainObservation {
                        name: "b.example.com".into(),
                        plan_id: "plan-1".into(),
                        key: key.clone(),
                        evidence: DOMAIN_DIRECT_CLEAR,
                        at: 2,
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
    fn исключения_групп_учитывают_точную_область_привязки_и_порядок() {
        let tcp = crate::catalog::GroupKey {
            transport: 6,
            family: 4,
            shape: 1,
            ..Default::default()
        };
        let quic = crate::catalog::GroupKey {
            transport: 17,
            ..tcp.clone()
        };
        let observation = |name: &str, key, evidence| DomainObservation {
            name: name.into(),
            plan_id: "plan".into(),
            key,
            evidence,
            ..DomainObservation::default()
        };
        let mut catalog = Catalog {
            boxes: vec![BoxRecord {
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: "check.example.com".into(),
                    level: 3,
                    enabled: true,
                    // Старая привязка без транспортных полей относится к TCP IPv4.
                    ..Binding::default()
                }]
                .into(),
                ..BoxRecord::default()
            }],
            domain_state: Some(DomainState {
                groups: [tcp.clone(), quic.clone()]
                    .into_iter()
                    .map(|key| DomainGroup {
                        suffix: "example.com".into(),
                        plan_id: "plan".into(),
                        key,
                        ..DomainGroup::default()
                    })
                    .collect(),
                observations: vec![
                    observation("check.example.com", tcp.clone(), DOMAIN_PLAN_FAILED),
                    observation("check.example.com", quic, DOMAIN_PLAN_FAILED),
                    observation("earlier.example.com", tcp.clone(), DOMAIN_DIRECT_CLEAR),
                    observation("later.example.com", tcp, DOMAIN_PLAN_FAILED),
                ],
                ..DomainState::default()
            }),
            ..Catalog::default()
        };
        let names = |catalog: &Catalog| {
            let live = snapshot(
                catalog,
                Path::new("/state/catalog.json"),
                &HashSet::new(),
                Vec::new(),
                Value::Null,
                DiscoveryStatus::default(),
            )
            .unwrap();
            [0, 1].map(|group| {
                live["groups"][group]["exceptions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|observation| observation["name"].as_str().unwrap().to_owned())
                    .collect::<Vec<_>>()
            })
        };
        assert_eq!(
            names(&catalog),
            [
                vec!["earlier.example.com", "later.example.com"],
                vec!["check.example.com"]
            ]
        );
        catalog.boxes[0].bindings[0].recheck.set_since(Some(1));
        assert_eq!(
            names(&catalog),
            [
                vec![
                    "check.example.com",
                    "earlier.example.com",
                    "later.example.com"
                ],
                vec!["check.example.com"]
            ]
        );
    }

    #[test]
    fn live_groups_regression() {
        let key = crate::catalog::GroupKey {
            transport: 6,
            family: 4,
            shape: 1,
            probe_path: String::new(),
            ech_origin: String::new(),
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
                }],
                observations: vec![
                    DomainObservation {
                        name: "a.example.com".into(),
                        plan_id: "plan-1".into(),
                        key: key.clone(),
                        evidence: DOMAIN_BLOCKED,
                        at: 1,
                    },
                    DomainObservation {
                        name: "b.example.com".into(),
                        plan_id: "plan-1".into(),
                        key: key.clone(),
                        evidence: DOMAIN_DIRECT_CLEAR,
                        at: 2,
                    },
                    DomainObservation {
                        name: "example.com".into(),
                        plan_id: "plan-1".into(),
                        key: key.clone(),
                        evidence: DOMAIN_BLOCKED,
                        at: 3,
                    },
                    DomainObservation {
                        name: "d.example.com".into(),
                        plan_id: "plan-2".into(),
                        key: key.clone(),
                        evidence: DOMAIN_BLOCKED | DOMAIN_PLAN_FAILED,
                        at: 4,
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
                ]
                .into(),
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

        // DoQ IPv6: 413, binding transport 17/family 6.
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
                }]
                .into(),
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
                ]
                .into(),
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
            probe_path: String::new(),
            ech_origin: String::new(),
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
                            recheck: Some(1700).into(),
                            ..Binding::default()
                        },
                    ]
                    .into(),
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
                    }]
                    .into(),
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
                }],
                observations: vec![
                    DomainObservation {
                        name: "a.example.com".into(),
                        plan_id: "plan-1".into(),
                        key: key.clone(),
                        evidence: DOMAIN_BLOCKED,
                        at: 1400,
                    },
                    DomainObservation {
                        name: "b.example.com".into(),
                        plan_id: "plan-1".into(),
                        key,
                        evidence: DOMAIN_DIRECT_CLEAR,
                        at: 1450,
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
                    recheck: Some(1700).into(),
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
            ]
            .into();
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
            }]
            .into();
            let key = GroupKey {
                transport: 6,
                family: 4,
                shape: 1,
                probe_path: String::new(),
                ech_origin: String::new(),
            };
            catalog.domain_state = Some(DomainState {
                groups: vec![DomainGroup {
                    suffix: "example.com".into(),
                    plan_id: "plan-1".into(),
                    key: key.clone(),
                    evidence_count: 2,
                    at: 1500,
                }],
                observations: vec![DomainObservation {
                    name: "a.example.com".into(),
                    plan_id: "plan-1".into(),
                    key,
                    evidence: DOMAIN_BLOCKED,
                    at: 1400,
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
        // direct_ok, plan_applied, bypass_ok, no_bypass, failed,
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
                ]
                .into(),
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
            }]
            .into();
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

        let mut catalog = Arc::new(Catalog {
            boxes: vec![BoxRecord {
                id: "route".into(),
                created: 1_767_250_800,
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        });
        let snapshot = |catalog: &Arc<Catalog>| {
            prepare_snapshot(
                Arc::clone(catalog),
                Path::new("catalog.json"),
                &HashSet::new(),
                Vec::new(),
                Value::Null,
                DiscoveryStatus::default(),
                &[],
                &[],
                &[],
                &[],
            )
        };
        let experience = || ExperienceSnapshot::capture(&Outcomes::default(), 1_767_250_800);
        let dns_status = json!({"active": true});
        let expected = snapshot(&catalog)
            .encode_experience(experience(), &catalog, dns_status.clone())
            .unwrap();
        let read_indexed = || {
            let mut raw = std::fs::read(&path).unwrap();
            let end = raw.len() - END_BYTES;
            let index = LiveIndex::from_end(&raw[end..], raw.len() as u64).unwrap();
            assert!(raw[index.head_end as usize..].starts_with(b",\"boxes\":["));
            assert!(raw[index.tail_start as usize..].starts_with(b",\"groups\":"));
            raw.truncate(end);
            raw.push(b'}');
            (raw, index.boxes_revision)
        };
        let writer = super::SnapshotWriter::new(path.clone()).unwrap();
        writer
            .publish_live(snapshot(&catalog), Some(experience()), dns_status)
            .unwrap();
        Arc::make_mut(&mut catalog).boxes[0].updated = i64::MAX;
        drop(writer);
        assert_eq!(read_indexed().0, expected);

        let writer = super::SnapshotWriter::new(path.clone()).unwrap();
        writer
            .publish_live(snapshot(&catalog), None, Value::Null)
            .unwrap();
        drop(writer);
        assert_eq!(read_indexed().0, expected);
        let mut revision = BoxesRevision {
            catalog: Weak::new(),
            value: 0,
            published: None,
            recipe_catalog: RecipeCatalogCache::default(),
        };
        assert_eq!(revision.for_catalog(&catalog), 1);
        assert_eq!(revision.for_catalog(&catalog), 1);
        Arc::make_mut(&mut catalog).boxes[0].updated = 42;
        assert_eq!(revision.for_catalog(&catalog), 2);
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn повторная_запись_использует_только_проверенный_снимок() {
        let directory = std::env::temp_dir().join(format!(
            "r2o-live-reuse-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        let path = directory.join("live.json");
        let mut catalog = Arc::new(Catalog {
            boxes: vec![BoxRecord {
                id: "route".into(),
                bindings: (0..512)
                    .map(|index| Binding {
                        target: format!("host-{index}.example.test").into(),
                        ..Binding::default()
                    })
                    .collect(),
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        });
        let snapshot = |catalog: &Arc<Catalog>, name: &str| {
            prepare_snapshot(
                Arc::clone(catalog),
                Path::new(name),
                &HashSet::new(),
                Vec::new(),
                Value::Null,
                DiscoveryStatus::default(),
                &[],
                &[],
                &[],
                &[],
            )
        };
        let write_pending = |catalog: &Arc<Catalog>, name: &str, state: &mut BoxesRevision| {
            PendingSnapshot::Live(Box::new(PendingLiveSnapshot {
                snapshot: snapshot(catalog, name),
                experience: None,
                dns_source_status: json!({"active": true}),
            }))
            .write(&path, state)
            .unwrap();
        };
        let read = |f: &Path| {
            let mut raw = fs::read(f).unwrap();
            let end = raw.len() - END_BYTES;
            let index = LiveIndex::from_end(&raw[end..], raw.len() as u64).unwrap();
            raw.truncate(end);
            raw.push(b'}');
            (raw, index)
        };
        let expected = |catalog: &Arc<Catalog>, name: &str| {
            snapshot(catalog, name)
                .encode(recipes_disabled(), json!({"active": true}))
                .unwrap()
        };
        let mut state = BoxesRevision {
            catalog: Weak::new(),
            value: 0,
            published: None,
            recipe_catalog: RecipeCatalogCache::default(),
        };
        write_pending(&catalog, "catalog.json", &mut state);
        assert_eq!(read(&path).0, expected(&catalog, "catalog.json"));
        let published = state.published.as_ref().unwrap();
        let first = published.index;
        assert!(published.open(&path).is_some());

        write_pending(&catalog, "longer-catalog-name.json", &mut state);
        let (raw, index) = read(&path);
        assert_eq!(raw, expected(&catalog, "longer-catalog-name.json"));
        assert_eq!(index.boxes_revision, first.boxes_revision);
        assert!(index.head_end > first.head_end);

        let published = state.published.as_ref().unwrap();
        let source = published.open(&path).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(index.head_end + 1024)
            .unwrap();
        assert!(published.open(&path).is_none());
        let check = directory.join("recovered.json");
        let mut check_file = fs::File::create(&check).unwrap();
        write_live_document(
            &mut check_file,
            &snapshot(&catalog, "catalog.json"),
            recipes_disabled(),
            json!({"active": true}),
            index.boxes_revision,
            Some((source, published)),
        )
        .unwrap();
        drop(check_file);
        assert_eq!(read(&check).0, expected(&catalog, "catalog.json"));
        write_pending(&catalog, "catalog.json", &mut state);
        assert_eq!(read(&path).0, expected(&catalog, "catalog.json"));

        Arc::make_mut(&mut catalog).boxes[0].bindings[0].successes = 3;
        write_pending(&catalog, "catalog.json", &mut state);
        assert_ne!(read(&path).1.boxes_revision, first.boxes_revision);
        assert_eq!(read(&path).0, expected(&catalog, "catalog.json"));

        let empty_status = json!({"active": true, "detail": ""});
        let base_len = snapshot(&catalog, "catalog.json")
            .encode(recipes_disabled(), empty_status)
            .unwrap()
            .len();
        let revision = state.value;
        for (legacy_len, indexed) in [
            (LEGACY_STATUS_MAX - END_BYTES + 1, true),
            (LEGACY_STATUS_MAX - END_BYTES + 2, false),
            (LEGACY_STATUS_MAX, false),
            (LEGACY_STATUS_MAX + 1, true),
        ] {
            let dns_status = json!({"active": true, "detail": "x".repeat(legacy_len - base_len)});
            let expected = snapshot(&catalog, "catalog.json")
                .encode(recipes_disabled(), dns_status.clone())
                .unwrap();
            PendingSnapshot::Live(Box::new(PendingLiveSnapshot {
                snapshot: snapshot(&catalog, "catalog.json"),
                experience: None,
                dns_source_status: dns_status,
            }))
            .write(&path, &mut state)
            .unwrap();
            let raw = fs::read(&path).unwrap();
            if indexed {
                assert_eq!(raw.len(), legacy_len + END_BYTES - 1);
                let (document, index) = read(&path);
                assert_eq!(document, expected);
                assert_eq!(index.boxes_revision, revision);
            } else {
                assert_eq!(raw.len(), legacy_len);
                assert_eq!(raw, expected);
            }
            assert!(state.published.as_ref().unwrap().open(&path).is_some());
        }
        fs::remove_file(path).unwrap();
        fs::remove_file(check).unwrap();
        fs::remove_dir(directory).unwrap();
    }
}
