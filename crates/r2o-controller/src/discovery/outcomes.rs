//! Ограниченные доказательства для ранжирования кандидатов на открытие.

mod client;
#[cfg(test)]
mod recipe_tests;
mod recipes;
use crate::discovery::plan_model::PlanParameters;
use crate::tcp_order::MultiCutOrder;
pub use client::{ClientDiagnostics, applies_to_client_tls};
use recipes::Slot;
pub use recipes::{RecipeDiagnostics, RecipeRejection};

use crate::catalog::{CatalogError, write_atomic};
use crate::fetch::{FetchResult, R2oFetchHttpOutcome};
use crate::r2o_volume::{R2oVolumePacketBudget, r2o_volume_rx_partial};
use base64::Engine as _;
use serde::{Deserialize, Serialize, ser::SerializeMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const CAPACITY: usize = 64;
const MAX_FILE_BYTES: u64 = 24 * 1024;
const DAY: u64 = 24 * 60 * 60;
const MAX_AGE: u64 = 7 * DAY;
const SAVE_INTERVAL: Duration = Duration::from_secs(60);
// Верхняя граница оценки затрат помещается в 17 бит вместе с надбавками.
pub const REPEATED_EVIDENCE_RANK: u32 = 1 << 17;

/// Форма TLS 1.3 GREASE только в истории, без изменений форм на проводе.
pub const GREASE_HISTORY_SHAPE: u8 = 254;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct ProbeScope {
    pub path: [u8; 16],
    pub port: u16,
    pub family: u8,
    pub shape: u8,
    pub profile: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultKind {
    Application,
    Handshake,
    TransportAck,
    ProtocolResponse,
    /// Транспортный уровень явно отверг продолжение, но прикладной
    /// подтверждённый отказ не получен. Не участвует в ранжировании.
    TransportRejected,
    Rejected,
    Unknown,
    LocalError,
    Cancelled,
}

/// Класс причины неуспешного или неполного терминального исхода. Он нужен
/// только для раздельной диагностики и не заменяет `ResultKind`: локальные
/// ограничения, серверные отказы и неопределённость не считаются отказом
/// стратегии в истории ранжирования.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureClass {
    Dns,
    Tcp,
    Tls,
    Quic,
    VolumeCut,
    ServerFailure,
    NetworkInstability,
    LocalLimit,
    Inconclusive,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct FailureClassCounts {
    pub dns: u64,
    pub tcp: u64,
    pub tls: u64,
    pub quic: u64,
    pub volume_cut: u64,
    pub server_failure: u64,
    pub network_instability: u64,
    pub local_limit: u64,
    pub inconclusive: u64,
}

impl FailureClassCounts {
    fn add(&mut self, class: FailureClass) {
        let counter = match class {
            FailureClass::Dns => &mut self.dns,
            FailureClass::Tcp => &mut self.tcp,
            FailureClass::Tls => &mut self.tls,
            FailureClass::Quic => &mut self.quic,
            FailureClass::VolumeCut => &mut self.volume_cut,
            FailureClass::ServerFailure => &mut self.server_failure,
            FailureClass::NetworkInstability => &mut self.network_instability,
            FailureClass::LocalLimit => &mut self.local_limit,
            FailureClass::Inconclusive => &mut self.inconclusive,
        };
        *counter = counter.saturating_add(1);
    }
}

/// Типизированная причина ошибки пробы. Заменяет разбор строк ошибок:
/// классификатор получает уже определённый этап/класс отказа.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeFailureKind {
    Dns,
    Connect,
    Timeout,
    Tls,
    Http,
    ProtocolRejected,
    LocalLimit,
    Deadline,
    Budget,
    Replay,
    Refused,
    Procedure,
    Cancelled,
    Other,
}

impl ProbeFailureKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns_error",
            Self::Connect => "connect_error",
            Self::Timeout => "connect_timeout",
            Self::Tls => "tls_error",
            Self::Http => "http_error",
            Self::ProtocolRejected => "protocol_rejected",
            Self::LocalLimit => "local_limit",
            Self::Deadline => "deadline",
            Self::Budget => "flow_budget",
            Self::Replay => "replay_failed",
            Self::Refused => "executor_refused",
            Self::Procedure => "procedure_error",
            Self::Cancelled => "cancelled",
            Self::Other => "other",
        }
    }
}

/// Компактный контекст терминальной пробы для классификации причины.
pub struct FailureContext<'a> {
    pub kind: ResultKind,
    pub fetch: Option<&'a FetchResult>,
    pub failure: Option<ProbeFailureKind>,
    pub family: PlanFamily,
    pub transport_established: bool,
    pub local_limit: bool,
    pub dropped: bool,
    pub preparation_error: bool,
    pub layered_rx: bool,
    pub active: bool,
}

/// Разделяет DNS, TCP, TLS, QUIC, объёмный обрыв, серверный отказ, сетевую
/// нестабильность и локальное ограничение. `None` означает успешный этап или
/// отмену, а не отказ.
pub fn classify_failure(ctx: FailureContext<'_>) -> Option<FailureClass> {
    use ResultKind::*;
    if !ctx.active || ctx.kind == Cancelled {
        return None;
    }
    if ctx.local_limit
        || ctx.preparation_error
        || ctx.dropped
        || ctx.kind == LocalError
        || matches!(
            ctx.failure,
            Some(
                ProbeFailureKind::LocalLimit | ProbeFailureKind::Budget | ProbeFailureKind::Refused
            )
        )
        || ctx
            .fetch
            .is_some_and(|fetch| fetch.r2o_volume_observation.local_limit)
    {
        return Some(FailureClass::LocalLimit);
    }
    if ctx.kind == Application || ctx.failure == Some(ProbeFailureKind::Cancelled) {
        return None;
    }
    if ctx.layered_rx {
        return Some(FailureClass::VolumeCut);
    }
    if let Some(fetch) = ctx.fetch
        && fetch.dns_probe.is_some()
    {
        return if fetch.verified_dns_reply() && ctx.transport_established {
            None
        } else {
            Some(FailureClass::Dns)
        };
    }
    if ctx.kind == TransportAck {
        return None;
    }
    if ctx.family == PlanFamily::Quic {
        return match ctx.kind {
            Handshake | TransportAck | ProtocolResponse => None,
            _ => Some(FailureClass::Quic),
        };
    }
    if let Some(fetch) = ctx.fetch {
        let observation = &fetch.r2o_volume_observation;
        if fetch.tls.is_some() || fetch.handshake_verified {
            let partial = r2o_volume_rx_partial(observation)
                || observation.packet_budget == R2oVolumePacketBudget::Cut
                || observation.rx_tls_record_missing != 0
                || (!fetch.complete
                    && (fetch.body_bytes > 0
                        || observation.rx_tls_wire_bytes > 0
                        || fetch
                            .body_expected
                            .is_some_and(|expected| fetch.body_bytes < expected)));
            if partial {
                return Some(FailureClass::VolumeCut);
            }
            if fetch.cloudflare_challenge
                || matches!(
                    fetch.http_outcome,
                    R2oFetchHttpOutcome::Blocked | R2oFetchHttpOutcome::LegalDenial
                )
                || (fetch.complete && (400..600).contains(&fetch.status))
            {
                return Some(FailureClass::ServerFailure);
            }
            if fetch.handshake_verified {
                return None;
            }
            if !fetch.complete || fetch.status == 0 {
                return Some(FailureClass::NetworkInstability);
            }
            return Some(FailureClass::Inconclusive);
        }
        if ctx.transport_established {
            if fetch.peer_name_ok == Some(false)
                || matches!(
                    ctx.failure,
                    Some(ProbeFailureKind::Tls | ProbeFailureKind::Http)
                )
            {
                return Some(FailureClass::Tls);
            }
            if matches!(
                ctx.failure,
                Some(ProbeFailureKind::Timeout | ProbeFailureKind::Deadline)
            ) {
                return Some(FailureClass::NetworkInstability);
            }
            return Some(FailureClass::Tls);
        }
        if ctx.failure == Some(ProbeFailureKind::Dns) {
            return Some(FailureClass::Dns);
        }
        return Some(FailureClass::Tcp);
    }
    if let Some(failure) = ctx.failure {
        return match failure {
            ProbeFailureKind::Cancelled => None,
            ProbeFailureKind::Dns => Some(FailureClass::Dns),
            ProbeFailureKind::Tls => Some(FailureClass::Tls),
            ProbeFailureKind::Http | ProbeFailureKind::ProtocolRejected => {
                Some(FailureClass::ServerFailure)
            }
            ProbeFailureKind::Connect | ProbeFailureKind::Timeout | ProbeFailureKind::Deadline => {
                Some(if ctx.transport_established {
                    FailureClass::NetworkInstability
                } else {
                    FailureClass::Tcp
                })
            }
            ProbeFailureKind::LocalLimit | ProbeFailureKind::Budget | ProbeFailureKind::Refused => {
                Some(FailureClass::LocalLimit)
            }
            ProbeFailureKind::Replay | ProbeFailureKind::Procedure | ProbeFailureKind::Other => {
                Some(if ctx.family == PlanFamily::Dns {
                    FailureClass::Dns
                } else if ctx.transport_established {
                    FailureClass::NetworkInstability
                } else {
                    FailureClass::Tcp
                })
            }
        };
    }
    match ctx.kind {
        Handshake | TransportAck => None,
        ProtocolResponse => Some(if ctx.family == PlanFamily::Dns {
            FailureClass::Dns
        } else {
            FailureClass::ServerFailure
        }),
        Rejected | TransportRejected => Some(FailureClass::ServerFailure),
        Unknown => Some(if ctx.family == PlanFamily::Dns {
            FailureClass::Dns
        } else {
            FailureClass::NetworkInstability
        }),
        _ => Some(FailureClass::Inconclusive),
    }
}

/// Семейство описывает состав или протокол плана. Числовые значения хранятся
/// в компактных тегах PlanModel.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum PlanFamily {
    #[default]
    Other = 1,
    MeasuredSplit = 2,
    TcpOrder = 3,
    Pad64 = 4,
    Fake = 5,
    Seqovl = 6,
    Composite = 7,
    Raw = 8,
    Quic = 9,
    Http = 10,
    Dns = 11,
    Voice = 12,
    TlsRecord = 13,
}

#[derive(Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FamilyHistory {
    ScopedTcp,
    RuntimeOnly,
    SeparateProtocol,
}

impl PlanFamily {
    pub(crate) const ALL: [Self; 13] = [
        Self::Other,
        Self::MeasuredSplit,
        Self::TcpOrder,
        Self::Pad64,
        Self::Fake,
        Self::Seqovl,
        Self::Composite,
        Self::Raw,
        Self::Quic,
        Self::Http,
        Self::Dns,
        Self::Voice,
        Self::TlsRecord,
    ];

    pub(crate) fn from_code(code: u16) -> Option<Self> {
        Self::ALL.get(usize::from(code.checked_sub(1)?)).copied()
    }

    pub(crate) fn history(self) -> FamilyHistory {
        match self {
            Self::Raw | Self::Quic => FamilyHistory::RuntimeOnly,
            Self::Http | Self::Dns | Self::Voice => FamilyHistory::SeparateProtocol,
            _ => FamilyHistory::ScopedTcp,
        }
    }

    pub(crate) fn history_ranks_plans(self) -> bool {
        // TCP-order использует точную привязку tcpord и собственный путь рецепта.
        self.history() == FamilyHistory::ScopedTcp
            && !matches!(self, Self::TcpOrder | Self::TlsRecord)
    }

    pub fn classify(text: &str) -> Self {
        let mut proto = "";
        let mut wire = "";
        let mut pad64 = false;
        let mut fake = false;
        let mut seqovl = false;
        let mut scoped_order = false;
        let mut tls_record = false;
        let mut split = false;
        let mut quicsplit = false;
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if let Some(value) = line.strip_prefix("proto ") {
                proto = value.trim();
            } else if let Some(value) = line.strip_prefix("wire ") {
                wire = value.trim();
            } else if line.starts_with("payload-pad64 ") {
                pad64 = true;
            } else if line.starts_with("fake ") || line.starts_with("poison ") {
                fake = true;
            } else if line.starts_with("seqovl ") {
                seqovl = true;
            } else if line.starts_with("split ") {
                split = true;
            } else if line.starts_with("quicsplit ") {
                quicsplit = true;
            } else if line.starts_with("tls-record-split ") {
                tls_record = true;
            } else if line.starts_with("scope ") {
                scoped_order = true;
            } else if line.starts_with("order ") && line.contains(',') {
                scoped_order = true;
            }
        }
        if proto.contains("quic") || quicsplit {
            return Self::Quic;
        }
        if proto.contains("http") || wire.contains("http") {
            return Self::Http;
        }
        if proto.contains("dns") {
            return Self::Dns;
        }
        if proto.contains("voice") {
            return Self::Voice;
        }
        if proto == "tcp unknown" || wire.starts_with("raw") {
            return Self::Raw;
        }
        if tls_record {
            return Self::TlsRecord;
        }
        if scoped_order {
            return Self::TcpOrder;
        }
        match (pad64, fake, seqovl) {
            (true, true, _) | (true, _, true) | (false, true, true) => Self::Composite,
            (true, false, false) => Self::Pad64,
            (false, true, false) => Self::Fake,
            (false, false, true) => Self::Seqovl,
            (false, false, false) if split => Self::MeasuredSplit,
            _ => Self::Other,
        }
    }

    pub fn supports_recipe(self) -> bool {
        // Поддержка семейства означает, что часть его вариантов имеет генератор.
        matches!(
            self,
            Self::MeasuredSplit
                | Self::TcpOrder
                | Self::TlsRecord
                | Self::Fake
                | Self::Seqovl
                | Self::Composite
                | Self::Other
        )
    }

    /// Стабильное имя для сводок `/api/status`. Совпадает с serde-именем и
    /// не создаёт отдельный словарь семейств в панели.
    pub fn name(self) -> &'static str {
        match self {
            Self::Other => "other",
            Self::MeasuredSplit => "measured_split",
            Self::TcpOrder => "tcp_order",
            Self::TlsRecord => "tls_record",
            Self::Pad64 => "pad64",
            Self::Fake => "fake",
            Self::Seqovl => "seqovl",
            Self::Composite => "composite",
            Self::Raw => "raw",
            Self::Quic => "quic",
            Self::Http => "http",
            Self::Dns => "dns",
            Self::Voice => "voice",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecipeSkip {
    #[default]
    UnsupportedFamily,
    MissingClientHello,
    InvalidDescriptor,
    InapplicableScope,
    UnsupportedTlsMode,
    InsufficientEvidence,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct FamilyOutcomes {
    pub events: u32,
    pub applied: u32,
    pub transport_established: u32,
    pub application: u32,
    pub handshake: u32,
    pub transport_ack: u32,
    pub protocol_response: u32,
    pub transport_rejected: u32,
    pub rejected: u32,
    pub unknown: u32,
    pub local_error: u32,
    pub cancelled: u32,
    pub probes: u32,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PlanFamilyCounts([FamilyOutcomes; PlanFamily::ALL.len()]);

impl PlanFamilyCounts {
    pub(crate) fn get(&self, family: PlanFamily) -> &FamilyOutcomes {
        &self.0[family as usize - 1]
    }

    fn record(&mut self, family: PlanFamily, evidence: Evidence, probes: usize) {
        let counts = &mut self.0[family as usize - 1];
        counts.events = counts.events.saturating_add(1);
        counts.applied = counts.applied.saturating_add(u32::from(evidence.applied));
        counts.transport_established = counts
            .transport_established
            .saturating_add(u32::from(evidence.transport_established));
        counts.probes = counts
            .probes
            .saturating_add(probes.min(u32::MAX as usize) as u32);
        let counter = match evidence.result {
            ResultKind::Application => &mut counts.application,
            ResultKind::Handshake => &mut counts.handshake,
            ResultKind::TransportAck => &mut counts.transport_ack,
            ResultKind::ProtocolResponse => &mut counts.protocol_response,
            ResultKind::TransportRejected => &mut counts.transport_rejected,
            ResultKind::Rejected => &mut counts.rejected,
            ResultKind::Unknown => &mut counts.unknown,
            ResultKind::LocalError => &mut counts.local_error,
            ResultKind::Cancelled => &mut counts.cancelled,
        };
        *counter = counter.saturating_add(1);
    }
}

impl Serialize for PlanFamilyCounts {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        for family in PlanFamily::ALL {
            let counts = self.get(family);
            if counts.events != 0 {
                map.serialize_entry(family.name(), counts)?;
            }
        }
        map.end()
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct RecipeSkipCounts {
    pub unsupported_family: u64,
    pub missing_client_hello: u64,
    pub invalid_descriptor: u64,
    pub inapplicable_scope: u64,
    pub unsupported_tls_mode: u64,
    pub insufficient_evidence: u64,
}

#[derive(Clone, Copy, Debug)]
pub enum TlsEvidenceMode {
    Plain,
    Grease,
    Ech,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct TlsProofCounts {
    application: u64,
    handshake: u64,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct TlsEvidenceCounts {
    plain: TlsProofCounts,
    grease: TlsProofCounts,
    ech: TlsProofCounts,
}

impl TlsEvidenceCounts {
    fn record(&mut self, mode: TlsEvidenceMode, result: ResultKind) {
        let counts = match mode {
            TlsEvidenceMode::Plain => &mut self.plain,
            TlsEvidenceMode::Grease => &mut self.grease,
            TlsEvidenceMode::Ech => &mut self.ech,
        };
        match result {
            ResultKind::Application => counts.application = counts.application.saturating_add(1),
            ResultKind::Handshake => counts.handshake = counts.handshake.saturating_add(1),
            _ => {}
        }
    }
}

impl RecipeSkipCounts {
    fn add(&mut self, reason: RecipeSkip) {
        let counter = match reason {
            RecipeSkip::UnsupportedFamily => &mut self.unsupported_family,
            RecipeSkip::MissingClientHello => &mut self.missing_client_hello,
            RecipeSkip::InvalidDescriptor => &mut self.invalid_descriptor,
            RecipeSkip::InapplicableScope => &mut self.inapplicable_scope,
            RecipeSkip::UnsupportedTlsMode => &mut self.unsupported_tls_mode,
            RecipeSkip::InsufficientEvidence => &mut self.insufficient_evidence,
        };
        *counter = counter.saturating_add(1);
    }
}

/// Одна сохранённая строка истории. Полная модель плана остаётся в каталоге;
/// здесь хранится только компактный тег на случай отсутствия плана.
#[derive(Clone, Copy, Debug)]
pub struct HistorySnapshot {
    pub plan: u64,
    pub program: u64,
    pub scope: ProbeScope,
    pub successes: u16,
    pub success_at: u64,
    pub rejected_at: u64,
    pub fresh: bool,
    pub rejection_fresh: bool,
    pub average_ms: u16,
    pub average_probes: u8,
    pub failures: u16,
    pub average_failure_ms: u16,
    pub recipe: Option<PlanParameters>,
    pub vetoed: bool,
    pub plan_model: u16,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Diagnostics {
    pub application: u64,
    pub handshake: u64,
    pub transport_ack: u64,
    pub protocol_response: u64,
    pub transport_rejected: u64,
    pub rejected: u64,
    pub unknown: u64,
    pub local_error: u64,
    pub cancelled: u64,
    pub applied: u64,
    pub transport_established: u64,
    pub charged_probes: u64,
    pub unknown_path: u64,
    pub ranked_searches: u64,
    pub changed_first: u64,
    pub failures: FailureClassCounts,
    pub records: usize,
    pub evicted: u64,
    pub saves: u64,
    pub save_errors: u64,
    pub families: PlanFamilyCounts,
    pub tls_evidence: TlsEvidenceCounts,
    pub last_family: PlanFamily,
    pub last_found_family: Option<PlanFamily>,
    pub last_result: Option<ResultKind>,
    pub recipe_skipped: RecipeSkipCounts,
    pub last_recipe_skip: Option<RecipeSkip>,
    pub last_found_recipe_skip: Option<RecipeSkip>,
    pub client: ClientDiagnostics,
    pub recipe: RecipeDiagnostics,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Entry {
    scope: ProbeScope,
    plan: u64,
    program: u64,
    successes: u16,
    success_at: u64,
    average_ms: u16,
    average_probes: u8,
    #[serde(skip)]
    cost_fraction: u8,
    #[serde(skip)]
    plan_model: u16,
    rejected_at: u64,
    rejected_target: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    failures: u16,
    #[serde(default, skip_serializing_if = "is_zero")]
    failure_at: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    average_failure_ms: u16,
    #[serde(default, skip_serializing_if = "is_zero")]
    rejected_streak: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_strike: Option<client::Strike>,
    #[serde(
        default,
        rename = "recipe_hint",
        alias = "recipe",
        skip_serializing_if = "Slot::absent_from_legacy"
    )]
    recipe: Slot,
}

fn is_zero<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

const REJECTION_PAUSE_BASE: u64 = 10 * 60;
const REJECTION_PAUSE_MAX: u64 = MAX_AGE;

impl Entry {
    fn fresh_success(&self, now: u64) -> bool {
        self.successes != 0 && fresh(self.success_at, now)
    }

    /// Пауза после подтверждённого отказа растёт с числом последовательных
    /// отказов той же цели в пределах её области применимости и ограничена
    /// общим TTL истории.
    fn rejection_pause(streak: u16) -> u64 {
        let exponent = u32::from(streak.saturating_sub(1).min(16));
        REJECTION_PAUSE_BASE
            .saturating_mul(1_u64 << exponent)
            .min(REJECTION_PAUSE_MAX)
    }

    fn rejection_fresh(&self, now: u64) -> bool {
        if self.rejected_at == 0 || self.rejected_at > now {
            return false;
        }
        now - self.rejected_at <= Self::rejection_pause(self.rejected_streak.max(1))
    }

    fn rejected_here(&self, target: u64, now: u64) -> bool {
        self.rejected_target == target && self.rejection_fresh(now)
            || self
                .client_strike
                .is_some_and(|strike| strike.affects(target, now))
    }

    fn recent(&self) -> u64 {
        self.success_at.max(self.rejected_at)
    }

    fn record_cost(&mut self, ms: u16, probes: u8, now: u64) {
        if self.successes != 0 && fresh(self.success_at, now) {
            let previous_weight = i32::from(self.successes.min(3));
            let (ms, time_fraction) = blend_cost(
                self.average_ms,
                ms,
                self.cost_fraction >> 4,
                previous_weight,
            );
            let (probes, probe_fraction) = blend_cost(
                u16::from(self.average_probes),
                u16::from(probes),
                self.cost_fraction,
                previous_weight,
            );
            self.average_ms = ms;
            self.average_probes = probes as u8;
            self.cost_fraction = (time_fraction << 4) | probe_fraction;
            self.successes = self.successes.saturating_add(1);
        } else {
            self.average_ms = ms;
            self.average_probes = probes;
            self.cost_fraction = 0;
            self.successes = 1;
        }
    }
}

// Между успешными наблюдениями сохраняются четыре дробных бита.
// Первые четыре наблюдения имеют равный вес. Дальше доля нового измерения — четверть.
fn blend_cost(average: u16, sample: u16, fraction: u8, previous_weight: i32) -> (u16, u8) {
    let offset = i32::from(((fraction << 4) as i8) >> 4);
    let previous = (i32::from(average) * 16 + offset).max(0);
    let weight = previous_weight + 1;
    let weighted = (previous * previous_weight + i32::from(sample) * 16 + weight / 2) / weight;
    (((weighted + 8) / 16) as u16, (weighted & 15) as u8)
}

/// Парное сравнение кандидатов в одинаковых условиях: та же область
/// `ProbeScope`, та же цель и измерения рядом по времени. Хранится отдельно
/// от компактной строки `Entry`, чтобы не увеличивать её фиксированный размер.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct PeerComparison {
    wins: u8,
    losses: u8,
    measured_probes: u8,
    /// 1 — Application, 2 — Rejected; 0 — старая запись без измерения.
    measured_result: u8,
    target: u64,
    /// Время собственного реального измерения строки. Не обновляется, когда
    /// строку сравнивают с другим кандидатом.
    measured_at: u64,
    /// Время последнего сравнения; не продлевает актуальность измерения.
    compared_at: u64,
    measured_ms: u16,
}

const COMPARISON_WINDOW: u64 = 10 * 60;
const COMPARISON_RESULT_APPLICATION: u8 = 1;
const COMPARISON_RESULT_REJECTED: u8 = 2;

fn comparison_cost(ms: u16, probes: u8) -> u64 {
    u64::from(ms) + u64::from(probes) * RANK_PROBE_COST_MS
}

fn effective_peer_stats(comparison: &PeerComparison, target: u64, now: u64) -> (u64, u64) {
    let measured_at = if comparison.measured_at != 0 {
        comparison.measured_at
    } else {
        // Совместимость снимков r2c1: тогда отдельного времени измерения не
        // было, поэтому используется прежняя отметка сравнения.
        comparison.compared_at
    };
    if comparison.target != target
        || measured_at == 0
        || measured_at > now
        || now - measured_at > MAX_AGE
    {
        return (0, 0);
    }
    let age_days = (now - measured_at) / DAY;
    let shift = (age_days / 3).min(8);
    (
        u64::from(comparison.wins) >> shift,
        u64::from(comparison.losses) >> shift,
    )
}

fn comparison_time_adjustment(
    comparison: &PeerComparison,
    target: u64,
    now: u64,
) -> Option<(i64, u64)> {
    let (wins, losses) = effective_peer_stats(comparison, target, now);
    if wins == 0 && losses == 0 {
        return None;
    }
    let net = wins as i64 - losses as i64;
    // Ограниченная поправка к ожидаемому времени: до -35% за убедительные
    // победы и до +50% за подтверждённые проигрыши, без ML и накопления
    // неограниченной истории.
    let percent = (-net * 6).clamp(-35, 50);
    Some((percent, wins + losses))
}

pub struct Outcomes {
    entries: Vec<Entry>,
    comparisons: [PeerComparison; CAPACITY],
    // Номера строк с параметрами по трём существующим режимам подготовки плана.
    parameter_rows: [u64; 3],
    // Многоразрезные рецепты хранятся отдельно от Copy-строки истории:
    // дескриптор слишком велик, чтобы уложиться в прежний бюджет памяти.
    multicuts: [MultiCutOrder; CAPACITY],
    multicut_rows: u64,
    client: client::ClientFlows,
    diagnostics: Diagnostics,
    dirty: bool,
}

impl Default for Outcomes {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            comparisons: [PeerComparison::default(); CAPACITY],
            parameter_rows: [0; 3],
            multicuts: [MultiCutOrder::EMPTY; CAPACITY],
            multicut_rows: 0,
            client: client::ClientFlows::default(),
            diagnostics: Diagnostics::default(),
            dirty: false,
        }
    }
}

/// Согласованный результат верификатора и независимо наблюдаемые исполнение и транспорт.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Evidence {
    pub result: ResultKind,
    pub applied: bool,
    pub transport_established: bool,
}

impl Evidence {
    pub const fn new(result: ResultKind, applied: bool, transport_established: bool) -> Self {
        Self {
            result,
            applied,
            transport_established,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Observation {
    pub scope: Option<ProbeScope>,
    pub plan: u64,
    pub program: u64,
    pub target: u64,
    pub evidence: Evidence,
    pub probes: usize,
    pub elapsed: Duration,
}

impl Observation {
    fn history_scope(&self) -> Option<ProbeScope> {
        self.scope.filter(|_| {
            self.evidence.applied
                && self.probes != 0
                && matches!(
                    self.evidence.result,
                    ResultKind::Application | ResultKind::Rejected
                )
        })
    }
}

/// У кандидата, включая его внутренние повторы, один терминальный результат.
/// Воркер передаёт его один раз. События IPC никогда не пишут в историю напрямую.
#[derive(Default)]
pub struct Completion {
    observation: Option<Observation>,
    recipe: Option<PlanParameters>,
    multicut: Option<MultiCutOrder>,
    family: PlanFamily,
    recipe_skip: Option<RecipeSkip>,
    tls_mode: Option<TlsEvidenceMode>,
    failure_class: Option<FailureClass>,
    legacy_program: Option<u64>,
    plan_model: u16,
    /// Положительный исход ещё не подтверждён финальной строгой проверкой
    /// ветки: диагностика сохраняется, но история кандидата не меняется.
    application_unverified: bool,
}

impl Completion {
    pub fn new(observation: Observation) -> Self {
        Self {
            observation: Some(observation),
            ..Self::default()
        }
    }

    /// Использовать ту же каноническую программу для привязки к каталогу и для
    /// сопоставления с сохранённой историей. Результатам сессии ключ истории не нужен.
    pub fn for_candidate(
        mut observation: Observation,
        id: &str,
        text: &str,
        target: &super::DiscoveryTarget,
        catalog_shape: u8,
    ) -> Self {
        if observation.history_scope().is_none() {
            return Self::new(observation).with_family(PlanFamily::classify(text));
        }
        let model = super::plan_model::PlanModel::compact(text);
        let legacy = plan_key(text);
        (observation.plan, observation.program, observation.target) =
            candidate_keys(id, text, target, catalog_shape);
        Self {
            observation: Some(observation),
            family: model.family,
            legacy_program: (legacy != observation.program).then_some(legacy),
            plan_model: model.tag(),
            ..Self::default()
        }
    }

    pub fn family(&self) -> PlanFamily {
        self.family
    }

    pub fn with_recipe(mut self, recipe: Option<PlanParameters>) -> Self {
        self.recipe = recipe;
        self
    }

    /// Многоразрезный дескриптор подтверждённого порядка. Хранится
    /// параллельно строке истории и не меняет формат прежних `recipe_hint`.
    pub fn with_multicut_recipe(mut self, recipe: Option<MultiCutOrder>) -> Self {
        self.multicut = recipe;
        self
    }

    pub fn with_family(mut self, family: PlanFamily) -> Self {
        self.family = family;
        self
    }

    pub fn with_recipe_skip(mut self, reason: Option<RecipeSkip>) -> Self {
        self.recipe_skip = reason;
        self
    }

    pub fn with_tls_mode(mut self, mode: Option<TlsEvidenceMode>) -> Self {
        self.tls_mode = mode;
        self
    }

    pub fn with_failure_class(mut self, class: Option<FailureClass>) -> Self {
        self.failure_class = class;
        self
    }

    pub fn with_application_unverified(mut self, unverified: bool) -> Self {
        self.application_unverified = unverified;
        self
    }

    /// Хеш программы до перехода на канонический текст. Позволяет найти и
    /// обновить строку, записанную прежней версией, без второй истории.
    pub fn with_program_legacy(mut self, program: Option<u64>) -> Self {
        self.legacy_program = program;
        self
    }

    /// Компактный versioned-тег семейства и состава плана для истории.
    pub fn with_plan_model(mut self, model: u16) -> Self {
        self.plan_model = model;
        self
    }

    pub fn commit(&mut self, outcomes: &mut Outcomes, now: u64) {
        if let Some(observation) = self.observation.take() {
            if let Some(mode) = self.tls_mode {
                outcomes
                    .diagnostics
                    .tls_evidence
                    .record(mode, observation.evidence.result);
            }
            outcomes.record(
                observation,
                self.recipe.take(),
                self.multicut.take(),
                self.family,
                self.recipe_skip.take(),
                self.failure_class.take(),
                self.legacy_program.take(),
                self.plan_model,
                self.application_unverified,
                now,
            );
        }
    }
}

#[derive(Default)]
pub struct Ranking(Vec<(u64, u64, u32)>);

impl Ranking {
    pub fn for_plan(&self, id: &str, text: &str) -> u32 {
        if self.0.is_empty() {
            return 0;
        }
        let key = plan_key(id);
        let index = self.0.partition_point(|entry| entry.0 < key);
        let matching = &self.0[index..];
        if matching.first().is_none_or(|entry| entry.0 != key) {
            return 0;
        }
        let program = program_key(text);
        let mut legacy = None;
        matching.iter().take_while(|entry| entry.0 == key).fold(
            0,
            |best, &(_, entry_program, rank)| {
                if rank > best
                    && (entry_program == program
                        || entry_program == *legacy.get_or_insert_with(|| plan_key(text)))
                {
                    rank
                } else {
                    best
                }
            },
        )
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

pub fn plan_key(id: &str) -> u64 {
    crate::r2o_fallback::tried_key(id)
}

/// Идентичность программы не должна зависеть от id, который каталог
/// подставляет после подтверждения. Канонический текст с нулевым id
/// используется и при записи, и при поиске опыта для сохранённого плана.
pub fn program_key(text: &str) -> u64 {
    canonical_program_key(text).unwrap_or_else(|| plan_key(text))
}

fn canonical_program_key(text: &str) -> Option<u64> {
    let mut hash = crate::r2o_fallback::TriedHash::new();
    super::visit_canonical_plan(text, |part| hash.write(part)).ok()?;
    Some(hash.finish())
}

pub fn target_key(target: &super::DiscoveryTarget) -> u64 {
    plan_key(&target.host) ^ plan_key(&target.endpoint).rotate_left(19)
}

/// Ключи строки истории для кандидата. Используются и при записи исхода,
/// и при отдельном добавлении многоразрезного дескриптора к уже записанной
/// строке.
pub fn candidate_keys(
    id: &str,
    text: &str,
    target: &super::DiscoveryTarget,
    catalog_shape: u8,
) -> (u64, u64, u64) {
    let legacy = plan_key(text);
    let (plan, program) = if id == "00000000000000000000000000000000" {
        super::canonical_plan_text(text).map_or((legacy, legacy), |program| {
            (
                plan_key(&super::stable_plan_id(
                    target.family,
                    catalog_shape,
                    &program,
                )),
                plan_key(&program),
            )
        })
    } else {
        (plan_key(id), canonical_program_key(text).unwrap_or(legacy))
    };
    (plan, program, target_key(target))
}

fn fresh(at: u64, now: u64) -> bool {
    at != 0 && at <= now && now - at <= MAX_AGE
}

const RANK_PROBE_COST_MS: u64 = 25;
const RANK_AGE_COST_MS: u64 = 25;
const RANK_DEFAULT_FAILURE_MS: u64 = 500;
// Повторное доверие включается только при оценке ожидаемого времени ниже
// этого предела; более медленный или рискованный план не вытесняет новую цель.
const RANK_EXPECTED_TIME_CEILING_MS: u64 = 8_000;
const RANK_UNCERTAINTY: [u64; 9] = [0, 0, 80, 54, 40, 32, 27, 23, 20];

/// Ожидаемое время до успешного прикладного обмена с учётом стоимости
/// успешной попытки, вероятности успеха по сглаженной статистике и цены
/// подтверждённых неудач. Возвращает `None`, когда достоверных повторных
/// данных ещё недостаточно и остаётся только слабый сигнал давности.
fn expected_success_time_ms(entry: &Entry, now: u64) -> Option<u64> {
    if entry.successes == 0 || entry.success_at == 0 || entry.success_at > now {
        return None;
    }
    let age_days = ((now - entry.success_at) / DAY) as u32;
    let effective_successes = u32::from(entry.successes.min(16)) >> (age_days / 3);
    // Подтверждённые неудачи стареют отдельно от последнего успеха: давний
    // отказ на прежнем маршруте не должен бессрочно портить свежую статистику.
    let effective_failures =
        if entry.failures == 0 || entry.failure_at == 0 || entry.failure_at > now {
            0
        } else {
            let failure_age_days = ((now - entry.failure_at) / DAY) as u32;
            u32::from(entry.failures.min(16)) >> (failure_age_days / 3).min(4)
        };
    if effective_successes < 2 && effective_failures == 0 {
        return None;
    }
    if effective_successes == 0 {
        return None;
    }
    // Сглаженная вероятность успеха: (s+1)/(s+f+2). Ниже 0,6 план не
    // получает повторного приоритета над непроверенными: половинчатая
    // статистика должна проверяться обычным порядком.
    let probability_ppm = u64::from(effective_successes + 1) * 1_000_000
        / u64::from(effective_successes + effective_failures + 2);
    if probability_ppm < 600_000 {
        return None;
    }
    let success_ms =
        u64::from(entry.average_ms) + u64::from(entry.average_probes) * RANK_PROBE_COST_MS;
    let failure_ms = if entry.average_failure_ms == 0 {
        RANK_DEFAULT_FAILURE_MS
    } else {
        u64::from(entry.average_failure_ms)
    };
    let extra_failures_ms = if effective_failures == 0 {
        0
    } else {
        // E[дополнительные неудачи до успеха] = f/(s+1) при сглаженной p.
        (u64::from(effective_failures) * failure_ms + u64::from(effective_successes + 1) / 2)
            / u64::from(effective_successes + 1)
    };
    let samples = (effective_successes + effective_failures).min(8) as usize;
    Some(
        success_ms
            .saturating_add(extra_failures_ms)
            .saturating_add(u64::from(age_days) * RANK_AGE_COST_MS)
            .saturating_add(RANK_UNCERTAINTY[samples]),
    )
}

fn evidence_rank(entry: &Entry, comparison: &PeerComparison, target: u64, now: u64) -> u32 {
    let age = ((now - entry.success_at.max(1)) / DAY).min(7) as u32;
    let weak = 8_u32.saturating_sub(age).max(1);
    let Some(base_expected_ms) = expected_success_time_ms(entry, now) else {
        return weak;
    };
    let expected_ms = comparison_time_adjustment(comparison, target, now).map_or(
        base_expected_ms,
        |(percent, _)| {
            let adjusted = i128::from(base_expected_ms) * (100 + i128::from(percent)) / 100;
            u64::try_from(adjusted.max(1)).unwrap_or(u64::MAX)
        },
    );
    if expected_ms >= RANK_EXPECTED_TIME_CEILING_MS {
        return weak;
    }
    let quality =
        (RANK_EXPECTED_TIME_CEILING_MS - expected_ms) * 1_000 / RANK_EXPECTED_TIME_CEILING_MS;
    REPEATED_EVIDENCE_RANK.saturating_add(quality as u32)
}

impl Outcomes {
    /// Терминальные результаты протокола без ключа ранжирования TCP. Счётчик
    /// проб передаётся только тогда, когда его сообщает верификатор.
    pub fn record_session(&mut self, family: PlanFamily, evidence: Evidence, probes: usize) {
        self.record_session_classified(family, evidence, probes, None);
    }

    pub fn record_session_classified(
        &mut self,
        family: PlanFamily,
        evidence: Evidence,
        probes: usize,
        failure_class: Option<FailureClass>,
    ) {
        self.record_diagnostics(family, evidence, probes);
        if let Some(class) = failure_class {
            self.diagnostics.failures.add(class);
        }
    }

    fn record_diagnostics(&mut self, family: PlanFamily, evidence: Evidence, probes: usize) {
        use ResultKind::*;
        let d = &mut self.diagnostics;
        let counter = match evidence.result {
            Application => &mut d.application,
            Handshake => &mut d.handshake,
            TransportAck => &mut d.transport_ack,
            ProtocolResponse => &mut d.protocol_response,
            TransportRejected => &mut d.transport_rejected,
            Rejected => &mut d.rejected,
            Unknown => &mut d.unknown,
            LocalError => &mut d.local_error,
            Cancelled => &mut d.cancelled,
        };
        *counter = counter.saturating_add(1);
        d.applied = d.applied.saturating_add(u64::from(evidence.applied));
        d.transport_established = d
            .transport_established
            .saturating_add(u64::from(evidence.transport_established));
        d.charged_probes = d.charged_probes.saturating_add(probes as u64);
        d.families.record(family, evidence, probes);
        d.last_family = family;
        d.last_result = Some(evidence.result);
    }

    fn record(
        &mut self,
        observation: Observation,
        recipe: Option<PlanParameters>,
        multicut: Option<MultiCutOrder>,
        family: PlanFamily,
        recipe_skip: Option<RecipeSkip>,
        failure_class: Option<FailureClass>,
        legacy_program: Option<u64>,
        plan_model: u16,
        application_unverified: bool,
        now: u64,
    ) {
        use ResultKind::{Application, Rejected};
        self.record_diagnostics(family, observation.evidence, observation.probes);
        if let Some(class) = failure_class {
            self.diagnostics.failures.add(class);
        }
        let raw_result = observation.evidence.result;
        let result = if application_unverified && raw_result == Application {
            ResultKind::Unknown
        } else {
            raw_result
        };
        let observation = if result != raw_result {
            Observation {
                evidence: Evidence {
                    result,
                    ..observation.evidence
                },
                ..observation
            }
        } else {
            observation
        };
        let has_multicut = multicut.is_some_and(|recipe| {
            !recipe.is_empty()
                && observation.evidence.transport_established
                && observation
                    .scope
                    .is_some_and(|scope| recipes::compatible(scope))
        });
        let d = &mut self.diagnostics;
        d.unknown_path = d
            .unknown_path
            .saturating_add(u64::from(observation.scope.is_none()));
        let recipe_skip = recipe_skip.or_else(|| {
            if result != Application {
                return None;
            }
            if let Some(recipe) = recipe {
                if !observation
                    .scope
                    .is_some_and(|scope| recipes::compatible_descriptor(scope, recipe))
                {
                    return Some(RecipeSkip::InapplicableScope);
                }
                return (!observation.evidence.transport_established
                    || !matches_recipe_model(recipe, family, plan_model))
                .then_some(RecipeSkip::InvalidDescriptor);
            }
            if has_multicut {
                return None;
            }
            Some(if family.supports_recipe() {
                RecipeSkip::InvalidDescriptor
            } else {
                RecipeSkip::UnsupportedFamily
            })
        });
        if let Some(reason) = recipe_skip {
            d.recipe_skipped.add(reason);
        }
        d.last_recipe_skip = recipe_skip;
        if result == Application {
            d.last_found_family = Some(family);
            d.last_found_recipe_skip = recipe_skip;
        }

        let Some(scope) = observation.history_scope().filter(|_| now != 0) else {
            return;
        };
        let mut eviction = (0, (true, u64::MAX));
        let mut found = None;
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.scope == scope
                && entry.plan == observation.plan
                && (entry.program == observation.program || legacy_program == Some(entry.program))
            {
                found = Some(index);
                break;
            }
            let priority = (fresh(entry.success_at, now), entry.recent());
            if priority < eviction.1 {
                eviction = (index, priority);
            }
        }
        let fresh_found = found.filter(|&index| fresh(self.entries[index].recent(), now));
        let previous_multicut = fresh_found
            .map(|index| self.multicuts[index])
            .unwrap_or(MultiCutOrder::EMPTY);
        let stored_ms = observation.elapsed.as_millis().clamp(1, u16::MAX.into()) as u16;
        let stored_probes = observation.probes.min(u8::MAX.into()) as u8;
        let mut peer_wins = 0_u8;
        let mut peer_losses = 0_u8;
        let mut peer_updates: Vec<(usize, bool)> = Vec::new();
        let previous_measured_at = fresh_found
            .map(|index| self.comparisons[index])
            .filter(|comparison| comparison.target == observation.target)
            .map_or(0, |comparison| comparison.measured_at);
        if matches!(result, Application | Rejected) {
            let new_is_application = result == Application;
            let new_cost = comparison_cost(stored_ms, stored_probes);
            for (index, existing) in self.entries.iter().enumerate() {
                if existing.scope != scope || found == Some(index) {
                    continue;
                }
                let same_program = existing.plan == observation.plan
                    && (existing.program == observation.program
                        || legacy_program == Some(existing.program));
                if same_program {
                    continue;
                }
                let comparison = self.comparisons[index];
                // Сравниваем только с реальным измерением той же цели в
                // пределах окна, более свежим, чем предыдущее собственное
                // измерение строки. Снимок r2c1 без measured_* не
                // используется: в нём не отличить измерение от отметки
                // сравнения, а повторная проба не пересчитывает прежние
                // данные одного и того же кандидата.
                if comparison.target != observation.target
                    || comparison.measured_at == 0
                    || comparison.measured_at <= previous_measured_at
                    || comparison.measured_at > now
                    || now.saturating_sub(comparison.measured_at) > COMPARISON_WINDOW
                {
                    continue;
                }
                let existing_is_application = match comparison.measured_result {
                    COMPARISON_RESULT_APPLICATION => true,
                    COMPARISON_RESULT_REJECTED => false,
                    _ => continue,
                };
                let existing_cost =
                    comparison_cost(comparison.measured_ms, comparison.measured_probes);
                let new_wins = match (existing_is_application, new_is_application) {
                    (true, true) if new_cost < existing_cost => Some(true),
                    (true, true) if new_cost > existing_cost => Some(false),
                    (true, true) => None,
                    (true, false) => Some(false),
                    (false, true) => Some(true),
                    (false, false) => None,
                };
                if let Some(new_wins) = new_wins {
                    if new_wins {
                        peer_wins = peer_wins.saturating_add(1);
                        peer_updates.push((index, false));
                    } else {
                        peer_losses = peer_losses.saturating_add(1);
                        peer_updates.push((index, true));
                    }
                }
            }
        }
        let mut entry = fresh_found
            .map(|index| self.entries[index])
            .unwrap_or(Entry {
                scope,
                plan: observation.plan,
                program: observation.program,
                successes: 0,
                success_at: 0,
                average_ms: 0,
                average_probes: 0,
                cost_fraction: 0,
                plan_model: 0,
                rejected_at: 0,
                rejected_target: 0,
                failures: 0,
                failure_at: 0,
                average_failure_ms: 0,
                rejected_streak: 0,
                client_strike: None,
                recipe: Slot::EMPTY,
            });
        // Старая строка с хешем «сырого» текста мигрирует на канонический
        // program при следующем терминальном событии.
        entry.program = observation.program;
        if plan_model != 0 {
            entry.plan_model = plan_model;
        }
        let recipe = recipe.filter(|&recipe| {
            observation.evidence.transport_established
                && recipes::compatible_descriptor(scope, recipe)
                && matches_recipe_model(recipe, family, plan_model)
                && (recipe.generated().is_none()
                    || entry
                        .recipe
                        .get()
                        .is_none_or(|existing| existing.generated().is_some()))
        });
        let multicut = multicut.filter(|recipe| {
            observation.evidence.transport_established
                && !recipe.is_empty()
                && scope.shape != GREASE_HISTORY_SHAPE
                && recipes::compatible(scope)
        });
        let mut stored_multicut = previous_multicut;
        if result == Application {
            if let Some(r) = recipe {
                entry.recipe = Slot::valid(r);
            } else if let Some(previous) = entry.recipe.confirmed()
                && !fresh(entry.success_at, now)
            {
                // Успех без дескриптора сохраняет свежий рецепт. Просроченный
                // рецепт нельзя подтвердить заново без его собственных данных.
                entry.recipe = if (entry.rejected_target != observation.target
                    && entry.rejection_fresh(now))
                    || entry.client_strike.is_some_and(|strike| strike.fresh(now))
                {
                    Slot::veto(previous)
                } else {
                    Slot::EMPTY
                };
            }
            if let Some(r) = multicut {
                stored_multicut = r.with_veto(false);
            } else if !previous_multicut.is_empty() && !fresh(entry.success_at, now) {
                stored_multicut = if (entry.rejected_target != observation.target
                    && entry.rejection_fresh(now))
                    || entry.client_strike.is_some_and(|strike| strike.fresh(now))
                {
                    previous_multicut.with_veto(true)
                } else {
                    MultiCutOrder::EMPTY
                };
            }
        } else {
            // Этот отказ не должен заимствовать прежний успех без дескриптора.
            if let Some(r) = recipe
                && entry.recipe.confirmed() != Some(r)
            {
                entry.recipe = Slot::veto(r);
            }
            if let Some(r) = multicut
                && previous_multicut != r
            {
                stored_multicut = r.with_veto(true);
            }
        }
        match result {
            Application => {
                let ms = stored_ms;
                let probes = stored_probes;
                let success_was_fresh = entry.successes != 0 && fresh(entry.success_at, now);
                entry.record_cost(ms, probes, now);
                if !success_was_fresh && !fresh(entry.failure_at, now) {
                    entry.failures = 0;
                    entry.failure_at = 0;
                    entry.average_failure_ms = 0;
                }
                entry.success_at = now;
                if entry.rejected_target == observation.target {
                    entry.rejected_at = 0;
                    entry.rejected_streak = 0;
                }
            }
            Rejected => {
                let continuing =
                    entry.rejected_target == observation.target && entry.rejection_fresh(now);
                entry.rejected_streak = if continuing {
                    entry.rejected_streak.max(1).saturating_add(1)
                } else {
                    1
                };
                entry.rejected_at = now;
                entry.rejected_target = observation.target;
                let ms = stored_ms;
                if entry.failures == 0 || entry.average_failure_ms == 0 {
                    entry.average_failure_ms = ms;
                } else {
                    let weight = u32::from(entry.failures.min(3));
                    let total = weight + 1;
                    entry.average_failure_ms =
                        ((u32::from(entry.average_failure_ms) * weight + u32::from(ms) + total / 2)
                            / total) as u16;
                }
                entry.failures = entry.failures.saturating_add(1);
                entry.failure_at = now;
            }
            _ => unreachable!(),
        }
        let index = if let Some(index) = found {
            self.entries[index] = entry;
            index
        } else if self.entries.len() == CAPACITY {
            self.entries[eviction.0] = entry;
            d.evicted = d.evicted.saturating_add(1);
            eviction.0
        } else {
            if self.entries.capacity() == 0 {
                self.entries.reserve_exact(CAPACITY);
            }
            self.entries.push(entry);
            self.entries.len() - 1
        };
        for (peer, peer_won) in peer_updates {
            if peer == index {
                continue;
            }
            let comparison = &mut self.comparisons[peer];
            if peer_won {
                comparison.wins = comparison.wins.saturating_add(1);
            } else {
                comparison.losses = comparison.losses.saturating_add(1);
            }
            comparison.target = observation.target;
            comparison.compared_at = now;
        }
        if matches!(result, Application | Rejected) {
            let mut comparison = fresh_found
                .map(|index| self.comparisons[index])
                .unwrap_or_default();
            if comparison.target != observation.target {
                comparison = PeerComparison::default();
            }
            comparison.wins = comparison.wins.saturating_add(peer_wins);
            comparison.losses = comparison.losses.saturating_add(peer_losses);
            comparison.target = observation.target;
            comparison.measured_at = now;
            comparison.measured_ms = stored_ms;
            comparison.measured_probes = stored_probes;
            comparison.measured_result = if result == Application {
                COMPARISON_RESULT_APPLICATION
            } else {
                COMPARISON_RESULT_REJECTED
            };
            comparison.compared_at = now;
            self.comparisons[index] = comparison;
        }
        self.multicuts[index] = stored_multicut;
        if self.update_plan_parameters(index) {
            self.diagnostics.recipe.evicted = self.diagnostics.recipe.evicted.saturating_add(1);
        }
        self.dirty = true;
    }

    /// Добавляет многоразрезный дескриптор к уже записанной строке истории.
    /// Сам исход записывается прежним путём, поэтому успех и стоимость не
    /// учитываются дважды.
    pub fn attach_multicut_recipe(
        &mut self,
        scope: ProbeScope,
        plan: u64,
        program: u64,
        recipe: MultiCutOrder,
        rejected: bool,
    ) -> bool {
        if recipe.is_empty() || scope.shape == GREASE_HISTORY_SHAPE || !recipes::compatible(scope) {
            return false;
        }
        let Some(index) = self.entries.iter().position(|entry| {
            entry.scope == scope && entry.plan == plan && entry.program == program
        }) else {
            return false;
        };
        // Отказ по одной цели не запрещает тот же дескриптор для другой цели:
        // цель уже записана в `rejected_target` строки истории.
        if rejected
            && !self.multicuts[index].is_empty()
            && self.multicuts[index].with_veto(false) == recipe.with_veto(false)
        {
            return false;
        }
        self.multicuts[index] = recipe.with_veto(rejected);
        if self.update_plan_parameters(index) {
            self.diagnostics.recipe.evicted = self.diagnostics.recipe.evicted.saturating_add(1);
        }
        self.dirty = true;
        true
    }

    pub fn ranking(&self, scope: ProbeScope, target: u64, now: u64) -> Ranking {
        let mut ranking = Ranking::default();
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.scope != scope || !entry.fresh_success(now) {
                continue;
            }
            // Отказ только лишает нас дополнительного предпочтения той же цели и локального
            // маршрута. Это никогда не меняет права на участие или подтверждения каталога.
            if entry.rejected_here(target, now) {
                continue;
            }
            let comparison = self.comparisons.get(index).copied().unwrap_or_default();
            ranking.0.push((
                entry.plan,
                entry.program,
                evidence_rank(entry, &comparison, target, now),
            ));
        }
        ranking.0.sort_unstable_by_key(|entry| entry.0);
        ranking
    }

    pub fn note_ranked(&mut self, changed_first: bool) {
        self.diagnostics.ranked_searches = self.diagnostics.ranked_searches.saturating_add(1);
        self.diagnostics.changed_first = self
            .diagnostics
            .changed_first
            .saturating_add(u64::from(changed_first));
    }

    pub fn diagnostics(&self) -> Diagnostics {
        Diagnostics {
            records: self.entries.len(),
            client: self.client.diagnostics(),
            recipe: self.recipe_diagnostics(),
            ..self.diagnostics
        }
    }

    /// Все сохранённые строки истории, включая записи без рецепта и без
    /// текущего плана. Порядок остаётся ограниченным существующим capacity.
    pub fn history_snapshots(&self, now: u64) -> Vec<HistorySnapshot> {
        self.entries
            .iter()
            .map(|entry| HistorySnapshot {
                plan: entry.plan,
                program: entry.program,
                scope: entry.scope,
                successes: entry.successes,
                success_at: entry.success_at,
                rejected_at: entry.rejected_at,
                fresh: fresh(entry.success_at, now),
                rejection_fresh: entry.rejection_fresh(now),
                average_ms: entry.average_ms,
                average_probes: entry.average_probes,
                failures: entry.failures,
                average_failure_ms: entry.average_failure_ms,
                recipe: entry.recipe.get(),
                vetoed: entry.recipe.is_veto(),
                plan_model: entry.plan_model,
            })
            .collect()
    }
}

const MODELS_PREFIX: &str = "1:";
const COST_PREFIX: &str = "1:";

fn matches_recipe_model(recipe: PlanParameters, family: PlanFamily, tag: u16) -> bool {
    recipe.generated().is_none_or(|descriptor| {
        descriptor.family() == family
            && super::plan_model::decode_tag(tag).is_some_and(|model| model.family == family)
    })
}

/// Массив истории с необязательными полями первой строки. `pm` хранит теги
/// семейств, `cf` хранит дробные части стоимости. Старые читатели видят
/// прежний массив с целочисленными оценками.
const COMPARISON_PREFIX: &str = "r2c2:";
const COMPARISON_PREFIX_V1: &str = "r2c1:";
const COMPARISON_RECORD: usize = 30;
const COMPARISON_RECORD_V1: usize = 18;

fn encode_comparisons(entries: &[Entry], comparisons: &[PeerComparison]) -> Option<String> {
    let used = entries
        .iter()
        .zip(comparisons)
        .rposition(|(_, comparison)| comparison.compared_at != 0 || comparison.measured_at != 0)?
        + 1;
    let mut bytes = Vec::with_capacity(used * COMPARISON_RECORD);
    for comparison in &comparisons[..used] {
        bytes.push(comparison.wins);
        bytes.push(comparison.losses);
        bytes.extend_from_slice(&comparison.target.to_le_bytes());
        bytes.extend_from_slice(&comparison.measured_at.to_le_bytes());
        bytes.extend_from_slice(&comparison.compared_at.to_le_bytes());
        bytes.extend_from_slice(&comparison.measured_ms.to_le_bytes());
        bytes.push(comparison.measured_probes);
        bytes.push(comparison.measured_result & 3);
    }
    let mut text = String::with_capacity(COMPARISON_PREFIX.len() + bytes.len().div_ceil(3) * 4);
    text.push_str(COMPARISON_PREFIX);
    base64::engine::general_purpose::STANDARD.encode_string(&bytes, &mut text);
    Some(text)
}

fn apply_comparisons(entries: &[Entry], comparisons: &mut [PeerComparison], encoded: &str) -> bool {
    if let Some(data) = encoded.strip_prefix(COMPARISON_PREFIX) {
        let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(data) else {
            return false;
        };
        let (chunks, remainder) = bytes.as_chunks::<COMPARISON_RECORD>();
        if !remainder.is_empty() || chunks.len() > entries.len() || chunks.len() > CAPACITY {
            return false;
        }
        for (slot, chunk) in comparisons.iter_mut().zip(chunks) {
            let flags = chunk[29];
            let measured_result = flags & 3;
            if measured_result > COMPARISON_RESULT_REJECTED {
                return false;
            }
            *slot = PeerComparison {
                wins: chunk[0],
                losses: chunk[1],
                target: u64::from_le_bytes(chunk[2..10].try_into().unwrap()),
                measured_at: u64::from_le_bytes(chunk[10..18].try_into().unwrap()),
                compared_at: u64::from_le_bytes(chunk[18..26].try_into().unwrap()),
                measured_ms: u16::from_le_bytes(chunk[26..28].try_into().unwrap()),
                measured_probes: chunk[28],
                measured_result,
            };
        }
        return true;
    }
    let Some(data) = encoded.strip_prefix(COMPARISON_PREFIX_V1) else {
        return false;
    };
    let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(data) else {
        return false;
    };
    let (chunks, remainder) = bytes.as_chunks::<COMPARISON_RECORD_V1>();
    if !remainder.is_empty() || chunks.len() > entries.len() || chunks.len() > CAPACITY {
        return false;
    }
    for (slot, chunk) in comparisons.iter_mut().zip(chunks) {
        *slot = PeerComparison {
            wins: chunk[0],
            losses: chunk[1],
            target: u64::from_le_bytes(chunk[2..10].try_into().unwrap()),
            compared_at: u64::from_le_bytes(chunk[10..18].try_into().unwrap()),
            ..PeerComparison::default()
        };
    }
    true
}

struct Snapshot<'a> {
    entries: &'a [Entry],
    multicuts: &'a [MultiCutOrder],
    include_multicut: bool,
    include_comparison: bool,
    models: Option<String>,
    cost_fractions: Option<String>,
    generated: Option<String>,
    measured_overlap: Option<String>,
    grease: Option<String>,
    comparisons: Option<String>,
}

impl<'a> Snapshot<'a> {
    #[cfg(test)]
    fn new(entries: &'a [Entry]) -> Self {
        Self::with_multicuts(entries, &[])
    }

    #[cfg(test)]
    fn with_multicuts(entries: &'a [Entry], multicuts: &'a [MultiCutOrder]) -> Self {
        Self::with_comparisons(entries, multicuts, &[])
    }

    fn with_comparisons(
        entries: &'a [Entry],
        multicuts: &'a [MultiCutOrder],
        peer_comparisons: &'a [PeerComparison],
    ) -> Self {
        let [generated, measured_overlap, grease] = encode_generated(entries);
        Self {
            entries,
            multicuts,
            include_multicut: true,
            include_comparison: true,
            models: encode_models(entries),
            cost_fractions: encode_cost_fractions(entries),
            generated,
            measured_overlap,
            grease,
            comparisons: encode_comparisons(entries, peer_comparisons),
        }
    }

    fn persist(mut self, path: &Path) -> Result<(), CatalogError> {
        let write = |snapshot: &Self| {
            let mut limit_reached = false;
            let result = write_atomic(path, 1024, MAX_FILE_BYTES, true, |writer| {
                serde_json::to_writer(writer, snapshot).map_err(|error| {
                    limit_reached = error.io_error_kind() == Some(std::io::ErrorKind::FileTooLarge);
                    CatalogError::new(format!("write Discovery outcomes: {error}"))
                })
            });
            (result, limit_reached)
        };

        let (mut result, mut limit_reached) = write(&self);
        // При заполненном файле приоритет имеют строки истории и целые оценки.
        if limit_reached && self.cost_fractions.take().is_some() {
            (result, limit_reached) = write(&self);
        }
        // Парные сравнения — восстановимые данные: при нехватке места
        // сохраняем сначала строки истории, затем рецепты.
        if limit_reached && self.include_comparison && self.comparisons.take().is_some() {
            (result, limit_reached) = write(&self);
        }
        if limit_reached && self.include_comparison {
            self.include_comparison = false;
            (result, limit_reached) = write(&self);
        }
        // Многоразрезные подсказки — восстановимые данные. Если даже после
        // удаления дробных оценок снимок не помещается, снимаем их, а не
        // отказываемся загружать историю.
        if limit_reached && self.include_multicut {
            self.include_multicut = false;
            result = write(&self).0;
        }
        result
    }
}

impl Serialize for Snapshot<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut sequence = serializer.serialize_seq(Some(self.entries.len()))?;
        for (index, entry) in self.entries.iter().enumerate() {
            let r2v = self
                .multicuts
                .get(index)
                .filter(|recipe| !recipe.is_empty() && self.include_multicut);
            let cmp = (index == 0 && self.include_comparison)
                .then_some(self.comparisons.as_deref())
                .flatten();
            let metadata = index == 0
                && (self.models.is_some()
                    || self.cost_fractions.is_some()
                    || self.generated.is_some()
                    || self.measured_overlap.is_some()
                    || self.grease.is_some()
                    || cmp.is_some());
            if metadata || r2v.is_some() {
                sequence.serialize_element(&SnapshotEntry {
                    entry,
                    pm: (index == 0).then_some(self.models.as_deref()).flatten(),
                    cf: (index == 0)
                        .then_some(self.cost_fractions.as_deref())
                        .flatten(),
                    gr: (index == 0).then_some(self.generated.as_deref()).flatten(),
                    mo: (index == 0)
                        .then_some(self.measured_overlap.as_deref())
                        .flatten(),
                    gg: (index == 0).then_some(self.grease.as_deref()).flatten(),
                    cmp,
                    r2v,
                })?;
            } else {
                sequence.serialize_element(entry)?;
            }
        }
        sequence.end()
    }
}

#[derive(Serialize)]
struct SnapshotEntry<'a> {
    #[serde(flatten)]
    entry: &'a Entry,
    #[serde(skip_serializing_if = "Option::is_none")]
    pm: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cf: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gr: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mo: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gg: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cmp: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    r2v: Option<&'a MultiCutOrder>,
}

#[derive(Default, Deserialize)]
struct WireMetadata<'a> {
    #[serde(borrow)]
    pm: Option<&'a serde_json::value::RawValue>,
    #[serde(borrow)]
    cf: Option<&'a serde_json::value::RawValue>,
    #[serde(borrow)]
    gr: Option<&'a serde_json::value::RawValue>,
    #[serde(borrow)]
    mo: Option<&'a serde_json::value::RawValue>,
    #[serde(borrow)]
    gg: Option<&'a serde_json::value::RawValue>,
    #[serde(borrow)]
    cmp: Option<&'a serde_json::value::RawValue>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum GeneratedStore {
    Queue,
    MeasuredOverlap,
    Grease,
}

fn generated_store(
    scope: ProbeScope,
    recipe: super::generated_recipe::GeneratedRecipe,
) -> GeneratedStore {
    if scope.shape == GREASE_HISTORY_SHAPE {
        GeneratedStore::Grease
    } else if matches!(
        recipe,
        super::generated_recipe::GeneratedRecipe::MeasuredOverlap(_)
    ) {
        GeneratedStore::MeasuredOverlap
    } else {
        GeneratedStore::Queue
    }
}

fn encode_generated(entries: &[Entry]) -> [Option<String>; 3] {
    const RECORD_SIZE: usize = 9;
    let mut groups = [([0_u8; recipes::LIMIT * RECORD_SIZE], 0); 3];
    for (index, entry) in entries.iter().enumerate() {
        let Some(recipe) = entry.recipe.get().and_then(|recipe| recipe.generated()) else {
            continue;
        };
        let (bytes, used) = &mut groups[generated_store(entry.scope, recipe) as usize];
        if *used == bytes.len() {
            return [None, None, None];
        }
        bytes[*used] = index as u8 | (u8::from(entry.recipe.is_veto()) << 7);
        bytes[*used + 1..*used + RECORD_SIZE].copy_from_slice(&recipe.id().to_le_bytes());
        *used += RECORD_SIZE;
    }
    groups.map(|(bytes, used)| {
        (used != 0).then(|| base64::engine::general_purpose::STANDARD.encode(&bytes[..used]))
    })
}

fn apply_generated(entries: &mut [Entry], encoded: &str, store: GeneratedStore) -> bool {
    const RECORD_SIZE: usize = 9;
    let mut bytes = [0_u8; recipes::LIMIT * RECORD_SIZE + 2];
    let Ok(used) = base64::engine::general_purpose::STANDARD.decode_slice(encoded, &mut bytes)
    else {
        return false;
    };
    if used > recipes::LIMIT * RECORD_SIZE || used % RECORD_SIZE != 0 {
        return false;
    }
    let mut updated = [(0_u8, Slot::EMPTY); recipes::LIMIT];
    let mut seen = 0_u64;
    for (output, chunk) in updated
        .iter_mut()
        .zip(bytes[..used].chunks_exact(RECORD_SIZE))
    {
        let index = chunk[0] & 0x7f;
        let Some(entry) = entries
            .get(usize::from(index))
            .filter(|entry| entry.recipe.empty())
        else {
            return false;
        };
        let Some(decoded) = super::generated_recipe::GeneratedRecipe::from_id(u64::from_le_bytes(
            chunk[1..].try_into().unwrap(),
        )) else {
            return false;
        };
        let recipe = PlanParameters::from_generated(decoded);
        if seen & (1_u64 << index) != 0
            || generated_store(entry.scope, decoded) != store
            || !recipes::compatible_descriptor(entry.scope, recipe)
            || !matches_recipe_model(recipe, decoded.family(), entry.plan_model)
        {
            return false;
        }
        seen |= 1_u64 << index;
        *output = (
            index,
            if chunk[0] & 0x80 != 0 {
                Slot::veto(recipe)
            } else {
                Slot::valid(recipe)
            },
        );
    }
    for &(row, slot) in &updated[..used / RECORD_SIZE] {
        entries[usize::from(row)].recipe = slot;
    }
    true
}

fn encode_models(entries: &[Entry]) -> Option<String> {
    if !entries.iter().any(|entry| entry.plan_model != 0) {
        return None;
    }
    let mut bytes = Vec::with_capacity(entries.len() * 2);
    for entry in entries {
        bytes.extend_from_slice(&entry.plan_model.to_le_bytes());
    }
    let mut text = String::from(MODELS_PREFIX);
    base64::engine::general_purpose::STANDARD.encode_string(bytes, &mut text);
    Some(text)
}

fn apply_models(entries: &mut [Entry], encoded: &str) {
    let Some(data) = encoded.strip_prefix(MODELS_PREFIX) else {
        return;
    };
    let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(data) else {
        return;
    };
    if bytes.len() != entries.len() * 2 {
        return;
    }
    for (entry, chunk) in entries.iter_mut().zip(bytes.chunks_exact(2)) {
        entry.plan_model = u16::from_le_bytes([chunk[0], chunk[1]]);
    }
}

fn encode_cost_fractions(entries: &[Entry]) -> Option<String> {
    let used = entries.iter().rposition(|entry| entry.cost_fraction != 0)? + 1;
    let mut fractions = [0_u8; CAPACITY];
    for (fraction, entry) in fractions.iter_mut().zip(&entries[..used]) {
        *fraction = entry.cost_fraction;
    }
    let mut text = String::with_capacity(COST_PREFIX.len() + used.div_ceil(3) * 4);
    text.push_str(COST_PREFIX);
    base64::engine::general_purpose::STANDARD.encode_string(&fractions[..used], &mut text);
    Some(text)
}

fn apply_cost_fractions(entries: &mut [Entry], encoded: &str) {
    let Some(data) = encoded.strip_prefix(COST_PREFIX) else {
        return;
    };
    let mut fractions = [0_u8; CAPACITY + 2];
    let Ok(used) = base64::engine::general_purpose::STANDARD.decode_slice(data, &mut fractions)
    else {
        return;
    };
    if used > entries.len() {
        return;
    }
    for (entry, fraction) in entries.iter_mut().zip(fractions[..used].iter().copied()) {
        entry.cost_fraction = fraction;
    }
}

/// Ограничивает число строк при чтении, включая повреждённые снимки.
#[cfg(test)]
fn decode_snapshot(bytes: &[u8]) -> serde_json::Result<(Vec<Entry>, bool)> {
    decode_snapshot_with_multicuts(bytes).map(|(entries, _, invalid)| (entries, invalid))
}

#[cfg(test)]
fn decode_snapshot_with_multicuts(
    bytes: &[u8],
) -> serde_json::Result<(Vec<Entry>, Vec<MultiCutOrder>, bool)> {
    decode_snapshot_full(bytes).map(|(entries, multicuts, _, invalid_generated, _)| {
        (entries, multicuts, invalid_generated)
    })
}

type DecodedSnapshot = (
    Vec<Entry>,
    Vec<MultiCutOrder>,
    Vec<PeerComparison>,
    bool,
    bool,
);

fn decode_snapshot_full(bytes: &[u8]) -> serde_json::Result<DecodedSnapshot> {
    use serde::Deserializer;
    use serde::de::{Error, SeqAccess, Visitor};

    #[derive(Default, Deserialize)]
    struct WireR2v {
        #[serde(default, rename = "r2v")]
        r2v: MultiCutOrder,
    }

    struct Entries;

    impl<'de> Visitor<'de> for Entries {
        type Value = DecodedSnapshot;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(formatter, "at most {CAPACITY} Discovery outcomes")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            use serde_json::value::RawValue;
            let mut entries = Vec::new();
            let mut multicuts = Vec::new();
            let mut comparisons = Vec::new();
            let mut metadata = WireMetadata::default();
            while let Some(raw) = seq.next_element::<&'de RawValue>()? {
                if entries.len() == CAPACITY {
                    return Err(A::Error::invalid_length(CAPACITY + 1, &self));
                }
                let entry: Entry = serde_json::from_str(raw.get()).map_err(A::Error::custom)?;
                let r2v: WireR2v = serde_json::from_str(raw.get()).unwrap_or_default();
                if entries.is_empty() {
                    metadata = serde_json::from_str(raw.get()).unwrap_or_default();
                    entries.reserve_exact(CAPACITY);
                    multicuts.reserve_exact(CAPACITY);
                    comparisons.reserve_exact(CAPACITY);
                }
                entries.push(entry);
                multicuts.push(r2v.r2v);
                comparisons.push(PeerComparison::default());
            }
            if let Some(raw) = metadata.pm
                && let Ok(models) = serde_json::from_str::<String>(raw.get())
            {
                apply_models(&mut entries, &models);
            }
            let mut invalid_generated = false;
            for (raw, store) in [
                (metadata.gr, GeneratedStore::Queue),
                (metadata.mo, GeneratedStore::MeasuredOverlap),
                (metadata.gg, GeneratedStore::Grease),
            ] {
                invalid_generated |= raw.is_some_and(|raw| {
                    !serde_json::from_str::<&str>(raw.get())
                        .is_ok_and(|encoded| apply_generated(&mut entries, encoded, store))
                });
            }
            if let Some(raw) = metadata.cf
                && let Ok(fractions) = serde_json::from_str::<String>(raw.get())
            {
                apply_cost_fractions(&mut entries, &fractions);
            }
            let invalid_comparison =
                metadata
                    .cmp
                    .is_some_and(|raw| match serde_json::from_str::<&str>(raw.get()) {
                        Ok(encoded) => !apply_comparisons(&entries, &mut comparisons, encoded),
                        Err(_) => true,
                    });
            Ok((
                entries,
                multicuts,
                comparisons,
                invalid_generated,
                invalid_comparison,
            ))
        }
    }

    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    let entries = decoder.deserialize_seq(Entries)?;
    decoder.end()?;
    Ok(entries)
}

pub struct Persistence {
    path: PathBuf,
    last_write: Instant,
    load_error: Option<String>,
}

impl Persistence {
    pub fn snapshot_path(catalog: &Path, ipv6: Option<bool>) -> PathBuf {
        catalog.with_extension(match ipv6 {
            Some(false) => "outcomes4.json",
            Some(true) => "outcomes6.json",
            None => "outcomes.json",
        })
    }

    pub fn load(catalog: &Path, ipv6: Option<bool>, now: Instant) -> (Self, Outcomes) {
        let path = Self::snapshot_path(catalog, ipv6);
        let mut outcomes = Outcomes::default();
        let snapshot = match std::fs::File::open(&path) {
            Ok(file) => (|| {
                let mut bytes = Vec::new();
                file.take(MAX_FILE_BYTES + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|error| error.to_string())?;
                if bytes.len() as u64 > MAX_FILE_BYTES {
                    return Err("снимок опыта превышает допустимый размер".into());
                }
                decode_snapshot_full(&bytes)
                    .map(Some)
                    .map_err(|error| error.to_string())
            })(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.to_string()),
        };
        let load_error = match snapshot {
            Ok(Some((
                mut entries,
                mut multicuts,
                mut comparisons,
                invalid_generated,
                invalid_comparison,
            ))) => {
                // При неоднозначном запрете не восстанавливаем положительные подсказки.
                let invalid = entries
                    .iter()
                    .filter(|e| {
                        e.recipe == Slot::INVALID
                            || e.recipe.get().is_some_and(|recipe| {
                                !recipes::compatible_descriptor(e.scope, recipe)
                            })
                    })
                    .count();
                let invalid_multicut = entries
                    .iter()
                    .zip(&multicuts)
                    .filter(|(entry, recipe)| {
                        !recipe.is_empty()
                            && (entry.scope.shape == GREASE_HISTORY_SHAPE
                                || !recipes::compatible(entry.scope))
                    })
                    .count();
                let excess = entries
                    .iter()
                    .zip(&multicuts)
                    .filter(|(entry, recipe)| entry.recipe.get().is_some() || !recipe.is_empty())
                    .count()
                    > recipes::LIMIT;
                outcomes.diagnostics.recipe.invalid_descriptors =
                    invalid as u32 + invalid_multicut as u32 + u32::from(invalid_generated);
                outcomes.diagnostics.recipe.excess_snapshots = u32::from(excess);
                // Сортировка истории и параллельного массива подсказок должна
                // быть одинаковой, иначе рецепт переедет на чужую строку.
                let mut order: Vec<usize> = (0..entries.len()).collect();
                order.sort_unstable_by_key(|&index| std::cmp::Reverse(entries[index].recent()));
                let sorted_entries: Vec<_> = order.iter().map(|&index| entries[index]).collect();
                let sorted_multicuts: Vec<_> =
                    order.iter().map(|&index| multicuts[index]).collect();
                let sorted_comparisons: Vec<_> =
                    order.iter().map(|&index| comparisons[index]).collect();
                entries = sorted_entries;
                multicuts = sorted_multicuts;
                comparisons = sorted_comparisons;
                let mut kept = 0;
                let mut ambiguous = false;
                for i in 0..entries.len() {
                    let e = &entries[i];
                    if let Some(other) = entries[..kept]
                        .iter()
                        .zip(&multicuts[..kept])
                        .find(|(v, _)| (v.scope, v.plan, v.program) == (e.scope, e.plan, e.program))
                    {
                        ambiguous |= !e.recipe.empty()
                            || !other.0.recipe.empty()
                            || !multicuts[i].is_empty()
                            || !other.1.is_empty();
                    } else {
                        entries.swap(kept, i);
                        multicuts.swap(kept, i);
                        comparisons.swap(kept, i);
                        kept += 1;
                    }
                }
                let duplicates = entries.len() - kept;
                entries.truncate(kept);
                multicuts.truncate(kept);
                comparisons.truncate(kept);
                outcomes.diagnostics.recipe.duplicate_snapshots = u32::from(ambiguous);
                if invalid != 0 || invalid_multicut != 0 || excess || ambiguous {
                    for e in &mut entries {
                        e.recipe = Slot::EMPTY;
                    }
                    for recipe in &mut multicuts {
                        *recipe = MultiCutOrder::EMPTY;
                    }
                }
                outcomes.dirty = duplicates != 0
                    || invalid != 0
                    || invalid_multicut != 0
                    || invalid_generated
                    || invalid_comparison
                    || excess;
                outcomes.entries = entries;
                outcomes.comparisons = [PeerComparison::default(); CAPACITY];
                for (slot, comparison) in outcomes.comparisons.iter_mut().zip(comparisons) {
                    *slot = comparison;
                }
                outcomes.multicuts = [MultiCutOrder::EMPTY; CAPACITY];
                for (slot, recipe) in outcomes.multicuts.iter_mut().zip(multicuts) {
                    *slot = recipe;
                }
                outcomes.rebuild_recipe_index();
                None
            }
            Ok(None) => None,
            Err(error) => {
                outcomes.diagnostics.recipe.invalid_snapshots = 1;
                Some(error)
            }
        };
        (
            Self {
                path,
                last_write: now,
                load_error,
            },
            outcomes,
        )
    }

    pub fn next_deadline(&self, outcomes: &std::sync::Mutex<Outcomes>) -> Option<Instant> {
        let dirty = outcomes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .dirty;
        dirty.then(|| self.last_write + SAVE_INTERVAL)
    }

    pub fn save(
        &mut self,
        outcomes: &std::sync::Mutex<Outcomes>,
        now: Instant,
        wall: u64,
        shutdown: bool,
    ) -> Result<(), CatalogError> {
        if !shutdown && now.saturating_duration_since(self.last_write) < SAVE_INTERVAL {
            return Ok(());
        }
        self.last_write = now;
        let entries = {
            let mut outcomes = outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(error) = &self.load_error {
                if !outcomes.dirty {
                    return Ok(());
                }
                // Опыт этого запуска неполон без старого снимка. Сохраняем
                // его в памяти и не заменяем файл поверх ошибки чтения.
                outcomes.diagnostics.save_errors =
                    outcomes.diagnostics.save_errors.saturating_add(1);
                return Err(CatalogError::new(format!(
                    "не заменяю непрочитанный снимок опыта {}: {error}",
                    self.path.display()
                )));
            }
            let previous_len = outcomes.entries.len();
            let mut kept_entries = Vec::with_capacity(previous_len);
            let mut kept_multicuts = [MultiCutOrder::EMPTY; CAPACITY];
            let mut kept_comparisons = [PeerComparison::default(); CAPACITY];
            for (index, entry) in outcomes.entries.iter().enumerate() {
                let recent = entry.recent();
                if recent != 0 && wall.saturating_sub(recent) <= MAX_AGE {
                    let kept = kept_entries.len();
                    kept_multicuts[kept] = outcomes.multicuts[index];
                    kept_comparisons[kept] = outcomes.comparisons[index];
                    kept_entries.push(*entry);
                }
            }
            let removed = kept_entries.len() != previous_len;
            if removed {
                outcomes.entries = kept_entries;
                outcomes.multicuts = kept_multicuts;
                outcomes.comparisons = kept_comparisons;
                outcomes.rebuild_recipe_index();
            }
            if !removed && !outcomes.dirty {
                return Ok(());
            }
            outcomes.dirty = false;
            (
                outcomes.entries.clone(),
                outcomes.multicuts,
                outcomes.comparisons,
            )
        };
        let (entries, multicuts, comparisons) = entries;
        let result =
            Snapshot::with_comparisons(&entries, &multicuts, &comparisons[..entries.len()])
                .persist(&self.path);
        let mut outcomes = outcomes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if result.is_ok() {
            outcomes.diagnostics.saves = outcomes.diagnostics.saves.saturating_add(1);
        } else {
            outcomes.diagnostics.save_errors = outcomes.diagnostics.save_errors.saturating_add(1);
            outcomes.dirty = true;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) const SCOPE: ProbeScope = ProbeScope {
        path: [7; 16],
        port: 443,
        family: 4,
        shape: 1,
        profile: 1,
    };

    pub(super) fn observation(result: ResultKind) -> Observation {
        Observation {
            scope: Some(SCOPE),
            plan: plan_key("ready"),
            program: plan_key("ready program"),
            target: 1,
            evidence: Evidence::new(result, true, true),
            probes: 2,
            elapsed: Duration::from_millis(70),
        }
    }

    #[test]
    fn unverified_application_is_recorded_only_in_diagnostics() {
        let mut outcomes = Outcomes::default();
        Completion::new(observation(ResultKind::Application))
            .with_application_unverified(true)
            .commit(&mut outcomes, 50);
        assert!(outcomes.entries.is_empty());
        assert_eq!(outcomes.diagnostics.application, 1);
        assert_eq!(
            outcomes.diagnostics.last_result,
            Some(ResultKind::Application)
        );
        Completion::new(observation(ResultKind::Application)).commit(&mut outcomes, 51);
        assert_eq!(outcomes.entries.len(), 1);
        assert_eq!(outcomes.entries[0].successes, 1);
    }

    #[test]
    fn successful_cost_keeps_fraction_across_reload_and_ignores_other_outcomes() {
        let mut outcomes = Outcomes::default();
        let initial = observation(ResultKind::Application);
        let changed = Observation {
            probes: 3,
            elapsed: Duration::from_millis(73),
            ..initial
        };
        let tag = super::super::plan_model::PlanModel::tag_from_text(
            "proto tcp tls\nsplit hello_middle +0\n",
        );
        Completion::new(initial)
            .with_plan_model(tag)
            .commit(&mut outcomes, 50);
        let old = serde_json::to_vec(&Snapshot::new(&outcomes.entries)).unwrap();
        assert_eq!(decode_snapshot(&old).unwrap().0[0].cost_fraction, 0);
        Completion::new(changed).commit(&mut outcomes, 51);
        assert_eq!(outcomes.entries[0].average_probes, 3);
        assert_eq!(outcomes.entries[0].average_ms, 72);
        let bytes = serde_json::to_vec(&Snapshot::new(&outcomes.entries)).unwrap();
        assert_ne!(decode_snapshot(&bytes).unwrap().0[0].cost_fraction, 0);
        let mut damaged: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        damaged[0]["cf"] = serde_json::Value::Bool(true);
        let (recovered, _) = decode_snapshot(&serde_json::to_vec(&damaged).unwrap()).unwrap();
        assert_eq!(
            (recovered[0].plan_model, recovered[0].cost_fraction),
            (tag, 0)
        );
        outcomes.entries = decode_snapshot(&bytes).unwrap().0;
        Completion::new(changed).commit(&mut outcomes, 52);
        Completion::new(changed).commit(&mut outcomes, 53);
        let before = outcomes.entries[0];
        assert_eq!((before.average_probes, before.average_ms), (3, 72));
        for kind in [
            ResultKind::TransportAck,
            ResultKind::ProtocolResponse,
            ResultKind::Handshake,
            ResultKind::Rejected,
            ResultKind::TransportRejected,
            ResultKind::Unknown,
            ResultKind::LocalError,
            ResultKind::Cancelled,
        ] {
            Completion::new(Observation {
                evidence: Evidence::new(kind, true, true),
                probes: 255,
                elapsed: Duration::from_secs(65),
                ..initial
            })
            .commit(&mut outcomes, 54);
        }
        let after = outcomes.entries[0];
        assert_eq!(after.average_probes, before.average_probes);
        assert_eq!(after.average_ms, before.average_ms);
        assert_eq!(after.cost_fraction, before.cost_fraction);
        assert_eq!((after.successes, after.success_at), (4, 53));
        assert_eq!(after.rejected_at, 54);
        assert!(outcomes.ranking(SCOPE, initial.target, 54).is_empty());
        assert!(!outcomes.ranking(SCOPE, initial.target + 1, 54).is_empty());

        Completion::new(initial).commit(&mut outcomes, 54 + MAX_AGE);
        let fresh = outcomes.entries[0];
        assert_eq!(
            (fresh.successes, fresh.average_probes, fresh.average_ms),
            (1, 2, 70)
        );
        assert_eq!(fresh.cost_fraction, 0);
    }

    #[test]
    fn ranking_considers_canonical_and_raw_keys_in_either_order() {
        let id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let text = "r2o-plan 1 1\nid aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nproto tcp tls\n";
        let plan = plan_key(id);
        let canonical = program_key(text);
        let raw = plan_key(text);
        assert_ne!(canonical, raw);
        let mut entries = vec![(plan, canonical, 50), (plan, raw, 60), (plan, !raw, 90)];
        for _ in 0..2 {
            assert_eq!(Ranking(entries.clone()).for_plan(id, text), 60);
            entries.reverse();
        }
        assert_eq!(
            Ranking(vec![(plan, canonical, 60), (plan, raw, 50)]).for_plan(id, text),
            60
        );
    }

    #[test]
    fn plan_families_and_missing_recipe_reasons_are_diagnosed() {
        assert_eq!(
            PlanFamily::classify(
                "r2o-plan 1 5\nproto tcp tls\nsplit payload_start +10\norder forward\n"
            ),
            PlanFamily::MeasuredSplit
        );
        assert_eq!(
            PlanFamily::classify(
                "r2o-plan 1 5\nproto tcp tls\nsplit sni_middle +0\norder forward\n"
            ),
            PlanFamily::MeasuredSplit
        );
        assert_eq!(
            PlanFamily::classify(
                "r2o-plan 1 5\nproto tcp tls\nscope 198.51.100.1:443 example.com\nsplit payload_start +10\norder 1,3,2\n"
            ),
            PlanFamily::TcpOrder
        );
        assert_eq!(
            PlanFamily::classify("r2o-plan 1 1\nproto udp quic\nquicsplit -10\n"),
            PlanFamily::Quic
        );
        assert_eq!(
            PlanFamily::classify(
                "r2o-plan 1 1\nproto tcp unknown\nsplit payload_start +10\norder forward\n"
            ),
            PlanFamily::Raw
        );
        assert_eq!(
            PlanFamily::classify(
                "r2o-plan 1 5\nproto tcp tls\npayload-pad64 2 172 15\nseqovl payload=2 poison=0\norder forward\n"
            ),
            PlanFamily::Composite
        );
        assert!(PlanFamily::MeasuredSplit.supports_recipe());
        assert!(PlanFamily::TcpOrder.supports_recipe());
        assert!(PlanFamily::Composite.supports_recipe());

        let mut outcomes = Outcomes::default();
        Completion::new(Observation {
            plan: plan_key("pad64"),
            program: plan_key("pad64 program"),
            ..observation(ResultKind::Application)
        })
        .with_family(PlanFamily::Pad64)
        .commit(&mut outcomes, 50);
        let d = outcomes.diagnostics();
        assert_eq!(d.families.get(PlanFamily::Pad64).application, 1);
        assert_eq!(d.last_family, PlanFamily::Pad64);
        assert_eq!(d.last_result, Some(ResultKind::Application));
        assert_eq!(d.last_recipe_skip, Some(RecipeSkip::UnsupportedFamily));

        Completion::new(Observation {
            plan: plan_key("measured"),
            program: plan_key("measured program"),
            ..observation(ResultKind::Application)
        })
        .with_family(PlanFamily::MeasuredSplit)
        .commit(&mut outcomes, 51);
        let d = outcomes.diagnostics();
        assert_eq!(d.families.get(PlanFamily::MeasuredSplit).application, 1);
        assert_eq!(d.last_recipe_skip, Some(RecipeSkip::InvalidDescriptor));

        outcomes.record_session(
            PlanFamily::Raw,
            Evidence::new(ResultKind::TransportAck, true, true),
            1,
        );
        assert_eq!(
            outcomes.diagnostics().last_result,
            Some(ResultKind::TransportAck)
        );
        assert_eq!(outcomes.diagnostics().handshake, 0);
        outcomes.record_session(
            PlanFamily::Quic,
            Evidence::new(ResultKind::ProtocolResponse, true, true),
            0,
        );
        let d = serde_json::to_value(outcomes.diagnostics()).unwrap();
        assert_eq!(d["families"]["raw"]["transport_established"], 1);
        assert_eq!(d["families"]["raw"]["protocol_response"], 0);
        assert_eq!(d["families"]["quic"]["protocol_response"], 1);
        assert_eq!(d["families"]["quic"]["application"], 0);
        assert!(d["families"].get("dns").is_none());
    }

    #[test]
    fn program_identity_ignores_the_catalog_plan_id() {
        let first = "r2o-plan 1 5\nid aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nproto tcp tls\nsplit payload_start +10\n";
        let second = "r2o-plan 1 5\nid bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\nproto tcp tls\nsplit payload_start +10\n";
        assert_eq!(program_key(first), program_key(second));
        assert_ne!(
            plan_key("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            plan_key("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
    }

    #[test]
    fn streamed_program_keys_match_persisted_keys() {
        let lf = "r2o-plan 1 5\nid abcd0123456789efabcd0123456789ef\nproto tcp tls\n# r2o-plan";
        for text in [
            lf.into(),
            format!("{lf}\n\n"),
            format!("\n{}\r\n", lf.replace('\n', "\r\n")),
            lf.replacen("r2o-plan", "r2o-plan", 1),
            format!("{lf}\nid 00000000000000000000000000000000"),
            "id invalid\nproto tcp tls".into(),
            "proto tcp tls\n".into(),
        ] {
            let saved = super::super::canonical_plan_text(&text);
            assert_eq!(
                program_key(&text),
                plan_key(saved.as_deref().unwrap_or(&text)),
                "{text:?}",
            );
        }
    }

    #[test]
    fn successful_descriptor_without_compatible_scope_is_counted_as_skipped() {
        let recipe = serde_json::from_str("\"0102010000000000\"").unwrap();
        let mut outcomes = Outcomes::default();
        for scope in [
            None,
            Some(ProbeScope {
                profile: 0,
                ..SCOPE
            }),
        ] {
            Completion::new(Observation {
                scope,
                ..observation(ResultKind::Application)
            })
            .with_family(PlanFamily::MeasuredSplit)
            .with_recipe(Some(recipe))
            .commit(&mut outcomes, 50);
        }
        let d = outcomes.diagnostics();
        assert_eq!(d.recipe_skipped.inapplicable_scope, 2);
        assert_eq!(
            d.last_found_recipe_skip,
            Some(RecipeSkip::InapplicableScope)
        );
        assert!(!outcomes.has_recipes());
    }

    #[test]
    fn legacy_program_hash_is_migrated_without_a_second_row() {
        let text = "r2o-plan 1 5\nid aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nproto tcp tls\nsplit payload_start +10\n";
        let canonical = program_key(text);
        let legacy = plan_key(text);
        assert_ne!(canonical, legacy);
        let mut outcomes = Outcomes::default();
        Completion::new(Observation {
            program: legacy,
            ..observation(ResultKind::Application)
        })
        .commit(&mut outcomes, 50);
        Completion::new(Observation {
            program: canonical,
            ..observation(ResultKind::Application)
        })
        .with_program_legacy(Some(legacy))
        .commit(&mut outcomes, 51);
        assert_eq!(outcomes.entries.len(), 1);
        assert_eq!(outcomes.entries[0].program, canonical);
        assert_eq!(outcomes.entries[0].successes, 2);
        assert!(outcomes.ranking(SCOPE, 1, 52).for_plan("ready", text) > 0);
    }

    #[test]
    fn plan_model_tag_is_optional_and_survives_older_rows_without_migration() {
        use crate::discovery::plan_model::PlanModel;

        let text =
            "r2o-plan 1 5\nproto tcp tls\npayload-pad64 1 3128 15\nfake payload=1 poison=1\n";
        let tag = PlanModel::tag_from_text(text);
        assert_ne!(tag, 0);

        let mut outcomes = Outcomes::default();
        Completion::new(observation(ResultKind::Application)).commit(&mut outcomes, 50);
        let old = serde_json::to_string(&Snapshot::new(&outcomes.entries)).unwrap();
        assert!(
            !old.contains("plan_model"),
            "zero tag must stay hidden: {old}"
        );
        assert!(
            !old.contains("\"pm\""),
            "empty sidecar must stay hidden: {old}"
        );
        assert_eq!(decode_snapshot(old.as_bytes()).unwrap().0[0].plan_model, 0);

        Completion::new(observation(ResultKind::Application))
            .with_plan_model(tag)
            .commit(&mut outcomes, 51);
        assert_eq!(outcomes.entries.len(), 1);
        assert_eq!(outcomes.entries[0].plan_model, tag);
        assert_eq!(outcomes.history_snapshots(51)[0].plan_model, tag);

        // Терминальное событие без тега не должно стирать уже записанный
        // компактный признак семейства.
        Completion::new(observation(ResultKind::Application)).commit(&mut outcomes, 52);
        assert_eq!(outcomes.entries[0].plan_model, tag);
        let new = serde_json::to_string(&Snapshot::new(&outcomes.entries)).unwrap();
        assert!(new.contains(&format!("\"pm\":\"{MODELS_PREFIX}")), "{new}");
        assert_eq!(
            decode_snapshot(new.as_bytes()).unwrap().0[0].plan_model,
            tag
        );

        // Старый читатель не знает поле pm и должен по-прежнему разобрать
        // строку, просто без компактного тега.
        let rows: serde_json::Value = serde_json::from_str(&new).unwrap();
        let old_reader: Entry = serde_json::from_value(rows[0].clone()).unwrap();
        assert_eq!(old_reader.plan_model, 0);
    }

    #[test]
    fn malformed_or_unknown_model_sidecar_is_ignored() {
        let mut outcomes = Outcomes::default();
        Completion::new(observation(ResultKind::Application)).commit(&mut outcomes, 50);
        let mut entries = outcomes.entries.clone();
        apply_models(&mut entries, "2:AAAA");
        assert_eq!(entries[0].plan_model, 0);
        apply_models(&mut entries, "1:not-base64");
        assert_eq!(entries[0].plan_model, 0);
        apply_models(&mut entries, "1:AAAA");
        assert_eq!(entries[0].plan_model, 0);
    }

    #[test]
    fn history_snapshots_include_rows_without_recipes_or_current_plans() {
        let mut outcomes = Outcomes::default();
        Completion::new(Observation {
            plan: plan_key("removed"),
            program: plan_key("removed program"),
            ..observation(ResultKind::Application)
        })
        .with_plan_model(crate::discovery::plan_model::PlanModel::tag_from_text(
            "r2o-plan 1 10\nproto udp quic\nquicsplit 1\n",
        ))
        .commit(&mut outcomes, 50);
        Completion::new(observation(ResultKind::Rejected)).commit(&mut outcomes, 51);

        let snapshots = outcomes.history_snapshots(52);
        assert_eq!(snapshots.len(), 2);
        assert!(
            snapshots
                .iter()
                .any(|snapshot| snapshot.plan == plan_key("removed")
                    && snapshot.plan_model != 0
                    && snapshot.recipe.is_none())
        );
        assert!(snapshots.iter().any(|snapshot| snapshot.successes == 0
            && snapshot.rejection_fresh
            && snapshot.recipe.is_none()));
        assert_eq!(outcomes.diagnostics().recipe.records, 0);
    }

    #[test]
    fn a_later_application_without_recipe_keeps_the_existing_descriptor() {
        let mut outcomes = Outcomes::default();
        let recipe: PlanParameters = serde_json::from_str("\"010203ffff00ea60\"").unwrap();
        Completion::new(observation(ResultKind::Application))
            .with_recipe(Some(recipe))
            .commit(&mut outcomes, 50);
        // Тот же план и область, но ClientHello/дескриптор в этот раз
        // недоступны: успех обязан сохранить ранее подтверждённый рецепт.
        Completion::new(observation(ResultKind::Application)).commit(&mut outcomes, 51);

        assert_eq!(outcomes.diagnostics().recipe.records, 1);
        assert_eq!(outcomes.preferred_recipe(Some(SCOPE), 1, 52), Ok(recipe));
    }

    #[test]
    fn transport_rejection_is_not_an_application_rejection_or_history_row() {
        let mut outcomes = Outcomes::default();
        Completion::new(observation(ResultKind::TransportRejected)).commit(&mut outcomes, 50);
        let diagnostics = outcomes.diagnostics();
        assert_eq!(diagnostics.transport_rejected, 1);
        assert_eq!(diagnostics.rejected, 0);
        assert_eq!(diagnostics.records, 0);
        assert_eq!(diagnostics.last_result, Some(ResultKind::TransportRejected));
    }

    #[test]
    fn only_terminal_authenticated_outcomes_can_supply_a_preference() {
        let mut outcomes = Outcomes::default();
        for result in [
            ResultKind::Cancelled,
            ResultKind::LocalError,
            ResultKind::Unknown,
            ResultKind::Handshake,
            ResultKind::TransportAck,
            ResultKind::ProtocolResponse,
            ResultKind::TransportRejected,
        ] {
            Completion::new(observation(result)).commit(&mut outcomes, 50);
        }
        let good = observation(ResultKind::Application);
        Completion::new(Observation {
            scope: None,
            ..good
        })
        .commit(&mut outcomes, 50);
        Completion::new(Observation {
            evidence: Evidence {
                applied: false,
                ..good.evidence
            },
            ..good
        })
        .commit(&mut outcomes, 50);
        assert_eq!(outcomes.diagnostics().records, 0);
        let mut completion = Completion::new(good);
        completion.commit(&mut outcomes, 51);
        completion.commit(&mut outcomes, 52);
        assert_eq!(outcomes.entries[0].successes, 1);
        assert_eq!(outcomes.diagnostics().application, 3);
        assert!(
            outcomes
                .ranking(SCOPE, 2, 52)
                .for_plan("ready", "ready program")
                > 0
        );
        assert!(
            outcomes
                .ranking(
                    ProbeScope {
                        path: [8; 16],
                        ..SCOPE
                    },
                    2,
                    52
                )
                .is_empty()
        );
        assert!(outcomes.ranking(SCOPE, 2, 52 + MAX_AGE).is_empty());
        Completion::new(observation(ResultKind::Rejected)).commit(&mut outcomes, 55);
        assert_eq!(
            outcomes
                .ranking(SCOPE, 1, 55)
                .for_plan("ready", "ready program"),
            0
        );
        assert!(
            outcomes
                .ranking(SCOPE, 2, 55)
                .for_plan("ready", "ready program")
                > 0
        );
    }

    #[test]
    fn another_targets_success_keeps_a_fresh_rejection_in_effect() {
        let mut outcomes = Outcomes::default();
        let app_a = observation(ResultKind::Application);
        let app_b = Observation { target: 2, ..app_a };
        let rank = |outcomes: &Outcomes, target, now| {
            outcomes
                .ranking(SCOPE, target, now)
                .for_plan("ready", "ready program")
        };

        Completion::new(app_a).commit(&mut outcomes, 50);
        Completion::new(Observation {
            evidence: Evidence {
                result: ResultKind::Rejected,
                ..app_b.evidence
            },
            ..app_b
        })
        .commit(&mut outcomes, 51);
        Completion::new(app_a).commit(&mut outcomes, 53);

        assert_eq!(rank(&outcomes, 2, 53), 0);
        assert!(rank(&outcomes, 1, 53) > 0);
        assert!(rank(&outcomes, 3, 53) > 0);
        assert!(rank(&outcomes, 2, 51 + MAX_AGE + 1) > 0);

        Completion::new(app_b).commit(&mut outcomes, 54);
        assert!(rank(&outcomes, 2, 54) > 0);
    }

    fn ready_rank(outcomes: &Outcomes, target: u64, now: u64) -> u32 {
        outcomes
            .ranking(SCOPE, target, now)
            .for_plan("ready", "ready program")
    }

    fn commit_ready(
        outcomes: &mut Outcomes,
        result: ResultKind,
        target: u64,
        probes: usize,
        elapsed_ms: u64,
        now: u64,
    ) {
        Completion::new(Observation {
            target,
            probes,
            elapsed: Duration::from_millis(elapsed_ms),
            evidence: Evidence::new(result, true, true),
            ..observation(result)
        })
        .commit(outcomes, now);
    }

    #[test]
    fn ranking_uses_probability_failure_cost_and_probe_cost() {
        let mut base = Outcomes::default();
        for now in 100..104 {
            commit_ready(&mut base, ResultKind::Application, 1, 1, 20, now);
        }
        let baseline = ready_rank(&base, 3, 104);
        assert!(baseline >= REPEATED_EVIDENCE_RANK);

        let mut failing_fast = Outcomes::default();
        for now in 100..104 {
            commit_ready(&mut failing_fast, ResultKind::Application, 1, 1, 20, now);
        }
        commit_ready(&mut failing_fast, ResultKind::Rejected, 2, 1, 100, 104);
        let fast_failure = ready_rank(&failing_fast, 3, 104);
        assert!(fast_failure < baseline);
        assert!(fast_failure >= REPEATED_EVIDENCE_RANK);

        let mut failing_slow = Outcomes::default();
        for now in 100..104 {
            commit_ready(&mut failing_slow, ResultKind::Application, 1, 1, 20, now);
        }
        commit_ready(&mut failing_slow, ResultKind::Rejected, 2, 1, 1_500, 104);
        let slow_failure = ready_rank(&failing_slow, 3, 104);
        assert!(slow_failure < fast_failure);

        let mut probes_heavy = Outcomes::default();
        for now in 100..104 {
            commit_ready(&mut probes_heavy, ResultKind::Application, 1, 6, 20, now);
        }
        let heavy = ready_rank(&probes_heavy, 3, 104);
        assert!(heavy < baseline);
        assert!(heavy >= REPEATED_EVIDENCE_RANK);

        let mut half = Outcomes::default();
        for now in 100..102 {
            commit_ready(&mut half, ResultKind::Application, 1, 1, 20, now);
        }
        commit_ready(&mut half, ResultKind::Rejected, 2, 1, 100, 102);
        assert!(ready_rank(&half, 3, 102) >= REPEATED_EVIDENCE_RANK);
        for now in 103..106 {
            commit_ready(&mut half, ResultKind::Rejected, 2, 1, 100, now);
        }
        // Две удачи и три отказа дают вероятность ниже порога: план больше не
        // получает сильный повторный приоритет, но остаётся слабым кандидатом.
        assert_eq!(outcomes_failures(&half), 4);
        let weak = ready_rank(&half, 3, 106);
        assert!(weak > 0);
        assert!(weak < REPEATED_EVIDENCE_RANK);
    }

    fn outcomes_failures(outcomes: &Outcomes) -> u16 {
        outcomes.entries[0].failures
    }

    #[test]
    fn expected_time_decays_old_failures_and_old_successes() {
        let entry = Entry {
            scope: SCOPE,
            plan: 1,
            program: 2,
            successes: 4,
            success_at: 1_000_000,
            average_ms: 100,
            average_probes: 1,
            cost_fraction: 0,
            plan_model: 0,
            rejected_at: 0,
            rejected_target: 0,
            failures: 1,
            failure_at: 1_000_000 - 4 * DAY,
            average_failure_ms: 1_000,
            rejected_streak: 0,
            client_strike: None,
            recipe: Slot::EMPTY,
        };
        let stale_failure =
            expected_success_time_ms(&entry, entry.success_at).expect("свежий успех");
        let recent_failure = Entry {
            failure_at: entry.success_at - 60,
            ..entry
        };
        let with_failure =
            expected_success_time_ms(&recent_failure, entry.success_at).expect("свежий успех");
        assert!(stale_failure < with_failure);

        let aged_success = expected_success_time_ms(&entry, entry.success_at + 4 * DAY);
        assert!(
            aged_success.is_none() || aged_success > Some(stale_failure),
            "старый успех не может оцениваться лучше свежего"
        );
    }

    #[test]
    fn comparative_evidence_in_same_conditions_changes_rank_and_ignores_other_targets() {
        let entry = |id: &str, program: &str| Entry {
            scope: SCOPE,
            plan: plan_key(id),
            program: plan_key(program),
            successes: 4,
            success_at: 100,
            average_ms: 50,
            average_probes: 1,
            cost_fraction: 0,
            plan_model: 0,
            rejected_at: 0,
            rejected_target: 0,
            failures: 0,
            failure_at: 0,
            average_failure_ms: 0,
            rejected_streak: 0,
            client_strike: None,
            recipe: Slot::EMPTY,
        };
        let mut comparisons = [PeerComparison::default(); CAPACITY];
        comparisons[0] = PeerComparison {
            wins: 3,
            losses: 1,
            target: 7,
            compared_at: 100,
            ..PeerComparison::default()
        };
        comparisons[1] = PeerComparison {
            wins: 1,
            losses: 3,
            target: 7,
            compared_at: 100,
            ..PeerComparison::default()
        };
        let outcomes = Outcomes {
            entries: vec![entry("plan-a", "program-a"), entry("plan-b", "program-b")],
            comparisons,
            ..Default::default()
        };
        let ranking = outcomes.ranking(SCOPE, 7, 100);
        let rank_a = ranking.for_plan("plan-a", "program-a");
        let rank_b = ranking.for_plan("plan-b", "program-b");
        assert!(
            rank_a > rank_b,
            "победитель сравнений выше: {rank_a} vs {rank_b}"
        );

        // На другой цели парные сравнения не применяются: одинаковая
        // собственная статистика даёт одинаковый ранг.
        let other_target = outcomes.ranking(SCOPE, 8, 100);
        assert_eq!(
            other_target.for_plan("plan-a", "program-a"),
            other_target.for_plan("plan-b", "program-b")
        );
        // Давние сравнения затухают до нуля и не штрафуют бессрочно.
        assert_eq!(
            effective_peer_stats(&outcomes.comparisons[0], 7, 100 + MAX_AGE + 1),
            (0, 0)
        );
        assert!(comparison_time_adjustment(&outcomes.comparisons[0], 7, 100).is_some());
        assert!(comparison_time_adjustment(&outcomes.comparisons[0], 8, 100).is_none());
    }

    #[test]
    fn comparative_learning_records_confirmed_outcomes_and_ignores_errors() {
        let obs_a = Observation {
            plan: plan_key("plan-a"),
            program: plan_key("program-a"),
            target: 9,
            elapsed: Duration::from_millis(20),
            probes: 1,
            ..observation(ResultKind::Application)
        };
        let obs_b = Observation {
            plan: plan_key("plan-b"),
            program: plan_key("program-b"),
            target: 9,
            elapsed: Duration::from_millis(100),
            probes: 1,
            ..observation(ResultKind::Application)
        };
        let mut outcomes = Outcomes::default();
        Completion::new(obs_a).commit(&mut outcomes, 100);
        Completion::new(obs_b).commit(&mut outcomes, 101);
        let index_a = outcomes
            .entries
            .iter()
            .position(|entry| entry.plan == plan_key("plan-a"))
            .unwrap();
        let index_b = outcomes
            .entries
            .iter()
            .position(|entry| entry.plan == plan_key("plan-b"))
            .unwrap();
        assert_eq!(outcomes.comparisons[index_a].wins, 1);
        assert_eq!(outcomes.comparisons[index_a].losses, 0);
        assert_eq!(outcomes.comparisons[index_b].wins, 0);
        assert_eq!(outcomes.comparisons[index_b].losses, 1);
        let before = outcomes.comparisons;

        for result in [
            ResultKind::Handshake,
            ResultKind::TransportAck,
            ResultKind::ProtocolResponse,
            ResultKind::TransportRejected,
            ResultKind::Unknown,
            ResultKind::LocalError,
            ResultKind::Cancelled,
        ] {
            let observation = Observation {
                plan: obs_b.plan,
                program: obs_b.program,
                target: 9,
                probes: 1,
                elapsed: Duration::from_millis(1),
                evidence: Evidence::new(result, true, true),
                ..obs_b
            };
            Completion::new(observation)
                .with_failure_class(Some(FailureClass::ServerFailure))
                .commit(&mut outcomes, 102);
        }
        assert_eq!(outcomes.comparisons, before);

        let other = Observation {
            plan: plan_key("plan-c"),
            program: plan_key("program-c"),
            target: 10,
            elapsed: Duration::from_millis(5),
            probes: 1,
            ..obs_a
        };
        Completion::new(other).commit(&mut outcomes, 103);
        let index_c = outcomes
            .entries
            .iter()
            .position(|entry| entry.plan == plan_key("plan-c"))
            .unwrap();
        assert_eq!(
            outcomes.comparisons[index_c].wins + outcomes.comparisons[index_c].losses,
            0
        );
        assert_eq!(outcomes.comparisons[index_a], before[index_a]);

        let rejected = Observation {
            plan: plan_key("plan-d"),
            program: plan_key("program-d"),
            target: 9,
            probes: 1,
            elapsed: Duration::from_millis(40),
            evidence: Evidence::new(ResultKind::Rejected, true, true),
            ..obs_a
        };
        Completion::new(rejected).commit(&mut outcomes, 104);
        let index_d = outcomes
            .entries
            .iter()
            .position(|entry| entry.plan == plan_key("plan-d"))
            .unwrap();
        assert_eq!(outcomes.comparisons[index_d].wins, 0);
        assert_eq!(outcomes.comparisons[index_d].losses, 2);
        assert_eq!(outcomes.comparisons[index_a].wins, before[index_a].wins + 1);
        assert_eq!(outcomes.comparisons[index_b].wins, before[index_b].wins + 1);
    }

    #[test]
    fn comparative_evidence_survives_snapshot_and_old_rows_without_it() {
        let obs_a = Observation {
            plan: plan_key("plan-a"),
            program: plan_key("program-a"),
            target: 7,
            elapsed: Duration::from_millis(20),
            probes: 1,
            ..observation(ResultKind::Application)
        };
        let obs_b = Observation {
            plan: plan_key("plan-b"),
            program: plan_key("program-b"),
            target: 7,
            elapsed: Duration::from_millis(100),
            probes: 1,
            ..observation(ResultKind::Application)
        };
        let mut outcomes = Outcomes::default();
        Completion::new(obs_a).commit(&mut outcomes, 100);
        Completion::new(obs_b).commit(&mut outcomes, 101);
        let entries = outcomes.entries.clone();
        let comparisons = &outcomes.comparisons[..entries.len()];
        let bytes = serde_json::to_vec(&Snapshot::with_comparisons(
            &entries,
            &outcomes.multicuts,
            comparisons,
        ))
        .unwrap();
        assert!(bytes.len() < MAX_FILE_BYTES as usize);
        let (decoded_entries, _, decoded_comparisons, invalid_generated, invalid_comparison) =
            decode_snapshot_full(&bytes).unwrap();
        assert_eq!(decoded_entries.len(), entries.len());
        assert!(!invalid_generated);
        assert!(!invalid_comparison);
        assert_eq!(&decoded_comparisons[..entries.len()], comparisons);

        let old = serde_json::to_vec(&Snapshot::new(&entries)).unwrap();
        let (_, _, old_comparisons, _, invalid) = decode_snapshot_full(&old).unwrap();
        assert!(!invalid);
        assert!(
            old_comparisons
                .iter()
                .all(|comparison| *comparison == PeerComparison::default())
        );

        let mut damaged: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        damaged[0]["cmp"] = serde_json::Value::String("r2c1:!!!".into());
        let damaged = serde_json::to_vec(&damaged).unwrap();
        let (_, _, _, invalid_generated, invalid_comparison) =
            decode_snapshot_full(&damaged).unwrap();
        assert!(!invalid_generated);
        assert!(invalid_comparison);
    }

    #[test]
    fn comparison_measurement_and_comparison_times_are_separate() {
        let a = Observation {
            plan: plan_key("plan-a"),
            program: plan_key("program-a"),
            target: 9,
            elapsed: Duration::from_millis(20),
            probes: 1,
            ..observation(ResultKind::Application)
        };
        let b = Observation {
            plan: plan_key("plan-b"),
            program: plan_key("program-b"),
            target: 9,
            elapsed: Duration::from_millis(100),
            probes: 1,
            ..a
        };
        let c = Observation {
            plan: plan_key("plan-c"),
            program: plan_key("program-c"),
            target: 9,
            elapsed: Duration::from_millis(30),
            probes: 1,
            ..a
        };
        let mut outcomes = Outcomes::default();
        Completion::new(a).commit(&mut outcomes, 100);
        Completion::new(b).commit(&mut outcomes, 101);
        Completion::new(c).commit(&mut outcomes, 102);
        let index_a = outcomes
            .entries
            .iter()
            .position(|entry| entry.plan == plan_key("plan-a"))
            .unwrap();
        let index_b = outcomes
            .entries
            .iter()
            .position(|entry| entry.plan == plan_key("plan-b"))
            .unwrap();
        let comparison_a = outcomes.comparisons[index_a];
        let comparison_b = outcomes.comparisons[index_b];
        assert_eq!(comparison_a.wins, 2);
        assert_eq!(comparison_b.losses, 2);
        assert_eq!(comparison_a.measured_at, 100);
        assert_eq!(comparison_a.compared_at, 102);
        assert_eq!(comparison_b.measured_at, 101);
        assert_eq!(comparison_b.compared_at, 102);

        // После истечения срока реального измерения отметка сравнения не
        // продлевает актуальность остатков парных побед/поражений.
        let stale = PeerComparison {
            wins: 8,
            losses: 0,
            target: 7,
            measured_at: 100,
            measured_ms: 20,
            measured_probes: 1,
            measured_result: super::COMPARISON_RESULT_APPLICATION,
            compared_at: 100 + MAX_AGE,
        };
        let expired_at = 100 + MAX_AGE + 1;
        assert_eq!(effective_peer_stats(&stale, 7, expired_at), (0, 0));
        assert!(comparison_time_adjustment(&stale, 7, expired_at).is_none());
        let (wins, losses) = effective_peer_stats(&stale, 7, stale.compared_at);
        assert!(wins > 0 && losses == 0);
    }

    #[test]
    fn repeated_measurement_does_not_recount_older_peer_data() {
        let a = Observation {
            plan: plan_key("plan-a"),
            program: plan_key("program-a"),
            target: 9,
            elapsed: Duration::from_millis(20),
            probes: 1,
            ..observation(ResultKind::Application)
        };
        let b = Observation {
            plan: plan_key("plan-b"),
            program: plan_key("program-b"),
            target: 9,
            elapsed: Duration::from_millis(100),
            probes: 1,
            ..a
        };
        let mut outcomes = Outcomes::default();
        Completion::new(a).commit(&mut outcomes, 100);
        Completion::new(b).commit(&mut outcomes, 101);
        let index_a = outcomes
            .entries
            .iter()
            .position(|entry| entry.plan == plan_key("plan-a"))
            .unwrap();
        let index_b = outcomes
            .entries
            .iter()
            .position(|entry| entry.plan == plan_key("plan-b"))
            .unwrap();
        assert_eq!(outcomes.comparisons[index_a].wins, 1);
        assert_eq!(outcomes.comparisons[index_b].losses, 1);

        // Повторное измерение B не должно снова сравниваться с уже
        // учтённым, более старым измерением A.
        Completion::new(b).commit(&mut outcomes, 102);
        assert_eq!(outcomes.comparisons[index_a].wins, 1);
        assert_eq!(outcomes.comparisons[index_a].compared_at, 101);
        assert_eq!(outcomes.comparisons[index_a].measured_at, 100);
        assert_eq!(outcomes.comparisons[index_b].losses, 1);
        assert_eq!(outcomes.comparisons[index_b].measured_at, 102);
        assert_eq!(outcomes.comparisons[index_b].compared_at, 102);

        let c = Observation {
            plan: plan_key("plan-c"),
            program: plan_key("program-c"),
            target: 9,
            elapsed: Duration::from_millis(10),
            probes: 1,
            ..a
        };
        Completion::new(c).commit(&mut outcomes, 103);
        let index_c = outcomes
            .entries
            .iter()
            .position(|entry| entry.plan == plan_key("plan-c"))
            .unwrap();
        assert_eq!(outcomes.comparisons[index_c].wins, 2);
        assert_eq!(outcomes.comparisons[index_a].losses, 1);
        assert_eq!(outcomes.comparisons[index_b].losses, 2);

        // Измерение старше окна не участвует в новом сравнении.
        let late = Observation {
            plan: plan_key("plan-late"),
            program: plan_key("program-late"),
            target: 9,
            elapsed: Duration::from_millis(40),
            probes: 1,
            ..a
        };
        let late_at = 103 + super::COMPARISON_WINDOW + 1;
        Completion::new(late).commit(&mut outcomes, late_at);
        let index_late = outcomes
            .entries
            .iter()
            .position(|entry| entry.plan == plan_key("plan-late"))
            .unwrap();
        assert_eq!(outcomes.comparisons[index_late].wins, 0);
        assert_eq!(outcomes.comparisons[index_late].losses, 0);
        assert_eq!(outcomes.comparisons[index_a].wins, 1);
    }

    #[test]
    fn comparison_uses_actual_measurement_for_matching_target_only() {
        let a = Observation {
            plan: plan_key("plan-a"),
            program: plan_key("program-a"),
            target: 7,
            elapsed: Duration::from_millis(100),
            probes: 1,
            ..observation(ResultKind::Application)
        };
        let mut outcomes = Outcomes::default();
        Completion::new(a).commit(&mut outcomes, 100);
        let a_at_8 = Observation {
            plan: plan_key("plan-a"),
            program: plan_key("program-a"),
            target: 8,
            elapsed: Duration::from_millis(10),
            probes: 1,
            ..a
        };
        Completion::new(a_at_8).commit(&mut outcomes, 101);
        let index_a = outcomes
            .entries
            .iter()
            .position(|entry| entry.plan == plan_key("plan-a"))
            .unwrap();
        assert_eq!(outcomes.comparisons[index_a].target, 8);
        assert_eq!(outcomes.comparisons[index_a].measured_ms, 10);
        assert_eq!(
            outcomes.comparisons[index_a].measured_result,
            super::COMPARISON_RESULT_APPLICATION
        );

        let b_at_8 = Observation {
            plan: plan_key("plan-b"),
            program: plan_key("program-b"),
            target: 8,
            elapsed: Duration::from_millis(40),
            probes: 1,
            ..a_at_8
        };
        Completion::new(b_at_8).commit(&mut outcomes, 102);
        let index_b = outcomes
            .entries
            .iter()
            .position(|entry| entry.plan == plan_key("plan-b"))
            .unwrap();
        // A измерен на цели 8 за 10 мс, а не смешанным средним 100/10 мс:
        // B за 40 мс проигрывает, хотя по смешанному среднему выиграл бы.
        assert_eq!(outcomes.comparisons[index_a].wins, 1);
        assert_eq!(outcomes.comparisons[index_a].losses, 0);
        assert_eq!(outcomes.comparisons[index_b].wins, 0);
        assert_eq!(outcomes.comparisons[index_b].losses, 1);
    }

    #[test]
    fn legacy_r2c1_comparisons_decode_and_do_not_mix_with_new_measurements() {
        let a = Observation {
            plan: plan_key("plan-a"),
            program: plan_key("program-a"),
            target: 7,
            elapsed: Duration::from_millis(20),
            probes: 1,
            ..observation(ResultKind::Application)
        };
        let mut outcomes = Outcomes::default();
        Completion::new(a).commit(&mut outcomes, 100);
        let mut bytes = vec![3, 1];
        bytes.extend_from_slice(&7_u64.to_le_bytes());
        bytes.extend_from_slice(&100_u64.to_le_bytes());
        let mut encoded = String::from("r2c1:");
        base64::engine::general_purpose::STANDARD.encode_string(&bytes, &mut encoded);
        let entries = outcomes.entries.clone();
        let mut comparisons = vec![PeerComparison::default(); entries.len()];
        assert!(super::apply_comparisons(
            &entries,
            &mut comparisons,
            &encoded
        ));
        let legacy = comparisons[0];
        assert_eq!((legacy.wins, legacy.losses, legacy.target), (3, 1, 7));
        assert_eq!(legacy.compared_at, 100);
        assert_eq!(legacy.measured_at, 0);
        assert_eq!(legacy.measured_result, 0);
        assert_eq!(effective_peer_stats(&legacy, 7, 100), (3, 1));
        assert!(comparison_time_adjustment(&legacy, 7, 100).is_some());
        assert_eq!(effective_peer_stats(&legacy, 7, 100 + MAX_AGE + 1), (0, 0));

        // Новое измерение не сравнивается с записью r2c1 без фактических
        // measured_* и не воскрешает старую цель.
        outcomes.comparisons[0] = legacy;
        let b = Observation {
            plan: plan_key("plan-b"),
            program: plan_key("program-b"),
            target: 7,
            elapsed: Duration::from_millis(100),
            probes: 1,
            ..a
        };
        Completion::new(b).commit(&mut outcomes, 101);
        let index_b = outcomes
            .entries
            .iter()
            .position(|entry| entry.plan == plan_key("plan-b"))
            .unwrap();
        assert_eq!(outcomes.comparisons[0].wins, 3);
        assert_eq!(outcomes.comparisons[0].losses, 1);
        assert_eq!(outcomes.comparisons[0].compared_at, 100);
        assert_eq!(outcomes.comparisons[index_b].wins, 0);
        assert_eq!(outcomes.comparisons[index_b].losses, 0);
    }

    #[test]
    fn ranking_is_scoped_to_route_profile_and_endpoint() {
        let mut outcomes = Outcomes::default();
        for now in 100..102 {
            commit_ready(&mut outcomes, ResultKind::Application, 1, 1, 20, now);
        }
        assert!(ready_rank(&outcomes, 3, 102) >= REPEATED_EVIDENCE_RANK);
        for scope in [
            ProbeScope {
                path: [8; 16],
                ..SCOPE
            },
            ProbeScope {
                port: 8443,
                ..SCOPE
            },
            ProbeScope { family: 6, ..SCOPE },
            ProbeScope { shape: 2, ..SCOPE },
            ProbeScope {
                profile: 2,
                ..SCOPE
            },
        ] {
            assert!(
                outcomes.ranking(scope, 3, 102).is_empty(),
                "чужой маршрут/профиль не должен получать опыт: {scope:?}"
            );
        }

        let other_scope = ProbeScope {
            path: [8; 16],
            ..SCOPE
        };
        Completion::new(Observation {
            scope: Some(other_scope),
            target: 3,
            evidence: Evidence::new(ResultKind::Rejected, true, true),
            probes: 1,
            elapsed: Duration::from_millis(500),
            ..observation(ResultKind::Rejected)
        })
        .commit(&mut outcomes, 103);
        assert!(ready_rank(&outcomes, 3, 103) >= REPEATED_EVIDENCE_RANK);

        let bytes = serde_json::to_vec(&Snapshot::new(&outcomes.entries)).unwrap();
        let (reloaded, _) = decode_snapshot(&bytes).unwrap();
        let row = reloaded
            .iter()
            .find(|entry| entry.scope == SCOPE)
            .expect("строка текущего маршрута");
        assert_eq!(
            (row.failures, row.failure_at, row.average_failure_ms),
            (0, 0, 0)
        );
        let foreign = reloaded
            .iter()
            .find(|entry| entry.scope == other_scope)
            .expect("строка чужого маршрута");
        assert_eq!((foreign.failures, foreign.average_failure_ms), (1, 500));
    }

    #[test]
    fn local_and_uncertain_results_do_not_count_as_failures() {
        let mut outcomes = Outcomes::default();
        let mut clear = Outcomes::default();
        for now in 100..102 {
            commit_ready(&mut outcomes, ResultKind::Application, 1, 1, 20, now);
            commit_ready(&mut clear, ResultKind::Application, 1, 1, 20, now);
        }
        for kind in [
            ResultKind::Unknown,
            ResultKind::LocalError,
            ResultKind::Cancelled,
            ResultKind::Handshake,
            ResultKind::TransportAck,
            ResultKind::ProtocolResponse,
            ResultKind::TransportRejected,
        ] {
            commit_ready(&mut outcomes, kind, 1, 255, 65_000, 103);
        }
        assert_eq!(outcomes.entries[0].failures, 0);
        assert_eq!(outcomes.entries[0].average_failure_ms, 0);
        assert_eq!(ready_rank(&outcomes, 3, 103), ready_rank(&clear, 3, 103));
        assert_eq!(outcomes.entries[0].rejected_streak, 0);

        let mut with_reject = Outcomes::default();
        for now in 100..102 {
            commit_ready(&mut with_reject, ResultKind::Application, 1, 1, 20, now);
        }
        commit_ready(&mut with_reject, ResultKind::Rejected, 2, 1, 300, 102);
        for kind in [
            ResultKind::Unknown,
            ResultKind::LocalError,
            ResultKind::Cancelled,
            ResultKind::Handshake,
            ResultKind::TransportAck,
            ResultKind::ProtocolResponse,
            ResultKind::TransportRejected,
        ] {
            commit_ready(&mut with_reject, kind, 2, 255, 65_000, 103);
        }
        let row = with_reject.entries[0];
        assert_eq!(
            (row.rejected_at, row.rejected_streak, row.failures),
            (102, 1, 1),
            "неопределённые и локальные исходы не продлевают паузу"
        );
    }

    #[test]
    fn repeated_rejections_extend_pause_and_success_reassesses_target() {
        let mut outcomes = Outcomes::default();
        for now in 100..102 {
            commit_ready(&mut outcomes, ResultKind::Application, 1, 1, 20, now);
        }
        commit_ready(&mut outcomes, ResultKind::Rejected, 2, 1, 300, 102);
        assert_eq!(outcomes.entries[0].rejected_streak, 1);
        assert_eq!(ready_rank(&outcomes, 2, 102 + REJECTION_PAUSE_BASE), 0);
        assert!(ready_rank(&outcomes, 2, 102 + REJECTION_PAUSE_BASE + 1) > 0);

        let second = 102 + 60;
        commit_ready(&mut outcomes, ResultKind::Rejected, 2, 1, 300, second);
        assert_eq!(outcomes.entries[0].rejected_streak, 2);
        let extended = second + REJECTION_PAUSE_BASE * 2;
        assert_eq!(ready_rank(&outcomes, 2, extended), 0);
        assert!(ready_rank(&outcomes, 2, extended + 1) > 0);

        // После истечения паузы новый подтверждённый отказ начинает лестницу
        // заново, а не наследует прежнюю длительность.
        commit_ready(&mut outcomes, ResultKind::Rejected, 2, 1, 300, extended + 1);
        assert_eq!(outcomes.entries[0].rejected_streak, 1);
        assert!(outcomes.history_snapshots(extended + 2)[0].rejection_fresh);
        assert!(
            !outcomes.history_snapshots(extended + 1 + REJECTION_PAUSE_BASE + 1)[0].rejection_fresh
        );

        // Свежий успех именно этой цели снимает отказ и возвращает
        // повторное предпочтение после накопленной статистики.
        let mut recovered = Outcomes::default();
        for now in 100..102 {
            commit_ready(&mut recovered, ResultKind::Application, 1, 1, 20, now);
        }
        commit_ready(&mut recovered, ResultKind::Rejected, 2, 1, 300, 102);
        assert_eq!(ready_rank(&recovered, 2, 103), 0);
        commit_ready(&mut recovered, ResultKind::Application, 2, 1, 20, 104);
        let row = recovered.entries[0];
        assert_eq!((row.rejected_at, row.rejected_streak), (0, 0));
        assert!(ready_rank(&recovered, 2, 104) >= REPEATED_EVIDENCE_RANK);
        assert!(
            ready_rank(&recovered, 2, 104 + REJECTION_PAUSE_BASE + 1) >= REPEATED_EVIDENCE_RANK
        );
    }

    #[test]
    fn rejection_streak_survives_snapshot_and_other_scope_is_independent() {
        let mut outcomes = Outcomes::default();
        for now in 100..102 {
            commit_ready(&mut outcomes, ResultKind::Application, 1, 1, 20, now);
        }
        commit_ready(&mut outcomes, ResultKind::Rejected, 2, 1, 300, 102);
        commit_ready(&mut outcomes, ResultKind::Rejected, 2, 1, 300, 103);
        assert_eq!(outcomes.entries[0].rejected_streak, 2);
        let bytes = serde_json::to_vec(&Snapshot::new(&outcomes.entries)).unwrap();
        let (reloaded, _) = decode_snapshot(&bytes).unwrap();
        assert_eq!(reloaded[0].rejected_streak, 2);
        assert_eq!(Entry::rejection_pause(2), REJECTION_PAUSE_BASE * 2);

        let other_scope = ProbeScope {
            profile: 2,
            ..SCOPE
        };
        Completion::new(Observation {
            scope: Some(other_scope),
            target: 2,
            evidence: Evidence::new(ResultKind::Rejected, true, true),
            probes: 1,
            elapsed: Duration::from_millis(300),
            ..observation(ResultKind::Rejected)
        })
        .commit(&mut outcomes, 104);
        let foreign = outcomes
            .entries
            .iter()
            .find(|entry| entry.scope == other_scope)
            .expect("отказ другого профиля хранится отдельно");
        assert_eq!((foreign.failures, foreign.rejected_streak), (1, 1));
        assert_eq!(ready_rank(&outcomes, 2, 104), 0);
        assert!(
            outcomes.ranking(other_scope, 2, 104).is_empty(),
            "отказ без успеха в другом профиле не создаёт опыт"
        );
    }

    #[cfg(test)]
    fn failure_fetch() -> crate::fetch::FetchResult {
        crate::fetch::FetchResult {
            address: "198.51.100.20:443".parse().unwrap(),
            local_port: 41_000,
            tls: Some("1.3"),
            peer_name_ok: Some(true),
            ech_accepted: None,
            status: 200,
            http_outcome: R2oFetchHttpOutcome::Positive,
            cloudflare_challenge: false,
            body_bytes: 64,
            body_expected: Some(64),
            body_has_length: true,
            location: String::new(),
            chunked: false,
            gzip: false,
            complete: true,
            application_verified: true,
            rtc_transport: crate::fetch::R2oRtcTransport::NotMeasured,
            handshake_verified: false,
            connection_close: false,
            dns_probe: None,
            dns_reply: false,
            elapsed: Duration::from_millis(30),
            reason: None,
            r2o_volume_observation: Default::default(),
            budget_note: None,
            r2o_resources: Vec::new(),
        }
    }

    #[cfg(test)]
    fn failure_ctx<'a>(
        kind: ResultKind,
        fetch: Option<&'a crate::fetch::FetchResult>,
        family: PlanFamily,
    ) -> FailureContext<'a> {
        FailureContext {
            kind,
            fetch,
            failure: None,
            family,
            transport_established: fetch.is_some(),
            local_limit: false,
            dropped: false,
            preparation_error: false,
            layered_rx: false,
            active: true,
        }
    }

    #[test]
    fn failure_classes_distinguish_network_stages_and_do_not_mark_success() {
        let fetch = failure_fetch();
        assert_eq!(
            classify_failure(failure_ctx(
                ResultKind::Application,
                Some(&fetch),
                PlanFamily::MeasuredSplit
            )),
            None
        );
        assert_eq!(
            classify_failure(failure_ctx(
                ResultKind::TransportAck,
                Some(&fetch),
                PlanFamily::MeasuredSplit
            )),
            None
        );

        let mut tls_only = failure_fetch();
        tls_only.handshake_verified = true;
        assert_eq!(
            classify_failure(failure_ctx(
                ResultKind::Handshake,
                Some(&tls_only),
                PlanFamily::MeasuredSplit
            )),
            None
        );

        let mut server = failure_fetch();
        server.status = 503;
        server.http_outcome = R2oFetchHttpOutcome::Neutral;
        assert_eq!(
            classify_failure(failure_ctx(
                ResultKind::ProtocolResponse,
                Some(&server),
                PlanFamily::MeasuredSplit
            )),
            Some(FailureClass::ServerFailure)
        );
        server.cloudflare_challenge = true;
        assert_eq!(
            classify_failure(failure_ctx(
                ResultKind::Unknown,
                Some(&server),
                PlanFamily::MeasuredSplit
            )),
            Some(FailureClass::ServerFailure)
        );

        let mut cut = failure_fetch();
        cut.complete = false;
        cut.body_expected = Some(65_536);
        cut.body_bytes = 16 * 1024;
        cut.r2o_volume_observation.stage = crate::r2o_volume::R2oVolumeProbeStage::Application;
        cut.r2o_volume_observation.status = 200;
        cut.r2o_volume_observation.body_encoding = crate::r2o_volume::R2oVolumeRxEncoding::Identity;
        cut.r2o_volume_observation.body_framing_valid = true;
        cut.r2o_volume_observation.body_has_length = true;
        cut.r2o_volume_observation.body_bytes = 16 * 1024;
        cut.r2o_volume_observation.body_expected = 65_536;
        assert_eq!(
            classify_failure(failure_ctx(
                ResultKind::Handshake,
                Some(&cut),
                PlanFamily::MeasuredSplit
            )),
            Some(FailureClass::VolumeCut)
        );

        let mut short_cut = failure_fetch();
        short_cut.complete = false;
        short_cut.body_expected = Some(1_000);
        short_cut.body_bytes = 100;
        assert_eq!(
            classify_failure(failure_ctx(
                ResultKind::Unknown,
                Some(&short_cut),
                PlanFamily::MeasuredSplit
            )),
            Some(FailureClass::VolumeCut)
        );

        let mut stalled = failure_fetch();
        stalled.complete = false;
        stalled.status = 0;
        stalled.body_expected = None;
        stalled.body_bytes = 0;
        assert_eq!(
            classify_failure(failure_ctx(
                ResultKind::Unknown,
                Some(&stalled),
                PlanFamily::MeasuredSplit
            )),
            Some(FailureClass::NetworkInstability)
        );

        let mut tls = failure_fetch();
        tls.tls = None;
        tls.peer_name_ok = Some(false);
        tls.complete = false;
        tls.body_expected = None;
        tls.body_bytes = 0;
        assert_eq!(
            classify_failure(failure_ctx(
                ResultKind::Unknown,
                Some(&tls),
                PlanFamily::MeasuredSplit
            )),
            Some(FailureClass::Tls)
        );

        let mut tcp = failure_fetch();
        tcp.tls = None;
        tcp.peer_name_ok = None;
        tcp.complete = false;
        tcp.body_expected = None;
        tcp.body_bytes = 0;
        let mut ctx = failure_ctx(ResultKind::Unknown, Some(&tcp), PlanFamily::MeasuredSplit);
        ctx.transport_established = false;
        ctx.failure = Some(ProbeFailureKind::Connect);
        assert_eq!(classify_failure(ctx), Some(FailureClass::Tcp));

        let mut err_ctx = failure_ctx(ResultKind::Unknown, None, PlanFamily::MeasuredSplit);
        err_ctx.failure = Some(ProbeFailureKind::Dns);
        assert_eq!(classify_failure(err_ctx), Some(FailureClass::Dns));
        let mut timeout_ctx = failure_ctx(ResultKind::Unknown, None, PlanFamily::MeasuredSplit);
        timeout_ctx.failure = Some(ProbeFailureKind::Timeout);
        assert_eq!(classify_failure(timeout_ctx), Some(FailureClass::Tcp));
        let mut tls_ctx = failure_ctx(ResultKind::Unknown, None, PlanFamily::MeasuredSplit);
        tls_ctx.failure = Some(ProbeFailureKind::Tls);
        assert_eq!(classify_failure(tls_ctx), Some(FailureClass::Tls));
        let mut limit_ctx = failure_ctx(ResultKind::Unknown, None, PlanFamily::MeasuredSplit);
        limit_ctx.failure = Some(ProbeFailureKind::Budget);
        assert_eq!(classify_failure(limit_ctx), Some(FailureClass::LocalLimit));
        let mut cancelled = failure_ctx(ResultKind::Unknown, None, PlanFamily::MeasuredSplit);
        cancelled.failure = Some(ProbeFailureKind::Cancelled);
        assert_eq!(classify_failure(cancelled), None);
        let mut server_ctx = failure_ctx(ResultKind::Unknown, None, PlanFamily::MeasuredSplit);
        server_ctx.failure = Some(ProbeFailureKind::ProtocolRejected);
        assert_eq!(
            classify_failure(server_ctx),
            Some(FailureClass::ServerFailure)
        );

        let mut dns = failure_fetch();
        dns.dns_probe = Some(crate::fetch::DnsTcpProtocol::Dot);
        dns.dns_reply = true;
        assert_eq!(
            classify_failure(failure_ctx(
                ResultKind::ProtocolResponse,
                Some(&dns),
                PlanFamily::Dns
            )),
            None
        );
        dns.dns_reply = false;
        assert_eq!(
            classify_failure(failure_ctx(
                ResultKind::Handshake,
                Some(&dns),
                PlanFamily::Dns
            )),
            Some(FailureClass::Dns)
        );

        assert_eq!(
            classify_failure(failure_ctx(ResultKind::Unknown, None, PlanFamily::Quic)),
            Some(FailureClass::Quic)
        );
        let mut quic_ok = failure_ctx(ResultKind::ProtocolResponse, None, PlanFamily::Quic);
        quic_ok.transport_established = true;
        assert_eq!(classify_failure(quic_ok), None);

        let mut local = failure_ctx(ResultKind::Unknown, Some(&fetch), PlanFamily::MeasuredSplit);
        local.local_limit = true;
        assert_eq!(classify_failure(local), Some(FailureClass::LocalLimit));
        let mut dropped = failure_ctx(ResultKind::Unknown, Some(&fetch), PlanFamily::MeasuredSplit);
        dropped.dropped = true;
        assert_eq!(classify_failure(dropped), Some(FailureClass::LocalLimit));
        let mut layered = failure_ctx(ResultKind::Unknown, Some(&fetch), PlanFamily::MeasuredSplit);
        layered.layered_rx = true;
        assert_eq!(classify_failure(layered), Some(FailureClass::VolumeCut));
        let mut inactive =
            failure_ctx(ResultKind::Unknown, Some(&fetch), PlanFamily::MeasuredSplit);
        inactive.active = false;
        assert_eq!(classify_failure(inactive), None);

        let mut blocked = failure_fetch();
        blocked.http_outcome = R2oFetchHttpOutcome::Blocked;
        assert_eq!(
            classify_failure(failure_ctx(
                ResultKind::Rejected,
                Some(&blocked),
                PlanFamily::MeasuredSplit
            )),
            Some(FailureClass::ServerFailure)
        );
    }

    #[test]
    fn failure_class_counts_are_diagnostic_and_do_not_penalize_history() {
        let mut outcomes = Outcomes::default();
        Completion::new(observation(ResultKind::Application)).commit(&mut outcomes, 50);
        let before = outcomes.entries[0];
        Completion::new(observation(ResultKind::Unknown))
            .with_failure_class(Some(FailureClass::VolumeCut))
            .commit(&mut outcomes, 51);
        let d = outcomes.diagnostics();
        assert_eq!(d.failures.volume_cut, 1);
        assert_eq!(outcomes.entries.len(), 1);
        assert_eq!(outcomes.entries[0].failures, before.failures);
        assert_eq!(outcomes.entries[0].successes, before.successes);
        assert_eq!(d.rejected, 0);
        let json = serde_json::to_value(d).unwrap();
        assert_eq!(json["failures"]["volume_cut"], 1);
    }

    #[test]
    fn snapshot_decoder_stops_at_first_extra_row_and_requires_complete_json() {
        let mut outcomes = Outcomes::default();
        Completion::new(observation(ResultKind::Application)).commit(&mut outcomes, 50);
        let row = serde_json::to_string(&outcomes.entries[0]).unwrap();
        let full = vec![row.as_str(); CAPACITY].join(",");
        assert_eq!(decode_snapshot(b"[]").unwrap().0.len(), 0);
        assert_eq!(
            decode_snapshot(format!("[{full}] ").as_bytes())
                .unwrap()
                .0
                .len(),
            CAPACITY
        );
        assert!(decode_snapshot(format!("[{full}] null").as_bytes()).is_err());

        // Недопустимый JSON после строки 65 отличает раннее отклонение от чтения всего снимка и
        // последующей проверки его длины.
        let oversized = format!("[{full},{row},!");
        assert!(oversized.len() as u64 <= MAX_FILE_BYTES);
        let error = decode_snapshot(oversized.as_bytes()).unwrap_err();
        assert!(error.to_string().contains("invalid length 65"), "{error}");
    }

    #[test]
    fn ошибка_чтения_не_позволяет_затереть_снимок_опыта() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("r2o-outcomes-read-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let catalog = directory.join("catalog.json");
        let snapshot = Persistence::snapshot_path(&catalog, Some(false));
        let mut previous = Outcomes::default();
        Completion::new(observation(ResultKind::Application)).commit(&mut previous, 100);
        let previous_bytes = serde_json::to_vec(&previous.entries).unwrap();

        std::fs::create_dir(&snapshot).unwrap();
        let now = Instant::now();
        let (mut persistence, mut outcomes) = Persistence::load(&catalog, Some(false), now);
        assert_eq!(outcomes.diagnostics.recipe.invalid_snapshots, 1);
        std::fs::remove_dir(&snapshot).unwrap();
        std::fs::write(&snapshot, &previous_bytes).unwrap();

        Completion::new(Observation {
            plan: 42,
            ..observation(ResultKind::Application)
        })
        .commit(&mut outcomes, 101);
        let outcomes = std::sync::Mutex::new(outcomes);
        assert!(persistence.save(&outcomes, now, 101, true).is_err());
        assert!(outcomes.lock().unwrap().dirty);
        assert_eq!(std::fs::read(&snapshot).unwrap(), previous_bytes);

        let (mut persistence, restored) = Persistence::load(&catalog, Some(false), now);
        assert_eq!(restored.entries.len(), 1);
        let restored = std::sync::Mutex::new(restored);
        persistence.save(&restored, now, 101, true).unwrap();
        assert_eq!(std::fs::read(&snapshot).unwrap(), previous_bytes);
        std::fs::remove_file(snapshot).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn bounded_persistence_survives_restart_and_keeps_catalog_independent() {
        let dir = std::env::temp_dir().join(format!("r2o-outcomes-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("catalog.json");
        std::fs::write(&path, b"{\"boxes\":[]}").unwrap();
        let now = Instant::now();
        let (mut persistence, mut outcomes) = Persistence::load(&path, Some(false), now);
        let observation = observation(ResultKind::Application);
        for plan in 1..=CAPACITY as u64 + 1 {
            Completion::new(Observation {
                plan,
                ..observation
            })
            .with_plan_model(plan as u16)
            .commit(&mut outcomes, plan);
        }
        assert_eq!(outcomes.entries.len(), CAPACITY);
        assert_eq!(outcomes.diagnostics().evicted, 1);
        assert!(outcomes.entries.iter().all(|entry| entry.plan != 1));
        assert!(outcomes.entries.capacity() <= CAPACITY);
        let outcomes = std::sync::Mutex::new(outcomes);
        persistence.save(&outcomes, now, 80, false).unwrap();
        assert!(!persistence.path.exists());
        persistence
            .save(&outcomes, now + SAVE_INTERVAL, 80, false)
            .unwrap();
        assert!(std::fs::metadata(&persistence.path).unwrap().len() <= MAX_FILE_BYTES);
        let (_, restored) = Persistence::load(&path, Some(false), now);
        assert_eq!(restored.entries.len(), CAPACITY);
        assert!(restored.entries.iter().all(|entry| entry.plan_model != 0));
        let (_, ipv6) = Persistence::load(&path, Some(true), now);
        assert!(ipv6.entries.is_empty());
        std::fs::remove_file(&persistence.path).unwrap();
        assert_eq!(
            crate::catalog::Catalog::load(&path).unwrap(),
            crate::catalog::Catalog::default()
        );
        let (_, rolled_back) = Persistence::load(&path, Some(false), now);
        assert!(rolled_back.entries.is_empty());
        assert!(CAPACITY * std::mem::size_of::<Entry>() < 8192);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn idle_history_without_recipes_expires_with_one_bounded_write() {
        let dir = std::env::temp_dir().join(format!("r2o-outcomes-idle-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let catalog = dir.join("catalog.json");
        let now = Instant::now();
        let start = 100;
        let (mut persistence, mut outcomes) = Persistence::load(&catalog, None, now);
        let success = observation(ResultKind::Application);
        Completion::new(success)
            .with_family(PlanFamily::Composite)
            .commit(&mut outcomes, start);
        let outcomes = std::sync::Mutex::new(outcomes);
        persistence.save(&outcomes, now, start, true).unwrap();

        let (mut persistence, restored) = Persistence::load(&catalog, None, now);
        assert!(restored.parameter_entries().next().is_none());
        let restored = std::sync::Mutex::new(restored);
        let boundary = start + MAX_AGE;
        persistence
            .save(&restored, now + SAVE_INTERVAL, boundary, false)
            .unwrap();
        assert_eq!(restored.lock().unwrap().diagnostics().records, 1);
        assert_eq!(restored.lock().unwrap().diagnostics().saves, 0);

        persistence
            .save(&restored, now + SAVE_INTERVAL * 2, boundary + 1, false)
            .unwrap();
        assert_eq!(restored.lock().unwrap().diagnostics().records, 0);
        assert_eq!(std::fs::read(&persistence.path).unwrap(), b"[]");
        persistence
            .save(&restored, now + SAVE_INTERVAL * 3, boundary + 2, false)
            .unwrap();
        assert_eq!(restored.lock().unwrap().diagnostics().saves, 1);
        let (_, restored) = Persistence::load(&catalog, None, now);
        assert_eq!(restored.diagnostics().records, 0);
        std::fs::remove_file(&persistence.path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn duplicate_rows_are_rewritten_once_and_future_history_stays_inactive() {
        let dir =
            std::env::temp_dir().join(format!("r2o-outcomes-normalized-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let catalog = dir.join("catalog.json");
        let now = Instant::now();
        let (persistence, mut outcomes) = Persistence::load(&catalog, None, now);
        let success = observation(ResultKind::Application);
        Completion::new(success).commit(&mut outcomes, 100);
        let previous = outcomes.entries[0];
        Completion::new(success).commit(&mut outcomes, 101);
        Snapshot::new(&[previous, outcomes.entries[0]])
            .persist(&persistence.path)
            .unwrap();

        let (mut persistence, restored) = Persistence::load(&catalog, None, now);
        assert_eq!(restored.history_snapshots(100).len(), 1);
        assert_eq!(restored.history_snapshots(100)[0].successes, 2);
        assert!(restored.ranking(SCOPE, success.target, 100).is_empty());
        let restored = std::sync::Mutex::new(restored);
        persistence
            .save(&restored, now + SAVE_INTERVAL, 99, false)
            .unwrap();
        assert_eq!(restored.lock().unwrap().diagnostics().saves, 1);
        let (_, reloaded) = Persistence::load(&catalog, None, now);
        assert_eq!(reloaded.diagnostics().records, 1);
        assert!(!reloaded.ranking(SCOPE, success.target, 101).is_empty());
        assert!(!reloaded.dirty);
        std::fs::remove_file(&persistence.path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn verified_experience_reorders_compatible_plans_but_keeps_bound_and_shape_priority() {
        use crate::catalog::{Binding, BoxRecord, Catalog, Plan};
        use crate::discovery::{DiscoveryTarget, OwnFirstBatches};
        let target = DiscoveryTarget {
            host: "test.example.net".into(),
            endpoint: "198.51.100.1:443".into(),
            family: 4,
            shape: 1,
            tcp_profile: 1,
        };
        let candidate = |index, id: &str, proto: &str, profile, successes| BoxRecord {
            id: id.into(),
            plans: vec![Plan {
                id: id.into(),
                text: format!("r2o-plan 1 10\nproto tcp tls\nsplit payload_start +{index}\n")
                    .into(),
                proto: proto.into(),
                enabled: true,
                successes,
                ..Plan::default()
            }],
            bindings: vec![Binding {
                kind: "name".into(),
                target: "saved.example.net".into(),
                plan_id: id.into(),
                enabled: true,
                level: 3,
                family: 4,
                transport: 6,
                shape: 1,
                tcp_profile: profile,
                successes,
                ..Binding::default()
            }],
            ..BoxRecord::default()
        };
        let catalog = Catalog {
            boxes: vec![
                candidate(1, "legacy-rank", "tls", 1, 20),
                candidate(2, "ready", "tls", 1, 1),
                candidate(3, "wrong-profile", "tls", 2, 1),
                candidate(4, "wrong-protocol", "quic", 1, 1),
            ],
            ..Catalog::default()
        };
        let mut outcomes = Outcomes::default();
        for entry in &catalog.boxes[1..] {
            let plan = &entry.plans[0];
            Completion::new(Observation {
                plan: plan_key(&plan.id),
                program: program_key(&plan.text),
                ..observation(ResultKind::Application)
            })
            .commit(&mut outcomes, 100);
        }
        let single = outcomes.ranking(SCOPE, 2, 101);
        let ready = &catalog.boxes[1].plans[0];
        Completion::new(Observation {
            plan: plan_key(&ready.id),
            program: program_key(&ready.text),
            ..observation(ResultKind::Application)
        })
        .commit(&mut outcomes, 101);
        let repeated = outcomes.ranking(SCOPE, 2, 102);
        let aged = outcomes.ranking(SCOPE, 2, 101 + 3 * DAY);
        let select = |catalog: &Catalog, bound, score| {
            OwnFirstBatches::with_experience(catalog, &target, false, bound, &[], &[], score)
                .next_batch()
                .into_iter()
                .map(|value| value.plan.id.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(select(&catalog, None, None), ["legacy-rank", "ready"]);
        assert_eq!(
            select(&catalog, None, Some(&single)),
            ["legacy-rank", "ready"]
        );
        assert_eq!(
            select(&catalog, None, Some(&repeated)),
            ["ready", "legacy-rank"]
        );
        assert_eq!(
            select(&catalog, None, Some(&aged)),
            ["legacy-rank", "ready"]
        );
        assert_eq!(
            select(&catalog, Some("legacy-rank"), Some(&repeated)),
            ["legacy-rank", "ready"]
        );

        let mut equal = catalog;
        equal.boxes[0].plans[0].successes = 1;
        equal.boxes[0].bindings[0].successes = 1;
        assert_eq!(select(&equal, None, None), ["legacy-rank", "ready"]);
        assert_eq!(
            select(&equal, None, Some(&single)),
            ["ready", "legacy-rank"]
        );
        assert!(
            OwnFirstBatches::with_experience(&equal, &target, false, None, &[], &[], Some(&single))
                .first_reordered
        );
    }

    fn multicut() -> MultiCutOrder {
        MultiCutOrder::new(120, &[(1, 2), (2, -1)], &[2, 1, 3]).unwrap()
    }

    #[test]
    fn multicut_selector_honors_scope_freshness_veto_and_target_rejection() {
        let recipe = multicut();
        let mut outcomes = Outcomes::default();
        Completion::new(observation(ResultKind::Application))
            .with_multicut_recipe(Some(recipe))
            .commit(&mut outcomes, 100);
        assert_eq!(
            outcomes.preferred_multicut_recipe(Some(SCOPE), 1, 100),
            Ok(recipe)
        );
        assert_eq!(
            outcomes.preferred_multicut_recipe(
                Some(ProbeScope {
                    path: [8; 16],
                    ..SCOPE
                }),
                1,
                100
            ),
            Err(RecipeRejection::IncompatibleScope)
        );
        assert_eq!(
            outcomes.preferred_multicut_recipe(Some(SCOPE), 1, 100 + MAX_AGE + 1),
            Err(RecipeRejection::NoFreshSuccess)
        );

        // Отказ по цели снимает предпочтение только для этой цели.
        Completion::new(Observation {
            evidence: Evidence::new(ResultKind::Rejected, true, true),
            ..observation(ResultKind::Application)
        })
        .with_multicut_recipe(Some(recipe))
        .commit(&mut outcomes, 101);
        assert_eq!(
            outcomes.preferred_multicut_recipe(Some(SCOPE), 1, 101),
            Err(RecipeRejection::NegativeEvidence)
        );
        assert_eq!(
            outcomes.preferred_multicut_recipe(Some(SCOPE), 2, 101),
            Ok(recipe)
        );

        // Явный запрет другого дескриптора не должен оставлять прежний.
        let other = MultiCutOrder::new(0, &[(1, 3)], &[1, 2]).unwrap();
        Completion::new(Observation {
            evidence: Evidence::new(ResultKind::Rejected, true, true),
            ..observation(ResultKind::Application)
        })
        .with_multicut_recipe(Some(other))
        .commit(&mut outcomes, 102);
        assert_eq!(
            outcomes.preferred_multicut_recipe(Some(SCOPE), 2, 102),
            Err(RecipeRejection::NoFreshSuccess)
        );
    }

    #[test]
    fn multicut_selector_applies_materializer_and_reports_inapplicable() {
        let recipe = multicut();
        let mut outcomes = Outcomes::default();
        Completion::new(observation(ResultKind::Application))
            .with_multicut_recipe(Some(recipe))
            .commit(&mut outcomes, 100);
        assert_eq!(
            outcomes.preferred_multicut_recipe_with(Some(SCOPE), 1, 100, |selected| {
                (selected == recipe).then_some("plan")
            }),
            Ok((recipe, "plan"))
        );
        assert_eq!(
            outcomes.preferred_multicut_recipe_with(Some(SCOPE), 1, 100, |_| None::<()>),
            Err(RecipeRejection::Inapplicable)
        );
    }

    #[test]
    fn attaching_multicut_to_an_existing_row_does_not_double_count_success() {
        let mut outcomes = Outcomes::default();
        let observation = observation(ResultKind::Application);
        Completion::new(observation).commit(&mut outcomes, 100);
        let recipe = multicut();
        assert!(outcomes.attach_multicut_recipe(
            SCOPE,
            observation.plan,
            observation.program,
            recipe,
            false
        ));
        assert_eq!(outcomes.entries[0].successes, 1);
        assert_eq!(
            outcomes.preferred_multicut_recipe(Some(SCOPE), 1, 100),
            Ok(recipe)
        );
        let other = MultiCutOrder::new(0, &[(1, 3)], &[1, 2]).unwrap();
        assert!(outcomes.attach_multicut_recipe(
            SCOPE,
            observation.plan,
            observation.program,
            other,
            true
        ));
        assert_eq!(
            outcomes.preferred_multicut_recipe(Some(SCOPE), 1, 100),
            Err(RecipeRejection::NoFreshSuccess)
        );
    }

    #[test]
    fn multicut_recipe_survives_snapshot_and_old_readers_ignore_r2v() {
        let recipe = multicut();
        let mut outcomes = Outcomes::default();
        Completion::new(observation(ResultKind::Application))
            .with_multicut_recipe(Some(recipe))
            .commit(&mut outcomes, 100);
        let bytes = serde_json::to_vec(&Snapshot::with_multicuts(
            &outcomes.entries,
            &outcomes.multicuts,
        ))
        .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(value[0].get("r2v").is_some());
        let (entries, multicuts, invalid) = decode_snapshot_with_multicuts(&bytes).unwrap();
        assert_eq!((entries.len(), invalid), (1, false));
        assert_eq!(multicuts[0], recipe);

        // Прежний читатель не знает `r2v`, но строка истории загружается.
        assert_eq!(decode_snapshot(&bytes).unwrap().0.len(), 1);

        let mut without = value.clone();
        without[0].as_object_mut().unwrap().remove("r2v");
        let without = serde_json::to_vec(&without).unwrap();
        let (entries, multicuts, invalid) = decode_snapshot_with_multicuts(&without).unwrap();
        assert_eq!((entries.len(), invalid), (1, false));
        assert!(multicuts[0].is_empty());
        let restored = Outcomes {
            entries,
            multicuts: {
                let mut array = [MultiCutOrder::EMPTY; CAPACITY];
                array[0] = multicuts[0];
                array
            },
            ..Outcomes::default()
        };
        assert!(!restored.has_multicut_recipes());

        let mut damaged = value;
        damaged[0]["r2v"] = serde_json::json!({"bad": true});
        let (_, multicuts, invalid) =
            decode_snapshot_with_multicuts(&serde_json::to_vec(&damaged).unwrap()).unwrap();
        assert!(!invalid);
        assert!(multicuts[0].is_empty());
    }

    #[test]
    fn oversized_multicut_snapshot_drops_r2v_instead_of_history() {
        let dir =
            std::env::temp_dir().join(format!("r2o-outcomes-multicut-size-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("outcomes.json");
        let scope = ProbeScope {
            path: [255; 16],
            ..SCOPE
        };
        let mut outcomes = Outcomes::default();
        for plan in 1..=CAPACITY as u64 {
            Completion::new(Observation {
                scope: Some(scope),
                plan,
                program: plan,
                ..observation(ResultKind::Application)
            })
            .commit(&mut outcomes, plan);
        }
        // Насыщенные числовые поля приближают снимок к пределу 24 КиБ,
        // чтобы проверить именно вытеснение `r2v`, а не отказ записи.
        for (index, entry) in outcomes.entries.iter_mut().enumerate() {
            let saturated = u64::MAX - index as u64;
            entry.plan = saturated;
            entry.program = saturated;
            entry.successes = u16::MAX;
            entry.success_at = saturated;
            entry.average_ms = u16::MAX;
            entry.average_probes = u8::MAX;
            entry.rejected_at = saturated;
            entry.rejected_target = saturated;
        }
        let multicuts = [multicut(); CAPACITY];
        Snapshot::with_multicuts(&outcomes.entries, &multicuts)
            .persist(&path)
            .unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.len() as u64 <= MAX_FILE_BYTES);
        assert!(!String::from_utf8_lossy(&bytes).contains("\"r2v\""));
        let (entries, restored, invalid) = decode_snapshot_with_multicuts(&bytes).unwrap();
        assert_eq!(entries.len(), CAPACITY);
        assert!(restored.iter().all(|recipe| recipe.is_empty()));
        assert!(!invalid);
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}
