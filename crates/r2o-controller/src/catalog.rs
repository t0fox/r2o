pub use crate::catalog_bindings::CatalogBindings;
use crate::classify::DpiProps;
use crate::discovery::outcomes::ProbeScope;
#[cfg(target_arch = "aarch64")]
use arrayvec::ArrayString;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::error::Error as StdError;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::hash::{Hash, Hasher};
use std::io::{self, BufWriter, Read, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

#[cfg(target_arch = "mips")]
mod plan_id;
#[cfg(target_arch = "mips")]
pub use plan_id::CatalogPlanId;
#[cfg(target_arch = "mips")]
use plan_id::RestorePlanIds;
#[cfg(not(target_arch = "mips"))]
pub type CatalogPlanId = String;

const MAX_JSON_DEPTH: usize = 64;
const MAX_CATALOG_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CATALOG_PATH_BYTES: usize = 255;
const MAX_PLAN_ID_BYTES: usize = 39;
const MAX_SIGNALS: usize = 8;
const MAX_BOX_PROPERTY_SCOPES: usize = 8;
const MAX_DOMAIN_GROUPS: usize = 64;
const MAX_DOMAIN_OBSERVATIONS: usize = 256;
const DIRECT_BOX: &str = "direct";
const DIRECT_BINDINGS_MAX: usize = 128;
const DIRECT_BINDING_REFRESH: i64 = 3600;
const TTL_SLACK: u8 = 2;
pub(crate) const VOLUME_SLACK: i64 = 4;
pub const FINGERPRINT_METHOD: i32 = 2;
static NEXT_DONOR_IMPORT: AtomicUsize = AtomicUsize::new(0);
static NEXT_ATOMIC_REPLACEMENT: AtomicUsize = AtomicUsize::new(0);

pub(crate) struct CatalogFileWriter {
    inner: BufWriter<File>,
    remaining: u64,
}

impl Write for CatalogFileWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "serialized file exceeds its size limit",
            ));
        }
        let written = self.inner.write(bytes)?;
        self.remaining -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Catalog {
    pub boxes: Vec<BoxRecord>,
    pub domain_state: Option<DomainState>,
    pub network_whitelist: Option<NetworkWhitelist>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct BoxRecord {
    pub id: String,
    #[serde(with = "timestamp")]
    pub created: i64,
    #[serde(with = "timestamp")]
    pub updated: i64,
    pub fingerprint: Fingerprint,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_to_default"
    )]
    pub measured_properties: Vec<BoxProperties>,
    #[serde(deserialize_with = "null_to_default")]
    pub plans: Vec<Plan>,
    #[serde(rename = "bindings", deserialize_with = "null_to_default")]
    pub bindings: CatalogBindings,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct Fingerprint {
    pub method: i32,
    #[serde(deserialize_with = "null_to_default")]
    pub signals: Vec<Signal>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BoxProperties {
    pub scope: ProbeScope,
    pub measured: DpiProps,
}

impl BoxProperties {
    fn valid_scope(&self) -> bool {
        use r2o_core::control::*;
        self.scope.path != [0; 16]
            && self.scope.port != 0
            && matches!(self.scope.family, 4 | 6)
            && matches!(
                r2o_link_shape_tcp_base(self.scope.shape),
                SHAPE_MODERN | SHAPE_LEGACY
            )
            && matches!(self.scope.profile, TCP_PROFILE_TS | TCP_PROFILE_NO_TS)
    }
}

impl Fingerprint {
    /// Сравнить новое наблюдение с сохранённым отпечатком.
    ///
    /// По контракту источника сохранённые данные идут первыми, поэтому сравнение
    /// направленное: отсутствие сохранённых типов сигналов не противоречит
    /// неполному наблюдению, но известные типы должны совпадать.
    pub fn is_compatible_with(&self, observed: &Self) -> bool {
        if self.method != observed.method {
            return false;
        }
        let mut any_agreement = false;
        for new_signal in observed
            .signals
            .iter()
            .filter(|signal| signal.identifies_box())
        {
            let mut kind_seen = false;
            let mut signal_agrees = false;
            for old_signal in self
                .signals
                .iter()
                .filter(|old_signal| old_signal.kind == new_signal.kind)
            {
                kind_seen = true;
                if same_signal(old_signal, new_signal) {
                    signal_agrees = true;
                }
            }
            if kind_seen && !signal_agrees {
                return false;
            }
            any_agreement |= signal_agrees;
        }
        any_agreement
    }

    /// Обновить объёмные приметы с сохранением идентификационных полей.
    pub fn merge_volume_observed(&mut self, observed: &Self) {
        if self.method != observed.method {
            return;
        }
        for signal in &observed.signals {
            if !matches!(
                signal.kind.as_str(),
                "volume" | "rx-volume" | "rx-volume-wire"
            ) {
                continue;
            }
            if let Some(saved) = self
                .signals
                .iter_mut()
                .find(|saved| saved.kind == signal.kind && same_signal(saved, signal))
            {
                saved.seen = saved.seen.saturating_add(signal.seen);
                if signal.packets > 0 {
                    saved.packets = signal.packets;
                }
            }
        }
    }

    pub(crate) fn merge_verified_diagnosis(&mut self, observed: &Self) {
        if self.method != observed.method {
            return;
        }
        for signal in &observed.signals {
            if !signal.identifies_box() {
                if let Some(saved) = self
                    .signals
                    .iter_mut()
                    .find(|saved| saved.kind == signal.kind)
                {
                    saved.seen = saved.seen.max(signal.seen);
                } else if self.signals.len() < MAX_SIGNALS {
                    self.signals.push(signal.clone());
                }
            } else if signal.rst_peer_mismatch {
                for saved in self
                    .signals
                    .iter_mut()
                    .filter(|saved| saved.kind == signal.kind && same_signal(saved, signal))
                {
                    saved.rst_peer_mismatch = true;
                }
            }
        }
    }

    /// Добавить наблюдённые признаки по тем же допускам, что и донорский каталог.
    pub fn merge_observed(&mut self, observed: &Self) {
        if self.signals.is_empty() {
            self.method = observed.method;
        } else if self.method != observed.method {
            return;
        }
        for signal in &observed.signals {
            if let Some(saved) = self
                .signals
                .iter_mut()
                .find(|saved| saved.kind == signal.kind && same_signal(saved, signal))
            {
                saved.seen = saved.seen.saturating_add(signal.seen);
                saved.rst_peer_mismatch |= signal.rst_peer_mismatch;
                if matches!(
                    signal.kind.as_str(),
                    "volume" | "rx-volume" | "rx-volume-wire"
                ) && signal.packets > 0
                {
                    saved.packets = signal.packets;
                }
            } else if self.signals.len() < MAX_SIGNALS {
                self.signals.push(signal.clone());
            }
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct Signal {
    pub kind: String,
    pub ttl: u8,
    pub ttl_delta: i32,
    pub tos: u8,
    pub ipid: u16,
    pub volume: i32,
    pub seen: i32,
    #[serde(skip_serializing_if = "is_zero")]
    pub packets: i32,
    #[serde(skip_serializing_if = "is_false")]
    pub rst_peer_mismatch: bool,
}

impl Signal {
    /// Общая стадия отказа описывает диагностику, но не опознаёт коробку.
    pub(crate) fn identifies_box(&self) -> bool {
        self.kind != "tls-before-response"
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct Plan {
    pub id: CatalogPlanId,
    pub proto: String,
    pub text: String,
    #[serde(with = "timestamp")]
    pub added: i64,
    pub successes: i32,
    pub enabled: bool,
}

impl Plan {
    fn has_explicit_wire_id(&self) -> bool {
        crate::discovery::valid_plan_id(&self.id)
            && self
                .text
                .lines()
                .find_map(|line| line.strip_prefix("id "))
                .is_some_and(|id| self.id == id)
    }

    fn same_program(&self, other: &Self) -> bool {
        self.proto == other.proto
            && self.enabled == other.enabled
            && crate::discovery::same_plan_program(&self.text, &other.text)
    }
}

impl BoxRecord {
    fn fold_plan_aliases(&mut self, globally_referenced: &HashSet<&str>) {
        if self.plans.len() < 2 {
            return;
        }
        let aliases = {
            let mut ids = HashSet::new();
            let mut repeated_ids = HashSet::new();
            for plan in &self.plans {
                if !ids.insert(plan.id.as_str()) {
                    repeated_ids.insert(plan.id.as_str());
                }
            }
            let mut representatives: HashMap<u64, Vec<usize>> = HashMap::new();
            let mut aliases = Vec::new();
            for (index, plan) in self.plans.iter().enumerate() {
                if !plan.has_explicit_wire_id() || repeated_ids.contains(plan.id.as_str()) {
                    continue;
                }
                let bucket = representatives
                    .entry(crate::discovery::outcomes::program_key(&plan.text))
                    .or_default();
                if !globally_referenced.contains(plan.id.as_str())
                    && let Some(&representative) = bucket
                        .iter()
                        .find(|&&candidate| plan.same_program(&self.plans[candidate]))
                {
                    aliases.push((index, representative));
                } else {
                    bucket.push(index);
                }
            }
            aliases
        };
        if aliases.is_empty() {
            return;
        }
        enum BindingScopes<'a> {
            Alias(Vec<BindingScopeKey<'a>>),
            Representative(HashSet<BindingScopeKey<'a>>),
        }

        let mut by_plan = HashMap::new();
        for &(alias, representative) in &aliases {
            by_plan.insert(
                self.plans[alias].id.as_str(),
                BindingScopes::Alias(Vec::new()),
            );
            by_plan
                .entry(self.plans[representative].id.as_str())
                .or_insert_with(|| BindingScopes::Representative(HashSet::new()));
        }
        for binding in &self.bindings {
            let key = BindingScopeKey(binding);
            match by_plan.get_mut(binding.plan_id.as_str()) {
                Some(BindingScopes::Alias(keys)) => keys.push(key),
                Some(BindingScopes::Representative(keys)) => {
                    keys.insert(key);
                }
                None => {}
            }
        }

        // Перенос в занятую область создал бы дубль ключа при слиянии каталога.
        // Порядок псевдонимов определяет, какая из конкурирующих привязок переносится первой.
        let mut remaps = HashMap::new();
        let mut removed = HashSet::new();
        let mut confirmations = Vec::new();
        for (alias, representative) in aliases {
            let old = &self.plans[alias];
            let new = &self.plans[representative];
            let Some(BindingScopes::Alias(source)) = by_plan.remove(old.id.as_str()) else {
                unreachable!("нет областей псевдонима");
            };
            let Some(BindingScopes::Representative(target)) = by_plan.get_mut(new.id.as_str())
            else {
                unreachable!("нет областей исходного плана");
            };
            if let Some(conflict) = source.iter().position(|&key| !target.insert(key)) {
                // До совпадения добавлялись только области текущего псевдонима.
                for key in &source[..conflict] {
                    target.remove(key);
                }
                continue;
            }
            remaps.insert(old.id.as_str(), new.id.clone());
            removed.insert(alias);
            confirmations.push((representative, old.added, old.successes));
        }
        drop(by_plan);
        self.bindings.update_where(
            |binding| remaps.contains_key(binding.plan_id.as_str()),
            |binding| {
                let id = &remaps[binding.plan_id.as_str()];
                binding.plan_id.clone_from(id);
            },
        );
        drop(remaps);
        for (index, added, successes) in confirmations {
            let plan = &mut self.plans[index];
            plan.added = plan.added.min(added);
            plan.successes = plan.successes.saturating_add(successes);
        }
        let mut index = 0;
        self.plans.retain(|_| {
            let keep = !removed.contains(&index);
            index += 1;
            keep
        });
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct Binding {
    pub kind: BindingKind,
    pub target: CatalogTarget,
    #[cfg_attr(
        target_arch = "mips",
        serde(deserialize_with = "CatalogPlanId::deserialize_binding")
    )]
    pub plan_id: CatalogPlanId,
    pub level: i32,
    #[serde(with = "timestamp")]
    pub confirmed: i64,
    pub successes: i32,
    pub enabled: bool,
    /// Ненулевой порт ограничивает адресную привязку одним endpoint.
    #[serde(skip_serializing_if = "is_zero")]
    pub port: u16,
    /// Измеренное число байтов запроса обычного DNS.
    #[serde(skip_serializing_if = "is_zero")]
    pub dns_query_bytes: u16,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub raw_profile: Box<str>,
    pub transport: u8,
    #[serde(default = "default_family", serialize_with = "serialize_family")]
    pub family: u8,
    pub shape: u8,
    /// Измеренный TCP-профиль (0 — неизвестен, 1 — без TS, 2 — с TS).
    pub tcp_profile: u8,
    #[serde(alias = "direct_endpoint", skip_serializing_if = "Option::is_none")]
    pub measured_endpoint: Option<Box<SocketAddr>>,
    pub verified_by: u8,
    pub input: u8,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub probe_path: Box<str>,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub ech_origin: Box<str>,
    #[serde(
        default,
        rename = "recheck_since",
        skip_serializing_if = "BindingRecheck::skip_timestamp"
    )]
    pub recheck: BindingRecheck,
    #[serde(skip_serializing_if = "is_zero")]
    pub budget: u8,
}

/// Имя или адрес цели в каталоге и очереди применения.
#[cfg(target_arch = "aarch64")]
pub type CatalogTarget = compact_str::CompactString;

// На MIPS обычные строки быстрее при чтении каталога с длинными именами.
#[cfg(not(target_arch = "aarch64"))]
pub type CatalogTarget = String;

/// Вид привязки занимает до семи байт в схеме каталога.
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct BindingKind(ArrayString<7>);

/// Вид привязки занимает до семи байт в схеме каталога.
#[cfg(not(any(target_arch = "aarch64", target_arch = "mips")))]
pub type BindingKind = String;

#[cfg(target_arch = "aarch64")]
impl BindingKind {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(any(target_arch = "aarch64", target_arch = "mips"))]
impl std::ops::Deref for BindingKind {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

#[cfg(any(target_arch = "aarch64", target_arch = "mips"))]
impl PartialEq<&str> for BindingKind {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

#[cfg(target_arch = "aarch64")]
impl From<&str> for BindingKind {
    fn from(kind: &str) -> Self {
        Self(ArrayString::from(kind).expect("вид привязки должен занимать не более семи байт"))
    }
}

/// Вид привязки с общим хранением названий известных видов.
#[cfg(target_arch = "mips")]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct BindingKind(Cow<'static, str>);

#[cfg(target_arch = "mips")]
impl BindingKind {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn known(kind: &str) -> Option<&'static str> {
        match kind {
            "" => Some(""),
            "addr" => Some("addr"),
            "name" => Some("name"),
            "direct" => Some("direct"),
            "initial" => Some("initial"),
            "raw" => Some("raw"),
            "tcpord" => Some("tcpord"),
            _ => None,
        }
    }
}

#[cfg(target_arch = "mips")]
impl From<&str> for BindingKind {
    fn from(kind: &str) -> Self {
        Self(Self::known(kind).map_or_else(|| Cow::Owned(kind.to_owned()), Cow::Borrowed))
    }
}

#[cfg(target_arch = "mips")]
impl<'de> Deserialize<'de> for BindingKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KindVisitor;

        impl serde::de::Visitor<'_> for KindVisitor {
            type Value = BindingKind;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("вид привязки")
            }

            fn visit_str<E: serde::de::Error>(self, kind: &str) -> Result<Self::Value, E> {
                Ok(kind.into())
            }
        }

        deserializer.deserialize_str(KindVisitor)
    }
}

/// Отметки повторной проверки привязки.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BindingRecheck(
    #[cfg(not(target_arch = "mips"))] Option<Box<BindingRecheckTimes>>,
    // При восстановлении большого каталога MIPS быстрее читает отметки из самой привязки.
    #[cfg(target_arch = "mips")] BindingRecheckTimes,
);

#[derive(Clone, Debug, Default, PartialEq)]
struct BindingRecheckTimes {
    since: Option<i64>,
    monotonic: Option<Instant>,
}

impl BindingRecheck {
    fn new(since: Option<i64>, monotonic: Option<Instant>) -> Self {
        let mut recheck = Self::default();
        recheck.set(since, monotonic);
        recheck
    }

    #[inline]
    fn times(&self) -> Option<&BindingRecheckTimes> {
        #[cfg(not(target_arch = "mips"))]
        {
            self.0.as_deref()
        }
        #[cfg(target_arch = "mips")]
        {
            Some(&self.0)
        }
    }

    pub fn since(&self) -> Option<i64> {
        self.times().and_then(|times| times.since)
    }

    pub fn monotonic(&self) -> Option<Instant> {
        self.times().and_then(|times| times.monotonic)
    }

    pub fn set(&mut self, since: Option<i64>, monotonic: Option<Instant>) {
        #[cfg(target_arch = "mips")]
        {
            self.0 = BindingRecheckTimes { since, monotonic };
        }
        #[cfg(not(target_arch = "mips"))]
        self.set_compact(since, monotonic);
    }

    #[cfg(not(target_arch = "mips"))]
    fn set_compact(&mut self, since: Option<i64>, monotonic: Option<Instant>) {
        if since.is_none() && monotonic.is_none() {
            self.0 = None;
        } else if let Some(times) = self.0.as_mut() {
            **times = BindingRecheckTimes { since, monotonic };
        } else {
            self.0 = Some(Box::new(BindingRecheckTimes { since, monotonic }));
        }
    }

    pub fn set_since(&mut self, since: Option<i64>) {
        self.set(since, self.monotonic());
    }

    fn skip_timestamp(&self) -> bool {
        option_is_zero(&self.since())
    }
}

impl From<Option<i64>> for BindingRecheck {
    fn from(since: Option<i64>) -> Self {
        Self::new(since, None)
    }
}

impl Serialize for BindingRecheck {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        optional_timestamp::serialize(&self.since(), serializer)
    }
}

impl<'de> Deserialize<'de> for BindingRecheck {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        optional_timestamp::deserialize(deserializer).map(Self::from)
    }
}

/// Ноль означает
/// «форма не измерена» и совместим с любой формой; иначе требуется
/// точное равенство.
pub fn binding_shape_fits(stored: u8, observed: u8) -> bool {
    stored == 0 || observed == 0 || stored == observed
}

#[derive(Clone, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(default)]
pub struct GroupKey {
    pub transport: u8,
    pub family: u8,
    pub shape: u8,
    pub probe_path: String,
    pub ech_origin: String,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct DomainObservation {
    pub name: String,
    pub plan_id: String,
    #[serde(flatten)]
    pub key: GroupKey,
    pub evidence: u8,
    #[serde(with = "timestamp")]
    pub at: i64,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct DomainGroup {
    pub suffix: String,
    pub plan_id: String,
    #[serde(flatten)]
    pub key: GroupKey,
    pub evidence_count: u32,
    #[serde(skip)]
    pub at: i64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DomainState {
    /// Производный кеш; источником истины остаётся `domain_observations`.
    pub groups: Vec<DomainGroup>,
    pub observations: Vec<DomainObservation>,
    pub frozen: bool,
    pub disabled: bool,
    pub disabled_at: Option<i64>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub struct NetworkWhitelist {
    pub name: String,
    pub searched: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tx_only: bool,
    #[serde(
        rename = "confirmed_utc",
        default,
        with = "optional_timestamp",
        skip_serializing_if = "option_is_zero"
    )]
    pub confirmed_at: Option<i64>,
}

fn is_false(value: &bool) -> bool {
    !value
}

#[derive(Debug)]
pub struct CatalogError(String);

impl CatalogError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for CatalogError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl StdError for CatalogError {}

impl DomainState {
    /// Проверить сохранённые наблюдения и заново собрать рабочий кеш.
    /// Сохранённым `domain_groups` намеренно не доверяем.
    pub fn restore(&mut self) -> Result<(), CatalogError> {
        crate::groups::restore(self)
    }

    /// Найти самую точную активную группу, охватывающую имя узла.
    pub fn match_domain(&self, name: &str, key: &GroupKey) -> Option<&DomainGroup> {
        crate::groups::match_domain(self, name, key)
    }

    /// Сохранить измеренное наблюдение и обновить производный рабочий кеш.
    pub fn learn(&mut self, observation: DomainObservation) -> Result<bool, CatalogError> {
        crate::groups::learn(self, observation)
    }

    /// Забыть неудачные планы для недоступной точки и обновить кеш.
    pub fn forget_failures(&mut self, name: &str, transport: u8, family: u8) -> usize {
        crate::groups::forget_failures(self, name, transport, family)
    }

    /// Удалить устаревшие записи неудачных планов. Подтверждённые успехи не стареют.
    pub fn expire_failures(&mut self, now: i64, max_age: i64) -> usize {
        crate::groups::expire_failures(self, now, max_age)
    }

    /// Проверить, есть ли запись, которую удалит `expire_failures`.
    pub fn has_expired_failures(&self, now: i64, max_age: i64) -> bool {
        crate::groups::has_expired_failures(self, now, max_age)
    }
}

impl Catalog {
    pub fn has_recent_direct_binding(
        &self,
        host: &str,
        endpoint: SocketAddr,
        transport: u8,
        shape: u8,
        now: i64,
    ) -> bool {
        self.boxes
            .iter()
            .find(|record| record.id == DIRECT_BOX)
            .is_some_and(|record| {
                record.bindings.iter().any(|binding| {
                    binding.target == host
                        && binding.measured_endpoint.as_deref() == Some(&endpoint)
                        && binding.transport == transport
                        && binding.shape == shape
                        && now.saturating_sub(binding.confirmed) < DIRECT_BINDING_REFRESH
                })
            })
    }

    /// Запись штатной проверки прямого HTTPS доступна в каталоге коробок.
    pub fn note_verified_direct(&mut self, mut binding: Binding, endpoint: SocketAddr) {
        binding.kind = "direct".into();
        binding.measured_endpoint = Some(Box::new(endpoint));
        binding.port = endpoint.port();
        let now = binding.confirmed;
        let index = self.r2o_box_ensure(DIRECT_BOX);
        let record = &mut self.boxes[index];
        let existing = record
            .bindings
            .iter()
            .position(|stored| binding_merge_key(stored) == binding_merge_key(&binding));
        if let Some(position) = existing {
            record.bindings[position].confirmed = record.bindings[position].confirmed.max(now);
        } else {
            record.bindings.push(binding);
            trim_checked_bindings(&mut record.bindings, "direct");
        }
        if record.created == 0 {
            record.created = now;
        }
        record.updated = record.updated.max(now);
    }

    pub fn has_recent_initial_binding(
        &self,
        host: &str,
        endpoint: SocketAddr,
        shape: u8,
        tcp_profile: u8,
        plan_id: &str,
        now: i64,
    ) -> bool {
        self.boxes.iter().any(|record| {
            record.bindings.iter().any(|binding| {
                binding.kind == "initial"
                    && binding.target == host
                    && binding.measured_endpoint.as_deref() == Some(&endpoint)
                    && binding.shape == shape
                    && binding.tcp_profile == tcp_profile
                    && binding.plan_id == plan_id
                    && binding.recheck.since().is_none()
                    && now.saturating_sub(binding.confirmed) < DIRECT_BINDING_REFRESH
            })
        })
    }

    /// Сохранить план начального подключения для проверенного имени и адреса.
    pub fn note_verified_initial(
        &mut self,
        mut binding: Binding,
        endpoint: SocketAddr,
        source_text: &str,
        observed: Option<&Fingerprint>,
    ) -> Result<String, String> {
        let canonical = crate::discovery::canonical_plan_text(source_text)?;
        let plan_id = crate::discovery::stable_plan_id(binding.family, binding.shape, &canonical);
        let text = crate::discovery::text_with_id(&canonical, &plan_id)?;
        let box_id = crate::discovery::r2o_box_id_for(self, &text, observed, None);
        binding.kind = "initial".into();
        binding.plan_id = plan_id.as_str().into();
        binding.measured_endpoint = Some(Box::new(endpoint));
        binding.port = endpoint.port();
        binding.level = 3;
        binding.successes = 1;
        let now = binding.confirmed;
        let index = self.r2o_box_ensure(&box_id);
        let record = &mut self.boxes[index];
        if let Some(observed) = observed {
            if record.fingerprint.signals.is_empty() {
                record.fingerprint = observed.clone();
            } else {
                record.fingerprint.merge_verified_diagnosis(observed);
            }
        }
        if !record.plans.iter().any(|saved| saved.id == plan_id) {
            record.plans.push(Plan {
                id: plan_id.as_str().into(),
                proto: "tls".into(),
                text,
                added: now,
                successes: 0,
                enabled: true,
            });
        }
        let existing = record
            .bindings
            .iter()
            .position(|stored| binding_merge_key(stored) == binding_merge_key(&binding));
        if let Some(position) = existing {
            let stored = &mut record.bindings[position];
            stored.confirmed = stored.confirmed.max(now);
            stored.successes = stored.successes.saturating_add(1);
            stored.recheck = BindingRecheck::default();
        } else {
            record.bindings.push(binding);
            trim_checked_bindings(&mut record.bindings, "initial");
        }
        if record.created == 0 {
            record.created = now;
        }
        record.updated = record.updated.max(now);
        Ok(plan_id)
    }

    /// C `box_ensure` (`core/sched.c`): найти коробку по id или создать
    /// пустую запись с этим id. Новые поля — нули, как `memset` в C;
    /// вызывающий заполняет created/updated.
    pub fn r2o_box_ensure(&mut self, id: &str) -> usize {
        if let Some(index) = self.boxes.iter().position(|record| record.id == id) {
            return index;
        }
        self.boxes.push(BoxRecord {
            id: id.to_owned(),
            ..BoxRecord::default()
        });
        self.boxes.len() - 1
    }

    /// Combine the local changes made since `base` with a newer persisted snapshot.
    ///
    /// Catalog persistence is intentionally delayed. Family-specific controllers
    /// can therefore hold stale in-memory snapshots at the same time; applying
    /// only one full snapshot would discard the other controller's changes.
    pub fn merge_concurrent_changes(
        base: &Self,
        local: &Self,
        latest: &Self,
    ) -> Result<Self, CatalogError> {
        let mut merged = Self {
            boxes: merge_entries(
                [&base.boxes[..], &local.boxes[..], &latest.boxes[..]]
                    .map(|items| (items, items.len())),
                |record| record.id.as_str(),
                merge_box_record,
                Vec::with_capacity,
            ),
            domain_state: merge_optional(
                base.domain_state.as_ref(),
                local.domain_state.as_ref(),
                latest.domain_state.as_ref(),
                merge_domain_state,
            ),
            network_whitelist: merge_optional(
                base.network_whitelist.as_ref(),
                local.network_whitelist.as_ref(),
                latest.network_whitelist.as_ref(),
                merge_network_whitelist,
            ),
        };
        if let Some(state) = &mut merged.domain_state {
            state.restore()?;
        }
        merged.validate()?;
        Ok(merged)
    }

    /// Использовать рабочий снимок, когда слияние дало бы тот же каталог.
    pub fn merge_for_save<'a>(
        base: &Self,
        local: &'a Self,
        latest: &Self,
    ) -> Result<Cow<'a, Self>, CatalogError> {
        if latest == base && boxes_keep_merge_order(&base.boxes, &local.boxes) {
            if let Some(state) = &local.domain_state {
                let mut rebuilt = state.clone();
                rebuilt.restore()?;
                if rebuilt != *state {
                    let mut merged = local.clone();
                    merged.domain_state = Some(rebuilt);
                    merged.validate()?;
                    return Ok(Cow::Owned(merged));
                }
            }
            local.validate()?;
            return Ok(Cow::Borrowed(local));
        }
        Self::merge_concurrent_changes(base, local, latest).map(Cow::Owned)
    }

    pub fn parse(input: &[u8]) -> Result<Self, CatalogError> {
        if input.len() as u64 > MAX_CATALOG_BYTES {
            return Err(CatalogError::new("catalog file exceeds 64 MiB"));
        }
        check_json_depth(input)?;
        let decoded: CatalogInput = {
            // Словарь нужен только на время чтения большого снимка.
            #[cfg(target_arch = "mips")]
            let _plan_ids = (input.len() >= 48 * 1024).then(RestorePlanIds::begin);
            serde_json::from_slice(input)
        }
        .map_err(|error| CatalogError::new(format!("invalid catalog JSON: {error}")))?;
        if decoded.schema.is_some_and(|schema| schema != 1) {
            return Err(CatalogError::new("unsupported catalog schema"));
        }
        if decoded
            .domain_observations
            .as_ref()
            .is_some_and(|observations| observations.len() > MAX_DOMAIN_OBSERVATIONS)
        {
            return Err(CatalogError::new("too many domain observations"));
        }

        let domain_state = if decoded.domain_observations.is_some()
            || decoded.domain_groups_frozen.is_some()
            || decoded.domain_groups_disabled.is_some()
            || decoded.domain_groups_disabled_at.is_some()
        {
            Some(DomainState {
                groups: Vec::new(),
                observations: decoded.domain_observations.unwrap_or_default(),
                frozen: decoded.domain_groups_frozen.unwrap_or_default(),
                disabled: decoded.domain_groups_disabled.unwrap_or_default(),
                disabled_at: decoded.domain_groups_disabled_at,
            })
        } else {
            None
        };
        let mut catalog = Self {
            boxes: decoded.boxes,
            domain_state,
            network_whitelist: decoded.network_whitelist,
        };
        for record in &mut catalog.boxes {
            // У старой RAW-привязки без профиля нельзя восстановить точную область.
            record
                .bindings
                .retain(|binding| binding.kind != "raw" || !binding.raw_profile.is_empty());
        }
        catalog.validate()?;
        if let Some(state) = &mut catalog.domain_state {
            state.restore()?;
        }
        catalog.prune_unavailable_domain_groups();
        Ok(catalog)
    }

    /// Убирает одинаковые программы до установки привязок в datapath.
    pub fn fold_equivalent_plans(&mut self) -> usize {
        let globally_referenced = self
            .domain_state
            .iter()
            .flat_map(|state| &state.observations)
            .map(|observation| observation.plan_id.as_str())
            .collect();
        self.boxes
            .iter_mut()
            .map(|record| {
                let before = record.plans.len();
                record.fold_plan_aliases(&globally_referenced);
                before - record.plans.len()
            })
            .sum()
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self, CatalogError> {
        let path = path.as_ref();
        let file = File::open(path)
            .map_err(|error| CatalogError::new(format!("{}: {error}", path.display())))?;
        let metadata = file
            .metadata()
            .map_err(|error| CatalogError::new(format!("{}: {error}", path.display())))?;
        if metadata.len() > MAX_CATALOG_BYTES {
            return Err(CatalogError::new("catalog file exceeds 64 MiB"));
        }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.take(MAX_CATALOG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| CatalogError::new(format!("{}: {error}", path.display())))?;
        Self::parse(&bytes)
    }

    /// Импортировать каталог донора, переименовав заголовки планов и не заменяя цель.
    pub fn import_donor_file(
        source: impl AsRef<Path>,
        destination: impl AsRef<Path>,
        updated: i64,
    ) -> Result<bool, CatalogError> {
        let source = source.as_ref();
        let destination = destination.as_ref();
        if destination_exists(destination)? {
            return Ok(false);
        }
        let metadata = fs::symlink_metadata(source)
            .map_err(|error| CatalogError::new(format!("не открыть каталог донора: {error}")))?;
        if !metadata.file_type().is_file() {
            return Err(CatalogError::new(
                "каталог донора должен быть обычным файлом",
            ));
        }
        let mut catalog = Self::load(source)?;
        for record in &mut catalog.boxes {
            for plan in &mut record.plans {
                rename_donor_plan_header(&mut plan.text).map_err(|error| {
                    CatalogError::new(format!(
                        "план {} нельзя безопасно перенести: {error}",
                        plan.id
                    ))
                })?;
                crate::plan_text::compile_text(&plan.text).map_err(|error| {
                    CatalogError::new(format!(
                        "план {} не проходит проверку R2O: {error}",
                        plan.id
                    ))
                })?;
            }
        }
        let content = catalog.serialize_json_at(updated, false)?;
        if content.len() as u64 > MAX_CATALOG_BYTES {
            return Err(CatalogError::new(
                "импортированный каталог превышает предел 64 МиБ",
            ));
        }
        let sequence = NEXT_DONOR_IMPORT.fetch_add(1, Ordering::Relaxed);
        write_new_catalog(destination, content.as_bytes(), sequence)
    }

    /// Оценка памяти для массивов коробок, планов и привязок, текста планов
    /// с завершающим байтом и самой структуры `DomainState`.
    pub fn memory_bytes(&self) -> u64 {
        let mut bytes = (self.boxes.len() * std::mem::size_of::<BoxRecord>()) as u64;
        for box_record in &self.boxes {
            bytes += (box_record.measured_properties.capacity()
                * std::mem::size_of::<BoxProperties>()) as u64;
            bytes += (box_record.plans.len() * std::mem::size_of::<Plan>()) as u64;
            bytes += (box_record.bindings.len() * std::mem::size_of::<Binding>()) as u64;
            for plan in &box_record.plans {
                bytes += plan.text.len() as u64 + 1;
            }
        }
        if self.domain_state.is_some() {
            bytes += std::mem::size_of::<DomainState>() as u64;
        }
        bytes
    }

    pub fn to_json_at(&self, updated: i64) -> Result<String, CatalogError> {
        self.serialize_json_at(updated, true)
    }

    fn serialize_json_at(&self, updated: i64, pretty: bool) -> Result<String, CatalogError> {
        let mut bytes = Vec::with_capacity(128);
        self.write_json_at(&mut bytes, updated, pretty)?;
        String::from_utf8(bytes)
            .map_err(|error| CatalogError::new(format!("serialize catalog: {error}")))
    }

    fn write_json_at(
        &self,
        mut writer: impl Write,
        updated: i64,
        pretty: bool,
    ) -> Result<(), CatalogError> {
        self.validate()?;
        validate_timestamp(updated)?;
        let mut rebuilt_domain_state = self.domain_state.clone();
        if let Some(state) = &mut rebuilt_domain_state {
            state.restore()?;
        }
        let domain_groups = rebuilt_domain_state
            .as_ref()
            .map(|state| state.groups.as_slice());
        let domain_observations = self
            .domain_state
            .as_ref()
            .map(|state| state.observations.as_slice());
        let domain_groups_frozen = self.domain_state.as_ref().map(|state| state.frozen);
        let domain_groups_disabled = self.domain_state.as_ref().map(|state| state.disabled);
        let domain_groups_disabled_at = self
            .domain_state
            .as_ref()
            .and_then(|state| state.disabled_at.filter(|at| *at != 0));
        let network_whitelist = self
            .network_whitelist
            .as_ref()
            .filter(|network| network.searched || !network.name.is_empty());
        let output = CatalogOutput {
            schema: 1,
            updated,
            boxes: &self.boxes,
            domain_groups,
            domain_observations,
            domain_groups_frozen,
            domain_groups_disabled,
            domain_groups_disabled_at,
            network_whitelist,
        };
        if pretty {
            serde_json::to_writer_pretty(&mut writer, &output)
        } else {
            serde_json::to_writer(&mut writer, &output)
        }
        .map_err(|error| CatalogError::new(format!("serialize catalog: {error}")))?;
        writer
            .write_all(b"\n")
            .map_err(|error| CatalogError::new(format!("write catalog: {error}")))
    }

    /// Сохранить полный снимок и синхронизировать файл и каталог до и после переименования.
    pub fn save_atomic(&self, path: impl AsRef<Path>, updated: i64) -> Result<(), CatalogError> {
        write_atomic(
            path.as_ref(),
            16 * 1024,
            MAX_CATALOG_BYTES,
            false,
            |writer| self.write_json_at(writer, updated, false),
        )
    }
}

pub(crate) fn write_atomic(
    path: &Path,
    buffer: usize,
    limit: u64,
    private: bool,
    write: impl FnOnce(&mut CatalogFileWriter) -> Result<(), CatalogError>,
) -> Result<(), CatalogError> {
    let path_bytes = path.to_string_lossy().len();
    if path_bytes > MAX_CATALOG_PATH_BYTES {
        return Err(CatalogError::new("catalog path exceeds 255 bytes"));
    }
    replace_file_atomic(path, private, |file| {
        let mut writer = CatalogFileWriter {
            inner: BufWriter::with_capacity(buffer, file),
            remaining: limit,
        };
        write(&mut writer)?;
        writer
            .flush()
            .map_err(|error| CatalogError::new(format!("write catalog: {error}")))?;
        writer
            .inner
            .get_ref()
            .sync_all()
            .map_err(|error| CatalogError::new(format!("sync catalog: {error}")))
    })?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| CatalogError::new(format!("sync catalog directory: {error}")))
}

pub(crate) fn replace_file_atomic(
    path: &Path,
    private: bool,
    write: impl FnOnce(File) -> Result<(), CatalogError>,
) -> Result<(), CatalogError> {
    if path.file_name().is_none() {
        return Err(CatalogError::new("нет имени файла для записи"));
    }
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| CatalogError::new(format!("system clock: {error}")))?
        .as_nanos();
    let sequence = NEXT_ATOMIC_REPLACEMENT.fetch_add(1, Ordering::Relaxed);
    let temporary_path = path.with_file_name(format!(
        ".r2o-new.{}.{nonce}.{sequence}",
        std::process::id()
    ));

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let file = options
        .open(&temporary_path)
        .map_err(|error| CatalogError::new(format!("{}: {error}", temporary_path.display())))?;
    let result = write(file).and_then(|()| {
        fs::rename(&temporary_path, path)
            .map_err(|error| CatalogError::new(format!("не заменить {}: {error}", path.display())))
    });
    if result.is_err() {
        let _ = fs::remove_file(&temporary_path);
    }
    result
}

impl Catalog {
    pub fn measured_box_properties(
        &self,
        observed: &Fingerprint,
        scope: ProbeScope,
    ) -> Option<&DpiProps> {
        let mut models = self
            .boxes
            .iter()
            .filter(|record| record.fingerprint.is_compatible_with(observed));
        let record = models.next()?;
        if models.next().is_some() {
            return None;
        }
        record
            .measured_properties
            .iter()
            .find(|row| row.scope == scope)
            .map(|row| &row.measured)
    }

    pub fn note_box_properties(
        &mut self,
        owner: &str,
        observed: &Fingerprint,
        properties: BoxProperties,
    ) {
        if !properties.valid_scope() || properties.measured == DpiProps::default() {
            return;
        }
        let Some(record) = self
            .boxes
            .iter_mut()
            .find(|record| record.id == owner && record.fingerprint.is_compatible_with(observed))
        else {
            return;
        };
        if let Some(saved) = record
            .measured_properties
            .iter_mut()
            .find(|row| row.scope == properties.scope)
        {
            saved.measured = DpiProps::merge_measured(None, &saved.measured, &properties.measured);
        } else if record.measured_properties.len() < MAX_BOX_PROPERTY_SCOPES {
            record.measured_properties.push(properties);
        }
    }

    pub fn match_fingerprint(&self, observed: &Fingerprint) -> Option<usize> {
        self.boxes
            .iter()
            .position(|box_record| box_record.fingerprint.is_compatible_with(observed))
    }

    /// C `prune_unavailable_domain_groups`: удалить группы без enabled-плана.
    fn prune_unavailable_domain_groups(&mut self) {
        let Self {
            domain_state,
            boxes,
            ..
        } = self;
        let Some(state) = domain_state else {
            return;
        };
        state.groups.retain(|group| {
            // C `transport==17 ? "quic" : "tls"`, `strcmp` по id/proto.
            let proto = if group.key.transport == 17 {
                "quic"
            } else {
                "tls"
            };
            boxes.iter().any(|box_record| {
                box_record.plans.iter().any(|plan| {
                    plan.enabled
                        && !plan.text.is_empty()
                        && plan.id == group.plan_id
                        && plan.proto == proto
                })
            })
        });
    }

    fn validate(&self) -> Result<(), CatalogError> {
        for (box_index, box_record) in self.boxes.iter().enumerate() {
            validate_string(&box_record.id, 39, "box.id")?;
            if box_record.measured_properties.len() > MAX_BOX_PROPERTY_SCOPES
                || box_record
                    .measured_properties
                    .iter()
                    .enumerate()
                    .any(|(index, row)| {
                        !row.valid_scope()
                            || box_record.measured_properties[..index]
                                .iter()
                                .any(|prior| prior.scope == row.scope)
                    })
            {
                return Err(CatalogError::new(format!(
                    "box {box_index}: invalid measured properties"
                )));
            }
            if box_record.fingerprint.signals.len() > MAX_SIGNALS {
                return Err(CatalogError::new(format!(
                    "box {box_index}: fingerprint has more than {MAX_SIGNALS} signals"
                )));
            }
            validate_timestamp(box_record.created)?;
            validate_timestamp(box_record.updated)?;
            for signal in &box_record.fingerprint.signals {
                validate_string(&signal.kind, 23, "signal.kind")?;
            }
            for plan in &box_record.plans {
                validate_plan_id(&plan.id, "plan.id")?;
                validate_string(&plan.proto, 7, "plan.proto")?;
                validate_string(&plan.text, usize::MAX, "plan.text")?;
                validate_timestamp(plan.added)?;
            }
            box_record.bindings.try_for_each(|binding| {
                validate_string(&binding.kind, 7, "binding.kind")?;
                validate_string(&binding.target, 255, "binding.target")?;
                validate_plan_id(&binding.plan_id, "binding.plan_id")?;
                validate_string(&binding.probe_path, 511, "binding.probe_path")?;
                validate_string(&binding.ech_origin, 255, "binding.ech_origin")?;
                validate_timestamp(binding.confirmed)?;
                if !matches!(binding.family, 4 | 6) {
                    return Err(CatalogError::new(format!(
                        "box {box_index}: binding.family must be 4 or 6"
                    )));
                }
                if binding.tcp_profile > 2 {
                    return Err(CatalogError::new(format!(
                        "box {box_index}: binding.tcp_profile must be 0, 1 or 2"
                    )));
                }
                if binding.kind == "direct"
                    && (box_record.id != DIRECT_BOX
                        || binding.enabled
                        || binding.level != 0
                        || !binding.plan_id.is_empty()
                        || !matches!(binding.transport, 6 | 17)
                        || binding.tcp_profile != 0
                            && (binding.transport != 6
                                || binding.port != 443
                                || binding.verified_by != 1
                                || !matches!(
                                    binding.shape,
                                    r2o_core::control::SHAPE_MODERN
                                        | r2o_core::control::SHAPE_LEGACY
                                        | r2o_core::control::SHAPE_ECH_TCP
                                ))
                        || !binding
                            .measured_endpoint
                            .as_deref()
                            .is_some_and(|endpoint| {
                                binding.port != 0
                                    && endpoint.port() == binding.port
                                    && endpoint.is_ipv4() == (binding.family == 4)
                            }))
                {
                    return Err(CatalogError::new(format!(
                        "box {box_index}: invalid direct binding"
                    )));
                }
                if binding.kind == "initial"
                    && (binding.enabled
                        || binding.level != 3
                        || binding.plan_id.is_empty()
                        || binding.transport != 6
                        || !binding
                            .measured_endpoint
                            .as_deref()
                            .is_some_and(|endpoint| {
                                binding.port != 0
                                    && endpoint.port() == binding.port
                                    && endpoint.is_ipv4() == (binding.family == 4)
                            }))
                {
                    return Err(CatalogError::new(format!(
                        "box {box_index}: invalid initial plan binding"
                    )));
                }
                if (binding.kind == "raw" || !binding.raw_profile.is_empty())
                    && !crate::raw_discovery::valid_binding(binding)
                {
                    return Err(CatalogError::new(format!(
                        "box {box_index}: invalid RAW endpoint binding"
                    )));
                }
                if let Some(recheck_since) = binding.recheck.since() {
                    validate_timestamp(recheck_since)?;
                }
                Ok(())
            })?;
        }
        if let Some(groups) = &self.domain_state {
            if groups.groups.len() > MAX_DOMAIN_GROUPS {
                return Err(CatalogError::new("too many domain groups"));
            }
            if groups.observations.len() > MAX_DOMAIN_OBSERVATIONS {
                return Err(CatalogError::new("too many domain observations"));
            }
            for group in &groups.groups {
                validate_string(&group.suffix, 255, "domain_group.suffix")?;
                validate_string(&group.plan_id, 39, "domain_group.plan_id")?;
                validate_group_key(&group.key)?;
            }
            for observation in &groups.observations {
                validate_string(&observation.name, 255, "domain_observation.name")?;
                validate_string(&observation.plan_id, 39, "domain_observation.plan_id")?;
                validate_group_key(&observation.key)?;
                validate_timestamp(observation.at)?;
            }
            if let Some(disabled_at) = groups.disabled_at {
                validate_timestamp(disabled_at)?;
            }
        }
        if let Some(network) = &self.network_whitelist {
            validate_string(&network.name, 255, "network_whitelist.name")?;
            if let Some(confirmed_at) = network.confirmed_at {
                validate_timestamp(confirmed_at)?;
            }
        }
        Ok(())
    }
}

fn rename_donor_plan_header(text: &mut String) -> Result<(), String> {
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let content = line.strip_suffix('\n').unwrap_or(line);
        let trimmed = content.trim_matches([' ', '\t', '\r']);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            offset += line.len();
            continue;
        }
        let leading = content.len() - content.trim_start_matches([' ', '\t']).len();
        let start = offset + leading;
        if let Some(rest) = trimmed.strip_prefix("d2k-plan") {
            if rest.is_empty() || rest.starts_with([' ', '\t']) {
                text.replace_range(start..start + "d2k-plan".len(), "r2o-plan");
                return Ok(());
            }
        }
        if trimmed.starts_with("r2o-plan ") {
            return Ok(());
        }
        return Err("первая директива должна задавать заголовок плана".into());
    }
    Err("текст плана пуст".into())
}

fn destination_exists(path: &Path) -> Result<bool, CatalogError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(CatalogError::new(format!(
            "не проверить целевой каталог: {error}"
        ))),
    }
}

fn write_new_catalog(path: &Path, content: &[u8], sequence: usize) -> Result<bool, CatalogError> {
    if path.to_string_lossy().len() > MAX_CATALOG_PATH_BYTES {
        return Err(CatalogError::new("путь целевого каталога длиннее 255 байт"));
    }
    if destination_exists(path)? {
        return Ok(false);
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|error| CatalogError::new(format!("не создать каталог состояния: {error}")))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| CatalogError::new("у целевого каталога нет имени файла"))?;
    let mut temporary_name = file_name.to_os_string();
    temporary_name.push(format!(".import.{}.{}", std::process::id(), sequence));
    let temporary = path.with_file_name(temporary_name);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temporary)
        .map_err(|error| CatalogError::new(format!("не создать временный каталог: {error}")))?;
    let result = (|| {
        file.write_all(content)
            .map_err(|error| CatalogError::new(format!("не записать каталог: {error}")))?;
        file.sync_all()
            .map_err(|error| CatalogError::new(format!("не синхронизировать каталог: {error}")))?;
        drop(file);
        match fs::hard_link(&temporary, path) {
            Ok(()) => {
                File::open(parent)
                    .and_then(|directory| directory.sync_all())
                    .map_err(|error| {
                        CatalogError::new(format!("не закрепить каталог состояния: {error}"))
                    })?;
                Ok(true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(error) => Err(CatalogError::new(format!(
                "не опубликовать импортированный каталог: {error}"
            ))),
        }
    })();
    let _ = fs::remove_file(&temporary);
    result
}

#[cfg(test)]
#[test]
fn импорт_не_удаляет_файл_который_ему_не_удалось_создать() {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory =
        std::env::temp_dir().join(format!("r2o-import-temp-{}-{nonce}", std::process::id()));
    fs::create_dir(&directory).unwrap();
    let path = directory.join("catalog.json");
    let sequence = usize::MAX;
    let occupied = path.with_file_name(format!(
        "catalog.json.import.{}.{sequence}",
        std::process::id()
    ));
    let another_snapshot = "снимок другой операции".as_bytes();
    fs::write(&occupied, another_snapshot).unwrap();

    assert!(write_new_catalog(&path, br#"{"boxes":[]}"#, sequence).is_err());
    assert_eq!(fs::read(&occupied).unwrap(), another_snapshot);
    assert!(!path.exists());
    fs::remove_file(occupied).unwrap();
    fs::remove_dir(directory).unwrap();
}

fn merge_optional<T: Clone + PartialEq>(
    base: Option<&T>,
    local: Option<&T>,
    latest: Option<&T>,
    merge: impl Fn(Option<&T>, &T, &T) -> T,
) -> Option<T> {
    if local == base {
        return latest.cloned();
    }
    if latest == base || local == latest {
        return local.cloned();
    }
    match (local, latest) {
        (Some(local), Some(latest)) => Some(merge(base, local, latest)),
        // A deletion based on the shared baseline wins over a stale edit.
        _ => None,
    }
}

fn merge_entries<'a, T: 'a, K, R>(
    snapshots: [(impl IntoIterator<Item = &'a T>, usize); 3],
    key: impl Fn(&'a T) -> K,
    merge: impl Fn(Option<&T>, &T, &T) -> T,
    with_capacity: impl FnOnce(usize) -> R,
) -> R
where
    T: Clone + PartialEq,
    K: Eq + Hash,
    R: Extend<T>,
{
    let capacity = snapshots.iter().map(|(_, len)| *len).max().unwrap_or(0);
    let mut index = HashMap::with_capacity(capacity);
    let mut rows = Vec::with_capacity(capacity);
    for (snapshot, (records, _)) in snapshots.into_iter().enumerate() {
        for record in records {
            let row = *index.entry(key(record)).or_insert_with(|| {
                let next = rows.len();
                rows.push([None; 3]);
                next
            });
            // Как и при последовательном поиске, берём первую строку снимка.
            rows[row][snapshot].get_or_insert(record);
        }
    }
    drop(index);
    let mut merged = with_capacity(rows.len());
    merged.extend(
        rows.into_iter()
            .filter_map(|[base, local, latest]| merge_optional(base, local, latest, &merge)),
    );
    merged
}

fn boxes_keep_merge_order(base: &[BoxRecord], local: &[BoxRecord]) -> bool {
    let mut positions = HashMap::with_capacity(base.len().max(local.len()));
    for (position, record) in base.iter().enumerate() {
        positions.entry(record.id.as_str()).or_insert(position);
    }
    let mut next_new = base.len();
    let mut minimum = 0;
    for record in local {
        let position = *positions.entry(record.id.as_str()).or_insert_with(|| {
            let position = next_new;
            next_new += 1;
            position
        });
        if position < minimum {
            return false;
        }
        minimum = position + 1;
    }
    true
}

fn merge_field<T: Clone + PartialEq>(base: Option<&T>, local: &T, latest: &T) -> T {
    if base.is_some_and(|base| local == base) {
        latest.clone()
    } else {
        local.clone()
    }
}

fn merge_counter(base: Option<i32>, local: i32, latest: i32) -> i32 {
    match base {
        Some(base) if local == base => latest,
        Some(base) if latest == base => local,
        Some(base) => {
            let merged = i64::from(base) + i64::from(local) - i64::from(base) + i64::from(latest)
                - i64::from(base);
            merged.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
        }
        None => local.saturating_add(latest),
    }
}

fn trim_checked_bindings(bindings: &mut CatalogBindings, kind: &str) {
    let count = bindings
        .iter()
        .filter(|binding| binding.kind.as_str() == kind)
        .count();
    for _ in DIRECT_BINDINGS_MAX..count {
        let Some((oldest, _)) = bindings
            .iter()
            .enumerate()
            .filter(|(_, binding)| binding.kind.as_str() == kind)
            .min_by_key(|(_, binding)| binding.confirmed)
        else {
            break;
        };
        bindings.remove(oldest);
    }
}

fn merge_box_record(base: Option<&BoxRecord>, local: &BoxRecord, latest: &BoxRecord) -> BoxRecord {
    let base_fingerprint = base.map(|base| &base.fingerprint);
    let base_fingerprint_default = Fingerprint::default();
    let base_fingerprint = base_fingerprint.unwrap_or(&base_fingerprint_default);
    let signals = merge_entries(
        [
            &base_fingerprint.signals,
            &local.fingerprint.signals,
            &latest.fingerprint.signals,
        ]
        .map(|items| (items, items.len())),
        |signal| {
            (
                signal.kind.as_str(),
                signal.ttl,
                signal.ttl_delta,
                signal.tos,
                signal.ipid,
                signal.volume,
            )
        },
        merge_signal,
        Vec::with_capacity,
    );
    let fingerprint = Fingerprint {
        method: merge_field(
            Some(&base_fingerprint.method),
            &local.fingerprint.method,
            &latest.fingerprint.method,
        ),
        signals,
    };
    let base_properties = base.map_or(&[][..], |base| base.measured_properties.as_slice());
    let mut measured_properties = merge_entries(
        [
            base_properties,
            &local.measured_properties,
            &latest.measured_properties,
        ]
        .map(|items| (items, items.len())),
        |row| row.scope,
        |base, local, latest| BoxProperties {
            scope: local.scope,
            measured: DpiProps::merge_measured(
                base.map(|row| &row.measured),
                &local.measured,
                &latest.measured,
            ),
        },
        Vec::with_capacity,
    );
    measured_properties.truncate(MAX_BOX_PROPERTY_SCOPES);
    let base_plans = base.map_or(&[][..], |base| base.plans.as_slice());
    let plans = merge_entries(
        [base_plans, &local.plans, &latest.plans].map(|items| (items, items.len())),
        |plan| plan.id.as_str(),
        merge_plan,
        Vec::with_capacity,
    );
    let empty = CatalogBindings::default();
    let base_bindings = base.map_or(&empty, |base| &base.bindings);
    let mut bindings = merge_entries(
        [base_bindings, &local.bindings, &latest.bindings].map(|items| (items, items.len())),
        binding_merge_key,
        merge_binding,
        CatalogBindings::with_capacity,
    );
    if local.id == DIRECT_BOX {
        trim_checked_bindings(&mut bindings, "direct");
    }
    trim_checked_bindings(&mut bindings, "initial");

    BoxRecord {
        id: local.id.clone(),
        created: local.created.min(latest.created),
        updated: local.updated.max(latest.updated),
        fingerprint,
        measured_properties,
        plans,
        bindings,
    }
}

fn merge_signal(base: Option<&Signal>, local: &Signal, latest: &Signal) -> Signal {
    Signal {
        kind: merge_field(base.map(|base| &base.kind), &local.kind, &latest.kind),
        ttl: merge_field(base.map(|base| &base.ttl), &local.ttl, &latest.ttl),
        ttl_delta: merge_field(
            base.map(|base| &base.ttl_delta),
            &local.ttl_delta,
            &latest.ttl_delta,
        ),
        tos: merge_field(base.map(|base| &base.tos), &local.tos, &latest.tos),
        ipid: merge_field(base.map(|base| &base.ipid), &local.ipid, &latest.ipid),
        volume: merge_field(base.map(|base| &base.volume), &local.volume, &latest.volume),
        seen: merge_counter(base.map(|base| base.seen), local.seen, latest.seen),
        packets: merge_field(
            base.map(|base| &base.packets),
            &local.packets,
            &latest.packets,
        ),
        rst_peer_mismatch: local.rst_peer_mismatch || latest.rst_peer_mismatch,
    }
}

fn merge_plan(base: Option<&Plan>, local: &Plan, latest: &Plan) -> Plan {
    Plan {
        id: local.id.clone(),
        proto: merge_field(base.map(|base| &base.proto), &local.proto, &latest.proto),
        text: merge_field(base.map(|base| &base.text), &local.text, &latest.text),
        added: local.added.max(latest.added),
        successes: merge_counter(
            base.map(|base| base.successes),
            local.successes,
            latest.successes,
        ),
        enabled: merge_field(
            base.map(|base| &base.enabled),
            &local.enabled,
            &latest.enabled,
        ),
    }
}

#[derive(Clone, Copy)]
struct BindingScopeKey<'a>(&'a Binding);

impl BindingScopeKey<'_> {
    fn fields(
        &self,
    ) -> (
        &str,
        &str,
        u8,
        u8,
        u8,
        u16,
        &str,
        &str,
        Option<(&SocketAddr, u8)>,
    ) {
        let binding = self.0;
        (
            binding.kind.as_str(),
            binding.target.as_str(),
            binding.transport,
            binding.family,
            binding.shape,
            binding.port,
            binding.probe_path.as_ref(),
            binding.ech_origin.as_ref(),
            binding
                .measured_endpoint
                .as_deref()
                .map(|endpoint| (endpoint, binding.tcp_profile)),
        )
    }
}

impl PartialEq for BindingScopeKey<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.fields() == other.fields()
    }
}

impl Eq for BindingScopeKey<'_> {}

impl Hash for BindingScopeKey<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.fields().hash(state);
    }
}

fn binding_merge_key(binding: &Binding) -> (&str, BindingScopeKey<'_>) {
    (binding.plan_id.as_str(), BindingScopeKey(binding))
}

fn merge_binding(base: Option<&Binding>, local: &Binding, latest: &Binding) -> Binding {
    Binding {
        kind: local.kind.to_owned(),
        target: local.target.clone(),
        plan_id: local.plan_id.clone(),
        level: merge_field(base.map(|base| &base.level), &local.level, &latest.level),
        confirmed: local.confirmed.max(latest.confirmed),
        successes: merge_counter(
            base.map(|base| base.successes),
            local.successes,
            latest.successes,
        ),
        enabled: merge_field(
            base.map(|base| &base.enabled),
            &local.enabled,
            &latest.enabled,
        ),
        transport: local.transport,
        port: local.port,
        dns_query_bytes: merge_field(
            base.map(|base| &base.dns_query_bytes),
            &local.dns_query_bytes,
            &latest.dns_query_bytes,
        ),
        raw_profile: merge_field(
            base.map(|base| &base.raw_profile),
            &local.raw_profile,
            &latest.raw_profile,
        ),
        family: local.family,
        shape: local.shape,
        tcp_profile: merge_field(
            base.map(|base| &base.tcp_profile),
            &local.tcp_profile,
            &latest.tcp_profile,
        ),
        measured_endpoint: local.measured_endpoint.clone(),
        verified_by: merge_field(
            base.map(|base| &base.verified_by),
            &local.verified_by,
            &latest.verified_by,
        ),
        input: merge_field(base.map(|base| &base.input), &local.input, &latest.input),
        probe_path: local.probe_path.clone(),
        ech_origin: local.ech_origin.clone(),
        recheck: BindingRecheck::new(
            merge_optional_timestamp(
                base.and_then(|base| base.recheck.since()),
                local.recheck.since(),
                latest.recheck.since(),
            ),
            merge_field(
                base.map(|base| base.recheck.monotonic()).as_ref(),
                &local.recheck.monotonic(),
                &latest.recheck.monotonic(),
            ),
        ),
        budget: merge_field(base.map(|base| &base.budget), &local.budget, &latest.budget),
    }
}

fn merge_optional_timestamp(
    base: Option<i64>,
    local: Option<i64>,
    latest: Option<i64>,
) -> Option<i64> {
    match (base, local, latest) {
        (Some(base), Some(local), Some(latest)) if local == base => Some(latest),
        (Some(base), Some(local), Some(latest)) if latest == base => Some(local),
        (_, Some(local), Some(latest)) => Some(local.max(latest)),
        (_, local, latest) if local == latest => local,
        (Some(base), None, latest) if latest == Some(base) => None,
        (_, None, _) => None,
        (_, local, _) => local,
    }
}

fn domain_observation_key(observation: &DomainObservation) -> (&str, &str, &GroupKey) {
    (
        observation.name.as_str(),
        observation.plan_id.as_str(),
        &observation.key,
    )
}

fn merge_domain_observation(
    _base: Option<&DomainObservation>,
    local: &DomainObservation,
    latest: &DomainObservation,
) -> DomainObservation {
    if local.at > latest.at {
        local.clone()
    } else if latest.at > local.at {
        latest.clone()
    } else {
        let mut merged = local.clone();
        merged.evidence |= latest.evidence;
        merged
    }
}

fn merge_domain_state(
    base: Option<&DomainState>,
    local: &DomainState,
    latest: &DomainState,
) -> DomainState {
    let base_observations = base.map_or(&[][..], |base| base.observations.as_slice());
    let mut observations: Vec<_> = merge_entries(
        [base_observations, &local.observations, &latest.observations]
            .map(|items| (items, items.len())),
        domain_observation_key,
        merge_domain_observation,
        Vec::with_capacity,
    );

    // A non-failure observation replaces another plan's non-failure observation
    // for the same domain and group, matching DomainState::learn's bounded slots.
    let mut normalized = Vec::with_capacity(observations.len());
    for observation in observations.drain(..) {
        if observation.evidence & 4 == 0
            && let Some(slot) = normalized.iter().position(|previous: &DomainObservation| {
                previous.name == observation.name
                    && previous.key == observation.key
                    && previous.evidence & 4 == 0
            })
        {
            if observation.at >= normalized[slot].at {
                normalized[slot] = observation;
            }
        } else {
            normalized.push(observation);
        }
    }
    if normalized.len() > 256 {
        normalized.sort_by(|left, right| {
            left.at
                .cmp(&right.at)
                .then_with(|| left.name.cmp(&right.name))
                .then_with(|| left.plan_id.cmp(&right.plan_id))
        });
        normalized.drain(..normalized.len() - 256);
    }

    let base_disabled_at = base.and_then(|base| base.disabled_at);
    let disabled_at = match (base_disabled_at, local.disabled_at, latest.disabled_at) {
        (Some(base), local, latest) if local == Some(base) => latest,
        (Some(base), local, latest) if latest == Some(base) => local,
        (_, Some(local), Some(latest)) => Some(local.max(latest)),
        (_, local, latest) if local == latest => local,
        (_, Some(value), None) | (_, None, Some(value)) => Some(value),
        _ => None,
    };
    DomainState {
        groups: Vec::new(),
        observations: normalized,
        frozen: merge_field(base.map(|base| &base.frozen), &local.frozen, &latest.frozen),
        disabled: merge_field(
            base.map(|base| &base.disabled),
            &local.disabled,
            &latest.disabled,
        ),
        disabled_at,
    }
}

fn merge_network_whitelist(
    base: Option<&NetworkWhitelist>,
    local: &NetworkWhitelist,
    latest: &NetworkWhitelist,
) -> NetworkWhitelist {
    let local_confirmed = local.confirmed_at.unwrap_or_default();
    let latest_confirmed = latest.confirmed_at.unwrap_or_default();
    let name = if local_confirmed > latest_confirmed {
        local.name.clone()
    } else if latest_confirmed > local_confirmed {
        latest.name.clone()
    } else {
        merge_field(base.map(|base| &base.name), &local.name, &latest.name)
    };
    let confirmed_at = match (
        base.and_then(|base| base.confirmed_at),
        local.confirmed_at,
        latest.confirmed_at,
    ) {
        (Some(base), Some(local), latest) if local == base => latest,
        (Some(base), local, Some(latest)) if latest == base => local,
        (_, Some(local), Some(latest)) => Some(local.max(latest)),
        (_, local, latest) if local == latest => local,
        (_, Some(value), None) | (_, None, Some(value)) => Some(value),
        _ => None,
    };
    NetworkWhitelist {
        name,
        searched: local.searched || latest.searched,
        tx_only: merge_field(
            base.map(|base| &base.tx_only),
            &local.tx_only,
            &latest.tx_only,
        ),
        confirmed_at,
    }
}

fn same_signal(saved: &Signal, observed: &Signal) -> bool {
    match saved.kind.as_str() {
        "volume" | "rx-volume" | "rx-volume-wire" => {
            (i64::from(saved.volume) - i64::from(observed.volume)).abs() <= VOLUME_SLACK
        }
        _ => {
            saved.ttl.abs_diff(observed.ttl) <= TTL_SLACK
                && saved.tos == observed.tos
                && saved.ipid == observed.ipid
        }
    }
}

fn validate_group_key(key: &GroupKey) -> Result<(), CatalogError> {
    validate_string(&key.probe_path, 255, "domain.probe_path")?;
    validate_string(&key.ech_origin, 255, "domain.ech_origin")
}

fn validate_plan_id(id: &CatalogPlanId, field: &str) -> Result<(), CatalogError> {
    #[cfg(target_arch = "mips")]
    {
        id.validate(field)
    }
    #[cfg(not(target_arch = "mips"))]
    {
        validate_string(id, MAX_PLAN_ID_BYTES, field)
    }
}

fn validate_string(value: &str, max_bytes: usize, field: &str) -> Result<(), CatalogError> {
    if value.as_bytes().contains(&0) {
        return Err(CatalogError::new(format!("{field} contains NUL")));
    }
    if value.len() > max_bytes {
        return Err(CatalogError::new(format!(
            "{field} exceeds {max_bytes} bytes"
        )));
    }
    Ok(())
}

fn is_zero<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

fn default_family() -> u8 {
    4
}

fn serialize_family<S>(family: &u8, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_u8(if *family == 0 { 4 } else { *family })
}

fn null_to_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn check_json_depth(mut input: &[u8]) -> Result<(), CatalogError> {
    let mut depth = 0_usize;
    while let Some((&byte, rest)) = input.split_first() {
        input = rest;
        match byte {
            b'"' => loop {
                let Some(index) = memchr::memchr2(b'"', b'\\', input) else {
                    return Ok(());
                };
                let quote = input[index] == b'"';
                let Some(rest) = input.get(index + if quote { 1 } else { 2 }..) else {
                    return Ok(());
                };
                input = rest;
                if quote {
                    break;
                }
            },
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_JSON_DEPTH {
                    return Err(CatalogError::new(format!(
                        "JSON nesting exceeds {MAX_JSON_DEPTH} levels"
                    )));
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

fn parse_timestamp(value: &str) -> Result<i64, String> {
    // В файлах каталога даты записываются с точностью до секунды.
    if let Some(seconds) = parse_whole_utc_timestamp(value.as_bytes()) {
        return Ok(seconds);
    }
    if !value.ends_with('Z') {
        return Err("timestamp must be UTC RFC3339 with a Z suffix".into());
    }
    let parsed = OffsetDateTime::parse(value, &Rfc3339).map_err(|error| error.to_string())?;
    if parsed.offset() != UtcOffset::UTC {
        return Err("timestamp must use UTC".into());
    }
    Ok(parsed.unix_timestamp())
}

fn parse_whole_utc_timestamp(bytes: &[u8]) -> Option<i64> {
    let &[
        y0,
        y1,
        y2,
        y3,
        b'-',
        m0,
        m1,
        b'-',
        d0,
        d1,
        b'T',
        h0,
        h1,
        b':',
        n0,
        n1,
        b':',
        s0,
        s1,
        b'Z',
    ] = bytes
    else {
        return None;
    };
    let year_in_century = i32::from(parse_decimal_pair(y2, y3)?);
    let (year_start, leap) = if [y0, y1] == *b"20" {
        // В 2000–2099 годах високосный день добавляется каждые четыре года.
        (
            days_before_year(2000) + year_in_century * 365 + (year_in_century + 3) / 4,
            year_in_century % 4 == 0,
        )
    } else {
        let year = i32::from(parse_decimal_pair(y0, y1)?) * 100 + year_in_century;
        (
            days_before_year(year),
            year % 4 == 0 && (year % 100 != 0 || year % 400 == 0),
        )
    };
    let month = usize::from(parse_decimal_pair(m0, m1)?.checked_sub(1)?);
    let day = i32::from(parse_decimal_pair(d0, d1)?);
    let hour = i32::from(parse_decimal_pair(h0, h1)?);
    let minute = i32::from(parse_decimal_pair(n0, n1)?);
    let second = i32::from(parse_decimal_pair(s0, s1)?);
    if hour >= 24 || minute >= 60 || second >= 60 {
        return None;
    }

    // Год и месяц уже разобраны из фиксированного формата UTC.
    // Считаем дни и секунды отдельно, расширяя до i64 при переводе в Unix-время.
    const MONTH_STARTS: [i32; 13] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334, 365];
    let [start, end, ..] = MONTH_STARTS.get(month..)? else {
        return None;
    };
    let month_length = end - start + i32::from(leap && month == 1);
    if !(1..=month_length).contains(&day) {
        return None;
    }
    let days = year_start - days_before_year(1970) + start + i32::from(leap && month > 1) + day - 1;
    let seconds = hour * 3600 + minute * 60 + second;
    Some(i64::from(days) * 86_400 + i64::from(seconds))
}

// Число дней до 1 января года, включая високосный 0000 год.
const fn days_before_year(year: i32) -> i32 {
    year * 365 + (year + 3) / 4 - (year + 99) / 100 + (year + 399) / 400
}

fn parse_decimal_pair(first: u8, second: u8) -> Option<u8> {
    let first = first.wrapping_sub(b'0');
    let second = second.wrapping_sub(b'0');
    if first > 9 || second > 9 {
        return None;
    }
    Some(first * 10 + second)
}

fn timestamp_date(value: i64) -> Result<OffsetDateTime, CatalogError> {
    let date = OffsetDateTime::from_unix_timestamp(value)
        .map_err(|error| CatalogError::new(format!("invalid Unix timestamp {value}: {error}")))?;
    if !(0..=9999).contains(&date.year()) {
        let error = time::error::Format::InvalidComponent("year");
        return Err(CatalogError::new(format!(
            "format Unix timestamp {value}: {error}"
        )));
    }
    Ok(date)
}

#[cfg(not(all(
    target_endian = "little",
    any(target_arch = "aarch64", target_arch = "mips")
)))]
pub(crate) fn format_timestamp(value: i64, buffer: &mut [u8; 20]) -> Result<&str, CatalogError> {
    // Целые секунды UTC занимают ровно 20 байт, включая суффикс Z.
    let length = timestamp_date(value)?
        .format_into(&mut buffer.as_mut_slice(), &Rfc3339)
        .map_err(|error| CatalogError::new(format!("format Unix timestamp {value}: {error}")))?;
    std::str::from_utf8(&buffer[..length]).map_err(|error| CatalogError::new(error.to_string()))
}

struct Timestamp(i64);

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{Error, Visitor};

        struct TimestampVisitor;

        impl Visitor<'_> for TimestampVisitor {
            type Value = Timestamp;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a UTC RFC3339 timestamp")
            }

            fn visit_str<E: Error>(self, value: &str) -> Result<Timestamp, E> {
                parse_timestamp(value).map(Timestamp).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(TimestampVisitor)
    }
}

mod timestamp {
    use super::*;

    pub fn deserialize<'de, D>(deserializer: D) -> Result<i64, D::Error>
    where
        D: Deserializer<'de>,
    {
        Timestamp::deserialize(deserializer).map(|timestamp| timestamp.0)
    }

    pub fn serialize<S>(value: &i64, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut buffer = [0; 20];
        let value = format_timestamp(*value, &mut buffer).map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&value)
    }
}

mod optional_timestamp {
    use super::*;

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Option::<Timestamp>::deserialize(deserializer)
            .map(|value| value.map(|timestamp| timestamp.0))
    }

    pub fn serialize<S>(value: &Option<i64>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(value) => {
                let mut buffer = [0; 20];
                let value =
                    format_timestamp(*value, &mut buffer).map_err(serde::ser::Error::custom)?;
                serializer.serialize_some(value)
            }
            None => serializer.serialize_none(),
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct CatalogInput {
    schema: Option<u32>,
    #[serde(deserialize_with = "null_to_default")]
    boxes: Vec<BoxRecord>,
    domain_observations: Option<Vec<DomainObservation>>,
    domain_groups_frozen: Option<bool>,
    domain_groups_disabled: Option<bool>,
    #[serde(with = "optional_timestamp")]
    domain_groups_disabled_at: Option<i64>,
    network_whitelist: Option<NetworkWhitelist>,
}

#[derive(Serialize)]
struct CatalogOutput<'a> {
    schema: u8,
    #[serde(serialize_with = "timestamp::serialize")]
    updated: i64,
    boxes: &'a [BoxRecord],
    #[serde(skip_serializing_if = "Option::is_none")]
    domain_groups: Option<&'a [DomainGroup]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    domain_observations: Option<&'a [DomainObservation]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    domain_groups_frozen: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    domain_groups_disabled: Option<bool>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "optional_timestamp_ref::serialize"
    )]
    domain_groups_disabled_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network_whitelist: Option<&'a NetworkWhitelist>,
}

mod optional_timestamp_ref {
    use super::*;

    pub fn serialize<S>(value: &Option<i64>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        optional_timestamp::serialize(value, serializer)
    }
}

fn option_is_zero(value: &Option<i64>) -> bool {
    value.is_none_or(|timestamp| timestamp == 0)
}

fn validate_timestamp(value: i64) -> Result<(), CatalogError> {
    // Формат каталога задаёт четыре цифры для номера года, от 0000 до 9999.
    const FIRST: i64 = -62_167_219_200;
    const LAST: i64 = 253_402_300_799;
    if (FIRST..=LAST).contains(&value) {
        Ok(())
    } else {
        timestamp_date(value).map(drop)
    }
}

#[cfg(all(
    target_endian = "little",
    any(target_arch = "aarch64", target_arch = "mips")
))]
pub(crate) fn format_timestamp(value: i64, buffer: &mut [u8; 20]) -> Result<&str, CatalogError> {
    // Целые секунды UTC занимают ровно 20 байт, включая суффикс Z.
    let date = timestamp_date(value)?;
    let (year, month, day) = date.to_calendar_date();
    let (hour, minute, second) = date.to_hms();
    *buffer = *b"0000-00-00T00:00:00Z";
    buffer[0..2].copy_from_slice(&decimal_pair((year / 100) as u8));
    buffer[2..4].copy_from_slice(&decimal_pair((year % 100) as u8));
    buffer[5..7].copy_from_slice(&decimal_pair(u8::from(month)));
    buffer[8..10].copy_from_slice(&decimal_pair(day));
    buffer[11..13].copy_from_slice(&decimal_pair(hour));
    buffer[14..16].copy_from_slice(&decimal_pair(minute));
    buffer[17..19].copy_from_slice(&decimal_pair(second));
    std::str::from_utf8(buffer).map_err(|error| CatalogError::new(error.to_string()))
}

#[cfg(all(
    target_endian = "little",
    any(target_arch = "aarch64", target_arch = "mips")
))]
fn decimal_pair(value: u8) -> [u8; 2] {
    [b'0' + value / 10, b'0' + value % 10]
}

#[cfg(test)]
mod timestamp_tests {
    use super::*;

    #[test]
    fn whole_utc_timestamps_match_rfc3339_across_supported_years() {
        let first = OffsetDateTime::parse("0000-01-01T00:00:00Z", &Rfc3339)
            .unwrap()
            .unix_timestamp();
        let last = OffsetDateTime::parse("9999-12-31T23:59:59Z", &Rfc3339)
            .unwrap()
            .unix_timestamp();
        let evenly_spaced = (0..4096).map(|index| first + (last - first) * index / 4095);
        for seconds in evenly_spaced.chain([-86_401, -86_400, -1, 0, 1, 86_399, 86_400]) {
            let date = timestamp_date(seconds).unwrap();
            let reference = date.format(&Rfc3339).unwrap();
            let mut buffer = [0; 20];
            assert_eq!(format_timestamp(seconds, &mut buffer).unwrap(), reference);
            assert_eq!(
                parse_whole_utc_timestamp(reference.as_bytes()),
                Some(seconds)
            );
            assert!(validate_timestamp(seconds).is_ok());
        }
        for seconds in [i64::MIN, first - 1, last + 1, i64::MAX] {
            assert!(validate_timestamp(seconds).is_err());
            assert!(format_timestamp(seconds, &mut [0; 20]).is_err());
        }
    }

    #[test]
    fn utc_reader_retains_legacy_variants_and_rejects_invalid_components() {
        for value in [
            "2016-12-31T23:59:60Z",
            "2024-02-29t23:59:59Z",
            "2024-02-29 23:59:59Z",
            "1969-12-31T23:59:59.125Z",
            "0000-02-29T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "1999-12-31T23:59:59Z",
            "2000-02-29T00:00:00Z",
            "2001-02-29T00:00:00Z",
            "2096-02-29T00:00:00Z",
            "2099-12-31T23:59:59Z",
            "2100-02-29T00:00:00Z",
            "2100-03-01T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-01-32T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:60:00Z",
            "2026-01-01T00:00:61Z",
            "2026-01-01T00:00:0éZ",
        ] {
            let reference = OffsetDateTime::parse(value, &Rfc3339)
                .map(OffsetDateTime::unix_timestamp)
                .map_err(|error| error.to_string());
            assert_eq!(parse_timestamp(value), reference, "{value}");
        }
        assert!(parse_timestamp("2026-01-01T00:00:00+00:00").is_err());
        assert!(parse_timestamp("2026-01-01T00:00:00z").is_err());
    }
}
