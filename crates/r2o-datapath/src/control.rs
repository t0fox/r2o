use crate::engine::validate_runtime_plan;
use crate::r2o_udp_hold::R2oUdpHoldBatch;
use r2o_core::addr::Address;
use r2o_core::control::{
    self, Ack, AppliedEvent, BindingContext, COMMAND_ARM_SHAPE, COMMAND_CLEAR, COMMAND_DEL_ADDR,
    COMMAND_DEL_ADDR_PROBE, COMMAND_DEL_BYPASS, COMMAND_DEL_NAME, COMMAND_DEL_NAME_BOUND,
    COMMAND_DEL_NAME_PROBE, COMMAND_DEL_SUFFIX, COMMAND_DEL_VOICE_ADDR_PROBE, COMMAND_SET_ADDR,
    COMMAND_SET_ADDR_PROBE, COMMAND_SET_BYPASS, COMMAND_SET_HTTPS, COMMAND_SET_NAME,
    COMMAND_SET_NAME_BOUND, COMMAND_SET_NAME_PROBE, COMMAND_SET_SUFFIX, COMMAND_SET_VOICE_ADDR,
    COMMAND_SET_VOICE_ADDR_PROBE, Frame, MAX_HTTPS_TTL_SECONDS, SHAPE_ECH_NO_TS, SHAPE_ECH_TCP,
    SHAPE_ECH_TS, SHAPE_GRANDFATHER, SHAPE_HTTP, SHAPE_LEGACY, SHAPE_MODERN, SHAPE_MODERN_NO_TS,
    SHAPE_MODERN_TS, SHAPE_QUIC, SHAPE_VOICE, TCP_PROFILE_UNKNOWN, decode_arm_shape,
    decode_client_shape, is_tcp_context_shape, is_tcp_plan_shape, r2o_link_shape_tcp_base,
    r2o_link_shape_tcp_context,
};
use r2o_core::dns_config::DNS_SERVICE_MAX;
use r2o_core::packet::{PacketView, TcpSegmentView};
#[cfg(test)]
use r2o_core::plan::PLAN_MAGIC;
use r2o_core::plan::{PROTO_HTTP, PROTO_VOICE, Plan};
use r2o_core::tls::TlsInfo;
use std::cell::Cell;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

/// Ровно 65536 байт.
const MAX_CONTROL_OUTPUT: usize = 64 * 1024;
#[derive(Clone, Copy)]
pub enum QuicSocketOwner<'a> {
    Packet(u32),
    Batch(&'a R2oUdpHoldBatch),
}

pub const MAX_NAME_PLANS: usize = 2048;
/// Общий предел временных проб разных транспортов,
/// привязанных к отдельным потокам.
const MAX_FLOW_PROBES: usize = 2048;
const MAX_HTTPS_NAMES: usize = 256;
const MAX_VOICE_ADDR_PLANS: usize = 128;

const MAX_SUFFIX_PLANS: usize = 64;
const MAX_DOMAIN_BYPASSES: usize = 256;
const MAX_PLAN_NAME_BYTES: usize = 253;
const MAX_CACHED_PLAN_WIRE: usize = 2048;
const SMALL_CANDIDATE_TABLE: usize = 8;
const SMALL_PROBE_TABLE: usize = 2;
const SCOPED_TLS_SHAPES: [u8; 4] = [
    SHAPE_MODERN_NO_TS,
    control::SHAPE_LEGACY_NO_TS,
    SHAPE_MODERN_TS,
    control::SHAPE_LEGACY_TS,
];

#[derive(Clone, Copy, Default)]
struct CandidateFlags {
    known: u8,
    present: u8,
}

impl CandidateFlags {
    const TLS: u8 = 1 << 0;
    const HTTP: u8 = 1 << 2;
    const QUIC: u8 = 1 << 4;
}

fn candidate_family(family: u8) -> Option<usize> {
    match family {
        4 => Some(0),
        6 => Some(1),
        _ => None,
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct NamePlanKey {
    host: String,
    family: u8,
    shape: u8,
}

impl NamePlanKey {
    fn scope(&self) -> NamePlanScope {
        NamePlanScope::new(self.family, self.shape)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct AddrPlanKey {
    address: Address,
    shape: u8,
    port: u16,
}

#[derive(Clone, Copy, Default, Eq, Ord, PartialEq, PartialOrd)]
struct AddrPlanScope {
    shape: u8,
    port: u16,
}

impl AddrPlanKey {
    fn scope(self) -> AddrPlanScope {
        AddrPlanScope {
            shape: self.shape,
            port: self.port,
        }
    }
}

#[derive(Default)]
struct AddrPlanMeta {
    port: u16,
    shape: u8,
    // Длины DNS-зонда занимают 256 последовательных значений для каждого транспорта.
    dns_length_offset: u8,
}

impl AddrPlanMeta {
    fn new(key: AddrPlanKey, dns_wire_len: u16) -> Option<Self> {
        let dns_length_offset = if dns_wire_len == 0 {
            0
        } else {
            let transport = control::dns_endpoint_transport(key.shape)?;
            let offset = usize::from(dns_wire_len).checked_sub(Self::dns_wire_min(transport))?;
            u8::try_from(offset).ok()?
        };
        Some(Self {
            port: key.port,
            shape: key.shape,
            dns_length_offset,
        })
    }

    fn key(&self) -> AddrPlanScope {
        AddrPlanScope {
            shape: self.shape,
            port: self.port,
        }
    }

    fn dns_wire_min(transport: u8) -> usize {
        r2o_core::dns_probe::DNS_PROBE_QUERY_MIN + usize::from(transport == 6) * 2
    }

    fn dns_wire_len(&self, transport: u8) -> usize {
        if self.port == 0 {
            return 0;
        }
        Self::dns_wire_min(transport) + usize::from(self.dns_length_offset)
    }
}

const _: () = assert!(
    r2o_core::dns_probe::DNS_PROBE_QUERY_MAX - r2o_core::dns_probe::DNS_PROBE_QUERY_MIN
        <= u8::MAX as usize
);

#[derive(Clone, Debug, Eq, PartialEq)]
struct NameProbeKey {
    name: NamePlanKey,
    source_port: u16,
}

impl NameProbeKey {
    fn port_scope(&self) -> u32 {
        probe_port_scope(self.name.family, self.source_port)
    }
}

fn probe_port_scope(family: u8, source_port: u16) -> u32 {
    u32::from(source_port) << 8 | u32::from(family)
}

struct NameProbe {
    key: NameProbeKey,
    probe: ProbePlan,
    next: Option<u32>,
}

/// Пробы хранятся плотно. У каждого порта и семейства свой список слотов.
#[derive(Default)]
struct NameProbes {
    entries: Vec<NameProbe>,
    heads: HashMap<u32, u32>,
}

impl NameProbes {
    fn slots(&self, scope: u32) -> impl Iterator<Item = u32> {
        let mut next = self.heads.get(&scope).copied();
        std::iter::from_fn(move || {
            let slot = next?;
            next = self.entries[slot as usize].next;
            Some(slot)
        })
    }

    fn index(&self, key: &NameProbeKey) -> Option<u32> {
        if self.entries.len() <= SMALL_PROBE_TABLE {
            return self
                .entries
                .iter()
                .position(|entry| {
                    entry.key.source_port == key.source_port && entry.key.name == key.name
                })
                .map(|slot| slot as u32);
        }
        self.slots(key.port_scope())
            .find(|&slot| self.entries[slot as usize].key == *key)
    }

    fn for_port(
        &self,
        family: u8,
        source_port: u16,
    ) -> impl Iterator<Item = (&NameProbeKey, &ProbePlan)> {
        let scope = probe_port_scope(family, source_port);
        let scan = self.entries.len() <= SMALL_PROBE_TABLE;
        let mut entries = self.entries.iter();
        let mut next = if scan {
            None
        } else {
            self.heads.get(&scope).copied()
        };
        std::iter::from_fn(move || {
            let entry = if scan {
                entries.find(|entry| entry.key.port_scope() == scope)?
            } else {
                let entry = &self.entries[next? as usize];
                next = entry.next;
                entry
            };
            Some((&entry.key, &entry.probe))
        })
    }

    fn get_key_value(&self, key: &NameProbeKey) -> Option<(&NameProbeKey, &ProbePlan)> {
        let entry = &self.entries[self.index(key)? as usize];
        Some((&entry.key, &entry.probe))
    }

    fn get(&self, key: &NameProbeKey) -> Option<&ProbePlan> {
        self.get_key_value(key).map(|(_, probe)| probe)
    }

    fn find(&self, host: &str, family: u8, source_port: u16, shape: u8) -> Option<&ProbePlan> {
        self.for_port(family, source_port).find_map(|(key, probe)| {
            (key.name.shape == shape && key.name.host == host).then_some(probe)
        })
    }

    fn contains_key(&self, key: &NameProbeKey) -> bool {
        self.index(key).is_some()
    }

    fn reserve_entry(&mut self, key: &NameProbeKey) -> bool {
        if self.contains_key(key) {
            return true;
        }
        let entry_space = if self.entries.capacity() == 0 {
            self.entries.try_reserve_exact(2)
        } else {
            self.entries.try_reserve(1)
        };
        u32::try_from(self.entries.len()).is_ok()
            && entry_space.is_ok()
            && (self.heads.contains_key(&key.port_scope()) || self.heads.try_reserve(1).is_ok())
    }

    fn insert(&mut self, key: NameProbeKey, probe: ProbePlan) {
        if let Some(slot) = self.index(&key) {
            self.entries[slot as usize].probe = probe;
            return;
        }
        let slot = u32::try_from(self.entries.len()).expect("номер слота пробы");
        let next = self.heads.insert(key.port_scope(), slot);
        self.entries.push(NameProbe { key, probe, next });
    }

    fn remove(&mut self, key: &NameProbeKey, used: Option<u64>) -> bool {
        let scope = key.port_scope();
        let mut previous = None;
        let Some(slot) = self.slots(scope).find(|&slot| {
            if self.entries[slot as usize].key == *key {
                return true;
            }
            previous = Some(slot);
            false
        }) else {
            return false;
        };
        let entry = &self.entries[slot as usize];
        if used.is_some_and(|used| entry.probe.last_used.get() != used) {
            return false;
        }
        let next = entry.next;
        if let Some(previous) = previous {
            self.entries[previous as usize].next = next;
        } else if let Some(next) = next {
            self.heads.insert(scope, next);
        } else {
            self.heads.remove(&scope);
        }

        // Последняя запись переезжает в освобождённый слот. У списка меняется
        // ровно одна ссылка: либо его начало, либо ссылка соседней записи.
        let last = (self.entries.len() - 1) as u32;
        if slot != last {
            let scope = self.entries[last as usize].key.port_scope();
            if self.heads[&scope] == last {
                self.heads.insert(scope, slot);
            } else {
                let previous = self
                    .slots(scope)
                    .find(|&entry| self.entries[entry as usize].next == Some(last))
                    .expect("ссылка на последнюю пробу");
                self.entries[previous as usize].next = Some(slot);
            }
        }
        self.entries.swap_remove(slot as usize);
        true
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn clear(&mut self) {
        if self.entries.capacity() > 64 || self.heads.capacity() > 64 {
            *self = Self::default();
        } else {
            self.entries.clear();
            self.heads.clear();
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct VoiceProbeKey {
    client: Ipv4Addr,
    server: Ipv4Addr,
    server_port: u16,
}

struct DomainAreaKey {
    name: String,
    transport: u8,
    family: u8,
    shape: u8,
}

impl DomainAreaKey {
    fn order(&self) -> (&str, u8, u8, u8) {
        (&self.name, self.transport, self.family, self.shape)
    }
}

enum DomainSlot {
    Replace(usize),
    Add(usize),
}

/// Упорядоченные записи по имени и области применения.
struct DomainTable<T>(Vec<(DomainAreaKey, T)>);

impl<T> DomainTable<T> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn position(&self, key: (&str, u8, u8, u8)) -> Result<usize, usize> {
        self.0.binary_search_by(|(row, _)| row.order().cmp(&key))
    }

    fn reserve_slot(&mut self, key: &DomainAreaKey, limit: usize) -> Option<DomainSlot> {
        match self.position(key.order()) {
            Ok(index) => Some(DomainSlot::Replace(index)),
            Err(index) if self.0.len() < limit => {
                self.0.try_reserve(1).ok()?;
                Some(DomainSlot::Add(index))
            }
            Err(_) => None,
        }
    }

    fn put(&mut self, slot: DomainSlot, key: DomainAreaKey, value: T) {
        match slot {
            DomainSlot::Replace(index) => self.0[index].1 = value,
            DomainSlot::Add(index) => self.0.insert(index, (key, value)),
        }
    }

    fn remove(&mut self, key: (&str, u8, u8, u8)) {
        if let Ok(index) = self.position(key) {
            self.0.remove(index);
        }
    }

    fn matching_suffixes<'table>(
        &'table self,
        host: &str,
    ) -> impl Iterator<Item = &'table (DomainAreaKey, T)> {
        std::iter::once(host)
            .chain(host.match_indices('.').map(|(dot, _)| &host[dot + 1..]))
            .flat_map(move |suffix| {
                let start = self
                    .0
                    .partition_point(|(key, _)| key.name.as_str() < suffix);
                self.0[start..]
                    .iter()
                    .take_while(move |(key, _)| key.name == suffix)
            })
    }

    fn any_suffix(&self, host: &str, mut applies: impl FnMut(&(DomainAreaKey, T)) -> bool) -> bool {
        if self.0.len() <= SMALL_CANDIDATE_TABLE {
            self.0
                .iter()
                .any(|row| domain_suffix_member(host, &row.0.name) && applies(row))
        } else {
            self.matching_suffixes(host).any(applies)
        }
    }
}

pub struct NamePlans {
    plans: NamePlanIndex,
    recent_plans: [Weak<Plan>; 32],
    recent_wire_plans: [RecentWirePlan; 2],
    has_tcp_order: bool,
    has_initial_tcp: bool,
    tls_record_available: bool,
    dns_plans: HashMap<NamePlanKey, DnsBoundPlan>,
    addr_plans: AddrPlans,
    suffix_plans: DomainTable<InstalledPlan>,
    domain_bypasses: DomainTable<()>,
    direct_initial: DomainTable<Instant>,
    probes: NameProbes,
    voice_addr_plans: HashMap<Ipv4Addr, InstalledPlan>,
    voice_addr_probes: HashMap<VoiceProbeKey, VoiceProbePlan>,
    voice_probe_expiry: Option<Instant>,
    addr_probes: HashMap<[u8; control::KEY_LEN], AddrProbePlan>,
    addr_probe_expiry: Option<Instant>,
    candidate_flags: Cell<CandidateFlags>,
    https_names: HttpsNames,
    exact_capacity: usize,
    plan_clock: Cell<u64>,
    exact_evictions: ExactEvictions,
    /// C `next_binding`: монотонный номер привязки, не зависящий от revision.
    binding_generation: Cell<u64>,
    shape_misses: Cell<u64>,
    send_maxlen: usize,
    revision: u64,
    epoch: [u8; 16],
}

#[derive(Default)]
struct RecentWirePlan {
    wire: Vec<u8>,
    plan: Weak<Plan>,
    max_emit: usize,
}

impl RecentWirePlan {
    fn matches(&self, wire: &[u8]) -> bool {
        if self.wire.len() != wire.len() {
            return false;
        }
        // Сравниваем блоками фиксированной длины: memcmp для переменной
        // длины на части целевых платформ сравнивает байты по одному.
        let (stored, stored_tail) = self.wire.as_chunks::<16>();
        let (incoming, incoming_tail) = wire.as_chunks::<16>();
        stored.iter().zip(incoming).all(|(a, b)| a == b) && stored_tail == incoming_tail
    }
}

#[expect(clippy::large_enum_variant, reason = "План хранится на стеке")]
enum CatalogPlan<'wire> {
    Cached { plan: Arc<Plan>, max_emit: usize },
    Parsed { plan: Plan, wire: &'wire [u8] },
}

impl CatalogPlan<'_> {
    fn plan(&self) -> &Plan {
        match self {
            Self::Cached { plan, .. } => plan,
            Self::Parsed { plan, .. } => plan,
        }
    }

    fn matches(&self, installed: &Plan) -> bool {
        let plan = self.plan();
        std::ptr::eq(installed, plan) || installed == plan
    }
}

// Ограничения хранятся в записи той таблицы, которая их использует.
struct InstalledPlan<Scope = ()> {
    scope: Scope,
    plan: Arc<Plan>,
    generation: u64,
    last_used: Cell<u64>,
}

enum PlanGroup<T> {
    One(T),
    Several(Vec<T>),
}

impl<T> PlanGroup<T> {
    fn entries(&self) -> &[T] {
        match self {
            Self::One(plan) => std::slice::from_ref(plan),
            Self::Several(plans) => plans,
        }
    }

    fn insert<S: Ord>(
        &mut self,
        plan: T,
        scope: impl Fn(&T) -> S,
    ) -> Result<bool, std::collections::TryReserveError> {
        let new_scope = scope(&plan);
        match self {
            Self::One(current) if scope(current) == new_scope => {
                *current = plan;
                Ok(false)
            }
            Self::Several(plans) => match plans.binary_search_by_key(&new_scope, &scope) {
                Ok(index) => {
                    plans[index] = plan;
                    Ok(false)
                }
                Err(index) => {
                    plans.try_reserve(1)?;
                    plans.insert(index, plan);
                    Ok(true)
                }
            },
            Self::One(_) => {
                let mut plans = Vec::new();
                plans.try_reserve_exact(2)?;
                let Self::One(current) = std::mem::replace(self, Self::Several(Vec::new())) else {
                    unreachable!();
                };
                if scope(&current) < new_scope {
                    plans.extend([current, plan]);
                } else {
                    plans.extend([plan, current]);
                }
                *self = Self::Several(plans);
                Ok(true)
            }
        }
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
// Старший байт задаёт семейство, младший — форму.
struct NamePlanScope(u16);

impl NamePlanScope {
    fn new(family: u8, shape: u8) -> Self {
        Self(u16::from_be_bytes([family, shape]))
    }

    fn family(self) -> u8 {
        self.0.to_be_bytes()[0]
    }

    fn shape(self) -> u8 {
        self.0.to_be_bytes()[1]
    }
}

type NamedPlan = InstalledPlan<NamePlanScope>;

/// Постоянные привязки одного имени используют общий ключ. Лимит каталога
/// учитывает каждую форму и семейство отдельно.
#[derive(Default)]
struct NamePlanIndex {
    by_name: HashMap<Box<str>, PlanGroup<NamedPlan>>,
    len: usize,
}

impl NamePlanIndex {
    fn len(&self) -> usize {
        self.len
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn for_name(&self, host: &str) -> &[NamedPlan] {
        let group = if self.by_name.capacity() <= SMALL_CANDIDATE_TABLE {
            self.by_name
                .iter()
                .find_map(|(name, group)| (name.as_ref() == host).then_some(group))
        } else {
            self.by_name.get(host)
        };
        group.map_or(&[], PlanGroup::entries)
    }

    fn iter(&self) -> impl Iterator<Item = (&str, &NamedPlan)> {
        self.by_name.iter().flat_map(|(host, group)| {
            group
                .entries()
                .iter()
                .map(move |plan| (host.as_ref(), plan))
        })
    }

    fn values(&self) -> impl Iterator<Item = &NamedPlan> {
        self.iter().map(|(_, entry)| entry)
    }

    fn get(&self, key: &NamePlanKey) -> Option<&NamedPlan> {
        let entries = self.for_name(&key.host);
        let index = entries
            .binary_search_by_key(&key.scope(), |entry| entry.scope)
            .ok()?;
        Some(&entries[index])
    }

    fn get_mut(&mut self, key: &NamePlanKey) -> Option<&mut NamedPlan> {
        match self.by_name.get_mut(key.host.as_str())? {
            PlanGroup::One(entry) => (entry.scope == key.scope()).then_some(entry),
            PlanGroup::Several(entries) => {
                let index = entries
                    .binary_search_by_key(&key.scope(), |entry| entry.scope)
                    .ok()?;
                Some(&mut entries[index])
            }
        }
    }

    fn contains_key(&self, key: &NamePlanKey) -> bool {
        self.get(key).is_some()
    }

    fn try_insert(
        &mut self,
        key: NamePlanKey,
        installed: InstalledPlan,
    ) -> Result<(), std::collections::TryReserveError> {
        let plan = NamedPlan {
            scope: key.scope(),
            plan: installed.plan,
            generation: installed.generation,
            last_used: installed.last_used,
        };
        if let Some(group) = self.by_name.get_mut(key.host.as_str()) {
            self.len += usize::from(group.insert(plan, |entry| entry.scope)?);
        } else {
            self.by_name.try_reserve(1)?;
            self.by_name
                .insert(key.host.into_boxed_str(), PlanGroup::One(plan));
            self.len += 1;
        }
        Ok(())
    }

    #[cfg(test)]
    fn insert(&mut self, key: NamePlanKey, installed: InstalledPlan) {
        self.try_insert(key, installed).unwrap();
    }

    fn remove(&mut self, key: &NamePlanKey, used: Option<u64>) -> Option<NamedPlan> {
        let group = self.by_name.get_mut(key.host.as_str())?;
        let scope = key.scope();
        let removed = match group {
            PlanGroup::One(plan)
                if plan.scope == scope && used.is_none_or(|used| plan.last_used.get() == used) =>
            {
                let PlanGroup::One(plan) = self.by_name.remove(key.host.as_str())? else {
                    unreachable!();
                };
                plan
            }
            PlanGroup::One(_) => return None,
            PlanGroup::Several(plans) => {
                let index = plans
                    .binary_search_by_key(&scope, |entry| entry.scope)
                    .ok()?;
                if used.is_some_and(|used| plans[index].last_used.get() != used) {
                    return None;
                }
                let removed = plans.remove(index);
                if plans.len() == 1 {
                    *group = PlanGroup::One(plans.pop().unwrap());
                }
                removed
            }
        };
        self.len -= 1;
        self.release_empty();
        Some(removed)
    }

    fn remove_family(&mut self, host: &str, family: u8) -> usize {
        let Some(group) = self.by_name.get_mut(host) else {
            return 0;
        };
        let (retain, removed) = Self::retain_group(group, |plan| plan.scope.family() != family);
        if !retain {
            self.by_name.remove(host);
        }
        self.len -= removed;
        self.release_empty();
        removed
    }

    fn retain(&mut self, mut keep: impl FnMut(&NamedPlan) -> bool) {
        let len = &mut self.len;
        self.by_name.retain(|_, group| {
            let (retain, removed) = Self::retain_group(group, &mut keep);
            *len -= removed;
            retain
        });
        self.release_empty();
    }

    fn retain_group(
        group: &mut PlanGroup<NamedPlan>,
        mut keep: impl FnMut(&NamedPlan) -> bool,
    ) -> (bool, usize) {
        match group {
            PlanGroup::One(plan) => {
                let retain = keep(plan);
                (retain, usize::from(!retain))
            }
            PlanGroup::Several(plans) => {
                let before = plans.len();
                plans.retain(keep);
                let remaining = plans.len();
                if remaining == 1 {
                    *group = PlanGroup::One(plans.pop().unwrap());
                }
                (remaining > 0, before - remaining)
            }
        }
    }

    fn clear(&mut self) {
        self.by_name.clear();
        self.len = 0;
        self.release_empty();
    }

    fn release_empty(&mut self) {
        if self.is_empty() && self.by_name.capacity() > 64 {
            self.by_name = HashMap::new();
        }
    }
}

type AddrInstalledPlan = InstalledPlan<AddrPlanMeta>;
type AddrPlanGroup = PlanGroup<AddrInstalledPlan>;

/// Одна запись хранится в таблице IP. Для нескольких привязок одного IP
/// формы и порты упорядочены внутри адресной группы.
#[derive(Default)]
struct AddrPlans {
    by_address: HashMap<Address, AddrPlanGroup>,
    len: usize,
}

impl AddrPlans {
    fn len(&self) -> usize {
        self.len
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn contains_address(&self, address: Address) -> bool {
        !self.for_address(address).is_empty()
    }

    fn for_address(&self, address: Address) -> &[AddrInstalledPlan] {
        let group = if self.by_address.capacity() <= SMALL_CANDIDATE_TABLE {
            self.by_address
                .iter()
                .find_map(|(&candidate, group)| (candidate == address).then_some(group))
        } else {
            self.by_address.get(&address)
        };
        group.map_or(&[], AddrPlanGroup::entries)
    }

    fn iter(&self) -> impl Iterator<Item = (Address, &AddrInstalledPlan)> {
        self.by_address
            .iter()
            .flat_map(|(&address, group)| group.entries().iter().map(move |plan| (address, plan)))
    }

    fn get(&self, key: &AddrPlanKey) -> Option<&AddrInstalledPlan> {
        find_addr_scope(self.for_address(key.address), key.scope())
    }

    fn contains_key(&self, key: &AddrPlanKey) -> bool {
        self.get(key).is_some()
    }

    fn try_insert(
        &mut self,
        address: Address,
        plan: AddrInstalledPlan,
    ) -> Result<(), std::collections::TryReserveError> {
        if let Some(group) = self.by_address.get_mut(&address) {
            self.len += usize::from(group.insert(plan, |entry| entry.scope.key())?);
        } else {
            self.by_address.try_reserve(1)?;
            self.by_address.insert(address, AddrPlanGroup::One(plan));
            self.len += 1;
        }
        Ok(())
    }

    #[cfg(test)]
    fn insert(&mut self, key: AddrPlanKey, plan: InstalledPlan) {
        let plan = AddrInstalledPlan {
            scope: AddrPlanMeta::new(key, 0).unwrap(),
            plan: plan.plan,
            generation: plan.generation,
            last_used: plan.last_used,
        };
        self.try_insert(key.address, plan).unwrap();
    }

    fn remove(&mut self, key: &AddrPlanKey, used: Option<u64>) -> bool {
        let Some(group) = self.by_address.get_mut(&key.address) else {
            return false;
        };
        let scope = key.scope();
        match group {
            AddrPlanGroup::One(plan)
                if plan.scope.key() == scope
                    && used.is_none_or(|used| plan.last_used.get() == used) =>
            {
                self.by_address.remove(&key.address);
            }
            AddrPlanGroup::One(_) => return false,
            AddrPlanGroup::Several(plans) => {
                let Ok(index) = plans.binary_search_by_key(&scope, |entry| entry.scope.key())
                else {
                    return false;
                };
                if used.is_some_and(|used| plans[index].last_used.get() != used) {
                    return false;
                }
                plans.remove(index);
                if plans.len() == 1 {
                    *group = AddrPlanGroup::One(plans.pop().unwrap());
                }
            }
        }
        self.len -= 1;
        self.release_empty();
        true
    }

    fn remove_address(&mut self, address: Address) -> usize {
        let Some(group) = self.by_address.remove(&address) else {
            return 0;
        };
        let removed = group.entries().len();
        self.len -= removed;
        self.release_empty();
        removed
    }

    fn clear(&mut self) {
        self.by_address.clear();
        self.len = 0;
        self.release_empty();
    }

    fn release_empty(&mut self) {
        if self.is_empty() && self.by_address.capacity() > 64 {
            self.by_address = HashMap::new();
        }
    }
}

fn find_addr_scope(
    plans: &[AddrInstalledPlan],
    scope: AddrPlanScope,
) -> Option<&AddrInstalledPlan> {
    if let [plan] = plans {
        return (plan.scope.key() == scope).then_some(plan);
    }
    let index = plans
        .binary_search_by_key(&scope, |entry| entry.scope.key())
        .ok()?;
    plans.get(index)
}

struct DnsBoundPlan {
    installed: InstalledPlan,
    expires: Instant,
}

struct ProbePlan {
    plan: Arc<Plan>,
    trial_id: [u8; 16],
    generation: u64,
    last_used: Cell<u64>,
}

struct VoiceProbePlan {
    plan: Arc<Plan>,
    trial_id: [u8; 16],
    generation: u64,
    expires: Instant,
}

struct AddrProbePlan {
    plan: Arc<Plan>,
    trial_id: [u8; 16],
    generation: u64,
    expires: Instant,
    dns: Option<r2o_core::dns_probe::DnsProbeGuard>,
}

#[derive(Clone, Copy)]
pub enum DnsProbeSelection<'a> {
    Unreserved,
    DifferentQuestion,
    Matched(SelectedPlan<'a>),
}

#[derive(Clone, Copy)]
pub struct SelectedPlan<'a> {
    source: PlanSource<'a>,
    epoch: &'a [u8; 16],
}

#[derive(Clone, Copy)]
enum PlanSource<'a> {
    Installed(&'a InstalledPlan, u8),
    Named(&'a NamedPlan),
    Initial(&'a NamedPlan),
    Address(&'a AddrInstalledPlan),
    NameProbe(&'a ProbePlan, u8),
    VoiceProbe(&'a VoiceProbePlan),
    AddrProbe(&'a AddrProbePlan),
}

impl<'a> SelectedPlan<'a> {
    pub fn plan(self) -> &'a Plan {
        self.source.plan()
    }

    pub fn is_initial(self) -> bool {
        matches!(self.source, PlanSource::Initial(_))
    }
}

impl<'a> PlanSource<'a> {
    fn plan(self) -> &'a Plan {
        match self {
            PlanSource::Installed(entry, _) => entry.plan.as_ref(),
            PlanSource::Named(entry) | PlanSource::Initial(entry) => &entry.plan,
            PlanSource::Address(entry) => &entry.plan,
            PlanSource::NameProbe(entry, _) => &entry.plan,
            PlanSource::VoiceProbe(entry) => &entry.plan,
            PlanSource::AddrProbe(entry) => &entry.plan,
        }
    }

    fn binding(self) -> Option<PlanBinding> {
        let (generation, shape, trial_id) = match self {
            PlanSource::Installed(entry, shape) => (entry.generation, shape, None),
            PlanSource::Named(entry) | PlanSource::Initial(entry) => {
                (entry.generation, entry.scope.shape(), None)
            }
            PlanSource::Address(entry) => (entry.generation, entry.scope.shape, None),
            PlanSource::NameProbe(entry, shape) => (entry.generation, shape, Some(entry.trial_id)),
            PlanSource::VoiceProbe(entry) if entry.expires > Instant::now() => (
                entry.generation,
                flow_probe_shape(&entry.plan),
                Some(entry.trial_id),
            ),
            PlanSource::AddrProbe(entry) if entry.expires > Instant::now() => (
                entry.generation,
                if entry.dns.is_some() {
                    control::SHAPE_DNS_PROBE
                } else {
                    flow_probe_shape(&entry.plan)
                },
                Some(entry.trial_id),
            ),
            PlanSource::VoiceProbe(_) | PlanSource::AddrProbe(_) => return None,
        };
        Some(PlanBinding {
            trial_id: trial_id.unwrap_or([0; 16]),
            generation,
            shape,
            temporary: trial_id.is_some(),
        })
    }
}

const MAX_HTTPS_NAME_BYTES: usize = 253;

#[derive(Default)]
struct HttpsNames {
    slots: Vec<HttpsNameSlot>,
    len: usize,
}

struct HttpsNameSlot {
    name: [u8; MAX_HTTPS_NAME_BYTES],
    len: u8,
    // В первых `HttpsNames::len` слотах это индекс записи в порядке имён.
    // Само имя хранится по физическому индексу, который задаёт приоритет вытеснения.
    sorted: u8,
    expires: Option<Instant>,
}

impl HttpsNameSlot {
    fn new() -> Self {
        Self {
            name: [0; MAX_HTTPS_NAME_BYTES],
            len: 0,
            sorted: 0,
            expires: None,
        }
    }

    fn host(&self) -> &[u8] {
        &self.name[..usize::from(self.len)]
    }
}

impl HttpsNames {
    fn find(&self, host: &[u8]) -> Result<usize, usize> {
        self.slots[..self.len]
            .binary_search_by(|index| self.slots[usize::from(index.sorted)].host().cmp(host))
    }

    fn contains(&self, host: &[u8], now: Instant) -> bool {
        if self.len == 0 {
            return false;
        }
        let mut lowercase = [0; MAX_HTTPS_NAME_BYTES];
        canonical_https_name(host, &mut lowercase)
            .and_then(|host| self.find(host).ok())
            .and_then(|index| self.slots[usize::from(self.slots[index].sorted)].expires)
            .is_some_and(|expires| expires > now)
    }

    fn remove_index(&mut self, index: usize) {
        self.len -= 1;
        for i in index..self.len {
            self.slots[i].sorted = self.slots[i + 1].sorted;
        }
    }

    fn set(&mut self, host: &[u8], expires: Option<Instant>) {
        let mut index = match self.find(host) {
            Ok(index) => {
                let slot = usize::from(self.slots[index].sorted);
                self.slots[slot].expires = expires;
                if expires.is_none() {
                    self.remove_index(index);
                    if self.len == 0 {
                        self.slots = Vec::new();
                    }
                }
                return;
            }
            Err(index) => index,
        };
        let Some(expires) = expires else { return };
        let slot = if self.len == MAX_HTTPS_NAMES {
            let (slot, entry) = self
                .slots
                .iter()
                .enumerate()
                .min_by_key(|(_, slot)| slot.expires)
                .expect("filled HTTPS table");
            let victim = self.find(entry.host()).expect("indexed HTTPS slot");
            self.remove_index(victim);
            index -= usize::from(victim < index);
            slot
        } else if self.len == self.slots.len() {
            let slot = self.slots.len();
            if slot == 0 {
                self.slots = vec![HttpsNameSlot::new()];
            } else {
                self.slots.push(HttpsNameSlot::new());
            }
            slot
        } else {
            self.slots
                .iter()
                .position(|slot| slot.expires.is_none())
                .expect("free HTTPS slot")
        };
        let entry = &mut self.slots[slot];
        entry.name[..host.len()].copy_from_slice(host);
        entry.len = host.len() as u8;
        entry.expires = Some(expires);
        for i in (index..self.len).rev() {
            self.slots[i + 1].sorted = self.slots[i].sorted;
        }
        self.slots[index].sorted = slot as u8;
        self.len += 1;
    }
}

#[derive(Clone, Copy)]
struct PlanBinding {
    trial_id: [u8; 16],
    generation: u64,
    shape: u8,
    temporary: bool,
}

fn note_probe_expiry(next: &mut Option<Instant>, expires: Instant) {
    *next = Some(next.map_or(expires, |at| at.min(expires)));
}

fn release_empty_probe_table<K, V>(probes: &mut HashMap<K, V>, next: &mut Option<Instant>) {
    if probes.is_empty() {
        *next = None;
        if probes.capacity() > 64 {
            *probes = HashMap::new();
        }
    }
}

fn prune_probe_table<K, V>(
    probes: &mut HashMap<K, V>,
    next: &mut Option<Instant>,
    now: Instant,
    expiry: impl Fn(&V) -> Instant,
) -> bool {
    if next.is_none_or(|expires| expires > now) {
        return false;
    }
    // Удаление или продление записи оставляет нижнюю границу срока.
    // Пересчитываем её при первом обходе после этого срока.
    *next = None;
    let before = probes.len();
    probes.retain(|_, probe| {
        let expires = expiry(probe);
        if expires <= now {
            return false;
        }
        note_probe_expiry(next, expires);
        true
    });
    release_empty_probe_table(probes, next);
    probes.len() != before
}

enum ExactVictim {
    Name(NamePlanKey),
    Addr(AddrPlanKey),
    Probe(NameProbeKey),
}

impl ExactVictim {
    fn take_name_buffer(&mut self) -> String {
        match self {
            Self::Name(key) => std::mem::take(&mut key.host),
            Self::Probe(key) => std::mem::take(&mut key.name.host),
            Self::Addr(_) => String::new(),
        }
    }
}

const EXACT_EVICTION_BATCH: usize = 64;

#[derive(Default)]
struct ExactEvictions {
    snapshot: u64,
    active: std::ops::Range<usize>,
    entries: Vec<(u64, ExactVictim)>,
}

impl ExactEvictions {
    fn next(&mut self) -> Option<(u64, &ExactVictim)> {
        let (used, key) = &self.entries[self.active.next()?];
        Some((*used, key))
    }
}

enum ExactVictimRef<'a> {
    Name(&'a str, u8, u8),
    Addr(AddrPlanKey),
    Probe(&'a NameProbeKey),
}

impl ExactVictimRef<'_> {
    fn try_into_owned(self) -> Option<ExactVictim> {
        self.try_into_owned_with(String::new())
    }

    fn try_into_owned_with(self, name: String) -> Option<ExactVictim> {
        fn copy_name(mut name: String, host: &str, family: u8, shape: u8) -> Option<NamePlanKey> {
            name.clear();
            name.try_reserve_exact(host.len()).ok()?;
            name.push_str(host);
            Some(NamePlanKey {
                host: name,
                family,
                shape,
            })
        }

        Some(match self {
            Self::Name(host, family, shape) => {
                ExactVictim::Name(copy_name(name, host, family, shape)?)
            }
            Self::Addr(key) => ExactVictim::Addr(key),
            Self::Probe(key) => ExactVictim::Probe(NameProbeKey {
                name: copy_name(name, &key.name.host, key.name.family, key.name.shape)?,
                source_port: key.source_port,
            }),
        })
    }
}

struct EvictionCandidate<'a> {
    rank: (u64, usize),
    key: ExactVictimRef<'a>,
}

impl Ord for EvictionCandidate<'_> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.rank.cmp(&other.rank)
    }
}

impl PartialOrd for EvictionCandidate<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Eq for EvictionCandidate<'_> {}

impl PartialEq for EvictionCandidate<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.rank == other.rank
    }
}

impl Default for NamePlans {
    fn default() -> Self {
        Self::with_capacity(MAX_NAME_PLANS)
    }
}

impl NamePlans {
    pub fn epoch(&self) -> [u8; 16] {
        self.epoch
    }
    pub fn with_capacity(exact_capacity: usize) -> Self {
        let mut epoch = [0; 16];
        if std::fs::File::open("/dev/urandom")
            .and_then(|mut source| source.read_exact(&mut epoch))
            .is_err()
        {
            epoch = [0; 16];
        }
        Self {
            plans: NamePlanIndex::default(),
            recent_plans: [const { Weak::new() }; 32],
            recent_wire_plans: Default::default(),
            has_tcp_order: false,
            has_initial_tcp: false,
            tls_record_available: false,
            dns_plans: HashMap::new(),
            addr_plans: AddrPlans::default(),
            suffix_plans: DomainTable(Vec::new()),
            domain_bypasses: DomainTable(Vec::new()),
            direct_initial: DomainTable(Vec::new()),
            probes: NameProbes::default(),
            voice_addr_plans: HashMap::new(),
            voice_addr_probes: HashMap::new(),
            voice_probe_expiry: None,
            addr_probes: HashMap::new(),
            addr_probe_expiry: None,
            candidate_flags: Cell::new(CandidateFlags::default()),
            https_names: HttpsNames::default(),
            exact_capacity: exact_capacity.max(1),
            plan_clock: Cell::new(0),
            exact_evictions: ExactEvictions::default(),
            binding_generation: Cell::new(0),
            shape_misses: Cell::new(0),
            send_maxlen: 0,
            revision: 0,
            epoch,
        }
    }

    /// Задаёт предел одной raw-посылки, чтобы отклонять неподходящие планы до установки.
    pub fn r2o_set_send_maxlen(&mut self, maxlen: usize) {
        self.send_maxlen = maxlen;
    }

    /// Число записей `v[]` в терминах C: имена и адреса. Name-пробы в C
    /// лежат в `v[]` с `only_sport`, но отдельного `probe_used` не имеют,
    /// поэтому в этот счётчик не входят (`plans.c:1238-1240`).
    pub fn r2o_plan_count(&self) -> usize {
        self.plans.len() + self.addr_plans.len()
    }

    fn exact_usage(&self) -> usize {
        self.plans.len() + self.addr_plans.len() + self.probes.len()
    }

    pub const fn r2o_plan_capacity(&self) -> usize {
        self.exact_capacity
    }

    /// Число занятых адресных опытов так, как его видит C: `probe_used`
    /// включает QUIC- и VOICE-записи, а истёкшие удаляются лениво, поэтому
    /// счётчик не фильтрует по времени (`plans.c:1020-1022`).
    pub fn r2o_probe_count(&self, _now: Instant) -> usize {
        self.flow_probe_count()
    }

    fn flow_probe_count(&self) -> usize {
        self.addr_probes.len() + self.voice_addr_probes.len()
    }

    /// Ленивое удаление истёкших flow-проб, как C `probe_drop` внутри
    /// `find_probe`/`set_addr_probe` (`plans.c:985-987,931-934`).
    pub fn prune_expired_probes(&mut self, now: Instant) {
        if self.addr_probe_expiry.is_none() && self.voice_probe_expiry.is_none() {
            return;
        }
        let addr_expired = self.prune_addr_probes(now);
        let voice_expired = self.prune_voice_addr_probes(now);
        if addr_expired || voice_expired {
            self.revision = self.revision.wrapping_add(1);
        }
    }

    fn prune_addr_probes(&mut self, now: Instant) -> bool {
        prune_probe_table(
            &mut self.addr_probes,
            &mut self.addr_probe_expiry,
            now,
            |probe| probe.expires,
        )
    }

    fn prune_voice_addr_probes(&mut self, now: Instant) -> bool {
        prune_probe_table(
            &mut self.voice_addr_probes,
            &mut self.voice_probe_expiry,
            now,
            |probe| probe.expires,
        )
    }

    fn insert_addr_probe(&mut self, key: [u8; control::KEY_LEN], probe: AddrProbePlan) {
        note_probe_expiry(&mut self.addr_probe_expiry, probe.expires);
        self.addr_probes.insert(key, probe);
    }

    fn insert_voice_addr_probe(&mut self, key: VoiceProbeKey, probe: VoiceProbePlan) {
        note_probe_expiry(&mut self.voice_probe_expiry, probe.expires);
        self.voice_addr_probes.insert(key, probe);
    }

    fn clear_flow_probes(&mut self) {
        self.addr_probes = HashMap::new();
        self.addr_probe_expiry = None;
        self.voice_addr_probes = HashMap::new();
        self.voice_probe_expiry = None;
    }

    pub fn r2o_shape_misses(&self) -> u64 {
        self.shape_misses.get()
    }

    fn next_plan_clock(&self) -> u64 {
        let next = self.plan_clock.get().wrapping_add(1);
        self.plan_clock.set(next);
        next
    }

    fn touch<Scope>(entry: &InstalledPlan<Scope>, clock: u64) {
        entry.last_used.set(clock);
    }

    fn touch_probe(entry: &ProbePlan, clock: u64) {
        entry.last_used.set(clock);
    }

    fn share_plan(&mut self, plan: Plan) -> Arc<Plan> {
        self.share_plan_wire(plan, &[])
    }

    fn share_plan_wire(&mut self, plan: Plan, wire: &[u8]) -> Arc<Plan> {
        // Идентификатор выбирает слот кеша. Совместное хранение требует равенства всех полей.
        let id = plan.id;
        let hash = id[0] ^ id[3] ^ id[7] ^ id[11] ^ id[15];
        let index = usize::from(hash) % self.recent_plans.len();
        let recent = &mut self.recent_plans[index];
        if let Some(shared) = recent.upgrade()
            && *shared == plan
        {
            self.remember_plan_wire(wire, &shared);
            return shared;
        }
        let shared = Arc::new(plan);
        *recent = Arc::downgrade(&shared);
        shared
    }

    fn cached_plan_wire(&self, wire: &[u8]) -> Option<(Arc<Plan>, usize)> {
        if self.recent_wire_plans[0].wire.is_empty() {
            return None;
        }
        self.recent_wire_plans.iter().find_map(|entry| {
            if entry.matches(wire) {
                entry.plan.upgrade().map(|plan| (plan, entry.max_emit))
            } else {
                None
            }
        })
    }

    fn decode_catalog_plan<'wire>(&self, wire: &'wire [u8]) -> Option<CatalogPlan<'wire>> {
        if let Some((plan, max_emit)) = self.cached_plan_wire(wire) {
            return Some(CatalogPlan::Cached { plan, max_emit });
        }
        let plan = Plan::parse_wire(wire).ok()?;
        Some(CatalogPlan::Parsed { plan, wire })
    }

    fn remember_plan_wire(&mut self, wire: &[u8], plan: &Arc<Plan>) {
        if wire.is_empty() || wire.len() > MAX_CACHED_PLAN_WIRE {
            return;
        }
        // Запоминаем байты только после повторного использования или обновления плана.
        // Слабая ссылка позволяет освободить план после удаления последней привязки.
        let entry = &mut self.recent_wire_plans[1];
        if entry
            .wire
            .try_reserve_exact(wire.len().saturating_sub(entry.wire.len()))
            .is_err()
        {
            return;
        }
        entry.wire.clear();
        entry.wire.extend_from_slice(wire);
        entry.plan = Arc::downgrade(plan);
        entry.max_emit = plan.max_emit();
        self.recent_wire_plans.swap(0, 1);
    }

    fn share_catalog_plan(&mut self, plan: CatalogPlan<'_>) -> Arc<Plan> {
        match plan {
            CatalogPlan::Cached { plan, .. } => plan,
            CatalogPlan::Parsed { plan, wire } => self.share_plan_wire(plan, wire),
        }
    }

    fn exact_entries(&self) -> impl Iterator<Item = (u64, ExactVictimRef<'_>)> {
        self.plans
            .iter()
            .map(|(host, entry)| {
                (
                    entry.last_used.get(),
                    ExactVictimRef::Name(host, entry.scope.family(), entry.scope.shape()),
                )
            })
            .chain(self.addr_plans.iter().map(|(address, entry)| {
                (
                    entry.last_used.get(),
                    ExactVictimRef::Addr(AddrPlanKey {
                        address,
                        shape: entry.scope.shape,
                        port: entry.scope.port,
                    }),
                )
            }))
            .chain(self.probes.entries.iter().map(|entry| {
                (
                    entry.probe.last_used.get(),
                    ExactVictimRef::Probe(&entry.key),
                )
            }))
    }

    fn evict_cached_exact(&mut self) -> bool {
        while let Some((used, key)) = self.exact_evictions.next() {
            let removed = match key {
                ExactVictim::Name(key) => Self::remove_exact_name(
                    &mut self.plans,
                    &mut self.has_tcp_order,
                    &mut self.has_initial_tcp,
                    key,
                    Some(used),
                ),
                ExactVictim::Addr(key) => self.addr_plans.remove(key, Some(used)),
                ExactVictim::Probe(key) => self.probes.remove(key, Some(used)),
            };
            if removed {
                return true;
            }
        }
        false
    }

    fn fill_exact_evictions(&self, batch: &mut ExactEvictions) {
        let mut oldest = BinaryHeap::new();
        if batch
            .entries
            .try_reserve_exact(EXACT_EVICTION_BATCH.saturating_sub(batch.entries.len()))
            .is_err()
            || oldest.try_reserve_exact(EXACT_EVICTION_BATCH + 1).is_err()
        {
            return;
        }
        let mut entries = self.exact_entries().enumerate();
        for (ordinal, (used, key)) in entries.by_ref().take(EXACT_EVICTION_BATCH + 1) {
            oldest.push(EvictionCandidate {
                rank: (used, ordinal),
                key,
            });
        }
        if let Some(mut latest) = oldest.peek().map(|candidate| candidate.rank.0) {
            for (ordinal, (used, key)) in entries {
                // При равенстве отметок приоритет имеет запись, встреченная раньше.
                if used < latest {
                    *oldest.peek_mut().expect("куча кандидатов заполнена") = EvictionCandidate {
                        rank: (used, ordinal),
                        key,
                    };
                    latest = oldest.peek().expect("куча кандидатов заполнена").rank.0;
                }
            }
        }
        let mut oldest = oldest.into_sorted_vec();
        // При равных отметках порядок обхода таблиц мог измениться между вытеснениями.
        let count = if oldest
            .windows(2)
            .any(|pair| pair[0].rank.0 == pair[1].rank.0)
        {
            1
        } else {
            EXACT_EVICTION_BATCH
        };
        oldest.truncate(count);
        batch.active = 0..0;
        // Буферы имён остаются в слотах после вытеснения и заполняются при следующем обходе.
        for (index, entry) in oldest.into_iter().enumerate() {
            let mut slot = batch.entries.get_mut(index);
            let name = slot
                .as_mut()
                .map_or_else(String::new, |(_, key)| key.take_name_buffer());
            let Some(key) = entry.key.try_into_owned_with(name) else {
                let keep = usize::from(index != 0);
                batch.entries.truncate(keep);
                batch.active.end = keep;
                break;
            };
            let value = (entry.rank.0, key);
            if let Some(slot) = slot {
                *slot = value;
            } else {
                batch.entries.push(value);
            }
            batch.active.end += 1;
        }
    }

    fn evict_exact_scan(&mut self) -> bool {
        let key = self
            .exact_entries()
            .min_by_key(|(used, _)| *used)
            .and_then(|(_, key)| key.try_into_owned());
        let Some(key) = key else {
            return false;
        };
        match &key {
            ExactVictim::Name(key) => Self::remove_exact_name(
                &mut self.plans,
                &mut self.has_tcp_order,
                &mut self.has_initial_tcp,
                key,
                None,
            ),
            ExactVictim::Addr(key) => self.addr_plans.remove(key, None),
            ExactVictim::Probe(key) => self.probes.remove(key, None),
        }
    }

    fn make_room_exact(&mut self) -> bool {
        if self.exact_usage() < self.exact_capacity {
            return true;
        }
        if self.exact_capacity <= EXACT_EVICTION_BATCH {
            return self.evict_exact_scan();
        }
        // Новые и использованные записи получают более поздние отметки. Неизменившиеся
        // кандидаты остаются старше остальных, пока не переполнится счётчик.
        let clock = self.plan_clock.get();
        if clock < self.exact_evictions.snapshot {
            self.exact_evictions.active = 0..0;
        }
        if self.evict_cached_exact() {
            return true;
        }
        let mut batch = std::mem::take(&mut self.exact_evictions);
        batch.snapshot = clock;
        self.fill_exact_evictions(&mut batch);
        self.exact_evictions = batch;
        if self.evict_cached_exact() {
            return true;
        }
        self.exact_evictions = ExactEvictions::default();
        self.evict_exact_scan()
    }

    fn remove_exact_name(
        plans: &mut NamePlanIndex,
        has_tcp_order: &mut bool,
        has_initial_tcp: &mut bool,
        key: &NamePlanKey,
        used: Option<u64>,
    ) -> bool {
        let Some(removed) = plans.remove(key, used) else {
            return false;
        };
        if removed.plan.scoped_tls_target().is_some() {
            *has_tcp_order = plans
                .values()
                .any(|entry| entry.plan.scoped_tls_target().is_some());
        }
        if control::initial_tcp_plan_endpoint(key.host.as_bytes()).is_some() {
            *has_initial_tcp = plans
                .iter()
                .any(|(host, _)| control::initial_tcp_plan_endpoint(host.as_bytes()).is_some());
        }
        true
    }

    fn r2o_plan_valid(&self, plan: &Plan) -> bool {
        validate_runtime_plan(plan).is_ok()
            && (self.send_maxlen == 0 || plan.max_emit() <= self.send_maxlen)
    }

    fn catalog_plan_valid(&self, plan: &CatalogPlan<'_>) -> bool {
        match plan {
            CatalogPlan::Cached { max_emit, .. } => {
                self.send_maxlen == 0 || *max_emit <= self.send_maxlen
            }
            CatalogPlan::Parsed { plan, .. } => self.r2o_plan_valid(plan),
        }
    }

    pub fn set_tls_record_available(&mut self, enabled: bool) {
        self.tls_record_available = enabled;
    }

    pub fn has_tls_record_candidate(
        &self,
        endpoint: SocketAddr,
        source_port: u16,
        probe: bool,
    ) -> bool {
        if !self.tls_record_available {
            return false;
        }
        if probe {
            let family = if endpoint.is_ipv4() { 4 } else { 6 };
            return self.probes.for_port(family, source_port).any(|(_, entry)| {
                entry
                    .plan
                    .tls_record_split
                    .as_ref()
                    .is_some_and(|record| record.endpoint == endpoint)
            });
        }
        self.has_tcp_order
            && self.plans.values().any(|entry| {
                entry
                    .plan
                    .tls_record_split
                    .as_ref()
                    .is_some_and(|record| record.endpoint == endpoint)
            })
    }

    pub fn handle(&mut self, frame: &Frame) -> Ack {
        if matches!(
            frame.kind,
            control::COMMAND_INSTALL_CATALOG_BINDING
                | COMMAND_SET_NAME
                | COMMAND_SET_NAME_BOUND
                | COMMAND_SET_ADDR
                | control::COMMAND_SET_ENDPOINT
                | control::COMMAND_SET_ENDPOINT_BOUND
                | control::COMMAND_SET_DNS_ENDPOINT
                | COMMAND_SET_SUFFIX
                | COMMAND_SET_NAME_PROBE
                | COMMAND_DEL_NAME
                | COMMAND_DEL_NAME_BOUND
                | COMMAND_DEL_ADDR
                | control::COMMAND_DEL_ENDPOINT
                | COMMAND_DEL_SUFFIX
                | COMMAND_DEL_NAME_PROBE
                | COMMAND_CLEAR
        ) {
            // Сначала установка может вытеснить запись, затем выделить память.
            self.candidate_flags.set(CandidateFlags::default());
        }
        if frame.kind == control::COMMAND_INSTALL_CATALOG_BINDING {
            return self.install_catalog_binding(&frame.body);
        }
        let addr_probe = matches!(
            frame.kind,
            COMMAND_SET_ADDR_PROBE | COMMAND_DEL_ADDR_PROBE | control::COMMAND_SET_DNS_PROBE
        );
        let dns_endpoint = frame.kind == control::COMMAND_SET_DNS_ENDPOINT;
        let endpoint_bound = frame.kind == control::COMMAND_SET_ENDPOINT_BOUND || dns_endpoint;
        let area_command = matches!(
            frame.kind,
            COMMAND_SET_SUFFIX | COMMAND_DEL_SUFFIX | COMMAND_SET_BYPASS | COMMAND_DEL_BYPASS
        );
        let trial_id = if addr_probe {
            frame
                .body
                .get(control::KEY_LEN..control::KEY_LEN + 16)
                .and_then(|bytes| bytes.try_into().ok())
        } else if frame.kind == COMMAND_DEL_NAME_PROBE {
            control::name_probe_delete_trial_id(&frame.body)
        } else if frame.kind == COMMAND_SET_NAME_BOUND || endpoint_bound {
            Some(
                frame
                    .body
                    .get(frame.body.len().saturating_sub(16)..)
                    .filter(|_| frame.body.len() >= 16)
                    .and_then(|bytes| bytes.try_into().ok())
                    .unwrap_or([0; 16]),
            )
        } else if matches!(
            frame.kind,
            COMMAND_SET_NAME_BOUND
                | COMMAND_SET_NAME_PROBE
                | COMMAND_SET_VOICE_ADDR_PROBE
                | COMMAND_DEL_VOICE_ADDR_PROBE
        ) && frame.body.len() >= 16
        {
            frame.body[frame.body.len() - 16..].try_into().ok()
        } else {
            None
        };
        let area_id = area_command.then(|| {
            frame
                .body
                .get(frame.body.len().saturating_sub(16)..)
                .filter(|_| frame.body.len() >= 16)
                .and_then(|bytes| bytes.try_into().ok())
                .unwrap_or([0; 16])
        });
        let body = if addr_probe {
            &frame.body
        } else if area_command && frame.body.len() >= 16 {
            &frame.body[..frame.body.len() - 16]
        } else if trial_id.is_some() && frame.body.len() >= 16 {
            &frame.body[..frame.body.len() - 16]
        } else {
            &frame.body
        };
        let (ok, reason) = if (area_command && frame.body.len() < 16)
            || (endpoint_bound && trial_id == Some([0; 16]))
        {
            (false, control::ACK_BAD_ARGS)
        } else {
            match frame.kind {
                COMMAND_SET_NAME => self.set_name(body, false),
                COMMAND_SET_NAME_BOUND => self.set_name_bound(body),
                COMMAND_SET_ADDR => self.set_addr(body),
                control::COMMAND_SET_ENDPOINT
                | control::COMMAND_SET_ENDPOINT_BOUND
                | control::COMMAND_SET_DNS_ENDPOINT => self.set_endpoint(body, dns_endpoint),
                control::COMMAND_DEL_ENDPOINT => self.delete_endpoint(body),
                COMMAND_SET_SUFFIX => self.set_suffix(body),
                COMMAND_DEL_SUFFIX => self.delete_domain_area(body, true),
                COMMAND_SET_BYPASS => self.set_domain_bypass(body),
                COMMAND_DEL_BYPASS => self.delete_domain_area(body, false),
                COMMAND_SET_NAME_PROBE => self.set_name_probe(body, trial_id),
                COMMAND_SET_VOICE_ADDR => self.set_voice_addr(body),
                COMMAND_SET_VOICE_ADDR_PROBE => self.set_voice_addr_probe(body, trial_id),
                COMMAND_DEL_VOICE_ADDR_PROBE => self.delete_voice_addr_probe(body, trial_id),
                COMMAND_SET_ADDR_PROBE | control::COMMAND_SET_DNS_PROBE => {
                    self.set_addr_probe(body, frame.kind == control::COMMAND_SET_DNS_PROBE)
                }
                COMMAND_DEL_ADDR_PROBE => self.delete_addr_probe(body, trial_id),
                COMMAND_DEL_NAME => self.delete_name(body),
                COMMAND_DEL_NAME_BOUND => self.delete_name_bound(body),
                COMMAND_DEL_ADDR => self.delete_addr(body),
                COMMAND_DEL_NAME_PROBE => self.delete_name_probe(body, trial_id),
                COMMAND_SET_HTTPS => self.set_https(body),
                COMMAND_CLEAR if frame.body.is_empty() => {
                    self.plans.clear();
                    self.recent_wire_plans = Default::default();
                    self.exact_evictions = ExactEvictions::default();
                    self.has_tcp_order = false;
                    self.has_initial_tcp = false;
                    self.dns_plans.clear();
                    self.addr_plans.clear();
                    self.suffix_plans.0.clear();
                    self.domain_bypasses.0.clear();
                    self.direct_initial.0.clear();
                    self.probes.clear();
                    self.voice_addr_plans.clear();
                    self.clear_flow_probes();
                    self.https_names = HttpsNames::default();
                    (true, control::ACK_OK)
                }
                COMMAND_CLEAR => (false, control::ACK_BAD_ARGS),
                _ => (false, control::ACK_BAD_ARGS),
            }
        };
        if ok && frame.kind != COMMAND_DEL_NAME_BOUND {
            self.revision = self.revision.wrapping_add(1);
        }
        Ack {
            command: frame.kind,
            ok,
            reason,
            trial_id,
            area_id,
            binding_context: if endpoint_bound {
                Some(if ok {
                    self.endpoint_binding_context(body).unwrap_or_default()
                } else {
                    control::BindingContext::default()
                })
            } else if frame.kind == COMMAND_SET_NAME_BOUND {
                Some(if ok {
                    self.name_binding_context(body, true).unwrap_or_default()
                } else {
                    Default::default()
                })
            } else if ok && frame.kind == COMMAND_SET_NAME {
                self.name_binding_context(body, false)
            } else {
                None
            },
        }
    }

    fn install_catalog_binding(&mut self, body: &[u8]) -> Ack {
        let mut ack = Ack {
            command: control::COMMAND_INSTALL_CATALOG_BINDING,
            ok: false,
            reason: control::ACK_BAD_ARGS,
            trial_id: None,
            area_id: body.first_chunk::<16>().copied(),
            binding_context: None,
        };
        let Some((_, kind, payload)) = control::decode_catalog_binding_install(body) else {
            return ack;
        };
        (ack.ok, ack.reason) = match kind {
            COMMAND_SET_NAME => self.set_name(payload, false),
            COMMAND_SET_ADDR => self.set_addr(payload),
            control::COMMAND_SET_ENDPOINT => self.set_endpoint(payload, false),
            _ => unreachable!(),
        };
        if ack.ok {
            self.revision = self.revision.wrapping_add(1);
            if kind == COMMAND_SET_NAME {
                ack.binding_context = self.name_binding_context(payload, false);
            }
        }
        ack
    }

    fn set_name_bound(&mut self, body: &[u8]) -> (bool, u8) {
        let Some(name_len) = body.first().copied().map(usize::from) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let Some(&shape) = body.get(1 + name_len) else {
            return (false, control::ACK_BAD_ARGS);
        };
        self.set_name(body, shape != SHAPE_HTTP)
    }

    fn name_binding_context(&self, body: &[u8], bound: bool) -> Option<BindingContext> {
        let name_len = usize::from(*body.first()?);
        let fields_end = 3_usize.checked_add(name_len)?;
        let shape = *body.get(1 + name_len)?;
        if body.len() <= fields_end || shape != SHAPE_HTTP && !bound {
            return None;
        }
        let family = body.get(2 + name_len).copied()?;
        if !matches!(family, 4 | 6) {
            return None;
        }
        let name = &body[1..1 + name_len];
        let host = if shape == SHAPE_HTTP {
            canonical_plan_name(name, shape)?
        } else {
            dns_bound_name(name, family, shape)?
        };
        let wire = &body[fields_end..];
        let plan_id = match self.cached_plan_wire(wire) {
            Some((plan, _)) => plan.id,
            None => Plan::parse_wire(wire).ok()?.id,
        };
        let key = NamePlanKey {
            host,
            family,
            shape,
        };
        let (id, generation) = if shape == SHAPE_HTTP {
            let installed = self.plans.get(&key)?;
            (installed.plan.id, installed.generation)
        } else {
            let installed = &self.dns_plans.get(&key)?.installed;
            (installed.plan.id, installed.generation)
        };
        if id != plan_id {
            return None;
        }
        Some(BindingContext {
            generation,
            kind: if shape == SHAPE_QUIC { 2 } else { 1 },
            family,
            shape,
            temporary: false,
            epoch: self.epoch,
        })
    }

    pub fn select(&self, packet: &[u8]) -> Option<&Plan> {
        self.select_with_quic_host_at_hook(packet, None, None)
    }

    /// Выбирает план по QUIC SNI, уже извлечённому циклом обработки пакетов.
    pub fn select_with_quic_host(&self, packet: &[u8], quic_host: Option<&[u8]>) -> Option<&Plan> {
        self.select_with_quic_host_at_hook(packet, quic_host, None)
    }

    /// Выбор плана для TCP-пакета с признаком управляющей пробы.
    pub fn select_with_quic_host_probe(
        &self,
        packet: &[u8],
        quic_host: Option<&[u8]>,
        controller_probe: bool,
    ) -> Option<&Plan> {
        self.select_with_quic_host_at_hook_probe(packet, quic_host, None, controller_probe)
    }

    pub fn select_with_quic_host_at_hook(
        &self,
        packet: &[u8],
        quic_host: Option<&[u8]>,
        hook: Option<u8>,
    ) -> Option<&Plan> {
        self.select_with_quic_host_at_hook_probe(packet, quic_host, hook, false)
    }

    /// Наблюдённая форма TCP ClientHello для выбора плана и журнала отказа.
    pub fn r2o_observed_tcp_shape(&self, packet: &[u8], controller_probe: bool) -> Option<u8> {
        let view = PacketView::parse(packet)?;
        if view.protocol != 6 {
            return None;
        }
        let tcp = view.tcp_segment(packet)?;
        let payload = packet.get(tcp.payload.clone())?;
        let tls = r2o_core::tls::parse(payload);
        let sni = tls
            .sni_range
            .clone()
            .filter(|range| range.end <= payload.len())
            .and_then(|range| payload.get(range));
        let probe_port = if controller_probe { tcp.source_port } else { 0 };
        self.observed_tcp_shape(packet, &view, &tcp, &tls, sni, probe_port)
    }

    fn observed_tcp_shape(
        &self,
        packet: &[u8],
        view: &PacketView,
        tcp: &TcpSegmentView,
        tls: &TlsInfo,
        sni: Option<&[u8]>,
        probe_port: u16,
    ) -> Option<u8> {
        if !tls.is_client_hello {
            return None;
        }
        let base_shape = if tls.ech_offer {
            SHAPE_ECH_TCP
        } else if tls.is_tls13 {
            // C `session.c:2325-2334`: оборванный блок расширений при живом
            // ECH-таргете не даёт объявлять MODERN.
            let any_shape = tls.extensions_truncated
                && sni.is_some_and(|sni| {
                    self.has_ech_target(Some(sni), Some(view.dst), view.family, probe_port)
                });
            if any_shape { 0 } else { SHAPE_MODERN }
        } else if tls.extensions_truncated {
            // Признака нет, а блок оборван — формы не объявляем.
            0
        } else {
            SHAPE_LEGACY
        };
        // Профиль TCP из пакета с ClientHello уточняет форму до контекста 8–13.
        let tcp_profile = packet.get(tcp.options.clone()).map_or(
            TCP_PROFILE_UNKNOWN,
            PacketView::tcp_options_timestamp_profile,
        );
        Some(r2o_link_shape_tcp_context(base_shape, tcp_profile))
    }

    /// При управляющей пробе учитывается порт источника при поиске ECH-плана.
    pub fn select_with_quic_host_at_hook_probe(
        &self,
        packet: &[u8],
        quic_host: Option<&[u8]>,
        hook: Option<u8>,
        controller_probe: bool,
    ) -> Option<&Plan> {
        self.select_bound_plan_at_hook_probe(packet, quic_host, hook, controller_probe)
            .map(SelectedPlan::plan)
    }

    pub fn select_bound_plan_at_hook_probe(
        &self,
        packet: &[u8],
        quic_host: Option<&[u8]>,
        hook: Option<u8>,
        controller_probe: bool,
    ) -> Option<SelectedPlan<'_>> {
        self.select_with_quic_snapshot_at_hook_probe(
            packet,
            quic_host,
            hook,
            controller_probe,
            hook == Some(crate::netlink::R2O_NF_INET_LOCAL_OUT),
            None,
            None,
        )
    }

    pub fn select_with_quic_snapshot_at_hook_probe(
        &self,
        packet: &[u8],
        quic_host: Option<&[u8]>,
        hook: Option<u8>,
        controller_probe: bool,
        local_output: bool,
        snapshot: Option<&[u8]>,
        socket_owner: Option<QuicSocketOwner<'_>>,
    ) -> Option<SelectedPlan<'_>> {
        self.select_with_flow_context(
            packet,
            quic_host,
            hook,
            controller_probe,
            local_output,
            snapshot,
            socket_owner,
            None,
        )
    }

    pub fn select_with_flow_context(
        &self,
        packet: &[u8],
        quic_host: Option<&[u8]>,
        hook: Option<u8>,
        controller_probe: bool,
        local_output: bool,
        snapshot: Option<&[u8]>,
        socket_owner: Option<QuicSocketOwner<'_>>,
        tcp_syn_has_timestamp: Option<bool>,
    ) -> Option<SelectedPlan<'_>> {
        let source = self.select_plan_source(
            packet,
            quic_host,
            hook,
            controller_probe,
            local_output,
            snapshot,
            socket_owner,
            tcp_syn_has_timestamp,
        )?;
        Some(self.selected(source))
    }

    fn selected<'a>(&'a self, source: PlanSource<'a>) -> SelectedPlan<'a> {
        SelectedPlan {
            source,
            epoch: &self.epoch,
        }
    }

    fn select_plan_source(
        &self,
        packet: &[u8],
        quic_host: Option<&[u8]>,
        hook: Option<u8>,
        controller_probe: bool,
        local_output: bool,
        snapshot: Option<&[u8]>,
        socket_owner: Option<QuicSocketOwner<'_>>,
        tcp_syn_has_timestamp: Option<bool>,
    ) -> Option<PlanSource<'_>> {
        if !self.has_name_or_addr_plans()
            && self.dns_plans.is_empty()
            && self.voice_addr_plans.is_empty()
            && self.voice_addr_probes.is_empty()
            && self.addr_probes.is_empty()
        {
            return None;
        }
        let view = PacketView::parse(packet)?;
        if view.protocol == 17 {
            if let Some(probe) = self.addr_probe_binding_at_hook(packet, hook) {
                return Some(PlanSource::AddrProbe(probe));
            }
            let payload = packet.get(view.udp_payload_range(packet)?)?;
            let destination_port = packet
                .get(view.l4_offset + 2..view.l4_offset + 4)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u16::from_be_bytes)?;
            if r2o_core::stun::is_binding_request(payload)
                && let Some(plan) = self.find_endpoint(view.dst, SHAPE_VOICE, destination_port)
                && !plan.plan().r2o_is_discord_discovery_only()
            {
                return Some(plan);
            }
            if r2o_core::stun::is_discord_voice_request(payload, destination_port) {
                if let Some(r2o_plan) = self.voice_address_binding(packet) {
                    return Some(r2o_plan);
                }
                let plan = self
                    .find_exact(b"@discord-voice", view.family, SHAPE_VOICE)
                    .or_else(|| {
                        self.find_addr_fallback(
                            view.dst,
                            Some(b"@discord-voice"),
                            view.family,
                            SHAPE_VOICE,
                            17,
                        )
                    });
                if plan.is_none() {
                    self.note_shape_miss(
                        Some(b"@discord-voice"),
                        view.dst,
                        view.family,
                        SHAPE_VOICE,
                    );
                }
                return plan;
            }
            if r2o_core::stun::is_binding_request(payload) {
                if let Some(r2o_plan) = self.voice_address_binding(packet) {
                    return Some(r2o_plan);
                }
                let plan = self.find_addr(view.dst, SHAPE_VOICE);
                if plan.is_none() {
                    self.note_shape_miss(None, view.dst, view.family, SHAPE_VOICE);
                }
                return plan;
            }
            let source_port = packet
                .get(view.l4_offset..view.l4_offset + 2)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u16::from_be_bytes)?;
            if view.fragment & 0x3fff != 0
                || !crate::r2o_quic::r2o_quic_client_direction(source_port, destination_port, hook)
                || !r2o_core::quic::is_authenticated_initial(payload)
            {
                return None;
            }
            if local_output
                && !controller_probe
                && let Some(plan) = self.find_dns_quic_plan(
                    SocketAddr::new(view.dst.as_ip_addr(), destination_port),
                    payload,
                    snapshot,
                    socket_owner,
                )
            {
                return Some(plan);
            }
            let quic_host = quic_host.filter(|host| !host.is_empty());
            let derived_quic_host = quic_host
                .is_none()
                .then(|| r2o_core::quic::initial_client_hello_sni(payload))
                .flatten();
            let quic_host = quic_host.or(derived_quic_host.as_deref());
            return if let Some(quic_host) = quic_host {
                let plan = self
                    .find_exact(quic_host, view.family, SHAPE_QUIC)
                    .or_else(|| self.find_in_domain(quic_host, view.family, SHAPE_QUIC, 17))
                    .or_else(|| {
                        self.find_addr_fallback(
                            view.dst,
                            Some(quic_host),
                            view.family,
                            SHAPE_QUIC,
                            17,
                        )
                    });
                if plan.is_none() {
                    self.note_shape_miss(Some(quic_host), view.dst, view.family, SHAPE_QUIC);
                }
                plan
            } else {
                let plan = self
                    .find_endpoint(view.dst, SHAPE_QUIC, destination_port)
                    .filter(|_| {
                        matches!(
                            r2o_core::quic::r2o_quic_initial_sni_result_from_datagrams(&[payload]),
                            Ok(None)
                        )
                    })
                    .or_else(|| self.find_addr(view.dst, SHAPE_QUIC));
                if plan.is_none() {
                    self.note_shape_miss(None, view.dst, view.family, SHAPE_QUIC);
                }
                plan
            };
        }
        if view.protocol != 6 {
            return None;
        }
        let tcp = view.tcp_segment(packet)?;
        let payload = packet.get(tcp.payload.clone())?;
        if let Some(host_range) = r2o_core::httpup::request_host_range(payload) {
            if tcp.destination_port == 80
                && let Some(probe) = self.probes.get(&NameProbeKey {
                    name: NamePlanKey {
                        host: canonical_plan_name(payload.get(host_range.clone())?, SHAPE_HTTP)?,
                        family: view.family,
                        shape: SHAPE_HTTP,
                    },
                    source_port: tcp.source_port,
                })
            {
                Self::touch_probe(probe, self.next_plan_clock());
                return Some(PlanSource::NameProbe(probe, SHAPE_HTTP));
            }
            return self.find_exact(payload.get(host_range)?, view.family, SHAPE_HTTP);
        }
        let tls = r2o_core::tls::parse(payload);
        let sni = tls
            .sni_range
            .clone()
            .filter(|range| range.end <= payload.len())
            .and_then(|range| payload.get(range));
        let probe_port = if controller_probe { tcp.source_port } else { 0 };
        let shape = self.observed_tcp_shape(packet, &view, &tcp, &tls, sni, probe_port)?;
        // Точный TCP-профиль имеет приоритет над уже установленным планом базовой формы.
        let bridge_shape = r2o_link_shape_tcp_base(shape);
        let fallback_shape = ech_compatible_modern(shape);
        // На дополнительных портах форма ANY относится только к
        // распознанному RTC ClientHello с предложением ECH.
        let allow_syn_probe = controller_probe
            || tcp.destination_port == 443
            || !r2o_core::tls::is_discord_rtc_websocket_port(tcp.destination_port)
            || tls.ech_offer
                && !tls.extensions_truncated
                && sni.is_some_and(|host| {
                    r2o_core::tls::is_discord_rtc_websocket(host, tcp.destination_port)
                });
        let scoped_dns_endpoint = (hook == Some(crate::netlink::R2O_NF_INET_LOCAL_OUT)
            && tls.hello_middle.is_some()
            && !tls.extensions_truncated
            && !tls.ech_offer)
            .then(|| SocketAddr::new(view.dst.as_ip_addr(), tcp.destination_port));
        let Some(sni) = sni else {
            if let Some(plan) = self.find_tcp_endpoint_probe(
                view.dst,
                view.family,
                shape,
                tcp.source_port,
                tcp.destination_port,
                allow_syn_probe,
            ) {
                return Some(plan);
            }
            if let Some(endpoint) = scoped_dns_endpoint
                && tls
                    .record_end
                    .is_some_and(|end| control::valid_no_sni_client_hello(&payload[..end]))
                && let Some(plan) = self.find_dns_tcp_plan(endpoint, b"", shape)
            {
                return Some(plan);
            }
            if !tls.is_client_hello || tls.extensions_truncated {
                return None;
            }
            let plans = self.addr_plans.for_address(view.dst);
            if plans.is_empty() {
                return None;
            }
            let port = tcp.destination_port;
            let entry = find_addr_scope(plans, AddrPlanScope { shape, port })
                .or_else(|| {
                    find_addr_scope(
                        plans,
                        AddrPlanScope {
                            shape: bridge_shape,
                            port,
                        },
                    )
                })
                .filter(|_| {
                    tls.record_end
                        .is_some_and(|end| control::valid_no_sni_client_hello(&payload[..end]))
                })
                .or_else(|| Self::addr_candidate(plans, shape))
                .or_else(|| Self::addr_candidate(plans, bridge_shape))
                .or_else(|| Self::compatible_addr_candidate(plans, shape));
            if let Some(entry) = entry {
                return Some(self.select_addr_entry(entry));
            }
            self.increment_shape_misses();
            return None;
        };
        // C `find_target` с формой ANY: точная портовая проба без сверки
        // формы, затем записи ANY/GRANDFATHER и адресная совместимость.
        if shape == 0 {
            let plan =
                self.find_bound_target(Some(sni), Some(view.dst), view.family, 0, probe_port);
            if let Some(plan) = plan {
                return Some(plan);
            }
            // Именованного плана нет: первый ClientHello защищает временная
            // endpoint-проба, поставленная по SYN до раскрытия SNI.
            if let Some(plan) = self.find_tcp_endpoint_probe(
                view.dst,
                view.family,
                shape,
                tcp.source_port,
                tcp.destination_port,
                allow_syn_probe,
            ) {
                return Some(plan);
            }
            self.note_shape_miss(Some(sni), view.dst, view.family, 0);
            return None;
        }
        let mut lowercase = [0; MAX_PLAN_NAME_BYTES];
        let host = canonical_plan_name_view(sni, shape, &mut lowercase)?;
        if control::initial_tcp_plan_endpoint(sni).is_some() {
            return None;
        }
        let ordinary_name = !host.starts_with('@');
        let bridge = (ordinary_name && bridge_shape != shape).then_some(bridge_shape);
        let probe = |shape| {
            self.probes
                .find(host, view.family, tcp.source_port, shape)
                .map(|probe| (shape, probe))
        };
        if !self.probes.is_empty()
            && let Some((shape, probe)) = probe(shape).or_else(|| bridge.and_then(probe))
        {
            Self::touch_probe(probe, self.next_plan_clock());
            return Some(PlanSource::NameProbe(probe, shape));
        }
        if let Some(endpoint) = scoped_dns_endpoint
            && let Some(plan) = self.find_dns_tcp_plan(endpoint, sni, shape)
        {
            return Some(plan);
        }
        let named = self.plans.for_name(host);
        let exact = |shape| self.find_named_entry(named, view.family, shape);
        let suffix = |shape| self.find_in_domain_host(host, view.family, shape, 6);
        let plan = exact(shape)
            .or_else(|| bridge.and_then(exact))
            .or_else(|| fallback_shape.filter(|_| ordinary_name).and_then(exact))
            .or_else(|| {
                if ordinary_name {
                    exact(SHAPE_GRANDFATHER)
                } else {
                    None
                }
            })
            .or_else(|| {
                if !ordinary_name || self.suffix_plans.is_empty() {
                    return None;
                }
                suffix(shape)
                    .or_else(|| bridge.and_then(suffix))
                    .or_else(|| fallback_shape.and_then(suffix))
            })
            .or_else(|| self.find_addr_fallback(view.dst, Some(sni), view.family, shape, 6))
            .or_else(|| self.find_addr_fallback(view.dst, Some(sni), view.family, bridge_shape, 6))
            .or_else(|| self.find_addr_shape_fits(view.dst, shape))
            .or_else(|| {
                if !self.has_tcp_order || !tcp_order_shape(shape) {
                    return None;
                }
                let host = control::tcp_order_plan_key(
                    SocketAddr::new(view.dst.as_ip_addr(), tcp.destination_port),
                    sni,
                )?;
                self.find_named_entry(self.plans.for_name(&host), view.family, shape)
            });
        if let Some(plan) = plan {
            return Some(plan);
        }
        if ordinary_name
            && !controller_probe
            && hook != Some(crate::netlink::R2O_NF_INET_LOCAL_OUT)
            && self.has_tcp_initial_scope()
            && control::is_tcp_context_shape(shape)
            && !tls.extensions_truncated
        {
            // Область начального плана измерена по SYN. В ClientHello
            // timestamps присутствуют только после согласования с сервером.
            let initial_shape = tcp_syn_has_timestamp.map_or(shape, |has_timestamp| {
                r2o_link_shape_tcp_context(
                    bridge_shape,
                    control::tcp_profile_from_has_timestamp(Some(has_timestamp)),
                )
            });
            let endpoint = SocketAddr::new(view.dst.as_ip_addr(), tcp.destination_port);
            if let Some(key) = control::initial_tcp_plan_key(endpoint, sni) {
                if let Ok(position) =
                    self.direct_initial
                        .position((&key, 6, view.family, initial_shape))
                    && self.direct_initial.0[position].1 > Instant::now()
                {
                    return None;
                }
                if self.has_initial_tcp
                    && initial_tcp_shape(initial_shape)
                    && let Some(PlanSource::Named(plan)) =
                        self.find_named_entry(self.plans.for_name(&key), view.family, initial_shape)
                {
                    return Some(PlanSource::Initial(plan));
                }
            }
        }
        // Именованного плана нет: первый ClientHello защищает временная
        // endpoint-проба, поставленная по SYN до раскрытия SNI.
        if let Some(plan) = self.find_tcp_endpoint_probe(
            view.dst,
            view.family,
            shape,
            tcp.source_port,
            tcp.destination_port,
            allow_syn_probe,
        ) {
            return Some(plan);
        }
        self.note_shape_miss(Some(sni), view.dst, view.family, shape);
        None
    }

    /// C `scan_name`/`scan_addr` + `find_target`: цель известна, но плана
    /// наблюдаемой формы нет (`plans.c:1209,1233`).
    ///
    /// TCP: любая запись имени (кроме HTTP) уже даёт промах.
    /// UDP: запись имени другого транспорта не мешает адресному переходу;
    /// промах считается, если у имени есть своя UDP/ANY-запись или у адреса
    /// есть любая запись, не подошедшая по форме.
    fn note_shape_miss(&self, host: Option<&[u8]>, address: Address, family: u8, seen_shape: u8) {
        if let Some(host) = host {
            if self.name_has_udp_binding(host, family) {
                self.shape_misses
                    .set(self.shape_misses.get().saturating_add(1));
                return;
            }
            if !r2o_shape_is_udp(seen_shape) && self.name_has_any_binding(host, family) {
                self.shape_misses
                    .set(self.shape_misses.get().saturating_add(1));
                return;
            }
        }
        if self.addr_plans.contains_address(address) {
            self.shape_misses
                .set(self.shape_misses.get().saturating_add(1));
        }
    }

    /// Есть ли у имени своя UDP-запись (QUIC/VOICE) или ANY, не подошедшая
    /// по форме. TCP-запись сюда не входит: для UDP она уступает адресу.
    fn name_has_udp_binding(&self, bytes: &[u8], family: u8) -> bool {
        let mut lowercase = [0; MAX_PLAN_NAME_BYTES];
        canonical_name_view(bytes, &mut lowercase)
            .is_some_and(|host| self.host_has_udp_binding(host, family))
    }

    fn host_has_udp_binding(&self, host: &str, family: u8) -> bool {
        self.any_named_plan(host, family, |entry| {
            let shape = entry.scope.shape();
            r2o_shape_is_udp(shape) || shape == 0
        })
    }

    pub const fn revision(&self) -> u64 {
        self.revision
    }

    pub fn has_verified_https(&self, host: &[u8], now: Instant) -> bool {
        self.https_names.contains(host, now)
    }

    /// Удаляет временные испытания и именные DNS-привязки после отключения контроллера.
    ///
    /// Удаляет также именные правила с `qdeny`. Временный запрет QUIC
    /// должен закончиться при разрыве связи, поскольку контроллер
    /// больше не сможет снять его отдельной командой.
    pub fn clear_probes(&mut self) {
        let mut cleared = !self.dns_plans.is_empty();
        self.dns_plans.clear();
        self.plans.retain(|entry| {
            if entry.plan.quic_deny() {
                cleared = true;
                false
            } else {
                true
            }
        });
        if !self.probes.is_empty()
            || !self.voice_addr_probes.is_empty()
            || !self.addr_probes.is_empty()
        {
            self.probes.clear();
            self.clear_flow_probes();
            cleared = true;
        }
        if cleared {
            self.candidate_flags.set(CandidateFlags::default());
            self.revision = self.revision.wrapping_add(1);
        }
    }

    pub fn has_tls_probe_on_port(&self, family: u8, source_port: u16) -> bool {
        source_port != 0
            && self
                .probes
                .for_port(family, source_port)
                .any(|(key, probe)| key.name.shape != SHAPE_HTTP && probe.plan.stream_input())
    }

    /// Портовые пробы имени сохраняют прежний префильтр; служебный ключ
    /// адресной пробы дополнительно ограничивает сервер и его порт.
    pub fn has_tls_probe_at_endpoint(
        &self,
        family: u8,
        source_port: u16,
        address: Address,
        destination_port: u16,
    ) -> bool {
        source_port != 0
            && address.family() == family
            && self
                .probes
                .for_port(family, source_port)
                .any(|(key, probe)| {
                    key.name.shape != SHAPE_HTTP
                        && probe.plan.stream_input()
                        && key
                            .name
                            .host
                            .parse::<SocketAddr>()
                            .ok()
                            .is_none_or(|endpoint| {
                                endpoint.ip() == address.as_ip_addr()
                                    && endpoint.port() == destination_port
                            })
                })
    }

    pub fn has_syn_endpoint_probe(&self, endpoint: SocketAddr, source_port: u16) -> bool {
        !self.probes.is_empty()
            && source_port != 0
            && self
                .probes
                .get(&NameProbeKey {
                    name: NamePlanKey {
                        host: endpoint.to_string(),
                        family: if endpoint.is_ipv4() { 4 } else { 6 },
                        shape: 0,
                    },
                    source_port,
                })
                .is_some_and(|probe| probe.plan.stream_input())
    }

    pub fn has_tls_candidate(&self, family: u8) -> bool {
        self.cached_candidate(family, CandidateFlags::TLS, || {
            self.plans.iter().any(|(host, entry)| {
                entry.scope.family() == family
                    && entry.scope.shape() != SHAPE_HTTP
                    && !host.starts_with('@')
                    && entry.plan.stream_input()
            }) || self.suffix_plans.0.iter().any(|(key, entry)| {
                key.transport == 6 && key.family == family && entry.plan.stream_input()
            }) || self.addr_plans.iter().any(|(address, entry)| {
                address.family() == family
                    && matches!(
                        r2o_link_shape_tcp_base(entry.scope.shape),
                        SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP
                    )
                    && entry.plan.stream_input()
            })
        })
    }

    fn cached_candidate(&self, family: u8, flag: u8, search: impl FnOnce() -> bool) -> bool {
        let Some(family) = candidate_family(family) else {
            return false;
        };
        let flag = flag << family;
        let mut flags = self.candidate_flags.get();
        if flags.known & flag == 0 {
            flags.known |= flag;
            if search() {
                flags.present |= flag;
            }
            self.candidate_flags.set(flags);
        }
        flags.present & flag != 0
    }

    pub fn has_dns_tcp_candidate(&self, address: Address, port: u16) -> bool {
        if self.dns_plans.is_empty() {
            return false;
        }
        let now = Instant::now();
        let endpoint = SocketAddr::new(address.as_ip_addr(), port);
        self.dns_plans.iter().any(|(key, entry)| {
            entry.expires > now
                && entry.installed.plan.stream_input()
                && control::dns_tcp_plan_endpoint(key.host.as_bytes()) == Some(endpoint)
        })
    }

    /// C `stream_candidate_target`: префильтр с именем/адресом/портом,
    /// `only_sport` и BYPASS для не-точных записей.
    pub fn has_tls_candidate_target(
        &self,
        name: Option<&[u8]>,
        address: Option<Address>,
        family: u8,
        source_port: u16,
    ) -> bool {
        self.has_tls_candidate_target_endpoint(name, address, family, source_port, 0)
    }

    fn has_name_or_addr_plans(&self) -> bool {
        !self.plans.is_empty()
            || !self.probes.is_empty()
            || !self.suffix_plans.is_empty()
            || !self.addr_plans.is_empty()
    }

    pub fn has_tcp_initial_scope(&self) -> bool {
        self.has_initial_tcp || !self.direct_initial.is_empty()
    }

    /// Для адресной пробы недостаточно одного локального порта: до сборки
    /// SNI удерживаем только сегменты её точного сервера и порта.
    pub fn has_tls_candidate_target_endpoint(
        &self,
        name: Option<&[u8]>,
        address: Option<Address>,
        family: u8,
        source_port: u16,
        destination_port: u16,
    ) -> bool {
        if !self.has_name_or_addr_plans() {
            return false;
        }
        let mut lowercase = [0; MAX_PLAN_NAME_BYTES];
        let host =
            if let Some(host) = name.and_then(|name| canonical_name_view(name, &mut lowercase)) {
                if self.any_named_plan(host, family, |entry| {
                    entry.scope.shape() != SHAPE_HTTP && entry.plan.stream_input()
                }) || self.has_stream_probe(host, family, source_port)
                {
                    return true;
                }
                Some(host)
            } else {
                if source_port != 0
                    && !self.probes.is_empty()
                    && name.is_none_or(|name| name.is_empty())
                    && destination_port != 0
                    && let Some(address) = address.filter(|address| address.family() == family)
                    && self.has_stream_probe(
                        &SocketAddr::new(address.as_ip_addr(), destination_port).to_string(),
                        family,
                        source_port,
                    )
                {
                    return true;
                }
                None
            };
        if (self.has_tcp_order || self.has_initial_tcp || !self.direct_initial.is_empty())
            && address.zip(name).is_some_and(|(address, name)| {
                let endpoint = SocketAddr::new(address.as_ip_addr(), destination_port);
                let streams = |host: String| {
                    self.any_named_plan(&host, family, |entry| {
                        SCOPED_TLS_SHAPES.contains(&entry.scope.shape())
                    })
                };
                self.has_tcp_order
                    && control::tcp_order_plan_key(endpoint, name).is_some_and(streams)
                    || (self.has_initial_tcp || !self.direct_initial.is_empty())
                        && control::initial_tcp_plan_key(endpoint, name).is_some_and(|key| {
                            SCOPED_TLS_SHAPES
                                .into_iter()
                                .chain([control::SHAPE_ECH_NO_TS, control::SHAPE_ECH_TS])
                                .any(|shape| {
                                    self.direct_initial
                                        .position((&key, 6, family, shape))
                                        .is_ok_and(|index| {
                                            self.direct_initial.0[index].1 > Instant::now()
                                        })
                                })
                                || (self.has_initial_tcp
                                    && self.any_named_plan(&key, family, |entry| {
                                        initial_tcp_shape(entry.scope.shape())
                                    }))
                        })
            })
        {
            return true;
        }
        host.as_ref().is_some_and(|host| {
            self.suffix_plans.any_suffix(host, |(key, entry)| {
                key.transport == 6
                    && key.family == family
                    && entry.plan.stream_input()
                    && !self.host_is_bypassed(host, family, key.shape, 6)
            })
        }) || address.is_some_and(|address| {
            address.family() == family
                && self.addr_plans.for_address(address).iter().any(|entry| {
                    let shape = entry.scope.shape;
                    matches!(
                        r2o_link_shape_tcp_base(shape),
                        SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP
                    ) && entry.plan.stream_input()
                        && host.as_ref().is_none_or(|host| {
                            !self.name_is_bypassed(host.as_bytes(), family, shape, 6)
                        })
                })
        })
    }

    fn has_stream_probe(&self, host: &str, family: u8, source_port: u16) -> bool {
        source_port != 0
            && self
                .probes
                .for_port(family, source_port)
                .any(|(candidate, probe)| {
                    candidate.name.shape != SHAPE_HTTP
                        && candidate.name.host == host
                        && probe.plan.stream_input()
                })
    }

    /// При `sport==0` подходит постоянная
    /// HTTP-запись (`only_sport==0`), при ненулевом — только проба этого порта
    /// (`plans.c:414-422`; `session.c:2821-2822`).
    pub fn has_http_candidate(&self, family: u8, source_port: u16) -> bool {
        if source_port == 0 {
            self.cached_candidate(family, CandidateFlags::HTTP, || {
                self.plans
                    .iter()
                    .any(|(_, entry)| entry.scope == NamePlanScope::new(family, SHAPE_HTTP))
            })
        } else {
            self.probes
                .for_port(family, source_port)
                .any(|(key, _)| key.name.shape == SHAPE_HTTP)
        }
    }

    pub fn has_quic_candidate(&self, family: u8) -> bool {
        self.cached_candidate(family, CandidateFlags::QUIC, || {
            self.plans
                .iter()
                .any(|(_, entry)| entry.scope == NamePlanScope::new(family, SHAPE_QUIC))
                || self.suffix_plans.0.iter().any(|(key, _)| {
                    key.transport == 17 && key.family == family && key.shape == SHAPE_QUIC
                })
                || self.addr_plans.iter().any(|(address, entry)| {
                    address.family() == family && entry.scope.shape == SHAPE_QUIC
                })
        })
    }

    pub fn applied_event_for_packet(
        &self,
        packet: &[u8],
        execution_id: u64,
    ) -> Option<AppliedEvent> {
        self.applied_event_for_packet_at_hook(packet, execution_id, None)
    }

    pub fn applied_event_for_packet_at_hook(
        &self,
        packet: &[u8],
        execution_id: u64,
        hook: Option<u8>,
    ) -> Option<AppliedEvent> {
        self.applied_event_for_packet_at_hook_probe(packet, execution_id, hook, false)
    }

    pub fn applied_event_for_packet_at_hook_probe(
        &self,
        packet: &[u8],
        execution_id: u64,
        hook: Option<u8>,
        controller_probe: bool,
    ) -> Option<AppliedEvent> {
        let plan = match self.select_dns_probe(packet, hook, controller_probe) {
            DnsProbeSelection::Matched(plan) => plan,
            DnsProbeSelection::DifferentQuestion => return None,
            DnsProbeSelection::Unreserved => {
                self.select_bound_plan_at_hook_probe(packet, None, hook, false)?
            }
        };
        self.applied_event_for_plan(packet, execution_id, plan)
    }

    pub fn applied_event_for_plan(
        &self,
        packet: &[u8],
        execution_id: u64,
        plan: SelectedPlan<'_>,
    ) -> Option<AppliedEvent> {
        if execution_id == 0 || !std::ptr::eq(plan.epoch, &self.epoch) {
            return None;
        }
        let view = PacketView::parse(packet)?;
        let kind = match view.protocol {
            6 => 1,
            17 => 2,
            _ => return None,
        };
        let binding = plan.source.binding()?;
        let key = if view.protocol == 6 {
            crate::capture::TcpFlowKey::from_packet(packet)?.wire_key()
        } else {
            r2o_udp_flow_wire_key(packet)?
        };
        Some(AppliedEvent {
            key,
            plan_id: plan.plan().id,
            trial_id: binding.trial_id,
            execution_id,
            binding: BindingContext {
                generation: binding.generation,
                kind,
                family: view.family,
                shape: binding.shape,
                temporary: binding.temporary,
                epoch: self.epoch,
            },
        })
    }

    fn voice_address_binding(&self, packet: &[u8]) -> Option<PlanSource<'_>> {
        let view = PacketView::parse(packet)?;
        if view.family != 4 || view.protocol != 17 || view.fragment & 0x3fff != 0 {
            return None;
        }
        let r2o_udp = packet.get(view.l4_offset..view.total_len)?;
        if r2o_udp.len() < 8 {
            return None;
        }
        let r2o_source_port = u16::from_be_bytes([r2o_udp[0], r2o_udp[1]]);
        let r2o_destination_port = u16::from_be_bytes([r2o_udp[2], r2o_udp[3]]);
        let r2o_payload = packet.get(view.udp_payload_range(packet)?)?;
        if !r2o_core::stun::is_discord_voice_request(r2o_payload, r2o_destination_port)
            && !r2o_core::stun::is_binding_request(r2o_payload)
        {
            return None;
        }
        let r2o_source = Ipv4Addr::from(<[u8; 4]>::try_from(&view.src.bytes()[..4]).ok()?);
        let r2o_server = Ipv4Addr::from(<[u8; 4]>::try_from(&view.dst.bytes()[..4]).ok()?);
        let r2o_key = VoiceProbeKey {
            client: r2o_source,
            server: r2o_server,
            server_port: r2o_destination_port,
        };
        let r2o_now = Instant::now();
        // Точный voice-опыт из generic SET_ADDR_PROBE лежит в addr_probes:
        // C `find_voice_probe` находит и его, и wildcard.
        if let Some(key) = r2o_udp_addr_probe_flow_key(packet)
            && let Some(r2o_probe) = self.addr_probes.get(&key)
            && r2o_probe.expires > r2o_now
            && r2o_probe.dns.is_none()
            && !(r2o_probe.plan.proto == PROTO_VOICE && r2o_probe.plan.ipfrag != 0)
        {
            return Some(PlanSource::AddrProbe(r2o_probe));
        }
        if let Some(r2o_probe) = self.voice_addr_probes.get(&r2o_key)
            && r2o_probe.expires > r2o_now
            && r2o_source_port != 0
            && (!r2o_probe.plan.r2o_is_discord_discovery_only()
                || r2o_core::stun::is_discord_ip_discovery_request(r2o_payload))
        {
            return Some(PlanSource::VoiceProbe(r2o_probe));
        }
        // Постоянный план Discovery относится к точному серверному порту.
        // Фрагментация STUN остаётся в ветке обычного Binding Request.
        if r2o_source_port != 0
            && r2o_core::stun::is_discord_ip_discovery_request(r2o_payload)
            && let Some(entry) = self.endpoint_entry(view.dst, SHAPE_VOICE, r2o_destination_port)
            && entry.plan.ipfrag == 0
        {
            return Some(self.select_addr_entry(entry));
        }
        let r2o_plan = self.voice_addr_plans.get(&r2o_server)?;
        Some(PlanSource::Installed(r2o_plan, SHAPE_VOICE))
    }

    fn addr_probe_binding_at_hook(
        &self,
        packet: &[u8],
        hook: Option<u8>,
    ) -> Option<&AddrProbePlan> {
        if self.addr_probes.is_empty() {
            return None;
        }
        let view = PacketView::parse(packet)?;
        if view.protocol != 17 || view.fragment & 0x3fff != 0 {
            return None;
        }
        let udp = packet.get(view.l4_offset..view.total_len)?;
        if udp.len() < 8 {
            return None;
        }
        let key = r2o_udp_addr_probe_flow_key(packet)?;
        let probe = self.addr_probes.get(&key)?;
        if probe.expires <= Instant::now() || probe.dns.is_some() {
            return None;
        }
        let payload = packet.get(view.udp_payload_range(packet)?)?;
        let matches = if probe.plan.proto == PROTO_VOICE {
            !matches!(
                hook,
                Some(
                    crate::netlink::R2O_NF_INET_LOCAL_IN | crate::netlink::R2O_NF_INET_PRE_ROUTING
                )
            ) && r2o_core::stun::is_binding_request(payload)
        } else {
            crate::r2o_quic::r2o_quic_client_direction(
                u16::from_be_bytes([udp[0], udp[1]]),
                u16::from_be_bytes([udp[2], udp[3]]),
                hook,
            ) && r2o_core::quic::is_authenticated_initial(payload)
        };
        matches.then_some(probe)
    }

    pub fn select_dns_probe(
        &self,
        packet: &[u8],
        hook: Option<u8>,
        controller_probe: bool,
    ) -> DnsProbeSelection<'_> {
        use crate::netlink::{R2O_NF_INET_LOCAL_OUT, R2O_NF_INET_POST_ROUTING};

        if !controller_probe
            || (self.addr_probes.is_empty() && self.addr_plans.is_empty())
            || !matches!(hook, Some(R2O_NF_INET_LOCAL_OUT | R2O_NF_INET_POST_ROUTING))
        {
            return DnsProbeSelection::Unreserved;
        }
        let Some(view) = PacketView::parse(packet).filter(|view| matches!(view.protocol, 6 | 17))
        else {
            return DnsProbeSelection::Unreserved;
        };
        let range = if view.protocol == 6 {
            view.tcp_segment(packet).map(|segment| segment.payload)
        } else {
            view.udp_payload_range(packet)
        };
        let payload = range.and_then(|range| packet.get(range));
        if let Some((probe, guard)) = r2o_addr_probe_packet_flow(view, packet)
            .and_then(|key| self.addr_probes.get(&key))
            .filter(|probe| probe.expires > Instant::now())
            .and_then(|probe| probe.dns.map(|guard| (probe, guard)))
        {
            return if payload.is_some_and(|payload| guard.matches_wire(payload, view.protocol)) {
                DnsProbeSelection::Matched(self.selected(PlanSource::AddrProbe(probe)))
            } else {
                DnsProbeSelection::DifferentQuestion
            };
        }
        let Some(shape) = control::dns_endpoint_shape(view.protocol) else {
            return DnsProbeSelection::Unreserved;
        };
        let Some(port) = packet.get(view.l4_offset + 2..view.l4_offset + 4) else {
            return DnsProbeSelection::Unreserved;
        };
        let Some(entry) = self.addr_plans.get(&AddrPlanKey {
            address: view.dst,
            shape,
            port: u16::from_be_bytes([port[0], port[1]]),
        }) else {
            return DnsProbeSelection::Unreserved;
        };
        if payload.is_some_and(|payload| {
            payload.len() == entry.scope.dns_wire_len(view.protocol)
                && r2o_core::dns_probe::is_dns_probe_wire(payload, view.protocol)
        }) {
            DnsProbeSelection::Matched(self.selected(self.select_addr_entry(entry)))
        } else {
            DnsProbeSelection::Unreserved
        }
    }

    fn set_name(&mut self, body: &[u8], dns_scope: bool) -> (bool, u8) {
        let Some(name_len) = body.first().copied().map(usize::from) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let Some(fields_end) = 3_usize.checked_add(name_len) else {
            return (false, control::ACK_BAD_ARGS);
        };
        if name_len == 0 || body.len() < fields_end {
            return (false, control::ACK_BAD_ARGS);
        }
        let shape = body[1 + name_len];
        let family = body[2 + name_len];
        if !matches!(family, 4 | 6) {
            return (false, control::ACK_BAD_ARGS);
        }
        let name = &body[1..1 + name_len];
        let host = if dns_scope {
            dns_bound_name(name, family, shape)
        } else {
            canonical_plan_name(name, shape)
        };
        let Some(host) = host else {
            return (false, control::ACK_BAD_ARGS);
        };
        let key = NamePlanKey {
            host,
            family,
            shape,
        };
        let Some(decoded) = self.decode_catalog_plan(&body[fields_end..]) else {
            return (false, control::ACK_BAD_PLAN);
        };
        let plan = decoded.plan();
        let scoped = if name.starts_with(b"@") {
            control::tcp_order_plan_endpoint(name)
        } else {
            None
        };
        let initial = control::initial_tcp_plan_endpoint(name);
        if initial.is_some_and(|endpoint| {
            dns_scope
                || !initial_tcp_shape(shape)
                || endpoint.is_ipv4() != (family == 4)
                || plan.transport != 6
                || plan.proto != 1
                || plan.scoped_tls_target().is_some()
        }) {
            return (false, control::ACK_BAD_PLAN);
        }
        match (scoped, plan.scoped_tls_target()) {
            (None, None) => {}
            (Some(endpoint), Some((plan_endpoint, host)))
                if !dns_scope
                    && tcp_order_shape(shape)
                    && (if endpoint.is_ipv4() { 4 } else { 6 }) == family
                    && endpoint == plan_endpoint
                    && (plan.tls_record_split.is_none() || self.tls_record_available)
                    && control::tcp_order_plan_key(endpoint, host.as_bytes()).as_deref()
                        == Some(key.host.as_str()) => {}
            _ => return (false, control::ACK_BAD_PLAN),
        }
        let compatible = match shape {
            SHAPE_HTTP => plan.transport == 6 && plan.proto == PROTO_HTTP,
            SHAPE_MODERN | SHAPE_LEGACY | SHAPE_GRANDFATHER | SHAPE_ECH_TCP => {
                plan.transport == 6 && plan.proto == 1
            }
            _ if is_tcp_context_shape(shape) => plan.transport == 6 && plan.proto == 1,
            SHAPE_QUIC => valid_quic_plan(plan),
            SHAPE_VOICE => plan.transport == 17 && plan.proto == PROTO_VOICE,
            _ => false,
        };
        if !compatible || !self.catalog_plan_valid(&decoded) {
            return (false, control::ACK_BAD_PLAN);
        }
        if dns_scope {
            let now = Instant::now();
            self.dns_plans.retain(|_, entry| entry.expires > now);
            if !self.dns_plans.contains_key(&key)
                && (self.dns_plans.len() >= DNS_SERVICE_MAX
                    || self.dns_plans.try_reserve(1).is_err())
            {
                return (false, control::ACK_NO_ROOM);
            }
            let generation = self.next_generation();
            let plan = self.share_catalog_plan(decoded);
            self.dns_plans.insert(
                key,
                DnsBoundPlan {
                    installed: InstalledPlan {
                        plan,
                        generation,
                        last_used: Cell::new(0),
                        scope: (),
                    },
                    expires: now + control::DNS_PLAN_LEASE,
                },
            );
            return (true, control::ACK_OK);
        }
        // Запись grandfather обновляет существующую измеренную форму имени,
        // если найдена форма, отличная от HTTP и grandfather.
        if shape == SHAPE_GRANDFATHER
            && let Some(existing) = self.find_name_skip(&key.host, key.family, true)
            && existing.shape != SHAPE_GRANDFATHER
        {
            let clock = self.next_plan_clock();
            let generation = self.next_generation();
            let plan = self.share_catalog_plan(decoded);
            if let Some(installed) = self.plans.get_mut(&existing) {
                installed.plan = plan;
                installed.last_used.set(clock);
                installed.generation = generation;
            }
            self.revision = self.revision.wrapping_add(1);
            return (true, control::ACK_OK);
        }
        if self.exact_usage() >= self.exact_capacity
            && !self.plans.contains_key(&key)
            && !self.make_room_exact()
        {
            return (false, control::ACK_NO_ROOM);
        }
        let generation = self.next_generation();
        let last_used = Cell::new(self.next_plan_clock());
        if let Some(installed) = self.plans.get_mut(&key)
            && decoded.matches(&installed.plan)
        {
            installed.generation = generation;
            installed.last_used = last_used;
            if let CatalogPlan::Parsed { wire, .. } = decoded {
                let plan = Arc::clone(&installed.plan);
                self.remember_plan_wire(wire, &plan);
            }
            self.has_tcp_order |= scoped.is_some();
            self.has_initial_tcp |= initial.is_some();
            return (true, control::ACK_OK);
        }
        let plan = self.share_catalog_plan(decoded);
        if self
            .plans
            .try_insert(
                key,
                InstalledPlan {
                    scope: (),
                    plan,
                    generation,
                    last_used,
                },
            )
            .is_err()
        {
            return (false, control::ACK_NO_ROOM);
        }
        self.has_tcp_order |= scoped.is_some();
        self.has_initial_tcp |= initial.is_some();
        (true, control::ACK_OK)
    }

    fn set_addr(&mut self, body: &[u8]) -> (bool, u8) {
        if body.len() <= 18 {
            return (false, control::ACK_BAD_ARGS);
        }
        let Some((address, shape)) = addr_plan_key(&body[..18]) else {
            return (false, control::ACK_BAD_ARGS);
        };
        if !valid_addr_shape(shape) {
            return (false, control::ACK_BAD_ARGS);
        }
        let Some(plan) = self.decode_catalog_plan(&body[18..]) else {
            return (false, control::ACK_BAD_PLAN);
        };
        if !addr_plan_matches_shape(shape, plan.plan()) || !self.catalog_plan_valid(&plan) {
            return (false, control::ACK_BAD_PLAN);
        }
        self.install_addr(
            AddrPlanKey {
                address,
                shape,
                port: 0,
            },
            plan,
            0,
        )
    }

    fn set_endpoint(&mut self, body: &[u8], dns_endpoint: bool) -> (bool, u8) {
        let Some((key, records)) = body.split_at_checked(control::ENDPOINT_KEY_LEN) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let Some((endpoint, shape)) = control::decode_endpoint_key(key) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let dns_transport = control::dns_endpoint_transport(shape);
        if dns_endpoint != dns_transport.is_some() {
            return (false, control::ACK_BAD_ARGS);
        }
        let transport = dns_transport.unwrap_or_else(|| {
            if matches!(shape, SHAPE_QUIC | SHAPE_VOICE) {
                17
            } else {
                6
            }
        });
        let (dns_query_len, records) = if dns_endpoint {
            let Some(([high, low], rest)) = records.split_first_chunk::<2>() else {
                return (false, control::ACK_BAD_ARGS);
            };
            let len = u16::from_be_bytes([*high, *low]);
            if !r2o_core::dns_probe::is_dns_probe_wire_length(usize::from(len), transport) {
                return (false, control::ACK_BAD_ARGS);
            }
            (len, rest)
        } else {
            (0, records)
        };
        let Some(decoded) = self.decode_catalog_plan(records) else {
            return (false, control::ACK_BAD_PLAN);
        };
        let plan = decoded.plan();
        let shape_matches = match dns_transport {
            Some(6) => crate::engine::is_dns_tcp_split_plan(plan, usize::from(dns_query_len)),
            Some(_) => crate::engine::is_dns_udp_fragment_plan(plan),
            None => addr_plan_matches_shape(shape, plan),
        };
        if plan.transport != transport || !shape_matches || !self.catalog_plan_valid(&decoded) {
            return (false, control::ACK_BAD_PLAN);
        }
        self.install_addr(
            AddrPlanKey {
                address: endpoint.ip().into(),
                shape,
                port: endpoint.port(),
            },
            decoded,
            dns_query_len,
        )
    }

    fn endpoint_binding_context(&self, body: &[u8]) -> Option<control::BindingContext> {
        let (endpoint, shape) =
            control::decode_endpoint_key(body.get(..control::ENDPOINT_KEY_LEN)?)?;
        let key = AddrPlanKey {
            address: endpoint.ip().into(),
            shape,
            port: endpoint.port(),
        };
        let installed = self.addr_plans.get(&key)?;
        Some(control::BindingContext {
            generation: installed.generation,
            kind: if shape == control::SHAPE_DNS_TCP {
                1
            } else {
                2
            },
            family: key.address.family(),
            shape,
            temporary: false,
            epoch: self.epoch,
        })
    }

    fn delete_endpoint(&mut self, body: &[u8]) -> (bool, u8) {
        let Some((endpoint, shape)) = control::decode_endpoint_key(body) else {
            return (false, control::ACK_BAD_ARGS);
        };
        self.addr_plans.remove(
            &AddrPlanKey {
                address: endpoint.ip().into(),
                shape,
                port: endpoint.port(),
            },
            None,
        );
        (true, control::ACK_OK)
    }

    fn install_addr(
        &mut self,
        key: AddrPlanKey,
        plan: CatalogPlan<'_>,
        dns_query_len: u16,
    ) -> (bool, u8) {
        let Some(scope) = AddrPlanMeta::new(key, dns_query_len) else {
            return (false, control::ACK_BAD_ARGS);
        };
        if !self.addr_plans.contains_key(&key) && !self.make_room_exact() {
            return (false, control::ACK_NO_ROOM);
        }
        let generation = self.next_generation();
        let last_used = Cell::new(self.next_plan_clock());
        let plan = self.share_catalog_plan(plan);
        if self
            .addr_plans
            .try_insert(
                key.address,
                InstalledPlan {
                    scope,
                    plan,
                    generation,
                    last_used,
                },
            )
            .is_err()
        {
            return (false, control::ACK_NO_ROOM);
        }
        (true, control::ACK_OK)
    }

    fn set_suffix(&mut self, body: &[u8]) -> (bool, u8) {
        let Some(name_len) = body.first().copied().map(usize::from) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let Some(fields_end) = 3_usize.checked_add(name_len) else {
            return (false, control::ACK_BAD_ARGS);
        };
        if name_len == 0 || name_len > control::MAX_DNS_NAME_LEN || body.len() <= fields_end {
            return (false, control::ACK_BAD_ARGS);
        }
        let Some(suffix) = canonical_area_name(&body[1..1 + name_len]) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let shape = body[1 + name_len];
        let family = body[2 + name_len];
        if !matches!(family, 4 | 6)
            || !(matches!(
                shape,
                SHAPE_MODERN | SHAPE_LEGACY | SHAPE_QUIC | SHAPE_ECH_TCP
            ) || is_tcp_context_shape(shape))
        {
            return (false, control::ACK_BAD_ARGS);
        }
        let Some(decoded) = self.decode_catalog_plan(&body[fields_end..]) else {
            return (false, control::ACK_BAD_PLAN);
        };
        let plan = decoded.plan();
        let compatible = match shape {
            SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP => plan.transport == 6 && plan.proto == 1,
            _ if is_tcp_context_shape(shape) => plan.transport == 6 && plan.proto == 1,
            SHAPE_QUIC => valid_quic_plan(plan),
            _ => false,
        };
        if !compatible || !self.catalog_plan_valid(&decoded) {
            return (false, control::ACK_BAD_PLAN);
        }
        let key = DomainAreaKey {
            name: suffix,
            transport: plan.transport,
            family,
            shape,
        };
        let Some(slot) = self.suffix_plans.reserve_slot(&key, MAX_SUFFIX_PLANS) else {
            return (false, control::ACK_NO_ROOM);
        };
        let generation = self.next_generation();
        let plan = self.share_catalog_plan(decoded);
        self.suffix_plans.put(
            slot,
            key,
            InstalledPlan {
                scope: (),
                plan,
                generation,
                last_used: Cell::new(0),
            },
        );
        (true, control::ACK_OK)
    }

    fn set_domain_bypass(&mut self, body: &[u8]) -> (bool, u8) {
        let Some(name_len) = body.first().copied().map(usize::from) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let context_end = name_len + 4;
        if name_len == 0
            || name_len > control::MAX_DNS_NAME_LEN
            || !matches!(body.len().checked_sub(context_end), Some(0 | 2))
        {
            return (false, control::ACK_BAD_ARGS);
        }
        let transport = body[1 + name_len];
        let shape = body[2 + name_len];
        let family = body[3 + name_len];
        let bytes = &body[1..1 + name_len];
        if let Some(name) = direct_initial_area_name(bytes, transport, shape, family) {
            let now = Instant::now();
            let maximum = control::direct_initial_lease(shape);
            let lease = body
                .get(context_end..)
                .and_then(|bytes| bytes.try_into().ok())
                .map_or(maximum, |bytes| {
                    Duration::from_secs(u64::from(u16::from_be_bytes(bytes))).min(maximum)
                });
            if lease.is_zero() {
                return (false, control::ACK_BAD_ARGS);
            }
            self.direct_initial.0.retain(|(_, expires)| *expires > now);
            let key = DomainAreaKey {
                name,
                transport,
                family,
                shape,
            };
            let Some(slot) = self.direct_initial.reserve_slot(&key, 256) else {
                return (false, control::ACK_NO_ROOM);
            };
            self.direct_initial.put(slot, key, now + lease);
            return (true, control::ACK_OK);
        }
        if body.len() != context_end {
            return (false, control::ACK_BAD_ARGS);
        }
        let Some(name) = canonical_area_name(bytes) else {
            return (false, control::ACK_BAD_ARGS);
        };
        if !valid_domain_area_context(transport, shape, family) {
            return (false, control::ACK_BAD_ARGS);
        }
        let key = DomainAreaKey {
            name,
            transport,
            family,
            shape,
        };
        let Some(slot) = self.domain_bypasses.reserve_slot(&key, MAX_DOMAIN_BYPASSES) else {
            return (false, control::ACK_NO_ROOM);
        };
        self.domain_bypasses.put(slot, key, ());
        (true, control::ACK_OK)
    }

    fn delete_domain_area(&mut self, body: &[u8], suffix: bool) -> (bool, u8) {
        let Some(name_len) = body.first().copied().map(usize::from) else {
            return (false, control::ACK_BAD_ARGS);
        };
        if name_len == 0 || name_len > control::MAX_DNS_NAME_LEN || body.len() != name_len + 4 {
            return (false, control::ACK_BAD_ARGS);
        }
        let transport = body[1 + name_len];
        let shape = body[2 + name_len];
        let family = body[3 + name_len];
        let bytes = &body[1..1 + name_len];
        if !suffix && let Some(name) = direct_initial_area_name(bytes, transport, shape, family) {
            self.direct_initial
                .remove((name.as_str(), transport, family, shape));
            return (true, control::ACK_OK);
        }
        let Some(name) = canonical_area_name(bytes) else {
            return (false, control::ACK_BAD_ARGS);
        };
        if !valid_domain_area_context(transport, shape, family) {
            return (false, control::ACK_BAD_ARGS);
        }
        let key = (name.as_str(), transport, family, shape);
        if suffix {
            self.suffix_plans.remove(key);
        } else {
            self.domain_bypasses.remove(key);
        }
        (true, control::ACK_OK)
    }

    fn set_https(&mut self, body: &[u8]) -> (bool, u8) {
        self.set_https_at(body, Instant::now())
    }

    fn set_https_at(&mut self, body: &[u8], now: Instant) -> (bool, u8) {
        let Some(name_len) = body.first().copied().map(usize::from) else {
            return (false, control::ACK_BAD_ARGS);
        };
        if name_len == 0 || body.len() != name_len + 5 {
            return (false, control::ACK_BAD_ARGS);
        }
        let mut lowercase = [0; MAX_HTTPS_NAME_BYTES];
        let Some(host) = canonical_https_name(&body[1..1 + name_len], &mut lowercase) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let ttl = u32::from_be_bytes(
            body[1 + name_len..]
                .try_into()
                .expect("HTTPS TTL has a fixed width"),
        );
        // C-датапат не отвергает большой срок, а обрезает его до семи
        // суток (`ctlsrv.c:446`): иначе команда, которую C принял бы,
        // возвращала бы ACK_BAD_ARGS.
        let ttl = ttl.min(MAX_HTTPS_TTL_SECONDS);
        self.https_names.set(
            host,
            (ttl != 0).then(|| now + Duration::from_secs(u64::from(ttl))),
        );
        (true, control::ACK_OK)
    }

    fn set_name_probe(&mut self, body: &[u8], trial_id: Option<[u8; 16]>) -> (bool, u8) {
        let Some(name_len) = body.first().copied().map(usize::from) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let Some(fields_end) = 5_usize.checked_add(name_len) else {
            return (false, control::ACK_BAD_ARGS);
        };
        if name_len == 0
            || body.len() < fields_end
            || trial_id.is_none_or(|id| id.iter().all(|byte| *byte == 0))
        {
            return (false, control::ACK_BAD_ARGS);
        }
        let shape = body[1 + name_len];
        let family = body[2 + name_len];
        let Some(host) = canonical_probe_name(&body[1..1 + name_len], shape, family) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let source_port = u16::from_be_bytes([body[3 + name_len], body[4 + name_len]]);
        if !valid_tcp_probe_shape(shape) || !matches!(family, 4 | 6) || source_port == 0 {
            return (false, control::ACK_BAD_ARGS);
        }
        let key = NameProbeKey {
            name: NamePlanKey {
                host,
                family,
                shape,
            },
            source_port,
        };
        let plan = match Plan::parse_wire(&body[fields_end..]) {
            Ok(plan) => plan,
            Err(_) => return (false, control::ACK_BAD_PLAN),
        };
        let proto_matches = match shape {
            SHAPE_HTTP => plan.proto == PROTO_HTTP,
            0 | SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP => plan.proto == 1,
            _ if is_tcp_context_shape(shape) => plan.proto == 1,
            _ => false,
        };
        if plan.transport != 6
            || !proto_matches
            || !self.r2o_plan_valid(&plan)
            || (plan.tls_record_split.is_some() && !self.tls_record_available)
            || plan.scoped_tls_target().is_some_and(|(endpoint, host)| {
                !tcp_order_shape(shape)
                    || key.name.host != host
                    || (if endpoint.is_ipv4() { 4 } else { 6 }) != family
            })
        {
            return (false, control::ACK_BAD_PLAN);
        }
        // Базовая проба по SYN не вытесняет действующие записи.
        if self.exact_usage() >= self.exact_capacity
            && shape == 0
            && key.name.host.parse::<SocketAddr>().is_ok()
            && !self.probes.contains_key(&key)
        {
            return (false, control::ACK_NO_ROOM);
        }
        // Снимаем прежнюю пробу, если совпадают ключ и транспорт.
        // Новая запись проходит обычные проверки лимита и резерва таблицы.
        let transport = r2o_probe_transport(&plan, shape);
        if self
            .probes
            .get(&key)
            .is_some_and(|probe| r2o_probe_transport(&probe.plan, key.name.shape) == transport)
        {
            self.probes.remove(&key, None);
        }
        if !self.probes.contains_key(&key) && !self.make_room_exact() {
            return (false, control::ACK_NO_ROOM);
        }
        if !self.probes.reserve_entry(&key) {
            return (false, control::ACK_NO_ROOM);
        }
        let generation = self.next_generation();
        let last_used = Cell::new(self.next_plan_clock());
        let plan = self.share_plan(plan);
        self.probes.insert(
            key,
            ProbePlan {
                plan,
                trial_id: trial_id.unwrap(),
                generation,
                last_used,
            },
        );
        (true, control::ACK_OK)
    }

    fn set_voice_addr(&mut self, body: &[u8]) -> (bool, u8) {
        if body.len() <= 4 {
            return (false, control::ACK_BAD_ARGS);
        }
        let r2o_server = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
        if r2o_server.is_unspecified() || r2o_server.is_multicast() {
            return (false, control::ACK_BAD_ARGS);
        }
        let r2o_plan = match Plan::parse_wire(&body[4..]) {
            Ok(r2o_plan) => r2o_plan,
            Err(_) => return (false, control::ACK_BAD_PLAN),
        };
        if r2o_plan.transport != 17
            || r2o_plan.proto != PROTO_VOICE
            || !self.r2o_plan_valid(&r2o_plan)
        {
            return (false, control::ACK_BAD_PLAN);
        }
        if !self.voice_addr_plans.contains_key(&r2o_server)
            && self.voice_addr_plans.len() >= MAX_VOICE_ADDR_PLANS
        {
            return (false, control::ACK_NO_ROOM);
        }
        if self.voice_addr_plans.try_reserve(1).is_err() {
            return (false, control::ACK_NO_ROOM);
        }
        let r2o_generation = self.next_generation();
        let plan = self.share_plan(r2o_plan);
        self.voice_addr_plans.insert(
            r2o_server,
            InstalledPlan {
                scope: (),
                plan,
                generation: r2o_generation,
                last_used: Cell::new(0),
            },
        );
        (true, control::ACK_OK)
    }

    fn set_voice_addr_probe(&mut self, body: &[u8], trial_id: Option<[u8; 16]>) -> (bool, u8) {
        if body.len() <= 14 || trial_id.is_none_or(|r2o_id| r2o_id.iter().all(|byte| *byte == 0)) {
            return (false, control::ACK_BAD_ARGS);
        }
        let r2o_key = VoiceProbeKey {
            client: Ipv4Addr::new(body[0], body[1], body[2], body[3]),
            server: Ipv4Addr::new(body[4], body[5], body[6], body[7]),
            server_port: u16::from_be_bytes([body[8], body[9]]),
        };
        let r2o_lease_ms = u32::from_be_bytes(
            body[10..14]
                .try_into()
                .expect("срок голосового опыта занимает четыре байта"),
        );
        if r2o_key.client.is_unspecified()
            || r2o_key.client.is_multicast()
            || r2o_key.server.is_unspecified()
            || r2o_key.server.is_multicast()
            || r2o_key.server_port == 0
            || r2o_lease_ms == 0
            || r2o_lease_ms > control::VOICE_ADDR_PROBE_LEASE_MAX_MS
        {
            return (false, control::ACK_BAD_ARGS);
        }
        let r2o_now = Instant::now();
        self.prune_voice_addr_probes(r2o_now);
        if let Some(r2o_existing) = self.voice_addr_probes.get(&r2o_key)
            && r2o_existing.trial_id != trial_id.unwrap()
        {
            return (false, control::ACK_BAD_ARGS);
        }
        let r2o_plan = match Plan::parse_wire(&body[14..]) {
            Ok(r2o_plan) => r2o_plan,
            Err(_) => return (false, control::ACK_BAD_PLAN),
        };
        if r2o_plan.transport != 17
            || r2o_plan.proto != PROTO_VOICE
            || !self.r2o_plan_valid(&r2o_plan)
        {
            return (false, control::ACK_BAD_PLAN);
        }
        if !self.voice_addr_probes.contains_key(&r2o_key)
            && self.flow_probe_count() >= MAX_FLOW_PROBES
        {
            return (false, control::ACK_NO_ROOM);
        }
        if self.voice_addr_probes.try_reserve(1).is_err() {
            return (false, control::ACK_NO_ROOM);
        }
        let r2o_generation = self.next_generation();
        let plan = self.share_plan(r2o_plan);
        self.insert_voice_addr_probe(
            r2o_key,
            VoiceProbePlan {
                plan,
                trial_id: trial_id.unwrap(),
                generation: r2o_generation,
                expires: r2o_now + Duration::from_millis(u64::from(r2o_lease_ms)),
            },
        );
        (true, control::ACK_OK)
    }

    fn set_addr_probe(&mut self, body: &[u8], is_dns: bool) -> (bool, u8) {
        let fixed = control::KEY_LEN + 20;
        if body.len() < fixed {
            return (false, control::ACK_BAD_ARGS);
        }
        let Some(key) = r2o_read_probe_flow(&body[..control::KEY_LEN]) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let trial_id: [u8; 16] = body[control::KEY_LEN..control::KEY_LEN + 16]
            .try_into()
            .expect("длина адресного опыта проверена выше");
        let lease_ms = u32::from_be_bytes(
            body[control::KEY_LEN + 16..fixed]
                .try_into()
                .expect("длина срока адресного опыта проверена выше"),
        );
        let source_port = u16::from_be_bytes([key[33], key[34]]);
        let voice_wildcard = source_port == 0 && !is_dns;
        if voice_wildcard {
            // C `probe_flow_valid` допускает src_port=0 как голосовой
            // wildcard (`plans.c:857-874`); R2O хранит такие опыты в
            // `voice_addr_probes` без клиентского порта.
            if key[0] != 4
                || key[37] != 17
                || !key[5..17].iter().all(|byte| *byte == 0)
                || !key[21..33].iter().all(|byte| *byte == 0)
                || key[1..5].iter().all(|byte| *byte == 0)
                || key[17..21].iter().all(|byte| *byte == 0)
                || u16::from_be_bytes([key[35], key[36]]) == 0
            {
                return (false, control::ACK_BAD_ARGS);
            }
        } else if !(control::valid_udp_addr_probe_flow(&key)
            || is_dns && control::valid_tcp_addr_probe_flow(&key))
        {
            return (false, control::ACK_BAD_ARGS);
        }
        if trial_id.iter().all(|byte| *byte == 0)
            || lease_ms == 0
            || lease_ms > control::ADDR_PROBE_LEASE_MAX_MS
        {
            return (false, control::ACK_BAD_ARGS);
        }
        let mut records = &body[fixed..];
        let dns = if is_dns {
            let Some((guard, remaining)) =
                r2o_core::dns_probe::DnsProbeGuard::decode_prefix(records, key[37])
            else {
                return (false, control::ACK_BAD_ARGS);
            };
            records = remaining;
            Some(guard)
        } else {
            None
        };
        let plan = match Plan::parse_wire(records) {
            Ok(plan) => plan,
            Err(_) => return (false, control::ACK_BAD_PLAN),
        };
        if let Some(guard) = dns {
            let valid = if key[37] == 6 {
                crate::engine::is_dns_tcp_split_plan(&plan, usize::from(guard.length))
            } else {
                crate::engine::is_dns_udp_fragment_plan(&plan)
            };
            if !valid || !self.r2o_plan_valid(&plan) {
                return (false, control::ACK_BAD_PLAN);
            }
        }
        if voice_wildcard {
            if plan.proto == PROTO_VOICE && plan.ipfrag != 0 {
                return (false, control::ACK_BAD_PLAN);
            }
            // C принимает любой разобранный план: shape выводится из proto
            // (2→QUIC, 3→VOICE, иначе ANY), отказа по proto здесь нет.
            let voice_key = VoiceProbeKey {
                client: Ipv4Addr::new(key[1], key[2], key[3], key[4]),
                server: Ipv4Addr::new(key[17], key[18], key[19], key[20]),
                server_port: u16::from_be_bytes([key[35], key[36]]),
            };
            let now = Instant::now();
            self.prune_voice_addr_probes(now);
            if self
                .voice_addr_probes
                .get(&voice_key)
                .is_some_and(|existing| existing.trial_id != trial_id)
            {
                return (false, control::ACK_BAD_ARGS);
            }
            if !self.voice_addr_probes.contains_key(&voice_key)
                && self.flow_probe_count() >= MAX_FLOW_PROBES
            {
                return (false, control::ACK_NO_ROOM);
            }
            if self.voice_addr_probes.try_reserve(1).is_err() {
                return (false, control::ACK_NO_ROOM);
            }
            let generation = self.next_generation();
            let plan = self.share_plan(plan);
            self.insert_voice_addr_probe(
                voice_key,
                VoiceProbePlan {
                    plan,
                    trial_id,
                    generation,
                    expires: now + Duration::from_millis(u64::from(lease_ms)),
                },
            );
            return (true, control::ACK_OK);
        }
        if plan.proto == PROTO_VOICE && (plan.transport != 17 || !self.r2o_plan_valid(&plan)) {
            return (false, control::ACK_BAD_PLAN);
        }
        // C не требует QUIC-плана: shape ANY допустим, прочие proto тоже.
        let now = Instant::now();
        self.prune_addr_probes(now);
        if self.addr_probes.get(&key).is_some_and(|existing| {
            existing.trial_id != trial_id || existing.dns.is_some() || dns.is_some()
        }) {
            return (false, control::ACK_BAD_ARGS);
        }
        if !self.addr_probes.contains_key(&key) && self.flow_probe_count() >= MAX_FLOW_PROBES {
            return (false, control::ACK_NO_ROOM);
        }
        if self.addr_probes.try_reserve(1).is_err() {
            return (false, control::ACK_NO_ROOM);
        }
        let generation = self.next_generation();
        let plan = self.share_plan(plan);
        self.insert_addr_probe(
            key,
            AddrProbePlan {
                plan,
                trial_id,
                generation,
                expires: now + Duration::from_millis(u64::from(lease_ms)),
                dns,
            },
        );
        (true, control::ACK_OK)
    }

    fn delete_addr_probe(&mut self, body: &[u8], trial_id: Option<[u8; 16]>) -> (bool, u8) {
        if body.len() != control::KEY_LEN + 16 || trial_id.is_none() {
            return (false, control::ACK_BAD_ARGS);
        }
        let Some(key) = r2o_read_probe_flow(&body[..control::KEY_LEN]) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let body_trial_id: [u8; 16] = body[control::KEY_LEN..]
            .try_into()
            .expect("длина идентификатора адресного опыта проверена выше");
        if body_trial_id.iter().all(|byte| *byte == 0) || trial_id != Some(body_trial_id) {
            return (false, control::ACK_BAD_ARGS);
        }
        let source_port = u16::from_be_bytes([key[33], key[34]]);
        if source_port == 0 {
            // C generic DEL_ADDR_PROBE снимает и голосовой wildcard; при
            // несовпадении trial запись просто остаётся, ACK — OK.
            if key[0] != 4
                || key[37] != 17
                || !key[5..17].iter().all(|byte| *byte == 0)
                || !key[21..33].iter().all(|byte| *byte == 0)
                || key[1..5].iter().all(|byte| *byte == 0)
                || key[17..21].iter().all(|byte| *byte == 0)
                || u16::from_be_bytes([key[35], key[36]]) == 0
            {
                return (false, control::ACK_BAD_ARGS);
            }
            let voice_key = VoiceProbeKey {
                client: Ipv4Addr::new(key[1], key[2], key[3], key[4]),
                server: Ipv4Addr::new(key[17], key[18], key[19], key[20]),
                server_port: u16::from_be_bytes([key[35], key[36]]),
            };
            if self
                .voice_addr_probes
                .get(&voice_key)
                .is_some_and(|probe| probe.trial_id == body_trial_id)
            {
                self.voice_addr_probes.remove(&voice_key);
                release_empty_probe_table(
                    &mut self.voice_addr_probes,
                    &mut self.voice_probe_expiry,
                );
            }
            return (true, control::ACK_OK);
        }
        if !control::valid_udp_addr_probe_flow(&key) && !control::valid_tcp_addr_probe_flow(&key) {
            return (false, control::ACK_BAD_ARGS);
        }
        if self
            .addr_probes
            .get(&key)
            .is_some_and(|probe| probe.trial_id == body_trial_id)
        {
            self.addr_probes.remove(&key);
            release_empty_probe_table(&mut self.addr_probes, &mut self.addr_probe_expiry);
        }
        (true, control::ACK_OK)
    }

    fn delete_voice_addr_probe(&mut self, body: &[u8], trial_id: Option<[u8; 16]>) -> (bool, u8) {
        if body.len() != 10 || trial_id.is_none() {
            return (false, control::ACK_BAD_ARGS);
        }
        let r2o_key = VoiceProbeKey {
            client: Ipv4Addr::new(body[0], body[1], body[2], body[3]),
            server: Ipv4Addr::new(body[4], body[5], body[6], body[7]),
            server_port: u16::from_be_bytes([body[8], body[9]]),
        };
        if let Some(r2o_probe) = self.voice_addr_probes.get(&r2o_key) {
            if r2o_probe.trial_id != trial_id.unwrap() {
                return (false, control::ACK_BAD_ARGS);
            }
            self.voice_addr_probes.remove(&r2o_key);
            release_empty_probe_table(&mut self.voice_addr_probes, &mut self.voice_probe_expiry);
        }
        (true, control::ACK_OK)
    }

    fn delete_name_probe(&mut self, body: &[u8], trial_id: Option<[u8; 16]>) -> (bool, u8) {
        let Some(name_len) = body.first().copied().map(usize::from) else {
            return (false, control::ACK_BAD_ARGS);
        };
        if name_len == 0 || body.len() != name_len + 5 {
            return (false, control::ACK_BAD_ARGS);
        }
        let shape = body[1 + name_len];
        let family = body[2 + name_len];
        let Some(host) = canonical_probe_name(&body[1..1 + name_len], shape, family) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let source_port = u16::from_be_bytes([body[3 + name_len], body[4 + name_len]]);
        // Чужая
        // форма просто не совпадает и ACK остаётся OK (`plans.c:808-828`).
        if !matches!(family, 4 | 6) || source_port == 0 || trial_id == Some([0; 16]) {
            return (false, control::ACK_BAD_ARGS);
        }
        let key = NameProbeKey {
            name: NamePlanKey {
                host,
                family,
                shape,
            },
            source_port,
        };
        if trial_id.is_none_or(|trial| self.probes.get(&key).is_some_and(|p| p.trial_id == trial)) {
            self.probes.remove(&key, None);
            if self.probes.is_empty() {
                self.probes.clear();
            }
        }
        (true, control::ACK_OK)
    }

    fn delete_name(&mut self, body: &[u8]) -> (bool, u8) {
        let Some(name_len) = body.first().copied().map(usize::from) else {
            return (false, control::ACK_BAD_ARGS);
        };
        if name_len == 0 || body.len() != name_len + 4 {
            return (false, control::ACK_BAD_ARGS);
        }
        let transport = body[1 + name_len];
        let shape = body[2 + name_len];
        let Some(host) = canonical_plan_name(&body[1..1 + name_len], shape) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let family = body[3 + name_len];
        if !matches!(family, 4 | 6)
            || !(transport == 6 && valid_tcp_shape(shape)
                || transport == 17 && matches!(shape, SHAPE_VOICE | SHAPE_QUIC))
        {
            return (false, control::ACK_BAD_ARGS);
        }
        Self::remove_exact_name(
            &mut self.plans,
            &mut self.has_tcp_order,
            &mut self.has_initial_tcp,
            &NamePlanKey {
                host,
                family,
                shape,
            },
            None,
        );
        (true, control::ACK_OK)
    }

    fn delete_name_bound(&mut self, body: &[u8]) -> (bool, u8) {
        let Some(name_len) = body.first().copied().map(usize::from) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let Some(context_start) = 2_usize.checked_add(name_len) else {
            return (false, control::ACK_BAD_ARGS);
        };
        if name_len == 0
            || body.len() != context_start + control::BINDING_CONTEXT_LEN
            || !body
                .get(1 + name_len)
                .is_some_and(|transport| matches!(transport, 6 | 17))
        {
            return (false, control::ACK_BAD_ARGS);
        }
        let Some(binding) = read_binding_context(&body[context_start..]) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let name = &body[1..1 + name_len];
        let Some(host) = canonical_plan_name(name, binding.shape)
            .or_else(|| dns_bound_name(name, binding.family, binding.shape))
        else {
            return (true, control::ACK_OK);
        };
        let transport = body[1 + name_len];
        let kind = if control::dns_doq_plan_endpoint(host.as_bytes()).is_some()
            || control::dns_doh3_plan_scope(host.as_bytes()).is_some()
        {
            2
        } else {
            1
        };
        if !binding.is_known()
            || binding.kind != kind
            || binding.temporary
            || !matches!(binding.family, 4 | 6)
        {
            return (true, control::ACK_OK);
        }
        let key = NamePlanKey {
            host,
            family: binding.family,
            shape: binding.shape,
        };
        let installed = self
            .plans
            .get(&key)
            .map(|entry| (entry.generation, entry.plan.transport))
            .or_else(|| {
                self.dns_plans.get(&key).map(|entry| {
                    let plan = &entry.installed;
                    (plan.generation, plan.plan.transport)
                })
            });
        if self.epoch == binding.epoch
            && installed.is_some_and(|(generation, current_transport)| {
                let current = BindingContext {
                    generation,
                    kind,
                    family: binding.family,
                    shape: binding.shape,
                    temporary: false,
                    epoch: self.epoch,
                };
                control::r2o_binding_equal(&current, &binding) && current_transport == transport
            })
        {
            Self::remove_exact_name(
                &mut self.plans,
                &mut self.has_tcp_order,
                &mut self.has_initial_tcp,
                &key,
                None,
            );
            self.dns_plans.remove(&key);
            self.revision = self.revision.wrapping_add(1);
        } else if control::initial_tcp_plan_endpoint(key.host.as_bytes()).is_some() {
            // Иначе контроллер принял бы устаревшее поколение за снятый резерв.
            return (false, control::ACK_BAD_ARGS);
        }
        (true, control::ACK_OK)
    }

    fn delete_addr(&mut self, body: &[u8]) -> (bool, u8) {
        if body.len() != 18 {
            return (false, control::ACK_BAD_ARGS);
        }
        let Some((address, shape)) = addr_plan_key(body) else {
            return (false, control::ACK_BAD_ARGS);
        };
        if !valid_addr_shape(shape) {
            return (false, control::ACK_BAD_ARGS);
        }
        self.addr_plans.remove(
            &AddrPlanKey {
                address,
                shape,
                port: 0,
            },
            None,
        );
        (true, control::ACK_OK)
    }

    fn is_ech_shape(shape: u8) -> bool {
        matches!(shape, SHAPE_ECH_TCP | SHAPE_ECH_NO_TS | SHAPE_ECH_TS)
    }

    /// Есть ли ECH-привязка имени/адреса,
    /// пробы или суффикса с учётом BYPASS.
    pub fn has_ech_target(
        &self,
        name: Option<&[u8]>,
        addr: Option<Address>,
        family: u8,
        sport_be: u16,
    ) -> bool {
        if !matches!(family, 4 | 6) {
            return false;
        }
        let mut lowercase = [0; MAX_PLAN_NAME_BYTES];
        let host = name.and_then(|name| canonical_name_view(name, &mut lowercase));
        if host.is_some_and(|host| {
            self.any_named_plan(host, family, |entry| {
                Self::is_ech_shape(entry.scope.shape())
            })
        }) {
            return true;
        }
        if addr.is_some_and(|address| {
            address.family() == family
                && self.addr_plans.for_address(address).iter().any(|entry| {
                    let shape = entry.scope.shape;
                    Self::is_ech_shape(shape)
                        && host.as_ref().is_none_or(|host| {
                            !self.name_is_bypassed(host.as_bytes(), family, shape, 6)
                        })
                })
        }) {
            return true;
        }
        if sport_be != 0
            && let Some(host) = host
            && self
                .probes
                .for_port(family, sport_be)
                .any(|(key, _)| Self::is_ech_shape(key.name.shape) && key.name.host == host)
        {
            return true;
        }
        if let Some(host) = host {
            for shape in [SHAPE_ECH_TCP, SHAPE_ECH_NO_TS, SHAPE_ECH_TS] {
                if self.find_in_domain_host(host, family, shape, 6).is_some() {
                    return true;
                }
            }
        }
        false
    }

    /// Первая постоянная привязка имени в семействе по порядку формы.
    fn find_name_skip(&self, host: &str, family: u8, skip_http: bool) -> Option<NamePlanKey> {
        let entry = self.plans.for_name(host).iter().find(|entry| {
            entry.scope.family() == family && !(skip_http && entry.scope.shape() == SHAPE_HTTP)
        })?;
        Some(NamePlanKey {
            host: host.to_owned(),
            family,
            shape: entry.scope.shape(),
        })
    }

    /// C `scan_name.h.any`: первая не-HTTP запись имени любой формы.
    #[cfg(test)]
    fn find_any_name(&self, bytes: &[u8], family: u8) -> Option<&Plan> {
        let mut lowercase = [0; MAX_PLAN_NAME_BYTES];
        let host = canonical_name_view(bytes, &mut lowercase)?;
        self.plans
            .for_name(host)
            .iter()
            .find(|entry| entry.scope.family() == family && entry.scope.shape() != SHAPE_HTTP)
            .map(|entry| entry.plan.as_ref())
    }

    /// Совместимая привязка без ограничения серверного порта.
    fn find_addr_shape_fits(&self, address: Address, seen_shape: u8) -> Option<PlanSource<'_>> {
        let entry =
            Self::compatible_addr_candidate(self.addr_plans.for_address(address), seen_shape)?;
        Some(self.select_addr_entry(entry))
    }

    fn compatible_addr_candidate(
        plans: &[AddrInstalledPlan],
        seen_shape: u8,
    ) -> Option<&AddrInstalledPlan> {
        plans
            .iter()
            .find(|entry| entry.scope.port == 0 && r2o_shape_fits(entry.scope.shape, seen_shape))
    }

    fn find_exact(&self, bytes: &[u8], family: u8, shape: u8) -> Option<PlanSource<'_>> {
        if self.plans.is_empty() {
            return None;
        }
        let mut lowercase = [0; MAX_PLAN_NAME_BYTES];
        let host = canonical_plan_name_view(bytes, shape, &mut lowercase)?;
        self.find_named_entry(self.plans.for_name(host), family, shape)
    }

    fn find_named_entry<'a>(
        &self,
        entries: &'a [NamedPlan],
        family: u8,
        shape: u8,
    ) -> Option<PlanSource<'a>> {
        let scope = NamePlanScope::new(family, shape);
        let entry = if let [entry] = entries {
            (entry.scope == scope).then_some(entry)
        } else {
            entries.iter().find(|entry| entry.scope == scope)
        }?;
        Self::touch(entry, self.next_plan_clock());
        Some(PlanSource::Named(entry))
    }

    fn find_dns_tcp_plan(
        &self,
        endpoint: SocketAddr,
        sni: &[u8],
        shape: u8,
    ) -> Option<PlanSource<'_>> {
        if self.dns_plans.is_empty() {
            return None;
        }
        let mut key = NamePlanKey {
            host: control::dns_tcp_plan_key(endpoint, sni)?,
            family: if endpoint.is_ipv4() { 4 } else { 6 },
            shape,
        };
        let now = Instant::now();
        let entry = self
            .dns_plans
            .get(&key)
            .filter(|entry| entry.expires > now)
            .or_else(|| {
                key.shape = r2o_link_shape_tcp_base(shape);
                self.dns_plans.get(&key).filter(|entry| entry.expires > now)
            })?;
        Some(PlanSource::Installed(&entry.installed, key.shape))
    }

    fn find_dns_quic_plan(
        &self,
        endpoint: SocketAddr,
        payload: &[u8],
        snapshot: Option<&[u8]>,
        socket_owner: Option<QuicSocketOwner<'_>>,
    ) -> Option<PlanSource<'_>> {
        if self.dns_plans.is_empty() {
            return None;
        }
        let socket_uid = socket_owner.and_then(|owner| match owner {
            QuicSocketOwner::Packet(uid) => Some(uid),
            QuicSocketOwner::Batch(batch) => batch.socket_uid,
        });
        let now = Instant::now();
        let mut doq = false;
        let mut doh3 = false;
        for (key, entry) in &self.dns_plans {
            if key.shape != SHAPE_QUIC || entry.expires <= now {
                continue;
            }
            doq |= control::dns_doq_plan_endpoint(key.host.as_bytes()) == Some(endpoint);
            doh3 |= socket_uid.is_some_and(|uid| {
                control::dns_doh3_plan_scope(key.host.as_bytes()) == Some((endpoint, uid))
            });
        }
        if !doq && !doh3 {
            return None;
        }
        let batch = snapshot.and_then(r2o_core::quic_snapshot::r2o_quic_snapshot_parse);
        let single = [payload];
        let datagrams = batch
            .as_ref()
            .map_or(single.as_slice(), |batch| batch.datagrams());
        let host = if doq && let Ok(sni) = r2o_core::quic::r2o_quic_doq_sni(datagrams) {
            control::dns_doq_plan_key(endpoint, sni.as_deref().unwrap_or_default())?
        } else if doh3 {
            // Общий снимок QUIC не хранит UID. Для DoH3 нужен только вход с проверенным владельцем.
            let sni = match socket_owner {
                Some(QuicSocketOwner::Batch(batch)) => {
                    let datagrams = batch
                        .packets
                        .iter()
                        .map(|held| {
                            let view = PacketView::parse(&held.packet)?;
                            held.packet.get(view.udp_payload_range(&held.packet)?)
                        })
                        .collect::<Option<Vec<_>>>()?;
                    r2o_core::quic::r2o_quic_doh3_sni(&datagrams)
                }
                _ => r2o_core::quic::r2o_quic_doh3_sni(&single),
            }
            .ok()?;
            control::dns_doh3_plan_key(endpoint, sni.as_deref().unwrap_or_default(), socket_uid?)?
        } else {
            return None;
        };
        let key = NamePlanKey {
            host,
            family: if endpoint.is_ipv4() { 4 } else { 6 },
            shape: SHAPE_QUIC,
        };
        let entry = self
            .dns_plans
            .get(&key)
            .filter(|entry| entry.expires > now)?;
        Some(PlanSource::Installed(&entry.installed, key.shape))
    }

    fn find_tcp_endpoint_probe(
        &self,
        address: Address,
        family: u8,
        seen_shape: u8,
        source_port: u16,
        destination_port: u16,
        allow_syn_probe: bool,
    ) -> Option<PlanSource<'_>> {
        // Как у именных проб, порт выделяет локальный сокет контроллера.
        // Адрес клиента и метка не входят в этот ключ; это не полная пятёрка потока.
        if self.probes.is_empty()
            || source_port == 0
            || destination_port == 0
            || address.family() != family
        {
            return None;
        }
        let endpoint = SocketAddr::new(address.as_ip_addr(), destination_port);
        let bridge_shape = r2o_link_shape_tcp_base(seen_shape);
        let mut matching = self
            .probes
            .for_port(family, source_port)
            .filter(|(key, _)| {
                let shape = key.name.shape;
                shape != SHAPE_HTTP
                    && (shape != 0 || allow_syn_probe)
                    && (seen_shape == 0
                        || shape == 0
                        || shape == seen_shape
                        || shape == bridge_shape)
                    && key.name.host.parse::<SocketAddr>().ok() == Some(endpoint)
            });
        let (key, probe) = matching.next()?;
        if matching.next().is_some() {
            return None;
        }
        Self::touch_probe(probe, self.next_plan_clock());
        Some(PlanSource::NameProbe(probe, key.name.shape))
    }

    fn find_named_probe(
        &self,
        host: &str,
        family: u8,
        source_port: u16,
        seen_shape: u8,
    ) -> Option<(u8, &ProbePlan)> {
        let find = |shape| self.probes.find(host, family, source_port, shape);
        if let Some(probe) = find(seen_shape) {
            return Some((seen_shape, probe));
        }
        if seen_shape == SHAPE_ECH_TCP
            && let Some(probe) = find(SHAPE_MODERN)
        {
            return Some((SHAPE_MODERN, probe));
        }
        // Если форма неизвестна, подойдёт первая проба этого имени и порта.
        if seen_shape == 0 {
            return self
                .probes
                .for_port(family, source_port)
                .find_map(|(candidate, probe)| {
                    (candidate.name.host == host).then_some((candidate.name.shape, probe))
                });
        }
        find(SHAPE_GRANDFATHER).map(|probe| (SHAPE_GRANDFATHER, probe))
    }

    /// IPv4, без порта.
    pub fn find(
        &self,
        name: Option<&[u8]>,
        address: Option<Address>,
        seen_shape: u8,
    ) -> Option<&Plan> {
        self.find_sport(name, address, seen_shape, 0)
    }

    /// IPv4, с портом.
    pub fn find_sport(
        &self,
        name: Option<&[u8]>,
        address: Option<Address>,
        seen_shape: u8,
        source_port: u16,
    ) -> Option<&Plan> {
        self.find_family(name, address, seen_shape, source_port, 4)
    }

    /// IPv6 ищет без адреса.
    pub fn find_family(
        &self,
        name: Option<&[u8]>,
        address: Option<Address>,
        seen_shape: u8,
        source_port: u16,
        family: u8,
    ) -> Option<&Plan> {
        if !matches!(family, 4 | 6) {
            return None;
        }
        let address = if family == 4 { address } else { None };
        self.find_target(name, address, family, seen_shape, source_port)
    }

    /// Полный поиск без разбора пакета.
    pub fn find_target(
        &self,
        name: Option<&[u8]>,
        address: Option<Address>,
        family: u8,
        seen_shape: u8,
        source_port: u16,
    ) -> Option<&Plan> {
        self.find_bound_target(name, address, family, seen_shape, source_port)
            .map(PlanSource::plan)
    }

    fn find_bound_target(
        &self,
        name: Option<&[u8]>,
        address: Option<Address>,
        family: u8,
        seen_shape: u8,
        source_port: u16,
    ) -> Option<PlanSource<'_>> {
        if !matches!(family, 4 | 6) {
            return None;
        }
        let mut lowercase = [0; MAX_PLAN_NAME_BYTES];
        let host = name.and_then(|name| canonical_name_view(name, &mut lowercase));
        let no_name = name.is_none_or(|value| value.is_empty());

        // C: пустое имя + порт — уникальная портовая проба подходящей формы.
        if no_name && source_port != 0 {
            let mut found = None;
            for (key, probe) in self.probes.for_port(family, source_port) {
                // Без порта сервера нельзя доказать адресную пробу.
                if key.name.host.parse::<SocketAddr>().is_err()
                    && r2o_shape_fits(key.name.shape, seen_shape)
                {
                    if found.is_some() {
                        return None;
                    }
                    found = Some((key, probe));
                }
            }
            if let Some((key, probe)) = found {
                Self::touch_probe(probe, self.next_plan_clock());
                return Some(PlanSource::NameProbe(probe, key.name.shape));
            }
        }

        if let Some(host) = host {
            if source_port != 0
                && !self.probes.is_empty()
                && let Some((shape, value)) =
                    self.find_named_probe(host, family, source_port, seen_shape)
            {
                Self::touch_probe(value, self.next_plan_clock());
                if seen_shape == 0 || r2o_shape_fits(shape, seen_shape) {
                    return Some(PlanSource::NameProbe(value, shape));
                }
                // Проба другого транспорта не закрывает адресную привязку UDP.
                if !r2o_shape_is_udp(seen_shape) || r2o_shape_is_udp(shape) {
                    self.increment_shape_misses();
                    return None;
                }
            }

            let transport = if r2o_shape_is_udp(seen_shape) { 17 } else { 6 };
            let entries = self.plans.for_name(host);
            let exact = |shape| self.find_named_entry(entries, family, shape);
            let plan = exact(seen_shape)
                .or_else(|| {
                    if seen_shape == SHAPE_ECH_TCP {
                        exact(SHAPE_MODERN)
                    } else {
                        None
                    }
                })
                .or_else(|| exact(SHAPE_GRANDFATHER))
                .or_else(|| {
                    ech_compatible_modern(seen_shape)
                        .filter(|_| seen_shape != SHAPE_ECH_TCP)
                        .and_then(exact)
                })
                .or_else(|| self.find_in_domain_host(host, family, seen_shape, transport));
            if let Some(plan) = plan {
                return Some(plan);
            }
            if !r2o_shape_is_udp(seen_shape) {
                if self.host_has_any_binding(host, family) {
                    self.increment_shape_misses();
                }
                return None;
            }
            if self.host_has_udp_binding(host, family) {
                self.increment_shape_misses();
                return None;
            }
        }

        let Some(address) = address else {
            return None;
        };
        let plans = self.addr_plans.for_address(address);
        if let Some(entry) = Self::addr_candidate(plans, seen_shape)
            .or_else(|| Self::compatible_addr_candidate(plans, seen_shape))
        {
            return Some(self.select_addr_entry(entry));
        }
        if !plans.is_empty() {
            self.increment_shape_misses();
        }
        None
    }

    fn increment_shape_misses(&self) {
        self.shape_misses
            .set(self.shape_misses.get().saturating_add(1));
    }

    /// Снять все постоянные записи имени
    /// в семействе, не трогая пробы (`only_sport != 0`).
    pub fn delete_name_family_all(&mut self, host: &str, family: u8) -> bool {
        let mut lowercase = [0; MAX_PLAN_NAME_BYTES];
        let Some(host) = canonical_name_view(host.as_bytes(), &mut lowercase) else {
            return false;
        };
        let removed = self.plans.remove_family(host, family);
        if removed != 0 {
            self.candidate_flags.set(CandidateFlags::default());
            self.revision = self.revision.wrapping_add(removed as u64);
        }
        removed != 0
    }

    /// Вариант `delete_name_family_all` для IPv4.
    pub fn delete_name_all(&mut self, host: &str) -> bool {
        self.delete_name_family_all(host, 4)
    }

    /// Снять адрес целиком, все формы.
    pub fn delete_addr_family_all(&mut self, address: Address) -> bool {
        let removed = self.addr_plans.remove_address(address);
        if removed != 0 {
            self.candidate_flags.set(CandidateFlags::default());
            self.revision = self.revision.wrapping_add(removed as u64);
        }
        removed != 0
    }

    /// Снятие всех форм адреса.
    pub fn delete_addr_all(&mut self, address: Address) -> bool {
        self.delete_addr_family_all(address)
    }

    /// C `find_addr(..., any_shape=1, 0)`: любая форма адреса.
    pub fn find_addr_any(&self, address: Address) -> Option<&Plan> {
        self.addr_plans
            .for_address(address)
            .iter()
            .find(|entry| entry.scope.port == 0)
            .map(|entry| entry.plan.as_ref())
    }

    /// IPv4-адрес как grandfather-запись.
    pub fn set_addr_legacy(&mut self, address: Address, plan: Plan) -> bool {
        self.set_addr_family_legacy(address, 4, plan)
    }

    /// Адрес без формы → grandfather.
    pub fn set_addr_family_legacy(&mut self, address: Address, family: u8, plan: Plan) -> bool {
        self.set_addr_shaped_legacy(address, family, SHAPE_GRANDFATHER, plan)
    }

    /// Адрес ровно (address, family, shape);
    /// C отвергает только ANY/HTTP и HTTP-протокол плана.
    pub fn set_addr_shaped_legacy(
        &mut self,
        address: Address,
        family: u8,
        shape: u8,
        plan: Plan,
    ) -> bool {
        if !matches!(family, 4 | 6)
            || address.family() != family
            || shape == 0
            || shape == SHAPE_HTTP
            || plan.proto == PROTO_HTTP
            || !self.r2o_plan_valid(&plan)
        {
            return false;
        }
        let key = AddrPlanKey {
            address,
            shape,
            port: 0,
        };
        self.candidate_flags.set(CandidateFlags::default());
        let (ok, _) = self.install_addr(key, CatalogPlan::Parsed { plan, wire: &[] }, 0);
        if ok {
            self.revision = self.revision.wrapping_add(1);
        }
        ok
    }

    fn find_endpoint(&self, address: Address, shape: u8, port: u16) -> Option<PlanSource<'_>> {
        let entry = self.endpoint_entry(address, shape, port)?;
        Some(self.select_addr_entry(entry))
    }

    fn endpoint_entry(&self, address: Address, shape: u8, port: u16) -> Option<&AddrInstalledPlan> {
        self.addr_plans.get(&AddrPlanKey {
            address,
            shape,
            port,
        })
    }

    fn find_addr(&self, address: Address, shape: u8) -> Option<PlanSource<'_>> {
        let entry = Self::addr_candidate(self.addr_plans.for_address(address), shape)?;
        Some(self.select_addr_entry(entry))
    }

    fn select_addr_entry<'a>(&self, entry: &'a AddrInstalledPlan) -> PlanSource<'a> {
        Self::touch(entry, self.next_plan_clock());
        PlanSource::Address(entry)
    }

    fn addr_candidate(plans: &[AddrInstalledPlan], shape: u8) -> Option<&AddrInstalledPlan> {
        find_addr_scope(plans, AddrPlanScope { shape, port: 0 }).or_else(|| {
            let shape = ech_compatible_modern(shape)?;
            find_addr_scope(plans, AddrPlanScope { shape, port: 0 })
        })
    }

    fn find_addr_fallback(
        &self,
        address: Address,
        name: Option<&[u8]>,
        family: u8,
        shape: u8,
        transport: u8,
    ) -> Option<PlanSource<'_>> {
        let entry = Self::addr_candidate(self.addr_plans.for_address(address), shape)?;
        if let Some(name) = name {
            if self.name_has_transport_binding(name, family, shape, transport)
                || self.name_is_bypassed(name, family, shape, transport)
                || shape == SHAPE_ECH_TCP
                    && self.name_is_bypassed(name, family, SHAPE_MODERN, transport)
            {
                return None;
            }
            // C `find_target`: имя названо, и его план не подошёл по форме.
            // Адресный fallback разрешён только при UDP-наблюдении; для TCP
            // запись соседа по CDN брать нельзя (`plans.c:1190-1200`).
            if !r2o_shape_is_udp(shape) && self.name_has_any_binding(name, family) {
                return None;
            }
        }
        Some(self.select_addr_entry(entry))
    }

    /// Есть ли у имени любая запись/суффикс в семействе (не только тот же
    /// транспорт). Нужно для одностороннего правила addr-fallback.
    fn name_has_any_binding(&self, bytes: &[u8], family: u8) -> bool {
        let mut lowercase = [0; MAX_PLAN_NAME_BYTES];
        let Some(host) = canonical_name_view(bytes, &mut lowercase) else {
            return false;
        };
        self.host_has_any_binding(host, family)
    }

    fn host_has_any_binding(&self, host: &str, family: u8) -> bool {
        self.any_named_plan(host, family, |entry| entry.scope.shape() != SHAPE_HTTP)
            || self
                .suffix_plans
                .any_suffix(host, |(key, _)| key.family == family)
    }

    fn name_has_transport_binding(
        &self,
        bytes: &[u8],
        family: u8,
        shape: u8,
        transport: u8,
    ) -> bool {
        let mut lowercase = [0; MAX_PLAN_NAME_BYTES];
        let Some(host) = canonical_plan_name_view(bytes, shape, &mut lowercase) else {
            return false;
        };
        self.any_named_plan(host, family, |entry| entry.plan.transport == transport)
    }

    fn any_named_plan(&self, host: &str, family: u8, matches: impl Fn(&NamedPlan) -> bool) -> bool {
        self.plans
            .for_name(host)
            .iter()
            .any(|entry| entry.scope.family() == family && matches(entry))
    }

    fn name_is_bypassed(&self, bytes: &[u8], family: u8, shape: u8, transport: u8) -> bool {
        if self.domain_bypasses.is_empty() {
            return false;
        }
        let mut lowercase = [0; MAX_PLAN_NAME_BYTES];
        let Some(host) = canonical_name_view(bytes, &mut lowercase) else {
            return false;
        };
        self.host_is_bypassed(host, family, shape, transport)
    }

    fn host_is_bypassed(&self, host: &str, family: u8, shape: u8, transport: u8) -> bool {
        self.domain_bypasses
            .position((host, transport, family, shape))
            .is_ok()
    }

    fn find_in_domain(
        &self,
        bytes: &[u8],
        family: u8,
        shape: u8,
        transport: u8,
    ) -> Option<PlanSource<'_>> {
        if self.suffix_plans.is_empty() {
            return None;
        }
        let mut lowercase = [0; MAX_PLAN_NAME_BYTES];
        let host = canonical_name_view(bytes, &mut lowercase)?;
        self.find_in_domain_host(host, family, shape, transport)
    }

    fn find_in_domain_host(
        &self,
        host: &str,
        family: u8,
        shape: u8,
        transport: u8,
    ) -> Option<PlanSource<'_>> {
        if self.suffix_plans.is_empty() || self.host_is_bypassed(host, family, shape, transport) {
            return None;
        }
        let scope = |key: &DomainAreaKey| {
            key.transport == transport && key.family == family && key.shape == shape
        };
        let selected = if self.suffix_plans.0.len() <= SMALL_CANDIDATE_TABLE {
            self.suffix_plans
                .0
                .iter()
                .filter(|(key, _)| scope(key) && domain_suffix_member(host, &key.name))
                .max_by_key(|(key, _)| key.name.len())
        } else {
            // Сначала проверяем полное имя, затем последовательно убираем метки слева.
            self.suffix_plans
                .matching_suffixes(host)
                .find(|(key, _)| scope(key))
        };
        selected.map(|(_, entry)| PlanSource::Installed(entry, shape))
    }

    fn next_generation(&self) -> u64 {
        // C `bind_context`: `generation = ++next_binding`, с пропуском нуля
        // при переполнении (`plans.c:94-102`).
        let next = self.binding_generation.get().wrapping_add(1);
        let next = if next == 0 { 1 } else { next };
        self.binding_generation.set(next);
        next
    }
}

/// C `shape_transport` (`plans.c:169-175`): QUIC → 17, TLS/ECH/контекст → 6,
/// остальные формы → 0.
/// C `read_probe_flow` (`ctlsrv.c:169-187`): family 4/6, канонический IPv4
/// (хвост нулевой), порты и transport как есть. Валидация транспорта/портов —
/// уже на уровне команды.
fn r2o_read_probe_flow(bytes: &[u8]) -> Option<[u8; control::KEY_LEN]> {
    if bytes.len() < control::KEY_LEN {
        return None;
    }
    let family = bytes[0];
    if !matches!(family, 4 | 6) {
        return None;
    }
    if family == 4
        && (bytes[5..17].iter().any(|byte| *byte != 0)
            || bytes[21..33].iter().any(|byte| *byte != 0))
    {
        return None;
    }
    let mut key = [0; control::KEY_LEN];
    key.copy_from_slice(&bytes[..control::KEY_LEN]);
    Some(key)
}

/// C `probe_flow_valid` (`plans.c:860-874`): UDP-транспорт, ненулевой
/// dst_port, family 0/4/6, ненулевые адреса; src_port=0 — голосовой wildcard.
#[cfg(test)]
fn r2o_probe_flow_valid(flow: &[u8; control::KEY_LEN]) -> bool {
    if flow[37] != 17 || u16::from_be_bytes([flow[35], flow[36]]) == 0 {
        return false;
    }
    let family = flow[0];
    if !matches!(family, 0 | 4 | 6) {
        return false;
    }
    let width = if family == 6 { 16 } else { 4 };
    flow[1..1 + width].iter().any(|byte| *byte != 0)
        && flow[17..17 + width].iter().any(|byte| *byte != 0)
}

/// C `probe_flow_equal`: равенство family/transport/портов/адресов.
#[cfg(test)]
fn r2o_probe_flow_equal(a: &[u8; control::KEY_LEN], b: &[u8; control::KEY_LEN]) -> bool {
    a == b
}

/// C `shape_is_udp`: QUIC/VOICE — UDP-формы.
fn r2o_shape_is_udp(shape: u8) -> bool {
    matches!(shape, SHAPE_QUIC | SHAPE_VOICE)
}

/// C `shape_fits` (`plans.c:1044-1052`): grandfather подходит любой форме;
/// MODERN/NO_TS/TS совместимы с соответствующей ECH-формой; иначе точное
/// равенство ненулевых форм.
/// C `name_same` (`session.c:369-382`): равная длина и ASCII A-Z→a-z,
/// без нормализации точки и без прочих преобразований.
pub fn r2o_name_same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(left, right)| left.to_ascii_lowercase() == right.to_ascii_lowercase())
}

fn r2o_shape_fits(entry_shape: u8, seen_shape: u8) -> bool {
    if entry_shape == SHAPE_GRANDFATHER {
        return true;
    }
    if entry_shape == SHAPE_MODERN && seen_shape == SHAPE_ECH_TCP {
        return true;
    }
    if entry_shape == SHAPE_MODERN_NO_TS && seen_shape == SHAPE_ECH_NO_TS {
        return true;
    }
    if entry_shape == SHAPE_MODERN_TS && seen_shape == SHAPE_ECH_TS {
        return true;
    }
    entry_shape != 0 && entry_shape == seen_shape
}

fn ech_compatible_modern(shape: u8) -> Option<u8> {
    match shape {
        SHAPE_ECH_TCP => Some(SHAPE_MODERN),
        SHAPE_ECH_NO_TS => Some(SHAPE_MODERN_NO_TS),
        SHAPE_ECH_TS => Some(SHAPE_MODERN_TS),
        _ => None,
    }
}

fn r2o_shape_transport(shape: u8) -> u8 {
    match shape {
        SHAPE_QUIC => 17,
        SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP => 6,
        _ if is_tcp_context_shape(shape) => 6,
        _ => 0,
    }
}

/// C `probe_transport` (`plans.c:584-588`): объявленный транспорт плана,
/// иначе QUIC/VOICE → 17, всё остальное → 6.
fn r2o_probe_transport(plan: &Plan, shape: u8) -> u8 {
    if plan.transport != 0 {
        plan.transport
    } else if matches!(shape, SHAPE_QUIC | SHAPE_VOICE) {
        17
    } else {
        6
    }
}

fn valid_domain_area_context(transport: u8, shape: u8, family: u8) -> bool {
    matches!(family, 4 | 6) && transport != 0 && transport == r2o_shape_transport(shape)
}

fn domain_suffix_member(name: &str, suffix: &str) -> bool {
    name == suffix
        || name
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn addr_plan_key(body: &[u8]) -> Option<(Address, u8)> {
    if body.len() != 18 {
        return None;
    }
    let address = match body[0] {
        4 if body[5..17].iter().all(|byte| *byte == 0) => Address::new(IpAddr::V4(Ipv4Addr::from(
            <[u8; 4]>::try_from(&body[1..5]).ok()?,
        ))),
        6 => Address::new(IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(&body[1..17]).ok()?,
        ))),
        _ => return None,
    };
    Some((address, body[17]))
}

fn valid_addr_shape(shape: u8) -> bool {
    matches!(
        shape,
        SHAPE_MODERN | SHAPE_LEGACY | SHAPE_QUIC | SHAPE_VOICE | SHAPE_ECH_TCP
    )
}

fn addr_plan_matches_shape(shape: u8, plan: &Plan) -> bool {
    match shape {
        SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP => plan.transport == 6 && plan.proto == 1,
        SHAPE_QUIC => valid_quic_plan(plan),
        SHAPE_VOICE => plan.transport == 17 && plan.proto == PROTO_VOICE,
        _ if is_tcp_context_shape(shape) => plan.transport == 6 && plan.proto == 1,
        _ => false,
    }
}

fn r2o_udp_flow_wire_key(packet: &[u8]) -> Option<[u8; r2o_core::control::KEY_LEN]> {
    let view = PacketView::parse(packet)?;
    if view.protocol != 17 || view.fragment & 0x3fff != 0 {
        return None;
    }
    let r2o_udp = packet.get(view.l4_offset..view.total_len)?;
    if r2o_udp.len() < 8 {
        return None;
    }
    let r2o_source_port = u16::from_be_bytes([r2o_udp[0], r2o_udp[1]]);
    let r2o_destination_port = u16::from_be_bytes([r2o_udp[2], r2o_udp[3]]);
    if r2o_source_port == 0 || r2o_destination_port == 0 {
        return None;
    }
    let r2o_source_bytes = view.src.bytes();
    let r2o_destination_bytes = view.dst.bytes();
    let r2o_ip_length = if view.family == 4 { 4 } else { 16 };
    let (r2o_low, r2o_high) = if r2o_source_bytes[..r2o_ip_length]
        .cmp(&r2o_destination_bytes[..r2o_ip_length])
        .then_with(|| r2o_source_port.cmp(&r2o_destination_port))
        .is_le()
    {
        (
            (r2o_source_bytes, r2o_source_port),
            (r2o_destination_bytes, r2o_destination_port),
        )
    } else {
        (
            (r2o_destination_bytes, r2o_destination_port),
            (r2o_source_bytes, r2o_source_port),
        )
    };
    let mut r2o_key = [0; r2o_core::control::KEY_LEN];
    r2o_key[0] = view.family;
    r2o_key[1..17].copy_from_slice(&r2o_low.0);
    r2o_key[17..33].copy_from_slice(&r2o_high.0);
    r2o_key[33..35].copy_from_slice(&r2o_low.1.to_be_bytes());
    r2o_key[35..37].copy_from_slice(&r2o_high.1.to_be_bytes());
    r2o_key[37] = 17;
    Some(r2o_key)
}

pub fn flow_journal_key_for_packet(packet: &[u8]) -> Option<[u8; r2o_core::control::KEY_LEN]> {
    let view = PacketView::parse(packet)?;
    match view.protocol {
        6 => Some(crate::capture::TcpFlowKey::from_packet(packet)?.wire_key()),
        17 => r2o_udp_flow_wire_key(packet),
        _ => None,
    }
}

fn r2o_udp_addr_probe_flow_key(packet: &[u8]) -> Option<[u8; r2o_core::control::KEY_LEN]> {
    let view = PacketView::parse(packet).filter(|view| view.protocol == 17)?;
    r2o_addr_probe_packet_flow(view, packet)
}

fn r2o_addr_probe_packet_flow(
    view: PacketView,
    packet: &[u8],
) -> Option<[u8; r2o_core::control::KEY_LEN]> {
    if view.fragment & 0x3fff != 0 {
        return None;
    }
    let ports = packet.get(view.l4_offset..view.l4_offset + 4)?;
    let mut key = [0; r2o_core::control::KEY_LEN];
    key[0] = view.family;
    let ip_length = if view.family == 4 { 4 } else { 16 };
    key[1..1 + ip_length].copy_from_slice(&view.src.bytes()[..ip_length]);
    key[17..17 + ip_length].copy_from_slice(&view.dst.bytes()[..ip_length]);
    key[33..37].copy_from_slice(ports);
    key[37] = view.protocol;
    (control::valid_udp_addr_probe_flow(&key) || control::valid_tcp_addr_probe_flow(&key))
        .then_some(key)
}

fn canonical_plan_name(bytes: &[u8], shape: u8) -> Option<String> {
    let mut lowercase = [0; MAX_PLAN_NAME_BYTES];
    Some(canonical_plan_name_view(bytes, shape, &mut lowercase)?.to_owned())
}

fn canonical_plan_name_view<'a>(
    bytes: &'a [u8],
    shape: u8,
    lowercase: &'a mut [u8; MAX_PLAN_NAME_BYTES],
) -> Option<&'a str> {
    if bytes.starts_with(b"@") {
        if (shape == SHAPE_VOICE && bytes == b"@discord-voice")
            || (tcp_order_shape(shape) && control::tcp_order_plan_endpoint(bytes).is_some())
            || (initial_tcp_shape(shape) && control::initial_tcp_plan_endpoint(bytes).is_some())
        {
            std::str::from_utf8(bytes).ok()
        } else {
            None
        }
    } else {
        canonical_name_view(bytes, lowercase)
    }
}

fn tcp_order_shape(shape: u8) -> bool {
    is_tcp_context_shape(shape)
        && matches!(r2o_link_shape_tcp_base(shape), SHAPE_MODERN | SHAPE_LEGACY)
}

fn initial_tcp_shape(shape: u8) -> bool {
    tcp_order_shape(shape) || matches!(shape, control::SHAPE_ECH_NO_TS | control::SHAPE_ECH_TS)
}

fn dns_bound_name(name: &[u8], family: u8, shape: u8) -> Option<String> {
    let endpoint = if shape == SHAPE_QUIC {
        control::dns_doq_plan_endpoint(name)
            .or_else(|| control::dns_doh3_plan_scope(name).map(|(endpoint, _)| endpoint))?
    } else if shape != SHAPE_HTTP && control::is_tcp_plan_shape(shape) {
        control::dns_tcp_plan_endpoint(name)?
    } else {
        return None;
    };
    if (if endpoint.is_ipv4() { 4 } else { 6 }) != family {
        return None;
    }
    Some(std::str::from_utf8(name).ok()?.to_owned())
}

fn canonical_probe_name(bytes: &[u8], shape: u8, family: u8) -> Option<String> {
    if let Some(host) = canonical_plan_name(bytes, shape) {
        return Some(host);
    }
    if shape == SHAPE_HTTP {
        return None;
    }
    let endpoint = std::str::from_utf8(bytes)
        .ok()?
        .parse::<SocketAddr>()
        .ok()?;
    if endpoint.port() == 0
        || Address::new(endpoint.ip()).family() != family
        || matches!(endpoint, SocketAddr::V6(address) if address.scope_id() != 0 || address.flowinfo() != 0)
    {
        return None;
    }
    Some(endpoint.to_string())
}

fn valid_tcp_shape(shape: u8) -> bool {
    is_tcp_plan_shape(shape) || shape == SHAPE_GRANDFATHER
}

/// Ровно 28
/// байт; kind<=BIND_FLOW(4), family 0/4/6, shape<=TCP_SHAPE_MAX(13),
/// temporary 0/1. Известность привязки (generation/epoch) здесь не
/// проверяется — это делает удаление записи, а не чтение контекста.
fn read_binding_context(context: &[u8]) -> Option<BindingContext> {
    if context.len() != control::BINDING_CONTEXT_LEN {
        return None;
    }
    let binding = BindingContext {
        generation: u64::from_be_bytes(context[..8].try_into().ok()?),
        kind: context[8],
        family: context[9],
        shape: context[10],
        temporary: match context[11] {
            0 => false,
            1 => true,
            _ => return None,
        },
        epoch: context[12..28].try_into().ok()?,
    };
    if binding.kind > 4
        || !matches!(binding.family, 0 | 4 | 6)
        || binding.shape > control::SHAPE_ECH_TS
    {
        return None;
    }
    Some(binding)
}

fn valid_tcp_probe_shape(shape: u8) -> bool {
    // 0 — временная endpoint-проба до того, как форма ClientHello известна.
    shape == 0 || is_tcp_plan_shape(shape)
}

fn valid_quic_plan(plan: &Plan) -> bool {
    plan.r2o_is_quic_address_plan() && validate_runtime_plan(plan).is_ok()
}

/// Shape из proto (2→QUIC, 3→VOICE, иначе ANY).
fn flow_probe_shape(plan: &Plan) -> u8 {
    match plan.proto {
        2 => SHAPE_QUIC,
        3 => SHAPE_VOICE,
        _ => 0,
    }
}

struct PendingWrite {
    bytes: Vec<u8>,
    offset: usize,
}

pub struct ControlServer {
    listener: UnixListener,
    path: PathBuf,
    socket_dev: u64,
    socket_ino: u64,
    send_maxlen: u32,
    wire_profile: control::WireProfile,
    release_id: String,
    peer: Option<UnixStream>,
    connection_generation: u64,
    input: Vec<u8>,
    output: VecDeque<PendingWrite>,
    output_bytes: usize,
    dropped_events: u64,
    /// Кадры, целиком поставленные в кольцо.
    sent_events: u64,
    discovery_events: u64,
    /// C `disconnect_hook`: вызывается при разрыве живого пира.
    disconnect_hook: Option<Box<dyn FnMut() + Send>>,
    // Кэш хранит снимки нескольких целей каждого семейства. Запрос ARM_SHAPE
    // получает снимок нужной цели, даже если позже пришло приветствие
    // другого клиента.
    last_client_shapes: VecDeque<CachedClientShape>,
    /// C `shape_armed[shape_slot(transport, family)]`: 4 слота
    /// TCP/UDP × IPv4/IPv6.
    armed_shapes: [Option<Vec<u8>>; 4],
    /// Кэш QUIC-снимков для запрошенных целей и семейств. В профиле v22
    /// снимок передаётся как событие `EV_SHAPE`.
    last_quic_shapes: VecDeque<CachedQuicShape>,
    /// C `shape_opts[shape_slot(6,family)]`: TCP-опции клиента для формы TCP.
    shape_tcp_options: [Option<Vec<u8>>; 4],
}

const CLIENT_SHAPE_CACHE_MAX: usize = 512;

#[derive(Clone)]
struct CachedClientShape {
    host: Vec<u8>,
    family: u8,
    key: [u8; control::KEY_LEN],
    shape: u8,
    tcp_client_is_low: Option<bool>,
    event_body: Vec<u8>,
    generation: Option<u64>,
    observed_at: Instant,
    offered_to: Option<u64>,
}

impl CachedClientShape {
    fn matches_request(&self, name: &[u8]) -> bool {
        if name.is_empty() {
            return true;
        }
        if let Some(endpoint) = std::str::from_utf8(name)
            .ok()
            .and_then(|name| name.parse::<SocketAddr>().ok())
        {
            if !self.host.is_empty()
                || endpoint.port() == 0
                || Address::new(endpoint.ip()).family() != self.family
            {
                return false;
            }
            let address = Address::new(endpoint.ip()).bytes();
            return (self.tcp_client_is_low != Some(true)
                && self.key[1..17] == address
                && self.key[33..35] == endpoint.port().to_be_bytes())
                || (self.tcp_client_is_low != Some(false)
                    && self.key[17..33] == address
                    && self.key[35..37] == endpoint.port().to_be_bytes());
        }
        r2o_name_same(&self.host, name)
    }
}

fn take_cached_client_shape(
    cache: &mut VecDeque<CachedClientShape>,
    family: u8,
    name: &[u8],
    by_flow: bool,
) -> Option<Vec<u8>> {
    let matches =
        |cached: &CachedClientShape| cached.family == family && cached.matches_request(name);
    let by_endpoint = std::str::from_utf8(name)
        .ok()
        .is_some_and(|name| name.parse::<SocketAddr>().is_ok());
    let position = if by_endpoint || (by_flow && !name.is_empty()) {
        // У цели могут быть снимки разных соединений и профилей клиента.
        cache.iter().rposition(matches)
    } else {
        cache.iter().position(matches)
    }?;
    let cached = cache.remove(position)?;
    let body = cached.event_body.clone();
    cache.push_back(cached);
    Some(body)
}

fn remember_client_shape(
    cache: &mut VecDeque<CachedClientShape>,
    armed: &mut Option<Vec<u8>>,
    event: &control::ClientShapeEvent,
    body: &[u8],
    by_flow: bool,
    generation: Option<u64>,
) -> Option<Vec<u8>> {
    let replaced = cache
        .iter()
        .position(|cached| {
            cached.family == event.key[0]
                && if by_flow || event.host.is_empty() {
                    cached.key == event.key && r2o_name_same(&cached.host, &event.host)
                } else {
                    r2o_name_same(&cached.host, &event.host)
                }
        })
        .and_then(|position| cache.remove(position));
    let repeated = replaced.as_ref().filter(|old| {
        generation.is_some() && old.generation == generation && old.event_body == body
    });
    let cached = CachedClientShape {
        host: event.host.clone(),
        family: event.key[0],
        key: event.key,
        shape: event.shape,
        tcp_client_is_low: event.tcp_client_is_low,
        event_body: body.to_vec(),
        generation,
        observed_at: repeated.map_or_else(Instant::now, |old| old.observed_at),
        offered_to: repeated.and_then(|old| old.offered_to),
    };
    let matches = armed
        .as_ref()
        .is_some_and(|name| cached.matches_request(name));
    cache.push_back(cached);
    while cache.len() > CLIENT_SHAPE_CACHE_MAX {
        cache.pop_front();
    }
    if matches {
        *armed = None;
        Some(body.to_vec())
    } else {
        None
    }
}

#[derive(Clone)]
struct CachedQuicShape {
    host: Vec<u8>,
    family: u8,
    /// R2O-событие `EVENT_HELLO` с QSN-снимком.
    event_body: Vec<u8>,
    /// Голый QSN-снимок для C `EV_SHAPE` (v22).
    snapshot: Vec<u8>,
}

/// C `slot_of`: всё, кроме UDP, — слот TCP.
fn slot_of(transport: u8) -> usize {
    usize::from(transport == 17)
}

/// C `shape_slot`: TCP4=0, UDP4=1, TCP6=2, UDP6=3.
fn shape_slot(transport: u8, family: u8) -> usize {
    slot_of(transport) + usize::from(family == 6) * 2
}

/// События, формат которых в v22 совпадает с R2O. Остальные номера v22
/// либо транслируются, либо не отправляются C-контроллеру вовсе.
fn v22_event_frames(kind: u16, body: &[u8]) -> Vec<(u16, Vec<u8>)> {
    if kind == control::EVENT_R2O_JOURNAL_ENTRY {
        let frame = Frame {
            kind,
            body: body.to_vec(),
        };
        return crate::flow_journal::R2oFlowJournalEntry::from_event_frame(&frame)
            .map(|entry| entry.to_v22_frames())
            .unwrap_or_default();
    }
    match kind {
        control::EVENT_HELLO
        | control::EVENT_STATS
        | control::EVENT_REFUSED
        | control::EVENT_APPLIED
        | control::EVENT_PROTOCOL
        | control::EVENT_HTTP_PORTAL
        | control::EVENT_HTTP_RESPONSE
        | control::EVENT_LEGACY_SHAPE => vec![(kind, body.to_vec())],
        _ => control::translate_event_to_v22(kind, body),
    }
}

impl ControlServer {
    pub fn open(path: impl AsRef<Path>, send_maxlen: u32) -> io::Result<Self> {
        Self::open_with_profile(
            path,
            send_maxlen,
            control::WireProfile::V48,
            control::RELEASE_ID,
        )
    }

    pub fn open_with_profile(
        path: impl AsRef<Path>,
        send_maxlen: u32,
        wire_profile: control::WireProfile,
        release_id: &str,
    ) -> io::Result<Self> {
        if !control::valid_release_id(release_id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                crate::error_text::error_text(96, "недопустимый release ID control-wire"),
            ));
        }
        let path = path.as_ref().to_owned();
        // (void)unlink(path) перед bind —
        // снимается только свой путь из настройки, чтобы файл после SIGKILL
        // не мешал следующему запуску.
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path)?;
        // C `listen(c->lfd, 1)`; std уже вызвал listen с большим backlog,
        // повторный вызов сужает очередь до эталонной.
        if unsafe { libc::listen(listener.as_raw_fd(), 1) } != 0 {
            let error = io::Error::last_os_error();
            drop(listener);
            let _ = std::fs::remove_file(&path);
            return Err(error);
        }
        if let Err(error) = listener.set_nonblocking(true) {
            drop(listener);
            let _ = std::fs::remove_file(&path);
            return Err(error);
        }
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) => {
                drop(listener);
                let _ = std::fs::remove_file(&path);
                return Err(error);
            }
        };
        Ok(Self {
            listener,
            path,
            socket_dev: metadata.dev(),
            socket_ino: metadata.ino(),
            send_maxlen,
            wire_profile,
            release_id: release_id.to_owned(),
            peer: None,
            connection_generation: 0,
            input: Vec::new(),
            output: VecDeque::new(),
            output_bytes: 0,
            dropped_events: 0,
            sent_events: 0,
            discovery_events: 0,
            disconnect_hook: None,
            last_client_shapes: VecDeque::new(),
            armed_shapes: [None, None, None, None],
            last_quic_shapes: VecDeque::new(),
            shape_tcp_options: [None, None, None, None],
        })
    }

    pub fn poll(&mut self) -> io::Result<Vec<Frame>> {
        let mut frames = Vec::new();
        let peer_was_connected = self.peer.is_some();
        if peer_was_connected && !self.read_peer(&mut frames) {
            self.disconnect();
            return Ok(frames);
        }
        self.accept_peer();
        if !peer_was_connected && self.peer.is_some() && !self.read_peer(&mut frames) {
            self.disconnect();
        }
        self.flush()?;
        Ok(frames)
    }

    pub fn send_ack(&mut self, ack: Ack) -> io::Result<()> {
        let bytes = control::encode_ack_with_identifiers_profile(
            self.wire_profile,
            ack.command,
            ack.ok,
            ack.reason,
            ack.trial_id,
            ack.area_id,
            ack.binding_context,
        )
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        self.enqueue(bytes);
        self.flush()
    }

    /// Опции TCP клиента для
    /// семейства. `None` — снимка формы нет; `Some(&[])` — снимок есть,
    /// но опций не было (C возвращает указатель с `len=0`).
    pub fn shape_tcp_options_family(&self, family: u8) -> Option<&[u8]> {
        if !matches!(family, 4 | 6) {
            return None;
        }
        if !self
            .last_client_shapes
            .iter()
            .any(|cached| cached.family == family)
        {
            return None;
        }
        Some(
            self.shape_tcp_options[shape_slot(6, family)]
                .as_deref()
                .unwrap_or(&[]),
        )
    }

    /// Запомнить набор TCP-опций наблюдённого ClientHello (C `shape_opts[k]`).
    pub fn record_shape_tcp_options(&mut self, family: u8, options: &[u8]) {
        if matches!(family, 4 | 6) {
            let slot = shape_slot(6, family);
            self.shape_tcp_options[slot] = Some(options[..options.len().min(40)].to_vec());
        }
    }

    fn v22_frames_with_shape_options(&self, kind: u16, body: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut frames = v22_event_frames(kind, body);
        if kind == control::EVENT_CLIENT_SHAPE
            && let Some(family) = body.first().copied()
            && let Some(options) = self.shape_tcp_options_family(family)
            && options.len() <= 40
            && let Some((_, tcp_body)) = frames
                .iter_mut()
                .find(|(kind, _)| *kind == control::EVENT_LEGACY_CLIENT_TCP)
        {
            // C отправляет CLIENT_TCP перед SHAPE с тем же ключом.
            tcp_body.extend_from_slice(options);
        }
        frames
    }

    pub fn send_event(&mut self, kind: u16, body: &[u8]) -> io::Result<()> {
        self.note_discovery_event(kind);
        if self.peer.is_none() {
            self.dropped_events = self.dropped_events.saturating_add(1);
            return Ok(());
        }
        if self.wire_profile == control::WireProfile::V22 {
            for (legacy_kind, legacy_body) in self.v22_frames_with_shape_options(kind, body) {
                let bytes = control::encode_frame(legacy_kind, &legacy_body)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
                self.enqueue(bytes);
            }
            return self.flush();
        }
        let bytes = control::encode_frame(kind, body)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        self.enqueue(bytes);
        self.flush()
    }

    pub fn send_tcp_discovery_event(
        &mut self,
        kind: u16,
        body: &[u8],
        generation: u64,
    ) -> io::Result<()> {
        let Some(key) = body.get(..control::KEY_LEN) else {
            return self.send_event(kind, body);
        };
        if self.wire_profile != control::WireProfile::V48
            || self.peer.is_none()
            || self.output_bytes > MAX_CONTROL_OUTPUT / 2
        {
            return self.send_event(kind, body);
        }
        let connection = self.connection_generation;
        let Some(index) = self.last_client_shapes.iter().rposition(|cached| {
            cached.key == key
                && cached.generation == Some(generation)
                && !cached.host.is_empty()
                && matches!(cached.shape, control::SHAPE_MODERN | control::SHAPE_LEGACY)
                && cached.offered_to != Some(connection)
                && cached.observed_at.elapsed() <= Duration::from_secs(60)
        }) else {
            return self.send_event(kind, body);
        };
        let encode_error = |error| io::Error::new(io::ErrorKind::InvalidInput, error);
        let signal = control::encode_frame(kind, body).map_err(encode_error)?;
        let mut bytes = control::encode_frame(
            control::EVENT_R2O_TCP_SUSPECT_SHAPE,
            &self.last_client_shapes[index].event_body,
        )
        .map_err(encode_error)?;
        if self.output_bytes + bytes.len() + signal.len() > MAX_CONTROL_OUTPUT {
            return self.send_event(kind, body);
        }
        // Снимок и подозрение идут подряд, без перестановки и потери одного кадра в очереди.
        bytes.extend_from_slice(&signal);
        self.note_discovery_event(kind);
        if self.enqueue(bytes) {
            self.last_client_shapes[index].offered_to = Some(connection);
        }
        self.flush()
    }

    /// Queue an event only when it can be retained for the connected controller.
    pub fn try_send_event(&mut self, kind: u16, body: &[u8]) -> io::Result<bool> {
        self.note_discovery_event(kind);
        if self.peer.is_none() {
            self.dropped_events = self.dropped_events.saturating_add(1);
            return Ok(false);
        }
        let frames = if self.wire_profile == control::WireProfile::V22 {
            self.v22_frames_with_shape_options(kind, body)
        } else {
            vec![(kind, body.to_vec())]
        };
        self.try_send_event_frames(frames)
    }

    fn try_send_event_frames(
        &mut self,
        frames: impl IntoIterator<Item = (u16, Vec<u8>)>,
    ) -> io::Result<bool> {
        let mut frames = frames.into_iter().peekable();
        if frames.peek().is_none() {
            return Ok(self.peer.is_some());
        }
        let mut bytes = Vec::new();
        for (frame_kind, frame_body) in frames {
            bytes.extend_from_slice(
                &control::encode_frame(frame_kind, &frame_body)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?,
            );
        }
        if !self.enqueue(bytes) {
            return Ok(false);
        }
        self.flush()?;
        Ok(self.peer.is_some())
    }

    pub fn voice_observation_connection(&self) -> Option<u64> {
        (self.wire_profile == control::WireProfile::V48 && self.peer.is_some())
            .then_some(self.connection_generation)
    }

    /// Метка и обычное подозрение занимают одну запись FIFO.
    pub fn try_send_voice_discovery_suspect(
        &mut self,
        observation: &control::R2oVoiceDiscoveryObservation,
    ) -> io::Result<bool> {
        if observation.answered || self.voice_observation_connection().is_none() {
            return Ok(false);
        }
        let (Some(tag), Some(suspect)) = (observation.event_body(), observation.flow.event_body())
        else {
            return Ok(false);
        };
        let sent = self.try_send_event_frames([
            (control::EVENT_R2O_VOICE_DISCOVERY_OBSERVATION, tag),
            (control::EVENT_R2O_VOICE_SUSPECT, suspect),
        ])?;
        if sent {
            self.note_discovery_event(control::EVENT_R2O_VOICE_SUSPECT);
        }
        Ok(sent)
    }

    /// Объявляет новый общий предел отправки уже подключённому контроллеру.
    pub fn r2o_set_send_maxlen(&mut self, send_maxlen: u32) -> io::Result<()> {
        if self.send_maxlen == send_maxlen {
            return Ok(());
        }
        self.send_maxlen = send_maxlen;
        if self.peer.is_some() {
            let greeting =
                control::encode_greeting_profile(self.wire_profile, &self.release_id, send_maxlen)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            self.enqueue(greeting);
            self.flush()?;
        }
        Ok(())
    }

    pub fn is_connected(&self) -> bool {
        self.peer.is_some()
    }

    pub fn r2o_has_pending_output(&self) -> bool {
        !self.output.is_empty()
    }

    /// Повесить обработчик разрыва.
    pub fn set_disconnect_hook(&mut self, hook: impl FnMut() + Send + 'static) {
        self.disconnect_hook = Some(Box::new(hook));
    }

    pub fn dropped_events(&self) -> u64 {
        self.dropped_events
    }

    fn note_discovery_event(&mut self, kind: u16) {
        if control::is_discovery_signal(kind) {
            self.discovery_events = self.discovery_events.saturating_add(1);
        }
    }

    pub fn discovery_events(&self) -> u64 {
        self.discovery_events
    }

    pub fn sent_events(&self) -> u64 {
        self.sent_events
    }

    pub fn listen_fd(&self) -> RawFd {
        self.listener.as_raw_fd()
    }

    /// -1 без подключённого пира.
    pub fn peer_fd(&self) -> RawFd {
        self.peer.as_ref().map(AsRawFd::as_raw_fd).unwrap_or(-1)
    }

    fn arm_ack(ok: bool, reason: u8) -> Ack {
        Ack {
            command: COMMAND_ARM_SHAPE,
            ok,
            reason,
            trial_id: None,
            area_id: None,
            binding_context: None,
        }
    }

    /// ARM_SHAPE: serve a matching cached ClientHello immediately or arm one capture.
    ///
    /// C хранит снимки отдельно по транспорту и семейству (`shape_slot`);
    /// пустое имя — wildcard, подходящий любому сохранённому приветствию
    /// (`session.c:2931-2959`).
    pub fn arm_client_shape(&mut self, frame: &Frame) -> (Ack, Option<(u16, Vec<u8>)>) {
        let Ok(command) = decode_arm_shape(frame) else {
            return (Self::arm_ack(false, control::ACK_BAD_ARGS), None);
        };
        let slot = shape_slot(command.transport, command.family);
        match command.transport {
            6 => {
                if let Some(body) = take_cached_client_shape(
                    &mut self.last_client_shapes,
                    command.family,
                    &command.name,
                    self.wire_profile == control::WireProfile::V48,
                ) {
                    return (
                        Self::arm_ack(true, control::ACK_OK),
                        Some((control::EVENT_CLIENT_SHAPE, body)),
                    );
                }
                self.armed_shapes[slot] = Some(command.name);
                (Self::arm_ack(true, control::ACK_OK), None)
            }
            17 => {
                if let Some(position) = self.last_quic_shapes.iter().position(|cached| {
                    cached.family == command.family
                        && (command.name.is_empty() || r2o_name_same(&cached.host, &command.name))
                }) {
                    let cached = self
                        .last_quic_shapes
                        .remove(position)
                        .expect("позиция кэша QUIC-снимка только что найдена");
                    let event = self.quic_shape_event(&cached);
                    self.last_quic_shapes.push_back(cached);
                    return (Self::arm_ack(true, control::ACK_OK), Some(event));
                }
                self.armed_shapes[slot] = Some(command.name);
                (Self::arm_ack(true, control::ACK_OK), None)
            }
            _ => (Self::arm_ack(false, control::ACK_BAD_ARGS), None),
        }
    }

    /// Событие снимка для контроллера: C `EV_SHAPE` в v22 или R2O
    /// `EVENT_HELLO` с QSN-пачкой в v48.
    fn quic_shape_event(&self, cached: &CachedQuicShape) -> (u16, Vec<u8>) {
        if self.wire_profile == control::WireProfile::V22 {
            let mut body = vec![0; control::KEY_LEN];
            body[0] = cached.family;
            body[control::KEY_LEN - 1] = 17;
            body.extend_from_slice(&cached.snapshot);
            (control::EVENT_LEGACY_SHAPE, body)
        } else {
            (control::EVENT_HELLO, cached.event_body.clone())
        }
    }

    /// Retain the latest TCP ClientHello per family and satisfy a matching one-shot arm.
    pub fn observe_client_shape(
        &mut self,
        body: &[u8],
        generation: Option<u64>,
    ) -> Result<Option<Vec<u8>>, &'static str> {
        let event = decode_client_shape(&Frame {
            kind: control::EVENT_CLIENT_SHAPE,
            body: body.to_vec(),
        })?;
        let family = event.key[0];
        let slot = shape_slot(6, family);
        Ok(remember_client_shape(
            &mut self.last_client_shapes,
            &mut self.armed_shapes[slot],
            &event,
            body,
            self.wire_profile == control::WireProfile::V48,
            generation,
        ))
    }

    /// Сохраняет QUIC-снимок и при необходимости возвращает событие.
    ///
    /// Ожидание снимается, когда совпали семейство и имя либо задано
    /// любое имя. В профиле V22 функция возвращает отдельное событие формы.
    /// В новых профилях вызывающий код уже передаёт снимок
    /// в составе `EVENT_HELLO`.
    pub fn observe_quic_hello(
        &mut self,
        hello: &crate::capture::QuicHello,
    ) -> Option<(u16, Vec<u8>)> {
        if hello.key[37] != 17 {
            return None;
        }
        let snapshot = hello.snapshot.as_ref()?;
        let event_body = hello.event_body()?;
        let family = hello.key[0];
        if let Some(position) = self
            .last_quic_shapes
            .iter()
            .position(|cached| cached.family == family && r2o_name_same(&cached.host, &hello.host))
        {
            self.last_quic_shapes.remove(position);
        }
        self.last_quic_shapes.push_back(CachedQuicShape {
            host: hello.host.clone(),
            family,
            event_body,
            snapshot: snapshot.clone(),
        });
        while self.last_quic_shapes.len() > CLIENT_SHAPE_CACHE_MAX {
            self.last_quic_shapes.pop_front();
        }
        let slot = shape_slot(17, family);
        if self.armed_shapes[slot]
            .as_ref()
            .is_some_and(|host| host.is_empty() || r2o_name_same(host, &hello.host))
        {
            self.armed_shapes[slot] = None;
            if self.wire_profile == control::WireProfile::V22 {
                let cached = self
                    .last_quic_shapes
                    .back()
                    .expect("QUIC-снимок только что добавлен");
                return Some(self.quic_shape_event(cached));
            }
        }
        None
    }

    fn accept_peer(&mut self) {
        loop {
            match self.listener.accept() {
                Ok((peer, _)) if self.peer.is_none() => {
                    if peer.set_nonblocking(true).is_err() {
                        let _ = peer.shutdown(Shutdown::Both);
                        return;
                    }
                    self.peer = Some(peer);
                    self.connection_generation = self.connection_generation.wrapping_add(1).max(1);
                    if let Ok(greeting) = control::encode_greeting_profile(
                        self.wire_profile,
                        &self.release_id,
                        self.send_maxlen,
                    ) {
                        self.enqueue(greeting);
                    }
                }
                Ok((peer, _)) => {
                    let _ = peer.shutdown(Shutdown::Both);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
                Err(_) => return,
            }
        }
    }

    fn read_peer(&mut self, frames: &mut Vec<Frame>) -> bool {
        let mut buffer = [0; 8192];
        loop {
            let available = (control::FRAME_MAX + 4 - self.input.len()).min(buffer.len());
            let result = match self.peer.as_mut() {
                Some(peer) => peer.read(&mut buffer[..available]),
                None => return true,
            };
            match result {
                Ok(0) => return false,
                Ok(length) => {
                    // Сохраняем между чтениями только хвост незавершённого кадра.
                    let bytes = &buffer[..length];
                    if self.input.is_empty() {
                        let Some(consumed) = Self::take_complete_frames(bytes, frames) else {
                            return false;
                        };
                        self.input.extend_from_slice(&bytes[consumed..]);
                    } else {
                        self.input.extend_from_slice(bytes);
                        let Some(consumed) = Self::take_complete_frames(&self.input, frames) else {
                            return false;
                        };
                        if consumed != 0 {
                            drop(self.input.drain(..consumed));
                        }
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return true,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
    }

    fn take_complete_frames(mut bytes: &[u8], frames: &mut Vec<Frame>) -> Option<usize> {
        let total = bytes.len();
        while let Some(header) = bytes.first_chunk::<4>() {
            let length = u32::from_be_bytes(*header) as usize;
            if !(2..=control::FRAME_MAX).contains(&length) {
                return None;
            }
            let Some((frame, remaining)) = bytes.split_at_checked(length + 4) else {
                break;
            };
            frames.push(Frame {
                kind: u16::from_be_bytes([frame[4], frame[5]]),
                body: frame[6..].to_vec(),
            });
            bytes = remaining;
        }
        Some(total - bytes.len())
    }

    /// Поставить кадр в кольцо целиком. `false` — кадр потерян.
    ///
    /// Счётчик отправленных событий увеличивается при успешной постановке
    /// полного кадра в кольцо.
    fn enqueue(&mut self, bytes: Vec<u8>) -> bool {
        if self.peer.is_none() {
            return false;
        }
        if self.output_bytes.saturating_add(bytes.len()) > MAX_CONTROL_OUTPUT {
            self.dropped_events = self.dropped_events.saturating_add(1);
            return false;
        }
        self.output_bytes += bytes.len();
        self.output.push_back(PendingWrite { bytes, offset: 0 });
        self.sent_events = self.sent_events.saturating_add(1);
        true
    }

    fn flush(&mut self) -> io::Result<()> {
        let Some(peer) = self.peer.as_mut() else {
            return Ok(());
        };
        loop {
            let Some(pending) = self.output.front_mut() else {
                return Ok(());
            };
            match peer.write(&pending.bytes[pending.offset..]) {
                Ok(0) => {
                    self.disconnect();
                    return Ok(());
                }
                Ok(length) => {
                    pending.offset += length;
                    self.output_bytes -= length;
                    if pending.offset == pending.bytes.len() {
                        self.output.pop_front();
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    self.disconnect();
                    return if error.kind() == io::ErrorKind::BrokenPipe {
                        Ok(())
                    } else {
                        Err(error)
                    };
                }
            }
        }
    }

    fn disconnect(&mut self) {
        let peer = self.peer.take();
        let was_connected = peer.is_some();
        if let Some(peer) = peer {
            let _ = peer.shutdown(Shutdown::Both);
        }
        self.input.clear();
        self.output.clear();
        self.output_bytes = 0;
        if was_connected && let Some(hook) = self.disconnect_hook.as_mut() {
            hook();
        }
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        // При уничтожении сервера обработчик потери связи отключён.
        self.disconnect_hook = None;
        self.disconnect();
        if let Ok(metadata) = std::fs::symlink_metadata(&self.path)
            && metadata.file_type().is_socket()
            && metadata.dev() == self.socket_dev
            && metadata.ino() == self.socket_ino
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// C `name_norm` (`datapath/http80.c:83-95`): имя HTTPS-подтверждения —
/// только `A-Za-z0-9-.`, один хвостовой точка снимается, длина до 253.
/// Это НЕ строгий валидатор планов: C допускает односложные, чисто цифровые
/// имена и пустые метки (`localhost`, `1.2.3.4`, `a..b`).
fn canonical_https_name<'a>(
    bytes: &'a [u8],
    lowercase: &'a mut [u8; MAX_HTTPS_NAME_BYTES],
) -> Option<&'a [u8]> {
    let bytes = bytes.strip_suffix(b".").unwrap_or(bytes);
    if bytes.is_empty() || bytes.len() > MAX_HTTPS_NAME_BYTES {
        return None;
    }
    if !bytes
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
    {
        return None;
    }
    if !bytes.iter().any(u8::is_ascii_uppercase) {
        return Some(bytes);
    }
    let lowercase = &mut lowercase[..bytes.len()];
    lowercase.copy_from_slice(bytes);
    lowercase.make_ascii_lowercase();
    Some(lowercase)
}

fn canonical_name_view<'a>(
    bytes: &'a [u8],
    lowercase: &'a mut [u8; MAX_PLAN_NAME_BYTES],
) -> Option<&'a str> {
    if bytes.is_empty() || bytes.len() > MAX_PLAN_NAME_BYTES {
        return None;
    }
    let bytes = bytes.strip_suffix(b".").unwrap_or(bytes);
    let mut label_len = 0;
    let mut has_dot = false;
    let mut has_letter_or_hyphen = false;
    let mut has_upper = false;
    let mut last = b'.';
    for &byte in bytes {
        match byte {
            b'.' if label_len > 0 && last != b'-' => {
                label_len = 0;
                has_dot = true;
            }
            b'A'..=b'Z' => {
                has_upper = true;
                has_letter_or_hyphen = true;
                label_len += 1;
            }
            b'a'..=b'z' => {
                has_letter_or_hyphen = true;
                label_len += 1;
            }
            b'-' if label_len > 0 => {
                has_letter_or_hyphen = true;
                label_len += 1;
            }
            b'0'..=b'9' => label_len += 1,
            _ => return None,
        }
        if label_len > 63 {
            return None;
        }
        last = byte;
    }
    if label_len == 0 || last == b'-' || !has_dot || !has_letter_or_hyphen {
        return None;
    }
    let normalized = if has_upper {
        let lowercase = &mut lowercase[..bytes.len()];
        lowercase.copy_from_slice(bytes);
        lowercase.make_ascii_lowercase();
        lowercase
    } else {
        bytes
    };
    std::str::from_utf8(normalized).ok()
}

/// C `area_name_valid` (`plans.c:177-191`): суффикс/исключение допускает
/// односложные и чисто цифровые имена, но не пустые метки, крайние дефисы и
/// метки длиннее 63 байт. Точные имена проверяет `canonical_name_view`.
fn canonical_area_name(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || bytes.len() > 253 || !bytes.is_ascii() {
        return None;
    }
    let mut label_len = 0usize;
    for (index, byte) in bytes.iter().copied().enumerate() {
        if byte == b'.' {
            if label_len == 0 || bytes[index - 1] == b'-' {
                return None;
            }
            label_len = 0;
        } else {
            if !(byte.is_ascii_alphanumeric() || byte == b'-') {
                return None;
            }
            if label_len == 0 && byte == b'-' {
                return None;
            }
            label_len += 1;
            if label_len > 63 {
                return None;
            }
        }
    }
    if label_len == 0 || bytes[bytes.len() - 1] == b'-' {
        return None;
    }
    Some(std::str::from_utf8(bytes).ok()?.to_ascii_lowercase())
}

fn direct_initial_area_name(bytes: &[u8], transport: u8, shape: u8, family: u8) -> Option<String> {
    let endpoint = control::initial_tcp_plan_endpoint(bytes)?;
    if transport != 6
        || !control::is_tcp_context_shape(shape)
        || !matches!(family, 4 | 6)
        || endpoint.is_ipv4() != (family == 4)
    {
        return None;
    }
    Some(std::str::from_utf8(bytes).ok()?.to_owned())
}

#[cfg(test)]
mod tests {
    use super::{
        AddrProbePlan, ControlServer, InstalledPlan, NamePlanKey, NamePlans, NameProbeKey,
        ProbePlan, VoiceProbeKey, VoiceProbePlan,
    };
    use r2o_core::control::BindingContext;
    use r2o_core::plan::Plan;
    use std::io::Write;
    use std::os::unix::fs::FileTypeExt;

    fn plan_header(minexec: u16, records: u16) -> Vec<u8> {
        let mut bytes = super::PLAN_MAGIC.to_vec();
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&minexec.to_be_bytes());
        bytes.extend_from_slice(&0_u16.to_be_bytes());
        bytes.extend_from_slice(&records.to_be_bytes());
        bytes
    }
    fn tls_plan_records(id: [u8; 16]) -> Vec<u8> {
        let mut bytes = plan_header(0, 2);
        bytes.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        bytes.extend_from_slice(&id);
        bytes.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x06, 0x01]);
        bytes
    }
    fn quic_plan_records(id: [u8; 16]) -> Vec<u8> {
        let mut bytes = plan_header(10, 3);
        bytes.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        bytes.extend_from_slice(&id);
        bytes.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x11, 0x02]);
        bytes.extend_from_slice(&[0x01, 0x0f, 0x00, 0x01, 0x01]);
        bytes
    }
    fn quic_deny_plan_records(id: [u8; 16]) -> Vec<u8> {
        let mut bytes = plan_header(11, 3);
        bytes.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        bytes.extend_from_slice(&id);
        bytes.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x11, 0x02]);
        bytes.extend_from_slice(&[0x01, 0x10, 0x00, 0x01, 0x01]);
        bytes
    }
    fn r2o_quic_clearance_plan_records(id: [u8; 16]) -> Vec<u8> {
        let mut bytes = plan_header(10, 4);
        bytes.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        bytes.extend_from_slice(&id);
        bytes.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x11, 0x02]);
        bytes.extend_from_slice(&[0x00, 0x10, 0x00, 0x12, 0x00, 0x01]);
        bytes.extend_from_slice(&[0; 16]);
        bytes.extend_from_slice(&[0x01, 0x01, 0x00, 0x0a, 0x00, 0x01, 0x00, 0x00]);
        bytes.extend_from_slice(&[0x01, 0x00, 0, 0, 0, 0]);
        bytes
    }

    fn r2o_quic_udp_length_plan_records(id: [u8; 16]) -> Vec<u8> {
        let mut bytes = plan_header(9, 3);
        bytes.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        bytes.extend_from_slice(&id);
        bytes.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x11, 0x02]);
        bytes.extend_from_slice(&[0x01, 0x0e, 0x00, 0x02, 0, 100]);
        bytes
    }
    use r2o_core::control::{
        self, Ack, COMMAND_ARM_SHAPE, COMMAND_CLEAR, COMMAND_DEL_ADDR, COMMAND_DEL_BYPASS,
        COMMAND_DEL_NAME, COMMAND_DEL_NAME_PROBE, COMMAND_DEL_SUFFIX, COMMAND_SET_ADDR,
        COMMAND_SET_BYPASS, COMMAND_SET_NAME, COMMAND_SET_NAME_BOUND, COMMAND_SET_NAME_PROBE,
        COMMAND_SET_SUFFIX, EVENT_CLIENT_SHAPE, EVENT_HELLO, EVENT_LEGACY_SHAPE, Frame,
        SHAPE_ECH_TCP, SHAPE_GRANDFATHER, SHAPE_HTTP, SHAPE_LEGACY, SHAPE_MODERN, SHAPE_QUIC,
        SHAPE_VOICE, encode_delete_addr, encode_set_addr, encode_set_voice_addr,
        encode_set_voice_addr_probe,
    };
    use std::net::{IpAddr, Ipv4Addr};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    #[test]
    fn control_socket_is_private_to_its_owner() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("r2o-control-perms-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("control.sock");
        let server = ControlServer::open(&path, u16::MAX as u32).unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        let mode = metadata.permissions().mode() & 0o777;
        drop(server);
        // Доступ задаёт umask. Проверяем
        // только, что владелец может пользоваться сокетом и это сокет.
        assert!(metadata.file_type().is_socket());
        assert_ne!(mode & 0o600, 0, "owner must be able to use the socket");
        assert!(!path.exists(), "server should remove its socket on drop");
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn control_open_unlinks_existing_regular_file_like_c() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("r2o-control-unlink-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("control.sock");
        std::fs::write(&path, b"stale").unwrap();
        let server = ControlServer::open(&path, u16::MAX as u32).unwrap();
        assert!(std::fs::metadata(&path).unwrap().file_type().is_socket());
        drop(server);
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn control_server_accepts_reconnect_pending_after_previous_peer_closes() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "r2o-control-reconnect-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("control.sock");
        let mut server = ControlServer::open(&path, u16::MAX as u32).unwrap();
        let mut previous = UnixStream::connect(&path).unwrap();
        previous
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        assert!(server.poll().unwrap().is_empty());
        assert_eq!(
            control::read_frame(&mut previous).unwrap().kind,
            control::EVENT_PROTOCOL
        );

        drop(previous);
        let mut reconnected = UnixStream::connect(&path).unwrap();
        reconnected
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        assert!(server.poll().unwrap().is_empty());
        assert!(
            !server.is_connected(),
            "the disconnect must be visible before accepting its reconnect"
        );

        assert!(server.poll().unwrap().is_empty());

        assert!(server.is_connected(), "the queued reconnect was discarded");
        assert_eq!(
            control::read_frame(&mut reconnected).unwrap().kind,
            control::EVENT_PROTOCOL
        );

        drop(reconnected);
        drop(server);
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn arm_shape_serves_cached_client_hello_of_older_target() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "r2o-control-shape-cache-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("control.sock");
        let mut server = ControlServer::open(&path, u16::MAX as u32).unwrap();

        let first = crate::capture::tcp_hello_from_packet(&tcp_tls_packet("first.example"))
            .unwrap()
            .shape_event_body()
            .unwrap();
        let second = crate::capture::tcp_hello_from_packet(&tcp_tls_packet("second.example"))
            .unwrap()
            .shape_event_body()
            .unwrap();
        server.observe_client_shape(&first, None).unwrap();
        server.observe_client_shape(&second, None).unwrap();

        let name = b"first.example";
        let mut body = vec![name.len() as u8];
        body.extend_from_slice(name);
        body.extend_from_slice(&[6, 4]);
        let (ack, cached) = server.arm_client_shape(&Frame {
            kind: COMMAND_ARM_SHAPE,
            body,
        });
        assert!(ack.ok);
        assert_eq!(
            cached.as_ref().map(|(kind, body)| (*kind, body.as_slice())),
            Some((EVENT_CLIENT_SHAPE, first.as_slice())),
            "снимок старой цели должен отдаваться из кэша, а не теряться"
        );

        drop(server);
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn tcp_discovery_sends_the_exact_snapshot_once_before_the_signal() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "r2o-control-suspect-shape-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("control.sock");
        let mut server = ControlServer::open(&path, u16::MAX as u32).unwrap();
        let mut client = UnixStream::connect(&path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        assert!(server.poll().unwrap().is_empty());
        assert_eq!(
            control::read_frame(&mut client).unwrap().kind,
            control::EVENT_PROTOCOL
        );

        let mut packet = tcp_tls_packet("shared.example");
        let first = crate::capture::tcp_hello_from_packet(&packet).unwrap();
        packet[19] += 1;
        let second = crate::capture::tcp_hello_from_packet(&packet).unwrap();
        for (hello, generation) in [(&first, 1), (&second, 2)] {
            assert!(
                server
                    .observe_client_shape(&hello.shape_event_body().unwrap(), Some(generation))
                    .unwrap()
                    .is_none()
            );
        }
        let signal_kind = control::EVENT_R2O_TCP_REPEAT;
        let signal = |hello: &crate::capture::TcpHello| {
            control::R2oTcpRepeatEvent {
                key: hello.key.wire_key(),
                client_is_low: true,
                planned: false,
            }
            .event_body()
            .unwrap()
        };
        let first_signal = signal(&first);
        server
            .send_tcp_discovery_event(signal_kind, &first_signal, 3)
            .unwrap();
        assert_eq!(control::read_frame(&mut client).unwrap().kind, signal_kind);
        server
            .send_tcp_discovery_event(signal_kind, &first_signal, 1)
            .unwrap();
        let snapshot = control::read_frame(&mut client).unwrap();
        assert_eq!(snapshot.kind, control::EVENT_R2O_TCP_SUSPECT_SHAPE);
        assert_eq!(snapshot.body, first.shape_event_body().unwrap());
        assert_eq!(control::read_frame(&mut client).unwrap().body, first_signal);

        server
            .observe_client_shape(&first.shape_event_body().unwrap(), Some(1))
            .unwrap();
        server
            .send_tcp_discovery_event(signal_kind, &first_signal, 1)
            .unwrap();
        assert_eq!(control::read_frame(&mut client).unwrap().kind, signal_kind);

        let second_signal = signal(&second);
        server.output_bytes = super::MAX_CONTROL_OUTPUT - 100;
        let drops = server.dropped_events();
        server
            .send_tcp_discovery_event(signal_kind, &second_signal, 2)
            .unwrap();
        assert_eq!(control::read_frame(&mut client).unwrap().kind, signal_kind);
        assert_eq!(server.dropped_events(), drops);
        server.output_bytes = 0;
        server
            .send_tcp_discovery_event(signal_kind, &second_signal, 2)
            .unwrap();
        let snapshot = control::read_frame(&mut client).unwrap();
        assert_eq!(snapshot.kind, control::EVENT_R2O_TCP_SUSPECT_SHAPE);
        assert_eq!(snapshot.body, second.shape_event_body().unwrap());
        assert_eq!(control::read_frame(&mut client).unwrap().kind, signal_kind);

        drop(server);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn no_sni_shape_cache_and_armed_capture_require_exact_endpoint() {
        for endpoint in [
            "198.51.100.2:443",
            "[2001:db8::2]:8443",
            "192.0.1.2:443",
            "[2001:db7::2]:8443",
        ] {
            let endpoint = endpoint.parse::<std::net::SocketAddr>().unwrap();
            let family = super::Address::new(endpoint.ip()).family();
            let request = endpoint.to_string().into_bytes();
            let shape = |server| {
                let body =
                    crate::capture::tcp_hello_from_packet(&no_sni_tls_packet(server, 40_000))
                        .unwrap()
                        .shape_event_body()
                        .unwrap();
                let event = control::decode_client_shape(&Frame {
                    kind: EVENT_CLIENT_SHAPE,
                    body: body.clone(),
                })
                .unwrap();
                (event, body)
            };
            let other = std::net::SocketAddr::new(endpoint.ip(), endpoint.port() + 1);
            let (wanted, wanted_body) = shape(endpoint);
            let (foreign, foreign_body) = shape(other);
            let mut cache = std::collections::VecDeque::new();
            let mut armed = Some(request.clone());
            assert!(
                super::remember_client_shape(
                    &mut cache,
                    &mut armed,
                    &foreign,
                    &foreign_body,
                    false,
                    None
                )
                .is_none()
            );
            assert_eq!(armed.as_ref(), Some(&request));
            assert!(super::take_cached_client_shape(&mut cache, family, &request, false).is_none());
            assert_eq!(
                super::remember_client_shape(
                    &mut cache,
                    &mut armed,
                    &wanted,
                    &wanted_body,
                    false,
                    None
                ),
                Some(wanted_body.clone())
            );
            assert!(armed.is_none());
            let packet = no_sni_tls_packet(endpoint, 40_000);
            let client = std::net::SocketAddr::new(
                super::PacketView::parse(&packet).unwrap().src.into(),
                40_000,
            )
            .to_string();
            assert!(
                super::take_cached_client_shape(&mut cache, family, client.as_bytes(), false)
                    .is_none()
            );
            assert_eq!(
                cache.len(),
                2,
                "снимки без SNI разных серверных портов независимы"
            );
            assert_eq!(
                super::take_cached_client_shape(&mut cache, family, &request, false),
                Some(wanted_body)
            );
            assert_eq!(
                super::take_cached_client_shape(
                    &mut cache,
                    family,
                    other.to_string().as_bytes(),
                    false
                ),
                Some(foreign_body)
            );
            assert!(
                super::take_cached_client_shape(
                    &mut cache,
                    if family == 4 { 6 } else { 4 },
                    &request,
                    false
                )
                .is_none()
            );
            assert!(
                super::take_cached_client_shape(&mut cache, family, b"other.example", false)
                    .is_none()
            );
            let other_address = if family == 4 {
                "198.51.100.3"
            } else {
                "2001:db8::3"
            }
            .parse()
            .unwrap();
            let other_server = std::net::SocketAddr::new(other_address, endpoint.port());
            assert!(
                super::take_cached_client_shape(
                    &mut cache,
                    family,
                    other_server.to_string().as_bytes(),
                    false
                )
                .is_none()
            );

            let mut newer = wanted;
            let client_port_at = if newer.key[33..35] == 40_000_u16.to_be_bytes() {
                33
            } else {
                35
            };
            newer.key[client_port_at..client_port_at + 2]
                .copy_from_slice(&40_001_u16.to_be_bytes());
            newer.tcp_has_timestamp = Some(true);
            let newer_body = newer.event_body().unwrap();
            assert!(
                super::remember_client_shape(
                    &mut cache,
                    &mut armed,
                    &newer,
                    &newer_body,
                    false,
                    None
                )
                .is_none()
            );
            assert_eq!(
                super::take_cached_client_shape(&mut cache, family, &request, false),
                Some(newer_body),
                "адресный запрос получает свежий снимок другого соединения"
            );
        }

        let body = crate::capture::tcp_hello_from_packet(&tcp_tls_packet("named.example"))
            .unwrap()
            .shape_event_body()
            .unwrap();
        let named = control::decode_client_shape(&Frame {
            kind: EVENT_CLIENT_SHAPE,
            body: body.clone(),
        })
        .unwrap();
        let mut cache = std::collections::VecDeque::new();
        let mut armed = Some(b"198.51.100.2:443".to_vec());
        assert!(
            super::remember_client_shape(&mut cache, &mut armed, &named, &body, false, None)
                .is_none()
        );
        assert!(armed.is_some());
        assert!(
            super::take_cached_client_shape(&mut cache, 4, b"198.51.100.2:443", false).is_none()
        );
        assert_eq!(
            super::take_cached_client_shape(&mut cache, 4, b"NAMED.example", false),
            Some(body)
        );
    }

    #[test]
    fn shape_slots_совпадают_с_c_и_независимы() {
        assert_eq!(super::slot_of(6), 0);
        assert_eq!(super::slot_of(17), 1);
        assert_eq!(super::slot_of(0), 0);
        assert_eq!(super::shape_slot(6, 4), 0);
        assert_eq!(super::shape_slot(17, 4), 1);
        assert_eq!(super::shape_slot(6, 6), 2);
        assert_eq!(super::shape_slot(17, 6), 3);

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "r2o-control-shape-slots-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("control.sock");
        let mut server = ControlServer::open(&path, u16::MAX as u32).unwrap();

        for (transport, family, name) in [
            (6_u8, 4_u8, b"tcp4".as_slice()),
            (17, 4, b"udp4".as_slice()),
            (6, 6, b"tcp6".as_slice()),
            (17, 6, b"udp6".as_slice()),
        ] {
            let mut body = vec![name.len() as u8];
            body.extend_from_slice(name);
            body.extend_from_slice(&[transport, family]);
            let (ack, cached) = server.arm_client_shape(&Frame {
                kind: COMMAND_ARM_SHAPE,
                body,
            });
            assert!(ack.ok, "ARM_SHAPE {transport}/{family}");
            assert!(cached.is_none());
        }
        assert_eq!(server.armed_shapes[0].as_deref(), Some(b"tcp4".as_slice()));
        assert_eq!(server.armed_shapes[1].as_deref(), Some(b"udp4".as_slice()));
        assert_eq!(server.armed_shapes[2].as_deref(), Some(b"tcp6".as_slice()));
        assert_eq!(server.armed_shapes[3].as_deref(), Some(b"udp6".as_slice()));

        server.record_shape_tcp_options(4, &[2, 4, 1, 1]);
        server.record_shape_tcp_options(6, &[2, 4, 8, 10]);
        assert_eq!(
            server.shape_tcp_options[0].as_deref(),
            Some(&[2, 4, 1, 1][..])
        );
        assert!(server.shape_tcp_options[1].is_none());
        assert_eq!(
            server.shape_tcp_options[2].as_deref(),
            Some(&[2, 4, 8, 10][..])
        );
        assert!(server.shape_tcp_options[3].is_none());

        drop(server);
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn arm_shape_serves_quic_snapshot_and_empty_name_is_wildcard() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "r2o-control-quic-shape-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("control.sock");
        let mut server = ControlServer::open(&path, u16::MAX as u32).unwrap();
        let packet = udp_packet(
            include_bytes!("../../r2o-core/tests/fixtures/quic_v1_initial.bin"),
            443,
        );
        let hello = crate::capture::quic_hello_from_packet(&packet).unwrap();
        assert!(!hello.host.is_empty());
        assert!(hello.snapshot.is_some());

        // ARM_SHAPE 17 с точным именем: снимка ещё нет — только взвод.
        let mut arm = vec![hello.host.len() as u8];
        arm.extend_from_slice(&hello.host);
        arm.extend_from_slice(&[17, 4]);
        let (ack, cached) = server.arm_client_shape(&Frame {
            kind: COMMAND_ARM_SHAPE,
            body: arm,
        });
        assert!(ack.ok);
        assert!(cached.is_none());

        // v48: обычный EVENT_HELLO уже уходит вызывающим, дубля нет.
        assert!(server.observe_quic_hello(&hello).is_none());

        // Пустое имя — wildcard: снимок отдаётся из кэша сразу.
        let (ack, cached) = server.arm_client_shape(&Frame {
            kind: COMMAND_ARM_SHAPE,
            body: vec![0, 17, 4],
        });
        assert!(ack.ok);
        let (kind, body) = cached.expect("снимок QUIC должен быть в кэше");
        assert_eq!(kind, EVENT_HELLO);
        assert_eq!(Some(body), hello.event_body());

        // v22: C-контроллер ждёт EV_SHAPE с QSN-пачкой и ключом transport=17.
        let path22 = directory.join("control22.sock");
        let mut server22 = ControlServer::open_with_profile(
            &path22,
            u16::MAX as u32,
            control::WireProfile::V22,
            control::RELEASE_ID,
        )
        .unwrap();
        let (ack, cached) = server22.arm_client_shape(&Frame {
            kind: COMMAND_ARM_SHAPE,
            body: vec![0, 17, 4],
        });
        assert!(ack.ok);
        assert!(cached.is_none());
        let (kind, body) = server22
            .observe_quic_hello(&hello)
            .expect("взведённый ARM_SHAPE 17 должен отдать снимок");
        assert_eq!(kind, EVENT_LEGACY_SHAPE);
        let mut expected = vec![0; control::KEY_LEN];
        expected[0] = hello.key[0];
        expected[control::KEY_LEN - 1] = 17;
        expected.extend_from_slice(hello.snapshot.as_ref().unwrap());
        assert_eq!(body, expected);

        drop(server);
        drop(server22);
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn control_server_counts_each_event_without_connected_peer_as_dropped() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "r2o-control-disconnected-event-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("control.sock");
        let mut server = ControlServer::open(&path, u16::MAX as u32).unwrap();
        let body = [1, 2, 3, 4];

        server.send_event(EVENT_HELLO, &body).unwrap();
        assert!(!server.try_send_event(EVENT_HELLO, &body).unwrap());

        assert_eq!(server.dropped_events(), 2);
        if let Some(output) = std::env::var_os("R2O_CONTROL_DROPPED_DIFF_OUTPUT") {
            std::fs::write(output, "control_dropped=2\n").unwrap();
        }
        drop(server);
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn control_server_sends_a_tls_hello_event_to_connected_controller() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("r2o-control-event-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("control.sock");
        let mut server = ControlServer::open(&path, u16::MAX as u32).unwrap();
        let mut client = UnixStream::connect(&path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        assert!(server.poll().unwrap().is_empty());
        assert!(server.is_connected());
        let greeting = control::read_frame(&mut client).unwrap();
        assert_eq!(greeting.kind, control::EVENT_PROTOCOL);

        let mut body = vec![0; control::KEY_LEN + 1 + b"example.test".len()];
        body[0] = 4;
        body[control::KEY_LEN] = b"example.test".len() as u8;
        body[control::KEY_LEN + 1..].copy_from_slice(b"example.test");
        server.send_event(EVENT_HELLO, &body).unwrap();
        let event = control::read_frame(&mut client).unwrap();
        assert_eq!(event.kind, EVENT_HELLO);
        assert_eq!(event.body, body);

        drop(client);
        drop(server);
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn v22_control_server_greets_with_profile_release_and_raw_bound_ack() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("r2o-control-v22-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("control.sock");
        let mut server =
            ControlServer::open_with_profile(&path, 1500, control::WireProfile::V22, "dev")
                .unwrap();
        let mut client = UnixStream::connect(&path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        assert!(server.poll().unwrap().is_empty());
        let greeting =
            control::decode_greeting(&control::read_frame(&mut client).unwrap()).unwrap();
        assert_eq!(greeting.version, control::PROTOCOL_VERSION_V22);
        assert_eq!(greeting.release_id, "dev");
        assert_eq!(greeting.send_maxlen, 1500);

        let binding = control::BindingContext {
            generation: 0x0102_0304_0506_0708,
            kind: 1,
            family: 4,
            shape: SHAPE_HTTP,
            temporary: false,
            epoch: [0x11; 16],
        };
        server
            .send_ack(Ack {
                command: COMMAND_SET_NAME_BOUND,
                ok: true,
                reason: 0,
                trial_id: Some([0x22; 16]),
                area_id: None,
                binding_context: Some(binding),
            })
            .unwrap();
        let frame = control::read_frame(&mut client).unwrap();
        assert_eq!(frame.kind, control::EVENT_ACK);
        assert_eq!(frame.body.len(), control::KEY_LEN + 4 + 16 + 28);
        assert_ne!(
            &frame.body[control::KEY_LEN + 4 + 16..control::KEY_LEN + 4 + 20],
            b"R2BC"
        );
        assert_eq!(
            control::decode_ack(&frame).unwrap().binding_context,
            Some(binding)
        );
        drop(client);
        drop(server);
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn try_send_event_reports_when_the_control_outbox_cannot_retain_an_event() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("r2o-control-retry-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("control.sock");
        let mut server = ControlServer::open(&path, u16::MAX as u32).unwrap();
        assert!(
            !server
                .try_send_event(control::EVENT_R2O_VOICE_RTP_PROOF, &[])
                .unwrap()
        );
        assert_eq!(server.dropped_events(), 1);

        let mut client = UnixStream::connect(&path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        assert!(server.poll().unwrap().is_empty());
        let _greeting = control::read_frame(&mut client).unwrap();
        server.output_bytes = super::MAX_CONTROL_OUTPUT;
        assert!(
            !server
                .try_send_event(control::EVENT_R2O_VOICE_RTP_PROOF, &[])
                .unwrap(),
            "полный outbox должен оставить доказательство на повтор"
        );
        assert_eq!(server.dropped_events(), 2);
        server.output_bytes = 0;
        assert!(
            server
                .try_send_event(control::EVENT_R2O_VOICE_RTP_PROOF, &[])
                .unwrap()
        );
        let event = control::read_frame(&mut client).unwrap();
        assert_eq!(event.kind, control::EVENT_R2O_VOICE_RTP_PROOF);

        drop(client);
        drop(server);
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn метка_discord_передаётся_вместе_с_прежним_подозрением() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "r2o-control-discord-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("control.sock");
        let mut server = ControlServer::open(&path, u16::MAX as u32).unwrap();
        let mut client = UnixStream::connect(&path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        assert!(server.poll().unwrap().is_empty());
        let greeting = control::read_frame(&mut client).unwrap();
        assert_eq!(greeting.kind, control::EVENT_PROTOCOL);
        let mut key = [0; control::KEY_LEN];
        key[0] = 4;
        key[1..5].copy_from_slice(&[192, 0, 2, 1]);
        key[17..21].copy_from_slice(&[198, 51, 100, 1]);
        key[33..35].copy_from_slice(&50_000_u16.to_be_bytes());
        key[35..37].copy_from_slice(&50_004_u16.to_be_bytes());
        key[37] = 17;
        let observation = control::R2oVoiceDiscoveryObservation {
            flow: control::R2oVoiceSuspectEvent {
                key,
                client_is_low: true,
            },
            generation: 1,
            answered: false,
        };
        let suspect_body = observation.flow.event_body().unwrap();
        server.output_bytes = super::MAX_CONTROL_OUTPUT - suspect_body.len() - 6;
        assert!(
            !server
                .try_send_voice_discovery_suspect(&observation)
                .unwrap()
        );
        assert!(server.output.is_empty());
        server.output_bytes = 0;
        assert!(
            server
                .try_send_voice_discovery_suspect(&observation)
                .unwrap()
        );
        let tag_frame = control::read_frame(&mut client).unwrap();
        assert_eq!(
            control::decode_r2o_voice_discovery_observation(&tag_frame),
            Ok(observation)
        );
        let suspect_frame = control::read_frame(&mut client).unwrap();
        assert_eq!(suspect_frame.kind, control::EVENT_R2O_VOICE_SUSPECT);
        assert_eq!(suspect_frame.body, suspect_body);
        assert!(control::translate_event_to_v22(tag_frame.kind, &tag_frame.body).is_empty());

        drop(client);
        drop(server);
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn кадр_предельной_длины_принимается_перед_следующей_командой() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("r2o-max-control-{nonce}.sock"));
        let mut server = super::ControlServer::open(&path, 65535).unwrap();
        let mut client = UnixStream::connect(&path).unwrap();
        let body = vec![0x31; control::FRAME_MAX - 2];
        let mut wire = control::encode_frame(COMMAND_SET_NAME, &body).unwrap();
        wire.extend(control::encode_frame(COMMAND_DEL_NAME, &[0x32; 5]).unwrap());

        client.write_all(&wire[..3]).unwrap();
        assert!(server.poll().unwrap().is_empty());
        client.write_all(&wire[3..]).unwrap();
        let frames = server.poll().unwrap();

        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].kind, COMMAND_SET_NAME);
        assert_eq!(frames[0].body, body);
        assert_eq!(frames[1].kind, COMMAND_DEL_NAME);
        assert_eq!(frames[1].body, [0x32; 5]);
    }

    #[test]
    fn control_server_announces_updated_send_limit_to_connected_controller() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("r2o-control-limit-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("control.sock");
        let mut server = ControlServer::open(&path, 1280).unwrap();
        let mut client = UnixStream::connect(&path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        assert!(server.poll().unwrap().is_empty());
        assert_eq!(
            control::decode_greeting(&control::read_frame(&mut client).unwrap())
                .unwrap()
                .send_maxlen,
            1280
        );

        server.r2o_set_send_maxlen(1500).unwrap();
        assert_eq!(
            control::decode_greeting(&control::read_frame(&mut client).unwrap())
                .unwrap()
                .send_maxlen,
            1500
        );
        drop(client);
        drop(server);
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn exact_name_addr_probe_tables_share_lru_capacity() {
        let address_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        let address_c = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3));
        let mut plans = NamePlans::with_capacity(2);
        assert!(plans.handle(&set_name("a.example")).ok);
        let command =
            encode_set_addr(address_b, SHAPE_MODERN, &tls_plan_records([0x42; 16])).unwrap();
        let frame = control::read_frame(&mut std::io::Cursor::new(command)).unwrap();
        assert!(plans.handle(&frame).ok);
        assert_eq!(plans.r2o_plan_count(), 2);

        // Обращение к имени делает его свежим; старая адресная запись уходит.
        assert!(plans.select(&tcp_tls_packet("a.example")).is_some());
        let command =
            encode_set_addr(address_c, SHAPE_MODERN, &tls_plan_records([0x43; 16])).unwrap();
        let frame = control::read_frame(&mut std::io::Cursor::new(command)).unwrap();
        assert!(plans.handle(&frame).ok);
        assert_eq!(plans.r2o_plan_count(), 2);
        assert!(plans.select(&tcp_tls_packet("a.example")).is_some());
        assert!(!plans.addr_plans.contains_key(&super::AddrPlanKey {
            address: address_b.into(),
            shape: SHAPE_MODERN,
            port: 0,
        }));
        assert!(plans.addr_plans.contains_key(&super::AddrPlanKey {
            address: address_c.into(),
            shape: SHAPE_MODERN,
            port: 0,
        }));
    }

    #[test]
    fn базовая_syn_проба_не_вытесняет_привязку_из_полной_таблицы() {
        let endpoint = "198.51.100.2:443";
        let mut plans = NamePlans::with_capacity(2);
        assert!(plans.handle(&set_name("saved.example")).ok);
        let install = |source_port, id| {
            let command = control::encode_set_name_probe(
                endpoint,
                0,
                4,
                source_port,
                &tls_plan_records([id; 16]),
                [id + 1; 16],
            )
            .unwrap();
            control::read_frame(&mut std::io::Cursor::new(command)).unwrap()
        };
        assert!(plans.handle(&install(50_001, 1)).ok);
        let ack = plans.handle(&install(50_002, 3));
        assert_eq!(
            ack.reason,
            control::ACK_NO_ROOM,
            "SYN-проба вытеснила действующую запись"
        );
        assert!(!ack.ok);
        assert!(plans.select(&tcp_tls_packet("saved.example")).is_some());
        assert_eq!(
            plans
                .find_tcp_endpoint_probe(
                    endpoint
                        .parse::<std::net::SocketAddr>()
                        .unwrap()
                        .ip()
                        .into(),
                    4,
                    SHAPE_MODERN,
                    50_001,
                    443,
                    true,
                )
                .map(|source| source.plan().id),
            Some([1; 16])
        );
    }

    #[test]
    fn name_plan_table_evicts_lru_and_delete_releases_a_slot() {
        let mut plans = NamePlans::with_capacity(2);
        assert!(plans.handle(&set_name("a.example")).ok);
        assert!(plans.handle(&set_name("b.example")).ok);
        assert!(plans.select(&tcp_tls_packet("a.example")).is_some());
        assert!(plans.handle(&set_name("c.example")).ok);
        assert_eq!(plans.r2o_plan_count(), 2);
        assert_eq!(plans.r2o_plan_capacity(), 2);
        assert!(plans.select(&tcp_tls_packet("a.example")).is_some());
        assert!(plans.select(&tcp_tls_packet("b.example")).is_none());
        assert!(plans.select(&tcp_tls_packet("c.example")).is_some());

        let mut delete = vec!["a.example".len() as u8];
        delete.extend_from_slice(b"a.example");
        delete.extend_from_slice(&[6, SHAPE_MODERN, 4]);
        assert!(
            plans
                .handle(&Frame {
                    kind: COMMAND_DEL_NAME,
                    body: delete,
                })
                .ok
        );
        assert!(plans.handle(&set_name("d.example")).ok);
        assert_eq!(plans.r2o_plan_count(), 2);
        assert!(plans.select(&tcp_tls_packet("d.example")).is_some());
        assert!(
            plans
                .handle(&Frame {
                    kind: COMMAND_CLEAR,
                    body: Vec::new(),
                })
                .ok
        );
    }

    #[test]
    fn пакет_вытеснения_учитывает_доступ_и_переустановку() {
        let capacity = super::EXACT_EVICTION_BATCH + 2;
        let mut plans = NamePlans::with_capacity(capacity);
        let address: IpAddr = "192.0.2.1".parse().unwrap();
        let reused_address: IpAddr = "192.0.2.2".parse().unwrap();
        for address in [address, reused_address] {
            let command =
                encode_set_addr(address, SHAPE_MODERN, &tls_plan_records([7; 16])).unwrap();
            assert!(
                plans
                    .handle(&control::read_frame(&mut command.as_slice()).unwrap())
                    .ok
            );
        }
        for i in 0..capacity - 2 {
            assert!(plans.handle(&set_name(&format!("host-{i}.example"))).ok);
        }

        assert!(plans.handle(&set_name("extra-1.example")).ok);
        assert!(
            plans
                .find_target(
                    None,
                    Some(r2o_core::addr::Address::new(address)),
                    4,
                    SHAPE_MODERN,
                    0
                )
                .is_none()
        );
        assert!(!plans.exact_evictions.active.is_empty());

        let has_reused_address = |plans: &NamePlans| {
            plans
                .find_target(None, Some(reused_address.into()), 4, SHAPE_MODERN, 0)
                .is_some()
        };
        assert!(has_reused_address(&plans));
        assert!(plans.select(&tcp_tls_packet("host-0.example")).is_some());
        let delete = control::encode_delete_name("host-1.example", 6, SHAPE_MODERN, 4).unwrap();
        assert!(
            plans
                .handle(&control::read_frame(&mut delete.as_slice()).unwrap())
                .ok
        );
        assert!(plans.handle(&set_name("host-1.example")).ok);

        assert!(plans.handle(&set_name("extra-2.example")).ok);
        assert_eq!(plans.r2o_plan_count(), capacity);
        assert!(has_reused_address(&plans));
        assert!(plans.select(&tcp_tls_packet("host-0.example")).is_some());
        assert!(plans.select(&tcp_tls_packet("host-1.example")).is_some());
        assert!(plans.select(&tcp_tls_packet("host-2.example")).is_none());
        assert!(plans.select(&tcp_tls_packet("host-3.example")).is_some());
    }

    #[test]
    fn пакеты_вытеснения_переиспользуют_буферы_имён() {
        let batch_size = super::EXACT_EVICTION_BATCH;
        let capacity = batch_size + 2;
        let mut plans = NamePlans::with_capacity(capacity);
        for i in 0..=capacity {
            assert!(plans.handle(&set_name(&format!("host-{i:04}.test"))).ok);
        }

        fn buffers(plans: &NamePlans) -> Vec<*const u8> {
            plans
                .exact_evictions
                .entries
                .iter()
                .map(|(_, key)| {
                    let super::ExactVictim::Name(key) = key else {
                        panic!("ожидалась именная привязка");
                    };
                    key.host.as_ptr()
                })
                .collect()
        }
        let first = buffers(&plans);
        assert_eq!(first.len(), batch_size);
        for i in capacity + 1..=capacity + batch_size {
            assert!(plans.handle(&set_name(&format!("host-{i:04}.test"))).ok);
        }
        assert_eq!(buffers(&plans), first);
        assert_eq!(plans.r2o_plan_count(), capacity);
        assert!(plans.select(&tcp_tls_packet("host-0000.test")).is_none());
        assert!(plans.select(&tcp_tls_packet("host-0065.test")).is_some());
        assert!(
            plans
                .handle(&Frame {
                    kind: COMMAND_CLEAR,
                    body: Vec::new()
                })
                .ok
        );
        assert_eq!(plans.exact_evictions.entries.capacity(), 0);
    }

    #[test]
    fn bound_http_set_returns_its_trial_id_and_installed_binding() {
        let host = b"example.test";
        let trial_id = [0xabu8; 16];
        let mut plan = plan_header(11, 2);
        plan.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        plan.extend_from_slice(&[0x11; 16]);
        plan.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x06, r2o_core::plan::PROTO_HTTP]);
        let mut body = vec![host.len() as u8];
        body.extend_from_slice(host);
        body.extend_from_slice(&[SHAPE_HTTP, 4]);
        body.extend_from_slice(&plan);
        body.extend_from_slice(&trial_id);

        let mut plans = NamePlans::default();
        let ack = plans.handle(&Frame {
            kind: COMMAND_SET_NAME_BOUND,
            body,
        });
        assert!(ack.ok, "HTTP plan was rejected: {}", ack.reason);
        assert_eq!(ack.trial_id, Some(trial_id));
        let binding = ack
            .binding_context
            .expect("bound SET returns binding context");
        assert!(binding.is_known());
        assert_eq!(binding.family, 4);
        assert_eq!(binding.shape, SHAPE_HTTP);

        let wire = control::encode_ack_with_identifiers(
            ack.command,
            ack.ok,
            ack.reason,
            ack.trial_id,
            ack.area_id,
            ack.binding_context,
        )
        .unwrap();
        let decoded =
            control::decode_ack(&control::read_frame(&mut std::io::Cursor::new(wire)).unwrap())
                .unwrap();
        assert_eq!(decoded.trial_id, Some(trial_id));
        assert_eq!(decoded.binding_context, Some(binding));

        let failed = plans.handle(&Frame {
            kind: COMMAND_SET_NAME_BOUND,
            body: vec![0],
        });
        assert!(!failed.ok);
        assert_eq!(failed.trial_id, Some([0; 16]));
        assert_eq!(failed.binding_context, Some(Default::default()));
        let wire = control::encode_ack_with_identifiers(
            failed.command,
            failed.ok,
            failed.reason,
            failed.trial_id,
            failed.area_id,
            failed.binding_context,
        )
        .unwrap();
        let decoded =
            control::decode_ack(&control::read_frame(&mut std::io::Cursor::new(wire)).unwrap())
                .unwrap();
        assert_eq!(decoded.trial_id, Some([0; 16]));
        assert_eq!(decoded.binding_context, Some(Default::default()));
    }

    #[test]
    fn name_plan_отклоняется_если_максимальная_посылка_выше_mtu() {
        let mut plans = NamePlans::default();
        let mut frame = set_name("example.test");
        let prefix_len = 1 + "example.test".len() + 2;
        frame.body.truncate(prefix_len);
        frame.body.extend_from_slice(&plan_header(0, 4));
        frame.body.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        frame.body.extend_from_slice(&[0; 16]);
        frame
            .body
            .extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x06, 0x01]);
        frame
            .body
            .extend_from_slice(&[0x00, 0x10, 0x00, 0x06, 0x00, 0x01, b'F', b'A', b'K', b'E']);
        frame
            .body
            .extend_from_slice(&[0x01, 0x01, 0x00, 0x0a, 0x00, 0x01, 0, 0, 1, 0, 0, 0, 0, 0]);
        let plan = Plan::parse_wire(&frame.body[prefix_len..]).unwrap();

        plans.r2o_set_send_maxlen(1);
        assert!(!plans.handle(&frame).ok);
        plans.r2o_set_send_maxlen(1500);
        let ack = plans.handle(&frame);
        assert!(ack.ok, "reason={} max_emit={}", ack.reason, plan.max_emit());
        assert!(plans.handle(&frame).ok);
        assert!(plans.cached_plan_wire(&frame.body[prefix_len..]).is_some());

        plans.r2o_set_send_maxlen(1);
        let ack = plans.handle(&frame);
        assert!(!ack.ok);
        assert_eq!(ack.reason, control::ACK_BAD_PLAN);
        plans.r2o_set_send_maxlen(1500);

        // Тот же план не подходит для другой формы.
        frame.body[prefix_len - 2] = SHAPE_QUIC;
        let ack = plans.handle(&frame);
        assert!(!ack.ok);
        assert_eq!(ack.reason, control::ACK_BAD_PLAN);
        assert_eq!(plans.r2o_plan_count(), 1);
        assert!(
            plans
                .handle(&Frame {
                    kind: COMMAND_CLEAR,
                    body: Vec::new()
                })
                .ok
        );
        assert!(
            plans
                .recent_wire_plans
                .iter()
                .all(|entry| entry.wire.capacity() == 0)
        );
    }

    #[test]
    fn name_plan_rejects_ipid_zero_poison_like_plan_fits() {
        let host = "ipid-zero.test";
        let mut body = vec![host.len() as u8];
        body.extend_from_slice(host.as_bytes());
        body.extend_from_slice(&[SHAPE_MODERN, 4]);
        body.extend_from_slice(&plan_header(0, 3));
        body.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        body.extend_from_slice(&[0; 16]);
        body.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x06, 0x01]);
        // POISON: id=1, ttl=64, flags=POISON_IPID_ZERO, seq_shift=0.
        body.extend_from_slice(&[0x00, 0x11, 0x00, 0x08, 0x00, 0x01, 0x40, 0x04]);
        body.extend_from_slice(&[0, 0, 0, 0]);

        let mut plans = NamePlans::default();
        let ack = plans.handle(&Frame {
            kind: COMMAND_SET_NAME,
            body,
        });
        assert_eq!(ack.reason, control::ACK_BAD_PLAN);
        assert!(!ack.ok);
        assert_eq!(plans.plans.len(), 0);
    }

    #[test]
    fn set_addr_accepts_measured_shapes_and_rejects_unmeasured() {
        let address = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        let mut plans = NamePlans::default();
        let command = encode_set_addr(address, SHAPE_ECH_TCP, &tls_plan_records([0x66; 16]))
            .expect("ECH_TCP — измеренная форма адресной привязки");
        let frame = control::read_frame(&mut std::io::Cursor::new(command)).unwrap();
        assert!(plans.handle(&frame).ok);

        for shape in [0_u8, 4, 7] {
            let mut body = vec![4];
            body.extend_from_slice(&[198, 51, 100, 2]);
            body.extend_from_slice(&[0; 12]);
            body.push(shape);
            body.push(0); // заведомо негодный план: отказ должен прийти раньше разбора
            let ack = plans.handle(&Frame {
                kind: COMMAND_SET_ADDR,
                body,
            });
            assert!(!ack.ok, "shape {shape} не должен приниматься");
            assert_eq!(ack.reason, control::ACK_BAD_ARGS);
        }
    }

    #[test]
    fn адресные_планы_разделены_по_форме_и_удаляются_точечно() {
        let address = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        let mut plans = NamePlans::default();
        for (shape, id) in [(SHAPE_MODERN, [0x31; 16]), (SHAPE_LEGACY, [0x42; 16])] {
            let command = encode_set_addr(address, shape, &tls_plan_records(id)).unwrap();
            let frame = control::read_frame(&mut std::io::Cursor::new(command)).unwrap();
            assert!(plans.handle(&frame).ok);
        }
        assert_eq!(plans.addr_plans.len(), 2);

        let delete = encode_delete_addr(address, SHAPE_MODERN).unwrap();
        let delete = control::read_frame(&mut std::io::Cursor::new(delete)).unwrap();
        assert_eq!(delete.kind, COMMAND_DEL_ADDR);
        assert!(plans.handle(&delete).ok);
        assert_eq!(plans.addr_plans.len(), 1);
        assert!(plans.addr_plans.contains_key(&super::AddrPlanKey {
            address: address.into(),
            shape: SHAPE_LEGACY,
            port: 0,
        }));

        let mut malformed = delete;
        malformed.kind = COMMAND_SET_ADDR;
        malformed.body[5] = 1;
        malformed
            .body
            .extend_from_slice(&tls_plan_records([0x53; 16]));
        assert_eq!(plans.handle(&malformed).reason, control::ACK_BAD_ARGS);
    }

    #[test]
    fn адресный_tls_план_работает_без_sni_и_не_подменяет_форму_имени() {
        let address = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        let mut plans = NamePlans::default();
        let command =
            encode_set_addr(address, SHAPE_MODERN, &tls_plan_records([0x61; 16])).unwrap();
        let frame = control::read_frame(&mut std::io::Cursor::new(command)).unwrap();
        assert!(plans.handle(&frame).ok);

        assert_eq!(
            plans.select(&tcp_tls_packet("")).map(|plan| plan.id),
            Some([0x61; 16])
        );

        let mut mismatched_name = set_name("example.test");
        mismatched_name.body[1 + b"example.test".len()] = SHAPE_LEGACY;
        assert!(plans.handle(&mismatched_name).ok);
        assert!(plans.select(&tcp_tls_packet("example.test")).is_none());
        assert!(plans.select(&tcp_tls_packet("other.test")).is_some());
    }

    #[test]
    fn дедушкина_именная_привязка_совпадает_с_любой_tls_формой() {
        let mut plans = NamePlans::default();
        let mut command = set_name("example.test");
        command.body[1 + b"example.test".len()] = SHAPE_GRANDFATHER;
        assert!(plans.handle(&command).ok);

        let modern = tcp_tls_packet("example.test");
        let mut legacy = modern.clone();
        let versions = [0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04];
        let versions_offset = legacy
            .windows(versions.len())
            .position(|window| window == versions)
            .unwrap();
        legacy[versions_offset + versions.len() - 1] = 0x03;
        for packet in [modern.clone(), legacy] {
            assert_eq!(plans.select(&packet).map(|plan| plan.id), Some([0; 16]));
        }
        let applied = plans.applied_event_for_packet(&modern, 57).unwrap();
        assert_eq!(applied.binding.shape, SHAPE_GRANDFATHER);

        let delete = control::read_frame(&mut std::io::Cursor::new(
            r2o_core::control::encode_delete_name("example.test", 6, SHAPE_GRANDFATHER, 4).unwrap(),
        ))
        .unwrap();
        assert!(plans.handle(&delete).ok);
        assert!(plans.select(&modern).is_none());
    }

    #[test]
    fn событие_применения_сохраняет_привязку_именного_tls_плана() {
        let mut plans = NamePlans::default();
        assert!(plans.handle(&set_name("example.test")).ok);
        let packet = tcp_tls_packet("example.test");

        let event = plans.applied_event_for_packet(&packet, 55).unwrap();

        assert_eq!(event.plan_id, [0; 16]);
        assert_eq!(event.execution_id, 55);
        assert_eq!(event.binding.kind, 1);
        assert_eq!(event.binding.family, 4);
        assert_eq!(event.binding.shape, SHAPE_MODERN);
        assert!(!event.binding.temporary);
    }

    #[test]
    fn событие_применения_сохраняет_привязку_именного_quic_плана() {
        let mut plans = NamePlans::default();
        assert!(plans.handle(&set_quic_name("example.com")).ok);
        let packet = udp_packet(
            include_bytes!("../../r2o-core/tests/fixtures/quic_v1_initial.bin"),
            443,
        );

        let event = plans.applied_event_for_packet(&packet, 56).unwrap();

        assert_eq!(event.execution_id, 56);
        assert_eq!(event.binding.kind, 2);
        assert_eq!(event.binding.family, 4);
        assert_eq!(event.binding.shape, SHAPE_QUIC);
        assert!(!event.binding.temporary);
    }

    #[test]
    fn адресный_quic_план_проверяет_initial_и_возвращает_контекст() {
        use crate::netlink::R2O_NF_INET_POST_ROUTING;

        let address = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        let name = "unlisted.example";
        let named = set_quic_name(name);
        let plan_records = named.body[3 + name.len()..].to_vec();
        let command = encode_set_addr(address, SHAPE_QUIC, &plan_records).unwrap();
        let frame = control::read_frame(&mut std::io::Cursor::new(command)).unwrap();
        let mut plans = NamePlans::default();
        assert!(plans.handle(&frame).ok);

        let initial = include_bytes!("../../r2o-core/tests/fixtures/quic_v1_initial.bin");
        let packet = udp_packet(initial, 443);
        assert_eq!(plans.select(&packet).map(|plan| plan.qsplit), Some(1));
        let nonstandard_port = udp_packet(initial, 8443);
        assert_eq!(
            plans
                .select_with_quic_host_at_hook(
                    &nonstandard_port,
                    None,
                    Some(R2O_NF_INET_POST_ROUTING),
                )
                .map(|plan| plan.qsplit),
            Some(1)
        );
        assert!(
            plans
                .applied_event_for_packet_at_hook(
                    &nonstandard_port,
                    78,
                    Some(R2O_NF_INET_POST_ROUTING),
                )
                .is_some()
        );
        let applied = plans.applied_event_for_packet(&packet, 77).unwrap();
        assert_eq!(applied.execution_id, 77);
        assert_eq!(applied.binding.kind, 2);
        assert_eq!(applied.binding.shape, SHAPE_QUIC);
        assert_eq!(applied.binding.family, 4);
        assert!(!applied.binding.temporary);

        let mut invalid = packet;
        invalid[28] ^= 1;
        assert!(plans.select(&invalid).is_none());
    }

    #[test]
    fn план_суффикса_наследуется_поддоменом_и_не_совпадает_с_похожим_именем() {
        let suffix = "googlevideo.com";
        let mut body = vec![suffix.len() as u8];
        body.extend_from_slice(suffix.as_bytes());
        body.extend_from_slice(&[SHAPE_MODERN, 4]);
        body.extend_from_slice(&plan_header(0, 2));
        body.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        body.extend_from_slice(&[0x31; 16]);
        body.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x06, 0x01]);
        body.extend_from_slice(&[0xA1; 16]);

        let mut plans = NamePlans::default();
        let ack = plans.handle(&Frame {
            kind: COMMAND_SET_SUFFIX,
            body,
        });
        assert!(ack.ok, "SET_SUFFIX отвергнут: {}", ack.reason);
        assert_eq!(ack.area_id, Some([0xA1; 16]));

        assert_eq!(
            super::super::capture::tcp_hello_from_packet(&tcp_tls_packet("rr-new.googlevideo.com"))
                .unwrap()
                .host,
            Some(b"rr-new.googlevideo.com".to_vec())
        );
        assert_eq!(
            plans
                .select(&tcp_tls_packet("rr-new.googlevideo.com"))
                .map(|plan| plan.id),
            Some([0x31; 16])
        );
        assert!(
            plans
                .select(&tcp_tls_packet("evilgooglevideo.com"))
                .is_none()
        );

        let mut nested = vec![b"video.googlevideo.com".len() as u8];
        nested.extend_from_slice(b"video.googlevideo.com");
        nested.extend_from_slice(&[SHAPE_MODERN, 4]);
        nested.extend_from_slice(&plan_header(0, 2));
        nested.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        nested.extend_from_slice(&[0x42; 16]);
        nested.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x06, 0x01]);
        nested.extend_from_slice(&[0xA2; 16]);
        assert!(
            plans
                .handle(&Frame {
                    kind: COMMAND_SET_SUFFIX,
                    body: nested
                })
                .ok
        );
        assert_eq!(
            plans
                .select(&tcp_tls_packet("rr-new.video.googlevideo.com"))
                .map(|plan| plan.id),
            Some([0x42; 16])
        );

        assert!(plans.handle(&set_name("rr-new.googlevideo.com")).ok);
        assert_eq!(
            plans
                .select(&tcp_tls_packet("rr-new.googlevideo.com"))
                .map(|plan| plan.id),
            Some([0; 16]),
            "точная привязка должна иметь приоритет над suffix-планом"
        );
    }

    #[test]
    fn shape_tcp_options_family_matches_c_and_v22_client_tcp_carries_them() {
        let options = [1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2];
        let hello = super::super::capture::tcp_hello_from_packet(&tcp_tls_packet_with_options(
            "opts.example",
            &options,
        ))
        .unwrap();
        assert_eq!(hello.tcp_options.as_deref(), Some(&options[..]));

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("r2o-control-opts-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("control.sock");
        let mut server = ControlServer::open_with_profile(
            &path,
            u16::MAX as u32,
            control::WireProfile::V22,
            control::RELEASE_ID,
        )
        .unwrap();
        let mut client = UnixStream::connect(&path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        assert!(server.poll().unwrap().is_empty());
        assert_eq!(
            control::read_frame(&mut client).unwrap().kind,
            control::EVENT_PROTOCOL
        );

        // C: без снимка формы — NULL для обоих семейств и негодных семейств.
        assert!(server.shape_tcp_options_family(4).is_none());
        assert!(server.shape_tcp_options_family(6).is_none());
        assert!(server.shape_tcp_options_family(5).is_none());
        server.record_shape_tcp_options(4, &options);
        assert!(
            server.shape_tcp_options_family(4).is_none(),
            "опции без снимка формы не отдаются"
        );

        let shape_body = hello.shape_event_body().unwrap();
        assert!(
            server
                .observe_client_shape(&shape_body, None)
                .unwrap()
                .is_none()
        );
        assert_eq!(server.shape_tcp_options_family(4), Some(&options[..]));
        assert!(server.shape_tcp_options_family(6).is_none());

        server
            .send_event(control::EVENT_CLIENT_SHAPE, &shape_body)
            .unwrap();
        let client_tcp = control::read_frame(&mut client).unwrap();
        assert_eq!(client_tcp.kind, control::EVENT_LEGACY_CLIENT_TCP);
        assert_eq!(
            &client_tcp.body[..control::KEY_LEN],
            &shape_body[..control::KEY_LEN]
        );
        assert_eq!(&client_tcp.body[control::KEY_LEN..], &options);
        let shape = control::read_frame(&mut client).unwrap();
        assert_eq!(shape.kind, control::EVENT_LEGACY_SHAPE);

        drop(client);
        drop(server);
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn tcp_timestamp_option_is_carried_with_captured_client_hello() {
        let no_timestamp =
            super::super::capture::tcp_hello_from_packet(&tcp_tls_packet("no-ts.example")).unwrap();
        assert_eq!(no_timestamp.tcp_has_timestamp, Some(false));
        let no_timestamp_frame = Frame {
            kind: control::EVENT_HELLO,
            body: no_timestamp.event_body(),
        };
        assert_eq!(
            control::decode_hello(&no_timestamp_frame)
                .unwrap()
                .tcp_has_timestamp,
            Some(false)
        );

        let mut with_timestamp = tcp_tls_packet("ts.example");
        let payload = with_timestamp[40..].to_vec();
        with_timestamp.truncate(40);
        with_timestamp.extend_from_slice(&[1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2]);
        with_timestamp[32] = 8 << 4;
        let total_len = with_timestamp.len() + payload.len();
        with_timestamp[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        with_timestamp.extend_from_slice(&payload);

        let with_timestamp = super::super::capture::tcp_hello_from_packet(&with_timestamp).unwrap();
        assert_eq!(with_timestamp.tcp_has_timestamp, Some(true));
        let hello_frame = Frame {
            kind: control::EVENT_HELLO,
            body: with_timestamp.event_body(),
        };
        assert_eq!(
            control::decode_hello(&hello_frame)
                .unwrap()
                .tcp_has_timestamp,
            Some(true)
        );
        let shape_frame = Frame {
            kind: control::EVENT_CLIENT_SHAPE,
            body: with_timestamp.shape_event_body().unwrap(),
        };
        assert_eq!(
            control::decode_client_shape(&shape_frame)
                .unwrap()
                .tcp_has_timestamp,
            Some(true)
        );
    }

    #[test]
    fn исключение_снимает_suffix_только_для_точного_имени_и_удаляется() {
        let suffix = "googlevideo.com";
        let mut suffix_body = vec![suffix.len() as u8];
        suffix_body.extend_from_slice(suffix.as_bytes());
        suffix_body.extend_from_slice(&[SHAPE_MODERN, 4]);
        suffix_body.extend_from_slice(&plan_header(0, 2));
        suffix_body.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        suffix_body.extend_from_slice(&[0x31; 16]);
        suffix_body.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x06, 0x01]);
        suffix_body.extend_from_slice(&[0xA3; 16]);

        let mut plans = NamePlans::default();
        assert!(
            plans
                .handle(&Frame {
                    kind: COMMAND_SET_SUFFIX,
                    body: suffix_body
                })
                .ok
        );
        let name = "failed.googlevideo.com";
        let mut bypass_body = vec![name.len() as u8];
        bypass_body.extend_from_slice(name.as_bytes());
        bypass_body.extend_from_slice(&[6, SHAPE_MODERN, 4]);
        bypass_body.extend_from_slice(&[0xA4; 16]);
        assert!(
            plans
                .handle(&Frame {
                    kind: COMMAND_SET_BYPASS,
                    body: bypass_body.clone()
                })
                .ok
        );

        assert!(plans.select(&tcp_tls_packet(name)).is_none());
        assert_eq!(
            plans
                .select(&tcp_tls_packet("other.googlevideo.com"))
                .map(|plan| plan.id),
            Some([0x31; 16])
        );

        assert!(
            plans
                .handle(&Frame {
                    kind: COMMAND_DEL_BYPASS,
                    body: bypass_body
                })
                .ok
        );
        assert_eq!(
            plans.select(&tcp_tls_packet(name)).map(|plan| plan.id),
            Some([0x31; 16])
        );

        let mut suffix_key = vec![suffix.len() as u8];
        suffix_key.extend_from_slice(suffix.as_bytes());
        suffix_key.extend_from_slice(&[6, SHAPE_MODERN, 4]);
        suffix_key.extend_from_slice(&[0xA5; 16]);
        assert!(
            plans
                .handle(&Frame {
                    kind: COMMAND_DEL_SUFFIX,
                    body: suffix_key
                })
                .ok
        );
        assert!(plans.select(&tcp_tls_packet(name)).is_none());

        let frame = |bytes: Vec<u8>| {
            let mut frame = control::read_frame(&mut bytes.as_slice()).unwrap();
            frame.body.extend_from_slice(&[0xA6; 16]);
            frame
        };
        let install = |suffix: &str, family, id| {
            frame(
                control::encode_set_suffix(
                    suffix,
                    SHAPE_MODERN,
                    family,
                    &tls_plan_records([id; 16]),
                )
                .unwrap(),
            )
        };
        assert!(plans.handle(&install("example", 4, 1)).ok);
        assert!(plans.handle(&install("media.example", 4, 2)).ok);
        assert!(plans.handle(&install("media.example", 6, 3)).ok);
        for index in (0..super::MAX_SUFFIX_PLANS - 3).rev() {
            assert!(
                plans
                    .handle(&install(&format!("other-{index}.test"), 4, 4))
                    .ok
            );
        }
        assert!(!plans.handle(&install("overflow.example", 4, 5)).ok);
        assert!(plans.handle(&install("media.example", 4, 6)).ok);
        let lookup = |plans: &NamePlans, host: &str, family| {
            plans
                .find_in_domain(host.as_bytes(), family, SHAPE_MODERN, 6)
                .map(|source| source.plan().id)
        };
        assert_eq!(lookup(&plans, "leaf.media.example", 4), Some([6; 16]));
        assert_eq!(lookup(&plans, "leaf.media.example", 6), Some([3; 16]));
        assert_eq!(lookup(&plans, "notmedia.example", 4), Some([1; 16]));
        assert_eq!(lookup(&plans, "example.test", 4), None);
        let bypass =
            frame(control::encode_set_bypass("leaf.media.example", 6, SHAPE_MODERN, 4).unwrap());
        assert!(plans.handle(&bypass).ok);
        assert_eq!(lookup(&plans, "leaf.media.example", 4), None);
        assert_eq!(lookup(&plans, "deep.leaf.media.example", 4), Some([6; 16]));
        let delete =
            frame(control::encode_delete_suffix("media.example", 6, SHAPE_MODERN, 4).unwrap());
        assert!(plans.handle(&delete).ok);
        assert_eq!(lookup(&plans, "other.media.example", 4), Some([1; 16]));
        assert_eq!(lookup(&plans, "other.media.example", 6), Some([3; 16]));
    }

    #[test]
    fn identified_area_command_requires_its_id() {
        let ack = NamePlans::default().handle(&Frame {
            kind: COMMAND_SET_BYPASS,
            body: Vec::new(),
        });
        assert!(!ack.ok);
        assert_eq!(ack.reason, control::ACK_BAD_ARGS);
        assert_eq!(ack.area_id, Some([0; 16]));
    }

    #[test]
    fn ctlsrv_command_regression() {
        use std::fmt::Write as _;

        const TLS_PLAN: &[u8] = &[
            b'D', b'2', b'K', b'P', 0, 1, 0, 1, 0, 0, 0, 2, 0x00, 0x02, 0x00, 0x02, 6, 1, 0x01,
            0x00, 0x00, 0x04, 0x00, 0x05, 0x00, 0x00,
        ];
        let host = b"RuTracker.org";
        let mut plans = NamePlans::with_capacity(16);
        let mut output = String::new();
        let mut run = |name: &str, kind: u16, body: Vec<u8>, output: &mut String| {
            let ack = plans.handle(&Frame { kind, body });
            writeln!(output, "{name} ok={}", u8::from(ack.ok)).unwrap();
        };

        let mut https = vec![host.len() as u8];
        https.extend_from_slice(host);
        https.extend_from_slice(&60_u32.to_be_bytes());
        run(
            "https",
            control::COMMAND_SET_HTTPS,
            https.clone(),
            &mut output,
        );
        run(
            "https_bad",
            control::COMMAND_SET_HTTPS,
            https[..https.len() - 1].to_vec(),
            &mut output,
        );
        let mut bad_name = https.clone();
        bad_name[1] = b' ';
        run(
            "https_bad_name",
            control::COMMAND_SET_HTTPS,
            bad_name,
            &mut output,
        );

        let mut set_name = vec![host.len() as u8];
        set_name.extend_from_slice(host);
        set_name.push(1);
        set_name.push(4);
        set_name.extend_from_slice(TLS_PLAN);
        run(
            "set_name",
            control::COMMAND_SET_NAME,
            set_name.clone(),
            &mut output,
        );
        run(
            "set_name_bad_plan",
            control::COMMAND_SET_NAME,
            set_name[..set_name.len() - 1].to_vec(),
            &mut output,
        );

        let mut delete_name = vec![host.len() as u8];
        delete_name.extend_from_slice(host);
        delete_name.extend_from_slice(&[6, 1, 4]);
        run(
            "delete_name",
            control::COMMAND_DEL_NAME,
            delete_name.clone(),
            &mut output,
        );
        run(
            "delete_name_again",
            control::COMMAND_DEL_NAME,
            delete_name,
            &mut output,
        );

        let mut bad_family = set_name;
        bad_family[1 + host.len() + 1] = 5;
        run(
            "set_name_bad_family",
            control::COMMAND_SET_NAME,
            bad_family,
            &mut output,
        );

        if let Ok(path) = std::env::var("R2O_CTLSRV_COMMAND_DIFF_OUTPUT") {
            std::fs::write(path, &output).unwrap();
        }
        assert!(output.contains("set_name ok=1\n"));
        assert!(output.contains("set_name_bad_plan ok=0\n"));
        assert!(output.contains("set_name_bad_family ok=0\n"));
    }

    #[test]
    fn binding_control_regression() {
        use r2o_core::control::{COMMAND_DEL_NAME_BOUND, COMMAND_SET_NAME};
        use std::fmt::Write as _;

        fn hex(bytes: &[u8]) -> String {
            bytes.iter().map(|byte| format!("{byte:02x}")).collect()
        }
        fn send_case(
            output: &mut String,
            label: &str,
            name: &str,
            transport: u8,
            binding: BindingContext,
        ) {
            match r2o_core::control::encode_delete_name_bound(name, transport, binding) {
                Ok(frame) => {
                    writeln!(output, "send {label} rc=0 bytes={}", hex(&frame)).unwrap();
                }
                Err(_) => writeln!(output, "send {label} rc=-1").unwrap(),
            }
        }
        fn read_case(output: &mut String, label: &str, context: &[u8]) {
            match super::read_binding_context(context) {
                Some(binding) => {
                    writeln!(
                        output,
                        "read {label} rc=0 gen={:016x} kind={} family={} shape={} temp={} epoch={}",
                        binding.generation,
                        binding.kind,
                        binding.family,
                        binding.shape,
                        u8::from(binding.temporary),
                        hex(&binding.epoch)
                    )
                    .unwrap();
                }
                None => writeln!(output, "read {label} rc=-1").unwrap(),
            }
        }
        fn binding(
            generation: u64,
            kind: u8,
            family: u8,
            shape: u8,
            temporary: bool,
            epoch: [u8; 16],
        ) -> BindingContext {
            BindingContext {
                generation,
                kind,
                family,
                shape,
                temporary,
                epoch,
            }
        }
        fn delete_body(name: &[u8], transport: u8, binding: &BindingContext) -> Vec<u8> {
            let mut body = Vec::with_capacity(2 + name.len() + 28);
            body.push(name.len() as u8);
            body.extend_from_slice(name);
            body.push(transport);
            body.extend_from_slice(&binding.generation.to_be_bytes());
            body.extend_from_slice(&[
                binding.kind,
                binding.family,
                binding.shape,
                u8::from(binding.temporary),
            ]);
            body.extend_from_slice(&binding.epoch);
            body
        }
        fn install_http(plans: &mut NamePlans) -> BindingContext {
            let host = b"example.test";
            let mut records = plan_header(11, 2);
            records.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
            records.extend_from_slice(&[0x41; 16]);
            records.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x06, 0x04]);
            let mut body = vec![host.len() as u8];
            body.extend_from_slice(host);
            body.extend_from_slice(&[SHAPE_HTTP, 4]);
            body.extend_from_slice(&records);
            let ack = plans.handle(&Frame {
                kind: COMMAND_SET_NAME,
                body,
            });
            assert!(ack.ok, "HTTP SET_NAME должен установиться");
            ack.binding_context.expect("HTTP SET_NAME ACK binding")
        }
        fn delete_context_case(
            output: &mut String,
            label: &str,
            name: &[u8],
            transport: u8,
            mutate: impl FnOnce(&mut [u8; 28]),
        ) {
            let mut plans = NamePlans::with_capacity(16);
            let installed = install_http(&mut plans);
            let mut body = delete_body(name, transport, &installed);
            let start = body.len() - 28;
            let mut context: [u8; 28] = body[start..].try_into().unwrap();
            mutate(&mut context);
            body[start..].copy_from_slice(&context);
            let ack = plans.handle(&Frame {
                kind: COMMAND_DEL_NAME_BOUND,
                body,
            });
            writeln!(
                output,
                "del {label} ok={} live={}",
                u8::from(ack.ok),
                plans.r2o_plan_count()
            )
            .unwrap();
        }
        fn delete_case(
            output: &mut String,
            label: &str,
            name: &[u8],
            transport: u8,
            mutate: impl FnOnce(&mut BindingContext),
            context_delta: i32,
        ) {
            let mut plans = NamePlans::with_capacity(16);
            let installed = install_http(&mut plans);
            assert_eq!(plans.r2o_plan_count(), 1);
            let mut binding = installed;
            mutate(&mut binding);
            let mut body = delete_body(name, transport, &binding);
            if context_delta < 0 {
                body.pop();
            } else if context_delta > 0 {
                body.push(0);
            }
            let ack = plans.handle(&Frame {
                kind: COMMAND_DEL_NAME_BOUND,
                body,
            });
            writeln!(
                output,
                "del {label} ok={} live={}",
                u8::from(ack.ok),
                plans.r2o_plan_count()
            )
            .unwrap();
        }

        let mut output = String::new();
        let epoch_a = [0xAB; 16];
        let epoch_seq: [u8; 16] = std::array::from_fn(|index| index as u8);
        let name255 = "n".repeat(255);
        let name256 = "n".repeat(256);

        // Точные байты кадра и отказы отправителя.
        send_case(
            &mut output,
            "name1_tcp",
            "a",
            6,
            binding(1, 1, 4, 1, false, epoch_a),
        );
        send_case(
            &mut output,
            "name255_udp",
            &name255,
            17,
            binding(0x1122_3344_5566_7788, 1, 6, 13, false, epoch_seq),
        );
        send_case(
            &mut output,
            "name0",
            "",
            6,
            binding(1, 1, 4, 1, false, epoch_a),
        );
        send_case(
            &mut output,
            "name256",
            &name256,
            6,
            binding(1, 1, 4, 1, false, epoch_a),
        );
        send_case(
            &mut output,
            "transport0",
            "a",
            0,
            binding(1, 1, 4, 1, false, epoch_a),
        );
        send_case(
            &mut output,
            "transport5",
            "a",
            5,
            binding(1, 1, 4, 1, false, epoch_a),
        );
        send_case(
            &mut output,
            "generation0",
            "a",
            6,
            binding(0, 1, 4, 1, false, epoch_a),
        );
        send_case(
            &mut output,
            "epoch0",
            "a",
            6,
            binding(1, 1, 4, 1, false, [0; 16]),
        );
        send_case(
            &mut output,
            "kind0",
            "a",
            6,
            binding(1, 0, 4, 1, false, epoch_a),
        );
        send_case(
            &mut output,
            "kind2",
            "a",
            6,
            binding(1, 2, 4, 1, false, epoch_a),
        );
        send_case(
            &mut output,
            "temporary",
            "a",
            6,
            binding(1, 1, 4, 1, true, epoch_a),
        );
        send_case(
            &mut output,
            "family0_shape0",
            "a",
            6,
            binding(1, 1, 0, 0, false, epoch_a),
        );
        send_case(
            &mut output,
            "shape7",
            "a",
            6,
            binding(1, 1, 4, 7, false, epoch_a),
        );
        send_case(
            &mut output,
            "shape14",
            "a",
            6,
            binding(1, 1, 4, 14, false, epoch_a),
        );
        send_case(
            &mut output,
            "generation_max",
            "a",
            6,
            binding(u64::MAX, 1, 6, 13, false, epoch_seq),
        );

        // Длина, поля и границы.
        let mut base = [0_u8; 28];
        base[..8].copy_from_slice(&0x1122_3344_5566_7788_u64.to_be_bytes());
        base[8] = 1;
        base[9] = 4;
        base[10] = 1;
        base[11] = 0;
        base[12..].copy_from_slice(&epoch_seq);
        read_case(&mut output, "len27", &base[..27]);
        read_case(&mut output, "len28_base", &base);
        let mut longer = base.to_vec();
        longer.push(0);
        read_case(&mut output, "len29", &longer);
        for (label, index, value) in [
            ("kind0", 8, 0_u8),
            ("kind4", 8, 4),
            ("kind5", 8, 5),
            ("family0", 9, 0),
            ("family4", 9, 4),
            ("family6", 9, 6),
            ("family5", 9, 5),
            ("family255", 9, 255),
            ("shape0", 10, 0),
            ("shape7", 10, 7),
            ("shape13", 10, 13),
            ("shape14", 10, 14),
            ("shape255", 10, 255),
            ("temp0", 11, 0),
            ("temp1", 11, 1),
            ("temp2", 11, 2),
            ("temp255", 11, 255),
        ] {
            let mut context = base;
            context[index] = value;
            read_case(&mut output, label, &context);
        }
        let mut unknown = base;
        unknown[..8].fill(0);
        read_case(&mut output, "generation0", &unknown);
        let mut no_epoch = base;
        no_epoch[12..].fill(0);
        read_case(&mut output, "epoch0", &no_epoch);

        // Приёмник DEL_NAME_BOUND: ACK и снятие/неснятие записи.
        delete_case(&mut output, "match", b"example.test", 6, |_| {}, 0);
        delete_case(
            &mut output,
            "generation_plus1",
            b"example.test",
            6,
            |binding| binding.generation += 1,
            0,
        );
        delete_case(
            &mut output,
            "generation0",
            b"example.test",
            6,
            |binding| binding.generation = 0,
            0,
        );
        delete_case(
            &mut output,
            "epoch_changed",
            b"example.test",
            6,
            |binding| binding.epoch[15] ^= 1,
            0,
        );
        delete_case(
            &mut output,
            "epoch0",
            b"example.test",
            6,
            |binding| binding.epoch = [0; 16],
            0,
        );
        delete_case(
            &mut output,
            "kind0",
            b"example.test",
            6,
            |binding| binding.kind = 0,
            0,
        );
        delete_case(
            &mut output,
            "kind2",
            b"example.test",
            6,
            |binding| binding.kind = 2,
            0,
        );
        delete_case(
            &mut output,
            "temporary",
            b"example.test",
            6,
            |binding| binding.temporary = true,
            0,
        );
        delete_case(
            &mut output,
            "family0",
            b"example.test",
            6,
            |binding| binding.family = 0,
            0,
        );
        delete_case(
            &mut output,
            "family6",
            b"example.test",
            6,
            |binding| binding.family = 6,
            0,
        );
        delete_case(
            &mut output,
            "shape0",
            b"example.test",
            6,
            |binding| binding.shape = 0,
            0,
        );
        delete_case(
            &mut output,
            "shape13",
            b"example.test",
            6,
            |binding| binding.shape = 13,
            0,
        );
        delete_case(&mut output, "transport17", b"example.test", 17, |_| {}, 0);
        delete_case(&mut output, "name_other", b"other.test", 6, |_| {}, 0);
        delete_case(&mut output, "name_upper", b"EXAMPLE.TEST", 6, |_| {}, 0);
        delete_case(
            &mut output,
            "invalid_kind5",
            b"example.test",
            6,
            |binding| binding.kind = 5,
            0,
        );
        delete_case(
            &mut output,
            "invalid_family5",
            b"example.test",
            6,
            |binding| binding.family = 5,
            0,
        );
        delete_case(
            &mut output,
            "invalid_shape14",
            b"example.test",
            6,
            |binding| binding.shape = 14,
            0,
        );
        delete_context_case(
            &mut output,
            "invalid_temp2",
            b"example.test",
            6,
            |context| context[11] = 2,
        );
        delete_case(
            &mut output,
            "invalid_transport0",
            b"example.test",
            0,
            |_| {},
            0,
        );
        delete_case(&mut output, "invalid_len27", b"example.test", 6, |_| {}, -1);
        delete_case(&mut output, "invalid_len29", b"example.test", 6, |_| {}, 1);
        delete_case(&mut output, "invalid_name0", b"", 6, |_| {}, 0);
        delete_case(
            &mut output,
            "invalid_name256",
            name256.as_bytes(),
            6,
            |_| {},
            0,
        );

        if let Ok(path) = std::env::var("R2O_BINDING_CONTROL_DIFF_OUTPUT") {
            std::fs::write(path, &output).unwrap();
        }
        assert!(output.contains("send name1_tcp rc=0 bytes="));
        assert!(output.contains("read shape14 rc=-1\n"));
        assert!(output.contains("del match ok=1 live=0\n"));
        assert!(output.contains("del generation_plus1 ok=1 live=1\n"));
    }

    #[test]
    fn http80_https_regression() {
        use std::fmt::Write as _;

        let now = Instant::now();
        let mut output = String::new();
        let mut plans = NamePlans::with_capacity(16);

        fn set_https(
            plans: &mut NamePlans,
            label: &str,
            name: &[u8],
            ttl: u32,
            now: Instant,
            output: &mut String,
        ) {
            let mut body = Vec::with_capacity(name.len() + 5);
            body.push(name.len() as u8);
            body.extend_from_slice(name);
            body.extend_from_slice(&ttl.to_be_bytes());
            let (ok, _) = plans.set_https_at(&body, now);
            if label != "filler" && label != "tie_filler" {
                writeln!(output, "set {label} rc={}", if ok { 0 } else { -1 }).unwrap();
            }
        }

        fn has(plans: &NamePlans, label: &str, name: &[u8], at: Instant, output: &mut String) {
            writeln!(
                output,
                "{label}={}",
                u8::from(plans.has_verified_https(name, at))
            )
            .unwrap();
        }

        set_https(
            &mut plans,
            "example",
            b"Example.COM.",
            7200,
            now,
            &mut output,
        );
        has(
            &plans,
            "example_now",
            b"example.com",
            now + Duration::from_nanos(1),
            &mut output,
        );
        has(
            &plans,
            "example_case",
            b"EXAMPLE.com.",
            now + Duration::from_nanos(1),
            &mut output,
        );
        has(
            &plans,
            "example_last",
            b"example.com",
            now + Duration::from_secs(7199),
            &mut output,
        );
        has(
            &plans,
            "example_expired",
            b"example.com",
            now + Duration::from_secs(7200),
            &mut output,
        );

        set_https(
            &mut plans,
            "single_label",
            b"localhost",
            100,
            now,
            &mut output,
        );
        has(
            &plans,
            "single_label",
            b"localhost",
            now + Duration::from_nanos(1),
            &mut output,
        );
        set_https(&mut plans, "numeric", b"1.2.3.4", 100, now, &mut output);
        has(
            &plans,
            "numeric",
            b"1.2.3.4",
            now + Duration::from_nanos(1),
            &mut output,
        );
        set_https(&mut plans, "dash", b"-bad", 100, now, &mut output);
        has(
            &plans,
            "dash",
            b"-bad",
            now + Duration::from_nanos(1),
            &mut output,
        );
        set_https(&mut plans, "empty_label", b"a..b", 100, now, &mut output);
        has(
            &plans,
            "empty_label",
            b"a..b",
            now + Duration::from_nanos(1),
            &mut output,
        );
        set_https(
            &mut plans,
            "invalid_char",
            b"bad_name",
            100,
            now,
            &mut output,
        );
        set_https(&mut plans, "empty", b"", 100, now, &mut output);

        set_https(&mut plans, "gone_first", b"gone", 100, now, &mut output);
        set_https(&mut plans, "gone_remove", b"gone", 0, now, &mut output);
        has(
            &plans,
            "removed",
            b"gone",
            now + Duration::from_nanos(1),
            &mut output,
        );
        set_https(&mut plans, "up_first", b"up", 100, now, &mut output);
        set_https(&mut plans, "up_second", b"up", 1000, now, &mut output);
        has(
            &plans,
            "updated",
            b"up",
            now + Duration::from_secs(500),
            &mut output,
        );

        set_https(
            &mut plans,
            "clamped",
            b"clamped",
            1_000_000_000,
            now,
            &mut output,
        );
        has(
            &plans,
            "clamped_last",
            b"clamped",
            now + Duration::from_secs(604_799),
            &mut output,
        );
        has(
            &plans,
            "clamped_expired",
            b"clamped",
            now + Duration::from_secs(604_800),
            &mut output,
        );

        let mut plans = NamePlans::with_capacity(16);
        for index in 0..256_u32 {
            let name = format!("n{index}");
            set_https(
                &mut plans,
                "filler",
                name.as_bytes(),
                100 + index,
                now,
                &mut output,
            );
        }
        set_https(&mut plans, "overflow", b"overflow", 500, now, &mut output);
        has(
            &plans,
            "n0",
            b"n0",
            now + Duration::from_nanos(1),
            &mut output,
        );
        has(
            &plans,
            "n1",
            b"n1",
            now + Duration::from_nanos(1),
            &mut output,
        );
        has(
            &plans,
            "overflow",
            b"overflow",
            now + Duration::from_nanos(1),
            &mut output,
        );

        set_https(&mut plans, "n5_remove", b"n5", 0, now, &mut output);
        set_https(&mut plans, "late", b"late", 50, now, &mut output);
        set_https(&mut plans, "overflow2", b"overflow2", 600, now, &mut output);
        has(
            &plans,
            "late",
            b"late",
            now + Duration::from_nanos(1),
            &mut output,
        );
        has(
            &plans,
            "overflow2",
            b"overflow2",
            now + Duration::from_nanos(1),
            &mut output,
        );
        has(
            &plans,
            "n1_after",
            b"n1",
            now + Duration::from_nanos(1),
            &mut output,
        );

        let mut plans = NamePlans::with_capacity(16);
        for index in 0..256_u32 {
            let name = format!("e{index}");
            set_https(
                &mut plans,
                "tie_filler",
                name.as_bytes(),
                100,
                now,
                &mut output,
            );
        }
        set_https(
            &mut plans,
            "tie_overflow",
            b"tie-overflow",
            100,
            now,
            &mut output,
        );
        has(
            &plans,
            "tie_e0",
            b"e0",
            now + Duration::from_nanos(1),
            &mut output,
        );
        has(
            &plans,
            "tie_e1",
            b"e1",
            now + Duration::from_nanos(1),
            &mut output,
        );
        has(
            &plans,
            "tie_overflow",
            b"tie-overflow",
            now + Duration::from_nanos(1),
            &mut output,
        );

        if let Ok(path) = std::env::var("R2O_HTTP80_HTTPS_DIFF_OUTPUT") {
            std::fs::write(path, &output).unwrap();
        }
        assert!(output.contains("single_label=1\n"));
        assert!(output.contains("n0=0\n"));
        assert!(output.contains("late=0\n"));
        assert!(output.contains("tie_e0=0\n"));
    }

    #[test]
    fn https_confirmation_reuses_deleted_slot_priority_at_equal_expiry() {
        let mut plans = NamePlans::default();
        let now = Instant::now();
        let set = |plans: &mut NamePlans, host: &str, ttl: u32| {
            let mut body = Vec::with_capacity(host.len() + 5);
            body.push(host.len() as u8);
            body.extend_from_slice(host.as_bytes());
            body.extend_from_slice(&ttl.to_be_bytes());
            assert!(plans.set_https_at(&body, now).0);
        };
        set(&mut plans, "z-first", 100);
        set(&mut plans, "a-second", 100);
        for index in 2..super::MAX_HTTPS_NAMES {
            set(&mut plans, &format!("h{index}"), 100);
        }
        set(&mut plans, "Z-FIRST.", 0);
        set(&mut plans, "y-reused", 100);
        set(&mut plans, "a-overflow", 100);
        assert!(plans.has_verified_https(b"a-second", now));
        assert!(plans.has_verified_https(b"a-overflow", now));
        assert!(!plans.has_verified_https(b"y-reused", now));
    }

    #[test]
    fn set_https_command_accepts_an_exact_name_with_a_bounded_ttl() {
        let mut plans = NamePlans::default();
        let mut body = vec![b"example.test".len() as u8];
        body.extend_from_slice(b"example.test");
        body.extend_from_slice(&21_600_u32.to_be_bytes());

        let ack = plans.handle(&Frame { kind: 0x0090, body });

        assert!(ack.ok, "HTTPS cache command was rejected: {}", ack.reason);
        let now = std::time::Instant::now();
        assert!(plans.has_verified_https(b"EXAMPLE.TEST", now));
        assert!(!plans.has_verified_https(b"sub.example.test", now));
        assert!(!plans.has_verified_https(b"example.test", now + Duration::from_secs(21_601)));

        let mut remove = vec![b"example.test".len() as u8];
        remove.extend_from_slice(b"example.test");
        remove.extend_from_slice(&0_u32.to_be_bytes());
        assert!(
            plans
                .handle(&Frame {
                    kind: control::COMMAND_SET_HTTPS,
                    body: remove,
                })
                .ok
        );
        assert!(!plans.has_verified_https(b"example.test", now));

        // TTL больше семи суток C-датапат обрезает, а не отвергает.
        let mut long = vec![b"long.example.test".len() as u8];
        long.extend_from_slice(b"long.example.test");
        long.extend_from_slice(&u32::MAX.to_be_bytes());
        let ack = plans.handle(&Frame {
            kind: control::COMMAND_SET_HTTPS,
            body: long,
        });
        assert!(ack.ok, "long HTTPS TTL was rejected: {}", ack.reason);
        let now = std::time::Instant::now();
        let bounded = u64::from(control::MAX_HTTPS_TTL_SECONDS);
        assert!(plans.has_verified_https(
            b"long.example.test",
            now + Duration::from_secs(bounded - 60)
        ));
        assert!(!plans.has_verified_https(
            b"long.example.test",
            now + Duration::from_secs(bounded + 60)
        ));
    }

    #[test]
    fn discord_voice_class_plan_matches_only_discord_voice_requests() {
        let mut plans = NamePlans::default();
        let mut body = vec![b"@discord-voice".len() as u8];
        body.extend_from_slice(b"@discord-voice");
        body.extend_from_slice(&[SHAPE_VOICE, 4]);
        body.extend_from_slice(&plan_header(1, 2));
        body.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        body.extend_from_slice(&[0; 16]);
        body.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x11, 0x03]);
        let ack = plans.handle(&Frame {
            kind: COMMAND_SET_NAME,
            body,
        });
        assert!(ack.ok, "@discord-voice plan was rejected: {}", ack.reason);

        let mut discord_stun = vec![0; 20];
        discord_stun[..8].copy_from_slice(&[0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]);
        let mut discord_stun = udp_packet(&discord_stun, 50004);
        assert!(plans.select(&discord_stun).is_some());
        discord_stun[22..24].copy_from_slice(&3478_u16.to_be_bytes());
        assert!(plans.select(&discord_stun).is_none());
    }

    #[test]
    fn generic_addr_probe_accepts_voice_wildcard() {
        let mut plans = NamePlans::default();
        let mut key = [0u8; control::KEY_LEN];
        key[0] = 4;
        key[1..5].copy_from_slice(&[192, 0, 2, 1]);
        key[17..21].copy_from_slice(&[198, 51, 100, 2]);
        key[35..37].copy_from_slice(&3478_u16.to_be_bytes());
        key[37] = 17;
        let trial_id = [0x21; 16];
        let mut plan = plan_header(1, 2);
        plan.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        plan.extend_from_slice(&[0x31; 16]);
        plan.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 17, r2o_core::plan::PROTO_VOICE]);

        let mut body = key.to_vec();
        body.extend_from_slice(&trial_id);
        body.extend_from_slice(&1000_u32.to_be_bytes());
        body.extend_from_slice(&plan);
        let ack = plans.handle(&Frame {
            kind: control::COMMAND_SET_ADDR_PROBE,
            body,
        });
        assert!(ack.ok, "voice wildcard rejected: {}", ack.reason);
        assert_eq!(plans.voice_addr_probes.len(), 1);

        let request = r2o_core::stun::binding_request([7; 12]);
        let packet = udp_packet(&request, 3478);
        assert_eq!(
            plans.select(&packet).map(|selected| selected.id),
            Some([0x31; 16])
        );

        // Чужой trial не снимает запись, но DEL остаётся идемпотентным OK.
        let mut wrong_trial = key.to_vec();
        wrong_trial.extend_from_slice(&[0x22; 16]);
        let ack = plans.handle(&Frame {
            kind: control::COMMAND_DEL_ADDR_PROBE,
            body: wrong_trial,
        });
        assert!(ack.ok);
        assert_eq!(plans.voice_addr_probes.len(), 1);

        let mut delete = key.to_vec();
        delete.extend_from_slice(&trial_id);
        let ack = plans.handle(&Frame {
            kind: control::COMMAND_DEL_ADDR_PROBE,
            body: delete,
        });
        assert!(ack.ok);
        assert!(plans.voice_addr_probes.is_empty());
    }

    #[test]
    fn generic_addr_probe_accepts_any_plan_and_exact_voice() {
        fn key(source_port: u16) -> [u8; control::KEY_LEN] {
            let mut key = [0u8; control::KEY_LEN];
            key[0] = 4;
            key[1..5].copy_from_slice(&[192, 0, 2, 1]);
            key[17..21].copy_from_slice(&[198, 51, 100, 2]);
            key[33..35].copy_from_slice(&source_port.to_be_bytes());
            key[35..37].copy_from_slice(&3478_u16.to_be_bytes());
            key[37] = 17;
            key
        }
        fn plan(id: [u8; 16], proto: u8) -> Vec<u8> {
            let mut plan = plan_header(1, 2);
            plan.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
            plan.extend_from_slice(&id);
            plan.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 17, proto]);
            plan
        }
        let mut plans = NamePlans::default();
        let request = r2o_core::stun::binding_request([7; 12]);

        // Точный voice-порт generic-командой: C хранит его в probes[] и
        // находит как find_addr_probe, так и find_voice_probe.
        let voice_key = key(50_000);
        let voice_trial = [0x24; 16];
        let mut body = voice_key.to_vec();
        body.extend_from_slice(&voice_trial);
        body.extend_from_slice(&1000_u32.to_be_bytes());
        body.extend_from_slice(&plan([0x32; 16], r2o_core::plan::PROTO_VOICE));
        let ack = plans.handle(&Frame {
            kind: control::COMMAND_SET_ADDR_PROBE,
            body,
        });
        assert!(ack.ok, "exact voice rejected: {}", ack.reason);
        assert_eq!(plans.addr_probes.len(), 1);

        let mut packet = udp_packet(&request, 3478);
        packet[20..22].copy_from_slice(&50_000_u16.to_be_bytes());
        let selected = plans.select(&packet).expect("exact voice probe");
        assert_eq!(selected.id, [0x32; 16]);
        assert_eq!(
            plans
                .applied_event_for_packet(&packet, 1)
                .unwrap()
                .binding
                .shape,
            SHAPE_VOICE
        );

        let mut other_port = packet.clone();
        other_port[20..22].copy_from_slice(&50_001_u16.to_be_bytes());
        assert!(plans.select(&other_port).is_none());

        // ANY-план (proto не 2/3) C принимает и отдаёт с shape=0.
        let any_key = key(50_002);
        let mut body = any_key.to_vec();
        body.extend_from_slice(&[0x25; 16]);
        body.extend_from_slice(&1000_u32.to_be_bytes());
        body.extend_from_slice(&plan([0x33; 16], 1));
        let ack = plans.handle(&Frame {
            kind: control::COMMAND_SET_ADDR_PROBE,
            body,
        });
        assert!(ack.ok, "ANY plan rejected: {}", ack.reason);
        assert_eq!(plans.addr_probes.len(), 2);

        let mut any_packet = udp_packet(&request, 3478);
        any_packet[20..22].copy_from_slice(&50_002_u16.to_be_bytes());
        let selected = plans.select(&any_packet).expect("ANY exact probe");
        assert_eq!(selected.id, [0x33; 16]);
        assert_eq!(
            plans
                .applied_event_for_packet(&any_packet, 1)
                .unwrap()
                .binding
                .shape,
            0
        );
        assert_eq!(super::MAX_FLOW_PROBES, 2048);
    }

    #[test]
    fn r2o_обычный_stun_получает_только_адресный_voice_план() {
        let r2o_server = Ipv4Addr::new(198, 51, 100, 2);
        let mut r2o_plan = plan_header(1, 2);
        r2o_plan.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        r2o_plan.extend_from_slice(&[0x25; 16]);
        r2o_plan.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 17, r2o_core::plan::PROTO_VOICE]);
        let command = encode_set_addr(IpAddr::V4(r2o_server), SHAPE_VOICE, &r2o_plan).unwrap();
        let command = control::read_frame(&mut std::io::Cursor::new(command)).unwrap();
        let mut plans = NamePlans::default();
        assert!(plans.handle(&command).ok);

        let request = r2o_core::stun::binding_request([7; 12]);
        let packet = udp_packet(&request, 3478);
        assert_eq!(plans.select(&packet).map(|plan| plan.id), Some([0x25; 16]));
        let applied = plans.applied_event_for_packet(&packet, 9).unwrap();
        assert_eq!(applied.plan_id, [0x25; 16]);
        assert_eq!(applied.binding.shape, SHAPE_VOICE);
        assert!(
            plans
                .select(&udp_packet("обычный UDP".as_bytes(), 3478))
                .is_none()
        );

        let mut other_server = packet;
        other_server[16..20].copy_from_slice(&[203, 0, 113, 5]);
        assert!(plans.select(&other_server).is_none());
    }

    #[test]
    fn временный_voice_план_совпадает_только_с_клиентом_и_точкой_сервера() {
        use std::net::{Ipv4Addr, SocketAddrV4};

        let r2o_client = Ipv4Addr::new(192, 0, 2, 1);
        let r2o_server = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 2), 50_004);
        let r2o_trial_id = [0x71; 16];
        let mut r2o_plan = plan_header(1, 2);
        r2o_plan.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        r2o_plan.extend_from_slice(&[0x23; 16]);
        r2o_plan.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 17, r2o_core::plan::PROTO_VOICE]);
        let r2o_command =
            encode_set_voice_addr_probe(r2o_client, r2o_server, 120_000, &r2o_plan, r2o_trial_id)
                .unwrap();
        let r2o_command = control::read_frame(&mut std::io::Cursor::new(r2o_command)).unwrap();
        let mut plans = NamePlans::default();
        let r2o_ack = plans.handle(&r2o_command);
        assert!(r2o_ack.ok);
        assert_eq!(r2o_ack.trial_id, Some(r2o_trial_id));

        let mut r2o_request = [0; 74];
        r2o_request[..4].copy_from_slice(&[0, 1, 0, 70]);
        r2o_request[4..8].copy_from_slice(&[1, 2, 3, 4]);
        let r2o_packet = udp_packet(&r2o_request, r2o_server.port());
        let r2o_selected = plans.select(&r2o_packet).unwrap();
        assert_eq!(r2o_selected.id, [0x23; 16]);
        let r2o_applied = plans.applied_event_for_packet(&r2o_packet, 7).unwrap();
        assert_eq!(r2o_applied.trial_id, r2o_trial_id);
        assert_eq!(r2o_applied.binding.kind, 2);
        assert_eq!(r2o_applied.binding.family, 4);
        assert_eq!(r2o_applied.binding.shape, SHAPE_VOICE);
        assert!(r2o_applied.binding.temporary);

        let mut r2o_other_client = r2o_packet.clone();
        r2o_other_client[12..16].copy_from_slice(&[192, 0, 2, 99]);
        assert!(plans.select(&r2o_other_client).is_none());
        assert!(plans.select(&udp_packet(&r2o_request, 50_005)).is_none());
    }

    #[test]
    fn обычный_stun_на_точной_voice_цели_получает_временный_план() {
        use std::net::{Ipv4Addr, SocketAddrV4};

        let client = Ipv4Addr::new(192, 0, 2, 1);
        let server = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 2), 3478);
        let trial_id = [0x72; 16];
        let mut plan = plan_header(1, 2);
        plan.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        plan.extend_from_slice(&[0x26; 16]);
        plan.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 17, r2o_core::plan::PROTO_VOICE]);
        let command =
            encode_set_voice_addr_probe(client, server, 120_000, &plan, trial_id).unwrap();
        let command = control::read_frame(&mut std::io::Cursor::new(command)).unwrap();
        let mut plans = NamePlans::default();
        assert!(plans.handle(&command).ok);

        let mut discovery = [0; 74];
        discovery[..4].copy_from_slice(&[0, 1, 0, 70]);
        let discovery_packet = udp_packet(&discovery, server.port());
        assert_eq!(plans.select(&discovery_packet).unwrap().id, [0x26; 16]);

        let request = r2o_core::stun::binding_request([0x19; 12]);
        let stun_packet = udp_packet(&request, server.port());
        let applied = plans.applied_event_for_packet(&stun_packet, 8).unwrap();
        assert_eq!(applied.plan_id, [0x26; 16]);
        assert_eq!(applied.trial_id, trial_id);
        assert!(applied.binding.temporary);
    }

    #[test]
    fn план_discord_discovery_пропускает_обычный_stun_на_том_же_порту() {
        use std::net::{Ipv4Addr, SocketAddrV4};

        let client = Ipv4Addr::new(192, 0, 2, 1);
        let server = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 2), 50_004);
        let prefix = r2o_core::stun::binding_request([33; 12]);
        let id = Plan::r2o_discord_discovery_plan_id(&prefix);
        let trial_id = [0x73; 16];
        let mut records = plan_header(1, 3);
        records.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        records.extend_from_slice(&id);
        records.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 17, r2o_core::plan::PROTO_VOICE]);
        records.extend_from_slice(&[0x00, 0x10, 0x00, 0x16, 0x00, 0x01]);
        records.extend_from_slice(&prefix);

        let mut discovery = [0; 74];
        discovery[..4].copy_from_slice(&[0, 1, 0, 70]);
        let discovery = udp_packet(&discovery, server.port());
        let stun = udp_packet(&prefix, server.port());
        let mut plans = NamePlans::default();
        for (command, expected_trial_id) in [
            (
                encode_set_voice_addr_probe(client, server, 30_000, &records, trial_id).unwrap(),
                trial_id,
            ),
            (
                control::encode_set_endpoint(server.into(), SHAPE_VOICE, &records).unwrap(),
                [0; 16],
            ),
        ] {
            let frame = control::read_frame(&mut std::io::Cursor::new(command)).unwrap();
            assert!(plans.handle(&frame).ok);
            let applied = plans.applied_event_for_packet(&discovery, 8).unwrap();
            assert_eq!(applied.plan_id, id);
            assert_eq!(applied.trial_id, expected_trial_id);
            assert!(plans.select(&stun).is_none());
            if expected_trial_id == trial_id {
                let remove =
                    control::encode_delete_voice_addr_probe(client, server, trial_id).unwrap();
                let frame = control::read_frame(&mut std::io::Cursor::new(remove)).unwrap();
                assert!(plans.handle(&frame).ok);
            }
        }
    }

    #[test]
    fn постоянный_voice_план_ограничен_адресом_сервера() {
        use std::net::Ipv4Addr;

        let r2o_server = Ipv4Addr::new(198, 51, 100, 2);
        let mut r2o_plan = plan_header(1, 2);
        r2o_plan.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        r2o_plan.extend_from_slice(&[0x24; 16]);
        r2o_plan.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 17, r2o_core::plan::PROTO_VOICE]);
        let r2o_command = encode_set_voice_addr(r2o_server, &r2o_plan).unwrap();
        let r2o_command = control::read_frame(&mut std::io::Cursor::new(r2o_command)).unwrap();
        let mut plans = NamePlans::default();
        assert!(plans.handle(&r2o_command).ok);

        let mut r2o_request = [0; 74];
        r2o_request[..4].copy_from_slice(&[0, 1, 0, 70]);
        r2o_request[4..8].copy_from_slice(&[1, 2, 3, 4]);
        let r2o_packet = udp_packet(&r2o_request, 50_004);
        assert_eq!(plans.select(&r2o_packet).unwrap().id, [0x24; 16]);
        let r2o_applied = plans.applied_event_for_packet(&r2o_packet, 8).unwrap();
        assert_eq!(r2o_applied.trial_id, [0; 16]);
        assert!(!r2o_applied.binding.temporary);

        let mut r2o_other_server = r2o_packet;
        r2o_other_server[16..20].copy_from_slice(&[203, 0, 113, 5]);
        assert!(plans.select(&r2o_other_server).is_none());
    }

    #[test]
    fn точный_voice_endpoint_учитывает_порт_и_тип_запроса() {
        use std::net::{Ipv4Addr, SocketAddrV4};

        let client = Ipv4Addr::new(192, 0, 2, 1);
        let server = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 2), 50_004);
        let mut plans = NamePlans::default();
        let records = |id, fragment| {
            let mut records = if fragment {
                plan_header(7, 3)
            } else {
                plan_header(1, 2)
            };
            records.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
            records.extend_from_slice(&[id; 16]);
            records.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 17, r2o_core::plan::PROTO_VOICE]);
            if fragment {
                records.extend_from_slice(&[0x01, 0x0c, 0x00, 0x01, 1]);
            }
            records
        };
        let install = |plans: &mut NamePlans, command| {
            let frame = control::read_frame(&mut std::io::Cursor::new(command)).unwrap();
            assert!(plans.handle(&frame).ok);
        };
        let mut discovery = [0; 74];
        discovery[..4].copy_from_slice(&[0, 1, 0, 70]);
        let request = udp_packet(&discovery, server.port());

        install(
            &mut plans,
            control::encode_set_endpoint(server.into(), SHAPE_VOICE, &records(0x24, false))
                .unwrap(),
        );
        assert_eq!(plans.select(&request).unwrap().id, [0x24; 16]);
        assert!(plans.select(&udp_packet(&discovery, 50_005)).is_none());
        let mut other_server = request.clone();
        other_server[16..20].copy_from_slice(&[203, 0, 113, 5]);
        assert!(plans.select(&other_server).is_none());

        let trial_id = [0x72; 16];
        install(
            &mut plans,
            encode_set_voice_addr_probe(client, server, 120_000, &records(0x26, false), trial_id)
                .unwrap(),
        );
        assert_eq!(plans.select(&request).unwrap().id, [0x26; 16]);
        install(
            &mut plans,
            control::encode_delete_voice_addr_probe(client, server, trial_id).unwrap(),
        );

        install(
            &mut plans,
            control::encode_set_endpoint(server.into(), SHAPE_VOICE, &records(0x25, true)).unwrap(),
        );
        assert!(plans.select(&request).is_none());
        let stun = udp_packet(&r2o_core::stun::binding_request([7; 12]), server.port());
        assert_eq!(plans.select(&stun).unwrap().id, [0x25; 16]);
    }

    #[test]
    fn адресный_endpoint_ограничивает_quic_портом_и_полным_client_hello_без_sni() {
        use r2o_core::control::{
            SHAPE_QUIC, SHAPE_VOICE, encode_delete_endpoint, encode_set_endpoint, read_frame,
        };
        let full = include_bytes!("../../r2o-core/tests/fixtures/quic_v1_initial_no_sni.bin");
        let named = include_bytes!("../../r2o-core/tests/fixtures/quic_v1_initial.bin");
        let partial = include_bytes!("../tests/fixtures/quic_v1_initial_first.bin");
        let mut plans = NamePlans::default();

        fn packet(endpoint: std::net::SocketAddr, payload: &[u8]) -> Vec<u8> {
            let mut udp = vec![0; 8 + payload.len()];
            udp[..2].copy_from_slice(&50001_u16.to_be_bytes());
            udp[2..4].copy_from_slice(&endpoint.port().to_be_bytes());
            let len = udp.len() as u16;
            udp[4..6].copy_from_slice(&len.to_be_bytes());
            udp[8..].copy_from_slice(payload);
            let mut ip = match endpoint.ip() {
                std::net::IpAddr::V4(address) => {
                    let mut ip = vec![0; 20];
                    ip[0] = 0x45;
                    ip[2..4].copy_from_slice(&(20 + len).to_be_bytes());
                    ip[8] = 64;
                    ip[9] = 17;
                    ip[12..16].copy_from_slice(&[192, 0, 2, 1]);
                    ip[16..].copy_from_slice(&address.octets());
                    ip
                }
                std::net::IpAddr::V6(address) => {
                    let mut ip = vec![0; 40];
                    ip[0] = 0x60;
                    ip[4..6].copy_from_slice(&len.to_be_bytes());
                    ip[6] = 17;
                    ip[7] = 64;
                    ip[8..24].copy_from_slice(
                        &"2001:db8::1"
                            .parse::<std::net::Ipv6Addr>()
                            .unwrap()
                            .octets(),
                    );
                    ip[24..].copy_from_slice(&address.octets());
                    ip
                }
            };
            ip.extend(udp);
            ip
        }

        for (endpoint, other) in [
            ("192.0.2.5:8443", "192.0.2.6:8443"),
            ("[2001:db8::5]:8443", "[2001:db8::6]:8443"),
        ] {
            let endpoint: std::net::SocketAddr = endpoint.parse().unwrap();
            let other: std::net::SocketAddr = other.parse().unwrap();
            let mut wrong_port = endpoint;
            wrong_port.set_port(443);
            let records = quic_plan_records([1; 16]);
            let wrong_shape = encode_set_endpoint(endpoint, SHAPE_VOICE, &records).unwrap();
            assert!(
                !plans
                    .handle(&read_frame(&mut wrong_shape.as_slice()).unwrap())
                    .ok
            );
            let set = encode_set_endpoint(endpoint, SHAPE_QUIC, &records).unwrap();
            assert!(plans.handle(&read_frame(&mut set.as_slice()).unwrap()).ok);

            let hook = Some(crate::netlink::R2O_NF_INET_POST_ROUTING);
            let hit = packet(endpoint, full);
            // Датапат передаёт пустое имя после захвата безымянного ClientHello.
            assert_eq!(
                plans
                    .select_with_quic_host_at_hook(&hit, Some(b""), hook)
                    .unwrap()
                    .id,
                [1; 16],
            );
            let applied = plans
                .applied_event_for_packet_at_hook(&hit, 42, hook)
                .unwrap();
            assert_eq!(applied.plan_id, [1; 16]);
            assert_eq!(applied.binding.shape, SHAPE_QUIC);
            assert!(!applied.binding.temporary);
            for miss in [
                packet(wrong_port, full),
                packet(other, full),
                packet(endpoint, named),
                packet(endpoint, partial),
                packet(endpoint, b"unrecognized UDP"),
            ] {
                assert!(
                    plans
                        .applied_event_for_packet_at_hook(&miss, 42, hook)
                        .is_none()
                );
            }
            let wrong_delete = encode_delete_endpoint(wrong_port, SHAPE_QUIC).unwrap();
            assert!(
                plans
                    .handle(&read_frame(&mut wrong_delete.as_slice()).unwrap())
                    .ok
            );
            assert!(
                plans
                    .applied_event_for_packet_at_hook(&hit, 42, hook)
                    .is_some()
            );
            let delete = encode_delete_endpoint(endpoint, SHAPE_QUIC).unwrap();
            assert!(
                plans
                    .handle(&read_frame(&mut delete.as_slice()).unwrap())
                    .ok
            );
            assert!(
                plans
                    .applied_event_for_packet_at_hook(&hit, 42, hook)
                    .is_none()
            );
        }
    }

    #[test]
    fn quic_name_plan_selects_only_its_authenticated_initial_sni() {
        let mut plans = NamePlans::default();
        let ack = plans.handle(&set_quic_name("example.com"));
        assert!(ack.ok, "QUIC plan was rejected: {}", ack.reason);

        let initial = include_bytes!("../../r2o-core/tests/fixtures/quic_v1_initial.bin");
        let packet = udp_packet(initial, 443);
        assert_eq!(plans.select(&packet).map(|plan| plan.qsplit), Some(1));

        let mut corrupted = initial.to_vec();
        corrupted[600] ^= 1;
        assert!(plans.select(&udp_packet(&corrupted, 443)).is_none());
        assert!(plans.select(&udp_packet(initial, 8443)).is_none());
    }

    #[test]
    fn именной_quic_план_на_нестандартном_порту_требует_исходящий_hook() {
        use crate::netlink::{R2O_NF_INET_LOCAL_IN, R2O_NF_INET_POST_ROUTING};

        let mut plans = NamePlans::default();
        let ack = plans.handle(&set_quic_name("example.com"));
        assert!(ack.ok, "QUIC-план отклонён: {}", ack.reason);

        let initial = include_bytes!("../../r2o-core/tests/fixtures/quic_v1_initial.bin");
        let packet = udp_packet(initial, 8443);
        assert_eq!(
            plans
                .select_with_quic_host_at_hook(
                    &packet,
                    Some(b"example.com"),
                    Some(R2O_NF_INET_POST_ROUTING),
                )
                .map(|plan| plan.qsplit),
            Some(1)
        );
        let applied = plans
            .applied_event_for_packet_at_hook(&packet, 88, Some(R2O_NF_INET_POST_ROUTING))
            .unwrap();
        assert_eq!(applied.execution_id, 88);
        assert_eq!(applied.binding.shape, SHAPE_QUIC);
        assert!(
            plans
                .select_with_quic_host_at_hook(
                    &packet,
                    Some(b"example.com"),
                    Some(R2O_NF_INET_LOCAL_IN),
                )
                .is_none()
        );
        assert!(
            plans
                .select_with_quic_host_at_hook(&packet, Some(b"example.com"), None)
                .is_none()
        );
    }

    #[test]
    fn временная_quic_привязка_проверяет_полный_поток_и_поколение() {
        use std::net::SocketAddr;

        let source: SocketAddr = "192.0.2.1:12345".parse().unwrap();
        let destination: SocketAddr = "198.51.100.2:443".parse().unwrap();
        let first_trial = [0x61; 16];
        let next_trial = [0x62; 16];
        let plan_id = [0x63; 16];
        let plan = quic_plan_records(plan_id);
        let command =
            control::encode_set_addr_probe(source, destination, 120_000, &plan, first_trial)
                .unwrap();
        let command = control::read_frame(&mut std::io::Cursor::new(command)).unwrap();
        let mut plans = NamePlans::default();
        let ack = plans.handle(&command);
        assert!(ack.ok);
        assert_eq!(ack.trial_id, Some(first_trial));

        let initial = include_bytes!("../../r2o-core/tests/fixtures/quic_v1_initial.bin");
        let packet = udp_packet(initial, 443);
        assert_eq!(plans.select(&packet).map(|plan| plan.id), Some(plan_id));
        let applied = plans.applied_event_for_packet(&packet, 7).unwrap();
        assert_eq!(applied.trial_id, first_trial);
        assert_eq!(applied.plan_id, plan_id);
        assert_eq!(applied.binding.shape, SHAPE_QUIC);
        assert_eq!(applied.binding.kind, 2);
        assert!(applied.binding.temporary);

        let mut other_source_port = packet.clone();
        other_source_port[20..22].copy_from_slice(&12346_u16.to_be_bytes());
        assert!(plans.select(&other_source_port).is_none());
        let mut other_source = packet.clone();
        other_source[12..16].copy_from_slice(&[192, 0, 2, 9]);
        assert!(plans.select(&other_source).is_none());

        let next_plan_id = [0x64; 16];
        let second_command = control::encode_set_addr_probe(
            source,
            destination,
            120_000,
            &quic_plan_records(next_plan_id),
            next_trial,
        )
        .unwrap();
        let second_command =
            control::read_frame(&mut std::io::Cursor::new(second_command)).unwrap();
        assert!(!plans.handle(&second_command).ok);

        let delete = control::encode_delete_addr_probe(source, destination, first_trial).unwrap();
        let delete = control::read_frame(&mut std::io::Cursor::new(delete)).unwrap();
        assert!(plans.handle(&delete).ok);

        assert!(plans.handle(&second_command).ok);
        let stale_delete =
            control::encode_delete_addr_probe(source, destination, first_trial).unwrap();
        let stale_delete = control::read_frame(&mut std::io::Cursor::new(stale_delete)).unwrap();
        assert!(plans.handle(&stale_delete).ok);
        assert_eq!(
            plans.select(&packet).map(|plan| plan.id),
            Some(next_plan_id)
        );

        let delete = control::encode_delete_addr_probe(source, destination, next_trial).unwrap();
        let delete = control::read_frame(&mut std::io::Cursor::new(delete)).unwrap();
        assert!(plans.handle(&delete).ok);
        assert!(plans.select(&packet).is_none());
    }

    #[test]
    fn r2o_временная_quic_привязка_принимает_clearance_и_udplen() {
        use std::net::SocketAddr;

        let source: SocketAddr = "192.0.2.1:12345".parse().unwrap();
        let destination: SocketAddr = "198.51.100.2:443".parse().unwrap();
        let packet = udp_packet(
            include_bytes!("../../r2o-core/tests/fixtures/quic_v1_initial.bin"),
            443,
        );
        let plans = [
            r2o_quic_clearance_plan_records([0x71; 16]),
            r2o_quic_udp_length_plan_records([0x72; 16]),
        ];
        for (index, records) in plans.iter().enumerate() {
            let trial_id = [0x73 + index as u8; 16];
            let command =
                control::encode_set_addr_probe(source, destination, 120_000, records, trial_id)
                    .unwrap();
            let command = control::read_frame(&mut std::io::Cursor::new(command)).unwrap();
            let mut active = NamePlans::default();
            let ack = active.handle(&command);
            assert!(ack.ok, "QUIC plan rejected: {}", ack.reason);
            assert!(active.select(&packet).is_some());
        }
    }

    #[test]
    fn http_probe_plan_matches_only_its_source_port_and_acknowledges_trial_id() {
        let host = b"example.test";
        let source_port = 40_123_u16;
        let trial_id = [0xabu8; 16];
        let mut plan = plan_header(11, 2);
        plan.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        plan.extend_from_slice(&[0x11; 16]);
        plan.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x06, r2o_core::plan::PROTO_HTTP]);
        let mut body = vec![host.len() as u8];
        body.extend_from_slice(host);
        body.extend_from_slice(&[SHAPE_HTTP, 4]);
        body.extend_from_slice(&source_port.to_be_bytes());
        body.extend_from_slice(&plan);
        body.extend_from_slice(&trial_id);

        let mut plans = NamePlans::default();
        let ack = plans.handle(&Frame {
            kind: COMMAND_SET_NAME_PROBE,
            body,
        });
        assert!(ack.ok, "HTTP probe plan was rejected: {}", ack.reason);
        assert_eq!(ack.trial_id, Some(trial_id));

        let packet = http_tcp_packet(host, source_port);
        assert_eq!(
            plans.select(&packet).map(|selected| selected.id),
            Some([0x11; 16])
        );
        let post = b"POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: 70000\r\n\r\n";
        let mut post_packet = packet[..40].to_vec();
        post_packet.extend_from_slice(post);
        let post_packet_len = post_packet.len() as u16;
        post_packet[2..4].copy_from_slice(&post_packet_len.to_be_bytes());
        assert_eq!(
            plans.select(&post_packet).map(|selected| selected.id),
            Some([0x11; 16]),
            "HTTP-план выбирается для POST с объявленным телом",
        );
        let applied = plans.applied_event_for_packet(&packet, 42).unwrap();
        assert_eq!(applied.plan_id, [0x11; 16]);
        assert_eq!(applied.trial_id, trial_id);
        assert_eq!(applied.execution_id, 42);
        assert!(applied.binding.temporary);
        assert!(applied.binding.is_known());
        assert_eq!(applied.binding.shape, SHAPE_HTTP);
        assert_eq!(
            u16::from_be_bytes([applied.key[33], applied.key[34]]),
            source_port
        );
        assert_eq!(u16::from_be_bytes([applied.key[35], applied.key[36]]), 80);
        assert!(
            plans
                .select(&http_tcp_packet(host, source_port + 1))
                .is_none()
        );
        assert!(
            plans
                .applied_event_for_packet(&http_tcp_packet(host, source_port + 1), 43)
                .is_none()
        );
    }

    #[test]
    fn permanent_http_set_ack_reports_exact_runtime_generation_and_epoch() {
        let host = b"example.test";
        let plan_id = [0x41; 16];
        let mut records = plan_header(11, 2);
        records.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        records.extend_from_slice(&plan_id);
        records.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x06, r2o_core::plan::PROTO_HTTP]);
        let mut body = vec![host.len() as u8];
        body.extend_from_slice(host);
        body.extend_from_slice(&[SHAPE_HTTP, 4]);
        body.extend_from_slice(&records);

        let mut plans = NamePlans::default();
        let first = plans.handle(&Frame {
            kind: COMMAND_SET_NAME,
            body: body.clone(),
        });
        assert!(first.ok);
        let first_binding = first.binding_context.expect("HTTP SET_NAME ACK context");
        assert!(first_binding.is_known());
        assert_eq!(first_binding.kind, 1);
        assert_eq!(first_binding.family, 4);
        assert_eq!(first_binding.shape, SHAPE_HTTP);
        assert!(!first_binding.temporary);

        let second = plans.handle(&Frame {
            kind: COMMAND_SET_NAME,
            body,
        });
        let second_binding = second.binding_context.expect("reinstalled ACK context");
        assert!(second_binding.generation > first_binding.generation);
        assert_eq!(second_binding.epoch, first_binding.epoch);
    }

    #[test]
    fn conditional_http_delete_preserves_replacements_and_removes_only_its_binding() {
        let host = "example.test";
        let plan_id = [0x41; 16];
        let mut records = plan_header(11, 2);
        records.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        records.extend_from_slice(&plan_id);
        records.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x06, r2o_core::plan::PROTO_HTTP]);
        let mut body = vec![host.len() as u8];
        body.extend_from_slice(host.as_bytes());
        body.extend_from_slice(&[SHAPE_HTTP, 4]);
        body.extend_from_slice(&records);

        let mut plans = NamePlans::default();
        let set_ack = plans.handle(&Frame {
            kind: COMMAND_SET_NAME,
            body,
        });
        let binding = set_ack.binding_context.expect("HTTP binding context");
        let installed_revision = plans.revision();
        let key = NamePlanKey {
            host: host.to_owned(),
            family: 4,
            shape: SHAPE_HTTP,
        };
        assert!(plans.plans.contains_key(&key));

        let stale = BindingContext {
            generation: binding.generation + 1,
            ..binding
        };
        let stale_delete = control::read_frame(&mut std::io::Cursor::new(
            control::encode_delete_name_bound(host, 6, stale).unwrap(),
        ))
        .unwrap();
        let stale_ack = plans.handle(&stale_delete);
        assert!(stale_ack.ok);
        assert_eq!(plans.revision(), installed_revision);
        assert!(plans.plans.contains_key(&key));

        let current_delete = control::read_frame(&mut std::io::Cursor::new(
            control::encode_delete_name_bound(host, 6, binding).unwrap(),
        ))
        .unwrap();
        let current_ack = plans.handle(&current_delete);
        assert!(current_ack.ok);
        assert_eq!(plans.revision(), installed_revision + 1);
        assert!(!plans.plans.contains_key(&key));
    }

    #[test]
    fn dns_tcp_binding_applies_only_to_local_output_with_exact_endpoint_and_sni() {
        use crate::netlink::{
            R2O_NF_INET_FORWARD, R2O_NF_INET_LOCAL_OUT, R2O_NF_INET_POST_ROUTING,
        };
        use std::io::Cursor;

        let sni = "resolver.example";
        let plan_id = [0x53; 16];
        let mut records = plan_header(11, 2);
        records.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        records.extend_from_slice(&plan_id);
        records.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x06, 1]);
        let local_out = Some(R2O_NF_INET_LOCAL_OUT);
        let mut plans = NamePlans::with_capacity(1);
        assert!(plans.handle(&set_name("catalog.example")).ok);

        for endpoint in ["198.51.100.2:853", "[2001:db8::2]:853"] {
            let endpoint: std::net::SocketAddr = endpoint.parse().unwrap();
            let key = control::dns_tcp_plan_key(endpoint, b"Resolver.Example.").unwrap();
            assert_eq!(
                control::dns_tcp_plan_endpoint(key.as_bytes()),
                Some(endpoint)
            );
            let family = if endpoint.is_ipv4() { 4 } else { 6 };
            let install = control::read_frame(&mut Cursor::new(
                control::encode_set_name_bound(&key, SHAPE_MODERN, family, &records, [5; 16])
                    .unwrap(),
            ))
            .unwrap();
            let ack = plans.handle(&install);
            assert!(ack.ok);
            let binding = ack.binding_context.unwrap();
            let encoded = control::encode_ack_with_binding(
                ack.command,
                ack.ok,
                ack.reason,
                ack.trial_id,
                ack.binding_context,
            )
            .unwrap();
            let decoded =
                control::decode_ack(&control::read_frame(&mut Cursor::new(encoded)).unwrap())
                    .unwrap();
            assert_eq!(decoded.binding_context, Some(binding));

            let packet = |host: &str, destination: std::net::SocketAddr| {
                let mut packet = tcp_tls_packet(host);
                packet[22..24].copy_from_slice(&destination.port().to_be_bytes());
                match destination.ip() {
                    std::net::IpAddr::V4(ip) => {
                        packet[16..20].copy_from_slice(&ip.octets());
                        packet
                    }
                    std::net::IpAddr::V6(ip) => {
                        let mut header = vec![0; 40];
                        header[0] = 0x60;
                        header[4..6].copy_from_slice(&((packet.len() - 20) as u16).to_be_bytes());
                        header[6] = 6;
                        header[7] = 64;
                        header[8..24].copy_from_slice(
                            &"2001:db8::1"
                                .parse::<std::net::Ipv6Addr>()
                                .unwrap()
                                .octets(),
                        );
                        header[24..40].copy_from_slice(&ip.octets());
                        header.extend_from_slice(&packet[20..]);
                        header
                    }
                }
            };
            let original = packet(sni, endpoint);
            let applied = plans
                .applied_event_for_packet_at_hook(&original, 1, local_out)
                .unwrap();
            assert_eq!(applied.plan_id, plan_id);
            assert_eq!(applied.binding, binding);
            assert!(!plans.has_tls_candidate(family));
            for hook in [
                None,
                Some(R2O_NF_INET_FORWARD),
                Some(R2O_NF_INET_POST_ROUTING),
            ] {
                assert!(
                    plans
                        .select_with_quic_host_at_hook(&original, None, hook)
                        .is_none()
                );
            }
            for other in [
                packet("healthy.example", endpoint),
                packet("", endpoint),
                packet(sni, std::net::SocketAddr::new(endpoint.ip(), 443)),
                packet(sni, "198.51.100.3:853".parse().unwrap()),
            ] {
                assert!(
                    plans
                        .select_with_quic_host_at_hook(&other, None, local_out)
                        .is_none()
                );
            }
            let replacement = plans.handle(&install).binding_context.unwrap();
            for binding in [binding, replacement] {
                let remove = control::read_frame(&mut Cursor::new(
                    control::encode_delete_name_bound(&key, 6, binding).unwrap(),
                ))
                .unwrap();
                assert!(plans.handle(&remove).ok);
                assert_eq!(
                    plans
                        .select_with_quic_host_at_hook(&original, None, local_out)
                        .is_none(),
                    binding == replacement
                );
            }

            let ip_only = control::dns_tcp_plan_key(endpoint, b"").unwrap();
            let request =
                control::encode_set_name_bound(&ip_only, SHAPE_MODERN, family, &records, [6; 16])
                    .unwrap();
            assert!(
                plans
                    .handle(&control::read_frame(&mut Cursor::new(request)).unwrap())
                    .ok
            );
            let address_hello = packet("", endpoint);
            assert_eq!(
                plans
                    .select_with_quic_host_at_hook(&address_hello, None, local_out)
                    .unwrap()
                    .id,
                plan_id
            );
            assert!(
                plans
                    .select_with_quic_host_at_hook(&original, None, local_out)
                    .is_none()
            );
            let view = r2o_core::packet::PacketView::parse(&original).unwrap();
            let payload = view.tcp_segment(&original).unwrap().payload;
            let name = r2o_core::tls::parse(&original[payload.clone()])
                .sni_range
                .unwrap();
            let mut malformed = original;
            let name_list_length = payload.start + name.start - 5;
            malformed[name_list_length..name_list_length + 2].copy_from_slice(&[0xff, 0xff]);
            assert!(
                r2o_core::tls::parse(&malformed[payload])
                    .sni_range
                    .is_none()
            );
            assert!(
                plans
                    .select_with_quic_host_at_hook(&malformed, None, local_out)
                    .is_none()
            );
            let lease = plans
                .dns_plans
                .get_mut(&super::NamePlanKey {
                    host: ip_only,
                    family,
                    shape: SHAPE_MODERN,
                })
                .unwrap();
            assert!(lease.expires > Instant::now());
            lease.expires = Instant::now();
            assert!(
                plans
                    .applied_event_for_packet_at_hook(&address_hello, 1, local_out)
                    .is_none()
            );
            assert!(plans.handle(&install).ok);
            assert_eq!(plans.dns_plans.len(), 1);
            let hello = packet(sni, endpoint);
            assert!(
                plans
                    .select_with_quic_host_at_hook(&hello, None, local_out)
                    .is_some()
            );
            plans.clear_probes();
            assert!(plans.dns_plans.is_empty());
            assert!(
                plans
                    .select_with_quic_host_at_hook(&hello, None, local_out)
                    .is_none()
            );
            assert!(plans.select(&tcp_tls_packet("catalog.example")).is_some());
        }
    }

    #[test]
    fn dns_quic_bindings_require_exact_endpoint_alpn_and_doh3_owner() {
        use super::QuicSocketOwner;
        use crate::netlink::{
            R2O_NF_INET_LOCAL_IN, R2O_NF_INET_LOCAL_OUT, R2O_NF_INET_POST_ROUTING,
        };
        use crate::r2o_udp_hold::R2oUdpHoldTable;
        use std::io::Cursor;

        let host = "resolver.example";
        let endpoint = "198.51.100.2:853".parse().unwrap();
        let key = control::dns_doq_plan_key(endpoint, host.as_bytes()).unwrap();
        let plan = set_quic_name(host);
        let records = &plan.body[3 + host.len()..];
        let set = |key: &str, family| {
            control::read_frame(&mut Cursor::new(
                control::encode_set_name_bound(key, SHAPE_QUIC, family, records, [7; 16]).unwrap(),
            ))
            .unwrap()
        };
        let mut plans = NamePlans::default();
        assert!(!plans.handle(&set(&key, 6)).ok);
        assert!(
            !plans
                .handle(&set(
                    &control::dns_tcp_plan_key(endpoint, host.as_bytes()).unwrap(),
                    4
                ))
                .ok
        );
        let ack = plans.handle(&set(&key, 4));
        assert!(ack.ok);
        let binding = ack.binding_context.unwrap();
        assert_eq!(binding.kind, 2);
        let wire = control::encode_ack_with_binding(
            ack.command,
            ack.ok,
            ack.reason,
            ack.trial_id,
            ack.binding_context,
        )
        .unwrap();
        let wire = control::read_frame(&mut Cursor::new(wire)).unwrap();
        assert_eq!(
            control::decode_ack(&wire).unwrap().binding_context,
            Some(binding)
        );

        let initial = |name, alpn: &[u8], port| {
            let tcp = tcp_tls_packet(name);
            let payload = r2o_core::packet::PacketView::parse(&tcp)
                .unwrap()
                .tcp_segment(&tcp)
                .unwrap()
                .payload;
            let mut hello = tcp[payload.start + 5..payload.end].to_vec();
            let extensions_at = 4 + 34 + 7;
            hello.extend_from_slice(&[0, 16]);
            hello.extend_from_slice(&((alpn.len() + 2) as u16).to_be_bytes());
            hello.extend_from_slice(&(alpn.len() as u16).to_be_bytes());
            hello.extend_from_slice(alpn);
            let extensions_len = (hello.len() - extensions_at - 2) as u16;
            hello[extensions_at..extensions_at + 2].copy_from_slice(&extensions_len.to_be_bytes());
            let handshake_len = (hello.len() - 4) as u32;
            hello[1..4].copy_from_slice(&handshake_len.to_be_bytes()[1..]);
            let initial = r2o_core::quic::r2o_quic_initial_build(&hello, &[4; 8], 1200).unwrap();
            udp_packet(&initial, port)
        };
        let out = Some(R2O_NF_INET_LOCAL_OUT);
        let addressed = initial(host, b"\x03doq", 853);
        let applied = plans
            .applied_event_for_packet_at_hook(&addressed, 1, out)
            .unwrap();
        assert_eq!(applied.binding, binding);
        assert_eq!(applied.trial_id, [0; 16]);
        let dnsproxy = initial(host, b"\x03doq\x07doq-i00\x02dq\x07doq-i02", 853);
        assert_eq!(
            plans
                .applied_event_for_packet_at_hook(&dnsproxy, 1, out)
                .unwrap()
                .binding,
            binding
        );
        let (head, tail) = r2o_core::quic::r2o_quic_hello_split(&addressed[28..], host).unwrap();
        let split = udp_packet(&head, 853);
        let snapshot = r2o_core::quic_snapshot::r2o_quic_snapshot_pack(&[&head, &tail]).unwrap();
        assert!(
            plans
                .select_with_quic_host_at_hook(&split, None, out)
                .is_none()
        );
        let plan = plans
            .select_with_quic_snapshot_at_hook_probe(
                &split,
                Some(host.as_bytes()),
                out,
                false,
                true,
                Some(&snapshot),
                None,
            )
            .unwrap();
        let applied = plans.applied_event_for_plan(&split, 2, plan).unwrap();
        assert_eq!(applied.binding, binding);
        assert!(
            plans
                .select_with_quic_snapshot_at_hook_probe(
                    &split,
                    Some(host.as_bytes()),
                    out,
                    false,
                    false,
                    Some(&snapshot),
                    None,
                )
                .is_none()
        );
        for other in [
            initial("healthy.example", b"\x03doq", 853),
            initial(host, b"\x03doq", 8853),
            initial(host, b"\x02h3", 853),
            initial(host, b"\x03doq\x02h3", 853),
            initial(host, b"\x03doq\x02h3", 853),
        ] {
            assert!(
                plans
                    .select_with_quic_host_at_hook(&other, None, out)
                    .is_none()
            );
        }
        for hook in [
            None,
            Some(R2O_NF_INET_LOCAL_IN),
            Some(R2O_NF_INET_POST_ROUTING),
        ] {
            assert!(
                plans
                    .select_with_quic_host_at_hook(&addressed, None, hook)
                    .is_none()
            );
        }
        assert!(
            plans
                .select_with_quic_host_at_hook_probe(&addressed, None, out, true)
                .is_none()
        );

        let replace = plans.handle(&set(&key, 4)).binding_context.unwrap();
        for context in [binding, replace] {
            let del = control::encode_delete_name_bound(&key, 17, context).unwrap();
            assert!(
                plans
                    .handle(&control::read_frame(&mut Cursor::new(del)).unwrap())
                    .ok
            );
            assert_eq!(
                plans
                    .select_with_quic_host_at_hook(&addressed, None, out)
                    .is_none(),
                context == replace
            );
        }

        let ipv6: std::net::SocketAddr = "[2001:db8::2]:853".parse().unwrap();
        let key6 = control::dns_doq_plan_key(ipv6, host.as_bytes()).unwrap();
        let installed = plans.handle(&set(&key6, 6)).binding_context.unwrap();
        let mut packet6 = vec![0; 40];
        packet6[0] = 0x60;
        packet6[4..6].copy_from_slice(&((addressed.len() - 20) as u16).to_be_bytes());
        packet6[6] = 17;
        packet6[7] = 64;
        packet6[8..24].copy_from_slice(
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        let IpAddr::V6(ip) = ipv6.ip() else {
            unreachable!()
        };
        packet6[24..40].copy_from_slice(&ip.octets());
        packet6.extend_from_slice(&addressed[20..]);
        let applied = plans
            .applied_event_for_packet_at_hook(&packet6, 3, out)
            .unwrap();
        assert_eq!(applied.binding, installed);
        plans.clear_probes();
        assert!(
            plans
                .select_with_quic_host_at_hook(&packet6, None, out)
                .is_none()
        );

        let uid = 411;
        assert!(control::dns_doh3_plan_key(endpoint, host.as_bytes(), 0).is_none());
        assert!(control::dns_doh3_plan_key(endpoint, host.as_bytes(), u32::MAX).is_none());
        let key = control::dns_doh3_plan_key(endpoint, host.as_bytes(), uid).unwrap();
        assert_eq!(
            control::dns_doh3_plan_scope(key.as_bytes()),
            Some((endpoint, uid))
        );
        assert!(!plans.handle(&set(&key, 6)).ok);
        let binding = plans.handle(&set(&key, 4)).binding_context.unwrap();
        assert_eq!(binding.kind, 2);
        let h3 = initial(host, b"\x02h3", 853);
        let owner = Some(QuicSocketOwner::Packet(uid));
        let plan = plans
            .select_with_quic_snapshot_at_hook_probe(&h3, None, out, false, true, None, owner)
            .unwrap();
        assert_eq!(
            plans.applied_event_for_plan(&h3, 4, plan).unwrap().binding,
            binding
        );
        for other_uid in [None, Some(0), Some(uid + 1)] {
            assert!(
                plans
                    .select_with_quic_snapshot_at_hook_probe(
                        &h3,
                        None,
                        out,
                        false,
                        true,
                        None,
                        other_uid.map(QuicSocketOwner::Packet)
                    )
                    .is_none()
            );
        }
        assert!(
            plans
                .select_with_quic_snapshot_at_hook_probe(&h3, None, out, true, true, None, owner)
                .is_none()
        );
        assert!(
            plans
                .select_with_quic_snapshot_at_hook_probe(
                    &h3,
                    None,
                    Some(R2O_NF_INET_POST_ROUTING),
                    false,
                    false,
                    None,
                    owner
                )
                .is_none()
        );
        for other in [
            initial(host, b"\x03doq", 853),
            initial(host, b"\x02h3\x03doq", 853),
            initial(host, b"\x02h3", 8853),
            initial("healthy.example", b"\x02h3", 853),
        ] {
            assert!(
                plans
                    .select_with_quic_snapshot_at_hook_probe(
                        &other, None, out, false, true, None, owner
                    )
                    .is_none()
            );
        }
        let (head, tail) = r2o_core::quic::r2o_quic_hello_split(&h3[28..], host).unwrap();
        let snapshot = r2o_core::quic_snapshot::r2o_quic_snapshot_pack(&[&head, &tail]).unwrap();
        let head = udp_packet(&head, 853);
        let tail = udp_packet(&tail, 853);
        assert!(
            plans
                .select_with_quic_snapshot_at_hook_probe(
                    &head,
                    None,
                    out,
                    false,
                    true,
                    Some(&snapshot),
                    owner,
                )
                .is_none()
        );
        let now = Instant::now();
        for tail_uid in [Some(uid), Some(uid + 1), None] {
            let mut holds = R2oUdpHoldTable::new();
            holds.r2o_feed_owned(1, 0, Some(uid), &head, now);
            holds.r2o_feed_owned(2, 0, tail_uid, &tail, now);
            let batch = holds.r2o_take(&head).unwrap();
            let plan = plans.select_with_quic_snapshot_at_hook_probe(
                &head,
                None,
                out,
                false,
                true,
                None,
                Some(QuicSocketOwner::Batch(&batch)),
            );
            assert_eq!(plan.is_some(), tail_uid == Some(uid));
        }
        let key6 = control::dns_doh3_plan_key(ipv6, host.as_bytes(), uid).unwrap();
        let binding6 = plans.handle(&set(&key6, 6)).binding_context.unwrap();
        packet6.truncate(40);
        packet6.extend_from_slice(&h3[20..]);
        let plan = plans
            .select_with_quic_snapshot_at_hook_probe(&packet6, None, out, false, true, None, owner)
            .unwrap();
        assert_eq!(
            plans
                .applied_event_for_plan(&packet6, 5, plan)
                .unwrap()
                .binding,
            binding6
        );
        for (key, binding) in [(key, binding), (key6, binding6)] {
            let del = control::encode_delete_name_bound(&key, 17, binding).unwrap();
            assert!(
                plans
                    .handle(&control::read_frame(&mut Cursor::new(del)).unwrap())
                    .ok
            );
        }
        assert!(plans.dns_plans.is_empty());
    }

    #[test]
    fn tls_probe_plan_matches_only_its_source_port_and_reports_temporary_applied() {
        let host = "example.test";
        let source_port = 50_000_u16;
        let trial_id = [0xabu8; 16];
        let probe_id = [0x33; 16];
        let mut plan = plan_header(11, 2);
        plan.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        plan.extend_from_slice(&probe_id);
        plan.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x06, 1]);
        let mut body = vec![host.len() as u8];
        body.extend_from_slice(host.as_bytes());
        body.extend_from_slice(&[SHAPE_MODERN, 4]);
        body.extend_from_slice(&source_port.to_be_bytes());
        body.extend_from_slice(&plan);
        body.extend_from_slice(&trial_id);

        let mut plans = NamePlans::default();
        assert!(plans.handle(&set_name(host)).ok);
        let ack = plans.handle(&Frame {
            kind: COMMAND_SET_NAME_PROBE,
            body,
        });
        assert!(ack.ok, "TLS probe plan was rejected: {}", ack.reason);
        assert_eq!(ack.trial_id, Some(trial_id));

        let packet = tcp_tls_packet(host);
        assert_eq!(
            plans.select(&packet).map(|selected| selected.id),
            Some(probe_id)
        );
        let applied = plans.applied_event_for_packet(&packet, 44).unwrap();
        assert_eq!(applied.plan_id, probe_id);
        assert_eq!(applied.trial_id, trial_id);
        assert!(applied.binding.temporary);
        assert_eq!(applied.binding.shape, SHAPE_MODERN);

        let mut other_port = packet.clone();
        other_port[20..22].copy_from_slice(&(source_port + 1).to_be_bytes());
        assert_eq!(
            plans.select(&other_port).map(|selected| selected.id),
            Some([0; 16])
        );
        let applied = plans.applied_event_for_packet(&other_port, 45).unwrap();
        assert_eq!(applied.plan_id, [0; 16]);
        assert_eq!(applied.trial_id, [0; 16]);
        assert!(!applied.binding.temporary);

        let mut delete_body = vec![host.len() as u8];
        delete_body.extend_from_slice(host.as_bytes());
        delete_body.extend_from_slice(&[SHAPE_MODERN, 4]);
        delete_body.extend_from_slice(&source_port.to_be_bytes());
        assert!(
            plans
                .handle(&Frame {
                    kind: COMMAND_DEL_NAME_PROBE,
                    body: delete_body,
                })
                .ok
        );
        assert_eq!(
            plans.select(&packet).map(|selected| selected.id),
            Some([0; 16])
        );
    }

    #[test]
    fn clearing_disconnected_http_probes_keeps_the_permanent_plan() {
        let host = b"example.test";
        let source_port = 40_123_u16;
        let permanent_id = [0x22; 16];
        let probe_id = [0x33; 16];
        let mut permanent = plan_header(11, 2);
        permanent.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        permanent.extend_from_slice(&permanent_id);
        permanent.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x06, r2o_core::plan::PROTO_HTTP]);

        let mut permanent_body = vec![host.len() as u8];
        permanent_body.extend_from_slice(host);
        permanent_body.extend_from_slice(&[SHAPE_HTTP, 4]);
        permanent_body.extend_from_slice(&permanent);

        let mut probe_body = vec![host.len() as u8];
        probe_body.extend_from_slice(host);
        probe_body.extend_from_slice(&[SHAPE_HTTP, 4]);
        probe_body.extend_from_slice(&source_port.to_be_bytes());
        let mut probe = permanent.clone();
        probe[16..32].copy_from_slice(&probe_id);
        probe_body.extend_from_slice(&probe);
        probe_body.extend_from_slice(&[0xabu8; 16]);

        let mut plans = NamePlans::default();
        assert!(
            plans
                .handle(&Frame {
                    kind: COMMAND_SET_NAME,
                    body: permanent_body
                })
                .ok
        );
        assert!(
            plans
                .handle(&Frame {
                    kind: COMMAND_SET_NAME_PROBE,
                    body: probe_body
                })
                .ok
        );

        let packet = http_tcp_packet(host, source_port);
        assert_eq!(
            plans.select(&packet).map(|selected| selected.id),
            Some(probe_id)
        );
        plans.clear_probes();
        assert_eq!(
            plans.select(&packet).map(|selected| selected.id),
            Some(permanent_id)
        );
    }

    #[test]
    fn tls_probe_reassembly_is_scoped_to_installed_family_and_port() {
        let mut plans = NamePlans::default();
        let mut records = tls_plan_records([0x51; 16]);
        records[6..8].copy_from_slice(&5_u16.to_be_bytes());
        records[10..12].copy_from_slice(&4_u16.to_be_bytes());
        records.extend_from_slice(&[1, 9, 0, 1, 1, 1, 10, 0, 0]);
        let command = r2o_core::control::encode_set_name_probe(
            "stream.example",
            r2o_core::control::SHAPE_ECH_TS,
            4,
            40_000,
            &records,
            [0x52; 16],
        )
        .unwrap();
        let frame = r2o_core::control::read_frame(&mut std::io::Cursor::new(command)).unwrap();

        assert!(!plans.has_tls_probe_on_port(4, 40_000));
        assert!(plans.handle(&frame).ok);
        assert!(plans.has_tls_probe_on_port(4, 40_000));
        assert!(!plans.has_tls_probe_on_port(6, 40_000));
        assert!(!plans.has_tls_probe_on_port(4, 40_001));
        plans.clear_probes();
        assert!(!plans.has_tls_probe_on_port(4, 40_000));
    }

    fn endpoint_tls_probe_frame(
        endpoint: &str,
        family: u8,
        source_port: u16,
        id: [u8; 16],
        trial_id: [u8; 16],
    ) -> Frame {
        let mut records = tls_plan_records(id);
        records[6..8].copy_from_slice(&5_u16.to_be_bytes());
        records[10..12].copy_from_slice(&4_u16.to_be_bytes());
        records.extend_from_slice(&[1, 9, 0, 1, 1, 1, 10, 0, 0]);
        let command = control::encode_set_name_probe(
            endpoint,
            SHAPE_MODERN,
            family,
            source_port,
            &records,
            trial_id,
        )
        .unwrap();
        control::read_frame(&mut std::io::Cursor::new(command)).unwrap()
    }

    fn no_sni_tls_packet(endpoint: std::net::SocketAddr, source_port: u16) -> Vec<u8> {
        let mut packet = tcp_tls_packet("");
        let tcp_offset = match endpoint.ip() {
            IpAddr::V4(address) => {
                packet[16..20].copy_from_slice(&address.octets());
                20
            }
            IpAddr::V6(address) => {
                let tcp = packet.split_off(20);
                packet = vec![0; 40];
                packet[0] = 0x60;
                packet[4..6].copy_from_slice(&(tcp.len() as u16).to_be_bytes());
                packet[6] = 6;
                packet[7] = 64;
                packet[8..24].copy_from_slice(
                    &"2001:db8::1"
                        .parse::<std::net::Ipv6Addr>()
                        .unwrap()
                        .octets(),
                );
                packet[24..40].copy_from_slice(&address.octets());
                packet.extend_from_slice(&tcp);
                40
            }
        };
        packet[tcp_offset..tcp_offset + 2].copy_from_slice(&source_port.to_be_bytes());
        packet[tcp_offset + 2..tcp_offset + 4].copy_from_slice(&endpoint.port().to_be_bytes());
        let view = super::PacketView::parse(&packet).unwrap();
        let tcp = view.tcp_segment(&packet).unwrap();
        let hello = r2o_core::tls::parse(&packet[tcp.payload]);
        assert!(hello.is_client_hello);
        assert!(hello.sni_range.is_none());
        assert!(!hello.extensions_truncated);
        packet
    }

    #[test]
    fn syn_endpoint_probe_applies_to_no_sni_client_hello() {
        use std::net::SocketAddr;

        let endpoint: SocketAddr = "198.51.100.2:443".parse().unwrap();
        let source_port = 50_000;
        let mut records = tls_plan_records([0x71; 16]);
        records[6..8].copy_from_slice(&5_u16.to_be_bytes());
        records[10..12].copy_from_slice(&4_u16.to_be_bytes());
        records.extend_from_slice(&[1, 9, 0, 1, 1, 1, 10, 0, 0]);
        let command = control::encode_set_name_probe(
            &endpoint.to_string(),
            0,
            4,
            source_port,
            &records,
            [0x72; 16],
        )
        .unwrap();
        let frame = control::read_frame(&mut std::io::Cursor::new(command)).unwrap();
        let mut plans = NamePlans::default();
        let ack = plans.handle(&frame);
        assert!(ack.ok, "reason={}", ack.reason);

        let packet = no_sni_tls_packet(endpoint, source_port);
        assert_eq!(plans.select(&packet).map(|plan| plan.id), Some([0x71; 16]));
        let mut foreign = packet.clone();
        foreign[22..24].copy_from_slice(&444_u16.to_be_bytes());
        assert!(plans.select(&foreign).is_none());
        let mut wrong_source = packet;
        wrong_source[20..22].copy_from_slice(&50_001_u16.to_be_bytes());
        assert!(plans.select(&wrong_source).is_none());
    }

    #[test]
    fn alternate_syn_probe_requires_rtc_ech_and_yields_to_a_named_plan() {
        let mut plans = NamePlans::default();
        let source_port = 50_000;
        let port = 2083_u16;
        let candidate = [0x71; 16];
        let binding = [0x73; 16];
        let mut records = tls_plan_records(candidate);
        records[6..8].copy_from_slice(&5_u16.to_be_bytes());
        records[10..12].copy_from_slice(&4_u16.to_be_bytes());
        records.extend_from_slice(&[1, 9, 0, 1, 1, 1, 10, 0, 0]);
        let command = control::encode_set_name_probe(
            "198.51.100.2:2083",
            0,
            4,
            source_port,
            &records,
            [0x72; 16],
        )
        .unwrap();
        let frame = control::read_frame(&mut std::io::Cursor::new(command)).unwrap();
        assert!(plans.handle(&frame).ok);
        let endpoint = "198.51.100.2:2083".parse().unwrap();
        assert!(plans.has_syn_endpoint_probe(endpoint, source_port));
        assert!(!plans.has_syn_endpoint_probe(endpoint, source_port + 1));
        assert!(!plans.has_syn_endpoint_probe("198.51.100.3:2083".parse().unwrap(), source_port));
        let packet = |host, ech| {
            let mut packet = tcp_tls_packet_with_ech(host, ech);
            packet[22..24].copy_from_slice(&port.to_be_bytes());
            packet
        };
        let rtc = packet("test-voice.discord.media", true);
        assert_eq!(plans.select(&rtc).map(|plan| plan.id), Some(candidate));
        let part = |sequence: u32, flags, payload: &[u8]| {
            let mut segment = rtc[..40].to_vec();
            segment.extend_from_slice(payload);
            let length = segment.len() as u16;
            segment[2..4].copy_from_slice(&length.to_be_bytes());
            segment[24..28].copy_from_slice(&sequence.to_be_bytes());
            segment[33] = flags;
            segment
        };
        let mut hold = crate::hold::HoldTable::default();
        let now = std::time::Instant::now();
        let allow_tls = plans.has_syn_endpoint_probe(endpoint, source_port);
        hold.feed(1, &part(9_000, 0x02, &[]), now, 0, allow_tls, false);
        let first = part(9_001, 0x18, &rtc[40..45]);
        assert!(plans.select(&first).is_none());
        assert_eq!(
            hold.feed(2, &first, now, 0, allow_tls, false).outcome,
            crate::hold::HoldOutcome::Waiting,
        );
        let last = part(9_006, 0x18, &rtc[45..]);
        let crate::hold::HoldOutcome::Ready {
            packet: assembled, ..
        } = hold.feed(3, &last, now, 0, allow_tls, false).outcome
        else {
            panic!("ClientHello для ранней пробы должен быть собран");
        };
        assert_eq!(
            plans.select(&assembled).map(|plan| plan.id),
            Some(candidate)
        );
        assert!(
            plans
                .select(&packet("test-voice.discord.media", false))
                .is_none()
        );
        assert!(plans.select(&packet("example.test", true)).is_none());
        assert!(plans.select(&packet("", true)).is_none());
        assert!(
            plans
                .handle(&set_name_shape(
                    "test-voice.discord.media",
                    SHAPE_ECH_TCP,
                    binding
                ))
                .ok
        );
        assert_eq!(plans.select(&rtc).map(|plan| plan.id), Some(binding));
    }

    #[test]
    fn начальный_план_выбирается_только_при_совпадении_имени_и_контекста() {
        use r2o_core::control::SHAPE_MODERN_TS;

        let host = "example.test";
        let endpoint = "198.51.100.2:443".parse().unwrap();
        let key = control::initial_tcp_plan_key(endpoint, host.as_bytes()).unwrap();
        let mut plans = NamePlans::default();
        assert!(
            plans
                .handle(&set_name_shape(&key, SHAPE_MODERN_TS, [0x61; 16]))
                .ok
        );
        let options = [1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0];
        let packet = tcp_tls_packet_with_options(host, &options);
        assert_eq!(plans.select(&packet).map(|plan| plan.id), Some([0x61; 16]));
        let without_timestamp = tcp_tls_packet(host);
        let select_initial = |plans: &NamePlans, packet: &[u8], syn_has_timestamp| {
            plans
                .select_with_flow_context(
                    packet,
                    None,
                    None,
                    false,
                    false,
                    None,
                    None,
                    Some(syn_has_timestamp),
                )
                .map(|selected| selected.plan().id)
        };
        assert_eq!(
            select_initial(&plans, &without_timestamp, true),
            Some([0x61; 16]),
        );
        let executed = plans
            .select_with_flow_context(
                &without_timestamp,
                None,
                None,
                false,
                false,
                None,
                None,
                Some(true),
            )
            .unwrap();
        let applied = plans
            .applied_event_for_plan(&without_timestamp, 7, executed)
            .unwrap();
        assert_eq!(applied.plan_id, [0x61; 16]);
        assert_eq!(applied.execution_id, 7);
        assert!(applied.binding.is_known());
        assert_eq!(applied.binding.shape, SHAPE_MODERN_TS);
        assert!(!applied.binding.temporary);
        assert!(
            plans
                .applied_event_for_packet(&without_timestamp, 7)
                .is_none()
        );
        assert_eq!(select_initial(&plans, &packet, false), None);
        let endpoint6: std::net::SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let mut ipv6 = vec![0; 40];
        ipv6[0] = 0x60;
        ipv6[4..6].copy_from_slice(&((packet.len() - 20) as u16).to_be_bytes());
        ipv6[6] = 6;
        ipv6[7] = 64;
        ipv6[8..24].copy_from_slice(
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        let std::net::IpAddr::V6(address6) = endpoint6.ip() else {
            unreachable!();
        };
        ipv6[24..40].copy_from_slice(&address6.octets());
        ipv6.extend_from_slice(&packet[20..]);
        assert!(plans.select(&ipv6).is_none());
        let key6 = control::initial_tcp_plan_key(endpoint6, host.as_bytes()).unwrap();
        let command =
            control::encode_set_name(&key6, SHAPE_MODERN_TS, 6, &tls_plan_records([0x63; 16]))
                .unwrap();
        assert!(
            plans
                .handle(&control::read_frame(&mut command.as_slice()).unwrap())
                .ok
        );
        assert_eq!(plans.select(&ipv6).map(|plan| plan.id), Some([0x63; 16]));
        assert!(plans.select(&tcp_tls_packet(host)).is_none());
        assert!(
            plans
                .select(&tcp_tls_packet_with_options("other.test", &options))
                .is_none()
        );
        assert!(
            plans
                .select(&tcp_tls_packet_with_options(&key, &options))
                .is_none()
        );
        let mut other = packet.clone();
        other[19] = 3;
        assert!(plans.select(&other).is_none());
        other[19] = 2;
        other[22..24].copy_from_slice(&8443_u16.to_be_bytes());
        assert!(plans.select(&other).is_none());
        assert!(
            plans
                .select_with_quic_host_at_hook_probe(&packet, None, None, true)
                .is_none()
        );
        assert!(
            plans
                .select_with_quic_host_at_hook_probe(
                    &packet,
                    None,
                    Some(crate::netlink::R2O_NF_INET_LOCAL_OUT),
                    false,
                )
                .is_none()
        );

        let direct = |shape, identifier| {
            let bytes =
                control::encode_set_direct_initial_bypass(&key, shape, 4, Duration::from_secs(30))
                    .unwrap();
            let mut frame = control::read_frame(&mut bytes.as_slice()).unwrap();
            frame.body.extend_from_slice(&[identifier; 16]);
            frame
        };
        assert!(plans.handle(&direct(control::SHAPE_ECH_TS, 1)).ok);
        assert_eq!(plans.select(&packet).map(|plan| plan.id), Some([0x61; 16]));
        assert!(plans.handle(&direct(SHAPE_MODERN_TS, 2)).ok);
        assert!(plans.select(&packet).is_none());
        assert_eq!(select_initial(&plans, &without_timestamp, true), None);
        assert_eq!(plans.select(&ipv6).map(|plan| plan.id), Some([0x63; 16]));
        let position = plans
            .direct_initial
            .position((&key, 6, 4, SHAPE_MODERN_TS))
            .unwrap();
        plans.direct_initial.0[position].1 = Instant::now();
        assert_eq!(plans.select(&packet).map(|plan| plan.id), Some([0x61; 16]));
        assert!(plans.handle(&direct(SHAPE_MODERN_TS, 3)).ok);

        assert!(
            plans
                .handle(&set_name_shape(host, SHAPE_MODERN_TS, [0x62; 16]))
                .ok
        );
        assert_eq!(plans.select(&packet).map(|plan| plan.id), Some([0x62; 16]));
        let applied = plans.applied_event_for_packet(&ipv6, 9).unwrap();
        let delete = control::encode_delete_name_bound(&key6, 6, applied.binding).unwrap();
        assert!(
            plans
                .handle(&control::read_frame(&mut delete.as_slice()).unwrap())
                .ok
        );
        assert!(plans.select(&ipv6).is_none());
    }

    #[test]
    fn initial_ech_binding_matches_only_measured_endpoint_and_tcp_profile() {
        let host = "example.test";
        let endpoint = "198.51.100.2:443".parse().unwrap();
        let key = control::initial_tcp_plan_key(endpoint, host.as_bytes()).unwrap();
        let mut plans = NamePlans::default();
        let id = [0x67; 16];
        assert!(
            plans
                .handle(&set_name_shape(&key, control::SHAPE_ECH_TS, id))
                .ok
        );
        let packet = tcp_tls_packet_with_ech(host, true);
        let select = |packet: &[u8], timestamps| {
            plans
                .select_with_flow_context(
                    packet,
                    None,
                    None,
                    false,
                    false,
                    None,
                    None,
                    Some(timestamps),
                )
                .map(|selected| selected.plan().id)
        };
        assert_eq!(select(&packet, true), Some(id));
        assert_eq!(select(&packet, false), None);
        assert_eq!(select(&tcp_tls_packet(host), true), None);
        let mut other = packet.clone();
        other[19] = 3;
        assert_eq!(select(&other, true), None);
        other[19] = 2;
        other[22..24].copy_from_slice(&8443_u16.to_be_bytes());
        assert_eq!(select(&other, true), None);
    }

    #[test]
    fn measured_tls_endpoint_is_not_an_address_wide_rule() {
        use std::net::SocketAddr;

        for server in ["198.51.100.20:8443", "[2001:db8::20]:8443"] {
            let endpoint: SocketAddr = server.parse().unwrap();
            let other = SocketAddr::new(endpoint.ip(), 443);
            let mut plans = NamePlans::default();
            let set =
                control::encode_set_endpoint(endpoint, SHAPE_MODERN, &tls_plan_records([3; 16]))
                    .unwrap();
            assert!(
                plans
                    .handle(&control::read_frame(&mut set.as_slice()).unwrap())
                    .ok
            );
            assert_eq!(
                plans
                    .select(&no_sni_tls_packet(endpoint, 40_000))
                    .map(|p| p.id),
                Some([3; 16])
            );
            assert!(plans.select(&no_sni_tls_packet(other, 40_000)).is_none());
            let wrong = control::encode_delete_endpoint(other, SHAPE_MODERN).unwrap();
            assert!(
                plans
                    .handle(&control::read_frame(&mut wrong.as_slice()).unwrap())
                    .ok
            );
            assert!(plans.select(&no_sni_tls_packet(endpoint, 40_000)).is_some());
            let del = control::encode_delete_endpoint(endpoint, SHAPE_MODERN).unwrap();
            assert!(
                plans
                    .handle(&control::read_frame(&mut del.as_slice()).unwrap())
                    .ok
            );
            assert!(plans.select(&no_sni_tls_packet(endpoint, 40_000)).is_none());
        }
    }

    #[test]
    fn no_sni_tls_trial_requires_its_server_and_both_ports() {
        for endpoint in ["198.51.100.2:443", "[2001:db8::2]:8443"] {
            let endpoint = endpoint.parse::<std::net::SocketAddr>().unwrap();
            let address = super::Address::new(endpoint.ip());
            let family = address.family();
            let source_port = 40_000;
            let mut plans = NamePlans::default();
            for port in 41_000..41_000 + super::SMALL_CANDIDATE_TABLE as u16 {
                assert!(
                    plans
                        .handle(&endpoint_tls_probe_frame(
                            &endpoint.to_string(),
                            family,
                            port,
                            [0x51; 16],
                            [0x52; 16],
                        ))
                        .ok
                );
            }
            let ack = plans.handle(&endpoint_tls_probe_frame(
                &endpoint.to_string(),
                family,
                source_port,
                [0x61; 16],
                [0x62; 16],
            ));
            assert!(ack.ok, "{endpoint}: reason={}", ack.reason);
            assert_eq!(ack.trial_id, Some([0x62; 16]));
            let packet = no_sni_tls_packet(endpoint, source_port);
            assert_eq!(plans.select(&packet).map(|plan| plan.id), Some([0x61; 16]));
            let applied = plans.applied_event_for_packet(&packet, 9).unwrap();
            assert_eq!(applied.plan_id, [0x61; 16]);
            assert_eq!(applied.trial_id, [0x62; 16]);
            assert_eq!(applied.binding.family, family);
            assert!(applied.binding.temporary);
            assert_ne!(applied.binding.generation, 0);
            assert_eq!(applied.key[33..35], source_port.to_be_bytes());
            assert_eq!(applied.key[35..37], endpoint.port().to_be_bytes());

            let other_address = match endpoint.ip() {
                IpAddr::V4(_) => "198.51.100.3".parse().unwrap(),
                IpAddr::V6(_) => "2001:db8::3".parse().unwrap(),
            };
            for (server, port) in [
                (endpoint, source_port + 1),
                (
                    std::net::SocketAddr::new(other_address, endpoint.port()),
                    source_port,
                ),
                (
                    std::net::SocketAddr::new(endpoint.ip(), endpoint.port() + 1),
                    source_port,
                ),
            ] {
                let foreign = no_sni_tls_packet(server, port);
                assert!(plans.select(&foreign).is_none(), "{server}, source={port}");
                assert!(plans.applied_event_for_packet(&foreign, 10).is_none());
                assert!(!plans.has_tls_probe_at_endpoint(
                    family,
                    port,
                    super::Address::new(server.ip()),
                    server.port(),
                ));
                assert!(!plans.has_tls_candidate_target_endpoint(
                    None,
                    Some(super::Address::new(server.ip())),
                    family,
                    port,
                    server.port(),
                ));
            }
            assert!(
                plans
                    .find_target(None, Some(address), family, SHAPE_MODERN, source_port)
                    .is_none()
            );
            assert!(!plans.has_tls_candidate_target(None, Some(address), family, source_port));
            assert!(plans.has_tls_probe_at_endpoint(family, source_port, address, endpoint.port()));
            assert!(plans.has_tls_candidate_target_endpoint(
                None,
                Some(address),
                family,
                source_port,
                endpoint.port()
            ));
            assert!(!plans.has_tls_candidate_target_endpoint(
                Some(b"other.example"),
                Some(address),
                family,
                source_port,
                endpoint.port()
            ));

            // Первый сегмент ещё не содержит полного блока расширений.
            let mut partial = packet;
            partial.truncate(partial.len() - 2);
            let length = if family == 4 {
                partial.len()
            } else {
                partial.len() - 40
            };
            let length_offset = if family == 4 { 2 } else { 4 };
            partial[length_offset..length_offset + 2]
                .copy_from_slice(&(length as u16).to_be_bytes());
            let view = super::PacketView::parse(&partial).unwrap();
            let tcp = view.tcp_segment(&partial).unwrap();
            let hello = r2o_core::tls::parse(&partial[tcp.payload]);
            assert!(hello.is_client_hello && hello.extensions_truncated);
            assert!(hello.sni_range.is_none());
            assert_eq!(plans.select(&partial).map(|plan| plan.id), Some([0x61; 16]));
        }
    }

    #[test]
    fn no_sni_tls_trial_cleanup_preserves_other_trials_and_address_fallback() {
        let endpoint = "198.51.100.2:443".parse::<std::net::SocketAddr>().unwrap();
        let other_endpoint = "198.51.100.2:8443".parse::<std::net::SocketAddr>().unwrap();
        let mut plans = NamePlans::default();
        let permanent =
            encode_set_addr(endpoint.ip(), SHAPE_MODERN, &tls_plan_records([0x70; 16])).unwrap();
        assert!(
            plans
                .handle(&control::read_frame(&mut std::io::Cursor::new(permanent)).unwrap())
                .ok
        );
        for (server, id, trial) in [
            (endpoint, 0x71, 0x81),
            (other_endpoint, 0x72, 0x82),
            (endpoint, 0x73, 0x83),
        ] {
            assert!(
                plans
                    .handle(&endpoint_tls_probe_frame(
                        &server.to_string(),
                        4,
                        40_000,
                        [id; 16],
                        [trial; 16]
                    ))
                    .ok
            );
        }
        let packet = no_sni_tls_packet(endpoint, 40_000);
        let other_packet = no_sni_tls_packet(other_endpoint, 40_000);
        assert_eq!(plans.select(&packet).map(|plan| plan.id), Some([0x73; 16]));
        assert_eq!(
            plans.select(&other_packet).map(|plan| plan.id),
            Some([0x72; 16])
        );
        assert_eq!(
            plans
                .select(&no_sni_tls_packet(endpoint, 40_001))
                .map(|plan| plan.id),
            Some([0x70; 16])
        );
        for (trial, expected) in [(0x81, 0x73), (0x83, 0x70)] {
            let delete = control::encode_delete_name_probe_with_trial(
                &endpoint.to_string(),
                SHAPE_MODERN,
                4,
                40_000,
                Some([trial; 16]),
            )
            .unwrap();
            assert!(
                plans
                    .handle(&control::read_frame(&mut std::io::Cursor::new(delete)).unwrap())
                    .ok
            );
            assert_eq!(
                plans.select(&packet).map(|plan| plan.id),
                Some([expected; 16])
            );
            assert_eq!(
                plans.select(&other_packet).map(|plan| plan.id),
                Some([0x72; 16])
            );
        }
        plans.clear_probes();
        assert_eq!(
            plans.select(&other_packet).map(|plan| plan.id),
            Some([0x70; 16])
        );
        assert!(
            !plans
                .applied_event_for_packet(&packet, 11)
                .unwrap()
                .binding
                .temporary
        );
    }

    #[test]
    fn shared_probe_port_preserves_family_address_and_trial() {
        let address = super::Address::parse("198.51.100.2").unwrap();
        let records = stream_input_tls_records();
        let mut plans = NamePlans::default();
        for (host, family, source_port, trial) in [
            ("spare.example.com", 4, 41_997, 6),
            ("spare.example.com", 4, 41_998, 7),
            ("a.example.com", 4, 42_000, 3),
            ("a.example.com", 6, 41_000, 4),
            ("b.example.com", 4, 41_000, 1),
            ("198.51.100.2:443", 4, 41_000, 2),
            ("a.example.com", 4, 41_000, 5),
        ] {
            let frame = control::encode_set_name_probe(
                host,
                SHAPE_MODERN,
                family,
                source_port,
                &records,
                [trial; 16],
            )
            .unwrap();
            assert!(
                plans
                    .handle(&control::read_frame(&mut frame.as_slice()).unwrap())
                    .ok
            );
        }
        assert!(
            plans
                .find_target(None, None, 4, SHAPE_MODERN, 41_000)
                .is_none()
        );
        assert!(
            plans
                .find_target(None, None, 6, SHAPE_MODERN, 41_000)
                .is_some()
        );
        assert!(plans.has_tls_probe_at_endpoint(4, 41_000, address, 8443));
        for (host, source_port, trial) in [
            ("spare.example.com", 41_997, 6),
            ("spare.example.com", 41_998, 7),
            ("a.example.com", 41_000, 4),
            ("a.example.com", 41_000, 5),
            ("b.example.com", 41_000, 1),
        ] {
            let frame = control::encode_delete_name_probe_with_trial(
                host,
                SHAPE_MODERN,
                4,
                source_port,
                Some([trial; 16]),
            )
            .unwrap();
            assert!(
                plans
                    .handle(&control::read_frame(&mut frame.as_slice()).unwrap())
                    .ok
            );
            if host == "a.example.com" {
                assert_eq!(
                    plans
                        .find_target(Some(host.as_bytes()), None, 4, SHAPE_MODERN, 41_000)
                        .is_some(),
                    trial != 5
                );
            }
        }
        assert!(!plans.has_tls_probe_on_port(4, 41_997));
        assert!(!plans.has_tls_probe_on_port(4, 41_998));
        assert!(
            plans
                .find_target(None, None, 4, SHAPE_MODERN, 41_000)
                .is_none()
        );
        assert!(plans.has_tls_probe_at_endpoint(4, 41_000, address, 443));
        assert!(!plans.has_tls_probe_at_endpoint(4, 41_000, address, 8443));
        assert!(
            plans
                .find_target(Some(b"a.example.com"), None, 6, SHAPE_MODERN, 41_000)
                .is_some()
        );
        assert!(
            plans
                .find_target(Some(b"a.example.com"), None, 4, SHAPE_MODERN, 42_000)
                .is_some()
        );
    }

    #[test]
    fn endpoint_probe_selection_rejects_ambiguous_shapes_with_shared_plans() {
        let endpoint = "198.51.100.2:443".parse::<std::net::SocketAddr>().unwrap();
        let address = super::Address::new(endpoint.ip());
        let records = stream_input_tls_records();
        let mut plans = NamePlans::default();
        for port in 41_000..41_128 {
            let frame = control::encode_set_name_probe(
                &endpoint.to_string(),
                SHAPE_MODERN,
                4,
                port,
                &records,
                [1; 16],
            )
            .unwrap();
            assert!(
                plans
                    .handle(&control::read_frame(&mut frame.as_slice()).unwrap())
                    .ok
            );
        }
        let port = 41_000;
        assert!(
            plans
                .find_tcp_endpoint_probe(address, 4, 0, port, 443, true)
                .is_some()
        );
        let frame =
            control::encode_set_name_probe(&endpoint.to_string(), 0, 4, port, &records, [2; 16])
                .unwrap();
        assert!(
            plans
                .handle(&control::read_frame(&mut frame.as_slice()).unwrap())
                .ok
        );
        assert!(
            plans
                .find_tcp_endpoint_probe(address, 4, 0, port, 443, true)
                .is_none()
        );
        let selected = plans
            .find_tcp_endpoint_probe(address, 4, 0, port, 443, false)
            .unwrap();
        let binding = selected.binding().unwrap();
        assert_eq!(binding.trial_id, [1; 16]);
        let original = plans
            .probes
            .entries
            .iter()
            .map(|entry| &entry.probe)
            .find(|probe| probe.generation == binding.generation)
            .unwrap();
        let any = plans
            .probes
            .entries
            .iter()
            .map(|entry| &entry.probe)
            .find(|probe| probe.trial_id == [2; 16])
            .unwrap();
        assert_ne!(original.generation, any.generation);
        assert!(std::sync::Arc::ptr_eq(&original.plan, &any.plan));

        assert_eq!(
            plans.find_target(None, Some(address), 4, SHAPE_MODERN, port),
            None
        );
        assert!(plans.probes.entries.capacity() > 64);
        plans.clear_probes();
        assert_eq!(plans.probes.entries.capacity(), 0);
    }

    #[test]
    fn endpoint_tls_probe_is_fallback_and_name_plan_wins() {
        let mut plans = NamePlans::default();
        for (key, family) in [
            ("198.51.100.2:0", 4),
            ("198.51.100.2:443", 6),
            ("[2001:db8::2]:443", 4),
            ("198.51.100.2", 4),
            ("example.test:443", 4),
        ] {
            assert!(
                !plans
                    .handle(&endpoint_tls_probe_frame(
                        key, family, 40_000, [1; 16], [2; 16]
                    ))
                    .ok,
                "{key}, family={family}"
            );
        }
        let endpoint = "198.51.100.2:443";
        assert!(
            !plans
                .handle(&set_name_shape(endpoint, SHAPE_MODERN, [3; 16]))
                .ok
        );
        assert!(
            plans
                .handle(&endpoint_tls_probe_frame(
                    endpoint, 4, 50_000, [4; 16], [5; 16]
                ))
                .ok
        );
        let named_packet = tcp_tls_packet("example.test");
        // До появления именного плана первый ClientHello защищает endpoint-проба.
        assert_eq!(
            plans.select(&named_packet).map(|plan| plan.id),
            Some([4; 16])
        );
        assert!(
            plans
                .handle(&set_name_shape("example.test", SHAPE_MODERN, [6; 16]))
                .ok
        );
        assert_eq!(
            plans.select(&named_packet).map(|plan| plan.id),
            Some([6; 16])
        );
        assert_eq!(
            plans
                .select(&no_sni_tls_packet(endpoint.parse().unwrap(), 50_000))
                .map(|plan| plan.id),
            Some([4; 16])
        );

        assert!(
            plans
                .handle(&endpoint_tls_probe_frame(
                    "[2001:0DB8:0:0:0:0:0:2]:443",
                    6,
                    40_000,
                    [7; 16],
                    [8; 16]
                ))
                .ok
        );
        let delete = control::encode_delete_name_probe_with_trial(
            "[2001:db8::2]:443",
            SHAPE_MODERN,
            6,
            40_000,
            Some([8; 16]),
        )
        .unwrap();
        assert!(
            plans
                .handle(&control::read_frame(&mut std::io::Cursor::new(delete)).unwrap())
                .ok
        );
        assert!(
            plans
                .select(&no_sni_tls_packet(
                    "[2001:db8::2]:443".parse().unwrap(),
                    40_000
                ))
                .is_none()
        );
    }

    #[test]
    fn http_candidate_respects_source_port() {
        let mut plans = NamePlans::default();
        plans.plans.insert(
            NamePlanKey {
                host: "permanent.example".into(),
                family: 4,
                shape: SHAPE_HTTP,
            },
            InstalledPlan {
                scope: (),
                plan: Plan::default().into(),
                generation: 1,
                last_used: std::cell::Cell::new(0),
            },
        );
        assert!(plans.has_http_candidate(4, 0));
        assert!(!plans.has_http_candidate(4, 40_000));

        plans.probes.insert(
            NameProbeKey {
                name: NamePlanKey {
                    host: "probe.example".into(),
                    family: 4,
                    shape: SHAPE_HTTP,
                },
                source_port: 40_000,
            },
            ProbePlan {
                plan: Plan::default().into(),
                trial_id: [0x44; 16],
                generation: 2,
                last_used: std::cell::Cell::new(0),
            },
        );
        assert!(plans.has_http_candidate(4, 40_000));
        assert!(!plans.has_http_candidate(6, 40_000));
    }

    #[test]
    fn shape_misses_count_known_name_with_wrong_tcp_shape() {
        let mut plans = NamePlans::default();
        assert!(
            plans
                .handle(&set_name_shape("example.test", SHAPE_LEGACY, [0x77; 16]))
                .ok
        );
        let packet = tcp_tls_packet("example.test");
        assert!(plans.select(&packet).is_none());
        assert_eq!(plans.r2o_shape_misses(), 1);
    }

    #[test]
    fn delete_name_probe_accepts_unknown_shape() {
        let mut plans = NamePlans::default();
        let mut body = vec![b"example.test".len() as u8];
        body.extend_from_slice(b"example.test");
        body.extend_from_slice(&[0, 4]);
        body.extend_from_slice(&40_000_u16.to_be_bytes());
        let ack = plans.handle(&Frame {
            kind: COMMAND_DEL_NAME_PROBE,
            body,
        });
        assert!(ack.ok);
        assert_eq!(ack.reason, control::ACK_OK);
    }

    #[test]
    fn cancelled_name_probe_cannot_remove_a_later_trial_on_the_same_port() {
        let mut plans = NamePlans::default();
        let key = NameProbeKey {
            name: NamePlanKey {
                host: "probe.example".into(),
                family: 4,
                shape: SHAPE_MODERN,
            },
            source_port: 40_000,
        };
        plans.probes.insert(
            key.clone(),
            ProbePlan {
                plan: Plan::default().into(),
                trial_id: [2; 16],
                generation: 1,
                last_used: std::cell::Cell::new(0),
            },
        );

        let mut body = vec![b"probe.example".len() as u8];
        body.extend_from_slice(b"probe.example");
        body.extend_from_slice(&[SHAPE_MODERN, 4]);
        body.extend_from_slice(&40_000_u16.to_be_bytes());
        body.extend_from_slice(&[1; 16]);
        let mut command = Frame {
            kind: COMMAND_DEL_NAME_PROBE,
            body,
        };
        let old = plans.handle(&command);
        assert_eq!(old.trial_id, Some([1; 16]));
        assert!(old.ok);
        assert_eq!(plans.probes.get(&key).unwrap().trial_id, [2; 16]);

        let trial_offset = command.body.len() - 16;
        command.body[trial_offset..].fill(2);
        let current = plans.handle(&command);
        assert_eq!(current.trial_id, Some([2; 16]));
        assert!(current.ok);
        assert!(!plans.probes.contains_key(&key));
    }

    #[test]
    fn plan_count_excludes_name_probes() {
        let mut plans = NamePlans::default();
        plans.probes.insert(
            NameProbeKey {
                name: NamePlanKey {
                    host: "probe.example".into(),
                    family: 4,
                    shape: SHAPE_MODERN,
                },
                source_port: 40_000,
            },
            ProbePlan {
                plan: Plan::default().into(),
                trial_id: [0x33; 16],
                generation: 1,
                last_used: std::cell::Cell::new(0),
            },
        );
        assert_eq!(plans.r2o_plan_count(), 0);
        assert_eq!(plans.exact_usage(), 1);
    }

    #[test]
    fn prune_expired_probes_matches_lazy_probe_drop() {
        let now = Instant::now();
        let mut plans = NamePlans::default();
        plans.insert_addr_probe(
            [0x11; control::KEY_LEN],
            AddrProbePlan {
                plan: Plan::default().into(),
                trial_id: [0x21; 16],
                generation: 1,
                expires: now - Duration::from_millis(1),
                dns: None,
            },
        );
        plans.insert_addr_probe(
            [0x12; control::KEY_LEN],
            AddrProbePlan {
                plan: Plan::default().into(),
                trial_id: [0x22; 16],
                generation: 2,
                expires: now + Duration::from_secs(1),
                dns: None,
            },
        );
        plans.insert_voice_addr_probe(
            VoiceProbeKey {
                client: Ipv4Addr::new(192, 0, 2, 1),
                server: Ipv4Addr::new(198, 51, 100, 2),
                server_port: 443,
            },
            VoiceProbePlan {
                plan: Plan::default().into(),
                trial_id: [0x23; 16],
                generation: 3,
                expires: now - Duration::from_millis(1),
            },
        );
        let revision = plans.revision();
        plans.prune_expired_probes(now);
        assert_eq!(plans.addr_probes.len(), 1);
        assert_eq!(plans.voice_addr_probes.len(), 0);
        assert_eq!(plans.revision(), revision.wrapping_add(1));
    }

    #[test]
    fn flow_probe_expiry_respects_refresh_and_releases_storage() {
        let now = Instant::now();
        let early = now + Duration::from_secs(1);
        let late = now + Duration::from_secs(2);
        let mut plans = NamePlans::default();
        let plan = plans.share_plan(Plan::default());
        for i in 0..128u16 {
            let mut key = [0; control::KEY_LEN];
            key[..2].copy_from_slice(&i.to_be_bytes());
            plans.insert_addr_probe(
                key,
                AddrProbePlan {
                    plan: plan.clone(),
                    trial_id: [1; 16],
                    generation: u64::from(i) + 1,
                    expires: early,
                    dns: None,
                },
            );
        }
        plans.insert_addr_probe(
            [0; control::KEY_LEN],
            AddrProbePlan {
                plan,
                trial_id: [1; 16],
                generation: 129,
                expires: late,
                dns: None,
            },
        );
        assert!(plans.addr_probes.capacity() > 64);
        plans.prune_expired_probes(now);
        assert_eq!(plans.flow_probe_count(), 128);
        assert_eq!(plans.revision(), 0);
        plans.prune_expired_probes(early);
        assert_eq!(plans.flow_probe_count(), 1);
        assert_eq!(plans.addr_probe_expiry, Some(late));
        assert_eq!(plans.revision(), 1);
        plans.prune_expired_probes(early);
        assert_eq!(plans.revision(), 1);
        plans.prune_expired_probes(late);
        assert_eq!(plans.flow_probe_count(), 0);
        assert_eq!(plans.addr_probe_expiry, None);
        assert_eq!(plans.addr_probes.capacity(), 0);
        assert_eq!(plans.revision(), 2);
    }

    #[test]
    fn probe_count_counts_addr_and_voice_probes() {
        let now = std::time::Instant::now();
        let mut plans = NamePlans::default();
        plans.insert_addr_probe(
            [0x11; control::KEY_LEN],
            AddrProbePlan {
                plan: Plan::default().into(),
                trial_id: [0x21; 16],
                generation: 1,
                expires: now,
                dns: None,
            },
        );
        plans.insert_voice_addr_probe(
            VoiceProbeKey {
                client: Ipv4Addr::new(192, 0, 2, 1),
                server: Ipv4Addr::new(198, 51, 100, 2),
                server_port: 443,
            },
            VoiceProbePlan {
                plan: Plan::default().into(),
                trial_id: [0x22; 16],
                generation: 2,
                expires: now,
            },
        );
        assert_eq!(plans.r2o_probe_count(now), 2);
        plans.clear_probes();
        assert_eq!(plans.r2o_probe_count(now), 0);
    }

    #[test]
    fn clearing_probes_removes_quic_deny_name_plans() {
        let mut plans = NamePlans::default();
        let mut deny_body = vec![b"deny.test".len() as u8];
        deny_body.extend_from_slice(b"deny.test");
        deny_body.extend_from_slice(&[SHAPE_QUIC, 4]);
        deny_body.extend_from_slice(&quic_deny_plan_records([0x44; 16]));
        assert!(
            plans
                .handle(&Frame {
                    kind: COMMAND_SET_NAME,
                    body: deny_body,
                })
                .ok
        );
        assert!(
            plans
                .handle(&set_name_shape("keep.test", SHAPE_MODERN, [0x55; 16]))
                .ok
        );
        assert_eq!(plans.r2o_plan_count(), 2);

        plans.clear_probes();

        assert_eq!(plans.r2o_plan_count(), 1);
        assert!(plans.find_exact(b"keep.test", 4, SHAPE_MODERN).is_some());
        assert!(plans.find_exact(b"deny.test", 4, SHAPE_QUIC).is_none());
    }

    fn http_tcp_packet(host: &[u8], source_port: u16) -> Vec<u8> {
        let request = [b"GET / HTTP/1.1\r\nHost: ".as_slice(), host, b"\r\n\r\n"].concat();
        let mut packet = vec![0; 40 + request.len()];
        packet[0] = 0x45;
        let total_len = packet.len() as u16;
        packet[2..4].copy_from_slice(&total_len.to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
        packet[16..20].copy_from_slice(&[198, 51, 100, 2]);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&80_u16.to_be_bytes());
        packet[32] = 5 << 4;
        packet[33] = 0x18;
        packet[40..].copy_from_slice(&request);
        packet
    }

    fn udp_packet(payload: &[u8], destination_port: u16) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let mut packet = vec![0; 20 + udp_len];
        packet[0] = 0x45;
        let total_len = packet.len() as u16;
        packet[2..4].copy_from_slice(&total_len.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
        packet[16..20].copy_from_slice(&[198, 51, 100, 2]);
        packet[20..22].copy_from_slice(&12345_u16.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        packet[28..].copy_from_slice(payload);
        packet
    }

    fn set_name(host: &str) -> Frame {
        let mut body = vec![host.len() as u8];
        body.extend_from_slice(host.as_bytes());
        body.extend_from_slice(&[SHAPE_MODERN, 4]);
        body.extend_from_slice(&plan_header(0, 2));
        body.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        body.extend_from_slice(&[0; 16]);
        body.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x06, 0x01]);
        Frame {
            kind: COMMAND_SET_NAME,
            body,
        }
    }

    fn set_quic_name(host: &str) -> Frame {
        let mut body = vec![host.len() as u8];
        body.extend_from_slice(host.as_bytes());
        body.extend_from_slice(&[SHAPE_QUIC, 4]);
        body.extend_from_slice(&plan_header(10, 3));
        body.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        body.extend_from_slice(&[0; 16]);
        body.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x11, 0x02]);
        body.extend_from_slice(&[0x01, 0x0f, 0x00, 0x01, 0x01]);
        Frame {
            kind: COMMAND_SET_NAME,
            body,
        }
    }

    fn tcp_tls_packet(host: &str) -> Vec<u8> {
        tcp_tls_packet_with_ech(host, false)
    }

    fn tcp_tls_packet_with_ech(host: &str, ech: bool) -> Vec<u8> {
        let host = host.as_bytes();
        let mut server_name = Vec::with_capacity(host.len() + 5);
        server_name.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        server_name.push(0);
        server_name.extend_from_slice(&(host.len() as u16).to_be_bytes());
        server_name.extend_from_slice(host);

        let mut extensions = Vec::new();
        if !host.is_empty() {
            extensions.extend_from_slice(&[0x00, 0x00]);
            extensions.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&server_name);
        }
        extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
        if ech {
            extensions
                .extend_from_slice(&[0xfe, 0x0d, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0xaa, 0xbb]);
        }

        let mut hello = vec![0x03, 0x03];
        hello.extend_from_slice(&[0x42; 32]);
        hello.extend_from_slice(&[0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
        hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        hello.extend_from_slice(&extensions);

        let mut handshake = vec![0x01];
        handshake.extend_from_slice(&[
            ((hello.len() >> 16) & 0xff) as u8,
            ((hello.len() >> 8) & 0xff) as u8,
            (hello.len() & 0xff) as u8,
        ]);
        handshake.extend_from_slice(&hello);

        let mut payload = vec![0x16, 0x03, 0x01];
        payload.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        payload.extend_from_slice(&handshake);

        let mut packet = vec![0; 40 + payload.len()];
        packet[0] = 0x45;
        let total_len = packet.len() as u16;
        packet[2..4].copy_from_slice(&total_len.to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
        packet[16..20].copy_from_slice(&[198, 51, 100, 2]);
        packet[20..22].copy_from_slice(&50_000_u16.to_be_bytes());
        packet[22..24].copy_from_slice(&443_u16.to_be_bytes());
        packet[32] = 5 << 4;
        packet[33] = 0x18;
        packet[40..].copy_from_slice(&payload);
        packet
    }

    fn set_name_shape(host: &str, shape: u8, id: [u8; 16]) -> Frame {
        let mut body = vec![host.len() as u8];
        body.extend_from_slice(host.as_bytes());
        body.extend_from_slice(&[shape, 4]);
        body.extend_from_slice(&plan_header(0, 2));
        body.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        body.extend_from_slice(&id);
        body.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x06, 0x01]);
        Frame {
            kind: COMMAND_SET_NAME,
            body,
        }
    }

    fn tcp_tls_packet_with_options(host: &str, options: &[u8]) -> Vec<u8> {
        assert_eq!(options.len() % 4, 0);
        let mut base = tcp_tls_packet(host);
        let payload = base.split_off(40);
        let mut packet = base;
        packet[32] = (((20 + options.len()) / 4) as u8) << 4;
        packet.extend_from_slice(options);
        packet.extend_from_slice(&payload);
        let total_len = packet.len() as u16;
        packet[2..4].copy_from_slice(&total_len.to_be_bytes());
        packet
    }

    #[test]
    fn tcp_shape_context_8_13_selects_by_timestamp_profile() {
        let mut plans = NamePlans::default();
        assert!(
            plans
                .handle(&set_name_shape(
                    "example.test",
                    r2o_core::control::SHAPE_MODERN_NO_TS,
                    [0xA1; 16],
                ))
                .ok
        );
        assert!(
            plans
                .handle(&set_name_shape(
                    "example.test",
                    r2o_core::control::SHAPE_MODERN_TS,
                    [0xB2; 16],
                ))
                .ok
        );

        let no_ts = tcp_tls_packet("example.test");
        assert_eq!(plans.select(&no_ts).map(|plan| plan.id), Some([0xA1; 16]));

        let with_ts =
            tcp_tls_packet_with_options("example.test", &[1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0]);
        assert_eq!(plans.select(&with_ts).map(|plan| plan.id), Some([0xB2; 16]));

        // Точный контекст имеет приоритет над базовой формой.
        let mut both = NamePlans::default();
        assert!(
            both.handle(&set_name_shape(
                "example.test",
                r2o_core::control::SHAPE_MODERN,
                [0xC3; 16],
            ))
            .ok
        );
        assert!(
            both.handle(&set_name_shape(
                "example.test",
                r2o_core::control::SHAPE_MODERN_TS,
                [0xB2; 16],
            ))
            .ok
        );
        assert_eq!(both.select(&with_ts).map(|plan| plan.id), Some([0xB2; 16]));
        assert_eq!(both.select(&no_ts).map(|plan| plan.id), Some([0xC3; 16]));

        // Базовая форма остаётся совместимым мостом, пока R2O-контроллер
        // ставит планы без контекста 8–13.
        let mut base_only = NamePlans::default();
        assert!(
            base_only
                .handle(&set_name_shape(
                    "example.test",
                    r2o_core::control::SHAPE_MODERN,
                    [0xC3; 16],
                ))
                .ok
        );
        assert_eq!(
            base_only.select(&with_ts).map(|plan| plan.id),
            Some([0xC3; 16])
        );
        assert_eq!(
            base_only.select(&no_ts).map(|plan| plan.id),
            Some([0xC3; 16])
        );
    }

    #[test]
    fn control_server_exposes_listen_and_peer_fds() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("r2o-control-fds-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("control.sock");
        let mut server = ControlServer::open(&path, u16::MAX as u32).unwrap();
        assert!(server.listen_fd() >= 0);
        assert_eq!(server.peer_fd(), -1);

        let mut client = UnixStream::connect(&path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        assert!(server.poll().unwrap().is_empty());
        assert!(server.peer_fd() >= 0);
        assert_eq!(
            control::read_frame(&mut client).unwrap().kind,
            control::EVENT_PROTOCOL
        );

        drop(client);
        assert!(server.poll().unwrap().is_empty());
        assert_eq!(server.peer_fd(), -1);

        drop(server);
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn control_sent_counts_only_frames_queued_into_the_ring() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("r2o-control-sent-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("control.sock");
        let mut server = ControlServer::open(&path, u16::MAX as u32).unwrap();
        assert_eq!(server.sent_events(), 0);
        let mut client = UnixStream::connect(&path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        assert!(server.poll().unwrap().is_empty());
        // Приветствие — первый кадр, целиком попавший в кольцо.
        assert_eq!(server.sent_events(), 1);
        assert_eq!(
            control::read_frame(&mut client).unwrap().kind,
            control::EVENT_PROTOCOL
        );

        server.send_event(EVENT_HELLO, &[1, 2, 3]).unwrap();
        assert_eq!(server.sent_events(), 2);
        assert_eq!(control::read_frame(&mut client).unwrap().kind, EVENT_HELLO);

        // При переполнении очереди целый кадр учитывается как потерянный
        // и не попадает в счётчик отправленных событий.
        server.output_bytes = super::MAX_CONTROL_OUTPUT;
        server.send_event(EVENT_HELLO, &[4]).unwrap();
        assert_eq!(server.sent_events(), 2);
        assert_eq!(server.dropped_events(), 1);
        server.output_bytes = 0;

        server.send_event(EVENT_HELLO, &[5]).unwrap();
        assert_eq!(server.sent_events(), 3);

        drop(client);
        drop(server);
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn control_poll_processes_all_complete_frames_not_just_256() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("r2o-control-many-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("control.sock");
        let mut server = ControlServer::open(&path, u16::MAX as u32).unwrap();
        let mut client = UnixStream::connect(&path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();

        let mut wire = Vec::new();
        for index in 0..300u16 {
            wire.extend_from_slice(
                &control::encode_frame(COMMAND_ARM_SHAPE, &index.to_be_bytes()).unwrap(),
            );
        }
        client.write_all(&wire).unwrap();

        let frames = server.poll().unwrap();
        assert_eq!(frames.len(), 300);
        assert_eq!(frames[0].body, 0u16.to_be_bytes());
        assert_eq!(frames[299].body, 299u16.to_be_bytes());

        drop(client);
        drop(server);
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn disconnect_hook_fires_once_on_live_peer_disconnect() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("r2o-control-hook-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("control.sock");
        let mut server = ControlServer::open(&path, u16::MAX as u32).unwrap();
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hook_calls = std::sync::Arc::clone(&calls);
        server.set_disconnect_hook(move || {
            hook_calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        });
        let mut client = UnixStream::connect(&path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        assert!(server.poll().unwrap().is_empty());
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(
            control::read_frame(&mut client).unwrap().kind,
            control::EVENT_PROTOCOL
        );
        drop(client);
        assert!(server.poll().unwrap().is_empty());
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert!(server.poll().unwrap().is_empty());
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        drop(server);
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn read_probe_flow_matches_canonical_layout() {
        let mut body = [0_u8; control::KEY_LEN];
        body[0] = 4;
        body[1..5].copy_from_slice(&[192, 0, 2, 1]);
        body[17..21].copy_from_slice(&[198, 51, 100, 2]);
        body[35..37].copy_from_slice(&443_u16.to_be_bytes());
        body[37] = 17;
        let key = super::r2o_read_probe_flow(&body).unwrap();
        assert_eq!(key[0], 4);
        assert_eq!(key[37], 17);

        let mut noncanonical = body;
        noncanonical[5] = 1;
        assert!(super::r2o_read_probe_flow(&noncanonical).is_none());

        let mut v6 = [0_u8; control::KEY_LEN];
        v6[0] = 6;
        v6[1..17].fill(0x20);
        v6[17..33].fill(0x30);
        v6[35..37].copy_from_slice(&443_u16.to_be_bytes());
        v6[37] = 17;
        assert!(super::r2o_read_probe_flow(&v6).is_some());

        let mut bad_family = body;
        bad_family[0] = 5;
        assert!(super::r2o_read_probe_flow(&bad_family).is_none());
    }

    #[test]
    fn control_out_ring_matches_c_65536_bytes() {
        assert_eq!(super::MAX_CONTROL_OUTPUT, 65536);
    }

    #[test]
    fn area_names_allow_single_label_and_numeric() {
        let records = tls_plan_records([0x31; 16]);
        for name in ["localhost", "12345", "a"] {
            let bytes = r2o_core::control::encode_set_suffix(
                name,
                r2o_core::control::SHAPE_MODERN,
                4,
                &records,
            )
            .unwrap();
            let mut frame =
                r2o_core::control::read_frame(&mut std::io::Cursor::new(bytes)).unwrap();
            // R2O-контроллер оборачивает area-команды `control_frame_with_area_id`.
            frame.body.extend_from_slice(&[0; 16]);
            let ack = NamePlans::default().handle(&frame);
            assert!(ack.ok, "suffix {name}: reason={}", ack.reason);
        }
        for name in ["-bad", "bad-", "a..b", "a_b", "a."] {
            let bytes = r2o_core::control::encode_set_suffix(
                name,
                r2o_core::control::SHAPE_MODERN,
                4,
                &records,
            )
            .unwrap();
            let mut frame =
                r2o_core::control::read_frame(&mut std::io::Cursor::new(bytes)).unwrap();
            frame.body.extend_from_slice(&[0; 16]);
            assert!(
                !NamePlans::default().handle(&frame).ok,
                "suffix {name} должен быть отвергнут"
            );
        }

        let bytes =
            r2o_core::control::encode_set_bypass("12345", 6, r2o_core::control::SHAPE_MODERN, 4)
                .unwrap();
        let mut frame = r2o_core::control::read_frame(&mut std::io::Cursor::new(bytes)).unwrap();
        frame.body.extend_from_slice(&[0; 16]);
        assert!(NamePlans::default().handle(&frame).ok);
    }

    #[test]
    fn exact_names_match_case_insensitively_like_name_eq() {
        let mut plans = NamePlans::default();
        assert!(plans.handle(&set_name("Example.Test")).ok);
        assert!(plans.select(&tcp_tls_packet("example.test")).is_some());
        assert!(plans.select(&tcp_tls_packet("EXAMPLE.TEST")).is_some());
    }

    #[test]
    fn name_probe_rejects_all_zero_trial_id_like_c() {
        let records = tls_plan_records([0x51; 16]);
        let frame = |trial_id: [u8; 16]| {
            let bytes = r2o_core::control::encode_set_name_probe(
                "probe.example",
                r2o_core::control::SHAPE_MODERN,
                4,
                40000,
                &records,
                trial_id,
            )
            .unwrap();
            r2o_core::control::read_frame(&mut std::io::Cursor::new(bytes)).unwrap()
        };
        assert!(!NamePlans::default().handle(&frame([0; 16])).ok);
        assert!(NamePlans::default().handle(&frame([0x51; 16])).ok);
    }

    #[test]
    fn broad_name_and_addr_deletion_removes_all_shapes_like_c() {
        let mut plans = NamePlans::default();
        assert!(
            plans
                .handle(&set_name_shape(
                    "wide.example",
                    r2o_core::control::SHAPE_MODERN,
                    [0x61; 16],
                ))
                .ok
        );
        assert!(
            plans
                .handle(&set_name_shape(
                    "wide.example",
                    r2o_core::control::SHAPE_LEGACY,
                    [0x62; 16],
                ))
                .ok
        );
        assert_eq!(plans.plans.len(), 2);
        assert!(plans.delete_name_family_all("wide.example", 4));
        assert!(plans.plans.is_empty());
        assert!(!plans.delete_name_family_all("wide.example", 4));

        let address = super::Address::new(super::IpAddr::V4(super::Ipv4Addr::new(198, 51, 100, 9)));
        for shape in [
            r2o_core::control::SHAPE_MODERN,
            r2o_core::control::SHAPE_LEGACY,
        ] {
            plans.addr_plans.insert(
                super::AddrPlanKey {
                    address,
                    shape,
                    port: 0,
                },
                InstalledPlan {
                    scope: (),
                    plan: Plan::default().into(),
                    generation: 1,
                    last_used: std::cell::Cell::new(0),
                },
            );
        }
        assert!(plans.find_addr_any(address).is_some());
        assert!(plans.delete_addr_all(address));
        assert!(plans.addr_plans.is_empty());
        assert!(plans.find_addr_any(address).is_none());
    }

    #[test]
    fn binding_generation_is_monotonic_independent_of_revision() {
        let mut plans = NamePlans::default();
        assert!(plans.handle(&set_name("a.example")).ok);
        assert!(plans.handle(&set_name("b.example")).ok);
        let generations: Vec<u64> = plans.plans.values().map(|plan| plan.generation).collect();
        assert_eq!(generations.len(), 2);
        assert!(generations.iter().all(|generation| *generation >= 1));
        assert_ne!(generations[0], generations[1]);
    }

    #[test]
    fn applied_events_use_installed_shape_and_generation_for_shared_plan_id() {
        let mut plans = NamePlans::default();
        let id = [0x73; 16];
        assert!(
            plans
                .handle(&set_name_shape("a.example", SHAPE_MODERN, id))
                .ok
        );
        assert!(
            plans
                .handle(&set_name_shape("b.example", SHAPE_GRANDFATHER, id))
                .ok
        );
        let first = plans
            .applied_event_for_packet(&tcp_tls_packet("a.example"), 1)
            .unwrap();
        let packet = tcp_tls_packet("b.example");
        let selected = plans
            .select_bound_plan_at_hook_probe(&packet, None, None, false)
            .unwrap();
        assert!(std::ptr::eq(
            plans.select(&tcp_tls_packet("a.example")).unwrap(),
            selected.plan(),
        ));
        let second = plans.applied_event_for_plan(&packet, 2, selected).unwrap();
        assert_eq!(second.plan_id, first.plan_id);
        assert_eq!(first.binding.shape, SHAPE_MODERN);
        assert_eq!(second.binding.shape, SHAPE_GRANDFATHER);
        assert_eq!(second.binding.generation, first.binding.generation + 1);
        assert!(
            NamePlans::default()
                .applied_event_for_plan(&packet, 2, selected)
                .is_none()
        );
    }

    #[test]
    fn replacing_an_identical_id_with_a_different_plan_keeps_other_bindings() {
        let mut plans = NamePlans::default();
        let set_with_pace = |host, pace| {
            let mut records = plan_header(0, 3);
            records.extend_from_slice(&tls_plan_records([0; 16])[12..]);
            records.extend_from_slice(&[0x01, 0x05, 0, 4, 0, 0, 0, pace]);
            let command = control::encode_set_name(host, SHAPE_MODERN, 4, &records).unwrap();
            control::read_frame(&mut std::io::Cursor::new(command)).unwrap()
        };
        let a = set_with_pace("a.example", 0);
        let b = set_with_pace("b.example", 0);
        assert!(plans.handle(&a).ok);
        assert!(plans.handle(&b).ok);
        let records_start = 1 + "a.example".len() + 2;
        let wire = &a.body[records_start..];
        assert!(plans.cached_plan_wire(wire).is_some());

        let different = set_with_pace("a.example", 7);
        assert!(plans.handle(&different).ok);

        let a = plans.select(&tcp_tls_packet("a.example")).unwrap();
        let b = plans.select(&tcp_tls_packet("b.example")).unwrap();
        assert_eq!(a.id, b.id);
        assert_eq!((a.pace_us, b.pace_us), (7, 0));
        assert!(plans.delete_name_all("a.example"));
        assert!(plans.delete_name_all("b.example"));
        assert!(
            plans
                .recent_plans
                .iter()
                .all(|plan| plan.strong_count() == 0)
        );
        assert!(plans.cached_plan_wire(wire).is_none());
    }

    #[test]
    fn find_addr_modern_shape_for_ech_covers_no_ts_and_ts() {
        let address = super::Address::new(super::IpAddr::V4(super::Ipv4Addr::new(198, 51, 100, 2)));
        let mut plans = NamePlans::default();
        for shape in [
            r2o_core::control::SHAPE_MODERN_NO_TS,
            r2o_core::control::SHAPE_MODERN_TS,
        ] {
            plans.addr_plans.insert(
                super::AddrPlanKey {
                    address,
                    shape,
                    port: 0,
                },
                InstalledPlan {
                    scope: (),
                    plan: Plan::default().into(),
                    generation: 1,
                    last_used: std::cell::Cell::new(0),
                },
            );
        }
        assert!(
            plans
                .find_addr(address, r2o_core::control::SHAPE_ECH_NO_TS)
                .is_some()
        );
        assert!(
            plans
                .find_addr(address, r2o_core::control::SHAPE_ECH_TS)
                .is_some()
        );
        assert!(
            plans
                .find_addr(address, r2o_core::control::SHAPE_ECH_TCP)
                .is_none()
        );
    }

    #[test]
    fn set_suffix_accepts_exactly_c_shape_transports() {
        let name = "area.example";
        let tcp = tls_plan_records([0x41; 16]);
        let quic = quic_plan_records([0x42; 16]);
        let frame = |shape: u8, records: &[u8]| {
            let mut body = vec![name.len() as u8];
            body.extend_from_slice(name.as_bytes());
            body.extend_from_slice(&[shape, 4]);
            body.extend_from_slice(records);
            body.extend_from_slice(&[0; 16]);
            Frame {
                kind: COMMAND_SET_SUFFIX,
                body,
            }
        };

        for shape in [1_u8, 2, 6, 8, 9, 10, 11, 12, 13] {
            let ack = NamePlans::default().handle(&frame(shape, &tcp));
            assert!(ack.ok, "shape {shape}: reason={}", ack.reason);
        }
        let ack = NamePlans::default().handle(&frame(r2o_core::control::SHAPE_QUIC, &quic));
        assert!(ack.ok, "QUIC: reason={}", ack.reason);

        for shape in [0_u8, 4, 5, 7, 14] {
            let ack = NamePlans::default().handle(&frame(shape, &tcp));
            assert!(!ack.ok, "shape {shape} должен быть отвергнут");
        }
        let ack = NamePlans::default().handle(&frame(r2o_core::control::SHAPE_MODERN, &quic));
        assert!(!ack.ok, "чужой транспорт плана должен быть отвергнут");
    }

    fn stream_input_tls_records() -> Vec<u8> {
        let mut bytes = plan_header(5, 4);
        bytes.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        bytes.extend_from_slice(&[0; 16]);
        bytes.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x06, 0x01]);
        bytes.extend_from_slice(&[
            0x01, 0x09, 0x00, 0x01, 0x01, // wire detect-tcp-v1
            0x01, 0x06, 0x00, 0x0c, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
        ]);
        bytes
    }

    fn stream_input_tls_plan() -> Plan {
        Plan::parse_wire(&stream_input_tls_records()).unwrap()
    }

    #[test]
    fn borrowed_plan_name_preserves_dns_name_validation() {
        let mut lowercase = [0; super::MAX_PLAN_NAME_BYTES];
        let host = b"site-1.example.";
        let normalized = super::canonical_name_view(host, &mut lowercase).unwrap();
        assert_eq!(normalized, "site-1.example");
        assert_eq!(normalized.as_ptr(), host.as_ptr());
        assert_eq!(
            super::canonical_name_view(b"SiTE-1.Example.", &mut lowercase),
            Some("site-1.example"),
        );
        for invalid in [
            b"one-label".as_slice(),
            b"127.0.0.1",
            b"a..b",
            b".a.b",
            b"a.b..",
            b"a.-b",
            b"a.b-.",
            b"a.\xc0",
        ] {
            assert_eq!(super::canonical_name_view(invalid, &mut lowercase), None);
        }
        let longest = [63, 63, 63, 61].map(|length| "x".repeat(length)).join(".");
        assert_eq!(
            super::canonical_name_view(longest.as_bytes(), &mut lowercase),
            Some(longest.as_str()),
        );
        assert_eq!(
            super::canonical_name_view(format!("{longest}.").as_bytes(), &mut lowercase),
            None,
        );
        assert_eq!(
            super::canonical_name_view(
                format!("{}.test", "x".repeat(64)).as_bytes(),
                &mut lowercase
            ),
            None,
        );
    }

    #[test]
    fn named_plan_group_keeps_family_shape_and_releases_secondary_storage() {
        let mut plans = NamePlans::default();
        let host = "mixed.example";
        for (family, shape, id) in [
            (6, SHAPE_MODERN, 3),
            (4, control::SHAPE_ECH_TS, 2),
            (4, SHAPE_MODERN, 1),
            (4, control::SHAPE_ECH_TS, 4),
        ] {
            let request =
                control::encode_set_name(host, shape, family, &tls_plan_records([id; 16])).unwrap();
            assert!(
                plans
                    .handle(&control::read_frame(&mut request.as_slice()).unwrap())
                    .ok
            );
        }

        assert_eq!(plans.plans.len(), 3);
        assert_eq!(plans.plans.by_name.len(), 1);
        assert_eq!(
            plans
                .find_target(Some(b"MIXED.EXAMPLE."), None, 4, control::SHAPE_ECH_TS, 0)
                .map(|plan| plan.id),
            Some([4; 16]),
        );
        assert!(plans.has_ech_target(Some(host.as_bytes()), None, 4, 0));
        assert!(!plans.has_ech_target(Some(host.as_bytes()), None, 6, 0));
        assert!(plans.delete_name_family_all("MIXED.EXAMPLE.", 4));
        assert!(matches!(
            plans.plans.by_name.get(host),
            Some(super::PlanGroup::One(_))
        ));
        assert_eq!(
            plans
                .find_target(Some(host.as_bytes()), None, 6, SHAPE_MODERN, 0)
                .map(|plan| plan.id),
            Some([3; 16]),
        );
        assert!(
            plans
                .find_target(Some(host.as_bytes()), None, 4, SHAPE_MODERN, 0)
                .is_none()
        );
    }

    #[test]
    fn candidate_results_follow_catalog_shape_and_family_changes() {
        let mut plans = NamePlans::default();
        let records = stream_input_tls_records();
        for i in 0..=super::SMALL_CANDIDATE_TABLE {
            let host = format!("candidate{i}.example");
            let command = control::encode_set_name(&host, SHAPE_MODERN, 4, &records).unwrap();
            assert!(
                plans
                    .handle(&control::read_frame(&mut command.as_slice()).unwrap())
                    .ok
            );
        }
        assert!(plans.has_tls_candidate(4));
        assert!(!plans.has_tls_candidate(6));
        assert!(!plans.has_http_candidate(4, 0));
        assert!(!plans.has_quic_candidate(4));
        assert!(plans.has_tls_candidate_target(Some(b"candidate0.example"), None, 4, 0));
        assert!(!plans.has_tls_candidate_target(Some(b"candidate0.example"), None, 6, 0));

        let host = "new-shape.example";
        let command = control::encode_set_name(host, control::SHAPE_ECH_TS, 6, &records).unwrap();
        assert!(
            plans
                .handle(&control::read_frame(&mut command.as_slice()).unwrap())
                .ok
        );
        assert!(plans.has_tls_candidate(6));
        assert!(plans.has_tls_candidate_target(Some(host.as_bytes()), None, 6, 0));
        assert!(plans.delete_name_family_all(host, 6));
        assert!(!plans.has_tls_candidate(6));
        assert!(!plans.has_tls_candidate_target(Some(host.as_bytes()), None, 6, 0));

        assert!(plans.handle(&set_quic_name("quic.example")).ok);
        assert!(plans.has_quic_candidate(4));
        assert!(
            plans
                .handle(&Frame {
                    kind: control::COMMAND_CLEAR,
                    body: Vec::new()
                })
                .ok
        );
        assert!(!plans.has_tls_candidate(4));
        assert!(!plans.has_quic_candidate(4));
    }

    #[test]
    fn tls_candidate_target_filters_name_suffix_bypass_and_addr() {
        let plan = stream_input_tls_plan();
        let mut plans = NamePlans::default();
        plans.plans.insert(
            NamePlanKey {
                host: "hold.example".into(),
                family: 4,
                shape: r2o_core::control::SHAPE_MODERN,
            },
            InstalledPlan {
                scope: (),
                plan: plan.clone().into(),
                generation: 1,
                last_used: std::cell::Cell::new(0),
            },
        );
        assert!(plans.has_tls_candidate_target(Some(b"hold.example"), None, 4, 0));
        assert!(!plans.has_tls_candidate_target(Some(b"other.example"), None, 4, 0));

        plans.suffix_plans.put(
            super::DomainSlot::Add(0),
            super::DomainAreaKey {
                name: "hold.example".into(),
                transport: 6,
                family: 4,
                shape: r2o_core::control::SHAPE_MODERN,
            },
            InstalledPlan {
                scope: (),
                plan: plan.clone().into(),
                generation: 2,
                last_used: std::cell::Cell::new(0),
            },
        );
        assert!(plans.has_tls_candidate_target(Some(b"sub.hold.example"), None, 4, 0));
        plans.domain_bypasses.put(
            super::DomainSlot::Add(0),
            super::DomainAreaKey {
                name: "sub.hold.example".into(),
                transport: 6,
                family: 4,
                shape: r2o_core::control::SHAPE_MODERN,
            },
            (),
        );
        assert!(!plans.has_tls_candidate_target(Some(b"sub.hold.example"), None, 4, 0));

        let address =
            super::Address::new(super::IpAddr::V4(super::Ipv4Addr::new(198, 51, 100, 24)));
        plans.addr_plans.insert(
            super::AddrPlanKey {
                address,
                shape: r2o_core::control::SHAPE_MODERN,
                port: 0,
            },
            InstalledPlan {
                scope: (),
                plan: plan.into(),
                generation: 3,
                last_used: std::cell::Cell::new(0),
            },
        );
        assert!(plans.has_tls_candidate_target(None, Some(address), 4, 0));
    }

    #[test]
    fn tls_address_context_plans_allow_segmented_hello_capture() {
        let address = "198.51.100.2".parse::<IpAddr>().unwrap().into();
        for shape in [
            control::SHAPE_MODERN_NO_TS,
            control::SHAPE_MODERN_TS,
            control::SHAPE_LEGACY_NO_TS,
            control::SHAPE_LEGACY_TS,
            control::SHAPE_ECH_NO_TS,
            control::SHAPE_ECH_TS,
        ] {
            let mut plans = NamePlans::default();
            plans.addr_plans.insert(
                super::AddrPlanKey {
                    address,
                    shape,
                    port: 0,
                },
                InstalledPlan {
                    scope: (),
                    plan: stream_input_tls_plan().into(),
                    generation: 1,
                    last_used: std::cell::Cell::new(0),
                },
            );
            assert!(plans.has_tls_candidate(4), "shape={shape}");
            assert!(
                plans.has_tls_candidate_target(None, Some(address), 4, 0),
                "shape={shape}"
            );
            assert!(!plans.has_tls_candidate(6));
        }
    }

    #[test]
    fn probe_flow_valid_and_equal_match_c() {
        let mut key = [0; control::KEY_LEN];
        key[0] = 4;
        key[1..5].copy_from_slice(&[192, 0, 2, 1]);
        key[17..21].copy_from_slice(&[198, 51, 100, 2]);
        key[35..37].copy_from_slice(&443_u16.to_be_bytes());
        key[37] = 17;
        assert!(super::r2o_probe_flow_valid(&key));
        assert!(super::r2o_probe_flow_equal(&key, &key));

        let mut foreign = key;
        key[35..37].copy_from_slice(&444_u16.to_be_bytes());
        assert!(!super::r2o_probe_flow_equal(&key, &foreign));
        foreign = key;
        foreign[37] = 6;
        assert!(!super::r2o_probe_flow_valid(&foreign));
        foreign = key;
        foreign[0] = 5;
        assert!(!super::r2o_probe_flow_valid(&foreign));
        foreign = key;
        foreign[35..37].fill(0);
        assert!(!super::r2o_probe_flow_valid(&foreign));
        foreign = key;
        foreign[1..5].fill(0);
        assert!(!super::r2o_probe_flow_valid(&foreign));
    }

    #[test]
    fn any_shape_name_counts_shape_miss_like_c() {
        let mut plans = NamePlans::default();
        plans.plans.insert(
            NamePlanKey {
                host: "any.example".into(),
                family: 4,
                shape: 0,
            },
            InstalledPlan {
                scope: (),
                plan: Plan::default().into(),
                generation: 1,
                last_used: std::cell::Cell::new(0),
            },
        );
        assert!(plans.find_any_name(b"any.example", 4).is_some());
        let address =
            super::Address::new(super::IpAddr::V4(super::Ipv4Addr::new(198, 51, 100, 22)));
        let before = plans.shape_misses.get();
        plans.note_shape_miss(
            Some(b"any.example"),
            address,
            4,
            r2o_core::control::SHAPE_MODERN,
        );
        assert_eq!(plans.shape_misses.get(), before + 1);
    }

    #[test]
    fn explicit_find_wrappers_match_c_entry_points() {
        let mut plans = NamePlans::default();
        plans.plans.insert(
            NamePlanKey {
                host: "entry.example".into(),
                family: 4,
                shape: SHAPE_LEGACY,
            },
            InstalledPlan {
                scope: (),
                plan: Plan {
                    id: [0xE1; 16],
                    ..Plan::default()
                }
                .into(),
                generation: 1,
                last_used: std::cell::Cell::new(0),
            },
        );
        assert_eq!(
            plans
                .find(Some(b"entry.example"), None, SHAPE_LEGACY)
                .map(|plan| plan.id),
            Some([0xE1; 16])
        );
        assert!(
            plans
                .find(Some(b"entry.example"), None, SHAPE_MODERN)
                .is_none()
        );

        plans.probes.insert(
            NameProbeKey {
                name: NamePlanKey {
                    host: "probe.example".into(),
                    family: 4,
                    shape: SHAPE_MODERN,
                },
                source_port: 40_000,
            },
            ProbePlan {
                plan: Plan {
                    id: [0xE2; 16],
                    ..Plan::default()
                }
                .into(),
                trial_id: [1; 16],
                generation: 2,
                last_used: std::cell::Cell::new(0),
            },
        );
        assert_eq!(
            plans
                .find_sport(Some(b"probe.example"), None, SHAPE_MODERN, 40_000)
                .map(|plan| plan.id),
            Some([0xE2; 16])
        );
        assert!(
            plans
                .find_sport(Some(b"probe.example"), None, SHAPE_MODERN, 40_001)
                .is_none()
        );
        // Пустое имя + уникальная портовая проба.
        assert_eq!(
            plans
                .find_target(None, None, 4, SHAPE_MODERN, 40_000)
                .map(|plan| plan.id),
            Some([0xE2; 16])
        );

        plans.plans.insert(
            NamePlanKey {
                host: "v6.example".into(),
                family: 6,
                shape: SHAPE_QUIC,
            },
            InstalledPlan {
                scope: (),
                plan: Plan {
                    id: [0xE3; 16],
                    ..Plan::default()
                }
                .into(),
                generation: 3,
                last_used: std::cell::Cell::new(0),
            },
        );
        let v6 = super::Address::new(super::IpAddr::V6(super::Ipv6Addr::LOCALHOST));
        assert_eq!(
            plans
                .find_family(Some(b"v6.example"), Some(v6), SHAPE_QUIC, 0, 6)
                .map(|plan| plan.id),
            Some([0xE3; 16])
        );

        let address =
            super::Address::new(super::IpAddr::V4(super::Ipv4Addr::new(198, 51, 100, 30)));
        plans.plans.insert(
            NamePlanKey {
                host: "cross.example".into(),
                family: 4,
                shape: SHAPE_MODERN,
            },
            InstalledPlan {
                scope: (),
                plan: Plan {
                    id: [0xE4; 16],
                    ..Plan::default()
                }
                .into(),
                generation: 4,
                last_used: std::cell::Cell::new(0),
            },
        );
        plans.addr_plans.insert(
            super::AddrPlanKey {
                address,
                shape: SHAPE_QUIC,
                port: 0,
            },
            InstalledPlan {
                scope: (),
                plan: Plan {
                    id: [0xE5; 16],
                    ..Plan::default()
                }
                .into(),
                generation: 5,
                last_used: std::cell::Cell::new(0),
            },
        );
        // UDP-наблюдение: TCP-запись имени уступает адресу.
        assert_eq!(
            plans
                .find_target(Some(b"cross.example"), Some(address), 4, SHAPE_QUIC, 0)
                .map(|plan| plan.id),
            Some([0xE5; 16])
        );
        // TCP-наблюдение: имя названо, адресный план не берётся, промах учтён.
        let before = plans.shape_misses.get();
        assert!(
            plans
                .find_target(Some(b"cross.example"), Some(address), 4, SHAPE_LEGACY, 0)
                .is_none()
        );
        assert_eq!(plans.shape_misses.get(), before + 1);
    }

    #[test]
    fn shape_misses_match_c_for_udp_and_addr_branches() {
        let address =
            super::Address::new(super::IpAddr::V4(super::Ipv4Addr::new(198, 51, 100, 25)));

        // UDP + только TCP-запись имени + нет адресной записи: не промах.
        let mut plans = NamePlans::default();
        plans.plans.insert(
            NamePlanKey {
                host: "voice.example".into(),
                family: 4,
                shape: r2o_core::control::SHAPE_MODERN,
            },
            InstalledPlan {
                scope: (),
                plan: Plan::default().into(),
                generation: 1,
                last_used: std::cell::Cell::new(0),
            },
        );
        let before = plans.shape_misses.get();
        plans.note_shape_miss(
            Some(b"voice.example"),
            address,
            4,
            r2o_core::control::SHAPE_QUIC,
        );
        assert_eq!(plans.shape_misses.get(), before);

        // Та же UDP-цель, но у адреса есть любая запись: промах.
        plans.addr_plans.insert(
            super::AddrPlanKey {
                address,
                shape: r2o_core::control::SHAPE_MODERN,
                port: 0,
            },
            InstalledPlan {
                scope: (),
                plan: Plan::default().into(),
                generation: 2,
                last_used: std::cell::Cell::new(0),
            },
        );
        plans.note_shape_miss(
            Some(b"voice.example"),
            address,
            4,
            r2o_core::control::SHAPE_QUIC,
        );
        assert_eq!(plans.shape_misses.get(), before + 1);

        // Своя UDP-запись имени не подошла — промах без адреса.
        let mut udp_name = NamePlans::default();
        udp_name.plans.insert(
            NamePlanKey {
                host: "voice.example".into(),
                family: 4,
                shape: r2o_core::control::SHAPE_VOICE,
            },
            InstalledPlan {
                scope: (),
                plan: Plan::default().into(),
                generation: 3,
                last_used: std::cell::Cell::new(0),
            },
        );
        udp_name.note_shape_miss(
            Some(b"voice.example"),
            address,
            4,
            r2o_core::control::SHAPE_QUIC,
        );
        assert_eq!(udp_name.shape_misses.get(), 1);

        // TCP-наблюдение с известным именем — промах даже без адреса.
        let mut tcp_name = NamePlans::default();
        tcp_name.plans.insert(
            NamePlanKey {
                host: "voice.example".into(),
                family: 4,
                shape: r2o_core::control::SHAPE_LEGACY,
            },
            InstalledPlan {
                scope: (),
                plan: Plan::default().into(),
                generation: 4,
                last_used: std::cell::Cell::new(0),
            },
        );
        tcp_name.note_shape_miss(
            Some(b"voice.example"),
            address,
            4,
            r2o_core::control::SHAPE_MODERN,
        );
        assert_eq!(tcp_name.shape_misses.get(), 1);

        // Без имени, но с адресной записью другой формы — промах.
        let mut addr_only = NamePlans::default();
        addr_only.addr_plans.insert(
            super::AddrPlanKey {
                address,
                shape: r2o_core::control::SHAPE_QUIC,
                port: 0,
            },
            InstalledPlan {
                scope: (),
                plan: Plan::default().into(),
                generation: 5,
                last_used: std::cell::Cell::new(0),
            },
        );
        addr_only.note_shape_miss(None, address, 4, r2o_core::control::SHAPE_VOICE);
        assert_eq!(addr_only.shape_misses.get(), 1);
    }

    #[test]
    fn address_groups_preserve_exact_port_shape_and_family() {
        let address = super::Address::parse("198.51.100.2").unwrap();
        let ipv6 = super::Address::parse("::ffff:198.51.100.2").unwrap();
        let tcp = stream_input_tls_records();
        let mut plans = NamePlans::with_capacity(4);
        for (addr, shape, port) in [
            (address, SHAPE_MODERN, 0),
            (address, control::SHAPE_ECH_TS, 8443),
            (ipv6, SHAPE_MODERN, 443),
            (address, SHAPE_MODERN, 443),
        ] {
            let frame = if port == 0 {
                control::encode_set_addr(addr.as_ip_addr(), shape, &tcp)
            } else {
                control::encode_set_endpoint(
                    std::net::SocketAddr::new(addr.as_ip_addr(), port),
                    shape,
                    &tcp,
                )
            }
            .unwrap();
            assert!(
                plans
                    .handle(&control::read_frame(&mut frame.as_slice()).unwrap())
                    .ok
            );
        }
        assert_eq!(plans.addr_plans.len(), 4);
        assert_eq!(plans.addr_plans.for_address(address).len(), 3);
        assert!(plans.endpoint_entry(address, SHAPE_MODERN, 8443).is_none());
        assert!(plans.has_tls_candidate_target_endpoint(None, Some(address), 4, 0, 6443));
        assert!(!plans.has_tls_candidate_target_endpoint(None, Some(ipv6), 4, 0, 443));
        let before = plans
            .endpoint_entry(address, SHAPE_MODERN, 443)
            .unwrap()
            .generation;
        let ipv6_generation = plans
            .endpoint_entry(ipv6, SHAPE_MODERN, 443)
            .unwrap()
            .generation;

        let endpoint = std::net::SocketAddr::new(address.as_ip_addr(), 443);
        let frame = control::encode_set_endpoint(endpoint, SHAPE_MODERN, &tcp).unwrap();
        assert!(
            plans
                .handle(&control::read_frame(&mut frame.as_slice()).unwrap())
                .ok
        );
        assert_eq!(plans.addr_plans.len(), 4);
        assert!(
            plans
                .endpoint_entry(address, SHAPE_MODERN, 443)
                .unwrap()
                .generation
                > before
        );

        let delete = control::encode_delete_endpoint(endpoint, SHAPE_MODERN).unwrap();
        assert!(
            plans
                .handle(&control::read_frame(&mut delete.as_slice()).unwrap())
                .ok
        );
        let delete = control::encode_delete_addr(address.as_ip_addr(), SHAPE_MODERN).unwrap();
        assert!(
            plans
                .handle(&control::read_frame(&mut delete.as_slice()).unwrap())
                .ok
        );
        assert!(matches!(
            plans.addr_plans.by_address.get(&address),
            Some(super::AddrPlanGroup::One(_))
        ));
        assert!(plans.find_addr_any(address).is_none());
        let missed = plans.r2o_shape_misses();
        assert!(
            plans
                .find_target(None, Some(address), 4, SHAPE_MODERN, 0)
                .is_none()
        );
        assert_eq!(plans.r2o_shape_misses(), missed + 1);
        assert!(plans.delete_addr_family_all(address));
        assert!(
            plans
                .find_target(None, Some(address), 4, SHAPE_MODERN, 0)
                .is_none()
        );
        assert_eq!(plans.r2o_shape_misses(), missed + 1);
        assert_eq!(plans.addr_plans.len(), 1);
        assert_eq!(
            plans
                .endpoint_entry(ipv6, SHAPE_MODERN, 443)
                .unwrap()
                .generation,
            ipv6_generation
        );
    }

    #[test]
    fn installed_plan_metadata_fits_the_catalog_tables() {
        use std::{cell::Cell, mem::size_of, sync::Arc};

        #[allow(dead_code)]
        struct PreviousInstalledPlan {
            dns_query_len: u16,
            plan: Arc<Plan>,
            generation: u64,
            last_used: Cell<u64>,
        }
        #[allow(dead_code)]
        struct PreviousNamedPlan {
            family: u8,
            shape: u8,
            installed: super::AddrInstalledPlan,
        }
        assert!(size_of::<super::NamedPlan>() < size_of::<PreviousNamedPlan>());
        assert_eq!(
            size_of::<super::AddrInstalledPlan>(),
            size_of::<PreviousInstalledPlan>()
        );
        assert!(size_of::<InstalledPlan>() <= size_of::<super::AddrInstalledPlan>());
        assert!(
            size_of::<(super::Address, super::AddrPlanGroup)>()
                <= size_of::<(super::AddrPlanKey, PreviousInstalledPlan)>()
        );
        for transport in [6, 17] {
            let shape = control::dns_endpoint_shape(transport).unwrap();
            let key = super::AddrPlanKey {
                address: super::Address::parse("198.51.100.2").unwrap(),
                shape,
                port: 53,
            };
            let minimum = super::AddrPlanMeta::dns_wire_min(transport);
            let legacy =
                super::AddrPlanMeta::new(super::AddrPlanKey { port: 0, ..key }, 0).unwrap();
            assert_eq!(legacy.dns_wire_len(transport), 0);
            assert!(super::AddrPlanMeta::new(key, (minimum - 1) as u16).is_none());
            assert!(super::AddrPlanMeta::new(key, (minimum + 256) as u16).is_none());
            for len in minimum..=minimum + 255 {
                assert!(r2o_core::dns_probe::is_dns_probe_wire_length(
                    len, transport
                ));
                let metadata = super::AddrPlanMeta::new(key, len as u16).unwrap();
                assert_eq!(metadata.dns_wire_len(transport), len);
            }
        }
    }

    #[test]
    fn addr_shape_fits_finds_grandfather_and_ech_contexts() {
        let address =
            super::Address::new(super::IpAddr::V4(super::Ipv4Addr::new(198, 51, 100, 23)));
        let mut plans = NamePlans::default();
        plans.addr_plans.insert(
            super::AddrPlanKey {
                address,
                shape: r2o_core::control::SHAPE_MODERN,
                port: 0,
            },
            InstalledPlan {
                scope: (),
                plan: Plan::default().into(),
                generation: 1,
                last_used: std::cell::Cell::new(0),
            },
        );
        assert!(
            plans
                .find_addr_shape_fits(address, r2o_core::control::SHAPE_MODERN)
                .is_some()
        );
        assert!(
            plans
                .find_addr_shape_fits(address, r2o_core::control::SHAPE_ECH_NO_TS)
                .is_none()
        );
        plans.addr_plans.insert(
            super::AddrPlanKey {
                address,
                shape: r2o_core::control::SHAPE_GRANDFATHER,
                port: 0,
            },
            InstalledPlan {
                scope: (),
                plan: Plan::default().into(),
                generation: 2,
                last_used: std::cell::Cell::new(0),
            },
        );
        assert!(
            plans
                .find_addr_shape_fits(address, r2o_core::control::SHAPE_ECH_NO_TS)
                .is_some()
        );
    }

    #[test]
    fn has_ech_target_matches_c_entries_addr_and_bypass() {
        let mut plans = NamePlans::default();
        assert!(
            plans
                .handle(&set_name_shape(
                    "ech.example",
                    r2o_core::control::SHAPE_ECH_TCP,
                    [0x91; 16],
                ))
                .ok
        );
        assert!(plans.has_ech_target(Some(b"ech.example"), None, 4, 0));
        assert!(!plans.has_ech_target(None, None, 4, 0));

        let address =
            super::Address::new(super::IpAddr::V4(super::Ipv4Addr::new(198, 51, 100, 21)));
        let tcp = Plan::parse_wire(&tls_plan_records([0x92; 16])).unwrap();
        assert!(plans.set_addr_shaped_legacy(address, 4, r2o_core::control::SHAPE_ECH_NO_TS, tcp,));
        assert!(plans.has_ech_target(None, Some(address), 4, 0));

        plans.suffix_plans.put(
            super::DomainSlot::Add(0),
            super::DomainAreaKey {
                name: "bypass.example".into(),
                transport: 6,
                family: 4,
                shape: r2o_core::control::SHAPE_ECH_TS,
            },
            InstalledPlan {
                scope: (),
                plan: Plan::default().into(),
                generation: 4,
                last_used: std::cell::Cell::new(0),
            },
        );
        assert!(plans.has_ech_target(Some(b"bypass.example"), None, 4, 0));
        plans.domain_bypasses.put(
            super::DomainSlot::Add(0),
            super::DomainAreaKey {
                name: "bypass.example".into(),
                transport: 6,
                family: 4,
                shape: r2o_core::control::SHAPE_ECH_TS,
            },
            (),
        );
        assert!(!plans.has_ech_target(Some(b"bypass.example"), None, 4, 0));
    }

    #[test]
    fn grandfather_updates_measured_name_and_find_name_skip_matches_c() {
        let mut plans = NamePlans::default();
        assert!(
            plans
                .handle(&set_name_shape(
                    "grand.example",
                    r2o_core::control::SHAPE_MODERN,
                    [0x81; 16],
                ))
                .ok
        );
        assert!(
            plans
                .handle(&set_name_shape(
                    "grand.example",
                    r2o_core::control::SHAPE_GRANDFATHER,
                    [0x82; 16],
                ))
                .ok
        );
        assert_eq!(plans.plans.len(), 1);
        assert_eq!(
            plans
                .plans
                .get(&NamePlanKey {
                    host: "grand.example".into(),
                    family: 4,
                    shape: r2o_core::control::SHAPE_MODERN,
                })
                .unwrap()
                .plan
                .id,
            [0x82; 16]
        );
        assert!(!plans.plans.contains_key(&NamePlanKey {
            host: "grand.example".into(),
            family: 4,
            shape: r2o_core::control::SHAPE_GRANDFATHER,
        }));

        plans.plans.insert(
            NamePlanKey {
                host: "http.example".into(),
                family: 4,
                shape: r2o_core::control::SHAPE_HTTP,
            },
            InstalledPlan {
                scope: (),
                plan: Plan::default().into(),
                generation: 3,
                last_used: std::cell::Cell::new(0),
            },
        );
        assert!(plans.find_name_skip("http.example", 4, true).is_none());
        assert!(plans.find_name_skip("http.example", 4, false).is_some());
    }

    #[test]
    fn legacy_addr_setters_and_shape_fits_match_c() {
        let address = super::Address::new(super::IpAddr::V4(super::Ipv4Addr::new(198, 51, 100, 7)));
        let tcp = Plan::parse_wire(&tls_plan_records([0x71; 16])).unwrap();
        let mut plans = NamePlans::default();
        assert!(plans.set_addr_legacy(address, tcp.clone()));
        assert!(plans.addr_plans.contains_key(&super::AddrPlanKey {
            address,
            shape: r2o_core::control::SHAPE_GRANDFATHER,
            port: 0,
        }));
        assert!(plans.set_addr_family_legacy(address, 4, tcp.clone()));
        assert!(plans.set_addr_shaped_legacy(
            address,
            4,
            r2o_core::control::SHAPE_MODERN,
            tcp.clone(),
        ));
        assert!(plans.addr_plans.contains_key(&super::AddrPlanKey {
            address,
            shape: r2o_core::control::SHAPE_MODERN,
            port: 0,
        }));
        let http = Plan {
            proto: r2o_core::plan::PROTO_HTTP,
            ..Plan::default()
        };
        assert!(!plans.set_addr_shaped_legacy(address, 4, r2o_core::control::SHAPE_MODERN, http,));

        use r2o_core::control::{
            SHAPE_ECH_NO_TS, SHAPE_ECH_TCP, SHAPE_ECH_TS, SHAPE_GRANDFATHER, SHAPE_LEGACY,
            SHAPE_MODERN, SHAPE_MODERN_NO_TS, SHAPE_MODERN_TS, SHAPE_VOICE,
        };
        assert!(super::r2o_shape_fits(SHAPE_GRANDFATHER, SHAPE_VOICE));
        assert!(super::r2o_shape_fits(SHAPE_MODERN, SHAPE_ECH_TCP));
        assert!(super::r2o_shape_fits(SHAPE_MODERN_NO_TS, SHAPE_ECH_NO_TS));
        assert!(super::r2o_shape_fits(SHAPE_MODERN_TS, SHAPE_ECH_TS));
        assert!(super::r2o_shape_fits(SHAPE_LEGACY, SHAPE_LEGACY));
        assert!(!super::r2o_shape_fits(0, SHAPE_MODERN));
        assert!(!super::r2o_shape_fits(SHAPE_MODERN, SHAPE_ECH_NO_TS));
    }

    #[test]
    fn tcp_name_does_not_fall_back_to_addr_plan_but_udp_does() {
        let address = super::Address::new(super::IpAddr::V4(super::Ipv4Addr::new(198, 51, 100, 2)));
        let host = "fallback.example";
        let mut plans = NamePlans::default();
        plans.addr_plans.insert(
            super::AddrPlanKey {
                address,
                shape: r2o_core::control::SHAPE_QUIC,
                port: 0,
            },
            InstalledPlan {
                scope: (),
                plan: Plan::default().into(),
                generation: 1,
                last_used: std::cell::Cell::new(0),
            },
        );
        plans.plans.insert(
            NamePlanKey {
                host: host.into(),
                family: 4,
                shape: r2o_core::control::SHAPE_MODERN,
            },
            InstalledPlan {
                scope: (),
                plan: Plan::default().into(),
                generation: 2,
                last_used: std::cell::Cell::new(0),
            },
        );

        // TCP-наблюдение: имя названо, его план не подошёл — адресный
        // план соседа по CDN не берём.
        assert!(
            plans
                .find_addr_fallback(
                    address,
                    Some(host.as_bytes()),
                    4,
                    r2o_core::control::SHAPE_LEGACY,
                    6,
                )
                .is_none()
        );
        // UDP-наблюдение: C разрешает `goto check_addr`.
        assert!(
            plans
                .find_addr_fallback(
                    address,
                    Some(host.as_bytes()),
                    4,
                    r2o_core::control::SHAPE_QUIC,
                    17,
                )
                .is_some()
        );
    }

    #[test]
    fn shape_transport_and_probe_transport_match_c() {
        use r2o_core::control::{
            SHAPE_ECH_NO_TS, SHAPE_ECH_TCP, SHAPE_ECH_TS, SHAPE_LEGACY, SHAPE_LEGACY_NO_TS,
            SHAPE_LEGACY_TS, SHAPE_MODERN, SHAPE_MODERN_NO_TS, SHAPE_MODERN_TS, SHAPE_QUIC,
            SHAPE_VOICE,
        };
        for shape in [
            SHAPE_MODERN,
            SHAPE_LEGACY,
            SHAPE_ECH_TCP,
            SHAPE_MODERN_NO_TS,
            SHAPE_LEGACY_NO_TS,
            SHAPE_ECH_NO_TS,
            SHAPE_MODERN_TS,
            SHAPE_LEGACY_TS,
            SHAPE_ECH_TS,
        ] {
            assert_eq!(super::r2o_shape_transport(shape), 6, "shape {shape}");
        }
        assert_eq!(super::r2o_shape_transport(SHAPE_QUIC), 17);
        assert_eq!(super::r2o_shape_transport(SHAPE_VOICE), 0);
        assert_eq!(super::r2o_shape_transport(0), 0);

        let mut plan = Plan::default();
        assert_eq!(super::r2o_probe_transport(&plan, SHAPE_QUIC), 17);
        assert_eq!(super::r2o_probe_transport(&plan, SHAPE_VOICE), 17);
        assert_eq!(super::r2o_probe_transport(&plan, SHAPE_MODERN), 6);
        plan.transport = 6;
        assert_eq!(super::r2o_probe_transport(&plan, SHAPE_QUIC), 6);
    }
    /// Оборванный TLS 1.3 ClientHello с SNI: объявленные длины больше
    /// пришедшего, supported_versions прочитан целиком.
    fn r2o_truncated_tls13_hello(complete: bool) -> Vec<u8> {
        fn put16(out: &mut Vec<u8>, value: u16) {
            out.extend_from_slice(&value.to_be_bytes());
        }
        let host = b"example.com";
        let mut out = Vec::new();
        out.extend_from_slice(&[0x16, 0x03, 0x03]);
        put16(&mut out, if complete { 74 } else { 400 });
        out.push(0x01);
        let hs_len: u32 = if complete { 70 } else { 390 };
        out.push((hs_len >> 16) as u8);
        out.push((hs_len >> 8) as u8);
        out.push(hs_len as u8);
        put16(&mut out, 0x0303);
        out.extend((0x20_u8..0x40).take(32));
        out.push(0);
        put16(&mut out, 2);
        out.extend_from_slice(&[0x13, 0x01]);
        out.extend_from_slice(&[1, 0]);
        put16(&mut out, if complete { 27 } else { 300 });
        put16(&mut out, 0x0000);
        put16(&mut out, 2 + 1 + 2 + host.len() as u16);
        put16(&mut out, 1 + 2 + host.len() as u16);
        out.push(0);
        put16(&mut out, host.len() as u16);
        out.extend_from_slice(host);
        put16(&mut out, 0x002b);
        put16(&mut out, 3);
        out.push(2);
        put16(&mut out, 0x0304);
        if complete {
            assert_eq!(out.len(), 79);
        }
        out
    }

    fn r2o_hello_packet(payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0; 40 + payload.len()];
        let total = packet.len() as u16;
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&total.to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&[192, 0, 2, 10]);
        packet[16..20].copy_from_slice(&[198, 51, 100, 20]);
        packet[20..22].copy_from_slice(&40000_u16.to_be_bytes());
        packet[22..24].copy_from_slice(&443_u16.to_be_bytes());
        packet[32] = 5 << 4;
        packet[33] = 0x18;
        packet[34..36].copy_from_slice(&50240_u16.to_be_bytes());
        packet[40..].copy_from_slice(payload);
        packet
    }

    fn r2o_set_name(plans: &mut NamePlans, host: &str, shape: u8, id: [u8; 16]) {
        let mut body = vec![host.len() as u8];
        body.extend_from_slice(host.as_bytes());
        body.extend_from_slice(&[shape, 4]);
        body.extend_from_slice(&tls_plan_records(id));
        let ack = plans.handle(&Frame {
            kind: COMMAND_SET_NAME,
            body,
        });
        assert!(ack.ok, "SET_NAME shape {shape} reason {}", ack.reason);
    }

    #[test]
    fn truncated_tls13_uses_any_shape_only_with_an_ech_binding() {
        // C `session.c:2325-2334`: при обрыве и живом ECH-таргете форма ANY,
        // иначе сохраняется прежний быстрый путь MODERN.
        let hello = r2o_hello_packet(&r2o_truncated_tls13_hello(false));
        let complete = r2o_hello_packet(&r2o_truncated_tls13_hello(true));
        let modern = [0x11; 16];
        let ech = [0x22; 16];

        let mut plans = NamePlans::with_capacity(64);
        r2o_set_name(&mut plans, "example.com", SHAPE_MODERN, modern);
        r2o_set_name(&mut plans, "example.com", SHAPE_ECH_TCP, ech);
        assert!(
            plans.select(&hello).is_none(),
            "ECH-привязка при обрыве не даёт объявлять MODERN"
        );
        assert_eq!(
            plans.r2o_observed_tcp_shape(&hello, false),
            Some(0),
            "форма отказа при обрыве и ECH-таргете — ANY"
        );
        assert_eq!(plans.select(&complete).map(|plan| plan.id), Some(modern));
        assert_eq!(
            plans.r2o_observed_tcp_shape(&complete, false),
            Some(r2o_core::control::SHAPE_MODERN_NO_TS),
            "полный hello без TCP timestamp — MODERN_NO_TS"
        );

        let mut without_ech = NamePlans::with_capacity(64);
        r2o_set_name(&mut without_ech, "example.com", SHAPE_MODERN, modern);
        assert_eq!(without_ech.select(&hello).map(|plan| plan.id), Some(modern));
        assert_eq!(
            without_ech.r2o_observed_tcp_shape(&hello, false),
            Some(r2o_core::control::SHAPE_MODERN_NO_TS)
        );

        // Без признака TLS 1.3 оборванный блок тоже не объявляет LEGACY.
        let legacy = r2o_hello_packet(&{
            let mut packet = r2o_truncated_tls13_hello(false);
            packet.truncate(72);
            packet
        });
        let mut legacy_plans = NamePlans::with_capacity(64);
        r2o_set_name(&mut legacy_plans, "example.com", SHAPE_LEGACY, [0x33; 16]);
        assert!(legacy_plans.select(&legacy).is_none());
        assert_eq!(legacy_plans.r2o_observed_tcp_shape(&legacy, false), Some(0));
    }
}
