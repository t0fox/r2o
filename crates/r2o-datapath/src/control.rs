use crate::engine::validate_runtime_plan;
use crate::r2o_udp_hold::R2oUdpHoldBatch;
use bytes::{Buf, Bytes, BytesMut};
use compact_str::CompactString;
use hashbrown::{Equivalent, HashMap as HashBrownMap, HashSet as HashBrownSet};
use r2o_core::addr::Address;
use r2o_core::control::{
    self, Ack, AppliedEvent, BindingContext, COMMAND_ARM_SHAPE, COMMAND_CLEAR, COMMAND_DEL_ADDR,
    COMMAND_DEL_ADDR_PROBE, COMMAND_DEL_BYPASS, COMMAND_DEL_NAME, COMMAND_DEL_NAME_BOUND,
    COMMAND_DEL_NAME_PROBE, COMMAND_DEL_SUFFIX, COMMAND_DEL_VOICE_ADDR_PROBE, COMMAND_SET_ADDR,
    COMMAND_SET_ADDR_PROBE, COMMAND_SET_BYPASS, COMMAND_SET_HTTPS, COMMAND_SET_NAME,
    COMMAND_SET_NAME_BOUND, COMMAND_SET_NAME_PROBE, COMMAND_SET_SUFFIX, COMMAND_SET_VOICE_ADDR,
    COMMAND_SET_VOICE_ADDR_PROBE, COMMAND_SET_VOLUME_NETWORK, Frame, MAX_HTTPS_TTL_SECONDS,
    SHAPE_ECH_NO_TS, SHAPE_ECH_TCP, SHAPE_ECH_TS, SHAPE_GRANDFATHER, SHAPE_HTTP, SHAPE_LEGACY,
    SHAPE_LEGACY_NO_TS, SHAPE_LEGACY_TS, SHAPE_MODERN, SHAPE_MODERN_NO_TS, SHAPE_MODERN_TS,
    SHAPE_QUIC, SHAPE_VOICE, TCP_PROFILE_UNKNOWN, decode_arm_shape, decode_client_shape,
    is_tcp_context_shape, is_tcp_plan_shape, r2o_link_shape_tcp_base, r2o_link_shape_tcp_context,
};
use r2o_core::dns_config::DNS_SERVICE_MAX;
use r2o_core::packet::PacketView;
#[cfg(test)]
use r2o_core::plan::PLAN_MAGIC;
use r2o_core::plan::{PROTO_HTTP, PROTO_VOICE, Plan, PlanError};
use std::borrow::Cow;
use std::cell::Cell;
use std::cmp::Ordering;
use std::collections::hash_map::RandomState;
use std::collections::{BinaryHeap, VecDeque};
use std::hash::{Hash, Hasher};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr};
use std::ops::Deref;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

type R2oMap<K, V> = HashBrownMap<K, V, RandomState>;
type R2oSet<K> = HashBrownSet<K, RandomState>;

fn r2o_map<K, V>() -> R2oMap<K, V> {
    R2oMap::with_hasher(RandomState::new())
}

fn r2o_set<K>() -> R2oSet<K> {
    R2oSet::with_hasher(RandomState::new())
}

#[cfg(test)]
thread_local! {
    static R2O_FAIL_RESERVE_CALLS: Cell<usize> = const { Cell::new(0) };
}

fn r2o_try_reserve<K: Eq + Hash, V>(map: &mut R2oMap<K, V>, additional: usize) -> bool {
    #[cfg(test)]
    {
        let fail = R2O_FAIL_RESERVE_CALLS.with(|remaining| {
            let value = remaining.get();
            if value == 0 {
                false
            } else if value == 1 {
                remaining.set(0);
                true
            } else {
                remaining.set(value - 1);
                false
            }
        });
        if fail {
            return false;
        }
    }
    map.try_reserve(additional).is_ok()
}

fn count_add<K: Eq + Hash>(map: &mut R2oMap<K, u32>, key: K) {
    *map.entry(key).or_insert(0) += 1;
}

fn count_sub<K: Eq + Hash + Copy>(map: &mut R2oMap<K, u32>, key: K) {
    let mut remove = false;
    if let Some(count) = map.get_mut(&key) {
        *count = count.saturating_sub(1);
        remove = *count == 0;
    }
    if remove {
        map.remove(&key);
    }
}

/// Все известные формы планов. Компактный перебор форм заменяет полный
/// обход таблицы при проверках наличия записей у имени.
const PLAN_SHAPES: [u8; 16] = [
    SHAPE_MODERN,
    SHAPE_LEGACY,
    SHAPE_ECH_TCP,
    SHAPE_HTTP,
    SHAPE_MODERN_NO_TS,
    SHAPE_LEGACY_NO_TS,
    SHAPE_ECH_NO_TS,
    SHAPE_MODERN_TS,
    SHAPE_LEGACY_TS,
    SHAPE_ECH_TS,
    SHAPE_QUIC,
    SHAPE_VOICE,
    SHAPE_GRANDFATHER,
    0,
    control::SHAPE_DNS_PROBE,
    control::SHAPE_DNS_TCP,
];

/// Ровно 65536 байт.
const MAX_CONTROL_OUTPUT: usize = 64 * 1024;
#[derive(Clone, Copy)]
pub enum QuicSocketOwner<'a> {
    Packet(u32),
    Batch(&'a R2oUdpHoldBatch),
}

pub const MAX_NAME_PLANS: usize = 2048;
/// C `probes[cap]` создаётся на `r2o_plantab_new(r2o_track_capacity(flows))`,
/// где `--flows` по умолчанию 2048 (`r2od.c:1141`, `session.c:334`).
const MAX_FLOW_PROBES: usize = 2048;
const MAX_HTTPS_NAMES: usize = 256;
const MAX_VOICE_ADDR_PLANS: usize = 128;

const MAX_SUFFIX_PLANS: usize = 64;
const MAX_DOMAIN_BYPASSES: usize = 256;
const MAX_INITIAL_HTTPS_DIRECT: usize = 256;

/// Точная область автоматической именной привязки в datapath.
/// `endpoint = None`, профиль 0 и сеть 0 — legacy/wildcard-запись.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
struct NameScopeKey {
    endpoint: Option<SocketAddr>,
    tcp_profile: u8,
    network_id: u64,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct NamePlanKey {
    host: CompactString,
    family: u8,
    shape: u8,
    scope: NameScopeKey,
}

/// Заимствованный ключ для поиска имени без временной строки.
#[derive(Clone, Copy)]
struct NamePlanRef<'a> {
    host: &'a str,
    family: u8,
    shape: u8,
    scope: NameScopeKey,
}

impl Hash for NamePlanRef<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.host.hash(state);
        self.family.hash(state);
        self.shape.hash(state);
        self.scope.hash(state);
    }
}

impl Equivalent<NamePlanKey> for NamePlanRef<'_> {
    fn equivalent(&self, key: &NamePlanKey) -> bool {
        self.host == key.host
            && self.family == key.family
            && self.shape == key.shape
            && self.scope == key.scope
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct AddrPlanKey {
    address: Address,
    shape: u8,
    port: u16,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct NameProbeKey {
    name: NamePlanKey,
    source_port: u16,
}

#[derive(Clone, Copy)]
struct NameProbeRef<'a> {
    host: &'a str,
    family: u8,
    shape: u8,
    source_port: u16,
    scope: NameScopeKey,
}

impl Hash for NameProbeRef<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.host.hash(state);
        self.family.hash(state);
        self.shape.hash(state);
        self.scope.hash(state);
        self.source_port.hash(state);
    }
}

impl Equivalent<NameProbeKey> for NameProbeRef<'_> {
    fn equivalent(&self, key: &NameProbeKey) -> bool {
        self.host == key.name.host
            && self.family == key.name.family
            && self.shape == key.name.shape
            && self.source_port == key.source_port
            && self.scope == key.name.scope
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct VoiceProbeKey {
    client: Ipv4Addr,
    server: Ipv4Addr,
    server_port: u16,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct SuffixPlanKey {
    suffix: CompactString,
    transport: u8,
    family: u8,
    shape: u8,
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
struct BypassScopeKey {
    endpoint: Option<SocketAddr>,
    tcp_profile: u8,
    network_id: u64,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct DomainBypassKey {
    name: CompactString,
    transport: u8,
    family: u8,
    shape: u8,
    scope: BypassScopeKey,
}

#[derive(Clone, Copy)]
struct DomainBypassRef<'a> {
    name: &'a str,
    transport: u8,
    family: u8,
    shape: u8,
    scope: BypassScopeKey,
}

impl Hash for DomainBypassRef<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.name.hash(state);
        self.transport.hash(state);
        self.family.hash(state);
        self.shape.hash(state);
        self.scope.hash(state);
    }
}

impl Equivalent<DomainBypassKey> for DomainBypassRef<'_> {
    fn equivalent(&self, key: &DomainBypassKey) -> bool {
        self.name == key.name
            && self.transport == key.transport
            && self.family == key.family
            && self.shape == key.shape
            && self.scope == key.scope
    }
}

struct DirectHttpsName {
    name: CompactString,
    expires: Instant,
}

struct PlanDefEntry {
    hash: u64,
    wire: Box<[u8]>,
    plan: Arc<Plan>,
    reclaim_pending: bool,
}

/// Предел очереди быстрых отложенных проверок освобождения.
const MAX_DEFERRED_PLAN_RELEASES: usize = 256;
/// Ограничение проверок за один вызов команды; остаток разбирает
/// периодическое обслуживание.
const MAX_DEFERRED_CHECKS_PER_FLUSH: usize = 16;
const MAX_DEFERRED_CHECKS_PER_PARSE: usize = 16;
const MAX_DEFERRED_CHECKS_PER_MAINTAIN: usize = 64;
const MAX_DEFERRED_SWEEP_KEYS_PER_MAINTAIN: usize = 64;

/// Кэш общих разобранных планов. Кроме арки хранит исходные wire-байты:
/// хеш служит только быстрым отбором кандидата, а совпадение содержимого
/// проверяется побайтно, поэтому коллизия XXH3 не смешивает разные планы.
#[derive(Default)]
struct PlanDefs {
    by_id: R2oMap<[u8; 16], Vec<PlanDefEntry>>,
    len: usize,
    /// Слабые ссылки на определения, которые на момент удаления привязки
    /// ещё кем-то удерживались. Проверяются повторно без влияния на счётчик
    /// сильных ссылок: временный владелец не должен навсегда оставлять план.
    deferred: VecDeque<Weak<Plan>>,
    deferred_ids: R2oSet<usize>,
    /// При переполнении быстрой очереди ключи попадают в фоновый обход,
    /// который ограниченно проверяет записи с признаком `reclaim_pending`.
    sweep_keys: VecDeque<[u8; 16]>,
    sweep_key_set: R2oSet<[u8; 16]>,
}

impl PlanDefs {
    #[cfg(test)]
    fn len(&self) -> usize {
        self.len
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[cfg(test)]
    fn wire_bytes(&self) -> usize {
        self.by_id
            .values()
            .flat_map(|entries| entries.iter())
            .map(|entry| entry.wire.len())
            .sum()
    }

    fn clear(&mut self) {
        self.by_id.clear();
        self.deferred.clear();
        self.deferred_ids.clear();
        self.sweep_keys.clear();
        self.sweep_key_set.clear();
        self.len = 0;
    }

    fn get(&self, id: &[u8; 16], hash: u64, wire: &[u8]) -> Option<Arc<Plan>> {
        self.by_id.get(id)?.iter().find_map(|entry| {
            (entry.hash == hash && entry.wire.as_ref() == wire).then(|| Arc::clone(&entry.plan))
        })
    }

    fn insert(&mut self, id: [u8; 16], hash: u64, wire: &[u8], plan: Arc<Plan>) {
        let entry = PlanDefEntry {
            hash,
            wire: wire.into(),
            plan,
            reclaim_pending: false,
        };
        match self.by_id.get_mut(&id) {
            Some(entries) => entries.push(entry),
            None => {
                let entries = vec![entry];
                self.by_id.insert(id, entries);
            }
        }
        self.len += 1;
    }

    /// Удаляет запись по указателю на план, если она ещё есть в кэше.
    fn remove_plan(&mut self, plan: &Arc<Plan>) -> bool {
        let Some(entries) = self.by_id.get_mut(&plan.id) else {
            return false;
        };
        let Some(index) = entries
            .iter()
            .position(|entry| Arc::ptr_eq(&entry.plan, plan))
        else {
            return false;
        };
        entries.swap_remove(index);
        self.len -= 1;
        if entries.is_empty() {
            self.by_id.remove(&plan.id);
        }
        true
    }

    /// Удаляет запись, если кроме кэша на план больше никто не ссылается.
    /// Вызывается точечно после снятия или замены привязки, без полного обхода.
    /// Если временный владелец ещё держит Arc, запись помечается для быстрой
    /// или фоновой проверки и освобождается после исчезновения лишней ссылки.
    fn release_if_unused(&mut self, plan: &Arc<Plan>) {
        let count = Arc::strong_count(plan);
        if count <= 1 {
            return;
        }
        if count == 2 {
            self.remove_plan(plan);
            return;
        }
        if !self.mark_reclaim_pending(plan) {
            return;
        }
        let id = Arc::as_ptr(plan) as usize;
        if self.deferred_ids.contains(&id) {
            return;
        }
        if self.deferred.len() < MAX_DEFERRED_PLAN_RELEASES {
            self.deferred_ids.insert(id);
            self.deferred.push_back(Arc::downgrade(plan));
            return;
        }
        // Очередь заполнена временными владельцами: не очищаем её и не
        // теряем новый план, а ставим ключ на ограниченный фоновый обход.
        let key = plan.id;
        if self.sweep_key_set.insert(key) {
            self.sweep_keys.push_back(key);
        }
    }

    fn mark_reclaim_pending(&mut self, plan: &Arc<Plan>) -> bool {
        let Some(entries) = self.by_id.get_mut(&plan.id) else {
            return false;
        };
        let Some(entry) = entries
            .iter_mut()
            .find(|entry| Arc::ptr_eq(&entry.plan, plan))
        else {
            return false;
        };
        entry.reclaim_pending = true;
        true
    }

    fn contains_plan(&self, plan: &Arc<Plan>) -> bool {
        self.by_id
            .get(&plan.id)
            .is_some_and(|entries| entries.iter().any(|entry| Arc::ptr_eq(&entry.plan, plan)))
    }

    /// Повторно освобождает ограниченное число определений из быстрой
    /// очереди, не создавая промежуточную коллекцию.
    fn flush_deferred(&mut self) {
        self.flush_deferred_bounded(MAX_DEFERRED_CHECKS_PER_FLUSH);
    }

    fn flush_deferred_bounded(&mut self, limit: usize) -> usize {
        let checks = limit.min(self.deferred.len());
        for _ in 0..checks {
            let Some(weak) = self.deferred.pop_front() else {
                break;
            };
            let id = weak.as_ptr() as usize;
            let Some(plan) = weak.upgrade() else {
                self.deferred_ids.remove(&id);
                continue;
            };
            if !self.contains_plan(&plan) {
                self.deferred_ids.remove(&id);
                continue;
            }
            // Осталась только ссылка кэша и локальная ссылка от upgrade.
            if Arc::strong_count(&plan) == 2 {
                self.remove_plan(&plan);
                self.deferred_ids.remove(&id);
            } else {
                self.deferred.push_back(weak);
            }
        }
        checks
    }

    /// Ограниченно проверяет ключи, вытесненные из быстрой очереди при
    /// переполнении. Полные обходы таблицы здесь не выполняются.
    fn sweep_pending_bounded(&mut self, limit: usize) -> usize {
        let checks = limit.min(self.sweep_keys.len());
        for _ in 0..checks {
            let Some(key) = self.sweep_keys.pop_front() else {
                break;
            };
            let mut still_pending = false;
            let mut removed = 0usize;
            let mut empty = false;
            if let Some(entries) = self.by_id.get_mut(&key) {
                entries.retain(|entry| {
                    if !entry.reclaim_pending {
                        return true;
                    }
                    if Arc::strong_count(&entry.plan) == 1 {
                        removed += 1;
                        false
                    } else {
                        still_pending = true;
                        true
                    }
                });
                empty = entries.is_empty();
            }
            self.len = self.len.saturating_sub(removed);
            if empty {
                self.by_id.remove(&key);
            }
            if still_pending {
                self.sweep_keys.push_back(key);
            } else {
                self.sweep_key_set.remove(&key);
            }
        }
        checks
    }

    /// Фоновая ограниченная очистка: вызывается из периодического обслуживания.
    fn maintain(&mut self) {
        self.flush_deferred_bounded(MAX_DEFERRED_CHECKS_PER_MAINTAIN);
        self.sweep_pending_bounded(MAX_DEFERRED_SWEEP_KEYS_PER_MAINTAIN);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct VolumeNetworkPrefix {
    address: IpAddr,
    bits: u8,
}

impl VolumeNetworkPrefix {
    fn matches(&self, address: IpAddr) -> bool {
        match (self.address, address) {
            (IpAddr::V4(left), IpAddr::V4(right)) => {
                if self.bits > 32 {
                    return false;
                }
                let mask = if self.bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(self.bits))
                };
                u32::from(left) == u32::from(right) & mask
            }
            (IpAddr::V6(left), IpAddr::V6(right)) => {
                if self.bits > 128 {
                    return false;
                }
                let mask = if self.bits == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(self.bits))
                };
                u128::from(left) == u128::from(right) & mask
            }
            _ => false,
        }
    }
}

pub struct NamePlans {
    plans: R2oMap<NamePlanKey, InstalledPlan>,
    /// Количество точных endpoint-scoped именных планов: позволяет не
    /// выполнять их поиск, когда в datapath используются только legacy-планы.
    scoped_plan_count: usize,
    /// По маске форм на TCP-профиль (0, 1, 2). После удаления лишний бит
    /// лишь добавляет проверку ключа, окончательное решение всегда по таблице.
    scoped_stream_shapes: [u16; 3],
    scoped_bypass_shapes: [u16; 3],
    /// Общие неизменяемые разобранные планы по id и точным wire-байтам.
    plan_defs: PlanDefs,
    has_tcp_order: bool,
    tls_record_available: bool,
    volume_network_prefixes: Vec<VolumeNetworkPrefix>,
    dns_plans: R2oMap<NamePlanKey, DnsBoundPlan>,
    addr_plans: R2oMap<AddrPlanKey, InstalledPlan>,
    suffix_plans: R2oMap<SuffixPlanKey, InstalledPlan>,
    domain_bypasses: R2oSet<DomainBypassKey>,
    /// Текущая сеть/WAN для адреса назначения, обновляется контроллером.
    endpoint_networks: R2oMap<Address, u64>,
    domain_exclusions: r2o_core::cidr::Domains,
    initial_https_direct: R2oMap<(IpAddr, u8), Vec<DirectHttpsName>>,
    probes: R2oMap<NameProbeKey, ProbePlan>,
    voice_addr_plans: R2oMap<Ipv4Addr, InstalledPlan>,
    voice_addr_probes: R2oMap<VoiceProbeKey, VoiceProbePlan>,
    addr_probes: R2oMap<[u8; control::KEY_LEN], AddrProbePlan>,
    /// Компактные счётчики и маски для проверок наличия кандидатов без
    /// линейного обхода таблиц планов на каждом пакете.
    tls_candidate_total: [u32; 2],
    quic_candidate_total: [u32; 2],
    http_plan_total: [u32; 2],
    http_probe_ports: R2oMap<(u8, u16), u32>,
    tls_probe_ports: R2oMap<(u8, u16), u32>,
    tls_probe_generic_ports: R2oMap<(u8, u16), u32>,
    tls_probe_endpoint_ports: R2oMap<(u8, u16, SocketAddr), u32>,
    /// Индексы кандидатов `tls_record_split` по точному endpoint и порту
    /// источника, чтобы не обходить все планы и пробы на каждом пакете.
    tls_record_plans: R2oMap<SocketAddr, u32>,
    tls_record_probes: R2oMap<(u16, SocketAddr), u32>,
    addr_presence: R2oMap<Address, u32>,
    addr_tls_shapes: R2oMap<Address, u16>,
    https_names: Vec<HttpsNameSlot>,
    exact_capacity: usize,
    exact_lru: BinaryHeap<ExactLruEntry>,
    plan_clock: Cell<u64>,
    /// C `next_binding`: монотонный номер привязки, не зависящий от revision.
    binding_generation: Cell<u64>,
    shape_misses: Cell<u64>,
    send_maxlen: usize,
    revision: u64,
    epoch: [u8; 16],
}

struct InstalledPlan {
    dns_query_len: u16,
    plan: Arc<Plan>,
    generation: u64,
    last_used: Cell<u64>,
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

/// Выбранный привязкой план вместе с её поколением, trial_id и формой.
/// `binding == None` бывает только у синтетических/глобальных планов вне NamePlans.
#[derive(Clone, Copy)]
pub struct SelectedPlan<'a> {
    plan: &'a Plan,
    binding: Option<PlanBinding>,
}

impl<'a> SelectedPlan<'a> {
    pub fn unbound(plan: &'a Plan) -> Self {
        Self {
            plan,
            binding: None,
        }
    }

    fn bound(plan: &'a Plan, binding: PlanBinding) -> Self {
        Self {
            plan,
            binding: Some(binding),
        }
    }

    pub fn plan(self) -> &'a Plan {
        self.plan
    }

    #[cfg(test)]
    pub(crate) fn binding(self) -> Option<PlanBinding> {
        self.binding
    }
}

impl Deref for SelectedPlan<'_> {
    type Target = Plan;

    fn deref(&self) -> &Plan {
        self.plan
    }
}

impl InstalledPlan {
    fn selected(&self, shape: u8) -> SelectedPlan<'_> {
        SelectedPlan::bound(
            self.plan.as_ref(),
            PlanBinding {
                trial_id: [0; 16],
                generation: self.generation,
                shape,
                temporary: false,
            },
        )
    }
}

impl ProbePlan {
    fn selected(&self, shape: u8) -> SelectedPlan<'_> {
        SelectedPlan::bound(
            &self.plan,
            PlanBinding {
                trial_id: self.trial_id,
                generation: self.generation,
                shape,
                temporary: true,
            },
        )
    }
}

impl VoiceProbePlan {
    fn selected(&self) -> SelectedPlan<'_> {
        SelectedPlan::bound(
            &self.plan,
            PlanBinding {
                trial_id: self.trial_id,
                generation: self.generation,
                shape: flow_probe_shape(&self.plan),
                temporary: true,
            },
        )
    }
}

impl AddrProbePlan {
    fn selected(&self) -> SelectedPlan<'_> {
        SelectedPlan::bound(
            &self.plan,
            PlanBinding {
                trial_id: self.trial_id,
                generation: self.generation,
                shape: if self.dns.is_some() {
                    control::SHAPE_DNS_PROBE
                } else {
                    flow_probe_shape(&self.plan)
                },
                temporary: true,
            },
        )
    }
}

#[derive(Clone, Copy)]
pub enum DnsProbeSelection<'a> {
    Unreserved,
    DifferentQuestion,
    Matched(SelectedPlan<'a>),
}

/// C `char name[254]` + `uint64_t expires` (`datapath/http80.c:23-27`):
/// фиксированные 256 слотов, вытеснение по минимальному `expires` с выбором
/// первого слота при равенстве — порядок слотов наблюдаем.
const HTTPS_NAME_BYTES: usize = 254;

#[derive(Clone, Copy)]
struct HttpsNameSlot {
    name: [u8; HTTPS_NAME_BYTES],
    len: u16,
    expires: Option<Instant>,
}

impl Default for HttpsNameSlot {
    fn default() -> Self {
        Self {
            name: [0; HTTPS_NAME_BYTES],
            len: 0,
            expires: None,
        }
    }
}

impl HttpsNameSlot {
    fn matches(&self, host: &[u8]) -> bool {
        let len = usize::from(self.len);
        len != 0 && &self.name[..len] == host
    }

    fn is_free(&self) -> bool {
        self.len == 0
    }

    fn assign(&mut self, host: &[u8], expires: Instant) {
        self.name = [0; HTTPS_NAME_BYTES];
        let len = host.len().min(HTTPS_NAME_BYTES - 1);
        self.name[..len].copy_from_slice(&host[..len]);
        self.len = len as u16;
        self.expires = Some(expires);
    }

    fn clear(&mut self) {
        self.name = [0; HTTPS_NAME_BYTES];
        self.len = 0;
        self.expires = None;
    }
}

#[derive(Clone, Copy)]
pub(crate) struct PlanBinding {
    trial_id: [u8; 16],
    generation: u64,
    shape: u8,
    temporary: bool,
}

#[derive(Clone)]
enum ExactVictim {
    Name(NamePlanKey),
    Addr(AddrPlanKey),
    Probe(NameProbeKey),
}

/// Запись индекса вытеснения: минимальная по `used` находится на вершине
/// двоичной кучи. Устаревшие записи (после touch, удаления или замены
/// поколения) отбрасываются лениво при извлечении.
struct ExactLruEntry {
    used: u64,
    generation: u64,
    victim: ExactVictim,
}

impl PartialEq for ExactLruEntry {
    fn eq(&self, other: &Self) -> bool {
        self.used == other.used && self.generation == other.generation
    }
}

impl Eq for ExactLruEntry {}

impl PartialOrd for ExactLruEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ExactLruEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        // Двоичная куча извлекает максимум, поэтому обращаем порядок.
        other
            .used
            .cmp(&self.used)
            .then_with(|| other.generation.cmp(&self.generation))
    }
}

/// Последние два ярлыка имени. Для `rr1---sn-aj5go5-5i.c.youtube.com`
/// это `youtube.com`; так early preflight видит план соседнего узла, не
/// получая отдельного хранилища суффиксов.
fn r2o_suffix_two(host: &str) -> Option<&str> {
    let host = host.trim_end_matches('.');
    let last_dot = host.rfind('.')?;
    let before = &host[..last_dot];
    let second_dot = before.rfind('.')?;
    Some(&host[second_dot + 1..])
}

impl Default for NamePlans {
    fn default() -> Self {
        Self::with_capacity(MAX_NAME_PLANS)
    }
}

impl NamePlans {
    pub fn set_domain_exclusions(&mut self, domains: r2o_core::cidr::Domains) {
        self.domain_exclusions = domains;
    }

    fn excluded_name(&self, name: &[u8]) -> bool {
        std::str::from_utf8(name).is_ok_and(|host| self.domain_exclusions.excludes(host))
    }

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
            plans: r2o_map(),
            scoped_plan_count: 0,
            scoped_stream_shapes: [0; 3],
            scoped_bypass_shapes: [0; 3],
            plan_defs: PlanDefs::default(),
            has_tcp_order: false,
            tls_record_available: false,
            volume_network_prefixes: Vec::new(),
            dns_plans: r2o_map(),
            addr_plans: r2o_map(),
            suffix_plans: r2o_map(),
            domain_bypasses: r2o_set(),
            endpoint_networks: r2o_map(),
            domain_exclusions: Default::default(),
            initial_https_direct: r2o_map(),
            probes: r2o_map(),
            voice_addr_plans: r2o_map(),
            voice_addr_probes: r2o_map(),
            addr_probes: r2o_map(),
            tls_candidate_total: [0; 2],
            quic_candidate_total: [0; 2],
            http_plan_total: [0; 2],
            http_probe_ports: r2o_map(),
            tls_probe_ports: r2o_map(),
            tls_probe_generic_ports: r2o_map(),
            tls_probe_endpoint_ports: r2o_map(),
            tls_record_plans: r2o_map(),
            tls_record_probes: r2o_map(),
            addr_presence: r2o_map(),
            addr_tls_shapes: r2o_map(),
            https_names: vec![HttpsNameSlot::default(); MAX_HTTPS_NAMES],
            exact_capacity: exact_capacity.max(1),
            exact_lru: BinaryHeap::new(),
            plan_clock: Cell::new(0),
            binding_generation: Cell::new(0),
            shape_misses: Cell::new(0),
            send_maxlen: 0,
            revision: 0,
            epoch,
        }
    }

    fn parse_plan_cached(&mut self, bytes: &[u8]) -> Result<Arc<Plan>, PlanError> {
        self.plan_defs
            .flush_deferred_bounded(MAX_DEFERRED_CHECKS_PER_PARSE);
        let key = plan_wire_key(bytes);
        if let Some((id, hash)) = key
            && let Some(plan) = self.plan_defs.get(&id, hash, bytes)
        {
            return Ok(plan);
        }
        let plan = Arc::new(Plan::parse_wire(bytes)?);
        if let Some((id, hash)) = key {
            self.plan_defs.insert(id, hash, bytes, Arc::clone(&plan));
        }
        Ok(plan)
    }

    fn release_plan_ref(&mut self, plan: &Arc<Plan>) {
        self.plan_defs.release_if_unused(plan);
    }

    /// Ограниченная фоновая очистка неиспользуемых определений планов.
    pub fn maintain_plan_defs(&mut self) {
        self.plan_defs.maintain();
    }

    fn family_slot(family: u8) -> Option<usize> {
        match family {
            4 => Some(0),
            6 => Some(1),
            _ => None,
        }
    }

    fn tls_plan_candidate(key: &NamePlanKey, entry: &InstalledPlan) -> bool {
        key.shape != SHAPE_HTTP && !key.host.starts_with('@') && entry.plan.stream_input()
    }

    fn tls_suffix_candidate(key: &SuffixPlanKey, entry: &InstalledPlan) -> bool {
        key.transport == 6 && entry.plan.stream_input()
    }

    fn tls_addr_candidate(shape: u8, plan: &Plan) -> bool {
        matches!(
            r2o_link_shape_tcp_base(shape),
            SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP
        ) && plan.stream_input()
    }

    fn probe_tls_stream(key: &NameProbeKey, probe: &ProbePlan) -> bool {
        key.name.shape != SHAPE_HTTP && probe.plan.stream_input()
    }

    fn tls_record_endpoint(plan: &Plan) -> Option<SocketAddr> {
        plan.tls_record_split.as_ref().map(|record| record.endpoint)
    }

    fn maybe_trim_exact_lru(&mut self) -> bool {
        if self.exact_lru.len() > self.exact_usage().saturating_mul(4).saturating_add(256) {
            self.rebuild_exact_lru();
            true
        } else {
            false
        }
    }

    fn push_exact_lru(&mut self, used: u64, generation: u64, victim: ExactVictim) {
        // Если порог превышен, rebuild уже включил текущую запись в кучу:
        // она к этому моменту присутствует в соответствующей таблице.
        if self.maybe_trim_exact_lru() {
            return;
        }
        self.exact_lru.push(ExactLruEntry {
            used,
            generation,
            victim,
        });
    }

    fn rebuild_exact_lru(&mut self) {
        let mut entries = BinaryHeap::with_capacity(self.exact_usage());
        entries.extend(self.plans.iter().map(|(key, entry)| ExactLruEntry {
            used: entry.last_used.get(),
            generation: entry.generation,
            victim: ExactVictim::Name(key.clone()),
        }));
        entries.extend(self.addr_plans.iter().map(|(key, entry)| ExactLruEntry {
            used: entry.last_used.get(),
            generation: entry.generation,
            victim: ExactVictim::Addr(*key),
        }));
        entries.extend(self.probes.iter().map(|(key, entry)| ExactLruEntry {
            used: entry.last_used.get(),
            generation: entry.generation,
            victim: ExactVictim::Probe(key.clone()),
        }));
        self.exact_lru = entries;
    }

    fn index_plan_remove(&mut self, key: &NamePlanKey, entry: &InstalledPlan) {
        if let Some(endpoint) = Self::tls_record_endpoint(&entry.plan) {
            count_sub(&mut self.tls_record_plans, endpoint);
        }
        let Some(slot) = Self::family_slot(key.family) else {
            return;
        };
        if Self::tls_plan_candidate(key, entry) {
            self.tls_candidate_total[slot] = self.tls_candidate_total[slot].saturating_sub(1);
        }
        if key.shape == SHAPE_HTTP {
            self.http_plan_total[slot] = self.http_plan_total[slot].saturating_sub(1);
        }
        if key.shape == SHAPE_QUIC {
            self.quic_candidate_total[slot] = self.quic_candidate_total[slot].saturating_sub(1);
        }
    }

    fn index_suffix_insert(&mut self, key: &SuffixPlanKey, entry: &InstalledPlan) {
        let Some(slot) = Self::family_slot(key.family) else {
            return;
        };
        if Self::tls_suffix_candidate(key, entry) {
            self.tls_candidate_total[slot] += 1;
        }
        if key.transport == 17 && key.shape == SHAPE_QUIC {
            self.quic_candidate_total[slot] += 1;
        }
    }

    fn index_suffix_remove(&mut self, key: &SuffixPlanKey, entry: &InstalledPlan) {
        let Some(slot) = Self::family_slot(key.family) else {
            return;
        };
        if Self::tls_suffix_candidate(key, entry) {
            self.tls_candidate_total[slot] = self.tls_candidate_total[slot].saturating_sub(1);
        }
        if key.transport == 17 && key.shape == SHAPE_QUIC {
            self.quic_candidate_total[slot] = self.quic_candidate_total[slot].saturating_sub(1);
        }
    }

    fn index_addr_insert_flags(&mut self, key: AddrPlanKey, family: u8, tls: bool, quic: bool) {
        if let Some(slot) = Self::family_slot(family) {
            if tls {
                self.tls_candidate_total[slot] += 1;
            }
            if quic {
                self.quic_candidate_total[slot] += 1;
            }
        }
        count_add(&mut self.addr_presence, key.address);
        if tls && key.shape < 16 {
            *self.addr_tls_shapes.entry(key.address).or_insert(0) |= 1u16 << key.shape;
        }
    }

    fn index_addr_remove(&mut self, key: &AddrPlanKey, entry: &InstalledPlan) {
        let family = key.address.family();
        let tls = Self::tls_addr_candidate(key.shape, &entry.plan);
        if let Some(slot) = Self::family_slot(family) {
            if tls {
                self.tls_candidate_total[slot] = self.tls_candidate_total[slot].saturating_sub(1);
            }
            if key.shape == SHAPE_QUIC {
                self.quic_candidate_total[slot] = self.quic_candidate_total[slot].saturating_sub(1);
            }
        }
        count_sub(&mut self.addr_presence, key.address);
        if tls {
            let mut mask = 0u16;
            for (other_key, other) in &self.addr_plans {
                if other_key.address == key.address
                    && other_key.shape < 16
                    && Self::tls_addr_candidate(other_key.shape, &other.plan)
                {
                    mask |= 1u16 << other_key.shape;
                }
            }
            if mask == 0 {
                self.addr_tls_shapes.remove(&key.address);
            } else {
                self.addr_tls_shapes.insert(key.address, mask);
            }
        }
    }

    fn index_probe_insert(&mut self, key: &NameProbeKey, probe: &ProbePlan) {
        if let Some(endpoint) = Self::tls_record_endpoint(&probe.plan) {
            count_add(&mut self.tls_record_probes, (key.source_port, endpoint));
        }
        if key.name.shape == SHAPE_HTTP {
            count_add(
                &mut self.http_probe_ports,
                (key.name.family, key.source_port),
            );
        }
        if !Self::probe_tls_stream(key, probe) {
            return;
        }
        if let Some(slot) = Self::family_slot(key.name.family)
            && !key.name.host.starts_with('@')
        {
            self.tls_candidate_total[slot] += 1;
        }
        if key.source_port != 0 {
            count_add(
                &mut self.tls_probe_ports,
                (key.name.family, key.source_port),
            );
            match key.name.host.parse::<SocketAddr>() {
                Ok(endpoint) => count_add(
                    &mut self.tls_probe_endpoint_ports,
                    (key.name.family, key.source_port, endpoint),
                ),
                Err(_) => count_add(
                    &mut self.tls_probe_generic_ports,
                    (key.name.family, key.source_port),
                ),
            }
        }
    }

    fn index_probe_remove(&mut self, key: &NameProbeKey, probe: &ProbePlan) {
        if let Some(endpoint) = Self::tls_record_endpoint(&probe.plan) {
            count_sub(&mut self.tls_record_probes, (key.source_port, endpoint));
        }
        if key.name.shape == SHAPE_HTTP {
            count_sub(
                &mut self.http_probe_ports,
                (key.name.family, key.source_port),
            );
        }
        if !Self::probe_tls_stream(key, probe) {
            return;
        }
        if let Some(slot) = Self::family_slot(key.name.family)
            && !key.name.host.starts_with('@')
        {
            self.tls_candidate_total[slot] = self.tls_candidate_total[slot].saturating_sub(1);
        }
        if key.source_port != 0 {
            count_sub(
                &mut self.tls_probe_ports,
                (key.name.family, key.source_port),
            );
            match key.name.host.parse::<SocketAddr>() {
                Ok(endpoint) => count_sub(
                    &mut self.tls_probe_endpoint_ports,
                    (key.name.family, key.source_port, endpoint),
                ),
                Err(_) => count_sub(
                    &mut self.tls_probe_generic_ports,
                    (key.name.family, key.source_port),
                ),
            }
        }
    }

    fn insert_plan_entry(&mut self, key: NamePlanKey, entry: InstalledPlan) {
        let new_tls = Self::tls_plan_candidate(&key, &entry);
        let new_http = key.shape == SHAPE_HTTP;
        let new_quic = key.shape == SHAPE_QUIC;
        let new_record = Self::tls_record_endpoint(&entry.plan);
        let used = entry.last_used.get();
        let generation = entry.generation;
        let was_scoped = key.scope.endpoint.is_some();
        if was_scoped && entry.plan.stream_input() {
            self.scoped_stream_shapes[usize::from(key.scope.tcp_profile)] |= 1 << key.shape;
        }
        let replaced = if let Some(old) = self.plans.insert(key.clone(), entry) {
            self.index_plan_remove(&key, &old);
            self.release_plan_ref(&old.plan);
            true
        } else {
            false
        };
        if was_scoped && !replaced {
            self.scoped_plan_count += 1;
        }
        if let Some(slot) = Self::family_slot(key.family) {
            if new_tls {
                self.tls_candidate_total[slot] += 1;
            }
            if new_http {
                self.http_plan_total[slot] += 1;
            }
            if new_quic {
                self.quic_candidate_total[slot] += 1;
            }
        }
        if let Some(endpoint) = new_record {
            count_add(&mut self.tls_record_plans, endpoint);
        }
        self.push_exact_lru(used, generation, ExactVictim::Name(key));
    }

    fn remove_plan_key(&mut self, key: &NamePlanKey) -> Option<InstalledPlan> {
        let entry = self.plans.remove(key)?;
        if key.scope.endpoint.is_some() {
            self.scoped_plan_count = self.scoped_plan_count.saturating_sub(1);
            if self.scoped_plan_count == 0 {
                self.scoped_stream_shapes = [0; 3];
            }
        }
        self.index_plan_remove(key, &entry);
        self.release_plan_ref(&entry.plan);
        self.maybe_trim_exact_lru();
        Some(entry)
    }

    fn reserve_addr_entry(&mut self, key: &AddrPlanKey, plan: &Plan) -> bool {
        if !self.addr_plans.contains_key(key) && !r2o_try_reserve(&mut self.addr_plans, 1) {
            return false;
        }
        if !self.addr_presence.contains_key(&key.address)
            && !r2o_try_reserve(&mut self.addr_presence, 1)
        {
            return false;
        }
        let tls = Self::tls_addr_candidate(key.shape, plan);
        if tls
            && key.shape < 16
            && !self.addr_tls_shapes.contains_key(&key.address)
            && !r2o_try_reserve(&mut self.addr_tls_shapes, 1)
        {
            return false;
        }
        true
    }

    fn reserve_probe_entry(&mut self, key: &NameProbeKey, plan: &Plan) -> bool {
        if !self.probes.contains_key(key) && !r2o_try_reserve(&mut self.probes, 1) {
            return false;
        }
        if key.name.shape == SHAPE_HTTP {
            let index_key = (key.name.family, key.source_port);
            if !self.http_probe_ports.contains_key(&index_key)
                && !r2o_try_reserve(&mut self.http_probe_ports, 1)
            {
                return false;
            }
        }
        if let Some(endpoint) = Self::tls_record_endpoint(plan) {
            let record_key = (key.source_port, endpoint);
            if !self.tls_record_probes.contains_key(&record_key)
                && !r2o_try_reserve(&mut self.tls_record_probes, 1)
            {
                return false;
            }
        }
        if key.name.shape != SHAPE_HTTP && plan.stream_input() && key.source_port != 0 {
            let port_key = (key.name.family, key.source_port);
            if !self.tls_probe_ports.contains_key(&port_key)
                && !r2o_try_reserve(&mut self.tls_probe_ports, 1)
            {
                return false;
            }
            match key.name.host.parse::<SocketAddr>() {
                Ok(endpoint) => {
                    let endpoint_key = (key.name.family, key.source_port, endpoint);
                    if !self.tls_probe_endpoint_ports.contains_key(&endpoint_key)
                        && !r2o_try_reserve(&mut self.tls_probe_endpoint_ports, 1)
                    {
                        return false;
                    }
                }
                Err(_) => {
                    if !self.tls_probe_generic_ports.contains_key(&port_key)
                        && !r2o_try_reserve(&mut self.tls_probe_generic_ports, 1)
                    {
                        return false;
                    }
                }
            }
        }
        true
    }

    fn insert_addr_entry(&mut self, key: AddrPlanKey, entry: InstalledPlan) {
        let family = key.address.family();
        let tls = Self::tls_addr_candidate(key.shape, &entry.plan);
        let quic = key.shape == SHAPE_QUIC;
        let used = entry.last_used.get();
        let generation = entry.generation;
        let old = self.addr_plans.insert(key, entry);
        if let Some(old) = old {
            self.index_addr_remove(&key, &old);
            self.release_plan_ref(&old.plan);
        }
        self.index_addr_insert_flags(key, family, tls, quic);
        self.push_exact_lru(used, generation, ExactVictim::Addr(key));
    }

    fn remove_addr_key(&mut self, key: &AddrPlanKey) -> Option<InstalledPlan> {
        let entry = self.addr_plans.remove(key)?;
        self.index_addr_remove(key, &entry);
        self.release_plan_ref(&entry.plan);
        self.maybe_trim_exact_lru();
        Some(entry)
    }

    fn insert_probe_entry(&mut self, key: NameProbeKey, entry: ProbePlan) {
        if let Some(old) = self.probes.remove(&key) {
            self.index_probe_remove(&key, &old);
            self.release_plan_ref(&old.plan);
        }
        self.index_probe_insert(&key, &entry);
        let used = entry.last_used.get();
        let generation = entry.generation;
        self.probes.insert(key.clone(), entry);
        self.push_exact_lru(used, generation, ExactVictim::Probe(key));
    }

    fn remove_probe_key(&mut self, key: &NameProbeKey) -> Option<ProbePlan> {
        let entry = self.probes.remove(key)?;
        self.index_probe_remove(key, &entry);
        self.release_plan_ref(&entry.plan);
        self.maybe_trim_exact_lru();
        Some(entry)
    }

    fn insert_suffix_entry(&mut self, key: SuffixPlanKey, entry: InstalledPlan) {
        if let Some(old) = self.suffix_plans.remove(&key) {
            self.index_suffix_remove(&key, &old);
            self.release_plan_ref(&old.plan);
        }
        self.index_suffix_insert(&key, &entry);
        self.suffix_plans.insert(key, entry);
    }

    fn remove_suffix_key(&mut self, key: &SuffixPlanKey) -> Option<InstalledPlan> {
        let entry = self.suffix_plans.remove(key)?;
        self.index_suffix_remove(key, &entry);
        self.release_plan_ref(&entry.plan);
        Some(entry)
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
        let before = self.flow_probe_count();
        let plan_defs = &mut self.plan_defs;
        for (_, probe) in self.addr_probes.extract_if(|_, probe| probe.expires <= now) {
            plan_defs.release_if_unused(&probe.plan);
        }
        for (_, probe) in self
            .voice_addr_probes
            .extract_if(|_, probe| probe.expires <= now)
        {
            plan_defs.release_if_unused(&probe.plan);
        }
        if self.flow_probe_count() != before {
            self.revision = self.revision.wrapping_add(1);
        }
    }

    pub fn r2o_shape_misses(&self) -> u64 {
        self.shape_misses.get()
    }

    fn next_plan_clock(&self) -> u64 {
        let next = self.plan_clock.get().wrapping_add(1);
        self.plan_clock.set(next);
        next
    }

    fn touch(entry: &InstalledPlan, clock: u64) {
        entry.last_used.set(clock);
    }

    fn touch_probe(entry: &ProbePlan, clock: u64) {
        entry.last_used.set(clock);
    }

    fn exact_victim(&mut self) -> Option<ExactVictim> {
        self.maybe_trim_exact_lru();
        loop {
            let front = self.exact_lru.peek()?;
            let current = match &front.victim {
                ExactVictim::Name(key) => self
                    .plans
                    .get(key)
                    .map(|entry| (entry.last_used.get(), entry.generation)),
                ExactVictim::Addr(key) => self
                    .addr_plans
                    .get(key)
                    .map(|entry| (entry.last_used.get(), entry.generation)),
                ExactVictim::Probe(key) => self
                    .probes
                    .get(key)
                    .map(|entry| (entry.last_used.get(), entry.generation)),
            };
            match current {
                Some((used, generation)) if generation == front.generation => {
                    let entry = self.exact_lru.pop().expect("вершина кучи существует");
                    if used == entry.used {
                        return Some(entry.victim);
                    }
                    // Запись обновлялась без смены поколения (touch): возвращаем
                    // её в кучу с актуальным временем.
                    self.exact_lru.push(ExactLruEntry {
                        used,
                        generation,
                        victim: entry.victim,
                    });
                }
                _ => {
                    self.exact_lru.pop();
                }
            }
        }
    }

    fn make_room_exact(&mut self) -> bool {
        if self.exact_usage() < self.exact_capacity {
            return true;
        }
        match self.exact_victim() {
            Some(ExactVictim::Name(key)) => {
                self.remove_exact_name(&key);
                true
            }
            Some(ExactVictim::Addr(key)) => {
                self.remove_addr_key(&key);
                true
            }
            Some(ExactVictim::Probe(key)) => {
                self.remove_probe_key(&key);
                true
            }
            None => false,
        }
    }

    fn remove_exact_name(&mut self, key: &NamePlanKey) {
        if self
            .remove_plan_key(key)
            .is_some_and(|entry| entry.plan.scoped_tls_target().is_some())
        {
            self.has_tcp_order = self
                .plans
                .values()
                .any(|entry| entry.plan.scoped_tls_target().is_some());
        }
    }

    fn r2o_plan_valid(&self, plan: &Plan) -> bool {
        validate_runtime_plan(plan).is_ok()
            && (self.send_maxlen == 0 || plan.max_emit() <= self.send_maxlen)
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
            return self
                .tls_record_probes
                .get(&(source_port, endpoint))
                .is_some_and(|count| *count != 0);
        }
        self.has_tcp_order
            && self
                .tls_record_plans
                .get(&endpoint)
                .is_some_and(|count| *count != 0)
    }

    pub fn handle(&mut self, frame: &Frame) -> Ack {
        self.plan_defs.flush_deferred();
        self.plan_defs
            .sweep_pending_bounded(MAX_DEFERRED_SWEEP_KEYS_PER_MAINTAIN);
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
            COMMAND_SET_SUFFIX
                | COMMAND_DEL_SUFFIX
                | COMMAND_SET_BYPASS
                | COMMAND_DEL_BYPASS
                | control::COMMAND_SET_BYPASS_SCOPED
                | control::COMMAND_DEL_BYPASS_SCOPED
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
                control::COMMAND_SET_NAME_SCOPED => self.set_name_scoped(body),
                control::COMMAND_DEL_NAME_SCOPED => self.delete_name_scoped(body),
                control::COMMAND_SET_BYPASS_SCOPED => self.set_domain_bypass_scoped(body),
                control::COMMAND_DEL_BYPASS_SCOPED => self.delete_domain_bypass_scoped(body),
                control::COMMAND_SET_NETWORK_SCOPE => self.set_network_scope(body),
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
                COMMAND_SET_VOLUME_NETWORK => {
                    match control::decode_set_volume_network_prefixes_body(body) {
                        Ok(prefixes) => {
                            self.volume_network_prefixes = prefixes
                                .into_iter()
                                .map(|(address, bits)| VolumeNetworkPrefix { address, bits })
                                .collect();
                            (true, control::ACK_OK)
                        }
                        Err(_) => (false, control::ACK_BAD_ARGS),
                    }
                }
                COMMAND_CLEAR if frame.body.is_empty() => {
                    self.plans.clear();
                    self.scoped_plan_count = 0;
                    self.scoped_stream_shapes = [0; 3];
                    self.scoped_bypass_shapes = [0; 3];
                    self.plan_defs.clear();
                    self.has_tcp_order = false;
                    self.volume_network_prefixes.clear();
                    self.dns_plans.clear();
                    self.addr_plans.clear();
                    self.suffix_plans.clear();
                    self.domain_bypasses.clear();
                    self.endpoint_networks.clear();
                    self.initial_https_direct.clear();
                    self.probes.clear();
                    self.voice_addr_plans.clear();
                    self.voice_addr_probes.clear();
                    self.addr_probes.clear();
                    self.tls_candidate_total = [0; 2];
                    self.quic_candidate_total = [0; 2];
                    self.http_plan_total = [0; 2];
                    self.http_probe_ports.clear();
                    self.tls_probe_ports.clear();
                    self.tls_probe_generic_ports.clear();
                    self.tls_probe_endpoint_ports.clear();
                    self.tls_record_plans.clear();
                    self.tls_record_probes.clear();
                    self.exact_lru.clear();
                    self.addr_presence.clear();
                    self.addr_tls_shapes.clear();
                    for slot in &mut self.https_names {
                        slot.clear();
                    }
                    (true, control::ACK_OK)
                }
                COMMAND_CLEAR => (false, control::ACK_BAD_ARGS),
                _ => (false, control::ACK_BAD_ARGS),
            }
        };
        if ok && frame.kind != COMMAND_DEL_NAME_BOUND {
            self.revision = self.revision.wrapping_add(1);
        }
        let ack = Ack {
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
            } else if ok && frame.kind == control::COMMAND_SET_NAME_SCOPED {
                self.scoped_name_binding_context(body)
            } else if ok && frame.kind == COMMAND_SET_NAME_PROBE {
                self.probe_binding_context(body, trial_id)
            } else {
                None
            },
        };
        ack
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
            control::COMMAND_SET_NAME_SCOPED => self.set_name_scoped(payload),
            COMMAND_SET_ADDR => self.set_addr(payload),
            control::COMMAND_SET_ENDPOINT => self.set_endpoint(payload, false),
            _ => unreachable!(),
        };
        if ack.ok {
            self.revision = self.revision.wrapping_add(1);
            if kind == COMMAND_SET_NAME {
                ack.binding_context = self.name_binding_context(payload, false);
            } else if kind == control::COMMAND_SET_NAME_SCOPED {
                ack.binding_context = self.scoped_name_binding_context(payload);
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
        let plan_id = plan_wire_id(&body[fields_end..])?;
        let key = NamePlanKey {
            host: host.into(),
            family,
            shape,
            scope: Default::default(),
        };
        let installed = if shape == SHAPE_HTTP {
            self.plans.get(&key)?
        } else {
            &self.dns_plans.get(&key)?.installed
        };
        if installed.plan.id != plan_id {
            return None;
        }
        Some(BindingContext {
            generation: installed.generation,
            kind: if shape == SHAPE_QUIC { 2 } else { 1 },
            family,
            shape,
            temporary: false,
            epoch: self.epoch,
        })
    }

    /// Контекст поколения временной TCP-пробы. Нужен раннему preflight,
    /// чтобы APPLIED клиентского потока сверялся не только по plan/trial,
    /// но и по generation/epoch датапата.
    fn probe_binding_context(
        &self,
        body: &[u8],
        trial_id: Option<[u8; 16]>,
    ) -> Option<BindingContext> {
        let trial_id = trial_id?;
        let name_len = usize::from(*body.first()?);
        let fields_end = 5_usize.checked_add(name_len)?;
        if body.len() <= fields_end {
            return None;
        }
        let shape = *body.get(1 + name_len)?;
        let family = *body.get(2 + name_len)?;
        let source_port = u16::from_be_bytes([*body.get(3 + name_len)?, *body.get(4 + name_len)?]);
        let host = canonical_probe_name(&body[1..1 + name_len], shape, family)?;
        let key = NameProbeKey {
            name: NamePlanKey {
                host: host.into(),
                family,
                shape,
                scope: Default::default(),
            },
            source_port,
        };
        let probe = self.probes.get(&key)?;
        if probe.trial_id != trial_id {
            return None;
        }
        Some(BindingContext {
            generation: probe.generation,
            kind: 1,
            family,
            shape,
            temporary: true,
            epoch: self.epoch,
        })
    }

    pub fn select(&self, packet: &[u8]) -> Option<SelectedPlan<'_>> {
        self.select_with_quic_host_at_hook(packet, None, None)
    }

    /// Выбирает план по QUIC SNI, уже извлечённому циклом обработки пакетов.
    pub fn select_with_quic_host(
        &self,
        packet: &[u8],
        quic_host: Option<&[u8]>,
    ) -> Option<SelectedPlan<'_>> {
        self.select_with_quic_host_at_hook(packet, quic_host, None)
    }

    /// Выбор плана для TCP-пакета с признаком управляющей пробы.
    pub fn select_with_quic_host_probe(
        &self,
        packet: &[u8],
        quic_host: Option<&[u8]>,
        controller_probe: bool,
    ) -> Option<SelectedPlan<'_>> {
        self.select_with_quic_host_at_hook_probe(packet, quic_host, None, controller_probe)
    }

    pub fn select_with_quic_host_at_hook(
        &self,
        packet: &[u8],
        quic_host: Option<&[u8]>,
        hook: Option<u8>,
    ) -> Option<SelectedPlan<'_>> {
        self.select_with_quic_host_at_hook_probe(packet, quic_host, hook, false)
    }

    /// Наблюдённая форма TCP ClientHello — ровно та же, что C кладёт в
    /// `fl->client_shape` (`session.c:2306-2357`) и передаёт в выбор плана.
    pub fn r2o_observed_tcp_shape(&self, packet: &[u8], controller_probe: bool) -> Option<u8> {
        let view = PacketView::parse(packet)?;
        if view.protocol != 6 {
            return None;
        }
        let tcp = view.tcp_segment(packet)?;
        let payload = packet.get(tcp.payload.clone())?;
        let tls = r2o_core::tls::parse(payload);
        if !tls.is_client_hello {
            return None;
        }
        let sni = tls
            .sni_range
            .filter(|range| range.end <= payload.len())
            .and_then(|range| payload.get(range));
        let probe_port = if controller_probe { tcp.source_port } else { 0 };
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
        // R2O берёт TCP-профиль из самого ClientHello: при известном профиле
        // форма переходит в контекст 8–13.
        let tcp_profile = packet.get(tcp.options.clone()).map_or(
            TCP_PROFILE_UNKNOWN,
            PacketView::tcp_options_timestamp_profile,
        );
        Some(r2o_link_shape_tcp_context(base_shape, tcp_profile))
    }

    /// То же, но с признаком управляющей пробы: C передаёт `probe_port` в
    /// `r2o_plantab_has_ech_target` только для `controller_probe`.
    pub fn select_with_quic_host_at_hook_probe(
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
        let view = PacketView::parse(packet)?;
        if view.protocol == 17 {
            if quic_host.is_some_and(|host| self.excluded_name(host)) {
                return None;
            }
            if let Some(probe) = self.addr_probe_binding_at_hook(packet, hook) {
                return Some(probe.selected());
            }
            let payload = packet.get(view.udp_payload_range(packet)?)?;
            let destination_port = packet
                .get(view.l4_offset + 2..view.l4_offset + 4)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u16::from_be_bytes)?;
            if r2o_core::stun::is_binding_request(payload)
                && !controller_probe
                && let Some(plan) = self.find_endpoint(view.dst, SHAPE_VOICE, destination_port)
                && !plan.r2o_is_discord_discovery_only()
            {
                return Some(plan);
            }
            if r2o_core::stun::is_discord_voice_request(payload, destination_port) {
                if let Some(r2o_plan) = self.voice_address_binding(packet) {
                    return Some(r2o_plan);
                }
                if controller_probe {
                    return None;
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
                if controller_probe {
                    return None;
                }
                let plan = self.find_addr(view.dst, SHAPE_VOICE);
                if plan.is_none() {
                    self.note_shape_miss(None, view.dst, view.family, SHAPE_VOICE);
                }
                return plan;
            }
            // Зонды контроллера не должны обслуживаться постоянными планами
            // каталога: иначе «прямой» замер получит уже сохранённый обход.
            // Временные пробы (SET_*_PROBE) проверены выше.
            if controller_probe {
                return None;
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
            if derived_quic_host
                .as_deref()
                .is_some_and(|host| self.excluded_name(host))
            {
                return None;
            }
            let quic_host = quic_host.or(derived_quic_host.as_deref());
            return if let Some(quic_host) = quic_host {
                let host = canonical_name_cow(quic_host);
                let host_str = host.as_deref();
                let endpoint = SocketAddr::new(view.dst.as_ip_addr(), destination_port);
                let active_network = self.active_network_id(view.dst);
                if host_str.is_some_and(|host| {
                    self.name_is_bypassed_for_shape_scoped(
                        host,
                        view.family,
                        SHAPE_QUIC,
                        17,
                        Some(endpoint),
                        0,
                        active_network,
                    )
                }) {
                    return None;
                }
                let plan = host_str
                    .and_then(|host| {
                        let entry = self.scoped_plan_entry(
                            host,
                            view.family,
                            SHAPE_QUIC,
                            endpoint,
                            0,
                            active_network,
                        )?;
                        Self::touch(entry, self.next_plan_clock());
                        Some(entry.selected(SHAPE_QUIC))
                    })
                    .or_else(|| {
                        host_str
                            .and_then(|host| self.find_exact_host(host, view.family, SHAPE_QUIC))
                    })
                    .or_else(|| {
                        host_str.and_then(|host| {
                            self.find_in_domain_host(host, view.family, SHAPE_QUIC, 17)
                        })
                    })
                    .or_else(|| {
                        self.find_addr_fallback_host(
                            view.dst,
                            host_str,
                            view.family,
                            SHAPE_QUIC,
                            17,
                        )
                    });
                if plan.is_none() {
                    self.note_shape_miss_prepared(host_str, view.dst, view.family, SHAPE_QUIC);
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
        let payload = packet.get(tcp.payload)?;
        if let Some(host_range) = r2o_core::httpup::request_host_range(payload) {
            let host_bytes = payload.get(host_range)?;
            if self.excluded_name(host_bytes) {
                return None;
            }
            let host = canonical_name_cow(host_bytes)?;
            if !controller_probe && self.name_is_bypassed_host(&host, view.family, SHAPE_HTTP, 6) {
                return None;
            }
            if tcp.destination_port == 80
                && let Some(probe) =
                    self.probe_entry(&host, view.family, SHAPE_HTTP, tcp.source_port)
            {
                Self::touch_probe(probe, self.next_plan_clock());
                return Some(probe.selected(SHAPE_HTTP));
            }
            if controller_probe {
                return None;
            }
            return self.find_exact_host(&host, view.family, SHAPE_HTTP);
        }
        let tls = r2o_core::tls::parse(payload);
        let sni = tls
            .sni_range
            .filter(|range| range.end <= payload.len())
            .and_then(|range| payload.get(range));
        // Приоритет выше именного, семейного и адресного планов, в том числе пробы до SNI.
        if sni.is_some_and(|host| self.excluded_name(host)) {
            return None;
        }
        let probe_port = if controller_probe { tcp.source_port } else { 0 };
        // Та же форма, что C сохраняет в `fl->client_shape` и отдаёт в
        // журнале отказа: считается одним методом с выбором плана.
        let shape = self.r2o_observed_tcp_shape(packet, controller_probe)?;
        // R2O-контроллер пока ставит планы в базовой форме 1/2/6, а R2O —
        // в контексте 8–13. Точный контекст имеет приоритет; базовая форма
        // остаётся совместимым мостом для уже установленных R2O-планов.
        let bridge_shape = r2o_link_shape_tcp_base(shape);
        let fallback_shape = match shape {
            SHAPE_ECH_TCP => Some(SHAPE_MODERN),
            SHAPE_ECH_NO_TS => Some(SHAPE_MODERN_NO_TS),
            SHAPE_ECH_TS => Some(SHAPE_MODERN_TS),
            _ => None,
        };
        let endpoint = SocketAddr::new(view.dst.as_ip_addr(), tcp.destination_port);
        let observed_profile = packet.get(tcp.options.clone()).map_or(
            TCP_PROFILE_UNKNOWN,
            PacketView::tcp_options_timestamp_profile,
        );
        let active_network = self.active_network_id(view.dst);
        // Подтверждённый прямой проход (`SET_BYPASS`) сильнее любых
        // автоматических планов точного имени, суффикса, пробы и адреса.
        // Точная область bypass не затрагивает соседний endpoint/порт/WAN.
        if !controller_probe
            && let Some(host) = sni.and_then(canonical_name_cow)
            && self.name_is_bypassed_for_shape_scoped(
                &host,
                view.family,
                shape,
                6,
                Some(endpoint),
                observed_profile,
                active_network,
            )
        {
            return None;
        }
        // На дополнительных портах форма ANY относится только к полному
        // ClientHello распознанного RTC-узла `*.discord.media`: обычный TLS 1.3
        // там тоже блокируется, не только ECH-приветствие.
        let allow_syn_probe = controller_probe
            || tcp.destination_port == 443
            || !r2o_core::tls::is_discord_rtc_websocket_port(tcp.destination_port)
            || !tls.extensions_truncated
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
            if controller_probe {
                return None;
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
            let exact = tls
                .record_end
                .filter(|&end| control::valid_no_sni_client_hello(&payload[..end]))
                .and_then(|_| {
                    self.find_endpoint(view.dst, shape, tcp.destination_port)
                        .or_else(|| {
                            self.find_endpoint(view.dst, bridge_shape, tcp.destination_port)
                        })
                });
            let plan = exact
                .or_else(|| self.find_addr(view.dst, shape))
                .or_else(|| self.find_addr(view.dst, bridge_shape))
                .or_else(|| self.find_addr_shape_fits(view.dst, shape));
            if plan.is_none() {
                self.note_shape_miss_prepared(None, view.dst, view.family, shape);
            }
            return plan;
        };
        let sni_host = canonical_name_cow(sni);
        // C `find_target` с формой ANY: точная портовая проба без сверки
        // формы, затем записи ANY/GRANDFATHER и адресная совместимость.
        if shape == 0 {
            if !controller_probe
                && let Some(plan) =
                    self.find_target(Some(sni), Some(view.dst), view.family, 0, probe_port)
            {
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
            if !controller_probe {
                self.note_shape_miss_prepared(sni_host.as_deref(), view.dst, view.family, 0);
            }
            return None;
        }
        let primary_probe_host = match &sni_host {
            Some(host) => Cow::Borrowed(host.as_ref()),
            // Сохраняем ранний отказ исходного поиска пробы для формы ANY/имени.
            None => canonical_plan_name_cow(sni, shape)?,
        };
        let probe = if self.probes.is_empty() {
            None
        } else {
            self.probe_entry(&primary_probe_host, view.family, shape, tcp.source_port)
                .map(|probe| (shape, probe))
                .or_else(|| {
                    if bridge_shape == shape {
                        return None;
                    }
                    let bridge_host = match &sni_host {
                        Some(host) => Cow::Borrowed(host.as_ref()),
                        None => canonical_plan_name_cow(sni, bridge_shape)?,
                    };
                    self.probe_entry(&bridge_host, view.family, bridge_shape, tcp.source_port)
                        .map(|probe| (bridge_shape, probe))
                })
        };
        if let Some((probe_shape, probe)) = probe {
            Self::touch_probe(probe, self.next_plan_clock());
            return Some(probe.selected(probe_shape));
        }
        // Зонды контроллера получают только временные пробы (выше) и не
        // должны обслуживаться постоянными планами каталога: иначе прямой
        // замер или проверка другого кандидата получат сохранённый обход.
        if controller_probe {
            return self.find_tcp_endpoint_probe(
                view.dst,
                view.family,
                shape,
                tcp.source_port,
                tcp.destination_port,
                allow_syn_probe,
            );
        }
        if let Some(endpoint) = scoped_dns_endpoint
            && let Some(plan) = self.find_dns_tcp_plan(endpoint, sni, shape)
        {
            return Some(plan);
        }
        let scoped_exact = |shape: u8| {
            let host = sni_host.as_deref()?;
            let entry = self.scoped_plan_entry(
                host,
                view.family,
                shape,
                endpoint,
                observed_profile,
                active_network,
            )?;
            Self::touch(entry, self.next_plan_clock());
            Some(entry.selected(shape))
        };
        let exact = |shape: u8| {
            scoped_exact(shape).or_else(|| match &sni_host {
                Some(host) => self.find_exact_host(host, view.family, shape),
                None => self.find_exact(sni, view.family, shape),
            })
        };
        let in_domain = |shape: u8| match &sni_host {
            Some(host) => self.find_in_domain_host(host, view.family, shape, 6),
            None => self.find_in_domain(sni, view.family, shape, 6),
        };
        let fallback_shape =
            fallback_shape.filter(|fallback| *fallback != shape && *fallback != bridge_shape);
        let plan = exact(shape)
            .or_else(|| {
                (bridge_shape != shape)
                    .then(|| exact(bridge_shape))
                    .flatten()
            })
            .or_else(|| fallback_shape.and_then(&exact))
            .or_else(|| exact(SHAPE_GRANDFATHER))
            .or_else(|| match &sni_host {
                Some(host) => self.find_shape_fits_host(host, view.family, shape),
                None => self.find_shape_fits(sni, view.family, shape),
            })
            .or_else(|| in_domain(shape))
            .or_else(|| {
                (bridge_shape != shape)
                    .then(|| in_domain(bridge_shape))
                    .flatten()
            })
            .or_else(|| fallback_shape.and_then(&in_domain))
            .or_else(|| {
                if !self.has_tcp_order {
                    return None;
                }
                let host = control::tcp_order_plan_key(
                    SocketAddr::new(view.dst.as_ip_addr(), tcp.destination_port),
                    sni,
                )?;
                let scoped_order = |lookup_shape: u8| {
                    let entry = self.scoped_plan_entry(
                        &host,
                        view.family,
                        lookup_shape,
                        endpoint,
                        observed_profile,
                        active_network,
                    )?;
                    Self::touch(entry, self.next_plan_clock());
                    Some(entry.selected(lookup_shape))
                };
                scoped_order(shape)
                    .or_else(|| {
                        (bridge_shape != shape)
                            .then(|| scoped_order(bridge_shape))
                            .flatten()
                    })
                    .or_else(|| self.find_exact_host(&host, view.family, shape))
                    .or_else(|| {
                        self.plans.iter().find_map(|(key, entry)| {
                            if key.host == host
                                && key.family == view.family
                                && key.scope == NameScopeKey::default()
                                && entry.plan.scoped_tls_target().is_some()
                            {
                                Self::touch(entry, self.next_plan_clock());
                                Some(entry.selected(key.shape))
                            } else {
                                None
                            }
                        })
                    })
            })
            .or_else(|| {
                if let Some(host) = sni_host.as_deref() {
                    self.find_addr_fallback_host(view.dst, Some(host), view.family, shape, 6)
                } else {
                    self.find_addr_fallback(view.dst, Some(sni), view.family, shape, 6)
                }
            })
            .or_else(|| {
                if bridge_shape == shape {
                    return None;
                }
                if let Some(host) = sni_host.as_deref() {
                    self.find_addr_fallback_host(view.dst, Some(host), view.family, bridge_shape, 6)
                } else {
                    self.find_addr_fallback(view.dst, Some(sni), view.family, bridge_shape, 6)
                }
            })
            .or_else(|| {
                if let Some(host) = sni_host.as_deref() {
                    self.find_addr_fallback_shape_fits_host(
                        view.dst,
                        Some(host),
                        view.family,
                        shape,
                        6,
                    )
                } else {
                    self.find_addr_fallback_shape_fits(view.dst, Some(sni), view.family, shape, 6)
                }
            });
        if let Some(plan) = plan {
            return Some(plan);
        }
        // Именованного плана нет: первый ClientHello защищает временная
        // endpoint-проба, поставленная по SYN до раскрытия SNI.
        let allow_syn_probe = allow_syn_probe
            && (controller_probe
                || tcp.destination_port != 443
                || self.initial_https_direct.is_empty()
                || !self.skip_initial_https(view.dst.as_ip_addr(), sni, shape, Instant::now()));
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
        self.note_shape_miss_prepared(sni_host.as_deref(), view.dst, view.family, shape);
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
        let host = host.and_then(canonical_name_cow);
        self.note_shape_miss_prepared(host.as_deref(), address, family, seen_shape);
    }

    fn note_shape_miss_prepared(
        &self,
        host: Option<&str>,
        address: Address,
        family: u8,
        seen_shape: u8,
    ) {
        if let Some(host) = host {
            if self.name_has_udp_binding_host(host, family) {
                self.shape_misses
                    .set(self.shape_misses.get().saturating_add(1));
                return;
            }
            if !r2o_shape_is_udp(seen_shape) && self.name_has_any_binding_host(host, family) {
                self.shape_misses
                    .set(self.shape_misses.get().saturating_add(1));
                return;
            }
        }
        if self.addr_presence.contains_key(&address) {
            self.shape_misses
                .set(self.shape_misses.get().saturating_add(1));
        }
    }

    /// Есть ли у имени своя UDP-запись (QUIC/VOICE) или ANY, не подошедшая
    /// по форме. TCP-запись сюда не входит: для UDP она уступает адресу.
    fn name_has_udp_binding_host(&self, host: &str, family: u8) -> bool {
        [SHAPE_QUIC, SHAPE_VOICE, 0]
            .iter()
            .any(|&shape| self.plan_entry(host, family, shape).is_some())
    }

    pub const fn revision(&self) -> u64 {
        self.revision
    }

    pub fn has_verified_https(&self, host: &[u8], now: Instant) -> bool {
        if self.excluded_name(host) {
            return false;
        }
        let Some(host) = canonical_https_name_cow(host) else {
            return false;
        };
        self.https_names.iter().any(|slot| {
            slot.matches(host.as_bytes()) && slot.expires.is_some_and(|expires| expires > now)
        })
    }

    /// Удаляет временные испытания и адресные DNS-планы после отключения контроллера.
    ///
    /// C `r2o_plantab_clear_probes` снимает ещё и постоянные name-записи с
    /// `qdeny`: запрет QUIC — не знание каталога, и без контроллера снимать
    /// его некому (`plans.c:897-910`).
    pub fn clear_probes(&mut self) {
        let mut cleared = !self.dns_plans.is_empty() || !self.initial_https_direct.is_empty();
        {
            let plan_defs = &mut self.plan_defs;
            for (_, entry) in self.dns_plans.drain() {
                plan_defs.release_if_unused(&entry.installed.plan);
            }
        }
        self.initial_https_direct.clear();
        let removed: Vec<_> = self
            .plans
            .extract_if(|_, entry| entry.plan.quic_deny())
            .collect();
        for (key, entry) in removed {
            self.index_plan_remove(&key, &entry);
            self.release_plan_ref(&entry.plan);
            cleared = true;
        }
        if !self.probes.is_empty()
            || !self.voice_addr_probes.is_empty()
            || !self.addr_probes.is_empty()
        {
            let probes: Vec<_> = self.probes.drain().collect();
            for (key, probe) in probes {
                self.index_probe_remove(&key, &probe);
                self.release_plan_ref(&probe.plan);
            }
            {
                let plan_defs = &mut self.plan_defs;
                for (_, probe) in self.voice_addr_probes.drain() {
                    plan_defs.release_if_unused(&probe.plan);
                }
                for (_, probe) in self.addr_probes.drain() {
                    plan_defs.release_if_unused(&probe.plan);
                }
            }
            cleared = true;
        }
        if cleared {
            self.maybe_trim_exact_lru();
            self.revision = self.revision.wrapping_add(1);
        }
    }

    pub fn has_tls_probe_on_port(&self, family: u8, source_port: u16) -> bool {
        source_port != 0
            && self
                .tls_probe_ports
                .get(&(family, source_port))
                .is_some_and(|count| *count != 0)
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
        if source_port == 0 || address.family() != family {
            return false;
        }
        if self
            .tls_probe_generic_ports
            .get(&(family, source_port))
            .is_some_and(|count| *count != 0)
        {
            return true;
        }
        let endpoint = SocketAddr::new(address.as_ip_addr(), destination_port);
        self.tls_probe_endpoint_ports
            .get(&(family, source_port, endpoint))
            .is_some_and(|count| *count != 0)
    }

    pub fn has_syn_endpoint_probe(&self, endpoint: SocketAddr, source_port: u16) -> bool {
        !self.probes.is_empty()
            && source_port != 0
            && self
                .probes
                .get(&NameProbeKey {
                    name: NamePlanKey {
                        host: endpoint.to_string().into(),
                        family: if endpoint.is_ipv4() { 4 } else { 6 },
                        shape: 0,
                        scope: Default::default(),
                    },
                    source_port,
                })
                .is_some_and(|probe| probe.plan.stream_input())
    }

    /// Есть ли подтверждённый план каталога, который ещё не привязан к этому
    /// клиентскому порту. Именно это условие разрешает ограниченное удержание
    /// первого SYN. Уже установленная endpoint-проба не требует preflight.
    pub fn has_early_tcp_candidate(
        &self,
        name: Option<&[u8]>,
        address: Address,
        family: u8,
        source_port: u16,
        destination_port: u16,
    ) -> bool {
        if name.is_some_and(|host| self.excluded_name(host)) {
            return false;
        }
        if address.family() != family || !matches!(family, 4 | 6) || destination_port == 0 {
            return false;
        }
        if let Some(host) = name
            .filter(|host| !host.is_empty())
            .and_then(canonical_name_cow)
            && self.tls_bypassed_at(&host, family, Some(address), destination_port)
        {
            return false;
        }
        // RTC-узлы `*.discord.media` сначала проходят SYN endpoint-пробу:
        // ранний TCP-preflight не должен удерживать их SYN и отменять
        // controller-пробу с подтверждённым медиапланом.
        if let Some(host) = name.filter(|host| !host.is_empty())
            && std::str::from_utf8(host).is_ok_and(|host| {
                r2o_core::tls::is_discord_rtc_websocket(host.as_bytes(), destination_port)
            })
        {
            return false;
        }
        if self.has_tls_probe_at_endpoint(family, source_port, address, destination_port)
            || (name.is_some_and(|name| !name.is_empty())
                && self.has_syn_endpoint_probe(
                    SocketAddr::new(address.as_ip_addr(), destination_port),
                    source_port,
                ))
        {
            return false;
        }
        // Раннее удержание по сетевой памяти ограничено только известными
        // сетями /24 и /48; произвольные адреса не удерживаются.
        if destination_port == 443
            && self
                .volume_network_prefixes
                .iter()
                .any(|prefix| prefix.matches(address.as_ip_addr()))
        {
            return true;
        }
        match name.filter(|name| !name.is_empty()) {
            Some(name) => {
                self.has_tls_candidate_target_endpoint(
                    Some(name),
                    Some(address),
                    family,
                    source_port,
                    destination_port,
                ) || self.has_tls_candidate_target(Some(name), None, family, source_port)
                    || self.has_sibling_tls_candidate(name, family)
            }
            None => self.has_tls_candidate_target_endpoint(
                None,
                Some(address),
                family,
                0,
                destination_port,
            ),
        }
    }

    /// План того же двухкомпонентного суффикса уже установлен для другого
    /// узла. Этого достаточно, чтобы удержать первый SYN и дать controller
    /// выбрать exact/sibling-кандидат; сам план проверяется preflight-ом.
    fn has_sibling_tls_candidate(&self, name: &[u8], family: u8) -> bool {
        let Ok(name) = std::str::from_utf8(name) else {
            return false;
        };
        if name.parse::<IpAddr>().is_ok() {
            return false;
        }
        if self.name_is_bypassed_tls_any(name, family) {
            return false;
        }
        let Some(suffix) = r2o_suffix_two(name) else {
            return false;
        };
        self.plans.iter().any(|(key, entry)| {
            key.family == family
                && key.shape != SHAPE_HTTP
                && !key.host.starts_with('@')
                && entry.plan.stream_input()
                && r2o_suffix_two(&key.host).is_some_and(|other| other.eq_ignore_ascii_case(suffix))
        })
    }

    pub fn has_tls_candidate(&self, family: u8) -> bool {
        Self::family_slot(family).is_some_and(|slot| self.tls_candidate_total[slot] != 0)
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
        if name.is_some_and(|host| self.excluded_name(host)) {
            return false;
        }
        let host = name.and_then(canonical_name_cow);
        let host_str = host.as_deref();
        if host_str
            .is_some_and(|host| self.tls_bypassed_at(host, family, address, destination_port))
        {
            return false;
        }
        let exact = host_str.is_some_and(|host| self.name_has_tls_stream(host, family));
        let endpoint_plan = host_str
            .zip(address)
            .filter(|(_, address)| address.family() == family && destination_port != 0)
            .is_some_and(|(host, address)| {
                let endpoint = SocketAddr::new(address.as_ip_addr(), destination_port);
                let order_key = self
                    .has_tcp_order
                    .then(|| control::tcp_order_plan_key(endpoint, host.as_bytes()))
                    .flatten();
                if order_key
                    .as_deref()
                    .is_some_and(|key| self.plan_name_exists(key, family))
                {
                    return true;
                }
                if self.scoped_plan_count == 0 {
                    return false;
                }
                let network = self.active_network_id(address);
                Self::any_scoped_shape(&self.scoped_stream_shapes, |shape, profile| {
                    let stream = |key: &str| {
                        self.scoped_plan_entry(key, family, shape, endpoint, profile, network)
                            .is_some_and(|entry| entry.plan.stream_input())
                    };
                    stream(host) || order_key.as_deref().is_some_and(stream)
                })
            });
        let endpoint_host = if source_port != 0
            && !self.probes.is_empty()
            && name.is_none_or(|name| name.is_empty())
            && destination_port != 0
        {
            address
                .filter(|address| address.family() == family)
                .map(|address| SocketAddr::new(address.as_ip_addr(), destination_port).to_string())
        } else {
            None
        };
        let probe_host = host_str.or(endpoint_host.as_deref());
        let probes = source_port != 0
            && probe_host.is_some_and(|host| self.probe_has_tls_stream(host, family, source_port));
        let suffix = host_str.is_some_and(|host| {
            self.suffix_plans.iter().any(|(key, entry)| {
                key.transport == 6
                    && key.family == family
                    && entry.plan.stream_input()
                    && domain_suffix_member(host, &key.suffix)
                    && !self.name_is_bypassed_host(host, family, key.shape, 6)
            })
        });
        let addr = address.is_some_and(|address| {
            if address.family() != family {
                return false;
            }
            let mask = self.addr_tls_shapes.get(&address).copied().unwrap_or(0);
            if mask == 0 {
                return false;
            }
            let Some(host) = host_str else {
                return true;
            };
            let mut bits = mask;
            while bits != 0 {
                let shape = bits.trailing_zeros() as u8;
                bits &= bits - 1;
                if !self.name_is_bypassed_host(host, family, shape, 6) {
                    return true;
                }
            }
            false
        });
        exact || probes || suffix || addr || endpoint_plan
    }

    /// При `sport==0` подходит постоянная
    /// HTTP-запись (`only_sport==0`), при ненулевом — только проба этого порта
    /// (`plans.c:414-422`; `session.c:2821-2822`).
    pub fn has_http_candidate(&self, family: u8, source_port: u16) -> bool {
        if source_port == 0 {
            Self::family_slot(family).is_some_and(|slot| self.http_plan_total[slot] != 0)
        } else {
            self.http_probe_ports
                .get(&(family, source_port))
                .is_some_and(|count| *count != 0)
        }
    }

    pub fn has_quic_candidate(&self, family: u8) -> bool {
        Self::family_slot(family).is_some_and(|slot| self.quic_candidate_total[slot] != 0)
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
                self.select_with_quic_host_at_hook(packet, None, hook)?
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
        if execution_id == 0 {
            return None;
        }
        let view = PacketView::parse(packet)?;
        let kind = match view.protocol {
            6 => 1,
            17 => 2,
            _ => return None,
        };
        let binding = plan.binding?;
        let plan = plan.plan;
        let key = if view.protocol == 6 {
            crate::capture::TcpFlowKey::from_packet(packet)?.wire_key()
        } else {
            r2o_udp_flow_wire_key(packet)?
        };
        Some(AppliedEvent {
            key,
            plan_id: plan.id,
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

    fn voice_address_binding(&self, packet: &[u8]) -> Option<SelectedPlan<'_>> {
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
            return Some(r2o_probe.selected());
        }
        if let Some(r2o_probe) = self.voice_addr_probes.get(&r2o_key)
            && r2o_probe.expires > r2o_now
            && r2o_source_port != 0
            && (!r2o_probe.plan.r2o_is_discord_discovery_only()
                || r2o_core::stun::is_discord_ip_discovery_request(r2o_payload))
        {
            return Some(r2o_probe.selected());
        }
        // Дикая RTC-привязка клиента: первый Discord IP Discovery на голосовых
        // 50000–50099 или стримовых 19294–19344 портах получает discovery-only
        // план до ответа сервера, поэтому ТСПУ не успевает пометить новый
        // 5-tuple как непланируемый. Обычные STUN и RTP сюда не входят.
        if r2o_source_port != 0
            && r2o_core::stun::is_discord_rtc_media_port(r2o_destination_port)
            && r2o_core::stun::is_discord_ip_discovery_request(r2o_payload)
            && let Some(r2o_probe) = self.voice_addr_probes.get(&VoiceProbeKey {
                client: r2o_source,
                server: Ipv4Addr::UNSPECIFIED,
                server_port: 0,
            })
            && r2o_probe.expires > r2o_now
            && r2o_probe.plan.r2o_is_discord_discovery_only()
        {
            return Some(r2o_probe.selected());
        }
        // Постоянный план Discovery относится к точному серверному порту.
        // Фрагментация STUN остаётся в ветке обычного Binding Request.
        if r2o_source_port != 0
            && r2o_core::stun::is_discord_ip_discovery_request(r2o_payload)
            && let Some(entry) = self.endpoint_entry(view.dst, SHAPE_VOICE, r2o_destination_port)
            && entry.plan.ipfrag == 0
        {
            Self::touch(entry, self.next_plan_clock());
            return Some(entry.selected(SHAPE_VOICE));
        }
        let r2o_plan = self.voice_addr_plans.get(&r2o_server)?;
        Some(r2o_plan.selected(SHAPE_VOICE))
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
                DnsProbeSelection::Matched(probe.selected())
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
            payload.len() == usize::from(entry.dns_query_len)
                && r2o_core::dns_probe::is_dns_probe_wire(payload, view.protocol)
        }) {
            Self::touch(entry, self.next_plan_clock());
            DnsProbeSelection::Matched(entry.selected(shape))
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
            host: host.into(),
            family,
            shape,
            scope: Default::default(),
        };
        let plan = match self.parse_plan_cached(&body[fields_end..]) {
            Ok(plan) => plan,
            Err(error) => {
                eprintln!(
                    "r2o-datapath: SET_NAME отклонён: разбор плана для {:?} shape={shape} family={family}: {error}",
                    String::from_utf8_lossy(name)
                );
                return (false, control::ACK_BAD_PLAN);
            }
        };
        let scoped = control::tcp_order_plan_endpoint(name);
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
            _ => {
                eprintln!(
                    "r2o-datapath: SET_NAME отклонён: область плана для {:?} shape={shape} family={family} scoped={scoped:?} plan={:?} tls_record_available={}",
                    String::from_utf8_lossy(name),
                    plan.scoped_tls_target(),
                    self.tls_record_available
                );
                self.release_plan_ref(&plan);
                return (false, control::ACK_BAD_PLAN);
            }
        }
        let compatible = match shape {
            SHAPE_HTTP => plan.transport == 6 && plan.proto == PROTO_HTTP,
            SHAPE_MODERN | SHAPE_LEGACY | SHAPE_GRANDFATHER | SHAPE_ECH_TCP => {
                plan.transport == 6 && plan.proto == 1
            }
            _ if is_tcp_context_shape(shape) => plan.transport == 6 && plan.proto == 1,
            SHAPE_QUIC => valid_quic_plan(&plan),
            SHAPE_VOICE => plan.transport == 17 && plan.proto == PROTO_VOICE,
            _ => false,
        };
        if !compatible || !self.r2o_plan_valid(&plan) {
            eprintln!(
                "r2o-datapath: SET_NAME отклонён: план для {:?} shape={shape} family={family} compatible={compatible} proto={} transport={} max_emit={} send_maxlen={}",
                String::from_utf8_lossy(name),
                plan.proto,
                plan.transport,
                plan.max_emit(),
                self.send_maxlen
            );
            self.release_plan_ref(&plan);
            return (false, control::ACK_BAD_PLAN);
        }
        if dns_scope {
            let now = Instant::now();
            let plan_defs = &mut self.plan_defs;
            for (_, entry) in self.dns_plans.extract_if(|_, entry| entry.expires <= now) {
                plan_defs.release_if_unused(&entry.installed.plan);
            }
            if !self.dns_plans.contains_key(&key)
                && (self.dns_plans.len() >= DNS_SERVICE_MAX
                    || self.dns_plans.try_reserve(1).is_err())
            {
                self.release_plan_ref(&plan);
                return (false, control::ACK_NO_ROOM);
            }
            let generation = self.next_generation();
            let old = self.dns_plans.insert(
                key,
                DnsBoundPlan {
                    installed: InstalledPlan {
                        plan,
                        generation,
                        last_used: Cell::new(0),
                        dns_query_len: 0,
                    },
                    expires: now + control::DNS_PLAN_LEASE,
                },
            );
            if let Some(old) = old {
                self.release_plan_ref(&old.installed.plan);
            }
            return (true, control::ACK_OK);
        }
        // C `set_name_family` для grandfather не заводит отдельную форму:
        // обновляет уже измеренную TCP-запись имени (HTTP, grandfather,
        // QUIC и VOICE не в счёт).
        if shape == SHAPE_GRANDFATHER
            && let Some(existing) = self.find_measured_tcp_name(&key.host, key.family)
        {
            if let Some(endpoint) = Self::tls_record_endpoint(&plan)
                && !self.tls_record_plans.contains_key(&endpoint)
                && !r2o_try_reserve(&mut self.tls_record_plans, 1)
            {
                self.release_plan_ref(&plan);
                return (false, control::ACK_NO_ROOM);
            }
            let clock = self.next_plan_clock();
            let generation = self.next_generation();
            let Some(installed) = self.plans.get_mut(&existing) else {
                self.release_plan_ref(&plan);
                return (false, control::ACK_NO_ROOM);
            };
            let old_tls = Self::tls_plan_candidate(&existing, installed);
            let new_tls = existing.shape != SHAPE_HTTP
                && !existing.host.starts_with('@')
                && plan.stream_input();
            let old_record = Self::tls_record_endpoint(&installed.plan);
            let new_record = Self::tls_record_endpoint(&plan);
            let old_plan = std::mem::replace(&mut installed.plan, plan);
            installed.last_used.set(clock);
            installed.generation = generation;
            if old_tls != new_tls
                && let Some(slot) = Self::family_slot(existing.family)
            {
                if new_tls {
                    self.tls_candidate_total[slot] += 1;
                } else {
                    self.tls_candidate_total[slot] =
                        self.tls_candidate_total[slot].saturating_sub(1);
                }
            }
            if old_record != new_record {
                if let Some(endpoint) = old_record {
                    count_sub(&mut self.tls_record_plans, endpoint);
                }
                if let Some(endpoint) = new_record {
                    count_add(&mut self.tls_record_plans, endpoint);
                }
            }
            self.push_exact_lru(clock, generation, ExactVictim::Name(existing));
            self.release_plan_ref(&old_plan);
            self.revision = self.revision.wrapping_add(1);
            return (true, control::ACK_OK);
        }
        if let Some(endpoint) = Self::tls_record_endpoint(&plan)
            && !self.tls_record_plans.contains_key(&endpoint)
            && !r2o_try_reserve(&mut self.tls_record_plans, 1)
        {
            self.release_plan_ref(&plan);
            return (false, control::ACK_NO_ROOM);
        }
        if !self.plans.contains_key(&key) {
            if !r2o_try_reserve(&mut self.plans, 1) {
                self.release_plan_ref(&plan);
                return (false, control::ACK_NO_ROOM);
            }
            if !self.make_room_exact() {
                self.release_plan_ref(&plan);
                return (false, control::ACK_NO_ROOM);
            }
        }
        let generation = self.next_generation();
        let last_used = Cell::new(self.next_plan_clock());
        self.has_tcp_order |= scoped.is_some();
        self.insert_plan_entry(
            key,
            InstalledPlan {
                dns_query_len: 0,
                plan,
                generation,
                last_used,
            },
        );
        (true, control::ACK_OK)
    }

    fn parse_scoped_host(bytes: &[u8], shape: u8) -> Option<String> {
        if tcp_order_shape(shape) && control::tcp_order_plan_endpoint(bytes).is_some() {
            let host = std::str::from_utf8(bytes).ok()?;
            return Some(host.to_owned());
        }
        canonical_name(bytes)
    }

    fn parse_scoped_name(body: &[u8]) -> Option<(NamePlanKey, &[u8], u8, u8)> {
        let name_len = usize::from(*body.first()?);
        let fields_end = 3_usize.checked_add(name_len)?;
        let scope_end = fields_end.checked_add(control::BINDING_SCOPE_LEN)?;
        if name_len == 0 || body.len() <= scope_end {
            return None;
        }
        let shape = *body.get(1 + name_len)?;
        let family = *body.get(2 + name_len)?;
        if !matches!(family, 4 | 6) || !control::scoped_binding_shape(shape) {
            return None;
        }
        let host = Self::parse_scoped_host(&body[1..1 + name_len], shape)?;
        let (endpoint, tcp_profile, network_id) =
            control::decode_binding_scope(&body[fields_end..scope_end], family, shape)?;
        Some((
            NamePlanKey {
                host: host.into(),
                family,
                shape,
                scope: NameScopeKey {
                    endpoint: Some(endpoint),
                    tcp_profile,
                    network_id,
                },
            },
            &body[scope_end..],
            shape,
            family,
        ))
    }

    fn set_name_scoped(&mut self, body: &[u8]) -> (bool, u8) {
        let Some((key, plan_records, shape, family)) = Self::parse_scoped_name(body) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let Ok(plan) = self.parse_plan_cached(plan_records) else {
            return (false, control::ACK_BAD_PLAN);
        };
        let compatible = match r2o_link_shape_tcp_base(shape) {
            SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP => plan.transport == 6 && plan.proto == 1,
            SHAPE_QUIC => valid_quic_plan(&plan),
            _ => false,
        };
        let scoped = control::tcp_order_plan_endpoint(key.host.as_bytes());
        let scope_matches = match (scoped, plan.scoped_tls_target()) {
            (None, None) => true,
            (Some(endpoint), Some((plan_endpoint, host)))
                if tcp_order_shape(shape)
                    && (if endpoint.is_ipv4() { 4 } else { 6 }) == family
                    && endpoint == plan_endpoint
                    && key.scope.endpoint == Some(endpoint)
                    && control::tcp_order_plan_key(endpoint, host.as_bytes()).as_deref()
                        == Some(key.host.as_str()) =>
            {
                true
            }
            _ => false,
        };
        if !compatible
            || !scope_matches
            || !self.r2o_plan_valid(&plan)
            || !key
                .scope
                .endpoint
                .is_some_and(|endpoint| endpoint.is_ipv4() == (family == 4))
        {
            self.release_plan_ref(&plan);
            return (false, control::ACK_BAD_PLAN);
        }
        if let Some(endpoint) = Self::tls_record_endpoint(&plan)
            && !self.tls_record_plans.contains_key(&endpoint)
            && !r2o_try_reserve(&mut self.tls_record_plans, 1)
        {
            self.release_plan_ref(&plan);
            return (false, control::ACK_NO_ROOM);
        }
        if !self.plans.contains_key(&key) {
            if !r2o_try_reserve(&mut self.plans, 1) {
                self.release_plan_ref(&plan);
                return (false, control::ACK_NO_ROOM);
            }
            if !self.make_room_exact() {
                self.release_plan_ref(&plan);
                return (false, control::ACK_NO_ROOM);
            }
        }
        let generation = self.next_generation();
        let last_used = Cell::new(self.next_plan_clock());
        self.has_tcp_order |= scoped.is_some();
        self.insert_plan_entry(
            key,
            InstalledPlan {
                dns_query_len: 0,
                plan,
                generation,
                last_used,
            },
        );
        (true, control::ACK_OK)
    }

    fn delete_name_scoped(&mut self, body: &[u8]) -> (bool, u8) {
        let Some(name_len) = body.first().copied().map(usize::from) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let Some(expected) = name_len
            .checked_add(4)
            .and_then(|len| len.checked_add(control::BINDING_SCOPE_LEN))
        else {
            return (false, control::ACK_BAD_ARGS);
        };
        if name_len == 0 || body.len() != expected {
            return (false, control::ACK_BAD_ARGS);
        }
        let transport = body[1 + name_len];
        let shape = body[2 + name_len];
        let family = body[3 + name_len];
        let Some(host) = Self::parse_scoped_host(&body[1..1 + name_len], shape) else {
            return (false, control::ACK_BAD_ARGS);
        };
        if !matches!(family, 4 | 6)
            || !matches!(transport, 6 | 17)
            || !control::scoped_binding_shape(shape)
            || transport == 6 && shape == SHAPE_QUIC
            || transport == 17 && shape != SHAPE_QUIC
        {
            return (false, control::ACK_BAD_ARGS);
        }
        let Some((endpoint, tcp_profile, network_id)) =
            control::decode_binding_scope(&body[4 + name_len..], family, shape)
        else {
            return (false, control::ACK_BAD_ARGS);
        };
        self.remove_exact_name(&NamePlanKey {
            host: host.into(),
            family,
            shape,
            scope: NameScopeKey {
                endpoint: Some(endpoint),
                tcp_profile,
                network_id,
            },
        });
        (true, control::ACK_OK)
    }

    fn scoped_name_binding_context(&self, body: &[u8]) -> Option<control::BindingContext> {
        let (key, _, shape, family) = Self::parse_scoped_name(body)?;
        let installed = self.plans.get(&key)?;
        Some(control::BindingContext {
            generation: installed.generation,
            kind: if shape == SHAPE_QUIC { 2 } else { 1 },
            family,
            shape,
            temporary: false,
            epoch: self.epoch,
        })
    }

    fn set_network_scope(&mut self, body: &[u8]) -> (bool, u8) {
        let Some((key, network)) = body.split_at_checked(control::ENDPOINT_KEY_LEN) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let Some((endpoint, _shape)) = control::decode_endpoint_key(key) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let Ok(network): Result<[u8; 8], _> = network.try_into() else {
            return (false, control::ACK_BAD_ARGS);
        };
        if self.remember_network(Address::new(endpoint.ip()), u64::from_be_bytes(network)) {
            (true, control::ACK_OK)
        } else {
            (false, control::ACK_NO_ROOM)
        }
    }

    fn remember_network(&mut self, address: Address, network: u64) -> bool {
        if !self.endpoint_networks.contains_key(&address)
            && (self.endpoint_networks.len() >= 512
                || !r2o_try_reserve(&mut self.endpoint_networks, 1))
        {
            return false;
        }
        self.endpoint_networks.insert(address, network);
        true
    }

    fn active_network_id(&self, address: Address) -> u64 {
        self.endpoint_networks.get(&address).copied().unwrap_or(0)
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
        let plan = match self.parse_plan_cached(&body[18..]) {
            Ok(plan) => plan,
            Err(_) => return (false, control::ACK_BAD_PLAN),
        };
        if !addr_plan_matches_shape(shape, &plan) || !self.r2o_plan_valid(&plan) {
            self.release_plan_ref(&plan);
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
        let Ok(plan) = self.parse_plan_cached(records) else {
            return (false, control::ACK_BAD_PLAN);
        };
        let shape_matches = match dns_transport {
            Some(6) => crate::engine::is_dns_tcp_split_plan(&plan, usize::from(dns_query_len)),
            Some(_) => crate::engine::is_dns_udp_fragment_plan(&plan),
            None => addr_plan_matches_shape(shape, &plan),
        };
        if plan.transport != transport || !shape_matches || !self.r2o_plan_valid(&plan) {
            self.release_plan_ref(&plan);
            return (false, control::ACK_BAD_PLAN);
        }
        self.install_addr(
            AddrPlanKey {
                address: endpoint.ip().into(),
                shape,
                port: endpoint.port(),
            },
            plan,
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
        self.remove_addr_key(&AddrPlanKey {
            address: endpoint.ip().into(),
            shape,
            port: endpoint.port(),
        });
        (true, control::ACK_OK)
    }

    fn install_addr(
        &mut self,
        key: AddrPlanKey,
        plan: Arc<Plan>,
        dns_query_len: u16,
    ) -> (bool, u8) {
        if !self.reserve_addr_entry(&key, &plan) {
            self.release_plan_ref(&plan);
            return (false, control::ACK_NO_ROOM);
        }
        if !self.addr_plans.contains_key(&key) && !self.make_room_exact() {
            self.release_plan_ref(&plan);
            return (false, control::ACK_NO_ROOM);
        }
        let generation = self.next_generation();
        let last_used = Cell::new(self.next_plan_clock());
        self.insert_addr_entry(
            key,
            InstalledPlan {
                dns_query_len,
                plan,
                generation,
                last_used,
            },
        );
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
        let plan = match self.parse_plan_cached(&body[fields_end..]) {
            Ok(plan) => plan,
            Err(_) => return (false, control::ACK_BAD_PLAN),
        };
        let compatible = match shape {
            SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP => plan.transport == 6 && plan.proto == 1,
            _ if is_tcp_context_shape(shape) => plan.transport == 6 && plan.proto == 1,
            SHAPE_QUIC => valid_quic_plan(&plan),
            _ => false,
        };
        if !compatible || !self.r2o_plan_valid(&plan) {
            self.release_plan_ref(&plan);
            return (false, control::ACK_BAD_PLAN);
        }
        let key = SuffixPlanKey {
            suffix: suffix.into(),
            transport: plan.transport,
            family,
            shape,
        };
        if !self.suffix_plans.contains_key(&key) && self.suffix_plans.len() >= MAX_SUFFIX_PLANS {
            self.release_plan_ref(&plan);
            return (false, control::ACK_NO_ROOM);
        }
        if self.suffix_plans.try_reserve(1).is_err() {
            self.release_plan_ref(&plan);
            return (false, control::ACK_NO_ROOM);
        }
        let generation = self.next_generation();
        self.insert_suffix_entry(
            key,
            InstalledPlan {
                dns_query_len: 0,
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
        if name_len == 0 || name_len > control::MAX_DNS_NAME_LEN || body.len() < name_len + 4 {
            return (false, control::ACK_BAD_ARGS);
        }
        if body.len() > name_len + 4 {
            return self.set_initial_https_direct(body, name_len, Instant::now());
        }
        let Some(name) = canonical_area_name(&body[1..1 + name_len]) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let transport = body[1 + name_len];
        let shape = body[2 + name_len];
        let family = body[3 + name_len];
        if !valid_domain_area_context(transport, shape, family) {
            return (false, control::ACK_BAD_ARGS);
        }
        let key = DomainBypassKey {
            name: name.into(),
            transport,
            family,
            shape,
            scope: Default::default(),
        };
        if !self.domain_bypasses.contains(&key) && self.domain_bypasses.len() >= MAX_DOMAIN_BYPASSES
        {
            return (false, control::ACK_NO_ROOM);
        }
        if self.domain_bypasses.try_reserve(1).is_err() {
            return (false, control::ACK_NO_ROOM);
        }
        self.domain_bypasses.insert(key);
        (true, control::ACK_OK)
    }

    fn set_domain_bypass_scoped(&mut self, body: &[u8]) -> (bool, u8) {
        let Some(name_len) = body.first().copied().map(usize::from) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let Some(expected) = name_len
            .checked_add(4)
            .and_then(|len| len.checked_add(control::BINDING_SCOPE_LEN))
        else {
            return (false, control::ACK_BAD_ARGS);
        };
        if name_len == 0 || name_len > control::MAX_DNS_NAME_LEN || body.len() != expected {
            return (false, control::ACK_BAD_ARGS);
        }
        let Some(name) = canonical_area_name(&body[1..1 + name_len]) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let transport = body[1 + name_len];
        let shape = body[2 + name_len];
        let family = body[3 + name_len];
        if !valid_domain_area_context(transport, shape, family) {
            return (false, control::ACK_BAD_ARGS);
        }
        let Some((endpoint, tcp_profile, network_id)) =
            control::decode_binding_scope(&body[4 + name_len..], family, shape)
        else {
            return (false, control::ACK_BAD_ARGS);
        };
        let key = DomainBypassKey {
            name: name.into(),
            transport,
            family,
            shape,
            scope: BypassScopeKey {
                endpoint: Some(endpoint),
                tcp_profile,
                network_id,
            },
        };
        if !self.domain_bypasses.contains(&key) && self.domain_bypasses.len() >= MAX_DOMAIN_BYPASSES
        {
            return (false, control::ACK_NO_ROOM);
        }
        if self.domain_bypasses.try_reserve(1).is_err() {
            return (false, control::ACK_NO_ROOM);
        }
        // Первый прямой ответ может прийти до синхронизации каталога.
        // Уже установленную WAN не меняем запоздавшим BYPASS.
        let address = Address::new(endpoint.ip());
        if network_id != 0
            && !self.endpoint_networks.contains_key(&address)
            && !self.remember_network(address, network_id)
        {
            return (false, control::ACK_NO_ROOM);
        }
        if transport == 6 {
            self.scoped_bypass_shapes[usize::from(tcp_profile)] |= 1 << shape;
        }
        self.domain_bypasses.insert(key);
        (true, control::ACK_OK)
    }

    fn delete_domain_bypass_scoped(&mut self, body: &[u8]) -> (bool, u8) {
        let Some(name_len) = body.first().copied().map(usize::from) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let Some(expected) = name_len
            .checked_add(4)
            .and_then(|len| len.checked_add(control::BINDING_SCOPE_LEN))
        else {
            return (false, control::ACK_BAD_ARGS);
        };
        if name_len == 0 || name_len > control::MAX_DNS_NAME_LEN || body.len() != expected {
            return (false, control::ACK_BAD_ARGS);
        }
        let Some(name) = canonical_area_name(&body[1..1 + name_len]) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let transport = body[1 + name_len];
        let shape = body[2 + name_len];
        let family = body[3 + name_len];
        if !valid_domain_area_context(transport, shape, family) {
            return (false, control::ACK_BAD_ARGS);
        }
        let Some((endpoint, tcp_profile, network_id)) =
            control::decode_binding_scope(&body[4 + name_len..], family, shape)
        else {
            return (false, control::ACK_BAD_ARGS);
        };
        self.domain_bypasses.remove(&DomainBypassKey {
            name: name.into(),
            transport,
            family,
            shape,
            scope: BypassScopeKey {
                endpoint: Some(endpoint),
                tcp_profile,
                network_id,
            },
        });
        (true, control::ACK_OK)
    }

    fn set_initial_https_direct(
        &mut self,
        body: &[u8],
        name_len: usize,
        now: Instant,
    ) -> (bool, u8) {
        let transport = body[1 + name_len];
        let shape = body[2 + name_len];
        let family = body[3 + name_len];
        let extra = &body[4 + name_len..];
        let address = match (family, extra.len()) {
            (4, 6) => IpAddr::from(<[u8; 4]>::try_from(&extra[..4]).unwrap()),
            (6, 18) => IpAddr::from(<[u8; 16]>::try_from(&extra[..16]).unwrap()),
            _ => return (false, control::ACK_BAD_ARGS),
        };
        let lease = Duration::from_secs(u64::from(u16::from_be_bytes(
            extra[extra.len() - 2..].try_into().unwrap(),
        )))
        .min(control::initial_https_lease(shape));
        if transport != 6 || lease.is_zero() || !is_tcp_context_shape(shape) {
            return (false, control::ACK_BAD_ARGS);
        }
        let Some(name) = canonical_name(&body[1..1 + name_len]) else {
            return (false, control::ACK_BAD_ARGS);
        };
        self.initial_https_direct.retain(|_, names| {
            names.retain(|entry| entry.expires > now);
            !names.is_empty()
        });
        let key = (address, shape);
        if let Some(entry) = self
            .initial_https_direct
            .get_mut(&key)
            .and_then(|names| names.iter_mut().find(|entry| entry.name == name))
        {
            entry.expires = now + lease;
            return (true, control::ACK_OK);
        }
        if self
            .initial_https_direct
            .values()
            .map(Vec::len)
            .sum::<usize>()
            >= MAX_INITIAL_HTTPS_DIRECT
            || self.initial_https_direct.try_reserve(1).is_err()
        {
            return (false, control::ACK_NO_ROOM);
        }
        let names = self.initial_https_direct.entry(key).or_default();
        if names.try_reserve(1).is_err() {
            return (false, control::ACK_NO_ROOM);
        }
        names.push(DirectHttpsName {
            name: name.into(),
            expires: now + lease,
        });
        (true, control::ACK_OK)
    }

    fn skip_initial_https(&self, address: IpAddr, sni: &[u8], shape: u8, now: Instant) -> bool {
        let sni = sni.strip_suffix(b".").unwrap_or(sni);
        self.initial_https_direct
            .get(&(address, shape))
            .is_some_and(|names| {
                names.iter().any(|entry| {
                    now < entry.expires && sni.eq_ignore_ascii_case(entry.name.as_bytes())
                })
            })
    }

    fn delete_domain_area(&mut self, body: &[u8], suffix: bool) -> (bool, u8) {
        let Some(name_len) = body.first().copied().map(usize::from) else {
            return (false, control::ACK_BAD_ARGS);
        };
        if name_len == 0 || name_len > control::MAX_DNS_NAME_LEN || body.len() != name_len + 4 {
            return (false, control::ACK_BAD_ARGS);
        }
        let Some(name) = canonical_area_name(&body[1..1 + name_len]) else {
            return (false, control::ACK_BAD_ARGS);
        };
        let transport = body[1 + name_len];
        let shape = body[2 + name_len];
        let family = body[3 + name_len];
        if !valid_domain_area_context(transport, shape, family) {
            return (false, control::ACK_BAD_ARGS);
        }
        if suffix {
            self.remove_suffix_key(&SuffixPlanKey {
                suffix: name.into(),
                transport,
                family,
                shape,
            });
        } else {
            self.domain_bypasses.remove(&DomainBypassKey {
                name: name.into(),
                transport,
                family,
                shape,
                scope: Default::default(),
            });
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
        let Some(host) = canonical_https_name(&body[1..1 + name_len]) else {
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
        let existing = self
            .https_names
            .iter()
            .position(|slot| slot.matches(host.as_bytes()));
        if ttl == 0 {
            if let Some(index) = existing {
                self.https_names[index].clear();
            }
            return (true, control::ACK_OK);
        }
        let expires = now + Duration::from_secs(u64::from(ttl));
        if let Some(index) = existing {
            self.https_names[index].expires = Some(expires);
            return (true, control::ACK_OK);
        }
        // Первый свободный слот, иначе слот с
        // минимальным `expires`; при равенстве — первый по порядку слотов.
        let pick = self
            .https_names
            .iter()
            .position(HttpsNameSlot::is_free)
            .or_else(|| {
                self.https_names
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, slot)| slot.expires)
                    .map(|(index, _)| index)
            });
        if let Some(index) = pick {
            self.https_names[index].assign(host.as_bytes(), expires);
        }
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
                host: host.into(),
                family,
                shape,
                scope: Default::default(),
            },
            source_port,
        };
        let plan = match self.parse_plan_cached(&body[fields_end..]) {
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
            self.release_plan_ref(&plan);
            return (false, control::ACK_BAD_PLAN);
        }
        // Базовая проба по SYN не вытесняет действующие записи.
        if self.exact_usage() >= self.exact_capacity
            && shape == 0
            && key.name.host.parse::<SocketAddr>().is_ok()
            && !self.probes.contains_key(&key)
        {
            self.release_plan_ref(&plan);
            return (false, control::ACK_NO_ROOM);
        }
        // R2O `set_name_trial` снимает прежнюю пробную запись того же
        // (name, family, port) и того же транспорта (`probe_transport`).
        let transport = r2o_probe_transport(&plan, shape);
        if !self.reserve_probe_entry(&key, &plan) {
            self.release_plan_ref(&plan);
            return (false, control::ACK_NO_ROOM);
        }
        let removed: Vec<_> = self
            .probes
            .extract_if(|old, probe| {
                old.name.host == key.name.host
                    && old.name.family == key.name.family
                    && old.source_port == key.source_port
                    && old.name.shape == key.name.shape
                    && r2o_probe_transport(&probe.plan, old.name.shape) == transport
            })
            .collect();
        if !self.probes.contains_key(&key) && !self.make_room_exact() {
            for (old_key, old_probe) in removed {
                self.probes.insert(old_key, old_probe);
            }
            self.release_plan_ref(&plan);
            return (false, control::ACK_NO_ROOM);
        }
        for (old_key, old_probe) in removed {
            self.index_probe_remove(&old_key, &old_probe);
            self.release_plan_ref(&old_probe.plan);
        }
        let generation = self.next_generation();
        let last_used = Cell::new(self.next_plan_clock());
        self.insert_probe_entry(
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
        let r2o_plan = match self.parse_plan_cached(&body[4..]) {
            Ok(r2o_plan) => r2o_plan,
            Err(_) => return (false, control::ACK_BAD_PLAN),
        };
        if r2o_plan.transport != 17
            || r2o_plan.proto != PROTO_VOICE
            || !self.r2o_plan_valid(&r2o_plan)
        {
            self.release_plan_ref(&r2o_plan);
            return (false, control::ACK_BAD_PLAN);
        }
        if !self.voice_addr_plans.contains_key(&r2o_server)
            && self.voice_addr_plans.len() >= MAX_VOICE_ADDR_PLANS
        {
            self.release_plan_ref(&r2o_plan);
            return (false, control::ACK_NO_ROOM);
        }
        if self.voice_addr_plans.try_reserve(1).is_err() {
            self.release_plan_ref(&r2o_plan);
            return (false, control::ACK_NO_ROOM);
        }
        let r2o_generation = self.next_generation();
        let old = self.voice_addr_plans.insert(
            r2o_server,
            InstalledPlan {
                dns_query_len: 0,
                plan: r2o_plan,
                generation: r2o_generation,
                last_used: Cell::new(0),
            },
        );
        if let Some(old) = old {
            self.release_plan_ref(&old.plan);
        }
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
        let r2o_discovery_wildcard = r2o_key.server.is_unspecified() && r2o_key.server_port == 0;
        if r2o_key.client.is_unspecified()
            || r2o_key.client.is_multicast()
            || ((r2o_key.server.is_unspecified()
                || r2o_key.server.is_multicast()
                || r2o_key.server_port == 0)
                && !r2o_discovery_wildcard)
            || r2o_lease_ms == 0
            || r2o_lease_ms > control::VOICE_ADDR_PROBE_LEASE_MAX_MS
        {
            return (false, control::ACK_BAD_ARGS);
        }
        let r2o_now = Instant::now();
        let plan_defs = &mut self.plan_defs;
        for (_, probe) in self
            .voice_addr_probes
            .extract_if(|_, probe| probe.expires <= r2o_now)
        {
            plan_defs.release_if_unused(&probe.plan);
        }
        if let Some(r2o_existing) = self.voice_addr_probes.get(&r2o_key)
            && r2o_existing.trial_id != trial_id.unwrap()
        {
            return (false, control::ACK_BAD_ARGS);
        }
        let r2o_plan = match self.parse_plan_cached(&body[14..]) {
            Ok(r2o_plan) => r2o_plan,
            Err(_) => return (false, control::ACK_BAD_PLAN),
        };
        if r2o_plan.transport != 17
            || r2o_plan.proto != PROTO_VOICE
            || !self.r2o_plan_valid(&r2o_plan)
            || r2o_discovery_wildcard && !r2o_plan.r2o_is_discord_discovery_only()
        {
            self.release_plan_ref(&r2o_plan);
            return (false, control::ACK_BAD_PLAN);
        }
        if !self.voice_addr_probes.contains_key(&r2o_key)
            && self.flow_probe_count() >= MAX_FLOW_PROBES
        {
            self.release_plan_ref(&r2o_plan);
            return (false, control::ACK_NO_ROOM);
        }
        if self.voice_addr_probes.try_reserve(1).is_err() {
            self.release_plan_ref(&r2o_plan);
            return (false, control::ACK_NO_ROOM);
        }
        let r2o_generation = self.next_generation();
        let old = self.voice_addr_probes.insert(
            r2o_key,
            VoiceProbePlan {
                plan: r2o_plan,
                trial_id: trial_id.unwrap(),
                generation: r2o_generation,
                expires: r2o_now + Duration::from_millis(u64::from(r2o_lease_ms)),
            },
        );
        if let Some(old) = old {
            self.release_plan_ref(&old.plan);
        }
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
        let plan = match self.parse_plan_cached(records) {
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
                self.release_plan_ref(&plan);
                return (false, control::ACK_BAD_PLAN);
            }
        }
        if voice_wildcard {
            if plan.proto == PROTO_VOICE && plan.ipfrag != 0 {
                self.release_plan_ref(&plan);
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
            let plan_defs = &mut self.plan_defs;
            for (_, probe) in self
                .voice_addr_probes
                .extract_if(|_, probe| probe.expires <= now)
            {
                plan_defs.release_if_unused(&probe.plan);
            }
            if self
                .voice_addr_probes
                .get(&voice_key)
                .is_some_and(|existing| existing.trial_id != trial_id)
            {
                self.release_plan_ref(&plan);
                return (false, control::ACK_BAD_ARGS);
            }
            if !self.voice_addr_probes.contains_key(&voice_key)
                && self.flow_probe_count() >= MAX_FLOW_PROBES
            {
                self.release_plan_ref(&plan);
                return (false, control::ACK_NO_ROOM);
            }
            if self.voice_addr_probes.try_reserve(1).is_err() {
                self.release_plan_ref(&plan);
                return (false, control::ACK_NO_ROOM);
            }
            let generation = self.next_generation();
            let old = self.voice_addr_probes.insert(
                voice_key,
                VoiceProbePlan {
                    plan,
                    trial_id,
                    generation,
                    expires: now + Duration::from_millis(u64::from(lease_ms)),
                },
            );
            if let Some(old) = old {
                self.release_plan_ref(&old.plan);
            }
            return (true, control::ACK_OK);
        }
        if plan.proto == PROTO_VOICE && (plan.transport != 17 || !self.r2o_plan_valid(&plan)) {
            self.release_plan_ref(&plan);
            return (false, control::ACK_BAD_PLAN);
        }
        // C не требует QUIC-плана: shape ANY допустим, прочие proto тоже.
        let now = Instant::now();
        let plan_defs = &mut self.plan_defs;
        for (_, probe) in self.addr_probes.extract_if(|_, probe| probe.expires <= now) {
            plan_defs.release_if_unused(&probe.plan);
        }
        if self.addr_probes.get(&key).is_some_and(|existing| {
            existing.trial_id != trial_id || existing.dns.is_some() || dns.is_some()
        }) {
            self.release_plan_ref(&plan);
            return (false, control::ACK_BAD_ARGS);
        }
        if !self.addr_probes.contains_key(&key) && self.flow_probe_count() >= MAX_FLOW_PROBES {
            self.release_plan_ref(&plan);
            return (false, control::ACK_NO_ROOM);
        }
        if self.addr_probes.try_reserve(1).is_err() {
            self.release_plan_ref(&plan);
            return (false, control::ACK_NO_ROOM);
        }
        let generation = self.next_generation();
        let old = self.addr_probes.insert(
            key,
            AddrProbePlan {
                plan,
                trial_id,
                generation,
                expires: now + Duration::from_millis(u64::from(lease_ms)),
                dns,
            },
        );
        if let Some(old) = old {
            self.release_plan_ref(&old.plan);
        }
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
                && let Some(probe) = self.voice_addr_probes.remove(&voice_key)
            {
                self.release_plan_ref(&probe.plan);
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
            && let Some(probe) = self.addr_probes.remove(&key)
        {
            self.release_plan_ref(&probe.plan);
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
            if let Some(probe) = self.voice_addr_probes.remove(&r2o_key) {
                self.release_plan_ref(&probe.plan);
            }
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
                host: host.into(),
                family,
                shape,
                scope: Default::default(),
            },
            source_port,
        };
        if trial_id.is_none_or(|trial| self.probes.get(&key).is_some_and(|p| p.trial_id == trial)) {
            self.remove_probe_key(&key);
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
        self.remove_exact_name(&NamePlanKey {
            host: host.into(),
            family,
            shape,
            scope: Default::default(),
        });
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
            host: host.into(),
            family: binding.family,
            shape: binding.shape,
            scope: Default::default(),
        };
        let installed = self
            .plans
            .get(&key)
            .or_else(|| self.dns_plans.get(&key).map(|entry| &entry.installed));
        let matches_binding = self.epoch == binding.epoch
            && installed.is_some_and(|installed| {
                let current = BindingContext {
                    generation: installed.generation,
                    kind,
                    family: binding.family,
                    shape: binding.shape,
                    temporary: false,
                    epoch: self.epoch,
                };
                control::r2o_binding_equal(&current, &binding)
                    && installed.plan.transport == transport
            });
        if matches_binding {
            self.remove_plan_key(&key);
            if let Some(old) = self.dns_plans.remove(&key) {
                self.release_plan_ref(&old.installed.plan);
            }
            self.revision = self.revision.wrapping_add(1);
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
        self.remove_addr_key(&AddrPlanKey {
            address,
            shape,
            port: 0,
        });
        (true, control::ACK_OK)
    }

    fn is_ech_shape(shape: u8) -> bool {
        matches!(shape, SHAPE_ECH_TCP | SHAPE_ECH_NO_TS | SHAPE_ECH_TS)
    }

    fn plan_entry(&self, host: &str, family: u8, shape: u8) -> Option<&InstalledPlan> {
        self.plans.get(&NamePlanRef {
            host,
            family,
            shape,
            scope: Default::default(),
        })
    }

    fn scoped_plan_entry(
        &self,
        host: &str,
        family: u8,
        shape: u8,
        endpoint: SocketAddr,
        tcp_profile: u8,
        network_id: u64,
    ) -> Option<&InstalledPlan> {
        if self.scoped_plan_count == 0
            || endpoint.port() == 0
            || endpoint.is_ipv4() != (family == 4)
        {
            return None;
        }
        let profiles: &[u8] = if tcp_profile == 0 {
            &[0]
        } else {
            &[tcp_profile, 0]
        };
        let networks: &[u64] = if network_id == 0 {
            &[0]
        } else {
            &[network_id, 0]
        };
        for &profile in profiles {
            for &network in networks {
                let key = NamePlanRef {
                    host,
                    family,
                    shape,
                    scope: NameScopeKey {
                        endpoint: Some(endpoint),
                        tcp_profile: profile,
                        network_id: network,
                    },
                };
                if let Some(entry) = self.plans.get(&key) {
                    return Some(entry);
                }
            }
        }
        None
    }

    fn probe_entry(
        &self,
        host: &str,
        family: u8,
        shape: u8,
        source_port: u16,
    ) -> Option<&ProbePlan> {
        self.probes.get(&NameProbeRef {
            host,
            family,
            shape,
            source_port,
            scope: Default::default(),
        })
    }

    fn plan_name_exists(&self, host: &str, family: u8) -> bool {
        PLAN_SHAPES
            .iter()
            .any(|&shape| self.plan_entry(host, family, shape).is_some())
    }

    fn name_has_tls_stream(&self, host: &str, family: u8) -> bool {
        PLAN_SHAPES.iter().any(|&shape| {
            shape != SHAPE_HTTP
                && self
                    .plan_entry(host, family, shape)
                    .is_some_and(|entry| entry.plan.stream_input())
        })
    }

    fn probe_has_tls_stream(&self, host: &str, family: u8, source_port: u16) -> bool {
        PLAN_SHAPES.iter().any(|&shape| {
            shape != SHAPE_HTTP
                && self
                    .probe_entry(host, family, shape, source_port)
                    .is_some_and(|probe| probe.plan.stream_input())
        })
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
        let host = name.and_then(canonical_name_cow);
        let host_str = host.as_deref();
        if let Some(host) = host_str {
            for shape in [SHAPE_ECH_TCP, SHAPE_ECH_NO_TS, SHAPE_ECH_TS] {
                if self.plan_entry(host, family, shape).is_some() {
                    return true;
                }
            }
        }
        if let Some(addr) = addr {
            for key in self.addr_plans.keys() {
                if key.address != addr
                    || key.address.family() != family
                    || !Self::is_ech_shape(key.shape)
                {
                    continue;
                }
                if host_str
                    .is_none_or(|host| !self.name_is_bypassed_host(host, family, key.shape, 6))
                {
                    return true;
                }
            }
        }
        if sport_be != 0
            && !self.probes.is_empty()
            && let Some(host) = host_str
        {
            for shape in [SHAPE_ECH_TCP, SHAPE_ECH_NO_TS, SHAPE_ECH_TS] {
                if self.probe_entry(host, family, shape, sport_be).is_some() {
                    return true;
                }
            }
        }
        if let Some(host) = host_str {
            for shape in [SHAPE_ECH_TCP, SHAPE_ECH_NO_TS, SHAPE_ECH_TS] {
                if !self.name_is_bypassed_for_shape(host, family, shape, 6)
                    && self.find_in_domain_host(host, family, shape, 6).is_some()
                {
                    return true;
                }
            }
        }
        false
    }

    /// C `find_name_skip`: первая постоянная запись имени любой формы;
    /// `skip_http` исключает HTTP-запись.
    #[cfg(test)]
    fn find_name_skip(&self, host: &str, family: u8, skip_http: bool) -> Option<NamePlanKey> {
        let mut found = None;
        let mut count = 0usize;
        for &shape in &PLAN_SHAPES {
            if skip_http && shape == SHAPE_HTTP {
                continue;
            }
            if self.plan_entry(host, family, shape).is_some() {
                count += 1;
                if count > 1 {
                    return self
                        .plans
                        .keys()
                        .find(|key| {
                            key.host == host
                                && key.family == family
                                && !(skip_http && key.shape == SHAPE_HTTP)
                        })
                        .cloned();
                }
                found = Some(NamePlanKey {
                    host: host.to_owned().into(),
                    family,
                    shape,
                    scope: Default::default(),
                });
            }
        }
        found
    }

    /// Совместимая измеренная TCP-запись имени для замены SHAPE_GRANDFATHER.
    fn find_measured_tcp_name(&self, host: &str, family: u8) -> Option<NamePlanKey> {
        let matches = |shape: u8| {
            shape != SHAPE_HTTP && shape != SHAPE_GRANDFATHER && is_tcp_plan_shape(shape)
        };
        let mut found = None;
        let mut count = 0usize;
        for &shape in &PLAN_SHAPES {
            if !matches(shape) {
                continue;
            }
            if self.plan_entry(host, family, shape).is_some() {
                count += 1;
                if count > 1 {
                    return self
                        .plans
                        .keys()
                        .find(|key| key.host == host && key.family == family && matches(key.shape))
                        .cloned();
                }
                found = Some(NamePlanKey {
                    host: host.to_owned().into(),
                    family,
                    shape,
                    scope: Default::default(),
                });
            }
        }
        found
    }

    /// C `scan_name.h.any`: первая не-HTTP запись имени любой формы.
    #[cfg(test)]
    fn find_any_name(&self, bytes: &[u8], family: u8) -> Option<&Plan> {
        let host = canonical_name_cow(bytes)?;
        PLAN_SHAPES.iter().find_map(|&shape| {
            (shape != SHAPE_HTTP)
                .then(|| self.plan_entry(&host, family, shape))
                .flatten()
                .map(|entry| entry.plan.as_ref())
        })
    }

    /// C `scan_addr` + `shape_fits`: адресная запись, совместимая с
    /// наблюдённой формой (grandfather/ECH-перенос/точное равенство).
    fn find_addr_shape_fits(&self, address: Address, seen_shape: u8) -> Option<SelectedPlan<'_>> {
        if seen_shape > 15 {
            let (key, entry) = self.addr_plans.iter().find(|(key, _)| {
                key.address == address && key.port == 0 && r2o_shape_fits(key.shape, seen_shape)
            })?;
            Self::touch(entry, self.next_plan_clock());
            return Some(entry.selected(key.shape));
        }
        let mut found = None;
        let mut count = 0usize;
        for &shape in &PLAN_SHAPES {
            if !r2o_shape_fits(shape, seen_shape) {
                continue;
            }
            if let Some(entry) = self.addr_plans.get(&AddrPlanKey {
                address,
                shape,
                port: 0,
            }) {
                count += 1;
                if count > 1 {
                    break;
                }
                found = Some((shape, entry));
            }
        }
        let (shape, entry) = if count > 1 {
            self.addr_plans
                .iter()
                .find(|(key, _)| {
                    key.address == address && key.port == 0 && r2o_shape_fits(key.shape, seen_shape)
                })
                .map(|(key, entry)| (key.shape, entry))?
        } else {
            found?
        };
        Self::touch(entry, self.next_plan_clock());
        Some(entry.selected(shape))
    }

    fn find_shape_fits_host(
        &self,
        host: &str,
        family: u8,
        seen_shape: u8,
    ) -> Option<SelectedPlan<'_>> {
        if seen_shape > 15 {
            let (key, entry) = self.plans.iter().find(|(key, _)| {
                key.host == host
                    && key.family == family
                    && key.shape != SHAPE_HTTP
                    && r2o_shape_fits(key.shape, seen_shape)
            })?;
            Self::touch(entry, self.next_plan_clock());
            return Some(entry.selected(key.shape));
        }
        let mut found = None;
        let mut count = 0usize;
        for &shape in &PLAN_SHAPES {
            if shape == SHAPE_HTTP || !r2o_shape_fits(shape, seen_shape) {
                continue;
            }
            if let Some(entry) = self.plan_entry(host, family, shape) {
                count += 1;
                if count > 1 {
                    break;
                }
                found = Some((shape, entry));
            }
        }
        let (shape, entry) = if count > 1 {
            self.plans
                .iter()
                .find(|(key, _)| {
                    key.host == host
                        && key.family == family
                        && key.shape != SHAPE_HTTP
                        && r2o_shape_fits(key.shape, seen_shape)
                })
                .map(|(key, entry)| (key.shape, entry))?
        } else {
            found?
        };
        Self::touch(entry, self.next_plan_clock());
        Some(entry.selected(shape))
    }

    /// C `scan_name` + `shape_fits`: любая именная запись, совместимая с
    /// наблюдённой формой (grandfather/ECH-перенос/точное равенство).
    fn find_shape_fits(
        &self,
        bytes: &[u8],
        family: u8,
        seen_shape: u8,
    ) -> Option<SelectedPlan<'_>> {
        let host = canonical_name_cow(bytes)?;
        self.find_shape_fits_host(&host, family, seen_shape)
    }

    fn find_exact_host(&self, host: &str, family: u8, shape: u8) -> Option<SelectedPlan<'_>> {
        let entry = self.plan_entry(host, family, shape)?;
        Self::touch(entry, self.next_plan_clock());
        Some(entry.selected(shape))
    }

    fn find_exact(&self, bytes: &[u8], family: u8, shape: u8) -> Option<SelectedPlan<'_>> {
        let host = canonical_plan_name_cow(bytes, shape)?;
        self.find_exact_host(&host, family, shape)
    }

    fn find_dns_tcp_plan(
        &self,
        endpoint: SocketAddr,
        sni: &[u8],
        shape: u8,
    ) -> Option<SelectedPlan<'_>> {
        if self.dns_plans.is_empty() {
            return None;
        }
        let mut key = NamePlanKey {
            host: control::dns_tcp_plan_key(endpoint, sni)?.into(),
            family: if endpoint.is_ipv4() { 4 } else { 6 },
            shape,
            scope: Default::default(),
        };
        let now = Instant::now();
        let (matched_shape, entry) =
            if let Some(entry) = self.dns_plans.get(&key).filter(|entry| entry.expires > now) {
                (key.shape, entry)
            } else {
                key.shape = r2o_link_shape_tcp_base(shape);
                let entry = self
                    .dns_plans
                    .get(&key)
                    .filter(|entry| entry.expires > now)?;
                (key.shape, entry)
            };
        Some(entry.installed.selected(matched_shape))
    }

    fn find_dns_quic_plan(
        &self,
        endpoint: SocketAddr,
        payload: &[u8],
        snapshot: Option<&[u8]>,
        socket_owner: Option<QuicSocketOwner<'_>>,
    ) -> Option<SelectedPlan<'_>> {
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
            host: host.into(),
            family: if endpoint.is_ipv4() { 4 } else { 6 },
            shape: SHAPE_QUIC,
            scope: Default::default(),
        };
        let entry = self
            .dns_plans
            .get(&key)
            .filter(|entry| entry.expires > now)?;
        Some(entry.installed.selected(key.shape))
    }

    fn find_tcp_endpoint_probe(
        &self,
        address: Address,
        family: u8,
        seen_shape: u8,
        source_port: u16,
        destination_port: u16,
        allow_syn_probe: bool,
    ) -> Option<SelectedPlan<'_>> {
        // Как у именных проб, порт выделяет локальный сокет контроллера.
        // Адрес клиента и метка не входят в этот ключ; это не полная пятёрка потока.
        if self.probes.is_empty()
            || source_port == 0
            || destination_port == 0
            || address.family() != family
        {
            return None;
        }
        let host = SocketAddr::new(address.as_ip_addr(), destination_port).to_string();
        let bridge_shape = r2o_link_shape_tcp_base(seen_shape);
        let mut found: Option<(u8, &ProbePlan)> = None;
        for &shape in &PLAN_SHAPES {
            if shape == SHAPE_HTTP || (shape == 0 && !allow_syn_probe) {
                continue;
            }
            if seen_shape != 0 && shape != 0 && shape != seen_shape && shape != bridge_shape {
                continue;
            }
            if let Some(probe) = self.probe_entry(&host, family, shape, source_port) {
                if found.is_some() {
                    return None;
                }
                found = Some((shape, probe));
            }
        }
        if std::env::var_os("R2O_EARLY_TCP_DEBUG").is_some() {
            eprintln!(
                "r2o-datapath: endpoint probe lookup host={host} sport={source_port} seen_shape={seen_shape} found={}",
                found.is_some()
            );
        }
        let (shape, probe) = found?;
        Self::touch_probe(probe, self.next_plan_clock());
        Some(probe.selected(shape))
    }

    /// IPv4, без порта.
    pub fn find(
        &self,
        name: Option<&[u8]>,
        address: Option<Address>,
        seen_shape: u8,
    ) -> Option<SelectedPlan<'_>> {
        self.find_sport(name, address, seen_shape, 0)
    }

    /// IPv4, с портом.
    pub fn find_sport(
        &self,
        name: Option<&[u8]>,
        address: Option<Address>,
        seen_shape: u8,
        source_port: u16,
    ) -> Option<SelectedPlan<'_>> {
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
    ) -> Option<SelectedPlan<'_>> {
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
    ) -> Option<SelectedPlan<'_>> {
        if !matches!(family, 4 | 6) {
            return None;
        }
        let host = name.and_then(canonical_name_cow);
        let host_str = host.as_deref();
        let no_name = name.is_none_or(|value| value.is_empty());

        // C: пустое имя + порт — уникальная портовая проба подходящей формы.
        if no_name && source_port != 0 {
            let mut found: Option<(&NameProbeKey, &ProbePlan)> = None;
            for (key, probe) in &self.probes {
                if key.name.family == family
                    && key.source_port == source_port
                    // Без порта сервера нельзя доказать адресную пробу.
                    && key.name.host.parse::<SocketAddr>().is_err()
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
                return Some(probe.selected(key.name.shape));
            }
        }

        if let Some(host) = host_str {
            if source_port != 0 && !self.probes.is_empty() {
                let mut probe: Option<(u8, &ProbePlan)> = None;
                // Точная форма, затем ECH→MODERN, ANY→любая, grandfather.
                if let Some(value) = self.probe_entry(host, family, seen_shape, source_port) {
                    probe = Some((seen_shape, value));
                }
                if probe.is_none()
                    && seen_shape == SHAPE_ECH_TCP
                    && let Some(value) = self.probe_entry(host, family, SHAPE_MODERN, source_port)
                {
                    probe = Some((SHAPE_MODERN, value));
                }
                if probe.is_none() && seen_shape == 0 {
                    let mut any = None;
                    let mut count = 0usize;
                    for &shape in &PLAN_SHAPES {
                        if let Some(value) = self.probe_entry(host, family, shape, source_port) {
                            count += 1;
                            if count > 1 {
                                break;
                            }
                            any = Some((shape, value));
                        }
                    }
                    if count > 1 {
                        let (key, value) = self
                            .probes
                            .iter()
                            .find(|(key, _)| {
                                key.name.host == host
                                    && key.name.family == family
                                    && key.source_port == source_port
                            })
                            .expect("несколько проб с одним хостом и портом");
                        Self::touch_probe(value, self.next_plan_clock());
                        return Some(value.selected(key.name.shape));
                    }
                    probe = any;
                }
                if probe.is_none()
                    && let Some(value) =
                        self.probe_entry(host, family, SHAPE_GRANDFATHER, source_port)
                {
                    probe = Some((SHAPE_GRANDFATHER, value));
                }
                if let Some((probe_shape, value)) = probe {
                    Self::touch_probe(value, self.next_plan_clock());
                    if seen_shape == 0 || r2o_shape_fits(probe_shape, seen_shape) {
                        return Some(value.selected(probe_shape));
                    }
                    if r2o_shape_is_udp(seen_shape) && !r2o_shape_is_udp(probe_shape) {
                        // C: goto check_addr — имя другого транспорта уступает адресу.
                    } else {
                        self.increment_shape_misses();
                        return None;
                    }
                }
            }

            let transport = if r2o_shape_is_udp(seen_shape) { 17 } else { 6 };
            let plan = self
                .find_exact_host(host, family, seen_shape)
                .or_else(|| {
                    (seen_shape == SHAPE_ECH_TCP)
                        .then(|| self.find_exact_host(host, family, SHAPE_MODERN))
                        .flatten()
                })
                .or_else(|| {
                    (seen_shape != SHAPE_GRANDFATHER)
                        .then(|| self.find_exact_host(host, family, SHAPE_GRANDFATHER))
                        .flatten()
                })
                .or_else(|| self.find_shape_fits_host(host, family, seen_shape))
                .or_else(|| self.find_in_domain_host(host, family, seen_shape, transport));
            if let Some(plan) = plan {
                return Some(plan);
            }
            if !r2o_shape_is_udp(seen_shape) {
                if self.name_has_any_binding_host(host, family) {
                    self.increment_shape_misses();
                }
                return None;
            }
            if self.name_has_udp_binding_host(host, family) {
                self.increment_shape_misses();
                return None;
            }
        }

        let Some(address) = address else {
            return None;
        };
        let plan = self
            .find_addr(address, seen_shape)
            .or_else(|| self.find_addr_shape_fits(address, seen_shape));
        if plan.is_none() && self.addr_presence.contains_key(&address) {
            self.increment_shape_misses();
        }
        plan
    }

    fn increment_shape_misses(&self) {
        self.shape_misses
            .set(self.shape_misses.get().saturating_add(1));
    }

    /// Снять все постоянные записи имени
    /// в семействе, не трогая пробы (`only_sport != 0`).
    pub fn delete_name_family_all(&mut self, host: &str, family: u8) -> bool {
        let Some(host) = canonical_name(host.as_bytes()) else {
            return false;
        };
        let removed: Vec<_> = self
            .plans
            .extract_if(|key, _| key.host == host && key.family == family)
            .collect();
        let mut removed_count = 0usize;
        for (key, entry) in removed {
            self.index_plan_remove(&key, &entry);
            self.release_plan_ref(&entry.plan);
            removed_count += 1;
        }
        if removed_count != 0 {
            self.revision = self.revision.wrapping_add(removed_count as u64);
        }
        removed_count != 0
    }

    /// Вариант `delete_name_family_all` для IPv4.
    pub fn delete_name_all(&mut self, host: &str) -> bool {
        self.delete_name_family_all(host, 4)
    }

    /// Снять адрес целиком, все формы.
    pub fn delete_addr_family_all(&mut self, address: Address) -> bool {
        let removed: Vec<_> = self
            .addr_plans
            .extract_if(|key, _| key.address == address)
            .collect();
        let mut removed_count = 0usize;
        for (key, entry) in removed {
            self.index_addr_remove(&key, &entry);
            self.release_plan_ref(&entry.plan);
            removed_count += 1;
        }
        if removed_count != 0 {
            self.revision = self.revision.wrapping_add(removed_count as u64);
        }
        removed_count != 0
    }

    /// Снятие всех форм адреса.
    pub fn delete_addr_all(&mut self, address: Address) -> bool {
        self.delete_addr_family_all(address)
    }

    /// C `find_addr(..., any_shape=1, 0)`: любая форма адреса.
    pub fn find_addr_any(&self, address: Address) -> Option<SelectedPlan<'_>> {
        self.addr_plans
            .iter()
            .find(|(key, _)| key.address == address && key.port == 0)
            .map(|(key, entry)| entry.selected(key.shape))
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
        if !self.reserve_addr_entry(&key, &plan) {
            return false;
        }
        if !self.addr_plans.contains_key(&key) && !self.make_room_exact() {
            return false;
        }
        let generation = self.next_generation();
        let last_used = Cell::new(self.next_plan_clock());
        self.insert_addr_entry(
            key,
            InstalledPlan {
                dns_query_len: 0,
                plan: Arc::new(plan),
                generation,
                last_used,
            },
        );
        self.revision = self.revision.wrapping_add(1);
        true
    }

    fn find_endpoint(&self, address: Address, shape: u8, port: u16) -> Option<SelectedPlan<'_>> {
        let entry = self.endpoint_entry(address, shape, port)?;
        Self::touch(entry, self.next_plan_clock());
        Some(entry.selected(shape))
    }

    fn endpoint_entry(&self, address: Address, shape: u8, port: u16) -> Option<&InstalledPlan> {
        self.addr_plans.get(&AddrPlanKey {
            address,
            shape,
            port,
        })
    }

    fn find_addr(&self, address: Address, shape: u8) -> Option<SelectedPlan<'_>> {
        let (matched_shape, entry) = if let Some(entry) = self.addr_plans.get(&AddrPlanKey {
            address,
            shape,
            port: 0,
        }) {
            (shape, entry)
        } else {
            // C `modern_shape_for_ech`: ECH_TCP→MODERN,
            // ECH_NO_TS→MODERN_NO_TS, ECH_TS→MODERN_TS.
            let fallback = match shape {
                SHAPE_ECH_TCP => SHAPE_MODERN,
                SHAPE_ECH_NO_TS => SHAPE_MODERN_NO_TS,
                SHAPE_ECH_TS => SHAPE_MODERN_TS,
                _ => return None,
            };
            let entry = self.addr_plans.get(&AddrPlanKey {
                address,
                shape: fallback,
                port: 0,
            })?;
            (fallback, entry)
        };
        Self::touch(entry, self.next_plan_clock());
        Some(entry.selected(matched_shape))
    }

    fn addr_fallback_blocked_host(&self, host: &str, family: u8, shape: u8, transport: u8) -> bool {
        self.name_has_transport_binding_host(host, family, transport)
            || self.name_is_bypassed_for_shape(host, family, shape, transport)
            || !r2o_shape_is_udp(shape) && self.name_has_any_binding_host(host, family)
    }

    fn addr_fallback_blocked(&self, name: &[u8], family: u8, shape: u8, transport: u8) -> bool {
        if let Some(host) = canonical_name_cow(name)
            && self.name_is_bypassed_for_shape(&host, family, shape, transport)
        {
            return true;
        }
        self.name_has_transport_binding(name, family, shape, transport)
            || !r2o_shape_is_udp(shape) && self.name_has_any_binding(name, family)
    }

    fn find_addr_fallback(
        &self,
        address: Address,
        name: Option<&[u8]>,
        family: u8,
        shape: u8,
        transport: u8,
    ) -> Option<SelectedPlan<'_>> {
        if let Some(name) = name
            && self.addr_fallback_blocked(name, family, shape, transport)
        {
            return None;
        }
        self.find_addr(address, shape)
    }

    fn find_addr_fallback_host(
        &self,
        address: Address,
        host: Option<&str>,
        family: u8,
        shape: u8,
        transport: u8,
    ) -> Option<SelectedPlan<'_>> {
        if let Some(host) = host
            && self.addr_fallback_blocked_host(host, family, shape, transport)
        {
            return None;
        }
        self.find_addr(address, shape)
    }

    fn find_addr_fallback_shape_fits(
        &self,
        address: Address,
        name: Option<&[u8]>,
        family: u8,
        shape: u8,
        transport: u8,
    ) -> Option<SelectedPlan<'_>> {
        if let Some(name) = name
            && self.addr_fallback_blocked(name, family, shape, transport)
        {
            return None;
        }
        self.find_addr_shape_fits(address, shape)
    }

    fn find_addr_fallback_shape_fits_host(
        &self,
        address: Address,
        host: Option<&str>,
        family: u8,
        shape: u8,
        transport: u8,
    ) -> Option<SelectedPlan<'_>> {
        if let Some(host) = host
            && self.addr_fallback_blocked_host(host, family, shape, transport)
        {
            return None;
        }
        self.find_addr_shape_fits(address, shape)
    }

    /// Есть ли у имени любая запись/суффикс в семействе (не только тот же
    /// транспорт). Нужно для одностороннего правила addr-fallback.
    fn name_has_any_binding(&self, bytes: &[u8], family: u8) -> bool {
        let Some(host) = canonical_name_cow(bytes) else {
            return false;
        };
        self.name_has_any_binding_host(&host, family)
    }

    fn name_has_any_binding_host(&self, host: &str, family: u8) -> bool {
        PLAN_SHAPES
            .iter()
            .any(|&shape| shape != SHAPE_HTTP && self.plan_entry(host, family, shape).is_some())
            || self
                .suffix_plans
                .keys()
                .any(|key| key.family == family && domain_suffix_member(host, &key.suffix))
    }

    fn name_has_transport_binding(
        &self,
        bytes: &[u8],
        family: u8,
        shape: u8,
        transport: u8,
    ) -> bool {
        let Some(host) = canonical_plan_name_cow(bytes, shape) else {
            return false;
        };
        self.name_has_transport_binding_host(&host, family, transport)
    }

    fn name_has_transport_binding_host(&self, host: &str, family: u8, transport: u8) -> bool {
        PLAN_SHAPES.iter().any(|&shape| {
            self.plan_entry(host, family, shape)
                .is_some_and(|entry| entry.plan.transport == transport)
        })
    }

    fn name_is_bypassed_host(&self, name: &str, family: u8, shape: u8, transport: u8) -> bool {
        self.domain_bypasses.contains(&DomainBypassRef {
            name,
            transport,
            family,
            shape,
            scope: Default::default(),
        })
    }

    fn name_is_bypassed_scope(
        &self,
        name: &str,
        family: u8,
        shape: u8,
        transport: u8,
        endpoint: Option<SocketAddr>,
        tcp_profile: u8,
        network_id: u64,
    ) -> bool {
        if self.name_is_bypassed_host(name, family, shape, transport) {
            return true;
        }
        let Some(endpoint) = endpoint else {
            return false;
        };
        if endpoint.is_ipv4() != (family == 4) {
            return false;
        }
        let profiles: &[u8] = if tcp_profile == 0 {
            &[0]
        } else {
            &[tcp_profile, 0]
        };
        let networks: &[u64] = if network_id == 0 {
            &[0]
        } else {
            &[network_id, 0]
        };
        profiles.iter().any(|&profile| {
            networks.iter().any(|&network| {
                self.domain_bypasses.contains(&DomainBypassRef {
                    name,
                    transport,
                    family,
                    shape,
                    scope: BypassScopeKey {
                        endpoint: Some(endpoint),
                        tcp_profile: profile,
                        network_id: network,
                    },
                })
            })
        })
    }

    /// Проверить `SET_BYPASS` с учётом точной формы, endpoint/порта,
    /// TCP-профиля и WAN, а также пары ECH↔обычный TLS 1.3 того же профиля.
    /// Legacy-записи без области остаются host-wide и не затрагивают точные
    /// записи другого endpoint.
    fn name_is_bypassed_for_shape_scoped(
        &self,
        name: &str,
        family: u8,
        shape: u8,
        transport: u8,
        endpoint: Option<SocketAddr>,
        tcp_profile: u8,
        network_id: u64,
    ) -> bool {
        if self.domain_bypasses.is_empty() {
            return false;
        }
        let check = |candidate: u8| {
            self.name_is_bypassed_scope(
                name,
                family,
                candidate,
                transport,
                endpoint,
                tcp_profile,
                network_id,
            )
        };
        if shape == 0 {
            return [0_u8, 1, 2, 3, 6, 7, 8, 9, 10, 11, 12, 13]
                .iter()
                .any(|&candidate| check(candidate));
        }
        if check(shape) {
            return true;
        }
        let paired = match shape {
            SHAPE_ECH_TCP => Some(SHAPE_MODERN),
            SHAPE_ECH_NO_TS => Some(SHAPE_MODERN_NO_TS),
            SHAPE_ECH_TS => Some(SHAPE_MODERN_TS),
            SHAPE_MODERN => Some(SHAPE_ECH_TCP),
            SHAPE_MODERN_NO_TS => Some(SHAPE_ECH_NO_TS),
            SHAPE_MODERN_TS => Some(SHAPE_ECH_TS),
            _ => None,
        };
        paired.is_some_and(&check)
    }

    fn name_is_bypassed_for_shape(&self, name: &str, family: u8, shape: u8, transport: u8) -> bool {
        self.name_is_bypassed_for_shape_scoped(name, family, shape, transport, None, 0, 0)
    }

    fn any_scoped_shape(masks: &[u16; 3], mut matches: impl FnMut(u8, u8) -> bool) -> bool {
        for (profile, &mask) in masks.iter().enumerate() {
            let mut bits = mask;
            while bits != 0 {
                let shape = bits.trailing_zeros() as u8;
                bits &= bits - 1;
                if matches(shape, profile as u8) {
                    return true;
                }
            }
        }
        false
    }

    // До ClientHello точный профиль ещё неизвестен. Не удерживаем SYN
    // рабочего адреса даже при наличии плана соседа или префикса Volume.
    fn tls_bypassed_at(&self, host: &str, family: u8, address: Option<Address>, port: u16) -> bool {
        if self.domain_bypasses.is_empty() {
            return false;
        }
        if self.name_is_bypassed_tls_any(host, family) {
            return true;
        }
        let Some(address) = address.filter(|address| address.family() == family && port != 0)
        else {
            return false;
        };
        let endpoint = SocketAddr::new(address.as_ip_addr(), port);
        let network = self.active_network_id(address);
        Self::any_scoped_shape(&self.scoped_bypass_shapes, |shape, profile| {
            self.name_is_bypassed_scope(host, family, shape, 6, Some(endpoint), profile, network)
        })
    }

    fn name_is_bypassed_tls_any(&self, name: &str, family: u8) -> bool {
        if self.domain_bypasses.is_empty() {
            return false;
        }
        [0_u8, 1, 2, 6, 8, 9, 10, 11, 12, 13]
            .iter()
            .any(|&shape| self.name_is_bypassed_host(name, family, shape, 6))
    }

    fn find_in_domain(
        &self,
        bytes: &[u8],
        family: u8,
        shape: u8,
        transport: u8,
    ) -> Option<SelectedPlan<'_>> {
        let host = canonical_name_cow(bytes)?;
        self.find_in_domain_host(&host, family, shape, transport)
    }

    fn find_in_domain_host(
        &self,
        host: &str,
        family: u8,
        shape: u8,
        transport: u8,
    ) -> Option<SelectedPlan<'_>> {
        if self.name_is_bypassed_for_shape(host, family, shape, transport) {
            return None;
        }
        self.suffix_plans
            .iter()
            .filter(|(key, _)| {
                key.transport == transport
                    && key.family == family
                    && key.shape == shape
                    && domain_suffix_member(host, &key.suffix)
            })
            .max_by_key(|(key, _)| key.suffix.len())
            .map(|(key, entry)| entry.selected(key.shape))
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

/// Ключ общего разобранного плана: его id и хеш исходных wire-байтов.
fn plan_wire_key(bytes: &[u8]) -> Option<([u8; 16], u64)> {
    Some((plan_wire_id(bytes)?, xxhash_rust::xxh3::xxh3_64(bytes)))
}

/// Достаёт id из заголовка плана без полного разбора, чтобы найти его в кэше.
fn plan_wire_id(bytes: &[u8]) -> Option<[u8; 16]> {
    const HEADER_LEN: usize = 12;
    const REC_ID: u16 = 0x0001;
    const PLAN_ID_LEN: usize = 16;
    if bytes.len() < HEADER_LEN || bytes.get(..4) != Some(r2o_core::plan::PLAN_MAGIC.as_slice()) {
        return None;
    }
    let mut id = [0_u8; PLAN_ID_LEN];
    let mut offset = HEADER_LEN;
    while offset < bytes.len() {
        let header = bytes.get(offset..offset.checked_add(4)?)?;
        let kind = u16::from_be_bytes([header[0], header[1]]);
        let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
        let value_end = offset.checked_add(4)?.checked_add(len)?;
        let value = bytes.get(offset + 4..value_end)?;
        if kind == REC_ID {
            if value.len() != PLAN_ID_LEN {
                return None;
            }
            id.copy_from_slice(value);
        }
        offset = value_end;
    }
    Some(id)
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

fn canonical_plan_name_cow<'a>(bytes: &'a [u8], shape: u8) -> Option<Cow<'a, str>> {
    if shape == SHAPE_VOICE && bytes == b"@discord-voice" {
        Some(Cow::Borrowed("@discord-voice"))
    } else if tcp_order_shape(shape) && control::tcp_order_plan_endpoint(bytes).is_some() {
        Some(Cow::Borrowed(std::str::from_utf8(bytes).ok()?))
    } else {
        canonical_name_cow(bytes)
    }
}

fn canonical_plan_name(bytes: &[u8], shape: u8) -> Option<String> {
    Some(canonical_plan_name_cow(bytes, shape)?.into_owned())
}

fn tcp_order_shape(shape: u8) -> bool {
    shape == SHAPE_ECH_TCP
        || (is_tcp_context_shape(shape)
            && matches!(
                r2o_link_shape_tcp_base(shape),
                SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP
            ))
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
    if let Some(host) = canonical_plan_name_cow(bytes, shape) {
        return Some(host.into_owned());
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
    bytes: Bytes,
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
    input: BytesMut,
    output: VecDeque<PendingWrite>,
    output_bytes: usize,
    dropped_events: u64,
    /// Кадры, целиком поставленные в кольцо.
    sent_events: u64,
    discovery_events: u64,
    /// C `disconnect_hook`: вызывается при разрыве живого пира.
    disconnect_hook: Option<Box<dyn FnMut() + Send>>,
    // R2O хранит снимки нескольких целей. Один последний снимок на семейство
    // терялся на занятом роутере: ARM_SHAPE приходил уже после того, как его
    // вытеснило приветствие другого клиента, и Discovery шёл без ClientHello.
    last_client_shapes: ShapeCache<TcpShapeKey>,
    /// C `shape_armed[shape_slot(transport, family)]`: 4 слота
    /// TCP/UDP × IPv4/IPv6.
    armed_shapes: [Option<Vec<u8>>; 4],
    /// QUIC-снимки C `last_hello[shape_slot(17, family)]`: QSN-пачка
    /// совместима с `r2o_qsnap_pack`, а событие для v22 — `EV_SHAPE`.
    last_quic_shapes: ShapeCache<QuicSnapshot>,
    /// C `shape_opts[shape_slot(6,family)]`: TCP-опции клиента для формы TCP.
    shape_tcp_options: [Option<Vec<u8>>; 4],
}

const CLIENT_SHAPE_CACHE_MAX: usize = 512;

// Раздельный бюджет на транспорт. Учитываем ёмкость выделенных буферов,
// число дескрипторов ограничено отдельно. Replay не продлевает срок снимка.
const SHAPE_BUFFER_BUDGET: usize = 512 * 1024;
const SHAPE_TTL: Duration = Duration::from_secs(30);

struct TcpShapeKey {
    key: [u8; control::KEY_LEN],
    tcp_client_is_low: Option<bool>,
}

struct QuicSnapshot {
    offset: usize,
}

struct CachedShape<T> {
    host: Vec<u8>,
    family: u8,
    event_body: Vec<u8>,
    expires: Instant,
    detail: T,
}

impl<T> CachedShape<T> {
    fn bytes(&self) -> usize {
        self.host.capacity() + self.event_body.capacity()
    }
}

struct ShapeCache<T> {
    entries: VecDeque<CachedShape<T>>,
    bytes: usize,
    next_prune: Option<Instant>,
}

impl<T> Default for ShapeCache<T> {
    fn default() -> Self {
        Self {
            entries: VecDeque::new(),
            bytes: 0,
            next_prune: None,
        }
    }
}

impl<T> ShapeCache<T> {
    fn prune(&mut self, now: Instant) {
        if self.next_prune.is_none_or(|at| now < at) {
            return;
        }
        // После replay порядок LRU уже не совпадает с порядком истечения.
        self.entries.retain(|entry| {
            if entry.expires <= now {
                self.bytes -= entry.bytes();
                return false;
            }
            true
        });
        self.next_prune = (!self.entries.is_empty()).then(|| now + Duration::from_secs(1));
    }

    fn remember(&mut self, replaced: Option<usize>, entry: CachedShape<T>) {
        if let Some(old) = replaced.and_then(|index| self.entries.remove(index)) {
            self.bytes -= old.bytes();
        }
        let bytes = entry.bytes();
        if bytes > SHAPE_BUFFER_BUDGET {
            return;
        }
        while self.entries.len() >= CLIENT_SHAPE_CACHE_MAX
            || self.bytes + bytes > SHAPE_BUFFER_BUDGET
        {
            let old = self.entries.pop_front().expect("непустой кэш снимков");
            self.bytes -= old.bytes();
        }
        self.next_prune.get_or_insert(entry.expires);
        self.bytes += bytes;
        self.entries.push_back(entry);
    }

    fn promote(&mut self, index: usize) -> Option<&CachedShape<T>> {
        let entry = self.entries.remove(index)?;
        self.entries.push_back(entry);
        self.entries.back()
    }
}

impl CachedShape<QuicSnapshot> {
    fn from_quic(hello: &crate::capture::QuicHello) -> Option<Self> {
        if hello.key[37] != 17 {
            return None;
        }
        let snapshot = hello.snapshot.as_ref()?;
        let event_body = hello.event_body()?;
        let family = hello.key[0];
        // event_body() проверил QSN и поместил его последним полем EVENT_HELLO.
        Some(Self {
            host: hello.host.clone(),
            family,
            expires: Instant::now() + SHAPE_TTL,
            detail: QuicSnapshot {
                offset: event_body.len() - snapshot.len(),
            },
            event_body,
        })
    }
}

impl CachedShape<TcpShapeKey> {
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
            return (self.detail.tcp_client_is_low != Some(true)
                && self.detail.key[1..17] == address
                && self.detail.key[33..35] == endpoint.port().to_be_bytes())
                || (self.detail.tcp_client_is_low != Some(false)
                    && self.detail.key[17..33] == address
                    && self.detail.key[35..37] == endpoint.port().to_be_bytes());
        }
        r2o_name_same(&self.host, name)
    }
}

fn take_cached_client_shape(
    cache: &mut ShapeCache<TcpShapeKey>,
    family: u8,
    name: &[u8],
) -> Option<Vec<u8>> {
    let now = Instant::now();
    let matches = |cached: &CachedShape<TcpShapeKey>| {
        cached.expires > now && cached.family == family && cached.matches_request(name)
    };
    let by_endpoint = std::str::from_utf8(name)
        .ok()
        .is_some_and(|name| name.parse::<SocketAddr>().is_ok());
    let position = if by_endpoint {
        // У адреса могут быть снимки разных соединений и профилей клиента.
        cache.entries.iter().rposition(matches)
    } else {
        cache.entries.iter().position(matches)
    }?;
    Some(cache.promote(position)?.event_body.clone())
}

fn remember_client_shape(
    cache: &mut ShapeCache<TcpShapeKey>,
    armed: &mut Option<Vec<u8>>,
    event: &control::ClientShapeEvent,
    body: &[u8],
) -> Option<Vec<u8>> {
    let position = cache.entries.iter().position(|cached| {
        cached.family == event.key[0]
            && if event.host.is_empty() {
                cached.host.is_empty() && cached.detail.key == event.key
            } else {
                r2o_name_same(&cached.host, &event.host)
            }
    });
    let cached = CachedShape {
        host: event.host.clone(),
        family: event.key[0],
        expires: Instant::now() + SHAPE_TTL,
        detail: TcpShapeKey {
            key: event.key,
            tcp_client_is_low: event.tcp_client_is_low,
        },
        event_body: body.to_vec(),
    };
    let matches = armed
        .as_ref()
        .is_some_and(|name| cached.matches_request(name));
    cache.remember(position, cached);
    if matches {
        *armed = None;
        Some(body.to_vec())
    } else {
        None
    }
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
            body: (body.to_vec()).into(),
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
            input: BytesMut::new(),
            output: VecDeque::new(),
            output_bytes: 0,
            dropped_events: 0,
            sent_events: 0,
            discovery_events: 0,
            disconnect_hook: None,
            last_client_shapes: ShapeCache::default(),
            armed_shapes: [None, None, None, None],
            last_quic_shapes: ShapeCache::default(),
            shape_tcp_options: [None, None, None, None],
        })
    }

    fn prune_shapes(&mut self, now: Instant) {
        self.last_client_shapes.prune(now);
        self.last_quic_shapes.prune(now);
    }

    pub fn poll(&mut self) -> io::Result<Vec<Frame>> {
        self.prune_shapes(Instant::now());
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
        self.enqueue(Bytes::from(bytes));
        self.flush()
    }

    /// Опции TCP клиента для
    /// семейства. `None` — снимка формы нет; `Some(&[])` — снимок есть,
    /// но опций не было (C возвращает указатель с `len=0`).
    pub fn shape_tcp_options_family(&self, family: u8) -> Option<&[u8]> {
        if !matches!(family, 4 | 6) {
            return None;
        }
        let now = Instant::now();
        if !self
            .last_client_shapes
            .entries
            .iter()
            .any(|cached| cached.family == family && cached.expires > now)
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
                self.enqueue(Bytes::from(bytes));
            }
            return self.flush();
        }
        let bytes = control::encode_frame(kind, body)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        self.enqueue(Bytes::from(bytes));
        self.flush()
    }

    /// Ставьте событие в очередь только в том случае, если оно может быть сохранено для
    /// подключенного контроллера.
    pub fn try_send_event(&mut self, kind: u16, body: &[u8]) -> io::Result<bool> {
        self.note_discovery_event(kind);
        if self.peer.is_none() {
            self.dropped_events = self.dropped_events.saturating_add(1);
            return Ok(false);
        }
        if self.wire_profile == control::WireProfile::V22 {
            let frames = self.v22_frames_with_shape_options(kind, body);
            return self.try_send_event_frames(frames);
        }
        let bytes = control::encode_frame(kind, body)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        if !self.enqueue(Bytes::from(bytes)) {
            return Ok(false);
        }
        self.flush()?;
        Ok(self.peer.is_some())
    }

    fn try_send_event_frames(
        &mut self,
        frames: impl IntoIterator<Item = (u16, Vec<u8>)>,
    ) -> io::Result<bool> {
        let mut frames = frames.into_iter().peekable();
        if frames.peek().is_none() {
            return Ok(self.peer.is_some());
        }
        let mut bytes = BytesMut::new();
        for (frame_kind, frame_body) in frames {
            let encoded = control::encode_frame(frame_kind, &frame_body)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            bytes.extend_from_slice(&encoded);
        }
        if !self.enqueue(bytes.freeze()) {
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
            self.enqueue(Bytes::from(greeting));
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

    /// ARM_SHAPE: немедленно обслужите соответствующий кэшированный ClientHello или активируйте
    /// один захват.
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
                let now = Instant::now();
                if let Some(position) = self.last_quic_shapes.entries.iter().position(|cached| {
                    cached.expires > now
                        && cached.family == command.family
                        && (command.name.is_empty() || r2o_name_same(&cached.host, &command.name))
                }) {
                    let cached = self
                        .last_quic_shapes
                        .promote(position)
                        .expect("позиция кэша QUIC-снимка только что найдена");
                    let event = Self::quic_shape_event(self.wire_profile, cached);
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
    fn quic_shape_event(
        profile: control::WireProfile,
        cached: &CachedShape<QuicSnapshot>,
    ) -> (u16, Vec<u8>) {
        if profile == control::WireProfile::V22 {
            let mut body = vec![0; control::KEY_LEN];
            body[0] = cached.family;
            body[control::KEY_LEN - 1] = 17;
            body.extend_from_slice(&cached.event_body[cached.detail.offset..]);
            (control::EVENT_LEGACY_SHAPE, body)
        } else {
            (control::EVENT_HELLO, cached.event_body.clone())
        }
    }

    /// Сохраните последнюю версию TCP ClientHello для каждого семейства и получите подходящую
    /// одноразовую руку.
    pub fn observe_client_shape(&mut self, body: &[u8]) -> Result<Option<Vec<u8>>, &'static str> {
        let event = decode_client_shape(&Frame {
            kind: control::EVENT_CLIENT_SHAPE,
            body: (body.to_vec()).into(),
        })?;
        let family = event.key[0];
        let slot = shape_slot(6, family);
        Ok(remember_client_shape(
            &mut self.last_client_shapes,
            &mut self.armed_shapes[slot],
            &event,
            body,
        ))
    }

    /// Сохранить QUIC-снимок и, если он ждали, отдать событие немедленно.
    ///
    /// C `r2o_session_shape_family` возвращает QSN-пачку в `EV_SHAPE`
    /// (`session.c:2966-2980`); R2O `QSN`-формат побайтно совпадает с
    /// `r2o_qsnap_pack`. В v48 обычный `EVENT_HELLO` уже уходит вызывающим,
    /// поэтому дополнительное событие не дублируется.
    pub fn observe_quic_hello(
        &mut self,
        hello: &crate::capture::QuicHello,
    ) -> Option<(u16, Vec<u8>)> {
        let cached = CachedShape::from_quic(hello)?;
        let family = cached.family;
        let position =
            self.last_quic_shapes.entries.iter().position(|cached| {
                cached.family == family && r2o_name_same(&cached.host, &hello.host)
            });
        let slot = shape_slot(17, family);
        let mut reply = None;
        if self.armed_shapes[slot]
            .as_ref()
            .is_some_and(|host| host.is_empty() || r2o_name_same(host, &hello.host))
        {
            self.armed_shapes[slot] = None;
            if self.wire_profile == control::WireProfile::V22 {
                reply = Some(Self::quic_shape_event(self.wire_profile, &cached));
            }
        }
        self.last_quic_shapes.remember(position, cached);
        reply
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
                        self.enqueue(Bytes::from(greeting));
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
            let result = match self.peer.as_mut() {
                Some(peer) => peer.read(&mut buffer),
                None => return true,
            };
            match result {
                Ok(0) => return false,
                Ok(length) => {
                    if self.input.len().saturating_add(length) > control::FRAME_MAX + 4 {
                        return false;
                    }
                    self.input.extend_from_slice(&buffer[..length]);
                    if !self.take_complete_frames(frames) {
                        return false;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return true,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
    }

    fn take_complete_frames(&mut self, frames: &mut Vec<Frame>) -> bool {
        loop {
            if self.input.len() < 4 {
                return true;
            }
            let length =
                u32::from_be_bytes(self.input[..4].try_into().expect("four byte prefix")) as usize;
            if !(2..=control::FRAME_MAX).contains(&length) {
                return false;
            }
            let frame_len = length + 4;
            if self.input.len() < frame_len {
                return true;
            }
            let kind = u16::from_be_bytes([self.input[4], self.input[5]]);
            let mut packet = self.input.split_to(frame_len);
            // Крупный кадр не должен оставлять маленьким кадрам в очереди
            // хвост своего большого блока: отделяем остаток чтения.
            if frame_len > 16 * 1024 {
                if self.input.is_empty() {
                    self.input = BytesMut::new();
                } else {
                    let tail = self.input.split_to(self.input.len());
                    self.input = BytesMut::from(&tail[..]);
                }
            }
            packet.advance(6);
            frames.push(Frame {
                kind,
                body: packet.freeze(),
            });
        }
    }

    /// Поставить кадр в кольцо целиком. `false` — кадр потерян.
    ///
    /// C `r2o_ctl_event` считает `sent++` только после успешной записи
    /// заголовка и тела в кольцо (`ctl.c:244-253`).
    fn enqueue(&mut self, bytes: Bytes) -> bool {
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
        // C `r2o_ctl_close` закрывает pfd напрямую, без disconnect_hook.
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
fn canonical_https_name_cow(bytes: &[u8]) -> Option<Cow<'_, str>> {
    let bytes = bytes.strip_suffix(b".").unwrap_or(bytes);
    if bytes.is_empty() || bytes.len() >= HTTPS_NAME_BYTES || !bytes.is_ascii() {
        return None;
    }
    if !bytes
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
    {
        return None;
    }
    let value = std::str::from_utf8(bytes).ok()?;
    if bytes.iter().any(|byte| byte.is_ascii_uppercase()) {
        Some(Cow::Owned(value.to_ascii_lowercase()))
    } else {
        Some(Cow::Borrowed(value))
    }
}

fn canonical_https_name(bytes: &[u8]) -> Option<String> {
    Some(canonical_https_name_cow(bytes)?.into_owned())
}

fn canonical_name_cow(bytes: &[u8]) -> Option<Cow<'_, str>> {
    if bytes.is_empty() || bytes.len() > 253 || !bytes.is_ascii() {
        return None;
    }
    let bytes = bytes.strip_suffix(b".").unwrap_or(bytes);
    if bytes.is_empty() {
        return None;
    }
    let mut label_len = 0usize;
    let mut has_dot = false;
    let mut has_non_digit = false;
    let mut has_upper = false;
    for (index, byte) in bytes.iter().copied().enumerate() {
        if byte == b'.' {
            if label_len == 0 || bytes[index - 1] == b'-' {
                return None;
            }
            has_dot = true;
            label_len = 0;
            continue;
        }
        if !(byte.is_ascii_alphanumeric() || byte == b'-') {
            return None;
        }
        if byte == b'-' && label_len == 0 {
            return None;
        }
        label_len += 1;
        if label_len > 63 {
            return None;
        }
        if !byte.is_ascii_digit() {
            has_non_digit = true;
        }
        if byte.is_ascii_uppercase() {
            has_upper = true;
        }
    }
    if !has_dot || label_len == 0 || bytes.last() == Some(&b'-') || !has_non_digit {
        return None;
    }
    let value = std::str::from_utf8(bytes).ok()?;
    if has_upper {
        Some(Cow::Owned(value.to_ascii_lowercase()))
    } else {
        Some(Cow::Borrowed(value))
    }
}

fn canonical_name(bytes: &[u8]) -> Option<String> {
    Some(canonical_name_cow(bytes)?.into_owned())
}

/// C `area_name_valid` (`plans.c:177-191`): суффикс/исключение допускает
/// односложные и чисто цифровые имена, но не пустые метки, крайние дефисы и
/// метки длиннее 63 байт. Точные имена проверяются отдельно `canonical_name`.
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

#[cfg(test)]
mod tests {
    use super::{
        AddrProbePlan, ControlServer, InstalledPlan, NamePlanKey, NamePlans, NameProbeKey,
        ProbePlan, R2oMap, VoiceProbeKey, VoiceProbePlan,
    };
    use bytes::Bytes;
    use r2o_core::control::BindingContext;
    use r2o_core::plan::{PROTO_HTTP, Plan};
    use std::io::Write;
    use std::os::unix::fs::FileTypeExt;
    use std::sync::Arc;

    #[test]
    fn suffix_two_matches_youtube_siblings_but_not_other_services() {
        assert_eq!(
            super::r2o_suffix_two("rr1---sn-aj5go5-5i.c.youtube.com"),
            Some("youtube.com")
        );
        assert_eq!(
            super::r2o_suffix_two("rr1---sn-5goeen7y.c.youtube.com"),
            Some("youtube.com")
        );
        assert_eq!(
            super::r2o_suffix_two("rr1---sn-ug5onuxaxjvh-n8v6.googlevideo.com"),
            Some("googlevideo.com")
        );
        assert_eq!(super::r2o_suffix_two("discord.com"), None);
    }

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
    fn tls_plan_records_with_payload(id: [u8; 16], marker: u8) -> Vec<u8> {
        let mut bytes = plan_header(0, 3);
        bytes.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        bytes.extend_from_slice(&id);
        bytes.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x06, 0x01]);
        bytes.extend_from_slice(&[0x00, 0x10, 0x00, 0x03, 0x00, 0x01, marker]);
        bytes
    }
    fn stream_input_tls_records(id: [u8; 16]) -> Vec<u8> {
        let mut bytes = plan_header(5, 4);
        bytes.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        bytes.extend_from_slice(&id);
        bytes.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x06, 0x01]);
        bytes.extend_from_slice(&[
            0x01, 0x09, 0x00, 0x01, 0x01, // wire detect-tcp-v1
            0x01, 0x0a, 0x00, 0x00, // input_tls
        ]);
        bytes
    }
    fn set_name_with_records(host: &str, shape: u8, family: u8, records: &[u8]) -> Frame {
        let mut body = vec![host.len() as u8];
        body.extend_from_slice(host.as_bytes());
        body.extend_from_slice(&[shape, family]);
        body.extend_from_slice(records);
        Frame {
            kind: COMMAND_SET_NAME,
            body: body.into(),
        }
    }
    fn delete_name_frame(host: &str, shape: u8, family: u8) -> Frame {
        let mut body = vec![host.len() as u8];
        body.extend_from_slice(host.as_bytes());
        body.extend_from_slice(&[6, shape, family]);
        Frame {
            kind: COMMAND_DEL_NAME,
            body: body.into(),
        }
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
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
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
        server.observe_client_shape(&first).unwrap();
        server.observe_client_shape(&second).unwrap();

        let name = b"first.example";
        let mut body = vec![name.len() as u8];
        body.extend_from_slice(name);
        body.extend_from_slice(&[6, 4]);
        let (ack, cached) = server.arm_client_shape(&Frame {
            kind: COMMAND_ARM_SHAPE,
            body: body.into(),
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
                    body: (body.clone()).into(),
                })
                .unwrap();
                (event, body)
            };
            let other = std::net::SocketAddr::new(endpoint.ip(), endpoint.port() + 1);
            let (wanted, wanted_body) = shape(endpoint);
            let (foreign, foreign_body) = shape(other);
            let mut cache = super::ShapeCache::default();
            let mut armed = Some(request.clone());
            assert!(
                super::remember_client_shape(&mut cache, &mut armed, &foreign, &foreign_body)
                    .is_none()
            );
            assert_eq!(armed.as_ref(), Some(&request));
            assert!(super::take_cached_client_shape(&mut cache, family, &request).is_none());
            assert_eq!(
                super::remember_client_shape(&mut cache, &mut armed, &wanted, &wanted_body),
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
                super::take_cached_client_shape(&mut cache, family, client.as_bytes()).is_none()
            );
            assert_eq!(
                cache.entries.len(),
                2,
                "снимки без SNI разных серверных портов независимы"
            );
            assert_eq!(
                super::take_cached_client_shape(&mut cache, family, &request),
                Some(wanted_body)
            );
            assert_eq!(
                super::take_cached_client_shape(&mut cache, family, other.to_string().as_bytes()),
                Some(foreign_body)
            );
            assert!(
                super::take_cached_client_shape(
                    &mut cache,
                    if family == 4 { 6 } else { 4 },
                    &request
                )
                .is_none()
            );
            assert!(
                super::take_cached_client_shape(&mut cache, family, b"other.example").is_none()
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
                    other_server.to_string().as_bytes()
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
                super::remember_client_shape(&mut cache, &mut armed, &newer, &newer_body).is_none()
            );
            assert_eq!(
                super::take_cached_client_shape(&mut cache, family, &request),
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
            body: (body.clone()).into(),
        })
        .unwrap();
        let mut cache = super::ShapeCache::default();
        let mut armed = Some(b"198.51.100.2:443".to_vec());
        assert!(super::remember_client_shape(&mut cache, &mut armed, &named, &body).is_none());
        assert!(armed.is_some());
        assert!(super::take_cached_client_shape(&mut cache, 4, b"198.51.100.2:443").is_none());
        assert_eq!(
            super::take_cached_client_shape(&mut cache, 4, b"NAMED.example"),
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
                body: body.into(),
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
    fn shape_cache_limits_buffers_and_expires_promoted_entries() {
        let start = Instant::now();
        let entry = |id: u8, size: usize| super::CachedShape {
            family: 4,
            host: vec![id],
            event_body: Vec::with_capacity(size),
            expires: start + super::SHAPE_TTL + Duration::from_secs(id.into()),
            detail: super::QuicSnapshot { offset: 0 },
        };
        let mut cache = super::ShapeCache::default();
        for id in 0..100 {
            cache.remember(None, entry(id, 6144));
        }
        assert!(cache.bytes <= super::SHAPE_BUFFER_BUDGET);
        assert!(cache.entries.len() < 100);
        assert_eq!(
            cache.bytes,
            cache.entries.iter().map(|e| e.bytes()).sum::<usize>()
        );
        let replaced = cache.entries.front().unwrap().bytes();
        let previous = cache.bytes;
        cache.remember(Some(0), entry(101, 10));
        assert_eq!(cache.bytes, previous - replaced + 11);
        let deadline = cache.promote(0).unwrap().expires;
        let size = cache.entries.len();
        cache.prune(deadline);
        assert_eq!(cache.entries.len(), size - 1);
        assert!(cache.entries.iter().all(|e| e.expires > deadline));
        cache.prune(start + super::SHAPE_TTL + Duration::from_secs(110));
        assert_eq!((cache.entries.len(), cache.bytes), (0, 0));
        for _ in 0..600 {
            cache.remember(None, entry(1, 1));
        }
        assert_eq!(cache.entries.len(), super::CLIENT_SHAPE_CACHE_MAX);
        assert_eq!(cache.bytes, 2 * super::CLIENT_SHAPE_CACHE_MAX);
    }

    #[test]
    fn shape_cache_quic_replay_uses_the_same_validated_event_for_both_profiles() {
        let packet = udp_packet(
            include_bytes!("../../r2o-core/tests/fixtures/quic_v1_initial.bin"),
            443,
        );
        let hello = crate::capture::quic_hello_from_packet(&packet).unwrap();
        let cached = super::CachedShape::from_quic(&hello).unwrap();
        assert_eq!(
            cached.bytes(),
            cached.host.capacity() + cached.event_body.capacity()
        );
        let mut legacy = vec![0; control::KEY_LEN];
        legacy[0] = hello.key[0];
        legacy[control::KEY_LEN - 1] = 17;
        legacy.extend_from_slice(hello.snapshot.as_ref().unwrap());
        for _ in 0..2 {
            assert_eq!(
                ControlServer::quic_shape_event(control::WireProfile::V22, &cached),
                (EVENT_LEGACY_SHAPE, legacy.clone())
            );
            assert_eq!(
                ControlServer::quic_shape_event(control::WireProfile::V48, &cached),
                (EVENT_HELLO, hello.event_body().unwrap())
            );
        }
    }

    #[test]
    fn shape_cache_tcp_replay_checks_deadline_before_next_sweep() {
        let body = crate::capture::tcp_hello_from_packet(&tcp_tls_packet("test.example"))
            .unwrap()
            .shape_event_body()
            .unwrap();
        let event = control::decode_client_shape(&Frame {
            kind: EVENT_CLIENT_SHAPE,
            body: (body.clone()).into(),
        })
        .unwrap();
        let mut cache = super::ShapeCache::default();
        super::remember_client_shape(&mut cache, &mut None, &event, &body);
        assert_eq!(
            super::take_cached_client_shape(&mut cache, 4, b"test.example"),
            Some(body)
        );
        let expires = cache.entries[0].expires;
        cache.entries[0].expires = Instant::now();
        assert!(super::take_cached_client_shape(&mut cache, 4, b"").is_none());
        cache.prune(expires);
        assert_eq!((cache.entries.len(), cache.bytes), (0, 0));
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
            body: (arm).into(),
        });
        assert!(ack.ok);
        assert!(cached.is_none());

        // v48: обычный EVENT_HELLO уже уходит вызывающим, дубля нет.
        assert!(server.observe_quic_hello(&hello).is_none());

        // Пустое имя — wildcard: снимок отдаётся из кэша сразу.
        let (ack, cached) = server.arm_client_shape(&Frame {
            kind: COMMAND_ARM_SHAPE,
            body: (vec![0, 17, 4]).into(),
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
            body: (vec![0, 17, 4]).into(),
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
                .map(|plan| plan.id),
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
                    body: (delete).into(),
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
                    body: (Vec::new()).into(),
                })
                .ok
        );
    }

    #[test]
    fn plan_defs_share_by_id_and_hash_without_mixing_bindings() {
        let id = [0xA5; 16];
        let first = tls_plan_records_with_payload(id, 0x11);
        let second = tls_plan_records_with_payload(id, 0x22);
        let mut plans = NamePlans::default();
        let ack_a = plans.handle(&set_name_with_records("a.example", SHAPE_MODERN, 4, &first));
        let ack_b = plans.handle(&set_name_with_records("b.example", SHAPE_MODERN, 4, &first));
        assert!(ack_a.ok, "reason={}", ack_a.reason);
        assert!(ack_b.ok, "reason={}", ack_b.reason);
        assert_eq!(ack_a.command, COMMAND_SET_NAME);
        assert_eq!(ack_a.reason, control::ACK_OK);
        assert!(ack_a.trial_id.is_none());
        assert!(ack_a.area_id.is_none());
        assert!(ack_a.binding_context.is_none());
        assert_eq!(ack_b.command, COMMAND_SET_NAME);
        assert_eq!(ack_b.reason, control::ACK_OK);
        assert!(ack_b.binding_context.is_none());
        assert_eq!(plans.plan_defs.len(), 1);

        let key_a = NamePlanKey {
            host: "a.example".into(),
            family: 4,
            shape: SHAPE_MODERN,
            scope: Default::default(),
        };
        let key_b = NamePlanKey {
            host: "b.example".into(),
            family: 4,
            shape: SHAPE_MODERN,
            scope: Default::default(),
        };
        let generation_a = plans.plans[&key_a].generation;
        let generation_b = plans.plans[&key_b].generation;
        assert_ne!(generation_a, generation_b);
        assert!(Arc::ptr_eq(
            &plans.plans[&key_a].plan,
            &plans.plans[&key_b].plan
        ));
        assert_eq!(Arc::strong_count(&plans.plans[&key_a].plan), 3);

        let packet_a = tcp_tls_packet("a.example");
        let packet_b = tcp_tls_packet("b.example");
        let event_a = plans.applied_event_for_packet(&packet_a, 101).unwrap();
        let event_b = plans.applied_event_for_packet(&packet_b, 102).unwrap();
        assert_eq!(event_a.plan_id, id);
        assert_eq!(event_b.plan_id, id);
        assert_eq!(event_a.binding.generation, generation_a);
        assert_eq!(event_b.binding.generation, generation_b);
        assert_eq!(event_a.binding.shape, SHAPE_MODERN);
        assert_eq!(event_b.binding.shape, SHAPE_MODERN);
        assert_eq!(
            plans.select(&packet_a).unwrap().payloads[0].bytes,
            vec![0x11]
        );

        assert!(
            plans
                .handle(&delete_name_frame("a.example", SHAPE_MODERN, 4))
                .ok
        );
        assert!(!plans.plans.contains_key(&key_a));
        assert!(plans.plans.contains_key(&key_b));
        assert_eq!(plans.plan_defs.len(), 1);
        assert_eq!(
            plans.select(&packet_b).unwrap().payloads[0].bytes,
            vec![0x11]
        );
        assert!(plans.applied_event_for_packet(&packet_b, 103).is_some());

        // Смена байтов при том же id создаёт отдельный PlanDef и не смешивает версии.
        assert!(
            plans
                .handle(&set_name_with_records(
                    "c.example",
                    SHAPE_MODERN,
                    4,
                    &second
                ))
                .ok
        );
        assert_eq!(plans.plan_defs.len(), 2);
        let key_c = NamePlanKey {
            host: "c.example".into(),
            family: 4,
            shape: SHAPE_MODERN,
            scope: Default::default(),
        };
        assert!(!Arc::ptr_eq(
            &plans.plans[&key_b].plan,
            &plans.plans[&key_c].plan
        ));
        assert_eq!(
            plans.select(&packet_b).unwrap().payloads[0].bytes,
            vec![0x11]
        );
        assert_eq!(
            plans.select(&tcp_tls_packet("c.example")).unwrap().payloads[0].bytes,
            vec![0x22]
        );

        assert!(
            plans
                .handle(&set_name_with_records(
                    "b.example",
                    SHAPE_MODERN,
                    4,
                    &second
                ))
                .ok
        );
        assert_eq!(plans.plan_defs.len(), 1);
        assert!(Arc::ptr_eq(
            &plans.plans[&key_b].plan,
            &plans.plans[&key_c].plan
        ));
        assert_eq!(
            plans.select(&packet_b).unwrap().payloads[0].bytes,
            vec![0x22]
        );
        assert_eq!(
            plans.select(&tcp_tls_packet("c.example")).unwrap().payloads[0].bytes,
            vec![0x22]
        );

        // ACK-формат не изменился: команда, успех и пустой контекст привязки на месте.
        let wire = control::encode_ack_with_identifiers(
            ack_b.command,
            ack_b.ok,
            ack_b.reason,
            ack_b.trial_id,
            ack_b.area_id,
            ack_b.binding_context,
        )
        .unwrap();
        let decoded =
            control::decode_ack(&control::read_frame(&mut std::io::Cursor::new(wire)).unwrap())
                .unwrap();
        assert_eq!(decoded.command, COMMAND_SET_NAME);
        assert!(decoded.ok);
        assert_eq!(decoded.reason, control::ACK_OK);
        assert_eq!(decoded.binding_context, None);

        assert!(
            plans
                .handle(&delete_name_frame("b.example", SHAPE_MODERN, 4))
                .ok
        );
        assert!(
            plans
                .handle(&delete_name_frame("c.example", SHAPE_MODERN, 4))
                .ok
        );
        assert!(plans.plans.is_empty());
        assert!(plans.plan_defs.is_empty());
    }

    #[test]
    fn plan_defs_require_exact_wire_identity_and_failed_install_cleans_cache() {
        let id = [0x5A; 16];
        let first = tls_plan_records_with_payload(id, 0x11);
        let second = tls_plan_records_with_payload(id, 0x22);
        let mut defs = super::PlanDefs::default();
        let plan_a = Arc::new(Plan {
            id,
            ..Plan::default()
        });
        let plan_b = Arc::new(Plan {
            id,
            ..Plan::default()
        });
        defs.insert(id, 7, b"wire-a", Arc::clone(&plan_a));
        defs.insert(id, 7, b"wire-b", Arc::clone(&plan_b));
        assert_eq!(defs.len(), 2);
        assert_eq!(defs.wire_bytes(), 12);
        assert!(Arc::ptr_eq(&defs.get(&id, 7, b"wire-a").unwrap(), &plan_a));
        assert!(defs.get(&id, 7, b"wire-c").is_none());
        defs.release_if_unused(&plan_a);
        assert!(defs.get(&id, 7, b"wire-a").is_none());
        assert!(Arc::ptr_eq(&defs.get(&id, 7, b"wire-b").unwrap(), &plan_b));

        let mut plans = NamePlans::default();
        // Несовместимая форма отклоняет команду уже после разбора плана.
        assert!(
            !plans
                .handle(&set_name_with_records(
                    "rejected.example",
                    SHAPE_HTTP,
                    4,
                    &first
                ))
                .ok
        );
        assert!(plans.plan_defs.is_empty());
        assert!(
            plans
                .handle(&set_name_with_records(
                    "ok.example",
                    SHAPE_MODERN,
                    4,
                    &first
                ))
                .ok
        );
        assert_eq!(plans.plan_defs.len(), 1);
        assert!(
            plans
                .handle(&set_name_with_records(
                    "second.example",
                    SHAPE_MODERN,
                    4,
                    &second
                ))
                .ok
        );
        assert_eq!(plans.plan_defs.len(), 2);
        let ok_key = NamePlanKey {
            host: "ok.example".into(),
            family: 4,
            shape: SHAPE_MODERN,
            scope: Default::default(),
        };
        let second_key = NamePlanKey {
            host: "second.example".into(),
            family: 4,
            shape: SHAPE_MODERN,
            scope: Default::default(),
        };
        assert!(!Arc::ptr_eq(
            &plans.plans[&ok_key].plan,
            &plans.plans[&second_key].plan
        ));
        assert!(
            plans
                .handle(&delete_name_frame("ok.example", SHAPE_MODERN, 4))
                .ok
        );
        assert_eq!(plans.plan_defs.len(), 1);
        assert!(
            plans
                .handle(&delete_name_frame("second.example", SHAPE_MODERN, 4))
                .ok
        );
        assert!(plans.plan_defs.is_empty());
    }

    #[test]
    fn plan_defs_deferred_cleanup_handles_temporary_owners() {
        let id = [0x73; 16];
        let mut plans = NamePlans::default();
        let mut temporary = Vec::new();
        for round in 0..64u8 {
            let host = format!("owner{round}.example");
            let key = NamePlanKey {
                host: host.clone().into(),
                family: 4,
                shape: SHAPE_MODERN,
                scope: Default::default(),
            };
            let first = tls_plan_records_with_payload(id, (round | 1).max(1));
            assert!(
                plans
                    .handle(&set_name_with_records(&host, SHAPE_MODERN, 4, &first))
                    .ok
            );
            temporary.push(Arc::clone(&plans.plans[&key].plan));

            // Замена с тем же id и другим содержимым при удерживаемой старой версии.
            let second = tls_plan_records_with_payload(id, (round.wrapping_add(1) | 1).max(1));
            assert!(
                plans
                    .handle(&set_name_with_records(&host, SHAPE_MODERN, 4, &second))
                    .ok
            );
            temporary.push(Arc::clone(&plans.plans[&key].plan));
            assert!(plans.handle(&delete_name_frame(&host, SHAPE_MODERN, 4)).ok);
            assert!(!plans.plans.contains_key(&key));
            // Пока временный владелец жив, определение нельзя безопасно удалить.
            assert!(!plans.plan_defs.is_empty());
        }
        // После исчезновения посторонних Arc следующие команды дочищают кэш
        // ограниченными порциями отложенных проверок.
        temporary.clear();
        for _ in 0..32 {
            if plans.plan_defs.is_empty() {
                break;
            }
            let _ = plans.handle(&Frame {
                kind: 0xffff,
                body: Bytes::new(),
            });
        }
        assert!(plans.plan_defs.is_empty());
        assert_eq!(plans.plan_defs.len(), 0);

        // Вытеснение LRU при временном владельце не оставляет мёртвых записей.
        let mut small = NamePlans::with_capacity(3);
        for index in 0..8u8 {
            let host = format!("evict{index}.example");
            let records = tls_plan_records_with_payload(id, index | 1);
            assert!(
                small
                    .handle(&set_name_with_records(&host, SHAPE_MODERN, 4, &records))
                    .ok
            );
        }
        let temp = Arc::clone(&small.plans.values().next().unwrap().plan);
        small.plan_defs.release_if_unused(&temp);
        small.plan_defs.flush_deferred();
        drop(temp);
        let _ = small.handle(&Frame {
            kind: 0xffff,
            body: Bytes::new(),
        });
        assert_eq!(
            small.plan_defs.len(),
            small.plan_defs.by_id.values().map(Vec::len).sum::<usize>()
        );
    }

    #[test]
    fn plan_defs_flush_ограничивает_число_проверок_за_вызов() {
        let mut defs = super::PlanDefs::default();
        let mut temporary = Vec::new();
        for index in 0..16_u32 {
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&index.to_le_bytes());
            id[15] = 0x3C;
            let plan = Arc::new(Plan {
                id,
                ..Plan::default()
            });
            let wire = index.to_be_bytes();
            defs.insert(id, u64::from(index) + 1, &wire, Arc::clone(&plan));
            temporary.push(Arc::clone(&plan));
            defs.release_if_unused(&plan);
        }
        assert_eq!(defs.deferred.len(), 16);
        assert_eq!(defs.flush_deferred_bounded(4), 4);
        assert_eq!(
            defs.deferred.len(),
            16,
            "живые временные владельцы остаются в очереди"
        );
        drop(temporary);
        assert_eq!(defs.flush_deferred_bounded(3), 3);
        assert_eq!(
            defs.len(),
            13,
            "за вызов проверяется не больше заданного лимита"
        );
        assert_eq!(defs.deferred.len(), 13);
    }

    #[test]
    fn plan_defs_deferred_overflow_stress_1024_временных_arc() {
        let mut defs = super::PlanDefs::default();
        let mut temporary = Vec::with_capacity(1024);
        for index in 0..1024_u32 {
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&index.to_le_bytes());
            id[15] = 0x5A;
            let wire = index.to_be_bytes();
            let plan = Arc::new(Plan {
                id,
                ..Plan::default()
            });
            defs.insert(id, u64::from(index) + 1, &wire, Arc::clone(&plan));
            temporary.push(Arc::clone(&plan));
            defs.release_if_unused(&plan);
            assert!(defs.deferred.len() <= super::MAX_DEFERRED_PLAN_RELEASES);
        }
        assert_eq!(defs.len(), 1024);
        assert_eq!(defs.deferred.len(), super::MAX_DEFERRED_PLAN_RELEASES);
        assert!(!defs.sweep_keys.is_empty());

        temporary.clear();
        let mut calls = 0_usize;
        while !defs.is_empty() {
            defs.maintain();
            calls += 1;
            assert!(
                calls <= 64,
                "фоновое обслуживание не завершилось: len={}",
                defs.len()
            );
        }
        assert!(
            calls > 1,
            "очистка обязана быть ограниченной по числу проверок"
        );
        assert!(defs.by_id.is_empty());
        assert!(defs.deferred.is_empty());
        assert!(defs.deferred_ids.is_empty());
        assert!(defs.sweep_keys.is_empty());
        assert!(defs.sweep_key_set.is_empty());

        // Повторное освобождение одного временного плана не размножает очередь.
        let mut dedup = super::PlanDefs::default();
        let id = [0x91; 16];
        let plan = Arc::new(Plan {
            id,
            ..Plan::default()
        });
        dedup.insert(id, 7, b"wire", Arc::clone(&plan));
        let temporary = Arc::clone(&plan);
        for _ in 0..8 {
            dedup.release_if_unused(&plan);
        }
        assert_eq!(dedup.deferred.len(), 1);
        assert_eq!(dedup.deferred_ids.len(), 1);
        drop(plan);
        drop(temporary);
        dedup.maintain();
        assert!(dedup.is_empty());
    }

    #[test]
    fn handle_ограничивает_проверки_очереди_plan_defs_и_оставляет_остаток_фону() {
        assert!((8..=16).contains(&super::MAX_DEFERRED_CHECKS_PER_FLUSH));
        let mut plans = NamePlans::default();
        let mut temporary = Vec::new();
        for index in 0..128_u32 {
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&index.to_le_bytes());
            id[15] = 0x6B;
            let plan = Arc::new(Plan {
                id,
                ..Plan::default()
            });
            let wire = index.to_be_bytes();
            plans
                .plan_defs
                .insert(id, u64::from(index) + 1, &wire, Arc::clone(&plan));
            temporary.push(Arc::clone(&plan));
            plans.plan_defs.release_if_unused(&plan);
        }
        assert_eq!(plans.plan_defs.len(), 128);
        assert_eq!(plans.plan_defs.deferred.len(), 128);

        temporary.clear();
        let ack = plans.handle(&Frame {
            kind: 0xffff,
            body: Bytes::new(),
        });
        assert!(!ack.ok);
        let removed = 128 - plans.plan_defs.len();
        assert_eq!(removed, super::MAX_DEFERRED_CHECKS_PER_FLUSH);
        assert_eq!(plans.plan_defs.deferred.len(), 128 - removed);

        plans.maintain_plan_defs();
        assert_eq!(
            plans.plan_defs.len(),
            (128 - removed).saturating_sub(super::MAX_DEFERRED_CHECKS_PER_MAINTAIN)
        );
        plans.maintain_plan_defs();
        assert!(plans.plan_defs.is_empty());
        assert!(plans.plan_defs.deferred.is_empty());
    }

    fn queue_reserve_failures(count: usize) {
        super::R2O_FAIL_RESERVE_CALLS.with(|remaining| remaining.set(count));
    }

    #[test]
    fn ошибка_резервирования_не_теряет_планы_индексы_и_ревизию() {
        let mut plans = NamePlans::with_capacity(1);
        assert!(plans.handle(&set_name("old.example")).ok);
        let old_name_key = NamePlanKey {
            host: "old.example".into(),
            family: 4,
            shape: SHAPE_MODERN,
            scope: Default::default(),
        };
        let old_name_ptr = Arc::as_ptr(&plans.plans[&old_name_key].plan);
        let old_name_generation = plans.plans[&old_name_key].generation;
        let revision = plans.revision;
        let name_totals = (
            plans.tls_candidate_total,
            plans.http_plan_total,
            plans.quic_candidate_total,
        );
        queue_reserve_failures(1);
        let ack = plans.handle(&set_name("new.example"));
        assert!(!ack.ok);
        assert_eq!(ack.reason, control::ACK_NO_ROOM);
        assert!(plans.plans.contains_key(&old_name_key));
        assert_eq!(Arc::as_ptr(&plans.plans[&old_name_key].plan), old_name_ptr);
        assert_eq!(plans.plans[&old_name_key].generation, old_name_generation);
        assert_eq!(plans.revision, revision);
        assert_eq!(
            (
                plans.tls_candidate_total,
                plans.http_plan_total,
                plans.quic_candidate_total,
            ),
            name_totals
        );
        assert!(!plans.plans.keys().any(|key| key.host == "new.example"));
        assert_candidate_indexes(&plans);

        let old_address = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        let old_addr_key = super::AddrPlanKey {
            address: old_address.into(),
            shape: SHAPE_MODERN,
            port: 0,
        };
        for fail_at in 1..=3 {
            let mut plans = NamePlans::default();
            let old_command = encode_set_addr(
                old_address,
                SHAPE_MODERN,
                &stream_input_tls_records([0x66; 16]),
            )
            .unwrap();
            assert!(
                plans
                    .handle(&control::read_frame(&mut std::io::Cursor::new(old_command)).unwrap())
                    .ok
            );
            let old_ptr = Arc::as_ptr(&plans.addr_plans[&old_addr_key].plan);
            let old_generation = plans.addr_plans[&old_addr_key].generation;
            let old_revision = plans.revision;
            let old_counts = (
                plans.tls_candidate_total,
                plans.http_plan_total,
                plans.quic_candidate_total,
            );

            let new_command = encode_set_addr(
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3)),
                SHAPE_MODERN,
                &stream_input_tls_records([0x67; 16]),
            )
            .unwrap();
            queue_reserve_failures(fail_at);
            let ack =
                plans.handle(&control::read_frame(&mut std::io::Cursor::new(new_command)).unwrap());
            assert!(!ack.ok, "fail_at={fail_at}");
            assert_eq!(ack.reason, control::ACK_NO_ROOM);
            assert!(plans.addr_plans.contains_key(&old_addr_key));
            assert_eq!(Arc::as_ptr(&plans.addr_plans[&old_addr_key].plan), old_ptr);
            assert_eq!(plans.addr_plans[&old_addr_key].generation, old_generation);
            assert_eq!(plans.revision, old_revision);
            assert_eq!(
                (
                    plans.tls_candidate_total,
                    plans.http_plan_total,
                    plans.quic_candidate_total,
                ),
                old_counts
            );
            assert_candidate_indexes(&plans);
        }

        let old_probe_key = NameProbeKey {
            name: NamePlanKey {
                host: "198.51.100.20:443".into(),
                family: 4,
                shape: SHAPE_MODERN,
                scope: Default::default(),
            },
            source_port: 40_000,
        };
        for fail_at in 1..=3 {
            let mut plans = NamePlans::default();
            let old_frame =
                endpoint_tls_probe_frame("198.51.100.20:443", 4, 40_000, [0x61; 16], [0x62; 16]);
            assert!(plans.handle(&old_frame).ok);
            let old_ptr = Arc::as_ptr(&plans.probes[&old_probe_key].plan);
            let old_generation = plans.probes[&old_probe_key].generation;
            let old_trial = plans.probes[&old_probe_key].trial_id;
            let old_revision = plans.revision;
            let old_counts = (
                plans.tls_candidate_total,
                plans.http_plan_total,
                plans.quic_candidate_total,
            );

            let new_frame =
                endpoint_tls_probe_frame("198.51.100.21:443", 4, 40_001, [0x63; 16], [0x64; 16]);
            queue_reserve_failures(fail_at);
            let ack = plans.handle(&new_frame);
            assert!(!ack.ok, "fail_at={fail_at}");
            assert_eq!(ack.reason, control::ACK_NO_ROOM);
            assert!(plans.probes.contains_key(&old_probe_key));
            assert_eq!(Arc::as_ptr(&plans.probes[&old_probe_key].plan), old_ptr);
            assert_eq!(plans.probes[&old_probe_key].generation, old_generation);
            assert_eq!(plans.probes[&old_probe_key].trial_id, old_trial);
            assert_eq!(plans.revision, old_revision);
            assert_eq!(
                (
                    plans.tls_candidate_total,
                    plans.http_plan_total,
                    plans.quic_candidate_total,
                ),
                old_counts
            );
            assert_candidate_indexes(&plans);
        }
    }

    fn http_plan_records(id: [u8; 16]) -> Vec<u8> {
        let mut bytes = plan_header(11, 2);
        bytes.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        bytes.extend_from_slice(&id);
        bytes.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x06, PROTO_HTTP]);
        bytes
    }

    fn assert_candidate_indexes(plans: &NamePlans) {
        let mut tls = [0u32; 2];
        let mut quic = [0u32; 2];
        let mut http = [0u32; 2];
        let mut http_ports = R2oMap::default();
        let mut tls_ports = R2oMap::default();
        let mut generic_ports = R2oMap::default();
        let mut endpoint_ports = R2oMap::default();
        let mut addr_presence = R2oMap::default();
        let mut addr_shapes = R2oMap::default();

        for (key, entry) in &plans.plans {
            if let Some(slot) = NamePlans::family_slot(key.family) {
                if NamePlans::tls_plan_candidate(key, entry) {
                    tls[slot] += 1;
                }
                if key.shape == SHAPE_HTTP {
                    http[slot] += 1;
                }
                if key.shape == SHAPE_QUIC {
                    quic[slot] += 1;
                }
            }
        }
        for (key, entry) in &plans.suffix_plans {
            if let Some(slot) = NamePlans::family_slot(key.family) {
                if NamePlans::tls_suffix_candidate(key, entry) {
                    tls[slot] += 1;
                }
                if key.transport == 17 && key.shape == SHAPE_QUIC {
                    quic[slot] += 1;
                }
            }
        }
        for (key, entry) in &plans.addr_plans {
            let family = key.address.family();
            let candidate = NamePlans::tls_addr_candidate(key.shape, &entry.plan);
            if let Some(slot) = NamePlans::family_slot(family) {
                if candidate {
                    tls[slot] += 1;
                }
                if key.shape == SHAPE_QUIC {
                    quic[slot] += 1;
                }
            }
            *addr_presence.entry(key.address).or_insert(0) += 1;
            if candidate && key.shape < 16 {
                *addr_shapes.entry(key.address).or_insert(0) |= 1u16 << key.shape;
            }
        }
        for (key, probe) in &plans.probes {
            if key.name.shape == SHAPE_HTTP {
                *http_ports
                    .entry((key.name.family, key.source_port))
                    .or_insert(0) += 1;
            }
            if !NamePlans::probe_tls_stream(key, probe) {
                continue;
            }
            if let Some(slot) = NamePlans::family_slot(key.name.family)
                && !key.name.host.starts_with('@')
            {
                tls[slot] += 1;
            }
            if key.source_port != 0 {
                *tls_ports
                    .entry((key.name.family, key.source_port))
                    .or_insert(0) += 1;
                match key.name.host.parse::<SocketAddr>() {
                    Ok(endpoint) => {
                        *endpoint_ports
                            .entry((key.name.family, key.source_port, endpoint))
                            .or_insert(0) += 1;
                    }
                    Err(_) => {
                        *generic_ports
                            .entry((key.name.family, key.source_port))
                            .or_insert(0) += 1;
                    }
                }
            }
        }

        assert_eq!(plans.tls_candidate_total, tls);
        assert_eq!(plans.quic_candidate_total, quic);
        assert_eq!(plans.http_plan_total, http);
        assert_eq!(plans.http_probe_ports, http_ports);
        assert_eq!(plans.tls_probe_ports, tls_ports);
        assert_eq!(plans.tls_probe_generic_ports, generic_ports);
        assert_eq!(plans.tls_probe_endpoint_ports, endpoint_ports);
        assert_eq!(plans.addr_presence, addr_presence);
        assert_eq!(plans.addr_tls_shapes, addr_shapes);
        assert_eq!(
            plans.plan_defs.len(),
            plans.plan_defs.by_id.values().map(Vec::len).sum::<usize>()
        );
    }

    #[test]
    fn randomized_indexes_match_full_traversal() {
        let mut plans = NamePlans::with_capacity(12);
        let mut seed = 0x6a09_e667_f3bc_c909_u64;
        let mut next = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 32) as usize
        };
        let hosts = ["a.example", "sub.a.example", "198.51.100.9:443"];
        let areas = ["example", "example.net"];
        let addresses = [
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11)),
            IpAddr::V6("2001:db8::10".parse().unwrap()),
        ];
        let shapes = [SHAPE_MODERN, SHAPE_LEGACY, SHAPE_HTTP, SHAPE_QUIC];
        let families = [4u8, 6u8];

        for step in 0..1500u16 {
            let family = families[next() % families.len()];
            let shape = shapes[next() % shapes.len()];
            let host = hosts[next() % hosts.len()];
            let id = [((next() % 4) + 1) as u8; 16];
            let payload = ((step % 3) + 1) as u8;
            let tls_records = tls_plan_records_with_payload(id, payload);
            let quic_records = quic_plan_records(id);
            let http_records = http_plan_records(id);
            let records = match shape {
                SHAPE_QUIC => &quic_records,
                SHAPE_HTTP => &http_records,
                _ => &tls_records,
            };
            let operation = next() % 11;
            match operation {
                0 | 1 => {
                    let _ = plans.handle(&set_name_with_records(host, shape, family, records));
                }
                2 => {
                    let _ = plans.handle(&delete_name_frame(host, shape, family));
                }
                3 => {
                    let suffix = areas[next() % areas.len()];
                    let area_shape = if next() % 2 == 0 {
                        SHAPE_MODERN
                    } else {
                        SHAPE_QUIC
                    };
                    let area_records = if area_shape == SHAPE_QUIC {
                        &quic_records
                    } else {
                        &tls_records
                    };
                    if let Ok(raw) =
                        control::encode_set_suffix(suffix, area_shape, family, area_records)
                        && let Ok(mut frame) = control::read_frame(&mut std::io::Cursor::new(raw))
                    {
                        let mut body = frame.body.to_vec();
                        body.extend_from_slice(&[0; 16]);
                        frame.body = body.into();
                        let _ = plans.handle(&frame);
                    }
                }
                4 => {
                    let suffix = areas[next() % areas.len()];
                    let area_shape = if next() % 2 == 0 {
                        SHAPE_MODERN
                    } else {
                        SHAPE_QUIC
                    };
                    let transport = if area_shape == SHAPE_QUIC { 17 } else { 6 };
                    if let Ok(raw) =
                        control::encode_delete_suffix(suffix, transport, area_shape, family)
                        && let Ok(frame) = control::read_frame(&mut std::io::Cursor::new(raw))
                    {
                        let _ = plans.handle(&frame);
                    }
                }
                5 => {
                    let address = addresses[next() % addresses.len()];
                    let addr_shape = match next() % 3 {
                        0 => SHAPE_QUIC,
                        1 => SHAPE_HTTP,
                        _ => SHAPE_MODERN,
                    };
                    let addr_records = match addr_shape {
                        SHAPE_QUIC => &quic_records,
                        SHAPE_HTTP => &http_records,
                        _ => &tls_records,
                    };
                    if let Ok(raw) = encode_set_addr(address, addr_shape, addr_records)
                        && let Ok(frame) = control::read_frame(&mut std::io::Cursor::new(raw))
                    {
                        let _ = plans.handle(&frame);
                    }
                }
                6 => {
                    let address = addresses[next() % addresses.len()];
                    let addr_shape = match next() % 3 {
                        0 => SHAPE_QUIC,
                        1 => SHAPE_HTTP,
                        _ => SHAPE_MODERN,
                    };
                    if let Ok(raw) = encode_delete_addr(address, addr_shape)
                        && let Ok(frame) = control::read_frame(&mut std::io::Cursor::new(raw))
                    {
                        let _ = plans.handle(&frame);
                    }
                }
                7 => {
                    let probe_shape = if next() % 3 == 0 {
                        SHAPE_HTTP
                    } else {
                        SHAPE_MODERN
                    };
                    let probe_host = if probe_shape == SHAPE_HTTP {
                        hosts[next() % 2]
                    } else {
                        let index = next() % hosts.len();
                        hosts[index]
                    };
                    let port = if next() % 2 == 0 { 40_000 } else { 40_001 };
                    let trial = [((step % 250) + 1) as u8; 16];
                    let probe_records = if probe_shape == SHAPE_HTTP {
                        &http_records
                    } else {
                        &tls_records
                    };
                    if let Ok(raw) = control::encode_set_name_probe(
                        probe_host,
                        probe_shape,
                        family,
                        port,
                        probe_records,
                        trial,
                    ) && let Ok(frame) = control::read_frame(&mut std::io::Cursor::new(raw))
                    {
                        let _ = plans.handle(&frame);
                    }
                }
                8 => {
                    let source = SocketAddr::new(addresses[0], 41000 + (next() % 4) as u16);
                    let destination = SocketAddr::new(addresses[0], 30_000 + (next() % 3) as u16);
                    let trial = [((step % 250) + 1) as u8; 16];
                    if let Ok(raw) = control::encode_set_addr_probe(
                        source,
                        destination,
                        60_000,
                        &quic_records,
                        trial,
                    ) && let Ok(frame) = control::read_frame(&mut std::io::Cursor::new(raw))
                    {
                        let _ = plans.handle(&frame);
                    }
                }
                9 => {
                    if next() % 4 == 0 {
                        plans.clear_probes();
                    }
                }
                _ => {
                    if next() % 3 == 0 {
                        plans.prune_expired_probes(Instant::now() + Duration::from_secs(1_000_000));
                    }
                }
            }
            assert_eq!(plans.tls_candidate_total, {
                let mut expected = [0u32; 2];
                for (key, entry) in &plans.plans {
                    if let Some(slot) = NamePlans::family_slot(key.family)
                        && NamePlans::tls_plan_candidate(key, entry)
                    {
                        expected[slot] += 1;
                    }
                }
                for (key, entry) in &plans.suffix_plans {
                    if let Some(slot) = NamePlans::family_slot(key.family)
                        && NamePlans::tls_suffix_candidate(key, entry)
                    {
                        expected[slot] += 1;
                    }
                }
                for (key, entry) in &plans.addr_plans {
                    if let Some(slot) = NamePlans::family_slot(key.address.family())
                        && NamePlans::tls_addr_candidate(key.shape, &entry.plan)
                    {
                        expected[slot] += 1;
                    }
                }
                for (key, probe) in &plans.probes {
                    if NamePlans::probe_tls_stream(key, probe)
                        && let Some(slot) = NamePlans::family_slot(key.name.family)
                        && !key.name.host.starts_with('@')
                    {
                        expected[slot] += 1;
                    }
                }
                expected
            });
            assert_candidate_indexes(&plans);
        }
        let _ = plans.handle(&Frame {
            kind: COMMAND_CLEAR,
            body: Bytes::new(),
        });
        assert_candidate_indexes(&plans);
        assert!(plans.plan_defs.is_empty());
    }

    #[test]
    fn candidate_counters_and_probe_cache_release_entries() {
        let mut plans = NamePlans::default();
        let key = NamePlanKey {
            host: "hold.example".into(),
            family: 4,
            shape: SHAPE_MODERN,
            scope: Default::default(),
        };
        plans.insert_plan_entry(
            key.clone(),
            InstalledPlan {
                dns_query_len: 0,
                plan: Arc::new(stream_input_tls_plan()),
                generation: 1,
                last_used: std::cell::Cell::new(0),
            },
        );
        assert!(plans.has_tls_candidate(4));
        assert!(!plans.has_tls_candidate(6));
        plans.remove_plan_key(&key);
        assert!(!plans.has_tls_candidate(4));

        let address = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 31));
        let command = encode_set_addr(address, SHAPE_QUIC, &quic_plan_records([0x66; 16])).unwrap();
        let frame = control::read_frame(&mut std::io::Cursor::new(command)).unwrap();
        assert!(plans.handle(&frame).ok);
        assert!(plans.has_quic_candidate(4));
        assert!(!plans.has_quic_candidate(6));
        let delete = encode_delete_addr(address, SHAPE_QUIC).unwrap();
        let frame = control::read_frame(&mut std::io::Cursor::new(delete)).unwrap();
        assert!(plans.handle(&frame).ok);
        assert!(!plans.has_quic_candidate(4));

        let endpoint = "198.51.100.2:443".parse::<std::net::SocketAddr>().unwrap();
        assert!(
            plans
                .handle(&endpoint_tls_probe_frame(
                    &endpoint.to_string(),
                    4,
                    40_000,
                    [0x41; 16],
                    [0x42; 16],
                ))
                .ok
        );
        assert_eq!(plans.plan_defs.len(), 1);
        plans.clear_probes();
        assert!(plans.plan_defs.is_empty());
        assert!(!plans.has_tls_candidate(4));
    }

    #[test]
    fn full_name_table_of_2048_evicts_only_least_recent() {
        let mut plans = NamePlans::with_capacity(super::MAX_NAME_PLANS);
        let records = tls_plan_records([0x7C; 16]);
        for index in 0..super::MAX_NAME_PLANS {
            let host = format!("n{index}.example");
            let ack = plans.handle(&set_name_with_records(&host, SHAPE_MODERN, 4, &records));
            assert!(ack.ok, "index={index} reason={}", ack.reason);
        }
        assert_eq!(plans.r2o_plan_count(), super::MAX_NAME_PLANS);
        assert_eq!(plans.plan_defs.len(), 1);
        assert!(plans.find_exact(b"n0.example", 4, SHAPE_MODERN).is_some());
        let ack = plans.handle(&set_name_with_records(
            "overflow.example",
            SHAPE_MODERN,
            4,
            &records,
        ));
        assert!(ack.ok);
        assert_eq!(plans.r2o_plan_count(), super::MAX_NAME_PLANS);
        assert_eq!(plans.plan_defs.len(), 1);
        let has = |host: &str| {
            plans.plans.contains_key(&NamePlanKey {
                host: host.into(),
                family: 4,
                shape: SHAPE_MODERN,
                scope: Default::default(),
            })
        };
        assert!(has("n0.example"));
        assert!(!has("n1.example"));
        assert!(has("overflow.example"));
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
            body: body.into(),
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
            body: (vec![0]).into(),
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
        let source = set_name("example.test");
        let prefix_len = 1 + "example.test".len() + 2;
        let mut body = source.body.to_vec();
        body.truncate(prefix_len);
        body.extend_from_slice(&plan_header(0, 4));
        body.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        body.extend_from_slice(&[0; 16]);
        body.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x06, 0x01]);
        body.extend_from_slice(&[0x00, 0x10, 0x00, 0x06, 0x00, 0x01, b'F', b'A', b'K', b'E']);
        body.extend_from_slice(&[0x01, 0x01, 0x00, 0x0a, 0x00, 0x01, 0, 0, 1, 0, 0, 0, 0, 0]);
        let frame = Frame {
            kind: source.kind,
            body: body.into(),
        };
        let plan = Plan::parse_wire(&frame.body[prefix_len..]).unwrap();

        plans.r2o_set_send_maxlen(1);
        assert!(!plans.handle(&frame).ok);
        plans.r2o_set_send_maxlen(1500);
        let ack = plans.handle(&frame);
        assert!(ack.ok, "reason={} max_emit={}", ack.reason, plan.max_emit());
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
        // POISON: id=1, ttl=64, флаги=POISON_IPID_ZERO, seq_shift=0.
        body.extend_from_slice(&[0x00, 0x11, 0x00, 0x08, 0x00, 0x01, 0x40, 0x04]);
        body.extend_from_slice(&[0, 0, 0, 0]);

        let mut plans = NamePlans::default();
        let ack = plans.handle(&Frame {
            kind: COMMAND_SET_NAME,
            body: body.into(),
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
                body: body.into(),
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

        let mut body = delete.body.to_vec();
        body[5] = 1;
        body.extend_from_slice(&tls_plan_records([0x53; 16]));
        let malformed = Frame {
            kind: COMMAND_SET_ADDR,
            body: body.into(),
        };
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

        let source = set_name("example.test");
        let mut body = source.body.to_vec();
        body[1 + b"example.test".len()] = SHAPE_LEGACY;
        let mismatched_name = Frame {
            kind: source.kind,
            body: body.into(),
        };
        assert!(plans.handle(&mismatched_name).ok);
        assert!(plans.select(&tcp_tls_packet("example.test")).is_none());
        assert!(plans.select(&tcp_tls_packet("other.test")).is_some());
    }

    #[test]
    fn дедушкина_именная_привязка_совпадает_с_любой_tls_формой() {
        let mut plans = NamePlans::default();
        let source = set_name("example.test");
        let mut body = source.body.to_vec();
        body[1 + b"example.test".len()] = SHAPE_GRANDFATHER;
        let command = Frame {
            kind: source.kind,
            body: body.into(),
        };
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
            body: body.into(),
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
                    body: (nested).into()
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
        assert!(server.observe_client_shape(&shape_body).unwrap().is_none());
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
            body: (no_timestamp.event_body()).into(),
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
            body: (with_timestamp.event_body()).into(),
        };
        assert_eq!(
            control::decode_hello(&hello_frame)
                .unwrap()
                .tcp_has_timestamp,
            Some(true)
        );
        let shape_frame = Frame {
            kind: control::EVENT_CLIENT_SHAPE,
            body: (with_timestamp.shape_event_body().unwrap()).into(),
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
                    body: (suffix_body).into()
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
                    body: (bypass_body.clone()).into()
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
                    body: (bypass_body).into()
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
                    body: (suffix_key).into()
                })
                .ok
        );
        assert!(plans.select(&tcp_tls_packet(name)).is_none());
    }

    #[test]
    fn identified_area_command_requires_its_id() {
        let ack = NamePlans::default().handle(&Frame {
            kind: COMMAND_SET_BYPASS,
            body: (Vec::new()).into(),
        });
        assert!(!ack.ok);
        assert_eq!(ack.reason, control::ACK_BAD_ARGS);
        assert_eq!(ack.area_id, Some([0; 16]));
    }

    #[test]
    fn ctlsrv_command_regression() {
        use std::fmt::Write as _;

        const TLS_PLAN: &[u8] = &[
            b'R', b'2', b'O', b'P', 0, 1, 0, 1, 0, 0, 0, 2, 0x00, 0x02, 0x00, 0x02, 6, 1, 0x01,
            0x00, 0x00, 0x04, 0x00, 0x05, 0x00, 0x00,
        ];
        let host = b"RuTracker.org";
        let mut plans = NamePlans::with_capacity(16);
        let mut output = String::new();
        let mut run = |name: &str, kind: u16, body: Vec<u8>, output: &mut String| {
            let ack = plans.handle(&Frame {
                kind,
                body: body.into(),
            });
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
                body: body.into(),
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
                body: body.into(),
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
                body: body.into(),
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
    fn set_https_command_accepts_an_exact_name_with_a_bounded_ttl() {
        let mut plans = NamePlans::default();
        let mut body = vec![b"example.test".len() as u8];
        body.extend_from_slice(b"example.test");
        body.extend_from_slice(&21_600_u32.to_be_bytes());

        let ack = plans.handle(&Frame {
            kind: 0x0090,
            body: body.into(),
        });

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
                    body: (remove).into(),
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
            body: (long).into(),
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
            body: body.into(),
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
            body: body.into(),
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
            body: (wrong_trial).into(),
        });
        assert!(ack.ok);
        assert_eq!(plans.voice_addr_probes.len(), 1);

        let mut delete = key.to_vec();
        delete.extend_from_slice(&trial_id);
        let ack = plans.handle(&Frame {
            kind: control::COMMAND_DEL_ADDR_PROBE,
            body: (delete).into(),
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
            body: body.into(),
        });
        assert!(ack.ok, "exact voice rejected: {}", ack.reason);
        assert_eq!(plans.addr_probes.len(), 1);

        let mut packet = udp_packet(&request, 3478);
        packet[20..22].copy_from_slice(&50_000_u16.to_be_bytes());
        let selected = plans.select(&packet).expect("exact voice probe");
        assert_eq!(selected.id, [0x32; 16]);
        assert_eq!(selected.binding().unwrap().shape, SHAPE_VOICE);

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
            body: body.into(),
        });
        assert!(ack.ok, "ANY plan rejected: {}", ack.reason);
        assert_eq!(plans.addr_probes.len(), 2);

        let mut any_packet = udp_packet(&request, 3478);
        any_packet[20..22].copy_from_slice(&50_002_u16.to_be_bytes());
        let selected = plans.select(&any_packet).expect("ANY exact probe");
        assert_eq!(selected.id, [0x33; 16]);
        assert_eq!(selected.binding().unwrap().shape, 0);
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
    fn дикий_rtc_план_применяется_только_к_discovery_на_голосовых_и_стримовых_портах() {
        use std::net::{Ipv4Addr, SocketAddrV4};

        let client = Ipv4Addr::new(192, 0, 2, 1);
        let wildcard = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
        let prefix = r2o_core::stun::binding_request([44; 12]);
        let id = Plan::r2o_discord_discovery_plan_id(&prefix);
        let trial_id = [0x74; 16];
        let mut records = plan_header(1, 3);
        records.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        records.extend_from_slice(&id);
        records.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 17, r2o_core::plan::PROTO_VOICE]);
        records.extend_from_slice(&[0x00, 0x10, 0x00, 0x16, 0x00, 0x01]);
        records.extend_from_slice(&prefix);

        let mut plans = NamePlans::default();
        let command =
            encode_set_voice_addr_probe(client, wildcard, 30_000, &records, trial_id).unwrap();
        let frame = control::read_frame(&mut std::io::Cursor::new(command)).unwrap();
        assert!(plans.handle(&frame).ok);

        let mut discovery = [0; 74];
        discovery[..4].copy_from_slice(&[0, 1, 0, 70]);
        discovery[4..8].copy_from_slice(&[1, 2, 3, 4]);
        let stream = udp_packet(&discovery, 19_337);
        for packet in [
            &stream,
            &udp_packet(&discovery, 50_000),
            &udp_packet(&discovery, 50_099),
        ] {
            let applied = plans.applied_event_for_packet(packet, 9).unwrap();
            assert_eq!(applied.plan_id, id);
            assert_eq!(applied.trial_id, trial_id);
            assert_eq!(applied.binding.shape, SHAPE_VOICE);
            assert!(applied.binding.temporary);
        }

        // Обычный STUN, голосовые пакеты вне discovery и чужие порты не
        // получают дикий план.
        let stun = udp_packet(&prefix, 50_000);
        assert!(plans.select(&stun).is_none());
        let mut rtp = [0x80, 0x60, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 3, 4];
        rtp[4..8].copy_from_slice(&[0, 0, 0, 0]);
        assert!(plans.select(&udp_packet(&rtp, 50_000)).is_none());
        assert!(plans.select(&udp_packet(&discovery, 49_999)).is_none());
        assert!(plans.select(&udp_packet(&discovery, 19_345)).is_none());
        let mut other_client = stream.clone();
        other_client[12..16].copy_from_slice(&[192, 0, 2, 99]);
        assert!(plans.select(&other_client).is_none());

        let remove = control::encode_delete_voice_addr_probe(client, wildcard, trial_id).unwrap();
        let frame = control::read_frame(&mut std::io::Cursor::new(remove)).unwrap();
        assert!(plans.handle(&frame).ok);
        assert!(plans.select(&stream).is_none());
        assert!(plans.select(&udp_packet(&discovery, 50_000)).is_none());

        // Дикой может быть только discovery-only привязка.
        let mut ordinary = plan_header(1, 2);
        ordinary.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        ordinary.extend_from_slice(&[0x75; 16]);
        ordinary.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 17, r2o_core::plan::PROTO_VOICE]);
        assert!(
            encode_set_voice_addr_probe(client, wildcard, 30_000, &ordinary, trial_id).is_err()
        );
    }

    #[test]
    fn rtc_discovery_узел_не_удерживается_ранним_tcp_preflight() {
        use std::net::{IpAddr, Ipv4Addr};

        let mut plans = NamePlans::default();
        let frame = set_name("weu.discord.media");
        assert!(plans.handle(&frame).ok);
        let address = r2o_core::addr::Address::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)));
        assert!(!plans.has_early_tcp_candidate(
            Some(b"c-ams20-0396c18c.discord.media"),
            address,
            4,
            50_000,
            443,
        ));
    }

    #[test]
    fn volume_network_switch_enables_only_listed_https_prefixes_and_resets() {
        use std::net::{IpAddr, Ipv4Addr};

        let address = r2o_core::addr::Address::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)));
        let other = r2o_core::addr::Address::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)));
        let mut plans = NamePlans::default();
        assert!(!plans.has_early_tcp_candidate(None, address, 4, 50_000, 443));
        let enable = r2o_core::control::read_frame(&mut std::io::Cursor::new(
            r2o_core::control::encode_set_volume_network_prefixes(&[(
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)),
                24,
            )])
            .unwrap(),
        ))
        .unwrap();
        assert!(plans.handle(&enable).ok);
        assert!(plans.has_early_tcp_candidate(None, address, 4, 50_000, 443));
        assert!(plans.has_early_tcp_candidate(Some(b"unknown.example"), address, 4, 50_000, 443));
        assert!(!plans.has_early_tcp_candidate(None, other, 4, 50_000, 443));
        assert!(!plans.has_early_tcp_candidate(None, address, 4, 50_000, 80));
        assert!(!plans.has_early_tcp_candidate(None, address, 6, 50_000, 443));
        assert!(!plans.has_early_tcp_candidate(
            Some(b"c-ams20-0396c18c.discord.media"),
            address,
            4,
            50_000,
            443,
        ));
        let disable = r2o_core::control::read_frame(&mut std::io::Cursor::new(
            r2o_core::control::encode_set_volume_network_prefixes(&[]).unwrap(),
        ))
        .unwrap();
        assert!(plans.handle(&disable).ok);
        assert!(!plans.has_early_tcp_candidate(None, address, 4, 50_000, 443));

        assert!(plans.handle(&enable).ok);
        let clear = Frame {
            kind: COMMAND_CLEAR,
            body: Bytes::new(),
        };
        assert!(plans.handle(&clear).ok);
        assert!(!plans.has_early_tcp_candidate(None, address, 4, 50_000, 443));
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
        plans.set_domain_exclusions(r2o_core::cidr::Cidrs::user("example.com").unwrap().domains);
        assert!(plans.select(&packet).is_none());
        assert!(
            plans
                .select_with_quic_host(&packet, Some(b"example.com"))
                .is_none()
        );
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
            body: body.into(),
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
            body: (body.clone()).into(),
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
            body: body.into(),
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
            body: body.into(),
        });
        let binding = set_ack.binding_context.expect("HTTP binding context");
        let installed_revision = plans.revision();
        let key = NamePlanKey {
            host: host.to_owned().into(),
            family: 4,
            shape: SHAPE_HTTP,
            scope: Default::default(),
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
                    host: ip_only.into(),
                    family,
                    shape: SHAPE_MODERN,
                    scope: Default::default(),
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
            body: body.into(),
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
                    body: (delete_body).into(),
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
                    body: (permanent_body).into()
                })
                .ok
        );
        assert!(
            plans
                .handle(&Frame {
                    kind: COMMAND_SET_NAME_PROBE,
                    body: (probe_body).into()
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
    fn прямой_https_отключает_только_стартовую_пробу_точного_профиля() {
        use std::net::SocketAddr;

        let endpoint: SocketAddr = "198.51.100.2:443".parse().unwrap();
        let candidate = [0x71; 16];
        let named = [0x73; 16];
        let mut records = tls_plan_records(candidate);
        records[6..8].copy_from_slice(&5_u16.to_be_bytes());
        records[10..12].copy_from_slice(&4_u16.to_be_bytes());
        records.extend_from_slice(&[1, 9, 0, 1, 1, 1, 10, 0, 0]);
        let cmd = control::encode_set_name_probe(
            &endpoint.to_string(),
            0,
            4,
            50_000,
            &records,
            [0x72; 16],
        )
        .unwrap();
        let mut plans = NamePlans::default();
        assert!(
            plans
                .handle(&control::read_frame(&mut std::io::Cursor::new(cmd)).unwrap())
                .ok
        );
        let packet = tcp_tls_packet("healthy.example");
        let neighbor = tcp_tls_packet("neighbor.example");
        let other_profile = tcp_tls_packet_with_ech("healthy.example", true);
        let shape = plans.r2o_observed_tcp_shape(&packet, false).unwrap();
        assert_eq!(shape, control::SHAPE_MODERN_NO_TS);
        assert_eq!(plans.select(&packet).map(|plan| plan.id), Some(candidate));

        let cmd = control::encode_set_initial_https_direct(
            "healthy.example",
            endpoint,
            shape,
            Duration::from_secs(30),
        )
        .unwrap();
        let frame = control::read_frame(&mut std::io::Cursor::new(cmd)).unwrap();
        let body = frame.body.to_vec();
        let mut extended_body = frame.body.to_vec();
        extended_body.extend_from_slice(&[1; 16]);
        let frame = Frame {
            kind: frame.kind,
            body: extended_body.into(),
        };
        assert!(plans.handle(&frame).ok);
        assert!(plans.select(&packet).is_none());
        assert_eq!(plans.select(&neighbor).map(|plan| plan.id), Some(candidate));
        assert_eq!(
            plans.select(&other_profile).map(|plan| plan.id),
            Some(candidate)
        );
        assert_eq!(
            plans
                .select_with_quic_host_at_hook_probe(&packet, None, None, true)
                .map(|plan| plan.id),
            Some(candidate),
        );
        assert!(!plans.skip_initial_https(
            "198.51.100.3".parse().unwrap(),
            b"healthy.example",
            shape,
            Instant::now()
        ));
        assert!(
            plans
                .handle(&set_name_shape("healthy.example", SHAPE_MODERN, named))
                .ok
        );
        assert_eq!(plans.select(&packet).map(|plan| plan.id), Some(named));

        let mut expired = NamePlans::default();
        assert!(
            expired
                .set_initial_https_direct(
                    &body,
                    "healthy.example".len(),
                    Instant::now() - Duration::from_secs(31)
                )
                .0
        );
        assert!(!expired.skip_initial_https(
            endpoint.ip(),
            b"healthy.example",
            shape,
            Instant::now()
        ));
        let ipv6: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let cmd = control::encode_set_initial_https_direct(
            "healthy.example",
            ipv6,
            shape,
            Duration::from_secs(30),
        )
        .unwrap();
        let frame = control::read_frame(&mut std::io::Cursor::new(cmd)).unwrap();
        let mut body = frame.body.to_vec();
        body.extend_from_slice(&[2; 16]);
        let frame = Frame {
            kind: frame.kind,
            body: body.into(),
        };
        assert!(plans.handle(&frame).ok);
        assert!(plans.skip_initial_https(ipv6.ip(), b"healthy.example", shape, Instant::now()));
        plans.clear_probes();
        assert!(!plans.skip_initial_https(ipv6.ip(), b"healthy.example", shape, Instant::now()));
    }

    #[test]
    fn alternate_syn_probe_requires_discord_rtc_and_yields_to_a_named_plan() {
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
        assert_eq!(
            plans
                .select(&packet("test-voice.discord.media", false))
                .map(|plan| plan.id),
            Some(candidate)
        );
        assert!(plans.select(&packet("example.test", true)).is_none());
        assert!(plans.select(&packet("example.test", false)).is_none());
        assert!(plans.select(&packet("", true)).is_none());
        assert!(plans.select(&packet("", false)).is_none());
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
        plans.insert_plan_entry(
            NamePlanKey {
                host: "permanent.example".into(),
                family: 4,
                shape: SHAPE_HTTP,
                scope: Default::default(),
            },
            InstalledPlan {
                dns_query_len: 0,
                plan: Arc::new(Plan::default()),
                generation: 1,
                last_used: std::cell::Cell::new(0),
            },
        );
        assert!(plans.has_http_candidate(4, 0));
        assert!(!plans.has_http_candidate(4, 40_000));

        plans.insert_probe_entry(
            NameProbeKey {
                name: NamePlanKey {
                    host: "probe.example".into(),
                    family: 4,
                    shape: SHAPE_HTTP,
                    scope: Default::default(),
                },
                source_port: 40_000,
            },
            ProbePlan {
                plan: Arc::new(Plan::default()),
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
            body: body.into(),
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
                scope: Default::default(),
            },
            source_port: 40_000,
        };
        plans.insert_probe_entry(
            key.clone(),
            ProbePlan {
                plan: Arc::new(Plan::default()),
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
        let command = Frame {
            kind: COMMAND_DEL_NAME_PROBE,
            body: body.into(),
        };
        let old = plans.handle(&command);
        assert_eq!(old.trial_id, Some([1; 16]));
        assert!(old.ok);
        assert_eq!(plans.probes[&key].trial_id, [2; 16]);

        let trial_offset = command.body.len() - 16;
        let mut body = command.body.to_vec();
        body[trial_offset..].fill(2);
        let command = Frame {
            kind: command.kind,
            body: body.into(),
        };
        let current = plans.handle(&command);
        assert_eq!(current.trial_id, Some([2; 16]));
        assert!(current.ok);
        assert!(!plans.probes.contains_key(&key));
    }

    #[test]
    fn plan_count_excludes_name_probes() {
        let mut plans = NamePlans::default();
        plans.insert_probe_entry(
            NameProbeKey {
                name: NamePlanKey {
                    host: "probe.example".into(),
                    family: 4,
                    shape: SHAPE_MODERN,
                    scope: Default::default(),
                },
                source_port: 40_000,
            },
            ProbePlan {
                plan: Arc::new(Plan::default()),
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
        plans.addr_probes.insert(
            [0x11; control::KEY_LEN],
            AddrProbePlan {
                plan: Arc::new(Plan::default()),
                trial_id: [0x21; 16],
                generation: 1,
                expires: now - Duration::from_millis(1),
                dns: None,
            },
        );
        plans.addr_probes.insert(
            [0x12; control::KEY_LEN],
            AddrProbePlan {
                plan: Arc::new(Plan::default()),
                trial_id: [0x22; 16],
                generation: 2,
                expires: now + Duration::from_secs(1),
                dns: None,
            },
        );
        plans.voice_addr_probes.insert(
            VoiceProbeKey {
                client: Ipv4Addr::new(192, 0, 2, 1),
                server: Ipv4Addr::new(198, 51, 100, 2),
                server_port: 443,
            },
            VoiceProbePlan {
                plan: Arc::new(Plan::default()),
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
    fn probe_count_counts_addr_and_voice_probes() {
        let now = std::time::Instant::now();
        let mut plans = NamePlans::default();
        plans.addr_probes.insert(
            [0x11; control::KEY_LEN],
            AddrProbePlan {
                plan: Arc::new(Plan::default()),
                trial_id: [0x21; 16],
                generation: 1,
                expires: now,
                dns: None,
            },
        );
        plans.voice_addr_probes.insert(
            VoiceProbeKey {
                client: Ipv4Addr::new(192, 0, 2, 1),
                server: Ipv4Addr::new(198, 51, 100, 2),
                server_port: 443,
            },
            VoiceProbePlan {
                plan: Arc::new(Plan::default()),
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
                    body: (deny_body).into(),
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

    #[test]
    fn массовое_удаление_quic_deny_подрезает_кучу_вытеснения() {
        let mut plans = NamePlans::with_capacity(2048);
        let records = quic_deny_plan_records([0x44; 16]);
        for index in 0..1000_u32 {
            let host = format!("deny-{index:04}.test");
            let mut body = vec![host.len() as u8];
            body.extend_from_slice(host.as_bytes());
            body.extend_from_slice(&[SHAPE_QUIC, 4]);
            body.extend_from_slice(&records);
            let ack = plans.handle(&Frame {
                kind: COMMAND_SET_NAME,
                body: body.into(),
            });
            assert!(ack.ok, "установка {index} отклонена: {}", ack.reason);
        }
        assert_eq!(plans.r2o_plan_count(), 1000);
        assert!(plans.exact_lru.len() >= 1000);

        plans.clear_probes();

        assert_eq!(plans.r2o_plan_count(), 0);
        assert!(plans.exact_lru.len() <= plans.exact_usage().saturating_mul(4).saturating_add(256));
        assert!(plans.exact_lru.is_empty());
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
            body: body.into(),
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
            body: body.into(),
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
            body: body.into(),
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

        // C `r2o_ctl_event` при нехватке места теряет кадр целиком и
        // увеличивает dropped, но не sent.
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
        assert_eq!(frames[0].body.as_ref(), &0u16.to_be_bytes()[..]);
        assert_eq!(frames[299].body.as_ref(), &299u16.to_be_bytes()[..]);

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
    fn canonical_name_cow_matches_legacy_normalization_rules() {
        use std::borrow::Cow;
        assert_eq!(
            super::canonical_name(b"Example.TEST."),
            Some("example.test".to_owned())
        );
        assert_eq!(
            super::canonical_name(b"a-b.example"),
            Some("a-b.example".to_owned())
        );
        assert_eq!(super::canonical_name(b"a-.example"), None);
        assert_eq!(super::canonical_name(b"-a.example"), None);
        assert_eq!(super::canonical_name(b"a..example"), None);
        assert_eq!(super::canonical_name(b"123.456"), None);
        assert_eq!(super::canonical_name(b"localhost"), None);
        assert_eq!(super::canonical_name(b"a."), None);
        assert_eq!(super::canonical_name(&[b'a'; 64]), None);
        assert!(matches!(
            super::canonical_name_cow(b"already.example"),
            Some(Cow::Borrowed("already.example"))
        ));
        assert!(matches!(
            super::canonical_name_cow(b"Upper.Example"),
            Some(Cow::Owned(value)) if value == "upper.example"
        ));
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
            let frame = r2o_core::control::read_frame(&mut std::io::Cursor::new(bytes)).unwrap();
            // R2O-контроллер оборачивает area-команды `control_frame_with_area_id`.
            let mut body = frame.body.to_vec();
            body.extend_from_slice(&[0; 16]);
            let frame = Frame {
                kind: frame.kind,
                body: body.into(),
            };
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
            let frame = r2o_core::control::read_frame(&mut std::io::Cursor::new(bytes)).unwrap();
            let mut body = frame.body.to_vec();
            body.extend_from_slice(&[0; 16]);
            let frame = Frame {
                kind: frame.kind,
                body: body.into(),
            };
            assert!(
                !NamePlans::default().handle(&frame).ok,
                "suffix {name} должен быть отвергнут"
            );
        }

        let bytes =
            r2o_core::control::encode_set_bypass("12345", 6, r2o_core::control::SHAPE_MODERN, 4)
                .unwrap();
        let frame = r2o_core::control::read_frame(&mut std::io::Cursor::new(bytes)).unwrap();
        let mut body = frame.body.to_vec();
        body.extend_from_slice(&[0; 16]);
        let frame = Frame {
            kind: frame.kind,
            body: body.into(),
        };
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
            plans.insert_addr_entry(
                super::AddrPlanKey {
                    address,
                    shape,
                    port: 0,
                },
                InstalledPlan {
                    dns_query_len: 0,
                    plan: Arc::new(Plan::default()),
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
    fn find_addr_modern_shape_for_ech_covers_no_ts_and_ts() {
        let address = super::Address::new(super::IpAddr::V4(super::Ipv4Addr::new(198, 51, 100, 2)));
        let mut plans = NamePlans::default();
        for shape in [
            r2o_core::control::SHAPE_MODERN_NO_TS,
            r2o_core::control::SHAPE_MODERN_TS,
        ] {
            plans.insert_addr_entry(
                super::AddrPlanKey {
                    address,
                    shape,
                    port: 0,
                },
                InstalledPlan {
                    dns_query_len: 0,
                    plan: Arc::new(Plan::default()),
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
                body: body.into(),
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

    fn stream_input_tls_plan() -> Plan {
        let mut bytes = plan_header(5, 4);
        bytes.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        bytes.extend_from_slice(&[0; 16]);
        bytes.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x06, 0x01]);
        bytes.extend_from_slice(&[
            0x01, 0x09, 0x00, 0x01, 0x01, // wire detect-tcp-v1
            0x01, 0x06, 0x00, 0x0c, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
        ]);
        Plan::parse_wire(&bytes).unwrap()
    }

    #[test]
    fn scoped_stream_candidate_is_exact_after_replace_delete_and_clear() {
        use r2o_core::{addr::Address, control::*};
        let host = "stream-scope.example.com";
        let endpoint: std::net::SocketAddr = "198.51.100.55:443".parse().unwrap();
        let address = Address::new(endpoint.ip());
        let mut plans = NamePlans::default();
        let apply = |plans: &mut NamePlans, bytes: Vec<u8>| {
            let frame = read_frame(&mut std::io::Cursor::new(bytes)).unwrap();
            assert!(plans.handle(&frame).ok);
        };
        let candidate = |plans: &NamePlans, port| {
            plans.has_tls_candidate_target_endpoint(
                Some(host.as_bytes()),
                Some(address),
                4,
                50001,
                port,
            )
        };
        let set = |wire: &[u8]| {
            encode_set_name_scoped(host, SHAPE_MODERN_TS, 4, endpoint, 2, 7, wire).unwrap()
        };
        apply(
            &mut plans,
            encode_set_network_scope(endpoint, SHAPE_MODERN_TS, 7).unwrap(),
        );
        apply(&mut plans, set(&tls_plan_records([1; 16])));
        assert!(!candidate(&plans, 443));
        apply(&mut plans, set(&stream_input_tls_records([2; 16])));
        assert!(candidate(&plans, 443));
        assert!(!candidate(&plans, 8443));
        apply(
            &mut plans,
            encode_delete_name_scoped(host, 6, SHAPE_MODERN_TS, 4, endpoint, 2, 7).unwrap(),
        );
        assert!(!candidate(&plans, 443));
        apply(&mut plans, set(&stream_input_tls_records([3; 16])));
        assert!(candidate(&plans, 443));
        apply(&mut plans, encode_frame(COMMAND_CLEAR, &[]).unwrap());
        assert!(!candidate(&plans, 443));
    }

    #[test]
    fn tls_candidate_target_filters_name_suffix_bypass_and_addr() {
        let plan = stream_input_tls_plan();
        let mut plans = NamePlans::default();
        plans.insert_plan_entry(
            NamePlanKey {
                host: "hold.example".into(),
                family: 4,
                shape: r2o_core::control::SHAPE_MODERN,
                scope: Default::default(),
            },
            InstalledPlan {
                dns_query_len: 0,
                plan: Arc::new(plan.clone()),
                generation: 1,
                last_used: std::cell::Cell::new(0),
            },
        );
        assert!(plans.has_tls_candidate_target(Some(b"hold.example"), None, 4, 0));
        assert!(!plans.has_tls_candidate_target(Some(b"other.example"), None, 4, 0));

        plans.insert_suffix_entry(
            super::SuffixPlanKey {
                suffix: "hold.example".into(),
                transport: 6,
                family: 4,
                shape: r2o_core::control::SHAPE_MODERN,
            },
            InstalledPlan {
                dns_query_len: 0,
                plan: Arc::new(plan.clone()),
                generation: 2,
                last_used: std::cell::Cell::new(0),
            },
        );
        assert!(plans.has_tls_candidate_target(Some(b"sub.hold.example"), None, 4, 0));
        plans.domain_bypasses.insert(super::DomainBypassKey {
            name: "sub.hold.example".into(),
            transport: 6,
            family: 4,
            shape: r2o_core::control::SHAPE_MODERN,
            scope: Default::default(),
        });
        assert!(!plans.has_tls_candidate_target(Some(b"sub.hold.example"), None, 4, 0));

        let address =
            super::Address::new(super::IpAddr::V4(super::Ipv4Addr::new(198, 51, 100, 24)));
        plans.insert_addr_entry(
            super::AddrPlanKey {
                address,
                shape: r2o_core::control::SHAPE_MODERN,
                port: 0,
            },
            InstalledPlan {
                dns_query_len: 0,
                plan: Arc::new(plan),
                generation: 3,
                last_used: std::cell::Cell::new(0),
            },
        );
        assert!(plans.has_tls_candidate_target(None, Some(address), 4, 0));
    }

    #[test]
    fn set_bypass_overrides_exact_name_plan_and_keeps_profiles_separate() {
        let mut plans = NamePlans::default();
        assert!(
            plans
                .handle(&set_name_shape("direct.example", SHAPE_MODERN, [0x51; 16],))
                .ok
        );
        assert!(
            plans
                .handle(&set_name_shape("profile.example", SHAPE_MODERN, [0x52; 16],))
                .ok
        );
        assert!(
            plans
                .handle(&set_name_shape("ech.example", SHAPE_ECH_TCP, [0x53; 16],))
                .ok
        );
        assert_eq!(
            plans
                .select(&tcp_tls_packet("direct.example"))
                .map(|plan| plan.id),
            Some([0x51; 16])
        );

        fn bypass_frame(host: &str, transport: u8, shape: u8, family: u8) -> Frame {
            let mut body = vec![host.len() as u8];
            body.extend_from_slice(host.as_bytes());
            body.extend_from_slice(&[transport, shape, family]);
            // Команды области каталога несут 16-байтовый area_id.
            body.extend_from_slice(&[0xA6; 16]);
            Frame {
                kind: COMMAND_SET_BYPASS,
                body: body.into(),
            }
        }
        assert!(
            plans
                .handle(&bypass_frame(
                    "direct.example",
                    6,
                    r2o_core::control::SHAPE_MODERN_NO_TS,
                    4
                ))
                .ok
        );
        // Точный именной план больше не выбирается, и ранний SYN не удерживается.
        assert!(plans.select(&tcp_tls_packet("direct.example")).is_none());
        assert!(!plans.has_tls_candidate_target(Some(b"direct.example"), None, 4, 0));
        let address =
            super::Address::new(super::IpAddr::V4(super::Ipv4Addr::new(198, 51, 100, 25)));
        assert!(!plans.has_early_tcp_candidate(Some(b"direct.example"), address, 4, 50000, 443));

        // Профиль TS и базовый MODERN не смешиваются: bypass только для
        // MODERN_TS не снимает план с потока без timestamp.
        let no_ts = tcp_tls_packet("profile.example");
        let with_ts =
            tcp_tls_packet_with_options("profile.example", &[1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0]);
        assert!(
            plans
                .handle(&bypass_frame(
                    "profile.example",
                    6,
                    r2o_core::control::SHAPE_MODERN_TS,
                    4
                ))
                .ok
        );
        assert!(plans.select(&with_ts).is_none());
        assert_eq!(
            plans.select(&no_ts).map(|plan| plan.id),
            Some([0x52; 16]),
            "чужой TCP-профиль не наследует прямой проход"
        );

        // Базовая форма без профиля не переносится на контекст 8–13:
        // bypass MODERN не снимает план MODERN_NO_TS и наоборот.
        assert!(
            plans
                .handle(&set_name_shape(
                    "base-profile.example",
                    SHAPE_MODERN,
                    [0x54; 16]
                ))
                .ok
        );
        assert_eq!(
            plans
                .select(&tcp_tls_packet("base-profile.example"))
                .map(|plan| plan.id),
            Some([0x54; 16])
        );
        assert!(
            plans
                .handle(&bypass_frame("base-profile.example", 6, SHAPE_MODERN, 4))
                .ok
        );
        assert_eq!(
            plans
                .select(&tcp_tls_packet("base-profile.example"))
                .map(|plan| plan.id),
            Some([0x54; 16]),
            "базовый bypass без профиля не снимает план с известного профиля"
        );

        // ECH-поток защищён bypass обычного TLS 1.3 того же TCP-профиля.
        assert!(
            plans
                .select(&tcp_tls_packet_with_ech("ech.example", true))
                .is_some()
        );
        assert!(
            plans
                .handle(&bypass_frame(
                    "ech.example",
                    6,
                    r2o_core::control::SHAPE_MODERN_NO_TS,
                    4
                ))
                .ok
        );
        assert!(
            plans
                .select(&tcp_tls_packet_with_ech("ech.example", true))
                .is_none()
        );

        // QUIC bypass матчится только в своём транспорте/форме.
        assert!(
            plans
                .handle(&bypass_frame("quic.example", 17, SHAPE_QUIC, 4))
                .ok
        );
        assert!(plans.name_is_bypassed_for_shape("quic.example", 4, SHAPE_QUIC, 17));
        assert!(!plans.name_is_bypassed_for_shape("quic.example", 4, SHAPE_MODERN, 6));
        // Неизвестная форма (0) и другое имя не наследуют чужой bypass.
        assert!(plans.name_is_bypassed_for_shape("quic.example", 4, 0, 17));
        assert!(!plans.name_is_bypassed_for_shape("other.example", 4, 0, 6));
        assert!(!plans.name_is_bypassed_for_shape("other.example", 4, 0, 17));
    }

    #[test]
    fn controller_probe_ignores_catalog_name_plan_but_uses_name_probe() {
        let mut plans = NamePlans::default();
        assert!(
            plans
                .handle(&set_name_shape(
                    "controller.example",
                    SHAPE_MODERN,
                    [0x61; 16]
                ))
                .ok
        );
        let packet = tcp_tls_packet("controller.example");
        assert_eq!(plans.select(&packet).map(|plan| plan.id), Some([0x61; 16]));
        assert!(
            plans
                .select_with_quic_host_at_hook_probe(&packet, None, None, true)
                .is_none(),
            "прямой зонд контроллера не должен получать постоянный план каталога"
        );
        let records = tls_plan_records([0x62; 16]);
        let command = r2o_core::control::encode_set_name_probe(
            "controller.example",
            SHAPE_MODERN,
            4,
            50_000,
            &records,
            [0x63; 16],
        )
        .unwrap();
        let frame = r2o_core::control::read_frame(&mut std::io::Cursor::new(command)).unwrap();
        assert!(plans.handle(&frame).ok);
        assert_eq!(
            plans
                .select_with_quic_host_at_hook_probe(&packet, None, None, true)
                .map(|plan| plan.id),
            Some([0x62; 16]),
            "вооружённая проба контроллера по-прежнему применяется"
        );
        assert_eq!(plans.select(&packet).map(|plan| plan.id), Some([0x62; 16]));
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
            plans.insert_addr_entry(
                super::AddrPlanKey {
                    address,
                    shape,
                    port: 0,
                },
                InstalledPlan {
                    dns_query_len: 0,
                    plan: Arc::new(stream_input_tls_plan()),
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
        plans.insert_plan_entry(
            NamePlanKey {
                host: "any.example".into(),
                family: 4,
                shape: 0,
                scope: Default::default(),
            },
            InstalledPlan {
                dns_query_len: 0,
                plan: Arc::new(Plan::default()),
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
        plans.insert_plan_entry(
            NamePlanKey {
                host: "entry.example".into(),
                family: 4,
                shape: SHAPE_LEGACY,
                scope: Default::default(),
            },
            InstalledPlan {
                dns_query_len: 0,
                plan: Arc::new(Plan {
                    id: [0xE1; 16],
                    ..Plan::default()
                }),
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

        plans.insert_probe_entry(
            NameProbeKey {
                name: NamePlanKey {
                    host: "probe.example".into(),
                    family: 4,
                    shape: SHAPE_MODERN,
                    scope: Default::default(),
                },
                source_port: 40_000,
            },
            ProbePlan {
                plan: Arc::new(Plan {
                    id: [0xE2; 16],
                    ..Plan::default()
                }),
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

        plans.insert_plan_entry(
            NamePlanKey {
                host: "v6.example".into(),
                family: 6,
                shape: SHAPE_QUIC,
                scope: Default::default(),
            },
            InstalledPlan {
                dns_query_len: 0,
                plan: Arc::new(Plan {
                    id: [0xE3; 16],
                    ..Plan::default()
                }),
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
        plans.insert_plan_entry(
            NamePlanKey {
                host: "cross.example".into(),
                family: 4,
                shape: SHAPE_MODERN,
                scope: Default::default(),
            },
            InstalledPlan {
                dns_query_len: 0,
                plan: Arc::new(Plan {
                    id: [0xE4; 16],
                    ..Plan::default()
                }),
                generation: 4,
                last_used: std::cell::Cell::new(0),
            },
        );
        plans.insert_addr_entry(
            super::AddrPlanKey {
                address,
                shape: SHAPE_QUIC,
                port: 0,
            },
            InstalledPlan {
                dns_query_len: 0,
                plan: Arc::new(Plan {
                    id: [0xE5; 16],
                    ..Plan::default()
                }),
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
        plans.insert_plan_entry(
            NamePlanKey {
                host: "voice.example".into(),
                family: 4,
                shape: r2o_core::control::SHAPE_MODERN,
                scope: Default::default(),
            },
            InstalledPlan {
                dns_query_len: 0,
                plan: Arc::new(Plan::default()),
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
        plans.insert_addr_entry(
            super::AddrPlanKey {
                address,
                shape: r2o_core::control::SHAPE_MODERN,
                port: 0,
            },
            InstalledPlan {
                dns_query_len: 0,
                plan: Arc::new(Plan::default()),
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
        udp_name.insert_plan_entry(
            NamePlanKey {
                host: "voice.example".into(),
                family: 4,
                shape: r2o_core::control::SHAPE_VOICE,
                scope: Default::default(),
            },
            InstalledPlan {
                dns_query_len: 0,
                plan: Arc::new(Plan::default()),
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
        tcp_name.insert_plan_entry(
            NamePlanKey {
                host: "voice.example".into(),
                family: 4,
                shape: r2o_core::control::SHAPE_LEGACY,
                scope: Default::default(),
            },
            InstalledPlan {
                dns_query_len: 0,
                plan: Arc::new(Plan::default()),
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
        addr_only.insert_addr_entry(
            super::AddrPlanKey {
                address,
                shape: r2o_core::control::SHAPE_QUIC,
                port: 0,
            },
            InstalledPlan {
                dns_query_len: 0,
                plan: Arc::new(Plan::default()),
                generation: 5,
                last_used: std::cell::Cell::new(0),
            },
        );
        addr_only.note_shape_miss(None, address, 4, r2o_core::control::SHAPE_VOICE);
        assert_eq!(addr_only.shape_misses.get(), 1);
    }

    #[test]
    fn addr_shape_fits_finds_grandfather_and_ech_contexts() {
        let address =
            super::Address::new(super::IpAddr::V4(super::Ipv4Addr::new(198, 51, 100, 23)));
        let mut plans = NamePlans::default();
        plans.insert_addr_entry(
            super::AddrPlanKey {
                address,
                shape: r2o_core::control::SHAPE_MODERN,
                port: 0,
            },
            InstalledPlan {
                dns_query_len: 0,
                plan: Arc::new(Plan::default()),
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
        plans.insert_addr_entry(
            super::AddrPlanKey {
                address,
                shape: r2o_core::control::SHAPE_GRANDFATHER,
                port: 0,
            },
            InstalledPlan {
                dns_query_len: 0,
                plan: Arc::new(Plan::default()),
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

        plans.insert_suffix_entry(
            super::SuffixPlanKey {
                suffix: "bypass.example".into(),
                transport: 6,
                family: 4,
                shape: r2o_core::control::SHAPE_ECH_TS,
            },
            InstalledPlan {
                dns_query_len: 0,
                plan: Arc::new(Plan::default()),
                generation: 4,
                last_used: std::cell::Cell::new(0),
            },
        );
        assert!(plans.has_ech_target(Some(b"bypass.example"), None, 4, 0));
        plans.domain_bypasses.insert(super::DomainBypassKey {
            name: "bypass.example".into(),
            transport: 6,
            family: 4,
            shape: r2o_core::control::SHAPE_ECH_TS,
            scope: Default::default(),
        });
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
            plans.plans[&NamePlanKey {
                host: "grand.example".into(),
                family: 4,
                shape: r2o_core::control::SHAPE_MODERN,
                scope: Default::default(),
            }]
                .plan
                .id,
            [0x82; 16]
        );
        assert!(!plans.plans.contains_key(&NamePlanKey {
            host: "grand.example".into(),
            family: 4,
            shape: r2o_core::control::SHAPE_GRANDFATHER,
            scope: Default::default(),
        }));

        plans.insert_plan_entry(
            NamePlanKey {
                host: "http.example".into(),
                family: 4,
                shape: r2o_core::control::SHAPE_HTTP,
                scope: Default::default(),
            },
            InstalledPlan {
                dns_query_len: 0,
                plan: Arc::new(Plan::default()),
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
        plans.insert_addr_entry(
            super::AddrPlanKey {
                address,
                shape: r2o_core::control::SHAPE_QUIC,
                port: 0,
            },
            InstalledPlan {
                dns_query_len: 0,
                plan: Arc::new(Plan::default()),
                generation: 1,
                last_used: std::cell::Cell::new(0),
            },
        );
        plans.insert_plan_entry(
            NamePlanKey {
                host: host.into(),
                family: 4,
                shape: r2o_core::control::SHAPE_MODERN,
                scope: Default::default(),
            },
            InstalledPlan {
                dns_query_len: 0,
                plan: Arc::new(Plan::default()),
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
            body: body.into(),
        });
        assert!(ack.ok, "SET_NAME shape {shape} reason {}", ack.reason);
    }

    #[test]
    fn domain_exclusions_override_installed_tls_plan() {
        let mut plans = NamePlans::with_capacity(64);
        r2o_set_name(&mut plans, "example.com", SHAPE_MODERN, [0x11; 16]);
        let packet = r2o_hello_packet(&r2o_truncated_tls13_hello(true));
        plans.set_domain_exclusions(
            r2o_core::cidr::Cidrs::user("notexample.com")
                .unwrap()
                .domains,
        );
        assert!(plans.select(&packet).is_some());
        plans.set_domain_exclusions(
            r2o_core::cidr::Cidrs::user("*.Example.com.")
                .unwrap()
                .domains,
        );
        assert!(plans.select(&packet).is_none());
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

    fn inst(plan: Arc<Plan>, generation: u64, clock: u64) -> InstalledPlan {
        InstalledPlan {
            dns_query_len: 0,
            plan,
            generation,
            last_used: std::cell::Cell::new(clock),
        }
    }

    #[test]
    fn индекс_exact_lru_сохраняет_вытеснение_после_touch_удалений_и_перестройки() {
        let mut plans = NamePlans::with_capacity(2);
        let simple = || Arc::new(Plan::default());
        let key = |host: &str| NamePlanKey {
            host: host.into(),
            family: 4,
            shape: SHAPE_MODERN,
            scope: Default::default(),
        };
        plans.insert_plan_entry(key("a.example"), inst(simple(), 1, 1));
        plans.insert_plan_entry(key("b.example"), inst(simple(), 2, 2));
        if let Some(entry) = plans.plans.get_mut(&key("a.example")) {
            super::NamePlans::touch(entry, 10);
        }
        assert!(matches!(
            plans.exact_victim(),
            Some(super::ExactVictim::Name(ref victim)) if victim.host == "b.example"
        ));
        // Удаляем не-жертву и добавляем новую запись: устаревшие записи кучи
        // не должны выбираться жертвами.
        plans.remove_plan_key(&key("b.example"));
        plans.insert_plan_entry(key("c.example"), inst(simple(), 3, 20));
        for index in 0..300_u64 {
            let name = format!("tmp-{index}.example");
            let temporary = key(&name);
            plans.insert_plan_entry(temporary.clone(), inst(simple(), 100 + index, 100 + index));
            plans.remove_plan_key(&temporary);
        }
        assert!(
            plans.exact_lru.len() <= plans.exact_usage() * 4 + 256 + 16,
            "куча вытеснения должна подрезаться при массовом удалении"
        );
        plans.insert_plan_entry(key("d.example"), inst(simple(), 900, 900));
        let victim = plans.exact_victim().expect("жертва существует");
        let victim_host = match victim {
            super::ExactVictim::Name(victim) => victim.host.to_string(),
            _ => panic!("ожидалась именная запись"),
        };
        assert_eq!(
            victim_host, "a.example",
            "самая старая запись должна быть жертвой"
        );
        assert!(plans.exact_lru.len() <= plans.exact_usage() * 4 + 256 + 16);
    }

    #[test]
    fn индексы_tls_record_candidate_обновляются_при_замене_и_удалении() {
        let endpoint: SocketAddr = "198.51.100.7:443".parse().unwrap();
        let other: SocketAddr = "198.51.100.8:443".parse().unwrap();
        let mut plans = NamePlans::default();
        plans.set_tls_record_available(true);
        plans.has_tcp_order = true;
        let mut plan = stream_input_tls_plan();
        plan.tls_record_split = Some(Box::new(r2o_core::plan::TlsRecordSplit {
            tail: 64,
            endpoint,
            host: "scope.example".into(),
        }));
        let key = NamePlanKey {
            host: "scope.example".into(),
            family: 4,
            shape: SHAPE_MODERN,
            scope: Default::default(),
        };
        plans.insert_plan_entry(key.clone(), inst(Arc::new(plan.clone()), 1, 1));
        assert!(plans.has_tls_record_candidate(endpoint, 0, false));
        assert!(!plans.has_tls_record_candidate(other, 0, false));
        assert!(!plans.has_tls_record_candidate(endpoint, 0, true));

        plan.tls_record_split = Some(Box::new(r2o_core::plan::TlsRecordSplit {
            tail: 64,
            endpoint: other,
            host: "scope.example".into(),
        }));
        plans.insert_plan_entry(key.clone(), inst(Arc::new(plan.clone()), 2, 2));
        assert!(!plans.has_tls_record_candidate(endpoint, 0, false));
        assert!(plans.has_tls_record_candidate(other, 0, false));

        let probe_key = NameProbeKey {
            name: NamePlanKey {
                host: "198.51.100.8:443".into(),
                family: 4,
                shape: SHAPE_MODERN,
                scope: Default::default(),
            },
            source_port: 44_444,
        };
        plans.insert_probe_entry(
            probe_key.clone(),
            ProbePlan {
                plan: Arc::new(plan),
                trial_id: [1; 16],
                generation: 3,
                last_used: std::cell::Cell::new(3),
            },
        );
        assert!(plans.has_tls_record_candidate(other, 44_444, true));
        assert!(!plans.has_tls_record_candidate(other, 44_445, true));
        assert!(!plans.has_tls_record_candidate(endpoint, 44_444, true));
        plans.remove_probe_key(&probe_key);
        assert!(!plans.has_tls_record_candidate(other, 44_444, true));
        plans.remove_plan_key(&key);
        assert!(!plans.has_tls_record_candidate(other, 0, false));
    }

    #[test]
    fn grandfather_не_перезаписывает_quic_и_обратный_порядок() {
        let quic_records = quic_plan_records([0x61; 16]);
        let tcp_records = tls_plan_records([0x62; 16]);
        let quic_key = |host: &str| NamePlanKey {
            host: host.into(),
            family: 4,
            shape: SHAPE_QUIC,
            scope: Default::default(),
        };
        let grandfather_key = |host: &str| NamePlanKey {
            host: host.into(),
            family: 4,
            shape: SHAPE_GRANDFATHER,
            scope: Default::default(),
        };

        let host = "mixed-quic-first.example";
        let mut plans = NamePlans::default();
        assert!(
            plans
                .handle(&set_name_with_records(host, SHAPE_QUIC, 4, &quic_records))
                .ok
        );
        assert!(
            plans
                .handle(&set_name_with_records(
                    host,
                    SHAPE_GRANDFATHER,
                    4,
                    &tcp_records
                ))
                .ok
        );
        assert_eq!(plans.plans[&quic_key(host)].plan.id, [0x61; 16]);
        assert_eq!(plans.plans[&quic_key(host)].plan.transport, 17);
        assert_eq!(plans.plans[&grandfather_key(host)].plan.id, [0x62; 16]);
        assert_eq!(plans.plans[&grandfather_key(host)].plan.transport, 6);

        let host = "mixed-grandfather-first.example";
        let mut plans = NamePlans::default();
        assert!(
            plans
                .handle(&set_name_with_records(
                    host,
                    SHAPE_GRANDFATHER,
                    4,
                    &tcp_records
                ))
                .ok
        );
        assert!(
            plans
                .handle(&set_name_with_records(host, SHAPE_QUIC, 4, &quic_records))
                .ok
        );
        assert_eq!(plans.plans[&quic_key(host)].plan.id, [0x61; 16]);
        assert_eq!(plans.plans[&quic_key(host)].plan.transport, 17);
        assert_eq!(plans.plans[&grandfather_key(host)].plan.id, [0x62; 16]);
        assert_eq!(plans.plans[&grandfather_key(host)].plan.transport, 6);
    }

    #[test]
    fn точное_совпадение_не_трогает_совместимый_план_из_кэша_вытеснения() {
        let packet = tcp_tls_packet("hot.example");
        let mut plans = NamePlans::with_capacity(3);
        let seen = plans
            .r2o_observed_tcp_shape(&packet, false)
            .expect("наблюдённая TCP-форма");
        assert_ne!(seen, SHAPE_GRANDFATHER);
        let exact_key = NamePlanKey {
            host: "hot.example".into(),
            family: 4,
            shape: seen,
            scope: Default::default(),
        };
        let grandfather_key = NamePlanKey {
            host: "hot.example".into(),
            family: 4,
            shape: SHAPE_GRANDFATHER,
            scope: Default::default(),
        };
        let other_key = NamePlanKey {
            host: "other.example".into(),
            family: 4,
            shape: seen,
            scope: Default::default(),
        };
        let plan = |id: u8| {
            Arc::new(Plan {
                id: [id; 16],
                proto: 1,
                transport: 6,
                ..Plan::default()
            })
        };
        plans.insert_plan_entry(exact_key.clone(), inst(plan(1), 1, 1));
        plans.insert_plan_entry(grandfather_key.clone(), inst(plan(2), 2, 2));
        plans.insert_plan_entry(other_key.clone(), inst(plan(3), 3, 3));

        let before = plans.plan_clock.get();
        let selected = plans.select(&packet).expect("точный план");
        assert_eq!(selected.plan().id, [1; 16]);
        assert_eq!(
            plans.plan_clock.get(),
            before + 1,
            "поиск shape_fits не должен трогать чужой план при точном совпадении"
        );
        assert_eq!(plans.plans[&exact_key].last_used.get(), before + 1);
        assert_eq!(plans.plans[&grandfather_key].last_used.get(), 2);
        assert_eq!(plans.plans[&other_key].last_used.get(), 3);
    }

    #[test]
    fn tcp_order_fallback_обновляет_last_used_выбранного_плана() {
        let endpoint: SocketAddr = "198.51.100.2:443".parse().unwrap();
        let packet = tcp_tls_packet("scope.example");
        let mut plans = NamePlans::default();
        let seen = plans
            .r2o_observed_tcp_shape(&packet, false)
            .expect("наблюдённая TCP-форма");
        let scoped_shape = if seen == SHAPE_LEGACY {
            SHAPE_ECH_TCP
        } else {
            SHAPE_LEGACY
        };
        let host = control::tcp_order_plan_key(endpoint, b"scope.example").unwrap();
        let mut plan = stream_input_tls_plan();
        plan.id = [0x77; 16];
        plan.tls_record_split = Some(Box::new(r2o_core::plan::TlsRecordSplit {
            tail: 64,
            endpoint,
            host: "scope.example".into(),
        }));
        plans.has_tcp_order = true;
        plans.set_tls_record_available(true);
        let key = NamePlanKey {
            host: host.into(),
            family: 4,
            shape: scoped_shape,
            scope: Default::default(),
        };
        plans.insert_plan_entry(key.clone(), inst(Arc::new(plan), 1, 0));

        let selected = plans.select(&packet).expect("scoped-план TCP Order");
        assert_eq!(selected.plan().id, [0x77; 16]);
        assert_eq!(
            plans.plans[&key].last_used.get(),
            1,
            "резервный поиск TCP Order обязан обновлять last_used выбранной записи"
        );
        assert_eq!(plans.plan_clock.get(), 1);
    }

    #[test]
    fn адресный_shape_fits_fallback_соблюдает_ограничения_именного_плана() {
        let address = r2o_core::addr::Address::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)));
        let plan = Arc::new(Plan::parse_wire(&tls_plan_records([0x22; 16])).unwrap());
        let mut plans = NamePlans::default();
        plans.insert_addr_entry(
            super::AddrPlanKey {
                address,
                shape: SHAPE_GRANDFATHER,
                port: 0,
            },
            inst(plan, 1, 0),
        );
        let packet = tcp_tls_packet("named.example");
        let selected = plans.select(&packet).expect("адресный fallback без имени");
        assert_eq!(selected.plan().id, [0x22; 16]);

        r2o_set_name(&mut plans, "named.example", SHAPE_LEGACY, [0x11; 16]);
        assert!(
            plans.select(&packet).is_none(),
            "именная привязка должна запрещать адресный shape_fits fallback"
        );
    }
}
