//! Наблюдение молчания UDP-потоков после QUIC Initial.

#[cfg(target_os = "linux")]
use crate::conntrack::{
    R2oConntrackBaseline, R2oConntrackObservation, R2oConntrackTuple,
    r2o_conntrack_tuple_from_socket_addrs,
};
use crate::flow_capacity::R2oFlowCapacity;
use crate::netlink::{
    R2O_NF_INET_LOCAL_IN, R2O_NF_INET_LOCAL_OUT, R2O_NF_INET_POST_ROUTING, R2O_NF_INET_PRE_ROUTING,
};
use r2o_core::addr::Address;
use r2o_core::capacity::{
    CapacityPolicy, CapacityRelease, MaintenanceBudget, maintain_hash_map, maintain_slab_map,
    maintain_vec_deque,
};
use r2o_core::control::{KEY_LEN, R2oQuicSuspectEvent};
use r2o_core::packet::PacketView;
use r2o_core::slab_map::SlabMap;
use smallvec::SmallVec;
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

const MAX_INITIAL_RING: usize = 32;
const MAX_INITIAL_DGRAM: usize = 1500;
const MAX_INITIAL_DATAGRAMS: usize = 4;
const QUIC_SILENCE: Duration = Duration::from_secs(2);
const QUIC_IDLE: Duration = Duration::from_secs(120);
#[cfg(target_os = "linux")]
const QUIC_STALL_MIN: Duration = Duration::from_secs(1);

pub(crate) fn r2o_quic_client_direction(
    source_port: u16,
    destination_port: u16,
    hook: Option<u8>,
) -> bool {
    match hook {
        Some(R2O_NF_INET_LOCAL_OUT | R2O_NF_INET_POST_ROUTING) => true,
        Some(R2O_NF_INET_PRE_ROUTING | R2O_NF_INET_LOCAL_IN) => false,
        _ => destination_port == 443 && source_port != 443,
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Endpoint {
    address: Address,
    port: u16,
}

impl Endpoint {
    fn order_key(self) -> (u8, [u8; 16], u16) {
        (self.address.family(), self.address.bytes(), self.port)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct FlowKey {
    low: Endpoint,
    high: Endpoint,
}

impl FlowKey {
    fn new(source: Endpoint, destination: Endpoint) -> (Self, bool) {
        if source.order_key() <= destination.order_key() {
            (
                Self {
                    low: source,
                    high: destination,
                },
                true,
            )
        } else {
            (
                Self {
                    low: destination,
                    high: source,
                },
                false,
            )
        }
    }

    fn wire_key(self) -> [u8; KEY_LEN] {
        let mut key = [0; KEY_LEN];
        key[0] = self.low.address.family();
        key[1..17].copy_from_slice(&self.low.address.bytes());
        key[17..33].copy_from_slice(&self.high.address.bytes());
        key[33..35].copy_from_slice(&self.low.port.to_be_bytes());
        key[35..37].copy_from_slice(&self.high.port.to_be_bytes());
        key[37] = 17;
        key
    }
}

bitflags::bitflags! {
    /// Признаки состояния QUIC-потока.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    struct QuicFlowFlags: u8 {
        const CLIENT_IS_LOW = 1 << 0;
        const CONNTRACK_HIDDEN = 1 << 1;
        const SHORT_REPLY = 1 << 2;
        const QUIC_STALL_EXCLUDED = 1 << 3;
        const EXCHANGE_TOLD = 1 << 4;
        const SUSPECTED = 1 << 5;
        const PLAN_APPLIED = 1 << 6;
    }
}

struct FlowState {
    client: Endpoint,
    server: Endpoint,
    first_initial: Instant,
    last_forward: Instant,
    last_reverse: Option<Instant>,
    last_seen: Instant,
    #[cfg(target_os = "linux")]
    last_retry: Option<Instant>,
    #[cfg(target_os = "linux")]
    first_response_rtt: Option<Duration>,
    #[cfg(target_os = "linux")]
    conntrack_mark: Option<Box<R2oConntrackBaseline>>,
    #[cfg(target_os = "linux")]
    reverse_packets: u32,
    forward_after_initial: u32,
    flags: QuicFlowFlags,
}

/// Событие UDP-обмена или протокольного подтверждения для журнала.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oUdpExchangeEvent {
    /// Канонический ключ UDP-потока.
    pub key: [u8; KEY_LEN],
    /// Код подтверждения: ноль означает только общий факт UDP-обмена.
    pub code: u8,
    /// Длина полезной нагрузки ответной датаграммы.
    pub num: u32,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oQuicStallProbe {
    pub key: [u8; KEY_LEN],
    pub tuple: R2oConntrackTuple,
    flow_key: FlowKey,
}

struct InitialDatagram {
    key: FlowKey,
    dcid: Vec<u8>,
    bytes: Vec<u8>,
}

/// Ограниченное состояние для наблюдения за повторами QUIC Initial без ответа.
pub struct R2oQuicSessions {
    flows: SlabMap<FlowKey, FlowState>,
    initial_ring: VecDeque<InitialDatagram>,
    hello_reported: HashMap<FlowKey, Instant>,
    /// Имя уже отдано событием HELLO (C `fl->saw_hello`). Отдельно от
    /// `hello_reported`: неполный ClientHello даёт имя и событие, но снимок
    /// ещё не снят и кольцо не очищено.
    named_reported: HashMap<FlowKey, Instant>,
    /// Кольцо Initial только проб контроллера. C не пишет пробу в
    /// `init_ring` и не снимает по ней `qsnap_done`, но имя из Initial
    /// собирает; отдельное кольцо не даёт пробе загрязнять снимок клиента.
    probe_ring: HashMap<FlowKey, (Instant, VecDeque<InitialDatagram>)>,
    /// Пустой host уже отдан один раз; кольцо при этом НЕ очищается, иначе
    /// последующий Initial с именем не соберётся (C `qsnap_done` ставится
    /// только для named).
    empty_reported: HashMap<FlowKey, Instant>,
    udp_exchange_events: VecDeque<R2oUdpExchangeEvent>,
    flows_release: CapacityRelease,
    hello_release: CapacityRelease,
    named_release: CapacityRelease,
    empty_release: CapacityRelease,
    probe_release: CapacityRelease,
    ring_release: CapacityRelease,
    events_release: CapacityRelease,
    flow_limit: usize,
    r2o_idle_timeout: Duration,
    /// C `init_ring_add`: датаграмма принята в кольцо Initial.
    init_ring_done: u64,
    /// C `qsnap_done`: снимок named Initial отдан.
    qsnap_done: u64,
    /// C `out->quic_name`: имя собрано.
    quic_name: u64,
    /// C `out->quic_shape_miss`: имя известно, плана этой формы нет.
    quic_shape_miss: u64,
    /// C `out->quic_name` последнего пакета (per-packet, не кумулятивно).
    last_quic_name: Vec<u8>,
    /// C `out->quic_shape_miss` последнего пакета.
    last_quic_shape_miss: bool,
}

impl R2oQuicSessions {
    pub fn diagnostic_capacity(&self) -> (usize, usize) {
        (self.flows.len(), self.flows.capacity())
    }

    pub fn diagnostic_slot_bytes(&self) -> usize {
        self.flows.allocated_bytes()
    }

    /// Адаптивно освободить избыточную ёмкость QUIC-таблиц после пиков.
    pub fn maintain(&mut self, now: Instant, budget: &mut MaintenanceBudget) {
        maintain_slab_map(
            &mut self.flows,
            &mut self.flows_release,
            now,
            CapacityPolicy::STREAMING,
            budget,
        );
        maintain_hash_map(
            &mut self.hello_reported,
            &mut self.hello_release,
            now,
            CapacityPolicy::CACHE,
            budget,
        );
        maintain_hash_map(
            &mut self.named_reported,
            &mut self.named_release,
            now,
            CapacityPolicy::CACHE,
            budget,
        );
        maintain_hash_map(
            &mut self.empty_reported,
            &mut self.empty_release,
            now,
            CapacityPolicy::CACHE,
            budget,
        );
        maintain_hash_map(
            &mut self.probe_ring,
            &mut self.probe_release,
            now,
            CapacityPolicy::CACHE,
            budget,
        );
        maintain_vec_deque(
            &mut self.initial_ring,
            &mut self.ring_release,
            now,
            CapacityPolicy::CACHE,
            budget,
        );
        maintain_vec_deque(
            &mut self.udp_exchange_events,
            &mut self.events_release,
            now,
            CapacityPolicy::STREAMING,
            budget,
        );
    }

    /// Создать состояние с тем же пределом потоков, что и у UDP-таблицы.
    pub fn try_with_capacity(
        flow_capacity: R2oFlowCapacity,
    ) -> Result<Self, std::collections::TryReserveError> {
        let flow_limit = flow_capacity.limit();
        Ok(Self {
            flows: SlabMap::new(),
            initial_ring: VecDeque::new(),
            hello_reported: HashMap::new(),
            named_reported: HashMap::new(),
            probe_ring: HashMap::new(),
            empty_reported: HashMap::new(),
            udp_exchange_events: VecDeque::new(),
            flows_release: CapacityRelease::default(),
            hello_release: CapacityRelease::default(),
            named_release: CapacityRelease::default(),
            empty_release: CapacityRelease::default(),
            probe_release: CapacityRelease::default(),
            ring_release: CapacityRelease::default(),
            events_release: CapacityRelease::default(),
            flow_limit,
            r2o_idle_timeout: QUIC_IDLE,
            init_ring_done: 0,
            qsnap_done: 0,
            quic_name: 0,
            quic_shape_miss: 0,
            last_quic_name: Vec::new(),
            last_quic_shape_miss: false,
        })
    }

    /// Настроить срок хранения состояния QUIC-потоков и снимков приветствий.
    pub fn r2o_set_idle_timeout(&mut self, timeout: Duration) {
        self.r2o_idle_timeout = timeout;
    }

    /// C `out->quic_name`/`init_ring`/`qsnap_done` для sequence-differential.
    pub fn r2o_init_ring_done(&self) -> u64 {
        self.init_ring_done
    }

    /// Живые записи кольца. C `init_ring_n` не убывает: `init_ring_drop`
    /// обнуляет поля, но счётчик оставляет; `len` — это именно те записи,
    /// которые ещё участвуют в `init_ring_pack`.
    pub fn r2o_init_ring_len(&self) -> usize {
        self.initial_ring.len()
    }

    pub fn r2o_qsnap_done(&self) -> u64 {
        self.qsnap_done
    }

    pub fn r2o_quic_name(&self) -> u64 {
        self.quic_name
    }

    pub fn r2o_quic_shape_miss(&self) -> u64 {
        self.quic_shape_miss
    }

    /// C `out->quic_shape_miss`: имя известно, плана нужной формы нет.
    pub fn r2o_note_quic_shape_miss(&mut self) {
        self.quic_shape_miss = self.quic_shape_miss.saturating_add(1);
        self.last_quic_shape_miss = true;
    }

    /// Per-packet аудит: начинается с пустых полей, как `r2o_result`.
    pub fn r2o_clear_quic_audit(&mut self) {
        self.last_quic_name.clear();
        self.last_quic_shape_miss = false;
    }

    pub fn r2o_last_quic_name(&self) -> &[u8] {
        &self.last_quic_name
    }

    pub fn r2o_last_quic_shape_miss(&self) -> bool {
        self.last_quic_shape_miss
    }

    /// C `init_ring_pack` (`session.c:253-283`): датаграммы потока с тем же
    /// DCID от самой старой к новой, не больше `MAX_INITIAL_DATAGRAMS`.
    /// Версия не входит в ключ: C хранит только DCID.
    fn r2o_initial_flight(&self, key: &FlowKey, dcid: &[u8]) -> SmallVec<[&[u8]; 4]> {
        self.initial_ring
            .iter()
            .filter(|entry| entry.key == *key && entry.dcid == dcid)
            .take(MAX_INITIAL_DATAGRAMS)
            .map(|entry| entry.bytes.as_slice())
            .collect()
    }

    /// Собрать имя из проверенных Initial одного UDP-потока.
    pub fn capture_hello(&mut self, packet: &[u8]) -> Option<super::capture::QuicHello> {
        self.capture_hello_at_hook(packet, None)
    }

    pub fn capture_hello_at_hook(
        &mut self,
        packet: &[u8],
        hook: Option<u8>,
    ) -> Option<super::capture::QuicHello> {
        self.capture_hello_at_hook_at(packet, hook, Instant::now())
    }

    /// Собрать имя для решения об удержании, НЕ снимая снимок и НЕ очищая
    /// кольцо. C `handle_udp` при активном UDP hold возвращается из
    /// `udp_hold_ready` до ветки снимка: `qsnap_done` взводится только на
    /// replay головы. Если снимок «сдать» уже на готовности, Rust чистит
    /// кольцо раньше C, и потерянная пачка оставляет поток без снимка.
    pub fn r2o_capture_hello_prefetch_at_hook(
        &mut self,
        packet: &[u8],
        hook: Option<u8>,
    ) -> Option<super::capture::QuicHello> {
        self.capture_hello_at_hook_at_mode(packet, hook, Instant::now(), false)
    }

    fn capture_hello_at_hook_at(
        &mut self,
        packet: &[u8],
        hook: Option<u8>,
        now: Instant,
    ) -> Option<super::capture::QuicHello> {
        self.capture_hello_at_hook_at_mode(packet, hook, now, true)
    }

    /// Проверить пакет и вернуть ключ потока, payload и DCID Initial.
    fn r2o_initial_packet_parts<'a>(
        &self,
        packet: &'a [u8],
        hook: Option<u8>,
    ) -> Option<(FlowKey, &'a [u8], Vec<u8>)> {
        let view = PacketView::parse(packet)
            .filter(|view| view.protocol == 17 && view.fragment & 0x3fff == 0)?;
        let udp = packet.get(view.l4_offset..view.total_len)?;
        if udp.len() < 8 {
            return None;
        }
        let source = Endpoint {
            address: view.src,
            port: u16::from_be_bytes([udp[0], udp[1]]),
        };
        let destination = Endpoint {
            address: view.dst,
            port: u16::from_be_bytes([udp[2], udp[3]]),
        };
        let hook = self.quic_direction_hook(source, destination, hook);
        if !r2o_quic_client_direction(source.port, destination.port, hook) {
            return None;
        }
        let payload = packet.get(view.udp_payload_range(packet)?)?;
        if payload.len() > MAX_INITIAL_DGRAM {
            return None;
        }
        let (_, dcid) = r2o_core::quic::r2o_quic_initial_flight_id_structural(payload)?;
        Some((FlowKey::new(source, destination).0, payload, dcid))
    }

    /// Имя из Initial пробы контроллера. C `handle_udp` с `controller_probe`
    /// собирает имя, но не пишет `init_ring`, не ставит `qsnap_done` и не
    /// трогает событие/снимок клиента; для этого у пробы своё кольцо.
    pub fn r2o_capture_hello_probe_at_hook(
        &mut self,
        packet: &[u8],
        hook: Option<u8>,
    ) -> Option<super::capture::QuicHello> {
        self.r2o_capture_hello_probe_at_hook_at(packet, hook, Instant::now())
    }

    fn r2o_capture_hello_probe_at_hook_at(
        &mut self,
        packet: &[u8],
        hook: Option<u8>,
        now: Instant,
    ) -> Option<super::capture::QuicHello> {
        let (key, payload, dcid) = self.r2o_initial_packet_parts(packet, hook)?;
        let idle_timeout = self.r2o_idle_timeout;
        self.probe_ring
            .retain(|_, (last_seen, _)| now.saturating_duration_since(*last_seen) < idle_timeout);
        if !self.probe_ring.contains_key(&key) && self.probe_ring.len() == self.flow_limit {
            if let Some(oldest) = self.probe_ring.keys().next().copied() {
                self.probe_ring.remove(&oldest);
            }
        }
        // Ёмкость растёт по мере появления потоков; отказ выделения не роняет датапат.
        if !self.probe_ring.contains_key(&key) && self.probe_ring.try_reserve(1).is_err() {
            return None;
        }
        let host = {
            let (last_seen, ring) = self
                .probe_ring
                .entry(key)
                .or_insert_with(|| (now, VecDeque::new()));
            *last_seen = now;
            if !ring
                .iter()
                .any(|entry| entry.dcid == dcid && entry.bytes == payload)
            {
                if ring.len() == MAX_INITIAL_DATAGRAMS {
                    ring.pop_front();
                }
                ring.push_back(InitialDatagram {
                    key,
                    dcid,
                    bytes: payload.to_vec(),
                });
            }
            let datagrams: Vec<&[u8]> = ring.iter().map(|entry| entry.bytes.as_slice()).collect();
            r2o_core::quic::r2o_quic_initial_sni_prefix_result_from_datagrams(&datagrams)
                .ok()?
                .unwrap_or_default()
        };
        if host.is_empty() {
            return None;
        }
        self.last_quic_name.clear();
        self.last_quic_name.extend_from_slice(&host);
        Some(super::capture::QuicHello {
            key: key.wire_key(),
            host,
            snapshot: None,
            r2o_first_hello: false,
        })
    }

    fn capture_hello_at_hook_at_mode(
        &mut self,
        packet: &[u8],
        hook: Option<u8>,
        now: Instant,
        commit_snapshot: bool,
    ) -> Option<super::capture::QuicHello> {
        let (key, payload, dcid) = self.r2o_initial_packet_parts(packet, hook)?;

        let idle_timeout = self.r2o_idle_timeout;
        if commit_snapshot {
            self.hello_reported
                .retain(|_, last_seen| now.saturating_duration_since(*last_seen) < idle_timeout);
            self.named_reported
                .retain(|_, last_seen| now.saturating_duration_since(*last_seen) < idle_timeout);
            if let Some(last_seen) = self.hello_reported.get_mut(&key) {
                *last_seen = now;
                self.initial_ring.retain(|entry| entry.key != key);
                return None;
            }
        } else if self.hello_reported.contains_key(&key) {
            // Снимок уже сдан: C после `qsnap_done` тоже не добавляет
            // датаграмму в кольцо.
            return None;
        }

        if !self
            .initial_ring
            .iter()
            .any(|entry| entry.key == key && entry.bytes == payload)
        {
            if self.initial_ring.len() == MAX_INITIAL_RING {
                self.initial_ring.pop_front();
            }
            self.initial_ring.push_back(InitialDatagram {
                key,
                dcid: dcid.clone(),
                bytes: payload.to_vec(),
            });
            self.init_ring_done = self.init_ring_done.saturating_add(1);
        }

        let (host, complete, snapshot) = {
            let datagrams = self.r2o_initial_flight(&key, &dcid);
            let complete =
                r2o_core::quic::r2o_quic_initial_client_hello_from_datagrams(&datagrams).is_some();
            let host =
                r2o_core::quic::r2o_quic_initial_sni_prefix_result_from_datagrams(&datagrams)
                    .ok()?
                    .unwrap_or_default();
            let snapshot = complete
                .then(|| r2o_core::quic_snapshot::r2o_quic_snapshot_pack(&datagrams))
                .flatten();
            (host, complete, snapshot)
        };

        if host.is_empty() {
            // C `handle_udp`: имя не собрано (`named=0`), `qsnap_done` не
            // ставится, кольцо продолжает накапливать Initial. Событие с
            // пустым именем R2O отдаёт один раз, но не запрещает более
            // позднему Initial с именем собрать полёт.
            if !complete {
                return None;
            }
            if !commit_snapshot {
                return Some(super::capture::QuicHello {
                    key: key.wire_key(),
                    host,
                    snapshot,
                    r2o_first_hello: false,
                });
            }
            if self.empty_reported.contains_key(&key) {
                return None;
            }
            self.empty_reported
                .retain(|_, last_seen| now.saturating_duration_since(*last_seen) < idle_timeout);
            if self.empty_reported.len() == self.flow_limit
                && let Some(oldest) = self.empty_reported.keys().next().copied()
            {
                self.empty_reported.remove(&oldest);
            }
            if self.empty_reported.try_reserve(1).is_ok() {
                self.empty_reported.insert(key, now);
            }
            return Some(super::capture::QuicHello {
                key: key.wire_key(),
                host,
                snapshot,
                r2o_first_hello: false,
            });
        }

        if !commit_snapshot {
            // Имя собрано, но это ещё не снимок C: кольцо и `qsnap_done`
            // остаются до replay головы удержанной пачки.
            return Some(super::capture::QuicHello {
                key: key.wire_key(),
                host,
                snapshot,
                r2o_first_hello: false,
            });
        }

        let first_hello = !self.named_reported.contains_key(&key);
        if self.named_reported.len() == self.flow_limit
            && let Some(oldest) = self.named_reported.keys().next().copied()
        {
            self.named_reported.remove(&oldest);
        }
        if self.named_reported.try_reserve(1).is_ok() {
            self.named_reported.insert(key, now);
        }
        self.last_quic_name.clear();
        self.last_quic_name.extend_from_slice(&host);

        if !complete {
            // SNI-first неполный ClientHello: C уже назвал поток, но снимок
            // (`qsnap_done`) не снимает и кольцо не чистит.
            return Some(super::capture::QuicHello {
                key: key.wire_key(),
                host,
                snapshot: None,
                r2o_first_hello: first_hello,
            });
        }

        self.empty_reported.remove(&key);
        self.initial_ring.retain(|entry| entry.key != key);
        if self.hello_reported.len() == self.flow_limit {
            if let Some(oldest) = self.hello_reported.keys().next().copied() {
                self.hello_reported.remove(&oldest);
            }
        }
        if self.hello_reported.try_reserve(1).is_ok() {
            self.hello_reported.insert(key, now);
        }
        self.qsnap_done = self.qsnap_done.saturating_add(1);
        self.quic_name = self.quic_name.saturating_add(1);
        Some(super::capture::QuicHello {
            key: key.wire_key(),
            host,
            snapshot,
            r2o_first_hello: first_hello,
        })
    }

    /// Запомнить проверенный клиентский Initial и последующие пакеты потока.
    pub fn observe_packet(&mut self, packet: &[u8], now: Instant) {
        self.observe_packet_at_hook(packet, now, None);
    }

    pub fn take_udp_exchange_events(&mut self) -> Vec<R2oUdpExchangeEvent> {
        self.udp_exchange_events.drain(..).collect()
    }

    /// Отметить, что к этому QUIC-потоку был применён план.
    pub fn mark_plan_applied(&mut self, packet: &[u8]) -> bool {
        let Some(view) = PacketView::parse(packet)
            .filter(|view| view.protocol == 17 && view.fragment & 0x3fff == 0)
        else {
            return false;
        };
        let Some(udp) = packet
            .get(view.l4_offset..view.total_len)
            .filter(|udp| udp.len() >= 8)
        else {
            return false;
        };
        let source = Endpoint {
            address: view.src,
            port: u16::from_be_bytes([udp[0], udp[1]]),
        };
        let destination = Endpoint {
            address: view.dst,
            port: u16::from_be_bytes([udp[2], udp[3]]),
        };
        let (key, _) = FlowKey::new(source, destination);
        let Some(flow) = self.flows.get_mut(&key) else {
            return false;
        };
        flow.flags.insert(QuicFlowFlags::PLAN_APPLIED);
        true
    }

    pub fn observe_packet_at_hook(&mut self, packet: &[u8], now: Instant, hook: Option<u8>) {
        let Some(view) = PacketView::parse(packet)
            .filter(|view| view.protocol == 17 && view.fragment & 0x3fff == 0)
        else {
            return;
        };
        let Some(udp) = packet
            .get(view.l4_offset..view.total_len)
            .filter(|udp| udp.len() >= 8)
        else {
            return;
        };
        let source = Endpoint {
            address: view.src,
            port: u16::from_be_bytes([udp[0], udp[1]]),
        };
        let destination = Endpoint {
            address: view.dst,
            port: u16::from_be_bytes([udp[2], udp[3]]),
        };
        let hook = self.quic_direction_hook(source, destination, hook);
        let Some(payload_range) = view.udp_payload_range(packet) else {
            return;
        };
        let Some(payload) = packet.get(payload_range) else {
            return;
        };

        if r2o_quic_client_direction(source.port, destination.port, hook)
            && r2o_core::quic::r2o_quic_is_initial(payload)
        {
            let (key, client_is_low) = FlowKey::new(source, destination);
            if let Some(last_seen) = self.hello_reported.get_mut(&key) {
                *last_seen = now;
            }
            let first_initial = !self.flows.contains_key(&key);
            if first_initial && self.flows.len() >= self.flow_limit {
                return;
            }
            if first_initial && self.flows.try_reserve(1).is_err() {
                return;
            }
            if first_initial {
                self.flows.insert(
                    key,
                    FlowState {
                        client: source,
                        server: destination,
                        first_initial: now,
                        last_forward: now,
                        last_reverse: None,
                        last_seen: now,
                        #[cfg(target_os = "linux")]
                        last_retry: None,
                        #[cfg(target_os = "linux")]
                        first_response_rtt: None,
                        #[cfg(target_os = "linux")]
                        conntrack_mark: None,
                        #[cfg(target_os = "linux")]
                        reverse_packets: 0,
                        forward_after_initial: 0,
                        flags: if client_is_low {
                            QuicFlowFlags::CLIENT_IS_LOW
                        } else {
                            QuicFlowFlags::empty()
                        },
                    },
                );
            } else if let Some(flow) = self.flows.get_mut(&key) {
                flow.forward_after_initial = flow.forward_after_initial.saturating_add(1);
                flow.last_forward = now;
                flow.last_seen = now;
            }
            return;
        }

        let (key, _) = FlowKey::new(source, destination);
        if let Some(last_seen) = self.hello_reported.get_mut(&key) {
            *last_seen = now;
        }
        let Some(flow) = self.flows.get_mut(&key) else {
            return;
        };
        if source == flow.client && destination == flow.server {
            #[cfg(target_os = "linux")]
            if r2o_core::stun::is_binding_request(payload)
                || r2o_core::stun::is_discord_ip_discovery_request(payload)
            {
                flow.flags.insert(QuicFlowFlags::QUIC_STALL_EXCLUDED);
            }
            flow.forward_after_initial = flow.forward_after_initial.saturating_add(1);
            flow.last_forward = now;
        } else if source == flow.server && destination == flow.client {
            if flow.last_reverse.is_none() && !flow.flags.contains(QuicFlowFlags::EXCHANGE_TOLD) {
                flow.flags.insert(QuicFlowFlags::EXCHANGE_TOLD);
                if self.udp_exchange_events.len() < self.flow_limit
                    && self.udp_exchange_events.try_reserve(1).is_ok()
                {
                    self.udp_exchange_events.push_back(R2oUdpExchangeEvent {
                        key: key.wire_key(),
                        code: 0,
                        num: payload.len().min(u32::MAX as usize) as u32,
                    });
                }
            }
            #[cfg(target_os = "linux")]
            {
                if flow.last_reverse.is_none() {
                    flow.first_response_rtt =
                        Some(now.saturating_duration_since(flow.first_initial));
                }
                flow.reverse_packets = flow.reverse_packets.saturating_add(1);
            }
            // Короткий заголовок после подтверждения связи сигнализирует о прогрессе, даже для
            // пакета только для ACK.
            if flow.last_reverse.is_some() && payload.len() >= 21 && payload[0] & 0xc0 == 0x40 {
                flow.flags.insert(QuicFlowFlags::SHORT_REPLY);
            }
            flow.last_reverse = Some(now);
        } else {
            return;
        }
        flow.last_seen = now;
    }

    pub fn quic_direction_hook_for_packet(&self, packet: &[u8], hook: Option<u8>) -> Option<u8> {
        let Some(view) = PacketView::parse(packet).filter(|view| view.protocol == 17) else {
            return hook;
        };
        let Some(udp) = packet
            .get(view.l4_offset..view.total_len)
            .filter(|udp| udp.len() >= 8)
        else {
            return hook;
        };
        let source = Endpoint {
            address: view.src,
            port: u16::from_be_bytes([udp[0], udp[1]]),
        };
        let destination = Endpoint {
            address: view.dst,
            port: u16::from_be_bytes([udp[2], udp[3]]),
        };
        self.quic_direction_hook(source, destination, hook)
    }

    fn quic_direction_hook(
        &self,
        source: Endpoint,
        destination: Endpoint,
        hook: Option<u8>,
    ) -> Option<u8> {
        if matches!(
            hook,
            Some(
                R2O_NF_INET_LOCAL_OUT
                    | R2O_NF_INET_POST_ROUTING
                    | R2O_NF_INET_PRE_ROUTING
                    | R2O_NF_INET_LOCAL_IN
            )
        ) {
            return hook;
        }
        let (key, source_is_low) = FlowKey::new(source, destination);
        self.flows
            .get(&key)
            .map(|flow| {
                if source_is_low == flow.flags.contains(QuicFlowFlags::CLIENT_IS_LOW) {
                    R2O_NF_INET_LOCAL_OUT
                } else {
                    R2O_NF_INET_LOCAL_IN
                }
            })
            .map(Some)
            .unwrap_or(hook)
    }

    /// Выдать одно наблюдение после повтора Initial и двух секунд без ответа.
    pub fn sweep(&mut self, now: Instant, reverse_queue_visible: bool) -> Vec<R2oQuicSuspectEvent> {
        let mut events = Vec::new();
        if reverse_queue_visible {
            let keys: Vec<FlowKey> = self.flows.keys().copied().collect();
            for key in keys {
                let Some(flow) = self.flows.get_mut(&key) else {
                    continue;
                };
                #[cfg(target_os = "linux")]
                if flow.flags.contains(QuicFlowFlags::CONNTRACK_HIDDEN)
                    || flow.flags.contains(QuicFlowFlags::QUIC_STALL_EXCLUDED)
                {
                    continue;
                }
                if flow.flags.contains(QuicFlowFlags::SUSPECTED)
                    || flow.flags.contains(QuicFlowFlags::SHORT_REPLY)
                    || flow.forward_after_initial == 0
                    || now.saturating_duration_since(flow.first_initial) < QUIC_SILENCE
                    || flow
                        .last_reverse
                        .is_some_and(|last_reverse| last_reverse >= flow.last_forward)
                {
                    continue;
                }
                events.push(R2oQuicSuspectEvent {
                    key: key.wire_key(),
                    client_is_low: flow.flags.contains(QuicFlowFlags::CLIENT_IS_LOW),
                    planned: flow.flags.contains(QuicFlowFlags::PLAN_APPLIED),
                });
            }
        }
        self.expire(now);
        events
    }

    #[cfg(target_os = "linux")]
    pub fn r2o_quic_stall_candidates(&self) -> Vec<R2oQuicStallProbe> {
        self.flows
            .iter()
            .filter_map(|(key, flow)| {
                if flow.flags.contains(QuicFlowFlags::SUSPECTED)
                    || flow.flags.contains(QuicFlowFlags::QUIC_STALL_EXCLUDED)
                {
                    return None;
                }
                let client =
                    std::net::SocketAddr::new(flow.client.address.as_ip_addr(), flow.client.port);
                let server =
                    std::net::SocketAddr::new(flow.server.address.as_ip_addr(), flow.server.port);
                Some(R2oQuicStallProbe {
                    key: key.wire_key(),
                    tuple: r2o_conntrack_tuple_from_socket_addrs(client, server, 17)?,
                    flow_key: *key,
                })
            })
            .collect()
    }

    #[cfg(all(target_os = "linux", test))]
    fn update_r2o_quic_stall(
        &mut self,
        now: Instant,
        key: &[u8; KEY_LEN],
        info: crate::conntrack::R2oConntrackInfo,
    ) -> Option<R2oQuicSuspectEvent> {
        let flow_key = *self
            .flows
            .keys()
            .find(|flow_key| flow_key.wire_key() == *key)?;
        let flow = self.flows.get_mut(&flow_key)?;
        let endpoint =
            |side: Endpoint| std::net::SocketAddr::new(side.address.as_ip_addr(), side.port);
        let reply = r2o_conntrack_tuple_from_socket_addrs(
            endpoint(flow.server),
            endpoint(flow.client),
            17,
        )?;
        Self::observe_conntrack(
            flow_key,
            flow,
            now,
            Some(crate::conntrack::R2oConntrackObservation {
                info,
                origin: crate::conntrack::R2oConntrackOrigin::Netlink { id: None, reply },
            }),
        )
    }

    #[cfg(target_os = "linux")]
    pub fn update_r2o_quic_stall_observed(
        &mut self,
        now: Instant,
        probe: &R2oQuicStallProbe,
        observation: Option<R2oConntrackObservation>,
    ) -> Option<R2oQuicSuspectEvent> {
        let flow = self.flows.get_mut(&probe.flow_key)?;
        Self::observe_conntrack(probe.flow_key, flow, now, observation)
    }

    #[cfg(target_os = "linux")]
    fn observe_conntrack(
        flow_key: FlowKey,
        flow: &mut FlowState,
        now: Instant,
        observation: Option<R2oConntrackObservation>,
    ) -> Option<R2oQuicSuspectEvent> {
        if flow.flags.contains(QuicFlowFlags::SUSPECTED)
            || flow.flags.contains(QuicFlowFlags::QUIC_STALL_EXCLUDED)
        {
            return None;
        }
        let Some(sample) = observation else {
            // Запись исчезла после наблюдавшегося обмена: поток завершён,
            // отменён клиентом или просто без активности. Это не обрыв.
            if flow.conntrack_mark.is_some() || flow.last_reverse.is_some() {
                flow.flags.insert(QuicFlowFlags::QUIC_STALL_EXCLUDED);
            }
            flow.conntrack_mark = None;
            flow.last_retry = None;
            return None;
        };
        let info = sample.info;
        if info.reply_packets > u64::from(flow.reverse_packets) {
            flow.flags.insert(QuicFlowFlags::CONNTRACK_HIDDEN);
        }
        let previous = flow
            .conntrack_mark
            .as_ref()
            .map(|m| m.last_original_packets);
        let reconciled = R2oConntrackBaseline::reconcile(&mut flow.conntrack_mark, sample, now);
        if reconciled.is_none() {
            flow.last_retry = None;
        }
        // Ответы могли прийти только в conntrack и не попасть в NFQUEUE.
        // Свежий счётчик сначала закрывает ложное «Initial молчит», а
        // отдельный детектор зависания продолжает следить за потоком.
        if info.reply_packets > u64::from(flow.reverse_packets) {
            if flow.last_reverse.is_none() {
                flow.first_response_rtt = Some(
                    now.saturating_duration_since(flow.first_initial)
                        .max(QUIC_STALL_MIN),
                );
            }
            flow.reverse_packets = info.reply_packets.min(u32::MAX as u64) as u32;
            flow.last_reverse = Some(now);
            return None;
        }
        // Базовый уровень учитывает повторы с момента последнего ответа. Затраченное время само по
        // себе не может превратить серию подтверждений, за которыми следуют опросы бездействия, в
        // остановку.
        if previous == Some(info.original_packets)
            || (!flow.flags.contains(QuicFlowFlags::CONNTRACK_HIDDEN)
                && !(flow.flags.contains(QuicFlowFlags::SHORT_REPLY)
                    && info.reply_packets == u64::from(flow.reverse_packets)
                    && info.original_packets > u64::from(flow.forward_after_initial)))
        {
            return None;
        }
        let mark = reconciled?;
        flow.last_reverse?;
        let pto = flow
            .first_response_rtt
            .unwrap_or_default()
            .saturating_mul(3)
            .max(QUIC_STALL_MIN);
        // Учитываются только последовательные активные выборки. Неактивный клиент может возобновить
        // работу с одним пакетом после истечения времени старого таймера ответа.
        let prior = flow.last_retry.replace(now);
        if prior.is_none_or(|t| now.saturating_duration_since(t) > pto.saturating_mul(3)) {
            let baseline = flow.conntrack_mark.as_mut()?;
            baseline.original_packets = previous?;
            baseline.at = now;
            return None;
        }
        if info.original_packets.saturating_sub(mark.original_packets) < 3
            || now.saturating_duration_since(mark.at) < pto
        {
            return None;
        }
        Some(R2oQuicSuspectEvent {
            key: flow_key.wire_key(),
            client_is_low: flow.flags.contains(QuicFlowFlags::CLIENT_IS_LOW),
            planned: flow.flags.contains(QuicFlowFlags::PLAN_APPLIED),
        })
    }

    /// Не повторять событие до истечения состояния потока.
    pub fn mark_suspected(&mut self, key: &[u8; KEY_LEN]) {
        let Some(flow_key) = self
            .flows
            .keys()
            .copied()
            .find(|flow_key| flow_key.wire_key() == *key)
        else {
            return;
        };
        if let Some(flow) = self.flows.get_mut(&flow_key)
            && !flow.flags.contains(QuicFlowFlags::SUSPECTED)
        {
            flow.flags.insert(QuicFlowFlags::SUSPECTED);
            crate::session_stats::r2o_note_session_suspect();
        }
    }

    /// Не считать поток молчащим, если к нему применился план `quicdeny`.
    pub fn suppress_packet(&mut self, packet: &[u8]) {
        let Some(view) = PacketView::parse(packet).filter(|view| view.protocol == 17) else {
            return;
        };
        let Some(udp) = packet
            .get(view.l4_offset..view.total_len)
            .filter(|udp| udp.len() >= 8)
        else {
            return;
        };
        let source = Endpoint {
            address: view.src,
            port: u16::from_be_bytes([udp[0], udp[1]]),
        };
        let destination = Endpoint {
            address: view.dst,
            port: u16::from_be_bytes([udp[2], udp[3]]),
        };
        let (key, _) = FlowKey::new(source, destination);
        if let Some(flow) = self.flows.get_mut(&key) {
            flow.flags.insert(QuicFlowFlags::SUSPECTED);
        }
    }

    fn expire(&mut self, now: Instant) {
        let idle_timeout = self.r2o_idle_timeout;
        self.flows
            .retain(|_, flow| now.saturating_duration_since(flow.last_seen) < idle_timeout);
        self.hello_reported
            .retain(|_, last_seen| now.saturating_duration_since(*last_seen) < idle_timeout);
        self.named_reported
            .retain(|_, last_seen| now.saturating_duration_since(*last_seen) < idle_timeout);
        self.probe_ring
            .retain(|_, (last_seen, _)| now.saturating_duration_since(*last_seen) < idle_timeout);
        self.empty_reported
            .retain(|_, last_seen| now.saturating_duration_since(*last_seen) < idle_timeout);
    }
}

impl Default for R2oQuicSessions {
    fn default() -> Self {
        Self {
            flows: SlabMap::new(),
            initial_ring: VecDeque::new(),
            hello_reported: HashMap::new(),
            named_reported: HashMap::new(),
            probe_ring: HashMap::new(),
            empty_reported: HashMap::new(),
            udp_exchange_events: VecDeque::new(),
            flows_release: CapacityRelease::default(),
            hello_release: CapacityRelease::default(),
            named_release: CapacityRelease::default(),
            empty_release: CapacityRelease::default(),
            probe_release: CapacityRelease::default(),
            ring_release: CapacityRelease::default(),
            events_release: CapacityRelease::default(),
            flow_limit: R2oFlowCapacity::default().limit(),
            r2o_idle_timeout: QUIC_IDLE,
            init_ring_done: 0,
            qsnap_done: 0,
            quic_name: 0,
            quic_shape_miss: 0,
            last_quic_name: Vec::new(),
            last_quic_shape_miss: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{QUIC_IDLE, QUIC_SILENCE, R2oQuicSessions, r2o_quic_client_direction};
    #[cfg(target_os = "linux")]
    use crate::conntrack::R2oConntrackInfo;
    use crate::flow_capacity::R2oFlowCapacity;
    use crate::netlink::{
        R2O_NF_INET_FORWARD, R2O_NF_INET_LOCAL_IN, R2O_NF_INET_LOCAL_OUT, R2O_NF_INET_POST_ROUTING,
        R2O_NF_INET_PRE_ROUTING,
    };
    use r2o_core::control::{EVENT_R2O_QUIC_SUSPECT, Frame, decode_r2o_quic_suspect};
    use std::net::Ipv6Addr;
    use std::time::{Duration, Instant};

    const INITIAL: &[u8] = include_bytes!("../../r2o-core/tests/fixtures/quic_v1_initial.bin");
    const INITIAL_NO_SNI: &[u8] =
        include_bytes!("../../r2o-core/tests/fixtures/quic_v1_initial_no_sni.bin");
    const INITIAL_FIRST: &[u8] = include_bytes!("../tests/fixtures/quic_v1_initial_first.bin");
    const INITIAL_SECOND: &[u8] = include_bytes!("../tests/fixtures/quic_v1_initial_second.bin");

    #[cfg(target_os = "linux")]
    #[test]
    fn quic_missing_conntrack_entry_is_finish_not_stall() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut sessions = R2oQuicSessions::default();
        sessions.observe_packet(&ipv4_packet(client, server, 53_123, 443, INITIAL), start);
        sessions.observe_packet(
            &ipv4_packet(server, client, 443, 53_123, b"reply"),
            start + Duration::from_millis(100),
        );
        let probe = sessions.r2o_quic_stall_candidates().pop().unwrap();
        let info = R2oConntrackInfo {
            original_packets: 10,
            reply_packets: 5,
            tcp_state: None,
        };
        assert!(
            sessions
                .update_r2o_quic_stall_observed(
                    start + Duration::from_secs(1),
                    &probe,
                    Some(crate::conntrack::R2oConntrackObservation {
                        info,
                        origin: crate::conntrack::R2oConntrackOrigin::Netlink {
                            id: Some(1),
                            reply: probe.tuple,
                        },
                    })
                )
                .is_none()
        );
        // Запись исчезла: клиент закрыл/отменил поток или он штатно завершился.
        // Это не повод считать поток зависшим при последующих sweep.
        assert!(
            sessions
                .update_r2o_quic_stall_observed(start + Duration::from_secs(2), &probe, None)
                .is_none()
        );
        assert!(
            sessions
                .sweep(start + Duration::from_secs(3), true)
                .is_empty()
        );
        assert!(
            sessions
                .update_r2o_quic_stall_observed(
                    start + Duration::from_secs(4),
                    &probe,
                    Some(crate::conntrack::R2oConntrackObservation {
                        info: R2oConntrackInfo {
                            original_packets: 20,
                            ..info
                        },
                        origin: crate::conntrack::R2oConntrackOrigin::Netlink {
                            id: Some(2),
                            reply: probe.tuple,
                        },
                    })
                )
                .is_none()
        );
    }

    #[test]
    fn quic_таблицы_и_очередь_событий_растут_лениво() {
        let capacity = R2oFlowCapacity::from_requested(64).unwrap();
        let mut sessions = R2oQuicSessions::try_with_capacity(capacity).unwrap();
        assert_eq!(sessions.diagnostic_capacity(), (0, 0));
        assert_eq!(sessions.hello_reported.capacity(), 0);
        assert_eq!(sessions.named_reported.capacity(), 0);
        assert_eq!(sessions.probe_ring.capacity(), 0);
        assert_eq!(sessions.empty_reported.capacity(), 0);
        assert_eq!(sessions.udp_exchange_events.capacity(), 0);

        let now = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        sessions.observe_packet(&ipv4_packet(client, server, 53_123, 443, INITIAL), now);
        assert_eq!(sessions.flows.len(), 1);
        assert!(sessions.flows.capacity() < capacity.slots());
        sessions.observe_packet(
            &ipv4_packet(server, client, 443, 53_123, b"reply"),
            now + Duration::from_millis(10),
        );
        assert_eq!(sessions.udp_exchange_events.len(), 1);
        assert!(sessions.udp_exchange_events.capacity() < capacity.limit());
    }

    #[test]
    fn quic_учёт_не_превышает_порог_ёмкости_udp_таблицы() {
        let now = Instant::now();
        let limit = R2oFlowCapacity::default().limit();
        let mut sessions = R2oQuicSessions::default();
        for offset in 0..=limit {
            sessions.observe_packet(
                &ipv4_packet(
                    [192, 0, 2, 10],
                    [198, 51, 100, 20],
                    40_000 + offset as u16,
                    443,
                    INITIAL,
                ),
                now,
            );
        }
        assert_eq!(sessions.flows.len(), limit);
    }

    #[test]
    fn quic_учёт_поддерживает_увеличенную_настройку_ёмкости() {
        let now = Instant::now();
        let capacity = R2oFlowCapacity::from_requested(4096).unwrap();
        let mut sessions = R2oQuicSessions::try_with_capacity(capacity).unwrap();
        for offset in 0..2049 {
            sessions.observe_packet(
                &ipv4_packet(
                    [192, 0, 2, 10],
                    [198, 51, 100, 20],
                    40_000 + offset as u16,
                    443,
                    INITIAL,
                ),
                now,
            );
        }
        assert_eq!(sessions.flows.len(), 2049);
    }

    #[test]
    fn quic_журналирует_только_первую_обратную_датаграмму_включая_пустую() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let initial = ipv4_packet(client, server, 53_123, 443, INITIAL);
        let mut sessions = R2oQuicSessions::default();
        sessions.observe_packet(&initial, start);
        assert!(sessions.take_udp_exchange_events().is_empty());

        sessions.observe_packet(
            &ipv4_packet(server, client, 443, 53_123, b"reply"),
            start + Duration::from_millis(100),
        );
        let events = sessions.take_udp_exchange_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].key[37], 17);
        assert_eq!(&events[0].key[1..5], &client);
        assert_eq!(&events[0].key[17..21], &server);
        assert_eq!(events[0].code, 0);
        assert_eq!(events[0].num, 5);

        sessions.observe_packet(
            &ipv4_packet(server, client, 443, 53_123, b"later"),
            start + Duration::from_millis(200),
        );
        assert!(sessions.take_udp_exchange_events().is_empty());

        let second_client = [192, 0, 2, 11];
        sessions.observe_packet(
            &ipv4_packet(second_client, server, 53_124, 443, INITIAL),
            start + Duration::from_millis(300),
        );
        sessions.observe_packet(
            &ipv4_packet(server, second_client, 443, 53_124, &[]),
            start + Duration::from_millis(400),
        );
        let empty = sessions.take_udp_exchange_events();
        assert_eq!(empty.len(), 1);
        assert_eq!(empty[0].num, 0);
    }

    fn ipv4_packet(
        source: [u8; 4],
        destination: [u8; 4],
        source_port: u16,
        destination_port: u16,
        body: &[u8],
    ) -> Vec<u8> {
        let total = 20 + 8 + body.len();
        let mut packet = vec![0; total];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet[24..26].copy_from_slice(&((8 + body.len()) as u16).to_be_bytes());
        packet[28..].copy_from_slice(body);
        packet
    }

    fn ipv6_packet(
        source: [u8; 16],
        destination: [u8; 16],
        source_port: u16,
        destination_port: u16,
        body: &[u8],
    ) -> Vec<u8> {
        let payload_len = 8 + body.len();
        let mut packet = vec![0; 40 + payload_len];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
        packet[6] = 17;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&source);
        packet[24..40].copy_from_slice(&destination);
        packet[40..42].copy_from_slice(&source_port.to_be_bytes());
        packet[42..44].copy_from_slice(&destination_port.to_be_bytes());
        packet[44..46].copy_from_slice(&(payload_len as u16).to_be_bytes());
        packet[48..].copy_from_slice(body);
        packet
    }

    fn event_frame(event: &r2o_core::control::R2oQuicSuspectEvent) -> Frame {
        Frame {
            kind: EVENT_R2O_QUIC_SUSPECT,
            body: (event.event_body().unwrap()).into(),
        }
    }

    #[test]
    fn init_ring_add_дедуп_и_предел_1500_как_c() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut sessions = R2oQuicSessions::default();
        let packet = ipv4_packet(client, server, 53_123, 443, INITIAL_FIRST);
        let _ = sessions.capture_hello(&packet);
        let _ = sessions.capture_hello(&packet);
        assert_eq!(sessions.initial_ring.len(), 1, "повтор PTO не удваивается");
        let mut oversized = INITIAL_FIRST.to_vec();
        oversized.resize(1501, 0);
        let oversized_packet = ipv4_packet(client, server, 53_124, 443, &oversized);
        assert!(
            sessions
                .capture_hello_at_hook_at(&oversized_packet, None, start)
                .is_none()
        );
        assert_eq!(sessions.initial_ring.len(), 1, "C отбрасывает >1500");
    }

    #[test]
    fn init_ring_pack_берёт_первые_четыре_датаграммы_как_c() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut sessions = R2oQuicSessions::default();
        let mut variants = Vec::new();
        for index in 0..5_u8 {
            let mut datagram = INITIAL_FIRST.to_vec();
            // Правим только шифротекст: заголовок, длины и DCID те же.
            datagram[200 + usize::from(index)] ^= 0x40 + index;
            let packet = ipv4_packet(client, server, 53_123, 443, &datagram);
            let _ = sessions.capture_hello_at_hook_at(
                &packet,
                None,
                start + Duration::from_millis(u64::from(index)),
            );
            variants.push(datagram);
        }
        assert_eq!(sessions.initial_ring.len(), 5);
        let entry = sessions.initial_ring.front().expect("ring entry");
        let flight = sessions.r2o_initial_flight(&entry.key, &entry.dcid);
        assert_eq!(flight.len(), 4);
        assert_eq!(
            flight,
            variants[..4]
                .iter()
                .map(Vec::as_slice)
                .collect::<smallvec::SmallVec<[&[u8]; 4]>>(),
            "C init_ring_pack идёт от самой старой записи"
        );
    }

    #[test]
    fn quic_initial_молчание_требует_повтора_и_видимого_обратного_пути() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let initial = ipv4_packet(client, server, 53_123, 443, INITIAL);
        assert!(r2o_core::quic::is_authenticated_initial(INITIAL));

        let mut sessions = R2oQuicSessions::default();
        sessions.observe_packet(&initial, start);
        assert!(sessions.mark_plan_applied(&initial));
        assert!(sessions.sweep(start + QUIC_SILENCE, true).is_empty());

        sessions.observe_packet(
            &ipv4_packet(client, server, 53_123, 443, INITIAL),
            start + Duration::from_millis(800),
        );
        assert!(sessions.sweep(start + QUIC_SILENCE, false).is_empty());
        let events = sessions.sweep(start + QUIC_SILENCE, true);
        assert_eq!(events.len(), 1);
        let decoded = decode_r2o_quic_suspect(&event_frame(&events[0])).unwrap();
        assert!(decoded.client_is_low);
        assert!(decoded.planned);
        assert_eq!(&decoded.key[1..5], &client);
        assert_eq!(decoded.key[0], 4);

        sessions.mark_suspected(&decoded.key);
        assert!(
            sessions
                .sweep(start + QUIC_SILENCE + Duration::from_secs(1), true)
                .is_empty()
        );
    }

    #[test]
    fn r2o_quic_проверяет_тишину_до_удаления_по_idle() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut sessions = R2oQuicSessions::default();
        sessions.r2o_set_idle_timeout(Duration::from_secs(1));
        sessions.observe_packet(&ipv4_packet(client, server, 53_123, 443, INITIAL), start);
        sessions.observe_packet(
            &ipv4_packet(client, server, 53_123, 443, INITIAL),
            start + Duration::from_millis(800),
        );

        let events = sessions.sweep(start + QUIC_SILENCE, true);
        assert_eq!(events.len(), 1);
        assert!(sessions.flows.is_empty());
    }

    #[test]
    fn собирает_событие_из_проверенного_initial() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let initial = ipv4_packet(client, server, 53_123, 443, INITIAL);
        let mut sessions = R2oQuicSessions::default();

        let hello = sessions
            .capture_hello_at_hook_at(&initial, None, start)
            .unwrap();
        let event = r2o_core::control::decode_hello(&Frame {
            kind: r2o_core::control::EVENT_HELLO,
            body: (hello.event_body().unwrap()).into(),
        })
        .unwrap();
        assert_eq!(event.host.as_deref(), Some(b"example.com".as_slice()));
        assert_eq!(sessions.r2o_init_ring_done(), 1);
        assert_eq!(sessions.r2o_qsnap_done(), 1);
        assert_eq!(sessions.r2o_quic_name(), 1);
        assert_eq!(sessions.r2o_last_quic_name(), b"example.com");
        assert!(!sessions.r2o_last_quic_shape_miss());
        assert_eq!(event.key[0], 4);
        assert_eq!(&event.key[1..5], &client);
        assert_eq!(&event.key[17..21], &server);
        let snapshot = r2o_core::quic_snapshot::r2o_quic_snapshot_parse(
            event.quic_snapshot.as_deref().unwrap(),
        )
        .unwrap();
        assert_eq!(snapshot.datagrams(), &[INITIAL]);
        assert!(
            sessions
                .capture_hello_at_hook_at(&initial, None, start + Duration::from_secs(1))
                .is_none()
        );
        assert!(
            sessions
                .capture_hello_at_hook_at(
                    &initial,
                    None,
                    start + QUIC_IDLE + Duration::from_secs(1)
                )
                .is_some()
        );
    }

    #[test]
    fn передаёт_снимок_quic_без_sni_как_событие_по_ip() {
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let initial = ipv4_packet(client, server, 53_123, 443, INITIAL_NO_SNI);
        let mut sessions = R2oQuicSessions::default();

        let hello = sessions.capture_hello(&initial).unwrap();
        assert!(hello.host.is_empty());
        let event = r2o_core::control::decode_hello(&Frame {
            kind: r2o_core::control::EVENT_HELLO,
            body: (hello.event_body().unwrap()).into(),
        })
        .unwrap();
        assert_eq!(event.host, None);
        assert_eq!(event.key[37], 17);
        assert!(event.quic_snapshot.is_some());
        assert!(sessions.capture_hello(&initial).is_none());
        // C `qsnap_done` не взводится для пустого имени: кольцо остаётся
        // для следующего Initial, а повторный пустой host не выдаётся.
        assert_eq!(sessions.initial_ring.len(), 1);
        assert_eq!(sessions.r2o_init_ring_done(), 1);
        assert_eq!(sessions.r2o_qsnap_done(), 0);
        assert_eq!(sessions.r2o_quic_name(), 0);
        assert!(sessions.r2o_last_quic_name().is_empty());
    }

    #[test]
    fn quic_per_packet_audit_clear_and_shape_miss_like_c() {
        let mut sessions = R2oQuicSessions::default();
        sessions.r2o_note_quic_shape_miss();
        assert!(sessions.r2o_last_quic_shape_miss());
        sessions.r2o_clear_quic_audit();
        assert!(!sessions.r2o_last_quic_shape_miss());
        assert!(sessions.r2o_last_quic_name().is_empty());
    }

    #[test]
    fn quic_на_нестандартном_порту_требует_исходящий_hook() {
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let packet = ipv4_packet(client, server, 53_123, 8443, INITIAL);
        let mut sessions = R2oQuicSessions::default();

        let hello = sessions
            .capture_hello_at_hook(&packet, Some(R2O_NF_INET_POST_ROUTING))
            .unwrap();

        assert_eq!(hello.host, b"example.com");
        assert!(
            sessions
                .capture_hello_at_hook(&packet, Some(R2O_NF_INET_LOCAL_IN))
                .is_none()
        );
        assert!(sessions.capture_hello(&packet).is_none());
        assert!(r2o_quic_client_direction(
            53_123,
            8443,
            Some(R2O_NF_INET_LOCAL_OUT)
        ));
        assert!(!r2o_quic_client_direction(
            53_123,
            8443,
            Some(R2O_NF_INET_PRE_ROUTING)
        ));
        assert!(!r2o_quic_client_direction(
            53_123,
            8443,
            Some(R2O_NF_INET_FORWARD)
        ));
        assert!(r2o_quic_client_direction(
            53_123,
            443,
            Some(R2O_NF_INET_FORWARD)
        ));
        assert!(r2o_quic_client_direction(53_123, 443, None));
        assert!(!r2o_quic_client_direction(443, 53_123, None));

        let start = Instant::now();
        sessions.observe_packet_at_hook(&packet, start, Some(R2O_NF_INET_POST_ROUTING));
        sessions.observe_packet_at_hook(
            &ipv4_packet(client, server, 53_123, 8443, b"retry"),
            start + Duration::from_millis(800),
            Some(R2O_NF_INET_POST_ROUTING),
        );
        sessions.observe_packet_at_hook(
            &ipv4_packet(server, client, 8443, 53_123, b"reply"),
            start + Duration::from_millis(900),
            Some(R2O_NF_INET_LOCAL_IN),
        );
        assert!(sessions.sweep(start + QUIC_SILENCE, true).is_empty());
    }

    #[test]
    fn известное_направление_разрешает_forward_quic_на_нестандартном_порту() {
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let initial = ipv4_packet(client, server, 53_123, 8443, INITIAL);
        let start = Instant::now();
        let mut sessions = R2oQuicSessions::default();

        sessions.observe_packet_at_hook(&initial, start, Some(R2O_NF_INET_POST_ROUTING));
        assert_eq!(
            sessions.quic_direction_hook_for_packet(&initial, Some(R2O_NF_INET_FORWARD)),
            Some(R2O_NF_INET_LOCAL_OUT)
        );
        assert!(
            sessions
                .capture_hello_at_hook(&initial, Some(R2O_NF_INET_FORWARD))
                .is_some()
        );
        let reply = ipv4_packet(server, client, 8443, 53_123, INITIAL);
        assert_eq!(
            sessions.quic_direction_hook_for_packet(&reply, Some(R2O_NF_INET_FORWARD)),
            Some(R2O_NF_INET_LOCAL_IN)
        );
        assert!(
            sessions
                .capture_hello_at_hook(&reply, Some(R2O_NF_INET_FORWARD))
                .is_none()
        );
    }

    #[test]
    fn собирает_событие_из_двух_initial_только_одного_потока() {
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut sessions = R2oQuicSessions::default();

        // C `r2o_quic_assembly_feed` уже назвал поток по первому Initial,
        // хотя ClientHello ещё не целый и снимка нет.
        let first = sessions
            .capture_hello(&ipv4_packet(client, server, 53_123, 443, INITIAL_FIRST))
            .expect("имя из первого Initial");
        assert_eq!(first.host, b"example.com");
        assert!(first.snapshot.is_none());
        assert!(
            sessions
                .capture_hello(&ipv4_packet(
                    [192, 0, 2, 11],
                    server,
                    53_124,
                    443,
                    INITIAL_SECOND
                ),)
                .is_none()
        );
        let hello = sessions
            .capture_hello(&ipv4_packet(client, server, 53_123, 443, INITIAL_SECOND))
            .unwrap();

        assert_eq!(hello.host, b"example.com");
        assert_eq!(hello.key[0], 4);
        assert_eq!(&hello.key[1..5], &client);
        assert_eq!(&hello.key[17..21], &server);
        let snapshot =
            r2o_core::quic_snapshot::r2o_quic_snapshot_parse(hello.snapshot.as_deref().unwrap())
                .unwrap();
        assert_eq!(snapshot.datagrams(), &[INITIAL_FIRST, INITIAL_SECOND]);
        assert!(
            sessions
                .capture_hello(&ipv4_packet(client, server, 53_123, 443, INITIAL_SECOND,))
                .is_none()
        );
    }

    #[test]
    fn r2o_quic_сохраняет_неполный_initial_после_истечения_состояния_потока() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut sessions = R2oQuicSessions::default();
        sessions.r2o_set_idle_timeout(Duration::from_secs(5));

        let first = sessions
            .capture_hello_at_hook_at(
                &ipv4_packet(client, server, 53_123, 443, INITIAL_FIRST),
                None,
                start,
            )
            .expect("имя из неполного ClientHello");
        assert_eq!(first.host, b"example.com");
        assert!(first.snapshot.is_none());
        assert_eq!(sessions.initial_ring.len(), 1);
        assert!(
            sessions
                .sweep(start + Duration::from_secs(6), false)
                .is_empty()
        );
        assert_eq!(sessions.initial_ring.len(), 1);
        let hello = sessions
            .capture_hello_at_hook_at(
                &ipv4_packet(client, server, 53_123, 443, INITIAL_SECOND),
                None,
                start + Duration::from_secs(6),
            )
            .unwrap();
        assert_eq!(hello.host, b"example.com");
        assert!(sessions.initial_ring.is_empty());
    }

    #[test]
    fn ответ_после_последнего_повтора_снимает_подозрение() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut sessions = R2oQuicSessions::default();
        sessions.observe_packet(&ipv4_packet(client, server, 53_123, 443, INITIAL), start);
        sessions.observe_packet(
            &ipv4_packet(client, server, 53_123, 443, b"retry"),
            start + Duration::from_millis(700),
        );
        sessions.observe_packet(
            &ipv4_packet(server, client, 443, 53_123, b"reply"),
            start + Duration::from_millis(900),
        );
        assert!(sessions.sweep(start + QUIC_SILENCE, true).is_empty());

        sessions.observe_packet(
            &ipv4_packet(client, server, 53_123, 443, b"retry again"),
            start + Duration::from_millis(1_100),
        );
        assert_eq!(sessions.sweep(start + QUIC_SILENCE, true).len(), 1);
    }

    #[test]
    fn quicdeny_исключает_поток_из_подозрений() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut sessions = R2oQuicSessions::default();
        sessions.observe_packet(&ipv4_packet(client, server, 53_123, 443, INITIAL), start);
        let retry = ipv4_packet(client, server, 53_123, 443, b"retry");
        sessions.observe_packet(&retry, start + Duration::from_millis(800));
        sessions.suppress_packet(&retry);
        assert!(sessions.sweep(start + QUIC_SILENCE, true).is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn short_reply_then_idle_does_not_trigger_silence_or_stall() {
        let start = Instant::now();
        let (c, s) = ([192, 0, 2, 1], [198, 51, 100, 1]);
        let mut sessions = R2oQuicSessions::default();
        for (i, p) in [
            ipv4_packet(c, s, 50000, 443, INITIAL),
            ipv4_packet(s, c, 443, 50000, INITIAL),
            ipv4_packet(s, c, 443, 50000, &[0x40; 25]),
            ipv4_packet(c, s, 50000, 443, &[0x40; 25]),
        ]
        .iter()
        .enumerate()
        {
            sessions.observe_packet(p, start + Duration::from_millis(i as u64));
        }
        let key = sessions.r2o_quic_stall_candidates()[0].key;
        let mut poll = |t, n| {
            sessions.update_r2o_quic_stall(
                start + Duration::from_millis(t),
                &key,
                R2oConntrackInfo {
                    original_packets: n,
                    reply_packets: 2,
                    tcp_state: None,
                },
            )
        };
        assert!(poll(100, 2).is_none());
        assert!(poll(200, 5).is_none());
        assert!(poll(3000, 5).is_none());
        assert!(poll(4000, 6).is_none());
        assert!(poll(5000, 7).is_none());
        assert!(poll(5500, 1).is_none());
        assert!(poll(7000, 5).is_none());
        assert!(poll(8100, 6).is_some());
        assert!(
            sessions
                .sweep(start + Duration::from_secs(9), true)
                .is_empty()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn quic_зависание_сверяет_скрытый_ответ_с_conntrack() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut sessions = R2oQuicSessions::default();
        sessions.observe_packet(&ipv4_packet(client, server, 53_123, 443, INITIAL), start);
        sessions.observe_packet(
            &ipv4_packet(server, client, 443, 53_123, "ответ".as_bytes()),
            start + Duration::from_millis(500),
        );

        let probe = sessions.r2o_quic_stall_candidates().pop().unwrap();
        assert_eq!(probe.tuple.protocol, 17);
        assert_eq!(&probe.tuple.source[..4], &client);
        assert_eq!(&probe.tuple.destination[..4], &server);
        let baseline = R2oConntrackInfo {
            original_packets: 10,
            reply_packets: 5,
            tcp_state: None,
        };
        assert_eq!(
            sessions.update_r2o_quic_stall(start + Duration::from_secs(1), &probe.key, baseline),
            None
        );
        assert_eq!(
            sessions.update_r2o_quic_stall(
                start + Duration::from_millis(2499),
                &probe.key,
                R2oConntrackInfo {
                    original_packets: 13,
                    ..baseline
                },
            ),
            None
        );
        assert!(
            sessions
                .update_r2o_quic_stall(
                    start + Duration::from_millis(2500),
                    &probe.key,
                    R2oConntrackInfo {
                        original_packets: 13,
                        ..baseline
                    }
                )
                .is_none()
        );
        let event = sessions
            .update_r2o_quic_stall(
                start + Duration::from_millis(4000),
                &probe.key,
                R2oConntrackInfo {
                    original_packets: 14,
                    ..baseline
                },
            )
            .unwrap();
        assert_eq!(event.key, probe.key);
        assert!(event.client_is_low);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn quic_ответы_вне_nfqueue_не_дают_ложного_молчания() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut sessions = R2oQuicSessions::default();
        sessions.observe_packet(&ipv4_packet(client, server, 53_123, 443, INITIAL), start);

        let probe = sessions.r2o_quic_stall_candidates().pop().unwrap();
        let info = R2oConntrackInfo {
            original_packets: 8,
            reply_packets: 11,
            tcp_state: None,
        };
        assert!(
            sessions
                .update_r2o_quic_stall(start + Duration::from_secs(1), &probe.key, info)
                .is_none()
        );
        assert!(
            sessions.sweep(start + QUIC_SILENCE, true).is_empty(),
            "conntrack replies must suppress the Initial-silence event"
        );
        assert!(
            sessions
                .update_r2o_quic_stall(
                    start + Duration::from_secs(2),
                    &probe.key,
                    R2oConntrackInfo {
                        original_packets: 11,
                        reply_packets: 14,
                        ..info
                    },
                )
                .is_none()
        );
        assert!(
            sessions
                .sweep(start + Duration::from_secs(3), true)
                .is_empty()
        );
        let mut poll = |seconds, original_packets| {
            sessions.update_r2o_quic_stall(
                start + Duration::from_secs(seconds),
                &probe.key,
                R2oConntrackInfo {
                    original_packets,
                    reply_packets: 14,
                    ..info
                },
            )
        };
        assert!(poll(5, 14).is_none());
        assert_eq!(poll(8, 15).unwrap().key, probe.key);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn quic_зависание_не_срабатывает_без_скрытых_ответов_или_после_quicdeny() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut sessions = R2oQuicSessions::default();
        let initial = ipv4_packet(client, server, 53_123, 443, INITIAL);
        sessions.observe_packet(&initial, start);
        let probe_without_reply = sessions.r2o_quic_stall_candidates().pop().unwrap();
        assert!(
            sessions
                .update_r2o_quic_stall(
                    start + Duration::from_secs(1),
                    &probe_without_reply.key,
                    R2oConntrackInfo {
                        original_packets: 3,
                        reply_packets: 0,
                        tcp_state: None,
                    },
                )
                .is_none(),
            "a flow without hidden replies must not become a stall"
        );
        sessions.observe_packet(
            &ipv4_packet(server, client, 443, 53_123, "ответ".as_bytes()),
            start + Duration::from_millis(100),
        );
        let probe = sessions.r2o_quic_stall_candidates().pop().unwrap();
        let baseline = R2oConntrackInfo {
            original_packets: 10,
            reply_packets: 1,
            tcp_state: None,
        };
        assert_eq!(
            sessions.update_r2o_quic_stall(start + Duration::from_secs(1), &probe.key, baseline),
            None
        );
        assert_eq!(
            sessions.update_r2o_quic_stall(
                start + Duration::from_secs(2),
                &probe.key,
                R2oConntrackInfo {
                    original_packets: 13,
                    ..baseline
                },
            ),
            None
        );

        sessions.suppress_packet(&initial);
        assert!(sessions.r2o_quic_stall_candidates().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn quic_зависание_исключает_stun_и_discord_discovery_из_одного_потока() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let initial = ipv4_packet(client, server, 53_123, 443, INITIAL);
        let reply = ipv4_packet(server, client, 443, 53_123, b"reply");

        let mut discovery = [0; 74];
        discovery[..4].copy_from_slice(&[0, 1, 0, 70]);
        discovery[4..8].copy_from_slice(&[1, 2, 3, 4]);
        let stun = r2o_core::stun::binding_request([5; 12]);

        for request in [stun.as_slice(), discovery.as_slice()] {
            let mut sessions = R2oQuicSessions::default();
            sessions.observe_packet(&initial, start);
            sessions.observe_packet(&reply, start + Duration::from_millis(500));
            let probe = sessions.r2o_quic_stall_candidates().pop().unwrap();
            let baseline = R2oConntrackInfo {
                original_packets: 10,
                reply_packets: 9,
                tcp_state: None,
            };
            assert_eq!(
                sessions.update_r2o_quic_stall(
                    start + Duration::from_millis(600),
                    &probe.key,
                    baseline,
                ),
                None
            );

            sessions.observe_packet(
                &ipv4_packet(client, server, 53_123, 443, request),
                start + Duration::from_millis(700),
            );
            sessions.observe_packet(&reply, start + Duration::from_millis(900));

            assert!(sessions.r2o_quic_stall_candidates().is_empty());
            assert_eq!(
                sessions.update_r2o_quic_stall(
                    start + Duration::from_millis(2_200),
                    &probe.key,
                    R2oConntrackInfo {
                        original_packets: 13,
                        ..baseline
                    },
                ),
                None
            );
        }
    }

    #[test]
    fn quic_initial_ipv6_создаёт_канонический_поток() {
        let start = Instant::now();
        let client = "2001:db8::10".parse::<Ipv6Addr>().unwrap().octets();
        let server = "2001:db8::20".parse::<Ipv6Addr>().unwrap().octets();
        let mut sessions = R2oQuicSessions::default();
        sessions.observe_packet(&ipv6_packet(client, server, 53_123, 443, INITIAL), start);
        sessions.observe_packet(
            &ipv6_packet(client, server, 53_123, 443, b"retry"),
            start + Duration::from_millis(800),
        );
        let events = sessions.sweep(start + QUIC_SILENCE, true);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].key[0], 6);
        assert_eq!(&events[0].key[1..17], &Ipv6Addr::from(client).octets());
    }

    #[test]
    fn структурный_initial_с_битым_тегом_учитывается_как_saw_initial() {
        let start = Instant::now();
        let mut corrupted = INITIAL.to_vec();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0xFF;
        assert!(r2o_core::quic::r2o_quic_is_initial(&corrupted));
        assert!(!r2o_core::quic::is_authenticated_initial(&corrupted));
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut sessions = R2oQuicSessions::default();
        sessions.observe_packet(&ipv4_packet(client, server, 53_123, 443, &corrupted), start);
        sessions.observe_packet(
            &ipv4_packet(client, server, 53_123, 443, &corrupted),
            start + Duration::from_millis(800),
        );
        let events = sessions.sweep(start + QUIC_SILENCE, true);
        assert_eq!(events.len(), 1, "C saw_initial ведёт наблюдение молчания");
        assert!(!events[0].planned);
    }

    #[test]
    fn неподлинный_initial_не_создаёт_поток() {
        let start = Instant::now();
        let mut sessions = R2oQuicSessions::default();
        sessions.observe_packet(
            &ipv4_packet(
                [192, 0, 2, 10],
                [198, 51, 100, 20],
                53_123,
                443,
                b"fake Initial",
            ),
            start,
        );
        assert!(sessions.sweep(start + QUIC_SILENCE * 2, true).is_empty());
    }

    fn diff_plan_header(records: u16) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"R2OP");
        out.extend_from_slice(&1_u16.to_be_bytes());
        out.extend_from_slice(&10_u16.to_be_bytes());
        out.extend_from_slice(&0_u16.to_be_bytes());
        out.extend_from_slice(&records.to_be_bytes());
        out.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
        out.extend_from_slice(&[0x51; 16]);
        out.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 17, 2]);
        out
    }

    fn quic_diff_plan() -> Vec<u8> {
        let mut out = diff_plan_header(3);
        out.extend_from_slice(&[0x01, 0x0f, 0x00, 0x01, 1]);
        out
    }

    fn split_diff_plan() -> Vec<u8> {
        let mut out = diff_plan_header(3);
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 100]);
        out
    }

    /// Одна фальшивка без разреза: применима и к Initial без имени, чтобы
    /// получить `plan_done` по глобальному плану (C `r2o_session_set_plan`).
    fn plain_quic_diff_plan() -> Vec<u8> {
        let mut out = diff_plan_header(4);
        out.extend_from_slice(&[0x00, 0x10, 0x00, 0x03, 0x00, 0x01, 0xAA]);
        out.extend_from_slice(&[0x01, 0x01, 0x00, 0x0A]);
        out.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x01, 0x00]);
        out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        out
    }

    /// Сериализованный план с `R2O_RESULT_MAX+1` фальшивками: C собирает
    /// 27 действий и отвергает их по wire_count, Rust ограничивает сборку
    /// раньше и обязан отдать тот же текст.
    fn overflow_quic_diff_plan() -> Vec<u8> {
        let mut out = diff_plan_header(4);
        out.extend_from_slice(&[0x00, 0x10, 0x00, 0x03, 0x00, 0x01, 0xAA]);
        out.extend_from_slice(&[0x01, 0x01, 0x00, 0x0A]);
        out.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x1B, 0x00]);
        out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        out
    }

    fn hold_actions(packet: &[u8]) -> r2o_core::plan::Actions {
        use r2o_core::plan::{Actions, Emission, EmitKind, OriginalFate};
        let payload = r2o_core::packet::PacketView::parse(packet)
            .and_then(|view| view.udp_payload_range(packet))
            .and_then(|range| packet.get(range))
            .unwrap()
            .to_vec();
        Actions {
            fate: OriginalFate::Hold,
            emits: vec![Emission {
                kind: EmitKind::Payload,
                delay_us: 0,
                seq: 0,
                ttl: 0,
                poison: 0,
                seq_shift: 0,
                dataofs: 0,
                tcp_flags: None,
                ack: None,
                ack_corrupt: false,
                ip_len: None,
                tcp_window: None,
                wire_profile: 0,
                ipfrag: 0,
                urgent: false,
                urgent_ptr: 0,
                prefix: Vec::new(),
                bytes: payload,
            }],
        }
    }

    /// Действия, которых больше, чем `R2O_RESULT_MAX`/`WIRE_BATCH_MAX`;
    /// проверяют отказ `handle_udp` до судьбы оригинала.
    fn many_fake_actions(
        packet: &[u8],
        count: usize,
        fate: r2o_core::plan::OriginalFate,
    ) -> r2o_core::plan::Actions {
        use r2o_core::plan::{Actions, Emission, EmitKind};
        let payload = r2o_core::packet::PacketView::parse(packet)
            .and_then(|view| view.udp_payload_range(packet))
            .and_then(|range| packet.get(range))
            .unwrap()
            .to_vec();
        Actions {
            fate,
            emits: (0..count)
                .map(|_| Emission {
                    kind: EmitKind::Fake,
                    delay_us: 0,
                    seq: 0,
                    ttl: 0,
                    poison: 0,
                    seq_shift: 0,
                    dataofs: 0,
                    tcp_flags: None,
                    ack: None,
                    ack_corrupt: false,
                    ip_len: None,
                    tcp_window: None,
                    wire_profile: 0,
                    ipfrag: 0,
                    urgent: false,
                    urgent_ptr: 0,
                    prefix: Vec::new(),
                    bytes: payload.clone(),
                })
                .collect(),
        }
    }

    /// Граничные случаи `handle_udp`: кольцо до `qsnap_done`,
    /// пустое имя, Retry/неполный Initial, разрез payload и защитный HOLD.
    #[test]
    fn stateful_ring_plan_edges_differential() {
        use crate::engine::{PacketDecision, TcpSessions, decide_with_session};
        use crate::netlink::R2O_NF_INET_POST_ROUTING;
        use crate::r2o_udp_hold::{R2oUdpHoldFeed, R2oUdpHoldTable};
        use crate::r2o_udp_sessions::R2oUdpSessions;
        use r2o_core::plan::Plan;

        let hook = Some(R2O_NF_INET_POST_ROUTING);
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut out = String::new();

        // Q4: hold не снимает снимок на готовности — только на replay головы.
        {
            let start = Instant::now();
            let first = ipv4_packet(client, server, 50_001, 443, INITIAL_FIRST);
            let second = ipv4_packet(client, server, 50_001, 443, INITIAL_SECOND);
            let mut udp = R2oUdpSessions::new().unwrap();
            let mut quic = R2oQuicSessions::default();
            let mut holds = R2oUdpHoldTable::new();
            assert!(udp.r2o_observe_packet_at_hook(&first, start, hook));
            assert!(udp.r2o_begin_hold(&first));
            // C `r2o_quic_assembly_feed` называет поток уже по первому
            // Initial с SNI, хотя ClientHello ещё не целый: hold готов к
            // replay головы, снимок при этом не снимается.
            assert_eq!(
                quic.r2o_capture_hello_prefetch_at_hook(&first, hook)
                    .expect("имя из первого Initial")
                    .host,
                b"example.com"
            );
            assert_eq!(holds.r2o_feed(1, 0, &first, start), R2oUdpHoldFeed::Held);
            out.push_str(&format!(
                "Q4 hold-prefetch first ring_live={} qsnap={} plan_done={}\n",
                quic.initial_ring.len(),
                quic.qsnap_done,
                u8::from(udp.r2o_plan_applied(&first))
            ));

            let next = start + Duration::from_millis(1);
            assert!(udp.r2o_observe_packet_at_hook(&second, next, hook));
            assert!(udp.r2o_begin_hold(&second));
            let hello = quic
                .r2o_capture_hello_prefetch_at_hook(&second, hook)
                .expect("имя из второй датаграммы");
            assert_eq!(hello.host, b"example.com");
            assert_eq!(holds.r2o_feed(2, 0, &second, next), R2oUdpHoldFeed::Held);
            out.push_str(&format!(
                "Q4 hold-prefetch second ring_live={} qsnap={} plan_done={}\n",
                quic.initial_ring.len(),
                quic.qsnap_done,
                u8::from(udp.r2o_plan_applied(&second))
            ));

            let batch = holds.r2o_take(&first).expect("удержанная пачка");
            let head = batch.packets.first().expect("голова пачки").packet.clone();
            let committed = quic
                .capture_hello_at_hook(&head, hook)
                .expect("снимок на replay головы");
            assert_eq!(committed.host, b"example.com");
            out.push_str(&format!(
                "Q4 hold-replay head ring_live={} qsnap={} plan_done={} quic_name=\"{}\"\n",
                quic.initial_ring.len(),
                quic.qsnap_done,
                u8::from(udp.r2o_plan_applied(&first)),
                String::from_utf8_lossy(quic.r2o_last_quic_name())
            ));
        }

        // Q5: пустое имя не взводит qsnap_done и не чистит кольцо.
        {
            let start = Instant::now();
            let packet = ipv4_packet(client, server, 50_001, 443, INITIAL_NO_SNI);
            let mut udp = R2oUdpSessions::new().unwrap();
            let mut quic = R2oQuicSessions::default();
            assert!(udp.r2o_observe_packet_at_hook(&packet, start, hook));
            assert!(
                quic.capture_hello_at_hook(&packet, hook)
                    .is_some_and(|hello| hello.host.is_empty())
            );
            out.push_str(&format!(
                "Q5 empty-name first ring_live={} qsnap={} plan_done={}\n",
                quic.initial_ring.len(),
                quic.qsnap_done,
                u8::from(udp.r2o_plan_applied(&packet))
            ));
            assert!(udp.r2o_observe_packet_at_hook(
                &packet,
                start + Duration::from_millis(1),
                hook
            ));
            assert!(
                quic.capture_hello_at_hook(&packet, hook).is_none(),
                "повторный пустой host не отдаётся"
            );
            out.push_str(&format!(
                "Q5 empty-name second ring_live={} qsnap={} plan_done={}\n",
                quic.initial_ring.len(),
                quic.qsnap_done,
                u8::from(udp.r2o_plan_applied(&packet))
            ));
        }

        // Q6: Retry/неполный Initial не взводит qsnap; именованный Initial
        // нового полёта собирает снимок и очищает записи потока.
        {
            let start = Instant::now();
            let first = ipv4_packet(client, server, 50_001, 443, INITIAL_FIRST);
            let retry = ipv4_packet(
                client,
                server,
                50_001,
                443,
                &[
                    0xf0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 4, 9, 9, 9, 9,
                ],
            );
            let named = ipv4_packet(client, server, 50_001, 443, INITIAL);
            let mut udp = R2oUdpSessions::new().unwrap();
            let mut quic = R2oQuicSessions::default();
            assert!(udp.r2o_observe_packet_at_hook(&first, start, hook));
            // Имя из первого Initial уже есть,
            // хотя ClientHello не целый; `qsnap_done` при этом не ставится.
            assert_eq!(
                quic.capture_hello_at_hook(&first, hook)
                    .expect("имя из неполного ClientHello")
                    .host,
                b"example.com"
            );
            out.push_str(&format!(
                "Q6 incomplete first ring_live={} qsnap={} plan_done={}\n",
                quic.initial_ring.len(),
                quic.qsnap_done,
                u8::from(udp.r2o_plan_applied(&first))
            ));
            assert!(quic.capture_hello_at_hook(&retry, hook).is_none());
            out.push_str(&format!(
                "Q6 retry ignored ring_live={} qsnap={} plan_done={}\n",
                quic.initial_ring.len(),
                quic.qsnap_done,
                u8::from(udp.r2o_plan_applied(&retry))
            ));
            assert!(
                quic.capture_hello_at_hook(&named, hook)
                    .is_some_and(|hello| hello.host == b"example.com")
            );
            out.push_str(&format!(
                "Q6 named-after-retry ring_live={} qsnap={} plan_done={} quic_name=\"{}\"\n",
                quic.initial_ring.len(),
                quic.qsnap_done,
                u8::from(udp.r2o_plan_applied(&named)),
                String::from_utf8_lossy(quic.r2o_last_quic_name())
            ));
        }

        // Q7: разрез payload на две посылки — C отвергает датаграмму целиком.
        {
            let start = Instant::now();
            let plan = Plan::parse_wire(&split_diff_plan()).expect("split plan");
            let packet = ipv4_packet(client, server, 50_001, 443, INITIAL);
            let mut udp = R2oUdpSessions::new().unwrap();
            let mut quic = R2oQuicSessions::default();
            assert!(udp.r2o_observe_packet_at_hook(&packet, start, hook));
            assert!(
                quic.capture_hello_at_hook(&packet, hook)
                    .is_some_and(|hello| hello.host == b"example.com")
            );
            let mut tcp = TcpSessions::default();
            let decision = decide_with_session(&mut tcp, &plan, &packet);
            let PacketDecision::RefusedUdp { note } = decision else {
                panic!("ожидался RefusedUdp, получено {decision:?}");
            };
            assert_eq!(
                note,
                "план режет датаграмму на части — для UDP это порча, не разрез"
            );
            out.push_str(&format!(
                "Q7 split-payload first applied=0 skip=1 skipped=\"{note}\" n=0 plan_done={} sends_left=0 ring={} ring_live={} qsnap={} quic_name=\"{}\" shape_miss={} verdict=0\n",
                u8::from(udp.r2o_plan_applied(&packet)),
                quic.r2o_init_ring_done(),
                quic.r2o_init_ring_len(),
                quic.r2o_qsnap_done(),
                String::from_utf8_lossy(quic.r2o_last_quic_name()),
                u8::from(quic.r2o_last_quic_shape_miss())
            ));
        }

        // Q8: HOLD не поддержан — отказ без единой посылки, оригинал ACCEPT.
        {
            let start = Instant::now();
            let plan = Plan::parse_wire(&quic_diff_plan()).expect("quic plan");
            let packet = ipv4_packet(client, server, 50_001, 443, INITIAL);
            let mut udp = R2oUdpSessions::new().unwrap();
            let mut quic = R2oQuicSessions::default();
            assert!(udp.r2o_observe_packet_at_hook(&packet, start, hook));
            assert!(
                quic.capture_hello_at_hook(&packet, hook)
                    .is_some_and(|hello| hello.host == b"example.com")
            );
            let decision =
                crate::engine::r2o_decide_udp_actions(&plan, &packet, hold_actions(&packet));
            let PacketDecision::RefusedUdp { note } = decision else {
                panic!("ожидался RefusedUdp, получено {decision:?}");
            };
            assert_eq!(note, "удержание оригинала не поддержано");
            out.push_str(&format!(
                "Q8 hold-fate first applied=0 skip=1 skipped=\"{note}\" n=0 plan_done={} sends_left=0 ring={} ring_live={} qsnap={} quic_name=\"{}\" shape_miss={} verdict=0\n",
                u8::from(udp.r2o_plan_applied(&packet)),
                quic.r2o_init_ring_done(),
                quic.r2o_init_ring_len(),
                quic.r2o_qsnap_done(),
                String::from_utf8_lossy(quic.r2o_last_quic_name()),
                u8::from(quic.r2o_last_quic_shape_miss())
            ));
        }

        // Q9: проба контроллера — имя и план есть, ring/qsnap пусты;
        // повтор даёт точный C-текст «поток уже показывал приветствие».
        {
            let start = Instant::now();
            let plan = Plan::parse_wire(&plain_quic_diff_plan()).expect("plain plan");
            let packet = ipv4_packet(client, server, 50_001, 443, INITIAL);
            let mut udp = R2oUdpSessions::new().unwrap();
            let mut quic = R2oQuicSessions::default();
            assert!(udp.r2o_observe_packet_at_hook(&packet, start, hook));
            quic.r2o_clear_quic_audit();
            let hello = quic
                .r2o_capture_hello_probe_at_hook(&packet, hook)
                .expect("имя пробы");
            assert_eq!(hello.host, b"example.com");
            assert!(hello.snapshot.is_none(), "у пробы снимка нет");
            assert_eq!(quic.r2o_init_ring_len(), 0);
            assert_eq!(quic.r2o_qsnap_done(), 0);
            assert!(udp.r2o_mark_hello_seen(&packet, true));
            let mut tcp = TcpSessions::default();
            let decision = decide_with_session(&mut tcp, &plan, &packet);
            let (n1, verdict1) = match &decision {
                PacketDecision::Replace(_) => (1, 1),
                PacketDecision::Transmit { packets, fate } => (
                    packets.len(),
                    u8::from(*fate == r2o_core::plan::OriginalFate::Drop),
                ),
                other => panic!("Q9 ожидался план, получено {other:?}"),
            };
            assert!(udp.r2o_mark_plan_applied_with_sends(&packet, n1));
            quic.mark_plan_applied(&packet);
            out.push_str(&format!(
                "Q9 controller-probe first applied=1 skip=0 skipped=\"\" n={n1} plan_done=1 sends_left={} ring={} ring_live={} qsnap={} quic_name=\"{}\" shape_miss=0 verdict={verdict1}\n",
                udp.r2o_sends_left_for_packet(&packet),
                quic.r2o_init_ring_done(),
                quic.r2o_init_ring_len(),
                quic.r2o_qsnap_done(),
                String::from_utf8_lossy(quic.r2o_last_quic_name())
            ));

            let sends_left = udp.r2o_sends_left_for_packet(&packet);
            quic.r2o_clear_quic_audit();
            let skip = udp
                .r2o_second_hello_skip_note(&packet)
                .expect("C saw_hello && plan_done");
            assert_eq!(skip, "поток уже показывал приветствие");
            let decision = PacketDecision::SkippedUdp { note: skip };
            out.push_str(&format!(
                "Q9 controller-probe second applied=0 skip=1 skipped=\"{skip}\" n=0 plan_done=1 sends_left={sends_left} ring={} ring_live={} qsnap={} quic_name=\"{}\" shape_miss=0 verdict=0\n",
                quic.r2o_init_ring_done(),
                quic.r2o_init_ring_len(),
                quic.r2o_qsnap_done(),
                String::from_utf8_lossy(quic.r2o_last_quic_name())
            ));
            assert_eq!(
                decision,
                PacketDecision::SkippedUdp {
                    note: "поток уже показывал приветствие"
                }
            );
        }

        // Q10: план уже применён к потоку без имени — именованный Initial
        // даёт ветку plan_done ДРУГИМ текстом, но снимок уже снимается.
        {
            let start = Instant::now();
            let plan = Plan::parse_wire(&plain_quic_diff_plan()).expect("plain plan");
            let unnamed = ipv4_packet(client, server, 50_001, 443, INITIAL_NO_SNI);
            let mut udp = R2oUdpSessions::new().unwrap();
            let mut quic = R2oQuicSessions::default();
            assert!(udp.r2o_observe_packet_at_hook(&unnamed, start, hook));
            quic.r2o_clear_quic_audit();
            assert!(
                quic.capture_hello_at_hook(&unnamed, hook)
                    .is_some_and(|hello| hello.host.is_empty())
            );
            udp.r2o_mark_hello_seen(&unnamed, false);
            assert!(udp.r2o_plan_applied_skip_note(&unnamed, true).is_none());
            let mut tcp = TcpSessions::default();
            let decision = decide_with_session(&mut tcp, &plan, &unnamed);
            let (n1, verdict1) = match &decision {
                PacketDecision::Replace(_) => (1, 1),
                PacketDecision::Transmit { packets, fate } => (
                    packets.len(),
                    u8::from(*fate == r2o_core::plan::OriginalFate::Drop),
                ),
                other => panic!("Q10 ожидался план, получено {other:?}"),
            };
            assert!(udp.r2o_mark_plan_applied_with_sends(&unnamed, n1));
            quic.mark_plan_applied(&unnamed);
            out.push_str(&format!(
                "Q10 plan-done first applied=1 skip=0 skipped=\"\" n={n1} plan_done=1 sends_left={} ring={} ring_live={} qsnap={} quic_name=\"{}\" shape_miss=0 verdict={verdict1}\n",
                udp.r2o_sends_left_for_packet(&unnamed),
                quic.r2o_init_ring_done(),
                quic.r2o_init_ring_len(),
                quic.r2o_qsnap_done(),
                String::from_utf8_lossy(quic.r2o_last_quic_name())
            ));

            let next = start + Duration::from_millis(1);
            assert!(udp.r2o_observe_packet_at_hook(&unnamed, next, hook));
            let sends_left = udp.r2o_sends_left_for_packet(&unnamed);
            assert!(udp.r2o_second_hello_skip_note(&unnamed).is_none());
            quic.r2o_clear_quic_audit();
            assert!(
                quic.capture_hello_at_hook(&unnamed, hook).is_none(),
                "повторный пустой host не отдаётся"
            );
            let skip = udp
                .r2o_plan_applied_skip_note(&unnamed, true)
                .expect("C plan_done");
            assert_eq!(skip, "план уже применён к этому потоку");
            udp.r2o_mark_hello_seen(&unnamed, false);
            out.push_str(&format!(
                "Q10 plan-done second applied=0 skip=1 skipped=\"{skip}\" n=0 plan_done=1 sends_left={sends_left} ring={} ring_live={} qsnap={} quic_name=\"{}\" shape_miss=0 verdict=0\n",
                quic.r2o_init_ring_done(),
                quic.r2o_init_ring_len(),
                quic.r2o_qsnap_done(),
                String::from_utf8_lossy(quic.r2o_last_quic_name())
            ));
        }

        // Q11/Q12: wire_count > R2O_RESULT_MAX — отказ до судьбы оригинала.
        for (label, fate) in [
            ("Q11 wire-count accept", r2o_core::plan::OriginalFate::Pass),
            ("Q12 wire-count hold", r2o_core::plan::OriginalFate::Hold),
        ] {
            let start = Instant::now();
            let plan = Plan::parse_wire(&quic_diff_plan()).expect("quic plan");
            let packet = ipv4_packet(client, server, 50_001, 443, INITIAL);
            let mut udp = R2oUdpSessions::new().unwrap();
            let mut quic = R2oQuicSessions::default();
            assert!(udp.r2o_observe_packet_at_hook(&packet, start, hook));
            quic.r2o_clear_quic_audit();
            assert!(
                quic.capture_hello_at_hook(&packet, hook)
                    .is_some_and(|hello| hello.host == b"example.com")
            );
            let decision = crate::engine::r2o_decide_udp_actions(
                &plan,
                &packet,
                many_fake_actions(&packet, r2o_core::plan::WIRE_BATCH_MAX + 1, fate),
            );
            let PacketDecision::RefusedUdp { note } = decision else {
                panic!("{label}: ожидался RefusedUdp, получено {decision:?}");
            };
            assert_eq!(
                note,
                "план описывает больше посылок, чем вмещает буфер результата"
            );
            out.push_str(&format!(
                "{label} applied=0 skip=1 skipped=\"{note}\" n=0 plan_done={} sends_left=0 ring={} ring_live={} qsnap={} quic_name=\"{}\" shape_miss={} verdict=0\n",
                u8::from(udp.r2o_plan_applied(&packet)),
                quic.r2o_init_ring_done(),
                quic.r2o_init_ring_len(),
                quic.r2o_qsnap_done(),
                String::from_utf8_lossy(quic.r2o_last_quic_name()),
                u8::from(quic.r2o_last_quic_shape_miss())
            ));
        }

        // Q13: SNI-first неполный ClientHello — имя есть и план применён,
        // assembly_complete=0: ring остаётся, qsnap не взведён; повтор
        // выходит по `saw_hello && plan_done` до разбора.
        {
            let start = Instant::now();
            let plan = Plan::parse_wire(&plain_quic_diff_plan()).expect("plain plan");
            let packet = ipv4_packet(client, server, 50_001, 443, INITIAL_FIRST);
            let mut udp = R2oUdpSessions::new().unwrap();
            let mut quic = R2oQuicSessions::default();
            assert!(udp.r2o_observe_packet_at_hook(&packet, start, hook));
            quic.r2o_clear_quic_audit();
            let hello = quic
                .capture_hello_at_hook(&packet, hook)
                .expect("имя из неполного ClientHello");
            assert_eq!(hello.host, b"example.com");
            assert!(hello.snapshot.is_none(), "assembly_complete=0");
            assert!(udp.r2o_mark_hello_seen(&packet, true));
            let mut tcp = TcpSessions::default();
            let decision = decide_with_session(&mut tcp, &plan, &packet);
            let (n1, verdict1) = match &decision {
                PacketDecision::Replace(_) => (1, 1),
                PacketDecision::Transmit { packets, fate } => (
                    packets.len(),
                    u8::from(*fate == r2o_core::plan::OriginalFate::Drop),
                ),
                other => panic!("Q13 ожидался план, получено {other:?}"),
            };
            assert!(udp.r2o_mark_plan_applied_with_sends(&packet, n1));
            quic.mark_plan_applied(&packet);
            out.push_str(&format!(
                "Q13 sni-first incomplete first applied=1 skip=0 skipped=\"\" n={n1} plan_done=1 sends_left={} ring={} ring_live={} qsnap={} quic_name=\"{}\" shape_miss=0 verdict={verdict1}\n",
                udp.r2o_sends_left_for_packet(&packet),
                quic.r2o_init_ring_done(),
                quic.r2o_init_ring_len(),
                quic.r2o_qsnap_done(),
                String::from_utf8_lossy(quic.r2o_last_quic_name())
            ));

            let sends_left = udp.r2o_sends_left_for_packet(&packet);
            quic.r2o_clear_quic_audit();
            let skip = udp
                .r2o_second_hello_skip_note(&packet)
                .expect("C saw_hello && plan_done");
            assert_eq!(skip, "поток уже показывал приветствие");
            out.push_str(&format!(
                "Q13 sni-first incomplete second applied=0 skip=1 skipped=\"{skip}\" n=0 plan_done=1 sends_left={sends_left} ring={} ring_live={} qsnap={} quic_name=\"{}\" shape_miss=0 verdict=0\n",
                quic.r2o_init_ring_done(),
                quic.r2o_init_ring_len(),
                quic.r2o_qsnap_done(),
                String::from_utf8_lossy(quic.r2o_last_quic_name())
            ));
        }

        // Q14: сериализованный план с 27 фальшивками — реальный путь
        // `Plan::apply`, а не инъекция. C отвергает по wire_count; Rust
        // ограничивает сборку раньше и отдаёт тот же текст.
        {
            let start = Instant::now();
            let plan = Plan::parse_wire(&overflow_quic_diff_plan()).expect("overflow plan");
            let packet = ipv4_packet(client, server, 50_001, 443, INITIAL);
            let mut udp = R2oUdpSessions::new().unwrap();
            let mut quic = R2oQuicSessions::default();
            assert!(udp.r2o_observe_packet_at_hook(&packet, start, hook));
            quic.r2o_clear_quic_audit();
            assert!(
                quic.capture_hello_at_hook(&packet, hook)
                    .is_some_and(|hello| hello.host == b"example.com")
            );
            let mut tcp = TcpSessions::default();
            let decision = decide_with_session(&mut tcp, &plan, &packet);
            let PacketDecision::RefusedUdp { note } = decision else {
                panic!("Q14: ожидался RefusedUdp, получено {decision:?}");
            };
            assert_eq!(
                note,
                "план описывает больше посылок, чем вмещает буфер результата"
            );
            out.push_str(&format!(
                "Q14 serialized 27-fakes applied=0 skip=1 skipped=\"{note}\" n=0 plan_done={} sends_left=0 ring={} ring_live={} qsnap={} quic_name=\"{}\" shape_miss={} verdict=0\n",
                u8::from(udp.r2o_plan_applied(&packet)),
                quic.r2o_init_ring_done(),
                quic.r2o_init_ring_len(),
                quic.r2o_qsnap_done(),
                String::from_utf8_lossy(quic.r2o_last_quic_name()),
                u8::from(quic.r2o_last_quic_shape_miss())
            ));
        }

        if let Ok(path) = std::env::var("R2O_QUIC_STATEFUL_EDGES_OUTPUT") {
            std::fs::write(path, out).unwrap();
        }
    }
}

#[cfg(test)]
mod layout_tests {
    #[test]
    fn компактная_раскладка_структур() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(std::mem::size_of::<super::FlowState>(), 160);
            assert_eq!(std::mem::align_of::<super::FlowState>(), 8);
            assert_eq!(std::mem::size_of::<super::FlowKey>(), 40);
            assert_eq!(std::mem::align_of::<super::FlowKey>(), 2);
            assert_eq!(std::mem::size_of::<super::R2oQuicSessions>(), 720);
            assert_eq!(std::mem::align_of::<super::R2oQuicSessions>(), 8);
        }
        #[cfg(target_pointer_width = "32")]
        {
            assert_eq!(std::mem::size_of::<super::FlowState>(), 128);
            assert_eq!(std::mem::align_of::<super::FlowState>(), 4);
            assert_eq!(std::mem::size_of::<super::FlowKey>(), 40);
            assert_eq!(std::mem::align_of::<super::FlowKey>(), 2);
            assert_eq!(std::mem::size_of::<super::R2oQuicSessions>(), 476);
            assert_eq!(std::mem::align_of::<super::R2oQuicSessions>(), 4);
        }
    }
}
