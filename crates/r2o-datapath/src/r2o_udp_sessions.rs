use crate::flow_capacity::R2oFlowCapacity;
use crate::netlink::{
    R2O_NF_INET_LOCAL_IN, R2O_NF_INET_LOCAL_OUT, R2O_NF_INET_POST_ROUTING, R2O_NF_INET_PRE_ROUTING,
};
use crate::r2o_quic::R2oUdpExchangeEvent;
use r2o_core::addr::Address;
use r2o_core::capacity::{
    CapacityPolicy, CapacityRelease, MaintenanceBudget, maintain_hash_map, maintain_vec_deque,
};
use r2o_core::control::{KEY_LEN, R2oUdpSuspectEvent};
use r2o_core::packet::PacketView;
use std::collections::{HashMap, TryReserveError, VecDeque};
use std::time::{Duration, Instant};

const UDP_IDLE: Duration = Duration::from_secs(120);
const UDP_HELLO_WINDOW: u8 = 8;
const R2O_UDP_PROOF_NONE: u8 = 0;
const R2O_UDP_PROOF_STUN: u8 = 2;
const STUN_TRANSACTION_ID_LEN: usize = 12;
const STUN_SILENCE: Duration = Duration::from_secs(2);
const STUN_OBSERVATION_WINDOW: Duration = Duration::from_secs(20);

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
pub(crate) struct R2oUdpFlowKey {
    low: Endpoint,
    high: Endpoint,
}

impl R2oUdpFlowKey {
    fn new(source: Endpoint, destination: Endpoint) -> Self {
        if source.order_key() <= destination.order_key() {
            Self {
                low: source,
                high: destination,
            }
        } else {
            Self {
                low: destination,
                high: source,
            }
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

struct StunFlow {
    client: Endpoint,
    server: Endpoint,
    transaction_id: [u8; STUN_TRANSACTION_ID_LEN],
    exchange_told: bool,
    proof_told: bool,
    address_attempts: Option<Box<[Option<StunAttempt>; 4]>>,
}

#[derive(Clone, Copy)]
struct StunAttempt {
    transaction_id: [u8; STUN_TRANSACTION_ID_LEN],
    started: Instant,
    repeated: bool,
    finished: bool,
    fragmented: bool,
}

fn stun_packet_transaction(
    packet: &[u8],
) -> Option<(R2oUdpFlowKey, &[u8; STUN_TRANSACTION_ID_LEN])> {
    let view = PacketView::parse(packet)?;
    let payload = packet.get(view.udp_payload_range(packet)?)?;
    Some((
        flow_key_from_packet(packet)?,
        payload.get(8..20)?.try_into().ok()?,
    ))
}

impl StunAttempt {
    fn needs_measurement(&self, now: Instant) -> bool {
        let age = now.saturating_duration_since(self.started);
        self.repeated && !self.finished && (STUN_SILENCE..STUN_OBSERVATION_WINDOW).contains(&age)
    }
}

bitflags::bitflags! {
    /// Признаки состояния UDP-потока.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    struct UdpFlowFlags: u8 {
        const PLAN_APPLIED = 1 << 0;
        const DAMAGED = 1 << 1;
        const QUIC_DENY = 1 << 2;
        const HELLO_SEEN = 1 << 3;
        const QUIC_HELLO_COUNTED = 1 << 4;
        const CONTROLLER_PROBE = 1 << 5;
        const HOLD_REPLAY_FIRST = 1 << 6;
    }
}

struct FlowState {
    raw_generation: u64,
    last_seen: Instant,
    /// STUN-состояние создаётся только для распознанных потоков.
    stun: Option<Box<StunFlow>>,
    /// C `fl->sends_left` для UDP-исполнения: n_out + оригинал.
    plan_sends_left: u8,
    hold_attempts: u8,
    r2o_client_packets_seen: u8,
    flags: UdpFlowFlags,
    r2o_client_is_low: Option<bool>,
}

fn flow_endpoints_from_packet(packet: &[u8]) -> Option<(Endpoint, Endpoint)> {
    let view = PacketView::parse(packet)
        .filter(|view| view.protocol == 17 && view.fragment & 0x1fff == 0)?;
    let udp = packet.get(view.l4_offset..view.total_len)?;
    if udp.len() < 8 {
        return None;
    }
    Some((
        Endpoint {
            address: view.src,
            port: u16::from_be_bytes([udp[0], udp[1]]),
        },
        Endpoint {
            address: view.dst,
            port: u16::from_be_bytes([udp[2], udp[3]]),
        },
    ))
}

pub(crate) fn flow_key_from_packet(packet: &[u8]) -> Option<R2oUdpFlowKey> {
    let (source, destination) = flow_endpoints_from_packet(packet)?;
    Some(R2oUdpFlowKey::new(source, destination))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oUdpTableStats {
    pub flows: usize,
    pub capacity: usize,
    pub refusals: u64,
}

/// Ограниченное состояние всех корректных UDP-кортежей datapath.
pub struct R2oUdpSessions {
    // Замеры stage43_slab_bench для значения 40 байт: HashMap экономит до 10%
    // памяти на типичной ёмкости, дешевле при удалении/заполнении и не делает
    // лишний переход по массиву слотов на каждом пакете.
    flows: HashMap<R2oUdpFlowKey, FlowState>,
    raw_generation: u64,
    udp_exchange_events: VecDeque<R2oUdpExchangeEvent>,
    flows_release: CapacityRelease,
    events_release: CapacityRelease,
    flow_capacity: R2oFlowCapacity,
    refusals: u64,
    /// Применения плана к UDP-потоку.
    applied: u64,
    /// Первые обратные датаграммы.
    exchanges: u64,
    r2o_quic_hello_flows: u64,
    r2o_quic_hellos_with_sni: u64,
    r2o_idle_timeout: Duration,
}

impl R2oUdpSessions {
    pub fn diagnostic_capacity(&self) -> (usize, usize) {
        (self.flows.len(), self.flows.capacity())
    }

    pub fn diagnostic_slot_bytes(&self) -> usize {
        if self.flows.capacity() == 0 {
            return 0;
        }
        // std HashMap — это hashbrown: корзины степени двойки и байт контроля.
        self.flows
            .capacity()
            .next_power_of_two()
            .saturating_mul(std::mem::size_of::<(R2oUdpFlowKey, FlowState)>().saturating_add(1))
    }

    /// Адаптивно освободить избыточную ёмкость UDP-таблиц после пиков.
    pub fn maintain(&mut self, now: Instant, budget: &mut MaintenanceBudget) {
        maintain_hash_map(
            &mut self.flows,
            &mut self.flows_release,
            now,
            CapacityPolicy::STREAMING,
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

    pub fn new() -> Result<Self, TryReserveError> {
        Self::with_capacity(R2oFlowCapacity::default())
    }

    /// Создать таблицу UDP-потоков заданного размера с проверкой выделения памяти.
    pub fn with_capacity(flow_capacity: R2oFlowCapacity) -> Result<Self, TryReserveError> {
        Ok(Self {
            flows: HashMap::new(),
            raw_generation: 0,
            udp_exchange_events: VecDeque::new(),
            flows_release: CapacityRelease::default(),
            events_release: CapacityRelease::default(),
            flow_capacity,
            refusals: 0,
            applied: 0,
            exchanges: 0,
            r2o_quic_hello_flows: 0,
            r2o_quic_hellos_with_sni: 0,
            r2o_idle_timeout: UDP_IDLE,
        })
    }

    /// Настроить срок хранения состояния UDP-потоков.
    pub fn r2o_set_idle_timeout(&mut self, timeout: Duration) {
        self.r2o_idle_timeout = timeout;
    }

    /// Обновить поток, если пакет содержит целый UDP-заголовок.
    pub fn observe_packet(&mut self, packet: &[u8], now: Instant) -> bool {
        self.r2o_observe_packet_at_hook(packet, now, None)
    }

    /// Обновить поток и счётчик клиентских датаграмм с учётом направления NFQUEUE.
    pub fn r2o_observe_packet_at_hook(
        &mut self,
        packet: &[u8],
        now: Instant,
        hook: Option<u8>,
    ) -> bool {
        self.r2o_observe_packet_mode(packet, now, hook, false)
    }

    /// Обновить поток зонда без учёта в пользовательской статистике UDP.
    pub fn r2o_observe_probe_packet_at_hook(
        &mut self,
        packet: &[u8],
        now: Instant,
        hook: Option<u8>,
    ) -> bool {
        self.r2o_observe_packet_mode(packet, now, hook, true)
    }

    fn r2o_observe_packet_mode(
        &mut self,
        packet: &[u8],
        now: Instant,
        hook: Option<u8>,
        controller_probe: bool,
    ) -> bool {
        let Some(key) = flow_key_from_packet(packet) else {
            return false;
        };
        let r2o_known_client_is_low = self
            .flows
            .get(&key)
            .and_then(|r2o_flow| r2o_flow.r2o_client_is_low);
        let (r2o_client_packet, r2o_client_is_low) =
            r2o_udp_packet_direction(packet, key, hook, r2o_known_client_is_low)
                .unwrap_or((false, r2o_known_client_is_low));

        if let Some(flow) = self.flows.get_mut(&key) {
            flow.last_seen = now;
            if controller_probe {
                flow.flags.insert(UdpFlowFlags::CONTROLLER_PROBE);
            }
            flow.r2o_client_is_low = r2o_client_is_low;
            if r2o_client_packet {
                flow.r2o_client_packets_seen = flow.r2o_client_packets_seen.saturating_add(1);
            }
            return true;
        }
        if self.flows.len() >= self.flow_capacity.limit() {
            if !controller_probe {
                self.refusals = self.refusals.saturating_add(1);
            }
            return false;
        }
        // Новый поток занимает место в таблице только при удачном росте.
        if self.flows.try_reserve(1).is_err() {
            if !controller_probe {
                self.refusals = self.refusals.saturating_add(1);
            }
            return false;
        }
        self.raw_generation = self.raw_generation.wrapping_add(1).max(1);
        self.flows.insert(
            key,
            FlowState {
                raw_generation: self.raw_generation,
                last_seen: now,
                stun: None,
                plan_sends_left: 0,
                hold_attempts: 0,
                r2o_client_packets_seen: u8::from(r2o_client_packet),
                flags: if controller_probe {
                    UdpFlowFlags::CONTROLLER_PROBE
                } else {
                    UdpFlowFlags::empty()
                },
                r2o_client_is_low,
            },
        );
        true
    }

    pub fn raw_context(&self, packet: &[u8]) -> Option<crate::raw_discovery::RawUdpContext> {
        let (source, destination) = flow_endpoints_from_packet(packet)?;
        let key = R2oUdpFlowKey::new(source, destination);
        let flow = self.flows.get(&key)?;
        let side = flow.r2o_client_is_low?;
        if flow.flags.contains(UdpFlowFlags::CONTROLLER_PROBE)
            || flow.flags.contains(UdpFlowFlags::PLAN_APPLIED)
            || flow.flags.contains(UdpFlowFlags::DAMAGED)
            || flow.flags.contains(UdpFlowFlags::QUIC_DENY)
        {
            return None;
        }
        Some(crate::raw_discovery::RawUdpContext {
            key: key.wire_key(),
            generation: flow.raw_generation,
            client_is_low: side,
            reverse: (source == key.low) != side,
            recognized: flow.flags.contains(UdpFlowFlags::HELLO_SEEN) || flow.stun.is_some(),
        })
    }

    /// Связать ответный STUN Binding с первым запросом UDP-потока.
    pub fn r2o_observe_stun_packet_at_hook(
        &mut self,
        packet: &[u8],
        now: Instant,
        hook: Option<u8>,
    ) {
        let Some(view) = PacketView::parse(packet)
            .filter(|view| view.protocol == 17 && view.fragment & 0x1fff == 0)
        else {
            return;
        };
        let Some(udp) = packet.get(view.l4_offset..view.total_len) else {
            return;
        };
        if udp.len() < 8 {
            return;
        }
        let Some(payload_range) = view.udp_payload_range(packet) else {
            return;
        };
        let Some(payload) = packet.get(payload_range) else {
            return;
        };
        let key = R2oUdpFlowKey::new(
            Endpoint {
                address: view.src,
                port: u16::from_be_bytes([udp[0], udp[1]]),
            },
            Endpoint {
                address: view.dst,
                port: u16::from_be_bytes([udp[2], udp[3]]),
            },
        );
        let source = Endpoint {
            address: view.src,
            port: u16::from_be_bytes([udp[0], udp[1]]),
        };
        let destination = Endpoint {
            address: view.dst,
            port: u16::from_be_bytes([udp[2], udp[3]]),
        };
        // C `handle_udp` доказывает клиентскую сторону крючком ЛИБО уже
        // известным направлением потока (`fl->dir_known`), а не только
        // OUTPUT/POSTROUTING. На FORWARD запрос голоса приходит после того,
        // как направление установлено другим пакетом, и STUN-транзакция
        // обязана сохраниться так же, как на POSTROUTING.
        let known_client_is_low = self.flows.get(&key).and_then(|flow| flow.r2o_client_is_low);
        let (client_packet, _) = r2o_udp_packet_direction(packet, key, hook, known_client_is_low)
            .unwrap_or((false, known_client_is_low));

        let Some(flow) = self.flows.get_mut(&key) else {
            return;
        };
        flow.last_seen = now;

        if client_packet && r2o_core::stun::is_binding_request(payload) {
            let Some(transaction_id) = payload.get(8..20).and_then(|bytes| bytes.try_into().ok())
            else {
                return;
            };
            let stun = flow.stun.get_or_insert_with(|| {
                Box::new(StunFlow {
                    client: source,
                    server: destination,
                    transaction_id,
                    exchange_told: false,
                    proof_told: false,
                    address_attempts: None,
                })
            });
            if source != stun.client
                || destination != stun.server
                || (view.family == 4
                    && r2o_core::stun::is_discord_voice_request(payload, destination.port))
            {
                return;
            }
            let attempts = stun
                .address_attempts
                .get_or_insert_with(|| Box::new([None; 4]));
            if let Some(attempt) = attempts
                .iter_mut()
                .flatten()
                .find(|attempt| attempt.transaction_id == transaction_id)
            {
                attempt.repeated = true;
            } else {
                let oldest = attempts
                    .iter_mut()
                    .min_by_key(|attempt| attempt.map(|entry| entry.started))
                    .expect("четыре слота STUN");
                *oldest = Some(StunAttempt {
                    transaction_id,
                    started: now,
                    repeated: false,
                    finished: false,
                    fragmented: false,
                });
            }
            return;
        }

        let Some(stun) = flow.stun.as_mut() else {
            return;
        };
        if source == stun.client && destination == stun.server {
            return;
        }
        if source != stun.server || destination != stun.client {
            return;
        }

        if let Some(attempts) = stun.address_attempts.as_mut()
            && let Some(id) = payload.get(8..20)
            && let Some(attempt) = attempts
                .iter_mut()
                .flatten()
                .find(|attempt| attempt.transaction_id == id)
            && (r2o_core::stun::verified_binding_address(payload, &attempt.transaction_id)
                .is_some()
                || r2o_core::stun::is_binding_error_for(payload, &attempt.transaction_id))
        {
            attempt.finished = true;
        }

        let proof_matches = r2o_core::stun::is_binding_response_for(payload, &stun.transaction_id);
        if proof_matches && !stun.proof_told {
            stun.proof_told = true;
            stun.exchange_told = true;
            self.exchanges = self.exchanges.saturating_add(1);
            if self.udp_exchange_events.len() < self.flow_capacity.limit()
                && self.udp_exchange_events.try_reserve(1).is_ok()
            {
                self.udp_exchange_events.push_back(R2oUdpExchangeEvent {
                    key: key.wire_key(),
                    code: R2O_UDP_PROOF_STUN,
                    num: payload.len().min(u32::MAX as usize) as u32,
                });
            }
        } else if !stun.exchange_told {
            stun.exchange_told = true;
            self.exchanges = self.exchanges.saturating_add(1);
            if self.udp_exchange_events.len() < self.flow_capacity.limit()
                && self.udp_exchange_events.try_reserve(1).is_ok()
            {
                self.udp_exchange_events.push_back(R2oUdpExchangeEvent {
                    key: key.wire_key(),
                    code: R2O_UDP_PROOF_NONE,
                    num: payload.len().min(u32::MAX as usize) as u32,
                });
            }
        }
    }

    /// Забрать накопленные события UDP-обмена и STUN-подтверждения.
    pub fn r2o_take_udp_exchange_events(&mut self) -> Vec<R2oUdpExchangeEvent> {
        self.udp_exchange_events.drain(..).collect()
    }

    fn address_stun_attempt(&self, packet: &[u8]) -> Option<&StunAttempt> {
        let (key, txid) = stun_packet_transaction(packet)?;
        self.flows
            .get(&key)?
            .stun
            .as_ref()?
            .address_attempts
            .as_ref()?
            .iter()
            .flatten()
            .find(|attempt| attempt.transaction_id == *txid)
    }

    pub fn address_stun_can_fragment(&self, packet: &[u8]) -> bool {
        self.r2o_client_flow(packet)
            .is_some_and(|flow| !flow.flags.contains(UdpFlowFlags::DAMAGED))
            && self
                .address_stun_attempt(packet)
                .is_some_and(|attempt| !attempt.fragmented)
    }

    pub fn address_stun_provable(&self, packet: &[u8]) -> bool {
        self.address_stun_attempt(packet)
            .is_some_and(|attempt| attempt.fragmented && !attempt.repeated)
    }

    pub fn note_address_stun_fragmented(&mut self, packet: &[u8]) {
        let Some((key, txid)) = stun_packet_transaction(packet) else {
            return;
        };
        if let Some(attempt) = self
            .flows
            .get_mut(&key)
            .and_then(|flow| flow.stun.as_mut())
            .and_then(|stun| stun.address_attempts.as_mut())
            .and_then(|attempts| {
                attempts
                    .iter_mut()
                    .flatten()
                    .find(|attempt| attempt.transaction_id == *txid)
            })
        {
            attempt.fragmented = true;
        }
    }

    /// Сообщить повтор Binding Request в тишину только при видимой обратной очереди.
    pub fn sweep_stun_suspects(
        &mut self,
        now: Instant,
        mut send: impl FnMut(&R2oUdpSuspectEvent) -> bool,
    ) {
        let keys: Vec<R2oUdpFlowKey> = self.flows.keys().copied().collect();
        for key in keys {
            let Some(flow) = self.flows.get_mut(&key) else {
                continue;
            };
            if flow.flags.contains(UdpFlowFlags::CONTROLLER_PROBE)
                || flow.flags.contains(UdpFlowFlags::DAMAGED)
            {
                continue;
            }
            let Some(stun) = flow.stun.as_mut() else {
                continue;
            };
            let Some(attempts) = stun.address_attempts.as_mut() else {
                continue;
            };
            if attempts
                .iter()
                .flatten()
                .any(|attempt| attempt.needs_measurement(now))
                && send(&R2oUdpSuspectEvent {
                    key: key.wire_key(),
                    client_is_low: stun.client == key.low,
                    planned: flow.flags.contains(UdpFlowFlags::PLAN_APPLIED),
                })
            {
                for attempt in attempts
                    .iter_mut()
                    .flatten()
                    .filter(|attempt| attempt.needs_measurement(now))
                {
                    attempt.finished = true;
                }
            }
        }
    }

    /// Применения плана к UDP-потоку.
    pub fn session_applied(&self) -> u64 {
        self.applied
    }

    /// Первые обратные датаграммы UDP.
    pub fn session_exchanges(&self) -> u64 {
        self.exchanges
    }

    /// Проверить, применялся ли уже план к этому UDP-потоку.
    /// C `out->skipped = "план уже применён к этому потоку"`: второй
    /// Initial после успешного применения плана проходит без повторного.
    pub fn r2o_skip_plan_applied(&self, packet: &[u8]) -> bool {
        self.r2o_plan_applied(packet)
    }

    pub fn r2o_plan_applied(&self, packet: &[u8]) -> bool {
        flow_key_from_packet(packet)
            .and_then(|key| self.flows.get(&key))
            .is_some_and(|flow| flow.flags.contains(UdpFlowFlags::PLAN_APPLIED))
    }

    /// Клиентская сторона уже известного UDP-потока. C проверяет пропуски
    /// `handle_udp` только после того, как доказал клиентское направление.
    fn r2o_client_flow(&self, packet: &[u8]) -> Option<&FlowState> {
        let (source, destination) = flow_endpoints_from_packet(packet)?;
        let key = R2oUdpFlowKey::new(source, destination);
        let flow = self.flows.get(&key)?;
        let source_is_low = source.order_key() <= destination.order_key();
        let client = match flow.r2o_client_is_low {
            Some(client_is_low) => source_is_low == client_is_low,
            None => destination.port == 443 && source.port != 443,
        };
        client.then_some(flow)
    }

    /// C `(fl->saw_hello && fl->plan_done && !fl->udp_replan) ||
    /// fl->fwd_pkts > D2K_HELLO_WINDOW`: точный текст до разбора содержимого.
    /// `quic_hello_counted` взводится только именем, как C `saw_hello`;
    /// `r2o_client_packets_seen` соответствует `fwd_pkts` (текущий пакет уже
    /// учтён `observe`).
    pub fn r2o_second_hello_skip_note(&self, packet: &[u8]) -> Option<&'static str> {
        let flow = self.r2o_client_flow(packet)?;
        if (flow.flags.contains(UdpFlowFlags::PLAN_APPLIED)
            && flow.flags.contains(UdpFlowFlags::QUIC_HELLO_COUNTED))
            || flow.r2o_client_packets_seen > UDP_HELLO_WINDOW
        {
            return Some(if flow.flags.contains(UdpFlowFlags::QUIC_HELLO_COUNTED) {
                "поток уже показывал приветствие"
            } else {
                "за окном поиска"
            });
        }
        None
    }

    /// C `if (fl->plan_done && !fl->udp_replan)` после выбора плана: текст
    /// «план уже применён к этому потоку». Для не-Initial и не-голоса C до
    /// этой ветки не доходит и объясняет пропуск содержимым.
    pub fn r2o_plan_applied_skip_note(
        &self,
        packet: &[u8],
        plan_available: bool,
    ) -> Option<&'static str> {
        let flow = self.r2o_client_flow(packet)?;
        if !flow.flags.contains(UdpFlowFlags::PLAN_APPLIED) {
            return None;
        }
        if flow.flags.contains(UdpFlowFlags::QUIC_HELLO_COUNTED) {
            return Some("поток уже показывал приветствие");
        }
        let view = PacketView::parse(packet).filter(|view| view.protocol == 17)?;
        let udp = packet.get(view.l4_offset..view.total_len)?;
        let payload = packet.get(view.udp_payload_range(packet)?)?;
        if payload.is_empty() {
            return Some("нет полезной нагрузки");
        }
        let destination_port = u16::from_be_bytes([udp[2], udp[3]]);
        let voice = r2o_core::stun::is_binding_request(payload)
            || r2o_core::stun::is_discord_ip_discovery_request(payload)
            || r2o_core::stun::is_discord_voice_request(payload, destination_port);
        if r2o_core::quic::r2o_quic_is_initial(payload) || voice {
            Some(if plan_available {
                "план уже применён к этому потоку"
            } else {
                "плана для этой цели нет"
            })
        } else {
            Some("не QUIC Initial и не голос Дискорда")
        }
    }

    /// Определить, является ли пакет первым клиентским пакетом потока UDP.
    /// Сохранить исключение первого UDP-пакета для повторной головы QUIC.
    pub fn r2o_mark_hold_replay_first(&mut self, packet: &[u8]) -> bool {
        let Some(flow) = flow_key_from_packet(packet).and_then(|key| self.flows.get_mut(&key))
        else {
            return false;
        };
        flow.flags.insert(UdpFlowFlags::HOLD_REPLAY_FIRST);
        true
    }

    /// Проверить первый пакет, учитывая одноразовый replay после QUIC-сборки.
    pub fn r2o_is_first_client_packet(&mut self, packet: &[u8]) -> bool {
        let Some(key) = flow_key_from_packet(packet) else {
            return false;
        };
        let Some(flow) = self.flows.get_mut(&key) else {
            return false;
        };
        let is_client = r2o_udp_packet_direction(packet, key, None, flow.r2o_client_is_low)
            .is_some_and(|(is_client, _)| is_client);
        let replay_first = flow.flags.contains(UdpFlowFlags::HOLD_REPLAY_FIRST);
        flow.flags.remove(UdpFlowFlags::HOLD_REPLAY_FIRST);
        is_client && (replay_first || flow.r2o_client_packets_seen <= 1)
    }

    /// Проверить первый клиентский пакет UDP-потока для окна поздних копий.
    ///
    /// Hook имеет приоритет (OUT/POST→клиент,
    /// IN/PRE→сервер), иначе сохранённое направление, иначе резерв по 443.
    pub fn r2o_udp_opening_at_hook(&self, packet: &[u8], hook: Option<u8>) -> bool {
        let Some(key) = flow_key_from_packet(packet) else {
            return false;
        };
        let Some(flow) = self.flows.get(&key) else {
            return false;
        };
        flow.r2o_client_packets_seen == 1
            && r2o_udp_packet_direction(packet, key, hook, flow.r2o_client_is_low)
                .is_some_and(|(is_client, _)| is_client)
    }

    pub fn r2o_udp_opening(&self, packet: &[u8]) -> bool {
        self.r2o_udp_opening_at_hook(packet, None)
    }

    /// Отметить первое применение плана к UDP-потоку.
    pub fn r2o_mark_plan_applied(&mut self, packet: &[u8]) -> bool {
        self.r2o_mark_plan_applied_with_sends(packet, 0)
    }

    /// C `plan_handed_off`: `sends_left = n_out + 1`.
    pub fn r2o_mark_plan_applied_with_sends(&mut self, packet: &[u8], n_out: usize) -> bool {
        let Some(flow) = flow_key_from_packet(packet).and_then(|key| self.flows.get_mut(&key))
        else {
            return false;
        };
        flow.plan_sends_left = n_out.saturating_add(1) as u8;
        let was_applied = flow.flags.contains(UdpFlowFlags::PLAN_APPLIED);
        flow.flags.insert(UdpFlowFlags::PLAN_APPLIED);
        if !was_applied {
            self.applied = self.applied.saturating_add(1);
        }
        !was_applied
    }

    pub fn r2o_sends_left_for_packet(&self, packet: &[u8]) -> u8 {
        flow_key_from_packet(packet)
            .and_then(|key| self.flows.get(&key))
            .map_or(0, |flow| flow.plan_sends_left)
    }

    /// C `handle_udp` (`session.c:967-974`): после `quicdeny` каждая
    /// клиентская датаграмма этого потока снимается — не только Initial.
    /// Сторона берётся из сохранённого направления, а при его отсутствии —
    /// из того же резерва по порту 443, что и в C. Зонд контроллера не
    /// снимается: `fl->controller_probe` исключает и флаг, и снятие.
    pub fn r2o_quic_deny_for_packet(&self, packet: &[u8]) -> bool {
        let Some((source, destination)) = flow_endpoints_from_packet(packet) else {
            return false;
        };
        let key = R2oUdpFlowKey::new(source, destination);
        let Some(flow) = self.flows.get(&key) else {
            return false;
        };
        if !flow.flags.contains(UdpFlowFlags::QUIC_DENY)
            || flow.flags.contains(UdpFlowFlags::CONTROLLER_PROBE)
        {
            return false;
        }
        let source_is_low = source.order_key() <= destination.order_key();
        let client_packet = match flow.r2o_client_is_low {
            Some(client_is_low) => source_is_low == client_is_low,
            None => destination.port == 443 && source.port != 443,
        };
        client_packet
    }

    /// Запомнить решение `quicdeny` на потоках, как C `fl->quic_deny`.
    pub fn r2o_mark_quic_deny(&mut self, packet: &[u8]) -> bool {
        let Some(flow) = flow_key_from_packet(packet).and_then(|key| self.flows.get_mut(&key))
        else {
            return false;
        };
        if flow.flags.contains(UdpFlowFlags::CONTROLLER_PROBE) {
            return false;
        }
        let was_denied = flow.flags.contains(UdpFlowFlags::QUIC_DENY);
        flow.flags.insert(UdpFlowFlags::QUIC_DENY);
        !was_denied
    }

    /// Разрешить повтор плана после потери UDP-датаграммы при его исполнении.
    pub fn r2o_note_execution_failure(
        &mut self,
        r2o_packet: &[u8],
        r2o_sends_done: bool,
        r2o_payload_on_wire: bool,
        r2o_original_spent: bool,
        r2o_original_taken: bool,
    ) -> bool {
        let Some(flow) = flow_key_from_packet(r2o_packet).and_then(|key| self.flows.get_mut(&key))
        else {
            return false;
        };
        if !flow.flags.contains(UdpFlowFlags::PLAN_APPLIED) || r2o_payload_on_wire {
            return false;
        }
        let lost = if r2o_original_spent {
            r2o_original_taken
        } else {
            r2o_sends_done
        };
        if lost {
            flow.flags.remove(UdpFlowFlags::PLAN_APPLIED);
            flow.flags.insert(UdpFlowFlags::DAMAGED);
        }
        lost
    }

    /// Начать удержание QUIC Initial только в пределах окна первых попыток.
    pub fn r2o_begin_hold(&mut self, packet: &[u8]) -> bool {
        self.r2o_begin_hold_at_mark(packet, 0)
    }

    /// Клиентская метка маршрутизации
    /// запрещает удержание (`s->route_mark == 0`).
    pub fn r2o_begin_hold_at_mark(&mut self, packet: &[u8], route_mark: u32) -> bool {
        if route_mark != 0 {
            return false;
        }
        let Some(flow) = flow_key_from_packet(packet).and_then(|key| self.flows.get_mut(&key))
        else {
            return false;
        };
        if flow.flags.contains(UdpFlowFlags::PLAN_APPLIED)
            || flow.flags.contains(UdpFlowFlags::DAMAGED)
            || flow.flags.contains(UdpFlowFlags::HELLO_SEEN)
            || flow.hold_attempts >= UDP_HELLO_WINDOW
            || flow.r2o_client_packets_seen > UDP_HELLO_WINDOW
        {
            return false;
        }
        flow.hold_attempts += 1;
        true
    }

    /// Запретить повторное удержание после сборки ClientHello.
    pub fn r2o_mark_hello_seen(&mut self, packet: &[u8], has_sni: bool) -> bool {
        let (first_hello, count_named_hello) = {
            let Some(flow) = flow_key_from_packet(packet).and_then(|key| self.flows.get_mut(&key))
            else {
                return false;
            };
            let first_hello = !flow.flags.contains(UdpFlowFlags::HELLO_SEEN);
            flow.flags.insert(UdpFlowFlags::HELLO_SEEN);
            let count_named_hello =
                has_sni && !flow.flags.contains(UdpFlowFlags::QUIC_HELLO_COUNTED);
            if count_named_hello {
                flow.flags.insert(UdpFlowFlags::QUIC_HELLO_COUNTED);
            }
            (first_hello, count_named_hello)
        };
        if count_named_hello {
            self.r2o_quic_hello_flows = self.r2o_quic_hello_flows.wrapping_add(1);
            self.r2o_quic_hellos_with_sni = self.r2o_quic_hellos_with_sni.wrapping_add(1);
        }
        first_hello
    }

    pub fn r2o_quic_hello_flows(&self) -> u64 {
        self.r2o_quic_hello_flows
    }

    /// Число текущих UDP-потоков.
    pub fn len(&self) -> usize {
        self.flows.len()
    }

    /// Ёмкость UDP-таблицы.
    pub fn r2o_flow_capacity(&self) -> usize {
        self.flow_capacity.slots()
    }

    /// Отказы UDP-таблицы.
    pub fn r2o_flow_refusals(&self) -> u64 {
        self.refusals
    }

    pub fn r2o_quic_hellos_with_sni(&self) -> u64 {
        self.r2o_quic_hellos_with_sni
    }

    /// Удалить записи, не обновлявшиеся в течение заданного срока.
    pub fn expire(&mut self, now: Instant) -> usize {
        let before = self.flows.len();
        let idle_timeout = self.r2o_idle_timeout;
        self.flows.retain(|_, flow| {
            !(now >= flow.last_seen && now.duration_since(flow.last_seen) >= idle_timeout)
        });
        before - self.flows.len()
    }

    pub fn stats(&self) -> R2oUdpTableStats {
        R2oUdpTableStats {
            flows: self
                .flows
                .values()
                .filter(|flow| !flow.flags.contains(UdpFlowFlags::CONTROLLER_PROBE))
                .count(),
            capacity: self.flow_capacity.slots(),
            refusals: self.refusals,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }
}

fn r2o_udp_packet_direction(
    packet: &[u8],
    key: R2oUdpFlowKey,
    hook: Option<u8>,
    r2o_known_client_is_low: Option<bool>,
) -> Option<(bool, Option<bool>)> {
    let Some(view) =
        PacketView::parse(packet).filter(|view| view.protocol == 17 && view.fragment & 0x3fff == 0)
    else {
        return None;
    };
    let Some(udp) = packet.get(view.l4_offset..view.total_len) else {
        return None;
    };
    if udp.len() < 8 {
        return None;
    }
    let r2o_source = Endpoint {
        address: view.src,
        port: u16::from_be_bytes([udp[0], udp[1]]),
    };
    let r2o_source_is_low = r2o_source == key.low;
    let source_port = u16::from_be_bytes([udp[0], udp[1]]);
    let destination_port = u16::from_be_bytes([udp[2], udp[3]]);
    match hook {
        Some(R2O_NF_INET_LOCAL_OUT | R2O_NF_INET_POST_ROUTING) => {
            Some((true, Some(r2o_source_is_low)))
        }
        Some(R2O_NF_INET_LOCAL_IN | R2O_NF_INET_PRE_ROUTING) => {
            Some((false, r2o_known_client_is_low))
        }
        _ if let Some(r2o_client_is_low) = r2o_known_client_is_low => Some((
            r2o_source_is_low == r2o_client_is_low,
            Some(r2o_client_is_low),
        )),
        // FORWARD видит обе стороны транзитного потока; без сохранённого
        // направления QUIC-клиента используем донорский резерв по порту 443.
        _ => {
            let r2o_from_client = destination_port == 443 && source_port != 443;
            Some((
                r2o_from_client,
                r2o_from_client.then_some(r2o_source_is_low),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::R2oUdpSessions;
    use crate::flow_capacity::R2oFlowCapacity;
    use crate::netlink::{R2O_NF_INET_FORWARD, R2O_NF_INET_LOCAL_OUT, R2O_NF_INET_POST_ROUTING};
    use crate::r2o_quic::R2oUdpExchangeEvent;
    use r2o_core::stun::binding_request;
    use std::time::{Duration, Instant};

    fn r2o_udp_packet(source_port: u16) -> Vec<u8> {
        let mut packet = vec![0; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28_u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
        packet[16..20].copy_from_slice(&[198, 51, 100, 2]);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&443_u16.to_be_bytes());
        packet[24..26].copy_from_slice(&8_u16.to_be_bytes());
        packet
    }

    fn r2o_stun_packet(
        source: ([u8; 4], u16),
        destination: ([u8; 4], u16),
        payload: &[u8],
    ) -> Vec<u8> {
        let mut packet = vec![0; 28 + payload.len()];
        let packet_len = packet.len() as u16;
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&packet_len.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source.0);
        packet[16..20].copy_from_slice(&destination.0);
        packet[20..22].copy_from_slice(&source.1.to_be_bytes());
        packet[22..24].copy_from_slice(&destination.1.to_be_bytes());
        packet[24..26].copy_from_slice(&(8_u16 + payload.len() as u16).to_be_bytes());
        packet[28..].copy_from_slice(payload);
        packet
    }

    fn r2o_stun_response(transaction_id: [u8; 12]) -> [u8; 20] {
        let mut response = [0; 20];
        response[..8].copy_from_slice(&[0x01, 0x01, 0, 0, 0x21, 0x12, 0xa4, 0x42]);
        response[8..].copy_from_slice(&transaction_id);
        response
    }

    #[test]
    #[ignore]
    fn handle_udp_trace() {
        use crate::netlink::{R2O_NF_INET_LOCAL_IN, R2O_NF_INET_POST_ROUTING};
        use crate::r2o_quic::R2oQuicSessions;

        fn print_quic(
            name: &str,
            udp: &R2oUdpSessions,
            exchanges: u64,
            hellos: u64,
            with_sni: u64,
        ) {
            println!(
                "{name} flows={} refusals={} hellos={hellos} with_sni={with_sni} exchanges={exchanges}",
                udp.stats().flows,
                udp.stats().refusals
            );
        }

        let client = ([192, 0, 2, 10], 50001);
        let server = ([198, 51, 100, 20], 443);
        let initial = include_bytes!("../../r2o-core/tests/fixtures/quic_v1_initial.bin");
        let mut udp =
            R2oUdpSessions::with_capacity(R2oFlowCapacity::from_requested(64).unwrap()).unwrap();
        let mut quic = R2oQuicSessions::default();
        let now = Instant::now();
        let mut exchanges = 0;
        fn feed(
            udp: &mut R2oUdpSessions,
            quic: &mut R2oQuicSessions,
            exchanges: &mut u64,
            now: Instant,
            packet: &[u8],
            hook: u8,
        ) {
            udp.r2o_observe_packet_at_hook(packet, now, Some(hook));
            if let Some(hello) = quic.capture_hello_at_hook(packet, Some(hook)) {
                udp.r2o_mark_hello_seen(packet, !hello.host.is_empty());
            }
            quic.observe_packet_at_hook(packet, now, Some(hook));
            *exchanges += quic.take_udp_exchange_events().len() as u64;
        }

        let packet = r2o_stun_packet(client, server, initial);
        feed(
            &mut udp,
            &mut quic,
            &mut exchanges,
            now,
            &packet,
            R2O_NF_INET_POST_ROUTING,
        );
        print_quic(
            "Q1",
            &udp,
            exchanges,
            udp.r2o_quic_hello_flows(),
            udp.r2o_quic_hellos_with_sni(),
        );
        let response = r2o_stun_packet(server, client, b"resp");
        feed(
            &mut udp,
            &mut quic,
            &mut exchanges,
            now,
            &response,
            R2O_NF_INET_LOCAL_IN,
        );
        print_quic(
            "Q2",
            &udp,
            exchanges,
            udp.r2o_quic_hello_flows(),
            udp.r2o_quic_hellos_with_sni(),
        );
        feed(
            &mut udp,
            &mut quic,
            &mut exchanges,
            now,
            &response,
            R2O_NF_INET_LOCAL_IN,
        );
        print_quic(
            "Q3",
            &udp,
            exchanges,
            udp.r2o_quic_hello_flows(),
            udp.r2o_quic_hellos_with_sni(),
        );
        let reversed =
            r2o_stun_packet(([198, 51, 100, 20], 443), ([192, 0, 2, 10], 50002), initial);
        feed(
            &mut udp,
            &mut quic,
            &mut exchanges,
            now,
            &reversed,
            R2O_NF_INET_LOCAL_IN,
        );
        print_quic(
            "Q4",
            &udp,
            exchanges,
            udp.r2o_quic_hello_flows(),
            udp.r2o_quic_hellos_with_sni(),
        );

        let client = ([192, 0, 2, 10], 50000);
        let server = ([198, 51, 100, 20], 50010);
        let txid = [0x40; 12];
        let request = r2o_stun_packet(client, server, &binding_request(txid));
        let mut voice = R2oUdpSessions::new().unwrap();
        voice.r2o_observe_packet_at_hook(&request, now, Some(R2O_NF_INET_POST_ROUTING));
        voice.r2o_observe_stun_packet_at_hook(&request, now, Some(R2O_NF_INET_POST_ROUTING));
        let response = r2o_stun_packet(server, client, &r2o_stun_response(txid));
        voice.r2o_observe_packet_at_hook(&response, now, Some(R2O_NF_INET_LOCAL_IN));
        voice.r2o_observe_stun_packet_at_hook(&response, now, Some(R2O_NF_INET_LOCAL_IN));
        println!(
            "V1 flows={} refusals={} exchanges={}",
            voice.stats().flows,
            voice.stats().refusals,
            voice.session_exchanges()
        );
        voice.r2o_observe_packet_at_hook(&response, now, Some(R2O_NF_INET_LOCAL_IN));
        voice.r2o_observe_stun_packet_at_hook(&response, now, Some(R2O_NF_INET_LOCAL_IN));
        println!(
            "V2 flows={} refusals={} exchanges={}",
            voice.stats().flows,
            voice.stats().refusals,
            voice.session_exchanges()
        );

        // V3: направление доказано QUIC Initial на POSTROUTING, затем STUN
        // приходит на FORWARD. C берёт сторону из fl->dir_known.
        let mut forward_voice = R2oUdpSessions::new().unwrap();
        let forward_client = ([192, 0, 2, 10], 50011);
        let seed = r2o_stun_packet(forward_client, server, initial);
        forward_voice.r2o_observe_packet_at_hook(&seed, now, Some(R2O_NF_INET_POST_ROUTING));
        let request = r2o_stun_packet(forward_client, server, &binding_request(txid));
        forward_voice.r2o_observe_packet_at_hook(
            &request,
            now,
            Some(crate::netlink::R2O_NF_INET_FORWARD),
        );
        forward_voice.r2o_observe_stun_packet_at_hook(
            &request,
            now,
            Some(crate::netlink::R2O_NF_INET_FORWARD),
        );
        let response = r2o_stun_packet(server, forward_client, &r2o_stun_response(txid));
        forward_voice.r2o_observe_packet_at_hook(
            &response,
            now,
            Some(crate::netlink::R2O_NF_INET_FORWARD),
        );
        forward_voice.r2o_observe_stun_packet_at_hook(
            &response,
            now,
            Some(crate::netlink::R2O_NF_INET_FORWARD),
        );
        println!(
            "V3 flows={} refusals={} exchanges={}",
            forward_voice.stats().flows,
            forward_voice.stats().refusals,
            forward_voice.session_exchanges()
        );

        let mut refusal =
            R2oUdpSessions::with_capacity(R2oFlowCapacity::from_requested(64).unwrap()).unwrap();
        for index in 0..60_u16 {
            let packet = r2o_stun_packet(
                ([192, 0, 2, 10], 20_000 + index),
                ([198, 51, 100, 20], 50_010),
                b"x",
            );
            refusal.r2o_observe_packet_at_hook(&packet, now, Some(R2O_NF_INET_POST_ROUTING));
        }
        println!(
            "R1 flows={} refusals={} exchanges={}",
            refusal.stats().flows,
            refusal.stats().refusals,
            refusal.session_exchanges()
        );

        let unnamed = include_bytes!("../../r2o-core/tests/fixtures/quic_v1_initial_no_sni.bin");
        let client = ([192, 0, 2, 10], 50003);
        let server = ([198, 51, 100, 20], 443);
        let mut silent_udp = R2oUdpSessions::new().unwrap();
        let mut silent_quic = R2oQuicSessions::default();
        let mut silent_exchanges = 0;
        let packet = r2o_stun_packet(client, server, unnamed);
        feed(
            &mut silent_udp,
            &mut silent_quic,
            &mut silent_exchanges,
            now,
            &packet,
            R2O_NF_INET_POST_ROUTING,
        );
        feed(
            &mut silent_udp,
            &mut silent_quic,
            &mut silent_exchanges,
            now + Duration::from_micros(800),
            &packet,
            R2O_NF_INET_POST_ROUTING,
        );
        let suspects = silent_quic
            .sweep(now + Duration::from_nanos(2_000_000_001), true)
            .len();
        println!(
            "S1 flows={} hellos={} suspects={}",
            silent_udp.stats().flows,
            silent_udp.r2o_quic_hello_flows(),
            suspects
        );

        let client = ([192, 0, 2, 10], 50004);
        let mut answered_udp = R2oUdpSessions::new().unwrap();
        let mut answered_quic = R2oQuicSessions::default();
        let mut answered_exchanges = 0;
        let packet = r2o_stun_packet(client, server, unnamed);
        feed(
            &mut answered_udp,
            &mut answered_quic,
            &mut answered_exchanges,
            now,
            &packet,
            R2O_NF_INET_POST_ROUTING,
        );
        feed(
            &mut answered_udp,
            &mut answered_quic,
            &mut answered_exchanges,
            now + Duration::from_micros(800),
            &packet,
            R2O_NF_INET_POST_ROUTING,
        );
        let response = r2o_stun_packet(server, client, b"resp");
        feed(
            &mut answered_udp,
            &mut answered_quic,
            &mut answered_exchanges,
            now + Duration::from_micros(900),
            &response,
            R2O_NF_INET_LOCAL_IN,
        );
        let suspects = answered_quic
            .sweep(now + Duration::from_nanos(2_000_000_001), true)
            .len();
        println!(
            "S2 flows={} hellos={} suspects={}",
            answered_udp.stats().flows,
            answered_udp.r2o_quic_hello_flows(),
            suspects
        );

        silence_case(
            "S3 repeat-after-response",
            initial,
            true,
            true,
            true,
            now + Duration::from_nanos(2_000_000_001),
            now,
            server,
        );
        silence_case(
            "S4 response-only",
            initial,
            true,
            true,
            false,
            now + Duration::from_nanos(2_000_000_001),
            now,
            server,
        );
        silence_case(
            "S5 no-forward-after-hello",
            initial,
            false,
            false,
            false,
            now + Duration::from_nanos(2_000_000_001),
            now,
            server,
        );
        silence_case(
            "S6 named-silence",
            initial,
            true,
            false,
            false,
            now + Duration::from_nanos(2_000_000_001),
            now,
            server,
        );
        silence_case(
            "S7 early-sweep",
            initial,
            true,
            false,
            false,
            now + Duration::from_secs(1),
            now,
            server,
        );
        silence_case(
            "S8 unnamed-repeat-after-response",
            unnamed,
            true,
            true,
            true,
            now + Duration::from_nanos(2_000_000_001),
            now,
            server,
        );

        // S9: безымянный начальный -> повтор PTO -> ответ сервера -> именованный начальный.
        let mut sequence_udp = R2oUdpSessions::new().unwrap();
        let mut sequence_quic = R2oQuicSessions::default();
        let mut sequence_exchanges = 0;
        let client = ([192, 0, 2, 10], 50006);
        let unnamed_packet = r2o_stun_packet(client, server, unnamed);
        feed(
            &mut sequence_udp,
            &mut sequence_quic,
            &mut sequence_exchanges,
            now,
            &unnamed_packet,
            R2O_NF_INET_POST_ROUTING,
        );
        feed(
            &mut sequence_udp,
            &mut sequence_quic,
            &mut sequence_exchanges,
            now + Duration::from_micros(800),
            &unnamed_packet,
            R2O_NF_INET_POST_ROUTING,
        );
        let sequence_response = r2o_stun_packet(server, client, b"resp");
        feed(
            &mut sequence_udp,
            &mut sequence_quic,
            &mut sequence_exchanges,
            now + Duration::from_micros(900),
            &sequence_response,
            R2O_NF_INET_LOCAL_IN,
        );
        let named_packet = r2o_stun_packet(client, server, initial);
        feed(
            &mut sequence_udp,
            &mut sequence_quic,
            &mut sequence_exchanges,
            now + Duration::from_micros(1000),
            &named_packet,
            R2O_NF_INET_POST_ROUTING,
        );
        print_quic(
            "S9 unnamed-pto-response-named",
            &sequence_udp,
            sequence_exchanges,
            sequence_udp.r2o_quic_hello_flows(),
            sequence_udp.r2o_quic_hellos_with_sni(),
        );

        // --- планы: выбор по имени/адресу/голосу и предел посылок --------
        fn fnv1a(bytes: &[u8]) -> u64 {
            let mut hash = 1469598103934665603_u64;
            for byte in bytes {
                hash ^= u64::from(*byte);
                hash = hash.wrapping_mul(1099511628211);
            }
            hash
        }
        fn put_tlv(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
            out.extend_from_slice(&kind.to_be_bytes());
            out.extend_from_slice(&(value.len() as u16).to_be_bytes());
            out.extend_from_slice(value);
        }
        fn plan_header(out: &mut Vec<u8>, minexec: u16, records: u16, id_byte: u8) {
            let mut id = [0_u8; 16];
            id[0] = id_byte;
            out.extend_from_slice(b"D2KP");
            out.extend_from_slice(&1_u16.to_be_bytes());
            out.extend_from_slice(&minexec.to_be_bytes());
            out.extend_from_slice(&0_u16.to_be_bytes());
            out.extend_from_slice(&records.to_be_bytes());
            put_tlv(out, 0x0001, &id);
        }
        fn quic_qsplit_plan() -> Vec<u8> {
            let mut plan = Vec::new();
            plan_header(&mut plan, 10, 3, 0x51);
            put_tlv(&mut plan, 0x0002, &[17, 2]);
            put_tlv(&mut plan, 0x010f, &[1]);
            plan
        }
        fn quic_fake_plan(fakes: u16) -> Vec<u8> {
            let mut plan = Vec::new();
            plan_header(&mut plan, 0, 3 + fakes, 0x52);
            put_tlv(&mut plan, 0x0002, &[17, 2]);
            put_tlv(&mut plan, 0x0010, &[0, 1, b'F', b'Q']);
            for _ in 0..fakes {
                put_tlv(&mut plan, 0x0101, &[0, 1, 0, 0, 1, 0, 0, 0, 0, 0]);
            }
            plan
        }
        fn quic_split_fake_plan() -> Vec<u8> {
            let mut plan = Vec::new();
            plan_header(&mut plan, 0, 5, 0x54);
            put_tlv(&mut plan, 0x0002, &[17, 2]);
            put_tlv(&mut plan, 0x0010, &[0, 1, b'F', b'Q']);
            put_tlv(&mut plan, 0x0100, &[0, 0, 0, 16]);
            put_tlv(&mut plan, 0x0101, &[0, 1, 0, 0, 1, 0, 0, 0, 0, 0]);
            plan
        }
        fn quic_deny_plan() -> Vec<u8> {
            let mut plan = Vec::new();
            plan_header(&mut plan, 11, 3, 0x55);
            put_tlv(&mut plan, 0x0002, &[17, 2]);
            put_tlv(&mut plan, 0x0110, &[1]);
            plan
        }
        fn tcp_global_plan() -> Vec<u8> {
            let mut plan = Vec::new();
            plan_header(&mut plan, 0, 2, 0x56);
            put_tlv(&mut plan, 0x0002, &[6, 1]);
            plan
        }
        fn voice_fake_plan() -> Vec<u8> {
            let mut plan = Vec::new();
            plan_header(&mut plan, 0, 4, 0x53);
            put_tlv(&mut plan, 0x0002, &[17, 3]);
            put_tlv(&mut plan, 0x0010, b"\0\x01VOICE");
            put_tlv(&mut plan, 0x0101, &[0, 1, 0, 0, 1, 0, 0, 0, 0, 0]);
            plan
        }
        fn install_name(plans: &mut crate::control::NamePlans, host: &str, shape: u8, plan: &[u8]) {
            let mut body = Vec::new();
            body.push(host.len() as u8);
            body.extend_from_slice(host.as_bytes());
            body.extend_from_slice(&[shape, 4]);
            body.extend_from_slice(plan);
            let ack = plans.handle(&r2o_core::control::Frame {
                kind: r2o_core::control::COMMAND_SET_NAME,
                body: body.into(),
            });
            assert!(
                ack.ok,
                "SET_NAME {host} shape {shape} reason {}",
                ack.reason
            );
        }
        fn install_addr(
            plans: &mut crate::control::NamePlans,
            address: [u8; 4],
            shape: u8,
            plan: &[u8],
        ) {
            let mut body = vec![4];
            body.extend_from_slice(&address);
            body.extend_from_slice(&[0; 12]);
            body.push(shape);
            body.extend_from_slice(plan);
            let ack = plans.handle(&r2o_core::control::Frame {
                kind: r2o_core::control::COMMAND_SET_ADDR,
                body: body.into(),
            });
            assert!(ack.ok, "SET_ADDR {address:?} shape {shape}");
        }
        fn print_plan_decision(
            name: &str,
            decision: crate::engine::PacketDecision,
            compare_skip: bool,
            no_plan_note: bool,
        ) {
            let (applied, packets, skip) = match decision {
                crate::engine::PacketDecision::Replace(packet) => (1, vec![packet], 0),
                crate::engine::PacketDecision::Transmit { packets, .. } => (
                    1,
                    packets.into_iter().map(|packet| packet.packet).collect(),
                    0,
                ),
                crate::engine::PacketDecision::Drop => (1, Vec::new(), 0),
                crate::engine::PacketDecision::Refused { .. }
                | crate::engine::PacketDecision::RefusedUdp { .. }
                | crate::engine::PacketDecision::FlowUnfit { .. } => (0, Vec::new(), 1),
                _ => (0, Vec::new(), 0),
            };
            print!("{name} applied={applied} n={} lens=", packets.len());
            for (index, packet) in packets.iter().enumerate() {
                if index != 0 {
                    print!(",");
                }
                print!("{}", packet.len());
            }
            print!(" hash=");
            for (index, packet) in packets.iter().enumerate() {
                if index != 0 {
                    print!(",");
                }
                print!("{:016x}", fnv1a(packet));
            }
            let skip = skip | u8::from(no_plan_note);
            print!(" phash=");
            for (index, packet) in packets.iter().enumerate() {
                if index != 0 {
                    print!(",");
                }
                let payload = packet.get(28..).unwrap_or_default();
                print!("{:016x}", fnv1a(payload));
            }
            if compare_skip {
                println!(" skip={skip}");
            } else {
                println!(" skip=-");
            }
        }
        fn plan_case_ex(
            name: &str,
            plans: &crate::control::NamePlans,
            packet: &[u8],
            compare_skip: bool,
        ) {
            let selected = plans.select(packet);
            let fallback = r2o_core::plan::Plan::default();
            let mut sessions = crate::engine::TcpSessions::default();
            let decision = crate::engine::decide_with_session(
                &mut sessions,
                selected.map(|plan| plan.plan()).unwrap_or(&fallback),
                packet,
            );
            let no_plan_note =
                crate::engine::r2o_udp_no_plan_note(selected.map(|plan| plan.plan()), false, true)
                    .is_some();
            print_plan_decision(name, decision, compare_skip, no_plan_note);
        }
        fn plan_case(name: &str, plans: &crate::control::NamePlans, packet: &[u8]) {
            plan_case_ex(name, plans, packet, true);
        }
        /// Общий план из файла `--plan`: control-проверка формы QUIC здесь не
        /// участвует, как `d2k_session_set_plan` в C.
        fn global_plan_case(name: &str, plan: &r2o_core::plan::Plan, packet: &[u8]) {
            let mut sessions = crate::engine::TcpSessions::default();
            let decision = crate::engine::decide_with_session(&mut sessions, plan, packet);
            print_plan_decision(name, decision, true, false);
        }

        let server_addr = [198, 51, 100, 20];
        let client = ([192, 0, 2, 10], 50101);

        fn silence_case(
            name: &str,
            payload: &[u8],
            with_repeat: bool,
            with_response: bool,
            final_repeat: bool,
            sweep_at: Instant,
            now: Instant,
            server: ([u8; 4], u16),
        ) {
            let client = ([192, 0, 2, 10], 50005_u16);
            let mut udp = R2oUdpSessions::new().unwrap();
            let mut quic = R2oQuicSessions::default();
            let mut exchanges = 0;
            let packet = r2o_stun_packet(client, server, payload);
            feed(
                &mut udp,
                &mut quic,
                &mut exchanges,
                now,
                &packet,
                R2O_NF_INET_POST_ROUTING,
            );
            if with_repeat {
                feed(
                    &mut udp,
                    &mut quic,
                    &mut exchanges,
                    now + Duration::from_micros(800),
                    &packet,
                    R2O_NF_INET_POST_ROUTING,
                );
            }
            if with_response {
                let response = r2o_stun_packet(server, client, b"resp");
                feed(
                    &mut udp,
                    &mut quic,
                    &mut exchanges,
                    now + Duration::from_micros(900),
                    &response,
                    R2O_NF_INET_LOCAL_IN,
                );
            }
            if final_repeat {
                feed(
                    &mut udp,
                    &mut quic,
                    &mut exchanges,
                    now + Duration::from_micros(1000),
                    &packet,
                    R2O_NF_INET_POST_ROUTING,
                );
            }
            let suspects = quic.sweep(sweep_at, true).len();
            println!(
                "{name} flows={} hellos={} suspects={suspects}",
                udp.stats().flows,
                udp.r2o_quic_hello_flows()
            );
        }

        let mut plans = crate::control::NamePlans::with_capacity(64);
        install_name(
            &mut plans,
            "example.com",
            r2o_core::control::SHAPE_QUIC,
            &quic_qsplit_plan(),
        );
        plan_case(
            "P1 name-quic-qsplit",
            &plans,
            &r2o_stun_packet(client, (server_addr, 443), initial),
        );

        let mut plans = crate::control::NamePlans::with_capacity(64);
        install_name(
            &mut plans,
            "other.example",
            r2o_core::control::SHAPE_QUIC,
            &quic_qsplit_plan(),
        );
        plan_case(
            "P2 other-name",
            &plans,
            &r2o_stun_packet(([192, 0, 2, 10], 50102), (server_addr, 443), initial),
        );

        let mut plans = crate::control::NamePlans::with_capacity(64);
        install_addr(
            &mut plans,
            server_addr,
            r2o_core::control::SHAPE_QUIC,
            &quic_fake_plan(1),
        );
        plan_case(
            "P3 addr-quic-fake",
            &plans,
            &r2o_stun_packet(([192, 0, 2, 10], 50103), (server_addr, 443), unnamed),
        );

        let mut plans = crate::control::NamePlans::with_capacity(64);
        install_name(
            &mut plans,
            "example.com",
            r2o_core::control::SHAPE_QUIC,
            &quic_fake_plan(1),
        );
        plan_case(
            "P4 name-quic-fake",
            &plans,
            &r2o_stun_packet(([192, 0, 2, 10], 50104), (server_addr, 443), initial),
        );

        let mut plans = crate::control::NamePlans::with_capacity(64);
        install_name(
            &mut plans,
            "@discord-voice",
            r2o_core::control::SHAPE_VOICE,
            &voice_fake_plan(),
        );
        let mut voice_payload = [0_u8; 20];
        voice_payload[0..2].copy_from_slice(&[0, 1]);
        voice_payload[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        for (index, byte) in voice_payload.iter_mut().enumerate().skip(8) {
            *byte = 0x40 + index as u8;
        }
        plan_case(
            "P5 voice-name",
            &plans,
            &r2o_stun_packet(
                ([192, 0, 2, 10], 50105),
                (server_addr, 50010),
                &voice_payload,
            ),
        );

        let mut plans = crate::control::NamePlans::with_capacity(64);
        install_addr(
            &mut plans,
            server_addr,
            r2o_core::control::SHAPE_VOICE,
            &voice_fake_plan(),
        );
        plan_case(
            "P6 voice-addr",
            &plans,
            &r2o_stun_packet(
                ([192, 0, 2, 10], 50106),
                (server_addr, 50010),
                &voice_payload,
            ),
        );

        let mut plans = crate::control::NamePlans::with_capacity(64);
        install_name(
            &mut plans,
            "example.com",
            r2o_core::control::SHAPE_QUIC,
            &quic_fake_plan(25),
        );
        plan_case(
            "P7 quic-25-fakes",
            &plans,
            &r2o_stun_packet(([192, 0, 2, 10], 50107), (server_addr, 443), initial),
        );

        let mut plans = crate::control::NamePlans::with_capacity(64);
        install_name(
            &mut plans,
            "example.com",
            r2o_core::control::SHAPE_QUIC,
            &quic_fake_plan(26),
        );
        plan_case(
            "P8 quic-26-fakes",
            &plans,
            &r2o_stun_packet(([192, 0, 2, 10], 50108), (server_addr, 443), initial),
        );

        let split_fake =
            r2o_core::plan::Plan::parse_wire(&quic_split_fake_plan()).expect("P9 plan parses");
        global_plan_case(
            "P9 quic-split-fake",
            &split_fake,
            &r2o_stun_packet(([192, 0, 2, 10], 50109), (server_addr, 443), initial),
        );

        // P10: quicdeny снимает повтор Initial и обычную клиентскую
        // датаграмму — как C `fl->quic_deny`.
        let deny = r2o_core::plan::Plan::parse_wire(&quic_deny_plan()).expect("P10 plan parses");
        let mut deny_sessions = R2oUdpSessions::new().unwrap();
        let first = r2o_stun_packet(([192, 0, 2, 10], 50110), (server_addr, 443), initial);
        let second = r2o_stun_packet(([192, 0, 2, 10], 50110), (server_addr, 443), b"later");
        deny_sessions.r2o_observe_packet_at_hook(&first, now, Some(R2O_NF_INET_POST_ROUTING));
        let mut sessions = crate::engine::TcpSessions::default();
        let mut first_decision = crate::engine::decide_with_session(&mut sessions, &deny, &first);
        if first_decision == crate::engine::PacketDecision::Drop {
            deny_sessions.r2o_mark_quic_deny(&first);
        }
        deny_sessions.r2o_observe_packet_at_hook(&second, now, Some(R2O_NF_INET_POST_ROUTING));
        let second_decision = if deny_sessions.r2o_quic_deny_for_packet(&second) {
            first_decision = crate::engine::PacketDecision::Drop;
            crate::engine::PacketDecision::Drop
        } else {
            crate::engine::decide_with_session(&mut sessions, &deny, &second)
        };
        let verdict = |decision: &crate::engine::PacketDecision| match decision {
            crate::engine::PacketDecision::Drop => 1,
            _ => 0,
        };
        println!(
            "P10 qdeny-flow verdict={}/{} n=0/0",
            verdict(&first_decision),
            verdict(&second_decision)
        );

        let other_transport =
            r2o_core::plan::Plan::parse_wire(&tcp_global_plan()).expect("P11 plan parses");
        global_plan_case(
            "P11 other-transport",
            &other_transport,
            &r2o_stun_packet(([192, 0, 2, 10], 50111), (server_addr, 443), initial),
        );
    }

    #[test]
    fn udp_таблица_и_очередь_событий_растут_лениво() {
        let capacity = R2oFlowCapacity::from_requested(64).unwrap();
        let mut sessions = R2oUdpSessions::with_capacity(capacity).unwrap();
        assert_eq!(sessions.diagnostic_capacity(), (0, 0));
        assert_eq!(sessions.diagnostic_slot_bytes(), 0);
        assert_eq!(sessions.udp_exchange_events.capacity(), 0);
        let now = Instant::now();
        assert!(sessions.observe_packet(&r2o_udp_packet(1000), now));
        assert_eq!(sessions.diagnostic_capacity().0, 1);
        assert!(sessions.diagnostic_capacity().1 < capacity.slots());
        assert!(sessions.diagnostic_slot_bytes() > 0);
        assert!(sessions.udp_exchange_events.capacity() < capacity.limit());
    }

    #[test]
    fn udp_hashmap_возвращает_ёмкость_после_пика_через_гистерезис() {
        let capacity = R2oFlowCapacity::from_requested(64).unwrap();
        let mut sessions = R2oUdpSessions::with_capacity(capacity).unwrap();
        let now = Instant::now();
        for port in 1000..1048 {
            assert!(sessions.observe_packet(&r2o_udp_packet(port), now));
        }
        let (flows, before) = sessions.diagnostic_capacity();
        assert_eq!(flows, 48);
        let before_bytes = sessions.diagnostic_slot_bytes();
        // Очищаем таблицу без сжатия (clear сохраняет capacity), чтобы
        // проверить именно гистерезис CapacityRelease.
        sessions.flows.clear();
        let mut budget = r2o_core::capacity::MaintenanceBudget::new(1);
        sessions.maintain(now + Duration::from_secs(136), &mut budget);
        let mut budget = r2o_core::capacity::MaintenanceBudget::new(1);
        sessions.maintain(now + Duration::from_secs(152), &mut budget);
        let (flows, after) = sessions.diagnostic_capacity();
        assert_eq!(flows, 0);
        assert!(
            after < before && after <= 32,
            "HashMap не вернул ёмкость: {before} -> {after}"
        );
        assert!(sessions.diagnostic_slot_bytes() < before_bytes);
    }

    #[test]
    fn r2o_udp_настраивает_ёмкость_и_отказывает_после_трёх_четвертей() {
        let capacity = R2oFlowCapacity::from_requested(64).unwrap();
        let mut sessions = R2oUdpSessions::with_capacity(capacity).unwrap();
        let now = Instant::now();
        for port in 1000..1048 {
            assert!(sessions.observe_packet(&r2o_udp_packet(port), now));
        }
        assert!(!sessions.observe_packet(&r2o_udp_packet(2000), now));
        assert!(sessions.observe_packet(&r2o_udp_packet(1000), now));
        assert_eq!(sessions.stats().flows, 48);
        assert_eq!(sessions.stats().capacity, 64);
        assert_eq!(sessions.stats().refusals, 1);
    }

    #[test]
    fn r2o_udp_counts_named_quic_hello_once_when_sni_arrives_later() {
        let mut sessions = R2oUdpSessions::new().unwrap();
        let packet = r2o_udp_packet(44_321);
        let now = Instant::now();
        assert!(sessions.observe_packet(&packet, now));

        assert!(sessions.r2o_mark_hello_seen(&packet, false));
        assert_eq!(sessions.r2o_quic_hello_flows(), 0);
        assert_eq!(sessions.r2o_quic_hellos_with_sni(), 0);

        assert!(!sessions.r2o_mark_hello_seen(&packet, true));
        assert_eq!(sessions.r2o_quic_hello_flows(), 1);
        assert_eq!(sessions.r2o_quic_hellos_with_sni(), 1);

        assert!(!sessions.r2o_mark_hello_seen(&packet, true));
        assert_eq!(sessions.r2o_quic_hello_flows(), 1);
        assert_eq!(sessions.r2o_quic_hellos_with_sni(), 1);
    }

    #[test]
    fn r2o_udp_зонд_сохраняет_состояние_и_не_попадает_в_статистику() {
        let mut sessions = R2oUdpSessions::new().unwrap();
        let now = Instant::now();
        let probe = r2o_udp_packet(45_001);
        let client = r2o_udp_packet(45_002);

        assert!(sessions.r2o_observe_probe_packet_at_hook(&probe, now, None));
        assert!(sessions.observe_packet(&client, now));
        assert_eq!(sessions.stats().flows, 1);
        assert!(sessions.r2o_is_first_client_packet(&probe));

        assert!(sessions.r2o_mark_plan_applied(&probe));
        assert_eq!(sessions.session_applied(), 1);
        assert!(sessions.r2o_plan_applied(&probe));
        assert!(sessions.r2o_observe_probe_packet_at_hook(&client, now, None));
        assert_eq!(sessions.stats().flows, 0);
    }

    #[test]
    fn r2o_udp_hold_begin_отвергает_метку_маршрута_и_damaged_как_c() {
        let now = Instant::now();
        let packet = r2o_udp_packet(45_010);
        let mut sessions = R2oUdpSessions::new().unwrap();
        assert!(sessions.observe_packet(&packet, now));
        assert!(
            !sessions.r2o_begin_hold_at_mark(&packet, 0x2e),
            "C route_mark != 0 запрещает hold"
        );
        assert!(sessions.r2o_begin_hold_at_mark(&packet, 0));

        let packet = r2o_udp_packet(45_011);
        let mut damaged = R2oUdpSessions::new().unwrap();
        assert!(damaged.observe_packet(&packet, now));
        assert!(damaged.r2o_mark_plan_applied(&packet));
        assert!(damaged.r2o_note_execution_failure(&packet, false, false, true, true));
        assert!(!damaged.r2o_begin_hold(&packet), "C damaged запрещает hold");
    }

    #[test]
    fn r2o_udp_replay_сохраняет_исключение_первой_датаграммы_ровно_на_один_пакет() {
        let mut sessions = R2oUdpSessions::new().unwrap();
        let packet = r2o_udp_packet(44321);
        let now = Instant::now();
        let hook = Some(R2O_NF_INET_LOCAL_OUT);

        assert!(sessions.r2o_observe_packet_at_hook(&packet, now, hook));
        assert!(sessions.r2o_begin_hold(&packet));
        assert!(sessions.r2o_mark_hold_replay_first(&packet));
        assert!(
            sessions.r2o_observe_packet_at_hook(&packet, now + Duration::from_millis(1), hook,)
        );
        assert!(sessions.r2o_is_first_client_packet(&packet));
        assert!(!sessions.r2o_is_first_client_packet(&packet));
    }

    #[test]
    fn r2o_udp_срок_хранения_состояния_настраивается() {
        let start = Instant::now();
        let packet = r2o_udp_packet(45_003);
        let mut sessions = R2oUdpSessions::new().unwrap();
        sessions.r2o_set_idle_timeout(Duration::from_secs(5));
        assert!(sessions.observe_packet(&packet, start));

        assert_eq!(sessions.expire(start + Duration::from_secs(4)), 0);
        assert_eq!(sessions.expire(start + Duration::from_secs(5)), 1);
        assert_eq!(sessions.stats().flows, 0);
    }

    #[test]
    fn quic_deny_flow_drops_later_client_packets_like_c() {
        let client = ([192, 0, 2, 10], 50_500);
        let server = ([198, 51, 100, 20], 443);
        let now = Instant::now();
        let mut sessions = R2oUdpSessions::new().unwrap();
        let request = r2o_stun_packet(client, server, b"initial");
        assert!(sessions.r2o_observe_packet_at_hook(&request, now, Some(R2O_NF_INET_POST_ROUTING)));
        assert!(!sessions.r2o_quic_deny_for_packet(&request));
        assert!(sessions.r2o_mark_quic_deny(&request));
        assert!(
            !sessions.r2o_mark_quic_deny(&request),
            "флаг ставится один раз"
        );

        // Повтор Initial и обычная клиентская датаграмма снимаются.
        assert!(sessions.r2o_quic_deny_for_packet(&request));
        let later = r2o_stun_packet(client, server, b"0-rtt-data");
        assert!(sessions.r2o_quic_deny_for_packet(&later));
        // Ответ сервера — не клиентская сторона, его снимать нельзя.
        let response = r2o_stun_packet(server, client, b"response");
        assert!(!sessions.r2o_quic_deny_for_packet(&response));
        // Другой поток решением не затронут.
        let other = r2o_stun_packet(([192, 0, 2, 10], 50_501), server, b"other");
        assert!(!sessions.r2o_quic_deny_for_packet(&other));
    }

    #[test]
    fn quic_deny_forward_falls_back_to_port_443_like_c() {
        let client = ([192, 0, 2, 10], 50_510);
        let server = ([198, 51, 100, 20], 443);
        let now = Instant::now();
        let mut sessions = R2oUdpSessions::new().unwrap();
        let request = r2o_stun_packet(client, server, b"initial");
        assert!(sessions.r2o_observe_packet_at_hook(&request, now, Some(R2O_NF_INET_FORWARD)));
        assert!(sessions.r2o_mark_quic_deny(&request));
        assert!(sessions.r2o_quic_deny_for_packet(&request));
        let response = r2o_stun_packet(server, client, b"response");
        assert!(!sessions.r2o_quic_deny_for_packet(&response));
    }

    #[test]
    fn r2o_udp_повторяет_план_только_если_исполнение_потеряло_датаграмму() {
        let packet = r2o_udp_packet(44300);
        let mut sessions = R2oUdpSessions::new().unwrap();
        let now = Instant::now();
        assert!(sessions.observe_packet(&packet, now));
        assert!(sessions.r2o_mark_plan_applied(&packet));

        assert!(!sessions.r2o_note_execution_failure(&packet, true, true, true, true));
        assert!(sessions.r2o_plan_applied(&packet));

        assert!(!sessions.r2o_note_execution_failure(&packet, true, false, true, false));
        assert!(sessions.r2o_plan_applied(&packet));

        assert!(sessions.r2o_note_execution_failure(&packet, false, false, true, true));
        assert!(!sessions.r2o_plan_applied(&packet));
        assert!(sessions.r2o_mark_plan_applied(&packet));

        assert!(sessions.r2o_note_execution_failure(&packet, true, false, false, true));
        assert!(!sessions.r2o_plan_applied(&packet));
        assert!(sessions.r2o_mark_plan_applied(&packet));

        assert!(!sessions.r2o_note_execution_failure(&packet, false, false, false, true));
        assert!(sessions.r2o_plan_applied(&packet));
    }

    #[test]
    fn r2o_stun_сверяет_transaction_id_и_отдельно_журналирует_обмен() {
        let client = ([192, 0, 2, 10], 53_123);
        let server = ([198, 51, 100, 20], 3478);
        let transaction_id = [9; 12];
        let request = binding_request(transaction_id);
        let mut foreign_id = transaction_id;
        foreign_id[0] ^= 0xff;
        let foreign_response = r2o_stun_response(foreign_id);
        let matching_response = r2o_stun_response(transaction_id);
        let start = Instant::now();
        let mut sessions = R2oUdpSessions::new().unwrap();

        let request_packet = r2o_stun_packet(client, server, &request);
        assert!(sessions.observe_packet(&request_packet, start));
        sessions.r2o_observe_stun_packet_at_hook(
            &request_packet,
            start,
            Some(R2O_NF_INET_POST_ROUTING),
        );
        assert!(sessions.r2o_take_udp_exchange_events().is_empty());

        let foreign_packet = r2o_stun_packet(server, client, &foreign_response);
        assert!(sessions.observe_packet(&foreign_packet, start));
        sessions.r2o_observe_stun_packet_at_hook(
            &foreign_packet,
            start + std::time::Duration::from_millis(10),
            Some(R2O_NF_INET_FORWARD),
        );
        let generic = sessions.r2o_take_udp_exchange_events();
        assert_eq!(generic.len(), 1);
        assert_eq!(sessions.session_exchanges(), 1);
        assert_eq!(generic[0].code, 0);
        assert_eq!(generic[0].num, 20);

        let matching_packet = r2o_stun_packet(server, client, &matching_response);
        assert!(sessions.observe_packet(&matching_packet, start));
        sessions.r2o_observe_stun_packet_at_hook(
            &matching_packet,
            start + std::time::Duration::from_millis(20),
            Some(R2O_NF_INET_FORWARD),
        );
        let proof = sessions.r2o_take_udp_exchange_events();
        assert_eq!(sessions.session_exchanges(), 2);
        assert_eq!(proof.len(), 1);
        assert_eq!(proof[0].code, 2);
        assert_eq!(proof[0].num, 20);
        assert_eq!(proof[0].key[37], 17);

        sessions.r2o_observe_stun_packet_at_hook(
            &matching_packet,
            start + std::time::Duration::from_millis(30),
            Some(R2O_NF_INET_FORWARD),
        );
        assert!(sessions.r2o_take_udp_exchange_events().is_empty());
    }

    #[test]
    fn stun_forward_uses_known_direction_like_c() {
        // C `handle_udp`: на FORWARD направление берётся из `fl->dir_known`,
        // когда оно уже установлено. STUN-запрос и ответ на media-порту
        // обязаны дать то же подтверждение, что и на POSTROUTING.
        let client = ([192, 0, 2, 10], 50_111);
        let server = ([198, 51, 100, 20], 50_010);
        let transaction_id = [0x11; 12];
        let request = r2o_stun_packet(client, server, &binding_request(transaction_id));
        let response = r2o_stun_packet(server, client, &r2o_stun_response(transaction_id));
        let start = Instant::now();
        let mut sessions = R2oUdpSessions::new().unwrap();

        // Первый пакет на POSTROUTING доказывает клиентскую сторону.
        let seed = r2o_stun_packet(client, server, b"seed");
        assert!(sessions.r2o_observe_packet_at_hook(&seed, start, Some(R2O_NF_INET_POST_ROUTING)));
        // Дальше запрос и ответ идут через FORWARD — крючок сам по себе
        // сторону не доказывает, но поток её уже знает.
        assert!(sessions.r2o_observe_packet_at_hook(&request, start, Some(R2O_NF_INET_FORWARD)));
        sessions.r2o_observe_stun_packet_at_hook(&request, start, Some(R2O_NF_INET_FORWARD));
        assert!(sessions.r2o_take_udp_exchange_events().is_empty());

        assert!(sessions.r2o_observe_packet_at_hook(&response, start, Some(R2O_NF_INET_FORWARD)));
        sessions.r2o_observe_stun_packet_at_hook(&response, start, Some(R2O_NF_INET_FORWARD));
        let events: Vec<R2oUdpExchangeEvent> = sessions.r2o_take_udp_exchange_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].code, 2, "STUN Binding proof");
        assert_eq!(sessions.session_exchanges(), 1);
    }

    #[test]
    fn адресное_молчание_stun_требует_повтора_одной_транзакции() {
        use crate::netlink::R2O_NF_INET_LOCAL_IN;

        let client = ([192, 0, 2, 10], 53_123);
        let server = ([198, 51, 100, 20], 3478);
        let first = r2o_stun_packet(client, server, &binding_request([1; 12]));
        let second = r2o_stun_packet(client, server, &binding_request([2; 12]));
        let start = Instant::now();
        let after_silence = start + Duration::from_secs(3);
        let mut sessions = R2oUdpSessions::new().unwrap();
        let forward = Some(R2O_NF_INET_POST_ROUTING);
        assert!(sessions.r2o_observe_packet_at_hook(&first, start, forward));
        sessions.r2o_observe_stun_packet_at_hook(&first, start, forward);
        sessions.r2o_observe_stun_packet_at_hook(&second, start, forward);
        sessions.sweep_stun_suspects(after_silence, |_| panic!("было два разных запроса"));

        let mut reply = r2o_stun_response([2; 12]).to_vec();
        reply[2..4].copy_from_slice(&12_u16.to_be_bytes());
        reply.extend_from_slice(&[0, 0x20, 0, 8, 0, 1, 0xe6, 0x95, 0xe1, 0x12, 0xa6, 0x48]);
        sessions.r2o_observe_stun_packet_at_hook(&second, start, forward);
        sessions.r2o_observe_stun_packet_at_hook(
            &r2o_stun_packet(server, client, &reply),
            start + Duration::from_secs(1),
            Some(R2O_NF_INET_LOCAL_IN),
        );
        sessions.sweep_stun_suspects(after_silence, |_| panic!("повтор получил Binding Response"));

        sessions.r2o_observe_stun_packet_at_hook(&first, after_silence, forward);
        let key = super::flow_key_from_packet(&first).unwrap().wire_key();
        let mut emitted = 0;
        for accepted in [false, true] {
            sessions.sweep_stun_suspects(after_silence, |event| {
                assert_eq!(event.key, key);
                assert!(event.client_is_low);
                assert!(!event.planned);
                emitted += 1;
                accepted
            });
        }
        assert_eq!(emitted, 2);
        sessions.sweep_stun_suspects(after_silence, |_| panic!("событие уже передано"));
    }

    #[test]
    fn r2o_stun_не_создаёт_транзакцию_на_входящем_запросе() {
        let client = ([192, 0, 2, 10], 53_123);
        let server = ([198, 51, 100, 20], 3478);
        let request = binding_request([4; 12]);
        let response = r2o_stun_response([4; 12]);
        let start = Instant::now();
        let mut sessions = R2oUdpSessions::new().unwrap();
        let request_packet = r2o_stun_packet(server, client, &request);
        assert!(sessions.observe_packet(&request_packet, start));
        sessions.r2o_observe_stun_packet_at_hook(&request_packet, start, Some(R2O_NF_INET_FORWARD));

        let response_packet = r2o_stun_packet(client, server, &response);
        assert!(sessions.observe_packet(&response_packet, start));
        sessions.r2o_observe_stun_packet_at_hook(
            &response_packet,
            start + std::time::Duration::from_millis(10),
            Some(R2O_NF_INET_FORWARD),
        );
        assert!(sessions.r2o_take_udp_exchange_events().is_empty());
    }
}

#[cfg(test)]
mod layout_tests {
    #[test]
    fn компактная_раскладка_структур() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(std::mem::size_of::<super::FlowState>(), 40);
            assert_eq!(std::mem::align_of::<super::FlowState>(), 8);
            assert_eq!(std::mem::size_of::<super::StunFlow>(), 64);
            assert_eq!(std::mem::align_of::<super::StunFlow>(), 8);
            assert_eq!(std::mem::size_of::<super::R2oUdpSessions>(), 240);
            assert_eq!(std::mem::align_of::<super::R2oUdpSessions>(), 8);
        }
        #[cfg(target_pointer_width = "32")]
        {
            assert_eq!(std::mem::size_of::<super::FlowState>(), 32);
            assert_eq!(std::mem::align_of::<super::FlowState>(), 4);
            assert_eq!(std::mem::size_of::<super::StunFlow>(), 60);
            assert_eq!(std::mem::align_of::<super::StunFlow>(), 4);
            assert_eq!(std::mem::size_of::<super::R2oUdpSessions>(), 172);
            assert_eq!(std::mem::align_of::<super::R2oUdpSessions>(), 4);
        }
    }
}
