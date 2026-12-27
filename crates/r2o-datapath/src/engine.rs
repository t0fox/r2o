use crate::capture::{CAPTURE_WINDOW, CaptureResult, CaptureStats, CaptureTable};
use r2o_core::capacity::{
    CapacityPolicy, CapacityRelease, MaintenanceBudget, maintain_slab_map, target_capacity_vec,
};
use r2o_core::control::{
    KEY_LEN, R2oTcpFinRetryEvent, R2oTcpRstAfterAppEvent, R2oTcpSilenceEvent, R2oTcpStallEvent,
};
use r2o_core::packet::{PacketView, TcpSegmentView};
use r2o_core::plan::{
    EmitKind, GUARD_RST_ALIEN, OriginalFate, POISON_IPID_ZERO, PROTO_HTTP, PROTO_VOICE,
    PacketInput, Plan,
};
use r2o_core::quic::r2o_quic_is_initial;
use r2o_core::slab_map::SlabMap;
use smallvec::SmallVec;
use std::collections::{TryReserveError, VecDeque};
#[cfg(target_os = "linux")]
use std::net::SocketAddr;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use crate::conntrack::{
    R2oConntrackBaseline, R2oConntrackObservation, R2oConntrackTuple, tuple_from_socket_addrs,
};
use crate::flow_capacity::R2oFlowCapacity;
use crate::tcp_state::TcpWindows;

const TCP_STALL_PACKET_BUDGET: u64 = 25;
const TCP_STALL_PACKET_SLACK: u64 = 3;
const TCP_STALL_BUDGETS_MAX: usize = 8;
const TCP_HELLO_WINDOW: u32 = 8;
// Соответствует R2O r2od.c OUT_BUF = R2O_RESULT_MAX * MAX_PKT (26 * 1600).
const R2O_OUT_BUF_BYTES: usize = 26 * 1600;
// Соответствует R2O core/quic.c::R2O_QUIC_MAX_DGRAM.
const R2O_QUIC_MAX_DGRAM: usize = 1500;

/// C `tcp_band_top` (`datapath/session.c:3271-3277`): верхняя граница полосы —
/// максимум бюджетов плюс допуск; пустой список даёт только допуск.
fn tcp_band_top(budgets: &[u16]) -> u64 {
    u64::from(budgets.iter().copied().max().unwrap_or(0)) + TCP_STALL_PACKET_SLACK
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct TcpEndpoint {
    address: r2o_core::addr::Address,
    port: u16,
}

impl TcpEndpoint {
    fn order_key(self) -> (u8, [u8; 16], u16) {
        (self.address.family(), self.address.bytes(), self.port)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct TcpFlowKey {
    low: TcpEndpoint,
    high: TcpEndpoint,
}

impl TcpFlowKey {
    fn from_packet(packet: &[u8]) -> Option<Self> {
        let view = PacketView::parse(packet)?;
        if view.protocol != 6 {
            return None;
        }
        let tcp = view.tcp_segment(packet)?;
        let source = TcpEndpoint {
            address: view.src,
            port: tcp.source_port,
        };
        let destination = TcpEndpoint {
            address: view.dst,
            port: tcp.destination_port,
        };
        Some(Self::from_endpoints(source, destination))
    }

    fn from_endpoints(source: TcpEndpoint, destination: TcpEndpoint) -> Self {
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
        key[37] = 6;
        key
    }

    fn from_wire_key(key: &[u8; KEY_LEN]) -> Option<Self> {
        if key[37] != 6 {
            return None;
        }
        let endpoint = |bytes: &[u8], port: [u8; 2]| {
            let address = match key[0] {
                4 if bytes[4..] == [0; 12] => {
                    std::net::IpAddr::from(<[u8; 4]>::try_from(&bytes[..4]).ok()?)
                }
                6 => std::net::IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?),
                _ => return None,
            };
            Some(TcpEndpoint {
                address: address.into(),
                port: u16::from_be_bytes(port),
            })
        };
        Some(Self {
            low: endpoint(&key[1..17], [key[33], key[34]])?,
            high: endpoint(&key[17..33], [key[35], key[36]])?,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
/// Накопленные счётчики пакетов и сетевых байтов по направлениям TCP-потока.
pub struct R2oTcpFlowMetrics {
    /// Число пакетов от стороны, начавшей поток.
    pub forward_packets: u32,
    /// Число пакетов от обратной стороны потока.
    pub reverse_packets: u32,
    /// Суммарная длина IP-пакетов в прямом направлении.
    pub forward_bytes: u64,
    /// Суммарная длина IP-пакетов в обратном направлении.
    pub reverse_bytes: u64,
}

bitflags::bitflags! {
    /// Независимые признаки состояния TCP-потока.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    struct TcpSessionFlags: u32 {
        const DIRECTION_KNOWN = 1 << 0;
        const CONTROLLER_PROBE = 1 << 1;
        const R2O_EXECUTION_PENDING = 1 << 2;
        const SENDS_FAILED = 1 << 3;
        const ORIG_TAKEN = 1 << 4;
        const DAMAGED_TOLD = 1 << 5;
        const DAMAGED = 1 << 6;
        const REPEAT_REPORTED = 1 << 7;
        const REVERSE_SEEN = 1 << 8;
        const REVERSE_SYN_ACK_SEEN = 1 << 9;
        const RESPONSE_PAYLOAD = 1 << 10;
        const REVERSE_TLS_APP_DATA = 1 << 11;
        const REVERSE_SERVER_HELLO = 1 << 12;
        const REVERSE_TLS_REPLY = 1 << 13;
        const EXCHANGE_TOLD = 1 << 14;
        const APPDATA_TOLD = 1 << 15;
        const PLAN_DONE = 1 << 16;
        const REVERSE_RST = 1 << 17;
        const SAW_REVERSE_RST = 1 << 18;
        const HELLO_HAS_SNI = 1 << 19;
        const DISCORD_RTC = 1 << 20;
        const SILENCE_REPORTED = 1 << 21;
        const STALL_WATCH_OFF = 1 << 22;
        const STALL_REPORTED = 1 << 23;
        const FIN_RETRY_QUEUED = 1 << 24;
        const FIN_RETRY_REPORTED = 1 << 25;
        const RST_CUT_REPORTED = 1 << 26;
        const RST_AFTER_APP_REPORTED = 1 << 27;
        const R2O_REPLY_HIDDEN_REPORTED = 1 << 28;
        const SUSPECT_COUNTED = 1 << 29;
        const NO_PLAN_REFUSED = 1 << 30;
        const HELLO_CAPTURE_DONE = 1 << 31;
    }
}

struct TcpSession {
    raw_generation: u64,
    execution_id: u64,
    first_syn: Option<Instant>,
    hello_at: Option<Instant>,
    pending_fin_at: Option<Instant>,
    rtt: Option<Duration>,
    last_seen: Instant,
    receive_windows: Option<TcpWindows>,
    metrics: R2oTcpFlowMetrics,
    r2o_http_requests: r2o_core::httpup::R2oHttpRequestSequence,
    raw_server_seq: Option<u32>,
    capture_anchor: Option<u32>,
    hello_seq: Option<u32>,
    hello_ack: Option<u32>,
    pending_fin_sequence_end: Option<u32>,
    reverse_payload_bytes_after_hello: u32,
    reverse_packets_after_hello: u32,
    forward_data_packets: u32,
    reverse_data_packets: u32,
    /// C `shape_opts`: опции SYN клиента, которые уходят в v22 CLIENT_TCP.
    client_tcp_options: Option<Vec<u8>>,
    #[cfg(target_os = "linux")]
    conntrack_baseline: Option<Box<R2oConntrackBaseline>>,
    initiator: TcpEndpoint,
    flags: TcpSessionFlags,
    client_syn_window: u16,
    reverse_ttl: Option<u8>,
    client_offered_tcp_timestamps: Option<bool>,
    guards: u8,
    client_shape: u8,
    /// C `fl->sends_left`: сколько посылок попытки ещё не зачтено.
    sends_left: u8,
    /// C `fl->sends_done`: сколько посылок зачтено (насыщается 0xFF).
    sends_done: u8,
    hello_repeats: u8,
    reverse_first_record_type: u8,
    reverse_record_types: u8,
    #[cfg(target_os = "linux")]
    client_tls_slot: u8,
}

impl TcpSession {
    fn new(
        initiator: TcpEndpoint,
        direction_known: bool,
        first_syn: Option<Instant>,
        now: Instant,
    ) -> Self {
        Self {
            raw_generation: 0,
            execution_id: 0,
            first_syn,
            hello_at: None,
            pending_fin_at: None,
            rtt: None,
            last_seen: now,
            receive_windows: None,
            metrics: R2oTcpFlowMetrics::default(),
            r2o_http_requests: r2o_core::httpup::R2oHttpRequestSequence::default(),
            raw_server_seq: None,
            capture_anchor: None,
            hello_seq: None,
            hello_ack: None,
            pending_fin_sequence_end: None,
            reverse_payload_bytes_after_hello: 0,
            reverse_packets_after_hello: 0,
            forward_data_packets: 0,
            reverse_data_packets: 0,
            client_tcp_options: None,
            #[cfg(target_os = "linux")]
            conntrack_baseline: None,
            initiator,
            flags: if direction_known {
                TcpSessionFlags::DIRECTION_KNOWN
            } else {
                TcpSessionFlags::empty()
            },
            client_syn_window: 0,
            reverse_ttl: None,
            client_offered_tcp_timestamps: None,
            guards: 0,
            client_shape: 0,
            sends_left: 0,
            sends_done: 0,
            hello_repeats: 0,
            reverse_first_record_type: 0,
            reverse_record_types: 0,
            #[cfg(target_os = "linux")]
            client_tls_slot: 0,
        }
    }

    /// C `tcp_watch` (`session.c:3257-3261`): поток — кандидат на TCP-stall.
    /// `proto == 6` неявен (таблица только TCP), `routed` проверяет
    /// вызывающий по таблице маршрутов.
    fn r2o_tcp_watch(&self) -> bool {
        self.flags.contains(TcpSessionFlags::HELLO_HAS_SNI)
            && self.flags.contains(TcpSessionFlags::RESPONSE_PAYLOAD)
            && !self.flags.contains(TcpSessionFlags::SUSPECT_COUNTED)
            && !self.flags.contains(TcpSessionFlags::CONTROLLER_PROBE)
            && self.pending_fin_at.is_none()
            && !self.flags.contains(TcpSessionFlags::STALL_WATCH_OFF)
    }
}

fn tcp_silence_event(
    key: &TcpFlowKey,
    session: &TcpSession,
    now: Instant,
) -> Option<R2oTcpSilenceEvent> {
    let hello_at = session.hello_at?;
    if session.flags.contains(TcpSessionFlags::CONTROLLER_PROBE)
        || session.flags.contains(TcpSessionFlags::SILENCE_REPORTED)
        || session.flags.contains(TcpSessionFlags::REPEAT_REPORTED)
        || !session.flags.contains(TcpSessionFlags::REVERSE_SEEN)
        || session.flags.contains(TcpSessionFlags::RESPONSE_PAYLOAD)
        || session.flags.contains(TcpSessionFlags::SAW_REVERSE_RST)
    {
        return None;
    }
    let elapsed = now.checked_duration_since(hello_at)?;
    let deadline = session.rtt.map_or(Duration::from_secs(2), |rtt| {
        rtt.saturating_mul(8)
            .clamp(Duration::from_secs(1), Duration::from_secs(5))
    });
    if elapsed < deadline && session.hello_repeats == 0 {
        return None;
    }
    Some(R2oTcpSilenceEvent {
        key: key.wire_key(),
        client_is_low: session.initiator == key.low,
        planned: session.flags.contains(TcpSessionFlags::PLAN_DONE),
        elapsed_ms: elapsed.as_millis().min(u128::from(u32::MAX)) as u32,
    })
}

/// Уровень ответного TCP-обмена, собранный по пакетам одного потока.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oTcpExchangeEvent {
    /// Канонический ключ TCP-потока.
    pub key: [u8; KEY_LEN],
    /// Тип первой TLS-записи в ответе сервера.
    pub code: u8,
    /// Число байтов ответа после ClientHello на момент события.
    pub num: u32,
    /// Набор встреченных типов TLS-записей: биты для типов 20–23.
    pub tos: u8,
    /// Был ли разобран ServerHello.
    pub server_hello: bool,
    /// Выполнялся ли к этому потоку план: 1 — да, 2 — нет.
    pub planned: u8,
}

/// Отпечаток чужого RST, снятого защитой до первого ответа после ClientHello.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oTcpRstCutEvent {
    /// Канонический ключ TCP-потока.
    pub key: [u8; KEY_LEN],
    /// TTL снятого пакета и первого обратного пакета этого потока.
    pub ttl: u8,
    pub reference_ttl: u8,
    /// Поля IP-заголовка снятого RST.
    pub traffic_class: u8,
    pub ip_id: u16,
    /// Был ли замечен ServerHello до сброса.
    pub server_hello: bool,
    /// Был ли успешно применён план к этому потоку: 1 — да, 2 — нет.
    pub planned: u8,
    /// Наблюдавшаяся форма ClientHello.
    pub client_shape: u8,
    /// Направление клиента в каноническом ключе.
    pub client_is_low: bool,
}

/// Отпечаток первого обратного RST после ClientHello, который пропущен дальше.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oTcpRstEvent {
    /// Канонический ключ TCP-потока.
    pub key: [u8; KEY_LEN],
    pub ttl: u8,
    pub reference_ttl: u8,
    pub traffic_class: u8,
    pub ip_id: u16,
    pub server_hello: bool,
    /// 1 — план исполнен, 2 — план не исполнен.
    pub planned: u8,
    /// Наблюдавшаяся форма ClientHello.
    pub client_shape: u8,
    pub client_is_low: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oTcpRepeatEvent {
    pub key: [u8; KEY_LEN],
    pub client_is_low: bool,
    pub planned: bool,
}

impl R2oTcpExchangeEvent {
    pub const PLANNED_YES: u8 = 1;
    pub const PLANNED_NO: u8 = 2;
}

/// Итоговые счётчики разбора HTTP keep-alive в потоках TCP.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct R2oHttpKeepAliveStats {
    /// Число распознанных запросов после первого запроса потока.
    pub later: u64,
    /// Число неоднозначных или пропущенных границ запросов.
    pub unaligned: u64,
    /// Число запросов без известного конца тела.
    pub open_end: u64,
}

/// Счётчики TCP-нагрузки, не распознанной как ClientHello.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct R2oTcpPayloadStats {
    /// Пакеты с нагрузкой в обратном направлении.
    pub reverse: u64,
    /// Прямые пакеты с нагрузкой после распознанного ClientHello.
    pub after_hello: u64,
    /// Прямые пакеты, пришедшие после окна поиска ClientHello.
    pub late: u64,
    /// Прямые пакеты в окне, которые не разобраны как ClientHello или HTTP.
    pub not_hello: u64,
    /// Первый байт последней нагрузки, не распознанной как ClientHello.
    pub last_first_byte: u8,
    /// ClientHello распознан, но SNI и конец TLS-записи ещё не видны.
    pub sni_next_seg: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct R2oSessionPayloadStats {
    pub reverse: u64,
    pub after_hello: u64,
    pub late: u64,
    pub not_hello: u64,
    pub last_first_byte: u8,
    pub sni_next_seg: u64,
    pub capture_complete: u64,
    pub capture_rejected: u64,
    pub capture_expired: u64,
    pub capture_full: u64,
    pub http_later: u64,
    pub http_unaligned: u64,
    pub http_open_end: u64,
}

#[derive(Clone, Copy)]
struct TrackedTcpPacket {
    key: TcpFlowKey,
    reverse: bool,
    flags: u8,
    keep_fin_session: bool,
    close: bool,
    hello_was_seen: bool,
    tls_parse_attempted: bool,
    tls_is_client_hello: bool,
    sni_next_segment: bool,
    forward_packet_count: u32,
    first_payload_byte: Option<u8>,
    controller_probe: bool,
}

/// Ограниченное состояние потока для runtime-защит и очистки соединений.
/// Очередь уже сжата до цели, допустимой для её длины.
fn event_queue_at_target<T>(queue: &VecDeque<T>, policy: CapacityPolicy) -> bool {
    queue.capacity() <= target_capacity_vec(queue.len(), policy)
}

/// Сжать очередь событий до цели с запасом, не опускаясь ниже резерва.
fn shrink_event_queue<T>(queue: &mut VecDeque<T>, policy: CapacityPolicy) {
    let target = target_capacity_vec(queue.len(), policy);
    if target < queue.capacity() {
        queue.shrink_to(target);
    }
}

pub struct TcpSessions {
    flows: SlabMap<TcpFlowKey, TcpSession>,
    raw_generation: u64,
    flow_capacity: R2oFlowCapacity,
    tcp_flow_refusals: u64,
    /// Последний отказ завести поток вызван нехваткой памяти при росте таблицы.
    flow_reserve_failed: bool,
    /// Пакеты, к которым применён план.
    session_applied: u64,
    /// Исполнения, у которых кончились посылки.
    session_done: u64,
    /// Потоки, испорченные после нагрузки.
    session_damaged: u64,
    /// Завершения без живого потока/поколения.
    session_sent_lost: u64,
    /// Первые ответы/прикладные данные.
    session_exchanges: u64,
    http_keepalive_stats: R2oHttpKeepAliveStats,
    tcp_payload_stats: R2oTcpPayloadStats,
    tcp_stall_budgets: SmallVec<[u16; 8]>,
    r2o_tcp_hello_flows: u64,
    r2o_tcp_hellos_with_sni: u64,
    /// Все приветствия TCP, включая зонды
    /// контроллера. `r2o_tcp_hello_flows` — только пользовательские потоки.
    r2o_tcp_hellos_all: u64,
    tcp_hello_capture: CaptureTable,
    r2o_reply_hidden: u64,
    r2o_tcp_rst_dropped: u64,
    tcp_exchange_events: VecDeque<R2oTcpExchangeEvent>,
    #[cfg(target_os = "linux")]
    client_tls: crate::client_tls::ClientTls,
    tcp_rst_events: VecDeque<R2oTcpRstEvent>,
    tcp_repeat_events: VecDeque<R2oTcpRepeatEvent>,
    tcp_rst_cut_events: VecDeque<R2oTcpRstCutEvent>,
    fin_retry_events: VecDeque<R2oTcpFinRetryEvent>,
    rst_after_app_events: VecDeque<R2oTcpRstAfterAppEvent>,
    tcp_silence_events: VecDeque<R2oTcpSilenceEvent>,
    flows_release: CapacityRelease,
    events_release: CapacityRelease,
}

impl Default for TcpSessions {
    fn default() -> Self {
        Self::try_with_capacity(R2oFlowCapacity::default())
            .expect("не удалось выделить таблицу TCP-потоков r2o")
    }
}

impl TcpSessions {
    pub fn diagnostic_capacity(&self) -> (usize, usize) {
        (self.flows.len(), self.flows.capacity())
    }

    pub fn diagnostic_slot_bytes(&self) -> usize {
        self.flows.allocated_bytes()
    }

    /// Создать таблицу TCP-потоков заданного размера с проверкой выделения памяти.
    pub fn try_with_capacity(flow_capacity: R2oFlowCapacity) -> Result<Self, TryReserveError> {
        Ok(Self {
            flows: SlabMap::new(),
            raw_generation: 0,
            flow_capacity,
            tcp_flow_refusals: 0,
            flow_reserve_failed: false,
            session_applied: 0,
            session_done: 0,
            session_damaged: 0,
            session_sent_lost: 0,
            session_exchanges: 0,
            http_keepalive_stats: R2oHttpKeepAliveStats::default(),
            tcp_payload_stats: R2oTcpPayloadStats::default(),
            tcp_stall_budgets: SmallVec::from_slice(&[TCP_STALL_PACKET_BUDGET as u16]),
            r2o_tcp_hello_flows: 0,
            r2o_tcp_hellos_with_sni: 0,
            r2o_tcp_hellos_all: 0,
            tcp_hello_capture: CaptureTable::default(),
            r2o_reply_hidden: 0,
            r2o_tcp_rst_dropped: 0,
            tcp_exchange_events: VecDeque::new(),
            #[cfg(target_os = "linux")]
            client_tls: Default::default(),
            tcp_rst_events: VecDeque::new(),
            tcp_repeat_events: VecDeque::new(),
            tcp_rst_cut_events: VecDeque::new(),
            fin_retry_events: VecDeque::new(),
            rst_after_app_events: VecDeque::new(),
            tcp_silence_events: VecDeque::new(),
            flows_release: CapacityRelease::default(),
            events_release: CapacityRelease::default(),
        })
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    /// Адаптивно освободить избыточную ёмкость таблиц и буферов обслуживания.
    pub fn maintain(&mut self, now: Instant, budget: &mut MaintenanceBudget) {
        // Просроченные слоты сборки ClientHello освобождаются вместе с памятью.
        self.tcp_hello_capture.expire(now);
        maintain_slab_map(
            &mut self.flows,
            &mut self.flows_release,
            now,
            CapacityPolicy::STREAMING,
            budget,
        );
        let event_len = self.tcp_exchange_events.len()
            + self.tcp_rst_events.len()
            + self.tcp_repeat_events.len()
            + self.tcp_rst_cut_events.len()
            + self.fin_retry_events.len()
            + self.rst_after_app_events.len()
            + self.tcp_silence_events.len();
        let event_capacity = self.tcp_exchange_events.capacity()
            + self.tcp_rst_events.capacity()
            + self.tcp_repeat_events.capacity()
            + self.tcp_rst_cut_events.capacity()
            + self.fin_retry_events.capacity()
            + self.rst_after_app_events.capacity()
            + self.tcp_silence_events.capacity();
        if budget.remaining() == 0 {
            return;
        }
        let policy = CapacityPolicy::STREAMING;
        if event_queue_at_target(&self.tcp_exchange_events, policy)
            && event_queue_at_target(&self.tcp_rst_events, policy)
            && event_queue_at_target(&self.tcp_repeat_events, policy)
            && event_queue_at_target(&self.tcp_rst_cut_events, policy)
            && event_queue_at_target(&self.fin_retry_events, policy)
            && event_queue_at_target(&self.rst_after_app_events, policy)
            && event_queue_at_target(&self.tcp_silence_events, policy)
        {
            // Ни одна очередь не выше своей цели: не копим ложный простой.
            self.events_release.reset();
            return;
        }
        if self
            .events_release
            .observe(now, event_len, event_capacity, policy)
            .is_some()
            && budget.take()
        {
            shrink_event_queue(&mut self.tcp_exchange_events, policy);
            shrink_event_queue(&mut self.tcp_rst_events, policy);
            shrink_event_queue(&mut self.tcp_repeat_events, policy);
            shrink_event_queue(&mut self.tcp_rst_cut_events, policy);
            shrink_event_queue(&mut self.fin_retry_events, policy);
            shrink_event_queue(&mut self.rst_after_app_events, policy);
            shrink_event_queue(&mut self.tcp_silence_events, policy);
        }
    }

    pub fn r2o_tcp_flow_capacity(&self) -> usize {
        self.flow_capacity.slots()
    }

    pub fn r2o_tcp_flow_refusals(&self) -> u64 {
        self.tcp_flow_refusals
    }

    /// C `session_packet`: новый корректный TCP-поток не заведён из-за
    /// предела таблицы. Такой пакет обязан пройти БЕЗ плана: исполнение без
    /// записи потока применило бы план повторно к тому же соединению.
    fn r2o_tcp_flow_refused_for_packet(&self, packet: &[u8]) -> bool {
        self.flow_reserve_failed
            || (self.flows.len() >= self.flow_capacity.limit()
                && TcpFlowKey::from_packet(packet)
                    .is_some_and(|key| !self.flows.contains_key(&key)))
    }

    /// Обработать отпущенный сегмент только для
    /// наблюдения — без выбора/применения плана и без вердикта.
    pub fn r2o_observe_tcp_packet(&mut self, packet: &[u8]) {
        if let Some(view) = PacketView::parse(packet).filter(|view| view.protocol == 6) {
            let _ =
                decide_with_session_view(self, &Plan::default(), packet, &view, false, 0, false);
        }
    }

    /// Число применений плана к TCP-пакетам.
    pub fn session_applied(&self) -> u64 {
        self.session_applied
    }

    /// Число завершённых исполнений.
    pub fn session_done(&self) -> u64 {
        self.session_done
    }

    /// Число испорченных потоков.
    pub fn session_damaged(&self) -> u64 {
        self.session_damaged
    }

    /// Завершения, которым не нашлось потока.
    pub fn session_sent_lost(&self) -> u64 {
        self.session_sent_lost
    }

    /// Число первых обменов TCP.
    pub fn session_exchanges(&self) -> u64 {
        self.session_exchanges
    }

    /// Учесть завершение, которое уже не относится к живому поколению.
    pub fn r2o_note_sent_lost(&mut self) {
        self.session_sent_lost = self.session_sent_lost.saturating_add(1);
    }

    /// C `suspect_num` для TCP: учесть подозрение не более одного раза на поток.
    pub fn r2o_note_suspect(&mut self, key: &[u8; KEY_LEN]) -> bool {
        let Some(session) = self.session_from_wire_mut(key) else {
            return false;
        };
        // C `suspect_num`: зонд и уже подозревавшийся поток не учитываются.
        if session.flags.contains(TcpSessionFlags::CONTROLLER_PROBE)
            || session.flags.contains(TcpSessionFlags::SUSPECT_COUNTED)
        {
            return false;
        }
        session.flags.insert(TcpSessionFlags::SUSPECT_COUNTED);
        crate::session_stats::r2o_note_session_suspect();
        true
    }

    pub fn r2o_tcp_capture_stats(&self) -> CaptureStats {
        self.tcp_hello_capture.stats()
    }

    fn session_from_wire(&self, key: &[u8; KEY_LEN]) -> Option<&TcpSession> {
        self.flows.get(&TcpFlowKey::from_wire_key(key)?)
    }

    fn session_from_wire_mut(&mut self, key: &[u8; KEY_LEN]) -> Option<&mut TcpSession> {
        self.flows.get_mut(&TcpFlowKey::from_wire_key(key)?)
    }

    /// Guards потока по ключу.
    pub fn session_guards(&self, key: &[u8; KEY_LEN]) -> u8 {
        self.session_from_wire(key)
            .map_or(0, |session| session.guards)
    }

    /// Форма клиента потока.
    pub fn session_client_shape(&self, key: &[u8; KEY_LEN]) -> u8 {
        self.session_from_wire(key)
            .map_or(0, |session| session.client_shape)
    }

    /// C `fl->plan_done` для пакета: доступ для sequence-differential.
    pub fn r2o_plan_done_for_packet(&self, packet: &[u8]) -> bool {
        TcpFlowKey::from_packet(packet)
            .and_then(|key| self.flows.get(&key))
            .is_some_and(|session| session.flags.contains(TcpSessionFlags::PLAN_DONE))
    }

    /// C `fl->sends_left` для пакета: сколько посылок ещё не зачтено.
    pub fn r2o_sends_left_for_packet(&self, packet: &[u8]) -> u8 {
        TcpFlowKey::from_packet(packet)
            .and_then(|key| self.flows.get(&key))
            .map_or(0, |session| session.sends_left)
    }

    /// Флаг повреждения потока.
    pub fn session_flow_damaged(&self, key: &[u8; KEY_LEN]) -> bool {
        self.session_from_wire(key)
            .is_some_and(|session| session.flags.contains(TcpSessionFlags::DAMAGED))
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    /// Заменить набор порогов «зависания на бюджете»; пустой список сбрасывает полевой порог.
    pub fn set_tcp_stall_budgets(&mut self, budgets: &[u16]) -> Result<(), &'static str> {
        if budgets.len() > TCP_STALL_BUDGETS_MAX || budgets.contains(&0) {
            return Err("для бюджета TCP допустимы не более восьми ненулевых значений");
        }
        self.tcp_stall_budgets.clear();
        if budgets.is_empty() {
            self.tcp_stall_budgets.push(TCP_STALL_PACKET_BUDGET as u16);
        } else {
            self.tcp_stall_budgets.extend_from_slice(budgets);
        }
        Ok(())
    }

    /// Копировать до `cap`, вернуть полное
    /// число бюджетов.
    pub fn r2o_stall_budgets(&self, out: &mut [u16]) -> usize {
        let copied = out.len().min(self.tcp_stall_budgets.len());
        out[..copied].copy_from_slice(&self.tcp_stall_budgets[..copied]);
        self.tcp_stall_budgets.len()
    }

    /// Возвращает счётчики активного потока по его ключу сетевого протокола.
    pub fn r2o_flow_metrics(&self, key: &[u8; KEY_LEN]) -> Option<R2oTcpFlowMetrics> {
        self.session_from_wire(key)
            .filter(|session| !session.flags.contains(TcpSessionFlags::CONTROLLER_PROBE))
            .map(|session| session.metrics)
    }

    /// Вернуть признак TCP timestamp option из начального SYN клиентской стороны.
    pub fn r2o_client_offers_tcp_timestamps_for_packet(&self, packet: &[u8]) -> Option<bool> {
        let key = TcpFlowKey::from_packet(packet)?;
        self.flows
            .get(&key)
            .filter(|session| !session.flags.contains(TcpSessionFlags::CONTROLLER_PROBE))
            .and_then(|session| session.client_offered_tcp_timestamps)
    }

    /// Вернуть опции SYN клиента для v22 `CLIENT_TCP`: C берёт профиль
    /// TCP-метки времени именно из них, а не из сегмента ClientHello.
    pub fn r2o_client_tcp_options_for_packet(&self, packet: &[u8]) -> Option<&[u8]> {
        let key = TcpFlowKey::from_packet(packet)?;
        self.flows
            .get(&key)
            .filter(|session| !session.flags.contains(TcpSessionFlags::CONTROLLER_PROBE))
            .and_then(|session| session.client_tcp_options.as_deref())
    }

    /// Обновить предварительную форму ClientHello после полной сборки захвата.
    pub fn r2o_note_captured_client_shape(&mut self, packet: &[u8], shape: u8) -> bool {
        if shape != r2o_core::control::SHAPE_ECH_TCP {
            return false;
        }
        let Some(key) = TcpFlowKey::from_packet(packet) else {
            return false;
        };
        let Some(session) = self.flows.get_mut(&key) else {
            return false;
        };
        if session.client_shape != r2o_core::control::SHAPE_MODERN {
            return false;
        }
        session.client_shape = r2o_core::control::SHAPE_ECH_TCP;
        true
    }

    /// Проверить, наблюдалось ли обратное TCP-рукопожатие для пакета.
    pub fn r2o_syn_ack_seen_for_packet(&self, packet: &[u8]) -> bool {
        let Some(view) = PacketView::parse(packet).filter(|view| view.protocol == 6) else {
            return false;
        };
        let Some(tcp) = view.tcp_segment(packet) else {
            return false;
        };
        let source = TcpEndpoint {
            address: view.src,
            port: tcp.source_port,
        };
        let destination = TcpEndpoint {
            address: view.dst,
            port: tcp.destination_port,
        };
        let key = if source.order_key() <= destination.order_key() {
            TcpFlowKey {
                low: source,
                high: destination,
            }
        } else {
            TcpFlowKey {
                low: destination,
                high: source,
            }
        };
        self.flows.get(&key).is_some_and(|session| {
            session
                .flags
                .contains(TcpSessionFlags::REVERSE_SYN_ACK_SEEN)
        })
    }

    pub fn record_first_sequence(&self, packet: &[u8]) -> Option<u32> {
        let key = TcpFlowKey::from_packet(packet)?;
        let session = self.flows.get(&key)?;
        let view = PacketView::parse(packet)?;
        let tcp = view.tcp_segment(packet)?;
        if session.flags.contains(TcpSessionFlags::DAMAGED)
            || session.flags.contains(TcpSessionFlags::PLAN_DONE)
            || session
                .flags
                .contains(TcpSessionFlags::R2O_EXECUTION_PENDING)
            || session.forward_data_packets != 0
            || session.initiator.address != view.src
            || session.initiator.port != tcp.source_port
            || !session
                .flags
                .contains(TcpSessionFlags::REVERSE_SYN_ACK_SEEN)
            || session.raw_server_seq != Some(tcp.acknowledgment)
        {
            return None;
        }
        session.capture_anchor
    }

    pub fn r2o_http_keepalive_stats(&self) -> R2oHttpKeepAliveStats {
        self.http_keepalive_stats
    }

    pub fn r2o_tcp_payload_stats(&self) -> R2oTcpPayloadStats {
        self.tcp_payload_stats
    }

    /// Единый снимок payload/capture/HTTP.
    pub fn session_payload_stats(&self) -> R2oSessionPayloadStats {
        let payload = self.tcp_payload_stats;
        let capture = self.tcp_hello_capture.stats();
        let http = self.http_keepalive_stats;
        R2oSessionPayloadStats {
            reverse: payload.reverse,
            after_hello: payload.after_hello,
            late: payload.late,
            not_hello: payload.not_hello,
            last_first_byte: payload.last_first_byte,
            sni_next_seg: payload.sni_next_seg,
            capture_complete: capture.completed,
            capture_rejected: capture.rejected,
            capture_expired: capture.expired,
            capture_full: capture.full,
            http_later: http.later,
            http_unaligned: http.unaligned,
            http_open_end: http.open_end,
        }
    }

    /// Число распознанных пользовательских TCP-потоков с ClientHello.
    pub fn r2o_tcp_hello_flows(&self) -> u64 {
        self.r2o_tcp_hello_flows
    }

    pub fn r2o_tcp_hellos_with_sni(&self) -> u64 {
        self.r2o_tcp_hellos_with_sni
    }

    /// Все приветствия, включая зонды.
    pub fn r2o_tcp_hellos_all(&self) -> u64 {
        self.r2o_tcp_hellos_all
    }

    /// Число потоков, где ACK указал на невидимый очереди ответ сервера.
    pub fn r2o_reply_hidden(&self) -> u64 {
        self.r2o_reply_hidden
    }

    pub fn r2o_tcp_rst_dropped(&self) -> u64 {
        self.r2o_tcp_rst_dropped
    }

    /// C `session_packet` (ветка `!use`): первый ClientHello потока без
    /// плана. Возвращает наблюдённую форму для EVENT_REFUSED; повторный
    /// вызов для того же потока — `None` (C `saw_hello`).
    /// C `session_packet` (ветка `!use`): пометить, что отказ «плана для этой
    /// цели нет» уже сообщён по первому ClientHello этого потока. Форму
    /// считает `NamePlans::r2o_observed_tcp_shape`. Повторный вызов для того
    /// же потока — `false` (C `saw_hello`).
    pub fn r2o_mark_no_plan_refusal(&mut self, packet: &[u8]) -> bool {
        let Some(view) = PacketView::parse(packet) else {
            return false;
        };
        if view.protocol != 6 {
            return false;
        }
        let Some(tcp) = view.tcp_segment(packet) else {
            return false;
        };
        let Some(payload) = packet.get(tcp.payload) else {
            return false;
        };
        if !r2o_core::tls::parse(payload).is_client_hello {
            return false;
        }
        let Some(key) = TcpFlowKey::from_packet(packet) else {
            return false;
        };
        let Some(session) = self.flows.get_mut(&key) else {
            return false;
        };
        if session.flags.contains(TcpSessionFlags::NO_PLAN_REFUSED) {
            return false;
        }
        session.flags.insert(TcpSessionFlags::NO_PLAN_REFUSED);
        true
    }

    #[cfg(target_os = "linux")]
    pub fn capture_client_tls(
        &mut self,
        packet: &[u8],
        applied: &r2o_core::control::AppliedEvent,
        route: Option<crate::r2o_route::R2oClientRoute>,
        route_generation: u64,
        now: Instant,
    ) {
        let Some(key) = TcpFlowKey::from_packet(packet) else {
            return;
        };
        let Some(session) = self.flows.get_mut(&key) else {
            return;
        };
        if session.flags.contains(TcpSessionFlags::CONTROLLER_PROBE)
            || session.execution_id != applied.execution_id
        {
            return;
        }
        session.client_tls_slot = self
            .client_tls
            .capture(
                packet,
                applied,
                session.raw_generation,
                r2o_core::control::tcp_profile_from_has_timestamp(
                    session.client_offered_tcp_timestamps,
                ),
                route,
                route_generation,
                now,
            )
            .unwrap_or(0);
    }

    #[cfg(target_os = "linux")]
    pub fn note_client_tls_applied(&mut self, applied: &r2o_core::control::AppliedEvent) {
        if let Some(session) = self.session_from_wire(&applied.key)
            && session.flags.contains(TcpSessionFlags::PLAN_DONE)
            && session.execution_id == applied.execution_id
        {
            let (slot, generation) = (session.client_tls_slot, session.raw_generation);
            self.client_tls.applied(slot, generation, applied);
        }
    }

    #[cfg(target_os = "linux")]
    pub fn pop_client_tls(&mut self) -> Option<crate::client_tls::ClientTlsSignal> {
        while let Some(signal) = self.client_tls.pop() {
            if self.client_tls_signal_current(&signal.event) {
                return Some(signal);
            }
        }
        None
    }

    #[cfg(target_os = "linux")]
    pub fn client_tls_signal_current(&self, event: &r2o_core::control::ClientTlsEvent) -> bool {
        self.session_from_wire(&event.key)
            .is_none_or(|session| session.execution_id == event.execution_id)
    }

    pub fn take_tcp_exchange_events(&mut self) -> Vec<R2oTcpExchangeEvent> {
        self.tcp_exchange_events.drain(..).collect()
    }

    pub fn take_tcp_rst_events(&mut self) -> Vec<R2oTcpRstEvent> {
        self.tcp_rst_events.drain(..).collect()
    }

    pub fn take_tcp_repeat_events(&mut self) -> Vec<R2oTcpRepeatEvent> {
        self.tcp_repeat_events.drain(..).collect()
    }

    pub fn take_tcp_rst_cut_events(&mut self) -> Vec<R2oTcpRstCutEvent> {
        self.tcp_rst_cut_events.drain(..).collect()
    }

    pub fn take_tcp_silence_events(&mut self) -> Vec<R2oTcpSilenceEvent> {
        self.tcp_silence_events.drain(..).collect()
    }

    pub fn mark_plan_done(&mut self, key: &[u8; KEY_LEN]) {
        if let Some(session) = self.session_from_wire_mut(key) {
            session.flags.remove(TcpSessionFlags::R2O_EXECUTION_PENDING);
            session.flags.insert(TcpSessionFlags::PLAN_DONE);
        }
    }

    /// Привязать попытку отправки к текущему поколению TCP-потока.
    ///
    /// C `plan_handed_off`: `sends_left = n_out + 1` (каждая raw-посылка и
    /// вердикт оригинала), `sends_done = 0`, `sends_failed = 0`,
    /// `orig_taken = (verdict == DROP)`.
    pub fn r2o_begin_execution(
        &mut self,
        packet: &[u8],
        execution_id: u64,
        n_out: usize,
        original_taken: bool,
    ) -> Option<[u8; KEY_LEN]> {
        if execution_id == 0 {
            return None;
        }
        let key = TcpFlowKey::from_packet(packet)?;
        let session = self.flows.get_mut(&key)?;
        if session.flags.contains(TcpSessionFlags::DAMAGED) {
            return None;
        }
        session.execution_id = execution_id;
        session.flags.insert(TcpSessionFlags::R2O_EXECUTION_PENDING);
        session.sends_left = n_out.saturating_add(1) as u8;
        session.sends_done = 0;
        session.flags.remove(TcpSessionFlags::SENDS_FAILED);
        session
            .flags
            .set(TcpSessionFlags::ORIG_TAKEN, original_taken);
        Some(key.wire_key())
    }

    /// C `fl->orig_taken` текущего поколения.
    pub fn r2o_orig_taken(&self, key: &[u8; KEY_LEN]) -> Option<bool> {
        self.session_from_wire(key)
            .map(|session| session.flags.contains(TcpSessionFlags::ORIG_TAKEN))
    }

    /// Проверить, испорчено ли текущее поколение TCP-потока.
    pub fn r2o_is_damaged_packet(&self, packet: &[u8]) -> bool {
        TcpFlowKey::from_packet(packet)
            .and_then(|key| self.flows.get(&key))
            .is_some_and(|session| session.flags.contains(TcpSessionFlags::DAMAGED))
    }

    /// Проверить, что отложенная посылка относится к активному исполнению.
    ///
    /// Поток есть, поколение совпало,
    /// `sends_left != 0` и попытка ещё не помечена неудачной.
    pub fn r2o_send_pending(&self, key: &[u8; KEY_LEN], execution_id: u64) -> bool {
        self.session_from_wire(key).is_some_and(|session| {
            execution_id != 0
                && session.execution_id == execution_id
                && session.sends_left != 0
                && !session.flags.contains(TcpSessionFlags::SENDS_FAILED)
        })
    }

    /// Зачесть одну ушедшую посылку поколения.
    ///
    /// При совпадении потока/поколения уменьшает
    /// `sends_left`, насыщает `sends_done` до 0xFF и при
    /// `sends_left == 0 && !sends_failed` завершает план. `true` — именно
    /// этот вызов опустошил счётчик и зачёл завершение.
    pub fn r2o_session_sent(&mut self, key: &[u8; KEY_LEN], execution_id: u64) -> bool {
        let Some(session) = self.session_from_wire_mut(key) else {
            return false;
        };
        if execution_id == 0 || session.execution_id != execution_id || session.sends_left == 0 {
            return false;
        }
        session.sends_left -= 1;
        session.sends_done = session.sends_done.saturating_add(1).min(0xFF);
        if session.sends_left == 0 && !session.flags.contains(TcpSessionFlags::SENDS_FAILED) {
            session.flags.insert(TcpSessionFlags::PLAN_DONE);
            session.flags.remove(TcpSessionFlags::R2O_EXECUTION_PENDING);
            self.session_done = self.session_done.saturating_add(1);
            return true;
        }
        false
    }

    /// Зачесть завершение только той попытке, которая ещё принадлежит потоку.
    ///
    /// C `r2o_session_sent` вызывается на каждую ушедшую посылку; Rust узнаёт
    /// о завершении один раз, когда очередь исполнения опустела, поэтому
    /// зачитывает все оставшиеся посылки тем же пошаговым счётчиком
    /// (`sends_done` насыщается 0xFF) и завершает план ровно при
    /// `sends_left == 0 && !sends_failed`.
    pub fn r2o_mark_plan_done_for_execution(
        &mut self,
        key: &[u8; KEY_LEN],
        execution_id: u64,
    ) -> bool {
        let remaining = {
            let Some(session) = self.session_from_wire(key) else {
                return false;
            };
            // C: нет потока, чужое поколение или `sends_left == 0` → sent_lost.
            if execution_id == 0 || session.execution_id != execution_id || session.sends_left == 0
            {
                return false;
            }
            session.sends_left
        };
        let mut completed = false;
        for _ in 0..remaining {
            if self.r2o_session_sent(key, execution_id) {
                completed = true;
            }
        }
        if let Some(session) = self.session_from_wire_mut(key) {
            session.flags.remove(TcpSessionFlags::R2O_EXECUTION_PENDING);
        }
        completed
    }

    /// Снять ожидание попытки, которая завершилась без порчи потока.
    ///
    /// `sends_left = 0`, `sends_failed = 1`;
    /// журнал PLAN_UNSENT пишет вызывающий.
    pub fn r2o_mark_execution_failed_for_execution(
        &mut self,
        key: &[u8; KEY_LEN],
        execution_id: u64,
    ) -> bool {
        let Some(session) = self.session_from_wire_mut(key) else {
            return false;
        };
        if execution_id == 0 || session.execution_id != execution_id {
            return false;
        }
        if !session.flags.contains(TcpSessionFlags::SENDS_FAILED) {
            session.sends_left = 0;
            session.flags.insert(TcpSessionFlags::SENDS_FAILED);
        }
        session.flags.remove(TcpSessionFlags::R2O_EXECUTION_PENDING);
        true
    }

    /// Пометить поток испорченным после частичной отправки полезной нагрузки.
    ///
    /// Перед порчей вызывается `unsent`
    /// (один PLAN_UNSENT на попытку), затем `damaged = 1`, `guards = 0`,
    /// `damaged_told = 1`; `damaged_flows++` только при первом переходе.
    pub fn r2o_mark_damaged_for_execution(
        &mut self,
        key: &[u8; KEY_LEN],
        execution_id: u64,
    ) -> bool {
        let Some(session) = self.session_from_wire_mut(key) else {
            return false;
        };
        if execution_id == 0 || session.execution_id != execution_id {
            return false;
        }
        if session.flags.contains(TcpSessionFlags::DAMAGED) {
            return false;
        }
        if !session.flags.contains(TcpSessionFlags::SENDS_FAILED) {
            session.sends_left = 0;
            session.flags.insert(TcpSessionFlags::SENDS_FAILED);
        }
        session.flags.insert(TcpSessionFlags::DAMAGED);
        session.flags.insert(TcpSessionFlags::DAMAGED_TOLD);
        session.flags.remove(TcpSessionFlags::R2O_EXECUTION_PENDING);
        session.guards = 0;
        self.session_damaged = self.session_damaged.saturating_add(1);
        true
    }

    pub fn expire(&mut self, now: Instant, idle: Duration) -> usize {
        self.expire_with_silent(now, idle, |_| {})
    }

    /// Сообщить о ClientHello без ответа перед удалением устаревшего потока.
    pub fn expire_with_silent(
        &mut self,
        now: Instant,
        idle: Duration,
        mut on_silent: impl FnMut(R2oTcpSilenceEvent),
    ) -> usize {
        let before = self.flows.len();
        let capture = &mut self.tcp_hello_capture;
        #[cfg(target_os = "linux")]
        let client_tls = &mut self.client_tls;
        self.flows.retain(|key, session| {
            let idle_expired = now.saturating_duration_since(session.last_seen) >= idle;
            let fin_expired = session.pending_fin_at.is_some_and(|started| {
                now.checked_duration_since(started)
                    .is_some_and(|elapsed| elapsed >= fin_retry_window(session.rtt))
            });

            if idle_expired
                && !fin_expired
                && let Some(event) = tcp_silence_event(key, session, now)
            {
                session.flags.insert(TcpSessionFlags::SILENCE_REPORTED);
                on_silent(event);
            }

            let synchronized = session
                .receive_windows
                .is_some_and(|windows| windows.established());
            let keep = !idle_expired && (!fin_expired || synchronized);
            if !keep {
                #[cfg(target_os = "linux")]
                client_tls.retire(session.client_tls_slot, session.raw_generation);
                capture.forget(&crate::capture::TcpFlowKey {
                    low_address: key.low.address,
                    high_address: key.high.address,
                    low_port: key.low.port,
                    high_port: key.high.port,
                });
            }
            keep
        });
        before - self.flows.len()
    }

    pub fn fin_retry_candidates(&self) -> Vec<R2oTcpFinRetryEvent> {
        self.fin_retry_events.iter().cloned().collect()
    }

    pub fn mark_fin_retry(&mut self, key: &[u8; KEY_LEN]) {
        self.fin_retry_events.retain(|event| event.key != *key);
        if let Some(session) = self.session_from_wire_mut(key) {
            session.flags.remove(TcpSessionFlags::FIN_RETRY_QUEUED);
            session.flags.insert(TcpSessionFlags::FIN_RETRY_REPORTED);
        }
    }

    pub fn rst_after_app_candidates(&self) -> Vec<R2oTcpRstAfterAppEvent> {
        self.rst_after_app_events.iter().cloned().collect()
    }

    pub fn mark_rst_after_app(&mut self, key: &[u8; KEY_LEN]) {
        self.rst_after_app_events.retain(|event| event.key != *key);
    }

    pub fn sweep_silent(
        &mut self,
        now: Instant,
        reverse_queue_visible: bool,
    ) -> Vec<R2oTcpSilenceEvent> {
        let mut events: Vec<_> = self.tcp_silence_events.drain(..).collect();
        if !reverse_queue_visible {
            return events;
        }
        let keys: Vec<TcpFlowKey> = self.flows.keys().copied().collect();
        for key in keys {
            let Some(session) = self.flows.get_mut(&key) else {
                continue;
            };
            if let Some(event) = tcp_silence_event(&key, session, now) {
                session.flags.insert(TcpSessionFlags::SILENCE_REPORTED);
                events.push(event);
            }
        }
        events
    }

    pub fn mark_silent(&mut self, key: &[u8; KEY_LEN]) {
        if let Some(session) = self.session_from_wire_mut(key) {
            session.flags.insert(TcpSessionFlags::SILENCE_REPORTED);
        }
    }

    #[cfg(target_os = "linux")]
    pub fn tcp_stall_candidates(&self) -> Vec<R2oTcpStallProbe> {
        self.flows
            .iter()
            .filter_map(|(key, session)| {
                if !session.r2o_tcp_watch() {
                    return None;
                }
                let server = if session.initiator == key.low {
                    key.high
                } else {
                    key.low
                };
                let client_addr = SocketAddr::new(
                    session.initiator.address.as_ip_addr(),
                    session.initiator.port,
                );
                let server_addr = SocketAddr::new(server.address.as_ip_addr(), server.port);
                Some(R2oTcpStallProbe {
                    key: *key,
                    tuple: tuple_from_socket_addrs(client_addr, server_addr)?,
                })
            })
            .collect()
    }

    #[cfg(all(target_os = "linux", test))]
    fn update_tcp_stall(
        &mut self,
        now: Instant,
        probe: &R2oTcpStallProbe,
        info: crate::conntrack::R2oConntrackInfo,
    ) -> Option<R2oTcpStallEvent> {
        self.update_tcp_stall_observed(
            now,
            probe,
            Some(R2oConntrackObservation {
                info,
                origin: crate::conntrack::R2oConntrackOrigin::Netlink {
                    id: None,
                    reply: probe.tuple,
                },
            }),
        )
    }

    #[cfg(target_os = "linux")]
    pub fn update_tcp_stall_observed(
        &mut self,
        now: Instant,
        probe: &R2oTcpStallProbe,
        observation: Option<R2oConntrackObservation>,
    ) -> Option<R2oTcpStallEvent> {
        let flow_key = probe.key;
        let session = self.flows.get_mut(&flow_key)?;
        if !session.r2o_tcp_watch() {
            return None;
        }
        let Some(sample) = observation else {
            session.conntrack_baseline = None;
            return None;
        };
        let info = sample.info;
        let Some(state) = info.tcp_state else {
            session.conntrack_baseline = None;
            return None;
        };
        if state != 3 {
            session.flags.insert(TcpSessionFlags::STALL_WATCH_OFF);
            return None;
        }

        let unseen = info
            .reply_packets
            .saturating_sub(u64::from(session.metrics.reverse_packets));
        let estimate = u64::from(session.forward_data_packets)
            .saturating_add(u64::from(session.reverse_data_packets))
            .saturating_add(unseen);
        let band_top = tcp_band_top(&self.tcp_stall_budgets);
        if estimate > band_top {
            session.flags.insert(TcpSessionFlags::STALL_WATCH_OFF);
            return None;
        }
        let baseline =
            R2oConntrackBaseline::reconcile(&mut session.conntrack_baseline, sample, now)?;
        if unseen == 0
            || info
                .original_packets
                .saturating_sub(baseline.original_packets)
                < 3
        {
            return None;
        }
        let elapsed = now.checked_duration_since(baseline.at)?;
        let rto = session
            .rtt
            .map_or(Duration::ZERO, |rtt| rtt.saturating_mul(3))
            .max(Duration::from_secs(2));
        let inside_budget = self.tcp_stall_budgets.iter().any(|budget| {
            estimate.saturating_add(TCP_STALL_PACKET_SLACK) >= u64::from(*budget)
                && estimate <= u64::from(*budget) + TCP_STALL_PACKET_SLACK
        });
        let early_discord_stall = session.flags.contains(TcpSessionFlags::DISCORD_RTC)
            && !session.flags.contains(TcpSessionFlags::PLAN_DONE)
            && session
                .flags
                .contains(TcpSessionFlags::REVERSE_SERVER_HELLO)
            && session
                .flags
                .contains(TcpSessionFlags::REVERSE_TLS_APP_DATA)
            && session.hello_at.is_some_and(|hello| {
                now.saturating_duration_since(hello) < Duration::from_secs(15)
            });
        if elapsed < rto || (!inside_budget && !early_discord_stall) {
            return None;
        }
        Some(R2oTcpStallEvent {
            key: flow_key.wire_key(),
            client_is_low: session.initiator == flow_key.low,
            elapsed_ms: elapsed.as_millis().min(u128::from(u32::MAX)) as u32,
            // C `suspect_num`: num капается до UINT16_MAX.
            estimated_packets: estimate.min(u64::from(u16::MAX)) as u32,
            planned: session.flags.contains(TcpSessionFlags::PLAN_DONE),
            server_hello: session
                .flags
                .contains(TcpSessionFlags::REVERSE_SERVER_HELLO),
        })
    }

    pub fn mark_tcp_stall(&mut self, key: &[u8; KEY_LEN]) {
        if let Some(session) = self.session_from_wire_mut(key) {
            session.flags.insert(TcpSessionFlags::STALL_REPORTED);
        }
    }

    #[cfg(test)]
    fn track_packet(&mut self, packet: &[u8], now: Instant) -> Option<TrackedTcpPacket> {
        self.track_packet_mode(packet, now, false)
    }

    #[cfg(test)]
    fn track_packet_mode(
        &mut self,
        packet: &[u8],
        now: Instant,
        controller_probe: bool,
    ) -> Option<TrackedTcpPacket> {
        let view = PacketView::parse(packet)?;
        let tcp = view.tcp_segment(packet)?;
        self.track_tcp_packet(packet, &view, &tcp, now, controller_probe)
    }

    fn track_tcp_packet(
        &mut self,
        packet: &[u8],
        view: &PacketView,
        tcp: &TcpSegmentView,
        now: Instant,
        controller_probe: bool,
    ) -> Option<TrackedTcpPacket> {
        self.flow_reserve_failed = false;
        let source = TcpEndpoint {
            address: view.src,
            port: tcp.source_port,
        };
        let destination = TcpEndpoint {
            address: view.dst,
            port: tcp.destination_port,
        };
        let key = TcpFlowKey::from_endpoints(source, destination);
        let syn = tcp.flags & 0x02 != 0;
        let ack = tcp.flags & 0x10 != 0;
        let rst = tcp.flags & 0x04 != 0;
        let mut fin = tcp.flags & 0x01 != 0;
        if syn && (rst || fin) {
            return None;
        }
        let new_connection = syn && !ack;
        let payload = packet.get(tcp.payload.clone()).unwrap_or_default();

        if new_connection {
            if self.flows.get(&key).is_some_and(|session| {
                session.initiator == source
                    && session.first_syn.is_some()
                    && session.capture_anchor == Some(tcp.sequence.wrapping_add(1))
            }) {
                return None;
            }
            let capture_key = crate::capture::TcpFlowKey::from_packet(packet)?;
            if !self.flows.contains_key(&key) && self.flows.len() >= self.flow_capacity.limit() {
                self.tcp_flow_refusals = self.tcp_flow_refusals.wrapping_add(1);
                return None;
            }
            // Таблица растёт по мере вставки; нехватка памяти — тот же отказ, что и предел.
            if !self.flows.contains_key(&key) && self.flows.try_reserve(1).is_err() {
                self.tcp_flow_refusals = self.tcp_flow_refusals.wrapping_add(1);
                self.flow_reserve_failed = true;
                return None;
            }
            self.tcp_hello_capture.forget(&capture_key);
            let wire = key.wire_key();
            self.tcp_exchange_events.retain(|event| event.key != wire);
            self.tcp_rst_events.retain(|event| event.key != wire);
            self.tcp_repeat_events.retain(|event| event.key != wire);
            self.tcp_rst_cut_events.retain(|event| event.key != wire);
            self.fin_retry_events.retain(|event| event.key != wire);
            self.rst_after_app_events.retain(|event| event.key != wire);
            self.tcp_silence_events.retain(|event| event.key != wire);
            #[cfg(target_os = "linux")]
            if let Some(previous) = self.flows.get(&key) {
                self.client_tls
                    .retire(previous.client_tls_slot, previous.raw_generation);
            }
            let mut session = TcpSession::new(source, true, Some(now), now);
            self.raw_generation = self.raw_generation.wrapping_add(1).max(1);
            session.raw_generation = self.raw_generation;
            session.capture_anchor = Some(tcp.sequence.wrapping_add(1));
            session.client_syn_window = tcp.window;
            session
                .flags
                .set(TcpSessionFlags::CONTROLLER_PROBE, controller_probe);
            let syn_options = packet.get(tcp.options.clone()).unwrap_or_default();
            session.client_offered_tcp_timestamps =
                Some(crate::capture::tcp_timestamp_option_present(syn_options));
            session.client_tcp_options = Some(syn_options[..syn_options.len().min(40)].to_vec());
            if destination.port == 80 {
                session.r2o_http_requests =
                    r2o_core::httpup::R2oHttpRequestSequence::new(tcp.sequence.wrapping_add(1));
            }
            self.flows.insert(key, session);
        } else if !self.flows.contains_key(&key) {
            if self.flows.len() >= self.flow_capacity.limit() {
                self.tcp_flow_refusals = self.tcp_flow_refusals.wrapping_add(1);
                return None;
            }
            if self.flows.try_reserve(1).is_err() {
                self.tcp_flow_refusals = self.tcp_flow_refusals.wrapping_add(1);
                self.flow_reserve_failed = true;
                return None;
            }
            let initiator = if syn && ack { destination } else { source };
            self.flows
                .insert(key, TcpSession::new(initiator, syn && ack, None, now));
        }

        let r2o_tcp_hello_flows = &mut self.r2o_tcp_hello_flows;
        let r2o_tcp_hellos_with_sni = &mut self.r2o_tcp_hellos_with_sni;
        let r2o_tcp_hellos_all = &mut self.r2o_tcp_hellos_all;
        let tcp_hello_capture = &mut self.tcp_hello_capture;
        let r2o_reply_hidden = &mut self.r2o_reply_hidden;
        let r2o_tcp_rst_dropped = &mut self.r2o_tcp_rst_dropped;
        let session = self.flows.get_mut(&key)?;
        let mut received = payload;
        let mut close = rst || fin;
        let reverse = source != session.initiator;
        if let Some(windows) = &mut session.receive_windows {
            if syn {
                return None;
            }
            let observation = windows.observe(tcp, reverse)?;
            close = observation.close;
            fin = observation.fin;
            if reverse {
                received = observation
                    .new_payload
                    .and_then(|range| payload.get(range))
                    .unwrap_or_default();
            }
        } else if syn
            && ack
            && reverse
            && let Some(start) = session.capture_anchor
        {
            if tcp.acknowledgment != start || !payload.is_empty() {
                return None;
            }
            session.raw_server_seq = Some(tcp.sequence.wrapping_add(1));
            session.receive_windows = Some(TcpWindows::from_syn_ack(
                start,
                session.client_syn_window,
                session.client_tcp_options.as_deref().unwrap_or_default(),
                tcp,
                packet.get(tcp.options.clone()).unwrap_or_default(),
            ));
        }
        if controller_probe {
            session.flags.insert(TcpSessionFlags::CONTROLLER_PROBE);
        }
        let controller_probe = session.flags.contains(TcpSessionFlags::CONTROLLER_PROBE);
        let hello_was_seen = session.hello_at.is_some();
        let reverse_tls_app_data_before_packet = session
            .flags
            .contains(TcpSessionFlags::REVERSE_TLS_APP_DATA);
        let reverse_packets_after_hello_before_packet = session.reverse_packets_after_hello;
        let reverse_ttl_before_packet = session.reverse_ttl;
        if syn && ack && !session.flags.contains(TcpSessionFlags::DIRECTION_KNOWN) {
            session.initiator = destination;
            session.flags.insert(TcpSessionFlags::DIRECTION_KNOWN);
        }
        let reverse_before_hello = source != session.initiator;
        let forward_packet_count_before_hello =
            if session.flags.contains(TcpSessionFlags::DIRECTION_KNOWN) {
                session
                    .metrics
                    .forward_packets
                    .saturating_add(u32::from(!reverse_before_hello))
            } else {
                session
                    .metrics
                    .forward_packets
                    .saturating_add(session.metrics.reverse_packets)
                    .saturating_add(1)
            };
        let tls_parse_attempted = !hello_was_seen
            && !rst
            && !fin
            && (!reverse_before_hello || !session.flags.contains(TcpSessionFlags::DIRECTION_KNOWN))
            && !payload.is_empty()
            && forward_packet_count_before_hello <= TCP_HELLO_WINDOW;
        let hello = if tls_parse_attempted {
            let parsed = r2o_core::tls::parse(payload);
            parsed.is_client_hello.then_some(parsed)
        } else {
            None
        };
        let sni_next_segment = hello
            .as_ref()
            .is_some_and(|parsed| parsed.sni_range.is_none() && parsed.record_end.is_none());
        let tls_is_client_hello = hello.is_some();
        if let Some(hello) = hello {
            if !session.flags.contains(TcpSessionFlags::DIRECTION_KNOWN) {
                if source != session.initiator {
                    std::mem::swap(
                        &mut session.metrics.forward_packets,
                        &mut session.metrics.reverse_packets,
                    );
                    std::mem::swap(
                        &mut session.metrics.forward_bytes,
                        &mut session.metrics.reverse_bytes,
                    );
                    std::mem::swap(
                        &mut session.forward_data_packets,
                        &mut session.reverse_data_packets,
                    );
                    session.flags.set(
                        TcpSessionFlags::REVERSE_SEEN,
                        session.metrics.reverse_packets != 0,
                    );
                    session.reverse_ttl = None;
                    session.flags.remove(TcpSessionFlags::REVERSE_RST);
                }
                session.initiator = source;
                session.flags.insert(TcpSessionFlags::DIRECTION_KNOWN);
            }
            session.hello_at = Some(now);
            session.hello_seq = Some(tcp.sequence);
            *r2o_tcp_hellos_all = (*r2o_tcp_hellos_all).wrapping_add(1);
            if !controller_probe {
                *r2o_tcp_hello_flows = (*r2o_tcp_hello_flows).wrapping_add(1);
                if hello.sni_range.is_some() {
                    *r2o_tcp_hellos_with_sni = (*r2o_tcp_hellos_with_sni).wrapping_add(1);
                }
            }
            session.hello_ack = ack.then_some(tcp.acknowledgment);
            session
                .flags
                .set(TcpSessionFlags::HELLO_HAS_SNI, hello.sni_range.is_some());
            session.flags.set(
                TcpSessionFlags::DISCORD_RTC,
                hello
                    .sni_range
                    .as_ref()
                    .and_then(|range| payload.get(range.clone()))
                    .is_some_and(|host| {
                        r2o_core::tls::is_discord_rtc_websocket(host, tcp.destination_port)
                    }),
            );
            session.client_shape = if session.flags.contains(TcpSessionFlags::HELLO_HAS_SNI) {
                if hello.is_tls13 {
                    if hello.ech_offer {
                        r2o_core::control::SHAPE_ECH_TCP
                    } else {
                        r2o_core::control::SHAPE_MODERN
                    }
                } else if !hello.extensions_truncated {
                    r2o_core::control::SHAPE_LEGACY
                } else {
                    0
                }
            } else {
                0
            };
        }
        let reverse = source != session.initiator;
        if fin || rst {
            let capture_key = crate::capture::TcpFlowKey::from_packet(packet)?;
            tcp_hello_capture.forget(&capture_key);
            session.flags.insert(TcpSessionFlags::HELLO_CAPTURE_DONE);
        } else if !reverse
            && !session.flags.contains(TcpSessionFlags::HELLO_CAPTURE_DONE)
            && session.metrics.forward_packets < CAPTURE_WINDOW as u32
            && view.fragment & 0x3fff == 0
            && !payload.is_empty()
        {
            let capture_key = crate::capture::TcpFlowKey::from_packet(packet)?;
            let generation = u64::from(session.capture_anchor.unwrap_or_default());
            let capture_result = tcp_hello_capture.feed_with_visibility(
                capture_key,
                generation,
                now,
                tcp.sequence,
                session.capture_anchor,
                payload,
                !controller_probe,
            );
            match capture_result {
                CaptureResult::Complete { sequence, bytes } => {
                    let complete_hello = r2o_core::tls::parse(&bytes);
                    // C `session.c:2204-2232`: только целое приветствие
                    // (есть конец записи, середина рукопожатия и блок
                    // расширений не оборван) объявляется приветствием.
                    if complete_hello.is_client_hello
                        && complete_hello.record_end.is_some()
                        && complete_hello.hello_middle.is_some()
                        && !complete_hello.extensions_truncated
                    {
                        if complete_hello.ech_offer {
                            if session.client_shape == r2o_core::control::SHAPE_MODERN {
                                session.client_shape = r2o_core::control::SHAPE_ECH_TCP;
                            } else if session.client_shape == r2o_core::control::SHAPE_MODERN_NO_TS
                            {
                                session.client_shape = r2o_core::control::SHAPE_ECH_NO_TS;
                            } else if session.client_shape == r2o_core::control::SHAPE_MODERN_TS {
                                session.client_shape = r2o_core::control::SHAPE_ECH_TS;
                            }
                        }
                        // C ставит `saw_hello` и считает приветствие, даже
                        // если текущий сегмент не разобрался как ClientHello:
                        // приветствие собрано из нескольких сегментов, и
                        // именно сборщик доказал его целостность.
                        if session.hello_at.is_none() {
                            session.hello_at = Some(now);
                            session.hello_seq = Some(sequence);
                            // C `note_tcp_hello` вызывается только на первом
                            // объявлении приветствия и запоминает ACK именно
                            // того пакета.
                            session.hello_ack = ack.then_some(tcp.acknowledgment);
                            *r2o_tcp_hellos_all = (*r2o_tcp_hellos_all).wrapping_add(1);
                            if !controller_probe {
                                *r2o_tcp_hello_flows = (*r2o_tcp_hello_flows).wrapping_add(1);
                            }
                        }
                        session.flags.set(
                            TcpSessionFlags::DISCORD_RTC,
                            complete_hello
                                .sni_range
                                .as_ref()
                                .and_then(|range| bytes.get(range.clone()))
                                .is_some_and(|host| {
                                    r2o_core::tls::is_discord_rtc_websocket(
                                        host,
                                        tcp.destination_port,
                                    )
                                }),
                        );
                        if complete_hello.sni_range.is_some()
                            && !session.flags.contains(TcpSessionFlags::HELLO_HAS_SNI)
                        {
                            session.flags.insert(TcpSessionFlags::HELLO_HAS_SNI);
                            if !controller_probe {
                                *r2o_tcp_hellos_with_sni =
                                    (*r2o_tcp_hellos_with_sni).wrapping_add(1);
                            }
                        }
                    }
                    session.flags.insert(TcpSessionFlags::HELLO_CAPTURE_DONE);
                    tcp_hello_capture.forget(&capture_key);
                }
                CaptureResult::Rejected => {
                    session.flags.insert(TcpSessionFlags::HELLO_CAPTURE_DONE);
                    tcp_hello_capture.forget(&capture_key);
                }
                CaptureResult::Ignored | CaptureResult::Incomplete | CaptureResult::Full => {}
            }
        }
        session.last_seen = now;
        let packet_bytes = view.total_len as u64;
        if reverse {
            session.metrics.reverse_packets = session.metrics.reverse_packets.saturating_add(1);
            session.metrics.reverse_bytes =
                session.metrics.reverse_bytes.saturating_add(packet_bytes);
            session.flags.insert(TcpSessionFlags::REVERSE_SEEN);
            if syn && ack {
                session.flags.insert(TcpSessionFlags::REVERSE_SYN_ACK_SEEN);
            }
            if session.hello_at.is_some() {
                session.reverse_packets_after_hello =
                    session.reverse_packets_after_hello.saturating_add(1);
            }
            if syn && ack && session.rtt.is_none() {
                session.rtt = session
                    .first_syn
                    .and_then(|first_syn| now.checked_duration_since(first_syn));
            }
            if session.reverse_ttl.is_none() {
                session.reverse_ttl = Some(view.hop_limit);
            }
            if !payload.is_empty() {
                session.reverse_data_packets = session.reverse_data_packets.saturating_add(1);
            }
            if session.hello_at.is_some() && !received.is_empty() {
                session.flags.insert(TcpSessionFlags::RESPONSE_PAYLOAD);
                session.reverse_payload_bytes_after_hello = session
                    .reverse_payload_bytes_after_hello
                    .saturating_add(received.len() as u32);
                if received.first() == Some(&0x17) {
                    session.flags.insert(TcpSessionFlags::REVERSE_TLS_APP_DATA);
                }
                let response_tls = r2o_core::tls::parse(received);
                if response_tls.is_server_hello {
                    session.flags.insert(TcpSessionFlags::REVERSE_SERVER_HELLO);
                }
                if response_tls.is_server_hello
                    || (response_tls.is_tls_record
                        && response_tls.record_type == 23
                        && response_tls.record_end.is_some_and(|end| end > 5)
                        && received.get(2).is_some_and(|minor| *minor <= 3))
                {
                    session.flags.insert(TcpSessionFlags::REVERSE_TLS_REPLY);
                }
                if session.reverse_first_record_type == 0 {
                    session.reverse_first_record_type = received[0];
                }
                if (20..=23).contains(&received[0]) {
                    session.reverse_record_types |= 1 << (received[0] - 20);
                }
                let has_application_data = session.reverse_record_types & (1 << 3) != 0;
                if !session.flags.contains(TcpSessionFlags::EXCHANGE_TOLD)
                    || (!session.flags.contains(TcpSessionFlags::APPDATA_TOLD)
                        && has_application_data)
                {
                    session.flags.insert(TcpSessionFlags::EXCHANGE_TOLD);
                    if has_application_data {
                        session.flags.insert(TcpSessionFlags::APPDATA_TOLD);
                    }
                    let event = R2oTcpExchangeEvent {
                        key: key.wire_key(),
                        code: session.reverse_first_record_type,
                        num: session.reverse_payload_bytes_after_hello,
                        tos: session.reverse_record_types,
                        server_hello: session
                            .flags
                            .contains(TcpSessionFlags::REVERSE_SERVER_HELLO),
                        planned: if session.flags.contains(TcpSessionFlags::PLAN_DONE) {
                            R2oTcpExchangeEvent::PLANNED_YES
                        } else {
                            R2oTcpExchangeEvent::PLANNED_NO
                        },
                    };
                    if !controller_probe {
                        self.session_exchanges = self.session_exchanges.saturating_add(1);
                        if self.tcp_exchange_events.len()
                            < self.flow_capacity.slots().saturating_mul(2)
                            && self.tcp_exchange_events.try_reserve(1).is_ok()
                        {
                            self.tcp_exchange_events.push_back(event);
                        }
                    }
                }
            }
            if rst && close {
                session.flags.insert(TcpSessionFlags::REVERSE_RST);
                // Матч C: только сброс до того, как любой обратный пакет после приветствия
                // блокирует молчание.
                if session.hello_at.is_some() && reverse_packets_after_hello_before_packet == 0 {
                    session.flags.insert(TcpSessionFlags::SAW_REVERSE_RST);
                }
            }
        } else {
            if !payload.is_empty() {
                session.forward_data_packets = session.forward_data_packets.saturating_add(1);
            }
        }
        let mut repeat_event = None;
        if !controller_probe
            && !rst
            && !fin
            && hello_was_seen
            && !reverse
            && !payload.is_empty()
            && session.hello_seq == Some(tcp.sequence)
            && !session.flags.contains(TcpSessionFlags::REVERSE_TLS_REPLY)
            && !session.flags.contains(TcpSessionFlags::REPEAT_REPORTED)
        {
            session.hello_repeats = session.hello_repeats.saturating_add(1).min(2);
            if session.hello_repeats >= 2 {
                repeat_event = Some(R2oTcpRepeatEvent {
                    key: key.wire_key(),
                    client_is_low: session.initiator == key.low,
                    planned: session.flags.contains(TcpSessionFlags::PLAN_DONE),
                });
            }
        }
        if !reverse {
            session.metrics.forward_packets = session.metrics.forward_packets.saturating_add(1);
            session.metrics.forward_bytes =
                session.metrics.forward_bytes.saturating_add(packet_bytes);
        }
        if !controller_probe
            && !reverse
            && ack
            && !syn
            && !session
                .flags
                .contains(TcpSessionFlags::R2O_REPLY_HIDDEN_REPORTED)
            && reverse_packets_after_hello_before_packet == 0
            && session
                .hello_ack
                .is_some_and(|hello_ack| (tcp.acknowledgment.wrapping_sub(hello_ack) as i32) > 0)
        {
            *r2o_reply_hidden = (*r2o_reply_hidden).wrapping_add(1);
            session
                .flags
                .insert(TcpSessionFlags::R2O_REPLY_HIDDEN_REPORTED);
        }
        let mut keep_fin_session = false;
        let mut fin_retry_event = None;
        let mut rst_after_app_event = None;
        let mut rst_event = None;
        let mut rst_cut_event = None;
        let rst_dropped = rst
            && close
            && reverse
            && session.guards & GUARD_RST_ALIEN != 0
            && reverse_ttl_before_packet.is_some_and(|reference| reference != view.hop_limit);
        if rst_dropped {
            *r2o_tcp_rst_dropped = (*r2o_tcp_rst_dropped).wrapping_add(1);
        }
        if !controller_probe
            && rst
            && close
            && reverse
            && session.hello_at.is_some()
            && reverse_packets_after_hello_before_packet == 0
            && !rst_dropped
        {
            rst_event = Some(R2oTcpRstEvent {
                key: key.wire_key(),
                ttl: view.hop_limit,
                reference_ttl: reverse_ttl_before_packet.unwrap_or_default(),
                traffic_class: view.traffic_class,
                ip_id: view.ip_id,
                server_hello: session
                    .flags
                    .contains(TcpSessionFlags::REVERSE_SERVER_HELLO),
                planned: if session.flags.contains(TcpSessionFlags::PLAN_DONE) {
                    1
                } else {
                    2
                },
                client_shape: session.client_shape,
                client_is_low: session.initiator == key.low,
            });
        }
        if !controller_probe
            && rst
            && close
            && reverse
            && session.hello_at.is_some()
            && reverse_packets_after_hello_before_packet == 0
            && session.guards & GUARD_RST_ALIEN != 0
            && reverse_ttl_before_packet.is_some_and(|reference| reference != view.hop_limit)
            && !session.flags.contains(TcpSessionFlags::RST_CUT_REPORTED)
        {
            rst_cut_event = Some(R2oTcpRstCutEvent {
                key: key.wire_key(),
                ttl: view.hop_limit,
                reference_ttl: reverse_ttl_before_packet.unwrap_or_default(),
                traffic_class: view.traffic_class,
                ip_id: view.ip_id,
                server_hello: session
                    .flags
                    .contains(TcpSessionFlags::REVERSE_SERVER_HELLO),
                planned: if session.flags.contains(TcpSessionFlags::PLAN_DONE) {
                    1
                } else {
                    2
                },
                client_shape: session.client_shape,
                client_is_low: session.initiator == key.low,
            });
        }
        if !controller_probe
            && rst
            && (close || reverse)
            && session.hello_at.is_some()
            && reverse_tls_app_data_before_packet
            && !session
                .flags
                .contains(TcpSessionFlags::RST_AFTER_APP_REPORTED)
            && session
                .receive_windows
                .as_ref()
                .is_none_or(|windows| !windows.saw_fin())
        {
            let progress = if reverse
                && close
                && !rst_dropped
                && session
                    .flags
                    .contains(TcpSessionFlags::REVERSE_SERVER_HELLO)
            {
                session.receive_windows.as_ref().and_then(|windows| {
                    windows.reset_progress(session.hello_seq?, session.hello_ack?)
                })
            } else {
                None
            };
            rst_after_app_event = Some(R2oTcpRstAfterAppEvent {
                progress,
                key: key.wire_key(),
                client_is_low: session.initiator == key.low,
                planned: session.flags.contains(TcpSessionFlags::PLAN_DONE),
            });
        }
        if fin
            && !rst
            && !reverse
            && session.hello_at.is_some()
            && (session.flags.contains(TcpSessionFlags::PLAN_DONE) || !controller_probe)
        {
            let ack_beyond_response =
                ack && session.hello_ack.is_some_and(|hello_ack| {
                    let acknowledged = tcp.acknowledgment.wrapping_sub(hello_ack);
                    (acknowledged as i32) > 0
                        && acknowledged > session.reverse_payload_bytes_after_hello
                }) && session
                    .flags
                    .contains(TcpSessionFlags::REVERSE_SERVER_HELLO);
            if session
                .flags
                .contains(TcpSessionFlags::REVERSE_TLS_APP_DATA)
                || ack_beyond_response
            {
                let fin_sequence_end = tcp.sequence.wrapping_add(payload.len() as u32);
                // C `session_packet`: повтор узнаётся по равенству
                // `pending_fin_seq`; `fin_retry_window` действует только в
                // sweep, который снимает ожидающий поток. Проверять окно
                // здесь значило бы пропустить повтор, пришедший до sweep.
                let same_active_fin = session.pending_fin_sequence_end == Some(fin_sequence_end)
                    && session.pending_fin_at.is_some();
                if same_active_fin {
                    if !session.flags.contains(TcpSessionFlags::FIN_RETRY_REPORTED)
                        && !session.flags.contains(TcpSessionFlags::FIN_RETRY_QUEUED)
                    {
                        fin_retry_event = Some(R2oTcpFinRetryEvent {
                            key: key.wire_key(),
                            client_is_low: session.initiator == key.low,
                            planned: session.flags.contains(TcpSessionFlags::PLAN_DONE),
                        });
                    }
                } else {
                    session.pending_fin_at = Some(now);
                    session.pending_fin_sequence_end = Some(fin_sequence_end);
                }
                keep_fin_session = true;
            }
        }
        #[cfg(target_os = "linux")]
        if reverse
            && session.client_tls_slot != 0
            && !controller_probe
            && !rst_dropped
            && (!rst || close)
        {
            self.client_tls.observe(
                session.client_tls_slot,
                session.raw_generation,
                session.execution_id,
                key.wire_key(),
                &tcp,
                received,
                now,
            );
        }
        if !controller_probe && let Some(event) = fin_retry_event {
            let already_queued = self
                .fin_retry_events
                .iter()
                .any(|queued| queued.key == event.key);
            if already_queued {
                session.flags.insert(TcpSessionFlags::FIN_RETRY_QUEUED);
            } else if self.fin_retry_events.len() < self.flow_capacity.slots()
                && self.fin_retry_events.try_reserve(1).is_ok()
            {
                self.fin_retry_events.push_back(event);
                session.flags.insert(TcpSessionFlags::FIN_RETRY_QUEUED);
            }
        }
        if !controller_probe && let Some(event) = rst_after_app_event {
            let already_queued = self
                .rst_after_app_events
                .iter()
                .any(|queued| queued.key == event.key);
            if !already_queued
                && self.rst_after_app_events.len() < self.flow_capacity.slots()
                && self.rst_after_app_events.try_reserve(1).is_ok()
            {
                self.rst_after_app_events.push_back(event);
                session
                    .flags
                    .insert(TcpSessionFlags::RST_AFTER_APP_REPORTED);
            }
        }
        if !controller_probe
            && let Some(event) = rst_event
            && self.tcp_rst_events.len() < self.flow_capacity.slots()
            && self.tcp_rst_events.try_reserve(1).is_ok()
        {
            self.tcp_rst_events.push_back(event);
        }
        if !controller_probe
            && let Some(event) = repeat_event
            && self.tcp_repeat_events.len() < self.flow_capacity.slots()
            && self.tcp_repeat_events.try_reserve(1).is_ok()
        {
            self.tcp_repeat_events.push_back(event);
            session.flags.insert(TcpSessionFlags::REPEAT_REPORTED);
        }
        if !controller_probe
            && let Some(event) = rst_cut_event
            && self.tcp_rst_cut_events.len() < self.flow_capacity.slots()
            && self.tcp_rst_cut_events.try_reserve(1).is_ok()
        {
            self.tcp_rst_cut_events.push_back(event);
            session.flags.insert(TcpSessionFlags::RST_CUT_REPORTED);
        }
        if ((rst && close) || fin)
            && !rst_dropped
            && let Some(event) = tcp_silence_event(&key, session, now)
        {
            session.flags.insert(TcpSessionFlags::SILENCE_REPORTED);
            if self.tcp_silence_events.len() < self.flow_capacity.slots()
                && self.tcp_silence_events.try_reserve(1).is_ok()
            {
                self.tcp_silence_events.push_back(event);
            }
        }
        Some(TrackedTcpPacket {
            key,
            reverse,
            flags: tcp.flags,
            keep_fin_session,
            close,
            hello_was_seen,
            tls_parse_attempted,
            tls_is_client_hello,
            sni_next_segment,
            forward_packet_count: session.metrics.forward_packets,
            first_payload_byte: (!rst && !fin).then(|| payload.first().copied()).flatten(),
            controller_probe,
        })
    }
}

#[derive(Clone, Copy)]
pub struct RawTcpContext {
    pub key: [u8; KEY_LEN],
    pub generation: u64,
    pub client_is_low: bool,
    pub reverse: bool,
    pub first_seq: u32,
    pub server_seq: u32,
    pub forward_seen: u32,
    pub tcp_profile: u8,
    pub recognized: bool,
    pub planned: bool,
}

impl TcpSessions {
    pub fn raw_context(&self, packet: &[u8]) -> Option<RawTcpContext> {
        let key = TcpFlowKey::from_packet(packet)?;
        let view = PacketView::parse(packet)?;
        let tcp = view.tcp_segment(packet)?;
        let session = self.flows.get(&key)?;
        if session.raw_generation == 0
            || !session
                .flags
                .contains(TcpSessionFlags::REVERSE_SYN_ACK_SEEN)
            || session.flags.contains(TcpSessionFlags::CONTROLLER_PROBE)
            || session.flags.contains(TcpSessionFlags::DAMAGED)
        {
            return None;
        }
        Some(RawTcpContext {
            key: key.wire_key(),
            generation: session.raw_generation,
            client_is_low: session.initiator == key.low,
            reverse: session.initiator.address != view.src
                || session.initiator.port != tcp.source_port,
            first_seq: session.capture_anchor?,
            server_seq: session.raw_server_seq?,
            forward_seen: session.forward_data_packets,
            tcp_profile: session
                .client_offered_tcp_timestamps
                .map_or(0, |ts| if ts { 2 } else { 1 }),
            recognized: session.hello_at.is_some() || session.client_shape != 0,
            planned: session.flags.contains(TcpSessionFlags::PLAN_DONE)
                || session
                    .flags
                    .contains(TcpSessionFlags::R2O_EXECUTION_PENDING),
        })
    }
}

fn fin_retry_window(rtt: Option<Duration>) -> Duration {
    rtt.map_or(Duration::from_secs(3), |rtt| {
        rtt.saturating_mul(9).max(Duration::from_secs(3))
    })
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oTcpStallProbe {
    key: TcpFlowKey,
    pub tuple: R2oConntrackTuple,
}

#[cfg(target_os = "linux")]
impl R2oTcpStallProbe {
    pub fn wire_key(&self) -> [u8; KEY_LEN] {
        self.key.wire_key()
    }
}

/// Применить план пакета с ограниченным состоянием TCP-потока для защит соединения.
pub fn decide_with_session(
    sessions: &mut TcpSessions,
    plan: &Plan,
    packet: &[u8],
) -> PacketDecision {
    decide_with_session_mode(sessions, plan, packet, false, 0, false)
}

/// Применить план в потоке зонда, не выдавая его за пользовательское наблюдение.
pub fn decide_with_session_probe(
    sessions: &mut TcpSessions,
    plan: &Plan,
    packet: &[u8],
) -> PacketDecision {
    decide_with_session_mode(sessions, plan, packet, true, 0, false)
}

/// Применить план с пределом TCP-посылки, вычисленным по MTU маршрута.
pub fn decide_with_session_mtu(
    sessions: &mut TcpSessions,
    plan: &Plan,
    packet: &[u8],
    tcp_segment_cap: usize,
) -> PacketDecision {
    decide_with_session_mode(sessions, plan, packet, false, tcp_segment_cap, false)
}

/// Применить план зонда с пределом TCP-посылки по MTU маршрута.
pub fn decide_with_session_probe_mtu(
    sessions: &mut TcpSessions,
    plan: &Plan,
    packet: &[u8],
    tcp_segment_cap: usize,
) -> PacketDecision {
    decide_with_session_mode(sessions, plan, packet, true, tcp_segment_cap, false)
}

pub fn decide_with_dns_tcp_probe(
    sessions: &mut TcpSessions,
    plan: &Plan,
    packet: &[u8],
    tcp_segment_cap: usize,
) -> PacketDecision {
    decide_with_session_mode(sessions, plan, packet, true, tcp_segment_cap, true)
}

fn decide_with_session_mode(
    sessions: &mut TcpSessions,
    plan: &Plan,
    packet: &[u8],
    controller_probe: bool,
    tcp_segment_cap: usize,
    dns_tcp: bool,
) -> PacketDecision {
    let Some(view) = PacketView::parse(packet) else {
        return PacketDecision::Accept;
    };
    decide_with_session_view(
        sessions,
        plan,
        packet,
        &view,
        controller_probe,
        tcp_segment_cap,
        dns_tcp,
    )
}

fn decide_with_session_view(
    sessions: &mut TcpSessions,
    plan: &Plan,
    packet: &[u8],
    view: &PacketView,
    controller_probe: bool,
    tcp_segment_cap: usize,
    dns_tcp: bool,
) -> PacketDecision {
    let tcp = view.tcp_segment(packet);
    let tracked = tcp.as_ref().and_then(|tcp| {
        sessions.track_tcp_packet(packet, view, tcp, Instant::now(), controller_probe)
    });
    let Some(tracked) = tracked else {
        if dns_tcp {
            return PacketDecision::Accept;
        }
        if view.protocol != 6 {
            return decide_udp_packet(plan, packet, view, false);
        }
        // Разобранный сегмент, которому наблюдатель не доверяет, проходит штатно.
        if tcp.is_some() {
            return PacketDecision::Accept;
        }
        // C `session_packet`: отказ таблицы — окончательный ответ «пропустить
        // без плана», а не повод исполнить план вне состояния потока.
        if sessions.r2o_tcp_flow_refused_for_packet(packet) {
            return PacketDecision::Accept;
        }
        if plan.transport == 6 && plan.proto == PROTO_HTTP {
            return PacketDecision::Accept;
        }
        return if plan.guards & GUARD_RST_ALIEN != 0 {
            PacketDecision::Accept
        } else {
            decide_tcp(plan, packet, view, tcp.as_ref(), tcp_segment_cap, 0, false)
        };
    };
    let key = tracked.key;
    let reverse = tracked.reverse;
    let flags = tracked.flags;
    let keep_fin_session = tracked.keep_fin_session;

    let rst = flags & 0x04 != 0;
    let fin = flags & 0x01 != 0;
    if rst
        && tracked.close
        && reverse
        && sessions.flows.get(&key).is_some_and(|session| {
            session.guards & GUARD_RST_ALIEN != 0
                && session
                    .reverse_ttl
                    .is_some_and(|reference| reference != view.hop_limit)
        })
    {
        return PacketDecision::Drop;
    }
    if rst || fin || tracked.close {
        if tracked.close && !keep_fin_session {
            sessions.flows.remove(&key);
        }
        return PacketDecision::Accept;
    }
    if sessions
        .flows
        .get(&key)
        .is_some_and(|session| session.flags.contains(TcpSessionFlags::DAMAGED))
    {
        return PacketDecision::Accept;
    }

    let http_observation = tcp
        .as_ref()
        .filter(|tcp| !reverse && tcp.destination_port == 80)
        .and_then(|tcp| {
            let payload = packet.get(tcp.payload.clone())?;
            if payload.is_empty() {
                return None;
            }
            Some(sessions.flows.get_mut(&key).map_or(
                r2o_core::httpup::R2oHttpRequestObservation::Ignored,
                |session| {
                    session
                        .r2o_http_requests
                        .observe_detailed(tcp.sequence, payload)
                },
            ))
        })
        .unwrap_or(r2o_core::httpup::R2oHttpRequestObservation::Ignored);
    let http_request = matches!(
        http_observation,
        r2o_core::httpup::R2oHttpRequestObservation::Request { .. }
    );
    if !tracked.controller_probe {
        match http_observation {
            r2o_core::httpup::R2oHttpRequestObservation::Request {
                later,
                end_known,
                aligned,
            } => {
                if later {
                    sessions.http_keepalive_stats.later =
                        sessions.http_keepalive_stats.later.saturating_add(1);
                }
                if !end_known {
                    sessions.http_keepalive_stats.open_end =
                        sessions.http_keepalive_stats.open_end.saturating_add(1);
                }
                if !aligned {
                    sessions.http_keepalive_stats.unaligned =
                        sessions.http_keepalive_stats.unaligned.saturating_add(1);
                }
            }
            r2o_core::httpup::R2oHttpRequestObservation::Unaligned => {
                sessions.http_keepalive_stats.unaligned =
                    sessions.http_keepalive_stats.unaligned.saturating_add(1);
            }
            r2o_core::httpup::R2oHttpRequestObservation::Ignored => {}
        }
    }
    if !tracked.controller_probe
        && let Some(first_byte) = tracked.first_payload_byte
    {
        if reverse {
            sessions.tcp_payload_stats.reverse =
                sessions.tcp_payload_stats.reverse.saturating_add(1);
        } else if tracked.hello_was_seen {
            sessions.tcp_payload_stats.after_hello =
                sessions.tcp_payload_stats.after_hello.saturating_add(1);
        } else if tracked.forward_packet_count > TCP_HELLO_WINDOW {
            sessions.tcp_payload_stats.late = sessions.tcp_payload_stats.late.saturating_add(1);
        } else if tracked.tls_parse_attempted && !tracked.tls_is_client_hello && !http_request {
            sessions.tcp_payload_stats.not_hello =
                sessions.tcp_payload_stats.not_hello.saturating_add(1);
            sessions.tcp_payload_stats.last_first_byte = first_byte;
        }
        if !reverse && tracked.sni_next_segment {
            sessions.tcp_payload_stats.sni_next_seg =
                sessions.tcp_payload_stats.sni_next_seg.saturating_add(1);
        }
    }
    let execution_state = sessions.flows.get(&key);
    if execution_state.is_some_and(|session| {
        (session.flags.contains(TcpSessionFlags::PLAN_DONE) && !http_request)
            || (session
                .flags
                .contains(TcpSessionFlags::R2O_EXECUTION_PENDING)
                && http_request)
    }) {
        return PacketDecision::Accept;
    }
    if dns_tcp
        && (reverse
            || !execution_state.is_some_and(|session| {
                session.flags.contains(TcpSessionFlags::CONTROLLER_PROBE)
                    && session
                        .flags
                        .contains(TcpSessionFlags::REVERSE_SYN_ACK_SEEN)
                    && tcp.as_ref().is_some_and(|tcp| {
                        tcp.flags & 0x17 == 0x10 && session.capture_anchor == Some(tcp.sequence)
                    })
            }))
    {
        return PacketDecision::Accept;
    }
    let r2o_http_plan = plan.transport == 6 && plan.proto == PROTO_HTTP;
    let r2o_http_plan_allowed = !r2o_http_plan || http_request;
    let decision = if !r2o_http_plan_allowed {
        PacketDecision::Accept
    } else {
        decide_tcp(
            plan,
            packet,
            view,
            tcp.as_ref(),
            tcp_segment_cap,
            execution_state
                .and_then(|session| session.reverse_ttl)
                .unwrap_or(0),
            dns_tcp,
        )
    };
    let applied = matches!(
        &decision,
        PacketDecision::Drop | PacketDecision::Replace(_) | PacketDecision::Transmit { .. }
    ) || (r2o_http_plan_allowed
        && plan.guards & GUARD_RST_ALIEN != 0
        && guard_plan_applies_without_emissions(plan, packet, view, tcp.as_ref(), tcp_segment_cap));
    if applied
        && !reverse
        && !rst
        && !fin
        && let Some(session) = sessions.flows.get_mut(&key)
    {
        session.guards = plan.guards;
    }
    // C `session_packet` (`session.c:1552,2587`) взводит `plan_done` сразу
    // после успешной сборки/передачи плана, включая `Transmit` с отложенными
    // посылками: повтор ClientHello до их завершения уже не получает план.
    if applied && let Some(session) = sessions.flows.get_mut(&key) {
        session.flags.insert(TcpSessionFlags::PLAN_DONE);
        if matches!(&decision, PacketDecision::Accept | PacketDecision::Drop) {
            session.flags.remove(TcpSessionFlags::R2O_EXECUTION_PENDING);
        }
    }
    if applied {
        sessions.session_applied = sessions.session_applied.saturating_add(1);
    }
    decision
}

fn guard_plan_applies_without_emissions(
    plan: &Plan,
    packet: &[u8],
    view: &PacketView,
    tcp: Option<&TcpSegmentView>,
    tcp_segment_cap: usize,
) -> bool {
    let Some(input) = tcp_plan_input(plan, packet, view, tcp, tcp_segment_cap, 0, false) else {
        return false;
    };
    plan.apply(&input)
        .is_ok_and(|actions| actions.emits.is_empty() && actions.fate != OriginalFate::Hold)
}

/// C `plan_fits_transport` (`datapath/session.c:672-676`): план без
/// объявленного транспорта подходит любому; иначе протокол должен совпасть.
pub fn plan_fits_transport(plan: Option<&Plan>, proto: u8) -> bool {
    plan.is_none_or(|plan| plan.transport == 0 || plan.transport == proto)
}

fn tcp_plan_input<'a>(
    plan: &Plan,
    packet: &'a [u8],
    view: &PacketView,
    tcp: Option<&TcpSegmentView>,
    tcp_segment_cap: usize,
    reference_ttl: u8,
    dns_tcp: bool,
) -> Option<PacketInput<'a>> {
    if !plan_fits_transport(Some(plan), 6) || !matches!(plan.proto, 1 | PROTO_HTTP) {
        return None;
    }
    let tcp = tcp?;
    let payload = packet
        .get(tcp.payload.clone())
        .filter(|bytes| !bytes.is_empty())?;
    if let Some(order) = &plan.tcp_order {
        if order.endpoint.ip() != view.dst.as_ip_addr()
            || order.endpoint.port() != tcp.destination_port
            || view.fragment & 0x3fff != 0
        {
            return None;
        }
        let mut input = PacketInput::new(payload, tcp.sequence);
        input.tcp_flags = Some(tcp.wire_flags);
        // Общая граница TLS резервирует 12 байт для опций. Вывод шаблона копирует фактические
        // параметры TCP пакета, которые могут быть длиннее.
        let extra_options = tcp.options.len().saturating_sub(12);
        if tcp_segment_cap != 0 && extra_options >= tcp_segment_cap {
            return None;
        }
        input.segment_cap = tcp_segment_cap.saturating_sub(extra_options);
        return Some(input);
    }
    if dns_tcp {
        if !r2o_core::dns_probe::is_dns_tcp_probe_frame(payload)
            || !is_dns_tcp_split_plan(plan, payload.len())
        {
            return None;
        }
        let mut input = PacketInput::new(payload, tcp.sequence);
        input.segment_cap = tcp_segment_cap;
        input.tcp_flags = Some(tcp.wire_flags);
        return Some(input);
    }

    let tls = r2o_core::tls::parse(payload);
    if let Some(flags) = plan.input_tcp_flags
        && (tcp.wire_flags != flags
            || tls.extensions_truncated
            || tls.record_end != Some(payload.len()))
    {
        return None;
    }
    let http_host = r2o_core::httpup::request_host_range(payload);
    let is_http = http_host.is_some();
    if (plan.proto == PROTO_HTTP && !is_http) || (plan.proto != PROTO_HTTP && !tls.is_client_hello)
    {
        return None;
    }

    let mut input = PacketInput::new(payload, tcp.sequence);
    input.is_tls13 = tls.is_tls13;
    if let Some(range) =
        http_host.or_else(|| tls.sni_range.filter(|range| range.end <= payload.len()))
    {
        input.have_sni = true;
        input.sni_off = range.start;
        input.sni_len = range.len();
    }
    input.segment_cap = tcp_segment_cap;
    input.reference_ttl = reference_ttl;
    input.is_http = is_http;
    input.tcp_flags = Some(tcp.wire_flags);
    Some(input)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PacketDecision {
    Accept,
    Drop,
    Refused {
        plan_id: [u8; 16],
    },
    /// C `handle_udp` `refuse`: журнальный отказ с кодом NONE и без плана
    /// (невыполнимый для датаграммы план, переполнение буфера результата).
    /// Оригинал при этом проходит: ни одна посылка не ушла.
    RefusedUdp {
        note: &'static str,
    },
    /// C `out->skipped` без отказа: поток уже показывал приветствие или план
    /// уже применён. Оригинал проходит; текст нужен для журнала/сводки, как
    /// `r2od.c:count_reason(out->skipped)`.
    SkippedUdp {
        note: &'static str,
    },
    FlowUnfit {
        plan_id: [u8; 16],
    },
    Replace(Vec<u8>),
    Transmit {
        packets: Vec<WirePacket>,
        fate: OriginalFate,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WirePacket {
    pub packet: Vec<u8>,
    pub kind: EmitKind,
    pub delay_us: u32,
}

/// Применить план без состояния потока. Планы с защитами проходят без изменений;
/// для них демон должен использовать [`decide_with_session`].
/// C `handle_udp`: если плана нет ни по цели, ни общего, первый именованный
/// hello получает журнальный отказ `NONE` с причиной «плана для этой цели
/// нет» (`session.c` ветка `!use`).
pub fn r2o_udp_no_plan_note(
    selected: Option<&Plan>,
    global_plan_present: bool,
    first_named_hello: bool,
) -> Option<&'static str> {
    (selected.is_none() && !global_plan_present && first_named_hello)
        .then_some("плана для этой цели нет")
}

/// C `session_packet` (`session.c:2112-2125`): диагностический текст
/// `http_skip`, когда порт 80, запрос похож на HTTP, но Host/граница не
/// разобраны. C использует его в `out->skipped` и в `count_reason`.
pub fn r2o_http_skip_note(sessions: &TcpSessions, packet: &[u8]) -> Option<&'static str> {
    let view = PacketView::parse(packet).filter(|view| view.protocol == 6)?;
    let tcp = view.tcp_segment(packet)?;
    if tcp.destination_port != 80 {
        return None;
    }
    let payload = packet.get(tcp.payload)?;
    if payload.is_empty() {
        return None;
    }
    let mut method = 0;
    while method < payload.len() && method < 20 && payload[method].is_ascii_uppercase() {
        method += 1;
    }
    if method == 0
        || method + 1 >= payload.len()
        || payload[method] != b' '
        || payload[method + 1] != b'/'
    {
        return None;
    }
    let key = TcpFlowKey::from_packet(packet)?;
    let session = sessions.flows.get(&key)?;
    if session.hello_at.is_some() {
        return None;
    }
    if session.first_syn.is_none() {
        return Some("HTTP: начало TCP не наблюдалось — граница запроса не доказана");
    }
    if session.capture_anchor == Some(tcp.sequence) {
        Some("HTTP: Host или запрос не разобран в этом сегменте")
    } else {
        Some("HTTP: граница запроса не доказана или уже пройдена")
    }
}

/// C `session_packet`: та же ветка `!use`, но для TCP ClientHello. `refuse`
/// зовётся один раз на поток (C это даёт `saw_hello`).
pub fn r2o_tcp_no_plan_note(
    selected: Option<&Plan>,
    global_plan_present: bool,
    is_client_hello: bool,
) -> Option<&'static str> {
    (selected.is_none() && !global_plan_present && is_client_hello)
        .then_some("плана для этой цели нет")
}

pub fn decide(plan: &Plan, packet: &[u8]) -> PacketDecision {
    if plan.guards & GUARD_RST_ALIEN != 0 {
        return PacketDecision::Accept;
    }
    decide_packet_with_segment_cap(plan, packet, 0, 0, false)
}

pub fn is_dns_udp_fragment_plan(plan: &Plan) -> bool {
    *plan
        == Plan {
            schema: plan.schema,
            minexec: plan.minexec,
            id: plan.id,
            transport: 17,
            proto: r2o_core::plan::PROTO_QUIC,
            ipfrag: 1,
            ..Plan::default()
        }
}

pub fn is_dns_tcp_split_plan(plan: &Plan, wire_length: usize) -> bool {
    let Ok(offset) = i16::try_from(wire_length / 2) else {
        return false;
    };
    *plan
        == Plan {
            schema: plan.schema,
            minexec: plan.minexec,
            id: plan.id,
            transport: 6,
            proto: 1,
            splits: vec![r2o_core::plan::Split { anchor: 0, offset }].into(),
            ..Plan::default()
        }
}

pub fn decide_owned_dns_udp_probe(plan: &Plan, packet: &[u8]) -> PacketDecision {
    if !is_dns_udp_fragment_plan(plan) {
        return PacketDecision::Accept;
    }
    decide_packet_with_segment_cap(plan, packet, 0, 0, true)
}

fn decide_packet_with_segment_cap(
    plan: &Plan,
    packet: &[u8],
    tcp_segment_cap: usize,
    reference_ttl: u8,
    owned_dns_probe: bool,
) -> PacketDecision {
    let Some(view) = PacketView::parse(packet) else {
        return PacketDecision::Accept;
    };
    if view.protocol == 6 {
        return decide_tcp(
            plan,
            packet,
            &view,
            view.tcp_segment(packet).as_ref(),
            tcp_segment_cap,
            reference_ttl,
            owned_dns_probe,
        );
    }
    decide_udp_packet(plan, packet, &view, owned_dns_probe)
}

fn decide_udp_packet(
    plan: &Plan,
    packet: &[u8],
    view: &PacketView,
    owned_dns_probe: bool,
) -> PacketDecision {
    if view.protocol != 17 {
        return PacketDecision::Accept;
    }
    let Some(payload_range) = view.udp_payload_range(packet) else {
        return PacketDecision::Accept;
    };
    let payload = &packet[payload_range.clone()];

    // C `handle_udp` (`session.c:1282-1286`): план объявлен для другого
    // транспорта — оригинал проходит, план не исполняется.
    if !plan_fits_transport(Some(plan), 17) {
        return PacketDecision::RefusedUdp {
            note: "план объявлен для другого транспорта",
        };
    }

    if plan.transport == 17 && plan.proto == PROTO_VOICE {
        return decide_voice(plan, packet, view, payload);
    }

    if plan.qdeny != 0 {
        return if payload.len() <= R2O_QUIC_MAX_DGRAM && r2o_quic_is_initial(payload) {
            PacketDecision::Drop
        } else {
            PacketDecision::Accept
        };
    }
    let clearance = plan.r2o_is_quic_clearance_probe();
    let ttl_probe = plan.r2o_is_quic_ttl_probe() || plan.r2o_is_quic_fallback_ttl_probe();
    let length_probe = plan.r2o_is_quic_udp_length_probe();
    let fragment_probe = plan.r2o_is_quic_ipfrag_plan();
    let fake_probe = plan.r2o_is_quic_fake_probe();
    // C `handle_udp` исполняет ЛЮБОЙ подходящий по транспорту план, включая
    // разрез payload. Без этого признака план с `REC_SPLIT` молча проходил
    // как Accept, и проверка «больше одной payload-посылки» для UDP была
    // недостижима: C такую датаграмму отвергает целиком.
    let split_probe = !plan.splits.is_empty();
    let quic_probe =
        plan.qsplit != 0 || length_probe || clearance || ttl_probe || fragment_probe || fake_probe;
    if !quic_probe && !split_probe {
        return PacketDecision::Accept;
    }
    // Ограничение «Initial до 1500» относится к QUIC-воздействиям. Разрез
    // payload C исполняет на любой датаграмме выбранного плана, поэтому
    // split-план нельзя молча пропускать вне Initial: именно там
    // `payload_emits>1` и обязан дать отказ.
    if owned_dns_probe && !r2o_core::dns_probe::is_dns_probe_query(payload) {
        return PacketDecision::Accept;
    }
    if !owned_dns_probe
        && quic_probe
        && (payload.len() > R2O_QUIC_MAX_DGRAM || !r2o_quic_is_initial(payload))
    {
        return PacketDecision::Accept;
    }

    let mut input = PacketInput::new(payload, 0);
    // C `session.c:1330`: для UDP `own_after_fakes = 1` всегда — оригинал
    // идёт своей посылкой после фальшивок, иначе ядро снимает его как дубль.
    input.own_after_fakes = true;
    let actions = match plan.apply(&input) {
        Ok(actions) => actions,
        // C `r2o_plan_apply` отдаёт до 255 посылок, а `handle_udp` отвергает
        // переполнение `out[]` своим текстом. Rust ограничивает сборку
        // раньше; наблюдаемый исход и текст обязаны совпасть.
        Err(error) if error.kind() == "too-many-emissions" => {
            return PacketDecision::RefusedUdp {
                note: R2O_RESULT_OVERFLOW_NOTE,
            };
        }
        Err(_) => return PacketDecision::Refused { plan_id: plan.id },
    };
    decide_udp_after_apply(
        plan,
        packet,
        &view,
        &payload_range,
        actions,
        clearance,
        ttl_probe,
        fake_probe,
        fragment_probe,
    )
}

/// C `handle_udp` (`session.c:1452-1470`): `wire_count` — посылки плюс
/// IP-фрагменты, которые из них получатся.
const R2O_RESULT_OVERFLOW_NOTE: &str =
    "план описывает больше посылок, чем вмещает буфер результата";

fn r2o_udp_wire_count(actions: &r2o_core::plan::Actions) -> usize {
    actions
        .emits
        .iter()
        .fold(actions.emits.len(), |count, emit| {
            count.saturating_add(if emit.ipfrag == 0 {
                0
            } else if emit.ipfrag <= 2 {
                1
            } else {
                2
            })
        })
}

/// C `handle_udp` после `r2o_plan_apply`: проверка атомарности датаграммы,
/// судьбы оригинала, сборка посылок. Вынесено отдельной функцией, чтобы
/// защитные ветки (`HOLD`, несколько payload-посылок) проверялись тем же
/// кодом, который работает в production.
#[allow(clippy::too_many_arguments)]
fn decide_udp_after_apply(
    plan: &Plan,
    packet: &[u8],
    view: &PacketView,
    payload_range: &std::ops::Range<usize>,
    actions: r2o_core::plan::Actions,
    clearance: bool,
    ttl_probe: bool,
    fake_probe: bool,
    fragment_probe: bool,
) -> PacketDecision {
    let payload = &packet[payload_range.clone()];
    // C `handle_udp` (`session.c:1372-1386`): датаграмма атомарна, разрез
    // payload на несколько посылок — порча, а не разрез TCP-потока. C
    // отказывает целиком и не отправляет ни одной посылки.
    if actions
        .emits
        .iter()
        .filter(|emission| emission.kind == EmitKind::Payload)
        .count()
        > 1
    {
        return PacketDecision::RefusedUdp {
            note: "план режет датаграмму на части — для UDP это порча, не разрез",
        };
    }
    // C `handle_udp` (`session.c:1452-1470`): `wire_count` считает посылки и
    // IP-фрагменты, которые из них получатся, и сверяется с `R2O_RESULT_MAX`
    // ДО судьбы оригинала. Переполнение результата — отказ целиком, а не
    // обрезанное исполнение; для HOLD это тоже срабатывает раньше отказа
    // удержания.
    if r2o_udp_wire_count(&actions) > r2o_core::plan::WIRE_BATCH_MAX {
        return PacketDecision::RefusedUdp {
            note: R2O_RESULT_OVERFLOW_NOTE,
        };
    }
    // C `handle_udp` (`session.c:1540-1547`): удержание оригинала датапат не
    // умеет вовсе — отказ без единой посылки, оригинал проходит (ACCEPT).
    // Проверка стоит после запрета разреза и переполнения результата, как в C.
    if actions.fate == OriginalFate::Hold {
        return PacketDecision::RefusedUdp {
            note: "удержание оригинала не поддержано",
        };
    }
    if fragment_probe {
        if actions.emits.len() != 1 || actions.emits[0].ipfrag != plan.ipfrag {
            return PacketDecision::Accept;
        }
        let emission = &actions.emits[0];
        let Some(fragments) =
            r2o_core::wire::build_udp_fragments_with_capacity(packet, emission, R2O_OUT_BUF_BYTES)
        else {
            return PacketDecision::RefusedUdp {
                note: "посылка невыполнима для UDP",
            };
        };
        let packets = fragments
            .into_iter()
            .map(|packet| WirePacket {
                packet,
                kind: emission.kind,
                delay_us: emission.delay_us,
            })
            .collect();
        return PacketDecision::Transmit {
            packets,
            fate: actions.fate,
        };
    }
    if actions.emits.len() == 1
        && !fake_probe
        && (plan.udplen != 0 || actions.emits[0].bytes.len() == payload.len())
    {
        let Some(replacement) =
            replace_udp_payload(packet, view, payload_range, &actions.emits[0].bytes)
        else {
            return PacketDecision::Accept;
        };
        return PacketDecision::Replace(replacement);
    }
    if (!clearance && !ttl_probe && !fake_probe) || actions.emits.is_empty() {
        return PacketDecision::Accept;
    }
    let mut packets = Vec::with_capacity(actions.emits.len());
    for emission in &actions.emits {
        let mut wire = vec![0; emission.bytes.len().saturating_add(48)];
        let Some(length) = r2o_core::wire::build_udp_packet(packet, emission, &mut wire) else {
            return PacketDecision::RefusedUdp {
                note: "посылка невыполнима для UDP",
            };
        };
        wire.truncate(length);
        packets.push(WirePacket {
            packet: wire,
            kind: emission.kind,
            delay_us: emission.delay_us,
        });
    }
    PacketDecision::Transmit {
        packets,
        fate: actions.fate,
    }
}

/// Тестовый шов: прогнать `decide_udp_after_apply` с заданными действиями.
/// Нужен защитной ветке `HOLD`: сериализованный план её не порождает, но C
/// `handle_udp` обязан отказать, если исполнитель её вернул.
#[cfg(test)]
pub(crate) fn r2o_decide_udp_actions(
    plan: &Plan,
    packet: &[u8],
    actions: r2o_core::plan::Actions,
) -> PacketDecision {
    let Some(view) = PacketView::parse(packet).filter(|view| view.protocol == 17) else {
        return PacketDecision::Accept;
    };
    let Some(payload_range) = view.udp_payload_range(packet) else {
        return PacketDecision::Accept;
    };
    decide_udp_after_apply(
        plan,
        packet,
        &view,
        &payload_range,
        actions,
        plan.r2o_is_quic_clearance_probe(),
        plan.r2o_is_quic_ttl_probe() || plan.r2o_is_quic_fallback_ttl_probe(),
        plan.r2o_is_quic_fake_probe(),
        plan.r2o_is_quic_ipfrag_plan(),
    )
}

fn decide_voice(plan: &Plan, packet: &[u8], view: &PacketView, payload: &[u8]) -> PacketDecision {
    if plan.r2o_is_discord_discovery_only()
        && !r2o_core::stun::is_discord_ip_discovery_request(payload)
    {
        return PacketDecision::Accept;
    }
    let Some(destination_port) = packet
        .get(view.l4_offset + 2..view.l4_offset + 4)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u16::from_be_bytes)
    else {
        return PacketDecision::Accept;
    };
    let stun = r2o_core::stun::is_binding_request(payload);
    if !stun
        && (plan.ipfrag != 0
            || !r2o_core::stun::is_discord_voice_request(payload, destination_port))
    {
        return PacketDecision::Accept;
    }
    let mut input = PacketInput::new(payload, 0);
    // C `session.c:1330`: голосовой UDP тоже владеет оригиналом после
    // фальшивок — оригинал уходит своей посылкой.
    input.own_after_fakes = true;
    let actions = match plan.apply(&input) {
        Ok(actions) => actions,
        Err(error) if error.kind() == "too-many-emissions" => {
            return PacketDecision::RefusedUdp {
                note: R2O_RESULT_OVERFLOW_NOTE,
            };
        }
        Err(_) => return PacketDecision::Refused { plan_id: plan.id },
    };
    if plan.ipfrag == 1 {
        let Some(payload_range) = view.udp_payload_range(packet) else {
            return PacketDecision::Accept;
        };
        return decide_udp_after_apply(
            plan,
            packet,
            view,
            &payload_range,
            actions,
            false,
            false,
            false,
            true,
        );
    }
    // C `handle_udp` режет по этому признаку и голосовой путь: датаграмма
    // Voice/STUN атомарна так же, как QUIC Initial.
    if actions
        .emits
        .iter()
        .filter(|emission| emission.kind == EmitKind::Payload)
        .count()
        > 1
    {
        return PacketDecision::RefusedUdp {
            note: "план режет датаграмму на части — для UDP это порча, не разрез",
        };
    }
    // Переполнение `out[]` C проверяет до судьбы оригинала, в том числе
    // для голоса.
    if r2o_udp_wire_count(&actions) > r2o_core::plan::WIRE_BATCH_MAX {
        return PacketDecision::RefusedUdp {
            note: R2O_RESULT_OVERFLOW_NOTE,
        };
    }
    // C `handle_udp` (`session.c:1540-1547`): голосовой путь отвергает
    // удержание оригинала так же, как QUIC.
    if actions.fate == OriginalFate::Hold {
        return PacketDecision::RefusedUdp {
            note: "удержание оригинала не поддержано",
        };
    }
    if actions.emits.is_empty() {
        return if actions.fate == OriginalFate::Drop {
            PacketDecision::Drop
        } else {
            PacketDecision::Accept
        };
    }

    let mut packets = Vec::with_capacity(actions.emits.len());
    for emission in &actions.emits {
        let mut wire = vec![0; emission.bytes.len().saturating_add(48)];
        let Some(length) = r2o_core::wire::build_udp_packet(packet, emission, &mut wire) else {
            return PacketDecision::RefusedUdp {
                note: "посылка невыполнима для UDP",
            };
        };
        wire.truncate(length);
        packets.push(WirePacket {
            packet: wire,
            kind: emission.kind,
            delay_us: emission.delay_us,
        });
    }
    PacketDecision::Transmit {
        packets,
        fate: actions.fate,
    }
}

fn decide_tcp(
    plan: &Plan,
    packet: &[u8],
    view: &PacketView,
    tcp: Option<&TcpSegmentView>,
    tcp_segment_cap: usize,
    reference_ttl: u8,
    dns_tcp: bool,
) -> PacketDecision {
    // C `session_packet` (`session.c:2380-2385`): план другого транспорта
    // не применяется; оригинал проходит, вызывающему названа причина.
    if !plan_fits_transport(Some(plan), 6) {
        return PacketDecision::RefusedUdp {
            note: "план объявлен для другого транспорта",
        };
    }
    let Some(input) = tcp_plan_input(
        plan,
        packet,
        view,
        tcp,
        tcp_segment_cap,
        reference_ttl,
        dns_tcp,
    ) else {
        if plan.tcp_order.is_some() {
            return PacketDecision::FlowUnfit { plan_id: plan.id };
        }
        return PacketDecision::Accept;
    };

    if plan.wire_profile == r2o_core::plan::WIRE_TCP_TEMPLATE
        && plan.poison_used() & r2o_core::plan::POISON_TCPTS_BACK != 0
        && !input.is_http
        && let Some(tcp) = tcp
        && !crate::capture::tcp_timestamp_option_present(
            packet.get(tcp.options.clone()).unwrap_or_default(),
        )
    {
        return PacketDecision::FlowUnfit { plan_id: plan.id };
    }

    let actions = match plan.apply(&input) {
        Ok(actions) => actions,
        Err(error) if plan.tcp_order.is_some() && error.kind() == "mixed-input" => {
            return PacketDecision::FlowUnfit { plan_id: plan.id };
        }
        Err(_) => return PacketDecision::Refused { plan_id: plan.id },
    };
    if plan.tcp_order.is_some()
        && view.family == 4
        && actions
            .emits
            .iter()
            .enumerate()
            .any(|(index, _)| view.ip_id.wrapping_add(index as u16) == 0)
    {
        return PacketDecision::Refused { plan_id: plan.id };
    }
    tcp_actions_to_wire(packet, actions)
}

/// Только измеренное разделение, полученное из защищенного непрозрачного образца, может достичь
/// этой точки входа. TLS/HTTP и DNS продолжают использовать свои существующие верификаторы.
pub fn decide_raw_tcp_packet(
    plan_id: [u8; 16],
    profile: r2o_core::raw_flow::Profile,
    cut: u16,
    packet: &[u8],
    route_maxlen: usize,
) -> PacketDecision {
    let Some(view) = PacketView::parse(packet).filter(|view| view.fragment & 0x3fff == 0) else {
        return PacketDecision::Accept;
    };
    let Some(tcp) = view.tcp_segment(packet) else {
        return PacketDecision::Accept;
    };
    let segment_cap = route_maxlen.saturating_sub(tcp.payload.start);
    let Some(payload) = packet.get(tcp.payload) else {
        return PacketDecision::Accept;
    };
    if payload.len() != usize::from(profile.length)
        || tcp.flags & 0x17 != 0x10
        || segment_cap == 0
        || !(1..profile.length).contains(&cut)
        || usize::from(cut.max(profile.length - cut)) > segment_cap
    {
        return PacketDecision::Accept;
    }
    let mut input = PacketInput::new(payload, tcp.sequence);
    input.segment_cap = segment_cap;
    input.tcp_flags = Some(tcp.wire_flags);
    let Ok(actions) = profile.tcp_split(plan_id, cut).apply(&input) else {
        return PacketDecision::Refused { plan_id };
    };
    tcp_actions_to_wire(packet, actions)
}

fn tcp_actions_to_wire(packet: &[u8], actions: r2o_core::plan::Actions) -> PacketDecision {
    if actions.emits.is_empty() {
        return if actions.fate == OriginalFate::Drop {
            PacketDecision::Drop
        } else {
            PacketDecision::Accept
        };
    }
    let Some(max_packet_len) = actions
        .emits
        .iter()
        .filter_map(|emission| {
            emission
                .prefix
                .len()
                .checked_add(emission.bytes.len())?
                .checked_add(100)
        })
        .max()
    else {
        return PacketDecision::Accept;
    };
    let mut buffer = vec![0; max_packet_len];
    let mut packets = Vec::with_capacity(actions.emits.len());
    for (index, emission) in actions.emits.iter().enumerate() {
        // C `session.c:2524-2530`: профиль tcp-template-v1 получает
        // `ip_id = ip.ip_id + i`, где i — номер посылки в пачке плана.
        let Some(len) = r2o_core::wire::build_tcp_packet_at(packet, emission, index, &mut buffer)
        else {
            return PacketDecision::Accept;
        };
        packets.push(WirePacket {
            packet: buffer[..len].to_vec(),
            kind: emission.kind,
            delay_us: emission.delay_us,
        });
    }
    PacketDecision::Transmit {
        packets,
        fate: actions.fate,
    }
}

fn replace_udp_payload(
    packet: &[u8],
    view: &PacketView,
    payload_range: &std::ops::Range<usize>,
    replacement: &[u8],
) -> Option<Vec<u8>> {
    if view.total_len > packet.len() || payload_range.end != view.total_len {
        return None;
    }
    let udp_len = replacement.len().checked_add(8)?;
    let udp_len_field = u16::try_from(udp_len).ok()?;
    let total_len = view.l4_offset.checked_add(udp_len)?;
    let mut output = packet[..payload_range.start].to_vec();
    output.extend_from_slice(replacement);
    match view.family {
        4 => {
            // C `r2o_wire_build_udp` (IPv4) собирает заголовок заново:
            // DSCP/ECN = 0, IP ID = исходный + 1 (ловушка совпадения
            // идентификатора у сборщика фрагментов), DF = 1, контрольная
            // сумма заголовка пересчитывается всегда.
            *output.get_mut(1)? = 0;
            output
                .get_mut(4..6)?
                .copy_from_slice(&view.ip_id.wrapping_add(1).to_be_bytes());
            output
                .get_mut(6..8)?
                .copy_from_slice(&0x4000_u16.to_be_bytes());
            if total_len != view.total_len {
                let total_len_field = u16::try_from(total_len).ok()?;
                output
                    .get_mut(2..4)?
                    .copy_from_slice(&total_len_field.to_be_bytes());
            }
            update_ipv4_checksum(&mut output, view.l4_offset)?;
        }
        6 => {
            if total_len != view.total_len {
                let payload_len = u16::try_from(total_len.checked_sub(40)?).ok()?;
                output
                    .get_mut(4..6)?
                    .copy_from_slice(&payload_len.to_be_bytes());
            }
        }
        _ => return None,
    }
    if total_len != view.total_len {
        output
            .get_mut(view.l4_offset + 4..view.l4_offset + 6)?
            .copy_from_slice(&udp_len_field.to_be_bytes());
    }
    let updated_view = PacketView::parse(&output)?;
    update_udp_checksum(&mut output, &updated_view)?;
    Some(output)
}

fn update_ipv4_checksum(packet: &mut [u8], header_len: usize) -> Option<()> {
    if header_len < 20 || header_len > packet.len() {
        return None;
    }
    packet.get_mut(10..12)?.fill(0);
    let checksum = finish_checksum(sum_words(&packet[..header_len], 0));
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    Some(())
}

fn update_udp_checksum(packet: &mut [u8], view: &PacketView) -> Option<()> {
    let udp_start = view.l4_offset;
    let udp_len = view.total_len.checked_sub(udp_start)?;
    if udp_len < 8 || udp_len > u16::MAX as usize || view.total_len > packet.len() {
        return None;
    }
    packet.get_mut(udp_start + 6..udp_start + 8)?.fill(0);
    let mut sum = 0u64;
    match view.family {
        4 => {
            sum = sum_words(packet.get(12..20)?, sum);
            sum += 17;
            sum += udp_len as u64;
        }
        6 => {
            sum = sum_words(packet.get(8..40)?, sum);
            sum += ((udp_len as u32) >> 16) as u64;
            sum += (udp_len as u32 & 0xffff) as u64;
            sum += 17;
        }
        _ => return None,
    }
    sum = sum_words(packet.get(udp_start..udp_start + udp_len)?, sum);
    let checksum = finish_checksum(sum);
    packet[udp_start + 6..udp_start + 8].copy_from_slice(&checksum.to_be_bytes());
    Some(())
}

fn sum_words(bytes: &[u8], mut sum: u64) -> u64 {
    let mut offset = 0;
    while offset + 1 < bytes.len() {
        sum += u64::from(u16::from_be_bytes([bytes[offset], bytes[offset + 1]]));
        offset += 2;
    }
    if offset < bytes.len() {
        sum += u64::from(bytes[offset]) << 8;
    }
    sum
}

fn finish_checksum(mut sum: u64) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let checksum = !(sum as u16);
    if checksum == 0 { 0xffff } else { checksum }
}

pub fn validate_runtime_plan(plan: &Plan) -> Result<(), &'static str> {
    if plan.transport == 17 && plan.proto == PROTO_VOICE {
        if plan.qsplit != 0
            || plan.qdeny != 0
            || plan.ipfrag > 1
            || (plan.ipfrag == 1
                && (!plan.fakes.is_empty() || plan.pace_us != 0 || plan.delay_us != 0))
            || plan.udplen != 0
            || !plan.splits.is_empty()
            || !plan.seq_overlays.is_empty()
            || plan.oob_enabled
            || plan.order != 0
            || plan.segment_size != 0
            || plan.wire_profile != 0
            || plan.input_tls
            || plan.input_len != 0
            || plan.input_sni_off != 0
            || plan.input_sni_len != 0
            || plan.guards != 0
            || plan.poison_used() != 0
            || plan.poisons.iter().any(|poison| poison.seq_shift != 0)
            || plan
                .fakes
                .iter()
                .any(|fake| fake.placement != 0 || fake.tls_mod != 0)
        {
            return Err("runtime поддерживает UDP voice fake-before и STUN с ipfrag 1");
        }
        return Ok(());
    }
    if plan.r2o_is_quic_clearance_probe() {
        return Ok(());
    }
    if plan.r2o_is_quic_ttl_probe() || plan.r2o_is_quic_fallback_ttl_probe() {
        return Ok(());
    }
    if plan.r2o_is_quic_ipfrag_plan() {
        return Ok(());
    }
    if plan.r2o_is_quic_fake_probe() {
        if plan.order != 0
            || plan.guards != 0
            || plan.input_len != 0
            || plan.input_sni_off != 0
            || plan.input_sni_len != 0
            || plan.input_tls
            || plan.settle_us != 0
            || plan.segment_size != 0
            || plan.wire_profile != 0
            || plan.oob_enabled
            || plan.oob_anchor != 0
            || plan.oob_byte != 0
            || plan.pace_us != 0
            || plan.delay_us != 0
            || !plan.splits.is_empty()
            || !plan.seq_overlays.is_empty()
            || plan.poison_used() != 0
            || plan.poisons.iter().any(|poison| poison.seq_shift != 0)
            || plan
                .fakes
                .iter()
                .any(|fake| fake.placement != 0 || fake.gap_us != 0 || fake.tls_mod != 0)
        {
            return Err("QUIC-приманка поддерживает отправку перед Initial без TCP-операций");
        }
        return Ok(());
    }
    if plan.guards != 0 && !(plan.transport == 6 && matches!(plan.proto, 1 | PROTO_HTTP)) {
        return Err("TCP guards требуют TLS или HTTP плана с состоянием потока");
    }
    if plan.qsplit != 0 || plan.qdeny != 0 {
        return Ok(());
    }
    if plan.r2o_is_quic_udp_length_probe() {
        return Ok(());
    }
    if plan.transport == 6 && matches!(plan.proto, 1 | PROTO_HTTP) {
        if plan.guards & !GUARD_RST_ALIEN != 0 {
            return Err("runtime не поддерживает один из TCP guards этого плана");
        }
        if plan.poison_used() & POISON_IPID_ZERO != 0 {
            return Err("Linux raw socket меняет нулевой IPv4 ID; такой poison не исполняется");
        }
        return Ok(());
    }
    Err("runtime исполняет UDP QUIC/udplen и пакетные TCP TLS/HTTP планы")
}

/// Сумма отказов TCP- и UDP-таблиц.
pub fn r2o_session_refusals(
    tcp: &TcpSessions,
    udp: &crate::r2o_udp_sessions::R2oUdpSessions,
) -> u64 {
    tcp.r2o_tcp_flow_refusals()
        .saturating_add(udp.r2o_flow_refusals())
}

/// Суммарная ёмкость TCP- и UDP-таблиц.
pub fn r2o_session_capacity(
    tcp: &TcpSessions,
    udp: &crate::r2o_udp_sessions::R2oUdpSessions,
) -> usize {
    tcp.r2o_tcp_flow_capacity()
        .saturating_add(udp.r2o_flow_capacity())
}

/// Сумма TCP- и UDP-потоков.
pub fn r2o_session_flows(
    tcp: &TcpSessions,
    udp: &crate::r2o_udp_sessions::R2oUdpSessions,
) -> usize {
    tcp.len().saturating_add(udp.len())
}

/// Приветствия TCP+QUIC.
pub fn r2o_session_hellos(tcp: &TcpSessions, udp: &crate::r2o_udp_sessions::R2oUdpSessions) -> u64 {
    tcp.r2o_tcp_hellos_all()
        .saturating_add(udp.r2o_quic_hello_flows())
}

/// Приветствия с именем TCP+QUIC.
pub fn r2o_session_with_sni(
    tcp: &TcpSessions,
    udp: &crate::r2o_udp_sessions::R2oUdpSessions,
) -> u64 {
    // C `session.c:2155`: TCP-половина with_sni не считает зонды
    // контроллера, а `hellos` выше — считает. UDP-половина в C зонды
    // включает.
    tcp.r2o_tcp_hellos_with_sni()
        .saturating_add(udp.r2o_quic_hellos_with_sni())
}

#[cfg(test)]
mod tests {
    use super::{
        KEY_LEN, PacketDecision, R2O_QUIC_MAX_DGRAM, R2oTcpFlowMetrics, TcpEndpoint, TcpFlowKey,
        TcpSession, TcpSessionFlags, TcpSessions, decide, decide_with_session,
        decide_with_session_mtu, decide_with_session_probe, tcp_plan_input, validate_runtime_plan,
    };
    #[cfg(target_os = "linux")]
    use crate::conntrack::R2oConntrackInfo;
    use crate::flow_capacity::R2oFlowCapacity;
    use proptest::prelude::*;
    use r2o_core::packet::PacketView;
    use r2o_core::plan::{
        EmitKind, Fake, OriginalFate, POISON_TCPTS_BACK, PROTO_HTTP, Payload, Plan,
        WIRE_TCP_TEMPLATE,
    };
    use std::time::{Duration, Instant};

    const V1_INITIAL: &[u8] = include_bytes!("../../r2o-core/tests/fixtures/quic_v1_initial.bin");
    const V2_INITIAL: &[u8] = include_bytes!("../../r2o-core/tests/fixtures/quic_v2_initial.bin");

    #[test]
    fn plan_fits_transport_matches_c() {
        let mut plan = Plan::default();
        assert!(super::plan_fits_transport(None, 6));
        assert!(super::plan_fits_transport(None, 17));
        // transport 0 — «не объявлен», подходит любому протоколу.
        assert!(super::plan_fits_transport(Some(&plan), 6));
        assert!(super::plan_fits_transport(Some(&plan), 17));
        plan.transport = 6;
        assert!(super::plan_fits_transport(Some(&plan), 6));
        assert!(!super::plan_fits_transport(Some(&plan), 17));
        plan.transport = 17;
        assert!(!super::plan_fits_transport(Some(&plan), 6));
        assert!(super::plan_fits_transport(Some(&plan), 17));
    }

    #[test]
    fn tcp_packet_with_udp_plan_is_refused_by_transport_like_c() {
        let plan = Plan {
            transport: 17,
            proto: 2,
            ..Plan::default()
        };
        let mut sessions = TcpSessions::default();
        let hello = ipv4_tcp_packet(
            ([192, 0, 2, 10], 41_000),
            ([198, 51, 100, 20], 443),
            0x18,
            64,
            1001,
            &client_hello(),
        );
        assert_eq!(
            decide_with_session(&mut sessions, &plan, &hello),
            PacketDecision::RefusedUdp {
                note: "план объявлен для другого транспорта",
            }
        );
        assert_eq!(sessions.len(), 1);
    }

    #[test]
    fn transport_zero_plan_applies_to_tcp_like_c() {
        let mut plan = tcp_fake_plan_with_rst_guard();
        plan.transport = 0;
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
        );
        let hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello_with_sni());
        assert!(matches!(
            decide_with_session(&mut sessions, &plan, &hello),
            PacketDecision::Transmit { .. }
        ));
    }

    #[test]
    fn tcp_silence_event_matches_c_conditions() {
        let plan = tcp_fake_plan_with_rst_guard();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
        );
        let hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello_with_sni());
        decide_with_session(&mut sessions, &plan, &hello);
        let key = TcpFlowKey::from_packet(&hello).unwrap();
        let session = sessions.flows.get_mut(&key).unwrap();
        session.flags.insert(TcpSessionFlags::REVERSE_SEEN);
        let deadline = session.hello_at.unwrap() + Duration::from_secs(6);
        assert!(super::tcp_silence_event(&key, session, deadline).is_some());
        session.flags.insert(TcpSessionFlags::RESPONSE_PAYLOAD);
        assert!(super::tcp_silence_event(&key, session, deadline).is_none());
        session.flags.remove(TcpSessionFlags::RESPONSE_PAYLOAD);
        session.flags.insert(TcpSessionFlags::SAW_REVERSE_RST);
        assert!(super::tcp_silence_event(&key, session, deadline).is_none());
        session.flags.remove(TcpSessionFlags::SAW_REVERSE_RST);
        session.flags.insert(TcpSessionFlags::CONTROLLER_PROBE);
        assert!(super::tcp_silence_event(&key, session, deadline).is_none());
    }

    #[test]
    fn session_capacity_flows_and_refusals_match_c() {
        let tcp = TcpSessions::default();
        let udp = crate::r2o_udp_sessions::R2oUdpSessions::new().unwrap();
        let slots = R2oFlowCapacity::default().slots();
        assert_eq!(tcp.len(), 0);
        assert_eq!(udp.len(), 0);
        assert!(udp.is_empty());
        assert_eq!(tcp.r2o_tcp_flow_capacity(), slots);
        assert_eq!(udp.r2o_flow_capacity(), slots);
        assert_eq!(tcp.r2o_tcp_flow_refusals(), 0);
        assert_eq!(udp.r2o_flow_refusals(), 0);
        assert_eq!(super::r2o_session_capacity(&tcp, &udp), slots * 2);
        assert_eq!(super::r2o_session_refusals(&tcp, &udp), 0);
    }

    #[test]
    fn session_payload_stats_combines_capture_and_http_like_c() {
        let mut sessions = TcpSessions::default();
        let empty = sessions.session_payload_stats();
        assert_eq!(empty, super::R2oSessionPayloadStats::default());

        sessions.tcp_payload_stats.reverse = 5;
        sessions.tcp_payload_stats.last_first_byte = 0x16;
        sessions.http_keepalive_stats.later = 2;
        sessions.http_keepalive_stats.unaligned = 1;
        sessions.http_keepalive_stats.open_end = 4;
        let stats = sessions.session_payload_stats();
        assert_eq!(stats.reverse, 5);
        assert_eq!(stats.last_first_byte, 0x16);
        assert_eq!(stats.http_later, 2);
        assert_eq!(stats.http_unaligned, 1);
        assert_eq!(stats.http_open_end, 4);
    }

    #[test]
    fn http_keepalive_second_get_uses_http_next_and_keeps_plan_state() {
        use crate::control::NamePlans;
        use r2o_core::control::{COMMAND_SET_NAME, Frame, SHAPE_HTTP};

        fn install_http(plans: &mut NamePlans) {
            let host = b"example.test";
            let mut records = Vec::new();
            records.extend_from_slice(b"R2OP");
            records.extend_from_slice(&1_u16.to_be_bytes());
            records.extend_from_slice(&11_u16.to_be_bytes());
            records.extend_from_slice(&0_u16.to_be_bytes());
            records.extend_from_slice(&4_u16.to_be_bytes());
            records.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
            records.extend_from_slice(&[0x41; 16]);
            records.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 0x06, 0x04]);
            records.extend_from_slice(&[0x00, 0x10, 0x00, 0x04, 0, 1, b'F', b'H']);
            records.extend_from_slice(&[0x01, 0x01, 0x00, 0x0a, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0]);
            let mut body = vec![host.len() as u8];
            body.extend_from_slice(host);
            body.extend_from_slice(&[SHAPE_HTTP, 4]);
            body.extend_from_slice(&records);
            let ack = plans.handle(&Frame {
                kind: COMMAND_SET_NAME,
                body: body.into(),
            });
            assert!(ack.ok, "HTTP SET_NAME должен установиться");
        }

        let mut plans = NamePlans::with_capacity(8);
        install_http(&mut plans);
        let client = ([192, 0, 2, 10], 50000);
        let server = ([198, 51, 100, 20], 80);
        let mut sessions = TcpSessions::default();
        let syn = ipv4_tcp_packet(client, server, 0x02, 64, 1000, &[]);
        let _ = decide_with_session(&mut sessions, &Plan::default(), &syn);

        let get1 = ipv4_tcp_packet(
            client,
            server,
            0x18,
            64,
            1001,
            b"GET /one HTTP/1.1\r\nHost: example.test\r\n\r\n",
        );
        let selected1 = plans
            .select_with_quic_host_probe(&get1, None, false)
            .expect("HTTP-план по Host");
        let before = sessions.session_applied();
        let decision1 = decide_with_session(&mut sessions, selected1.plan(), &get1);
        assert!(
            sessions.session_applied() > before,
            "первый GET должен применить HTTP-план, decision={decision1:?}"
        );
        assert!(sessions.r2o_plan_done_for_packet(&get1));
        let key = sessions
            .r2o_begin_execution(&get1, 1, 1, false)
            .expect("HTTP execution");
        let first_sends_left = sessions.r2o_sends_left_for_packet(&get1);
        assert!(first_sends_left > 0);
        while sessions.r2o_sends_left_for_packet(&get1) > 0 {
            let _ = sessions.r2o_session_sent(&key, 1);
        }
        assert_eq!(sessions.r2o_sends_left_for_packet(&get1), 0);

        let get2 = ipv4_tcp_packet(
            client,
            server,
            0x18,
            64,
            1001 + b"GET /one HTTP/1.1\r\nHost: example.test\r\n\r\n".len() as u32,
            b"GET /two HTTP/1.1\r\nHost: example.test\r\n\r\n",
        );
        let selected2 = plans
            .select_with_quic_host_probe(&get2, None, false)
            .expect("HTTP-план для keep-alive");
        let before = sessions.session_applied();
        let decision2 = decide_with_session(&mut sessions, selected2.plan(), &get2);
        assert!(
            sessions.session_applied() > before,
            "второй GET на том же соединении должен применить план через http_next, decision={decision2:?}"
        );
        assert!(sessions.r2o_plan_done_for_packet(&get2));
        let _ = sessions.r2o_begin_execution(&get2, 2, 1, false);
        let second_sends_left = sessions.r2o_sends_left_for_packet(&get2);
        assert!(second_sends_left > 0);
        assert!(
            sessions.r2o_http_keepalive_stats().later >= 1,
            "второй GET — keep-alive later"
        );
        let n1 = match &decision1 {
            PacketDecision::Transmit { packets, .. } => packets.len(),
            PacketDecision::Replace(_) => 1,
            _ => 0,
        };
        let n2 = match &decision2 {
            PacketDecision::Transmit { packets, .. } => packets.len(),
            PacketDecision::Replace(_) => 1,
            _ => 0,
        };
        let output = format!(
            "first applied=1 n={n1} skip=0 plan_done={} sends_left={first_sends_left}\nsecond applied=1 n={n2} skip=0 plan_done={} sends_left={second_sends_left}\n",
            u8::from(sessions.r2o_plan_done_for_packet(&get1)),
            u8::from(sessions.r2o_plan_done_for_packet(&get2))
        );
        if let Ok(path) = std::env::var("R2O_HTTP_KEEPALIVE_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }

    #[test]
    fn session_execution_counters_match_c_sent_unsent_damaged() {
        let plan = tcp_fake_plan_with_rst_guard();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
        );
        let hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello_with_sni());
        decide_with_session(&mut sessions, &plan, &hello);
        let flow_key = TcpFlowKey::from_packet(&hello).unwrap();

        // C `plan_handed_off`: sends_left = n_out + 1, orig_taken из вердикта.
        let key = sessions.r2o_begin_execution(&hello, 100, 2, false).unwrap();
        assert_eq!(key, flow_key.wire_key());
        let session = &sessions.flows[&flow_key];
        assert_eq!(session.sends_left, 3);
        assert_eq!(sessions.r2o_sends_left_for_packet(&hello), 3);
        assert!(sessions.r2o_plan_done_for_packet(&hello));
        assert_eq!(session.sends_done, 0);
        assert!(!session.flags.contains(TcpSessionFlags::SENDS_FAILED));
        assert!(!session.flags.contains(TcpSessionFlags::ORIG_TAKEN));
        assert!(sessions.r2o_send_pending(&key, 100));
        assert!(!sessions.r2o_send_pending(&key, 99));

        // По одной посылке, насыщение sends_done.
        assert!(!sessions.r2o_session_sent(&key, 100));
        assert!(!sessions.r2o_session_sent(&key, 100));
        assert!(sessions.r2o_session_sent(&key, 100));
        let session = &sessions.flows[&flow_key];
        assert_eq!(session.sends_left, 0);
        assert_eq!(session.sends_done, 3);
        assert!(session.flags.contains(TcpSessionFlags::PLAN_DONE));
        assert_eq!(sessions.session_done(), 1);
        assert!(!sessions.r2o_send_pending(&key, 100));
        // Повторное завершение уже пустого счётчика — sent_lost у вызывающего.
        assert!(!sessions.r2o_mark_plan_done_for_execution(&key, 100));

        // Sends_left=0, sends_failed=1.
        assert!(sessions.r2o_begin_execution(&hello, 101, 0, true).is_some());
        assert!(
            sessions.flows[&flow_key]
                .flags
                .contains(TcpSessionFlags::ORIG_TAKEN)
        );
        assert!(sessions.r2o_send_pending(&key, 101));
        assert!(sessions.r2o_mark_execution_failed_for_execution(&key, 101));
        let session = &sessions.flows[&flow_key];
        assert_eq!(session.sends_left, 0);
        assert!(session.flags.contains(TcpSessionFlags::SENDS_FAILED));
        assert!(!session.flags.contains(TcpSessionFlags::DAMAGED));
        assert!(!sessions.r2o_send_pending(&key, 101));
        assert_eq!(sessions.session_done(), 1);

        // Перед порчей — unsent, guards=0,
        // damaged_told один раз, счётчик damaged_flows только при переходе.
        assert!(
            sessions
                .r2o_begin_execution(&hello, 102, 0, false)
                .is_some()
        );
        assert!(sessions.r2o_mark_damaged_for_execution(&key, 102));
        let session = &sessions.flows[&flow_key];
        assert_eq!(session.sends_left, 0);
        assert!(session.flags.contains(TcpSessionFlags::SENDS_FAILED));
        assert!(session.flags.contains(TcpSessionFlags::DAMAGED_TOLD));
        assert!(session.flags.contains(TcpSessionFlags::DAMAGED));
        assert_eq!(session.guards, 0);
        assert_eq!(sessions.session_damaged(), 1);
        assert!(!sessions.r2o_mark_damaged_for_execution(&key, 102));
        assert!(!sessions.r2o_session_sent(&key, 102));
        assert!(!sessions.r2o_mark_plan_done_for_execution(&key, 102));
        assert!(!sessions.r2o_send_pending(&key, 102));
    }

    #[test]
    fn session_sends_done_saturates_at_0xff_like_c() {
        let plan = tcp_fake_plan_with_rst_guard();
        let client = ([192, 0, 2, 11], 41001);
        let server = ([198, 51, 100, 21], 443);
        let hello = ipv4_tcp_packet(client, server, 0x18, 64, 801, &client_hello_with_sni());
        let mut sessions = TcpSessions::default();
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x02, 64, 800, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x12, 124, 1000, &[]),
        );
        decide_with_session(&mut sessions, &plan, &hello);
        let flow_key = TcpFlowKey::from_packet(&hello).unwrap();
        // n_out+1 = 255: C `uint8_t` даёт полный диапазон, `sends_done`
        // насыщается на 0xFF.
        let key = sessions
            .r2o_begin_execution(&hello, 201, 254, false)
            .unwrap();
        assert_eq!(sessions.flows[&flow_key].sends_left, 255);
        assert!(sessions.r2o_mark_plan_done_for_execution(&key, 201));
        assert_eq!(sessions.flows[&flow_key].sends_done, 0xFF);
        assert_eq!(sessions.flows[&flow_key].sends_left, 0);
    }

    #[test]
    fn session_flows_guards_shape_damaged_getters_match_c() {
        let unknown = [0xAA_u8; KEY_LEN];
        let empty = TcpSessions::default();
        assert_eq!(empty.session_guards(&unknown), 0);
        assert_eq!(empty.session_client_shape(&unknown), 0);
        assert!(!empty.session_flow_damaged(&unknown));
        let udp = crate::r2o_udp_sessions::R2oUdpSessions::new().unwrap();
        assert_eq!(super::r2o_session_flows(&empty, &udp), 0);

        let plan = tcp_fake_plan_with_rst_guard();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
        );
        let hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello_with_sni());
        decide_with_session(&mut sessions, &plan, &hello);
        let key = TcpFlowKey::from_packet(&hello).unwrap().wire_key();
        assert_eq!(sessions.session_guards(&key), plan.guards);
        assert_ne!(sessions.session_client_shape(&key), 0);
        assert!(!sessions.session_flow_damaged(&key));
        assert_eq!(super::r2o_session_flows(&sessions, &udp), 1);

        assert!(sessions.r2o_begin_execution(&hello, 42, 1, false).is_some());
        assert!(sessions.r2o_mark_damaged_for_execution(&key, 42));
        assert!(sessions.session_flow_damaged(&key));
        assert_eq!(sessions.session_guards(&key), 0);
    }

    #[test]
    fn guard_only_plan_arms_session_guard_without_emissions() {
        let plan = Plan {
            schema: 1,
            transport: 6,
            proto: 1,
            guards: r2o_core::plan::GUARD_RST_ALIEN,
            ..Plan::default()
        };
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 2053);
        let mut sessions = TcpSessions::default();
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
        );
        let hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello_with_sni());
        let decision = decide_with_session(&mut sessions, &plan, &hello);
        assert!(
            matches!(decision, PacketDecision::Accept),
            "guard-only план не должен менять пакет: {decision:?}"
        );
        let key = TcpFlowKey::from_packet(&hello).unwrap().wire_key();
        assert_eq!(
            sessions.session_guards(&key),
            r2o_core::plan::GUARD_RST_ALIEN,
            "guard-only план обязан взвести session.guards"
        );
    }

    #[test]
    fn place_after_plan_transmits_original_before_fake() {
        let plan = Plan {
            schema: 1,
            minexec: 14,
            transport: 6,
            proto: 1,
            payloads: vec![Payload {
                id: 1,
                bytes: b"geneva-fake".to_vec(),
            }]
            .into(),
            fakes: vec![Fake {
                payload_id: 1,
                poison_id: 0,
                repeats: 1,
                placement: 2,
                gap_us: 0,
                tls_mod: 0,
            }]
            .into(),
            ..Plan::default()
        };
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
        );
        let hello_payload = client_hello();
        let hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &hello_payload);
        let PacketDecision::Transmit { packets, fate } =
            decide_with_session(&mut sessions, &plan, &hello)
        else {
            panic!("place=after план должен отправлять посылки");
        };
        assert_eq!(fate, OriginalFate::Drop);
        assert_eq!(packets.len(), 2);
        assert!(
            packets[0].packet.ends_with(&hello_payload),
            "первым уходит оригинал"
        );
        assert!(
            packets[1].packet.ends_with(b"geneva-fake"),
            "второй — фальшивка после оригинала"
        );
    }

    #[test]
    fn session_hellos_and_with_sni_sum_tcp_and_udp() {
        let tcp = TcpSessions::default();
        let udp = crate::r2o_udp_sessions::R2oUdpSessions::new().unwrap();
        assert_eq!(super::r2o_session_hellos(&tcp, &udp), 0);
        assert_eq!(super::r2o_session_with_sni(&tcp, &udp), 0);
    }

    #[test]
    fn autottl_uses_the_observed_reverse_tcp_ttl_without_client_timestamps() {
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let plan = Plan {
            minexec: 13,
            transport: 6,
            proto: 1,
            payloads: vec![r2o_core::plan::Payload {
                id: 1,
                bytes: b"decoy".to_vec(),
            }]
            .into(),
            poisons: vec![r2o_core::plan::Poison {
                id: 1,
                ttl: 0,
                flags: 0,
                seq_shift: 0,
                dataofs: None,
                tcp_flags: None,
                ack: None,
                ack_corrupt: false,
                ip_len: None,
                tcp_window: None,
                autottl: Some(r2o_core::plan::AutoTtl {
                    delta: 1,
                    min: 2,
                    max: 12,
                }),
            }]
            .into(),
            fakes: vec![r2o_core::plan::Fake {
                payload_id: 1,
                poison_id: 1,
                repeats: 1,
                placement: 0,
                gap_us: 0,
                tls_mod: 0,
            }]
            .into(),
            ..Plan::default()
        };
        let mut sessions = TcpSessions::default();
        let syn = ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]);
        let syn_ack = ipv4_tcp_with_ack(server, client, 0x12, 57, 900, 701, &[]);
        let hello = ipv4_tcp_with_ack(client, server, 0x18, 64, 701, 901, &client_hello());
        assert_eq!(
            decide_with_session(&mut sessions, &plan, &syn),
            PacketDecision::Accept
        );
        assert_eq!(
            sessions.r2o_client_offers_tcp_timestamps_for_packet(&hello),
            Some(false),
            "возможность клиента берётся из SYN, а не из ClientHello сегмента",
        );
        assert_eq!(
            decide_with_session(&mut sessions, &Plan::default(), &syn_ack),
            PacketDecision::Accept
        );

        let PacketDecision::Transmit { packets, .. } =
            decide_with_session(&mut sessions, &plan, &hello)
        else {
            panic!("autottl plan did not transmit for the client without TCP timestamps");
        };
        assert_eq!(PacketView::parse(&packets[0].packet).unwrap().hop_limit, 8);

        let mut no_reply_sessions = TcpSessions::default();
        decide_with_session(&mut no_reply_sessions, &Plan::default(), &syn);
        let PacketDecision::Transmit { packets, .. } =
            decide_with_session(&mut no_reply_sessions, &plan, &hello)
        else {
            panic!("autottl plan without a reverse response did not transmit");
        };
        assert_eq!(PacketView::parse(&packets[0].packet).unwrap().hop_limit, 64);

        let timestamp_client = ([192, 0, 2, 11], 41001);
        let mut timestamp_syn = ipv4_tcp_packet(timestamp_client, server, 0x02, 64, 800, &[]);
        timestamp_syn.extend_from_slice(&[1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2]);
        let timestamp_syn_len = timestamp_syn.len() as u16;
        timestamp_syn[2..4].copy_from_slice(&timestamp_syn_len.to_be_bytes());
        timestamp_syn[32] = 8 << 4;
        let timestamp_probe = ipv4_tcp_packet(timestamp_client, server, 0x18, 64, 801, &[]);
        let mut timestamp_sessions = TcpSessions::default();
        assert_eq!(
            decide_with_session(&mut timestamp_sessions, &Plan::default(), &timestamp_syn),
            PacketDecision::Accept
        );
        assert_eq!(
            timestamp_sessions.r2o_client_offers_tcp_timestamps_for_packet(&timestamp_probe),
            Some(true),
        );
        assert_eq!(
            timestamp_sessions.r2o_client_tcp_options_for_packet(&timestamp_probe),
            Some(&[1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2][..]),
        );
    }

    #[test]
    fn tcp_template_timestamp_requirement_session_fixture() {
        let client = ([192, 168, 1, 67], 41400);
        let server = ([1, 2, 3, 4], 443);
        let plan_id = [0x7a, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        let hello = flow_unfit_client_hello();
        let plan = Plan {
            minexec: 8,
            id: plan_id,
            transport: 6,
            proto: 1,
            input_tls: true,
            wire_profile: WIRE_TCP_TEMPLATE,
            payloads: vec![r2o_core::plan::Payload {
                id: 1,
                bytes: hello.clone(),
            }]
            .into(),
            poisons: vec![r2o_core::plan::Poison {
                id: 1,
                ttl: 0,
                flags: POISON_TCPTS_BACK,
                seq_shift: 0,
                dataofs: None,
                tcp_flags: None,
                ack: None,
                ack_corrupt: false,
                ip_len: None,
                tcp_window: None,
                autottl: None,
            }]
            .into(),
            fakes: vec![r2o_core::plan::Fake {
                payload_id: 1,
                poison_id: 1,
                repeats: 1,
                placement: 0,
                gap_us: 0,
                tls_mod: 3,
            }]
            .into(),
            ..Plan::default()
        };

        let mut no_timestamp = TcpSessions::default();
        let syn = flow_unfit_client_packet(41400, 0x02, &[], false);
        let syn_ack = flow_unfit_server_packet(41400, 0x12);
        let hello_packet = flow_unfit_client_packet(41400, 0x18, &hello, false);
        assert_eq!(
            decide_with_session(&mut no_timestamp, &plan, &syn),
            PacketDecision::Accept
        );
        assert_eq!(
            decide_with_session(&mut no_timestamp, &Plan::default(), &syn_ack),
            PacketDecision::Accept
        );
        assert_eq!(
            decide_with_session(&mut no_timestamp, &plan, &hello_packet),
            PacketDecision::FlowUnfit { plan_id },
            "как datapath/test_session.c: поток без TCP timestamp должен получить FLOW_UNFIT",
        );

        let mut with_timestamp = TcpSessions::default();
        let syn = flow_unfit_client_packet(41401, 0x02, &[], true);
        let syn_ack = flow_unfit_server_packet(41401, 0x12);
        let hello_packet = flow_unfit_client_packet(41401, 0x18, &hello, true);
        assert_eq!(
            decide_with_session(&mut with_timestamp, &plan, &syn),
            PacketDecision::Accept
        );
        assert_eq!(
            decide_with_session(&mut with_timestamp, &Plan::default(), &syn_ack),
            PacketDecision::Accept
        );
        assert!(matches!(
            decide_with_session(&mut with_timestamp, &plan, &hello_packet),
            PacketDecision::Transmit { .. }
        ));

        let http = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";
        let http_plan = Plan {
            minexec: 8,
            id: plan_id,
            transport: 6,
            proto: PROTO_HTTP,
            wire_profile: WIRE_TCP_TEMPLATE,
            payloads: vec![r2o_core::plan::Payload {
                id: 1,
                bytes: http.to_vec(),
            }]
            .into(),
            poisons: vec![r2o_core::plan::Poison {
                id: 1,
                ttl: 0,
                flags: POISON_TCPTS_BACK,
                seq_shift: 0,
                dataofs: None,
                tcp_flags: None,
                ack: None,
                ack_corrupt: false,
                ip_len: None,
                tcp_window: None,
                autottl: None,
            }]
            .into(),
            fakes: vec![r2o_core::plan::Fake {
                payload_id: 1,
                poison_id: 1,
                repeats: 1,
                placement: 0,
                gap_us: 0,
                tls_mod: 0,
            }]
            .into(),
            ..Plan::default()
        };
        let http_packet = ipv4_tcp_packet(client, server, 0x18, 64, 3001, http);
        let http_view = PacketView::parse(&http_packet).unwrap();
        assert!(
            tcp_plan_input(
                &http_plan,
                &http_packet,
                &http_view,
                http_view.tcp_segment(&http_packet).as_ref(),
                0,
                0,
                false,
            )
            .is_some_and(|input| input.is_http)
        );
        assert!(!matches!(
            decide(&http_plan, &http_packet),
            PacketDecision::FlowUnfit { .. }
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tcp_обнаруживает_зависший_поток_только_после_трёх_пакетов_и_двух_секунд() {
        let mut sessions = TcpSessions::default();
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
        sessions.track_packet(
            &ipv4_tcp_with_ack(server, client, 0x12, 124, 900, 701, &[]),
            start + Duration::from_millis(50),
        );
        sessions.track_packet(
            &ipv4_tcp_with_ack(
                client,
                server,
                0x18,
                64,
                701,
                901,
                &client_hello_with_sni_and_large_extension(),
            ),
            start + Duration::from_millis(100),
        );
        sessions.track_packet(
            &ipv4_tcp_with_ack(server, client, 0x18, 124, 901, 701, &[1, 2, 3]),
            start + Duration::from_millis(200),
        );
        let probe = sessions.tcp_stall_candidates().pop().unwrap();
        let baseline = R2oConntrackInfo {
            original_packets: 10,
            reply_packets: 25,
            tcp_state: Some(3),
        };
        assert_eq!(
            sessions.update_tcp_stall(start + Duration::from_secs(1), &probe, baseline),
            None
        );
        assert_eq!(
            sessions.update_tcp_stall(
                start + Duration::from_secs(3),
                &probe,
                R2oConntrackInfo {
                    original_packets: 12,
                    ..baseline
                },
            ),
            None
        );
        let event = sessions
            .update_tcp_stall(
                start + Duration::from_millis(3100),
                &probe,
                R2oConntrackInfo {
                    original_packets: 13,
                    ..baseline
                },
            )
            .unwrap();
        assert_eq!(event.elapsed_ms, 2100);
        assert_eq!(event.estimated_packets, 25);
        assert!(!event.planned);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rtc_stall_uses_the_first_failed_flow_below_the_volume_band() {
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let baseline = R2oConntrackInfo {
            original_packets: 15,
            reply_packets: 9,
            tcp_state: Some(3),
        };
        let check = |host: &[u8], port, planned, fresh_reply| {
            let mut sessions = TcpSessions::default();
            let server = ([198, 51, 100, 20], port);
            let hello = client_hello_with_sni_and_large_extension_for(host);
            sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
            sessions.track_packet(
                &ipv4_tcp_packet(client, server, 0x18, 64, 701, &hello),
                start + Duration::from_millis(100),
            );
            let response = [0x17, 3, 3, 0, 1, 0];
            sessions.track_packet(
                &ipv4_tcp_packet(server, client, 0x18, 64, 900, &response),
                start + Duration::from_millis(200),
            );
            let probe = sessions.tcp_stall_candidates().pop().unwrap();
            let session = sessions.session_from_wire_mut(&probe.wire_key()).unwrap();
            session.flags.insert(TcpSessionFlags::REVERSE_SERVER_HELLO);
            session.flags.set(TcpSessionFlags::PLAN_DONE, planned);
            session.metrics.reverse_packets = 8;
            session.forward_data_packets = 4;
            session.reverse_data_packets = 4;
            assert!(
                sessions
                    .update_tcp_stall(start + Duration::from_secs(1), &probe, baseline)
                    .is_none()
            );
            let advanced_reply = if fresh_reply { 1 } else { 0 };
            sessions.update_tcp_stall(
                start + Duration::from_secs(3),
                &probe,
                R2oConntrackInfo {
                    original_packets: 18,
                    reply_packets: baseline.reply_packets + advanced_reply,
                    ..baseline
                },
            )
        };
        let result = check(b"channel.discord.media", 2083, false, false).unwrap();
        assert_eq!(result.estimated_packets, 9);
        assert_eq!(result.elapsed_ms, 2_000);
        assert!(check(b"channel.discord.media", 2083, false, true).is_none());
        assert!(check(b"channel.discord.media", 2083, true, false).is_none());
        assert!(check(b"channel.discord.media", 4443, false, false).is_none());
        assert!(check(b"www.youtube.com", 443, false, false).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tcp_учитывает_измеренный_бюджет_из_каталога() {
        let mut sessions = TcpSessions::default();
        sessions.set_tcp_stall_budgets(&[15, 35]).unwrap();
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
        sessions.track_packet(
            &ipv4_tcp_with_ack(server, client, 0x12, 124, 900, 701, &[]),
            start + Duration::from_millis(50),
        );
        sessions.track_packet(
            &ipv4_tcp_with_ack(
                client,
                server,
                0x18,
                64,
                701,
                901,
                &client_hello_with_sni_and_large_extension(),
            ),
            start + Duration::from_millis(100),
        );
        sessions.track_packet(
            &ipv4_tcp_with_ack(server, client, 0x18, 124, 901, 701, &[1, 2, 3]),
            start + Duration::from_millis(200),
        );
        let probe = sessions.tcp_stall_candidates().pop().unwrap();
        let baseline = R2oConntrackInfo {
            original_packets: 10,
            reply_packets: 15,
            tcp_state: Some(3),
        };
        assert_eq!(
            sessions.update_tcp_stall(start + Duration::from_secs(1), &probe, baseline),
            None
        );
        let event = sessions
            .update_tcp_stall(
                start + Duration::from_millis(3100),
                &probe,
                R2oConntrackInfo {
                    original_packets: 13,
                    ..baseline
                },
            )
            .unwrap();
        assert_eq!(event.estimated_packets, 15);
    }

    #[test]
    fn tcp_бюджеты_отвергают_ноль_и_список_длиннее_восьми() {
        let mut sessions = TcpSessions::default();
        assert!(sessions.set_tcp_stall_budgets(&[0]).is_err());
        assert!(sessions.set_tcp_stall_budgets(&[1; 9]).is_err());
        sessions.set_tcp_stall_budgets(&[]).unwrap();
        assert!(sessions.set_tcp_stall_budgets(&[25]).is_ok());
        let mut one = [0_u16; 2];
        assert_eq!(sessions.r2o_stall_budgets(&mut one), 1);
        assert_eq!(one[0], 25);
        assert_eq!(sessions.r2o_stall_budgets(&mut []), 1);
        sessions.set_tcp_stall_budgets(&[15, 35]).unwrap();
        let mut first = [0_u16; 1];
        assert_eq!(sessions.r2o_stall_budgets(&mut first), 2);
        assert_eq!(first[0], 15);
        let mut both = [0_u16; 4];
        assert_eq!(sessions.r2o_stall_budgets(&mut both), 2);
        assert_eq!(&both[..2], &[15, 35]);
    }

    #[test]
    fn tcp_band_top_matches_c() {
        // C `tcp_band_top`: max(budgets)+R2O_TCP_STALL_SLACK; пусто — только slack.
        assert_eq!(super::tcp_band_top(&[]), super::TCP_STALL_PACKET_SLACK);
        assert_eq!(super::tcp_band_top(&[25]), 28);
        assert_eq!(super::tcp_band_top(&[15, 35]), 38);
        assert_eq!(super::tcp_band_top(&[1, 2]), 5);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tcp_определяет_клиента_по_hello_если_syn_не_попал_в_очередь() {
        let mut sessions = TcpSessions::default();
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        sessions.track_packet(&ipv4_tcp_packet(server, client, 0x10, 124, 900, &[]), start);
        sessions.track_packet(
            &ipv4_tcp_packet(
                client,
                server,
                0x18,
                64,
                701,
                &client_hello_with_sni_and_large_extension(),
            ),
            start + Duration::from_millis(50),
        );
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x18, 124, 900, &[1, 2, 3]),
            start + Duration::from_millis(100),
        );

        let probe = sessions.tcp_stall_candidates().pop().unwrap();
        assert_eq!(probe.tuple.source_port, 41000);
        assert_eq!(probe.tuple.destination_port, 443);
    }

    #[test]
    fn поиск_tcp_потока_принимает_только_точный_ключ() {
        let mut sessions = TcpSessions::default();
        let packet = ipv4_tcp_packet(
            ([192, 0, 2, 10], 41000),
            ([198, 51, 100, 20], 443),
            0x02,
            64,
            700,
            &[],
        );
        sessions.track_packet(&packet, Instant::now());
        let key = sessions.r2o_begin_execution(&packet, 41, 1, false).unwrap();
        assert!(sessions.r2o_send_pending(&key, 41));
        assert!(!sessions.r2o_session_sent(&key, 40));

        let mut udp = key;
        udp[37] = 17;
        assert!(!sessions.r2o_session_sent(&udp, 41));

        let mut bad_padding = key;
        bad_padding[16] = 1;
        assert!(!sessions.r2o_session_sent(&bad_padding, 41));
        assert!(sessions.r2o_send_pending(&key, 41));
    }

    #[test]
    fn tcp_считает_пакеты_и_байты_по_направлениям_и_сбрасывает_их_при_новом_syn() {
        let mut sessions = TcpSessions::default();
        let now = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);

        sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), now);
        sessions.track_packet(
            &ipv4_tcp_with_ack(server, client, 0x12, 124, 900, 701, &[]),
            now + Duration::from_millis(50),
        );
        sessions.track_packet(
            &ipv4_tcp_with_ack(client, server, 0x18, 64, 701, 901, b"request"),
            now + Duration::from_millis(100),
        );
        sessions.track_packet(
            &ipv4_tcp_with_ack(server, client, 0x18, 124, 901, 701, b"answer"),
            now + Duration::from_millis(150),
        );
        let key = sessions.flows.keys().next().unwrap().wire_key();
        assert_eq!(
            sessions.r2o_flow_metrics(&key),
            Some(R2oTcpFlowMetrics {
                forward_packets: 2,
                reverse_packets: 2,
                forward_bytes: 87,
                reverse_bytes: 86,
            })
        );
        sessions.track_packet(
            &ipv4_tcp_packet(client, server, 0x02, 64, 1200, &[]),
            now + Duration::from_millis(200),
        );
        assert_eq!(
            sessions.r2o_flow_metrics(&key),
            Some(R2oTcpFlowMetrics {
                forward_packets: 1,
                reverse_packets: 0,
                forward_bytes: 40,
                reverse_bytes: 0,
            })
        );
    }

    #[test]
    fn tcp_capture_metrics_count_an_expired_incomplete_record() {
        let mut sessions = TcpSessions::default();
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);

        sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 100, &[]), start);
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
            start + Duration::from_millis(10),
        );
        sessions.track_packet(
            &ipv4_tcp_packet(client, server, 0x10, 64, 101, &[]),
            start + Duration::from_millis(20),
        );
        sessions.track_packet(
            &ipv4_tcp_packet(client, server, 0x18, 64, 101, &[0x16, 0x03, 0x01, 0, 32]),
            start + Duration::from_millis(30),
        );
        sessions.track_packet(
            &ipv4_tcp_packet(client, server, 0x18, 64, 106, &[1]),
            start + Duration::from_secs(5) + Duration::from_millis(31),
        );

        let stats = sessions.r2o_tcp_capture_stats();
        assert_eq!(
            (
                stats.tls_completed,
                stats.tls_rejected,
                stats.tls_expired,
                stats.tls_full
            ),
            (0, 0, 1, 0)
        );
    }

    #[test]
    fn r2o_tcp_учитывает_невидимый_ответ_один_раз_по_продвинутому_ack() {
        let mut sessions = TcpSessions::default();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello());
        hello[28..32].copy_from_slice(&1000_u32.to_be_bytes());
        sessions.track_packet(&hello, Instant::now());
        assert_eq!(sessions.r2o_tcp_hello_flows(), 1);
        assert_eq!(sessions.r2o_reply_hidden(), 0);

        let mut ack = ipv4_tcp_packet(client, server, 0x10, 64, 1200, &[]);
        ack[28..32].copy_from_slice(&1100_u32.to_be_bytes());
        assert_eq!(
            decide_with_session(&mut sessions, &Plan::default(), &ack),
            PacketDecision::Accept
        );
        assert_eq!(sessions.r2o_reply_hidden(), 1);

        ack[28..32].copy_from_slice(&1200_u32.to_be_bytes());
        decide_with_session(&mut sessions, &Plan::default(), &ack);
        assert_eq!(sessions.r2o_reply_hidden(), 1);
    }

    #[test]
    fn r2o_tcp_counts_sni_hello_once_even_on_retransmission() {
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello_with_sni());
        let mut sessions = TcpSessions::default();

        sessions.track_packet(&hello, start);
        sessions.track_packet(&hello, start + Duration::from_millis(50));

        assert_eq!(sessions.r2o_tcp_hello_flows(), 1);
        assert_eq!(sessions.r2o_tcp_hellos_with_sni(), 1);
    }

    #[test]
    fn split_client_hello_capture_marks_hello_like_c() {
        // C `session.c:2194-2232`: приветствие, собранное из сегментов,
        // объявляется приветствием и учитывается, даже если ни один сегмент
        // по отдельности не разобрался как ClientHello.
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let hello = client_hello_with_sni();
        assert!(hello.len() > 40);
        let split_at = 5;
        let mut sessions = TcpSessions::default();
        sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 1000, &[]), start);
        sessions.track_packet(
            &ipv4_tcp_packet(client, server, 0x18, 64, 1001, &hello[..split_at]),
            start + Duration::from_millis(1),
        );
        assert_eq!(sessions.r2o_tcp_hello_flows(), 0);
        sessions.track_packet(
            &ipv4_tcp_packet(
                client,
                server,
                0x18,
                64,
                1001 + split_at as u32,
                &hello[split_at..],
            ),
            start + Duration::from_millis(2),
        );
        assert_eq!(sessions.r2o_tcp_hello_flows(), 1);
        assert_eq!(sessions.r2o_tcp_hellos_with_sni(), 1);
        let key = TcpFlowKey::from_packet(&ipv4_tcp_packet(
            client,
            server,
            0x18,
            64,
            1001,
            &hello[..split_at],
        ))
        .unwrap();
        assert_eq!(sessions.flows[&key].hello_seq, Some(1001));
    }

    #[test]
    fn r2o_tcp_counts_sni_when_it_arrives_in_a_later_segment() {
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let hello = client_hello_with_sni();
        let split_at = 58;
        let first = ipv4_tcp_packet(client, server, 0x18, 64, 701, &hello[..split_at]);
        let second = ipv4_tcp_packet(
            client,
            server,
            0x18,
            64,
            701 + split_at as u32,
            &hello[split_at..],
        );
        let mut sessions = TcpSessions::default();

        sessions.track_packet(&first, start);
        assert_eq!(sessions.r2o_tcp_hello_flows(), 1);
        assert_eq!(sessions.r2o_tcp_hellos_with_sni(), 0);

        sessions.track_packet(&second, start + Duration::from_millis(50));

        assert_eq!(sessions.r2o_tcp_hello_flows(), 1);
        assert_eq!(sessions.r2o_tcp_hellos_with_sni(), 1);
    }

    #[test]
    fn r2o_tcp_не_считает_видимый_ответ_и_повтор_hello_невидимыми() {
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);

        let mut visible = TcpSessions::default();
        let mut hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello());
        hello[28..32].copy_from_slice(&1000_u32.to_be_bytes());
        visible.track_packet(&hello, start);
        visible.track_packet(
            &ipv4_tcp_packet(server, client, 0x10, 124, 900, &[]),
            start + Duration::from_millis(50),
        );
        let mut ack = ipv4_tcp_packet(client, server, 0x10, 64, 1200, &[]);
        ack[28..32].copy_from_slice(&1100_u32.to_be_bytes());
        visible.track_packet(&ack, start + Duration::from_millis(100));
        assert_eq!(visible.r2o_tcp_hello_flows(), 1);
        assert_eq!(visible.r2o_reply_hidden(), 0);

        let mut repeat = TcpSessions::default();
        let mut hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello());
        hello[28..32].copy_from_slice(&1000_u32.to_be_bytes());
        repeat.track_packet(&hello, start);
        repeat.track_packet(&hello, start + Duration::from_millis(50));
        assert_eq!(repeat.r2o_tcp_hello_flows(), 1);
        assert_eq!(repeat.r2o_reply_hidden(), 0);

        let mut without_ack = TcpSessions::default();
        let hello = ipv4_tcp_packet(client, server, 0x08, 64, 701, &client_hello());
        without_ack.track_packet(&hello, start);
        let mut ack = ipv4_tcp_packet(client, server, 0x10, 64, 1200, &[]);
        ack[28..32].copy_from_slice(&1100_u32.to_be_bytes());
        without_ack.track_packet(&ack, start + Duration::from_millis(50));
        assert_eq!(without_ack.r2o_tcp_hello_flows(), 1);
        assert_eq!(without_ack.r2o_reply_hidden(), 0);
    }

    #[test]
    fn r2o_tcp_подозревает_два_повтора_clienthello_с_тем_же_sequence() {
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello());
        let mut sessions = TcpSessions::default();

        sessions.track_packet(&hello, start);
        assert!(sessions.take_tcp_repeat_events().is_empty());
        sessions.track_packet(&hello, start + Duration::from_millis(50));
        assert!(sessions.take_tcp_repeat_events().is_empty());
        sessions.track_packet(&hello, start + Duration::from_millis(100));

        let events = sessions.take_tcp_repeat_events();
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].key,
            sessions.flows.keys().next().unwrap().wire_key()
        );
        assert!(events[0].client_is_low);
        assert!(!events[0].planned);

        sessions.track_packet(&hello, start + Duration::from_millis(150));
        assert!(sessions.take_tcp_repeat_events().is_empty());

        let mut planned = TcpSessions::default();
        planned.track_packet(&hello, start);
        let key = planned.flows.keys().next().unwrap().wire_key();
        planned.mark_plan_done(&key);
        planned.track_packet(&hello, start + Duration::from_millis(50));
        planned.track_packet(&hello, start + Duration::from_millis(100));
        assert!(planned.take_tcp_repeat_events()[0].planned);
    }

    #[test]
    fn r2o_tcp_повтор_учитывает_только_клиентский_sequence_без_ответа_tls() {
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello());
        let mut server_hello = vec![0x16, 0x03, 0x03, 0, 42, 2, 0, 0, 38, 0x03, 0x03];
        server_hello.extend_from_slice(&[0; 32]);
        server_hello.extend_from_slice(&[0, 0x13, 0x01, 0]);
        let replies = [
            (vec![0x17, 0x03, 0x03, 0, 1, 0], true),
            (server_hello, true),
            (vec![0x17], false),
            (vec![0x17, 0x03, 0xff, 0, 1, 0], false),
        ];

        for (reply, answered) in replies {
            let mut sessions = TcpSessions::default();
            sessions.track_packet(&hello, start);
            sessions.track_packet(
                &ipv4_tcp_packet(server, client, 0x18, 124, 900, &reply),
                start + Duration::from_millis(25),
            );
            sessions.track_packet(&hello, start + Duration::from_millis(50));
            sessions.track_packet(&hello, start + Duration::from_millis(75));
            assert_eq!(
                !sessions.take_tcp_repeat_events().is_empty(),
                !answered,
                "TLS-ответ={reply:02x?}"
            );
        }

        let mut sessions = TcpSessions::default();
        sessions.track_packet(&hello, start);
        let mut other_sequence = hello.clone();
        other_sequence[24..28].copy_from_slice(&702_u32.to_be_bytes());
        sessions.track_packet(&other_sequence, start + Duration::from_millis(50));
        sessions.track_packet(&other_sequence, start + Duration::from_millis(75));
        assert!(sessions.take_tcp_repeat_events().is_empty());
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x18, 124, 701, &client_hello()),
            start + Duration::from_millis(100),
        );
        assert!(sessions.take_tcp_repeat_events().is_empty());
    }

    #[test]
    fn r2o_tcp_сравнивает_ack_с_переполнением_серийного_номера() {
        let mut sessions = TcpSessions::default();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello());
        hello[28..32].copy_from_slice(&(u32::MAX - 7).to_be_bytes());
        sessions.track_packet(&hello, Instant::now());

        let mut ack = ipv4_tcp_packet(client, server, 0x10, 64, 1200, &[]);
        ack[28..32].copy_from_slice(&5_u32.to_be_bytes());
        sessions.track_packet(&ack, Instant::now());
        assert_eq!(sessions.r2o_reply_hidden(), 1);

        let mut reverse_wrap = TcpSessions::default();
        let mut hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello());
        hello[28..32].copy_from_slice(&5_u32.to_be_bytes());
        reverse_wrap.track_packet(&hello, Instant::now());
        ack[28..32].copy_from_slice(&(u32::MAX - 7).to_be_bytes());
        reverse_wrap.track_packet(&ack, Instant::now());
        assert_eq!(reverse_wrap.r2o_reply_hidden(), 0);
    }

    #[test]
    fn tcp_default_table_grows_lazily_and_stops_at_1536() {
        let mut sessions = TcpSessions::default();
        assert_eq!(sessions.diagnostic_capacity(), (0, 0));
        assert_eq!(sessions.tcp_exchange_events.capacity(), 0);
        assert_eq!(sessions.tcp_rst_events.capacity(), 0);
        assert_eq!(sessions.tcp_repeat_events.capacity(), 0);
        assert_eq!(sessions.tcp_rst_cut_events.capacity(), 0);
        assert_eq!(sessions.tcp_silence_events.capacity(), 0);
        assert_eq!(sessions.flow_capacity.limit(), 1536);
        let start = Instant::now();
        for index in 0..1536_u16 {
            let packet = ipv4_tcp_packet(
                ([10, 0, (index >> 8) as u8, index as u8], 1000 + index),
                ([203, 0, 113, 8], 443),
                0x10,
                64,
                u32::from(index),
                &[],
            );
            assert!(sessions.track_packet(&packet, start).is_some());
        }
        assert_eq!(sessions.len(), 1536);
        assert!(sessions.diagnostic_capacity().1 < sessions.r2o_tcp_flow_capacity());
        let refused = ipv4_tcp_packet(
            ([10, 1, 0, 1], 50000),
            ([203, 0, 113, 8], 443),
            0x10,
            64,
            0,
            &[],
        );
        assert!(sessions.track_packet(&refused, start).is_none());
        assert_eq!(sessions.r2o_tcp_flow_refusals(), 1);
    }

    #[test]
    fn tcp_maintenance_releases_excess_flow_capacity_after_idle() {
        let mut sessions = TcpSessions::default();
        let start = Instant::now();
        for index in 0..256_u16 {
            let packet = ipv4_tcp_packet(
                ([10, 2, (index >> 8) as u8, index as u8], 1000 + index),
                ([203, 0, 113, 8], 443),
                0x10,
                64,
                u32::from(index),
                &[],
            );
            assert!(sessions.track_packet(&packet, start).is_some());
        }
        let peak = sessions.diagnostic_capacity().1;
        assert!(peak >= 256);
        sessions.flows.clear();
        let mut budget = r2o_core::capacity::MaintenanceBudget::new(4);
        // Первый цикл только запускает отсчёт устойчиво низкой нагрузки.
        sessions.maintain(start + Duration::from_secs(1), &mut budget);
        assert_eq!(sessions.diagnostic_capacity().1, peak);
        sessions.maintain(start + Duration::from_secs(17), &mut budget);
        let released = sessions.diagnostic_capacity().1;
        assert!(released < peak, "{released} против {peak}");
        assert!(released >= r2o_core::capacity::CapacityPolicy::STREAMING.min_reserve);
        assert_eq!(sessions.len(), 0);
    }

    #[test]
    fn tcp_таблица_отказывает_после_трёх_четвертей_слотов_и_обновляет_известные_потоки() {
        let mut sessions =
            TcpSessions::try_with_capacity(R2oFlowCapacity::from_requested(64).unwrap()).unwrap();
        let start = Instant::now();
        for index in 0..48_u16 {
            let packet = ipv4_tcp_packet(
                ([10, 0, (index >> 8) as u8, index as u8], 1000 + index),
                ([203, 0, 113, 8], 443),
                0x10,
                64,
                u32::from(index),
                &[],
            );
            assert!(sessions.track_packet(&packet, start).is_some());
        }

        let refused = ipv4_tcp_packet(
            ([10, 1, 0, 1], 50000),
            ([203, 0, 113, 8], 443),
            0x10,
            64,
            0,
            &[],
        );
        assert!(sessions.track_packet(&refused, start).is_none());
        let known = ipv4_tcp_packet(
            ([10, 0, 0, 0], 1000),
            ([203, 0, 113, 8], 443),
            0x10,
            64,
            0,
            &[],
        );
        assert!(sessions.track_packet(&known, start).is_some());
        assert_eq!(sessions.len(), 48);
    }

    #[test]
    fn full_tcp_table_passes_packet_without_plan_like_c() {
        // C `session_packet`: `r2o_track_get` == NULL — «таблица потоков
        // полна», и план не применяется. Rust не должен исполнять план без
        // записи потока: иначе один и тот же план применится повторно.
        let capacity = R2oFlowCapacity::from_requested(16).unwrap();
        assert_eq!(capacity.limit(), 12);
        let mut sessions = TcpSessions::try_with_capacity(capacity).unwrap();
        let server = ([198, 51, 100, 20], 443);
        for port in 41_000..41_000 + capacity.limit() as u16 {
            let syn = ipv4_tcp_packet(([192, 0, 2, 10], port), server, 0x02, 64, 1000, &[]);
            assert!(sessions.track_packet(&syn, Instant::now()).is_some());
        }
        let hello = ipv4_tcp_packet(
            ([192, 0, 2, 10], 41_000 + capacity.limit() as u16),
            server,
            0x18,
            64,
            1001,
            &client_hello(),
        );
        assert_eq!(
            decide_with_session(&mut sessions, &tcp_fake_plan(), &hello),
            PacketDecision::Accept
        );
        assert_eq!(sessions.r2o_tcp_flow_refusals(), 1);
    }

    #[test]
    fn tcp_table_capacity_differential() {
        let capacity64 = R2oFlowCapacity::from_requested(64).unwrap();
        let capacity65 = R2oFlowCapacity::from_requested(65).unwrap();
        let mut sessions = TcpSessions::try_with_capacity(capacity64).unwrap();
        let start = Instant::now();

        for index in 1..=48_u16 {
            let packet = ipv4_tcp_packet(
                ([10, 0, 0, index as u8], 10_000 + index),
                ([203, 0, 113, 8], 443),
                0x10,
                64,
                u32::from(index),
                &[],
            );
            assert!(sessions.track_packet(&packet, start).is_some());
        }

        let refused_a = ipv4_tcp_packet(
            ([10, 0, 0, 49], 10_049),
            ([203, 0, 113, 8], 443),
            0x10,
            64,
            49,
            &[],
        );
        let refused_b = ipv4_tcp_packet(
            ([10, 0, 0, 50], 10_050),
            ([203, 0, 113, 8], 443),
            0x10,
            64,
            50,
            &[],
        );
        assert!(
            sessions
                .track_packet(&refused_a, start + Duration::from_nanos(100))
                .is_none()
        );
        assert!(
            sessions
                .track_packet(&refused_b, start + Duration::from_nanos(101))
                .is_none()
        );

        let reverse_known = ipv4_tcp_packet(
            ([203, 0, 113, 8], 443),
            ([10, 0, 0, 1], 10_001),
            0x10,
            64,
            1,
            &[],
        );
        assert!(
            sessions
                .track_packet(&reverse_known, start + Duration::from_nanos(202))
                .is_some()
        );

        let refusals_at_limit = sessions.r2o_tcp_flow_refusals();
        let count_at_limit = sessions.len();
        let duplicate_packet = ipv4_tcp_packet(
            ([10, 0, 0, 1], 10_001),
            ([203, 0, 113, 8], 443),
            0x10,
            64,
            1,
            &[],
        );
        assert!(
            sessions
                .track_packet(&duplicate_packet, start + Duration::from_nanos(203))
                .is_some()
        );
        let count_after_duplicate = sessions.len();
        for index in [1_u16, 24, 48] {
            let packet = ipv4_tcp_packet(
                ([10, 0, 0, index as u8], 10_000 + index),
                ([203, 0, 113, 8], 443),
                0x10,
                64,
                u32::from(index),
                &[],
            );
            let key = TcpFlowKey::from_packet(&packet).unwrap();
            sessions.flows.remove(&key).expect("remove head/mid/tail");
        }
        let walked = sessions.len();
        let expired = sessions.expire(
            start + Duration::from_nanos(60_202),
            Duration::from_nanos(60_000),
        );
        let count_after_expiry = sessions.len();
        let accepted_after_expiry = sessions
            .track_packet(&refused_a, start + Duration::from_nanos(60_203))
            .is_some();
        let refusals_after_expiry = sessions.r2o_tcp_flow_refusals();
        let count_after_reuse = sessions.len();

        assert_eq!(refusals_at_limit, 2);
        assert_eq!(count_at_limit, 48);
        assert_eq!(count_after_duplicate, 48);
        assert_eq!(walked, 45);
        assert_eq!(expired, 45);
        assert_eq!(count_after_expiry, 0);
        assert!(accepted_after_expiry);
        assert_eq!(refusals_after_expiry, 2);
        assert_eq!(count_after_reuse, 1);

        if let Ok(path) = std::env::var("R2O_TCP_TABLE_DIFF_OUTPUT") {
            let output = format!(
                "request64_slots={}_limit={}_inserted=48_refused=2_reverse_hit=1_count={count_at_limit}_refusals={refusals_at_limit}\nrequest65_slots={}_limit={}\nduplicate_count={count_after_duplicate}_remove_count={walked}_walk={walked}\nexpired={expired}_remaining={count_after_expiry}_accepted_after_expiry={}_refusals={refusals_after_expiry}_count={count_after_reuse}\n",
                sessions.r2o_tcp_flow_capacity(),
                capacity64.limit(),
                capacity65.slots(),
                capacity65.limit(),
                u8::from(accepted_after_expiry),
            );
            std::fs::write(path, output).unwrap();
        }
    }

    #[test]
    fn note_tcp_hello_skips_probe_and_records_ack_like_c() {
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let start = Instant::now();
        let syn = ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]);
        let hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello_with_sni());

        // C `note_tcp_hello`: probe не увеличивает счётчик, но ACK пишется.
        let mut sessions = TcpSessions::default();
        sessions.track_packet_mode(&syn, start, false);
        sessions.track_packet_mode(&hello, start + Duration::from_millis(1), true);
        assert_eq!(sessions.r2o_tcp_hello_flows(), 0);
        let key = TcpFlowKey::from_packet(&hello).unwrap();
        assert!(sessions.flows[&key].hello_ack.is_some());

        // Обычный hello считается один раз.
        let mut sessions = TcpSessions::default();
        sessions.track_packet_mode(&syn, start, false);
        sessions.track_packet_mode(&hello, start + Duration::from_millis(1), false);
        assert_eq!(sessions.r2o_tcp_hello_flows(), 1);
    }

    #[test]
    fn track_expire_matches_c_idle_boundary_and_clock_regression() {
        let mut sessions = TcpSessions::default();
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        assert!(
            sessions
                .track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start)
                .is_some()
        );
        // C `now >= last`: часы назад не дают истечь.
        assert_eq!(
            sessions.expire(start - Duration::from_secs(1), Duration::from_secs(5)),
            0
        );
        assert_eq!(sessions.len(), 1);
        // Ровно на границе idle поток истекает.
        assert_eq!(
            sessions.expire(start + Duration::from_secs(5), Duration::from_secs(5)),
            1
        );
        assert_eq!(sessions.len(), 0);
    }

    #[test]
    fn tcp_журнал_повышает_уровень_обмена_при_tls_application_data() {
        let mut sessions = TcpSessions::default();
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
            start + Duration::from_millis(50),
        );
        sessions.track_packet(
            &ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello()),
            start + Duration::from_millis(100),
        );

        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x10, 124, 900, &[]),
            start + Duration::from_millis(125),
        );
        assert!(sessions.take_tcp_exchange_events().is_empty());

        let mut handshake_record = vec![0x16, 0x03, 0x03, 0, 42, 2, 0, 0, 38];
        handshake_record.extend_from_slice(&[0; 38]);
        assert!(r2o_core::tls::parse(&handshake_record).is_server_hello);
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x18, 124, 900, &handshake_record),
            start + Duration::from_millis(150),
        );
        let first = sessions.take_tcp_exchange_events();
        assert_eq!(first.len(), 1);
        assert_eq!(sessions.session_exchanges(), 1);
        assert_eq!(first[0].code, 0x16);
        assert_eq!(first[0].num, 47);
        assert_eq!(first[0].tos, 0x04);
        assert!(first[0].server_hello);
        assert_eq!(first[0].planned, 2);

        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x18, 124, 900, &handshake_record),
            start + Duration::from_millis(200),
        );
        assert!(sessions.take_tcp_exchange_events().is_empty());

        let application_data = [0x17, 0x03, 0x03, 0, 1, 0];
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x18, 124, 947, &application_data),
            start + Duration::from_millis(250),
        );
        let second = sessions.take_tcp_exchange_events();
        assert_eq!(second.len(), 1);
        assert_eq!(sessions.session_exchanges(), 2);
        assert_eq!(second[0].code, 0x16);
        assert_eq!(second[0].num, 100);
        assert_eq!(second[0].tos, 0x0c);
        assert_eq!(second[0].planned, 2);

        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x18, 124, 953, &application_data),
            start + Duration::from_millis(300),
        );
        assert!(sessions.take_tcp_exchange_events().is_empty());
    }

    #[test]
    fn tcp_журналирует_application_data_как_первый_ответ_один_раз() {
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = r2o_tcp_hello_flow(start, client, server);
        let application_data = [0x17, 0x03, 0x03, 0, 1, 0];

        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x18, 124, 900, &application_data),
            start + Duration::from_millis(150),
        );
        let events = sessions.take_tcp_exchange_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].code, 0x17);
        assert_eq!(events[0].num, 6);
        assert_eq!(events[0].tos, 0x08);
        assert!(!events[0].server_hello);
        assert_eq!(events[0].planned, 2);

        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x18, 124, 906, &application_data),
            start + Duration::from_millis(200),
        );
        assert!(sessions.take_tcp_exchange_events().is_empty());
    }

    #[test]
    fn tcp_журнал_отмечает_план_только_после_подтверждённого_applied() {
        let mut sessions = TcpSessions::default();
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
        sessions.track_packet(
            &ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello()),
            start + Duration::from_millis(50),
        );
        let key = sessions.flows.keys().next().unwrap().wire_key();
        sessions.mark_plan_done(&key);
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x18, 124, 900, &[0x16, 0x03, 0x03, 0, 1, 1]),
            start + Duration::from_millis(100),
        );
        let events = sessions.take_tcp_exchange_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].planned, 1);
    }

    #[test]
    #[ignore]
    fn tcp_watch_trace() {
        // Перебрать все сочетания состояния наблюдения за TCP:
        // 0 — нет SNI, 1 — нет payload, 2 — suspected, 3 — probe,
        // 4 — pending_fin, 5 — tcp_watch_off.
        for mask in 0_u32..64 {
            let mut session = TcpSession::new(
                TcpEndpoint {
                    address: r2o_core::addr::Address::parse("192.0.2.1").unwrap(),
                    port: 40_000,
                },
                true,
                None,
                Instant::now(),
            );
            session
                .flags
                .set(TcpSessionFlags::HELLO_HAS_SNI, mask & 1 == 0);
            session
                .flags
                .set(TcpSessionFlags::RESPONSE_PAYLOAD, mask & 2 == 0);
            session
                .flags
                .set(TcpSessionFlags::SUSPECT_COUNTED, mask & 4 != 0);
            session
                .flags
                .set(TcpSessionFlags::CONTROLLER_PROBE, mask & 8 != 0);
            session.pending_fin_at = (mask & 16 != 0).then(Instant::now);
            session
                .flags
                .set(TcpSessionFlags::STALL_WATCH_OFF, mask & 32 != 0);
            println!("case={mask} rc={}", u8::from(session.r2o_tcp_watch()));
        }
    }

    #[test]
    #[ignore]
    fn tcp_no_plan_trace() {
        use crate::flow_journal::{R2O_JOURNAL_REFUSE_NONE, R2oFlowJournal};

        fn hex16(bytes: &[u8; 16]) -> String {
            let mut text = String::new();
            for byte in bytes {
                text.push_str(&format!("{byte:02x}"));
            }
            text
        }
        fn hello_packet(client: ([u8; 4], u16), server: ([u8; 4], u16), sequence: u32) -> Vec<u8> {
            ipv4_tcp_packet(client, server, 0x18, 64, sequence, &client_hello_with_sni())
        }
        fn open_flow(
            sessions: &mut TcpSessions,
            start: Instant,
            client: ([u8; 4], u16),
            server: ([u8; 4], u16),
            syn_sequence: u32,
            server_sequence: u32,
        ) {
            sessions.track_packet(
                &ipv4_tcp_packet(client, server, 0x02, 64, syn_sequence, &[]),
                start,
            );
            sessions.track_packet(
                &ipv4_tcp_packet(server, client, 0x12, 124, server_sequence, &[]),
                start + Duration::from_millis(50),
            );
        }
        fn report(name: &str, journal: &R2oFlowJournal, shape: Option<u8>, before: usize) {
            let after = journal.count();
            print!("{name} refusals={after}");
            if after > before {
                let refused = journal.get(after - 1);
                print!(
                    " code={} plan={} trial={} note={}",
                    refused.map_or(255, |entry| entry.code),
                    refused.map_or_else(String::new, |entry| hex16(&entry.plan_id)),
                    refused.map_or_else(String::new, |entry| hex16(&entry.trial_id)),
                    refused.and_then(|entry| entry.note).unwrap_or("-")
                );
                if let Some(shape) = shape {
                    print!(" shape={shape}");
                }
            }
            println!(" new={}", u8::from(after > before));
        }
        fn note() -> &'static str {
            super::r2o_tcp_no_plan_note(None, false, true).unwrap()
        }
        fn record(
            journal: &mut R2oFlowJournal,
            at_ns: u64,
            key: [u8; KEY_LEN],
            note: &'static str,
        ) {
            journal.record_plan_refused_note(
                at_ns,
                key,
                R2O_JOURNAL_REFUSE_NONE,
                [0; 16],
                [0; 16],
                0,
                0,
                None,
                note,
            );
        }

        let mut sessions = TcpSessions::default();
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        open_flow(&mut sessions, start, client, server, 700, 900);
        let hello = hello_packet(client, server, 701);
        sessions.track_packet(&hello, start + Duration::from_millis(100));

        let plans = crate::control::NamePlans::with_capacity(16);
        let mut journal = R2oFlowJournal::with_capacity(16).unwrap();
        let shape = plans.r2o_observed_tcp_shape(&hello, false);
        if shape.is_some() && sessions.r2o_mark_no_plan_refusal(&hello) {
            let key = TcpFlowKey::from_packet(&hello).unwrap().wire_key();
            record(&mut journal, 1, key, note());
        }
        report("T1 first", &journal, shape, 0);

        let repeat = plans.r2o_observed_tcp_shape(&hello, false);
        assert!(
            !sessions.r2o_mark_no_plan_refusal(&hello),
            "повтор hello не даёт второго отказа"
        );
        report("T2 repeat", &journal, repeat, 1);

        let data = ipv4_tcp_packet(client, server, 0x18, 64, 702, b"x");
        let after_data = plans.r2o_observed_tcp_shape(&data, false);
        assert!(
            !sessions.r2o_mark_no_plan_refusal(&data),
            "данные не дают отказа"
        );
        report("T3 data", &journal, after_data, 1);

        let other_client = ([192, 0, 2, 10], 41001);
        open_flow(&mut sessions, start, other_client, server, 1700, 1900);
        let other_hello = hello_packet(other_client, server, 1701);
        sessions.track_packet(&other_hello, start + Duration::from_millis(200));
        let other_shape = plans.r2o_observed_tcp_shape(&other_hello, false);
        if other_shape.is_some() && sessions.r2o_mark_no_plan_refusal(&other_hello) {
            let key = TcpFlowKey::from_packet(&other_hello).unwrap().wire_key();
            record(&mut journal, 2, key, note());
        }
        report("T4 new-flow", &journal, other_shape, 1);
    }

    #[test]
    #[ignore]
    fn ct_tcp_flow_trace() {
        fn setup() -> (TcpSessions, super::R2oTcpStallProbe, Instant) {
            let start = Instant::now();
            let mut sessions =
                TcpSessions::try_with_capacity(R2oFlowCapacity::from_requested(64).unwrap())
                    .unwrap();
            let client = ([192, 0, 2, 10], 40000);
            let server = ([198, 51, 100, 20], 443);
            sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
            sessions.track_packet(
                &ipv4_tcp_packet(server, client, 0x12, 64, 900, &[]),
                start + Duration::from_millis(50),
            );
            sessions.track_packet(
                &ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello_with_sni()),
                start + Duration::from_millis(100),
            );
            let server_hello = {
                let mut record = vec![0x16, 0x03, 0x03, 0x00, 0x2a, 2, 0, 0, 38, 0x03, 0x03];
                record.extend([0; 32]);
                record.extend_from_slice(&[0, 0x13, 1, 0]);
                record
            };
            sessions.track_packet(
                &ipv4_tcp_packet(server, client, 0x18, 64, 900, &server_hello),
                start + Duration::from_millis(200),
            );
            let probe = sessions.tcp_stall_candidates().pop().unwrap();
            (sessions, probe, start)
        }
        fn step(
            name: &str,
            sessions: &mut TcpSessions,
            key: &super::R2oTcpStallProbe,
            now: Instant,
            info: R2oConntrackInfo,
            suspicions: &mut u64,
        ) {
            let event = sessions.update_tcp_stall(now, key, info);
            let told = u8::from(event.is_some());
            let mut est = 0;
            let mut server_hello = "-".to_owned();
            let mut planned = "-".to_owned();
            if let Some(event) = event {
                est = event.estimated_packets;
                server_hello = u8::from(event.server_hello).to_string();
                planned = if event.planned { "1" } else { "2" }.to_owned();
                sessions.mark_tcp_stall(&event.key);
                if sessions.r2o_note_suspect(&event.key) {
                    *suspicions += 1;
                }
            }
            println!(
                "{name} told={told} suspicions={suspicions} est={est} server_hello={server_hello} planned={planned}"
            );
        }
        let info = |orig: u64, reply: u64, state: Option<u8>| R2oConntrackInfo {
            original_packets: orig,
            reply_packets: reply,
            tcp_state: state,
        };

        let (mut sessions, key, start) = setup();
        println!(
            "H setup hellos={} with_sni={} hello_flows={}",
            sessions.r2o_tcp_hello_flows(),
            sessions.r2o_tcp_hellos_with_sni(),
            sessions.r2o_tcp_hello_flows()
        );
        let mut suspicions = 0;
        step(
            "A state-unknown",
            &mut sessions,
            &key,
            start + Duration::from_secs(2),
            info(10, 25, None),
            &mut suspicions,
        );

        let (mut sessions, key, start) = setup();
        let mut suspicions = 0;
        step(
            "B syn-sent",
            &mut sessions,
            &key,
            start + Duration::from_secs(2),
            info(10, 25, Some(1)),
            &mut suspicions,
        );
        step(
            "B2 after-off",
            &mut sessions,
            &key,
            start + Duration::from_secs(5),
            info(13, 25, Some(3)),
            &mut suspicions,
        );

        let (mut sessions, key, start) = setup();
        let mut suspicions = 0;
        step(
            "C baseline",
            &mut sessions,
            &key,
            start + Duration::from_secs(2),
            info(10, 25, Some(3)),
            &mut suspicions,
        );
        step(
            "C orig-1",
            &mut sessions,
            &key,
            start + Duration::from_secs(4),
            info(11, 25, Some(3)),
            &mut suspicions,
        );
        step(
            "C rto-1",
            &mut sessions,
            &key,
            start + Duration::from_millis(3900),
            info(13, 25, Some(3)),
            &mut suspicions,
        );
        step(
            "C event",
            &mut sessions,
            &key,
            start + Duration::from_millis(4100),
            info(16, 25, Some(3)),
            &mut suspicions,
        );
        step(
            "C repeat",
            &mut sessions,
            &key,
            start + Duration::from_secs(5),
            info(19, 25, Some(3)),
            &mut suspicions,
        );

        let (mut sessions, key, start) = setup();
        let mut suspicions = 0;
        step(
            "D over-band",
            &mut sessions,
            &key,
            start + Duration::from_secs(2),
            info(10, 100, Some(3)),
            &mut suspicions,
        );
        step(
            "D after-off",
            &mut sessions,
            &key,
            start + Duration::from_secs(5),
            info(13, 100, Some(3)),
            &mut suspicions,
        );

        let (mut sessions, key, start) = setup();
        let mut suspicions = 0;
        step(
            "E baseline",
            &mut sessions,
            &key,
            start + Duration::from_secs(2),
            info(10, 1, Some(3)),
            &mut suspicions,
        );
        step(
            "E unseen-0",
            &mut sessions,
            &key,
            start + Duration::from_secs(5),
            info(13, 1, Some(3)),
            &mut suspicions,
        );

        let (mut sessions, key, start) = setup();
        sessions.set_tcp_stall_budgets(&[25, 60]).unwrap();
        let mut suspicions = 0;
        step(
            "F baseline",
            &mut sessions,
            &key,
            start + Duration::from_secs(2),
            info(10, 62, Some(3)),
            &mut suspicions,
        );
        step(
            "F rto",
            &mut sessions,
            &key,
            start + Duration::from_secs(3),
            info(13, 62, Some(3)),
            &mut suspicions,
        );
        step(
            "F event",
            &mut sessions,
            &key,
            start + Duration::from_secs(5),
            info(16, 62, Some(3)),
            &mut suspicions,
        );

        let (mut sessions, key, start) = setup();
        let mut suspicions = 0;
        step(
            "G baseline",
            &mut sessions,
            &key,
            start + Duration::from_secs(2),
            info(10, 25, Some(3)),
            &mut suspicions,
        );
        step(
            "G orig-less",
            &mut sessions,
            &key,
            start + Duration::from_secs(5),
            info(9, 25, Some(3)),
            &mut suspicions,
        );
        step(
            "G orig-2",
            &mut sessions,
            &key,
            start + Duration::from_secs(6),
            info(12, 25, Some(3)),
            &mut suspicions,
        );
    }

    #[test]
    fn tcp_no_plan_note_повторяет_ворота_c() {
        let plan = Plan::default();
        assert_eq!(
            super::r2o_tcp_no_plan_note(None, false, true),
            Some("плана для этой цели нет")
        );
        assert_eq!(super::r2o_tcp_no_plan_note(None, false, false), None);
        assert_eq!(super::r2o_tcp_no_plan_note(None, true, true), None);
        assert_eq!(super::r2o_tcp_no_plan_note(Some(&plan), false, true), None);
    }

    #[test]
    fn r2o_отказ_без_плана_пишется_один_раз_на_поток() {
        let start = Instant::now();
        let mut sessions = TcpSessions::default();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
        let hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello_with_sni());
        sessions.track_packet(&hello, start + Duration::from_millis(100));
        assert!(sessions.r2o_mark_no_plan_refusal(&hello));
        assert!(
            !sessions.r2o_mark_no_plan_refusal(&hello),
            "повтор hello не даёт второго отказа"
        );
        let data = ipv4_tcp_packet(client, server, 0x18, 64, 702, b"x");
        assert!(!sessions.r2o_mark_no_plan_refusal(&data));
        let other = ([192, 0, 2, 10], 41001);
        sessions.track_packet(&ipv4_tcp_packet(other, server, 0x02, 64, 900, &[]), start);
        let other_hello = ipv4_tcp_packet(other, server, 0x18, 64, 901, &client_hello_with_sni());
        sessions.track_packet(&other_hello, start + Duration::from_millis(200));
        assert!(
            sessions.r2o_mark_no_plan_refusal(&other_hello),
            "новый поток — новый отказ"
        );
    }

    #[test]
    fn udp_no_plan_note_повторяет_ворота_c() {
        let plan = Plan::default();
        assert_eq!(
            super::r2o_udp_no_plan_note(None, false, true),
            Some("плана для этой цели нет")
        );
        assert_eq!(super::r2o_udp_no_plan_note(None, false, false), None);
        assert_eq!(super::r2o_udp_no_plan_note(None, true, true), None);
        assert_eq!(super::r2o_udp_no_plan_note(Some(&plan), false, true), None);
    }

    #[test]
    fn tcp_stall_watch_повторяет_набор_c() {
        // C `tcp_watch`: guards и reverse_rst не исключают поток; pending_fin,
        // уже учтённое подозрение и probe — исключают.
        let start = Instant::now();
        let mut sessions = TcpSessions::default();
        let client = ([192, 0, 2, 10], 41001);
        let server = ([198, 51, 100, 20], 443);
        sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
            start + Duration::from_millis(50),
        );
        sessions.track_packet(
            &ipv4_tcp_packet(
                client,
                server,
                0x18,
                64,
                701,
                &client_hello_with_sni_and_large_extension(),
            ),
            start + Duration::from_millis(100),
        );
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x18, 124, 900, &[1, 2, 3]),
            start + Duration::from_millis(200),
        );
        assert_eq!(sessions.tcp_stall_candidates().len(), 1);
        let key =
            TcpFlowKey::from_packet(&ipv4_tcp_packet(client, server, 0x18, 64, 701, &[])).unwrap();
        {
            let session = sessions.flows.get_mut(&key).unwrap();
            session.guards = 1;
            session.flags.insert(TcpSessionFlags::REVERSE_RST);
        }
        assert_eq!(
            sessions.tcp_stall_candidates().len(),
            1,
            "guards/reverse_rst не исключают поток, как C"
        );
        sessions.flows.get_mut(&key).unwrap().pending_fin_at = Some(start);
        assert!(sessions.tcp_stall_candidates().is_empty(), "pending_fin");
        sessions.flows.get_mut(&key).unwrap().pending_fin_at = None;
        sessions
            .flows
            .get_mut(&key)
            .unwrap()
            .flags
            .insert(TcpSessionFlags::SUSPECT_COUNTED);
        assert!(sessions.tcp_stall_candidates().is_empty(), "suspected");
        sessions
            .flows
            .get_mut(&key)
            .unwrap()
            .flags
            .remove(TcpSessionFlags::SUSPECT_COUNTED);
        sessions
            .flows
            .get_mut(&key)
            .unwrap()
            .flags
            .insert(TcpSessionFlags::CONTROLLER_PROBE);
        assert!(sessions.tcp_stall_candidates().is_empty(), "probe");
        sessions
            .flows
            .get_mut(&key)
            .unwrap()
            .flags
            .remove(TcpSessionFlags::CONTROLLER_PROBE);
        sessions
            .flows
            .get_mut(&key)
            .unwrap()
            .flags
            .insert(TcpSessionFlags::STALL_WATCH_OFF);
        assert!(sessions.tcp_stall_candidates().is_empty(), "tcp_watch_off");
    }

    #[test]
    fn r2o_tcp_silence_uses_rtt_and_requires_visible_reverse_traffic() {
        let mut sessions = TcpSessions::default();
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
        sessions.track_packet(
            &ipv4_tcp_with_ack(server, client, 0x12, 124, 900, 701, &[]),
            start + Duration::from_millis(50),
        );
        sessions.track_packet(
            &ipv4_tcp_with_ack(client, server, 0x18, 64, 701, 901, &client_hello()),
            start + Duration::from_millis(100),
        );
        sessions.track_packet(
            &ipv4_tcp_with_ack(server, client, 0x10, 124, 901, 701, &[]),
            start + Duration::from_millis(200),
        );
        let key = sessions.flows.keys().next().unwrap().wire_key();
        sessions.mark_plan_done(&key);

        let deadline = start + Duration::from_millis(1100);
        assert!(sessions.sweep_silent(deadline, false).is_empty());
        let events = sessions.sweep_silent(deadline, true);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].elapsed_ms, 1000);
        assert_eq!(events[0].key[37], 6);
        assert!(events[0].planned);
        assert!(
            sessions
                .sweep_silent(start + Duration::from_secs(10), true)
                .is_empty(),
            "the silent event must set its duplicate guard when observed"
        );
    }

    #[test]
    fn sweep_silent_обходит_все_потоки_как_sweep_one() {
        // C `sweep_one`: told += tcp_silence_observe по каждому TCP-потоку.
        let mut sessions = TcpSessions::default();
        let start = Instant::now();
        let server = ([198, 51, 100, 20], 443);
        for port in [41010_u16, 41011] {
            let client = ([192, 0, 2, 10], port);
            sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
            sessions.track_packet(
                &ipv4_tcp_with_ack(server, client, 0x12, 124, 900, 701, &[]),
                start + Duration::from_millis(50),
            );
            sessions.track_packet(
                &ipv4_tcp_with_ack(client, server, 0x18, 64, 701, 901, &client_hello()),
                start + Duration::from_millis(100),
            );
            sessions.track_packet(
                &ipv4_tcp_with_ack(server, client, 0x10, 124, 901, 701, &[]),
                start + Duration::from_millis(200),
            );
        }
        let deadline = start + Duration::from_millis(1100);
        assert!(sessions.sweep_silent(deadline, false).is_empty());
        let events = sessions.sweep_silent(deadline, true);
        assert_eq!(events.len(), 2, "оба потока дают по подозрению");
        assert!(sessions.sweep_silent(deadline, true).is_empty());
    }

    fn tcp_silence_packet(
        port: u16,
        reverse: bool,
        flags: u8,
        sequence: u32,
        acknowledgment: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let (source, destination, source_port, destination_port, ip_id) = if reverse {
            ([1, 2, 3, 4], [192, 168, 1, 67], 443, port, 0x2000_u16)
        } else {
            ([192, 168, 1, 67], [1, 2, 3, 4], port, 443, 0x1000_u16)
        };
        let mut packet = vec![0; 40 + payload.len()];
        packet[0] = 0x45;
        let total_len = packet.len() as u16;
        packet[2..4].copy_from_slice(&total_len.to_be_bytes());
        packet[4..6].copy_from_slice(&ip_id.to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet[24..28].copy_from_slice(&sequence.to_be_bytes());
        packet[28..32].copy_from_slice(&acknowledgment.to_be_bytes());
        packet[32] = 0x50;
        packet[33] = flags;
        packet[34..36].copy_from_slice(&64240_u16.to_be_bytes());
        packet[40..].copy_from_slice(payload);
        packet
    }

    fn tcp_silence_seed(
        sessions: &mut TcpSessions,
        port: u16,
        start: Instant,
        rtt: Duration,
        server_empty_ack: bool,
    ) -> (Instant, Vec<u8>) {
        sessions.track_packet(&tcp_silence_packet(port, false, 0x02, 999, 0, &[]), start);
        sessions.track_packet(
            &tcp_silence_packet(port, true, 0x12, 4999, 1000, &[]),
            start + rtt,
        );
        let hello = flow_unfit_client_hello();
        let hello_at = start + rtt + Duration::from_millis(10);
        sessions.track_packet(
            &tcp_silence_packet(port, false, 0x18, 1000, 5000, &hello),
            hello_at,
        );
        if server_empty_ack {
            sessions.track_packet(
                &tcp_silence_packet(port, true, 0x10, 5000, 1000 + hello.len() as u32, &[]),
                hello_at + Duration::from_millis(10),
            );
        }
        (hello_at, hello)
    }

    #[test]
    fn tcp_silence_shared_lifecycle_matches_current_r2o() {
        let mut sessions = TcpSessions::default();
        let start = Instant::now();
        let (hello_at, _) =
            tcp_silence_seed(&mut sessions, 45101, start, Duration::from_millis(20), true);
        let sweep_events = sessions.sweep_silent(hello_at + Duration::from_millis(1500), true);
        let sweep = sweep_events.len() == 1;
        let duplicate = sessions
            .sweep_silent(hello_at + Duration::from_secs(3), true)
            .is_empty();

        let mut sessions = TcpSessions::default();
        let start = Instant::now();
        let (hello_at, _) =
            tcp_silence_seed(&mut sessions, 45102, start, Duration::from_millis(20), true);
        let mut expiry_events = Vec::new();
        let expiry = sessions.expire_with_silent(
            hello_at + Duration::from_secs(120) + Duration::from_millis(100),
            Duration::from_secs(120),
            |event| expiry_events.push(event),
        ) == 1;
        let expiry_silent = expiry_events.len() == 1;

        let close_event = |port: u16, flags: u8, elapsed: Duration| {
            let start = Instant::now() - elapsed - Duration::from_millis(30);
            let mut sessions = TcpSessions::default();
            let (_, hello) =
                tcp_silence_seed(&mut sessions, port, start, Duration::from_millis(20), true);
            let decision = decide_with_session(
                &mut sessions,
                &Plan::default(),
                &tcp_silence_packet(port, false, flags, 1000 + hello.len() as u32, 5000, &[]),
            );
            assert_eq!(decision, PacketDecision::Accept);
            let events = sessions.take_tcp_silence_events();
            assert!(events.iter().all(|event| event.elapsed_ms > 0));
            !events.is_empty()
        };
        let fin_early = close_event(45110, 0x11, Duration::from_millis(500));
        let fin_late = close_event(45120, 0x11, Duration::from_millis(1500));
        let rst_early = close_event(45111, 0x14, Duration::from_millis(500));
        let rst_late = close_event(45121, 0x14, Duration::from_millis(1500));

        let mut sessions = TcpSessions::default();
        let start = Instant::now();
        let (hello_at, hello) = tcp_silence_seed(
            &mut sessions,
            45130,
            start,
            Duration::from_millis(200),
            false,
        );
        sessions.track_packet(
            &tcp_silence_packet(45130, false, 0x18, 1000, 5000, &hello),
            hello_at + Duration::from_millis(1100),
        );
        let retry_events = sessions.sweep_silent(hello_at + Duration::from_millis(1200), true);
        let retry = retry_events.len() == 1;
        let retry_silent = retry_events
            .first()
            .is_some_and(|event| event.elapsed_ms == 1200);

        let mut sessions = TcpSessions::default();
        let start = Instant::now();
        sessions.track_packet(&tcp_silence_packet(45140, false, 0x02, 999, 0, &[]), start);
        sessions.track_packet(
            &tcp_silence_packet(45140, true, 0x12, 4999, 1000, &[]),
            start + Duration::from_millis(20),
        );
        sessions.track_packet(
            &tcp_silence_packet(45141, false, 0x02, 999, 0, &[]),
            start + Duration::from_millis(30),
        );
        let hello = flow_unfit_client_hello();
        let hello_at = start + Duration::from_millis(40);
        sessions.track_packet(
            &tcp_silence_packet(45141, false, 0x18, 1000, 5000, &hello),
            hello_at,
        );
        let mut isolated_events = Vec::new();
        sessions.expire_with_silent(
            hello_at + Duration::from_secs(120) + Duration::from_millis(100),
            Duration::from_secs(120),
            |event| isolated_events.push(event),
        );
        let isolated = isolated_events.is_empty();

        let output = format!(
            "sweep={} duplicate={} expiry={} expiry_silent={} fin_early={} fin_late={} rst_early={} rst_late={} retry={} retry_silent={} isolated={}\n",
            u8::from(sweep),
            u8::from(duplicate),
            u8::from(expiry),
            u8::from(expiry_silent),
            u8::from(fin_early),
            u8::from(fin_late),
            u8::from(rst_early),
            u8::from(rst_late),
            u8::from(retry),
            u8::from(retry_silent),
            u8::from(isolated),
        );
        assert_eq!(
            output,
            "sweep=1 duplicate=1 expiry=1 expiry_silent=1 fin_early=0 fin_late=1 rst_early=0 rst_late=1 retry=1 retry_silent=1 isolated=1\n"
        );
        if let Some(path) = std::env::var_os("R2O_TCP_SILENCE_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }

    #[test]
    fn tcp_истечение_не_заимствует_обратную_видимость_у_другого_потока() {
        let start = Instant::now();
        let mut sessions = TcpSessions::default();
        let witness_client = ([192, 0, 2, 10], 41000);
        let witness_server = ([198, 51, 100, 20], 443);
        sessions.track_packet(
            &ipv4_tcp_packet(witness_client, witness_server, 0x02, 64, 700, &[]),
            start,
        );
        sessions.track_packet(
            &ipv4_tcp_packet(witness_server, witness_client, 0x12, 124, 900, &[]),
            start + Duration::from_millis(50),
        );

        let client = ([192, 0, 2, 11], 41001);
        let server = ([198, 51, 100, 21], 443);
        sessions.track_packet(
            &ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]),
            start + Duration::from_millis(60),
        );
        sessions.track_packet(
            &ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello()),
            start + Duration::from_millis(100),
        );

        let mut events = Vec::new();
        let expired = sessions.expire_with_silent(
            start + Duration::from_secs(120) + Duration::from_millis(100),
            Duration::from_secs(120),
            |event| events.push(event),
        );
        assert_eq!(expired, 2);
        assert!(
            events.is_empty(),
            "reverse visibility from another flow must not qualify this ClientHello"
        );
    }

    #[test]
    fn tcp_истечение_использует_ранее_увиденный_обратный_путь() {
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let deadline = start + Duration::from_secs(120) + Duration::from_millis(100);

        let mut unseen = TcpSessions::default();
        unseen.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
        unseen.track_packet(
            &ipv4_tcp_with_ack(client, server, 0x18, 64, 701, 901, &client_hello()),
            start + Duration::from_millis(100),
        );
        let mut events = Vec::new();
        unseen.expire_with_silent(deadline, Duration::from_secs(120), |event| {
            events.push(event)
        });
        assert!(events.is_empty());

        let mut visible = TcpSessions::default();
        visible.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
        visible.track_packet(
            &ipv4_tcp_with_ack(server, client, 0x12, 124, 900, 701, &[]),
            start + Duration::from_millis(50),
        );
        visible.track_packet(
            &ipv4_tcp_with_ack(client, server, 0x18, 64, 701, 901, &client_hello()),
            start + Duration::from_millis(100),
        );
        let key = visible.flows.keys().next().unwrap().wire_key();
        visible.mark_plan_done(&key);
        visible.expire_with_silent(deadline, Duration::from_secs(120), |event| {
            events.push(event)
        });
        assert_eq!(events.len(), 1);
        assert!(events[0].planned);
    }

    #[test]
    fn r2o_tcp_silence_requires_a_recognized_clienthello() {
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
            start + Duration::from_millis(50),
        );
        assert!(
            sessions
                .sweep_silent(start + Duration::from_secs(10), true)
                .is_empty()
        );

        let malformed_hello = [0x16, 0x03, 0x03, 0x00, 0x40, 0x01, 0x00, 0x00, 0x40];
        sessions.track_packet(
            &ipv4_tcp_packet(client, server, 0x18, 64, 701, &malformed_hello),
            start + Duration::from_millis(100),
        );
        assert!(
            sessions
                .flows
                .values()
                .all(|session| session.hello_at.is_none())
        );
        assert!(
            sessions
                .sweep_silent(start + Duration::from_secs(10), true)
                .is_empty()
        );

        let mut events = Vec::new();
        sessions.expire_with_silent(
            start + Duration::from_secs(120) + Duration::from_millis(100),
            Duration::from_secs(120),
            |event| events.push(event),
        );
        assert!(events.is_empty());
    }

    #[test]
    fn tcp_истечение_не_сообщает_если_после_clienthello_была_полезная_нагрузка() {
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
            start + Duration::from_millis(50),
        );
        sessions.track_packet(
            &ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello()),
            start + Duration::from_millis(100),
        );
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x18, 124, 900, b"response"),
            start + Duration::from_millis(200),
        );

        let mut events = Vec::new();
        sessions.expire_with_silent(
            start + Duration::from_secs(120) + Duration::from_millis(200),
            Duration::from_secs(120),
            |event| events.push(event),
        );
        assert!(events.is_empty());
    }

    #[test]
    fn tcp_истечение_не_сообщает_при_одновременном_истечении_окна_fin() {
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
            start + Duration::from_millis(50),
        );
        sessions.track_packet(
            &ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello()),
            start + Duration::from_millis(100),
        );
        sessions
            .flows
            .values_mut()
            .find(|session| session.hello_at.is_some())
            .unwrap()
            .pending_fin_at = Some(start + Duration::from_millis(100));

        let mut events = Vec::new();
        sessions.expire_with_silent(
            start + Duration::from_secs(120) + Duration::from_millis(100),
            Duration::from_secs(120),
            |event| events.push(event),
        );
        assert!(events.is_empty());
    }

    #[test]
    fn r2o_tcp_silence_is_suppressed_by_server_payload_or_reset() {
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);

        let mut replied = r2o_tcp_hello_flow(start, client, server);
        replied.track_packet(
            &ipv4_tcp_packet(server, client, 0x18, 124, 900, b"response"),
            start + Duration::from_millis(250),
        );
        assert!(
            replied
                .sweep_silent(start + Duration::from_secs(5), true)
                .is_empty()
        );

        let mut reset = TcpSessions::default();
        reset.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
        reset.track_packet(
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
            start + Duration::from_millis(50),
        );
        reset.track_packet(
            &ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello()),
            start + Duration::from_millis(100),
        );
        reset.track_packet(
            &ipv4_tcp_packet(server, client, 0x14, 124, 900, &[]),
            start + Duration::from_millis(250),
        );
        assert!(
            reset
                .sweep_silent(start + Duration::from_secs(5), true)
                .is_empty()
        );
    }

    #[test]
    fn tcp_истечение_считает_пустой_ack_видимостью_но_не_ответом() {
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = r2o_tcp_hello_flow(start, client, server);
        let key = sessions.flows.keys().next().unwrap().wire_key();
        let mut events = Vec::new();

        assert_eq!(
            sessions.expire_with_silent(
                start + Duration::from_secs(120) + Duration::from_millis(200),
                Duration::from_secs(120),
                |event| events.push(event),
            ),
            1
        );
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].key, key);
        assert!(events[0].client_is_low);
        assert_eq!(events[0].elapsed_ms, 120_100);
    }

    #[test]
    fn r2o_tcp_silence_uses_one_client_hello_retransmission_before_deadline() {
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
        sessions.track_packet(
            &ipv4_tcp_with_ack(server, client, 0x12, 124, 900, 701, &[]),
            start + Duration::from_millis(50),
        );
        let hello = ipv4_tcp_with_ack(client, server, 0x18, 64, 701, 901, &client_hello());
        sessions.track_packet(&hello, start + Duration::from_millis(100));
        sessions.track_packet(&hello, start + Duration::from_millis(500));

        let events = sessions.sweep_silent(start + Duration::from_millis(700), true);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].elapsed_ms, 600);
    }

    #[test]
    fn r2o_tcp_silence_is_suppressed_after_repeat_suspicion() {
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
            start + Duration::from_millis(50),
        );
        let hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello());
        sessions.track_packet(&hello, start + Duration::from_millis(100));
        sessions.track_packet(&hello, start + Duration::from_millis(500));
        sessions.track_packet(&hello, start + Duration::from_millis(900));

        assert_eq!(sessions.take_tcp_repeat_events().len(), 1);
        assert!(
            sessions
                .sweep_silent(start + Duration::from_millis(1200), true)
                .is_empty()
        );
    }

    #[test]
    fn r2o_tcp_silence_survives_reset_after_an_empty_ack() {
        let start = Instant::now() - Duration::from_secs(5);
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = r2o_tcp_hello_flow(start, client, server);
        let rst = ipv4_tcp_packet(server, client, 0x14, 124, 900, &[]);

        assert_eq!(
            decide_with_session(&mut sessions, &Plan::default(), &rst),
            PacketDecision::Accept
        );
        let events = sessions.sweep_silent(Instant::now(), false);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].key[37], 6);
    }

    #[test]
    fn r2o_tcp_silence_is_reported_on_close_only_after_deadline() {
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let close_flags = [0x11, 0x14];
        let close_sequence = 701 + client_hello().len() as u32;

        for flags in close_flags {
            let mut early =
                r2o_tcp_hello_flow(Instant::now() - Duration::from_millis(400), client, server);
            let close = ipv4_tcp_packet(client, server, flags, 64, close_sequence, &[]);
            assert_eq!(
                decide_with_session(&mut early, &Plan::default(), &close),
                PacketDecision::Accept
            );
            assert!(early.sweep_silent(Instant::now(), false).is_empty());

            let mut late =
                r2o_tcp_hello_flow(Instant::now() - Duration::from_secs(5), client, server);
            assert_eq!(
                decide_with_session(&mut late, &Plan::default(), &close),
                PacketDecision::Accept
            );
            assert!(late.is_empty());
            let events = late.sweep_silent(Instant::now(), false);
            assert_eq!(events.len(), 1, "close flags={flags:#04x}");
            assert_eq!(events[0].key[37], 6);
        }
    }

    #[test]
    fn r2o_tcp_silence_without_measured_rtt_waits_two_seconds() {
        let mut sessions = TcpSessions::default();
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x10, 124, 900, &[]),
            start + Duration::from_millis(50),
        );
        sessions.track_packet(
            &ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello()),
            start + Duration::from_millis(100),
        );

        assert!(
            sessions
                .sweep_silent(start + Duration::from_millis(2099), true)
                .is_empty()
        );
        assert_eq!(
            sessions
                .sweep_silent(start + Duration::from_millis(2100), true)
                .len(),
            1
        );
    }

    #[test]
    fn tcp_повтор_fin_после_ответа_сохраняет_поток_и_создаёт_улику_один_раз() {
        let plan = Plan::default();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
        );
        let mut hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello());
        hello[28..32].copy_from_slice(&901_u32.to_be_bytes());
        decide_with_session(&mut sessions, &plan, &hello);
        let application_data = [0x17, 0x03, 0x03, 0, 1, 0];
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x18, 124, 900, &application_data),
        );

        let fin_sequence = 701 + client_hello().len() as u32;
        let fin = ipv4_tcp_packet(client, server, 0x11, 64, fin_sequence, &[]);
        assert_eq!(
            decide_with_session(&mut sessions, &plan, &fin),
            PacketDecision::Accept
        );
        assert_eq!(sessions.len(), 1);
        assert!(sessions.fin_retry_candidates().is_empty());

        assert_eq!(
            decide_with_session(&mut sessions, &plan, &fin),
            PacketDecision::Accept
        );
        let events = sessions.fin_retry_candidates();
        assert_eq!(events.len(), 1);
        assert!(events[0].client_is_low);
        assert!(!events[0].planned);
        assert_eq!(events[0].key[37], 6);
        assert_eq!(
            decide_with_session(&mut sessions, &plan, &fin),
            PacketDecision::Accept
        );
        assert_eq!(sessions.fin_retry_candidates().len(), 1);

        let key = events[0].key;
        sessions.mark_fin_retry(&key);
        assert!(sessions.fin_retry_candidates().is_empty());
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x11, 124, 906, &[]),
        );
        assert!(sessions.is_empty());
    }

    #[test]
    fn tcp_повтор_fin_после_окна_до_sweep_всё_ещё_подозрение_как_c() {
        // C `session_packet`: повтор FIN узнаётся по равенству
        // `pending_fin_seq`; окно `fin_retry_window` применяется только
        // sweep-ем при удалении потока, а не в самой проверке повтора.
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
            start + Duration::from_millis(50),
        );
        let mut hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello());
        hello[28..32].copy_from_slice(&901_u32.to_be_bytes());
        sessions.track_packet(&hello, start + Duration::from_millis(100));
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x18, 124, 900, &[0x17, 0x03, 0x03, 0, 1, 0]),
            start + Duration::from_millis(150),
        );
        let fin_sequence = 701 + client_hello().len() as u32;
        let fin = ipv4_tcp_packet(client, server, 0x11, 64, fin_sequence, &[]);
        sessions.track_packet(&fin, start + Duration::from_millis(200));
        sessions.track_packet(&fin, start + Duration::from_secs(10));

        assert_eq!(sessions.fin_retry_candidates().len(), 1);
    }

    #[test]
    fn tcp_повтор_fin_передаёт_признак_применённого_плана() {
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let start = Instant::now();
        let mut sessions = TcpSessions::default();
        sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
            start + Duration::from_millis(50),
        );
        let mut hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello());
        hello[28..32].copy_from_slice(&901_u32.to_be_bytes());
        sessions.track_packet(&hello, start + Duration::from_millis(100));
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x18, 124, 900, &[0x17, 0x03, 0x03, 0, 1, 0]),
            start + Duration::from_millis(150),
        );
        let key = sessions.flows.keys().next().unwrap().wire_key();
        sessions.mark_plan_done(&key);

        let fin_sequence = 701 + client_hello().len() as u32;
        let fin = ipv4_tcp_packet(client, server, 0x11, 64, fin_sequence, &[]);
        sessions.track_packet(&fin, start + Duration::from_millis(200));
        sessions.track_packet(&fin, start + Duration::from_millis(300));

        let events = sessions.fin_retry_candidates();
        assert_eq!(events.len(), 1);
        assert!(events[0].planned);
    }

    #[test]
    fn late_reset_carries_acknowledged_download_only_for_the_server() {
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let start = Instant::now();
        for server_reset in [true, false] {
            let mut sessions = TcpSessions::default();
            let hello = client_hello();
            let tx = 701 + hello.len() as u32;
            let mut reply = vec![0x16, 3, 3, 0, 42, 2, 0, 0, 38, 3, 3];
            reply.resize(47, 0);
            let mut data = vec![0x17, 3, 3, 0x03, 0xfb];
            data.resize(1024, 1);
            let mut send = |src, dst, flags, seq, ack, bytes: &[u8]| {
                let packet = ipv4_tcp_with_ack(src, dst, flags, 64, seq, ack, bytes);
                sessions.track_packet(&packet, start);
            };
            send(client, server, 0x02, 700, 0, &[]);
            send(server, client, 0x12, 900, 701, &[]);
            send(client, server, 0x18, 701, 901, &hello);
            send(server, client, 0x18, 901, tx, &reply);
            let mut rx = 901 + reply.len() as u32;
            for _ in 0..16 {
                send(client, server, 0x10, tx, rx, &[]);
                send(server, client, 0x18, rx, tx, &data);
                rx += data.len() as u32;
            }
            send(client, server, 0x18, tx, rx, b"ab");
            send(client, server, 0x18, tx, rx, b"ab");
            send(client, server, 0x18, tx + 2, rx, b"cd");
            if server_reset {
                send(server, client, 0x14, rx, tx + 4, &[]);
            } else {
                send(client, server, 0x14, tx + 4, rx, &[]);
            }
            let events = sessions.rst_after_app_candidates();
            assert_eq!(events.len(), 1);
            assert_eq!(
                events[0].progress,
                server_reset.then_some(r2o_core::control::TcpResetProgress {
                    sent: hello.len() as u32 + 4,
                    received: 16 * 1024 + 47,
                    unanswered: 2,
                })
            );
        }
    }

    #[test]
    fn tcp_rst_после_tls_app_data_создаёт_наблюдение_для_обоих_направлений() {
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let application_data = [0x17, 0x03, 0x03, 0, 1, 0];

        for (source, destination) in [(client, server), (server, client)] {
            let mut sessions = TcpSessions::default();
            sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
            sessions.track_packet(
                &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
                start + Duration::from_millis(50),
            );
            sessions.track_packet(
                &ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello()),
                start + Duration::from_millis(100),
            );
            sessions.track_packet(
                &ipv4_tcp_packet(server, client, 0x18, 124, 900, &application_data),
                start + Duration::from_millis(200),
            );
            sessions.track_packet(
                &ipv4_tcp_packet(source, destination, 0x14, 64, 1000, &[]),
                start + Duration::from_millis(300),
            );

            let events = sessions.rst_after_app_candidates();
            assert_eq!(events.len(), 1);
            assert!(events[0].client_is_low);
            assert_eq!(events[0].key[37], 6);
            assert!(!events[0].planned);
        }
    }

    #[test]
    fn tcp_полный_ech_capture_уточняет_форму_для_последующего_rst() {
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut client_hello = client_hello_with_sni();
        let supported_versions = [0, 43, 0, 3, 2, 3, 4];
        client_hello.extend_from_slice(&supported_versions);
        let extensions_len = u16::from_be_bytes([client_hello[50], client_hello[51]])
            .wrapping_add(supported_versions.len() as u16);
        client_hello[50..52].copy_from_slice(&extensions_len.to_be_bytes());
        let handshake_len =
            u32::from_be_bytes([0, client_hello[6], client_hello[7], client_hello[8]])
                + supported_versions.len() as u32;
        client_hello[6..9].copy_from_slice(&handshake_len.to_be_bytes()[1..]);
        let record_len = u16::from_be_bytes([client_hello[3], client_hello[4]])
            .wrapping_add(supported_versions.len() as u16);
        client_hello[3..5].copy_from_slice(&record_len.to_be_bytes());
        assert!(r2o_core::tls::parse(&client_hello).is_tls13);
        let mut sessions = TcpSessions::default();
        sessions.track_packet(
            &ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello),
            start,
        );
        assert_eq!(
            sessions.flows.values().next().unwrap().client_shape,
            r2o_core::control::SHAPE_MODERN,
        );

        let packet = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello);
        assert!(
            sessions.r2o_note_captured_client_shape(&packet, r2o_core::control::SHAPE_ECH_TCP,)
        );
        assert!(
            !sessions.r2o_note_captured_client_shape(&packet, r2o_core::control::SHAPE_LEGACY,)
        );

        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x04, 124, 900, &[]),
            start + Duration::from_millis(10),
        );
        let events = sessions.take_tcp_rst_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].client_shape, r2o_core::control::SHAPE_ECH_TCP);
    }

    #[test]
    fn tcp_rst_до_tls_app_data_не_создаёт_наблюдение_позднего_сброса() {
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
            start + Duration::from_millis(50),
        );
        sessions.track_packet(
            &ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello()),
            start + Duration::from_millis(100),
        );
        sessions.track_packet(
            &ipv4_tcp_packet(client, server, 0x14, 64, 1200, &[]),
            start + Duration::from_millis(200),
        );

        assert!(sessions.rst_after_app_candidates().is_empty());
    }

    #[test]
    fn tcp_подтверждение_после_server_hello_учитывает_все_видимые_байты() {
        let plan = tcp_guard_only_plan();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
        );
        let mut hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello());
        hello[28..32].copy_from_slice(&901_u32.to_be_bytes());
        decide_with_session(&mut sessions, &plan, &hello);

        let mut server_hello = vec![0x16, 0x03, 0x03, 0, 42, 2, 0, 0, 38];
        server_hello.extend_from_slice(&[0; 38]);
        assert!(r2o_core::tls::parse(&server_hello).is_server_hello);
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x18, 124, 900, &server_hello),
        );

        let fin_sequence = 701 + client_hello().len() as u32;
        let mut fin = ipv4_tcp_packet(client, server, 0x11, 64, fin_sequence, &[]);
        fin[28..32].copy_from_slice(&(901_u32 + server_hello.len() as u32 + 1).to_be_bytes());
        decide_with_session(&mut sessions, &plan, &fin);
        decide_with_session(&mut sessions, &plan, &fin);
        assert_eq!(sessions.fin_retry_candidates().len(), 1);

        let mut boundary = TcpSessions::default();
        decide_with_session(
            &mut boundary,
            &plan,
            &ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]),
        );
        decide_with_session(
            &mut boundary,
            &plan,
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
        );
        decide_with_session(&mut boundary, &plan, &hello);
        decide_with_session(
            &mut boundary,
            &plan,
            &ipv4_tcp_packet(server, client, 0x18, 124, 900, &server_hello),
        );
        let mut boundary_fin = ipv4_tcp_packet(client, server, 0x11, 64, fin_sequence, &[]);
        boundary_fin[28..32].copy_from_slice(&(901_u32 + server_hello.len() as u32).to_be_bytes());
        decide_with_session(&mut boundary, &plan, &boundary_fin);
        assert!(boundary.is_empty());
    }

    #[test]
    fn tcp_поток_после_fin_истекает_по_ограниченному_окну_повтора() {
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
            start + Duration::from_millis(50),
        );
        let mut hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello());
        hello[28..32].copy_from_slice(&901_u32.to_be_bytes());
        sessions.track_packet(&hello, start + Duration::from_millis(100));
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x18, 124, 900, &[0x17, 3, 3, 0, 1, 0]),
            start + Duration::from_millis(200),
        );
        let fin_sequence = 701 + client_hello().len() as u32;
        let tracked = sessions
            .track_packet(
                &ipv4_tcp_packet(client, server, 0x11, 64, fin_sequence, &[]),
                start + Duration::from_millis(300),
            )
            .unwrap();
        let key = tracked.key;
        assert!(tracked.keep_fin_session);

        assert_eq!(
            sessions.expire(
                start + Duration::from_millis(3299),
                Duration::from_secs(120),
            ),
            0
        );
        assert!(sessions.flows.contains_key(&key));
        assert_eq!(
            sessions.expire(
                start + Duration::from_millis(3300),
                Duration::from_secs(120),
            ),
            1
        );
        assert!(sessions.is_empty());
    }

    fn r2o_tcp_hello_flow(
        start: Instant,
        client: ([u8; 4], u16),
        server: ([u8; 4], u16),
    ) -> TcpSessions {
        let mut sessions = TcpSessions::default();
        sessions.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]), start);
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
            start + Duration::from_millis(50),
        );
        sessions.track_packet(
            &ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello()),
            start + Duration::from_millis(100),
        );
        sessions.track_packet(
            &ipv4_tcp_packet(server, client, 0x10, 124, 900, &[]),
            start + Duration::from_millis(200),
        );
        sessions
    }

    #[test]
    fn qsplit_replaces_only_quic_payload_and_recomputes_ipv4_udp_checksum() {
        let plan = qsplit_plan();
        let input = ipv4_udp(V1_INITIAL);
        let original = input.clone();
        let PacketDecision::Replace(output) = decide(&plan, &input) else {
            panic!("valid IPv4 QUIC Initial should be replaced");
        };
        let view = PacketView::parse(&output).unwrap();
        let payload = view.udp_payload_range(&output).unwrap();
        let expected = r2o_core::quic::initial_split_crypto(V1_INITIAL).unwrap();
        assert_eq!(&output[payload], expected);
        // IPv4-заголовок пересобран — IP ID исходный+1,
        // DF, DSCP=0, контрольная сумма заголовка посчитана.
        assert_eq!(output[1], 0);
        assert_eq!(
            &output[4..6],
            &u16::from_be_bytes([input[4], input[5]])
                .wrapping_add(1)
                .to_be_bytes()
        );
        assert_eq!(&output[6..8], &[0x40, 0x00]);
        assert_eq!(output[8], input[8]);
        assert_eq!(&output[12..20], &input[12..20]);
        assert_ipv4_checksum_valid(&output, 20);
        assert_eq!(&output[20..26], &input[20..26]);
        assert_ne!(&output[26..28], &input[26..28]);
        assert_udp_checksum_valid(&output);
        assert_eq!(input, original);
    }

    #[test]
    fn отказ_udp_исполнителя_сохраняет_идентификатор_плана() {
        let plan = udplen_refusal_plan();
        let decision = decide(&plan, &ipv4_udp(V1_INITIAL));

        assert_eq!(
            decision,
            PacketDecision::Refused {
                plan_id: [0x77; 16],
            }
        );
    }

    #[test]
    fn qsplit_recomputes_mandatory_ipv6_udp_checksum() {
        let plan = qsplit_plan();
        let input = ipv6_udp(V2_INITIAL);
        let PacketDecision::Replace(output) = decide(&plan, &input) else {
            panic!("valid IPv6 QUIC Initial should be replaced");
        };
        let view = PacketView::parse(&output).unwrap();
        let payload = view.udp_payload_range(&output).unwrap();
        assert_eq!(
            &output[payload],
            r2o_core::quic::initial_split_crypto(V2_INITIAL)
                .unwrap()
                .as_slice()
        );
        assert_udp_checksum_valid(&output);
    }

    #[test]
    fn ipv4_quic_ipfrag_emits_the_selected_fragment_shape_and_drops_original() {
        for shape in 1..=4 {
            let plan = quic_ipfrag_plan(shape);
            assert!(validate_runtime_plan(&plan).is_ok());
            let input = ipv4_udp(V1_INITIAL);
            let PacketDecision::Transmit { packets, fate } = decide(&plan, &input) else {
                panic!("аутентичный QUIC Initial должен стать набором IP-фрагментов");
            };
            assert_eq!(fate, OriginalFate::Drop);
            assert_eq!(packets.len(), if shape < 3 { 2 } else { 3 });
            assert!(
                packets
                    .iter()
                    .all(|packet| packet.kind == EmitKind::Payload && packet.delay_us == 0)
            );
            assert_eq!(
                decide(&plan, &ipv4_udp(b"ordinary UDP")),
                PacketDecision::Accept
            );
        }
    }

    #[test]
    fn ipv6_quic_ipfrag_emits_the_selected_fragment_shape_and_drops_original() {
        for shape in 1..=4 {
            let plan = quic_ipfrag_plan(shape);
            let input = ipv6_udp(V2_INITIAL);
            let PacketDecision::Transmit { packets, fate } = decide(&plan, &input) else {
                panic!("аутентичный QUIC Initial IPv6 должен дать IP-фрагменты");
            };
            assert_eq!(fate, OriginalFate::Drop);
            assert_eq!(packets.len(), if shape < 3 { 2 } else { 3 });
            assert!(packets.iter().all(|packet| packet.packet[6] == 44));
        }
    }

    #[test]
    fn qdeny_drops_structural_quic_initial_like_c() {
        let plan =
            Plan::parse(&plan_bytes(11, &[tlv(0x0002, &[17, 2]), tlv(0x0110, &[1])])).unwrap();
        assert!(validate_runtime_plan(&plan).is_ok());
        assert_eq!(decide(&plan, &ipv4_udp(V1_INITIAL)), PacketDecision::Drop);
        assert_eq!(
            decide(&plan, &ipv4_udp(b"ordinary UDP")),
            PacketDecision::Accept
        );

        // Битый тег
        // по-прежнему Initial, qdeny его снимает.
        let mut corrupted = V1_INITIAL.to_vec();
        corrupted[600] ^= 1;
        assert_eq!(decide(&plan, &ipv4_udp(&corrupted)), PacketDecision::Drop);

        let mut oversized_initial = V1_INITIAL.to_vec();
        oversized_initial.resize(R2O_QUIC_MAX_DGRAM + 1, 0);
        assert_eq!(
            decide(&plan, &ipv4_udp(&oversized_initial)),
            PacketDecision::Accept
        );
    }

    #[test]
    fn voice_plan_sends_udp_fake_for_discord_and_regular_stun_requests() {
        let plan = Plan::parse(&plan_bytes(
            1,
            &[
                tlv(0x0002, &[17, 3]),
                tlv(0x0010, &[0, 1, b'F', b'A', b'K', b'E']),
                tlv(0x0011, &[0, 1, 2, 0, 0, 0, 0, 0]),
                tlv(0x0101, &[0, 1, 0, 1, 1, 0, 0, 0, 0, 0]),
            ],
        ))
        .unwrap();
        assert!(validate_runtime_plan(&plan).is_ok());

        let mut stun = [0; 20];
        stun[..8].copy_from_slice(&[0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]);
        let mut input = ipv4_udp(&stun);
        input[22..24].copy_from_slice(&50004_u16.to_be_bytes());
        let PacketDecision::Transmit { packets, fate } = decide(&plan, &input) else {
            panic!("Discord voice Binding request should produce its configured fake");
        };
        assert_eq!(fate, OriginalFate::Drop);
        assert_eq!(packets.len(), 2);
        let fake = &packets[0].packet;
        let view = PacketView::parse(fake).unwrap();
        let payload = view.udp_payload_range(fake).unwrap();
        assert_eq!(&fake[payload], b"FAKE");
        assert_eq!(
            fake[8], 2,
            "configured poison TTL must reach the wire packet"
        );
        assert_eq!(&fake[20..24], &input[20..24]);
        assert_udp_checksum_valid(fake);
        let original = &packets[1].packet;
        let view = PacketView::parse(original).unwrap();
        let payload = view.udp_payload_range(original).unwrap();
        assert_eq!(&original[payload], &stun);
        assert_eq!(
            decide(&plan, &input),
            PacketDecision::Transmit {
                packets: packets.clone(),
                fate: OriginalFate::Drop,
            }
        );

        input[22..24].copy_from_slice(&3478_u16.to_be_bytes());
        assert!(matches!(
            decide(&plan, &input),
            PacketDecision::Transmit { .. }
        ));
        input[29] = 9;
        assert_eq!(decide(&plan, &input), PacketDecision::Accept);

        let mut input_v6 = ipv6_udp(&stun);
        input_v6[42..44].copy_from_slice(&50004_u16.to_be_bytes());
        let PacketDecision::Transmit { packets, .. } = decide(&plan, &input_v6) else {
            panic!("IPv6 Discord voice request should produce its configured fake");
        };
        let fake_v6 = &packets[0].packet;
        let view = PacketView::parse(fake_v6).unwrap();
        assert_eq!(view.family, 6);
        assert_eq!(fake_v6[7], 2);
        assert_udp_checksum_valid(fake_v6);
    }

    #[test]
    fn udplen_appends_zeroes_and_updates_ipv4_and_udp_lengths_and_checksums() {
        let plan = udplen_plan(7);
        assert!(validate_runtime_plan(&plan).is_ok());
        let input = ipv4_udp(V1_INITIAL);
        let original = input.clone();
        let PacketDecision::Replace(output) = decide(&plan, &input) else {
            panic!("udplen plan should replace the authenticated QUIC Initial");
        };
        let view = PacketView::parse(&output).unwrap();
        let payload = view.udp_payload_range(&output).unwrap();
        assert_eq!(&output[payload.clone()][..V1_INITIAL.len()], V1_INITIAL);
        assert_eq!(&output[payload][V1_INITIAL.len()..], &[0; 7]);
        assert_eq!(view.total_len, 20 + 8 + V1_INITIAL.len() + 7);
        assert_eq!(
            u16::from_be_bytes([output[2], output[3]]) as usize,
            output.len()
        );
        assert_eq!(
            u16::from_be_bytes([output[view.l4_offset + 4], output[view.l4_offset + 5]]) as usize,
            8 + V1_INITIAL.len() + 7
        );
        assert_ipv4_checksum_valid(&output, view.l4_offset);
        assert_udp_checksum_valid(&output);
        assert_eq!(input, original);
    }

    #[test]
    fn udplen_updates_ipv6_payload_length_and_mandatory_udp_checksum() {
        let plan = udplen_plan(3);
        let input = ipv6_udp(V1_INITIAL);
        let PacketDecision::Replace(output) = decide(&plan, &input) else {
            panic!("udplen plan should replace the authenticated QUIC Initial");
        };
        let view = PacketView::parse(&output).unwrap();
        let payload = view.udp_payload_range(&output).unwrap();
        assert_eq!(&output[payload.clone()][..V1_INITIAL.len()], V1_INITIAL);
        assert_eq!(&output[payload][V1_INITIAL.len()..], &[0; 3]);
        assert_eq!(
            usize::from(u16::from_be_bytes([output[4], output[5]])),
            output.len() - 40
        );
        assert_eq!(
            u16::from_be_bytes([output[view.l4_offset + 4], output[view.l4_offset + 5]]) as usize,
            8 + V1_INITIAL.len() + 3
        );
        assert_udp_checksum_valid(&output);
    }

    #[test]
    fn runtime_rejects_udplen_plans_that_need_multiple_raw_sends() {
        let fake = [0, 1, 0, 0, 1, 0, 0, 0, 0, 0];
        let plan = Plan::parse(&plan_bytes(
            9,
            &[
                tlv(0x0002, &[17, 2]),
                tlv(0x0010, &[0, 1, b'x']),
                tlv(0x0101, &fake),
                tlv(0x010e, &3_u16.to_be_bytes()),
            ],
        ))
        .unwrap();
        assert!(validate_runtime_plan(&plan).is_err());
        assert_eq!(decide(&plan, &ipv4_udp(b"payload")), PacketDecision::Accept);
    }

    #[test]
    fn r2o_безобидная_датаграмма_идёт_перед_quic_initial() {
        let plan = r2o_quic_clearance_plan();
        assert!(validate_runtime_plan(&plan).is_ok());

        let input = ipv4_udp(V1_INITIAL);
        let PacketDecision::Transmit { packets, fate } = decide(&plan, &input) else {
            panic!("QUIC clearance should send a benign datagram before the Initial");
        };
        assert_eq!(fate, OriginalFate::Drop);
        assert_eq!(packets.len(), 2);
        assert_eq!(packets[0].kind, EmitKind::Fake);
        assert_eq!(packets[1].kind, EmitKind::Payload);
        for (packet, expected) in [
            (&packets[0].packet, &[0; 16][..]),
            (&packets[1].packet, V1_INITIAL),
        ] {
            let view = PacketView::parse(packet).unwrap();
            let payload = view.udp_payload_range(packet).unwrap();
            assert_eq!(&packet[payload], expected);
            assert_udp_checksum_valid(packet);
        }

        assert_eq!(
            decide(&plan, &ipv4_udp(b"later QUIC datagram")),
            PacketDecision::Accept
        );
    }

    #[test]
    fn quic_fake_plans_allow_empty_poison_records_and_repeats() {
        for (repeats, payload_len) in [(1, 16), (6, 1200), (11, 620)] {
            let mut payload = vec![0, 1];
            payload.extend(vec![0; payload_len]);
            let plan = Plan::parse(&plan_bytes(
                1,
                &[
                    tlv(0x0002, &[17, 2]),
                    tlv(0x0010, &payload),
                    tlv(0x0011, &[0, 1, 0, 0, 0, 0, 0, 0]),
                    tlv(0x0101, &[0, 1, 0, 1, repeats, 0, 0, 0, 0, 0]),
                ],
            ))
            .unwrap();

            assert!(plan.r2o_is_quic_fake_probe());
            assert!(plan.r2o_is_quic_address_plan());
            assert!(validate_runtime_plan(&plan).is_ok());
            let PacketDecision::Transmit { packets, fate } = decide(&plan, &ipv4_udp(V1_INITIAL))
            else {
                panic!("R2O QUIC fake план должен отправить свои повторы");
            };
            // C: own_after_fakes → оригинал уходит своей посылкой, очередь
            // снимает копию, fate = DROP.
            assert_eq!(fate, OriginalFate::Drop);
            assert_eq!(packets.len(), usize::from(repeats) + 1);
            for packet in &packets[..usize::from(repeats)] {
                assert_eq!(packet.kind, EmitKind::Fake);
                assert_eq!(packet.delay_us, 0);
                let view = PacketView::parse(&packet.packet).unwrap();
                let range = view.udp_payload_range(&packet.packet).unwrap();
                let emitted = &packet.packet[range];
                assert_eq!(emitted.len(), payload_len);
                assert!(emitted.iter().all(|byte| *byte == 0));
                assert_udp_checksum_valid(&packet.packet);
            }
            let last = &packets[usize::from(repeats)];
            assert_eq!(last.kind, EmitKind::Payload);
            let view = PacketView::parse(&last.packet).unwrap();
            let range = view.udp_payload_range(&last.packet).unwrap();
            assert_eq!(&last.packet[range], V1_INITIAL);
            assert_eq!(
                decide(&plan, &ipv4_udp(b"ordinary UDP")),
                PacketDecision::Accept
            );
        }
    }

    #[test]
    fn r2o_quic_ttl_probe_emits_two_exact_fakes_with_ttl_three() {
        let plan = r2o_quic_ttl_probe_plan();
        assert!(plan.r2o_is_quic_ttl_probe());
        assert!(plan.r2o_is_quic_address_plan());
        assert!(validate_runtime_plan(&plan).is_ok());

        let input = ipv4_udp(V1_INITIAL);
        let PacketDecision::Transmit { packets, fate } = decide(&plan, &input) else {
            panic!("QUIC TTL-проба должна отправить две фальшивые датаграммы");
        };
        assert_eq!(fate, OriginalFate::Drop);
        assert_eq!(packets.len(), 3);
        for packet in &packets[..2] {
            assert_eq!(packet.kind, EmitKind::Fake);
            assert_eq!(packet.packet[8], 3);
            let view = PacketView::parse(&packet.packet).unwrap();
            let payload = view.udp_payload_range(&packet.packet).unwrap();
            assert_eq!(
                &packet.packet[payload],
                r2o_core::plan::R2O_QUIC_TTL_PROBE_PAYLOAD
            );
            assert_udp_checksum_valid(&packet.packet);
        }
        assert_eq!(packets[2].kind, EmitKind::Payload);
        assert_eq!(packets[2].packet[8], input[8]);

        assert_eq!(
            decide(&plan, &ipv4_udp("не QUIC Initial".as_bytes())),
            PacketDecision::Accept
        );
    }

    #[test]
    fn r2o_quic_резервная_ttl_лестница_разрешает_только_штатные_значения() {
        let mut payload = vec![0, 1];
        payload.extend_from_slice(r2o_core::plan::R2O_QUIC_TTL_PROBE_PAYLOAD);

        for ttl in [5, 8, 12] {
            let plan = Plan::parse(&plan_bytes(
                10,
                &[
                    tlv(0x0002, &[17, 2]),
                    tlv(0x0010, &payload),
                    tlv(0x0011, &[0, 1, ttl, 0, 0, 0, 0, 0]),
                    tlv(0x0101, &[0, 1, 0, 1, 2, 0, 0, 0, 0, 0]),
                ],
            ))
            .unwrap();

            assert!(plan.r2o_is_quic_address_plan());
            assert!(validate_runtime_plan(&plan).is_ok());
            let PacketDecision::Transmit { packets, .. } = decide(&plan, &ipv4_udp(V1_INITIAL))
            else {
                panic!("резервная QUIC-проба TTL должна отправить две приманки");
            };
            assert_eq!(packets.len(), 3);
            assert!(
                packets[..2]
                    .iter()
                    .all(|packet| packet.kind == EmitKind::Fake && packet.packet[8] == ttl)
            );
        }

        let invalid = Plan::parse(&plan_bytes(
            10,
            &[
                tlv(0x0002, &[17, 2]),
                tlv(0x0010, &payload),
                tlv(0x0011, &[0, 1, 4, 0, 0, 0, 0, 0]),
                tlv(0x0101, &[0, 1, 0, 1, 2, 0, 0, 0, 0, 0]),
            ],
        ))
        .unwrap();
        assert!(!invalid.r2o_is_quic_address_plan());
    }

    #[test]
    fn r2o_quic_приманки_и_адаптивный_разрез_выполняются_как_единое_испытание() {
        let decoy = b"QUIC decoy";
        let mut payload = vec![0, 1];
        payload.extend_from_slice(decoy);
        let plan = Plan::parse(&plan_bytes(
            10,
            &[
                tlv(0x0002, &[17, 2]),
                tlv(0x0010, &payload),
                tlv(0x0101, &[0, 1, 0, 0, 1, 0, 0, 0, 0, 0]),
            ],
        ))
        .unwrap();
        assert!(plan.r2o_is_quic_address_plan());
        assert!(validate_runtime_plan(&plan).is_ok());
        let PacketDecision::Transmit { packets, fate } = decide(&plan, &ipv4_udp(V1_INITIAL))
        else {
            panic!("QUIC-проба должна отправить исходную приманку перед Initial");
        };
        assert_eq!(fate, OriginalFate::Drop);
        assert_eq!(packets.len(), 2);
        let view = PacketView::parse(&packets[0].packet).unwrap();
        let range = view.udp_payload_range(&packets[0].packet).unwrap();
        assert_eq!(&packets[0].packet[range], decoy);
        let view = PacketView::parse(&packets[1].packet).unwrap();
        let range = view.udp_payload_range(&packets[1].packet).unwrap();
        assert_eq!(&packets[1].packet[range], V1_INITIAL);
        assert_eq!(
            decide(&plan, &ipv4_udp(b"ordinary UDP")),
            PacketDecision::Accept
        );

        let mut default_payload = vec![0, 1];
        default_payload.push(0x40);
        default_payload.extend_from_slice(&[0; 619]);
        let combined = Plan::parse(&plan_bytes(
            10,
            &[
                tlv(0x0002, &[17, 2]),
                tlv(0x0010, &default_payload),
                tlv(0x010f, &[1]),
                tlv(0x0101, &[0, 1, 0, 0, 11, 0, 0, 0, 0, 0]),
            ],
        ))
        .unwrap();
        assert!(validate_runtime_plan(&combined).is_ok());
        let PacketDecision::Transmit { packets, fate } = decide(&combined, &ipv4_udp(V1_INITIAL))
        else {
            panic!("комбинация приманки и разреза CRYPTO должна дать пакетную серию");
        };
        assert_eq!(fate, OriginalFate::Drop);
        assert_eq!(packets.len(), 12);
        for packet in &packets[..11] {
            let view = PacketView::parse(&packet.packet).unwrap();
            let range = view.udp_payload_range(&packet.packet).unwrap();
            assert_eq!(&packet.packet[range], &default_payload[2..]);
            assert_udp_checksum_valid(&packet.packet);
        }
        let view = PacketView::parse(&packets[11].packet).unwrap();
        let range = view.udp_payload_range(&packets[11].packet).unwrap();
        assert_eq!(
            &packets[11].packet[range],
            r2o_core::quic::initial_split_crypto(V1_INITIAL).unwrap()
        );
        assert_udp_checksum_valid(&packets[11].packet);
    }

    #[test]
    fn udplen_that_exceeds_the_ipv4_total_length_is_reported_as_refused() {
        let plan = udplen_plan(u16::MAX);
        let input = ipv4_udp(V1_INITIAL);
        assert_eq!(
            decide(&plan, &input),
            PacketDecision::Refused { plan_id: [0; 16] }
        );
    }

    #[test]
    fn malformed_and_unsupported_packets_are_passed_through() {
        let plan = qsplit_plan();
        assert_eq!(decide(&plan, b"short"), PacketDecision::Accept);
        assert_eq!(
            decide(&plan, &ipv4_udp(b"not QUIC")),
            PacketDecision::Accept
        );
        assert!(validate_runtime_plan(&Plan::default()).is_err());
    }

    #[test]
    fn complete_tls_client_hello_becomes_a_wire_fake_and_keeps_the_original() {
        let plan = tcp_fake_plan();
        assert!(validate_runtime_plan(&plan).is_ok());
        let input = ipv4_tcp(&client_hello(), 700);
        let PacketDecision::Transmit { packets, fate } = decide(&plan, &input) else {
            panic!("a complete TCP ClientHello should produce its configured fake");
        };
        assert_eq!(fate, OriginalFate::Pass);
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].kind, EmitKind::Fake);
        let wire = &packets[0].packet;
        let view = PacketView::parse(wire).unwrap();
        let tcp = view.tcp_segment(wire).unwrap();
        assert_eq!(tcp.sequence, 700);
        assert_eq!(&wire[tcp.payload], b"FAKE");
        assert!(r2o_core::wire::tcp_checksum_ok(wire));
    }

    #[test]
    fn controller_probe_applies_tcp_plan_without_user_metrics_or_events() {
        let client = ([192, 0, 2, 10], 41_001);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        let hello = ipv4_tcp_packet(client, server, 0x18, 64, 700, &client_hello());
        let decision = decide_with_session_probe(&mut sessions, &tcp_fake_plan(), &hello);
        let PacketDecision::Transmit { packets, .. } = decision else {
            panic!("TCP-план не применился к probe ClientHello");
        };
        assert_eq!(packets.len(), 1);
        assert_eq!(sessions.r2o_tcp_hello_flows(), 0);
        assert_eq!(sessions.r2o_reply_hidden(), 0);
        assert!(sessions.take_tcp_exchange_events().is_empty());
        assert!(sessions.take_tcp_rst_events().is_empty());
        assert!(sessions.take_tcp_repeat_events().is_empty());
        assert!(sessions.take_tcp_rst_cut_events().is_empty());

        let key = sessions.flows.keys().next().unwrap().wire_key();
        assert!(sessions.r2o_flow_metrics(&key).is_none());
        let reply = ipv4_tcp_packet(server, client, 0x18, 120, 900, &[0x17, 0x03, 0x03, 0, 1, 0]);
        let _ = decide_with_session(&mut sessions, &Plan::default(), &reply);
        assert!(sessions.take_tcp_exchange_events().is_empty());
        assert!(
            sessions
                .sweep_silent(Instant::now() + Duration::from_secs(10), true)
                .is_empty()
        );

        let mut silent = Vec::new();
        sessions.expire_with_silent(
            Instant::now() + Duration::from_secs(121),
            Duration::from_secs(120),
            |event| silent.push(event),
        );
        assert!(silent.is_empty());
    }

    #[test]
    fn rst_alien_guard_profiles_the_reverse_ttl_and_keeps_the_flow_alive() {
        let plan = tcp_fake_plan_with_rst_guard();
        assert!(validate_runtime_plan(&plan).is_ok());
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        assert_eq!(
            decide(&plan, &ipv4_tcp(&client_hello(), 700)),
            PacketDecision::Accept,
            "stateless callers cannot silently run a plan whose guard they cannot enforce",
        );

        assert_eq!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]),
            ),
            PacketDecision::Accept,
        );
        assert_eq!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_with_ack(server, client, 0x12, 124, 900, 701, &[]),
            ),
            PacketDecision::Accept,
        );
        assert!(matches!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_with_ack(client, server, 0x18, 64, 701, 901, &client_hello()),
            ),
            PacketDecision::Transmit { .. }
        ));
        assert_eq!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_with_ack(server, client, 0x14, 127, 901, 701, &[]),
            ),
            PacketDecision::Drop,
            "RST с TTL, отличным от первого ответа сервера, снимается",
        );
        assert_eq!(sessions.len(), 1, "снятый RST не закрывает поток");
        assert_eq!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_with_ack(server, client, 0x14, 124, 901, 701, &[]),
            ),
            PacketDecision::Accept,
            "настоящий RST с тем же TTL проходит",
        );
        assert_eq!(sessions.len(), 0, "настоящий RST закрывает поток");
    }

    #[test]
    fn tcp_отказ_повреждает_только_свое_поколение_и_снимает_защиту_rst() {
        let plan = tcp_fake_plan_with_rst_guard();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        let syn = ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]);
        let syn_ack = ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]);
        let hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello());

        assert_eq!(
            decide_with_session(&mut sessions, &plan, &syn),
            PacketDecision::Accept
        );
        assert_eq!(
            decide_with_session(&mut sessions, &plan, &syn_ack),
            PacketDecision::Accept
        );
        assert!(matches!(
            decide_with_session(&mut sessions, &plan, &hello),
            PacketDecision::Transmit { .. }
        ));
        assert!(sessions.session_applied() >= 1);
        let key = sessions.r2o_begin_execution(&hello, 41, 1, false).unwrap();
        assert!(sessions.r2o_send_pending(&key, 41));
        assert!(!sessions.r2o_is_damaged_packet(&hello));
        assert!(!sessions.r2o_mark_damaged_for_execution(&key, 40));
        assert!(!sessions.r2o_mark_plan_done_for_execution(&key, 40));
        assert!(sessions.r2o_mark_damaged_for_execution(&key, 41));
        assert_eq!(sessions.session_damaged(), 1);
        assert!(!sessions.r2o_send_pending(&key, 41));
        assert!(sessions.r2o_is_damaged_packet(&hello));
        let flow_key = TcpFlowKey::from_packet(&hello).unwrap();
        assert_eq!(sessions.flows[&flow_key].guards, 0);
        assert_eq!(
            decide_with_session(&mut sessions, &plan, &hello),
            PacketDecision::Accept
        );
        assert_eq!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_packet(server, client, 0x14, 127, 900, &[]),
            ),
            PacketDecision::Accept,
            "испорченный поток не удерживает поддельный RST",
        );
        assert!(sessions.is_empty(), "RST закрывает испорченное соединение");

        let new_syn = ipv4_tcp_packet(client, server, 0x02, 64, 3000, &[]);
        assert_eq!(
            decide_with_session(&mut sessions, &plan, &new_syn),
            PacketDecision::Accept
        );
        assert!(!sessions.r2o_is_damaged_packet(&new_syn));
        assert!(!sessions.r2o_mark_damaged_for_execution(&key, 41));
        assert!(!sessions.r2o_mark_plan_done_for_execution(&key, 41));
        let new_hello = ipv4_tcp_packet(client, server, 0x18, 64, 3001, &client_hello());
        assert!(matches!(
            decide_with_session(&mut sessions, &plan, &new_hello),
            PacketDecision::Transmit { .. }
        ));
        let new_key = sessions
            .r2o_begin_execution(&new_hello, 43, 1, false)
            .unwrap();
        assert_eq!(new_key, key);
        assert!(sessions.r2o_send_pending(&new_key, 43));
        assert!(!sessions.r2o_send_pending(&new_key, 41));
        assert!(!sessions.r2o_mark_damaged_for_execution(&new_key, 41));
        assert!(sessions.r2o_mark_plan_done_for_execution(&new_key, 43));
    }

    #[test]
    #[ignore]
    fn observe_tcp_trace() {
        let mut sessions =
            TcpSessions::try_with_capacity(R2oFlowCapacity::from_requested(64).unwrap()).unwrap();
        fn run(name: &str, sessions: &mut TcpSessions, packet: &[u8]) {
            sessions.r2o_observe_tcp_packet(packet);
            let anchor = TcpFlowKey::from_packet(packet)
                .and_then(|key| sessions.flows.get(&key))
                .and_then(|session| session.capture_anchor)
                .unwrap_or(0);
            println!(
                "{name} flows={} hello_flows={} applied={} done={} anchor={anchor}",
                sessions.len(),
                sessions.r2o_tcp_hello_flows(),
                sessions.session_applied(),
                sessions.session_done()
            );
        }
        let client = ([192, 0, 2, 10], 50000);
        let server = ([198, 51, 100, 20], 443);

        run("A invalid", &mut sessions, &[0; 10]);
        let syn = ipv4_tcp_packet(client, server, 0x02, 64, 1000, &[]);
        run("B syn", &mut sessions, &syn);
        let hello = ipv4_tcp_packet(client, server, 0x18, 64, 1001, &client_hello());
        run("C hello", &mut sessions, &hello);
        run("D udp", &mut sessions, &ipv4_udp(b"udp"));
    }

    #[test]
    #[ignore]
    fn session_packet_trace() {
        let plan = Plan::default();
        let mut sessions =
            TcpSessions::try_with_capacity(R2oFlowCapacity::from_requested(64).unwrap()).unwrap();
        fn anchor(sessions: &TcpSessions, packet: &[u8]) -> u32 {
            TcpFlowKey::from_packet(packet)
                .and_then(|key| sessions.flows.get(&key))
                .and_then(|session| session.capture_anchor)
                .unwrap_or(0)
        }
        fn feed(sessions: &mut TcpSessions, plan: &Plan, packet: &[u8]) -> u32 {
            let _ = decide_with_session(sessions, plan, packet);
            anchor(sessions, packet)
        }
        fn print(name: &str, sessions: &TcpSessions, anchor: u32) {
            println!(
                "{name} flows={} refusals={} anchor={anchor}",
                sessions.len(),
                sessions.r2o_tcp_flow_refusals()
            );
        }
        let client = ([192, 0, 2, 10], 50000);
        let server = ([198, 51, 100, 20], 443);

        let invalid = vec![0_u8; 10];
        let value = feed(&mut sessions, &plan, &invalid);
        print("A invalid", &sessions, value);

        let syn = ipv4_tcp_packet(client, server, 0x02, 64, 1000, &[]);
        let value = feed(&mut sessions, &plan, &syn);
        print("B syn", &sessions, value);

        let repeat = ipv4_tcp_packet(client, server, 0x02, 64, 2000, &[]);
        let value = feed(&mut sessions, &plan, &repeat);
        print("C syn-repeat", &sessions, value);

        let data_new = ipv4_tcp_packet(client, ([198, 51, 100, 20], 443), 0x18, 64, 3000, &[]);
        let data_new = {
            let mut packet = data_new;
            packet[20..22].copy_from_slice(&50001_u16.to_be_bytes());
            packet
        };
        let value = feed(&mut sessions, &plan, &data_new);
        print("D data-new", &sessions, value);

        let mut ipv6 = vec![0_u8; 60];
        ipv6[0] = 0x60;
        ipv6[5] = 20;
        ipv6[6] = 6;
        ipv6[7] = 64;
        ipv6[8] = 0x20;
        ipv6[9] = 0x01;
        ipv6[10] = 0x0d;
        ipv6[11] = 0xb8;
        ipv6[23] = 1;
        ipv6[24] = 0x20;
        ipv6[25] = 0x01;
        ipv6[26] = 0x0d;
        ipv6[27] = 0xb8;
        ipv6[39] = 2;
        ipv6[40..42].copy_from_slice(&50001_u16.to_be_bytes());
        ipv6[42..44].copy_from_slice(&443_u16.to_be_bytes());
        ipv6[44..48].copy_from_slice(&4000_u32.to_be_bytes());
        ipv6[52] = 0x50;
        ipv6[53] = 0x02;
        let value = feed(&mut sessions, &plan, &ipv6);
        print("E ipv6-syn", &sessions, value);

        let mut fragment = ipv4_tcp_packet(
            ([192, 0, 2, 10], 50002),
            ([198, 51, 100, 20], 443),
            0x02,
            64,
            5000,
            &[],
        );
        fragment[6..8].copy_from_slice(&1_u16.to_be_bytes());
        let value = feed(&mut sessions, &plan, &fragment);
        print("F fragment", &sessions, value);

        let mut bad_thl = ipv4_tcp_packet(
            ([192, 0, 2, 10], 50003),
            ([198, 51, 100, 20], 443),
            0x02,
            64,
            6000,
            &[],
        );
        bad_thl[32] = 0x40;
        let value = feed(&mut sessions, &plan, &bad_thl);
        print("G bad-thl", &sessions, value);

        let syn_ack = ipv4_tcp_packet(
            ([192, 0, 2, 10], 50004),
            ([198, 51, 100, 20], 443),
            0x12,
            64,
            7000,
            &[],
        );
        let value = feed(&mut sessions, &plan, &syn_ack);
        print("H syn-ack", &sessions, value);

        let data_existing = ipv4_tcp_packet(client, server, 0x18, 64, 3001, &[]);
        let value = feed(&mut sessions, &plan, &data_existing);
        print("I data-existing", &sessions, value);

        // P: ClientHello, собранный из двух сегментов; первый сегмент
        // короче заголовка рукопожатия и сам по себе не ClientHello.
        let hello = client_hello_with_sni();
        let mut split = TcpSessions::default();
        let value = feed(
            &mut split,
            &plan,
            &ipv4_tcp_packet(client, server, 0x02, 64, 1000, &[]),
        );
        let _ = value;
        let value = feed(
            &mut split,
            &plan,
            &ipv4_tcp_packet(client, server, 0x18, 64, 1001, &hello[..5]),
        );
        let _ = value;
        let value = feed(
            &mut split,
            &plan,
            &ipv4_tcp_packet(client, server, 0x18, 64, 1006, &hello[5..]),
        );
        println!(
            "P split-capture flows={} hellos={} with_sni={} anchor={value}",
            split.len(),
            split.r2o_tcp_hello_flows(),
            split.r2o_tcp_hellos_with_sni()
        );

        fn print_plan(name: &str, decision: &PacketDecision, applied: bool) {
            let verdict = match decision {
                PacketDecision::Drop => 1,
                PacketDecision::Transmit { fate, .. } => u8::from(*fate == OriginalFate::Drop),
                _ => 0,
            };
            let packets = match decision {
                PacketDecision::Transmit { packets, .. } => packets.as_slice(),
                _ => &[],
            };
            print!(
                "{name} applied={} verdict={verdict} n={} lens=",
                u8::from(applied),
                packets.len()
            );
            for (index, packet) in packets.iter().enumerate() {
                if index != 0 {
                    print!(",");
                }
                print!("{}", packet.packet.len());
            }
            println!();
        }
        let fake_plan = tcp_fake_plan();
        let mut planned = TcpSessions::default();
        let syn = ipv4_tcp_packet(client, server, 0x02, 64, 1000, &[]);
        let before = planned.session_applied();
        let decision = decide_with_session(&mut planned, &fake_plan, &syn);
        print_plan("J plan-syn", &decision, planned.session_applied() > before);
        let hello_packet = ipv4_tcp_packet(client, server, 0x18, 64, 1001, &client_hello());
        let before = planned.session_applied();
        let decision = decide_with_session(&mut planned, &fake_plan, &hello_packet);
        print_plan(
            "K plan-hello",
            &decision,
            planned.session_applied() > before,
        );
        let mut k_server_hello = [0_u8; 49];
        k_server_hello[0] = 0x16;
        k_server_hello[1] = 0x03;
        k_server_hello[2] = 0x03;
        k_server_hello[4] = 44;
        k_server_hello[5] = 0x02;
        k_server_hello[8] = 40;
        let mut k_sh = ipv4_tcp_packet(server, client, 0x18, 124, 900, &k_server_hello);
        k_sh[28..32].copy_from_slice(&(1001 + client_hello().len() as u32).to_be_bytes());
        let before = planned.session_applied();
        let decision = decide_with_session(&mut planned, &fake_plan, &k_sh);
        print_sequence(
            "K2 planned-serverhello",
            &planned,
            &decision,
            planned.session_applied() > before,
            anchor(&planned, &k_sh),
        );
        for event in planned.take_tcp_exchange_events() {
            println!(
                "K2 planned-serverhello exchange code={} num={} sh={} planned={} tos={}",
                event.code,
                event.num,
                u8::from(event.server_hello),
                event.planned,
                event.tos
            );
        }
        let mut k_app = ipv4_tcp_packet(
            server,
            client,
            0x18,
            124,
            900 + k_server_hello.len() as u32,
            &[0x17, 0x03, 0x03, 0, 1, 0],
        );
        k_app[28..32].copy_from_slice(&(1001 + client_hello().len() as u32).to_be_bytes());
        let before = planned.session_applied();
        let decision = decide_with_session(&mut planned, &fake_plan, &k_app);
        print_sequence(
            "K3 planned-appdata",
            &planned,
            &decision,
            planned.session_applied() > before,
            anchor(&planned, &k_app),
        );
        for event in planned.take_tcp_exchange_events() {
            println!(
                "K3 planned-appdata exchange code={} num={} sh={} planned={} tos={}",
                event.code,
                event.num,
                u8::from(event.server_hello),
                event.planned,
                event.tos
            );
        }

        let guard_plan = tcp_guard_only_plan();
        let mut guarded = TcpSessions::default();
        let syn = ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]);
        let before = guarded.session_applied();
        let decision = decide_with_session(&mut guarded, &guard_plan, &syn);
        print_plan("L guard-syn", &decision, guarded.session_applied() > before);
        let mut synack = ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]);
        synack[28..32].copy_from_slice(&701_u32.to_be_bytes());
        let before = guarded.session_applied();
        let decision = decide_with_session(&mut guarded, &guard_plan, &synack);
        print_plan(
            "M guard-synack",
            &decision,
            guarded.session_applied() > before,
        );
        let mut guard_hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello());
        guard_hello[28..32].copy_from_slice(&900_u32.to_be_bytes());
        let before = guarded.session_applied();
        let decision = decide_with_session(&mut guarded, &guard_plan, &guard_hello);
        print_plan(
            "N guard-hello",
            &decision,
            guarded.session_applied() > before,
        );
        let mut forged = ipv4_tcp_packet(server, client, 0x14, 127, 900, &[]);
        forged[28..32].copy_from_slice(&701_u32.to_be_bytes());
        let before = guarded.session_applied();
        let decision = decide_with_session(&mut guarded, &guard_plan, &forged);
        print_plan("O guard-rst", &decision, guarded.session_applied() > before);

        // Q: таблица TCP-потоков полна — план не применяется без потока.
        let start = Instant::now();
        let mut full =
            TcpSessions::try_with_capacity(R2oFlowCapacity::from_requested(16).unwrap()).unwrap();
        for port in 41_000..41_012 {
            let syn = ipv4_tcp_packet(([192, 0, 2, 10], port), server, 0x02, 64, 1000, &[]);
            full.track_packet(&syn, start);
        }
        let full_hello = ipv4_tcp_packet(
            ([192, 0, 2, 10], 50_000),
            server,
            0x18,
            64,
            1001,
            &client_hello(),
        );
        let before = full.session_applied();
        let decision = decide_with_session(&mut full, &tcp_fake_plan(), &full_hello);
        print_plan("Q full-table", &decision, full.session_applied() > before);

        // S: глобальный UDP-план на TCP ClientHello — отказ по транспорту.
        let other_transport = Plan {
            transport: 17,
            proto: 2,
            ..Plan::default()
        };
        let mut mixed = TcpSessions::default();
        let _ = decide_with_session(
            &mut mixed,
            &other_transport,
            &ipv4_tcp_packet(client, server, 0x02, 64, 1000, &[]),
        );
        let mixed_hello = ipv4_tcp_packet(client, server, 0x18, 64, 1001, &client_hello());
        let decision = decide_with_session(&mut mixed, &other_transport, &mixed_hello);
        print_plan("S other-transport", &decision, false);

        // R: зонд контроллера считается в hellos/with_sni, но не в
        // пользовательском tcp_hello_flows.
        let mut probe = TcpSessions::default();
        let probe_hello = ipv4_tcp_packet(client, server, 0x18, 64, 2001, &client_hello_with_sni());
        let _ = decide_with_session_probe(&mut probe, &Plan::default(), &probe_hello);
        println!(
            "R probe-hello hellos={} with_sni={} user={}",
            probe.r2o_tcp_hellos_all(),
            probe.r2o_tcp_hellos_with_sni(),
            probe.r2o_tcp_hello_flows()
        );

        // Т: зонд + MTU. С `r2o_session_packet_probe_mtu`.
        let mut probe_mtu = TcpSessions::default();
        let probe_mtu_hello = ipv4_tcp_packet(client, server, 0x18, 64, 1001, &client_hello());
        let before = probe_mtu.session_applied();
        let decision = super::decide_with_session_probe_mtu(
            &mut probe_mtu,
            &tcp_fake_plan(),
            &probe_mtu_hello,
            128,
        );
        print_plan(
            "T probe-mtu",
            &decision,
            probe_mtu.session_applied() > before,
        );

        // U: повтор FIN до sweep; окно действует только при удалении.
        let mut fin = TcpSessions::default();
        let fin_start = Instant::now();
        fin.track_packet(
            &ipv4_tcp_packet(client, server, 0x02, 64, 1000, &[]),
            fin_start,
        );
        fin.track_packet(
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
            fin_start + Duration::from_millis(50),
        );
        fin.track_packet(
            &ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello()),
            fin_start + Duration::from_millis(100),
        );
        fin.track_packet(
            &ipv4_tcp_packet(server, client, 0x18, 124, 900, &[0x17, 0x03, 0x03, 0, 1, 0]),
            fin_start + Duration::from_millis(150),
        );
        let fin_packet = ipv4_tcp_packet(
            client,
            server,
            0x11,
            64,
            701 + client_hello().len() as u32,
            &[],
        );
        fin.track_packet(&fin_packet, fin_start + Duration::from_millis(200));
        fin.track_packet(&fin_packet, fin_start + Duration::from_secs(10));
        println!("U fin-retry suspects={}", fin.fin_retry_candidates().len());

        // V: тексты http_skip при порте 80 и HTTP-подобном сегменте.
        let http_server = ([198, 51, 100, 20], 80);
        let bad = b"GET / HTTP/1.1\r\nBad\r\n\r\n";
        let valid = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";

        let mut no_syn = TcpSessions::default();
        let bad_packet = ipv4_tcp_packet(client, http_server, 0x18, 64, 1001, bad);
        no_syn.track_packet(&bad_packet, fin_start);
        println!(
            "V1 http-no-syn skipped={}",
            super::r2o_http_skip_note(&no_syn, &bad_packet).unwrap_or("-")
        );

        let mut first = TcpSessions::default();
        first.track_packet(
            &ipv4_tcp_packet(client, http_server, 0x02, 64, 1000, &[]),
            fin_start,
        );
        let first_bad = ipv4_tcp_packet(client, http_server, 0x18, 64, 1001, bad);
        first.track_packet(&first_bad, fin_start + Duration::from_millis(1));
        println!(
            "V2 http-first skipped={}",
            super::r2o_http_skip_note(&first, &first_bad).unwrap_or("-")
        );

        let mut late = TcpSessions::default();
        late.track_packet(
            &ipv4_tcp_packet(client, http_server, 0x02, 64, 1000, &[]),
            fin_start,
        );
        let _ = decide_with_session(
            &mut late,
            &Plan::default(),
            &ipv4_tcp_packet(client, http_server, 0x18, 64, 1001, valid),
        );
        let late_bad = ipv4_tcp_packet(client, http_server, 0x18, 64, 1300, bad);
        late.track_packet(&late_bad, fin_start + Duration::from_millis(2));
        println!(
            "V3 http-late skipped={}",
            super::r2o_http_skip_note(&late, &late_bad).unwrap_or("-")
        );

        // W: SYN -> разделить ClientHello -> SYN-ACK -> ServerHello -> данные приложения.
        // План намеренно не ставится: сверяются вердикты, anchors и поля
        // EXCHANGE (rev_first_type/rev_types/rev_server_hello), как C W.
        fn print_sequence(
            name: &str,
            sessions: &TcpSessions,
            decision: &PacketDecision,
            applied: bool,
            anchor: u32,
        ) {
            let verdict = match decision {
                PacketDecision::Drop => 1,
                PacketDecision::Transmit { fate, .. } => u8::from(*fate == OriginalFate::Drop),
                _ => 0,
            };
            let packets = match decision {
                PacketDecision::Transmit { packets, .. } => packets.as_slice(),
                _ => &[],
            };
            print!(
                "{name} applied={} verdict={verdict} n={} lens=",
                u8::from(applied),
                packets.len()
            );
            for (index, packet) in packets.iter().enumerate() {
                if index != 0 {
                    print!(",");
                }
                print!("{}", packet.packet.len());
            }
            println!(
                " plan=00000000000000000000000000000000 anchor={anchor} done={} applied_all={}",
                sessions.session_done(),
                sessions.session_applied()
            );
        }
        let seq_plan = Plan::default();
        let seq_hello = client_hello_with_sni();
        let mut seq_sessions = TcpSessions::default();
        let seq_syn = ipv4_tcp_packet(client, server, 0x02, 64, 1000, &[]);
        let before = seq_sessions.session_applied();
        let decision = decide_with_session(&mut seq_sessions, &seq_plan, &seq_syn);
        print_sequence(
            "W1 syn",
            &seq_sessions,
            &decision,
            seq_sessions.session_applied() > before,
            anchor(&seq_sessions, &seq_syn),
        );

        let split1 = ipv4_tcp_packet(client, server, 0x18, 64, 1001, &seq_hello[..5]);
        let before = seq_sessions.session_applied();
        let decision = decide_with_session(&mut seq_sessions, &seq_plan, &split1);
        print_sequence(
            "W2 split1",
            &seq_sessions,
            &decision,
            seq_sessions.session_applied() > before,
            anchor(&seq_sessions, &split1),
        );

        let split2 = ipv4_tcp_packet(client, server, 0x18, 64, 1006, &seq_hello[5..]);
        let before = seq_sessions.session_applied();
        let decision = decide_with_session(&mut seq_sessions, &seq_plan, &split2);
        print_sequence(
            "W3 split2",
            &seq_sessions,
            &decision,
            seq_sessions.session_applied() > before,
            anchor(&seq_sessions, &split2),
        );

        let mut synack = ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]);
        synack[28..32].copy_from_slice(&1001_u32.to_be_bytes());
        let before = seq_sessions.session_applied();
        let decision = decide_with_session(&mut seq_sessions, &seq_plan, &synack);
        print_sequence(
            "W4 synack",
            &seq_sessions,
            &decision,
            seq_sessions.session_applied() > before,
            anchor(&seq_sessions, &synack),
        );

        let mut server_hello = [0_u8; 49];
        server_hello[0] = 0x16;
        server_hello[1] = 0x03;
        server_hello[2] = 0x03;
        server_hello[4] = 44;
        server_hello[5] = 0x02;
        server_hello[8] = 40;
        let mut sh_packet = ipv4_tcp_packet(server, client, 0x18, 124, 900, &server_hello);
        sh_packet[28..32].copy_from_slice(&(1001 + seq_hello.len() as u32).to_be_bytes());
        let before = seq_sessions.session_applied();
        let decision = decide_with_session(&mut seq_sessions, &seq_plan, &sh_packet);
        print_sequence(
            "W5 serverhello",
            &seq_sessions,
            &decision,
            seq_sessions.session_applied() > before,
            anchor(&seq_sessions, &sh_packet),
        );
        for event in seq_sessions.take_tcp_exchange_events() {
            println!(
                "W5 serverhello exchange code={} num={} sh={} planned={} tos={}",
                event.code,
                event.num,
                u8::from(event.server_hello),
                event.planned,
                event.tos
            );
        }

        let mut appdata = ipv4_tcp_packet(
            server,
            client,
            0x18,
            124,
            900 + server_hello.len() as u32,
            &[0x17, 0x03, 0x03, 0, 1, 0],
        );
        appdata[28..32].copy_from_slice(&(1001 + seq_hello.len() as u32).to_be_bytes());
        let before = seq_sessions.session_applied();
        let decision = decide_with_session(&mut seq_sessions, &seq_plan, &appdata);
        print_sequence(
            "W6 appdata",
            &seq_sessions,
            &decision,
            seq_sessions.session_applied() > before,
            anchor(&seq_sessions, &appdata),
        );
        for event in seq_sessions.take_tcp_exchange_events() {
            println!(
                "W6 appdata exchange code={} num={} sh={} planned={} tos={}",
                event.code,
                event.num,
                u8::from(event.server_hello),
                event.planned,
                event.tos
            );
        }

        // X: SYN -> ClientHello+план -> повтор hello -> данные -> FIN -> RST.
        fn print_tcp_sequence(
            name: &str,
            sessions: &TcpSessions,
            decision: &PacketDecision,
            applied: bool,
            skip: bool,
        ) {
            let verdict = match decision {
                PacketDecision::Drop => 1,
                PacketDecision::Transmit { fate, .. } => u8::from(*fate == OriginalFate::Drop),
                _ => 0,
            };
            let n = match decision {
                PacketDecision::Transmit { packets, .. } => packets.len(),
                PacketDecision::Replace(_) => 1,
                _ => 0,
            };
            println!(
                "{name} applied={} verdict={verdict} n={n} skip={} done={} applied_all={}",
                u8::from(applied),
                u8::from(skip),
                sessions.session_done(),
                sessions.session_applied()
            );
        }
        let x_plan = tcp_fake_plan();
        let mut x = TcpSessions::default();
        let x_syn = ipv4_tcp_packet(client, server, 0x02, 64, 1000, &[]);
        let before = x.session_applied();
        let decision = decide_with_session(&mut x, &x_plan, &x_syn);
        print_tcp_sequence("X1 syn", &x, &decision, x.session_applied() > before, true);
        let x_hello = ipv4_tcp_packet(client, server, 0x18, 64, 1001, &client_hello());
        let before = x.session_applied();
        let decision = decide_with_session(&mut x, &x_plan, &x_hello);
        print_tcp_sequence(
            "X2 hello-plan",
            &x,
            &decision,
            x.session_applied() > before,
            false,
        );
        let before = x.session_applied();
        let decision = decide_with_session(&mut x, &x_plan, &x_hello);
        print_tcp_sequence(
            "X3 hello-repeat",
            &x,
            &decision,
            x.session_applied() > before,
            x.r2o_plan_done_for_packet(&x_hello) && matches!(decision, PacketDecision::Accept),
        );
        let mut x_data =
            ipv4_tcp_packet(server, client, 0x18, 124, 900, &[0x17, 0x03, 0x03, 0, 1, 0]);
        x_data[28..32].copy_from_slice(&(1001 + client_hello().len() as u32).to_be_bytes());
        let before = x.session_applied();
        let decision = decide_with_session(&mut x, &x_plan, &x_data);
        print_tcp_sequence(
            "X4 server-data",
            &x,
            &decision,
            x.session_applied() > before,
            x.r2o_plan_done_for_packet(&x_data) && matches!(&decision, PacketDecision::Accept),
        );
        let x_fin = ipv4_tcp_packet(
            client,
            server,
            0x11,
            64,
            1001 + client_hello().len() as u32,
            &[],
        );
        let before = x.session_applied();
        let decision = decide_with_session(&mut x, &x_plan, &x_fin);
        print_tcp_sequence(
            "X5 client-fin",
            &x,
            &decision,
            x.session_applied() > before,
            x.r2o_plan_done_for_packet(&x_fin) && matches!(&decision, PacketDecision::Accept),
        );
        let mut x_rst = ipv4_tcp_packet(server, client, 0x14, 124, 900, &[]);
        x_rst[28..32].copy_from_slice(&1100_u32.to_be_bytes());
        let before = x.session_applied();
        let decision = decide_with_session(&mut x, &x_plan, &x_rst);
        print_tcp_sequence(
            "X6 server-rst",
            &x,
            &decision,
            x.session_applied() > before,
            true,
        );
    }

    #[test]
    fn новый_syn_сбрасывает_посылки_а_повтор_того_же_syn_сохраняет_поколение() {
        let plan = Plan::default();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        let syn = ipv4_tcp_packet(client, server, 0x02, 64, 3000, &[]);
        assert_eq!(
            decide_with_session(&mut sessions, &plan, &syn),
            PacketDecision::Accept
        );
        let key = TcpFlowKey::from_packet(&syn).unwrap();
        {
            let session = sessions.flows.get_mut(&key).unwrap();
            session.execution_id = 77;
            session.flags.insert(TcpSessionFlags::R2O_EXECUTION_PENDING);
            session.sends_left = 3;
            session.sends_done = 2;
            session.flags.insert(TcpSessionFlags::SENDS_FAILED);
        }
        let generation = sessions.flows[&key].raw_generation;
        decide_with_session(&mut sessions, &plan, &syn);
        assert_eq!(sessions.flows[&key].raw_generation, generation);
        assert_eq!(sessions.flows[&key].execution_id, 77);
        let new_syn = ipv4_tcp_packet(client, server, 0x02, 64, 3001, &[]);
        assert_eq!(
            decide_with_session(&mut sessions, &plan, &new_syn),
            PacketDecision::Accept
        );
        let session = &sessions.flows[&key];
        assert_ne!(session.raw_generation, generation);
        assert_eq!(session.execution_id, 0);
        assert!(
            !session
                .flags
                .contains(TcpSessionFlags::R2O_EXECUTION_PENDING)
        );
        assert_eq!(session.sends_left, 0);
        assert_eq!(session.sends_done, 0);
        assert!(!session.flags.contains(TcpSessionFlags::SENDS_FAILED));
        assert_eq!(session.metrics.forward_packets, 1);
        assert!(!sessions.r2o_session_sent(&key.wire_key(), 77));
    }

    #[test]
    fn только_ответ_в_окне_текущего_поколения_даёт_событие_tcp_обмена() {
        let mut sessions = TcpSessions::default();
        let plan = Plan::default();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut send = |source, destination, flags, sequence, ack: u32, data: &[u8]| {
            let mut packet = ipv4_tcp_packet(source, destination, flags, 64, sequence, data);
            packet[28..32].copy_from_slice(&ack.to_be_bytes());
            decide_with_session(&mut sessions, &plan, &packet)
        };
        send(client, server, 0x02, 100, 0, &[]);
        send(server, client, 0x12, 900, 101, &[]);
        let hello = client_hello();
        send(client, server, 0x18, 101, 901, &hello);
        let ack = 101 + hello.len() as u32;
        let reply = [0x17, 3, 3, 0, 1, 0];
        send(server, client, 0x14, 501, ack, &[]);
        send(server, client, 0x18, 5001, ack, &reply);
        send(server, client, 0x18, 903, ack, &reply);
        assert!(sessions.take_tcp_exchange_events().is_empty());
        let mut packet = ipv4_tcp_packet(server, client, 0x18, 64, 901, &reply);
        packet[28..32].copy_from_slice(&ack.to_be_bytes());
        decide_with_session(&mut sessions, &plan, &packet);
        let events = sessions.take_tcp_exchange_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].num, reply.len() as u32);

        let mut late_reset = ipv4_tcp_packet(server, client, 0x14, 64, 950, &[]);
        late_reset[28..32].copy_from_slice(&ack.to_be_bytes());
        decide_with_session(&mut sessions, &plan, &late_reset);
        let candidates = sessions.rst_after_app_candidates();
        assert_eq!(candidates.len(), 1);
        assert_eq!(sessions.len(), 1);
        sessions.mark_rst_after_app(&candidates[0].key);
        decide_with_session(&mut sessions, &plan, &late_reset);
        assert!(sessions.rst_after_app_candidates().is_empty());
    }

    #[test]
    fn tcp_fin_не_получает_план_и_закрывает_запись_потока() {
        let plan = tcp_fake_plan_with_rst_guard();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        assert_eq!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]),
            ),
            PacketDecision::Accept
        );
        assert_eq!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
            ),
            PacketDecision::Accept
        );
        let hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello());
        assert!(matches!(
            decide_with_session(&mut sessions, &plan, &hello),
            PacketDecision::Transmit { .. }
        ));

        assert_eq!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_packet(client, server, 0x11, 64, 701, &[]),
            ),
            PacketDecision::Accept
        );
        assert!(sessions.is_empty(), "обычный FIN освобождает запись потока");
    }

    #[test]
    fn suspect_num_skips_controller_probe_like_c() {
        let start = Instant::now();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let syn = ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]);
        let hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello_with_sni());
        let mut sessions = TcpSessions::default();
        sessions.track_packet(&syn, start);
        sessions.track_packet_mode(&hello, start + Duration::from_millis(1), true);
        let key = crate::capture::TcpFlowKey::from_packet(&hello)
            .unwrap()
            .wire_key();
        assert!(!sessions.r2o_note_suspect(&key));
    }

    #[test]
    fn session_suspect_counts_once_per_tcp_flow() {
        let plan = tcp_fake_plan_with_rst_guard();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
        );
        let hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello());
        decide_with_session(&mut sessions, &plan, &hello);
        let key = crate::capture::TcpFlowKey::from_packet(&hello)
            .unwrap()
            .wire_key();
        let before = crate::session_stats::r2o_session_suspects();
        assert!(sessions.r2o_note_suspect(&key));
        assert!(!sessions.r2o_note_suspect(&key));
        assert_eq!(crate::session_stats::r2o_session_suspects(), before + 1);
    }

    #[test]
    fn session_sent_lost_counts_completions_without_live_flow() {
        let mut sessions = TcpSessions::default();
        assert_eq!(sessions.session_sent_lost(), 0);
        sessions.r2o_note_sent_lost();
        assert_eq!(sessions.session_sent_lost(), 1);
    }

    #[test]
    fn tcp_clienthello_в_терминальном_пакете_не_разбирается() {
        let plan = tcp_fake_plan_with_rst_guard();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
        );

        assert_eq!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_packet(client, server, 0x19, 64, 701, &client_hello()),
            ),
            PacketDecision::Accept
        );
        assert_eq!(sessions.r2o_tcp_hello_flows(), 0);
        assert!(sessions.is_empty());
    }

    #[test]
    fn tcp_повторный_clienthello_не_получает_уже_выполненный_план() {
        let plan = tcp_fake_plan_with_rst_guard();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
        );
        let hello = ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello());
        assert!(matches!(
            decide_with_session(&mut sessions, &plan, &hello),
            PacketDecision::Transmit { .. }
        ));
        // C `session_packet` ставит `plan_done=1` уже на передаче плана,
        // до фактического завершения отложенных посылок. Повтор
        // ClientHello в этом окне обязан пройти без плана.
        assert!(
            sessions
                .flows
                .values()
                .next()
                .unwrap()
                .flags
                .contains(TcpSessionFlags::PLAN_DONE)
        );
        assert_eq!(
            decide_with_session(&mut sessions, &plan, &hello),
            PacketDecision::Accept,
        );
        let key = sessions.r2o_begin_execution(&hello, 51, 0, false).unwrap();
        assert!(sessions.r2o_send_pending(&key, 51));
        assert!(sessions.r2o_mark_plan_done_for_execution(&key, 51));
        assert_eq!(sessions.session_done(), 1);
        assert!(!sessions.r2o_send_pending(&key, 51));
        assert_eq!(
            decide_with_session(&mut sessions, &plan, &hello),
            PacketDecision::Accept,
        );
    }

    #[test]
    fn http_skip_texts_match_session_packet_reasons() {
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 80);
        let malformed = b"GET / HTTP/1.1\r\nBad\r\n\r\n";
        let start = Instant::now();

        let mut no_syn = TcpSessions::default();
        let packet = ipv4_tcp_packet(client, server, 0x18, 64, 1001, malformed);
        no_syn.track_packet(&packet, start);
        assert_eq!(
            super::r2o_http_skip_note(&no_syn, &packet),
            Some("HTTP: начало TCP не наблюдалось — граница запроса не доказана")
        );

        let mut first = TcpSessions::default();
        first.track_packet(&ipv4_tcp_packet(client, server, 0x02, 64, 1000, &[]), start);
        let first_packet = ipv4_tcp_packet(client, server, 0x18, 64, 1001, malformed);
        first.track_packet(&first_packet, start + Duration::from_millis(1));
        assert_eq!(
            super::r2o_http_skip_note(&first, &first_packet),
            Some("HTTP: Host или запрос не разобран в этом сегменте")
        );

        let late = ipv4_tcp_packet(client, server, 0x18, 64, 1200, malformed);
        first.track_packet(&late, start + Duration::from_millis(2));
        assert_eq!(
            super::r2o_http_skip_note(&first, &late),
            Some("HTTP: граница запроса не доказана или уже пройдена")
        );
    }

    #[test]
    fn r2o_http_keepalive_ждёт_завершения_предыдущего_исполнения() {
        let plan = http_split_plan();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 80);
        let mut sessions = TcpSessions::default();
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x02, 64, 1000, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
        );
        let first = b"GET /first HTTP/1.1\r\nHost: example.test\r\n\r\n";
        let first_sequence = 1001;
        let first_packet = ipv4_tcp_packet(client, server, 0x18, 64, first_sequence, first);
        assert!(matches!(
            decide_with_session(&mut sessions, &plan, &first_packet),
            PacketDecision::Transmit { .. }
        ));
        let key = sessions
            .r2o_begin_execution(&first_packet, 61, 0, false)
            .unwrap();

        let second = b"GET /second HTTP/1.1\r\nHost: example.test\r\n\r\n";
        let second_sequence = first_sequence.wrapping_add(first.len() as u32);
        assert_eq!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_packet(client, server, 0x18, 64, second_sequence, second),
            ),
            PacketDecision::Accept,
        );
        assert!(sessions.r2o_mark_plan_done_for_execution(&key, 61));

        let third = b"GET /third HTTP/1.1\r\nHost: example.test\r\n\r\n";
        let third_sequence = second_sequence.wrapping_add(second.len() as u32);
        assert!(matches!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_packet(client, server, 0x18, 64, third_sequence, third),
            ),
            PacketDecision::Transmit { .. }
        ));
    }

    #[test]
    fn rst_alien_guard_журналирует_чужой_сброс_до_ответа_один_раз() {
        let plan = tcp_fake_plan_with_rst_guard();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();

        assert_eq!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]),
            ),
            PacketDecision::Accept,
        );
        assert_eq!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_with_ack(server, client, 0x12, 124, 900, 701, &[]),
            ),
            PacketDecision::Accept,
        );
        assert!(matches!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_with_ack(client, server, 0x18, 64, 701, 901, &client_hello_with_sni()),
            ),
            PacketDecision::Transmit { .. }
        ));
        let mut wire_key = [0; KEY_LEN];
        wire_key[0] = 4;
        wire_key[1..5].copy_from_slice(&client.0);
        wire_key[17..21].copy_from_slice(&server.0);
        wire_key[33..35].copy_from_slice(&client.1.to_be_bytes());
        wire_key[35..37].copy_from_slice(&server.1.to_be_bytes());
        wire_key[37] = 6;
        sessions.mark_plan_done(&wire_key);

        assert_eq!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_with_ack(server, client, 0x14, 127, 901, 701, &[]),
            ),
            PacketDecision::Drop,
        );
        let events = sessions.take_tcp_rst_cut_events();
        assert_eq!(events.len(), 1);
        assert_eq!(sessions.r2o_tcp_rst_dropped(), 1);
        assert!(events[0].client_is_low);
        assert_eq!(events[0].ttl, 127);
        assert_eq!(events[0].reference_ttl, 124);
        assert_eq!(events[0].planned, 1);
        assert_eq!(events[0].client_shape, r2o_core::control::SHAPE_LEGACY);
        assert!(sessions.take_tcp_rst_events().is_empty());

        assert_eq!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_with_ack(server, client, 0x14, 127, 901, 701, &[]),
            ),
            PacketDecision::Drop,
        );
        assert!(sessions.take_tcp_rst_cut_events().is_empty());
        assert_eq!(sessions.r2o_tcp_rst_dropped(), 2);
        assert_eq!(sessions.len(), 1, "снятый чужой RST не закрывает поток");
    }

    #[test]
    fn tcp_ранний_rst_создаёт_отдельное_наблюдение() {
        let plan = Plan::default();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();

        for packet in [
            ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]),
            ipv4_tcp_with_ack(server, client, 0x12, 124, 900, 701, &[]),
            ipv4_tcp_with_ack(client, server, 0x18, 64, 701, 901, &client_hello_with_sni()),
        ] {
            assert_eq!(
                decide_with_session(&mut sessions, &plan, &packet),
                PacketDecision::Accept,
            );
        }

        let mut rst = ipv4_tcp_with_ack(server, client, 0x14, 127, 901, 701, &[]);
        rst[1] = 0x2e;
        rst[4..6].copy_from_slice(&0x5a17_u16.to_be_bytes());
        assert_eq!(
            decide_with_session(&mut sessions, &plan, &rst),
            PacketDecision::Accept,
        );

        let events = sessions.take_tcp_rst_events();
        assert_eq!(events.len(), 1);
        let event = events[0];
        assert_eq!(event.ttl, 127);
        assert_eq!(event.reference_ttl, 124);
        assert_eq!(event.traffic_class, 0x2e);
        assert_eq!(event.ip_id, 0x5a17);
        assert_eq!(event.planned, 2);
        assert_eq!(event.client_shape, r2o_core::control::SHAPE_LEGACY);
        assert!(event.client_is_low);
        assert!(sessions.is_empty());
        println!(
            "R2O_DIFF code=1 ttl={} ref={} tos={} ipid={} planned={} shape={} client_is_low={}",
            event.ttl,
            event.reference_ttl,
            event.traffic_class,
            event.ip_id,
            event.planned,
            event.client_shape,
            u8::from(event.client_is_low),
        );
    }

    #[test]
    fn rst_alien_guard_после_tls_app_data_не_теряет_сигнал_объёма() {
        let plan = tcp_fake_plan_with_rst_guard();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x18, 64, 701, &client_hello()),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x18, 124, 900, &[0x17, 0x03, 0x03, 0, 1, 0]),
        );
        let key = sessions.flows.keys().next().unwrap().wire_key();
        sessions.mark_plan_done(&key);

        assert_eq!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_packet(server, client, 0x14, 127, 900, &[]),
            ),
            PacketDecision::Drop,
        );
        let events = sessions.rst_after_app_candidates();
        assert_eq!(events.len(), 1);
        assert!(events[0].client_is_low);
        assert!(events[0].planned);
        sessions.mark_rst_after_app(&events[0].key);
        assert!(sessions.rst_after_app_candidates().is_empty());
    }

    #[test]
    fn rst_alien_guard_does_not_apply_without_a_successful_plan() {
        let plan = tcp_fake_plan();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
        );
        assert!(matches!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_packet(client, server, 0x18, 64, 700, &client_hello()),
            ),
            PacketDecision::Transmit { .. }
        ));
        assert_eq!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_packet(server, client, 0x14, 127, 900, &[]),
            ),
            PacketDecision::Accept,
            "план без guard не меняет судьбу входящего RST",
        );
        assert_eq!(sessions.len(), 0);
    }

    #[test]
    fn rst_alien_guard_activates_for_a_valid_no_emission_plan() {
        let plan = tcp_guard_only_plan();
        assert!(validate_runtime_plan(&plan).is_ok());
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 443);
        let mut sessions = TcpSessions::default();
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x02, 64, 700, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_with_ack(server, client, 0x12, 124, 900, 701, &[]),
        );
        assert_eq!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_with_ack(client, server, 0x18, 64, 701, 901, &client_hello()),
            ),
            PacketDecision::Accept,
            "guard-only plan leaves the original packet untouched",
        );
        assert_eq!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_with_ack(server, client, 0x14, 127, 901, 701, &[]),
            ),
            PacketDecision::Drop,
            "successfully evaluated no-emission plan still installs its guard",
        );
    }

    #[test]
    fn tcp_session_table_expires_idle_flows_at_the_configured_boundary() {
        let mut sessions = TcpSessions::default();
        let now = Instant::now();
        let packet = ipv4_tcp_packet(
            ([192, 0, 2, 10], 41000),
            ([198, 51, 100, 20], 443),
            0x02,
            64,
            700,
            &[],
        );
        sessions.track_packet(&packet, now).unwrap();
        assert_eq!(
            sessions.expire(now + Duration::from_secs(119), Duration::from_secs(120)),
            0
        );
        assert_eq!(sessions.len(), 1);
        assert_eq!(
            sessions.expire(now + Duration::from_secs(120), Duration::from_secs(120)),
            1
        );
        assert_eq!(sessions.len(), 0);
    }

    #[test]
    fn complete_http_request_splits_at_its_normalized_host_midpoint() {
        let plan = http_split_plan();
        let request = b"GET /p?q=1 HTTP/1.1\r\nHost: example.test:80\r\n\r\n";
        let input = ipv4_tcp(request, 1000);
        let PacketDecision::Transmit { packets, fate } = decide(&plan, &input) else {
            panic!("a complete HTTP request should produce its configured split");
        };
        assert_eq!(fate, OriginalFate::Drop);
        assert_eq!(packets.len(), 2);
        let first = PacketView::parse(&packets[0].packet).unwrap();
        let first_tcp = first.tcp_segment(&packets[0].packet).unwrap();
        assert_eq!(
            &packets[0].packet[first_tcp.payload.clone()],
            &request[..33]
        );
        let second = PacketView::parse(&packets[1].packet).unwrap();
        let second_tcp = second.tcp_segment(&packets[1].packet).unwrap();
        assert_eq!(
            &packets[1].packet[second_tcp.payload.clone()],
            &request[33..]
        );
        assert_eq!(second_tcp.sequence, 1033);
    }

    #[test]
    fn r2o_http_keepalive_учитывает_тело_post_и_игнорирует_подделку() {
        let plan = http_split_plan();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 80);
        let mut sessions = TcpSessions::default();
        let syn_sequence = u32::MAX - 300;
        assert_eq!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_packet(client, server, 0x02, 64, syn_sequence, &[]),
            ),
            PacketDecision::Accept,
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
        );

        let first = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";
        let mut sequence = syn_sequence.wrapping_add(1);
        assert!(matches!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_packet(client, server, 0x18, 64, sequence, first),
            ),
            PacketDecision::Transmit { .. }
        ));
        sequence = sequence.wrapping_add(first.len() as u32);

        let post = b"POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: 70000\r\n\r\n";
        assert!(matches!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_packet(client, server, 0x18, 64, sequence, post),
            ),
            PacketDecision::Transmit { .. }
        ));
        let body_start = sequence.wrapping_add(post.len() as u32);
        let body_end = body_start.wrapping_add(70000);
        let fake = b"GET /inside-body HTTP/1.1\r\nHost: example.test\r\n\r\n";
        let mut body = vec![b'x'; 70000];
        body[..fake.len()].copy_from_slice(fake);
        for (index, chunk) in body.chunks(1400).enumerate() {
            let body_sequence = body_start.wrapping_add((index * 1400) as u32);
            assert_eq!(
                decide_with_session(
                    &mut sessions,
                    &plan,
                    &ipv4_tcp_packet(client, server, 0x18, 64, body_sequence, chunk),
                ),
                PacketDecision::Accept,
                "данные тела POST не должны получать план",
            );
        }

        let second = b"GET /after-upload HTTP/1.1\r\nHost: example.test\r\n\r\n";
        assert!(matches!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_packet(client, server, 0x18, 64, body_end, second),
            ),
            PacketDecision::Transmit { .. }
        ));
    }

    #[test]
    fn r2o_http_keepalive_пропускает_конвейер_и_пересечённую_границу() {
        let plan = http_split_plan();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 80);
        let mut sessions = TcpSessions::default();
        let mut sequence = 1000_u32;
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x02, 64, sequence, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
        );
        sequence = sequence.wrapping_add(1);

        let pipelined = b"GET /one HTTP/1.1\r\nHost: example.test\r\n\r\nGET /two HTTP/1.1\r\nHost: example.test\r\n\r\n";
        assert!(matches!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_packet(client, server, 0x18, 64, sequence, pipelined),
            ),
            PacketDecision::Transmit { .. }
        ));
        let second = b"GET /later HTTP/1.1\r\nHost: example.test\r\n\r\n";
        assert_eq!(
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_packet(client, server, 0x18, 64, sequence.wrapping_add(39), second,),
            ),
            PacketDecision::Accept,
            "конвейер делает следующую границу неоднозначной",
        );

        let mut crossed = TcpSessions::default();
        sequence = 5000;
        decide_with_session(
            &mut crossed,
            &plan,
            &ipv4_tcp_packet(client, server, 0x02, 64, sequence, &[]),
        );
        decide_with_session(
            &mut crossed,
            &plan,
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
        );
        sequence = sequence.wrapping_add(1);
        let post = b"POST /x HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\n\r\n";
        assert!(matches!(
            decide_with_session(
                &mut crossed,
                &plan,
                &ipv4_tcp_packet(client, server, 0x18, 64, sequence, post),
            ),
            PacketDecision::Transmit { .. }
        ));
        let boundary = sequence.wrapping_add(post.len() as u32).wrapping_add(5);
        let mut combined = b"abcde".to_vec();
        combined.extend_from_slice(second);
        assert_eq!(
            decide_with_session(
                &mut crossed,
                &plan,
                &ipv4_tcp_packet(
                    client,
                    server,
                    0x18,
                    64,
                    boundary.wrapping_sub(5),
                    &combined,
                ),
            ),
            PacketDecision::Accept,
            "сегмент, пересёкший границу тела и запроса, пропускается",
        );
        assert_eq!(
            decide_with_session(
                &mut crossed,
                &plan,
                &ipv4_tcp_packet(client, server, 0x18, 64, boundary, second),
            ),
            PacketDecision::Accept,
            "после пересечения границы поток больше не классифицируется",
        );
    }

    #[test]
    fn r2o_http_неоднозначный_framing_не_задаёт_следующую_границу() {
        for request in [
            b"POST /x HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n"
                .as_slice(),
            b"GET / HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket\r\n\r\n",
            b"POST /x HTTP/1.1\r\nHost: example.test\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
            b"POST /x HTTP/1.1\r\nHost: example.test\r\nBad Header: x\r\n\r\n",
        ] {
            let parsed = r2o_core::httpup::r2o_http_plan_request(request).unwrap();
            assert!(parsed.host_range.end <= request.len());
            assert_eq!(parsed.end_offset, None);
            assert!(!r2o_core::httpup::request_safe(request));
        }

        assert!(
            r2o_core::httpup::r2o_http_plan_request(b"GET / HTTP/1.1\r\nHost: 192.0.2.1\r\n\r\n")
                .is_none()
        );
    }

    #[test]
    fn r2o_http_keepalive_считает_поздние_невыравненные_и_открытые_концы() {
        let plan = http_split_plan();
        let client = ([192, 0, 2, 10], 41000);
        let server = ([198, 51, 100, 20], 80);
        let mut sessions = TcpSessions::default();
        let mut sequence = 1000_u32;
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x02, 64, sequence, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
        );
        sequence = sequence.wrapping_add(1);
        let first = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x18, 64, sequence, first),
        );
        sequence = sequence.wrapping_add(first.len() as u32);
        let post = b"POST /x HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\n\r\n";
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x18, 64, sequence, post),
        );
        let crossing = b"abcdeGET /next HTTP/1.1\r\nHost: example.test\r\n\r\n";
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(
                client,
                server,
                0x18,
                64,
                sequence.wrapping_add(post.len() as u32),
                crossing,
            ),
        );

        let next_client = (client.0, client.1 + 1);
        let next_sequence = 5000_u32;
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(next_client, server, 0x02, 64, next_sequence, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, next_client, 0x12, 124, 1900, &[]),
        );
        let chunked =
            b"POST /x HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n";
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(
                next_client,
                server,
                0x18,
                64,
                next_sequence.wrapping_add(1),
                chunked,
            ),
        );

        let stats = sessions.r2o_http_keepalive_stats();
        assert_eq!(stats.later, 1);
        assert_eq!(stats.unaligned, 1);
        assert_eq!(stats.open_end, 1);
    }

    #[test]
    fn r2o_tcp_сводка_нагрузки_разделяет_направление_окно_и_sni() {
        let mut sessions = TcpSessions::default();
        let plan = Plan::default();
        let server = ([198, 51, 100, 20], 443);
        let client = ([192, 0, 2, 10], 41000);
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x02, 64, 1000, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x12, 124, 900, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x10, 64, 1001, &[]),
        );
        let not_hello = [0x16, 0x03, 0x03];
        for index in 0..6 {
            decide_with_session(
                &mut sessions,
                &plan,
                &ipv4_tcp_packet(client, server, 0x18, 64, 1001 + index, &not_hello),
            );
        }
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x18, 64, 2000, &not_hello),
        );
        let after_window_hello = client_hello();
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(client, server, 0x18, 64, 2100, &after_window_hello),
        );
        assert_eq!(sessions.r2o_tcp_hello_flows(), 0);
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, client, 0x18, 124, 900, &[0x17, 3, 3]),
        );

        let partial_client = (client.0, client.1 + 1);
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(partial_client, server, 0x02, 64, 3000, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(server, partial_client, 0x12, 124, 4000, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(partial_client, server, 0x10, 64, 3001, &[]),
        );
        let mut hello = client_hello_with_sni();
        hello.truncate(60);
        let partial = r2o_core::tls::parse(&hello);
        assert!(partial.is_client_hello);
        assert!(partial.sni_range.is_none());
        assert!(partial.record_end.is_none());
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(partial_client, server, 0x18, 64, 3001, &hello),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(partial_client, server, 0x18, 64, 3061, &[1, 2, 3]),
        );

        let http_client = (client.0, client.1 + 2);
        let http_server = (server.0, 80);
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(http_client, http_server, 0x02, 64, 5000, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(http_server, http_client, 0x12, 124, 6000, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(http_client, http_server, 0x10, 64, 5001, &[]),
        );
        decide_with_session(
            &mut sessions,
            &plan,
            &ipv4_tcp_packet(
                http_client,
                http_server,
                0x18,
                64,
                5001,
                b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n",
            ),
        );

        let stats = sessions.r2o_tcp_payload_stats();
        assert_eq!(stats.reverse, 1);
        assert_eq!(stats.after_hello, 1);
        assert_eq!(stats.late, 2);
        assert_eq!(stats.not_hello, 6);
        assert_eq!(stats.last_first_byte, 0x16);
        assert_eq!(stats.sni_next_seg, 1);
        println!(
            "СВОДКА {} {} {} {} {:02x} {}",
            stats.reverse,
            stats.after_hello,
            stats.late,
            stats.not_hello,
            stats.last_first_byte,
            stats.sni_next_seg
        );
    }

    proptest! {
        #[test]
        fn r2o_http_content_length_задаёт_точную_границу(
            first in any::<u32>(),
            body_len in 1_u32..10_000,
        ) {
            let request = format!(
                "POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: {body_len}\r\n\r\n"
            );
            let parsed = r2o_core::httpup::r2o_http_plan_request(request.as_bytes()).unwrap();
            prop_assert_eq!(parsed.end_offset, Some(request.len() + body_len as usize));

            let mut sequence = r2o_core::httpup::R2oHttpRequestSequence::new(first);
            prop_assert!(sequence.observe(first, request.as_bytes()));
            let body_sequence = first.wrapping_add(request.len() as u32);
            prop_assert!(!sequence.candidate(body_sequence, body_len as usize));
            let next_sequence = body_sequence.wrapping_add(body_len);
            let next = b"GET /next HTTP/1.1\r\nHost: example.test\r\n\r\n";
            prop_assert!(sequence.candidate(next_sequence, next.len()));
            prop_assert!(sequence.observe(next_sequence, next));
        }
    }

    #[test]
    fn tcp_plan_over_wire_batch_limit_is_reported_as_refused() {
        let plan = Plan::parse(&plan_bytes(
            3,
            &[
                tlv(0x0002, &[6, 1]),
                tlv(0x0100, &[0, 0, 0, 1]),
                tlv(0x0108, &[0, 0, 0, 1]),
            ],
        ))
        .unwrap();
        let input = ipv4_tcp(&client_hello(), 700);

        assert_eq!(
            decide(&plan, &input),
            PacketDecision::Refused { plan_id: [0; 16] }
        );
    }

    #[test]
    fn partial_tls_client_hello_can_split_at_its_complete_sni() {
        let plan = Plan::parse(&plan_bytes(
            2,
            &[tlv(0x0002, &[6, 1]), tlv(0x0100, &[0, 5, 0, 0])],
        ))
        .unwrap();
        let hello = client_hello_with_sni_and_large_extension();
        let first_segment_len = 73;
        let input = ipv4_tcp(&hello[..first_segment_len], 700);

        let PacketDecision::Transmit { packets, fate } = decide(&plan, &input) else {
            panic!("a complete SNI in a partial ClientHello should permit its split");
        };
        assert_eq!(fate, OriginalFate::Drop);
        assert_eq!(packets.len(), 2);
        let first = PacketView::parse(&packets[0].packet).unwrap();
        let first_tcp = first.tcp_segment(&packets[0].packet).unwrap();
        assert_eq!(first_tcp.payload.len(), 67);
        let second = PacketView::parse(&packets[1].packet).unwrap();
        let second_tcp = second.tcp_segment(&packets[1].packet).unwrap();
        assert_eq!(second_tcp.sequence, 767);
        assert_eq!(&packets[1].packet[second_tcp.payload.clone()], b"e.test");
    }

    #[test]
    fn tcp_маршрутный_mtu_ограничивает_каждую_посылку_полезной_нагрузки() {
        let plan = Plan::parse(&plan_bytes(
            0,
            &[
                tlv(0x0002, &[6, 1]),
                tlv(0x0010, &[0, 1, b'F', b'A', b'K', b'E']),
                tlv(0x0101, &[0, 1, 0, 0, 1, 0, 0, 0, 0, 0]),
                tlv(0x0105, &[0, 0, 0x3a, 0x98]),
            ],
        ))
        .unwrap();
        let packet = ipv4_tcp(&client_hello_with_sni_and_large_extension(), 700);
        let mut sessions = TcpSessions::default();
        let PacketDecision::Transmit { packets, .. } =
            decide_with_session_mtu(&mut sessions, &plan, &packet, 128)
        else {
            panic!("маршрутный предел должен разбить TCP-посылки плана");
        };

        let mut fake_packets = 0;
        let mut payload_packets = 0;
        for emitted in packets
            .iter()
            .filter(|emitted| emitted.kind == EmitKind::Fake)
        {
            let view = PacketView::parse(&emitted.packet).unwrap();
            let tcp = view.tcp_segment(&emitted.packet).unwrap();
            assert_eq!(tcp.payload.len(), 4);
            fake_packets += 1;
        }
        for emitted in packets
            .iter()
            .filter(|emitted| emitted.kind == EmitKind::Payload)
        {
            let view = PacketView::parse(&emitted.packet).unwrap();
            let tcp = view.tcp_segment(&emitted.packet).unwrap();
            assert!(tcp.payload.len() <= 128);
            payload_packets += 1;
        }
        assert_eq!(fake_packets, 1);
        assert!(payload_packets > 2);
    }

    #[test]
    fn delayed_tcp_fakes_are_returned_with_their_relative_deadlines() {
        let plan = Plan::parse(&plan_bytes(
            0,
            &[
                tlv(0x0002, &[6, 1]),
                tlv(0x0010, &[0, 1, b'F', b'A', b'K', b'E']),
                tlv(0x0101, &[0, 1, 0, 0, 2, 0, 0, 1, 0x86, 0xa0]),
            ],
        ))
        .unwrap();
        assert!(validate_runtime_plan(&plan).is_ok());

        let PacketDecision::Transmit { packets, fate } =
            decide(&plan, &ipv4_tcp(&client_hello(), 700))
        else {
            panic!("delayed fake plan should produce a scheduled emission batch");
        };
        assert_eq!(fate, OriginalFate::Pass);
        assert_eq!(packets.len(), 2);
        assert_eq!(packets[0].delay_us, 0);
        assert_eq!(packets[1].delay_us, 100_000);
    }

    fn qsplit_plan() -> Plan {
        Plan::parse(&plan_bytes(10, &[tlv(0x0002, &[17, 2]), tlv(0x010f, &[1])])).unwrap()
    }

    fn udplen_refusal_plan() -> Plan {
        Plan::parse(&plan_bytes(
            9,
            &[
                tlv(0x0001, &[0x77; 16]),
                tlv(0x0002, &[17, 2]),
                tlv(0x010e, &u16::MAX.to_be_bytes()),
            ],
        ))
        .unwrap()
    }

    fn quic_ipfrag_plan(shape: u8) -> Plan {
        Plan::parse(&plan_bytes(
            7,
            &[tlv(0x0002, &[17, 2]), tlv(0x010c, &[shape])],
        ))
        .unwrap()
    }

    fn udplen_plan(increment: u16) -> Plan {
        Plan::parse(&plan_bytes(
            9,
            &[tlv(0x0002, &[17, 2]), tlv(0x010e, &increment.to_be_bytes())],
        ))
        .unwrap()
    }

    fn r2o_quic_clearance_plan() -> Plan {
        let mut payload = vec![0, 1];
        payload.extend_from_slice(&[0; 16]);
        Plan::parse(&plan_bytes(
            10,
            &[
                tlv(0x0002, &[17, 2]),
                tlv(0x0010, &payload),
                tlv(0x0101, &[0, 1, 0, 0, 1, 0, 0, 0, 0, 0]),
            ],
        ))
        .unwrap()
    }

    fn r2o_quic_ttl_probe_plan() -> Plan {
        let mut payload = vec![0, 1];
        payload.extend_from_slice(r2o_core::plan::R2O_QUIC_TTL_PROBE_PAYLOAD);
        Plan::parse(&plan_bytes(
            10,
            &[
                tlv(0x0002, &[17, 2]),
                tlv(0x0010, &payload),
                tlv(0x0011, &[0, 1, 3, 0, 0, 0, 0, 0]),
                tlv(0x0101, &[0, 1, 0, 1, 2, 0, 0, 0, 0, 0]),
            ],
        ))
        .unwrap()
    }

    fn tcp_fake_plan() -> Plan {
        Plan::parse(&plan_bytes(
            0,
            &[
                tlv(0x0002, &[6, 1]),
                tlv(0x0010, &[0, 1, b'F', b'A', b'K', b'E']),
                tlv(0x0101, &[0, 1, 0, 0, 1, 0, 0, 0, 0, 0]),
            ],
        ))
        .unwrap()
    }

    fn tcp_fake_plan_with_rst_guard() -> Plan {
        Plan::parse(&plan_bytes(
            0,
            &[
                tlv(0x0002, &[6, 1]),
                tlv(0x0010, &[0, 1, b'F', b'A', b'K', b'E']),
                tlv(0x0101, &[0, 1, 0, 0, 1, 0, 0, 0, 0, 0]),
                tlv(0x0104, &[1]),
            ],
        ))
        .unwrap()
    }

    fn tcp_guard_only_plan() -> Plan {
        Plan::parse(&plan_bytes(0, &[tlv(0x0002, &[6, 1]), tlv(0x0104, &[1])])).unwrap()
    }

    fn http_split_plan() -> Plan {
        Plan::parse(&plan_bytes(
            11,
            &[tlv(0x0002, &[6, 4]), tlv(0x0100, &[0, 5, 0, 0])],
        ))
        .unwrap()
    }

    fn plan_bytes(minexec: u16, records: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&r2o_core::plan::PLAN_MAGIC);
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&minexec.to_be_bytes());
        bytes.extend_from_slice(&0_u16.to_be_bytes());
        bytes.extend_from_slice(&(records.len() as u16).to_be_bytes());
        for record in records {
            bytes.extend_from_slice(record);
        }
        bytes
    }

    fn tlv(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(4 + value.len());
        bytes.extend_from_slice(&kind.to_be_bytes());
        bytes.extend_from_slice(&(value.len() as u16).to_be_bytes());
        bytes.extend_from_slice(value);
        bytes
    }

    fn ipv4_udp(payload: &[u8]) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let mut packet = vec![0; 20 + udp_len];
        packet[0] = 0x45;
        let ip_len = packet.len() as u16;
        packet[2..4].copy_from_slice(&ip_len.to_be_bytes());
        packet[4..6].copy_from_slice(&0x1234_u16.to_be_bytes());
        packet[6..8].copy_from_slice(&0x4000_u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
        packet[16..20].copy_from_slice(&[198, 51, 100, 2]);
        packet[20..22].copy_from_slice(&12345_u16.to_be_bytes());
        packet[22..24].copy_from_slice(&443_u16.to_be_bytes());
        packet[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        packet[28..].copy_from_slice(payload);
        packet
    }

    fn ipv6_udp(payload: &[u8]) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let mut packet = vec![0; 40 + udp_len];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        packet[6] = 17;
        packet[7] = 64;
        packet[8..24].copy_from_slice(
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        packet[24..40].copy_from_slice(
            &"2001:db8::2"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        packet[40..42].copy_from_slice(&12345_u16.to_be_bytes());
        packet[42..44].copy_from_slice(&443_u16.to_be_bytes());
        packet[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
        packet[48..].copy_from_slice(payload);
        packet
    }

    fn ipv4_tcp(payload: &[u8], sequence: u32) -> Vec<u8> {
        ipv4_tcp_packet(
            ([192, 0, 2, 10], 41000),
            ([198, 51, 100, 20], 443),
            0x18,
            64,
            sequence,
            payload,
        )
    }

    fn ipv4_tcp_with_ack(
        source: ([u8; 4], u16),
        destination: ([u8; 4], u16),
        flags: u8,
        ttl: u8,
        sequence: u32,
        acknowledgment: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut packet = ipv4_tcp_packet(source, destination, flags, ttl, sequence, payload);
        packet[28..32].copy_from_slice(&acknowledgment.to_be_bytes());
        packet
    }

    fn ipv4_tcp_packet(
        source: ([u8; 4], u16),
        destination: ([u8; 4], u16),
        flags: u8,
        ttl: u8,
        sequence: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut packet = vec![0; 40 + payload.len()];
        packet[0] = 0x45;
        let total_len = packet.len() as u16;
        packet[2..4].copy_from_slice(&total_len.to_be_bytes());
        packet[8] = ttl;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&source.0);
        packet[16..20].copy_from_slice(&destination.0);
        packet[20..22].copy_from_slice(&source.1.to_be_bytes());
        packet[22..24].copy_from_slice(&destination.1.to_be_bytes());
        packet[24..28].copy_from_slice(&sequence.to_be_bytes());
        packet[32] = 0x50;
        packet[33] = flags;
        packet[34..36].copy_from_slice(&4096u16.to_be_bytes());
        packet[40..].copy_from_slice(payload);
        packet
    }

    fn client_hello() -> Vec<u8> {
        let mut hello = vec![0x16, 0x03, 0x03, 0, 47, 1, 0, 0, 43, 0x03, 0x03];
        hello.extend_from_slice(&[0; 32]);
        hello.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0, 0, 0]);
        hello
    }

    fn flow_unfit_client_hello() -> Vec<u8> {
        let host = b"hetzner.com";
        let mut body = vec![0x03, 0x03];
        body.extend(0_u8..32);
        body.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
        let mut extension = vec![
            0,
            0,
            0,
            (5 + host.len()) as u8,
            0,
            (3 + host.len()) as u8,
            0,
            0,
            host.len() as u8,
        ];
        extension.extend_from_slice(host);
        body.push(0);
        body.push(extension.len() as u8);
        body.extend_from_slice(&extension);

        let mut handshake = vec![
            1,
            (body.len() >> 16) as u8,
            (body.len() >> 8) as u8,
            body.len() as u8,
        ];
        handshake.extend_from_slice(&body);
        let mut record = vec![
            0x16,
            0x03,
            0x01,
            (handshake.len() >> 8) as u8,
            handshake.len() as u8,
        ];
        record.extend_from_slice(&handshake);
        record
    }

    // Расположение байтов отражает донорский путь данных/test_session.c build_pkt/build_pkt_ts.
    fn flow_unfit_client_packet(
        source_port: u16,
        flags: u8,
        payload: &[u8],
        timestamp: bool,
    ) -> Vec<u8> {
        let options: &[u8] = if timestamp {
            &[1, 1, 8, 10, 0x00, 0x12, 0x34, 0x56, 0, 0, 0, 0]
        } else {
            &[]
        };
        let tcp_header_len = 20 + options.len();
        let mut packet = vec![0; 20 + tcp_header_len + payload.len()];
        packet[0] = 0x45;
        let total_len = packet.len() as u16;
        packet[2..4].copy_from_slice(&total_len.to_be_bytes());
        packet[4..6].copy_from_slice(&0x1000_u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&[192, 168, 1, 67]);
        packet[16..20].copy_from_slice(&[1, 2, 3, 4]);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&443_u16.to_be_bytes());
        packet[24..28].copy_from_slice(&(1000_u32 + u32::from(flags & 0x02 == 0)).to_be_bytes());
        if flags & 0x10 != 0 {
            packet[28..32].copy_from_slice(&5001_u32.to_be_bytes());
        }
        packet[32] = ((tcp_header_len / 4) as u8) << 4;
        packet[33] = flags;
        packet[34..36].copy_from_slice(&64240_u16.to_be_bytes());
        packet[40..40 + options.len()].copy_from_slice(options);
        packet[40 + options.len()..].copy_from_slice(payload);
        packet
    }

    // Расположение байтов отражает донорский путь данных/test_session.c build_rev_pkt.
    fn flow_unfit_server_packet(client_port: u16, flags: u8) -> Vec<u8> {
        let mut packet = vec![0; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40_u16.to_be_bytes());
        packet[4..6].copy_from_slice(&0x2000_u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&[1, 2, 3, 4]);
        packet[16..20].copy_from_slice(&[192, 168, 1, 67]);
        packet[20..22].copy_from_slice(&443_u16.to_be_bytes());
        packet[22..24].copy_from_slice(&client_port.to_be_bytes());
        packet[24..28].copy_from_slice(&5000_u32.to_be_bytes());
        packet[28..32].copy_from_slice(&1001_u32.to_be_bytes());
        packet[32] = 0x50;
        packet[33] = flags;
        packet[34..36].copy_from_slice(&64240_u16.to_be_bytes());
        packet
    }

    fn client_hello_with_sni() -> Vec<u8> {
        let host = b"example.test";
        let mut sni = Vec::new();
        sni.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni.extend_from_slice(host);

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0_u16.to_be_bytes());
        extensions.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni);

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0; 32]);
        body.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut handshake = vec![1];
        handshake.extend_from_slice(&[
            ((body.len() >> 16) & 0xff) as u8,
            ((body.len() >> 8) & 0xff) as u8,
            (body.len() & 0xff) as u8,
        ]);
        handshake.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x03];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    fn client_hello_with_sni_and_large_extension() -> Vec<u8> {
        client_hello_with_sni_and_large_extension_for(b"example.test")
    }

    fn client_hello_with_sni_and_large_extension_for(host: &[u8]) -> Vec<u8> {
        let mut sni_data = Vec::new();
        sni_data.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        sni_data.push(0);
        sni_data.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_data.extend_from_slice(host);
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0_u16.to_be_bytes());
        extensions.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_data);
        extensions.extend_from_slice(&0x0015_u16.to_be_bytes());
        extensions.extend_from_slice(&400_u16.to_be_bytes());
        extensions.extend_from_slice(&[0x5a; 400]);

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0; 32]);
        body.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut handshake = vec![1];
        handshake.extend_from_slice(&[
            ((body.len() >> 16) & 0xff) as u8,
            ((body.len() >> 8) & 0xff) as u8,
            (body.len() & 0xff) as u8,
        ]);
        handshake.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x03];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    fn assert_udp_checksum_valid(packet: &[u8]) {
        let view = PacketView::parse(packet).unwrap();
        let mut expected = packet.to_vec();
        expected[view.l4_offset + 6..view.l4_offset + 8].fill(0);
        super::update_udp_checksum(&mut expected, &view).unwrap();
        assert_eq!(
            &packet[view.l4_offset + 6..view.l4_offset + 8],
            &expected[view.l4_offset + 6..view.l4_offset + 8]
        );
    }

    fn assert_ipv4_checksum_valid(packet: &[u8], header_len: usize) {
        let mut sum = 0_u64;
        for word in packet[..header_len].chunks(2) {
            sum += u64::from(u16::from_be_bytes([word[0], word[1]]));
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        assert_eq!(sum, 0xffff);
    }
}

#[cfg(test)]
mod layout_tests {
    #[test]
    fn компактная_раскладка_структур() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(std::mem::size_of::<super::TcpSession>(), 392);
            assert_eq!(std::mem::align_of::<super::TcpSession>(), 8);
            assert_eq!(std::mem::size_of::<super::TcpSessionFlags>(), 4);
            assert_eq!(std::mem::align_of::<super::TcpSessionFlags>(), 4);
            assert_eq!(std::mem::size_of::<super::TcpSessions>(), 888);
            assert_eq!(std::mem::align_of::<super::TcpSessions>(), 8);
        }
        #[cfg(target_pointer_width = "32")]
        {
            assert_eq!(std::mem::size_of::<super::TcpSession>(), 348);
            assert_eq!(std::mem::align_of::<super::TcpSession>(), 4);
            assert_eq!(std::mem::size_of::<super::TcpSessionFlags>(), 4);
            assert_eq!(std::mem::align_of::<super::TcpSessionFlags>(), 4);
            assert_eq!(std::mem::size_of::<super::TcpSessions>(), 632);
            assert_eq!(std::mem::align_of::<super::TcpSessions>(), 4);
        }
    }
}
