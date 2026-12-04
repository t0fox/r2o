use crate::engine::WirePacket;
use r2o_core::packet::PacketView;
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

const MAX_FLOW_IDLE: Duration = Duration::from_secs(120);
pub const MAX_SCHEDULED_PACKETS: usize = 128;
static NEXT_QUEUE: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct Endpoint {
    address: IpAddr,
    port: u16,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct FlowKey {
    first: Endpoint,
    second: Endpoint,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct FlowTicket {
    generation: NonZeroU64,
    slot: u32,
    queue: u32,
}

struct FlowState {
    last_seen: Instant,
    fin_mask: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScheduledOwner {
    /// Посылка плана, привязанная к потоку (production-путь).
    Flow(FlowTicket),
    /// Отложенный UDP-хвост, владеющий NFQUEUE-ID до выдачи.
    Owned(u32),
    /// Лабораторная посылка без потока (paired differential).
    Raw,
}

struct ScheduledPacket {
    due: Instant,
    owner: ScheduledOwner,
    packet: WirePacket,
}

/// Исход `pop_due_ex`; повторяет коды C `d2k_sched_pop_due_ex`.
pub enum ScheduledPop {
    Emitted {
        packet: WirePacket,
        owner: ScheduledOwner,
    },
    /// Владеющая посылка не влезла в буфер: ID возвращается вызывающему.
    OversizedOwned { owner_id: u32 },
    /// Обычная посылка не влезла и выброшена (C возвращает 0).
    Dropped,
    /// Созревших нет.
    Empty,
}

struct Batch {
    generation: NonZeroU64,
    flow: usize,
    pending: usize,
    unqueued: usize,
    direction: u8,
}

enum Slot<T> {
    Live(T),
    Free(usize),
}

struct Slots<T> {
    values: Vec<Slot<T>>,
    first_free: usize,
}

impl<T> Slots<T> {
    const END: usize = usize::MAX;

    fn new() -> Self {
        Self {
            values: Vec::new(),
            first_free: Self::END,
        }
    }

    fn reserve_one(&mut self) -> bool {
        self.first_free != Self::END || self.values.try_reserve(1).is_ok()
    }

    fn next_slot(&self) -> usize {
        if self.first_free == Self::END {
            self.values.len()
        } else {
            self.first_free
        }
    }

    fn insert(&mut self, value: T) -> usize {
        let index = self.next_slot();
        if self.first_free == Self::END {
            self.values.push(Slot::Live(value));
        } else {
            let slot = &mut self.values[index];
            let Slot::Free(next) = std::mem::replace(slot, Slot::Live(value)) else {
                unreachable!("свободная ячейка занята");
            };
            self.first_free = next;
        }
        index
    }

    fn get(&self, index: usize) -> Option<&T> {
        match self.values.get(index)? {
            Slot::Live(value) => Some(value),
            Slot::Free(_) => None,
        }
    }

    fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        match self.values.get_mut(index)? {
            Slot::Live(value) => Some(value),
            Slot::Free(_) => None,
        }
    }

    fn remove(&mut self, index: usize) -> T {
        let old = std::mem::replace(&mut self.values[index], Slot::Free(self.first_free));
        let Slot::Live(value) = old else {
            unreachable!("освобождаемая ячейка пуста");
        };
        self.first_free = index;
        value
    }
}

pub struct ScheduledQueue {
    capacity: usize,
    slot_size: usize,
    entries: Vec<ScheduledPacket>,
    flows: HashMap<FlowKey, usize>,
    flow_states: Slots<FlowState>,
    // Нижняя граница last_seen. При пустой таблице определяет срок освобождения резерва.
    oldest_flow_seen: Option<Instant>,
    batches: Slots<Batch>,
    reserved_packets: usize,
    next_batch: NonZeroU64,
    cancel_revision: u64,
    refusals: u64,
    queue: u32,
}

impl ScheduledQueue {
    pub fn with_capacity(capacity: usize) -> io::Result<Self> {
        Self::with_limits(capacity, 65536)
    }

    /// Вместимость и предельный размер посылки — как `d2k_sched_new`.
    pub fn with_limits(capacity: usize, slot_size: usize) -> io::Result<Self> {
        if capacity == 0 || slot_size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "scheduler должен иметь ненулевую вместимость и слот",
            ));
        }
        let queue = NEXT_QUEUE
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| io::Error::other("исчерпаны идентификаторы очередей"))?;
        Ok(Self {
            capacity,
            slot_size,
            entries: Vec::new(),
            flows: HashMap::new(),
            flow_states: Slots::new(),
            oldest_flow_seen: None,
            batches: Slots::new(),
            reserved_packets: 0,
            next_batch: NonZeroU64::MIN,
            cancel_revision: 0,
            refusals: 0,
            queue,
        })
    }

    pub fn reserve(&mut self, flow_packet: &[u8], count: usize) -> Option<FlowTicket> {
        let now = Instant::now();
        self.expire(now);
        let (key, direction, flags) = flow_identity(flow_packet)?;
        if flags & (0x01 | 0x04) != 0 {
            return None;
        }
        if flags & 0x02 != 0 && flags & 0x10 == 0 {
            self.cancel_flow(key, now);
        }
        let used = self.entries.len().checked_add(self.reserved_packets)?;
        if count == 0 {
            return None;
        }
        let available = self.capacity.saturating_sub(used);
        if count > available {
            self.refusals = self
                .refusals
                .saturating_add(count.saturating_sub(available) as u64);
            return None;
        }
        let existing = self.flows.get(&key).copied();
        if existing
            .and_then(|id| self.flow_states.get(id))
            .is_some_and(|flow| flow.fin_mask & direction != 0)
        {
            return None;
        }
        let generation = self.next_batch;
        let next_batch = generation.checked_add(1)?;
        let slot = u32::try_from(self.batches.next_slot()).ok()?;
        if (existing.is_none()
            && (self.flows.len() >= self.capacity
                || self.flows.try_reserve(1).is_err()
                || !self.flow_states.reserve_one()))
            || self
                .entries
                .try_reserve(self.reserved_packets + count)
                .is_err()
            || !self.batches.reserve_one()
        {
            return None;
        }
        let flow = if let Some(id) = existing {
            self.flow_states
                .get_mut(id)
                .expect("поток найден")
                .last_seen = now;
            id
        } else {
            let id = self.flow_states.insert(FlowState {
                last_seen: now,
                fin_mask: 0,
            });
            self.flows.insert(key, id);
            id
        };
        self.note_flow_seen(now);
        self.next_batch = next_batch;
        self.reserved_packets += count;
        self.batches.insert(Batch {
            generation,
            flow,
            pending: count,
            unqueued: count,
            direction,
        });
        Some(FlowTicket {
            generation,
            slot,
            queue: self.queue,
        })
    }

    pub fn push_reserved(
        &mut self,
        ticket: FlowTicket,
        due: Instant,
        packet: WirePacket,
    ) -> Result<(), WirePacket> {
        if ticket.queue != self.queue {
            return Err(packet);
        }
        let Some(batch) = self.batches.get_mut(ticket.slot as usize) else {
            return Err(packet);
        };
        if batch.generation != ticket.generation || batch.unqueued == 0 {
            return Err(packet);
        }
        batch.unqueued -= 1;
        self.reserved_packets -= 1;
        self.insert(due, packet, ScheduledOwner::Flow(ticket));
        Ok(())
    }

    /// Лабораторная посылка без потока: сравнивает ядро очереди с C.
    pub fn push_raw(&mut self, due: Instant, packet: WirePacket) -> Result<(), WirePacket> {
        self.push_owner(due, packet, ScheduledOwner::Raw)
    }

    /// Отложенный UDP-хвост, владеющий NFQUEUE-ID до выдачи.
    pub fn push_owned(
        &mut self,
        due: Instant,
        packet: WirePacket,
        owner_id: u32,
    ) -> Result<(), WirePacket> {
        self.push_owner(due, packet, ScheduledOwner::Owned(owner_id))
    }

    fn push_owner(
        &mut self,
        due: Instant,
        packet: WirePacket,
        owner: ScheduledOwner,
    ) -> Result<(), WirePacket> {
        // C `push`: пустая посылка — -2 без счётчика; слишком длинная и
        // переполнение — -2/-1 со счётчиком отказов.
        if packet.packet.is_empty() {
            return Err(packet);
        }
        if packet.packet.len() > self.slot_size {
            self.refusals = self.refusals.saturating_add(1);
            return Err(packet);
        }
        if self.entries.len().saturating_add(self.reserved_packets) >= self.capacity
            || self.entries.try_reserve(self.reserved_packets + 1).is_err()
        {
            self.refusals = self.refusals.saturating_add(1);
            return Err(packet);
        }
        self.insert(due, packet, owner);
        Ok(())
    }

    fn insert(&mut self, due: Instant, packet: WirePacket, owner: ScheduledOwner) {
        // Пакет с равным сроком встаёт после всех уже принятых пакетов.
        let index = self.entries.partition_point(|entry| entry.due <= due);
        self.entries
            .insert(index, ScheduledPacket { due, owner, packet });
    }

    /// Увеличить предельный размер слота; коды как `d2k_sched_grow_slot_size`.
    pub fn grow_slot_size(&mut self, slot_size: usize) -> i32 {
        if slot_size == 0 {
            return -1;
        }
        if slot_size <= self.slot_size {
            return 0;
        }
        if self.capacity > usize::MAX / slot_size {
            return -1;
        }
        self.slot_size = slot_size;
        1
    }

    /// Забрать созревшую посылку с C-семантикой `d2k_sched_pop_due_ex`.
    pub fn pop_due_ex(&mut self, now: Instant, outcap: usize) -> ScheduledPop {
        self.expire(now);
        let Some(entry) = self.entries.first() else {
            return ScheduledPop::Empty;
        };
        if entry.due > now {
            return ScheduledPop::Empty;
        }
        let oversized = entry.packet.packet.len() > outcap;
        let removed = self.pop_first();
        if oversized {
            self.refusals = self.refusals.saturating_add(1);
            return match removed.owner {
                ScheduledOwner::Owned(owner_id) => ScheduledPop::OversizedOwned { owner_id },
                _ => ScheduledPop::Dropped,
            };
        }
        ScheduledPop::Emitted {
            packet: removed.packet,
            owner: removed.owner,
        }
    }

    pub fn next_due(&self) -> Option<Instant> {
        self.entries.first().map(|entry| entry.due)
    }

    pub fn observe(&mut self, packet: &[u8], now: Instant) {
        self.expire(now);
        if self.flows.is_empty() {
            return;
        }
        let Some((key, direction, flags)) = flow_identity(packet) else {
            return;
        };
        let Some(&flow_id) = self.flows.get(&key) else {
            return;
        };
        if flags & 0x04 != 0 || flags & 0x02 != 0 && flags & 0x10 == 0 {
            self.cancel_flow(key, now);
            return;
        }
        let flow = self.flow_states.get_mut(flow_id).expect("поток найден");
        flow.last_seen = now;
        if flags & 0x01 != 0 {
            flow.fin_mask |= direction;
            if flow.fin_mask == 0x03 {
                self.cancel_flow(key, now);
                return;
            }
            self.discard_cancelled_batches();
        }
        self.note_flow_seen(now);
    }

    pub fn pop_due(&mut self, now: Instant) -> Option<(WirePacket, FlowTicket)> {
        self.expire(now);
        let entry = self.entries.first()?;
        if entry.due > now || !matches!(entry.owner, ScheduledOwner::Flow(_)) {
            return None;
        }
        let scheduled = self.pop_first();
        match scheduled.owner {
            ScheduledOwner::Flow(ticket) => Some((scheduled.packet, ticket)),
            _ => None,
        }
    }

    pub fn has_pending(&self, ticket: FlowTicket) -> bool {
        ticket.queue == self.queue
            && self
                .batches
                .get(ticket.slot as usize)
                .is_some_and(|batch| batch.generation == ticket.generation)
    }

    /// Проверить, отменялись ли пачки с последней сверки вызывающего кода.
    /// Обычная отправка обрабатывается отдельно при извлечении пакета.
    pub fn cancellations_changed(&self, checked: &mut u64) -> bool {
        std::mem::replace(checked, self.cancel_revision) != self.cancel_revision
    }

    pub fn timeout_ms(&self, now: Instant, max_ms: i32) -> i32 {
        let Some(next) = self.next_due() else {
            return max_ms.max(0);
        };
        if next <= now || max_ms <= 0 {
            return 0;
        }
        let nanos = next.duration_since(now).as_nanos();
        let milliseconds = nanos.div_ceil(1_000_000).min(i32::MAX as u128) as i32;
        milliseconds.min(max_ms)
    }

    pub fn cancel(&mut self, ticket: FlowTicket) {
        if !self.has_pending(ticket) {
            return;
        }
        let batch = self.batches.remove(ticket.slot as usize);
        if batch.pending != batch.unqueued {
            self.entries
                .retain(|entry| entry.owner != ScheduledOwner::Flow(ticket));
        }
        self.reserved_packets -= batch.unqueued;
        self.cancel_revision = self.cancel_revision.wrapping_add(1);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn refusals(&self) -> u64 {
        self.refusals
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn pop_first(&mut self) -> ScheduledPacket {
        let removed = self.entries.remove(0);
        if let ScheduledOwner::Flow(ticket) = removed.owner {
            let slot = ticket.slot as usize;
            let batch = self.batches.get_mut(slot).expect("пачка есть в очереди");
            batch.pending -= 1;
            if batch.pending == 0 {
                self.batches.remove(slot);
            }
        }
        removed
    }

    fn cancel_flow(&mut self, key: FlowKey, now: Instant) {
        let Some(flow) = self.flows.remove(&key) else {
            return;
        };
        self.flow_states.remove(flow);
        self.discard_cancelled_batches();
        if self.flows.is_empty() {
            self.oldest_flow_seen = Some(now);
        }
    }

    fn discard_cancelled_batches(&mut self) {
        let mut cancelled = false;
        let mut remove_packets = false;
        for index in 0..self.batches.values.len() {
            if self.batches.get(index).is_some_and(|batch| {
                self.flow_states
                    .get(batch.flow)
                    .is_none_or(|flow| flow.fin_mask & batch.direction != 0)
            }) {
                let batch = self.batches.remove(index);
                self.reserved_packets -= batch.unqueued;
                remove_packets |= batch.pending != batch.unqueued;
                cancelled = true;
            }
        }
        if remove_packets {
            let batches = &self.batches;
            self.entries.retain(|entry| {
                !matches!(entry.owner, ScheduledOwner::Flow(ticket)
                    if batches.get(ticket.slot as usize).is_none())
            });
        }
        if cancelled {
            self.cancel_revision = self.cancel_revision.wrapping_add(1);
        }
    }

    fn note_flow_seen(&mut self, now: Instant) {
        self.oldest_flow_seen = Some(self.oldest_flow_seen.map_or(now, |oldest| oldest.min(now)));
    }

    fn expire(&mut self, now: Instant) {
        if self
            .oldest_flow_seen
            .is_none_or(|oldest| now.saturating_duration_since(oldest) < MAX_FLOW_IDLE)
        {
            return;
        }
        let previous_count = self.flows.len();
        let mut oldest: Option<Instant> = None;
        let states = &mut self.flow_states;
        self.flows.retain(|_, id| {
            let flow = states.get(*id).expect("поток найден");
            if now.saturating_duration_since(flow.last_seen) >= MAX_FLOW_IDLE {
                states.remove(*id);
                return false;
            }
            oldest = Some(oldest.map_or(flow.last_seen, |time| time.min(flow.last_seen)));
            true
        });
        self.oldest_flow_seen = oldest;
        if self.flows.len() != previous_count {
            self.discard_cancelled_batches();
        }
        if self.flows.is_empty() {
            self.flows = HashMap::new();
            self.flow_states = Slots::new();
            self.batches = Slots::new();
            if self.entries.is_empty() {
                self.entries = Vec::new();
            }
        }
    }
}

impl Default for ScheduledQueue {
    fn default() -> Self {
        Self::with_capacity(MAX_SCHEDULED_PACKETS).expect("fixed scheduler capacity is nonzero")
    }
}

fn flow_identity(packet: &[u8]) -> Option<(FlowKey, u8, u8)> {
    let view = PacketView::parse(packet)?;
    let (source_port, destination_port, flags) = match view.protocol {
        6 => {
            let tcp = view.tcp_segment(packet)?;
            (tcp.source_port, tcp.destination_port, tcp.flags)
        }
        17 => {
            let udp = packet.get(view.l4_offset..view.total_len)?;
            if udp.len() < 8 {
                return None;
            }
            (
                u16::from_be_bytes([udp[0], udp[1]]),
                u16::from_be_bytes([udp[2], udp[3]]),
                0,
            )
        }
        _ => return None,
    };
    let source = Endpoint {
        address: view.src.as_ip_addr(),
        port: source_port,
    };
    let destination = Endpoint {
        address: view.dst.as_ip_addr(),
        port: destination_port,
    };
    if source <= destination {
        Some((
            FlowKey {
                first: source,
                second: destination,
            },
            0x01,
            flags,
        ))
    } else {
        Some((
            FlowKey {
                first: destination,
                second: source,
            },
            0x02,
            flags,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::{ScheduledOwner, ScheduledPop, ScheduledQueue};
    use crate::engine::WirePacket;
    use r2o_core::plan::EmitKind;
    use std::time::{Duration, Instant};

    fn udp_packet(source_port: u16, destination_port: u16, reverse: bool) -> Vec<u8> {
        let (source, destination) = if reverse {
            ([198, 51, 100, 2], [192, 0, 2, 1])
        } else {
            ([192, 0, 2, 1], [198, 51, 100, 2])
        };
        let (source_port, destination_port) = if reverse {
            (destination_port, source_port)
        } else {
            (source_port, destination_port)
        };
        let mut packet = vec![0; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28_u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet[24..26].copy_from_slice(&8_u16.to_be_bytes());
        packet
    }

    #[test]
    fn idle_cleanup_releases_flow_slots_without_discarding_an_owned_packet() {
        let now = Instant::now();
        let request = udp_packet(40156, 50005, false);
        let mut scheduled = ScheduledQueue::default();
        let ticket = scheduled.reserve(&request, 1).unwrap();
        let packet = WirePacket {
            packet: request.clone(),
            kind: EmitKind::Payload,
            delay_us: 0,
        };
        let later = now + Duration::from_secs(130);
        scheduled.push_owned(later, packet, 99).unwrap();
        scheduled.expire(now + Duration::from_secs(121));
        assert_eq!(scheduled.flows.capacity(), 0);
        assert_eq!(scheduled.flow_states.values.capacity(), 0);
        assert_eq!(scheduled.batches.values.capacity(), 0);
        assert!(!scheduled.has_pending(ticket));
        assert!(matches!(
            scheduled.pop_due_ex(later, 64),
            ScheduledPop::Emitted {
                owner: ScheduledOwner::Owned(99),
                ..
            }
        ));
        let next = scheduled.reserve(&request, 1).unwrap();
        assert!(scheduled.has_pending(next));
        assert!(!scheduled.has_pending(ticket));
    }

    #[test]
    fn delayed_udp_emit_survives_observing_the_reverse_packet() {
        let request = udp_packet(40156, 50005, false);
        let response = udp_packet(40156, 50005, true);
        let now = Instant::now();
        let mut scheduled = ScheduledQueue::default();
        let ticket = scheduled
            .reserve(&request, 1)
            .expect("a voice plan must reserve its paced UDP payload");
        let delayed_payload = WirePacket {
            packet: request.clone(),
            kind: EmitKind::Payload,
            delay_us: 0,
        };
        assert!(
            scheduled
                .push_reserved(ticket, now + Duration::from_millis(15), delayed_payload)
                .is_ok()
        );

        scheduled.observe(&response, now + Duration::from_millis(1));

        assert!(scheduled.has_pending(ticket));
        assert!(scheduled.pop_due(now + Duration::from_millis(14)).is_none());
        let (emitted, released_ticket) = scheduled
            .pop_due(now + Duration::from_millis(16))
            .expect("paced UDP payload should become due");
        assert_eq!(released_ticket, ticket);
        assert_eq!(emitted.packet, request);
        let hex = emitted
            .packet
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        println!("RESULT delay_us=15000 packet={hex}");
    }

    #[test]
    fn scheduled_queue_statistics_count_capacity_refusal() {
        let request = udp_packet(40156, 50005, false);
        let now = Instant::now();
        let mut scheduled = ScheduledQueue::with_capacity(1).expect("capacity is nonzero");
        let ticket = scheduled
            .reserve(&request, 1)
            .expect("first slot is available");
        assert!(
            scheduled
                .push_reserved(
                    ticket,
                    now + Duration::from_millis(15),
                    WirePacket {
                        packet: request.clone(),
                        kind: EmitKind::Payload,
                        delay_us: 0,
                    },
                )
                .is_ok()
        );

        assert!(scheduled.reserve(&request, 1).is_none());
        assert_eq!(scheduled.len(), 1);
        assert_eq!(scheduled.refusals(), 1);
        println!(
            "METRICS queue={} refusals={}",
            scheduled.len(),
            scheduled.refusals()
        );
    }
}
