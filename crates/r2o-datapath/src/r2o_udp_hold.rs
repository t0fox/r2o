use crate::netlink::{
    R2O_NF_INET_FORWARD, R2O_NF_INET_LOCAL_IN, R2O_NF_INET_LOCAL_OUT, R2O_NF_INET_POST_ROUTING,
    R2O_NF_INET_PRE_ROUTING,
};
use crate::r2o_udp_sessions::{R2oUdpFlowKey, flow_key_from_packet};
use r2o_core::packet::PacketView;
use std::collections::TryReserveError;
use std::time::{Duration, Instant};

const R2O_UDP_HOLD_SLOTS: usize = 16;
const R2O_UDP_HOLD_PACKETS: usize = 8;
const R2O_UDP_HOLD_PACKET_MAX: usize = 1600;
const R2O_UDP_HOLD_WAIT: Duration = Duration::from_millis(100);
const R2O_UDP_RELEASE_SLOTS: usize = 16;
/// C `--sched-slots` по умолчанию 128: ёмкость отложенных UDP-переизданий.
const R2O_UDP_DEFERRED_RESEND_SLOTS: usize = 128;
const R2O_UDP_RELEASE_PACKETS: usize = 8;
const R2O_UDP_FOLLOW_SLOTS: usize = 256;
const R2O_UDP_FOLLOW_WAIT: Duration = Duration::from_millis(5);

// Занятые индексы сохраняются. Новая запись занимает первую свободную ячейку,
// чтобы обход и выдача записей в порядке индексов оставались прежними.
fn reserve_slot<T>(
    slots: &mut Vec<Option<T>>,
    limit: usize,
) -> Result<Option<usize>, TryReserveError> {
    if let Some(index) = slots.iter().position(Option::is_none) {
        return Ok(Some(index));
    }
    if slots.len() == limit {
        return Ok(None);
    }
    slots.try_reserve(1)?;
    Ok(Some(slots.len()))
}

fn store_slot<T>(slots: &mut Vec<Option<T>>, index: usize, entry: T) {
    if index == slots.len() {
        slots.push(Some(entry));
    } else {
        slots[index] = Some(entry);
    }
}

fn trim_slots<T>(slots: &mut Vec<Option<T>>) {
    while slots.last().is_some_and(Option::is_none) {
        slots.pop();
    }
}

fn note_deadline(next: &mut Option<Instant>, deadline: Instant) {
    *next = Some(next.map_or(deadline, |at| at.min(deadline)));
}

fn timeout_ms(next: Option<Instant>, now: Instant, max_ms: i32) -> i32 {
    let Some(next) = next else {
        return max_ms.max(0);
    };
    if next <= now || max_ms <= 0 {
        return 0;
    }
    let milliseconds = next.duration_since(now).as_nanos().div_ceil(1_000_000);
    milliseconds.min(max_ms as u128) as i32
}

/// Проверить безопасное направление и тип клиентской QUIC Initial-датаграммы.
pub fn r2o_udp_hold_candidate(packet: &[u8], hook: Option<u8>) -> bool {
    let Some(view) =
        PacketView::parse(packet).filter(|view| view.protocol == 17 && view.fragment & 0x3fff == 0)
    else {
        return false;
    };
    let Some(udp) = packet.get(view.l4_offset..view.total_len) else {
        return false;
    };
    if udp.len() < 8 {
        return false;
    }
    let source_port = u16::from_be_bytes([udp[0], udp[1]]);
    let destination_port = u16::from_be_bytes([udp[2], udp[3]]);
    let client_direction = match hook {
        Some(R2O_NF_INET_LOCAL_OUT | R2O_NF_INET_POST_ROUTING) => true,
        Some(R2O_NF_INET_LOCAL_IN | R2O_NF_INET_PRE_ROUTING | R2O_NF_INET_FORWARD) => false,
        _ => destination_port == 443 && source_port != 443,
    };
    if !client_direction {
        return false;
    }
    let Some(payload_range) = view.udp_payload_range(packet) else {
        return false;
    };
    packet.get(payload_range).is_some_and(|payload| {
        r2o_core::quic::r2o_quic_initial_flight_id_structural(payload).is_some()
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oUdpHeldPacket {
    pub id: u32,
    pub mark: u32,
    pub packet: Vec<u8>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct R2oUdpHoldBatch {
    pub(crate) key: R2oUdpFlowKey,
    pub(crate) socket_uid: Option<u32>,
    pub packets: Vec<R2oUdpHeldPacket>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct R2oUdpReleaseStats {
    pub resent: usize,
    pub resend_failed: usize,
    pub resend_busy: usize,
    /// C `out_resend`: ENOSPC — полная очередь отложенной отправки, а не
    /// отказ raw-сокета; учитывается отдельно в `follow.queue_full`.
    pub resend_queue_full: usize,
    pub verdict_failures: usize,
    pub head_succeeded: bool,
}

/// Освободить удержанную пачку в порядке «голова, хвост raw, DROP копии».
pub fn r2o_release_batch_with(
    batch: &R2oUdpHoldBatch,
    head_verdict: u32,
    head_already_released: bool,
    can_resend: bool,
    mut is_neutral: impl FnMut(&R2oUdpHeldPacket) -> bool,
    mut resend: impl FnMut(&R2oUdpHeldPacket) -> std::io::Result<()>,
    mut on_permanent_failure: impl FnMut(&R2oUdpHeldPacket, &std::io::Error),
    mut send_verdict: impl FnMut(u32, u32) -> std::io::Result<()>,
) -> R2oUdpReleaseStats {
    let mut stats = R2oUdpReleaseStats::default();
    if batch.packets.is_empty() || batch.packets.len() > R2O_UDP_RELEASE_PACKETS {
        return stats;
    }

    let head_succeeded = if head_already_released {
        true
    } else if send_verdict(batch.packets[0].id, head_verdict).is_ok() {
        true
    } else {
        stats.verdict_failures += 1;
        false
    };
    stats.head_succeeded = head_succeeded;

    // C `release_batch`: `vfail` отключает повтор последующих хвостов, пока
    // голова не «owned». Если голова уже была выдана вызывающим
    // (`head_already_released`), это owned-путь и повтор сохраняется.
    let mut verdict_failed = !head_succeeded;
    for tail in batch.packets.iter().skip(1) {
        let can_send_raw = head_succeeded
            && can_resend
            && is_neutral(tail)
            && !(verdict_failed && !head_already_released);
        let verdict = if can_send_raw {
            match resend(tail) {
                Ok(()) => {
                    stats.resent += 1;
                    0
                }
                Err(error) => {
                    if error.raw_os_error() == Some(libc::ENOSPC) {
                        // C `out_resend`: полная очередь — не отказ raw;
                        // копия идёт ядру, считается queue_full.
                        stats.resend_queue_full += 1;
                    } else {
                        stats.resend_failed += 1;
                        if r2o_udp_send_busy(&error) {
                            stats.resend_busy += 1;
                        } else {
                            on_permanent_failure(tail, &error);
                        }
                    }
                    1
                }
            }
        } else {
            1
        };
        if send_verdict(tail.id, verdict).is_err() {
            // C `release_batch`: ошибка вердикта считается, повторной
            // выдачи ACCEPT нет; следующие хвосты (не owned) идут ядру.
            stats.verdict_failures += 1;
            verdict_failed = true;
        }
    }
    stats
}

#[derive(Debug, Eq, PartialEq)]
pub enum R2oUdpHoldFeed {
    Held,
    Refused,
    Overflow(R2oUdpHoldBatch),
}

struct R2oUdpHoldSlot {
    key: R2oUdpFlowKey,
    socket_uid: Option<u32>,
    deadline: Instant,
    packets: Vec<R2oUdpHeldPacket>,
}

/// Ограниченное владение NFQUEUE ID для собираемого QUIC ClientHello.
pub struct R2oUdpHoldTable {
    slots: Vec<Option<R2oUdpHoldSlot>>,
    next_deadline: Option<Instant>,
}

impl R2oUdpHoldTable {
    pub fn new() -> Self {
        Self {
            slots: Vec::new(),
            next_deadline: None,
        }
    }

    /// Сохранить полную датаграмму и её mark, не перенося владение при отказе.
    pub fn r2o_feed(&mut self, id: u32, mark: u32, packet: &[u8], now: Instant) -> R2oUdpHoldFeed {
        self.r2o_feed_owned(id, mark, None, packet, now)
    }

    pub fn r2o_feed_owned(
        &mut self,
        id: u32,
        mark: u32,
        socket_uid: Option<u32>,
        packet: &[u8],
        now: Instant,
    ) -> R2oUdpHoldFeed {
        if packet.len() > R2O_UDP_HOLD_PACKET_MAX {
            return R2oUdpHoldFeed::Refused;
        }
        let Some(key) = flow_key_from_packet(packet) else {
            return R2oUdpHoldFeed::Refused;
        };
        let index = self
            .slots
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|slot| slot.key == key));
        if let Some(index) = index {
            let slot = self.slots[index].as_mut().expect("занятая ячейка найдена");
            if slot.packets.len() == R2O_UDP_HOLD_PACKETS {
                let slot = self.remove(index).expect("занятая ячейка найдена");
                return R2oUdpHoldFeed::Overflow(R2oUdpHoldBatch {
                    key: slot.key,
                    socket_uid: slot.socket_uid,
                    packets: slot.packets,
                });
            }
            if slot.socket_uid != socket_uid {
                slot.socket_uid = None;
            }
            slot.packets.push(R2oUdpHeldPacket {
                id,
                mark,
                packet: packet.to_vec(),
            });
        } else {
            let Ok(Some(index)) = reserve_slot(&mut self.slots, R2O_UDP_HOLD_SLOTS) else {
                return R2oUdpHoldFeed::Refused;
            };
            let mut packets = Vec::with_capacity(R2O_UDP_HOLD_PACKETS);
            packets.push(R2oUdpHeldPacket {
                id,
                mark,
                packet: packet.to_vec(),
            });
            let deadline = now + R2O_UDP_HOLD_WAIT;
            store_slot(
                &mut self.slots,
                index,
                R2oUdpHoldSlot {
                    key,
                    socket_uid,
                    deadline,
                    packets,
                },
            );
            note_deadline(&mut self.next_deadline, deadline);
        }
        R2oUdpHoldFeed::Held
    }

    /// Забрать всю FIFO-пачку потока, не выдавая вердикты её ID.
    pub fn r2o_take(&mut self, packet: &[u8]) -> Option<R2oUdpHoldBatch> {
        let key = flow_key_from_packet(packet)?;
        let index = self
            .slots
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|slot| slot.key == key))?;
        let slot = self.remove(index)?;
        Some(R2oUdpHoldBatch {
            key: slot.key,
            socket_uid: slot.socket_uid,
            packets: slot.packets,
        })
    }

    /// Забрать все пачки, чей срок удержания истёк.
    pub fn r2o_flush(&mut self, now: Instant) -> Vec<R2oUdpHoldBatch> {
        let mut expired = Vec::new();
        if self.next_deadline.is_none_or(|deadline| deadline > now) {
            return expired;
        }
        for slot in &mut self.slots {
            if slot.as_ref().is_some_and(|slot| now >= slot.deadline)
                && let Some(slot) = slot.take()
            {
                expired.push(R2oUdpHoldBatch {
                    key: slot.key,
                    socket_uid: slot.socket_uid,
                    packets: slot.packets,
                });
            }
        }
        self.refresh_deadline();
        expired
    }

    /// Забрать все удержанные пачки для fail-open или завершения runtime.
    pub fn r2o_drain(&mut self) -> Vec<R2oUdpHoldBatch> {
        self.next_deadline = None;
        self.slots
            .drain(..)
            .flatten()
            .map(|slot| R2oUdpHoldBatch {
                key: slot.key,
                socket_uid: slot.socket_uid,
                packets: slot.packets,
            })
            .collect()
    }

    /// Вернуть срок до ближайшего истечения пачки.
    /// Абсолютный ближайший срок; `None` — пусто
    /// (C отдаёт 0).
    pub fn r2o_next_deadline(&self) -> Option<Instant> {
        self.next_deadline
    }

    pub fn timeout_ms(&self, now: Instant, max_ms: i32) -> i32 {
        timeout_ms(self.next_deadline, now, max_ms)
    }

    fn remove(&mut self, index: usize) -> Option<R2oUdpHoldSlot> {
        let slot = self.slots[index].take()?;
        if self.next_deadline == Some(slot.deadline) {
            self.refresh_deadline();
        } else {
            trim_slots(&mut self.slots);
        }
        Some(slot)
    }

    fn refresh_deadline(&mut self) {
        trim_slots(&mut self.slots);
        self.next_deadline = self.slots.iter().flatten().map(|slot| slot.deadline).min();
    }

    pub fn is_empty(&self) -> bool {
        self.slots.iter().all(Option::is_none)
    }
}

impl Default for R2oUdpHoldTable {
    fn default() -> Self {
        Self::new()
    }
}

struct R2oUdpDeferredBatch {
    due: Instant,
    order: u64,
    flow_key: Option<R2oUdpFollowKey>,
    count: usize,
    ids: [u32; R2O_UDP_RELEASE_PACKETS],
    verdicts: [u32; R2O_UDP_RELEASE_PACKETS],
}

/// Ограниченная очередь вердиктов, ожидающих отложенные UDP-отправки.
pub struct R2oUdpDeferredVerdicts {
    slots: Vec<Option<R2oUdpDeferredBatch>>,
    next_due: Option<Instant>,
    next_order: u64,
}

impl R2oUdpDeferredVerdicts {
    pub fn new() -> Self {
        Self {
            slots: Vec::new(),
            next_due: None,
            next_order: 0,
        }
    }

    /// Принять ограниченную пачку ID и соответствующих ей вердиктов.
    pub fn r2o_enqueue(
        &mut self,
        due: Instant,
        ids: &[u32],
        verdicts: &[u32],
        flow_packet: Option<&[u8]>,
    ) -> bool {
        if ids.is_empty() || ids.len() > R2O_UDP_RELEASE_PACKETS || ids.len() != verdicts.len() {
            return false;
        }
        let flow_key = match flow_packet {
            Some(packet) => R2oUdpFollowKey::from_packet(packet),
            None => None,
        };
        if flow_packet.is_some() && flow_key.is_none() {
            return false;
        }
        let Ok(Some(index)) = reserve_slot(&mut self.slots, R2O_UDP_RELEASE_SLOTS) else {
            return false;
        };
        let mut entry = R2oUdpDeferredBatch {
            due,
            order: self.next_order,
            flow_key,
            count: ids.len(),
            ids: [0; R2O_UDP_RELEASE_PACKETS],
            verdicts: [0; R2O_UDP_RELEASE_PACKETS],
        };
        entry.ids[..ids.len()].copy_from_slice(ids);
        entry.verdicts[..verdicts.len()].copy_from_slice(verdicts);
        self.next_order = self.next_order.wrapping_add(1);
        store_slot(&mut self.slots, index, entry);
        note_deadline(&mut self.next_due, due);
        true
    }

    /// Отменить поздние вердикты потока, чей отложенный emit не завершился.
    pub fn r2o_cancel_flow(&mut self, packet: &[u8]) -> Vec<u32> {
        let Some(key) = R2oUdpFollowKey::from_packet(packet) else {
            return Vec::new();
        };
        let mut ids = Vec::new();
        for slot in &mut self.slots {
            if slot
                .as_ref()
                .is_some_and(|entry| entry.flow_key == Some(key))
                && let Some(entry) = slot.take()
            {
                ids.extend_from_slice(&entry.ids[..entry.count]);
            }
        }
        if !ids.is_empty() {
            self.refresh_due();
        }
        ids
    }

    /// Выдать все созревшие пачки по сроку и исходному порядку.
    pub fn r2o_flush(
        &mut self,
        now: Instant,
        mut send: impl FnMut(u32, u32) -> std::io::Result<()>,
    ) -> std::io::Result<usize> {
        if self.next_due.is_none_or(|due| due > now) {
            return Ok(0);
        }
        let mut released = 0;
        let mut first_error = None;
        loop {
            let next = self
                .slots
                .iter()
                .enumerate()
                .filter_map(|(index, slot)| {
                    let entry = slot.as_ref()?;
                    (entry.due <= now).then_some((index, entry.due, entry.order))
                })
                .min_by_key(|(_, due, order)| (*due, *order))
                .map(|(index, _, _)| index);
            let Some(index) = next else {
                break;
            };
            let entry = self.slots[index].take().expect("созревшая ячейка найдена");
            for (&id, &verdict) in entry.ids[..entry.count]
                .iter()
                .zip(&entry.verdicts[..entry.count])
            {
                if let Err(error) = send(id, verdict) {
                    first_error.get_or_insert(error);
                }
            }
            released += 1;
        }
        self.refresh_due();
        first_error.map_or(Ok(released), Err)
    }

    /// Забрать только созревшие ID — C `d2k_udp_path_expire(..., 0)`.
    pub fn r2o_take_due_accept(&mut self, now: Instant) -> Vec<u32> {
        let mut ids = Vec::new();
        if self.next_due.is_none_or(|due| due > now) {
            return ids;
        }
        for slot in &mut self.slots {
            if slot.as_ref().is_some_and(|entry| entry.due <= now)
                && let Some(entry) = slot.take()
            {
                ids.extend_from_slice(&entry.ids[..entry.count]);
            }
        }
        self.refresh_due();
        ids
    }

    /// Принять все ещё удержанные ID, например при штатном завершении.
    pub fn r2o_drain_accept(&mut self) -> Vec<u32> {
        self.next_due = None;
        let mut ids = Vec::new();
        for entry in self.slots.drain(..).flatten() {
            ids.extend_from_slice(&entry.ids[..entry.count]);
        }
        ids
    }

    /// Абсолютный ближайший `due`; `None` —
    /// очередь пуста (C отдаёт 0).
    pub fn r2o_next_due(&self) -> Option<Instant> {
        self.next_due
    }

    /// Вернуть срок до следующей выдачи, ограниченный заданным интервалом.
    pub fn timeout_ms(&self, now: Instant, max_ms: i32) -> i32 {
        timeout_ms(self.next_due, now, max_ms)
    }

    pub fn is_empty(&self) -> bool {
        self.next_due.is_none()
    }

    fn refresh_due(&mut self) {
        trim_slots(&mut self.slots);
        self.next_due = self.slots.iter().flatten().map(|slot| slot.due).min();
    }
}

impl Default for R2oUdpDeferredVerdicts {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct R2oUdpFollowKey {
    family: u8,
    source: [u8; 16],
    destination: [u8; 16],
    ports: [u8; 4],
}

impl R2oUdpFollowKey {
    fn from_packet(packet: &[u8]) -> Option<Self> {
        let view = PacketView::parse(packet)
            .filter(|view| view.protocol == 17 && view.fragment & 0x3fff == 0)?;
        let udp = packet.get(view.l4_offset..view.total_len)?;
        if udp.len() < 8 {
            return None;
        }
        let destination = view.dst.bytes();
        if view.family == 4 && destination[0] >= 224 || view.family == 6 && destination[0] == 0xff {
            return None;
        }
        Some(Self {
            family: view.family,
            source: view.src.bytes(),
            destination,
            ports: udp[..4].try_into().ok()?,
        })
    }
}

struct R2oUdpFollowEntry {
    key: R2oUdpFollowKey,
    until: Instant,
    receive_seq: u64,
    deferred: bool,
    failed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oUdpFollowMatch {
    pub at: Option<Instant>,
    pub failed: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct R2oUdpFollowStats {
    pub live: usize,
    pub busy: u64,
    pub queue_full: u64,
    pub refused: u64,
}

/// Ограниченное окно сопоставления поздних копий уже выпущенной UDP-головы.
pub struct R2oUdpFollowTable {
    slots: Vec<Option<R2oUdpFollowEntry>>,
    // При замене записи может остаться более ранний срок. Следующий
    // проход очистки пересчитает его; новые записи только уменьшают минимум.
    earliest_expiry: Option<Instant>,
    live: usize,
    busy: u64,
    queue_full: u64,
    refused: u64,
}

impl R2oUdpFollowTable {
    pub fn new() -> Self {
        Self {
            slots: Vec::new(),
            earliest_expiry: None,
            live: 0,
            busy: 0,
            queue_full: 0,
            refused: 0,
        }
    }

    pub fn r2o_stats(&self) -> R2oUdpFollowStats {
        R2oUdpFollowStats {
            live: self.live,
            busy: self.busy,
            queue_full: self.queue_full,
            refused: self.refused,
        }
    }

    pub fn r2o_note_busy(&mut self, count: usize) {
        self.busy = self.busy.saturating_add(count as u64);
    }

    pub fn r2o_note_queue_full(&mut self) {
        self.queue_full = self.queue_full.saturating_add(1);
    }

    /// Запомнить направленный клиентский кортеж после выпуска его головы.
    pub fn r2o_mark(
        &mut self,
        packet: &[u8],
        now: Instant,
        at: Option<Instant>,
        receive_seq: u64,
    ) -> bool {
        let Some(key) = R2oUdpFollowKey::from_packet(packet) else {
            return false;
        };
        let deferred_at = at.filter(|due| *due > now);
        let anchor = deferred_at.unwrap_or(now);
        let existing = self
            .slots
            .iter()
            .position(|entry| entry.as_ref().is_some_and(|entry| entry.key == key));
        let index = if let Some(index) = existing {
            index
        } else {
            match reserve_slot(&mut self.slots, R2O_UDP_FOLLOW_SLOTS) {
                Ok(Some(index)) => {
                    self.live += 1;
                    index
                }
                Ok(None) => self
                    .slots
                    .iter()
                    .enumerate()
                    .filter_map(|(index, entry)| entry.as_ref().map(|entry| (index, entry.until)))
                    .min_by_key(|(_, until)| *until)
                    .map(|(index, _)| index)
                    .expect("в полной таблице есть записи"),
                Err(_) => return false,
            }
        };
        let until = anchor + R2O_UDP_FOLLOW_WAIT;
        store_slot(
            &mut self.slots,
            index,
            R2oUdpFollowEntry {
                key,
                until,
                receive_seq,
                deferred: deferred_at.is_some(),
                failed: false,
            },
        );
        note_deadline(&mut self.earliest_expiry, until);
        true
    }

    /// Найти только прямую копию в той же пачке приёма или в окне 5 мс.
    pub fn r2o_match(
        &mut self,
        packet: &[u8],
        now: Instant,
        receive_seq: u64,
    ) -> Option<R2oUdpFollowMatch> {
        if self.is_empty() {
            return None;
        }
        let key = R2oUdpFollowKey::from_packet(packet)?;
        let mut matched = None;
        for index in 0..self.slots.len() {
            let Some(entry) = self.slots[index].as_ref() else {
                continue;
            };
            let stale = now >= entry.until
                && !(receive_seq != 0 && entry.receive_seq == receive_seq)
                && (entry.receive_seq == 0 || receive_seq != 0 && entry.receive_seq < receive_seq);
            if stale {
                self.slots[index] = None;
                self.live = self.live.saturating_sub(1);
                continue;
            }
            if entry.key == key
                && ((receive_seq != 0 && entry.receive_seq == receive_seq) || now < entry.until)
            {
                matched = Some(R2oUdpFollowMatch {
                    at: entry.deferred.then(|| entry.until - R2O_UDP_FOLLOW_WAIT),
                    failed: entry.failed,
                });
                break;
            }
        }
        trim_slots(&mut self.slots);
        if self.is_empty() {
            self.earliest_expiry = None;
        }
        matched
    }

    /// Прекратить raw-повторы после постоянного отказа отправки потока.
    pub fn r2o_mark_failed(&mut self, packet: &[u8]) -> bool {
        let Some(key) = R2oUdpFollowKey::from_packet(packet) else {
            return false;
        };
        let Some(entry) = self
            .slots
            .iter_mut()
            .filter_map(Option::as_mut)
            .find(|entry| entry.key == key)
        else {
            return false;
        };
        if !entry.failed {
            entry.failed = true;
            self.refused = self.refused.saturating_add(1);
        }
        true
    }

    /// Удалить окна, которые не подходят ни по времени, ни по номеру приёма.
    pub fn r2o_age(&mut self, now: Instant, receive_seq: u64) {
        if self.earliest_expiry.is_none_or(|expiry| expiry > now) {
            return;
        }
        self.earliest_expiry = None;
        for slot in &mut self.slots {
            if let Some(entry) = slot {
                if now >= entry.until
                    && (entry.receive_seq == 0
                        || receive_seq != 0 && entry.receive_seq < receive_seq)
                {
                    *slot = None;
                    self.live = self.live.saturating_sub(1);
                } else {
                    note_deadline(&mut self.earliest_expiry, entry.until);
                }
            }
        }
        trim_slots(&mut self.slots);
    }

    pub fn is_empty(&self) -> bool {
        self.live == 0
    }
}

impl Default for R2oUdpFollowTable {
    fn default() -> Self {
        Self::new()
    }
}

struct R2oUdpDeferredResend {
    due: Instant,
    order: u64,
    id: u32,
    flow_key: R2oUdpFollowKey,
    packet: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct R2oUdpDeferredResendStats {
    pub flushed: usize,
    pub resent: usize,
    pub resend_failed: usize,
    pub resend_busy: usize,
    pub verdict_failed: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oUdpDeferredEnqueueError {
    InvalidPacket,
    Full,
    NoMemory,
}

/// Ограниченное хранение позднего хвоста до завершения отложенной головы.
pub struct R2oUdpDeferredResends {
    slots: Vec<Option<R2oUdpDeferredResend>>,
    next_due: Option<Instant>,
    next_order: u64,
}

impl R2oUdpDeferredResends {
    pub fn new() -> Self {
        Self {
            slots: Vec::new(),
            next_due: None,
            next_order: 0,
        }
    }

    /// Принять ID и копию сырого хвоста до его срока повторной отправки.
    pub fn r2o_enqueue(&mut self, due: Instant, id: u32, packet: &[u8]) -> bool {
        self.r2o_enqueue_with_error(due, id, packet).is_ok()
    }

    pub fn r2o_enqueue_with_error(
        &mut self,
        due: Instant,
        id: u32,
        packet: &[u8],
    ) -> Result<(), R2oUdpDeferredEnqueueError> {
        let flow_key = R2oUdpFollowKey::from_packet(packet)
            .ok_or(R2oUdpDeferredEnqueueError::InvalidPacket)?;
        let index = reserve_slot(&mut self.slots, R2O_UDP_DEFERRED_RESEND_SLOTS)
            .map_err(|_| R2oUdpDeferredEnqueueError::NoMemory)?
            .ok_or(R2oUdpDeferredEnqueueError::Full)?;
        let mut stored = Vec::new();
        stored
            .try_reserve_exact(packet.len())
            .map_err(|_| R2oUdpDeferredEnqueueError::NoMemory)?;
        stored.extend_from_slice(packet);
        store_slot(
            &mut self.slots,
            index,
            R2oUdpDeferredResend {
                due,
                order: self.next_order,
                id,
                flow_key,
                packet: stored,
            },
        );
        note_deadline(&mut self.next_due, due);
        self.next_order = self.next_order.wrapping_add(1);
        Ok(())
    }

    /// Отменить поздние raw-повторы потока, чей отложенный emit не завершился.
    pub fn r2o_cancel_flow(&mut self, packet: &[u8]) -> Vec<u32> {
        let Some(key) = R2oUdpFollowKey::from_packet(packet) else {
            return Vec::new();
        };
        let ids: Vec<_> = self
            .slots
            .iter_mut()
            .filter_map(|slot| {
                let matches = slot.as_ref().is_some_and(|entry| entry.flow_key == key);
                if matches {
                    slot.take().map(|entry| entry.id)
                } else {
                    None
                }
            })
            .collect();
        if !ids.is_empty() {
            self.refresh_due();
        }
        ids
    }

    /// Отправить созревшие хвосты и выдать DROP либо fail-open ACCEPT.
    pub fn r2o_flush(
        &mut self,
        now: Instant,
        mut resend: impl FnMut(u32, &[u8]) -> std::io::Result<()>,
        mut send_verdict: impl FnMut(u32, u32) -> std::io::Result<()>,
    ) -> R2oUdpDeferredResendStats {
        let mut stats = R2oUdpDeferredResendStats::default();
        if self.next_due.is_none_or(|due| due > now) {
            return stats;
        }
        loop {
            let next = self
                .slots
                .iter()
                .enumerate()
                .filter_map(|(index, slot)| {
                    let entry = slot.as_ref()?;
                    (entry.due <= now).then_some((index, entry.due, entry.order))
                })
                .min_by_key(|(_, due, order)| (*due, *order))
                .map(|(index, _, _)| index);
            let Some(index) = next else {
                break;
            };
            let entry = self.slots[index].take().expect("созревший хвост найден");
            let verdict = match resend(entry.id, &entry.packet) {
                Ok(()) => {
                    stats.resent += 1;
                    0
                }
                Err(error) => {
                    stats.resend_failed += 1;
                    if r2o_udp_send_busy(&error) {
                        stats.resend_busy += 1;
                    }
                    1
                }
            };
            if send_verdict(entry.id, verdict).is_err() {
                // Ошибка вердикта считается,
                // но повторного ACCEPT нет.
                stats.verdict_failed += 1;
            }
            stats.flushed += 1;
        }
        self.refresh_due();
        stats
    }

    /// Забрать только созревшие ID — C `d2k_udp_path_expire(..., 0)`.
    pub fn r2o_take_due_accept(&mut self, now: Instant) -> Vec<u32> {
        if self.next_due.is_none_or(|due| due > now) {
            return Vec::new();
        }
        let ids = self
            .slots
            .iter_mut()
            .filter_map(|slot| {
                let due = slot.as_ref().is_some_and(|entry| entry.due <= now);
                if due {
                    slot.take().map(|entry| entry.id)
                } else {
                    None
                }
            })
            .collect();
        self.refresh_due();
        ids
    }

    /// Принять ID всех ещё ожидающих поздних хвостов.
    pub fn r2o_drain_accept(&mut self) -> Vec<u32> {
        self.next_due = None;
        self.slots
            .drain(..)
            .flatten()
            .map(|entry| entry.id)
            .collect()
    }

    /// Вернуть срок до ближайшего позднего хвоста.
    pub fn timeout_ms(&self, now: Instant, max_ms: i32) -> i32 {
        timeout_ms(self.next_due, now, max_ms)
    }

    pub fn is_empty(&self) -> bool {
        self.next_due.is_none()
    }

    fn refresh_due(&mut self) {
        trim_slots(&mut self.slots);
        self.next_due = self.slots.iter().flatten().map(|slot| slot.due).min();
    }
}

impl Default for R2oUdpDeferredResends {
    fn default() -> Self {
        Self::new()
    }
}

/// Проверить, является ли отказ raw-сокета временным заполнением.
pub fn r2o_udp_send_busy(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EAGAIN) | Some(libc::ENOBUFS)
    )
}

#[cfg(test)]
mod tests {
    use super::{
        R2O_UDP_DEFERRED_RESEND_SLOTS, R2O_UDP_RELEASE_SLOTS, R2oUdpDeferredEnqueueError,
        R2oUdpDeferredResends, R2oUdpDeferredVerdicts, R2oUdpFollowTable, R2oUdpHeldPacket,
        R2oUdpHoldBatch, r2o_release_batch_with,
    };
    use crate::r2o_udp_sessions::flow_key_from_packet;
    use std::io;
    use std::time::{Duration, Instant};

    fn udp_packet() -> Vec<u8> {
        let mut packet = vec![0; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28_u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
        packet[16..20].copy_from_slice(&[198, 51, 100, 2]);
        packet[20..22].copy_from_slice(&53000_u16.to_be_bytes());
        packet[22..24].copy_from_slice(&443_u16.to_be_bytes());
        packet[24..26].copy_from_slice(&8_u16.to_be_bytes());
        packet
    }

    #[test]
    fn udp_hold_flush_releases_expired_batches_like_c() {
        use super::{R2O_UDP_HOLD_WAIT, R2oUdpHoldFeed, R2oUdpHoldTable};
        let packet = udp_packet();
        let now = Instant::now();
        let mut table = R2oUdpHoldTable::new();
        assert_eq!(table.r2o_feed(1, 0, &packet, now), R2oUdpHoldFeed::Held);
        assert!(table.r2o_flush(now).is_empty());
        let expired = table.r2o_flush(now + R2O_UDP_HOLD_WAIT);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].packets.len(), 1);
        assert_eq!(expired[0].packets[0].id, 1);
        assert!(table.r2o_flush(now + R2O_UDP_HOLD_WAIT).is_empty());
    }

    #[test]
    fn udp_follow_age_matches_c_receive_seq_rules() {
        use super::{R2O_UDP_FOLLOW_WAIT, R2oUdpFollowTable};
        let packet = udp_packet();
        let now = Instant::now();
        let mut follow = R2oUdpFollowTable::new();
        assert!(follow.r2o_mark(&packet, now, None, 0));
        assert_eq!(follow.r2o_stats().live, 1);
        follow.r2o_age(now + R2O_UDP_FOLLOW_WAIT + Duration::from_millis(1), 0);
        assert_eq!(follow.r2o_stats().live, 0);

        // Тот же seq сохраняет запись; больший seq удаляет.
        let now = Instant::now();
        assert!(follow.r2o_mark(&packet, now, None, 10));
        follow.r2o_age(now + R2O_UDP_FOLLOW_WAIT + Duration::from_millis(1), 10);
        assert_eq!(follow.r2o_stats().live, 1);
        follow.r2o_age(now + R2O_UDP_FOLLOW_WAIT + Duration::from_millis(1), 11);
        assert_eq!(follow.r2o_stats().live, 0);
    }

    #[test]
    fn udp_timers_follow_removals_and_reused_slots() {
        use super::{R2O_UDP_HOLD_WAIT, R2oUdpHoldFeed, R2oUdpHoldTable};
        let first = udp_packet();
        let mut second = first.clone();
        second[21] ^= 1;
        let now = Instant::now();
        let early = now + Duration::from_millis(10);
        let late = now + Duration::from_millis(20);

        let mut holds = R2oUdpHoldTable::new();
        assert_eq!(holds.r2o_feed(1, 0, &first, now), R2oUdpHoldFeed::Held);
        assert_eq!(holds.r2o_feed(2, 0, &second, early), R2oUdpHoldFeed::Held);
        assert_eq!(holds.r2o_take(&first).unwrap().packets[0].id, 1);
        assert_eq!(holds.r2o_next_deadline(), Some(early + R2O_UDP_HOLD_WAIT));
        assert!(holds.r2o_flush(now + R2O_UDP_HOLD_WAIT).is_empty());
        assert_eq!(holds.r2o_feed(3, 0, &first, now), R2oUdpHoldFeed::Held);
        assert_eq!(holds.r2o_flush(now + R2O_UDP_HOLD_WAIT)[0].packets[0].id, 3);
        assert_eq!(holds.r2o_drain()[0].packets[0].id, 2);
        assert_eq!(holds.r2o_next_deadline(), None);

        let mut verdicts = R2oUdpDeferredVerdicts::new();
        let mut resends = R2oUdpDeferredResends::new();
        assert!(verdicts.r2o_enqueue(early, &[1], &[1], Some(&first)));
        assert!(verdicts.r2o_enqueue(late, &[2], &[1], Some(&second)));
        assert!(resends.r2o_enqueue(early, 1, &first));
        assert!(resends.r2o_enqueue(late, 2, &second));
        assert_eq!(verdicts.r2o_cancel_flow(&first), [1]);
        assert_eq!(resends.r2o_cancel_flow(&first), [1]);
        assert_eq!(verdicts.timeout_ms(early, 100), 10);
        assert_eq!(resends.timeout_ms(early, 100), 10);
        assert!(verdicts.r2o_take_due_accept(early).is_empty());
        assert!(resends.r2o_take_due_accept(early).is_empty());
        assert!(verdicts.r2o_enqueue(late, &[3], &[1], Some(&first)));
        assert!(resends.r2o_enqueue(late, 3, &first));
        let mut verdict_ids = Vec::new();
        let mut resend_ids = Vec::new();
        assert_eq!(
            verdicts
                .r2o_flush(late, |id, _| {
                    verdict_ids.push(id);
                    Ok(())
                })
                .unwrap(),
            2
        );
        assert_eq!(
            resends
                .r2o_flush(
                    late,
                    |id, _| {
                        resend_ids.push(id);
                        Ok(())
                    },
                    |_, _| Ok(())
                )
                .flushed,
            2
        );
        assert_eq!(verdict_ids, [2, 3]);
        assert_eq!(resend_ids, [2, 3]);
        assert!(verdicts.is_empty());
        assert!(resends.is_empty());
    }

    #[test]
    fn replacing_follow_window_keeps_exact_deferred_send_time() {
        use super::R2O_UDP_FOLLOW_WAIT;
        let packet = udp_packet();
        let now = Instant::now();
        let due = now + Duration::from_millis(20);
        let mut follow = R2oUdpFollowTable::new();
        assert!(follow.r2o_mark(&packet, now, None, 1));
        assert!(follow.r2o_mark(&packet, now, Some(due), 1));
        follow.r2o_age(now + R2O_UDP_FOLLOW_WAIT, 2);
        assert_eq!(follow.r2o_stats().live, 1);
        assert_eq!(follow.r2o_match(&packet, now, 2).unwrap().at, Some(due));
        follow.r2o_age(due + R2O_UDP_FOLLOW_WAIT, 1);
        assert_eq!(follow.r2o_stats().live, 1);
        follow.r2o_age(due + R2O_UDP_FOLLOW_WAIT, 2);
        assert!(follow.is_empty());
    }

    #[test]
    fn follow_stats_count_busy_and_only_the_first_permanent_refusal() {
        let packet = udp_packet();
        let mut follow = R2oUdpFollowTable::new();
        assert!(follow.r2o_mark(&packet, Instant::now(), None, 1));
        assert!(follow.r2o_mark_failed(&packet));
        assert!(follow.r2o_mark_failed(&packet));
        follow.r2o_note_busy(2);
        follow.r2o_note_queue_full();

        assert_eq!(
            follow.r2o_stats(),
            super::R2oUdpFollowStats {
                live: 1,
                busy: 2,
                queue_full: 1,
                refused: 1,
            }
        );
    }

    #[test]
    fn follow_stats_distinguish_busy_from_permanent_resend_failure() {
        let packet = udp_packet();
        let batch = R2oUdpHoldBatch {
            key: flow_key_from_packet(&packet).unwrap(),
            socket_uid: None,
            packets: vec![
                R2oUdpHeldPacket {
                    id: 1,
                    mark: 0,
                    packet: packet.clone(),
                },
                R2oUdpHeldPacket {
                    id: 2,
                    mark: 0,
                    packet,
                },
            ],
        };
        let stats = r2o_release_batch_with(
            &batch,
            1,
            false,
            true,
            |_| true,
            |_| Err(io::Error::from_raw_os_error(libc::ENOBUFS)),
            |_, _| panic!("busy raw-send errors are retryable"),
            |_, _| Ok(()),
        );

        assert_eq!(stats.resend_failed, 1);
        assert_eq!(stats.resend_busy, 1);
    }

    #[test]
    fn release_batch_enospc_and_tail_verdict_failure_match_c() {
        let packet = udp_packet();
        let batch = R2oUdpHoldBatch {
            key: flow_key_from_packet(&packet).unwrap(),
            socket_uid: None,
            packets: (1_u32..5)
                .map(|id| R2oUdpHeldPacket {
                    id,
                    mark: 0,
                    packet: packet.clone(),
                })
                .collect(),
        };

        let mut sent = Vec::new();
        let stats = r2o_release_batch_with(
            &batch,
            crate::netlink::NF_ACCEPT,
            false,
            true,
            |_| true,
            |held| {
                sent.push(held.id);
                if held.id == 3 {
                    Err(io::Error::from_raw_os_error(libc::ENOSPC))
                } else {
                    Ok(())
                }
            },
            |_, _| panic!("ENOSPC is queue_full, not a permanent refusal"),
            |_, _| Ok(()),
        );
        assert_eq!(sent, [2, 3, 4]);
        assert_eq!(stats.resend_queue_full, 1);
        assert_eq!(stats.resend_failed, 0);
        assert_eq!(stats.resend_busy, 0);

        let mut sent = Vec::new();
        let stats = r2o_release_batch_with(
            &batch,
            crate::netlink::NF_ACCEPT,
            false,
            true,
            |_| true,
            |held| {
                sent.push(held.id);
                Ok(())
            },
            |_, _| {},
            |id, _| {
                if id == 3 {
                    Err(io::Error::from_raw_os_error(libc::EIO))
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(sent, [2, 3]);
        assert_eq!(stats.verdict_failures, 1);
    }

    #[test]
    fn deferred_resend_stats_count_busy_errors_and_expose_queue_capacity() {
        let now = Instant::now();
        let packet = udp_packet();
        let mut deferred = R2oUdpDeferredResends::new();
        for id in 0..R2O_UDP_DEFERRED_RESEND_SLOTS {
            assert!(deferred.r2o_enqueue(now, id as u32, &packet));
        }
        assert_eq!(
            deferred.r2o_enqueue_with_error(now, 999, &packet),
            Err(R2oUdpDeferredEnqueueError::Full)
        );

        let stats = deferred.r2o_flush(
            now + Duration::from_millis(1),
            |_id, _packet| Err(io::Error::from_raw_os_error(libc::EAGAIN)),
            |_id, _verdict| Ok(()),
        );
        assert_eq!(stats.flushed, R2O_UDP_DEFERRED_RESEND_SLOTS);
        assert_eq!(stats.resend_failed, R2O_UDP_DEFERRED_RESEND_SLOTS);
        assert_eq!(stats.resend_busy, R2O_UDP_DEFERRED_RESEND_SLOTS);
    }

    #[test]
    fn deferred_queues_держат_poll_в_нуле_до_сброса_как_c() {
        let now = Instant::now();
        let packet = udp_packet();
        let mut verdicts = R2oUdpDeferredVerdicts::new();
        assert!(verdicts.r2o_enqueue(now + Duration::from_millis(5), &[1], &[0], Some(&packet),));
        assert_eq!(verdicts.timeout_ms(now, 200), 5);
        assert_eq!(
            verdicts.timeout_ms(now + Duration::from_millis(5), 200),
            0,
            "созревшая пачка обязана будить poll немедленно"
        );
        assert_eq!(
            verdicts.r2o_take_due_accept(now + Duration::from_millis(5)),
            [1]
        );
        assert_eq!(
            verdicts.timeout_ms(now + Duration::from_millis(5), 200),
            200,
            "после сброса очередь не должна крутить poll в нуле"
        );

        let mut resends = R2oUdpDeferredResends::new();
        assert!(resends.r2o_enqueue(now + Duration::from_millis(5), 2, &packet));
        assert_eq!(resends.timeout_ms(now, 200), 5);
        assert_eq!(
            resends.timeout_ms(now + Duration::from_millis(5), 200),
            0,
            "созревший хвост обязан будить poll немедленно"
        );
        assert_eq!(
            resends.r2o_take_due_accept(now + Duration::from_millis(5)),
            [2]
        );
        assert_eq!(
            resends.timeout_ms(now + Duration::from_millis(5), 200),
            200,
            "после сброса хвостов очередь не должна крутить poll в нуле"
        );
    }

    #[test]
    fn deferred_verdicts_enqueue_flush_and_full_match_c() {
        use crate::netlink::NF_ACCEPT;
        use std::time::Duration;

        let now = Instant::now();
        let packet = udp_packet();
        let mut table = R2oUdpDeferredVerdicts::new();
        assert!(table.r2o_enqueue(
            now + Duration::from_millis(10),
            &[7],
            &[NF_ACCEPT],
            Some(&packet),
        ));
        let mut sent = Vec::new();
        assert_eq!(
            table
                .r2o_flush(now, |id, verdict| {
                    sent.push((id, verdict));
                    Ok(())
                })
                .unwrap(),
            0
        );
        assert!(sent.is_empty(), "вердикт выдан раньше срока");
        assert_eq!(
            table
                .r2o_flush(now + Duration::from_millis(11), |id, verdict| {
                    sent.push((id, verdict));
                    Ok(())
                })
                .unwrap(),
            1
        );
        assert_eq!(sent, [(7, NF_ACCEPT)]);

        let mut table = R2oUdpDeferredVerdicts::new();
        assert!(table.r2o_enqueue(
            now + Duration::from_millis(10),
            &[11],
            &[NF_ACCEPT],
            Some(&packet),
        ));
        assert_eq!(table.r2o_cancel_flow(&packet), [11]);
        assert!(table.is_empty());

        let mut table = R2oUdpDeferredVerdicts::new();
        for index in 0..R2O_UDP_RELEASE_SLOTS as u32 {
            assert!(table.r2o_enqueue(now + Duration::from_secs(1), &[index], &[NF_ACCEPT], None,));
        }
        assert!(
            !table.r2o_enqueue(now + Duration::from_secs(1), &[999], &[NF_ACCEPT], None),
            "полная очередь вердиктов должна отказывать"
        );
    }

    #[test]
    fn next_due_выбирает_минимум_по_сроку_и_порядку_как_c() {
        use crate::netlink::NF_ACCEPT;
        use std::time::Duration;

        // C `next_due`: due<=now, минимум по due, при равенстве — меньший seq.
        let now = Instant::now();
        let mut table = R2oUdpDeferredVerdicts::new();
        assert!(table.r2o_enqueue(now + Duration::from_millis(30), &[30], &[NF_ACCEPT], None));
        assert!(table.r2o_enqueue(now + Duration::from_millis(10), &[11], &[NF_ACCEPT], None));
        assert!(table.r2o_enqueue(now + Duration::from_millis(10), &[12], &[NF_ACCEPT], None));
        assert_eq!(table.r2o_next_due(), Some(now + Duration::from_millis(10)));

        let mut sent = Vec::new();
        assert_eq!(
            table
                .r2o_flush(now + Duration::from_millis(11), |id, _| {
                    sent.push(id);
                    Ok(())
                })
                .unwrap(),
            2
        );
        assert_eq!(sent, [11, 12], "равный срок — порядок постановки");
        assert_eq!(table.r2o_next_due(), Some(now + Duration::from_millis(30)));

        sent.clear();
        assert_eq!(
            table
                .r2o_flush(now + Duration::from_millis(31), |id, _| {
                    sent.push(id);
                    Ok(())
                })
                .unwrap(),
            1
        );
        assert_eq!(sent, [30]);
        assert_eq!(table.r2o_next_due(), None);
        assert_eq!(table.timeout_ms(now, 500), 500);
    }

    #[test]
    fn nfqueue_error_releases_only_due_udp_deferred_entries_like_c() {
        let now = Instant::now();
        let packet = udp_packet();
        let mut resends = R2oUdpDeferredResends::new();
        assert!(resends.r2o_enqueue(now + Duration::from_millis(10), 1, &packet));
        assert!(resends.r2o_enqueue(now + Duration::from_millis(20), 2, &packet));
        assert_eq!(
            resends.r2o_take_due_accept(now + Duration::from_millis(15)),
            [1]
        );
        assert!(!resends.is_empty());
        assert_eq!(
            resends.r2o_take_due_accept(now + Duration::from_millis(25)),
            [2]
        );
        assert!(resends.is_empty());

        let mut verdicts = R2oUdpDeferredVerdicts::new();
        assert!(verdicts.r2o_enqueue(now + Duration::from_millis(10), &[3], &[0], None));
        assert!(verdicts.r2o_enqueue(now + Duration::from_millis(20), &[4], &[0], None));
        assert_eq!(
            verdicts.r2o_take_due_accept(now + Duration::from_millis(15)),
            [3]
        );
        assert!(!verdicts.is_empty());
        assert_eq!(
            verdicts.r2o_take_due_accept(now + Duration::from_millis(25)),
            [4]
        );
        assert!(verdicts.is_empty());
    }

    #[test]
    fn deferred_resend_enqueue_distinguishes_invalid_packets() {
        let mut deferred = R2oUdpDeferredResends::new();
        assert_eq!(
            deferred.r2o_enqueue_with_error(Instant::now(), 1, &[0; 28]),
            Err(R2oUdpDeferredEnqueueError::InvalidPacket)
        );
    }
}
