use crate::r2o_route::R2oClientRoute;
use r2o_core::control::{
    AppliedEvent, ClientTlsEvent, ClientTlsLevel as Level, ClientTlsPath, KEY_LEN, SHAPE_LEGACY,
    SHAPE_MODERN, client_tls_target_digest, r2o_link_shape_tcp_base,
};
use r2o_core::packet::{PacketView, TcpSegmentView};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

const CAPACITY: usize = 32;
const TTL: Duration = Duration::from_secs(30);

#[derive(Clone, Copy)]
pub struct ClientTlsSignal {
    pub event: ClientTlsEvent,
    pub route: Option<R2oClientRoute>,
    pub route_generation: u64,
}

struct Flow {
    signal: ClientTlsSignal,
    flow_generation: u64,
    started: Instant,
    client_end: u32,
    server_start: u32,
    applied: bool,
}

#[derive(Default)]
pub(crate) struct ClientTls {
    flows: Vec<Flow>,
    events: VecDeque<ClientTlsSignal>,
}

impl ClientTls {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn capture(
        &mut self,
        packet: &[u8],
        applied: &AppliedEvent,
        flow_generation: u64,
        tcp_profile: u8,
        route: Option<R2oClientRoute>,
        route_generation: u64,
        now: Instant,
    ) -> Option<u8> {
        if flow_generation == 0
            || !applied.binding.is_known()
            || applied.binding.temporary
            || applied.binding.kind != 1
            || applied.binding.family != applied.key[0]
            || applied.trial_id != [0; 16]
            || !matches!(
                r2o_link_shape_tcp_base(applied.binding.shape),
                SHAPE_LEGACY | SHAPE_MODERN
            )
        {
            return None;
        }
        let ip = PacketView::parse(packet)?;
        let tcp = ip.tcp_segment(packet)?;
        let payload = packet.get(tcp.payload.clone())?;
        let tls = r2o_core::tls::parse(payload);
        let sni = payload.get(tls.sni_range?)?;
        if !tls.is_client_hello
            || tls.ech_offer
            || tls.extensions_truncated
            || tls.record_end != Some(payload.len())
            || tcp.flags & 0x17 != 0x10
        {
            return None;
        }
        let shape = if tls.is_tls13 {
            SHAPE_MODERN
        } else {
            SHAPE_LEGACY
        };
        let client_is_low = ip.src.bytes() == applied.key[1..17]
            && tcp.source_port.to_be_bytes() == applied.key[33..35];
        let target_digest =
            client_tls_target_digest(sni, shape, tcp_profile, client_is_low).unwrap_or_default();
        let row = Flow {
            signal: ClientTlsSignal {
                event: ClientTlsEvent {
                    key: applied.key,
                    execution_id: applied.execution_id,
                    generation: applied.binding.generation,
                    epoch: applied.binding.epoch,
                    level: Level::Applied,
                    path: ClientTlsPath::Unknown,
                    target_digest,
                },
                route,
                route_generation,
            },
            flow_generation,
            started: now,
            client_end: tcp.sequence.wrapping_add(payload.len() as u32),
            server_start: tcp.acknowledgment,
            applied: false,
        };
        let index = if let Some(index) = self.flows.iter().position(|entry| {
            entry.flow_generation == 0 || now.saturating_duration_since(entry.started) > TTL
        }) {
            self.flows[index] = row;
            index
        } else if self.flows.len() < CAPACITY {
            if self.flows.is_empty() {
                self.flows.reserve_exact(CAPACITY);
            }
            self.flows.push(row);
            self.flows.len() - 1
        } else {
            let (index, oldest) = self
                .flows
                .iter_mut()
                .enumerate()
                .min_by_key(|(_, flow)| flow.started)?;
            *oldest = row;
            index
        };
        Some((index + 1) as u8)
    }

    pub(crate) fn retire(&mut self, slot: u8, generation: u64) {
        if let Some(flow) = self.flows.get_mut(usize::from(slot).wrapping_sub(1))
            && flow.flow_generation == generation
        {
            flow.flow_generation = 0;
            let event = flow.signal.event;
            self.events.retain(|signal| {
                signal.event.key != event.key || signal.event.execution_id != event.execution_id
            });
        }
    }

    pub(crate) fn applied(&mut self, slot: u8, flow_generation: u64, applied: &AppliedEvent) {
        let Some(flow) = self.flows.get_mut(usize::from(slot).wrapping_sub(1)) else {
            return;
        };
        if flow.applied
            || flow.flow_generation != flow_generation
            || flow.signal.event.key != applied.key
            || flow.signal.event.execution_id != applied.execution_id
            || flow.signal.event.generation != applied.binding.generation
            || flow.signal.event.epoch != applied.binding.epoch
        {
            return;
        }
        flow.applied = true;
        let signal = flow.signal;
        self.emit(signal);
    }

    pub(crate) fn observe(
        &mut self,
        slot: u8,
        flow_generation: u64,
        execution_id: u64,
        key: [u8; KEY_LEN],
        tcp: &TcpSegmentView,
        payload: &[u8],
        now: Instant,
    ) {
        let Some(flow) = self.flows.get_mut(usize::from(slot).wrapping_sub(1)) else {
            return;
        };
        if !flow.applied
            || flow.signal.event.level == Level::ServerHello
            || flow.flow_generation != flow_generation
            || flow.signal.event.key != key
            || flow.signal.event.execution_id != execution_id
            || now.saturating_duration_since(flow.started) > TTL
        {
            return;
        }
        let level = if tcp.flags & 0x04 != 0 {
            Level::Recheck
        } else if tcp.flags & 0x12 != 0x10
            || (tcp.acknowledgment.wrapping_sub(flow.client_end) as i32) < 0
        {
            return;
        } else if tcp.sequence == flow.server_start
            && tcp.acknowledgment == flow.client_end
            && matches!(payload, [21, 3, 1..=3, 0, 2, 2, 1..=255])
        {
            // Явное отклонение протокола предварительного установления связи для этого обмена. Его
            // источником является равноправное наблюдение TCP, а не аутентифицированный HTTPS.
            Level::FatalAlert
        } else if payload.len() < 5 {
            Level::Ack
        } else {
            let tls = r2o_core::tls::parse(payload);
            if tls.is_server_hello && tls.record_end.is_some() {
                Level::ServerHello
            } else if tls.record_type == 23 && tls.record_end.is_some() {
                Level::EncryptedRecord
            } else {
                Level::Ack
            }
        };
        if level > flow.signal.event.level {
            flow.signal.event.level = level;
            let signal = flow.signal;
            self.emit(signal);
        }
    }

    fn emit(&mut self, event: ClientTlsSignal) {
        if self.events.len() < CAPACITY {
            self.events.push_back(event);
        }
    }

    pub(crate) fn pop(&mut self) -> Option<ClientTlsSignal> {
        self.events.pop_front()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2o_core::control::{BindingContext, EVENT_R2O_CLIENT_TLS, Frame, decode_client_tls};

    const ALERT: &[u8] = &[21, 3, 3, 0, 2, 2, 70];

    fn applied() -> AppliedEvent {
        let mut key = [0; KEY_LEN];
        key[0] = 4;
        key[1] = 192;
        key[17] = 203;
        key[33..37].copy_from_slice(&[1, 187, 211, 40]);
        key[37] = 6;
        AppliedEvent {
            key,
            plan_id: [1; 16],
            trial_id: [0; 16],
            execution_id: 7,
            binding: BindingContext {
                generation: 3,
                epoch: [2; 16],
                family: 4,
                kind: 1,
                shape: SHAPE_MODERN,
                temporary: false,
            },
        }
    }

    fn row(applied: &AppliedEvent, started: Instant) -> Flow {
        Flow {
            signal: ClientTlsSignal {
                event: ClientTlsEvent {
                    key: applied.key,
                    execution_id: applied.execution_id,
                    generation: applied.binding.generation,
                    epoch: applied.binding.epoch,
                    level: Level::Applied,
                    path: ClientTlsPath::Unknown,
                    target_digest: [0; 16],
                },
                route: None,
                route_generation: 1,
            },
            flow_generation: 11,
            started,
            client_end: 0,
            server_start: 41,
            applied: false,
        }
    }

    fn segment() -> TcpSegmentView {
        TcpSegmentView {
            source_port: 443,
            destination_port: 54056,
            sequence: 41,
            acknowledgment: 0,
            flags: 0x10,
            wire_flags: 0x10,
            window: 1024,
            urgent_pointer: 0,
            header_len: 20,
            options: 20..20,
            payload: 20..20,
        }
    }

    #[test]
    fn client_tls_only_correlates_complete_alert_after_execution_and_current_tcp_generation() {
        let applied = applied();
        let now = Instant::now();
        let mut tracker = ClientTls::default();
        tracker.flows.push(row(&applied, now));
        let mut tcp = segment();
        tracker.observe(1, 11, 7, applied.key, &tcp, ALERT, now);
        assert!(tracker.pop().is_none());
        tracker.applied(1, 11, &applied);
        tracker.applied(1, 11, &applied);
        assert_eq!(tracker.pop().unwrap().event.level, Level::Applied);
        tracker.observe(1, 10, 7, applied.key, &tcp, ALERT, now);
        tracker.observe(1, 11, 6, applied.key, &tcp, ALERT, now);
        tcp.acknowledgment = u32::MAX;
        tracker.observe(1, 11, 7, applied.key, &tcp, ALERT, now);
        assert!(tracker.pop().is_none());
        tcp.acknowledgment = 0;
        tcp.sequence = 40;
        tracker.observe(1, 11, 7, applied.key, &tcp, ALERT, now);
        assert_eq!(tracker.pop().unwrap().event.level, Level::Ack);
        tcp.sequence = 41;
        tracker.observe(1, 11, 7, applied.key, &tcp, &ALERT[..6], now);
        tracker.observe(1, 11, 7, applied.key, &tcp, ALERT, now + TTL * 2);
        assert!(tracker.pop().is_none());
        tracker.observe(1, 11, 7, applied.key, &tcp, ALERT, now);
        tracker.observe(1, 11, 7, applied.key, &tcp, ALERT, now);
        assert_eq!(tracker.pop().unwrap().event.level, Level::FatalAlert);
        assert!(tracker.pop().is_none());
        eprintln!(
            "client TLS datapath row={} bytes, signal={} bytes",
            std::mem::size_of::<Flow>(),
            std::mem::size_of::<ClientTlsSignal>()
        );
    }

    #[test]
    fn client_tls_wire_and_encrypted_record_preserve_weak_evidence() {
        let applied = applied();
        let now = Instant::now();
        let mut tracker = ClientTls::default();
        tracker.flows.push(row(&applied, now));
        tracker.applied(1, 11, &applied);
        tracker.pop();
        tracker.observe(1, 11, 7, applied.key, &segment(), &[23, 3, 3, 0, 1, 1], now);
        let event = tracker.pop().unwrap().event;
        assert_eq!(event.level, Level::EncryptedRecord);
        let frame = Frame {
            kind: EVENT_R2O_CLIENT_TLS,
            body: (event.event_body(&mut [0; ClientTlsEvent::MAX_LEN]).to_vec()).into(),
        };
        assert_eq!(decode_client_tls(&frame), Ok(event));
        let legacy_len = frame.body.len();
        let mut body = frame.body.to_vec();
        body[KEY_LEN + 33] = 2;
        let frame = Frame {
            kind: frame.kind,
            body: body.into(),
        };
        assert!(decode_client_tls(&frame).is_err());
        let mut body = frame.body.to_vec();
        body.pop();
        let frame = Frame {
            kind: frame.kind,
            body: body.into(),
        };
        assert!(decode_client_tls(&frame).is_err());
        let alert = ClientTlsEvent {
            level: Level::FatalAlert,
            path: ClientTlsPath::Comparable([2; 16]),
            target_digest: client_tls_target_digest(b"example.com", SHAPE_MODERN, 1, true).unwrap(),
            ..event
        };
        let mut body = alert.event_body(&mut [0; ClientTlsEvent::MAX_LEN]).to_vec();
        assert_eq!(body.len(), legacy_len + 16);
        let frame = Frame {
            kind: frame.kind,
            body: body.clone().into(),
        };
        assert_eq!(decode_client_tls(&frame), Ok(alert));
        body.truncate(legacy_len);
        let frame = Frame {
            kind: frame.kind,
            body: body.into(),
        };
        assert_eq!(
            decode_client_tls(&frame),
            Ok(ClientTlsEvent {
                target_digest: [0; 16],
                ..alert
            })
        );
        for _ in 0..CAPACITY * 2 {
            tracker.emit(row(&applied, now).signal);
        }
        assert_eq!(tracker.events.len(), CAPACITY);
    }
}
