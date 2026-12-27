use std::ops::Range;

use r2o_core::packet::TcpSegmentView;

fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

fn window_scale(mut options: &[u8]) -> Option<u8> {
    while let Some((&kind, rest)) = options.split_first() {
        match kind {
            0 => break,
            1 => options = rest,
            _ => {
                let length = usize::from(*rest.first()?);
                if length < 2 {
                    return None;
                }
                let option = options.get(..length)?;
                if kind == 3 {
                    return (length == 3).then(|| option[2].min(14));
                }
                options = &options[length..];
            }
        }
    }
    None
}

#[derive(Clone, Copy)]
struct ReceiveWindow {
    left: u32,
    edge: u32,
    next: u32,
    last_update_seq: u32,
    fin_end: Option<u32>,
    scale: u8,
}

impl ReceiveWindow {
    fn new(start: u32, tcp: &TcpSegmentView, scale: u8) -> Self {
        Self {
            left: start,
            edge: start.wrapping_add(u32::from(tcp.window)),
            next: start,
            last_update_seq: tcp.sequence,
            fin_end: None,
            scale,
        }
    }

    fn accepts(&self, seq: u32, length: u32) -> bool {
        if self.edge == self.left {
            return length == 0 && seq == self.left;
        }
        before(seq, self.edge)
            && if length == 0 {
                !before(seq, self.left)
            } else {
                before(self.left, seq.wrapping_add(length))
            }
    }

    fn acknowledge(&mut self, tcp: &TcpSegmentView) {
        let ack = tcp.acknowledgment;
        // Старые ACK не обновляют окно. Принятые узлом данные могут отсутствовать в очереди.
        if before(ack, self.left) || !self.ack_possible(ack) {
            return;
        }
        if before(self.next, ack) {
            self.next = ack;
        }
        self.left = ack;
        // Продвижение ACK не зависит от порядка объявлений окна WL1/WL2.
        if !before(tcp.sequence, self.last_update_seq) {
            self.edge = ack.wrapping_add(u32::from(tcp.window) << self.scale);
            self.last_update_seq = tcp.sequence;
        } else if before(self.edge, ack) {
            self.edge = ack;
        }
    }

    fn ack_possible(&self, ack: u32) -> bool {
        !before(self.edge, ack) || !before(self.next, ack)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct TcpWindows {
    client: ReceiveWindow,
    server: ReceiveWindow,
    established: bool,
    unanswered: u8,
}

pub(crate) struct TcpObservation {
    pub(crate) new_payload: Option<Range<usize>>,
    pub(crate) fin: bool,
    pub(crate) close: bool,
}

impl TcpWindows {
    pub(crate) fn from_syn_ack(
        client_start: u32,
        client_window: u16,
        client_options: &[u8],
        syn_ack: &TcpSegmentView,
        server_options: &[u8],
    ) -> Self {
        let (client_scale, server_scale) = window_scale(client_options)
            .zip(window_scale(server_options))
            .unwrap_or_default();
        let server_start = syn_ack.sequence.wrapping_add(1);
        let mut client = ReceiveWindow::new(server_start, syn_ack, client_scale);
        client.edge = server_start.wrapping_add(u32::from(client_window));
        client.last_update_seq = client_start.wrapping_sub(1);
        Self {
            client,
            server: ReceiveWindow::new(client_start, syn_ack, server_scale),
            established: false,
            unanswered: 0,
        }
    }

    pub(crate) fn established(&self) -> bool {
        self.established
    }

    pub(crate) fn saw_fin(&self) -> bool {
        self.client.fin_end.is_some() || self.server.fin_end.is_some()
    }

    pub(crate) fn reset_progress(
        &self,
        hello_seq: u32,
        hello_ack: u32,
    ) -> Option<r2o_core::control::TcpResetProgress> {
        if !self.established || self.saw_fin() || self.client.next != self.client.left {
            return None;
        }
        let sent = self.server.next.wrapping_sub(hello_seq);
        let received = self.client.left.wrapping_sub(hello_ack);
        if sent == 0 || received == 0 || sent > i32::MAX as u32 || received > i32::MAX as u32 {
            return None;
        }
        Some(r2o_core::control::TcpResetProgress {
            sent,
            received,
            unanswered: self.unanswered,
        })
    }

    pub(crate) fn observe(
        &mut self,
        tcp: &TcpSegmentView,
        reverse: bool,
    ) -> Option<TcpObservation> {
        let rst = tcp.flags & 0x04 != 0;
        let fin = tcp.flags & 0x01 != 0;
        let ack = tcp.flags & 0x10 != 0;
        if !self.established {
            if rst {
                let receiver = if reverse { &self.client } else { &self.server };
                return (tcp.sequence == receiver.next).then_some(TcpObservation {
                    new_payload: None,
                    fin: false,
                    close: true,
                });
            }
            if reverse
                || !ack
                || tcp.sequence != self.server.next
                || tcp.acknowledgment != self.client.next
            {
                return None;
            }
            self.established = true;
        }

        let (receiver, sender) = if reverse {
            (&mut self.client, &mut self.server)
        } else {
            (&mut self.server, &mut self.client)
        };
        if rst {
            let exact = receiver.next == tcp.sequence;
            // Поздние RST видны даже когда часть потока миновала очередь. Сброс в
            // таком окне — сигнал для проверки, без завершения TCP-состояния.
            return (exact || receiver.accepts(tcp.sequence, 0)).then_some(TcpObservation {
                new_payload: None,
                fin: false,
                close: exact,
            });
        }
        let payload_end = tcp.sequence.wrapping_add(tcp.payload.len() as u32);
        let length = tcp.payload.len() as u32 + u32::from(fin);
        if !ack
            || !receiver.accepts(tcp.sequence, length)
            || !sender.ack_possible(tcp.acknowledgment)
        {
            return None;
        }
        let edge = receiver.edge;
        let accepted_end = if before(edge, payload_end) {
            edge
        } else {
            payload_end
        };
        let contiguous = !before(receiver.next, tcp.sequence);
        let new_payload = (contiguous
            && before(receiver.next, accepted_end)
            && !tcp.payload.is_empty())
        .then(|| {
            receiver.next.wrapping_sub(tcp.sequence) as usize
                ..accepted_end.wrapping_sub(tcp.sequence) as usize
        });
        if new_payload.is_some() {
            receiver.next = accepted_end;
        }
        let end = payload_end.wrapping_add(1);
        let fin = fin
            && before(payload_end, edge)
            && (receiver.next == payload_end || receiver.fin_end == Some(end));
        if fin && receiver.fin_end.is_none() {
            receiver.next = end;
            receiver.fin_end = Some(end);
        }
        // ACK может подтвердить ответ, миновавший очередь. Повтор сегмента
        // и чистый ACK не добавляют новых данных от клиента.
        if (reverse && new_payload.is_some())
            || (!reverse && before(sender.next, tcp.acknowledgment))
        {
            self.unanswered = 0;
        }
        if !reverse && new_payload.is_some() {
            self.unanswered = self.unanswered.saturating_add(1);
        }
        sender.acknowledge(tcp);
        let finished =
            |side: &ReceiveWindow| side.fin_end.is_some_and(|fin| !before(side.left, fin));
        Some(TcpObservation {
            new_payload,
            fin,
            close: finished(receiver) && finished(sender),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segment(
        sequence: u32,
        acknowledgment: u32,
        flags: u8,
        window: u16,
        size: usize,
    ) -> TcpSegmentView {
        TcpSegmentView {
            source_port: 0,
            destination_port: 0,
            sequence,
            acknowledgment,
            flags,
            wire_flags: u16::from(flags),
            window,
            urgent_pointer: 0,
            header_len: 20,
            options: 20..20,
            payload: 20..20 + size,
        }
    }

    #[test]
    fn reset_progress_counts_new_data_only_and_respects_ack_gaps() {
        let start = u32::MAX - 2;
        let syn_ack = segment(500, start, 0x12, 4096, 0);
        let mut tcp = TcpWindows::from_syn_ack(start, 4096, &[], &syn_ack, &[]);
        tcp.observe(&segment(start, 501, 0x18, 4096, 6), false)
            .unwrap();
        tcp.observe(&segment(501, 3, 0x18, 4096, 500), true)
            .unwrap();
        assert_eq!(tcp.reset_progress(start, 501), None);
        for (seq, len) in [(3, 4), (3, 4), (7, 0), (7, 4)] {
            tcp.observe(&segment(seq, 1001, 0x18, 4096, len), false)
                .unwrap();
        }
        let p = tcp.reset_progress(start, 501).unwrap();
        assert_eq!((p.sent, p.received, p.unanswered), (14, 500, 2));
        tcp.observe(&segment(11, 1501, 0x10, 4096, 0), false)
            .unwrap();
        assert_eq!(tcp.reset_progress(start, 501).unwrap().unanswered, 0);
        tcp.observe(&segment(11, 1501, 0x11, 4096, 0), false)
            .unwrap();
        assert_eq!(tcp.reset_progress(start, 501), None);
    }

    #[test]
    fn окно_после_syn_масштабируется_и_учитывает_переполнение_sequence() {
        let end = u32::MAX - 3;
        let syn_ack = segment(end - 1, 101, 0x12, 16, 0);
        let mut windows = TcpWindows::from_syn_ack(101, 4, &[3, 3, 2], &syn_ack, &[3, 3, 3]);
        assert!(
            windows
                .observe(&segment(101, end, 0x10, 4, 0), false)
                .is_some()
        );
        assert!(
            windows
                .observe(&segment(end.wrapping_add(16), 101, 0x18, 16, 1), true)
                .is_none()
        );
        assert!(
            windows
                .observe(&segment(0, 101, 0x18, 16, 2), true)
                .unwrap()
                .new_payload
                .is_none()
        );
        assert!(
            windows
                .observe(&segment(end, 101, 0x18, 16, 6), true)
                .unwrap()
                .new_payload
                .is_some()
        );
        assert!(
            windows
                .observe(&segment(end, 101, 0x18, 16, 6), true)
                .unwrap()
                .new_payload
                .is_none()
        );
        assert!(
            windows
                .observe(&segment(101, 2, 0x10, 0, 0), false)
                .is_some()
        );
        assert!(
            windows
                .observe(&segment(2, 101, 0x18, 16, 1), true)
                .is_none()
        );
        assert!(
            windows
                .observe(&segment(2, 101, 0x10, 16, 0), true)
                .is_some()
        );
    }

    #[test]
    fn rst_требует_точного_sequence_а_fin_ждёт_закрытия_обоих_направлений() {
        let syn_ack = segment(900, 101, 0x12, 64, 0);
        let mut windows = TcpWindows::from_syn_ack(101, 64, &[], &syn_ack, &[]);
        assert!(
            windows
                .observe(&segment(101, 901, 0x10, 64, 0), false)
                .is_some()
        );
        assert!(
            !windows
                .observe(&segment(902, 101, 0x14, 64, 0), true)
                .unwrap()
                .close
        );
        assert!(
            windows
                .observe(&segment(1000, 101, 0x14, 64, 0), true)
                .is_none()
        );
        assert!(
            windows
                .observe(&segment(901, 101, 0x14, 64, 0), true)
                .unwrap()
                .close
        );
        assert!(
            !windows
                .observe(&segment(905, 101, 0x11, 64, 0), true)
                .unwrap()
                .fin
        );
        let first = windows
            .observe(&segment(101, 901, 0x11, 64, 0), false)
            .unwrap();
        assert!(first.fin && !first.close);
        let second = windows
            .observe(&segment(901, 102, 0x11, 64, 1), true)
            .unwrap();
        assert!(second.fin && second.new_payload == Some(0..1) && !second.close);
        assert!(
            windows
                .observe(&segment(102, 903, 0x10, 64, 0), false)
                .unwrap()
                .close
        );
    }
}
