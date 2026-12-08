use r2o_core::packet::PacketView;
use r2o_core::tls::ClientHelloRecordSplit;
use r2o_core::wire::finish_tcp_replacement;

const HEADER_LEN: u32 = ClientHelloRecordSplit::HEADER_LEN as u32;
const ACK: u8 = 0x10;
const SYN: u8 = 0x02;
const FIN: u8 = 0x01;

/// Две системы нумерации одного TCP-потока после вставки заголовка записи.
#[derive(Clone, Copy, Debug)]
pub struct RecordSequence {
    start: u32,
    boundary: u32,
    hello_end: u32,
    largest_client_end: u32,
    server_window_scale: u8,
    split: ClientHelloRecordSplit,
    hello_acked: bool,
    past_hello_window: bool,
}

impl RecordSequence {
    pub fn new(start: u32, split: ClientHelloRecordSplit, server_window_scale: u8) -> Self {
        Self {
            start,
            boundary: start.wrapping_add(split.cut as u32),
            hello_end: start.wrapping_add(split.end as u32),
            largest_client_end: start,
            server_window_scale,
            split,
            hello_acked: false,
            past_hello_window: false,
        }
    }

    fn client_sequence(&self, sequence: u32, has_payload: bool) -> u32 {
        if self.past_hello_window
            || after(sequence, self.boundary)
            || (!has_payload && sequence == self.boundary && self.hello_acked)
        {
            sequence.wrapping_add(HEADER_LEN)
        } else {
            sequence
        }
    }

    fn client_ack(&self, wire: u32) -> u32 {
        if self.past_hello_window {
            return wire.wrapping_sub(HEADER_LEN);
        }
        let offset = wire.wrapping_sub(self.boundary) as i32;
        if offset <= 0 {
            wire
        } else if offset <= HEADER_LEN as i32 {
            self.boundary
        } else {
            wire.wrapping_sub(HEADER_LEN)
        }
    }

    pub fn insert_offset(&self, sequence: u32, size: usize) -> Option<usize> {
        let offset = self.boundary.wrapping_sub(sequence) as usize;
        (!self.past_hello_window && offset < size).then_some(offset)
    }

    pub fn forwarded_headers(&self, packet: &[u8]) -> (u8, bool) {
        let Some(tcp) = PacketView::parse(packet).and_then(|view| view.tcp_segment(packet)) else {
            return (0, false);
        };
        let size = tcp.payload.len();
        let mut first = 0;
        for index in 0..2 {
            if (self
                .start
                .wrapping_add(3 + index)
                .wrapping_sub(tcp.sequence) as usize)
                < size
            {
                first |= 1 << index;
            }
        }
        (first, self.insert_offset(tcp.sequence, size).is_some())
    }

    /// Восстанавливает один сегмент, в том числе повтор с другими TCP-границами.
    /// `None` означает, что пакет нельзя передать в этом потоке.
    pub fn rewrite(&self, packet: &[u8], reply: bool, output: &mut Vec<u8>) -> Option<()> {
        let view = PacketView::parse(packet)?;
        let tcp = view.tcp_segment(packet)?;
        if view.total_len != packet.len() || view.fragment & 0x3fff != 0 || tcp.flags & SYN != 0 {
            return None;
        }
        // TCP-AO, MD5 и urgent требуют отдельной семантики пакетов при изменении SEQ.
        if tcp.flags & 0x20 != 0 {
            return None;
        }
        let bytes = &packet[tcp.payload.clone()];
        output.clear();
        output.extend_from_slice(&packet[..tcp.payload.start]);
        self.rewrite_options(&mut output[tcp.options], reply && tcp.flags & ACK != 0)?;
        if reply {
            if tcp.flags & ACK != 0 {
                let ack = self.client_ack(tcp.acknowledgment);
                let edge = tcp
                    .acknowledgment
                    .wrapping_add(u32::from(tcp.window) << self.server_window_scale);
                let window =
                    (self.client_ack(edge).wrapping_sub(ack) >> self.server_window_scale) as u16;
                output[view.l4_offset + 8..view.l4_offset + 12].copy_from_slice(&ack.to_be_bytes());
                output[view.l4_offset + 14..view.l4_offset + 16]
                    .copy_from_slice(&window.to_be_bytes());
            }
            output.extend_from_slice(bytes);
        } else {
            let sequence = self.client_sequence(tcp.sequence, !bytes.is_empty());
            output[view.l4_offset + 4..view.l4_offset + 8].copy_from_slice(&sequence.to_be_bytes());
            let inserted = self.insert_offset(tcp.sequence, bytes.len());
            if let Some(at) = inserted {
                output.extend_from_slice(&bytes[..at]);
                output.extend_from_slice(&self.split.second_header);
                output.extend_from_slice(&bytes[at..]);
            } else {
                output.extend_from_slice(bytes);
            }
            if !self.past_hello_window {
                for (index, byte) in self.split.first_length.into_iter().enumerate() {
                    let offset = self
                        .start
                        .wrapping_add(3 + index as u32)
                        .wrapping_sub(tcp.sequence) as usize;
                    if offset < bytes.len() {
                        output[tcp.payload.start + offset] = byte;
                    }
                }
            }
        }
        finish_tcp_replacement(output, view)
    }

    fn rewrite_options(&self, options: &mut [u8], translate_sack: bool) -> Option<()> {
        let mut offset = 0;
        while let Some(&kind) = options.get(offset) {
            match kind {
                0 => break,
                1 => offset += 1,
                5 | 8 => {
                    let size = usize::from(*options.get(offset + 1)?);
                    let option = options.get_mut(offset..offset + size)?;
                    if kind == 5 && size >= 10 && (size - 2) % 8 == 0 {
                        if translate_sack {
                            self.rewrite_sack(option);
                        }
                    } else if kind != 8 || size != 10 {
                        return None;
                    }
                    offset += size;
                }
                _ => return None,
            }
        }
        Some(())
    }

    fn rewrite_sack(&self, option: &mut [u8]) {
        let mut end = 2;
        for offset in (2..option.len()).step_by(8) {
            let left = self.client_ack(u32::from_be_bytes(
                option[offset..offset + 4].try_into().unwrap(),
            ));
            let right = self.client_ack(u32::from_be_bytes(
                option[offset + 4..offset + 8].try_into().unwrap(),
            ));
            if after(right, left) {
                option[end..end + 4].copy_from_slice(&left.to_be_bytes());
                option[end + 4..end + 8].copy_from_slice(&right.to_be_bytes());
                end += 8;
            }
        }
        // У диапазона только из добавленного заголовка нет соответствующих байтов клиента.
        option[end..].fill(1);
        if end == 2 {
            option[..2].fill(1);
        } else {
            option[1] = end as u8;
        }
    }

    /// Обновляет границы по фактически переданным сегментам обеих сторон.
    pub fn note_forwarded(&mut self, packet: &[u8], reply: bool) {
        let Some(tcp) = PacketView::parse(packet).and_then(|view| view.tcp_segment(packet)) else {
            return;
        };
        if self.past_hello_window {
            return;
        }
        if !reply {
            let end = tcp
                .sequence
                .wrapping_add(tcp.payload.len() as u32 + u32::from(tcp.flags & FIN != 0));
            if after(end, self.largest_client_end) {
                self.largest_client_end = end;
            }
        } else if tcp.flags & ACK != 0 {
            let ack = self.client_ack(tcp.acknowledgment);
            if !after(ack, self.largest_client_end) && !after(self.hello_end, ack) {
                self.hello_acked = true;
                // За максимальным окном TCP старые номера ClientHello могут использоваться снова.
                self.past_hello_window = (ack.wrapping_sub(self.hello_end) as i32) >= (1 << 30);
            }
        }
    }
}

fn after(left: u32, right: u32) -> bool {
    left.wrapping_sub(right) as i32 > 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2o_core::wire::tcp_checksum_ok;

    fn hello() -> Vec<u8> {
        let handshake =
            include_bytes!("../../r2o-controller/tests/fixtures/r2o_tls13_client_hello.bin");
        let [high, low] = (handshake.len() as u16).to_be_bytes();
        let mut record = vec![22, 3, 1, high, low];
        record.extend_from_slice(handshake);
        record
    }

    fn packet(family: u8, seq: u32, ack: u32, options: &[u8], body: &[u8]) -> Vec<u8> {
        let ip = if family == 4 { 20 } else { 40 };
        let mut packet = vec![0; ip + 20];
        if family == 4 {
            packet[0] = 0x45;
            packet[9] = 6;
            packet[12..20].copy_from_slice(&[192, 0, 2, 1, 198, 51, 100, 2]);
            let length = (ip + 20 + options.len() + body.len()) as u16;
            packet[2..4].copy_from_slice(&length.to_be_bytes());
        } else {
            packet[0] = 0x60;
            packet[6] = 6;
            let length = (20 + options.len() + body.len()) as u16;
            packet[4..6].copy_from_slice(&length.to_be_bytes());
        }
        packet[ip + 4..ip + 8].copy_from_slice(&seq.to_be_bytes());
        packet[ip + 8..ip + 12].copy_from_slice(&ack.to_be_bytes());
        packet[ip + 12] = ((20 + options.len()) << 2) as u8;
        packet[ip + 13] = ACK;
        packet.extend_from_slice(options);
        packet.extend_from_slice(body);
        packet
    }

    #[test]
    fn record_and_resegmented_retransmissions_preserve_handshake_bytes() {
        const START: u32 = u32::MAX - 7;
        let hello = hello();
        let split = ClientHelloRecordSplit::near_end(&hello, 10).unwrap();
        for prefix in 0..split.end {
            assert!(ClientHelloRecordSplit::near_end(&hello[..prefix], 10).is_none());
        }
        let map = RecordSequence::new(START, split, 0);
        let mut output = Vec::new();
        for family in [4, 6] {
            map.rewrite(&packet(family, START, 8, &[], &hello), false, &mut output)
                .unwrap();
            assert!(tcp_checksum_ok(&output));
            let original = PacketView::parse(&output)
                .unwrap()
                .tcp_segment(&output)
                .unwrap();
            let wire = output[original.payload].to_vec();
            assert_eq!(&wire[5..split.cut], &hello[5..split.cut]);
            assert_eq!(&wire[split.cut..split.cut + 5], &split.second_header);
            assert_eq!(&wire[split.cut + 5..], &hello[split.cut..]);
            for range in [
                3..4,
                4..5,
                split.cut - 2..split.cut,
                split.cut..split.cut + 1,
                split.cut + 1..split.end,
            ] {
                let seq = START.wrapping_add(range.start as u32);
                map.rewrite(
                    &packet(family, seq, 8, &[], &hello[range]),
                    false,
                    &mut output,
                )
                .unwrap();
                let tcp = PacketView::parse(&output)
                    .unwrap()
                    .tcp_segment(&output)
                    .unwrap();
                let offset = tcp.sequence.wrapping_sub(START) as usize;
                assert_eq!(
                    &output[tcp.payload.clone()],
                    &wire[offset..offset + tcp.payload.len()]
                );
                assert!(tcp_checksum_ok(&output));
            }
        }
    }

    #[test]
    fn reply_ack_and_sack_map_inserted_bytes_back_to_original_space() {
        let map = RecordSequence::new(
            u32::MAX - 7,
            ClientHelloRecordSplit::near_end(&hello(), 10).unwrap(),
            0,
        );
        let cut = map.boundary;
        let mut options = vec![5, 18];
        for point in [cut, cut + 5, cut - 1, cut + 12] {
            options.extend_from_slice(&point.to_be_bytes());
        }
        options.extend_from_slice(&[1, 1]);
        let mut output = Vec::new();
        map.rewrite(
            &packet(4, 12, cut + 4, &options, b"reply"),
            true,
            &mut output,
        )
        .unwrap();
        let tcp = PacketView::parse(&output)
            .unwrap()
            .tcp_segment(&output)
            .unwrap();
        assert_eq!(tcp.acknowledgment, cut);
        let options = &output[tcp.options];
        assert_eq!(options[..2], [5, 10]);
        assert_eq!(options[2..6], (cut - 1).to_be_bytes());
        assert_eq!(options[6..10], (cut + 7).to_be_bytes());
        assert!(options[10..].iter().all(|&byte| byte == 1));
        assert_eq!(&output[tcp.payload], b"reply");
        assert!(tcp_checksum_ok(&output));
    }

    #[test]
    fn window_right_edge_stays_in_the_original_sequence_space() {
        let map = RecordSequence::new(
            17,
            ClientHelloRecordSplit::near_end(&hello(), 10).unwrap(),
            1,
        );
        let mut output = Vec::new();
        let mut reply = packet(4, 12, map.boundary - 1, &[], &[]);
        reply[34..36].copy_from_slice(&16_u16.to_be_bytes());
        map.rewrite(&reply, true, &mut output).unwrap();
        let tcp = PacketView::parse(&output)
            .unwrap()
            .tcp_segment(&output)
            .unwrap();
        assert_eq!(tcp.acknowledgment, map.boundary - 1);
        assert_eq!(tcp.window, 13);
        assert!(tcp_checksum_ok(&output));
    }

    fn decode_hex(text: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut high = None;
        for byte in text.bytes() {
            let value = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => continue,
            };
            match high.take() {
                Some(left) => bytes.push((left << 4) | value),
                None => high = Some(value),
            }
        }
        bytes
    }

    fn modern_hello() -> Vec<u8> {
        let text: String = include_str!("../../r2o-controller/src/profiles/modern.hex")
            .lines()
            .filter(|line| !line.trim_start().starts_with('#'))
            .collect();
        let mut hello = decode_hex(&text);
        let at = hello
            .windows(7)
            .position(|window| window == b"__SNI__")
            .expect("profile placeholder");
        hello[at..at + 7].copy_from_slice(b"ab.test");
        hello
    }

    #[test]
    fn prefix_split_for_post_quantum_hello_inserts_header_at_segment_boundary() {
        let hello = modern_hello();
        assert!(hello.len() > 1440);
        let split = ClientHelloRecordSplit::at_prefix(&hello[..1440]).unwrap();
        let start = 100;
        let map = RecordSequence::new(start, split, 0);
        let mut output = Vec::new();

        map.rewrite(
            &packet(4, start, 8, &[], &hello[..1440]),
            false,
            &mut output,
        )
        .unwrap();
        let tcp = PacketView::parse(&output)
            .unwrap()
            .tcp_segment(&output)
            .unwrap();
        let first = output[tcp.payload.clone()].to_vec();
        assert_eq!(first.len(), 1440);
        assert_eq!(&first[5..], &hello[5..1440]);
        assert_eq!(u16::from_be_bytes([first[3], first[4]]), 1435);
        assert!(tcp_checksum_ok(&output));

        map.rewrite(
            &packet(4, start + 1440, 8, &[], &hello[1440..]),
            false,
            &mut output,
        )
        .unwrap();
        let tcp = PacketView::parse(&output)
            .unwrap()
            .tcp_segment(&output)
            .unwrap();
        let second = output[tcp.payload.clone()].to_vec();
        assert_eq!(&second[..5], &split.second_header);
        assert_eq!(&second[5..], &hello[1440..]);
        assert!(tcp_checksum_ok(&output));
    }
}
