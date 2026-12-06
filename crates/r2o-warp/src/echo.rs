use std::{io, net::Ipv4Addr};

const HEALTH_IP: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

pub(crate) struct Echo([u8; 36]);

impl Echo {
    pub fn new(source: Ipv4Addr) -> io::Result<Self> {
        let mut packet = [0; 36];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&36_u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 1;
        packet[12..16].copy_from_slice(&source.octets());
        packet[16..20].copy_from_slice(&HEALTH_IP.octets());
        let header_sum = checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&header_sum.to_be_bytes());
        packet[20] = 8;
        if !r2o_core::random::fill_exact(&mut packet[24..]) {
            return Err(io::Error::other("источник случайных чисел недоступен"));
        }
        Ok(Self(packet))
    }

    pub fn request(&mut self) -> &[u8] {
        let packet = &mut self.0;
        packet[27] = packet[27].wrapping_add(1);
        packet[22..24].fill(0);
        let sum = checksum(&packet[20..]);
        packet[22..24].copy_from_slice(&sum.to_be_bytes());
        packet
    }

    pub fn matches(&self, packet: &[u8]) -> bool {
        packet.len() == self.0.len()
            && packet[0] == 0x45
            && packet[9] == 1
            && packet[12..16] == self.0[16..20]
            && packet[16..20] == self.0[12..16]
            && packet[20..22] == [0, 0]
            && packet[24..] == self.0[24..]
            && checksum(&packet[20..]) == 0
    }
}

fn checksum(bytes: &[u8]) -> u16 {
    let (pairs, tail) = bytes.as_chunks::<2>();
    let mut sum = pairs
        .iter()
        .map(|pair| u32::from(u16::from_be_bytes(*pair)))
        .sum::<u32>();
    if let Some(&last) = tail.first() {
        sum += u32::from(last) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
