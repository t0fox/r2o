use super::valid_ip;
use bytes::{Buf as _, BufMut as _, Bytes, BytesMut};
use std::io;

const DATAGRAM: u64 = 0;
const MAX_CAPSULE: u64 = u16::MAX as u64 + 40;

pub(crate) fn encode_packet(packet: &[u8]) -> Bytes {
    let mut bytes = BytesMut::with_capacity(packet.len() + 3);
    bytes.put_u8(0);
    if packet.len() < 64 {
        bytes.put_u8(packet.len() as u8);
    } else {
        bytes.put_u16(0x4000 | packet.len() as u16);
    }
    // Cloudflare передаёт IP сразу после длины капсулы HTTP/2, без Context ID.
    bytes.put_slice(packet);
    bytes.freeze()
}

pub(super) fn varint(input: &[u8]) -> Option<(u64, usize)> {
    let first = *input.first()?;
    let width = 1 << (first >> 6);
    let mut value = u64::from(first & 0x3f);
    for &byte in input.get(1..width)? {
        value = (value << 8) | u64::from(byte);
    }
    Some((value, width))
}

pub(crate) struct Decoder<const MTU: usize> {
    header: [u8; 16],
    header_len: usize,
    payload: Option<Payload>,
    partial: [u8; MTU],
}

struct Payload {
    retain: bool,
    left: usize,
    filled: usize,
}

impl<const MTU: usize> Decoder<MTU> {
    pub fn new() -> Self {
        Self {
            header: [0; 16],
            header_len: 0,
            payload: None,
            partial: [0; MTU],
        }
    }

    pub fn feed(&mut self, input: &mut Bytes, out: &mut [u8]) -> io::Result<Option<usize>> {
        while input.has_remaining() {
            if self.payload.is_none() {
                self.header[self.header_len] = input.get_u8();
                self.header_len += 1;
                let prefix = &self.header[..self.header_len];
                let Some((kind, type_len)) = varint(prefix) else {
                    continue;
                };
                let Some((len, _)) = varint(&prefix[type_len..]) else {
                    continue;
                };
                self.header_len = 0;
                if len == 0 {
                    continue;
                }
                if len > MAX_CAPSULE {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "слишком большая капсула MASQUE",
                    ));
                }
                self.payload = Some(Payload {
                    retain: kind == DATAGRAM && len <= MTU as u64,
                    left: len as usize,
                    filled: 0,
                });
            }
            let payload = self.payload.as_mut().ok_or(io::ErrorKind::InvalidData)?;
            let chunk_len = payload.left.min(input.len());
            if payload.filled == 0 && chunk_len == payload.left {
                let whole = &input[..chunk_len];
                let valid = payload.retain && whole.len() <= out.len() && valid_ip(whole);
                self.payload = None;
                if valid {
                    out[..chunk_len].copy_from_slice(whole);
                    input.advance(chunk_len);
                    return Ok(Some(chunk_len));
                }
                input.advance(chunk_len);
                continue;
            }
            if payload.retain {
                self.partial[payload.filled..payload.filled + chunk_len]
                    .copy_from_slice(&input[..chunk_len]);
            }
            input.advance(chunk_len);
            payload.left -= chunk_len;
            payload.filled += chunk_len;
            if payload.left == 0 {
                let len = payload.filled;
                let valid = payload.retain && len <= out.len() && valid_ip(&self.partial[..len]);
                self.payload = None;
                if valid {
                    out[..len].copy_from_slice(&self.partial[..len]);
                    return Ok(Some(len));
                }
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MTU;

    #[test]
    fn decoder_keeps_capsules_split_across_http_data_frames() {
        let mut ipv4 = [0; 64];
        ipv4[0] = 0x45;
        ipv4[3] = 64;
        let encoded = encode_packet(&ipv4);
        let mut decoder = Decoder::<MTU>::new();
        let mut output = [0; MTU];
        let mut unknown = Bytes::from_static(&[0x01, 0x04, 0x45, 0x00, 0x00, 0x04]);
        assert_eq!(decoder.feed(&mut unknown, &mut output).unwrap(), None);
        let mut head = encoded.slice(..2);
        assert_eq!(decoder.feed(&mut head, &mut output).unwrap(), None);
        let mut part = encoded.slice(2..22);
        assert_eq!(decoder.feed(&mut part, &mut output).unwrap(), None);
        let mut tail = encoded.slice(22..);
        assert_eq!(decoder.feed(&mut tail, &mut output).unwrap(), Some(64));
        assert_eq!(&output[..64], &ipv4);
    }

    #[test]
    fn decoder_bounds_unknown_capsules() {
        let mut decoder = Decoder::<MTU>::new();
        let mut output = [0; MTU];
        let mut invalid = Bytes::from_static(&[0x01, 0x80, 0x02, 0x00, 0x00]);
        assert_eq!(
            decoder.feed(&mut invalid, &mut output).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
