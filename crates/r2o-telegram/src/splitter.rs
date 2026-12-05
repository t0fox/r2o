//! Разборщик сообщений MTProto.
//!
//! Каждое сообщение WebSocket Telegram должно содержать ровно **один**
//! полный транспортный пакет MTProto. Если пересылать фрагменты TCP без учёта
//! границ пакетов, Telegram отвергнет соединение или неверно его разберёт.
//!
//! Прозрачный мост отправляет исходный obfuscated2-заголовок и сохраняет
//! исходный шифротекст. Для разбора длины расшифровываются только заголовки
//! MTProto. Собранный зашифрованный пакет перемещается в сообщение WebSocket.

use std::ops::Range;

use cipher::{StreamCipher, StreamCipherSeek};

use crate::crypto::{AesCtr256, HANDSHAKE_LEN, ProtoTag, make_cipher};

const MAX_HEADER_LEN: usize = 4;
/// Максимальный MTProto-пакет согласован с пределом кадра WSS.
const MAX_PACKET_BYTES: usize = 4 * 1024 * 1024;

pub(crate) struct ObfuscatedSplitter {
    frames: MsgSplitter,
    header_cipher: AesCtr256,
    position: u128,
}

impl ObfuscatedSplitter {
    pub(crate) fn new(proto: ProtoTag, init: &[u8; HANDSHAKE_LEN]) -> Self {
        Self {
            frames: MsgSplitter::new(proto),
            header_cipher: make_cipher(&init[8..40], &init[40..56]),
            position: HANDSHAKE_LEN as u128,
        }
    }

    pub(crate) fn split(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        let Some(next) = self.position.checked_add(bytes.len() as u128) else {
            return self
                .frames
                .reject("исчерпана длина потока obfuscated2".into());
        };
        let frames = self.frames.split(&mut Ciphertext {
            bytes,
            cipher: &mut self.header_cipher,
            position: self.position,
        });
        self.position = next;
        frames
    }

    pub(crate) fn error(&self) -> Option<&str> {
        self.frames.error()
    }

    pub(crate) fn flush(&mut self) -> Vec<Vec<u8>> {
        self.frames.flush()
    }

    pub(crate) fn pending_len(&self) -> usize {
        self.frames.pending_len()
    }
}

trait FrameInput {
    fn len(&self) -> usize;
    fn header(&mut self, range: Range<usize>, output: &mut [u8]) -> bool;
    fn append(&mut self, range: Range<usize>, frame: &mut Vec<u8>);
}

struct Plaintext<'a> {
    bytes: &'a mut [u8],
    cipher: &'a mut AesCtr256,
}

impl FrameInput for Plaintext<'_> {
    fn len(&self) -> usize {
        self.bytes.len()
    }

    fn header(&mut self, range: Range<usize>, output: &mut [u8]) -> bool {
        output.copy_from_slice(&self.bytes[range]);
        true
    }

    fn append(&mut self, range: Range<usize>, frame: &mut Vec<u8>) {
        let bytes = &mut self.bytes[range];
        self.cipher.apply_keystream(bytes);
        frame.extend_from_slice(bytes);
    }
}

struct Ciphertext<'a> {
    bytes: &'a [u8],
    cipher: &'a mut AesCtr256,
    position: u128,
}

impl FrameInput for Ciphertext<'_> {
    fn len(&self) -> usize {
        self.bytes.len()
    }

    fn header(&mut self, range: Range<usize>, output: &mut [u8]) -> bool {
        let position = self.position + range.start as u128;
        output.copy_from_slice(&self.bytes[range]);
        self.cipher.try_seek(position).is_ok() && self.cipher.try_apply_keystream(output).is_ok()
    }

    fn append(&mut self, range: Range<usize>, frame: &mut Vec<u8>) {
        frame.extend_from_slice(&self.bytes[range]);
    }
}

pub struct MsgSplitter {
    proto: ProtoTag,
    packet: Vec<u8>,
    header: [u8; MAX_HEADER_LEN],
    header_len: usize,
    packet_len: Option<usize>,
    disabled: bool,
    error: Option<String>,
}

impl MsgSplitter {
    pub fn new(proto: ProtoTag) -> Self {
        Self {
            proto,
            packet: Vec::new(),
            header: [0; MAX_HEADER_LEN],
            header_len: 0,
            packet_len: None,
            disabled: false,
            error: None,
        }
    }

    /// Причина отказа, если клиент объявил пакет больше допустимого размера.
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Разделить открытые байты MTProto на пакеты и зашифровать их по порядку
    /// потока для соединения WebSocket с Telegram.
    pub fn split_and_encrypt(&mut self, plaintext: &mut [u8], enc: &mut AesCtr256) -> Vec<Vec<u8>> {
        self.split(&mut Plaintext {
            bytes: plaintext,
            cipher: enc,
        })
    }

    fn split(&mut self, input: &mut impl FrameInput) -> Vec<Vec<u8>> {
        let length = input.len();
        if length == 0 || self.error.is_some() {
            return Vec::new();
        }

        if self.disabled {
            let mut frame = Vec::new();
            input.append(0..length, &mut frame);
            return vec![frame];
        }

        let mut parts = Vec::new();
        let mut offset = 0;
        while offset < length {
            let start = offset;
            if self.packet_len.is_none() {
                let required = self.required_header_len();
                let take = (required - self.header_len).min(length - offset);
                let end = offset + take;
                let header_end = self.header_len + take;
                if !input.header(offset..end, &mut self.header[self.header_len..header_end]) {
                    return self.reject("исчерпан счётчик шифра заголовка obfuscated2".into());
                }
                self.header_len = header_end;
                offset = end;

                let Some(packet_len) = self.parsed_packet_len() else {
                    input.append(start..offset, &mut self.packet);
                    continue;
                };
                if packet_len > MAX_PACKET_BYTES {
                    input.append(start..offset, &mut self.packet);
                    return self.reject(format!(
                        "MTProto-пакет {} байт превышает лимит {} байт",
                        packet_len, MAX_PACKET_BYTES
                    ));
                }
                if packet_len == 0 {
                    input.append(start..length, &mut self.packet);
                    parts.push(std::mem::take(&mut self.packet));
                    self.disabled = true;
                    self.header_len = 0;
                    return parts;
                }
                self.packet_len = Some(packet_len);
            }

            let packet_len = self.packet_len.expect("длина пакета должна быть разобрана");
            let remaining = packet_len - self.packet.len() - (offset - start);
            let take = remaining.min(length - offset);
            let end = offset + take;
            input.append(start..end, &mut self.packet);
            offset = end;

            if self.packet.len() == packet_len {
                parts.push(std::mem::take(&mut self.packet));
                self.header_len = 0;
                self.packet_len = None;
            }
        }

        parts
    }

    /// Передать накопленные зашифрованные байты неполного последнего пакета.
    pub fn flush(&mut self) -> Vec<Vec<u8>> {
        if self.packet.is_empty() {
            return Vec::new();
        }

        self.header_len = 0;
        self.packet_len = None;
        vec![std::mem::take(&mut self.packet)]
    }

    pub(crate) fn pending_len(&self) -> usize {
        self.packet.len()
    }

    fn required_header_len(&self) -> usize {
        match self.proto {
            ProtoTag::Abridged
                if self.header_len == 0 || !matches!(self.header[0], 0x7f | 0xff) =>
            {
                1
            }
            ProtoTag::Abridged | ProtoTag::Intermediate | ProtoTag::PaddedIntermediate => 4,
        }
    }

    fn parsed_packet_len(&self) -> Option<usize> {
        match self.proto {
            ProtoTag::Abridged => {
                let extended = matches!(self.header[0], 0x7f | 0xff);
                let header_len = if extended { 4 } else { 1 };
                if self.header_len < header_len {
                    return None;
                }
                let words = if extended {
                    u32::from_le_bytes([self.header[1], self.header[2], self.header[3], 0]) as usize
                } else {
                    (self.header[0] & 0x7f) as usize
                };
                let payload_len = words.checked_mul(4)?;
                if payload_len == 0 {
                    Some(0)
                } else {
                    Some(payload_len.checked_add(header_len).unwrap_or(0))
                }
            }
            ProtoTag::Intermediate | ProtoTag::PaddedIntermediate => {
                if self.header_len < 4 {
                    return None;
                }
                let payload_len = (u32::from_le_bytes(self.header) & 0x7fff_ffff) as usize;
                if payload_len == 0 {
                    Some(0)
                } else {
                    Some(payload_len.checked_add(4).unwrap_or(0))
                }
            }
        }
    }

    fn reject(&mut self, error: String) -> Vec<Vec<u8>> {
        self.error = Some(error);
        self.packet.clear();
        self.header_len = 0;
        self.packet_len = None;
        Vec::new()
    }
}

#[cfg(test)]
mod tests;
