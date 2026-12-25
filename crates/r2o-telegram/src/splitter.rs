//! Разборщик сообщений MTProto.
//!
//! Каждое сообщение WebSocket Telegram должно содержать ровно **один**
//! полный транспортный пакет MTProto. Если пересылать фрагменты TCP без учёта
//! границ пакетов, Telegram отвергнет соединение или неверно его разберёт.
//!
//! Мост загрузки вызывает разборщик после расшифровки потока клиента и перед
//! шифрованием для Telegram. Поэтому длину пакета можно определить прямо из
//! открытого заголовка. Хранится только собираемый зашифрованный пакет; готовый
//! пакет сразу перемещается в сообщение WebSocket без второго шифра всего потока
//! и без буфера открытых данных.

use cipher::StreamCipher;

use crate::crypto::{AesCtr256, ProtoTag};

const MAX_HEADER_LEN: usize = 4;
/// Максимальный MTProto-пакет согласован с пределом кадра WSS.
const MAX_PACKET_BYTES: usize = 4 * 1024 * 1024;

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
        self.packets(plaintext, enc).collect()
    }

    /// Лениво отдавать готовые пакеты по мере отправки.
    ///
    /// В отличие от `Vec<Vec<u8>>`, итератор не собирает все части кадра в
    /// отдельный список: пока сокет отправляет пакет, следующая часть ещё не
    /// выделена. Внутри хранится только собираемый пакет, как в upstream 2.9.1.
    pub(crate) fn packets<'a>(
        &'a mut self,
        plaintext: &'a mut [u8],
        enc: &'a mut AesCtr256,
    ) -> impl Iterator<Item = Vec<u8>> + 'a {
        let mut offset = 0;
        std::iter::from_fn(move || {
            if offset == plaintext.len() || self.error.is_some() {
                return None;
            }
            if self.disabled {
                let tail = &mut plaintext[offset..];
                enc.apply_keystream(tail);
                let tail_len = tail.len();
                offset += tail_len;
                return Some(tail.to_vec());
            }

            while offset < plaintext.len() {
                if self.packet_len.is_none() {
                    let required = self.required_header_len();
                    let take = (required - self.header_len).min(plaintext.len() - offset);
                    let end = offset + take;
                    self.header[self.header_len..self.header_len + take]
                        .copy_from_slice(&plaintext[offset..end]);
                    self.header_len += take;
                    self.encrypt_into_packet(&mut plaintext[offset..end], enc);
                    offset = end;

                    if self.header_len < required {
                        continue;
                    }

                    let Some(packet_len) = self.parsed_packet_len() else {
                        continue;
                    };
                    if packet_len > MAX_PACKET_BYTES {
                        self.error = Some(format!(
                            "MTProto-пакет {} байт превышает лимит {} байт",
                            packet_len, MAX_PACKET_BYTES
                        ));
                        self.packet.clear();
                        self.header_len = 0;
                        self.packet_len = None;
                        return None;
                    }
                    if packet_len == 0 {
                        self.encrypt_into_packet(&mut plaintext[offset..], enc);
                        offset = plaintext.len();
                        self.disabled = true;
                        self.header_len = 0;
                        return Some(std::mem::take(&mut self.packet));
                    }
                    self.packet_len = Some(packet_len);
                }

                let packet_len = self.packet_len.expect("длина пакета должна быть разобрана");
                let remaining = packet_len - self.packet.len();
                let take = remaining.min(plaintext.len() - offset);
                let end = offset + take;
                // Не резервируем весь объявленный пакет по одним байтам
                // заголовка: иначе 1 МиБ буфера выделяется до прихода данных.
                let capacity = self.packet.capacity();
                if self.packet.len() + take > capacity && capacity.saturating_mul(2) > packet_len {
                    self.packet.reserve_exact(remaining);
                }
                self.encrypt_into_packet(&mut plaintext[offset..end], enc);
                offset = end;

                if self.packet.len() == packet_len {
                    self.header_len = 0;
                    self.packet_len = None;
                    return Some(std::mem::take(&mut self.packet));
                }
            }

            None
        })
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

    fn encrypt_into_packet(&mut self, plaintext: &mut [u8], enc: &mut AesCtr256) {
        enc.apply_keystream(plaintext);
        self.packet.extend_from_slice(plaintext);
    }
}

#[cfg(test)]
mod tests;
