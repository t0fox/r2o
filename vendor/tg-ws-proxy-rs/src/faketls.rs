//! Поддержка восходящего прокси-сервера FakeTLS (префикс 0xee).
//!
//! Восходящие прокси-серверы MTProto с секретами `0xee` используют поддельное рукопожатие TLS 1.3
//! для маскировки трафика под обычный HTTPS. Протокол работает следующим образом:
//!
//! 1. **ClientHello** — стандартный на вид TLS 1.2 ClientHello поставляется с
//! Аутентификация HMAC-SHA256 в поле `random` и расширение SNI, установленное на имя хоста,
//! встроенное в секрет.
//!
//! 2. **Ответ сервера** — прокси отвечает ServerHello + ChangeCipherSpec.
//! + запись данных приложения (поддельный сертификат). Все записи удалены.
//!
//! 3. **Фаза данных** — клиент отправляет совместимость ChangeCipherSpec,
//! затем оборачивает все данные в записи данных приложения TLS (`\x17\x03\x03` + 2-байтовая длина с
//! прямым порядком байтов + полезная нагрузка). Внутри этих записей используется стандартная
//! обфускация MTProto (AES-CTR).

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::debug;

// ─── TLS константы протокола ──────────────────────────────────────────────

/// Тип записи TLS: Рукопожатие.
pub const TLS_RECORD_HANDSHAKE: u8 = 0x16;
/// Тип записи TLS: Изменить спецификацию шифрования.
pub const TLS_RECORD_CHANGE_CIPHER_SPEC: u8 = 0x14;
/// Тип записи TLS: Данные приложения.
pub const TLS_RECORD_APPLICATION_DATA: u8 = 0x17;
/// Тип записи TLS: Предупреждение.
pub const TLS_RECORD_ALERT: u8 = 0x15;

/// Байты версии TLS 1.2 (используются в теле ClientHello и записях данных приложения).
pub const TLS_VERSION_12: [u8; 2] = [0x03, 0x03];
/// Байты версии TLS 1.0 (используются на уровне записи ClientHello для совместимости).
const TLS_RECORD_VERSION: [u8; 2] = [0x03, 0x01];

/// Максимальная полезная нагрузка записи TLS (RFC 8446 §5.1: 2^14 байт).
pub const TLS_MAX_RECORD_PAYLOAD: usize = 16_384;
/// Допуск расширения AEAD по всей полезной нагрузке записи TLS (RFC 8446 §5.2 ограничивает запись
/// зашифрованного текста размером 2 ^ 14 + 256). Заголовок записи длиной 5 байт считывается
/// отдельно и никогда не попадает в эти буферы.
pub const TLS_READ_HEADROOM: usize = 256;
/// Максимальная полезная нагрузка данных приложения на запись.
const TLS_MAX_APPDATA_WRITE: usize = TLS_MAX_RECORD_PAYLOAD;
/// Максимальное количество записей TLS для чтения во время фальшивого рукопожатия сервера.
const TLS_MAX_HANDSHAKE_RECORDS: usize = 20;

/// Позиция поля `random` в полной записи TLS (после заголовка записи + заголовка подтверждения +
/// версия ClientHello = 5 + 4 + 2 = 11 байт).
const TLS_DIGEST_POS: usize = 11;
/// Длина поля `random` (= длина дайджеста HMAC-SHA256).
pub const TLS_DIGEST_LEN: usize = 32;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_HANDSHAKE_SERVER_HELLO: u8 = 0x02;
const TLS_CLIENT_RANDOM_OFFSET_IN_HANDSHAKE: usize = 6;
const TLS_SERVER_RANDOM_OFFSET_IN_PACKET: usize = 11;
const TLS_CHANGE_CIPHER_SPEC_VALUE: u8 = 0x01;
// Пиры MTProxy FakeTLS могут рассчитывать на запись ClientHello размером 517 байт.
const FAKETLS_CLIENT_HELLO_LEN: usize = 517;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Debug)]
pub struct FakeTlsClientHello {
    pub random: [u8; TLS_DIGEST_LEN],
    pub session_id: Vec<u8>,
    pub cipher_suite: [u8; 2],
    pub hostname: Option<String>,
}

// ─── конструкция ClientHello ─────────────────────────────────────────────

/// Создайте TLS в стиле TLS 1.3 с обнуленным полем `random`.
///
/// Возвращенная запись должна быть подписана с помощью [`sign_faketls_client_hello`] перед
/// отправкой — эта функция заполняет поле `random` дайджестом аутентификации HMAC-SHA256.
///
/// После подписания поле `random` содержит:
/// - байты [0..28]: первые 28 байтов `HMAC-SHA256(secret, record_with_random_zeroed)`
/// - байты [28..32]: `XOR(hmac[28..32], timestamp_le)`
///
/// `session_id` состоит из 32 случайных байтов (восходящий прокси-сервер игнорирует его при
/// аутентификации). Расширение SNI содержит `hostname` из декодированного секрета.
pub fn build_faketls_client_hello(hostname: &str) -> Vec<u8> {
    #[rustfmt::skip]
    const FIXED_EXTENSIONS: &[u8] = &[
        // расширения extended_master_secret, renegotiation_info
        0x00, 0x17, 0x00, 0x00,
        0xff, 0x01, 0x00, 0x01, 0x00,
        // поддерживаемые группы: x25519, secp256r1, secp384r1, secp521r1
        0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08,
        0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19,
        // форматы точек EC, session_ticket
        0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,
        0x00, 0x23, 0x00, 0x00,
        // signature_algorithms
        0x00, 0x0d, 0x00, 0x14, 0x00, 0x12,
        0x04, 0x03, 0x08, 0x04, 0x04, 0x01,
        0x05, 0x03, 0x08, 0x05, 0x05, 0x01,
        0x08, 0x06, 0x06, 0x01, 0x02, 0x01,
        // ALPN: h2 и http/1.1
        0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c,
        0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
        // status_request: OCSP с пустыми идентификаторами ответчика и расширениями запросов.
        0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00,
        // signed_certificate_timestamp, режимы обмена PSK (psk_dhe_ke)
        0x00, 0x12, 0x00, 0x00,
        0x00, 0x2d, 0x00, 0x02, 0x01, 0x01,
        // supported_versions: TLS 1.3 и TLS 1.2
        0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03,
    ];
    const KEY_SHARE_HEADER: &[u8] = &[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20];
    #[rustfmt::skip]
    const CIPHER_SUITES: &[u8] = &[
        0x13, 0x01, 0x13, 0x02, 0x13, 0x03,
        0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30,
        0xcc, 0xa9, 0xcc, 0xa8,
        0xc0, 0x13, 0xc0, 0x14,
        0x00, 0x9c, 0x00, 0x9d, 0x00, 0x2f, 0x00, 0x35, 0x00, 0x0a,
    ];

    let host_b = hostname.as_bytes();
    let host_len = host_b.len() as u16;
    let sni_list_len = 3u16 + host_len;
    let sni_data_len = 2u16 + sni_list_len;
    let mut session_id = [0u8; 32];
    let mut key_share = [0u8; 32];
    let mut rng = rand::rng();
    rng.fill_bytes(&mut session_id);
    rng.fill_bytes(&mut key_share);
    // FakeTLS аутентифицируется с помощью HMAC и никогда не использует общий ресурс X25519 для
    // обмена ключами.
    key_share[31] &= 0x7f;

    let hello_prefix_len = 2 + 32 + 1 + session_id.len() + 2 + CIPHER_SUITES.len() + 2 + 2;
    let unpadded_extensions_len = 4
        + sni_data_len as usize
        + FIXED_EXTENSIONS.len()
        + KEY_SHARE_HEADER.len()
        + key_share.len();
    let padding_len = FAKETLS_CLIENT_HELLO_LEN
        .checked_sub(5 + 4 + hello_prefix_len + unpadded_extensions_len + 4);
    let extensions_len = unpadded_extensions_len + padding_len.map_or(0, |len| 4 + len);
    let hello_len = hello_prefix_len + extensions_len;
    let handshake_len = 4 + hello_len;

    let mut record = Vec::with_capacity(5 + handshake_len);
    record.push(TLS_RECORD_HANDSHAKE);
    record.extend_from_slice(&TLS_RECORD_VERSION);
    record.extend_from_slice(&(handshake_len as u16).to_be_bytes());
    record.push(TLS_HANDSHAKE_CLIENT_HELLO);
    record.extend_from_slice(&[
        (hello_len >> 16) as u8,
        (hello_len >> 8) as u8,
        hello_len as u8,
    ]);
    record.extend_from_slice(&TLS_VERSION_12);
    record.extend_from_slice(&[0u8; 32]);
    record.push(session_id.len() as u8);
    record.extend_from_slice(&session_id);
    record.extend_from_slice(&(CIPHER_SUITES.len() as u16).to_be_bytes());
    record.extend_from_slice(CIPHER_SUITES);
    record.extend_from_slice(&[0x01, 0x00]);
    record.extend_from_slice(&(extensions_len as u16).to_be_bytes());
    record.extend_from_slice(&0x0000u16.to_be_bytes());
    record.extend_from_slice(&sni_data_len.to_be_bytes());
    record.extend_from_slice(&sni_list_len.to_be_bytes());
    record.push(0x00);
    record.extend_from_slice(&host_len.to_be_bytes());
    record.extend_from_slice(host_b);
    record.extend_from_slice(FIXED_EXTENSIONS);
    record.extend_from_slice(KEY_SHARE_HEADER);
    record.extend_from_slice(&key_share);
    if let Some(padding_len) = padding_len {
        record.extend_from_slice(&0x0015u16.to_be_bytes());
        record.extend_from_slice(&(padding_len as u16).to_be_bytes());
        record.resize(record.len() + padding_len, 0);
    }

    debug_assert_eq!(record.len(), 5 + handshake_len);

    record
}

/// Заполните поле `random` в предварительно созданной записи ClientHello дайджестом аутентификации
/// HMAC-SHA256.
///
/// Дайджест рассчитывается как: `HMAC-SHA256(secret, record_with_random_zeroed)`.
///
/// Then:
/// - `random[0..28] = hmac[0..28]`
/// - `random[28..32] = hmac[28..32] XOR timestamp_le`
pub fn sign_faketls_client_hello(record: &mut [u8], secret: &[u8]) {
    // Обнулите поле `random` (оно должно быть нулевым изначально, но сделайте это явно в целях
    // безопасности).
    record[TLS_DIGEST_POS..TLS_DIGEST_POS + TLS_DIGEST_LEN].fill(0);

    // Вычислите HMAC-SHA256(секрет, record_with_zeroed_random).
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC-SHA256 accepts any key length");
    mac.update(record);
    let computed = mac.finalize().into_bytes();

    // Первые 28 байтов HMAC идут непосредственно в поле `random`.
    record[TLS_DIGEST_POS..TLS_DIGEST_POS + 28].copy_from_slice(&computed[..28]);

    // Последние 4 байта имеют XOR с текущей меткой времени Unix (с прямым порядком байтов).
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    let ts_bytes = timestamp.to_le_bytes();
    for i in 0..4 {
        record[TLS_DIGEST_POS + 28 + i] = computed[28 + i] ^ ts_bytes[i];
    }
}

// ─── Входящая проверка ClientHello / построение ServerHello ─────────────

pub fn parse_faketls_client_hello(record: &[u8], secret: &[u8]) -> Option<FakeTlsClientHello> {
    parse_faketls_client_hello_signed(record, secret).map(|(hello, _)| hello)
}

/// [`parse_faketls_client_hello`] плюс время Unix, в которое клиент подписал приветствие (последние
/// четыре байта дайджеста XOR, прямой порядок байтов).
pub fn parse_faketls_client_hello_signed(
    record: &[u8],
    secret: &[u8],
) -> Option<(FakeTlsClientHello, u32)> {
    if record.len() < 5 + 4 + TLS_CLIENT_RANDOM_OFFSET_IN_HANDSHAKE + TLS_DIGEST_LEN {
        return None;
    }
    if record[0] != TLS_RECORD_HANDSHAKE {
        return None;
    }
    let record_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() != 5 + record_len {
        return None;
    }

    let handshake = &record[5..];
    if handshake.len() < 4 || handshake[0] != TLS_HANDSHAKE_CLIENT_HELLO {
        return None;
    }
    let handshake_len =
        ((handshake[1] as usize) << 16) | ((handshake[2] as usize) << 8) | handshake[3] as usize;
    if handshake.len() != 4 + handshake_len {
        return None;
    }

    let random_offset = 5 + TLS_CLIENT_RANDOM_OFFSET_IN_HANDSHAKE;
    let mut client_random = [0u8; TLS_DIGEST_LEN];
    client_random.copy_from_slice(&record[random_offset..random_offset + TLS_DIGEST_LEN]);

    // Аутентификация с использованием обнуленного случайного поля без копирования всего ClientHello
    // для каждого секретного кода-кандидата.
    let mut mac = HmacSha256::new_from_slice(secret).ok()?;
    mac.update(&record[..random_offset]);
    mac.update(&[0; TLS_DIGEST_LEN]);
    mac.update(&record[random_offset + TLS_DIGEST_LEN..]);
    let computed = mac.finalize().into_bytes();

    let mut xored = [0u8; TLS_DIGEST_LEN];
    for i in 0..TLS_DIGEST_LEN {
        xored[i] = computed[i] ^ client_random[i];
    }
    if xored[..28].iter().any(|&b| b != 0) {
        return None;
    }
    let timestamp = u32::from_le_bytes([xored[28], xored[29], xored[30], xored[31]]);

    let body = &handshake[4..];
    if body.len() < 2 + 32 + 1 {
        return None;
    }
    let session_id_len = body[34] as usize;
    let session_start = 35;
    let session_end = session_start + session_id_len;
    if body.len() < session_end + 2 {
        return None;
    }
    let session_id = body[session_start..session_end].to_vec();

    let cipher_suites_len = u16::from_be_bytes([body[session_end], body[session_end + 1]]) as usize;
    if cipher_suites_len < 2 || body.len() < session_end + 2 + cipher_suites_len + 1 {
        return None;
    }
    let cipher_suite =
        select_tls13_cipher_suite(&body[session_end + 2..session_end + 2 + cipher_suites_len]);

    let mut p = session_end + 2 + cipher_suites_len;
    let compression_len = *body.get(p)? as usize;
    p += 1 + compression_len;
    if body.len() < p + 2 {
        return None;
    }
    let extensions_len = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2;
    if body.len() < p + extensions_len {
        return None;
    }

    let hostname = parse_sni_extension(&body[p..p + extensions_len]);

    Some((
        FakeTlsClientHello {
            random: client_random,
            session_id,
            cipher_suite,
            hostname,
        },
        timestamp,
    ))
}

/// Клиенты Telegram сначала указывают значение GREASE (RFC 8701, `0x?A?A`), а реальный сервер
/// никогда не выбирает его — повторение первой записи будет отмечать каждый входящий поток `ee` из
/// одного поля ServerHello. Вместо этого выберите первый клиентский пакет TLS 1.3, как это делает
/// официальный MTProxy; GREASE никогда не совпадает с `0x13 0x0N`.
fn select_tls13_cipher_suite(cipher_suites: &[u8]) -> [u8; 2] {
    let (suites, _) = cipher_suites.as_chunks::<2>();
    suites
        .iter()
        .copied()
        .find(|suite| suite[0] == 0x13 && (0x01..=0x03).contains(&suite[1]))
        .unwrap_or([0x13, 0x01])
}

fn parse_sni_extension(mut extensions: &[u8]) -> Option<String> {
    while extensions.len() >= 4 {
        let ext_type = u16::from_be_bytes([extensions[0], extensions[1]]);
        let ext_len = u16::from_be_bytes([extensions[2], extensions[3]]) as usize;
        extensions = &extensions[4..];
        if extensions.len() < ext_len {
            return None;
        }
        let ext = &extensions[..ext_len];
        extensions = &extensions[ext_len..];

        if ext_type != 0x0000 || ext.len() < 5 {
            continue;
        }
        let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
        if ext.len() < 2 + list_len || list_len < 3 || ext[2] != 0 {
            return None;
        }
        let host_len = u16::from_be_bytes([ext[3], ext[4]]) as usize;
        if ext.len() < 5 + host_len {
            return None;
        }
        return std::str::from_utf8(&ext[5..5 + host_len])
            .ok()
            .map(ToOwned::to_owned);
    }

    None
}

pub fn build_faketls_server_hello(secret: &[u8], hello: &FakeTlsClientHello) -> Vec<u8> {
    let mut rng = rand::rng();
    let mut key_share = [0u8; 32];
    rng.fill_bytes(&mut key_share);
    let cert_len = 1024 + (rng.next_u32() as usize % 3092);
    let server_body_len = 86 + hello.session_id.len();
    let handshake_len = 4 + server_body_len;
    let mut packet = Vec::with_capacity(5 + handshake_len + 6 + 5 + cert_len);

    push_tls_record_header(&mut packet, TLS_RECORD_HANDSHAKE, handshake_len);
    packet.push(TLS_HANDSHAKE_SERVER_HELLO);
    packet.extend_from_slice(&[
        (server_body_len >> 16) as u8,
        (server_body_len >> 8) as u8,
        server_body_len as u8,
    ]);
    packet.extend_from_slice(&TLS_VERSION_12);
    packet.extend_from_slice(&[0u8; TLS_DIGEST_LEN]);
    packet.push(hello.session_id.len() as u8);
    packet.extend_from_slice(&hello.session_id);
    packet.extend_from_slice(&hello.cipher_suite);
    packet.extend_from_slice(&[
        0x00, 0x00, 0x2e, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x24, 0x00, 0x1d,
        0x00, 0x20,
    ]);
    packet.extend_from_slice(&key_share);

    push_tls_record_header(&mut packet, TLS_RECORD_CHANGE_CIPHER_SPEC, 1);
    packet.push(TLS_CHANGE_CIPHER_SPEC_VALUE);
    push_tls_record_header(&mut packet, TLS_RECORD_APPLICATION_DATA, cert_len);
    let cert_start = packet.len();
    packet.resize(cert_start + cert_len, 0);
    rng.fill_bytes(&mut packet[cert_start..]);

    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC-SHA256 accepts any key length");
    mac.update(&hello.random);
    mac.update(&packet);
    let digest = mac.finalize().into_bytes();
    packet[TLS_SERVER_RANDOM_OFFSET_IN_PACKET..TLS_SERVER_RANDOM_OFFSET_IN_PACKET + TLS_DIGEST_LEN]
        .copy_from_slice(&digest);

    packet
}

fn push_tls_record_header(out: &mut Vec<u8>, record_type: u8, payload_len: usize) {
    out.push(record_type);
    out.extend_from_slice(&TLS_VERSION_12);
    out.extend_from_slice(&(payload_len as u16).to_be_bytes());
}

pub async fn read_tls_record<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_payload_len: usize,
) -> std::io::Result<Option<(u8, [u8; 2], Vec<u8>)>> {
    let mut header = [0u8; 5];
    if reader.read_exact(&mut header).await.is_err() {
        return Ok(None);
    }
    let payload_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if payload_len > max_payload_len {
        return Ok(None);
    }
    let mut payload = vec![0u8; payload_len];
    reader.read_exact(&mut payload).await?;
    Ok(Some((header[0], [header[1], header[2]], payload)))
}

pub(crate) async fn read_tls_record_bytes<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_payload_len: usize,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; 5];
    if reader.read_exact(&mut header).await.is_err() {
        return Ok(None);
    }
    let payload_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if payload_len > max_payload_len {
        return Ok(None);
    }
    let mut record = Vec::with_capacity(5 + payload_len);
    record.extend_from_slice(&header);
    record.resize(5 + payload_len, 0);
    reader.read_exact(&mut record[5..]).await?;
    Ok(Some(record))
}

// ─── Рукопожатие сервера истощает ────────────────────────────────────────────

/// Прочитайте и отбросьте записи TLS, пока не завершится поддельное рукопожатие TLS.
///
/// Прокси FakeTLS отправляют: Рукопожатие (0x16) → ChangeCipherSpec (0x14) → Данные приложения
/// (0x17)
///
/// Мы отбрасываем записи Handshake и ChangeCipherSpec безоговорочно и останавливаемся (возвращая
/// `true`), как только видим первую запись данных приложения, которая представляет собой
/// синтетический «готовый»/поддельный сертификат сервера.
pub async fn drain_faketls_server_hello<R: AsyncRead + Unpin>(reader: &mut R) -> bool {
    let mut header = [0u8; 5];
    // Один буфер повторно используется между записями вместо выделения для каждой записи.
    let mut payload = Vec::new();

    for _ in 0..TLS_MAX_HANDSHAKE_RECORDS {
        if reader.read_exact(&mut header).await.is_err() {
            return false;
        }

        let record_type = header[0];
        let version = [header[1], header[2]];
        let payload_len = u16::from_be_bytes([header[3], header[4]]) as usize;

        // Подтвердите версию — сервер должен ответить TLS 1.2.
        if version != TLS_VERSION_12 {
            return false;
        }

        // Записи TLS не   должны превышать максимальное количество открытого текста + издержки
        // расширения AEAD. RFC 8446 §5.2: запись зашифрованного текста ≤ 2^14 + 256 байт.
        if payload_len > TLS_MAX_RECORD_PAYLOAD + 256 {
            return false;
        }

        // Прочитайте и отбросьте полезную нагрузку записи.
        payload.resize(payload_len, 0);
        if reader.read_exact(&mut payload).await.is_err() {
            return false;
        }

        match record_type {
            TLS_RECORD_HANDSHAKE | TLS_RECORD_CHANGE_CIPHER_SPEC => {
                // Отбросьте и продолжайте читать.
            }
            TLS_RECORD_APPLICATION_DATA => {
                // Ложное рукопожатие завершено — начинается этап передачи данных.
                return true;
            }
            TLS_RECORD_ALERT => return false,
            _ => return false,
        }
    }

    false // слишком много записей без перехода к Application Data
}

// ─── TLS Приложение. Кадрирование записи данных ────────────────────────────────────

/// Отправьте запись совместимости клиента и первую инициализацию MTProto вместе.
pub(crate) async fn write_tls_client_init(
    writer: &mut (impl AsyncWrite + Unpin),
    init: &[u8; 64],
) -> std::io::Result<()> {
    let mut records = [0u8; 6 + 5 + 64];
    records[..11].copy_from_slice(&[
        TLS_RECORD_CHANGE_CIPHER_SPEC,
        TLS_VERSION_12[0],
        TLS_VERSION_12[1],
        0,
        1,
        TLS_CHANGE_CIPHER_SPEC_VALUE,
        TLS_RECORD_APPLICATION_DATA,
        TLS_VERSION_12[0],
        TLS_VERSION_12[1],
        0,
        init.len() as u8,
    ]);
    records[11..].copy_from_slice(init);
    writer.write_all(&records).await
}

/// Оберните `data` в одну или несколько записей данных приложения TLS.
///
/// Каждая запись имеет формат: `\x17\x03\x03` + 2-байтовая длина BE + полезная нагрузка. Чанки
/// размером больше `TLS_MAX_APPDATA_WRITE` разбиваются на несколько записей.
pub async fn write_tls_appdata(
    writer: &mut (impl AsyncWrite + Unpin),
    data: &[u8],
) -> std::io::Result<()> {
    let mut offset = 0;
    while offset < data.len() {
        let end = std::cmp::min(offset + TLS_MAX_APPDATA_WRITE, data.len());
        let chunk = &data[offset..end];
        let len = chunk.len();

        let hdr = [
            TLS_RECORD_APPLICATION_DATA,
            TLS_VERSION_12[0],
            TLS_VERSION_12[1],
            (len >> 8) as u8,
            len as u8,
        ];
        writer.write_all(&hdr).await?;
        writer.write_all(chunk).await?;

        offset = end;
    }
    Ok(())
}

/// Считайте полезную нагрузку одной записи данных приложения TLS.
///
/// Возвращает `Ok(n)` с количеством байтов полезной нагрузки, прочитанных в `buf`. Возвращает
/// `Ok(0)` для EOF или если после фазы установления связи обнаружена запись, не относящаяся к
/// данным приложения (кроме ChangeCipherSpec, которая пропускается).
pub async fn read_tls_appdata(
    reader: &mut (impl AsyncRead + Unpin),
    buf: &mut [u8],
) -> std::io::Result<usize> {
    let mut header = [0u8; 5];

    loop {
        if reader.read_exact(&mut header).await.is_err() {
            return Ok(0);
        }

        let record_type = header[0];
        let payload_len = u16::from_be_bytes([header[3], header[4]]) as usize;

        if payload_len > buf.len() {
            // Полезная нагрузка слишком велика для буфера — ошибка протокола.
            return Ok(0);
        }

        match record_type {
            TLS_RECORD_APPLICATION_DATA => {
                if reader.read_exact(&mut buf[..payload_len]).await.is_err() {
                    return Ok(0);
                }
                return Ok(payload_len);
            }
            TLS_RECORD_CHANGE_CIPHER_SPEC => {
                // Отбросить записи CCS (не должны появляться на этапе данных, но обрабатываться
                // корректно).
                if reader.read_exact(&mut buf[..payload_len]).await.is_err() {
                    return Ok(0);
                }
                continue;
            }
            _ => {
                // Неожиданный тип записи — соединение разорвано.
                return Ok(0);
            }
        }
    }
}

// ─── Входящие проверки, выходящие за рамки дайджеста ──────────────────────────────────────

/// Самая большая разница в секундах между временем подписания приветствия и нашим. То же окно, что
/// и у официального MTProxy: клиент, у которого часы сбились на большее, не может подключиться, а
/// записанное приветствие перестает работать через несколько минут.
pub const FAKETLS_TIME_TOLERANCE_SECS: u64 = 120;

/// Как долго запоминается принятый случайный клиент: после этого воспроизведенное приветствие уже
/// не соответствует временному окну.
const REPLAY_WINDOW: Duration = Duration::from_secs(2 * FAKETLS_TIME_TOLERANCE_SECS + 1);

/// По умолчанию привязано к запоминаемым случайным числам (`--faketls-replay-cache-size`), поэтому
/// флуд не может увеличивать память без ограничений; о самых старых забывают первыми, прежде чем им
/// исполнится 241 год.
pub const DEFAULT_REPLAY_CACHE_SIZE: usize = 4096;

/// Является ли привет, подписанный в `timestamp`, свежим во время Unix `now`.
pub fn faketls_timestamp_fresh(timestamp: u32, now: u64) -> bool {
    now.abs_diff(u64::from(timestamp)) <= FAKETLS_TIME_TOLERANCE_SECS
}

/// Случайные клиентские сообщения о принятых приветах. Второе приветствие с тем же случайным
/// значением — это повтор: наблюдатель повторно отправляет записанное приветствие, чтобы узнать,
/// является ли это прокси.
pub struct ReplayCache {
    seen: HashMap<[u8; TLS_DIGEST_LEN], Instant>,
    order: VecDeque<([u8; TLS_DIGEST_LEN], Instant)>,
    capacity: usize,
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_REPLAY_CACHE_SIZE)
    }
}

impl ReplayCache {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            seen: HashMap::new(),
            order: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    /// Записывает `random` и возвращает true при первом появлении в окне; false для повторения.
    pub fn first_seen(&mut self, random: [u8; TLS_DIGEST_LEN], now: Instant) -> bool {
        while let Some(&(key, expires)) = self.order.front() {
            if expires > now {
                break;
            }
            self.order.pop_front();
            if self.seen.get(&key) == Some(&expires) {
                self.seen.remove(&key);
            }
        }
        if self.seen.is_empty() && self.seen.capacity() > 0 {
            // Всё истекло: верните память о последней всплеске.
            self.seen = HashMap::new();
            self.order = VecDeque::new();
        }
        if self.seen.contains_key(&random) {
            return false;
        }
        while self.seen.len() >= self.capacity {
            let Some((key, expires)) = self.order.pop_front() else {
                break;
            };
            if self.seen.get(&key) == Some(&expires) {
                self.seen.remove(&key);
            }
        }
        let expires = now + REPLAY_WINDOW;
        self.seen.insert(random, expires);
        self.order.push_back((random, expires));
        true
    }
}

/// Подключите чужое соединение к реальному сайту за доменом FakeTLS, воспроизведя то, что клиент
/// уже отправил, так что проверяющий увидит ответ этого сайта вместо прокси-сервера, который
/// зависает.
///
/// Реле завершает работу и освобождает слот соединения, когда:
/// - сайт закрывается или выходит из строя: всё, что у клиента ещё открыто, больше некому
///   передать;
/// - клиент завершается с ошибкой;
/// - ни одна из сторон ничего не отправила для `idle_timeout` (0 отключает это,
/// как для `--client-idle-timeout`).
///
/// Когда клиент только закрывает свою отправляющую сторону, сайту сообщается об этом, и он все
/// равно может завершить ответ.
pub async fn faketls_mask<R, W>(
    outbound: &crate::outbound::OutboundConnector,
    domain: &str,
    port: u16,
    sent: &[u8],
    mut reader: R,
    mut writer: W,
    idle_timeout: Duration,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let upstream = match outbound.connect(domain, port, MASK_CONNECT_TIMEOUT).await {
        Ok(stream) => stream,
        Err(error) => {
            debug!("FakeTLS masking site {domain} unreachable: {error}");
            return;
        }
    };
    let (mut up_reader, mut up_writer) = upstream.into_split();
    if up_writer.write_all(sent).await.is_err() {
        return;
    }
    let activity = crate::inbound::ClientActivity::new();
    let to_site = async {
        if mask_copy(&mut reader, &mut up_writer, &activity)
            .await
            .is_ok()
        {
            // Клиент завершил отправку; дайте сайту закончить ответ.
            let _ = up_writer.shutdown().await;
            std::future::pending::<()>().await;
        }
    };
    let to_client = async {
        let _ = mask_copy(&mut up_reader, &mut writer, &activity).await;
        let _ = writer.shutdown().await;
    };
    let idle = async {
        if idle_timeout.is_zero() {
            std::future::pending::<()>().await;
        }
        activity.wait_for_idle(idle_timeout).await;
        debug!(
            "FakeTLS masking to {domain} closed after {}s of inactivity",
            idle_timeout.as_secs()
        );
    };
    tokio::select! {
        () = to_client => {}
        () = to_site => {}
        () = idle => {}
    }
}

/// Копирование до EOF (`Ok`) или ошибки, записывая каждое чтение и запись.
async fn mask_copy<R, W>(
    from: &mut R,
    to: &mut W,
    activity: &crate::inbound::ClientActivity,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; MASK_BUFFER];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        activity.record();
        to.write_all(&buf[..n]).await?;
        to.flush().await?;
        activity.record();
    }
}

const MASK_BUFFER: usize = 16 * 1024;
const MASK_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
