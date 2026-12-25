//! Криптопомощники слоя обфускации MTProto.
//!
//! Telegram Desktop использует «запутанный» транспорт для маскировки трафика под случайным шумом.
//! Схема работает следующим образом:
//!
//! 1. **Клиент** отправляет случайное рукопожатие длиной 64 байта.
//! Байты [8..40] — это «предварительный ключ», а байты [40..56] — это IV. Фактический ключ для
//! расшифровки — `SHA-256(prekey ∥ proxy_secret)`. После расшифровки рукопожатия с помощью
//! AES-256-CTR байты [56..60] содержат тег протокола, а байты [60..62] — подписанный индекс DC.
//!
//! 2. **реле** (этот прокси) генерирует собственный 64-байтовый пакет инициализации для
//! серверная часть Telegram использует необработанные (не хэшированные) ключи AES-256-CTR,
//! встроенные в случайные байты.

use aes::Aes256;
use cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use rand::RngCore;
use sha2::{Digest, Sha256};

// ─── AES-256-CTR псевдоним ───────────────────────────────────────────────────
pub type AesCtr256 = Ctr128BE<Aes256>;

// ─── Константы MTProto ──────────────────────────────────────────────────────
pub const HANDSHAKE_LEN: usize = 64;
pub const SKIP_LEN: usize = 8; // случайные байты префикса перед предварительным ключом
const PREKEY_LEN: usize = 32;
const IV_LEN: usize = 16;
pub const PROTO_TAG_POS: usize = 56;
pub const DC_IDX_POS: usize = 60;

pub const PROTO_TAG_ABRIDGED: [u8; 4] = [0xef, 0xef, 0xef, 0xef];
pub const PROTO_TAG_INTERMEDIATE: [u8; 4] = [0xee, 0xee, 0xee, 0xee];
pub const PROTO_TAG_SECURE: [u8; 4] = [0xdd, 0xdd, 0xdd, 0xdd];

/// Целочисленные значения протокола, используемые разделителем сообщений.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ProtoTag {
    Abridged,
    Intermediate,
    PaddedIntermediate,
}

impl ProtoTag {
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        match b {
            x if x == PROTO_TAG_ABRIDGED => Some(Self::Abridged),
            x if x == PROTO_TAG_INTERMEDIATE => Some(Self::Intermediate),
            x if x == PROTO_TAG_SECURE => Some(Self::PaddedIntermediate),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> [u8; 4] {
        match self {
            Self::Abridged => PROTO_TAG_ABRIDGED,
            Self::Intermediate => PROTO_TAG_INTERMEDIATE,
            Self::PaddedIntermediate => PROTO_TAG_SECURE,
        }
    }
}

// ─── Секретная раскладка прокси ────────────────────────────────────────────────────

/// Длина префикса флага режима, который несут секреты `dd`/`ee`.
const SECRET_MODE_PREFIX_LEN: usize = 1;
/// Длина фактического криптографического ключа внутри секрета прокси.
const SECRET_KEY_LEN: usize = 16;
/// Смещение ключа при наличии префикса флага режима.
const PREFIXED_SECRET_LEN: usize = SECRET_MODE_PREFIX_LEN + SECRET_KEY_LEN;

/// Флаг режима FakeTLS: секрет содержит ключ плюс имя хоста SNI.
const SECRET_MODE_FAKETLS: u8 = 0xee;
/// Флаг расширенного промежуточного режима: секрет содержит только ключ.
const SECRET_MODE_PADDED: u8 = 0xdd;

fn has_mode_prefix(raw: &[u8]) -> bool {
    raw.len() >= PREFIXED_SECRET_LEN && matches!(raw[0], SECRET_MODE_PADDED | SECRET_MODE_FAKETLS)
}

/// 16-байтовый криптографический ключ, хранящийся в секрете прокси.
///
/// Секреты прокси-сервера Telegram необязательно начинаются с 1-байтового флага режима (`dd` =
/// дополненный промежуточный элемент, `ee` = FakeTLS), за которым следует ключ; затем к секрету
/// `ee` добавляется имя хоста FakeTLS SNI. В формировании ключа участвует только ключ, поэтому
/// каждый вызывающий объект должен удалять префикс одинаковым образом. Секреты без распознанного
/// префикса возвращаются дословно.
pub fn secret_key(raw: &[u8]) -> &[u8] {
    if has_mode_prefix(raw) {
        &raw[SECRET_MODE_PREFIX_LEN..PREFIXED_SECRET_LEN]
    } else {
        raw
    }
}

/// Имя хоста FakeTLS SNI, передаваемое секретом `ee`, или `None` для любой другой секретной формы.
pub fn faketls_hostname(raw: &[u8]) -> Option<&[u8]> {
    (raw.len() > PREFIXED_SECRET_LEN && raw[0] == SECRET_MODE_FAKETLS)
        .then(|| &raw[PREFIXED_SECRET_LEN..])
}

// ──Разбор рукопожатий ─────────────────────────────────────────────────────

/// Результат успешного анализа рукопожатия клиента.
pub struct HandshakeInfo {
    /// Идентификатор DC телеграммы (абсолютное значение, 1–5 или 203).
    pub dc_id: u32,
    /// Истинно, когда клиент запросил медиа-DC.
    pub is_media: bool,
    /// Какой транспортный протокол MTProto хочет клиент.
    pub proto: ProtoTag,
    /// Необработанный фрагмент `prekey ∥ iv` из подтверждения связи клиента (байты [8..56]).
    /// Сохраняется для получения ключа клиента ↔ прокси-шифров.
    pub prekey_and_iv: [u8; PREKEY_LEN + IV_LEN],
}

/// Попробуйте проанализировать 64-байтовое рукопожатие обфускации MTProto.
///
/// Возвращает `None`, если рукопожатие не декодируется в действительный тег протокола (неправильный
/// секретный ключ, поврежденные данные или проверка прямого соединения).
pub fn parse_handshake(handshake: &[u8; HANDSHAKE_LEN], secret: &[u8]) -> Option<HandshakeInfo> {
    let prekey = &handshake[SKIP_LEN..SKIP_LEN + PREKEY_LEN];
    let iv = &handshake[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN];

    // Ключ = SHA-256(предварительный ключ ∥ секрет)
    let key = {
        let mut h = Sha256::new();
        h.update(prekey);
        h.update(secret);
        h.finalize()
    };

    // Расшифруйте все рукопожатие, чтобы увидеть proto_tag и dc_idx.
    let mut buf = *handshake;
    let mut cipher = make_cipher(&key, iv);
    cipher.apply_keystream(&mut buf);

    let proto = ProtoTag::from_bytes(&buf[PROTO_TAG_POS..PROTO_TAG_POS + 4])?;
    let dc_idx = i16::from_le_bytes([buf[DC_IDX_POS], buf[DC_IDX_POS + 1]]);

    let dc_id = dc_idx.unsigned_abs() as u32;
    let is_media = dc_idx < 0;

    let prekey_and_iv: [u8; PREKEY_LEN + IV_LEN] = handshake
        [SKIP_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN]
        .try_into()
        .unwrap();

    Some(HandshakeInfo {
        dc_id,
        is_media,
        proto,
        prekey_and_iv,
    })
}

// ─── Генерация инициализации реле ─────────────────────────────────────────────────

// Первые байты, которые Telegram отклоняет как инициализацию обфускации (обычный текст HTTP, TLS…)
const RESERVED_FIRST_BYTES: &[u8] = &[0xef];
const RESERVED_STARTS: &[[u8; 4]] = &[
    [0x48, 0x45, 0x41, 0x44], // HEAD
    [0x50, 0x4f, 0x53, 0x54], // POST
    [0x47, 0x45, 0x54, 0x20], // GET
    [0xee, 0xee, 0xee, 0xee],
    [0xdd, 0xdd, 0xdd, 0xdd],
    [0x16, 0x03, 0x01, 0x02], // TLS ClientHello
];
const RESERVED_CONTINUE: [u8; 4] = [0x00, 0x00, 0x00, 0x00];

/// Сгенерируйте 64-байтовый пакет инициализации обфускации для серверной части Telegram.
///
/// Ретранслятор использует необработанные (не хэшированные) ключи AES-256-CTR, встроенные в
/// случайные байты, поэтому Telegram может проверить пакет, не зная нашего секрета.
///
/// `dc_idx` — это индекс DC со знаком: положительный для обычных DC, отрицательный для медиа-DC
/// (соответствует соглашению Telegram).
pub fn generate_relay_init(proto: ProtoTag, dc_idx: i16) -> [u8; HANDSHAKE_LEN] {
    let proto_tag = proto.as_bytes();
    let dc_bytes = dc_idx.to_le_bytes();

    loop {
        // Сгенерируйте 64 случайных байта.
        let mut rnd = [0u8; HANDSHAKE_LEN];
        rand::rng().fill_bytes(&mut rnd);

        // Отклоняйте зарезервированные префиксы, которые Telegram или промежуточные прокси-серверы
        // могут ошибочно интерпретировать как соединение HTTP/TLS.
        if RESERVED_FIRST_BYTES.contains(&rnd[0]) {
            continue;
        }

        if RESERVED_STARTS.iter().any(|s| &rnd[..4] == s) {
            continue;
        }

        if rnd[4..8] == RESERVED_CONTINUE {
            continue;
        }

        // Ключ шифрования и IV встроены в байты в необработанном виде [8..56].
        let enc_key = &rnd[SKIP_LEN..SKIP_LEN + PREKEY_LEN];
        let enc_iv = &rnd[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN];
        let mut cipher = make_cipher(enc_key, enc_iv);

        // Зашифруйте копию случайных байтов, чтобы получить поток ключей CTR.
        let mut encrypted = rnd;
        cipher.apply_keystream(&mut encrypted);

        // Позиции [56..64]: XOR хвост открытого текста (proto_tag ∥ dc_idx ∥ панель) с ключевым
        // потоком в этих позициях. Это встраивает метаданные таким образом, чтобы Telegram мог
        // восстановить их после расшифровки с помощью того же шифра.
        let mut tail_plain = [0u8; 8];
        tail_plain[..4].copy_from_slice(&proto_tag);
        tail_plain[4..6].copy_from_slice(&dc_bytes);
        rand::rng().fill_bytes(&mut tail_plain[6..]);

        let mut result = rnd;
        for i in 0..8 {
            // поток ключей[56+i] = зашифрованный[56+i] XOR rnd[56+i]
            let ks = encrypted[PROTO_TAG_POS + i] ^ rnd[PROTO_TAG_POS + i];
            result[PROTO_TAG_POS + i] = tail_plain[i] ^ ks;
        }

        return result;
    }
}

// ─── Построение шифра ───────────────────────────────────────────────────

/// Постройте шифр AES-256-CTR из 32-байтового ключа и 16-байтового IV.
pub fn make_cipher(key: &[u8], iv: &[u8]) -> AesCtr256 {
    AesCtr256::new_from_slices(key, iv).expect("key must be 32 bytes and iv must be 16 bytes")
}

/// Примените ключевой поток шифрования к `data` на месте.
///
/// Одна операция, которая необходима каждому вызывающему объекту [`make_cipher`] и
/// [`build_connection_ciphers`], без необходимости наличия в области видимости свойства
/// `StreamCipher` крейта `cipher` - которую вызывающий объект за пределами этого крейта (скажем,
/// интеграционный тест, говорящий о серверной половине транспорта) не может выполнить
/// самостоятельно.
pub fn apply_keystream(cipher: &mut AesCtr256, data: &mut [u8]) {
    cipher.apply_keystream(data);
}

// ─── Генерация подтверждения клиента (наш прокси-сервер выступает в качестве клиента для
// восходящего потока) ──

/// Сгенерируйте 64-байтовое подтверждение обфускации MTProto, которое наш прокси-сервер отправит
/// вышестоящему прокси-серверу MTProto, а также два шифра AES-256-CTR для сеанса.
///
/// Возвращает `(handshake, enc, dec)`, где:
/// - `handshake` — это 64 байта, которые необходимо отправить восходящему прокси-серверу.
/// - `enc` шифрует данные, которые мы отправляем в восходящем направлении (64 байта с ускоренной
/// пересылкой).
/// - `dec` расшифровывает данные, которые мы получаем от восходящего потока.
///
/// Восходящий прокси-сервер анализирует наше рукопожатие с помощью `SHA-256(prekey ∥
/// upstream_secret)`, а затем направляет соединение на запрошенный `dc_idx`.
pub fn generate_client_handshake(
    secret: &[u8],
    dc_idx: i16,
    proto: ProtoTag,
) -> ([u8; HANDSHAKE_LEN], AesCtr256, AesCtr256) {
    let proto_bytes = proto.as_bytes();
    let dc_bytes = dc_idx.to_le_bytes();

    loop {
        let mut raw = [0u8; HANDSHAKE_LEN];
        rand::rng().fill_bytes(&mut raw);

        // Отклонять зарезервированные префиксы (те же правила, что и для generate_relay_init).
        if RESERVED_FIRST_BYTES.contains(&raw[0]) {
            continue;
        }
        if RESERVED_STARTS.iter().any(|s| &raw[..4] == s) {
            continue;
        }
        if raw[4..8] == RESERVED_CONTINUE {
            continue;
        }

        // Получите ключ и IV из необработанных байтов (до модификации), чтобы восходящий
        // прокси-сервер мог воспроизвести их из полученного рукопожатия.
        let key = {
            let mut h = Sha256::new();
            h.update(&raw[SKIP_LEN..SKIP_LEN + PREKEY_LEN]);
            h.update(secret);
            h.finalize()
        };
        let iv = &raw[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN];

        // Получите полный поток ключей, зашифровав нулевой буфер.
        let mut keystream = [0u8; HANDSHAKE_LEN];
        let mut enc = make_cipher(&key, iv);
        enc.apply_keystream(&mut keystream);

        // Вставьте proto_tag и dc_idx в позиции [56..64] с помощью XOR с помощью потока ключей,
        // чтобы восходящий прокси-сервер видел правильные значения после расшифровки.
        let mut handshake = raw;
        for i in 0..4 {
            handshake[PROTO_TAG_POS + i] = proto_bytes[i] ^ keystream[PROTO_TAG_POS + i];
        }
        for i in 0..2 {
            handshake[DC_IDX_POS + i] = dc_bytes[i] ^ keystream[DC_IDX_POS + i];
        }
        // Handshake[62..64] остается исходными случайными необработанными байтами — эти два байта
        // заполнения не интерпретируются восходящим прокси-сервером и могут быть произвольными.

        // Отправитель уже использовал 64-байтовый ключевой поток подтверждения. В ответах
        // используется обратный предварительный ключ и IV, начиная с нулевого байта.
        let mut reversed = [0; PREKEY_LEN + IV_LEN];
        reversed.copy_from_slice(&raw[SKIP_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN]);
        reversed.reverse();
        let dec_key = {
            let mut h = Sha256::new();
            h.update(&reversed[..PREKEY_LEN]);
            h.update(secret);
            h.finalize()
        };
        let dec_iv = &reversed[PREKEY_LEN..];
        let dec = make_cipher(&dec_key, dec_iv);

        return (handshake, enc, dec);
    }
}

// ─── Клиент ↔ прокси-шифры ────────────────────────────────────────────────

/// Все четыре шифра AES-256-CTR необходимы для одного прокси-соединения.
pub struct ConnectionCiphers {
    /// Расшифровать данные, поступающие от клиента (направление клиент → прокси).
    pub clt_dec: AesCtr256,
    /// Зашифруйте данные, отправляемые клиенту (направление прокси → клиент).
    pub clt_enc: AesCtr256,
    /// Зашифруйте данные, пересылаемые в Telegram (прокси → направление Telegram).
    pub tg_enc: AesCtr256,
    /// Расшифровать данные, поступающие из Telegram (направление Telegram → прокси).
    pub tg_dec: AesCtr256,
}

/// Постройте четыре шифра соединения на основе проанализированного рукопожатия.
///
/// `prekey_and_iv` — это `handshake[8..56]` — необработанный (незашифрованный) предварительный
/// ключ+IV, который клиент встроил в пакет инициализации.
pub fn build_connection_ciphers(
    prekey_and_iv: &[u8; PREKEY_LEN + IV_LEN],
    secret: &[u8],
    relay_init: &[u8; HANDSHAKE_LEN],
) -> ConnectionCiphers {
    let (clt_dec, clt_enc) = build_client_ciphers(prekey_and_iv, secret);

    // Реле использует ключи RAW (без секретного хеша) — Telegram знает ключи непосредственно из
    // байтов, встроенных в пакет инициализации реле.
    let (tg_enc, tg_dec) = build_raw_ciphers(relay_init);

    ConnectionCiphers {
        clt_dec,
        clt_enc,
        tg_enc,
        tg_dec,
    }
}

/// Создайте пару `(clt_dec, clt_enc)` на стороне клиента для рукопожатия MTProxy.
///
/// `prekey_and_iv` — это `handshake[8..56]` — необработанный (незашифрованный) предварительный
/// ключ+IV, который клиент встроил в пакет инициализации.
pub fn build_client_ciphers(
    prekey_and_iv: &[u8; PREKEY_LEN + IV_LEN],
    secret: &[u8],
) -> (AesCtr256, AesCtr256) {
    // Ключ дешифрования = SHA-256(client_prekey ∥ секрет)
    let clt_dec_key = {
        let mut h = Sha256::new();
        h.update(&prekey_and_iv[..PREKEY_LEN]);
        h.update(secret);
        h.finalize()
    };
    let clt_dec_iv = &prekey_and_iv[PREKEY_LEN..];

    // При шифровании используется *обратная* пара предварительный ключ+IV.
    let mut reversed = *prekey_and_iv;
    reversed.reverse();
    let clt_enc_key = {
        let mut h = Sha256::new();
        h.update(&reversed[..PREKEY_LEN]);
        h.update(secret);
        h.finalize()
    };
    let clt_enc_iv = &reversed[PREKEY_LEN..];

    let mut clt_dec = make_cipher(&clt_dec_key, clt_dec_iv);
    let clt_enc = make_cipher(&clt_enc_key, clt_enc_iv);

    // Перемотайте дешифратор клиента вперед после 64-байтового подтверждения связи, которое уже
    // отправил клиент. Используемый там ключевой поток CTR не   должен использоваться повторно.
    clt_dec.apply_keystream(&mut [0u8; HANDSHAKE_LEN]);

    (clt_dec, clt_enc)
}

/// Создайте два шифра пакета инициализации без секретного прокси-сервера: `(sender, reply)`.
///
/// Это наша инициализация ретрансляции в Telegram, а также то, что клиент отправляет, когда
/// обращается напрямую к Telegram, а не к MTProxy. Ключ и IV — это необработанные байты [8..56],
/// перевернутые для направления ответа; шифр отправителя быстро пересылается за пределы 64-байтовой
/// инициализации, которую он уже зашифровал.
pub fn build_raw_ciphers(init: &[u8; HANDSHAKE_LEN]) -> (AesCtr256, AesCtr256) {
    let mut sender = make_cipher(
        &init[SKIP_LEN..SKIP_LEN + PREKEY_LEN],
        &init[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN],
    );
    sender.apply_keystream(&mut [0u8; HANDSHAKE_LEN]);

    let mut reversed = [0u8; PREKEY_LEN + IV_LEN];
    reversed.copy_from_slice(&init[SKIP_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN]);
    reversed.reverse();
    let reply = make_cipher(&reversed[..PREKEY_LEN], &reversed[PREKEY_LEN..]);

    (sender, reply)
}
