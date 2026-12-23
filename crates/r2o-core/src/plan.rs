use std::error::Error;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use thin_vec::ThinVec;

mod apply;
pub use apply::{Actions, ApplyError, Cancellation, Emission, EmitKind, OriginalFate, PacketInput};

pub const TCP_ORDER_EXEC: u16 = 16;
pub const TLS_RECORD_SPLIT_EXEC: u16 = 17;
pub const EXEC_VERSION: u16 = TLS_RECORD_SPLIT_EXEC;
pub const TCP_ORDER_MAX_PARTS: usize = 9;
pub const SCHEMA_MAX: u16 = 1;
/// Максимальное число пакетов в результате обработки потока.
pub const WIRE_BATCH_MAX: usize = 26;
pub const PLAN_MAGIC: [u8; 4] = *b"R2OP";
/// Контейнер управляющего протокола V22. Формат записей идентичен R2OP, отличается только magic.
pub const LEGACY_PLAN_MAGIC: [u8; 4] = *b"D2KP";
pub const PROTO_QUIC: u8 = 2;
pub const PROTO_HTTP: u8 = 4;
pub const PROTO_VOICE: u8 = 3;
const DISCORD_DISCOVERY_PLAN_ID_PREFIX: [u8; 4] = *b"RVD\x01";
/// Точная полезная нагрузка QUIC-пробы с ограничением срока жизни пакета.
pub const R2O_QUIC_TTL_PROBE_PAYLOAD: &[u8] = include_bytes!("quic/quic_ttl_probe.bin");
pub const WIRE_DETECT_TCP: u8 = 1;
pub const WIRE_TCP_TEMPLATE: u8 = 2;
pub const FLOW_NEED_TCPTS: u8 = 1;
pub const POISON_BADSUM: u8 = 1 << 0;
pub const POISON_TCPTS_BACK: u8 = 1 << 1;
pub const POISON_IPID_ZERO: u8 = 1 << 2;
pub const POISON_MD5: u8 = 1 << 3;
/// Переставить TCP timestamp option в начало блока опций.
pub const POISON_TS_UP: u8 = 1 << 4;
pub const GUARD_RST_ALIEN: u8 = 1 << 0;

const HEADER_LEN: usize = 12;
const PLAN_ID_LEN: usize = 16;

const REC_ID: u16 = 0x0001;
const REC_PROTO: u16 = 0x0002;
const REC_PAYLOAD: u16 = 0x0010;
const REC_POISON: u16 = 0x0011;
/// Дополнительные поля порчи (minexec=13): dataofs и зарезервированные байты.
const REC_POISON_FIELDS: u16 = 0x0012;
/// Поля заголовков TCP/IP для фальшивок (minexec=14): flags, ack, ip_len,
/// window. Маска в третьем байте задаёт, какие значения идут следом.
const REC_POISON_TCP: u16 = 0x0013;
const REC_SPLIT: u16 = 0x0100;
const REC_FAKE: u16 = 0x0101;
const REC_SEQOVL: u16 = 0x0102;
const REC_ORDER: u16 = 0x0103;
const REC_GUARD: u16 = 0x0104;
const REC_PACE: u16 = 0x0105;
const REC_INPUT: u16 = 0x0106;
const REC_SETTLE: u16 = 0x0107;
const REC_SEGMENT: u16 = 0x0108;
const REC_WIRE: u16 = 0x0109;
const REC_INPUT_TLS: u16 = 0x010a;
const REC_DELAY: u16 = 0x010b;
const REC_IPFRAG: u16 = 0x010c;
const REC_OOB: u16 = 0x010d;
const REC_UDPLEN: u16 = 0x010e;
const REC_QSPLIT: u16 = 0x010f;
const REC_QDENY: u16 = 0x0110;
const REC_AUTOTTL: u16 = 0x0111;
const REC_INPUT_TCP_FLAGS: u16 = 0x0112;
pub const REC_TCP_ORDER: u16 = 0x0113;
pub const REC_TLS_RECORD_SPLIT: u16 = 0x0114;

const ANCHOR_SNI_MIDDLE: u16 = 5;
const PLACE_BEFORE: u8 = 0;
const PLACE_BETWEEN: u8 = 1;
/// Фальшивка после оригинала: `duplicate(,tamper{...})` Geneva.
const PLACE_AFTER: u8 = 2;
const ORDER_FORWARD: u8 = 0;
const ORDER_REVERSE: u8 = 1;
const TLS_MOD_RND: u8 = 1 << 0;
const TLS_MOD_DUPSID: u8 = 1 << 1;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlanError(String);

impl PlanError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    pub fn message(&self) -> &str {
        &self.0
    }

    /// C `fail`: записать текст в буфер вызывающего с усечением.
    pub fn write_into(&self, buffer: &mut [u8]) -> usize {
        crate::error_text::write_error_text(buffer, &self.0)
    }
}

impl fmt::Display for PlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for PlanError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Payload {
    pub id: u16,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Poison {
    pub id: u16,
    pub ttl: u8,
    pub flags: u8,
    pub seq_shift: i32,
    pub autottl: Option<AutoTtl>,
    /// Подмена TCP data offset (0..15) в собранной посылке. `None` — не менять.
    /// Это женевский `tamper{TCP:dataofs:replace:N}`: DPI разбирает заголовок
    /// иначе, а сервер отбрасывает фальшивку по контрольной сумме.
    pub dataofs: Option<u8>,
    /// `tamper{TCP:flags:replace:...}`: девять бит TCP-флагов, включая NS.
    pub tcp_flags: Option<u16>,
    /// `tamper{TCP:ack:replace:N}`: подменить подтверждение целиком.
    pub ack: Option<u32>,
    /// `tamper{TCP:ack:corrupt}`: детерминированно испортить подтверждение.
    pub ack_corrupt: bool,
    /// `tamper{IP:len:replace:N}`: подменить IPv4 total length.
    pub ip_len: Option<u16>,
    /// `tamper{TCP:window:replace:N}`: подменить окно TCP.
    pub tcp_window: Option<u16>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AutoTtl {
    pub delta: i8,
    pub min: u8,
    pub max: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Split {
    pub anchor: u16,
    pub offset: i16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fake {
    pub payload_id: u16,
    pub poison_id: u16,
    pub repeats: u8,
    pub placement: u8,
    pub gap_us: u32,
    pub tls_mod: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SeqOverlay {
    pub payload_id: u16,
    pub poison_id: u16,
}

/// Перестановка возрастающих диапазонов полезной нагрузки с единицы перед нарезкой по MTU.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TcpOrder {
    pub segments: Vec<u8>,
    pub endpoint: SocketAddr,
    pub host: String,
}

impl TcpOrder {
    pub fn valid_scope(endpoint: SocketAddr, host: &str) -> bool {
        !host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
            && endpoint.port() != 0
            && !endpoint.ip().is_unspecified()
            && !endpoint.ip().is_multicast()
    }

    pub fn record(&self) -> Vec<u8> {
        let mut bytes = vec![self.segments.len() as u8];
        bytes.extend_from_slice(&self.segments);
        encode_tcp_scope(&mut bytes, self.endpoint, &self.host);
        bytes
    }

    fn from_record(bytes: &[u8]) -> Option<Self> {
        let (&count, rest) = bytes.split_first()?;
        if !(2..=TCP_ORDER_MAX_PARTS).contains(&usize::from(count)) {
            return None;
        }
        let (segments, rest) = rest.split_at_checked(usize::from(count))?;
        let (endpoint, host) = decode_tcp_scope(rest)?;
        Some(Self {
            segments: segments.to_vec(),
            endpoint,
            host: host.into(),
        })
    }
}

fn encode_tcp_scope(bytes: &mut Vec<u8>, endpoint: SocketAddr, host: &str) {
    match endpoint.ip() {
        IpAddr::V4(ip) => {
            bytes.push(4);
            bytes.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            bytes.push(6);
            bytes.extend_from_slice(&ip.octets());
        }
    }
    bytes.extend_from_slice(&endpoint.port().to_be_bytes());
    bytes.extend_from_slice(host.as_bytes());
}

fn decode_tcp_scope(bytes: &[u8]) -> Option<(SocketAddr, &str)> {
    let (&family, rest) = bytes.split_first()?;
    let (ip, tail) = match family {
        4 => (
            IpAddr::from(<[u8; 4]>::try_from(rest.get(..4)?).ok()?),
            &rest[4..],
        ),
        6 => (
            IpAddr::from(<[u8; 16]>::try_from(rest.get(..16)?).ok()?),
            &rest[16..],
        ),
        _ => return None,
    };
    let endpoint = SocketAddr::new(ip, read_u16(tail, 0).ok()?);
    let host = std::str::from_utf8(tail.get(2..)?).ok()?;
    TcpOrder::valid_scope(endpoint, host).then_some((endpoint, host))
}

/// Размер второй записи и точная область применения к именованной цели.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TlsRecordSplit {
    pub tail: u16,
    pub endpoint: SocketAddr,
    pub host: String,
}

impl TlsRecordSplit {
    pub fn record(&self) -> Vec<u8> {
        let mut bytes = Vec::from(self.tail.to_be_bytes());
        encode_tcp_scope(&mut bytes, self.endpoint, &self.host);
        bytes
    }

    fn from_record(bytes: &[u8]) -> Option<Self> {
        let tail = read_u16(bytes, 0).ok()?;
        if !(1..=4096).contains(&tail) {
            return None;
        }
        let (endpoint, host) = decode_tcp_scope(bytes.get(2..)?)?;
        Some(Self {
            tail,
            endpoint,
            host: host.into(),
        })
    }
}

/// Полностью проверенное неизменяемое представление плана R2O.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Plan {
    pub schema: u16,
    pub minexec: u16,
    pub id: [u8; PLAN_ID_LEN],
    pub transport: u8,
    pub proto: u8,
    pub order: u8,
    pub tcp_order: Option<Box<TcpOrder>>,
    pub tls_record_split: Option<Box<TlsRecordSplit>>,
    pub guards: u8,
    pub input_len: u32,
    pub input_sni_off: u32,
    pub input_sni_len: u32,
    pub settle_us: u32,
    pub segment_size: u32,
    pub wire_profile: u8,
    pub input_tls: bool,
    pub input_tcp_flags: Option<u16>,
    pub ipfrag: u8,
    pub oob_enabled: bool,
    pub oob_anchor: u16,
    pub oob_byte: u8,
    pub udplen: u16,
    pub qsplit: u8,
    pub qdeny: u8,
    pub pace_us: u32,
    pub delay_us: u32,
    pub payloads: ThinVec<Payload>,
    pub poisons: ThinVec<Poison>,
    pub splits: ThinVec<Split>,
    pub fakes: ThinVec<Fake>,
    pub seq_overlays: ThinVec<SeqOverlay>,
}

impl Plan {
    /// Идентификатор плана, применимого только к Discord IP Discovery.
    pub fn r2o_discord_discovery_plan_id(prefix: &[u8; 20]) -> [u8; 16] {
        let mut id = [0; 16];
        id[..4].copy_from_slice(&DISCORD_DISCOVERY_PLAN_ID_PREFIX);
        id[4..].copy_from_slice(&prefix[8..]);
        id
    }

    pub fn r2o_is_discord_discovery_only(&self) -> bool {
        self.proto == PROTO_VOICE
            && self.id.starts_with(&DISCORD_DISCOVERY_PLAN_ID_PREFIX)
            && self.payloads.first().is_some_and(|payload| {
                crate::stun::is_binding_request(&payload.bytes)
                    && payload.bytes.get(8..) == Some(&self.id[4..])
            })
    }

    pub fn scoped_tls_target(&self) -> Option<(SocketAddr, &str)> {
        self.tcp_order
            .as_ref()
            .map(|order| (order.endpoint, order.host.as_str()))
            .or_else(|| {
                self.tls_record_split
                    .as_ref()
                    .map(|split| (split.endpoint, split.host.as_str()))
            })
    }

    /// Проверяет все записи до возврата плана; неизвестные и неполные данные отклоняются.
    /// Разобрать план из внешнего источника: R2OP или legacy D2KP.
    ///
    /// Тело D2KP и R2OP побайтно совпадает; отличается только magic.
    /// Канонический путь R2O по-прежнему принимает только R2OP.
    pub fn parse_wire(bytes: &[u8]) -> Result<Self, PlanError> {
        if bytes.starts_with(LEGACY_PLAN_MAGIC.as_slice()) {
            let mut converted = bytes.to_vec();
            converted[..PLAN_MAGIC.len()].copy_from_slice(&PLAN_MAGIC);
            Self::parse(&converted)
        } else {
            Self::parse(bytes)
        }
    }

    /// Перекодировать валидный R2OP в выбранный внешний контейнер.
    /// Тело не меняется; для legacy D2KP заменяется только magic.
    pub fn to_wire(bytes: &[u8], legacy: bool) -> Result<Vec<u8>, PlanError> {
        let plan = Self::parse_wire(bytes)?;
        let magic = plan.wire_magic(legacy)?;
        let mut converted = bytes.to_vec();
        converted[..PLAN_MAGIC.len()].copy_from_slice(&magic);
        Ok(converted)
    }

    /// Маркер для уже разобранного плана с учётом возможностей исполнителя.
    pub fn wire_magic(&self, legacy: bool) -> Result<[u8; 4], PlanError> {
        if legacy && self.tcp_order.is_some() {
            return Err(PlanError::new(
                "перестановка TCP не поддерживается legacy-исполнителем",
            ));
        }
        if legacy && self.tls_record_split.is_some() {
            return Err(PlanError::new(
                "разбиение записей TLS требует исполнителя R2O",
            ));
        }
        Ok(if legacy {
            LEGACY_PLAN_MAGIC
        } else {
            PLAN_MAGIC
        })
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, PlanError> {
        if bytes.len() < HEADER_LEN {
            return Err(PlanError::new("короче заголовка"));
        }
        if bytes.get(..PLAN_MAGIC.len()) != Some(PLAN_MAGIC.as_slice()) {
            return Err(PlanError::new("не план r2o"));
        }
        let schema = read_u16(bytes, 4)?;
        let minexec = read_u16(bytes, 6)?;
        if schema > SCHEMA_MAX {
            return Err(PlanError::new("схема новее, чем понимает эта сборка"));
        }
        if minexec > EXEC_VERSION {
            return Err(PlanError::new("плану нужен более новый исполнитель"));
        }
        if read_u16(bytes, 8)? != 0 {
            return Err(PlanError::new("ненулевые флаги заголовка"));
        }
        let declared_records = usize::from(read_u16(bytes, 10)?);
        let (counts, records_seen) = scan(bytes, minexec)?;
        if records_seen != declared_records {
            return Err(PlanError::new("число записей не совпадает с заявленным"));
        }

        let mut plan = Self {
            schema,
            minexec,
            payloads: ThinVec::with_capacity(counts.payloads),
            poisons: ThinVec::with_capacity(counts.poisons),
            splits: ThinVec::with_capacity(counts.splits),
            fakes: ThinVec::with_capacity(counts.fakes),
            seq_overlays: ThinVec::with_capacity(counts.seq_overlays),
            ..Self::default()
        };
        let mut offset = HEADER_LEN;
        while let Some((kind, value)) = next_record(bytes, &mut offset)? {
            match kind {
                REC_IPFRAG => set_once_u8(&mut plan.ipfrag, value[0], "повторная запись ipfrag")?,
                REC_UDPLEN => set_once_u16(
                    &mut plan.udplen,
                    read_u16(value, 0)?,
                    "повторная запись udplen",
                )?,
                REC_QSPLIT => {
                    set_once_u8(&mut plan.qsplit, value[0], "повторная запись quicsplit")?
                }
                REC_QDENY => set_once_u8(&mut plan.qdeny, value[0], "повторная запись quicdeny")?,
                REC_OOB => {
                    plan.oob_enabled = true;
                    plan.oob_anchor = read_u16(value, 0)?;
                    plan.oob_byte = value[2];
                }
                REC_ID => plan.id.copy_from_slice(value),
                REC_PROTO => {
                    plan.transport = value[0];
                    plan.proto = value[1];
                }
                REC_PAYLOAD => plan.payloads.push(Payload {
                    id: read_u16(value, 0)?,
                    bytes: value[2..].to_vec(),
                }),
                REC_POISON => plan.poisons.push(Poison {
                    id: read_u16(value, 0)?,
                    ttl: value[2],
                    flags: value[3],
                    seq_shift: read_u32(value, 4)? as i32,
                    autottl: None,
                    dataofs: None,
                    tcp_flags: None,
                    ack: None,
                    ack_corrupt: false,
                    ip_len: None,
                    tcp_window: None,
                }),
                REC_POISON_FIELDS => {
                    let id = read_u16(value, 0)?;
                    let poison = plan
                        .poisons
                        .iter_mut()
                        .find(|poison| poison.id == id)
                        .ok_or_else(|| PlanError::new("dataofs ссылается на неизвестную порчу"))?;
                    poison.dataofs = Some(value[2]);
                }
                REC_POISON_TCP => {
                    let id = read_u16(value, 0)?;
                    let mask = value[2];
                    let mut offset = 3;
                    let tcp_flags = (mask & 1 != 0)
                        .then(|| read_u16(value, offset))
                        .transpose()?;
                    if mask & 1 != 0 {
                        offset += 2;
                    }
                    let ack = (mask & 2 != 0)
                        .then(|| read_u32(value, offset))
                        .transpose()?;
                    if mask & 2 != 0 {
                        offset += 4;
                    }
                    let ip_len = (mask & 8 != 0)
                        .then(|| read_u16(value, offset))
                        .transpose()?;
                    if mask & 8 != 0 {
                        offset += 2;
                    }
                    let tcp_window = (mask & 16 != 0)
                        .then(|| read_u16(value, offset))
                        .transpose()?;
                    let poison = plan
                        .poisons
                        .iter_mut()
                        .find(|poison| poison.id == id)
                        .ok_or_else(|| PlanError::new("поля TCP ссылаются на неизвестную порчу"))?;
                    poison.tcp_flags = tcp_flags;
                    poison.ack = ack;
                    poison.ack_corrupt = mask & 4 != 0;
                    poison.ip_len = ip_len;
                    poison.tcp_window = tcp_window;
                }
                REC_AUTOTTL => {
                    // C-датапат ищет порчу среди уже разобранных записей
                    // (`plan_parse.c:473-486`): AUTOTTL обязана идти после
                    // своей POISON, а повтор для той же порчи перезаписывает
                    // значения — «последний побеждает».
                    let id = read_u16(value, 0)?;
                    let autottl = AutoTtl {
                        delta: value[2] as i8,
                        min: value[3],
                        max: value[4],
                    };
                    let poison = plan
                        .poisons
                        .iter_mut()
                        .find(|poison| poison.id == id)
                        .ok_or_else(|| PlanError::new("autottl ссылается на неизвестную порчу"))?;
                    poison.autottl = Some(autottl);
                }
                REC_SPLIT => plan.splits.push(Split {
                    anchor: read_u16(value, 0)?,
                    offset: read_u16(value, 2)? as i16,
                }),
                REC_FAKE => plan.fakes.push(Fake {
                    payload_id: read_u16(value, 0)?,
                    poison_id: read_u16(value, 2)?,
                    repeats: value[4],
                    placement: value[5],
                    gap_us: read_u32(value, 6)?,
                    tls_mod: value.get(10).copied().unwrap_or(0),
                }),
                REC_SEQOVL => plan.seq_overlays.push(SeqOverlay {
                    payload_id: read_u16(value, 0)?,
                    poison_id: read_u16(value, 2)?,
                }),
                REC_ORDER => plan.order = value[0],
                REC_TCP_ORDER => {
                    let order = TcpOrder::from_record(value)
                        .ok_or_else(|| PlanError::new("недопустимая перестановка TCP"))?;
                    if plan.tcp_order.replace(Box::new(order)).is_some() {
                        return Err(PlanError::new("повторная перестановка TCP"));
                    }
                }
                REC_TLS_RECORD_SPLIT => {
                    let split = TlsRecordSplit::from_record(value)
                        .ok_or_else(|| PlanError::new("недопустимое разбиение записей TLS"))?;
                    if plan.tls_record_split.replace(Box::new(split)).is_some() {
                        return Err(PlanError::new("повторное разбиение записей TLS"));
                    }
                }
                REC_PACE => plan.pace_us = read_u32(value, 0)?,
                REC_DELAY => plan.delay_us = read_u32(value, 0)?,
                REC_INPUT => {
                    plan.input_len = read_u32(value, 0)?;
                    plan.input_sni_off = read_u32(value, 4)?;
                    plan.input_sni_len = read_u32(value, 8)?;
                }
                REC_INPUT_TLS => plan.input_tls = true,
                REC_INPUT_TCP_FLAGS => {
                    if plan.input_tcp_flags.replace(read_u16(value, 0)?).is_some() {
                        return Err(PlanError::new("повторное условие TCP-флагов"));
                    }
                }
                REC_WIRE => plan.wire_profile = value[0],
                REC_SETTLE => plan.settle_us = read_u32(value, 0)?,
                REC_SEGMENT => plan.segment_size = read_u32(value, 0)?,
                REC_GUARD => plan.guards = value[0],
                _ => return Err(PlanError::new("неизвестный тип записи")),
            }
        }

        plan.check_references()?;
        if plan.transport != 6
            && (plan.input_len != 0
                || plan.input_tls
                || plan.settle_us != 0
                || plan.segment_size != 0
                || plan.wire_profile != 0)
        {
            return Err(PlanError::new(
                "измеренные TCP-операции требуют явного транспорта TCP",
            ));
        }
        Ok(plan)
    }

    pub fn poison_used(&self) -> u8 {
        self.poisons
            .iter()
            .fold(0, |used, poison| used | poison.flags)
    }

    pub const fn quic_deny(&self) -> bool {
        self.qdeny != 0
    }

    /// TCP template с `TCPTS_BACK` требует flow-TS.
    pub fn flow_needs(&self) -> u8 {
        if self.wire_profile != WIRE_TCP_TEMPLATE {
            return 0;
        }
        if self.poison_used() & POISON_TCPTS_BACK != 0 {
            FLOW_NEED_TCPTS
        } else {
            0
        }
    }

    pub const fn stream_input(&self) -> bool {
        self.transport == 6
            && matches!(self.wire_profile, WIRE_DETECT_TCP | WIRE_TCP_TEMPLATE)
            && (self.input_tls || self.input_len != 0)
    }

    pub fn r2o_is_quic_udp_length_probe(&self) -> bool {
        self.udplen != 0
            && self.transport == 17
            && self.proto == PROTO_QUIC
            && self.qsplit == 0
            && self.qdeny == 0
            && self.ipfrag == 0
            && self.payloads.is_empty()
            && self.poisons.is_empty()
            && self.splits.is_empty()
            && self.fakes.is_empty()
            && self.seq_overlays.is_empty()
            && self.order == 0
            && self.guards == 0
            && self.input_len == 0
            && self.input_sni_off == 0
            && self.input_sni_len == 0
            && !self.input_tls
            && self.settle_us == 0
            && self.segment_size == 0
            && self.wire_profile == 0
            && !self.oob_enabled
            && self.oob_anchor == 0
            && self.oob_byte == 0
            && self.pace_us == 0
            && self.delay_us == 0
    }

    pub fn r2o_is_quic_clearance_probe(&self) -> bool {
        if self.transport != 17
            || self.proto != PROTO_QUIC
            || self.ipfrag != 0
            || self.udplen != 0
            || self.qsplit != 0
            || self.qdeny != 0
            || self.order != 0
            || self.guards != 0
            || self.input_len != 0
            || self.input_sni_off != 0
            || self.input_sni_len != 0
            || self.input_tls
            || self.settle_us != 0
            || self.segment_size != 0
            || self.wire_profile != 0
            || self.oob_enabled
            || self.oob_anchor != 0
            || self.oob_byte != 0
            || self.pace_us != 0
            || self.delay_us != 0
            || !self.splits.is_empty()
            || !self.seq_overlays.is_empty()
            || !self.poisons.is_empty()
            || self.payloads.len() != 1
            || self.fakes.len() != 1
        {
            return false;
        }
        let payload = &self.payloads[0];
        let fake = &self.fakes[0];
        payload.bytes.as_slice() == [0; 16]
            && fake.payload_id == payload.id
            && fake.poison_id == 0
            && fake.repeats == 1
            && fake.placement == PLACE_BEFORE
            && fake.gap_us == 0
            && fake.tls_mod == 0
    }

    /// Проверить единственную поддерживаемую форму QUIC-пробы TTL 3.
    pub fn r2o_is_quic_ttl_probe(&self) -> bool {
        self.r2o_is_quic_ttl_probe_for(&[3])
    }

    /// Проверить разрешённые TTL исходной резервной QUIC-лестницы.
    pub fn r2o_is_quic_fallback_ttl_probe(&self) -> bool {
        self.r2o_is_quic_ttl_probe_for(&[3, 5, 8, 12])
    }

    fn r2o_is_quic_ttl_probe_for(&self, allowed_ttl: &[u8]) -> bool {
        if self.transport != 17
            || self.proto != PROTO_QUIC
            || self.ipfrag != 0
            || self.udplen != 0
            || self.qsplit != 0
            || self.qdeny != 0
            || self.order != 0
            || self.guards != 0
            || self.input_len != 0
            || self.input_sni_off != 0
            || self.input_sni_len != 0
            || self.input_tls
            || self.settle_us != 0
            || self.segment_size != 0
            || self.wire_profile != 0
            || self.oob_enabled
            || self.oob_anchor != 0
            || self.oob_byte != 0
            || self.pace_us != 0
            || self.delay_us != 0
            || !self.splits.is_empty()
            || !self.seq_overlays.is_empty()
            || self.payloads.len() != 1
            || self.poisons.len() != 1
            || self.fakes.len() != 1
        {
            return false;
        }

        let payload = &self.payloads[0];
        let poison = &self.poisons[0];
        let fake = &self.fakes[0];
        payload.bytes.as_slice() == R2O_QUIC_TTL_PROBE_PAYLOAD
            && allowed_ttl.contains(&poison.ttl)
            && poison.flags == 0
            && poison.seq_shift == 0
            && fake.payload_id == payload.id
            && fake.poison_id == poison.id
            && fake.repeats == 2
            && fake.placement == PLACE_BEFORE
            && fake.gap_us == 0
            && fake.tls_mod == 0
    }

    pub fn r2o_is_quic_address_plan(&self) -> bool {
        self.transport == 17
            && self.proto == PROTO_QUIC
            && ((self.qsplit == 1) != (self.qdeny == 1)
                || self.r2o_is_quic_ipfrag_plan()
                || self.r2o_is_quic_udp_length_probe()
                || self.r2o_is_quic_clearance_probe()
                || self.r2o_is_quic_ttl_probe()
                || self.r2o_is_quic_fallback_ttl_probe()
                || self.r2o_is_quic_fake_probe())
    }

    pub fn r2o_is_quic_fake_probe(&self) -> bool {
        self.transport == 17
            && self.proto == PROTO_QUIC
            && self.qdeny == 0
            && self.ipfrag == 0
            && self.udplen == 0
            && self.poisons.iter().all(|poison| {
                poison.ttl == 0
                    && poison.flags == 0
                    && poison.seq_shift == 0
                    && poison.autottl.is_none()
            })
            && !self.fakes.is_empty()
    }

    pub fn r2o_is_quic_ipfrag_plan(&self) -> bool {
        self.transport == 17 && self.proto == PROTO_QUIC && (1..=4).contains(&self.ipfrag)
    }

    fn check_references(&self) -> Result<(), PlanError> {
        if let Some(flags) = self.input_tcp_flags
            && (self.minexec < 15 || self.transport != 6 || self.proto != 1 || flags > 0x1ff)
        {
            return Err(PlanError::new(
                "условие TCP-флагов требует minexec=15 и TLS-плана",
            ));
        }
        for poison in &self.poisons {
            if poison.flags & POISON_MD5 != 0
                && (self.minexec < 12
                    || self.transport != 6
                    || self.wire_profile != WIRE_DETECT_TCP)
            {
                return Err(PlanError::new(
                    "md5 требует minexec=12 и wire detect-tcp-v1 TCP",
                ));
            }
            if let Some(autottl) = poison.autottl
                && (self.minexec < 13 || autottl.max != 0 && autottl.min > autottl.max)
            {
                return Err(PlanError::new(
                    "autottl требует minexec=13 и допустимый диапазон",
                ));
            }
            if let Some(dataofs) = poison.dataofs
                && (self.minexec < 13 || self.transport != 6 || !(1..=15).contains(&dataofs))
            {
                return Err(PlanError::new(
                    "dataofs требует minexec=13, TCP и значение 1..15",
                ));
            }
            if (poison.tcp_flags.is_some()
                || poison.ack.is_some()
                || poison.ack_corrupt
                || poison.ip_len.is_some()
                || poison.tcp_window.is_some())
                && (self.minexec < 14 || self.transport != 6)
            {
                return Err(PlanError::new("поля TCP требуют minexec=14 и TCP-плана"));
            }
        }

        if self.ipfrag != 0
            && (self.transport != 17
                || !self.splits.is_empty()
                || !self.seq_overlays.is_empty()
                || self.order != 0
                || self.input_len != 0
                || self.input_tls
                || self.settle_us != 0
                || self.segment_size != 0
                || self.wire_profile != 0
                || self.guards != 0)
        {
            return Err(PlanError::new(
                "ipfrag требует UDP без TCP-операций/перестановки",
            ));
        }
        if self.udplen != 0
            && (self.transport != 17
                || self.ipfrag != 0
                || !self.splits.is_empty()
                || !self.seq_overlays.is_empty()
                || self.order != 0
                || self.input_len != 0
                || self.input_tls
                || self.settle_us != 0
                || self.segment_size != 0
                || self.wire_profile != 0
                || self.guards != 0
                || self.oob_enabled)
        {
            return Err(PlanError::new(
                "udplen требует UDP без фрагментации, разрезов и TCP-операций",
            ));
        }
        if self.qsplit != 0
            && (self.transport != 17
                || self.ipfrag != 0
                || self.udplen != 0
                || !self.splits.is_empty()
                || !self.seq_overlays.is_empty()
                || self.order != 0
                || self.input_len != 0
                || self.input_tls
                || self.settle_us != 0
                || self.segment_size != 0
                || self.wire_profile != 0
                || self.guards != 0
                || self.oob_enabled)
        {
            return Err(PlanError::new(
                "quicsplit требует UDP без фрагментации, удлинения и TCP-операций",
            ));
        }
        if self.qdeny != 0
            && (self.transport != 17
                || self.ipfrag != 0
                || self.udplen != 0
                || self.qsplit != 0
                || !self.splits.is_empty()
                || !self.seq_overlays.is_empty()
                || !self.fakes.is_empty()
                || !self.payloads.is_empty()
                || !self.poisons.is_empty()
                || self.order != 0
                || self.input_len != 0
                || self.input_tls
                || self.settle_us != 0
                || self.segment_size != 0
                || self.wire_profile != 0
                || self.guards != 0
                || self.oob_enabled
                || self.pace_us != 0
                || self.delay_us != 0)
        {
            return Err(PlanError::new(
                "quicdeny требует UDP и план без воздействий",
            ));
        }
        if self.oob_enabled
            && (self.minexec < 8
                || self.transport != 6
                || self.proto != 1
                || !self.input_tls
                || self.wire_profile == 0
                || !self.splits.is_empty()
                || !self.seq_overlays.is_empty()
                || !self.fakes.is_empty()
                || self.ipfrag != 0
                || self.pace_us != 0
                || self.settle_us != 0
                || self.delay_us != 0)
        {
            return Err(PlanError::new(
                "oob требует измеренный TCP/TLS-вход и отдельный план",
            ));
        }

        for fake in &self.fakes {
            if fake.payload_id == 0
                || !self
                    .payloads
                    .iter()
                    .any(|payload| payload.id == fake.payload_id)
            {
                return Err(PlanError::new(
                    "фальшивка ссылается на несуществующую приманку",
                ));
            }
            if fake.poison_id != 0
                && !self
                    .poisons
                    .iter()
                    .any(|poison| poison.id == fake.poison_id)
            {
                return Err(PlanError::new(
                    "фальшивка ссылается на несуществующую порчу",
                ));
            }
            if fake.placement == PLACE_BETWEEN && self.splits.is_empty() {
                return Err(PlanError::new("фальшивка между кусками, а разрезов нет"));
            }
            if !matches!(fake.placement, PLACE_BEFORE | PLACE_BETWEEN | PLACE_AFTER) {
                return Err(PlanError::new("неизвестное размещение фальшивки"));
            }
            if fake.placement == PLACE_AFTER && self.minexec < 14 {
                return Err(PlanError::new("place=after требует minexec=14"));
            }
        }
        for overlay in &self.seq_overlays {
            if overlay.payload_id == 0
                || !self
                    .payloads
                    .iter()
                    .any(|payload| payload.id == overlay.payload_id)
            {
                return Err(PlanError::new(
                    "перекрытие ссылается на несуществующую приманку",
                ));
            }
            if overlay.poison_id != 0
                && !self
                    .poisons
                    .iter()
                    .any(|poison| poison.id == overlay.poison_id)
            {
                return Err(PlanError::new(
                    "перекрытие ссылается на несуществующую порчу",
                ));
            }
        }
        if !matches!(self.order, ORDER_FORWARD | ORDER_REVERSE) {
            return Err(PlanError::new("неизвестный порядок посылки"));
        }
        if let Some(order) = &self.tcp_order {
            let count = self.splits.len() + 1;
            let mut used = 0_u16;
            let permutation = count <= TCP_ORDER_MAX_PARTS
                && order.segments.len() == count
                && order.segments.iter().all(|&part| {
                    if part == 0 || usize::from(part) > count || used & (1 << (part - 1)) != 0 {
                        return false;
                    }
                    used |= 1 << (part - 1);
                    true
                });
            // Измеренный план хранит точную длину ClientHello и offset SNI.
            // Рецепт без `input` пересчитывает разрезы от фактического SNI:
            // Chrome/Edge меняет длину и порядок расширений между
            // соединениями, поэтому абсолютные позиции для ECH непригодны.
            let recipe = self.input_len == 0;
            let measured_invalid = !recipe
                && (self.input_len > 16_384
                    || self.input_sni_off == 0
                    || self.input_sni_len as usize != order.host.len()
                    || self.input_sni_off.saturating_add(self.input_sni_len) > self.input_len
                    || self.splits.iter().any(|split| {
                        split.anchor != 0
                            || split.offset <= 0
                            || split.offset as u32 >= self.input_len
                    })
                    || self
                        .splits
                        .windows(2)
                        .any(|pair| pair[0].offset >= pair[1].offset));
            let recipe_invalid = recipe
                && (self.input_sni_off != 0
                    || self.input_sni_len != 0
                    || self
                        .splits
                        .iter()
                        .any(|split| !matches!(split.anchor, 1 | 2 | 5)));
            if self.minexec < TCP_ORDER_EXEC
                || self.order != ORDER_FORWARD
                || !(2..=TCP_ORDER_MAX_PARTS).contains(&count)
                || !permutation
                || self.transport != 6
                || self.proto != 1
                || !self.input_tls
                || self.segment_size == 0
                || self.segment_size > 16_384
                || self.wire_profile != WIRE_TCP_TEMPLATE
                || self.ipfrag != 0
                || self.udplen != 0
                || self.qsplit != 0
                || self.qdeny != 0
                || self.oob_enabled
                || self.settle_us != 0
                || self.delay_us != 0
                || !self.fakes.is_empty()
                || !self.seq_overlays.is_empty()
                || measured_invalid
                || recipe_invalid
            {
                return Err(PlanError::new(if recipe {
                    "рецепт перестановки TCP требует TLS-входа и разрезов от SNI"
                } else {
                    "перестановка требует полного измеренного TLS-входа и точного разбиения TCP"
                }));
            }
        }
        if self.seq_overlays.len() > 1 {
            return Err(PlanError::new("перекрытие может быть только одно"));
        }
        if let Some(split) = &self.tls_record_split
            && (self.transport != 6
                || self.proto != 1
                || *self
                    != Self {
                        schema: self.schema,
                        minexec: self.minexec,
                        id: self.id,
                        transport: self.transport,
                        proto: self.proto,
                        tls_record_split: Some(split.clone()),
                        ..Self::default()
                    })
        {
            return Err(PlanError::new(
                "разбиение записей TLS нельзя совмещать с другими операциями плана",
            ));
        }
        Ok(())
    }
}

#[derive(Default)]
struct Counts {
    payloads: usize,
    poisons: usize,
    splits: usize,
    fakes: usize,
    seq_overlays: usize,
    oob: usize,
}

fn scan(bytes: &[u8], minexec: u16) -> Result<(Counts, usize), PlanError> {
    let mut counts = Counts::default();
    let mut records_seen = 0;
    let mut offset = HEADER_LEN;
    while let Some((kind, value)) = next_record(bytes, &mut offset)? {
        if matches!(kind, REC_INPUT | REC_SETTLE | REC_SEGMENT) && minexec < 3 {
            return Err(PlanError::new("измеренный план требует minexec=3"));
        }
        match kind {
            REC_IPFRAG if minexec < 7 || value.len() != 1 || !(1..=4).contains(&value[0]) => {
                return Err(PlanError::new("ipfrag требует minexec=7 и форму 1..4"));
            }
            REC_UDPLEN if minexec < 9 || value.len() != 2 || read_u16(value, 0)? == 0 => {
                return Err(PlanError::new(
                    "udplen требует minexec=9 и ненулевого прироста",
                ));
            }
            REC_QSPLIT if minexec < 10 || value.len() != 1 || value[0] != 1 => {
                return Err(PlanError::new("quicsplit требует minexec=10 и форму 1"));
            }
            REC_QDENY if minexec < 11 || value.len() != 1 || value[0] != 1 => {
                return Err(PlanError::new("quicdeny требует minexec=11 и форму 1"));
            }
            REC_AUTOTTL => {
                if minexec < 13 || value.len() != 5 {
                    return Err(PlanError::new("autottl требует minexec=13 и 5 байт"));
                }
                if value[4] != 0 && value[3] > value[4] {
                    return Err(PlanError::new("autottl: min больше max"));
                }
            }
            REC_OOB => {
                if minexec < 8 || value.len() != 3 || read_u16(value, 0)? > ANCHOR_SNI_MIDDLE {
                    return Err(PlanError::new("oob требует minexec=8, якорь и один байт"));
                }
                counts.oob += 1;
                if counts.oob > 1 {
                    return Err(PlanError::new("повторная запись oob"));
                }
            }
            REC_ID if value.len() != PLAN_ID_LEN => {
                return Err(PlanError::new("id не 16 байт"));
            }
            REC_PROTO => {
                if value.len() != 2 {
                    return Err(PlanError::new("proto не 2 байта"));
                }
                if value[1] == PROTO_HTTP && (minexec < 11 || value[0] != 6) {
                    return Err(PlanError::new("протокол http требует TCP и minexec=11"));
                }
            }
            REC_PAYLOAD => {
                if value.len() < 2 {
                    return Err(PlanError::new("приманка без номера"));
                }
                counts.payloads += 1;
            }
            REC_POISON => {
                if value.len() != 8 {
                    return Err(PlanError::new("порча не 8 байт"));
                }
                if value[3] & POISON_MD5 != 0 && minexec < 12 {
                    return Err(PlanError::new("md5 требует minexec=12"));
                }
                counts.poisons += 1;
            }
            REC_POISON_FIELDS => {
                if minexec < 13 || value.len() != 3 || !(1..=15).contains(&value[2]) {
                    return Err(PlanError::new(
                        "dataofs требует minexec=13, 3 байта и значение 1..15",
                    ));
                }
            }
            REC_POISON_TCP => {
                if minexec < 14 || value.len() < 3 {
                    return Err(PlanError::new(
                        "поля TCP требуют minexec=14 и минимум 3 байта",
                    ));
                }
                let mask = value[2];
                if mask == 0 || mask & !0x1f != 0 {
                    return Err(PlanError::new("поля TCP: неизвестная маска"));
                }
                if mask & 2 != 0 && mask & 4 != 0 {
                    return Err(PlanError::new(
                        "поля TCP: ack и ack_corrupt взаимоисключимы",
                    ));
                }
                let expected = 3
                    + usize::from(mask & 1 != 0) * 2
                    + usize::from(mask & 2 != 0) * 4
                    + usize::from(mask & 8 != 0) * 2
                    + usize::from(mask & 16 != 0) * 2;
                if value.len() != expected {
                    return Err(PlanError::new("поля TCP: неверная длина"));
                }
                if mask & 1 != 0 && read_u16(value, 3)? > 0x1ff {
                    return Err(PlanError::new("поля TCP: flags больше 9 бит"));
                }
            }
            REC_SPLIT => {
                require_len(value, 4, "разрез не 4 байта")?;
                counts.splits += 1;
            }
            REC_FAKE => {
                if !matches!(value.len(), 10 | 11) {
                    return Err(PlanError::new("фальшивка не 10/11 байт"));
                }
                if value.len() == 11 && minexec < 8 {
                    return Err(PlanError::new("tlsmod требует minexec=8"));
                }
                if value.len() == 11 && value[10] & !(TLS_MOD_RND | TLS_MOD_DUPSID) != 0 {
                    return Err(PlanError::new("неизвестный tlsmod"));
                }
                counts.fakes += 1;
            }
            REC_SEQOVL => {
                require_len(value, 4, "перекрытие не 4 байта")?;
                counts.seq_overlays += 1;
            }
            REC_ORDER => require_len(value, 1, "порядок не 1 байт")?,
            REC_TCP_ORDER => {
                if minexec < TCP_ORDER_EXEC || !(11..=282).contains(&value.len()) {
                    return Err(PlanError::new("перестановка TCP требует minexec=16"));
                }
            }
            REC_TLS_RECORD_SPLIT => {
                if minexec < TLS_RECORD_SPLIT_EXEC || !(10..=274).contains(&value.len()) {
                    return Err(PlanError::new("разбиение записей TLS требует minexec=17"));
                }
            }
            REC_PACE => require_len(value, 4, "разнос во времени не 4 байта")?,
            REC_DELAY => {
                if minexec < 6 || value.len() != 4 || read_u32(value, 0)? == 0 {
                    return Err(PlanError::new(
                        "выдержка требует minexec=6 и ненулевого числа",
                    ));
                }
            }
            REC_INPUT => {
                if value.len() != 12 {
                    return Err(PlanError::new("недопустимый контекст измеренного входа"));
                }
                let input_len = read_u32(value, 0)?;
                let sni_off = read_u32(value, 4)?;
                let sni_len = read_u32(value, 8)?;
                if input_len == 0 || sni_off > input_len || sni_len > input_len - sni_off {
                    return Err(PlanError::new("недопустимый контекст измеренного входа"));
                }
            }
            REC_WIRE => {
                if minexec < 4
                    || value.len() != 1
                    || !matches!(value[0], WIRE_DETECT_TCP | WIRE_TCP_TEMPLATE)
                    || (value[0] == WIRE_TCP_TEMPLATE && minexec < 8)
                {
                    return Err(PlanError::new(
                        "неподдержанный TCP wire profile или minexec < 4",
                    ));
                }
            }
            REC_INPUT_TLS => {
                if minexec < 5 || !value.is_empty() {
                    return Err(PlanError::new(
                        "input tls-sni требует minexec=5 и пустую запись",
                    ));
                }
            }
            REC_INPUT_TCP_FLAGS => require_len(value, 2, "условие TCP-флагов не 2 байта")?,
            REC_SETTLE => {
                if value.len() != 4 || read_u32(value, 0)? == 0 {
                    return Err(PlanError::new("недопустимая пауза перед правдой"));
                }
            }
            REC_SEGMENT => {
                let length = if value.len() == 4 {
                    read_u32(value, 0)?
                } else {
                    0
                };
                if length == 0 || length > 65_535 {
                    return Err(PlanError::new("недопустимый размер сегмента"));
                }
            }
            REC_GUARD => {
                if value.len() != 1 {
                    return Err(PlanError::new("защита не 1 байт"));
                }
                if value[0] == 0 || value[0] & !GUARD_RST_ALIEN != 0 {
                    return Err(PlanError::new("неизвестные биты защиты"));
                }
            }
            REC_ID | REC_IPFRAG | REC_UDPLEN | REC_QSPLIT | REC_QDENY => {}
            _ => return Err(PlanError::new("неизвестный тип записи")),
        }
        records_seen += 1;
        if records_seen > usize::from(u16::MAX) {
            return Err(PlanError::new("слишком много записей"));
        }
    }
    Ok((counts, records_seen))
}

fn next_record<'a>(
    bytes: &'a [u8],
    offset: &mut usize,
) -> Result<Option<(u16, &'a [u8])>, PlanError> {
    if *offset == bytes.len() {
        return Ok(None);
    }
    let header_end = offset
        .checked_add(4)
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| PlanError::new("обрезанный заголовок записи"))?;
    let kind = read_u16(bytes, *offset)?;
    let value_len = usize::from(read_u16(bytes, *offset + 2)?);
    let value_end = header_end
        .checked_add(value_len)
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| PlanError::new("запись выходит за буфер"))?;
    let value = &bytes[header_end..value_end];
    *offset = value_end;
    Ok(Some((kind, value)))
}

fn require_len(value: &[u8], expected: usize, message: &'static str) -> Result<(), PlanError> {
    if value.len() == expected {
        Ok(())
    } else {
        Err(PlanError::new(message))
    }
}

fn set_once_u8(slot: &mut u8, value: u8, message: &'static str) -> Result<(), PlanError> {
    if *slot != 0 {
        return Err(PlanError::new(message));
    }
    *slot = value;
    Ok(())
}

fn set_once_u16(slot: &mut u16, value: u16, message: &'static str) -> Result<(), PlanError> {
    if *slot != 0 {
        return Err(PlanError::new(message));
    }
    *slot = value;
    Ok(())
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, PlanError> {
    let end = offset
        .checked_add(2)
        .ok_or_else(|| PlanError::new("обрезанное поле"))?;
    let value = bytes
        .get(offset..end)
        .ok_or_else(|| PlanError::new("обрезанное поле"))?;
    Ok(u16::from_be_bytes([value[0], value[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, PlanError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| PlanError::new("обрезанное поле"))?;
    let value = bytes
        .get(offset..end)
        .ok_or_else(|| PlanError::new("обрезанное поле"))?;
    Ok(u32::from_be_bytes([value[0], value[1], value[2], value[3]]))
}

#[cfg(test)]
mod read_be_tests {
    use super::{read_u16, read_u32};

    #[test]
    fn read_u16_and_read_u32_match_c_rd16be_with_bounds() {
        // C `rd16be`: (p[0]<<8)|p[1].
        assert_eq!(read_u16(&[0x12, 0x34], 0).unwrap(), 0x1234);
        assert_eq!(read_u16(&[0xff, 0xff], 0).unwrap(), u16::MAX);
        assert!(read_u16(&[0x12], 0).is_err());
        assert!(read_u16(&[0x12, 0x34], usize::MAX).is_err());

        assert_eq!(read_u32(&[0x12, 0x34, 0x56, 0x78], 0).unwrap(), 0x1234_5678);
        assert_eq!(read_u32(&[0xff, 0xff, 0xff, 0xff], 0).unwrap(), u32::MAX);
        assert!(read_u32(&[0, 0, 0], 0).is_err());
        assert!(read_u32(&[0x12, 0x34, 0x56, 0x78], usize::MAX).is_err());
    }
}

#[cfg(test)]
mod write_into_tests {
    use super::PlanError;

    #[test]
    fn plan_error_write_into_matches_fail() {
        let error = PlanError::new("план слишком длинный");
        let mut empty: [u8; 0] = [];
        assert_eq!(error.write_into(&mut empty), 0);

        let mut short = [0xAA_u8; 5];
        assert_eq!(error.write_into(&mut short), 4);
        assert_eq!(short[4], 0);

        let mut roomy = [0u8; 128];
        let written = error.write_into(&mut roomy);
        assert_eq!(&roomy[..written], "план слишком длинный".as_bytes());
        assert_eq!(roomy[written], 0);
    }
}

#[cfg(test)]
mod layout_tests {
    #[test]
    fn компактная_раскладка_структур() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(std::mem::size_of::<super::Plan>(), 128);
            assert_eq!(std::mem::align_of::<super::Plan>(), 8);
            assert_eq!(std::mem::size_of::<super::ThinVec<u8>>(), 8);
            assert_eq!(std::mem::align_of::<super::ThinVec<u8>>(), 8);
        }
        #[cfg(target_pointer_width = "32")]
        {
            assert_eq!(std::mem::size_of::<super::Plan>(), 96);
            assert_eq!(std::mem::align_of::<super::Plan>(), 4);
            assert_eq!(std::mem::size_of::<super::ThinVec<u8>>(), 4);
            assert_eq!(std::mem::align_of::<super::ThinVec<u8>>(), 4);
        }
    }
}
