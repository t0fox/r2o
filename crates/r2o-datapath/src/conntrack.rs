//! Запросы счётчиков потоков через Linux ctnetlink.

use crate::netlink::{MessageIter, NLMSG_ERROR};
use r2o_core::packet::PacketView;
use std::io;
use std::net::SocketAddr;
use std::os::fd::RawFd;
use std::time::Instant;

const NETLINK_NETFILTER: i32 = 12;
const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_NEW: u16 = 0;
const IPCTNL_MSG_CT_GET: u16 = 1;
const NLM_F_REQUEST: u16 = 1;
const NLA_HEADER_LEN: usize = 4;
const NLA_TYPE_MASK: u16 = 0x3fff;
const NLA_F_NESTED: u16 = 0x8000;
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_COUNTERS_ORIG: u16 = 9;
const CTA_COUNTERS_REPLY: u16 = 10;
const CTA_ID: u16 = 12;
const CTA_PROTOINFO: u16 = 4;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_IP_V6_DST: u16 = 4;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;
const CTA_COUNTERS_PACKETS: u16 = 1;
const CTA_COUNTERS_BYTES: u16 = 2;
const CTA_COUNTERS32_PACKETS: u16 = 3;
const CTA_COUNTERS32_BYTES: u16 = 4;
const CTA_PROTOINFO_TCP: u16 = 1;
const CTA_PROTOINFO_TCP_STATE: u16 = 1;
const CTA_PROTOINFO_TCP_WSCALE_REPLY: u16 = 3;
const CTA_PROTOINFO_TCP_FLAGS_ORIGINAL: u16 = 4;
const CTA_PROTOINFO_TCP_FLAGS_REPLY: u16 = 5;
const TCP_FLAG_WINDOW_SCALE: u8 = 1;
const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_CONNTRACK_ESTABLISHED: u8 = 3;
const NLMSG_HEADER_LEN: usize = 16;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct R2oConntrackTuple {
    pub family: u8,
    pub protocol: u8,
    pub source: [u8; 16],
    pub destination: [u8; 16],
    pub source_port: u16,
    pub destination_port: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oConntrackNatSource {
    pub family: u8,
    pub address: [u8; 16],
    pub port: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oConntrackEntry {
    pub id: Option<u32>,
    pub info: Option<R2oConntrackInfo>,
    pub nat_source: Option<R2oConntrackNatSource>,
    original: Option<R2oConntrackTuple>,
    original_bytes: Option<u64>,
    reply_bytes: Option<u64>,
    pub reply: Option<R2oConntrackTuple>,
    pub reply_window_scale: Option<u8>,
    pub tcp_flags_original: Option<u8>,
    pub tcp_flags_reply: Option<u8>,
}

/// Наблюдение TCP-потока в conntrack: счётчики, состояние и замеченные
/// FIN/RST в обоих направлениях. Нужно, чтобы отличать отмену клиентом и
/// штатное завершение от реального обрыва и переиспользования записи.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oConntrackTcpSample {
    pub id: Option<u32>,
    pub counters: bool,
    pub original_packets: u64,
    pub original_bytes: Option<u64>,
    pub reply_packets: u64,
    pub reply_bytes: Option<u64>,
    pub tcp_state: Option<u8>,
    pub original_flags: Option<u8>,
    pub reply_flags: Option<u8>,
}

impl R2oConntrackTcpSample {
    pub fn is_established(self) -> bool {
        self.tcp_state == Some(TCP_CONNTRACK_ESTABLISHED)
    }

    pub fn client_finished(self) -> bool {
        self.original_flags
            .is_some_and(|flags| flags & (TCP_FLAG_FIN | TCP_FLAG_RST) != 0)
    }

    pub fn server_finished(self) -> bool {
        self.reply_flags
            .is_some_and(|flags| flags & (TCP_FLAG_FIN | TCP_FLAG_RST) != 0)
    }

    pub fn client_reset(self) -> bool {
        self.original_flags
            .is_some_and(|flags| flags & TCP_FLAG_RST != 0)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oConntrackInfo {
    pub original_packets: u64,
    pub reply_packets: u64,
    pub tcp_state: Option<u8>,
}

impl R2oConntrackInfo {
    pub fn is_established(self) -> bool {
        self.tcp_state == Some(TCP_CONNTRACK_ESTABLISHED)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oConntrackOrigin {
    Netlink {
        id: Option<u32>,
        reply: R2oConntrackTuple,
    },
    Proc {
        reply: R2oConntrackTuple,
        zones: [Option<u16>; 3],
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oConntrackObservation {
    pub info: R2oConntrackInfo,
    pub origin: R2oConntrackOrigin,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oConntrackWatchResult {
    Missing,
    NoCounters,
    Observed(R2oConntrackObservation),
}

#[derive(Clone, Copy)]
pub(crate) struct R2oConntrackBaseline {
    pub original_packets: u64,
    pub at: Instant,
    pub(crate) last_original_packets: u64,
    reply_packets: u64,
    origin: R2oConntrackOrigin,
}

impl R2oConntrackBaseline {
    pub fn reconcile(
        baseline: &mut Option<Box<Self>>,
        sample: R2oConntrackObservation,
        now: Instant,
    ) -> Option<Self> {
        if let Some(prior) = baseline.as_deref_mut()
            && prior.origin == sample.origin
            && prior.reply_packets == sample.info.reply_packets
            && sample.info.original_packets >= prior.last_original_packets
        {
            prior.last_original_packets = sample.info.original_packets;
            return Some(*prior);
        }
        let current = Self {
            original_packets: sample.info.original_packets,
            at: now,
            last_original_packets: sample.info.original_packets,
            reply_packets: sample.info.reply_packets,
            origin: sample.origin,
        };
        **baseline.get_or_insert_with(|| Box::new(current)) = current;
        None
    }
}

pub fn encode_get(sequence: u32, tuple: &R2oConntrackTuple) -> Option<Vec<u8>> {
    if !matches!(tuple.family, 4 | 6) || !matches!(tuple.protocol, 6 | 17) {
        return None;
    }

    let address_len = if tuple.family == 4 { 4 } else { 16 };
    let mut ip = Vec::new();
    push_attribute(
        &mut ip,
        if tuple.family == 4 {
            CTA_IP_V4_SRC
        } else {
            CTA_IP_V6_SRC
        },
        &tuple.source[..address_len],
    );
    push_attribute(
        &mut ip,
        if tuple.family == 4 {
            CTA_IP_V4_DST
        } else {
            CTA_IP_V6_DST
        },
        &tuple.destination[..address_len],
    );

    let mut protocol = Vec::new();
    push_attribute(&mut protocol, CTA_PROTO_NUM, &[tuple.protocol]);
    push_attribute(
        &mut protocol,
        CTA_PROTO_SRC_PORT,
        &tuple.source_port.to_be_bytes(),
    );
    push_attribute(
        &mut protocol,
        CTA_PROTO_DST_PORT,
        &tuple.destination_port.to_be_bytes(),
    );

    let mut original_tuple = Vec::new();
    push_attribute(&mut original_tuple, CTA_TUPLE_IP | NLA_F_NESTED, &ip);
    push_attribute(
        &mut original_tuple,
        CTA_TUPLE_PROTO | NLA_F_NESTED,
        &protocol,
    );

    let mut message = vec![0; NLMSG_HEADER_LEN];
    message.extend_from_slice(&[if tuple.family == 4 { 2 } else { 10 }, 0, 0, 0]);
    push_attribute(&mut message, CTA_TUPLE_ORIG | NLA_F_NESTED, &original_tuple);
    let message_len = u32::try_from(message.len()).ok()?;
    message[..4].copy_from_slice(&message_len.to_ne_bytes());
    message[4..6]
        .copy_from_slice(&((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET).to_ne_bytes());
    message[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    message[8..12].copy_from_slice(&sequence.to_ne_bytes());
    Some(message)
}

/// Коды C
/// -1/0/1/2, где 1 — NLMSG_ERROR с ненулевым errno, 2 — нет счётчиков.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oConntrackInfoParse {
    Info(R2oConntrackInfo),
    Reply,
    NoCounters,
    Error,
}

pub fn r2o_ct_info_parse(bytes: &[u8], sequence: u32) -> R2oConntrackInfoParse {
    for message in MessageIter::new(bytes) {
        if message.sequence != sequence {
            continue;
        }
        if message.kind == NLMSG_ERROR && message.body.len() >= 4 {
            let errno = i32::from_ne_bytes(
                message.body[..4]
                    .try_into()
                    .expect("длина NLMSG_ERROR проверена"),
            );
            return if errno == 0 {
                R2oConntrackInfoParse::Error
            } else {
                R2oConntrackInfoParse::Reply
            };
        }
        if message.kind != ((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW)
            || message.body.len() < 4
        {
            return R2oConntrackInfoParse::Error;
        }
        let attributes = &message.body[4..];
        let mut offset = 0;
        let mut original = None;
        let mut reply = None;
        let mut tcp_state = 0;
        while offset + NLA_HEADER_LEN <= attributes.len() {
            let header = &attributes[offset..offset + NLA_HEADER_LEN];
            let length = usize::from(u16::from_ne_bytes([header[0], header[1]]));
            let kind = u16::from_ne_bytes([header[2], header[3]]) & NLA_TYPE_MASK;
            if length < NLA_HEADER_LEN || length > attributes.len() - offset {
                return R2oConntrackInfoParse::Error;
            }
            let value = &attributes[offset + NLA_HEADER_LEN..offset + length];
            match kind {
                CTA_COUNTERS_ORIG => original = parse_counter(value),
                CTA_COUNTERS_REPLY => reply = parse_counter(value),
                CTA_PROTOINFO => {
                    tcp_state = find_attribute(value, CTA_PROTOINFO_TCP)
                        .ok()
                        .flatten()
                        .and_then(|tcp| find_attribute(tcp, CTA_PROTOINFO_TCP_STATE).ok().flatten())
                        .and_then(|state| state.first().copied())
                        .map_or(0, |state| state.saturating_add(1));
                }
                _ => {}
            }
            let step = align4(length).unwrap_or(0);
            if step == 0 || step > attributes.len() - offset {
                return R2oConntrackInfoParse::Error;
            }
            offset += step;
        }
        let (Some(original), Some(reply)) = (original, reply) else {
            return R2oConntrackInfoParse::NoCounters;
        };
        return R2oConntrackInfoParse::Info(R2oConntrackInfo {
            original_packets: original,
            reply_packets: reply,
            tcp_state: tcp_state.checked_sub(1),
        });
    }
    R2oConntrackInfoParse::Error
}

/// C `reply_errno` (`datapath/ctq.c:201-212`): errno из NLMSG_ERROR
/// (положительный), 0 для ответа-записи, `None` если своего seq нет.
fn r2o_ct_reply_errno(bytes: &[u8], sequence: u32) -> Option<i32> {
    for message in MessageIter::new(bytes) {
        if message.sequence != sequence {
            continue;
        }
        if message.kind == NLMSG_ERROR && message.body.len() >= 4 {
            let errno = i32::from_ne_bytes(
                message.body[..4]
                    .try_into()
                    .expect("длина NLMSG_ERROR проверена"),
            );
            return Some(if errno < 0 { -errno } else { errno });
        }
        return Some(0);
    }
    None
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oConntrackCounters {
    pub parsed: R2oConntrackInfoParse,
    pub original_packets: u64,
    pub reply_packets: u64,
}

/// Сохранить код
/// `info_parse` (включая 1/2) и скопировать счётчики только при rc=0.
pub fn r2o_ct_counters_parse(bytes: &[u8], sequence: u32) -> R2oConntrackCounters {
    match r2o_ct_info_parse(bytes, sequence) {
        R2oConntrackInfoParse::Info(info) => R2oConntrackCounters {
            parsed: R2oConntrackInfoParse::Info(info),
            original_packets: info.original_packets,
            reply_packets: info.reply_packets,
        },
        other => R2oConntrackCounters {
            parsed: other,
            original_packets: 0,
            reply_packets: 0,
        },
    }
}

/// C `ct_query` (`r2od.c:561-571`): предупреждение о выключенном
/// `nf_conntrack_acct` — один раз за процесс.
fn r2o_note_missing_accounting(parsed: R2oConntrackInfoParse, told: &mut bool) -> bool {
    if parsed == R2oConntrackInfoParse::NoCounters && !*told {
        *told = true;
        return true;
    }
    false
}

pub fn decode_info(bytes: &[u8], sequence: u32) -> Option<R2oConntrackInfo> {
    decode_entry(bytes, sequence).and_then(|entry| entry.info)
}

pub fn decode_entry(bytes: &[u8], sequence: u32) -> Option<R2oConntrackEntry> {
    for message in MessageIter::new(bytes) {
        if message.sequence != sequence
            || message.kind != ((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW)
            || message.body.len() < 4
        {
            continue;
        }
        let attributes = &message.body[4..];
        let reply_tuple = find_attribute(attributes, CTA_TUPLE_REPLY).ok()??;
        let id = find_attribute(attributes, CTA_ID)
            .ok()?
            .and_then(|bytes| Some(u32::from_be_bytes(bytes.try_into().ok()?)));
        let nat_source = parse_reply_nat_source(reply_tuple).ok()?;
        let original_counter = find_attribute(attributes, CTA_COUNTERS_ORIG).ok()?;
        let reply_counter = find_attribute(attributes, CTA_COUNTERS_REPLY).ok()?;
        let tcp = find_attribute(attributes, CTA_PROTOINFO)
            .ok()?
            .and_then(|protocol| find_attribute(protocol, CTA_PROTOINFO_TCP).ok()?);
        let tcp_state = tcp
            .and_then(|tcp| find_attribute(tcp, CTA_PROTOINFO_TCP_STATE).ok()?)
            .and_then(|state| state.first().copied());
        let tcp_flags_original = tcp
            .and_then(|tcp| find_attribute(tcp, CTA_PROTOINFO_TCP_FLAGS_ORIGINAL).ok()?)
            .and_then(|flags| flags.first().copied());
        let tcp_flags_reply = tcp
            .and_then(|tcp| find_attribute(tcp, CTA_PROTOINFO_TCP_FLAGS_REPLY).ok()?)
            .and_then(|flags| flags.first().copied());
        let reply_window_scale = tcp.and_then(|tcp| {
            let original = *find_attribute(tcp, CTA_PROTOINFO_TCP_FLAGS_ORIGINAL)
                .ok()??
                .first()?;
            let reply = *find_attribute(tcp, CTA_PROTOINFO_TCP_FLAGS_REPLY)
                .ok()??
                .first()?;
            if original & reply & TCP_FLAG_WINDOW_SCALE == 0 {
                return Some(0);
            }
            let scale = *find_attribute(tcp, CTA_PROTOINFO_TCP_WSCALE_REPLY)
                .ok()??
                .first()?;
            (scale <= 14).then_some(scale)
        });
        let info = match (original_counter, reply_counter) {
            (Some(original), Some(reply)) => Some(R2oConntrackInfo {
                original_packets: parse_counter(original)?,
                reply_packets: parse_counter(reply)?,
                tcp_state,
            }),
            (None, None) => None,
            _ => return None,
        };
        let original = find_attribute(attributes, CTA_TUPLE_ORIG)
            .ok()?
            .and_then(|original| {
                let destination = parse_reply_nat_source(original).ok()??;
                parse_entry_tuple(original, destination)
            });
        let reply = nat_source.and_then(|destination| parse_entry_tuple(reply_tuple, destination));
        return Some(R2oConntrackEntry {
            id,
            info,
            nat_source,
            original,
            original_bytes: parse_counter_bytes(original_counter),
            reply_bytes: parse_counter_bytes(reply_counter),
            reply,
            reply_window_scale,
            tcp_flags_original,
            tcp_flags_reply,
        });
    }
    None
}

fn parse_entry_tuple(
    attributes: &[u8],
    destination: R2oConntrackNatSource,
) -> Option<R2oConntrackTuple> {
    let ip = find_attribute(attributes, CTA_TUPLE_IP).ok()??;
    let protocol = find_attribute(attributes, CTA_TUPLE_PROTO).ok()??;
    let kind = if destination.family == 4 {
        CTA_IP_V4_SRC
    } else {
        CTA_IP_V6_SRC
    };
    let address = find_attribute(ip, kind).ok()??;
    let mut source = [0; 16];
    match destination.family {
        4 if address.len() == 4 => source[..4].copy_from_slice(address),
        6 if address.len() == 16 => source.copy_from_slice(address),
        _ => return None,
    }
    Some(R2oConntrackTuple {
        family: destination.family,
        protocol: *find_attribute(protocol, CTA_PROTO_NUM).ok()??.first()?,
        source,
        destination: destination.address,
        source_port: u16::from_be_bytes(
            find_attribute(protocol, CTA_PROTO_SRC_PORT)
                .ok()??
                .try_into()
                .ok()?,
        ),
        destination_port: destination.port,
    })
}

fn parse_reply_nat_source(attributes: &[u8]) -> Result<Option<R2oConntrackNatSource>, ()> {
    let Some(ip) = find_attribute(attributes, CTA_TUPLE_IP)? else {
        return Ok(None);
    };
    let Some(protocol) = find_attribute(attributes, CTA_TUPLE_PROTO)? else {
        return Ok(None);
    };
    let Some(port) = find_attribute(protocol, CTA_PROTO_DST_PORT)? else {
        return Ok(None);
    };
    if port.len() != 2 {
        return Ok(None);
    }
    if let Some(address) = find_attribute(ip, CTA_IP_V4_DST)? {
        if address.len() != 4 {
            return Ok(None);
        }
        let mut bytes = [0; 16];
        bytes[..4].copy_from_slice(address);
        return Ok(Some(R2oConntrackNatSource {
            family: 4,
            address: bytes,
            port: u16::from_be_bytes([port[0], port[1]]),
        }));
    }
    if let Some(address) = find_attribute(ip, CTA_IP_V6_DST)? {
        if address.len() != 16 {
            return Ok(None);
        }
        return Ok(Some(R2oConntrackNatSource {
            family: 6,
            address: address.try_into().map_err(|_| ())?,
            port: u16::from_be_bytes([port[0], port[1]]),
        }));
    }
    Ok(None)
}

fn parse_counter(attributes: &[u8]) -> Option<u64> {
    // C `counter` (`datapath/ctq.c:84-96`): один последовательный проход.
    // Атрибут PACKETS неверной ширины не ошибка — поиск продолжается, и
    // первый же подходящий PACKETS/PACKETS32 решает исход. Поэтому повторный
    // PACKETS правильной ширины находится, а PACKETS32, стоящий раньше
    // PACKETS, выигрывает (в C порядок атрибутов значим).
    let mut offset = 0_usize;
    while offset + NLA_HEADER_LEN <= attributes.len() {
        let header = attributes.get(offset..offset + NLA_HEADER_LEN)?;
        let length = usize::from(u16::from_ne_bytes([header[0], header[1]]));
        let kind = u16::from_ne_bytes([header[2], header[3]]) & NLA_TYPE_MASK;
        if length < NLA_HEADER_LEN || length > attributes.len() - offset {
            return None;
        }
        let value = &attributes[offset + NLA_HEADER_LEN..offset + length];
        match kind {
            CTA_COUNTERS_PACKETS if value.len() == 8 => {
                return Some(u64::from_be_bytes(value.try_into().ok()?));
            }
            CTA_COUNTERS32_PACKETS if value.len() == 4 => {
                let bytes: [u8; 4] = value.try_into().ok()?;
                return Some(u64::from(u32::from_be_bytes(bytes)));
            }
            _ => {}
        }
        let step = align4(length)?;
        if step > attributes.len() - offset {
            return None;
        }
        offset += step;
    }
    None
}

fn parse_counter_bytes(attributes: Option<&[u8]>) -> Option<u64> {
    let attributes = attributes?;
    let mut offset = 0_usize;
    while offset + NLA_HEADER_LEN <= attributes.len() {
        let header = attributes.get(offset..offset + NLA_HEADER_LEN)?;
        let length = usize::from(u16::from_ne_bytes([header[0], header[1]]));
        let kind = u16::from_ne_bytes([header[2], header[3]]) & NLA_TYPE_MASK;
        if length < NLA_HEADER_LEN || length > attributes.len() - offset {
            return None;
        }
        let value = &attributes[offset + NLA_HEADER_LEN..offset + length];
        match kind {
            CTA_COUNTERS_BYTES if value.len() == 8 => {
                return Some(u64::from_be_bytes(value.try_into().ok()?));
            }
            CTA_COUNTERS32_BYTES if value.len() == 4 => {
                let bytes: [u8; 4] = value.try_into().ok()?;
                return Some(u64::from(u32::from_be_bytes(bytes)));
            }
            _ => {}
        }
        let step = align4(length)?;
        if step > attributes.len() - offset {
            return None;
        }
        offset += step;
    }
    None
}

fn find_attribute(attributes: &[u8], wanted: u16) -> Result<Option<&[u8]>, ()> {
    let mut offset = 0;
    while offset < attributes.len() {
        let header_end = offset.checked_add(NLA_HEADER_LEN).ok_or(())?;
        let header = attributes.get(offset..header_end).ok_or(())?;
        let length = usize::from(u16::from_ne_bytes([header[0], header[1]]));
        if length < NLA_HEADER_LEN || length > attributes.len() - offset {
            return Err(());
        }
        let kind = u16::from_ne_bytes([header[2], header[3]]) & NLA_TYPE_MASK;
        if kind == wanted {
            return Ok(Some(&attributes[header_end..offset + length]));
        }
        let step = align4(length).ok_or(())?;
        if step > attributes.len() - offset {
            return Err(());
        }
        offset = offset.checked_add(step).ok_or(())?;
    }
    Ok(None)
}

fn align4(length: usize) -> Option<usize> {
    length.checked_add(3).map(|length| length & !3)
}

fn push_attribute(message: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let length = NLA_HEADER_LEN + value.len();
    message.extend_from_slice(&(length as u16).to_ne_bytes());
    message.extend_from_slice(&kind.to_ne_bytes());
    message.extend_from_slice(value);
    while message.len() % 4 != 0 {
        message.push(0);
    }
}

pub struct R2oConntrackClient {
    fd: RawFd,
    sequence: u32,
    /// C `ct_link.told_acct`: предупреждение о выключенном nf_conntrack_acct
    /// печатается один раз на процесс.
    told_accounting: bool,
}

impl R2oConntrackClient {
    /// Socket/bind без проверки
    /// подсистемы. Проверка — отдельный `probe`, как у C-вызывающего.
    pub fn open_unprobed() -> Option<Self> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                NETLINK_NETFILTER,
            )
        };
        if fd < 0 {
            return None;
        }
        let client = Self {
            fd,
            sequence: 1,
            told_accounting: false,
        };
        let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as u16;
        let bound = unsafe {
            libc::bind(
                client.fd,
                &address as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        } == 0;
        bound.then_some(client)
    }

    /// Открыть клиент и сразу проверить подсистему — поведение прежнего
    /// `open`, которое использует production-цикл.
    pub fn open() -> Option<Self> {
        let mut client = Self::open_unprobed()?;
        client.probe().then_some(client)
    }

    /// C `ct_link.told_acct`: предупреждение уже напечатано.
    pub fn r2o_told_accounting(&self) -> bool {
        self.told_accounting
    }

    /// Клиент над готовым дескриптором для дифференциала на socketpair.
    #[cfg(test)]
    fn r2o_test_client(fd: RawFd) -> Self {
        Self {
            fd,
            sequence: 6,
            told_accounting: false,
        }
    }

    pub fn query(&mut self, tuple: &R2oConntrackTuple) -> Option<R2oConntrackInfo> {
        match self.query_info(tuple) {
            R2oConntrackInfoParse::Info(info) => Some(info),
            _ => None,
        }
    }

    /// Вернуть точный
    /// код -1/0/1/2, а не только успешный `info`.
    pub fn query_info(&mut self, tuple: &R2oConntrackTuple) -> R2oConntrackInfoParse {
        self.sequence = self.sequence.wrapping_add(1).max(1);
        let sequence = self.sequence;
        let Some(request) = encode_get(sequence, tuple) else {
            return R2oConntrackInfoParse::Error;
        };
        if self.send(&request).is_err() {
            return R2oConntrackInfoParse::Error;
        }
        let parsed = self.receive_info_parse(sequence);
        self.note_accounting(parsed);
        parsed
    }

    fn note_accounting(&mut self, result: R2oConntrackInfoParse) {
        if r2o_note_missing_accounting(result, &mut self.told_accounting) {
            eprintln!(
                "r2o-datapath: в записях conntrack нет счётчиков (nf_conntrack_acct выключен) — \
                 детекторы тишины QUIC и TCP ничего не видят"
            );
        }
    }

    pub fn query_observation(
        &mut self,
        tuple: &R2oConntrackTuple,
    ) -> io::Result<R2oConntrackWatchResult> {
        let Some(entry) = self.query_entry(tuple)? else {
            return Ok(R2oConntrackWatchResult::Missing);
        };
        if entry.original.as_ref() != Some(tuple) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ответ другого потока conntrack",
            ));
        }
        let Some(reply) = entry
            .reply
            .filter(|reply| reply.family == tuple.family && reply.protocol == tuple.protocol)
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "неполный ответ conntrack",
            ));
        };
        let Some(info) = entry.info else {
            self.note_accounting(R2oConntrackInfoParse::NoCounters);
            return Ok(R2oConntrackWatchResult::NoCounters);
        };
        Ok(R2oConntrackWatchResult::Observed(R2oConntrackObservation {
            info,
            origin: R2oConntrackOrigin::Netlink {
                id: entry.id,
                reply,
            },
        }))
    }

    /// Одно неблокирующее чтение. Никогда не присоединяйтесь к образцам без стабильного
    /// идентификатора соединения.
    pub fn tcp_download(&mut self, tuple: &R2oConntrackTuple) -> Option<(u32, u64, u64)> {
        let entry = self.query_entry(tuple).ok()??;
        let info = entry.info?;
        if tuple.protocol != 6 || entry.original != Some(*tuple) || !info.is_established() {
            return None;
        }
        Some((entry.id?, info.original_packets, entry.reply_bytes?))
    }

    /// Полное наблюдение TCP-потока без требования установленного состояния:
    /// вызывающий сам различает отмену, завершение, простой и обрыв.
    pub fn tcp_download_sample(
        &mut self,
        tuple: &R2oConntrackTuple,
    ) -> Option<R2oConntrackTcpSample> {
        let entry = self.query_entry(tuple).ok()??;
        if tuple.protocol != 6 || entry.original != Some(*tuple) {
            return None;
        }
        let info = entry.info;
        Some(R2oConntrackTcpSample {
            id: entry.id,
            counters: info.is_some(),
            original_packets: info.map_or(0, |info| info.original_packets),
            original_bytes: entry.original_bytes,
            reply_packets: info.map_or(0, |info| info.reply_packets),
            reply_bytes: entry.reply_bytes,
            tcp_state: info.and_then(|info| info.tcp_state),
            original_flags: entry.tcp_flags_original,
            reply_flags: entry.tcp_flags_reply,
        })
    }

    pub fn query_entry(
        &mut self,
        tuple: &R2oConntrackTuple,
    ) -> io::Result<Option<R2oConntrackEntry>> {
        self.sequence = self.sequence.wrapping_add(1).max(1);
        let sequence = self.sequence;
        let request = encode_get(sequence, tuple).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "неподходящий кортеж conntrack")
        })?;
        self.send(&request)?;
        self.receive_entry(sequence)
    }

    fn probe(&mut self) -> bool {
        self.r2o_probe(100)
    }

    /// Одна проба ctnetlink.
    ///
    /// `wait_ms` — сколько ждать ответа на каждый poll. C на старте передаёт
    /// 200 мс, на обновлении маршрутов — 0.
    pub fn r2o_probe(&mut self, wait_ms: i32) -> bool {
        let tuple = R2oConntrackTuple {
            family: 4,
            protocol: 17,
            source: [0; 16],
            destination: [0; 16],
            source_port: 0,
            destination_port: 0,
        };
        self.sequence = self.sequence.wrapping_add(1).max(1);
        let sequence = self.sequence;
        let Some(request) = encode_get(sequence, &tuple) else {
            return false;
        };
        if self.send(&request).is_err() {
            return false;
        }
        // До 8 poll/recv;
        // чужой seq пропускается, ENOENT(2) или запись(0) — подсистема есть.
        let mut poll = libc::pollfd {
            fd: self.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let mut response = [0_u8; 4096];
        for _ in 0..8 {
            if unsafe { libc::poll(&mut poll, 1, wait_ms) } <= 0 {
                return false;
            }
            let read = unsafe {
                libc::recv(
                    self.fd,
                    response.as_mut_ptr() as *mut libc::c_void,
                    response.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if read <= 0 {
                return false;
            }
            let response = &response[..read as usize];
            match r2o_ct_reply_errno(response, sequence) {
                None => continue,
                Some(errno) => return errno == 0 || errno == libc::ENOENT,
            }
        }
        false
    }

    fn send(&self, request: &[u8]) -> io::Result<()> {
        // C `r2o_ct_query_info_fd`/`r2o_ct_probe_fd` используют `send` на
        // привязанном netlink-сокете (адрес ядра подразумевается). Тот же
        // вызов позволяет проверять протокол на socketpair без привилегий.
        let sent = unsafe {
            libc::send(
                self.fd,
                request.as_ptr() as *const libc::c_void,
                request.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        if sent as usize != request.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "неполный запрос ctnetlink",
            ));
        }
        Ok(())
    }

    fn receive_entry(&self, sequence: u32) -> io::Result<Option<R2oConntrackEntry>> {
        let mut response = [0_u8; 4096];
        for _ in 0..8 {
            let read = unsafe {
                libc::recv(
                    self.fd,
                    response.as_mut_ptr() as *mut libc::c_void,
                    response.len(),
                    libc::MSG_DONTWAIT | libc::MSG_TRUNC,
                )
            };
            if read <= 0 {
                return Err(io::Error::last_os_error());
            }
            if read as usize > response.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "оборван ответ conntrack",
                ));
            }
            let response = &response[..read as usize];
            match r2o_ct_reply_errno(response, sequence) {
                Some(libc::ENOENT) => return Ok(None),
                Some(0) => {
                    return decode_entry(response, sequence).map(Some).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "неполная запись conntrack")
                    });
                }
                Some(errno) => return Err(io::Error::from_raw_os_error(errno)),
                None => {}
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "нет ответа для запроса conntrack",
        ))
    }

    /// До 8 recv,
    /// свой seq, коды -1/0/1/2.
    fn receive_info_parse(&self, sequence: u32) -> R2oConntrackInfoParse {
        let mut response = [0_u8; 4096];
        for _ in 0..8 {
            let read = unsafe {
                libc::recv(
                    self.fd,
                    response.as_mut_ptr() as *mut libc::c_void,
                    response.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if read <= 0 {
                return R2oConntrackInfoParse::Error;
            }
            let response = &response[..read as usize];
            if !MessageIter::new(response).any(|message| message.sequence == sequence) {
                continue;
            }
            let parsed = r2o_ct_info_parse(response, sequence);
            if parsed != R2oConntrackInfoParse::Error {
                return parsed;
            }
        }
        R2oConntrackInfoParse::Error
    }
}

impl Drop for R2oConntrackClient {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

pub fn tuple_from_socket_addrs(
    client: SocketAddr,
    server: SocketAddr,
) -> Option<R2oConntrackTuple> {
    r2o_conntrack_tuple_from_socket_addrs(client, server, 6)
}

pub fn tuple_from_packet(packet: &[u8]) -> Option<R2oConntrackTuple> {
    let view = PacketView::parse(packet)?;
    if !matches!(view.protocol, 6 | 17) || view.fragment & 0x1fff != 0 {
        return None;
    }
    let ports = packet.get(view.l4_offset..view.l4_offset.checked_add(4)?)?;
    Some(R2oConntrackTuple {
        family: view.family,
        protocol: view.protocol,
        source: view.src.bytes(),
        destination: view.dst.bytes(),
        source_port: u16::from_be_bytes([ports[0], ports[1]]),
        destination_port: u16::from_be_bytes([ports[2], ports[3]]),
    })
}

pub fn r2o_conntrack_tuple_from_socket_addrs(
    client: SocketAddr,
    server: SocketAddr,
    protocol: u8,
) -> Option<R2oConntrackTuple> {
    if !matches!(protocol, 6 | 17) {
        return None;
    }
    match (client, server) {
        (SocketAddr::V4(source), SocketAddr::V4(destination)) => {
            let mut source_bytes = [0; 16];
            source_bytes[..4].copy_from_slice(&source.ip().octets());
            let mut destination_bytes = [0; 16];
            destination_bytes[..4].copy_from_slice(&destination.ip().octets());
            Some(R2oConntrackTuple {
                family: 4,
                protocol,
                source: source_bytes,
                destination: destination_bytes,
                source_port: source.port(),
                destination_port: destination.port(),
            })
        }
        (SocketAddr::V6(source), SocketAddr::V6(destination)) => Some(R2oConntrackTuple {
            family: 6,
            protocol,
            source: source.ip().octets(),
            destination: destination.ip().octets(),
            source_port: source.port(),
            destination_port: destination.port(),
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CTA_COUNTERS_ORIG, CTA_COUNTERS_PACKETS, CTA_COUNTERS_REPLY, CTA_COUNTERS32_PACKETS,
        CTA_IP_V4_DST, CTA_IP_V4_SRC, CTA_PROTO_DST_PORT, CTA_PROTO_NUM, CTA_PROTO_SRC_PORT,
        CTA_TUPLE_IP, CTA_TUPLE_ORIG, CTA_TUPLE_PROTO, CTA_TUPLE_REPLY, R2oConntrackInfo,
        R2oConntrackInfoParse, R2oConntrackNatSource, R2oConntrackTuple, decode_entry, decode_info,
        encode_get, find_attribute, r2o_ct_info_parse, r2o_ct_reply_errno, tuple_from_socket_addrs,
    };
    use crate::netlink::MessageIter;
    use std::net::SocketAddr;

    #[test]
    fn базовый_отсчёт_сбрасывается_при_уменьшении_счётчика_или_смене_зоны() {
        use super::{R2oConntrackBaseline, R2oConntrackObservation, R2oConntrackOrigin};
        use std::time::{Duration, Instant};

        let reply = tuple_from_socket_addrs(
            "198.51.100.1:443".parse().unwrap(),
            "192.0.2.1:53000".parse().unwrap(),
        )
        .unwrap();
        let sample = |original_packets, zone| R2oConntrackObservation {
            origin: R2oConntrackOrigin::Proc {
                reply,
                zones: [None, None, Some(zone)],
            },
            info: R2oConntrackInfo {
                original_packets,
                reply_packets: 2,
                tcp_state: Some(3),
            },
        };
        let start = Instant::now();
        let at = |step| start + Duration::from_secs(step);
        let mut baseline = None;
        assert!(R2oConntrackBaseline::reconcile(&mut baseline, sample(10, 5), at(0)).is_none());
        assert_eq!(
            R2oConntrackBaseline::reconcile(&mut baseline, sample(20, 5), at(1))
                .unwrap()
                .at,
            at(0)
        );
        assert!(R2oConntrackBaseline::reconcile(&mut baseline, sample(12, 5), at(2)).is_none());
        let matched = R2oConntrackBaseline::reconcile(&mut baseline, sample(15, 5), at(3)).unwrap();
        assert_eq!((matched.original_packets, matched.at), (12, at(2)));
        assert!(R2oConntrackBaseline::reconcile(&mut baseline, sample(16, 8), at(4)).is_none());
    }

    #[test]
    fn наблюдение_netlink_проверяет_направление_и_полноту_ответа() {
        use super::{R2oConntrackClient, R2oConntrackWatchResult};
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        let tuple = super::r2o_conntrack_tuple_from_socket_addrs(
            "192.0.2.1:53000".parse().unwrap(),
            "198.51.100.20:443".parse().unwrap(),
            17,
        )
        .unwrap();
        let mirror = R2oConntrackTuple {
            source: tuple.destination,
            destination: tuple.source,
            source_port: tuple.destination_port,
            destination_port: tuple.source_port,
            ..tuple
        };
        let original = |mut answer: Vec<u8>, identity: &R2oConntrackTuple| {
            let request = encode_get(7, identity).unwrap();
            let attribute = find_attribute(&request[20..], CTA_TUPLE_ORIG)
                .unwrap()
                .unwrap();
            атрибут(&mut answer, CTA_TUPLE_ORIG | 0x8000, attribute);
            let size = answer.len() as u32;
            answer[..4].copy_from_slice(&size.to_ne_bytes());
            answer
        };
        let query = |message: Vec<u8>| {
            let mut fds = [-1; 2];
            assert_eq!(
                unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) },
                0
            );
            let mut client = R2oConntrackClient::r2o_test_client(fds[0]);
            let peer = unsafe { OwnedFd::from_raw_fd(fds[1]) };
            assert_eq!(
                unsafe { libc::send(peer.as_raw_fd(), message.as_ptr().cast(), message.len(), 0) },
                message.len() as isize
            );
            client.query_observation(&tuple)
        };

        let with_counters = ответ_conntrack(7, 22, 25, None);
        let without_counters = ответ_conntrack_без_счётчиков(7);
        assert!(matches!(
            query(original(with_counters.clone(), &tuple)),
            Ok(R2oConntrackWatchResult::Observed(_))
        ));
        assert!(matches!(
            query(original(without_counters.clone(), &tuple)),
            Ok(R2oConntrackWatchResult::NoCounters)
        ));
        assert!(matches!(
            query(ошибка_conntrack(7, -libc::ENOENT)),
            Ok(R2oConntrackWatchResult::Missing)
        ));
        let invalid = |result: std::io::Result<R2oConntrackWatchResult>| {
            assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
        };
        invalid(query(original(with_counters, &mirror)));
        let mut unmatched_counter = original(without_counters, &tuple);
        let mut packet_count = Vec::new();
        атрибут(
            &mut packet_count,
            CTA_COUNTERS_PACKETS,
            &20_u64.to_be_bytes(),
        );
        атрибут(
            &mut unmatched_counter,
            CTA_COUNTERS_ORIG | 0x8000,
            &packet_count,
        );
        let size = unmatched_counter.len() as u32;
        unmatched_counter[..4].copy_from_slice(&size.to_ne_bytes());
        invalid(query(unmatched_counter.clone()));
        атрибут(&mut unmatched_counter, CTA_COUNTERS_REPLY | 0x8000, b"");
        let size = unmatched_counter.len() as u32;
        unmatched_counter[..4].copy_from_slice(&size.to_ne_bytes());
        invalid(query(unmatched_counter));
    }

    #[test]
    fn разбирает_счётчики_и_состояние_tcp_из_conntrack() {
        let message = ответ_conntrack(7, 22, 25, Some(3));
        assert_eq!(decode_entry(&message, 7).unwrap().reply_bytes, Some(123456));
        assert_eq!(
            decode_info(&message, 7),
            Some(R2oConntrackInfo {
                original_packets: 22,
                reply_packets: 25,
                tcp_state: Some(3),
            })
        );
    }

    #[test]
    fn извлекает_внешний_адрес_и_порт_из_обратного_кортежа() {
        let message = ответ_conntrack(7, 22, 25, Some(3));
        assert_eq!(
            decode_entry(&message, 7).unwrap().nat_source,
            Some(R2oConntrackNatSource {
                family: 4,
                address: [203, 0, 113, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                port: 62000,
            })
        );
    }

    #[test]
    fn подтверждает_запись_без_счётчиков_conntrack() {
        let message = ответ_conntrack_без_счётчиков(7);
        let entry = decode_entry(&message, 7).unwrap();
        assert_eq!(entry.info, None);
        assert!(entry.nat_source.is_some());
        assert_eq!(decode_info(&message, 7), None);
    }

    #[test]
    fn отклоняет_чужой_номер_и_усечённый_ответ() {
        let message = ответ_conntrack(7, 22, 25, Some(3));
        assert_eq!(decode_info(&message, 8), None);
        assert_eq!(decode_info(&message[..message.len() - 1], 7), None);
    }

    #[test]
    fn принимает_32_битные_счётчики_старого_ядра() {
        let message = ответ_conntrack32(7, 22, 25);
        assert_eq!(
            decode_info(&message, 7),
            Some(R2oConntrackInfo {
                original_packets: 22,
                reply_packets: 25,
                tcp_state: None,
            })
        );
    }

    #[test]
    fn ct_info_parse_regression() {
        let mut output = String::new();
        let cases: [(&str, Vec<u8>, u32); 7] = [
            ("counters", ответ_conntrack_без_кортежа(7, 22, 25), 7),
            ("wrong_seq", ответ_conntrack_без_кортежа(7, 22, 25), 8),
            ("no_counters", ответ_conntrack_без_счётчиков(7), 7),
            ("reply", ошибка_conntrack(7, -2), 7),
            ("ack", ошибка_conntrack(7, 0), 7),
            ("repeat_packets", ответ_с_повторным_packets(7, 22, 25), 7),
            (
                "packets32_first",
                ответ_где_packets32_раньше_packets(7, 22, 25),
                7,
            ),
        ];
        for (name, buffer, sequence) in cases {
            let parsed = r2o_ct_info_parse(&buffer, sequence);
            let rc = match parsed {
                R2oConntrackInfoParse::Info(_) => 0,
                R2oConntrackInfoParse::Reply => 1,
                R2oConntrackInfoParse::NoCounters => 2,
                R2oConntrackInfoParse::Error => -1,
            };
            output.push_str(&format!("{name} rc={rc}"));
            if let R2oConntrackInfoParse::Info(info) = parsed {
                output.push_str(&format!(
                    " orig={} reply={} known={} state={}",
                    info.original_packets,
                    info.reply_packets,
                    u8::from(info.tcp_state.is_some()),
                    info.tcp_state.unwrap_or(0)
                ));
            }
            output.push('\n');
            let counters = super::r2o_ct_counters_parse(&buffer, sequence);
            let counters_rc = match counters.parsed {
                R2oConntrackInfoParse::Info(_) => 0,
                R2oConntrackInfoParse::Reply => 1,
                R2oConntrackInfoParse::NoCounters => 2,
                R2oConntrackInfoParse::Error => -1,
            };
            output.push_str(&format!("counters_parse {name} rc={counters_rc}"));
            if counters_rc == 0 {
                output.push_str(&format!(
                    " orig={} reply={}",
                    counters.original_packets, counters.reply_packets
                ));
            }
            output.push('\n');
        }
        if let Ok(path) = std::env::var("R2O_CT_INFO_DIFF_OUTPUT") {
            std::fs::write(path, &output).unwrap();
        }
        assert!(output.contains("counters rc=0 orig=22 reply=25 known=0 state=0\n"));
        assert!(output.contains("no_counters rc=2\n"));
        assert!(output.contains("reply rc=1\n"));
        assert!(output.contains("ack rc=-1\n"));
    }

    #[test]
    fn предупреждение_о_счётчиках_печатается_один_раз_как_в_ct_query() {
        let mut told = false;
        assert!(super::r2o_note_missing_accounting(
            R2oConntrackInfoParse::NoCounters,
            &mut told
        ));
        assert!(!super::r2o_note_missing_accounting(
            R2oConntrackInfoParse::NoCounters,
            &mut told
        ));
        let mut fresh = false;
        assert!(!super::r2o_note_missing_accounting(
            R2oConntrackInfoParse::Error,
            &mut fresh
        ));
        assert!(!fresh);
    }

    #[test]
    fn ct_query_socketpair_regression() {
        use super::R2oConntrackClient;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        fn pair() -> (R2oConntrackClient, OwnedFd) {
            let mut fds = [-1_i32; 2];
            let rc =
                unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
            assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
            let client = R2oConntrackClient::r2o_test_client(fds[0]);
            let peer = unsafe { OwnedFd::from_raw_fd(fds[1]) };
            (client, peer)
        }
        fn send_datagram(peer: &OwnedFd, bytes: &[u8]) {
            let sent = unsafe {
                libc::send(
                    peer.as_raw_fd(),
                    bytes.as_ptr() as *const libc::c_void,
                    bytes.len(),
                    0,
                )
            };
            assert_eq!(sent, bytes.len() as isize, "socketpair send");
        }
        fn tuple() -> R2oConntrackTuple {
            R2oConntrackTuple {
                family: 4,
                protocol: 17,
                source: [0; 16],
                destination: [0; 16],
                source_port: 0,
                destination_port: 0,
            }
        }
        fn code(parsed: R2oConntrackInfoParse) -> i32 {
            match parsed {
                R2oConntrackInfoParse::Info(_) => 0,
                R2oConntrackInfoParse::Reply => 1,
                R2oConntrackInfoParse::NoCounters => 2,
                R2oConntrackInfoParse::Error => -1,
            }
        }
        fn query_case(
            name: &str,
            first: Option<&[u8]>,
            second: Option<&[u8]>,
            output: &mut String,
        ) {
            let (mut client, peer) = pair();
            if let Some(first) = first {
                send_datagram(&peer, first);
            }
            if let Some(second) = second {
                send_datagram(&peer, second);
            }
            let parsed = client.query_info(&tuple());
            let rc = code(parsed);
            output.push_str(&format!("query {name} rc={rc}"));
            if let R2oConntrackInfoParse::Info(info) = parsed {
                output.push_str(&format!(
                    " orig={} reply={}",
                    info.original_packets, info.reply_packets
                ));
            }
            output.push('\n');
        }
        fn probe_case(
            name: &str,
            first: Option<&[u8]>,
            second: Option<&[u8]>,
            output: &mut String,
        ) {
            let (mut client, peer) = pair();
            if let Some(first) = first {
                send_datagram(&peer, first);
            }
            if let Some(second) = second {
                send_datagram(&peer, second);
            }
            output.push_str(&format!("probe {name} rc={}\n", u8::from(client.probe())));
        }

        let mut output = String::new();
        query_case(
            "valid",
            Some(&ответ_conntrack_без_кортежа(7, 22, 25)),
            None,
            &mut output,
        );
        query_case(
            "no_counters",
            Some(&ответ_conntrack_без_счётчиков(7)),
            None,
            &mut output,
        );
        query_case(
            "reply",
            Some(&ошибка_conntrack(7, -libc::ENOENT)),
            None,
            &mut output,
        );
        query_case("ack", Some(&ошибка_conntrack(7, 0)), None, &mut output);
        query_case(
            "wrong_seq_then_valid",
            Some(&ответ_conntrack_без_кортежа(99, 1, 1)),
            Some(&ответ_conntrack_без_кортежа(7, 22, 25)),
            &mut output,
        );

        probe_case(
            "enoent",
            Some(&ошибка_conntrack(7, -libc::ENOENT)),
            None,
            &mut output,
        );
        probe_case(
            "ok",
            Some(&ответ_conntrack_без_кортежа(7, 22, 25)),
            None,
            &mut output,
        );
        probe_case(
            "unsupported",
            Some(&ошибка_conntrack(7, -libc::EOPNOTSUPP)),
            None,
            &mut output,
        );
        probe_case("silent", None, None, &mut output);
        probe_case(
            "foreign_then_ok",
            Some(&ответ_conntrack_без_кортежа(99, 1, 1)),
            Some(&ошибка_conntrack(7, -libc::ENOENT)),
            &mut output,
        );

        if let Ok(path) = std::env::var("R2O_CT_QUERY_DIFF_OUTPUT") {
            std::fs::write(path, &output).unwrap();
        }
        assert!(output.contains("query valid rc=0 orig=22 reply=25"));
        assert!(output.contains("probe unsupported rc=0"));
    }

    #[test]
    fn ct_reply_errno_matches_c() {
        let message = ответ_conntrack_без_кортежа(7, 22, 25);
        assert_eq!(r2o_ct_reply_errno(&message, 7), Some(0));
        assert_eq!(r2o_ct_reply_errno(&message, 8), None);
        assert_eq!(
            r2o_ct_reply_errno(&ошибка_conntrack(7, -libc::ENOENT), 7),
            Some(libc::ENOENT)
        );
        assert_eq!(r2o_ct_reply_errno(&ошибка_conntrack(7, 0), 7), Some(0));
    }

    #[test]
    fn ct_counters_parse_regression() {
        let mut output = String::new();
        let cases: [(&str, Vec<u8>, u32); 7] = [
            ("counters", ответ_conntrack_без_кортежа(7, 22, 25), 7),
            ("wrong_seq", ответ_conntrack_без_кортежа(7, 22, 25), 8),
            ("no_counters", ответ_conntrack_без_счётчиков(7), 7),
            ("reply", ошибка_conntrack(7, -2), 7),
            ("ack", ошибка_conntrack(7, 0), 7),
            ("repeat_packets", ответ_с_повторным_packets(7, 22, 25), 7),
            (
                "packets32_first",
                ответ_где_packets32_раньше_packets(7, 22, 25),
                7,
            ),
        ];
        for (name, buffer, sequence) in cases {
            let parsed = super::r2o_ct_counters_parse(&buffer, sequence);
            let rc = match parsed.parsed {
                R2oConntrackInfoParse::Info(_) => 0,
                R2oConntrackInfoParse::Reply => 1,
                R2oConntrackInfoParse::NoCounters => 2,
                R2oConntrackInfoParse::Error => -1,
            };
            output.push_str(&format!("counters_parse {name} rc={rc}"));
            if rc == 0 {
                output.push_str(&format!(
                    " orig={} reply={}",
                    parsed.original_packets, parsed.reply_packets
                ));
            }
            output.push('\n');
        }
        if let Ok(path) = std::env::var("R2O_CT_COUNTERS_DIFF_OUTPUT") {
            std::fs::write(path, &output).unwrap();
        }
        assert!(output.contains("counters_parse counters rc=0 orig=22 reply=25\n"));
        assert!(output.contains("counters_parse no_counters rc=2\n"));
        assert!(output.contains("counters_parse reply rc=1\n"));
    }

    #[test]
    fn ct_info_parse_matches_c_codes_and_does_not_require_reply_tuple() {
        let message = ответ_conntrack(7, 22, 25, Some(3));
        assert_eq!(
            r2o_ct_info_parse(&message, 7),
            R2oConntrackInfoParse::Info(R2oConntrackInfo {
                original_packets: 22,
                reply_packets: 25,
                tcp_state: Some(3),
            })
        );
        assert_eq!(
            r2o_ct_info_parse(&ответ_conntrack_без_счётчиков(7), 7),
            R2oConntrackInfoParse::NoCounters
        );
        assert_eq!(r2o_ct_info_parse(&message, 8), R2oConntrackInfoParse::Error);
        assert_eq!(
            r2o_ct_info_parse(&ответ_conntrack_без_кортежа(7, 11, 12), 7),
            R2oConntrackInfoParse::Info(R2oConntrackInfo {
                original_packets: 11,
                reply_packets: 12,
                tcp_state: None,
            })
        );
        assert_eq!(
            r2o_ct_info_parse(&ошибка_conntrack(7, -libc::ENOENT), 7),
            R2oConntrackInfoParse::Reply
        );
        assert_eq!(
            r2o_ct_info_parse(&ошибка_conntrack(7, 0), 7),
            R2oConntrackInfoParse::Error
        );
    }

    #[test]
    fn строит_запрос_по_кортежу_ipv4() {
        let tuple = R2oConntrackTuple {
            family: 4,
            protocol: 6,
            source: [192, 0, 2, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            destination: [198, 51, 100, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            source_port: 50000,
            destination_port: 443,
        };
        let request = encode_get(9, &tuple).unwrap();
        let message = MessageIter::new(&request).next().unwrap();
        assert_eq!(message.kind, 0x0101);
        assert_eq!(message.flags, 1);
        assert_eq!(message.sequence, 9);
        assert_eq!(message.body[0], 2);
        let original = find_attribute(&message.body[4..], CTA_TUPLE_ORIG)
            .unwrap()
            .unwrap();
        let ip = find_attribute(original, CTA_TUPLE_IP).unwrap().unwrap();
        assert_eq!(find_attribute(ip, 1).unwrap().unwrap(), &[192, 0, 2, 10]);
        assert_eq!(find_attribute(ip, 2).unwrap().unwrap(), &[198, 51, 100, 20]);
        let protocol = find_attribute(original, CTA_TUPLE_PROTO).unwrap().unwrap();
        assert_eq!(
            find_attribute(protocol, CTA_PROTO_SRC_PORT)
                .unwrap()
                .unwrap(),
            &50000_u16.to_be_bytes()
        );
        assert_eq!(
            find_attribute(protocol, CTA_PROTO_DST_PORT)
                .unwrap()
                .unwrap(),
            &443_u16.to_be_bytes()
        );
        assert_eq!(CTA_COUNTERS32_PACKETS, 3);
    }

    #[test]
    fn tuple_from_packet_matches_c_flow_tuple() {
        use super::tuple_from_packet;

        // IPv4/TCP: 20 байт IP + 20 байт TCP, порты в первых 4 байтах L4.
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40_u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&[192, 0, 2, 10]);
        packet[16..20].copy_from_slice(&[198, 51, 100, 20]);
        packet[20..22].copy_from_slice(&41_000_u16.to_be_bytes());
        packet[22..24].copy_from_slice(&443_u16.to_be_bytes());
        packet[32] = 5 << 4;

        let tuple = tuple_from_packet(&packet).unwrap();
        assert_eq!(tuple.family, 4);
        assert_eq!(tuple.protocol, 6);
        assert_eq!(&tuple.source[..4], &[192, 0, 2, 10]);
        assert_eq!(&tuple.destination[..4], &[198, 51, 100, 20]);
        assert_eq!(tuple.source_port, 41_000);
        assert_eq!(tuple.destination_port, 443);

        // Rust отвергает фрагмент с ненулевым offset (`fragment & 0x1fff`),
        // как разбор ключа C; MF без offset — не отдельный датапат-пакет.
        let mut first_fragment = packet.clone();
        first_fragment[6] = 0x20;
        assert!(tuple_from_packet(&first_fragment).is_some());
        let mut offset_fragment = packet.clone();
        offset_fragment[7] = 1;
        assert!(tuple_from_packet(&offset_fragment).is_none());

        // Не TCP/UDP — не кортеж conntrack.
        let mut icmp = packet.clone();
        icmp[9] = 1;
        assert!(tuple_from_packet(&icmp).is_none());

        // Обрезанный пакет не даёт портов.
        assert!(tuple_from_packet(&packet[..22]).is_none());
    }

    #[test]
    fn nested_attribute_matches_c_open_close() {
        use super::{CTA_TUPLE_IP, NLA_F_NESTED, push_attribute};
        let mut inner = Vec::new();
        push_attribute(&mut inner, CTA_TUPLE_IP, &[192, 0, 2, 1]);
        assert_eq!(inner.len(), 8);
        let mut nested = Vec::new();
        push_attribute(&mut nested, CTA_TUPLE_IP | NLA_F_NESTED, &inner);
        let length = u16::from_ne_bytes([nested[0], nested[1]]);
        let kind = u16::from_ne_bytes([nested[2], nested[3]]);
        // Вложенное значение собрано из выровненных атрибутов, поэтому
        // C `close_nest` (end-start) и Rust length совпадают.
        assert_eq!(usize::from(length), 4 + inner.len());
        assert_eq!(kind, CTA_TUPLE_IP | NLA_F_NESTED);
        assert_eq!(&nested[4..], &inner[..]);
    }

    #[test]
    fn собирает_сетевые_кортежи_одного_семейства() {
        let client: SocketAddr = "192.0.2.10:50000".parse().unwrap();
        let server: SocketAddr = "198.51.100.20:443".parse().unwrap();
        let tuple = tuple_from_socket_addrs(client, server).unwrap();
        assert_eq!(tuple.family, 4);
        assert_eq!(&tuple.source[..4], &[192, 0, 2, 10]);
        assert_eq!(&tuple.destination[..4], &[198, 51, 100, 20]);
        assert_eq!(tuple.source_port, 50000);
        assert_eq!(tuple.destination_port, 443);
    }

    fn ответ_conntrack(
        sequence: u32,
        original: u64,
        reply: u64,
        tcp_state: Option<u8>,
    ) -> Vec<u8> {
        let mut body = vec![2, 0, 0, 0];
        let mut original_counter = Vec::new();
        атрибут(
            &mut original_counter,
            CTA_COUNTERS_PACKETS,
            &original.to_be_bytes(),
        );
        let mut reply_counter = Vec::new();
        атрибут(
            &mut reply_counter,
            CTA_COUNTERS_PACKETS,
            &reply.to_be_bytes(),
        );
        let bytes = 123456_u64.to_be_bytes();
        атрибут(&mut reply_counter, super::CTA_COUNTERS_BYTES, &bytes);
        атрибут(&mut body, 9 | 0x8000, &original_counter);
        атрибут(&mut body, 10 | 0x8000, &reply_counter);
        let mut reply_ip = Vec::new();
        атрибут(&mut reply_ip, CTA_IP_V4_SRC, &[198, 51, 100, 20]);
        атрибут(&mut reply_ip, CTA_IP_V4_DST, &[203, 0, 113, 9]);
        let mut reply_protocol = Vec::new();
        атрибут(&mut reply_protocol, CTA_PROTO_NUM, &[17]);
        атрибут(
            &mut reply_protocol,
            CTA_PROTO_SRC_PORT,
            &443_u16.to_be_bytes(),
        );
        атрибут(
            &mut reply_protocol,
            CTA_PROTO_DST_PORT,
            &62000_u16.to_be_bytes(),
        );
        let mut reply_tuple = Vec::new();
        атрибут(&mut reply_tuple, CTA_TUPLE_IP | 0x8000, &reply_ip);
        атрибут(&mut reply_tuple, CTA_TUPLE_PROTO | 0x8000, &reply_protocol);
        атрибут(&mut body, CTA_TUPLE_REPLY | 0x8000, &reply_tuple);
        if let Some(tcp_state) = tcp_state {
            let mut tcp = Vec::new();
            атрибут(&mut tcp, 1, &[tcp_state]);
            let mut protocol = Vec::new();
            атрибут(&mut protocol, 1 | 0x8000, &tcp);
            атрибут(&mut body, 4 | 0x8000, &protocol);
        }
        let mut message = vec![0; 16];
        message.extend_from_slice(&body);
        let message_len = message.len() as u32;
        message[..4].copy_from_slice(&message_len.to_ne_bytes());
        message[4..6].copy_from_slice(&0x0100_u16.to_ne_bytes());
        message[8..12].copy_from_slice(&sequence.to_ne_bytes());
        message
    }

    fn ответ_с_повторным_packets(
        sequence: u32,
        original: u64,
        reply: u64,
    ) -> Vec<u8> {
        // C `counter`: PACKETS шириной 4 пропускается, находится следующий
        // PACKETS шириной 8.
        let mut original_counter = Vec::new();
        атрибут(&mut original_counter, CTA_COUNTERS_PACKETS, &[0, 0, 0, 1]);
        атрибут(
            &mut original_counter,
            CTA_COUNTERS_PACKETS,
            &original.to_be_bytes(),
        );
        let mut reply_counter = Vec::new();
        атрибут(
            &mut reply_counter,
            CTA_COUNTERS32_PACKETS,
            &(reply as u32).to_be_bytes(),
        );
        ответ_с_готовыми_счётчиками(
            sequence,
            &original_counter,
            &reply_counter,
        )
    }

    fn ответ_где_packets32_раньше_packets(
        sequence: u32,
        original: u64,
        reply: u64,
    ) -> Vec<u8> {
        // C `counter` возвращает первый подходящий счётчик, поэтому PACKETS32
        // выигрывает у стоящего позже PACKETS.
        let mut original_counter = Vec::new();
        атрибут(
            &mut original_counter,
            CTA_COUNTERS32_PACKETS,
            &(original as u32).to_be_bytes(),
        );
        атрибут(
            &mut original_counter,
            CTA_COUNTERS_PACKETS,
            &999_u64.to_be_bytes(),
        );
        let mut reply_counter = Vec::new();
        атрибут(
            &mut reply_counter,
            CTA_COUNTERS_PACKETS,
            &reply.to_be_bytes(),
        );
        ответ_с_готовыми_счётчиками(
            sequence,
            &original_counter,
            &reply_counter,
        )
    }

    fn ответ_с_готовыми_счётчиками(
        sequence: u32,
        original_counter: &[u8],
        reply_counter: &[u8],
    ) -> Vec<u8> {
        let mut body = vec![2, 0, 0, 0];
        атрибут(&mut body, CTA_COUNTERS_ORIG | 0x8000, original_counter);
        атрибут(&mut body, CTA_COUNTERS_REPLY | 0x8000, reply_counter);
        let mut message = vec![0; 16];
        message.extend_from_slice(&body);
        let message_len = message.len() as u32;
        message[..4].copy_from_slice(&message_len.to_ne_bytes());
        message[4..6].copy_from_slice(&0x0100_u16.to_ne_bytes());
        message[8..12].copy_from_slice(&sequence.to_ne_bytes());
        message
    }

    fn ответ_conntrack_без_кортежа(
        sequence: u32,
        original: u64,
        reply: u64,
    ) -> Vec<u8> {
        let mut body = vec![2, 0, 0, 0];
        let mut original_counter = Vec::new();
        атрибут(
            &mut original_counter,
            CTA_COUNTERS_PACKETS,
            &original.to_be_bytes(),
        );
        let mut reply_counter = Vec::new();
        атрибут(
            &mut reply_counter,
            CTA_COUNTERS_PACKETS,
            &reply.to_be_bytes(),
        );
        атрибут(&mut body, CTA_COUNTERS_ORIG | 0x8000, &original_counter);
        атрибут(&mut body, CTA_COUNTERS_REPLY | 0x8000, &reply_counter);
        let mut message = vec![0; 16];
        message.extend_from_slice(&body);
        let message_len = message.len() as u32;
        message[..4].copy_from_slice(&message_len.to_ne_bytes());
        message[4..6].copy_from_slice(&0x0100_u16.to_ne_bytes());
        message[8..12].copy_from_slice(&sequence.to_ne_bytes());
        message
    }

    fn ошибка_conntrack(sequence: u32, errno: i32) -> Vec<u8> {
        let mut message = vec![0; 20];
        message[..4].copy_from_slice(&20_u32.to_ne_bytes());
        message[4..6].copy_from_slice(&2_u16.to_ne_bytes());
        message[8..12].copy_from_slice(&sequence.to_ne_bytes());
        message[16..20].copy_from_slice(&errno.to_ne_bytes());
        message
    }

    fn ответ_conntrack_без_счётчиков(sequence: u32) -> Vec<u8> {
        let mut body = vec![2, 0, 0, 0];
        let mut reply_ip = Vec::new();
        атрибут(&mut reply_ip, CTA_IP_V4_SRC, &[198, 51, 100, 20]);
        атрибут(&mut reply_ip, CTA_IP_V4_DST, &[203, 0, 113, 9]);
        let mut reply_protocol = Vec::new();
        атрибут(&mut reply_protocol, CTA_PROTO_NUM, &[17]);
        атрибут(
            &mut reply_protocol,
            CTA_PROTO_SRC_PORT,
            &443_u16.to_be_bytes(),
        );
        атрибут(
            &mut reply_protocol,
            CTA_PROTO_DST_PORT,
            &62000_u16.to_be_bytes(),
        );
        let mut reply_tuple = Vec::new();
        атрибут(&mut reply_tuple, CTA_TUPLE_IP | 0x8000, &reply_ip);
        атрибут(&mut reply_tuple, CTA_TUPLE_PROTO | 0x8000, &reply_protocol);
        атрибут(&mut body, CTA_TUPLE_REPLY | 0x8000, &reply_tuple);
        let mut message = vec![0; 16];
        message.extend_from_slice(&body);
        let message_len = message.len() as u32;
        message[..4].copy_from_slice(&message_len.to_ne_bytes());
        message[4..6].copy_from_slice(&0x0100_u16.to_ne_bytes());
        message[8..12].copy_from_slice(&sequence.to_ne_bytes());
        message
    }

    fn ответ_conntrack32(sequence: u32, original: u32, reply: u32) -> Vec<u8> {
        let mut body = vec![2, 0, 0, 0];
        let mut original_counter = Vec::new();
        атрибут(
            &mut original_counter,
            CTA_COUNTERS32_PACKETS,
            &original.to_be_bytes(),
        );
        let mut reply_counter = Vec::new();
        атрибут(
            &mut reply_counter,
            CTA_COUNTERS32_PACKETS,
            &reply.to_be_bytes(),
        );
        атрибут(&mut body, CTA_COUNTERS_ORIG | 0x8000, &original_counter);
        атрибут(&mut body, CTA_COUNTERS_REPLY | 0x8000, &reply_counter);
        let mut reply_ip = Vec::new();
        атрибут(&mut reply_ip, CTA_IP_V4_SRC, &[198, 51, 100, 20]);
        атрибут(&mut reply_ip, CTA_IP_V4_DST, &[203, 0, 113, 9]);
        let mut reply_protocol = Vec::new();
        атрибут(&mut reply_protocol, CTA_PROTO_NUM, &[17]);
        атрибут(
            &mut reply_protocol,
            CTA_PROTO_SRC_PORT,
            &443_u16.to_be_bytes(),
        );
        атрибут(
            &mut reply_protocol,
            CTA_PROTO_DST_PORT,
            &62000_u16.to_be_bytes(),
        );
        let mut reply_tuple = Vec::new();
        атрибут(&mut reply_tuple, CTA_TUPLE_IP | 0x8000, &reply_ip);
        атрибут(&mut reply_tuple, CTA_TUPLE_PROTO | 0x8000, &reply_protocol);
        атрибут(&mut body, CTA_TUPLE_REPLY | 0x8000, &reply_tuple);
        let mut message = vec![0; 16];
        message.extend_from_slice(&body);
        let message_len = message.len() as u32;
        message[..4].copy_from_slice(&message_len.to_ne_bytes());
        message[4..6].copy_from_slice(&0x0100_u16.to_ne_bytes());
        message[8..12].copy_from_slice(&sequence.to_ne_bytes());
        message
    }

    fn атрибут(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
        let length = 4 + value.len();
        out.extend_from_slice(&(length as u16).to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(value);
        while out.len() % 4 != 0 {
            out.push(0);
        }
    }
    #[test]
    fn tcp_sample_parses_bytes_flags_and_ipv6_tuple() {
        let tuple = super::r2o_conntrack_tuple_from_socket_addrs(
            "[2001:db8::1]:50000".parse().unwrap(),
            "[2001:db8::2]:443".parse().unwrap(),
            6,
        )
        .unwrap();
        assert_eq!(tuple.family, 6);
        assert_eq!(tuple.destination[15], 2);
        let mut original_counter = Vec::new();
        атрибут(
            &mut original_counter,
            CTA_COUNTERS_PACKETS,
            &10_u64.to_be_bytes(),
        );
        атрибут(
            &mut original_counter,
            super::CTA_COUNTERS_BYTES,
            &4096_u64.to_be_bytes(),
        );
        let mut reply_counter = Vec::new();
        атрибут(
            &mut reply_counter,
            CTA_COUNTERS32_PACKETS,
            &5_u32.to_be_bytes(),
        );
        атрибут(
            &mut reply_counter,
            super::CTA_COUNTERS32_BYTES,
            &2048_u32.to_be_bytes(),
        );
        let mut tcp = Vec::new();
        атрибут(&mut tcp, super::CTA_PROTOINFO_TCP_STATE, &[3]);
        атрибут(&mut tcp, super::CTA_PROTOINFO_TCP_FLAGS_ORIGINAL, &[0x01]);
        атрибут(&mut tcp, super::CTA_PROTOINFO_TCP_FLAGS_REPLY, &[0x04]);
        let mut protoinfo = Vec::new();
        атрибут(&mut protoinfo, super::CTA_PROTOINFO_TCP, &tcp);
        let mut body = vec![2, 0, 0, 0];
        атрибут(
            &mut body,
            super::CTA_COUNTERS_ORIG | 0x8000,
            &original_counter,
        );
        атрибут(
            &mut body,
            super::CTA_COUNTERS_REPLY | 0x8000,
            &reply_counter,
        );
        атрибут(&mut body, super::CTA_PROTOINFO | 0x8000, &protoinfo);
        let mut reply_ip = Vec::new();
        атрибут(&mut reply_ip, CTA_IP_V4_SRC, &[198, 51, 100, 20]);
        атрибут(&mut reply_ip, CTA_IP_V4_DST, &[203, 0, 113, 9]);
        let mut reply_protocol = Vec::new();
        атрибут(&mut reply_protocol, CTA_PROTO_NUM, &[6]);
        атрибут(
            &mut reply_protocol,
            CTA_PROTO_SRC_PORT,
            &443_u16.to_be_bytes(),
        );
        атрибут(
            &mut reply_protocol,
            CTA_PROTO_DST_PORT,
            &50000_u16.to_be_bytes(),
        );
        let mut reply_tuple = Vec::new();
        атрибут(&mut reply_tuple, CTA_TUPLE_IP | 0x8000, &reply_ip);
        атрибут(&mut reply_tuple, CTA_TUPLE_PROTO | 0x8000, &reply_protocol);
        атрибут(&mut body, CTA_TUPLE_REPLY | 0x8000, &reply_tuple);
        let mut message = vec![0; 16];
        message.extend_from_slice(&body);
        let len = message.len() as u32;
        message[..4].copy_from_slice(&len.to_ne_bytes());
        message[4..6].copy_from_slice(&0x0100_u16.to_ne_bytes());
        message[8..12].copy_from_slice(&7_u32.to_ne_bytes());
        let entry = decode_entry(&message, 7).unwrap();
        assert_eq!(entry.original_bytes, Some(4096));
        assert_eq!(entry.reply_bytes, Some(2048));
        assert_eq!(entry.tcp_flags_original, Some(0x01));
        assert_eq!(entry.tcp_flags_reply, Some(0x04));
        let sample = super::R2oConntrackTcpSample {
            id: entry.id,
            counters: entry.info.is_some(),
            original_packets: entry.info.unwrap().original_packets,
            original_bytes: entry.original_bytes,
            reply_packets: entry.info.unwrap().reply_packets,
            reply_bytes: entry.reply_bytes,
            tcp_state: entry.info.unwrap().tcp_state,
            original_flags: entry.tcp_flags_original,
            reply_flags: entry.tcp_flags_reply,
        };
        assert!(sample.is_established());
        assert!(sample.client_finished() && !sample.client_reset());
        assert!(sample.server_finished());
        assert_eq!(sample.original_bytes, Some(4096));
    }
}
