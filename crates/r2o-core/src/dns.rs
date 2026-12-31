//! Построение DNS A-запросов и ограниченная проверка ответов.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MAX_ANSWERS: usize = 32;
const MAX_ADDRESSES: usize = 8;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DnsProvider {
    WebShift,
    AstraCat,
    Mafioznik,
}

impl DnsProvider {
    pub const fn name(self) -> &'static str {
        match self {
            Self::WebShift => "WebShift",
            Self::AstraCat => "AstraCat",
            Self::Mafioznik => "Mafioznik",
        }
    }

    pub const fn hostname(self) -> &'static str {
        match self {
            Self::WebShift => "dns.webshiftvpn.ru",
            Self::AstraCat => "dns.astracat.ru",
            Self::Mafioznik => "dns.mafioznik.xyz",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DnsResolver {
    pub provider: DnsProvider,
    pub address: Ipv4Addr,
}

pub const DNS_RESOLVERS: [DnsResolver; 9] = [
    DnsResolver {
        provider: DnsProvider::WebShift,
        address: Ipv4Addr::new(79, 174, 90, 44),
    },
    DnsResolver {
        provider: DnsProvider::WebShift,
        address: Ipv4Addr::new(31, 31, 207, 68),
    },
    DnsResolver {
        provider: DnsProvider::AstraCat,
        address: Ipv4Addr::new(176, 125, 254, 77),
    },
    DnsResolver {
        provider: DnsProvider::AstraCat,
        address: Ipv4Addr::new(108, 165, 164, 224),
    },
    DnsResolver {
        provider: DnsProvider::AstraCat,
        address: Ipv4Addr::new(108, 165, 164, 201),
    },
    DnsResolver {
        provider: DnsProvider::AstraCat,
        address: Ipv4Addr::new(135, 106, 217, 200),
    },
    DnsResolver {
        provider: DnsProvider::AstraCat,
        address: Ipv4Addr::new(87, 120, 165, 90),
    },
    DnsResolver {
        provider: DnsProvider::AstraCat,
        address: Ipv4Addr::new(185, 139, 69, 24),
    },
    DnsResolver {
        provider: DnsProvider::Mafioznik,
        address: Ipv4Addr::new(103, 27, 157, 38),
    },
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DnsError {
    InvalidQuery,
    Mismatch,
    Malformed,
    NameNotFound,
}

#[derive(Debug)]
enum RecordData {
    Address(IpAddr),
    Cname(String),
}

#[derive(Debug)]
struct Record {
    owner: String,
    data: RecordData,
    ttl: u32,
}

/// Извлекает имя из полного обычного DNS-вопроса для пассивного наблюдения.
pub fn observed_meta_question(wire: &[u8]) -> Option<String> {
    let (host, kind, _) = observed_question(wire)?;
    (matches!(kind, 1 | 28 | 65) && crate::meta::product(&host).is_some()).then_some(host)
}

/// Разбирает полный вопрос A/AAAA и ограничивает исходный пакет заголовком и вопросом.
/// Дополнительные записи запроса (например EDNS) не участвуют в проверке ответного вопроса.
pub fn observed_address_question(wire: &[u8]) -> Option<(String, &[u8])> {
    let (host, kind, end) = observed_question(wire)?;
    matches!(kind, 1 | 28).then_some((host, &wire[..end]))
}

fn observed_question(wire: &[u8]) -> Option<(String, u16, usize)> {
    if wire.len() > 4096 || wire.get(2)? & 0xf8 != 0 || read_u16(wire, 4).ok()? != 1 {
        return None;
    }
    let mut offset = 12;
    let host = read_name(wire, &mut offset).ok()?;
    let kind = read_u16(wire, offset).ok()?;
    if read_u16(wire, offset + 2).ok()? != 1 {
        return None;
    }
    Some((host, kind, offset + 4))
}

pub fn build_a_query(id: u16, name: &str) -> Result<Vec<u8>, DnsError> {
    build_address_query(id, name, 1)
}

pub fn build_address_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, DnsError> {
    if name.is_empty() || name.len() > 253 || !matches!(qtype, 1 | 28) {
        return Err(DnsError::InvalidQuery);
    }
    let mut query = Vec::with_capacity(12 + name.len() + 6);
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&[0x01, 0x00]);
    query.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return Err(DnsError::InvalidQuery);
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&qtype.to_be_bytes());
    query.extend_from_slice(&[0, 1]);
    Ok(query)
}

pub fn parse_a_reply(message: &[u8], query: &[u8], qname: &str) -> Result<Vec<Ipv4Addr>, DnsError> {
    Ok(parse_address_reply(message, query, qname)?
        .into_iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        })
        .collect())
}

pub fn parse_address_reply(
    message: &[u8],
    query: &[u8],
    qname: &str,
) -> Result<Vec<IpAddr>, DnsError> {
    Ok(parse_address_reply_with_aliases(message, query, qname)?.addresses)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct AddressReply {
    pub addresses: Vec<IpAddr>,
    /// Цели CNAME по порядку, без исходного имени из вопроса.
    pub aliases: Vec<String>,
}

pub fn parse_address_reply_with_aliases(
    message: &[u8],
    query: &[u8],
    qname: &str,
) -> Result<AddressReply, DnsError> {
    let parsed = parse_address_reply_ttl(message, query, qname)?;
    Ok(AddressReply {
        addresses: parsed
            .addresses
            .into_iter()
            .map(|(address, _)| address)
            .collect(),
        aliases: parsed.aliases.into_iter().map(|(alias, _)| alias).collect(),
    })
}

/// Раздельные сроки актуальности CNAME-цепочки и конечных A/AAAA-записей.
/// Проверка всей цепочки (циклы, неоднозначности, разрывы и лишние записи)
/// выполняется при разборе, как и раньше.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct AddressReplyTtl {
    /// Конечные адреса и TTL именно их записей (без минимума по CNAME).
    pub addresses: Vec<(IpAddr, u32)>,
    /// Цели CNAME по порядку и TTL соответствующей записи.
    pub aliases: Vec<(String, u32)>,
}

impl AddressReplyTtl {
    /// Минимальный TTL цепочки CNAME; `None` для прямого ответа без алиасов.
    pub fn cname_ttl(&self) -> Option<u32> {
        self.aliases.iter().map(|(_, ttl)| *ttl).min()
    }
}

/// Версия с раздельными TTL: адреса несут TTL конечной записи, алиасы —
/// собственный TTL. Потребитель сам выбирает минимум для срока отображения.
pub fn parse_address_reply_with_chain_ttl(
    message: &[u8],
    query: &[u8],
    qname: &str,
) -> Result<AddressReplyTtl, DnsError> {
    parse_address_reply_ttl(message, query, qname)
}

/// Возвращает адреса из проверенного ответа и оставшиеся TTL в секундах.
/// Для алиасов учитывается минимальный TTL во всей цепочке CNAME.
pub fn parse_address_reply_with_ttl(
    message: &[u8],
    query: &[u8],
    qname: &str,
) -> Result<Vec<(IpAddr, u32)>, DnsError> {
    let parsed = parse_address_reply_ttl(message, query, qname)?;
    let chain_ttl = parsed.cname_ttl().unwrap_or(u32::MAX);
    Ok(parsed
        .addresses
        .into_iter()
        .map(|(address, ttl)| (address, ttl.min(chain_ttl)))
        .collect())
}

fn parse_address_reply_ttl(
    message: &[u8],
    query: &[u8],
    qname: &str,
) -> Result<AddressReplyTtl, DnsError> {
    if query.len() < 17 || message.len() < query.len() {
        return Err(DnsError::Malformed);
    }
    if message[..2] != query[..2]
        || message[2] & 0x80 == 0
        || message[2] & 0x78 != 0
        || message[2] & 0x02 != 0
        || read_u16(message, 4)? != 1
        || message[12..query.len()] != query[12..]
    {
        return Err(DnsError::Mismatch);
    }

    let qtype = read_u16(query, query.len() - 4)?;
    if !matches!(qtype, 1 | 28) {
        return Err(DnsError::InvalidQuery);
    }
    let mut query_name_offset = 12;
    let origin = read_name(query, &mut query_name_offset)?;
    if !origin.eq_ignore_ascii_case(qname) || query_name_offset + 4 != query.len() {
        return Err(DnsError::InvalidQuery);
    }
    match message[3] & 0x0f {
        0 => {}
        3 => return Err(DnsError::NameNotFound),
        _ => return Err(DnsError::Mismatch),
    }
    let answer_count = usize::from(read_u16(message, 6)?);
    if answer_count > MAX_ANSWERS {
        return Err(DnsError::Malformed);
    }
    let mut offset = query.len();
    let mut records = Vec::with_capacity(answer_count);
    for _ in 0..answer_count {
        let owner = read_name(message, &mut offset)?;
        let rr_header = message
            .get(offset..offset.checked_add(10).ok_or(DnsError::Malformed)?)
            .ok_or(DnsError::Malformed)?;
        let kind = u16::from_be_bytes([rr_header[0], rr_header[1]]);
        let class = u16::from_be_bytes([rr_header[2], rr_header[3]]);
        let ttl = u32::from_be_bytes([rr_header[4], rr_header[5], rr_header[6], rr_header[7]]);
        let data_len = usize::from(u16::from_be_bytes([rr_header[8], rr_header[9]]));
        offset += 10;
        let data_end = offset.checked_add(data_len).ok_or(DnsError::Malformed)?;
        let data = message.get(offset..data_end).ok_or(DnsError::Malformed)?;
        if class == 1 {
            match (kind, data_len) {
                (1, 4) if qtype == 1 => records.push(Record {
                    owner,
                    ttl,
                    data: RecordData::Address(
                        Ipv4Addr::new(data[0], data[1], data[2], data[3]).into(),
                    ),
                }),
                (28, 16) if qtype == 28 => records.push(Record {
                    owner,
                    ttl,
                    data: RecordData::Address(
                        Ipv6Addr::from(
                            <[u8; 16]>::try_from(data).map_err(|_| DnsError::Malformed)?,
                        )
                        .into(),
                    ),
                }),
                (5, _) => {
                    let mut name_offset = offset;
                    let target = read_name(message, &mut name_offset)?;
                    if name_offset != data_end {
                        return Err(DnsError::Malformed);
                    }
                    records.push(Record {
                        owner,
                        ttl,
                        data: RecordData::Cname(target),
                    });
                }
                _ => {}
            }
        }
        offset = data_end;
    }

    let mut result = AddressReplyTtl::default();
    let mut current = origin.as_str();
    loop {
        let mut cname = None;
        let mut cname_ttl = u32::MAX;
        for record in &records {
            if record.owner != current {
                continue;
            }
            match &record.data {
                RecordData::Address(address) => {
                    if let Some((_, known)) = result
                        .addresses
                        .iter_mut()
                        .find(|(known, _)| known == address)
                    {
                        *known = (*known).min(record.ttl);
                    } else if result.addresses.len() < MAX_ADDRESSES {
                        result.addresses.push((*address, record.ttl));
                    }
                }
                RecordData::Cname(target) => {
                    if cname.is_some_and(|known| known != target) {
                        return Err(DnsError::Malformed);
                    }
                    cname = Some(target);
                    cname_ttl = cname_ttl.min(record.ttl);
                }
            }
        }
        let Some(target) = cname else {
            break;
        };
        if !result.addresses.is_empty()
            || *target == origin
            || result.aliases.iter().any(|(known, _)| known == target)
            || result.aliases.len() == 8
        {
            return Err(DnsError::Malformed);
        }
        result.aliases.push((target.clone(), cname_ttl));
        current = target;
    }
    Ok(result)
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, DnsError> {
    let end = offset.checked_add(2).ok_or(DnsError::Malformed)?;
    let value = bytes.get(offset..end).ok_or(DnsError::Malformed)?;
    Ok(u16::from_be_bytes([value[0], value[1]]))
}

fn read_name(message: &[u8], offset: &mut usize) -> Result<String, DnsError> {
    let mut position = *offset;
    let mut jumped = false;
    let mut hops = 0;
    let mut name = String::with_capacity(64);
    // Завершающий нулевой байт входит в предел DNS-имени 255 октетов.
    let mut wire_len = 1_usize;
    let mut label_count = 0_usize;
    loop {
        let byte = *message.get(position).ok_or(DnsError::Malformed)?;
        if byte == 0 {
            if !jumped {
                *offset = position + 1;
            }
            break;
        }
        if byte & 0xc0 == 0xc0 {
            let second = *message.get(position + 1).ok_or(DnsError::Malformed)?;
            let target = (usize::from(byte & 0x3f) << 8) | usize::from(second);
            if target >= position || target >= message.len() || hops >= 16 {
                return Err(DnsError::Malformed);
            }
            if !jumped {
                *offset = position + 2;
                jumped = true;
            }
            position = target;
            hops += 1;
            continue;
        }
        if byte & 0xc0 != 0 || byte > 63 {
            return Err(DnsError::Malformed);
        }
        let label_len = usize::from(byte);
        let label_end = position
            .checked_add(1 + label_len)
            .ok_or(DnsError::Malformed)?;
        let label = message
            .get(position + 1..label_end)
            .ok_or(DnsError::Malformed)?;
        wire_len = wire_len
            .checked_add(label_len + 1)
            .ok_or(DnsError::Malformed)?;
        if wire_len > 255 {
            return Err(DnsError::Malformed);
        }
        let label = std::str::from_utf8(label).map_err(|_| DnsError::Malformed)?;
        if label.contains('.') {
            return Err(DnsError::Malformed);
        }
        if label_count > 0 {
            name.push('.');
        }
        let label_start = name.len();
        name.push_str(label);
        name[label_start..].make_ascii_lowercase();
        label_count += 1;
        position = label_end;
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name_wire(name: &str) -> Vec<u8> {
        let query = build_a_query(0, name).unwrap();
        query[12..query.len() - 4].to_vec()
    }

    fn answer(query: &[u8], records: &[(&str, u16, Vec<u8>)]) -> Vec<u8> {
        let mut wire = query.to_vec();
        wire[2] = 0x81;
        wire[3] = 0x80;
        wire[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
        for (owner, kind, value) in records {
            wire.extend(name_wire(owner));
            wire.extend_from_slice(&kind.to_be_bytes());
            wire.extend_from_slice(&[0, 1, 0, 0, 0, 30]);
            wire.extend_from_slice(&(value.len() as u16).to_be_bytes());
            wire.extend_from_slice(value);
        }
        wire
    }

    #[test]
    fn read_name_сохраняет_utf8_и_нижний_регистр_ascii() {
        let mut wire = vec![3];
        wire.extend_from_slice(b"WWW");
        let utf8 = "тест".as_bytes();
        wire.push(utf8.len() as u8);
        wire.extend_from_slice(utf8);
        wire.push(0);
        let mut offset = 0;
        assert_eq!(read_name(&wire, &mut offset).unwrap(), "www.тест");
        assert_eq!(offset, wire.len());

        let pointer_offset = wire.len();
        wire.extend_from_slice(&[0xc0, 0]);
        let mut offset = pointer_offset;
        assert_eq!(read_name(&wire, &mut offset).unwrap(), "www.тест");
        assert_eq!(offset, wire.len());
    }

    #[test]
    fn read_name_проверяет_предел_длины_dns() {
        fn name_wire_bytes(labels: &[&[u8]]) -> Vec<u8> {
            let mut wire = Vec::new();
            for label in labels {
                wire.push(label.len() as u8);
                wire.extend_from_slice(label);
            }
            wire.push(0);
            wire
        }
        let max_label = vec![b'A'; 63];
        let label_255 = vec![b'B'; 61];
        let valid = name_wire_bytes(&[&max_label, &max_label, &max_label, &label_255]);
        assert_eq!(valid.len(), 255);
        let mut offset = 0;
        let name = read_name(&valid, &mut offset).unwrap();
        assert_eq!(name.len(), 253);
        assert_eq!(offset, valid.len());
        assert!(name.bytes().all(|byte| !byte.is_ascii_uppercase()));

        let label_256 = vec![b'C'; 62];
        let too_long_256 = name_wire_bytes(&[&max_label, &max_label, &max_label, &label_256]);
        assert_eq!(too_long_256.len(), 256);
        let mut offset = 0;
        assert_eq!(
            read_name(&too_long_256, &mut offset),
            Err(DnsError::Malformed)
        );

        let too_long_257 = name_wire_bytes(&[&max_label, &max_label, &max_label, &max_label]);
        assert_eq!(too_long_257.len(), 257);
        let mut offset = 0;
        assert_eq!(
            read_name(&too_long_257, &mut offset),
            Err(DnsError::Malformed)
        );

        // Сжатое имя считает длину развёрнутого имени вместе с завершающим нулём.
        for (target, accepted) in [
            (&valid, true),
            (&too_long_256, false),
            (&too_long_257, false),
        ] {
            let mut message = target.clone();
            let pointer_offset = message.len();
            message.extend_from_slice(&[0xc0, 0]);
            let mut offset = pointer_offset;
            let result = read_name(&message, &mut offset);
            if accepted {
                let name = result.unwrap();
                assert_eq!(name.len(), 253);
                assert_eq!(offset, message.len());
            } else {
                assert_eq!(result, Err(DnsError::Malformed));
            }
        }

        let too_long_label = vec![b'a'; 64];
        let invalid = name_wire_bytes(&[&too_long_label]);
        let mut offset = 0;
        assert_eq!(read_name(&invalid, &mut offset), Err(DnsError::Malformed));
    }

    #[test]
    fn сохраняет_цепочку_cname_из_запросов_a_и_aaaa() {
        let origin = "service.example";
        let first = "first.edge.example";
        let second = "second.edge.example";
        for ip in ["192.0.2.1", "2001:db8::1"] {
            let ip = ip.parse::<IpAddr>().unwrap();
            let (kind, raw) = match ip {
                IpAddr::V4(ip) => (1, ip.octets().to_vec()),
                IpAddr::V6(ip) => (28, ip.octets().to_vec()),
            };
            let query = build_address_query(19, origin, kind).unwrap();
            let wire = answer(
                &query,
                &[
                    (second, kind, raw.clone()),
                    ("unrelated.example", 5, name_wire("not-an-alias.example")),
                    ("unrelated.example", kind, raw),
                    (first, 5, name_wire(second)),
                    (origin, 5, name_wire(first)),
                ],
            );
            assert_eq!(
                parse_address_reply_with_aliases(&wire, &query, origin),
                Ok(AddressReply {
                    addresses: vec![ip],
                    aliases: vec![first.into(), second.into()],
                })
            );
            assert_eq!(parse_address_reply(&wire, &query, origin), Ok(vec![ip]));
        }
    }

    #[test]
    fn не_учитывает_циклические_и_неоднозначные_связи_cname() {
        let origin = "service.example";
        let target = "edge.example";
        let query = build_a_query(19, origin).unwrap();
        for records in [
            vec![
                (origin, 5, name_wire(target)),
                (target, 5, name_wire(origin)),
            ],
            vec![
                (origin, 5, name_wire(target)),
                (origin, 5, name_wire("other.example")),
            ],
            vec![
                (origin, 5, name_wire(target)),
                (origin, 1, vec![192, 0, 2, 1]),
            ],
        ] {
            assert_eq!(
                parse_address_reply_with_aliases(&answer(&query, &records), &query, origin),
                Err(DnsError::Malformed)
            );
        }
    }
    #[test]
    fn cname_and_final_address_ttls_are_separate_with_full_chain_check() {
        let origin = "service.example";
        let first = "first.edge.example";
        let target = "final.edge.example";
        let query = build_a_query(23, origin).unwrap();
        let ip = "192.0.2.55".parse::<IpAddr>().unwrap();
        let IpAddr::V4(v4) = ip else { unreachable!() };
        let records: [(&str, u16, Vec<u8>, u32); 3] = [
            (origin, 5, name_wire(first), 30_u32),
            (first, 5, name_wire(target), 20_u32),
            (target, 1, v4.octets().to_vec(), 120_u32),
        ];
        let mut wire = query.to_vec();
        wire[2] = 0x81;
        wire[3] = 0x80;
        wire[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
        for (owner, kind, value, ttl) in &records {
            wire.extend(name_wire(owner));
            wire.extend_from_slice(&kind.to_be_bytes());
            wire.extend_from_slice(&[0, 1]);
            wire.extend_from_slice(&ttl.to_be_bytes());
            wire.extend_from_slice(&(value.len() as u16).to_be_bytes());
            wire.extend_from_slice(value);
        }
        let parsed = parse_address_reply_with_chain_ttl(&wire, &query, origin).unwrap();
        assert_eq!(parsed.addresses, vec![(ip, 120)]);
        assert_eq!(
            parsed.aliases,
            vec![(first.to_string(), 30), (target.to_string(), 20)]
        );
        assert_eq!(parsed.cname_ttl(), Some(20));
        assert_eq!(
            parse_address_reply_with_ttl(&wire, &query, origin).unwrap(),
            vec![(ip, 20)],
            "старый API сохраняет минимум по всей цепочке"
        );

        // Разрыв цепочки и цикл по-прежнему отклоняются целиком.
        let broken: [(&str, u16, Vec<u8>, u32); 2] = [
            (origin, 5, name_wire(first), 30_u32),
            (first, 5, name_wire(target), 20_u32),
        ];
        let mut broken_wire = query.to_vec();
        broken_wire[2] = 0x81;
        broken_wire[3] = 0x80;
        broken_wire[6..8].copy_from_slice(&(broken.len() as u16).to_be_bytes());
        for (owner, kind, value, ttl) in &broken {
            broken_wire.extend(name_wire(owner));
            broken_wire.extend_from_slice(&kind.to_be_bytes());
            broken_wire.extend_from_slice(&[0, 1]);
            broken_wire.extend_from_slice(&ttl.to_be_bytes());
            broken_wire.extend_from_slice(&(value.len() as u16).to_be_bytes());
            broken_wire.extend_from_slice(value);
        }
        let broken_parsed =
            parse_address_reply_with_chain_ttl(&broken_wire, &query, origin).unwrap();
        assert!(broken_parsed.addresses.is_empty());
        assert_eq!(broken_parsed.cname_ttl(), Some(20));
    }
}
