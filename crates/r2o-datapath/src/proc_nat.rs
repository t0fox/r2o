//! Кортежи, NAT и счётчики из текстовой таблицы conntrack.

use crate::conntrack::{R2oConntrackInfo, R2oConntrackNatSource, R2oConntrackTuple};
use memchr::memchr;
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::net::Ipv6Addr;
use std::path::Path;
use std::time::{Duration, Instant};

pub const PROC_CONNTRACK_PATH: &str = "/proc/net/nf_conntrack";
const MAX_LINE_BYTES: usize = 4096;
const MAX_TABLE_BYTES: usize = 4 * 1024 * 1024;
const MAX_TABLE_TIME: Duration = Duration::from_millis(12);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oProcNatLookup {
    TableMissing,
    Unavailable,
    Incomplete,
    Missing,
    Ambiguous,
    Found(R2oConntrackNatSource),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oProcEntry {
    pub reply: R2oConntrackTuple,
    pub zones: [Option<u16>; 3],
    pub info: Option<R2oConntrackInfo>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oProcMatch {
    TableMissing,
    Unavailable,
    Incomplete,
    Missing,
    Ambiguous,
    Found(R2oProcEntry),
}

pub struct R2oProcSnapshot {
    entries: HashMap<R2oConntrackTuple, R2oProcMatch>,
    table_error: Option<R2oProcMatch>,
}

enum Matches<'a> {
    Batch(&'a mut HashMap<R2oConntrackTuple, R2oProcMatch>),
    Single(&'a R2oConntrackTuple, &'a mut R2oProcMatch),
}

impl Matches<'_> {
    fn get_mut(&mut self, tuple: &R2oConntrackTuple) -> Option<&mut R2oProcMatch> {
        match self {
            Self::Batch(entries) => entries.get_mut(tuple),
            Self::Single(target, result) => (*target == tuple).then_some(&mut **result),
        }
    }
}

impl R2oProcSnapshot {
    pub fn read(path: &Path, tuples: impl IntoIterator<Item = R2oConntrackTuple>) -> Self {
        Self::read_with_limits(path, tuples, MAX_TABLE_BYTES, Some(MAX_TABLE_TIME))
    }

    fn read_with_limits(
        path: &Path,
        tuples: impl IntoIterator<Item = R2oConntrackTuple>,
        byte_limit: usize,
        time_limit: Option<Duration>,
    ) -> Self {
        let entries = tuples
            .into_iter()
            .map(|tuple| (tuple, R2oProcMatch::Missing))
            .collect::<HashMap<_, _>>();
        if entries.is_empty() {
            return Self {
                entries,
                table_error: None,
            };
        }
        let file = match open_table(path) {
            Ok(file) => file,
            Err(error) => {
                return Self {
                    entries,
                    table_error: Some(error),
                };
            }
        };
        Self::scan(
            BufReader::new(file),
            entries,
            byte_limit,
            time_limit.map(|duration| Instant::now() + duration),
        )
    }

    fn scan(
        reader: impl BufRead,
        mut entries: HashMap<R2oConntrackTuple, R2oProcMatch>,
        byte_limit: usize,
        deadline: Option<Instant>,
    ) -> Self {
        let table_error = scan_lines(reader, Matches::Batch(&mut entries), byte_limit, deadline);
        Self {
            entries,
            table_error,
        }
    }

    pub fn get(&self, tuple: &R2oConntrackTuple) -> R2oProcMatch {
        self.table_error
            .or_else(|| self.entries.get(tuple).copied())
            .unwrap_or(R2oProcMatch::Missing)
    }
}

fn open_table(path: &Path) -> Result<File, R2oProcMatch> {
    File::open(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            R2oProcMatch::TableMissing
        } else {
            R2oProcMatch::Unavailable
        }
    })
}

fn scan_lines(
    mut reader: impl BufRead,
    mut entries: Matches<'_>,
    byte_limit: usize,
    deadline: Option<Instant>,
) -> Option<R2oProcMatch> {
    let mut partial = Vec::new();
    let mut remaining = byte_limit;
    loop {
        if deadline.is_some_and(|time| Instant::now() >= time) {
            return Some(R2oProcMatch::Incomplete);
        }
        let buffer = match reader.fill_buf() {
            Ok(buffer) => buffer,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Some(R2oProcMatch::Incomplete),
        };
        let limit = remaining.min(MAX_LINE_BYTES) + 1;
        let peek = &buffer[..buffer.len().min(limit)];
        let (line, consume) = match memchr(b'\n', peek) {
            Some(end) => (&peek[..=end], end + 1),
            None if peek.is_empty() => (&[][..], 0),
            None => {
                // Только строку на границе буфера собираем в отдельный буфер.
                partial.clear();
                if reader
                    .by_ref()
                    .take(limit as u64)
                    .read_until(b'\n', &mut partial)
                    .is_err()
                {
                    return Some(R2oProcMatch::Incomplete);
                }
                (partial.as_slice(), 0)
            }
        };
        if deadline.is_some_and(|time| Instant::now() >= time) {
            return Some(R2oProcMatch::Incomplete);
        }
        if line.is_empty() {
            return None;
        }
        if line.len() > remaining
            || line.len() > MAX_LINE_BYTES
            || line.last() != Some(&b'\n')
            || visit_line(line, &mut entries).is_err()
        {
            return Some(R2oProcMatch::Incomplete);
        }
        remaining -= line.len();
        reader.consume(consume);
    }
}

pub fn lookup(path: &Path, tuple: &R2oConntrackTuple) -> R2oProcNatLookup {
    // NAT подтверждает уникальность по всей таблице. Бюджет применяется к периодическому наблюдению.
    let found = match open_table(path) {
        Ok(file) => {
            let mut found = R2oProcMatch::Missing;
            scan_lines(
                BufReader::new(file),
                Matches::Single(tuple, &mut found),
                usize::MAX,
                None,
            )
            .unwrap_or(found)
        }
        Err(error) => error,
    };
    match found {
        R2oProcMatch::TableMissing => R2oProcNatLookup::TableMissing,
        R2oProcMatch::Unavailable => R2oProcNatLookup::Unavailable,
        R2oProcMatch::Incomplete => R2oProcNatLookup::Incomplete,
        R2oProcMatch::Missing => R2oProcNatLookup::Missing,
        R2oProcMatch::Ambiguous => R2oProcNatLookup::Ambiguous,
        R2oProcMatch::Found(entry) => R2oProcNatLookup::Found(R2oConntrackNatSource {
            family: entry.reply.family,
            address: entry.reply.destination,
            port: entry.reply.destination_port,
        }),
    }
}

fn visit_line(line: &[u8], entries: &mut Matches<'_>) -> Result<(), ()> {
    let mut fields = line
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|field| !field.is_empty());
    let family = match fields.next() {
        Some(b"ipv4") => 4,
        Some(b"ipv6") => 6,
        _ => return Ok(()),
    };
    let family_id = fields.next();
    let protocol = match fields.next() {
        Some(b"tcp") => 6,
        Some(b"udp") => 17,
        _ => return Ok(()),
    };
    if family_id
        != Some(if family == 4 {
            b"2".as_slice()
        } else {
            b"10".as_slice()
        })
        || decimal(fields.next().ok_or(())?) != Some(protocol)
    {
        return Err(());
    }

    let mut tcp_state = None;
    let original_source = fields
        .find(|field| {
            if field.starts_with(b"src=") {
                return true;
            }
            if protocol == 6 {
                tcp_state = tcp_state.or_else(|| parse_tcp_state(field));
            }
            false
        })
        .ok_or(())?;
    let original = parse_tuple(original_source, &mut fields, family, protocol).ok_or(())?;
    let Some(slot) = entries.get_mut(&original) else {
        return Ok(());
    };
    let row = parse_reply(fields, family, protocol, tcp_state);
    *slot = match (*slot, row) {
        (R2oProcMatch::Incomplete, _) | (_, None) => R2oProcMatch::Incomplete,
        (R2oProcMatch::Missing, Some(row)) => R2oProcMatch::Found(row),
        // Даже одинаковые кортежи и счётчики могут относиться к разным записям ядра.
        (_, Some(_)) => R2oProcMatch::Ambiguous,
    };
    Ok(())
}

fn parse_reply<'a>(
    mut fields: impl Iterator<Item = &'a [u8]>,
    family: u8,
    protocol: u8,
    tcp_state: Option<u8>,
) -> Option<R2oProcEntry> {
    let mut zones = [None; 3];
    let mut direction = 0;
    let mut counts = [None; 2];
    let mut bytes = [None; 2];
    let mut reply = None;
    while let Some(field) = fields.next() {
        if field.starts_with(b"src=") {
            if direction == 1 {
                return None;
            }
            reply = Some(parse_tuple(field, &mut fields, family, protocol)?);
            direction = 1;
            continue;
        }

        let zone_field = field
            .strip_prefix(b"zone=")
            .map(|value| (2, value))
            .or_else(|| field.strip_prefix(b"zone-orig=").map(|value| (0, value)))
            .or_else(|| field.strip_prefix(b"zone-reply=").map(|value| (1, value)));
        if let Some((index, value)) = zone_field {
            if zones[index].replace(decimal(value)?).is_some() {
                return None;
            }
        } else if let Some(value) = field.strip_prefix(b"packets=") {
            if counts[direction].replace(decimal(value)?).is_some() {
                return None;
            }
        } else if let Some(value) = field.strip_prefix(b"bytes=") {
            if bytes[direction].replace(decimal::<u64>(value)?).is_some() {
                return None;
            }
        }
    }

    let info = match (counts, bytes) {
        ([Some(original_packets), Some(reply_packets)], [Some(_), Some(_)]) => {
            Some(R2oConntrackInfo {
                original_packets,
                reply_packets,
                tcp_state,
            })
        }
        // При выключенном учёте обе пары отсутствуют целиком.
        ([None, None], [None, None]) => None,
        _ => return None,
    };
    Some(R2oProcEntry {
        reply: reply?,
        zones,
        info,
    })
}

fn parse_tuple<'a>(
    source: &[u8],
    fields: &mut impl Iterator<Item = &'a [u8]>,
    family: u8,
    protocol: u8,
) -> Option<R2oConntrackTuple> {
    Some(R2oConntrackTuple {
        family,
        protocol,
        source: parse_address(source.strip_prefix(b"src=")?, family)?,
        destination: parse_address(fields.next()?.strip_prefix(b"dst=")?, family)?,
        source_port: decimal(fields.next()?.strip_prefix(b"sport=")?)?,
        destination_port: decimal(fields.next()?.strip_prefix(b"dport=")?)?,
    })
}

fn decimal<T: TryFrom<u32> + std::str::FromStr>(field: &[u8]) -> Option<T> {
    if field.is_empty() {
        return None;
    }
    // Девять десятичных цифр помещаются в u32. Длинные значения проверяет FromStr.
    if field.len() <= 9 {
        let value = field.iter().try_fold(0u32, |value, &byte| {
            let digit = byte.wrapping_sub(b'0');
            (digit <= 9).then_some(value * 10 + u32::from(digit))
        })?;
        return T::try_from(value).ok();
    }
    if !field.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(field).ok()?.parse().ok()
}

fn parse_address(text: &[u8], family: u8) -> Option<[u8; 16]> {
    match family {
        4 => {
            let mut address = [0; 16];
            let mut parts = text.split(|&byte| byte == b'.');
            for octet in &mut address[..4] {
                *octet = decimal(parts.next()?)?;
            }
            parts.next().is_none().then_some(address)
        }
        6 => parse_kernel_ipv6(text).or_else(|| {
            std::str::from_utf8(text)
                .ok()?
                .parse::<Ipv6Addr>()
                .ok()
                .map(|address| address.octets())
        }),
        _ => None,
    }
}

fn parse_kernel_ipv6(text: &[u8]) -> Option<[u8; 16]> {
    // В procfs ядро печатает %pI6: восемь групп по четыре цифры.
    let (prefixes, last) = text.split_last_chunk::<4>()?;
    let prefixes = <&[u8; 35]>::try_from(prefixes).ok()?;
    let mut address = [0; 16];
    let (head, tail) = address.split_last_chunk_mut::<2>()?;
    for (group, output) in prefixes
        .as_chunks::<5>()
        .0
        .iter()
        .zip(head.as_chunks_mut::<2>().0)
    {
        let [a, b, c, d, b':'] = *group else {
            return None;
        };
        *output = [hex_byte(a, b)?, hex_byte(c, d)?];
    }
    let [a, b, c, d] = *last;
    *tail = [hex_byte(a, b)?, hex_byte(c, d)?];
    Some(address)
}

fn hex_byte(high: u8, low: u8) -> Option<u8> {
    let high = char::from(high).to_digit(16)? as u8;
    let low = char::from(low).to_digit(16)? as u8;
    Some((high << 4) | low)
}

fn parse_tcp_state(text: &[u8]) -> Option<u8> {
    Some(match text {
        b"NONE" => 0,
        b"SYN_SENT" => 1,
        b"SYN_RECV" => 2,
        b"ESTABLISHED" => 3,
        b"FIN_WAIT" => 4,
        b"CLOSE_WAIT" => 5,
        b"LAST_ACK" => 6,
        b"TIME_WAIT" => 7,
        b"CLOSE" => 8,
        b"SYN_SENT2" => 9,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const TCP4: &[u8] = b"ipv4 2 tcp 6 80 ESTABLISHED src=192.0.2.1 dst=198.51.100.1 sport=53000 dport=443 packets=4 bytes=280 src=198.51.100.1 dst=203.0.113.1 sport=443 dport=38000 packets=2 bytes=120 [ASSURED] mark=0 zone=5 use=2\n";
    const UDP6: &[u8] = b"ipv6 10 udp 17 20 src=2001:db8::1 dst=2001:db8::2 sport=53000 dport=443 zone-orig=7 packets=1 bytes=68 [UNREPLIED] src=2001:db8::2 dst=2001:db8:1::1 sport=443 dport=38000 packets=0 bytes=0 use=2\n";
    const WITHOUT_COUNTERS: &[u8] = b"ipv4 2 tcp 6 80 ESTABLISHED src=192.0.2.1 dst=198.51.100.1 sport=53000 dport=443 src=198.51.100.1 dst=203.0.113.1 sport=443 dport=38000 mark=0 use=2\n";

    fn tuple(family: u8, protocol: u8, source: &[u8], destination: &[u8]) -> R2oConntrackTuple {
        R2oConntrackTuple {
            family,
            protocol,
            source: parse_address(source, family).unwrap(),
            destination: parse_address(destination, family).unwrap(),
            source_port: 53000,
            destination_port: 443,
        }
    }

    fn tcp4() -> R2oConntrackTuple {
        tuple(4, 6, b"192.0.2.1", b"198.51.100.1")
    }

    fn test_scan(
        reader: impl BufRead,
        tuples: &[R2oConntrackTuple],
        max: usize,
    ) -> R2oProcSnapshot {
        R2oProcSnapshot::scan(
            reader,
            tuples
                .iter()
                .map(|tuple| (*tuple, R2oProcMatch::Missing))
                .collect(),
            max,
            Some(Instant::now() + Duration::from_secs(2)),
        )
    }

    #[test]
    fn таблица_отсутствие_и_промах_различаются() {
        let path = Path::new("/definitely/missing/r2o-nf-conntrack");
        assert_eq!(lookup(path, &tcp4()), R2oProcNatLookup::TableMissing);
        assert_eq!(
            test_scan(Cursor::new(b""), &[tcp4()], 0).get(&tcp4()),
            R2oProcMatch::Missing
        );
    }

    #[test]
    fn полный_формат_ipv6_совпадает_со_стандартным_разбором() {
        let standard = |text: &[u8]| {
            std::str::from_utf8(text)
                .ok()?
                .parse::<Ipv6Addr>()
                .ok()
                .map(|address| address.octets())
        };
        let sample = *b"2001:0db8:fedc:ABCD:9876:AaBb:cCdD:EeFf";
        assert_eq!(parse_kernel_ipv6(&sample), standard(&sample));
        for index in 0..sample.len() {
            for byte in u8::MIN..=u8::MAX {
                let mut changed = sample;
                changed[index] = byte;
                assert_eq!(
                    parse_address(&changed, 6),
                    standard(&changed),
                    "{changed:?}"
                );
            }
        }
        for text in [
            "::",
            "::ffff:192.0.2.1",
            "2001:db8:abcd:9876:aaaa:bbbb:192.0.2.100",
        ] {
            assert_eq!(parse_address(text.as_bytes(), 6), standard(text.as_bytes()));
        }
    }

    #[test]
    fn большая_таблица_даёт_nat_и_превышает_бюджет_наблюдения() {
        let path = std::env::temp_dir().join(format!("r2o-conntrack-large-{}", std::process::id()));
        let mut input = TCP4.to_vec();
        input.extend_from_slice(&UDP6.repeat(MAX_TABLE_BYTES / UDP6.len() + 1));
        std::fs::write(&path, input).unwrap();
        let tuple = tcp4();
        assert!(
            matches!(lookup(&path, &tuple), R2oProcNatLookup::Found(source) if source.port == 38000)
        );
        assert_eq!(
            R2oProcSnapshot::read(&path, [tuple]).get(&tuple),
            R2oProcMatch::Incomplete
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn читает_оба_направления_tcp_ipv4_и_udp_ipv6_за_один_проход() {
        let tcp = tcp4();
        let udp = tuple(6, 17, b"2001:db8::1", b"2001:db8::2");
        let blob = [TCP4, UDP6].concat();
        let reverse = R2oConntrackTuple {
            source: tcp.destination,
            destination: parse_address(b"203.0.113.1", 4).unwrap(),
            source_port: tcp.destination_port,
            destination_port: 38000,
            ..tcp
        };
        let snapshot = test_scan(Cursor::new(&blob), &[tcp, udp, reverse], blob.len());
        let R2oProcMatch::Found(tcp_row) = snapshot.get(&tcp) else {
            panic!("потерян TCP")
        };
        assert_eq!(tcp_row.reply.destination_port, 38000);
        assert_eq!(tcp_row.zones, [None, None, Some(5)]);
        assert_eq!(
            tcp_row.info,
            Some(R2oConntrackInfo {
                original_packets: 4,
                reply_packets: 2,
                tcp_state: Some(3),
            })
        );
        let R2oProcMatch::Found(udp_row) = snapshot.get(&udp) else {
            panic!("потерян UDP")
        };
        assert_eq!(udp_row.zones, [Some(7), None, None]);
        assert_eq!(
            udp_row.info,
            Some(R2oConntrackInfo {
                original_packets: 1,
                reply_packets: 0,
                tcp_state: None,
            })
        );
        assert_eq!(snapshot.get(&reverse), R2oProcMatch::Missing);
    }

    #[test]
    fn неоднозначность_сохраняется_при_обоих_порядках_и_без_учёта_в_одной_зоне() {
        let other = std::str::from_utf8(TCP4)
            .unwrap()
            .replace("zone=5", "zone=8")
            .replace("bytes=280", "bytes=5000000000")
            .replace("bytes=120", "bytes=10000000000")
            .replace("dport=38000", "dport=39999");
        for (one, two) in [
            (TCP4, other.as_bytes()),
            (other.as_bytes(), TCP4),
            (TCP4, WITHOUT_COUNTERS),
            (WITHOUT_COUNTERS, TCP4),
            (TCP4, TCP4),
        ] {
            let buffer = [one, two].concat();
            assert_eq!(
                test_scan(Cursor::new(&buffer), &[tcp4()], buffer.len()).get(&tcp4()),
                R2oProcMatch::Ambiguous
            );
        }
    }

    #[test]
    fn запись_без_учёта_остаётся_известным_кортежем() {
        let snapshot = test_scan(
            Cursor::new(WITHOUT_COUNTERS),
            &[tcp4()],
            WITHOUT_COUNTERS.len(),
        );
        let R2oProcMatch::Found(row) = snapshot.get(&tcp4()) else {
            panic!("запись потеряна")
        };
        assert_eq!(row.info, None);
        let invalid = std::str::from_utf8(TCP4).unwrap().replace(" bytes=120", "");
        assert_eq!(
            test_scan(Cursor::new(&invalid), &[tcp4()], invalid.len()).get(&tcp4()),
            R2oProcMatch::Incomplete
        );
    }

    #[test]
    fn неполный_снимок_отбрасывает_даже_уже_прочитанное_совпадение() {
        let repeated = [TCP4, TCP4].concat();
        for (sample, limit) in [
            (&repeated[..], TCP4.len()),
            (&repeated[..repeated.len() - 1], repeated.len()),
        ] {
            assert_eq!(
                test_scan(Cursor::new(sample), &[tcp4()], limit).get(&tcp4()),
                R2oProcMatch::Incomplete
            );
        }
        assert_eq!(
            test_scan(
                BufReader::new(Cursor::new(TCP4).chain(BrokenRead)),
                &[tcp4()],
                TCP4.len() * 2
            )
            .get(&tcp4()),
            R2oProcMatch::Incomplete
        );
        let expired = R2oProcSnapshot::scan(
            Cursor::new(TCP4),
            HashMap::from([(tcp4(), R2oProcMatch::Missing)]),
            TCP4.len(),
            Some(Instant::now()),
        );
        assert_eq!(expired.get(&tcp4()), R2oProcMatch::Incomplete);
    }

    #[test]
    fn граница_буфера_сохраняет_неоднозначность_и_признак_неполной_строки() {
        let rows = [TCP4, UDP6, TCP4].concat();
        let complete = rows.as_slice();
        let truncated = &complete[..complete.len() - 1];
        for capacity in [1, 7, TCP4.len() - 1, TCP4.len(), TCP4.len() + 1, 4096] {
            for (input, expected) in [
                (complete, R2oProcMatch::Ambiguous),
                (truncated, R2oProcMatch::Incomplete),
            ] {
                let reader = BufReader::with_capacity(capacity, Cursor::new(input));
                assert_eq!(
                    test_scan(reader, &[tcp4()], rows.len()).get(&tcp4()),
                    expected
                );
            }
        }
    }

    struct BrokenRead;

    impl Read for BrokenRead {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("чтение прервано"))
        }
    }

    #[test]
    fn сравнивает_протокол_и_поля_целиком() {
        let udp = std::str::from_utf8(WITHOUT_COUNTERS)
            .unwrap()
            .replace("tcp 6 80 ESTABLISHED", "udp 17 80")
            .replace("mark=0", "helper=tcp");
        assert_eq!(
            test_scan(Cursor::new(&udp), &[tcp4()], udp.len()).get(&tcp4()),
            R2oProcMatch::Missing
        );
        let outside_u16 = std::str::from_utf8(WITHOUT_COUNTERS)
            .unwrap()
            .replace("sport=53000", "sport=118536");
        assert_eq!(
            test_scan(Cursor::new(&outside_u16), &[tcp4()], outside_u16.len()).get(&tcp4()),
            R2oProcMatch::Incomplete
        );
        assert_eq!(
            parse_address(b"0001.002.003.004", 4).unwrap()[..4],
            [1, 2, 3, 4]
        );
        for invalid in [
            b"1..2.3".as_slice(),
            b"256.1.1.1",
            b"1.2.3.4.5",
            b"1.2.3.4 ",
            b"1.2.3.\xff",
        ] {
            assert_eq!(parse_address(invalid, 4), None);
        }
        assert_eq!(parse_address(b"fe80::1%eth0", 6), None);
        assert_eq!(decimal::<u16>(b"00000065535"), Some(u16::MAX));
        assert_eq!(decimal::<u16>(b"00000065536"), None);
        assert_eq!(decimal::<u64>(b"18446744073709551615"), Some(u64::MAX));
        assert_eq!(decimal::<u64>(b"18446744073709551616"), None);
    }
}
