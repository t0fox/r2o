//! Разбор настроек зашифрованных DNS-сервисов и сопоставление с запросами.
//!
//! Парсер и сопоставление не открывают сокеты и файлы,
//! поэтому они вынесены в `r2o-core`; чтение UCI/doqd/Keenetic и
//! планировщик подключаются на уровне контроллера.

use compact_str::CompactString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Числовые unicast-резолверы для адресной проверки обычного DNS.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct PlainDnsEndpoint {
    pub address: SocketAddr,
    pub transport: u8,
}

impl std::fmt::Display for PlainDnsEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let protocol = if self.transport == 6 { "TCP" } else { "UDP" };
        write!(f, "DNS/{protocol} {}", self.address)
    }
}

pub fn parse_plain_dns_endpoints(
    config: &str,
    ipv6: Option<bool>,
) -> Result<Vec<PlainDnsEndpoint>, &'static str> {
    let mut targets = Vec::new();
    if config.len() > 2048 || config.split_ascii_whitespace().count() > 16 {
        return Err("DNS_DISCOVERY_ENDPOINTS допускает до 16 адресов резолверов");
    }
    for value in config.split_ascii_whitespace() {
        let (value, transport) = if let Some(address) = value.strip_prefix("tcp://") {
            (address, 6)
        } else {
            (value, 17)
        };
        let endpoint: SocketAddr = value
            .parse()
            .map_err(|_| "ожидается числовой IP:порт DNS")?;
        let ip = endpoint.ip();
        if endpoint.port() == 0
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip.is_loopback()
            || matches!(endpoint, SocketAddr::V4(address) if address.ip().is_broadcast()
                || address.ip().octets()[0] == 0)
            || matches!(endpoint, SocketAddr::V6(address) if address.scope_id() != 0
                || address.ip().to_ipv4_mapped().is_some() || address.ip().is_unicast_link_local())
        {
            return Err("DNS Discovery требует однозначный unicast endpoint без зоны");
        }
        let target = PlainDnsEndpoint {
            address: endpoint,
            transport,
        };
        if ipv6.is_none_or(|ipv6| endpoint.is_ipv6() == ipv6) && !targets.contains(&target) {
            targets.push(target);
        }
    }
    Ok(targets)
}

pub const DNS_SERVICE_MAX: usize = 64;
pub const DNS_HOST_MAX: usize = 256;
pub const DNS_PATH_MAX: usize = 1024;
pub const DNS_BOOTSTRAP_MAX: usize = 256;
pub const DNS_SOURCE_MAX: usize = 32;
const DNSPROXY_HTTP3_SOURCE: &str = "dnsproxy-http3";

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DnsService {
    /// `doh`, `dot`, `doq` или `doh3`.
    pub protocol: CompactString,
    pub host: String,
    /// Пусто, если host — IP-литерал.
    pub sni: String,
    pub path: String,
    pub bootstrap_dns: String,
    pub source: CompactString,
    pub port: u16,
    pub keenetic: Option<Box<KeeneticDnsPolicy>>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct KeeneticDnsPolicy {
    doh_format: CompactString,
    spki: String,
    interface: CompactString,
    domain: CompactString,
}

impl DnsService {
    pub fn profile_id(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        let mut add = |value: &str| {
            hash.update((value.len() as u32).to_be_bytes());
            hash.update(value.as_bytes());
        };
        for value in [
            self.protocol.as_str(),
            self.host.as_str(),
            self.sni.as_str(),
            self.path.as_str(),
            self.bootstrap_dns.as_str(),
            self.source.as_str(),
        ] {
            add(value);
        }
        if let Some(policy) = &self.keenetic {
            for value in [
                policy.doh_format.as_str(),
                policy.spki.as_str(),
                policy.interface.as_str(),
                policy.domain.as_str(),
            ] {
                add(value);
            }
        }
        hash.update(self.port.to_be_bytes());
        format!("{:x}", hash.finalize())
    }

    pub fn transport(&self) -> u8 {
        if matches!(self.protocol.as_str(), "doq" | "doh3") {
            17
        } else {
            6
        }
    }

    pub fn uses_doh_json(&self) -> bool {
        self.protocol == "doh"
            && self
                .keenetic
                .as_deref()
                .is_some_and(|policy| policy.doh_format == "json")
    }

    pub fn spki_pin(&self) -> Result<Option<[u8; 32]>, &'static str> {
        use base64::Engine;

        let Some(pin) = self
            .keenetic
            .as_deref()
            .map(|p| p.spki.as_str())
            .filter(|pin| !pin.is_empty())
        else {
            return Ok(None);
        };
        let pin = pin
            .strip_prefix('"')
            .and_then(|pin| pin.strip_suffix('"'))
            .or_else(|| {
                pin.strip_prefix('\'')
                    .and_then(|pin| pin.strip_suffix('\''))
            })
            .unwrap_or(pin);
        let mut digest = [0; 32];
        let size = base64::engine::general_purpose::STANDARD
            .decode_slice(pin, &mut digest)
            .map_err(|_| "Неверный отпечаток SPKI в настройках Keenetic")?;
        if size != digest.len() {
            return Err("Неверный отпечаток SPKI в настройках Keenetic");
        }
        Ok(Some(digest))
    }

    pub fn verification_limitation(&self) -> Option<&'static str> {
        // DNSProxy 0.86.0 заменяет query при формировании запроса DoH и DoH3.
        if matches!(self.source.as_str(), "dnsproxy" | DNSPROXY_HTTP3_SOURCE)
            && matches!(self.protocol.as_str(), "doh" | "doh3")
            && self
                .path
                .split_once('?')
                .is_some_and(|(_, query)| !query.is_empty())
        {
            return Some(
                "DNSProxy отбрасывает параметры URL. Проверка настроенного профиля недоступна.",
            );
        }
        let policy = self.keenetic.as_deref()?;
        if !policy.doh_format.is_empty() && policy.doh_format != "dnsm" && !self.uses_doh_json() {
            Some("Настроен другой формат DoH, для него нужна отдельная проверка DNS-ответа")
        } else if !policy.interface.is_empty() {
            Some("Сервис привязан к интерфейсу Keenetic, проверка должна пройти по этому маршруту")
        } else if !policy.domain.is_empty() {
            Some("Сервис настроен для отдельного домена, нужен запрос в пределах этого домена")
        } else {
            match self.spki_pin() {
                Err(reason) => Some(reason),
                Ok(Some(_)) if self.protocol == "dot" && self.sni.is_empty() => {
                    Some("Для DoT со SPKI в настройках Keenetic требуется имя SNI")
                }
                Ok(Some(_)) if !matches!(self.protocol.as_str(), "doh" | "dot") => {
                    Some("Проверка Keenetic SPKI поддерживается для DoH и DoT")
                }
                _ => None,
            }
        }
    }
}

/// Разобрать URI без разрешения имени. DNSProxy также поддерживает явный `h3://`.
pub fn dns_uri_parse(uri: &str, source: Option<&str>) -> Option<DnsService> {
    let separator = uri.find("://")?;
    let scheme = &uri[..separator];
    let (protocol, default_port) = if scheme.eq_ignore_ascii_case("https") {
        ("doh", 443)
    } else if scheme.eq_ignore_ascii_case("h3") {
        ("doh3", 443)
    } else if scheme.eq_ignore_ascii_case("tls") {
        ("dot", 853)
    } else if scheme.eq_ignore_ascii_case("quic") {
        ("doq", 853)
    } else {
        return None;
    };
    let authority = &uri[separator + 3..];
    let end = authority
        .find(['/', '?', '#'])
        .map_or(uri.len(), |offset| separator + 3 + offset);
    let authority = &uri[separator + 3..end];
    let host_start = authority.rfind('@').map_or(0, |at| at + 1);
    let authority = authority.get(host_start..)?;
    if authority.is_empty() {
        return None;
    }

    let (host, port_at) = if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = rest.get(..close)?;
        let after = rest.get(close + 1..)?;
        let port_at = if after.is_empty() {
            None
        } else {
            Some(after.strip_prefix(':')?)
        };
        (host, port_at)
    } else {
        if authority.matches(':').count() > 1 {
            return None;
        }
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let host = safe_host(host)?;

    let port = match port_at {
        None => default_port,
        Some(text) => {
            // C `strtoul(..., 10)`: ведущие пробелы, необязательный знак,
            // затем цифры до конца authority; 0 и >65535 — отказ.
            let text = text.trim_start_matches(|ch: char| ch.is_ascii_whitespace());
            let (negative, digits) = match text.as_bytes().first() {
                Some(b'+') => (false, &text[1..]),
                Some(b'-') => (true, &text[1..]),
                _ => (false, text),
            };
            if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            let mut value: u64 = 0;
            for byte in digits.bytes() {
                value = value.checked_mul(10)?.checked_add(u64::from(byte - b'0'))?;
            }
            let value = if negative {
                value.wrapping_neg()
            } else {
                value
            };
            if value == 0 || value > u64::from(u16::MAX) {
                return None;
            }
            value as u16
        }
    };

    let sni = if host_is_ip(&host) {
        String::new()
    } else {
        host.clone()
    };
    let path = if matches!(protocol, "doh" | "doh3") {
        doh_path(uri, end)?
    } else {
        "/".to_owned()
    };
    Some(DnsService {
        protocol: protocol.into(),
        host,
        sni,
        path,
        bootstrap_dns: String::new(),
        source: source.map(truncate_source).unwrap_or_default().into(),
        port,
        keenetic: None,
    })
}

/// C `safe_host`: только ASCII alnum, `.`, `-`, `:`, `%`; нижний регистр;
/// длина меньше `DNS_HOST_MAX`.
fn safe_host(input: &str) -> Option<String> {
    if input.is_empty() || input.len() >= DNS_HOST_MAX {
        return None;
    }
    let mut host = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'%') {
            host.push(byte.to_ascii_lowercase() as char);
        } else {
            return None;
        }
    }
    Some(host)
}

/// C `host_is_ip`: IPv4 или IPv6 literal; зона IPv6 (`%...`) отбрасывается.
fn host_is_ip(host: &str) -> bool {
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    let without_zone = host.split('%').next().unwrap_or(host);
    without_zone.parse::<Ipv6Addr>().is_ok()
}

/// В DoH цель заканчивается перед `#`, а запрос без пути получает префикс `/`,
/// запрещены байты `<= 32`, `\`, `"`, длина >= `DNS_PATH_MAX`.
fn doh_path(uri: &str, end: usize) -> Option<String> {
    let target = uri.get(end..)?;
    let target_end = target.find('#').unwrap_or(target.len());
    let target = target.get(..target_end)?;
    if target.is_empty() {
        return Some("/".to_owned());
    }
    if let Some(query) = target.strip_prefix('?') {
        if query.len() + 1 >= DNS_PATH_MAX {
            return None;
        }
        return Some(format!("/?{query}"));
    }
    if !target.starts_with('/') || target.len() >= DNS_PATH_MAX {
        return None;
    }
    if target
        .bytes()
        .any(|byte| byte <= b' ' || byte == b'\\' || byte == b'"')
    {
        return None;
    }
    Some(target.to_owned())
}

/// Ограничить имя источника 31 байтом.
fn truncate_source(source: &str) -> String {
    let mut bytes = source
        .as_bytes()
        .get(..DNS_SOURCE_MAX - 1)
        .map_or_else(|| source.as_bytes().to_vec(), |prefix| prefix.to_vec());
    while String::from_utf8(bytes.clone()).is_err() {
        bytes.pop();
    }
    String::from_utf8(bytes).unwrap_or_default()
}

/// C `dns_name_encode`: DNS-имя в последовательность length-prefixed labels.
/// Только ASCII alnum/'-', нижний регистр, метка 1..63, имя до 253.
pub fn dns_name_encode(name: &str) -> Option<Vec<u8>> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 253 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() + 2);
    let mut index = 0;
    while index < bytes.len() {
        let end = bytes[index..]
            .iter()
            .position(|byte| *byte == b'.')
            .map_or(bytes.len(), |offset| index + offset);
        let len = end - index;
        if len == 0 || len > 63 || out.len() + len + 1 >= 256 {
            return None;
        }
        out.push(len as u8);
        for byte in &bytes[index..end] {
            if !(byte.is_ascii_alphanumeric() || *byte == b'-') {
                return None;
            }
            out.push(byte.to_ascii_lowercase());
        }
        index = end + 1;
        if end == bytes.len() {
            break;
        }
    }
    out.push(0);
    Some(out)
}

/// C `dns_skip_name`: пропустить имя с compression pointer, не более 16
/// переходов; `offset` обновляется только при первом (не jumped) проходе.
pub fn dns_skip_name(packet: &[u8], offset: &mut usize) -> bool {
    let len = packet.len();
    let mut at = *offset;
    let mut jumps = 0;
    let mut jumped = false;
    while at < len {
        let n = packet[at];
        at += 1;
        if n == 0 {
            if !jumped {
                *offset = at;
            }
            return true;
        }
        if n & 0xc0 == 0xc0 {
            if at >= len {
                return false;
            }
            jumps += 1;
            if jumps > 16 {
                return false;
            }
            let target = (usize::from(n & 0x3f) << 8) | usize::from(packet[at]);
            at += 1;
            if target >= len {
                return false;
            }
            if !jumped {
                *offset = at;
                jumped = true;
            }
            at = target;
        } else {
            if n & 0xc0 != 0 || n > 63 || at + usize::from(n) > len {
                return false;
            }
            at += usize::from(n);
            if !jumped {
                *offset = at;
            }
        }
    }
    false
}

/// C `dns_response_address`: разобрать ответ DNS и вернуть первый A/AAAA
/// class IN для совпавшего вопроса.
pub fn dns_response_address(
    packet: &[u8],
    id: u16,
    qname: &[u8],
    qtype: u16,
) -> Option<std::net::IpAddr> {
    dns_response_address_matching(packet, id, qname, qtype, &mut |_| true)
}

fn dns_response_address_matching(
    packet: &[u8],
    id: u16,
    qname: &[u8],
    qtype: u16,
    accept: &mut impl FnMut(IpAddr) -> bool,
) -> Option<IpAddr> {
    let len = packet.len();
    if len < 12
        || packet[0] != (id >> 8) as u8
        || packet[1] != (id & 0xff) as u8
        || packet[2] & 0x80 == 0
        || packet[2] & 0x78 != 0
        || packet[2] & 0x02 != 0
        || packet[3] & 0x0f != 0
        || (u16::from(packet[4]) << 8 | u16::from(packet[5])) != 1
    {
        return None;
    }
    let mut at = 12;
    if at + qname.len() + 4 > len
        || packet[at..at + qname.len()] != *qname
        || packet[at + qname.len()] != (qtype >> 8) as u8
        || packet[at + qname.len() + 1] != (qtype & 0xff) as u8
        || packet[at + qname.len() + 2] != 0
        || packet[at + qname.len() + 3] != 1
    {
        return None;
    }
    at += qname.len() + 4;
    let answers = (u16::from(packet[6]) << 8 | u16::from(packet[7])) as usize;
    if answers == 0 || answers > 128 {
        return None;
    }
    for _ in 0..answers {
        if !dns_skip_name(packet, &mut at) || at + 10 > len {
            return None;
        }
        let record_type = u16::from(packet[at]) << 8 | u16::from(packet[at + 1]);
        let class = u16::from(packet[at + 2]) << 8 | u16::from(packet[at + 3]);
        let rdlen = (u16::from(packet[at + 8]) << 8 | u16::from(packet[at + 9])) as usize;
        at += 10;
        if at + rdlen > len {
            return None;
        }
        if class == 1 && record_type == qtype {
            let address = match (qtype, rdlen) {
                (1, 4) => {
                    let octets: [u8; 4] = packet[at..at + 4].try_into().ok()?;
                    Some(IpAddr::V4(octets.into()))
                }
                (28, 16) => {
                    let octets: [u8; 16] = packet[at..at + 16].try_into().ok()?;
                    Some(IpAddr::V6(octets.into()))
                }
                _ => None,
            };
            if let Some(address) = address.filter(|address| accept(*address)) {
                return Some(address);
            }
        }
        at += rdlen;
    }
    None
}

fn bootstrap_endpoint(value: &str) -> Option<SocketAddr> {
    let ip = value
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(value);
    if let Ok(ip) = ip.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, 53));
    }
    let endpoint = value.parse::<SocketAddr>().ok()?;
    (endpoint.port() != 0 && !matches!(endpoint, SocketAddr::V6(addr) if addr.scope_id() != 0))
        .then_some(endpoint)
}

/// C `dns_query_one`: один UDP-запрос A или AAAA, SO_RCVTIMEO 400 мс,
/// SO_MARK при mark != 0.
#[cfg(unix)]
pub fn dns_query_one(host: &str, server: &str, qtype: u16, mark: u32) -> Option<std::net::IpAddr> {
    dns_query_one_matching(host, server, qtype, mark, &mut |_| true)
}

#[cfg(unix)]
fn dns_query_one_matching(
    host: &str,
    server: &str,
    qtype: u16,
    mark: u32,
    accept: &mut impl FnMut(IpAddr) -> bool,
) -> Option<IpAddr> {
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    let qname = dns_name_encode(host)?;
    let peer = bootstrap_endpoint(server)?;
    let bind = if peer.is_ipv4() {
        std::net::SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        std::net::SocketAddr::from(([0u16; 8], 0))
    };
    let socket = std::net::UdpSocket::bind(bind).ok()?;
    if mark != 0 {
        #[cfg(target_os = "linux")]
        {
            let result = unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_MARK,
                    (&mark as *const u32).cast(),
                    std::mem::size_of_val(&mark) as libc::socklen_t,
                )
            };
            if result != 0 {
                return None;
            }
        }
        #[cfg(not(target_os = "linux"))]
        return None;
    }
    socket
        .set_read_timeout(Some(Duration::from_millis(400)))
        .ok()?;
    socket.connect(peer).ok()?;
    let id = (std::process::id() as u16)
        ^ (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs() as u16)
        ^ (&qname as *const _ as usize as u16);
    let mut packet = vec![0_u8; 12 + qname.len() + 4];
    packet[0] = (id >> 8) as u8;
    packet[1] = (id & 0xff) as u8;
    packet[2] = 1;
    packet[5] = 1;
    packet[12..12 + qname.len()].copy_from_slice(&qname);
    let mut at = 12 + qname.len();
    packet[at] = (qtype >> 8) as u8;
    packet[at + 1] = (qtype & 0xff) as u8;
    packet[at + 2] = 0;
    packet[at + 3] = 1;
    at += 4;
    socket.send(&packet[..at]).ok()?;
    let mut response = [0_u8; 1024];
    let got = socket.recv(&mut response).ok()?;
    dns_response_address_matching(&response[..got], id, &qname, qtype, accept)
}

/// IP literal возвращается как есть; иначе до
/// двух серверов из списка, A затем AAAA. Ошибка/таймаут — None.
#[cfg(unix)]
pub fn dns_resolve_bootstrap(host: &str, servers: &str, mark: u32) -> Option<std::net::IpAddr> {
    dns_resolve_bootstrap_for_family(host, servers, mark, None)
}

#[cfg(unix)]
pub fn dns_resolve_bootstrap_for_family(
    host: &str,
    servers: &str,
    mark: u32,
    family: Option<u8>,
) -> Option<std::net::IpAddr> {
    dns_resolve_bootstrap_matching(host, servers, mark, family, |_| true)
}

#[cfg(unix)]
pub fn dns_resolve_bootstrap_matching(
    host: &str,
    servers: &str,
    mark: u32,
    family: Option<u8>,
    mut accept: impl FnMut(IpAddr) -> bool,
) -> Option<IpAddr> {
    if host.is_empty() || servers.is_empty() {
        return None;
    }
    if let Ok(address) = host.parse::<std::net::IpAddr>() {
        return family
            .is_none_or(|allowed| allowed == if address.is_ipv4() { 4 } else { 6 })
            .then_some(address)
            .filter(|address| accept(*address));
    }
    if servers.len() >= DNS_BOOTSTRAP_MAX {
        return None;
    }
    for server in servers.split(',').take(2) {
        let server = server.trim_matches([' ', '\t', '\r']);
        if server.is_empty() {
            continue;
        }
        if family != Some(6)
            && let Some(address) = dns_query_one_matching(host, server, 1, mark, &mut accept)
        {
            return Some(address);
        }
        if family != Some(4)
            && let Some(address) = dns_query_one_matching(host, server, 28, mark, &mut accept)
        {
            return Some(address);
        }
    }
    None
}

/// Первый подходящий endpoint.
///
/// `transport` — 6 (TCP: doh/dot) или 17 (UDP: doq/doh3). `name`/`ip` могут быть
/// пустыми; сравнение регистронезависимое.
pub fn dns_service_match<'a>(
    items: &'a [DnsService],
    name: Option<&str>,
    ip: Option<&str>,
    port: u16,
    transport: u8,
) -> Option<&'a DnsService> {
    if port == 0 || !matches!(transport, 6 | 17) {
        return None;
    }
    let name = name.filter(|value| !value.is_empty());
    let ip = ip.filter(|value| !value.is_empty());
    items.iter().find(|service| {
        let protocol_ok = matches!(
            (transport, service.protocol.as_str()),
            (6, "doh" | "dot") | (17, "doq" | "doh3")
        );
        if !protocol_ok || service.port != port {
            return false;
        }
        let name_matches = name.is_some_and(|name| {
            (!service.sni.is_empty() && name.eq_ignore_ascii_case(&service.sni))
                || (!service.host.is_empty() && name.eq_ignore_ascii_case(&service.host))
        });
        let ip_matches =
            ip.is_some_and(|ip| !service.host.is_empty() && ip.eq_ignore_ascii_case(&service.host));
        name_matches || ip_matches
    })
}

/// C `skip_space`: пробелы и табы.
fn skip_space(text: &str) -> &str {
    text.trim_start_matches([' ', '\t'])
}

/// C `config_line`: `config TYPE 'NAME'` (имя может быть пустым).
fn config_line(line: &str) -> Option<(String, String)> {
    let rest = skip_space(line);
    if !rest.starts_with("config") {
        return None;
    }
    if !matches!(rest.as_bytes().get(6), Some(b' ' | b'\t')) {
        return None;
    }
    let rest = skip_space(&rest[6..]);
    let type_len = rest.find([' ', '\t', '\r', '\n']).unwrap_or(rest.len());
    if type_len == 0 || type_len >= 80 {
        return None;
    }
    let kind = &rest[..type_len];
    let rest = skip_space(&rest[type_len..]);
    let name = if matches!(rest.as_bytes().first(), Some(b'\'' | b'"')) {
        let quote = rest.as_bytes()[0] as char;
        let end = rest[1..].find(quote).map_or(rest.len(), |at| at + 1);
        rest[1..end].to_owned()
    } else {
        let end = rest
            .find([' ', '\t', '\r', '\n', '#'])
            .unwrap_or(rest.len());
        rest[..end].to_owned()
    };
    if name.len() >= 80 {
        return None;
    }
    Some((kind.to_owned(), name))
}

/// C `uci_value`: `verb key 'value'` с экранированием в кавычках.
fn uci_value(line: &str, verb: &str, key: &str) -> Option<String> {
    let mut rest = skip_space(line);
    if rest.is_empty() || rest.starts_with('#') {
        return None;
    }
    let verb_end = rest.find([' ', '\t', '\r', '\n']).unwrap_or(rest.len());
    if &rest[..verb_end] != verb {
        return None;
    }
    rest = skip_space(&rest[verb_end..]);
    let key_end = rest.find([' ', '\t', '\r', '\n']).unwrap_or(rest.len());
    if &rest[..key_end] != key {
        return None;
    }
    rest = skip_space(&rest[key_end..]);
    let mut value = String::new();
    if matches!(rest.as_bytes().first(), Some(b'\'' | b'"')) {
        let quote = rest.as_bytes()[0];
        let mut bytes = 1_usize;
        let mut chars = rest[1..].chars().peekable();
        let mut closed = false;
        while let Some(ch) = chars.next() {
            if ch.is_ascii() && ch as u8 == quote {
                closed = true;
                break;
            }
            if ch == '\r' || ch == '\n' {
                return None;
            }
            if ch == '\\' {
                let escaped = chars.next()?;
                value.push(escaped);
                bytes += 1 + escaped.len_utf8();
                continue;
            }
            value.push(ch);
            bytes += ch.len_utf8();
            if bytes + 1 >= 1024 {
                return None;
            }
        }
        if !closed {
            return None;
        }
    } else {
        let end = rest
            .find([' ', '\t', '\r', '\n', '#'])
            .unwrap_or(rest.len());
        value.push_str(&rest[..end]);
        if value.len() + 1 >= 1024 {
            return None;
        }
    }
    (!value.is_empty()).then_some(value)
}

/// C `add`: разобрать URI, добавить bootstrap и схлопнуть дубликат.
fn add_service(items: &mut Vec<DnsService>, uri: &str, source: &str, bootstrap: Option<&str>) {
    if items.len() >= DNS_SERVICE_MAX {
        return;
    }
    let Some(mut candidate) = dns_uri_parse(uri, Some(source)) else {
        return;
    };
    if let Some(bootstrap) = bootstrap.filter(|value| value.len() < DNS_BOOTSTRAP_MAX) {
        candidate.bootstrap_dns = bootstrap.to_owned();
    }
    merge_service(items, candidate);
}

/// C `add_candidate`: без разбора URI, только непустые host/port и дедуп.
fn add_candidate(items: &mut Vec<DnsService>, candidate: DnsService) {
    if candidate.host.is_empty() || candidate.port == 0 {
        return;
    }
    merge_service(items, candidate);
}

/// C `read_https`: `/etc/config/https-dns-proxy`.
pub fn parse_https_dns_proxy(text: &str) -> Vec<DnsService> {
    let mut items = Vec::new();
    let mut in_section = false;
    let mut enabled = true;
    let mut urls: Vec<String> = Vec::new();
    let mut bootstrap = String::new();
    let flush = |items: &mut Vec<DnsService>,
                 urls: &[String],
                 bootstrap: &str,
                 in_section: bool,
                 enabled: bool| {
        if in_section && enabled {
            for url in urls {
                add_service(items, url, "https-dns-proxy", Some(bootstrap));
            }
        }
    };
    for line in text.lines() {
        if let Some((kind, _name)) = config_line(line) {
            flush(&mut items, &urls, &bootstrap, in_section, enabled);
            in_section = kind == "https-dns-proxy";
            enabled = true;
            urls.clear();
            bootstrap.clear();
        } else if in_section {
            if let Some(value) = uci_value(line, "option", "enabled") {
                enabled = value != "0";
            } else if let Some(value) = uci_value(line, "option", "bootstrap_dns") {
                if value.len() < DNS_BOOTSTRAP_MAX {
                    bootstrap = value;
                }
            } else if urls.len() < 8
                && let Some(value) = uci_value(line, "option", "resolver_url")
            {
                urls.push(value.chars().take(1023).collect());
            }
        }
    }
    flush(&mut items, &urls, &bootstrap, in_section, enabled);
    items
}

/// Сохраняет настроенный порт, а запись с портом 53 хранит как IP.
fn add_bootstrap_endpoint(out: &mut String, value: &str) {
    let Some(endpoint) = bootstrap_endpoint(value) else {
        return;
    };
    let address = if endpoint.port() == 53 {
        endpoint.ip().to_string()
    } else {
        endpoint.to_string()
    };
    if out.split(',').any(|known| known == address) {
        return;
    }
    let separator = usize::from(!out.is_empty());
    if out.len() + separator + address.len() >= DNS_BOOTSTRAP_MAX {
        return;
    }
    if separator != 0 {
        out.push(',');
    }
    out.push_str(&address);
}

/// C `read_dnsproxy`: `/etc/config/dnsproxy`.
pub fn parse_dnsproxy(text: &str) -> Vec<DnsService> {
    let mut items = Vec::new();
    let mut enabled = true;
    let mut http3 = false;
    let mut global = false;
    for line in text.lines() {
        if let Some((kind, name)) = config_line(line) {
            global = kind == "dnsproxy" && name == "global";
        } else if global {
            if let Some(value) = uci_value(line, "option", "enabled") {
                enabled = value != "0";
            } else if let Some(value) = uci_value(line, "option", "http3") {
                http3 = matches!(value.as_str(), "1" | "on" | "true" | "yes" | "enabled");
            }
        }
    }
    if !enabled {
        return items;
    }
    let mut bootstrap = String::new();
    let mut servers = false;
    for line in text.lines() {
        if let Some((kind, name)) = config_line(line) {
            servers = kind == "dnsproxy" && name == "servers";
            continue;
        }
        if servers && let Some(value) = uci_value(line, "list", "bootstrap") {
            add_bootstrap_endpoint(&mut bootstrap, &value);
        }
    }
    for key in ["upstream", "fallback"] {
        servers = false;
        for line in text.lines() {
            if let Some((kind, name)) = config_line(line) {
                servers = kind == "dnsproxy" && name == "servers";
                continue;
            }
            if servers && let Some(value) = uci_value(line, "list", key) {
                add_service(&mut items, &value, "dnsproxy", Some(&bootstrap));
            }
        }
    }
    if http3 {
        // Явные серверы имеют приоритет над дополнительным транспортом HTTPS.
        for index in 0..items.len() {
            if items.len() == DNS_SERVICE_MAX {
                break;
            }
            if items[index].protocol == "doh" {
                let mut service = items[index].clone();
                service.protocol = "doh3".into();
                service.source = DNSPROXY_HTTP3_SOURCE.into();
                merge_service(&mut items, service);
            }
        }
    }
    items
}

/// Основные и резервные серверы doqd с настроенными адресами bootstrap.
pub fn parse_doqd(text: &str, source: &str) -> Vec<DnsService> {
    let directives = || {
        text.lines().filter_map(|line| {
            let mut words = line.split('#').next()?.split_ascii_whitespace();
            let key = words.next()?;
            let mut value = words.next()?;
            if let Some(quote @ ('\'' | '"')) = value.chars().next() {
                value = value.strip_prefix(quote)?.strip_suffix(quote)?;
            }
            Some((key, value))
        })
    };
    let mut bootstrap = String::new();
    for (key, value) in directives() {
        if key == "bootstrap" {
            add_bootstrap_endpoint(&mut bootstrap, value);
        }
    }
    let mut items = Vec::new();
    for (key, value) in directives() {
        if matches!(key, "upstream" | "fallback") {
            add_service(&mut items, value, source, Some(&bootstrap));
        }
    }
    items
}

/// С `port_value`: `strtoul`, 1..65535.
fn port_value(text: &str) -> u16 {
    let text = text.trim_start_matches(|ch: char| ch.is_ascii_whitespace());
    let digits = text.strip_prefix('+').unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return 0;
    }
    let mut value: u64 = 0;
    for byte in digits.bytes() {
        let Some(next) = value.checked_mul(10) else {
            return 0;
        };
        let Some(next) = next.checked_add(u64::from(byte - b'0')) else {
            return 0;
        };
        value = next;
    }
    if value == 0 || value > u64::from(u16::MAX) {
        0
    } else {
        value as u16
    }
}

/// C `read_keenetic`: вывод `ndmc -c "show dns-proxy"`.
pub fn parse_keenetic(status: &str) -> Vec<DnsService> {
    #[derive(Clone, Copy, PartialEq)]
    enum Section {
        None,
        Tls,
        Https,
    }
    let mut items = Vec::new();
    let mut section = Section::None;
    let mut server = Section::None;
    let mut source = "keenetic-system";
    let mut current = DnsService::default();
    let mut policy = KeeneticDnsPolicy::default();
    let flush =
        |items: &mut Vec<DnsService>, current: &mut DnsService, policy: &mut KeeneticDnsPolicy| {
            let mut policy = std::mem::take(policy);
            if policy.doh_format == "dnsm" {
                policy.doh_format.clear();
            }
            if current.protocol == "dot"
                && current.sni.is_empty()
                && !current.host.is_empty()
                && !host_is_ip(&current.host)
            {
                current.sni.clone_from(&current.host);
            }
            if policy != KeeneticDnsPolicy::default() {
                current.keenetic = Some(Box::new(policy));
            }
            add_candidate(items, std::mem::take(current));
        };
    for raw in status.lines() {
        let line = raw.trim_matches([' ', '\t', '\r']);
        match line {
            "proxy-tls:" | "proxy-tls-filters:" => {
                flush(&mut items, &mut current, &mut policy);
                source = if line == "proxy-tls:" {
                    "keenetic-system"
                } else {
                    "keenetic-filter"
                };
                section = Section::Tls;
                server = Section::None;
            }
            "proxy-https:" | "proxy-https-filters:" => {
                flush(&mut items, &mut current, &mut policy);
                source = if line == "proxy-https:" {
                    "keenetic-system"
                } else {
                    "keenetic-filter"
                };
                section = Section::Https;
                server = Section::None;
            }
            "proxy-status:" | "proxy-config:" | "proxy-stat:" | "proxy-safe:" => {
                flush(&mut items, &mut current, &mut policy);
                section = Section::None;
                server = Section::None;
            }
            "server-tls:" if section == Section::Tls => {
                flush(&mut items, &mut current, &mut policy);
                current.protocol = "dot".into();
                current.port = 853;
                current.path = "/".into();
                current.source = source.into();
                server = Section::Tls;
            }
            "server-https:" if section == Section::Https => {
                flush(&mut items, &mut current, &mut policy);
                current.protocol = "doh".into();
                current.port = 443;
                current.path = "/".into();
                current.source = source.into();
                server = Section::Https;
            }
            _ => {
                if server == Section::None {
                    continue;
                }
                if let Some((key, value)) = line.split_once(':') {
                    let value = value.trim();
                    match key {
                        "format" if server == Section::Https => {
                            policy.doh_format = value.to_ascii_lowercase().into()
                        }
                        "spki" => policy.spki = value.to_owned(),
                        "interface" => policy.interface = value.into(),
                        "domain" => policy.domain = value.into(),
                        _ => {}
                    }
                }
                if server == Section::Tls {
                    if let Some(rest) = line.strip_prefix("address:") {
                        let value = rest.trim_start_matches([' ', '\t']);
                        let end = value.find([' ', '\t']).unwrap_or(value.len());
                        if let Some(host) = safe_host(&value[..end]) {
                            current.host = host;
                        }
                    } else if let Some(rest) = line.strip_prefix("port:") {
                        let value = rest.trim_start_matches([' ', '\t']);
                        let end = value.find([' ', '\t']).unwrap_or(value.len());
                        let port = port_value(&value[..end]);
                        if port != 0 {
                            current.port = port;
                        }
                    } else if let Some(rest) = line.strip_prefix("sni:") {
                        let value = rest.trim_start_matches([' ', '\t']);
                        let end = value.find([' ', '\t']).unwrap_or(value.len());
                        if let Some(host) = safe_host(&value[..end]) {
                            current.sni = host;
                        }
                    }
                } else if server == Section::Https
                    && let Some(rest) = line.strip_prefix("uri:")
                {
                    let value = rest.trim_start_matches([' ', '\t']);
                    let uri = if matches!(value.as_bytes().first(), Some(b'\'' | b'"')) {
                        let quote = value.as_bytes()[0] as char;
                        let end = value[1..].find(quote).map_or(value.len(), |at| at + 1);
                        &value[1..end]
                    } else {
                        let end = value.find([' ', '\t', '\r']).unwrap_or(value.len());
                        &value[..end]
                    };
                    if let Some(parsed) =
                        dns_uri_parse(uri, Some(source)).filter(|entry| entry.protocol == "doh")
                    {
                        current = parsed;
                    }
                }
            }
        }
    }
    flush(&mut items, &mut current, &mut policy);
    items
}

/// Https → dnsproxy → doqd → Keenetic.
fn merge_service(items: &mut Vec<DnsService>, candidate: DnsService) {
    if let Some(existing) = items.iter_mut().find(|item| {
        item.protocol == candidate.protocol
            && item.host == candidate.host
            && item.port == candidate.port
            && item.sni == candidate.sni
            && item.path == candidate.path
            && item.keenetic == candidate.keenetic
    }) {
        if existing.bootstrap_dns.is_empty() && !candidate.bootstrap_dns.is_empty() {
            existing.bootstrap_dns = candidate.bootstrap_dns;
        }
        return;
    }
    if items.len() < DNS_SERVICE_MAX {
        items.push(candidate);
    }
}

/// Https → dnsproxy → doqd → Keenetic.
pub fn read_dns_services(
    https_dns_proxy: Option<&str>,
    dnsproxy: Option<&str>,
    doqd: Option<&str>,
    doqd_source: &str,
    keenetic_status: Option<&str>,
) -> Vec<DnsService> {
    let mut items = Vec::new();
    if let Some(text) = https_dns_proxy {
        for service in parse_https_dns_proxy(text) {
            merge_service(&mut items, service);
        }
    }
    let mut dnsproxy = dnsproxy.map(parse_dnsproxy).unwrap_or_default();
    for service in dnsproxy.extract_if(.., |service| service.source != DNSPROXY_HTTP3_SOURCE) {
        merge_service(&mut items, service);
    }
    if let Some(text) = doqd {
        let source = if doqd_source == "keenetic-doq-web" {
            "keenetic-doq-web"
        } else {
            "doqd"
        };
        for service in parse_doqd(text, source) {
            merge_service(&mut items, service);
        }
    }
    if let Some(text) = keenetic_status {
        for service in parse_keenetic(text) {
            merge_service(&mut items, service);
        }
    }
    for service in dnsproxy {
        merge_service(&mut items, service);
    }
    items
}

#[cfg(test)]
mod tests {
    use super::{DnsService, dns_service_match, dns_uri_parse};

    fn service(protocol: &str, host: &str, sni: &str, port: u16) -> DnsService {
        DnsService {
            protocol: protocol.into(),
            host: host.into(),
            sni: sni.into(),
            path: "/".into(),
            bootstrap_dns: String::new(),
            source: "test".into(),
            port,
            keenetic: None,
        }
    }

    #[test]
    fn dns_uri_parse_повторяет_донорские_схемы_и_порты() {
        let doh = dns_uri_parse("https://Dns.Example/Path?x=1#frag", Some("uci")).unwrap();
        assert_eq!(doh.protocol, "doh");
        assert_eq!(doh.host, "dns.example");
        assert_eq!(doh.sni, "dns.example");
        assert_eq!(doh.path, "/Path?x=1");
        assert_eq!(doh.port, 443);
        assert_eq!(doh.source, "uci");

        let dot = dns_uri_parse("TLS://1.1.1.1:8853", None).unwrap();
        assert_eq!(dot.protocol, "dot");
        assert_eq!(dot.host, "1.1.1.1");
        assert_eq!(dot.sni, "");
        assert_eq!(dot.path, "/");
        assert_eq!(dot.port, 8853);

        let doq = dns_uri_parse("quic://[2001:db8::1]", None).unwrap();
        assert_eq!(doq.protocol, "doq");
        assert_eq!(doq.host, "2001:db8::1");
        assert_eq!(doq.sni, "");
        assert_eq!(doq.port, 853);

        let scoped = dns_uri_parse("https://[fe80::1%25eth0]:8443", None).unwrap();
        assert_eq!(scoped.host, "fe80::1%25eth0");
        assert_eq!(scoped.sni, "");
        assert_eq!(scoped.path, "/");
    }

    #[test]
    fn dns_uri_parse_отвергает_донорские_негодные_формы() {
        for uri in [
            "",
            "http://dns.example",
            "https://",
            "https://:443",
            "https://dns.example:0",
            "https://dns.example:65536",
            "https://dns.example:abc",
            "https://dns.example/a b",
            "https://dns.example/a\\b",
            "https://dns.example/a\"b",
            "https://dns.example:1:2",
            "https://[2001:db8::1",
            "https://[2001:db8::1]x",
            "https://user@:443",
        ] {
            assert!(dns_uri_parse(uri, None).is_none(), "принят {uri}");
        }
    }

    #[test]
    fn dnsproxy_h3_upstream_preserves_url_and_uses_udp() {
        let configuration = "
config dnsproxy 'global'
  option enabled '1'
  option http3 '1'
config dnsproxy 'servers'
  list upstream 'h3://DNS.Example:8443/query?profile=one'
  list upstream 'https://dns.example/query'
  list bootstrap '192.0.2.8'
";
        let services = super::parse_dnsproxy(configuration);
        assert_eq!(services.len(), 3);
        let h3 = &services[0];
        assert_eq!(h3.protocol, "doh3");
        assert_eq!(h3.transport(), 17);
        assert_eq!(h3.sni, "dns.example");
        assert_eq!(h3.port, 8443);
        assert_eq!(h3.path, "/query?profile=one");
        assert_eq!(h3.bootstrap_dns, "192.0.2.8");
        assert_eq!(services[1].protocol, "doh");
        assert_eq!(services[1].transport(), 6);
        assert_eq!(services[2].protocol, "doh3");
        assert_eq!(services[2].port, 443);
        assert_eq!(services[2].path, "/query");
        assert_eq!(services[2].source, "dnsproxy-http3");
    }

    #[test]
    fn dnsproxy_keeps_query_in_identity_but_cannot_verify_that_profile() {
        let config = "
config dnsproxy 'global'
 option http3 '1'
config dnsproxy 'servers'
 list upstream 'https://resolver.example/query?profile=a%2Fb'
 list fallback 'h3://resolver.example:8443/query?profile=a%2Fb'
";
        let services = super::parse_dnsproxy(config);
        assert_eq!(services.len(), 3);
        for service in services {
            assert_eq!(service.path, "/query?profile=a%2Fb");
            assert!(service.verification_limitation().is_some());
            let no_profile = super::DnsService {
                path: "/query".into(),
                ..service.clone()
            };
            assert_eq!(no_profile.verification_limitation(), None);
            assert_ne!(service.profile_id(), no_profile.profile_id());
        }
        let other_proxy = super::dns_uri_parse(
            "https://resolver.example/query?profile=a%2Fb",
            Some("https-dns-proxy"),
        )
        .unwrap();
        assert_eq!(other_proxy.verification_limitation(), None);
    }

    #[test]
    fn dnsproxy_fallback_keeps_explicit_http3_separate_from_the_optional_transport() {
        let configuration = "
config dnsproxy 'global'
  option enabled '1'
  option http3 'on'
config dnsproxy 'servers'
  list fallback 'h3://[2001:db8::8]:8443/query?profile=a%2Fb'
  list fallback 'tls://198.51.100.2'
  list upstream 'https://[2001:db8::8]:8443/query?profile=a%2Fb'
  list bootstrap '192.0.2.8'
config other 'other'
  list fallback 'h3://ignored.example/query'
";
        let enabled = super::parse_dnsproxy(configuration);
        assert_eq!(enabled.len(), 3);
        assert_eq!(enabled[0].protocol, "doh");
        assert_eq!(enabled[1].protocol, "doh3");
        assert_eq!(enabled[1].source, "dnsproxy");
        assert_eq!(enabled[1].host, "2001:db8::8");
        assert_eq!(enabled[1].port, 8443);
        assert_eq!(enabled[1].path, "/query?profile=a%2Fb");
        assert_eq!(enabled[1].bootstrap_dns, "192.0.2.8");
        assert_eq!(enabled[2].protocol, "dot");
        let disabled = configuration.replace("http3 'on'", "http3 'off'");
        assert_eq!(super::parse_dnsproxy(&disabled), enabled);
    }

    #[test]
    fn optional_dnsproxy_http3_leaves_room_for_an_explicit_doqd_server() {
        use std::fmt::Write;
        let mut configuration = String::from(
            "config dnsproxy 'global'\n option enabled '1'\n option http3 '1'\n\
             config dnsproxy 'servers'\n",
        );
        for index in 0..super::DNS_SERVICE_MAX - 1 {
            writeln!(
                configuration,
                " list upstream 'https://dns-{index}.example/query'"
            )
            .unwrap();
        }
        let services = super::read_dns_services(
            None,
            Some(&configuration),
            Some("upstream quic://192.0.2.8"),
            "doqd",
            None,
        );
        assert_eq!(services.len(), super::DNS_SERVICE_MAX);
        assert_eq!(services.last().unwrap().protocol, "doq");
        assert!(services.iter().all(|service| service.protocol != "doh3"));
    }

    #[test]
    fn dns_service_match_повторяет_донорский_порядок_и_транспорт() {
        let items = vec![
            service("dot", "dot.example", "dot.example", 853),
            service("doh", "doh.example", "doh.example", 443),
            service("doq", "doq.example", "doq.example", 853),
            service("doh", "1.1.1.1", "", 443),
        ];
        assert_eq!(
            dns_service_match(&items, Some("DOH.EXAMPLE"), None, 443, 6)
                .map(|item| item.host.as_str()),
            Some("doh.example")
        );
        assert_eq!(
            dns_service_match(&items, Some("DOQ.EXAMPLE"), None, 853, 17)
                .map(|item| item.host.as_str()),
            Some("doq.example")
        );
        assert!(
            dns_service_match(&items, Some("DOQ.EXAMPLE"), None, 853, 6).is_none(),
            "doq не матчится по TCP"
        );
        assert_eq!(
            dns_service_match(&items, None, Some("1.1.1.1"), 443, 6).map(|item| item.host.as_str()),
            Some("1.1.1.1")
        );
        assert!(dns_service_match(&items, None, None, 443, 6).is_none());
        assert!(dns_service_match(&items, Some("dot.example"), None, 0, 6).is_none());
        assert!(dns_service_match(&items, Some("dot.example"), None, 853, 1).is_none());
    }

    #[test]
    fn parse_https_dns_proxy_читает_uci_как_c() {
        let text = r#"
config https-dns-proxy 'a'
    option enabled '1'
    option bootstrap_dns '1.1.1.1,8.8.8.8'
    option resolver_url 'https://dns.example/dns-query'
    option resolver_url 'tls://dot.example'

config https-dns-proxy 'b'
    option enabled '0'
    option resolver_url 'https://disabled.example/dns-query'

config other 'x'
"#;
        let services = super::parse_https_dns_proxy(text);
        assert_eq!(services.len(), 2);
        assert_eq!(services[0].protocol, "doh");
        assert_eq!(services[0].host, "dns.example");
        assert_eq!(services[0].path, "/dns-query");
        assert_eq!(services[0].bootstrap_dns, "1.1.1.1,8.8.8.8");
        assert_eq!(services[1].protocol, "dot");
        assert_eq!(services[1].host, "dot.example");
        assert_eq!(services[1].port, 853);
        assert_eq!(services[1].bootstrap_dns, "1.1.1.1,8.8.8.8");
    }

    #[test]
    fn parse_dnsproxy_читает_глобальный_флаг_bootstrap_и_upstream() {
        let text = r#"
config dnsproxy 'global'
    option enabled '1'

config dnsproxy 'servers'
    list bootstrap '1.1.1.1'
    list bootstrap '[2001:db8::1]:53'
    list bootstrap 'not-an-ip'
    list upstream 'https://dns.example/dns-query'
    list upstream 'tls://dot.example'

config dnsproxy 'global'
    option enabled '0'
"#;
        // Последний global enabled=0 отключает чтение целиком, как C.
        assert!(super::parse_dnsproxy(text).is_empty());

        let enabled = text.replace("option enabled '0'", "option enabled '1'");
        let services = super::parse_dnsproxy(&enabled);
        assert_eq!(services.len(), 2);
        assert_eq!(services[0].bootstrap_dns, "1.1.1.1,2001:db8::1");
        assert_eq!(services[0].host, "dns.example");
        assert_eq!(services[1].host, "dot.example");
        assert_eq!(services[1].port, 853);
        assert_eq!(services[1].bootstrap_dns, "1.1.1.1,2001:db8::1");
    }

    #[cfg(unix)]
    #[test]
    fn dnsproxy_использует_настроенный_порт_bootstrap() {
        use std::net::{IpAddr, UdpSocket};
        use std::time::Duration;

        for host in ["127.0.0.1", "::1"] {
            let server = UdpSocket::bind((host, 0)).unwrap();
            server
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let endpoint = server.local_addr().unwrap();
            assert_ne!(endpoint.port(), 53);
            let services = super::parse_dnsproxy(&format!(
                "config dnsproxy 'servers'\n\
                 list bootstrap '{endpoint}'\n\
                 list bootstrap '{endpoint}'\n\
                 list bootstrap '[::1]:0'\n\
                 list bootstrap '127.0.0.1:65536'\n\
                 list upstream 'https://bootstrap.example/dns-query'\n"
            ));
            let service = &services[0];
            assert_eq!(service.bootstrap_dns, endpoint.to_string());
            let responder = std::thread::spawn(move || {
                let mut query = [0; 512];
                let (length, client) = server.recv_from(&mut query).unwrap();
                let id = u16::from_be_bytes(query[..2].try_into().unwrap());
                let (response, qname) = a_response(id, false, 0, 1);
                assert_eq!(&query[12..length - 4], qname);
                server.send_to(&response, client).unwrap();
            });
            let result = super::dns_resolve_bootstrap_for_family(
                &service.host,
                &service.bootstrap_dns,
                0,
                Some(4),
            );
            responder.join().unwrap();
            assert_eq!(result, Some(IpAddr::from([203, 0, 113, 7])));
        }
    }

    #[test]
    fn parse_doqd_читает_upstream_и_fallback_с_кавычками() {
        let text = r#"
upstream https://dns.example/dns-query
fallback 'tls://dot.example'
upstream "quic://[2001:db8::1]"
bootstrap 192.0.2.53
bootstrap '[2001:db8::53]:53' # IPv6
bootstrap 192.0.2.53
bootstrap invalid.example
# upstream https://ignored.example/
"#;
        let services = super::parse_doqd(text, "doqd");
        assert_eq!(services.len(), 3);
        assert_eq!(services[0].protocol, "doh");
        assert_eq!(services[1].protocol, "dot");
        assert_eq!(services[2].protocol, "doq");
        assert_eq!(services[2].host, "2001:db8::1");
        assert_eq!(services[0].source, "doqd");
        for service in services {
            assert_eq!(service.bootstrap_dns, "192.0.2.53,2001:db8::53");
        }
    }

    #[test]
    fn keenetic_spki_decodes_a_sha256_pin_and_requires_sni_for_dot() {
        let good = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let status = |pin: &str, sni: &str| {
            super::parse_keenetic(&format!(
                "proxy-tls:\nserver-tls:\n  address: 192.0.2.8\n  spki: {pin}\n  sni: {sni}\n"
            ))
            .remove(0)
        };
        let service = status(&format!("'{good}'"), "resolver.example");
        assert_eq!(service.spki_pin(), Ok(Some([0; 32])));
        assert_eq!(service.verification_limitation(), None);
        assert!(
            status(good, "")
                .verification_limitation()
                .unwrap()
                .contains("SNI")
        );
        assert!(status(&good[..43], "resolver.example").spki_pin().is_err());
        assert!(status("Zm9v", "resolver.example").spki_pin().is_err());
    }

    #[test]
    fn parse_keenetic_читает_tls_https_и_фильтры() {
        let status = r#"
proxy-status:
  dns_server = 127.0.0.1:40500 .
  dns_server = 192.0.2.1 .
proxy-tls:
server-tls:
  address: 1.1.1.1
  port: 853
  sni: dot.example
server-tls:
  address: 2001:db8::1
proxy-tls-filters:
  server-tls:
    sni: tls-filter.example
    address: resolver-filter.example
    port: 8853
  server-tls:
    address: 1.1.1.1
    sni: dot.example
proxy-https:
server-https:
  uri: 'https://dns.example/dns-query?profile=one'
  format: dnsm
proxy-https-filters:
server-https:
  uri: https://filter.example:8443/dns-query?profile=two
server-https:
  uri: https://dns.example/dns-query?profile=one
  format: json
server-https:
  uri: https://192.0.2.9/dns-query
  spki: configured-key
server-https:
  uri: https://192.0.2.10/dns-query
  interface: ISP2
server-https:
  uri: https://192.0.2.11/dns-query
  domain: internal.example
proxy-status:
server-https:
  uri: https://outside.example/dns-query
"#;
        let services = super::read_dns_services(
            None,
            None,
            Some("upstream quic://[2001:db8::3]\n"),
            "keenetic-doq-web",
            Some(status),
        );
        assert_eq!(services[0].protocol, "doq");
        assert_eq!(services[0].source, "keenetic-doq-web");
        let services = &services[1..];
        assert_eq!(services.len(), 9);
        assert_eq!(services[0].protocol, "dot");
        assert_eq!(services[0].host, "1.1.1.1");
        assert_eq!(services[0].sni, "dot.example");
        assert_eq!(services[1].protocol, "dot");
        assert_eq!(services[1].host, "2001:db8::1");
        assert_eq!(services[2].protocol, "dot");
        assert_eq!(services[2].host, "resolver-filter.example");
        assert_eq!(services[2].sni, "tls-filter.example");
        assert_eq!(services[2].port, 8853);
        assert_eq!(services[2].source, "keenetic-filter");
        assert_eq!(services[3].host, "dns.example");
        assert_eq!(services[3].path, "/dns-query?profile=one");
        assert_eq!(services[3].source, "keenetic-system");
        assert_eq!(services[3].verification_limitation(), None);
        assert_eq!(services[4].port, 8443);
        assert_eq!(services[4].path, "/dns-query?profile=two");
        assert_eq!(services[4].source, "keenetic-filter");
        assert_eq!(services[5].host, services[3].host);
        assert!(services[5].uses_doh_json());
        assert_eq!(services[5].verification_limitation(), None);
        for (service, explanation) in services[6..].iter().zip(["SPKI", "интерфейсу", "домена"])
        {
            assert!(
                service
                    .verification_limitation()
                    .unwrap()
                    .contains(explanation)
            );
        }
    }

    #[test]
    fn read_dns_services_объединяет_источники_и_сохраняет_bootstrap() {
        let https = r#"
config https-dns-proxy 'a'
    option bootstrap_dns '1.1.1.1'
    option resolver_url 'https://dns.example/dns-query'
"#;
        let doqd = "upstream https://dns.example/dns-query\n";
        let services = super::read_dns_services(Some(https), None, Some(doqd), "doqd", None);
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].source, "https-dns-proxy");
        assert_eq!(services[0].bootstrap_dns, "1.1.1.1");
    }

    const HTTPS_FIXTURE: &str = r#"
config https-dns-proxy 'a'
    option enabled '1'
    option bootstrap_dns '1.1.1.1,8.8.8.8'
    option resolver_url 'https://dns.example/dns-query'
    option resolver_url 'tls://dot.example'

config https-dns-proxy 'b'
    option enabled '0'
    option resolver_url 'https://disabled.example/dns-query'

config other 'x'
"#;

    const DNSPROXY_FIXTURE: &str = r#"
config dnsproxy 'global'
    option enabled '1'

config dnsproxy 'servers'
    list bootstrap '1.1.1.1'
    list bootstrap '[2001:db8::1]:53'
    list bootstrap 'not-an-ip'
    list upstream 'https://dns.example/dns-query'
    list upstream 'tls://dot.example'
    list upstream 'https://dns.example/dns-query'
"#;

    const DOQD_FIXTURE: &str = r#"
upstream https://dns.example/dns-query
fallback 'tls://dot.example'
upstream "quic://[2001:db8::1]"
# upstream https://ignored.example/
"#;

    const KEENETIC_FIXTURE: &str = r#"
proxy-tls:
server-tls:
  address: 1.1.1.1
  port: 853
  sni: dot.example
server-tls:
  address: 2001:db8::1
proxy-https:
server-https:
  address: 9.9.9.9
  uri: https://keenetic.example/dns-query
proxy-https-filters:
"#;

    fn print_services(prefix: char, items: &[super::DnsService]) {
        for (index, service) in items.iter().enumerate() {
            println!(
                "{prefix}{index} {}|{}|{}|{}|{}|{}|{}",
                service.protocol,
                service.host,
                service.sni,
                service.path,
                service.bootstrap_dns,
                service.source,
                service.port
            );
        }
    }

    #[test]
    #[ignore]
    fn dns_config_readers_trace() {
        print_services('A', &super::parse_https_dns_proxy(HTTPS_FIXTURE));
        print_services('B', &super::parse_dnsproxy(DNSPROXY_FIXTURE));
        print_services('C', &super::parse_doqd(DOQD_FIXTURE, "doqd"));
        print_services('D', &super::parse_keenetic(KEENETIC_FIXTURE));
        print_services(
            'E',
            &super::read_dns_services(
                Some(HTTPS_FIXTURE),
                Some(DNSPROXY_FIXTURE),
                Some(DOQD_FIXTURE),
                "doqd",
                Some(KEENETIC_FIXTURE),
            ),
        );
    }

    #[test]
    #[ignore]
    fn dns_config_trace() {
        let uris = [
            "https://dns.example/Path?x=1#frag",
            "TLS://1.1.1.1:8853",
            "quic://[2001:db8::1]",
            "https://[fe80::1%25eth0]:8443",
            "https://user@dns.example:8443/a",
            "https://dns.example?x=1",
            "https://dns.example#frag",
            "https://dns.example/",
            "https://dns.example:+443",
            "https://dns.example: 443",
            "https://dns.example:000443",
            "https://dns.example:-0",
            "https://dns.example/a b",
            "https://dns.example/a\\b",
            "https://dns.example/a\"b",
            "https://dns.example:0",
            "https://dns.example:65536",
            "https://dns.example:abc",
            "http://dns.example",
            "https://",
            "https://[2001:db8::1",
            "https://[2001:db8::1]x",
        ];
        for (index, uri) in uris.iter().enumerate() {
            match dns_uri_parse(uri, Some("SrC")) {
                None => println!("P{index} fail"),
                Some(parsed) => println!(
                    "P{index} ok {}|{}|{}|{}|{}|{}|{}",
                    parsed.protocol,
                    parsed.host,
                    parsed.sni,
                    parsed.path,
                    parsed.port,
                    parsed.source,
                    parsed.bootstrap_dns
                ),
            }
        }

        let items = vec![
            service("dot", "dot.example", "dot.example", 853),
            service("doh", "doh.example", "doh.example", 443),
            service("doq", "doq.example", "doq.example", 853),
            service("doh", "1.1.1.1", "", 443),
        ];
        let cases: [(&str, Option<&str>, Option<&str>, u16, u8); 9] = [
            ("M0", Some("DOH.EXAMPLE"), None, 443, 6),
            ("M1", Some("DOQ.EXAMPLE"), None, 853, 17),
            ("M2", Some("DOQ.EXAMPLE"), None, 853, 6),
            ("M3", None, Some("1.1.1.1"), 443, 6),
            ("M4", Some("dot.example"), None, 853, 6),
            ("M5", None, None, 443, 6),
            ("M6", Some("dot.example"), None, 0, 6),
            ("M7", Some("dot.example"), None, 853, 1),
            ("M8", Some("unknown"), None, 443, 6),
        ];
        for (name, query, ip, port, transport) in cases {
            match dns_service_match(&items, query, ip, port, transport) {
                None => println!("{name} none"),
                Some(found) => println!("{name} {}", found.host),
            }
        }
    }

    #[test]
    fn dns_name_encode_повторяет_донорские_метки() {
        assert_eq!(
            super::dns_name_encode("Example.COM").unwrap(),
            b"\x07example\x03com\x00"
        );
        assert_eq!(
            super::dns_name_encode("a-b.example").unwrap(),
            b"\x03a-b\x07example\x00"
        );
        for bad in ["", "a..b", ".a", "a_b", "a b", "a/b"] {
            assert!(super::dns_name_encode(bad).is_none(), "принят {bad:?}");
        }
        let long_label = "a".repeat(64);
        assert!(super::dns_name_encode(&long_label).is_none());
        let long_name = std::iter::repeat_n("abcdefghi", 29)
            .collect::<Vec<_>>()
            .join(".");
        assert!(super::dns_name_encode(&long_name).is_none());
    }

    fn a_response(id: u16, tc: bool, rcode: u8, class: u16) -> (Vec<u8>, Vec<u8>) {
        let qname = super::dns_name_encode("bootstrap.example").unwrap();
        let mut packet = Vec::new();
        packet.extend_from_slice(&id.to_be_bytes());
        packet.push(0x81);
        packet.push(0x80 | u8::from(tc) << 1 | rcode);
        packet.extend_from_slice(&1_u16.to_be_bytes());
        packet.extend_from_slice(&1_u16.to_be_bytes());
        packet.extend_from_slice(&0_u16.to_be_bytes());
        packet.extend_from_slice(&0_u16.to_be_bytes());
        packet.extend_from_slice(&qname);
        packet.extend_from_slice(&1_u16.to_be_bytes());
        packet.extend_from_slice(&1_u16.to_be_bytes());
        packet.extend_from_slice(&[0xc0, 0x0c]);
        packet.extend_from_slice(&1_u16.to_be_bytes());
        packet.extend_from_slice(&class.to_be_bytes());
        packet.extend_from_slice(&60_u32.to_be_bytes());
        packet.extend_from_slice(&4_u16.to_be_bytes());
        packet.extend_from_slice(&[203, 0, 113, 7]);
        (packet, qname)
    }

    #[test]
    fn dns_response_address_повторяет_донорские_проверки() {
        let (packet, qname) = a_response(0x1234, false, 0, 1);
        assert_eq!(
            super::dns_response_address(&packet, 0x1234, &qname, 1),
            Some(std::net::IpAddr::from([203, 0, 113, 7]))
        );
        assert!(super::dns_response_address(&packet, 0x1235, &qname, 1).is_none());
        assert!(super::dns_response_address(&packet, 0x1234, &qname, 28).is_none());
        let (truncated, _) = a_response(0x1234, true, 0, 1);
        assert!(super::dns_response_address(&truncated, 0x1234, &qname, 1).is_none());
        let (rcode, _) = a_response(0x1234, false, 3, 1);
        assert!(super::dns_response_address(&rcode, 0x1234, &qname, 1).is_none());
        let (wrong_class, _) = a_response(0x1234, false, 0, 3);
        assert!(super::dns_response_address(&wrong_class, 0x1234, &qname, 1).is_none());

        // AAAA-ответ.
        let mut aaaa = packet.clone();
        let qtype_at = 12 + qname.len();
        aaaa[qtype_at..qtype_at + 2].copy_from_slice(&28_u16.to_be_bytes());
        aaaa.truncate(qtype_at + 4);
        aaaa.extend_from_slice(&[0xc0, 0x0c]);
        aaaa.extend_from_slice(&28_u16.to_be_bytes());
        aaaa.extend_from_slice(&1_u16.to_be_bytes());
        aaaa.extend_from_slice(&60_u32.to_be_bytes());
        aaaa.extend_from_slice(&16_u16.to_be_bytes());
        let address = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];
        aaaa.extend_from_slice(&address);
        assert_eq!(
            super::dns_response_address(&aaaa, 0x1234, &qname, 28),
            Some(std::net::IpAddr::from(address))
        );
    }

    #[test]
    fn dns_skip_name_ограничивает_compression_прыжки() {
        let mut offset = 0;
        assert!(super::dns_skip_name(b"\x03one\x03two\x00tail", &mut offset));
        assert_eq!(offset, 9);
        // Указатель назад на терминатор; offset — после указателя.
        let mut offset = 0;
        assert!(super::dns_skip_name(b"\x03one\xc0\x06\x00", &mut offset));
        assert_eq!(offset, 6);
        // Петля: указатель на самого себя.
        let mut offset = 0;
        assert!(!super::dns_skip_name(b"\xc0\x00", &mut offset));
        // Указатель за пределы пакета.
        let mut offset = 0;
        assert!(!super::dns_skip_name(b"\xc0\xff", &mut offset));
    }

    #[test]
    fn dns_bootstrap_vectors_differential() {
        let names = [
            "Example.COM",
            "a-b.example",
            "",
            "a..b",
            ".a",
            "a_b",
            "a b",
            "abcdefghijklmnopqrstuvwxyz.ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        ];
        let mut out = String::new();
        for name in names {
            let encoded = super::dns_name_encode(name);
            let hex = encoded
                .as_ref()
                .map(|bytes| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>())
                .unwrap_or_default();
            out.push_str(&format!(
                "E|{name}|{}|{hex}\n",
                if encoded.is_some() { 1 } else { 0 }
            ));
        }
        let skips: [(&[u8], usize); 4] = [
            (b"\x03one\x03two\x00tail", 11),
            (b"\x03one\xc0\x06\x00", 7),
            (b"\xc0\x00", 2),
            (b"\xc0\xff", 2),
        ];
        for (case, (packet, len)) in skips.iter().enumerate() {
            let mut offset = 0;
            let ok = super::dns_skip_name(&packet[..*len], &mut offset);
            out.push_str(&format!("S|{case}|{}|{offset}\n", if ok { 1 } else { 0 }));
        }
        let (_, qname) = a_response(0x1234, false, 0, 1);
        let cases: [(&str, u16, bool, u8, u16, bool); 6] = [
            ("a", 1, false, 0, 1, false),
            ("aaaa", 28, false, 0, 1, false),
            ("wrong_id", 1, false, 0, 1, true),
            ("tc", 1, true, 0, 1, false),
            ("rcode", 1, false, 3, 1, false),
            ("class3", 1, false, 0, 3, false),
        ];
        for (name, qtype, tc, rcode, class, wrong_id) in cases {
            let (mut response, qname_for_case) = a_response(0x1234, tc, rcode, class);
            let qtype_at = 12 + qname_for_case.len();
            response[qtype_at..qtype_at + 2].copy_from_slice(&qtype.to_be_bytes());
            response[qtype_at + 2..qtype_at + 4].copy_from_slice(&class.to_be_bytes());
            response.truncate(qtype_at + 4);
            response.extend_from_slice(&[0xc0, 0x0c]);
            response.extend_from_slice(&qtype.to_be_bytes());
            response.extend_from_slice(&1_u16.to_be_bytes());
            response.extend_from_slice(&60_u32.to_be_bytes());
            if qtype == 1 {
                response.extend_from_slice(&4_u16.to_be_bytes());
                response.extend_from_slice(&[203, 0, 113, 7]);
            } else {
                response.extend_from_slice(&16_u16.to_be_bytes());
                response.extend_from_slice(&[
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7,
                ]);
            }
            let id = if wrong_id { 0x1235 } else { 0x1234 };
            let parsed = super::dns_response_address(&response, id, &qname, qtype);
            out.push_str(&format!(
                "R|{name}|{}|{}\n",
                if parsed.is_some() { 1 } else { 0 },
                parsed.map(|ip| ip.to_string()).unwrap_or_default()
            ));
        }
        if let Ok(path) = std::env::var("R2O_DNS_BOOTSTRAP_VECTORS") {
            std::fs::write(path, out.clone()).unwrap();
        }
        assert!(out.contains("R|a|1|203.0.113.7\n"));
        assert!(out.contains("R|aaaa|1|2001:db8::7\n"));
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "нужен bind UDP/53: запускать в unshare -Urn через differential"]
    fn dns_bootstrap_loopback() {
        use std::net::{IpAddr, UdpSocket};
        use std::time::Duration;

        let server = UdpSocket::bind(("127.0.0.1", 53)).unwrap();
        server
            .set_read_timeout(Some(Duration::from_millis(400)))
            .unwrap();
        let thread = std::thread::spawn(move || {
            for _ in 0..2 {
                let mut request = [0_u8; 1024];
                let Ok((got, peer)) = server.recv_from(&mut request) else {
                    break;
                };
                let qname = super::dns_name_encode("bootstrap.example").unwrap();
                let qtype_at = 12 + qname.len();
                let qtype = u16::from_be_bytes([request[qtype_at], request[qtype_at + 1]]);
                let mut response = Vec::new();
                response.extend_from_slice(&request[..2]);
                response.extend_from_slice(&[0x81, 0x80]);
                response.extend_from_slice(&1_u16.to_be_bytes());
                response.extend_from_slice(&1_u16.to_be_bytes());
                response.extend_from_slice(&0_u16.to_be_bytes());
                response.extend_from_slice(&0_u16.to_be_bytes());
                response.extend_from_slice(&request[12..qtype_at + 4]);
                response.extend_from_slice(&[0xc0, 0x0c]);
                response.extend_from_slice(&qtype.to_be_bytes());
                response.extend_from_slice(&1_u16.to_be_bytes());
                response.extend_from_slice(&60_u32.to_be_bytes());
                if qtype == 1 {
                    response.extend_from_slice(&4_u16.to_be_bytes());
                    response.extend_from_slice(&[203, 0, 113, 7]);
                } else {
                    response.extend_from_slice(&16_u16.to_be_bytes());
                    response.extend_from_slice(&[
                        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7,
                    ]);
                }
                let _ = server.send_to(&response, peer);
                let _ = got;
            }
        });
        let resolved = super::dns_resolve_bootstrap("bootstrap.example", "127.0.0.1", 0);
        assert_eq!(resolved, Some(IpAddr::from([203, 0, 113, 7])));
        thread.join().unwrap();
        let literal = super::dns_resolve_bootstrap("203.0.113.9", "127.0.0.1", 0);
        assert_eq!(literal, Some(IpAddr::from([203, 0, 113, 9])));
        let bad = super::dns_resolve_bootstrap("bootstrap.example", "not-an-ip", 0);
        assert!(bad.is_none());
        if let Ok(path) = std::env::var("R2O_DNS_BOOTSTRAP_LOOPBACK") {
            let text = format!(
                "a {} {}\nliteral {} {}\nbad {} {}\n",
                u8::from(resolved.is_some()),
                resolved.map(|ip| ip.to_string()).unwrap_or_default(),
                u8::from(literal.is_some()),
                literal.map(|ip| ip.to_string()).unwrap_or_default(),
                u8::from(bad.is_some()),
                bad.map(|ip| ip.to_string()).unwrap_or_default(),
            );
            std::fs::write(path, text).unwrap();
        }
    }
}

#[cfg(test)]
mod layout_tests {
    #[test]
    fn компактная_раскладка_структур() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(std::mem::size_of::<super::DnsService>(), 160);
            assert_eq!(std::mem::align_of::<super::DnsService>(), 8);
        }
        #[cfg(target_pointer_width = "32")]
        {
            assert_eq!(std::mem::size_of::<super::DnsService>(), 80);
            assert_eq!(std::mem::align_of::<super::DnsService>(), 4);
        }
    }
}
