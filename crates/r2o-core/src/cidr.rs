//! Общий индекс адресных списков. Разбор, сортировка и устранение вложенных
//! сетей выполняются при загрузке, исходные строки с комментариями не меняются.
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

pub const USER_FILE: &str = "user-cidr.txt";
pub const MAX_BYTES: usize = 64 * 1024;

#[derive(Default, Debug, Eq, PartialEq)]
pub struct Cidrs {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

fn normalize<T: Ord + Copy>(ranges: &mut Vec<(T, T)>) {
    ranges.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    let mut previous = None;
    ranges.retain(|&(_, end)| {
        if previous.is_some_and(|last| end <= last) {
            return false;
        }
        previous = Some(end);
        true
    });
}

fn matches<T: Ord + Copy>(ranges: &[(T, T)], ip: T) -> bool {
    let i = ranges.partition_point(|&(start, _)| start <= ip);
    i > 0 && ip <= ranges[i - 1].1
}

pub fn endpoint_ip(value: &str) -> Option<IpAddr> {
    value
        .parse::<SocketAddr>()
        .ok()
        .map(|addr| addr.ip())
        .or_else(|| value.parse().ok())
}

impl Cidrs {
    /// Штатные IPv4-списки могут содержать служебные или повреждённые строки.
    pub fn provider_v4(text: &str) -> Self {
        Self::parse(text, false).unwrap_or_default()
    }

    pub fn user(text: &str) -> io::Result<Self> {
        if text.len() > MAX_BYTES || text.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Список должен быть текстом до 64 КиБ",
            ));
        }
        Self::parse(text, true)
    }

    pub fn read_text(state: &Path) -> io::Result<String> {
        let path = state.join(USER_FILE);
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(String::new()),
            Err(e) => return Err(e),
            Ok(m) if !m.is_file() || m.len() > MAX_BYTES as u64 => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Ожидается обычный файл до 64 КиБ",
                ));
            }
            _ => {}
        }
        let mut text = String::new();
        std::fs::File::open(path)?
            .take(MAX_BYTES as u64 + 1)
            .read_to_string(&mut text)?;
        Ok(text)
    }

    pub fn load(state: &Path) -> io::Result<Self> {
        Self::user(&Self::read_text(state)?)
    }

    fn parse(text: &str, strict: bool) -> io::Result<Self> {
        let mut nets = Self::default();
        for (i, line) in text.lines().enumerate() {
            let item = line.split('#').next().unwrap_or_default().trim();
            if item.is_empty() {
                continue;
            }
            let (addr, bits) = match item.split_once('/') {
                Some((ip, mask)) if mask.bytes().all(|b| b.is_ascii_digit()) => {
                    (ip, mask.parse::<u8>().ok())
                }
                None if strict => (item, Some(if item.contains(':') { 128 } else { 32 })),
                _ => ("", None),
            };
            match (addr.parse::<IpAddr>(), bits) {
                (Ok(IpAddr::V4(ip)), Some(n @ 0..=32)) => {
                    let host = u32::MAX.checked_shr(n.into()).unwrap_or(0);
                    let ip = u32::from(ip);
                    nets.v4.push((ip & !host, ip | host));
                }
                (Ok(IpAddr::V6(ip)), Some(n @ 0..=128)) if strict => {
                    let host = u128::MAX.checked_shr(n.into()).unwrap_or(0);
                    let ip = u128::from(ip);
                    nets.v6.push((ip & !host, ip | host));
                }
                _ if strict => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Строка {} содержит неверный IP или CIDR", i + 1),
                    ));
                }
                _ => {}
            }
        }
        normalize(&mut nets.v4);
        normalize(&mut nets.v6);
        Ok(nets)
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v) => matches(&self.v4, u32::from(v)),
            IpAddr::V6(v) => matches(&self.v6, u128::from(v)),
        }
    }

    pub fn contains_endpoint(&self, endpoint: &str) -> bool {
        !self.is_empty() && endpoint_ip(endpoint).is_some_and(|ip| self.contains(ip))
    }

    pub fn networks(&self, version: u8) -> impl Iterator<Item = String> + '_ {
        let v4 = if version == 4 { &self.v4[..] } else { &[] };
        let v6 = if version == 6 { &self.v6[..] } else { &[] };
        v4.iter()
            .map(|&(a, b)| format!("{}/{}", Ipv4Addr::from(a), (a ^ b).leading_zeros()))
            .chain(
                v6.iter()
                    .map(|&(a, b)| format!("{}/{}", Ipv6Addr::from(a), (a ^ b).leading_zeros())),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn host_bits_duplicates_boundaries_and_comments() {
        let c=Cidrs::user("# VPN\n192.0.2.127 # A\r\n192.0.2.65/26\n192.0.2.64/26\n192.0.2.129\n2001:db8::3/127\n2001:db8::2\n::1").unwrap();
        assert_eq!(
            c.networks(4).collect::<Vec<_>>(),
            ["192.0.2.64/26", "192.0.2.129/32"]
        );
        assert_eq!(
            c.networks(6).collect::<Vec<_>>(),
            ["::1/128", "2001:db8::2/127"]
        );
        for ep in [
            "192.0.2.64:80",
            "192.0.2.127",
            "192.0.2.129",
            "[2001:db8::3]:443",
            "::1",
        ] {
            assert!(c.contains_endpoint(ep));
        }
        for ep in ["192.0.2.63", "192.0.2.128", "2001:db8::4", "example.org"] {
            assert!(!c.contains_endpoint(ep));
        }
    }
    #[test]
    fn strict_user_and_tolerant_provider() {
        for invalid in [
            "::/129",
            "1.2.3.4/33",
            "::/+1",
            "host",
            "1.1.1.1:53",
            "::1; echo",
            "1.1.1.1 2.2.2.2",
            "::1/",
            "::1\0",
        ] {
            assert!(Cidrs::user(invalid).is_err());
        }
        assert!(Cidrs::user("# only").unwrap().is_empty());
        let c = Cidrs::provider_v4("bad\n::/0\n192.0.2.1\n203.0.113.0/24");
        assert_eq!(c.networks(4).count(), 1);
        assert!(!c.contains_endpoint("::1"));
        let all = Cidrs::user("0.0.0.0/0\n::/0").unwrap();
        assert!(all.contains_endpoint("255.255.255.255") && all.contains_endpoint("ffff::"));
    }
}
