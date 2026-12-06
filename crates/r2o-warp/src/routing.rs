use crate::{invalid, state};
use serde::{Deserialize, Serialize};
use smoltcp::wire::IpCidr;
use std::io;
use std::net::IpAddr;
use std::path::Path;

pub(crate) const MAX_CONFIG: u64 = 16 * 1024;

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Routing {
    pub lan: Vec<String>,
    pub domains: Vec<String>,
    pub destinations: Vec<String>,
    pub devices: Vec<IpAddr>,
}

impl Routing {
    pub fn load(dir: &Path) -> io::Result<Self> {
        Self::parse(&state::read(&dir.join("routing.json"), MAX_CONFIG)?)
    }

    #[cfg(target_os = "linux")]
    pub fn load_or_default(dir: &Path) -> io::Result<Self> {
        match Self::load(dir) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self {
                lan: ["br-lan", "br0"]
                    .into_iter()
                    .filter(|name| Path::new("/sys/class/net").join(name).exists())
                    .map(str::to_owned)
                    .collect(),
                ..Self::default()
            }),
            result => result,
        }
    }

    pub fn parse(bytes: &[u8]) -> io::Result<Self> {
        let mut settings: Self = serde_json::from_slice(bytes)
            .map_err(|_| invalid("некорректный JSON маршрутизации WARP"))?;
        if settings.lan.is_empty()
            || settings.lan.len() > 8
            || settings.domains.len() > 32
            || settings.destinations.len() > 128
            || settings.devices.len() > 128
        {
            return Err(invalid(
                "проверьте входные интерфейсы и размер списков маршрутизации",
            ));
        }
        for iface in &settings.lan {
            if iface.is_empty()
                || iface.len() >= 16
                || matches!(iface.as_str(), "lo" | "r2o-warp")
                || !iface.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':')
                })
            {
                return Err(invalid("недопустимое имя LAN-интерфейса"));
            }
        }
        for domain in &mut settings.domains {
            *domain = normalize_domain(domain, false)?;
        }
        for network in &mut settings.destinations {
            *network = normalize_prefix(network)?;
        }
        if settings
            .devices
            .iter()
            .any(|ip| ip.is_unspecified() || ip.is_loopback() || ip.is_multicast())
        {
            return Err(invalid("недопустимый IP устройства"));
        }
        settings.lan.sort_unstable();
        settings.lan.dedup();
        settings.domains.sort_unstable();
        settings.domains.dedup();
        settings.destinations.sort_unstable();
        settings.destinations.dedup();
        settings.devices.sort_unstable();
        settings.devices.dedup();
        Ok(settings)
    }

    pub fn save(&self, dir: &Path) -> io::Result<()> {
        state::write(
            &dir.join("routing.json"),
            &serde_json::to_vec(self).map_err(io::Error::other)?,
        )
    }
}

pub(crate) fn normalize_domain(domain: &str, allow_suffix: bool) -> io::Result<String> {
    let domain = domain
        .strip_suffix('.')
        .unwrap_or(domain)
        .to_ascii_lowercase();
    let host = if allow_suffix {
        domain.strip_prefix("*.").unwrap_or(&domain)
    } else {
        &domain
    };
    if host.len() > 253
        || !host.contains('.')
        || host.parse::<IpAddr>().is_ok()
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(invalid(
            "недопустимый домен, используйте полное DNS-имя в ASCII",
        ));
    }
    Ok(domain)
}

pub(crate) fn normalize_prefix(network: &str) -> io::Result<String> {
    let cidr = if let Ok(ip) = network.parse::<IpAddr>() {
        IpCidr::new(ip.into(), if ip.is_ipv4() { 32 } else { 128 })
    } else {
        network
            .parse::<IpCidr>()
            .map_err(|_| invalid("недопустимая сеть маршрутизации"))?
    };
    if cidr.prefix_len() == 0 {
        return Err(invalid("маршрутизация WARP требует выборочного префикса"));
    }
    Ok(match cidr {
        IpCidr::Ipv4(cidr) => cidr.network().to_string(),
        IpCidr::Ipv6(cidr) => {
            let prefix = cidr.prefix_len();
            let mask = u128::MAX << (128 - prefix);
            let ip = std::net::Ipv6Addr::from(u128::from(cidr.address()) & mask);
            format!("{ip}/{prefix}")
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_route_selectors_and_reject_input_with_side_effects() {
        assert!(
            Routing::parse(br#"{"lan":["br-lan"],"domains":[],"destinations":[],"devices":[]}"#)
                .is_ok()
        );
        let config = Routing::parse(
            br#"{
            "lan":["br-lan","br-lan"],"domains":["Example.COM.","example.com"],
            "destinations":["203.0.113.15/24","2001:db8::3/64"],"devices":["192.168.1.7"]
        }"#,
        )
        .unwrap();
        assert_eq!(config.lan, ["br-lan"]);
        assert_eq!(config.domains, ["example.com"]);
        assert_eq!(config.destinations, ["2001:db8::/64", "203.0.113.0/24"]);
        for payload in [
            br#"{"lan":["br-lan"],"domains":[],"destinations":["0.0.0.0/0"],"devices":[]}"#
                .as_slice(),
            br#"{"lan":["x\";drop"],"domains":["example.com"],"destinations":[],"devices":[]}"#,
            br#"{"lan":["br-lan"],"domains":["*.example.com"],"destinations":[],"devices":[]}"#,
        ] {
            assert!(Routing::parse(payload).is_err());
        }
    }
}
