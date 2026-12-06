use crate::{games::normalize_mac, linux, routing::Routing};
use serde::Serialize;
use smoltcp::wire::Ipv4Cidr;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_DEVICES: usize = 256;
const MAX_LEASE_BYTES: u64 = 128 * 1024;

#[derive(Serialize)]
pub(crate) struct Device {
    mac: String,
    name: Option<String>,
    addresses: BTreeSet<IpAddr>,
    interface: String,
}

pub(crate) fn discover(dir: &Path) -> io::Result<Vec<Device>> {
    let interfaces = Routing::load_or_default(dir)?.lan;
    if interfaces.is_empty() {
        return Ok(Vec::new());
    }
    let neighbours = linux::neighbours()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut leases = String::new();
    for path in ["/tmp/dhcp.leases", "/var/lib/misc/dnsmasq.leases"] {
        let Ok(file) = File::open(path) else { continue };
        let mut bytes = Vec::new();
        if file
            .take(MAX_LEASE_BYTES + 1)
            .read_to_end(&mut bytes)
            .is_ok()
            && bytes.len() as u64 <= MAX_LEASE_BYTES
            && let Ok(text) = std::str::from_utf8(&bytes)
        {
            leases.push_str(text);
            leases.push('\n');
        }
    }
    let interface_addresses = if leases.is_empty() {
        String::new()
    } else {
        linux::ipv4_interfaces().unwrap_or_default()
    };
    let mut devices = inventory(&neighbours, &leases, &interfaces, &interface_addresses, now);
    if let Some(hotspot) = linux::keenetic_hosts() {
        apply_hotspot_names(&mut devices, &hotspot);
    }
    Ok(devices)
}

fn inventory(
    neighbours: &str,
    leases: &str,
    interfaces: &[String],
    interface_addresses: &str,
    now: u64,
) -> Vec<Device> {
    let networks: Vec<_> = interface_addresses
        .lines()
        .take(128)
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace().skip(1);
            let name = fields.next()?.split('@').next()?;
            if !interfaces.iter().any(|allowed| allowed == name) || fields.next()? != "inet" {
                return None;
            }
            let network: Ipv4Cidr = fields.next()?.parse().ok()?;
            (network.prefix_len() != 0).then_some((name, network))
        })
        .collect();
    let mut devices = BTreeMap::<String, Device>::new();
    for line in neighbours.lines().take(4096) {
        let mut fields = line.split_ascii_whitespace();
        let Some(ip) = fields.next().and_then(|value| value.parse::<IpAddr>().ok()) else {
            continue;
        };
        if ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() {
            continue;
        }
        if fields.next() != Some("dev") {
            continue;
        }
        let Some(interface) = fields
            .next()
            .filter(|name| interfaces.iter().any(|allowed| allowed == name))
        else {
            continue;
        };
        let Some(mac) = fields
            .find(|field| *field == "lladdr")
            .and_then(|_| fields.next())
            .and_then(normalize_mac)
        else {
            continue;
        };
        if fields.any(|state| matches!(state, "FAILED" | "INCOMPLETE")) {
            continue;
        }
        if devices.len() >= MAX_DEVICES && !devices.contains_key(&mac) {
            continue;
        }
        let device = devices.entry(mac.clone()).or_insert_with(|| Device {
            mac,
            name: None,
            addresses: BTreeSet::new(),
            interface: interface.to_owned(),
        });
        if device.addresses.len() < 12 {
            device.addresses.insert(ip);
        }
    }
    for line in leases.lines().take(4096) {
        let mut fields = line.split_ascii_whitespace();
        let Some(expiry) = fields.next().and_then(|value| value.parse::<u64>().ok()) else {
            continue;
        };
        if expiry != 0 && expiry <= now {
            continue;
        }
        let Some(mac) = fields.next().and_then(normalize_mac) else {
            continue;
        };
        let Some(ip) = fields
            .next()
            .and_then(|value| value.parse::<std::net::Ipv4Addr>().ok())
            .filter(|ip| !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast())
        else {
            continue;
        };
        let host = fields
            .next()
            .filter(|name| *name != "*" && name.len() <= 128)
            .map(str::to_owned);
        let address = IpAddr::V4(ip);
        if let Some(device) = devices.get_mut(&mac) {
            if device.addresses.contains(&address) {
                device.name = host;
            }
        } else if devices.len() < MAX_DEVICES
            && let Some((interface, _)) = networks.iter().find(|(_, network)| {
                network.address() != ip
                    && network.broadcast() != Some(ip)
                    && network.contains_addr(&ip)
            })
        {
            devices.insert(
                mac.clone(),
                Device {
                    mac,
                    name: host,
                    addresses: BTreeSet::from([address]),
                    interface: (*interface).to_owned(),
                },
            );
        }
    }
    devices.into_values().collect()
}

fn apply_hotspot_names(devices: &mut [Device], text: &str) {
    // Поля NDMS относятся к записи, начинающейся с MAC.
    let mut device = None;
    for line in text.lines().take(8192) {
        let Some((key, value)) = line.trim().split_once(':') else {
            continue;
        };
        let value = value.trim();
        if key == "mac" {
            device = normalize_mac(value)
                .and_then(|mac| devices.iter().position(|entry| entry.mac == mac));
        } else if matches!(key, "name" | "hostname")
            && !value.is_empty()
            && value.len() <= 128
            && let Some(index) = device
        {
            devices[index].name = Some(value.to_owned());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_dynamic_dual_stack_addresses_for_configured_lan() {
        let devices = inventory(
            "192.168.1.23 dev br-lan lladdr 02:aa:bb:cc:dd:01 REACHABLE\nfd00::23 dev br-lan lladdr 02:aa:bb:cc:dd:01 STALE\n192.168.8.1 dev wan lladdr 02:00:00:00:00:01 REACHABLE\n",
            "110 02:aa:bb:cc:dd:01 192.168.1.23 console *\n120 02:00:00:00:00:01 192.168.8.1 upstream *\n",
            &["br-lan".into()],
            "3: br-lan inet 192.168.1.1/24 scope global br-lan\n4: wan inet 192.168.8.2/24 scope global wan\n",
            105,
        );
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].name.as_deref(), Some("console"));
        assert_eq!(devices[0].addresses.len(), 2);
    }

    #[test]
    fn finds_current_lan_lease_before_the_first_neighbour_entry() {
        let devices = inventory(
            "",
            "110 02:aa:bb:cc:dd:01 192.168.1.23 console *\n120 02:aa:bb:cc:dd:02 192.168.8.12 upstream *\n90 02:aa:bb:cc:dd:03 192.168.1.33 expired *\n",
            &["br-lan".into()],
            "3: br-lan inet 192.168.1.1/24 scope global br-lan\n4: wan inet 192.168.8.2/24 scope global wan\n",
            105,
        );
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].name.as_deref(), Some("console"));
        assert_eq!(devices[0].interface, "br-lan");
    }
}
