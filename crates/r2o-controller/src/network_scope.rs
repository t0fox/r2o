//! Компактный отпечаток сети для переноса опыта.
//!
//! Опыт, подтверждённый в домашней сети, не должен автоматически
//! применяться в мобильной или на другой площадке. Ключ строится только
//! из локальных признаков маршрута и не требует внешнего IP или DNS-запроса.
//! На не-Linux и при недоступном маршруте возвращается 0 (wildcard).

use std::net::{IpAddr, SocketAddr};

/// Номер сети для endpoint. 0 — неизвестно/wildcard.
pub fn r2o_network_id_for_endpoint(endpoint: &str) -> u64 {
    endpoint
        .parse::<SocketAddr>()
        .ok()
        .map_or(0, |address| r2o_network_id_for_ip(address.ip()))
}

/// Номер сети для IP. Кэш на 30 секунд ограничен 32 записями.
pub fn r2o_network_id_for_ip(ip: IpAddr) -> u64 {
    #[cfg(target_os = "linux")]
    {
        use std::collections::HashMap;
        use std::sync::{Mutex, OnceLock};
        use std::time::{Duration, Instant};

        const TTL: Duration = Duration::from_secs(30);
        const CAPACITY: usize = 32;

        static CACHE: OnceLock<Mutex<HashMap<IpAddr, (Instant, u64)>>> = OnceLock::new();
        let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(mut cache) = cache.lock() {
            if let Some((at, value)) = cache.get(&ip)
                && at.elapsed() < TTL
            {
                return *value;
            }
            let now = Instant::now();
            let Some(value) = compute_r2o_network_id(ip) else {
                return 0;
            };
            if cache.len() >= CAPACITY {
                cache.retain(|_, (at, _)| now.duration_since(*at) < TTL);
            }
            cache.insert(ip, (now, value));
            return value;
        }
    }
    0
}

/// Компактный профиль клиента для GroupKey. 0 — неизвестно/wildcard.
/// Сейчас используется измеренный TCP-профиль; сюда же можно добавить
/// JA4-класс, не меняя формат каталога.
pub fn r2o_client_profile(tcp_profile: u8) -> u16 {
    u16::from(tcp_profile)
}

fn compute_r2o_network_id(ip: IpAddr) -> Option<u64> {
    use sha2::{Digest, Sha256};

    let route = crate::route_scope::r2o_route_scope_lookup(ip, 0x2d)?;
    let mtu = std::fs::read_to_string(format!("/sys/class/net/{}/mtu", route.interface))
        .ok()
        .and_then(|value| value.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let dns = std::fs::read_to_string("/etc/resolv.conf")
        .ok()
        .map(|value| {
            value
                .lines()
                .filter_map(|line| line.strip_prefix("nameserver "))
                .map(str::trim)
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default();
    let mut hash = Sha256::new();
    hash.update(route.interface.as_bytes());
    hash.update([0]);
    if let Some(gateway) = route.gateway {
        hash.update(gateway.to_string());
    }
    hash.update([0]);
    hash.update(mtu.to_be_bytes());
    hash.update([0]);
    hash.update(dns.as_bytes());
    let digest = hash.finalize();
    Some(u64::from_be_bytes(digest[..8].try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_and_ip_agree_and_unknown_is_zero() {
        let endpoint = "192.0.2.1:443";
        let ip = endpoint.parse::<SocketAddr>().unwrap().ip();
        assert_eq!(
            r2o_network_id_for_endpoint(endpoint),
            r2o_network_id_for_ip(ip)
        );
        assert_eq!(r2o_network_id_for_endpoint("not an endpoint"), 0);
        assert_eq!(r2o_client_profile(0), 0);
        assert_eq!(r2o_client_profile(2), 2);
    }
}
