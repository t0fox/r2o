//! Общее состояние выполнения для каждого сервера.
//!
//! Содержит то, что необходимо каждому соединению: исходящий соединитель, общие медиаканалы HTTP/2
//! и постоянно включенный доменный интерфейс SNI. Пул WebSocket и клиенты переднего плана имеют
//! одинаковое представление о локальных маршрутах к целям DC.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, UdpSocket};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::task::JoinHandle;

use crate::config::{Config, default_dc_ip, websocket_dc};
use crate::faketls::ReplayCache;
use crate::outbound::OutboundConnector;

const IPV6_ROUTE_TTL: Duration = Duration::from_secs(60);

/// Задача, которая должна завершиться при отмене ее владельца, даже если среда выполнения остается
/// активной.
pub(crate) struct AbortOnDrop<T>(pub(crate) JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub struct Runtime {
    pub(crate) h2: crate::cf_h2::Pool,
    outbound: OutboundConnector,
    faketls_replays: OnceLock<Mutex<ReplayCache>>,
    ipv6_routes: Mutex<HashMap<Ipv6Addr, (Instant, bool)>>,
    /// Предпочтительные края Cloudflare от `--cf-ip`. Пусто означает, что DNS как обычно выбирает
    /// преимущество Anycast.
    cf_ips: Vec<IpAddr>,
    cf_fail_cooldown: Duration,
    pub(crate) cf_http_fallback: bool,
    pub(crate) worker_quotas: crate::ws_client::CooldownMap<String>,
    #[cfg(target_os = "linux")]
    pub(crate) transparent: Option<crate::transparent::Health>,
    /// Выход на домен SNI, если он включен через `--fronting-domain`. `None` означает, что
    /// фронтализация полностью отключена; `Some` означает, что каждое прямое соединение с WebSocket
    /// представляет его как SNI — без каких-либо условий, без условий срабатывания и без окон
    /// восстановления (см. № 111: реактивный переключатель сначала отправляет настоящий
    /// `telegram.org` SNI, который сети, которые RST он видит, никогда не пропускают).
    fronting_domain: Option<String>,
}

impl Runtime {
    pub fn new(outbound: OutboundConnector) -> Self {
        Self {
            h2: crate::cf_h2::Pool::default(),
            outbound,
            faketls_replays: OnceLock::new(),
            ipv6_routes: Mutex::default(),
            cf_ips: Vec::new(),
            cf_fail_cooldown: Duration::from_secs(60),
            cf_http_fallback: false,
            worker_quotas: crate::ws_client::CooldownMap::new(),
            #[cfg(target_os = "linux")]
            transparent: None,
            fronting_domain: None,
        }
    }

    /// Настройте предпочтительные ребра Cloudflare (`--cf-ip`).
    pub fn with_cf_ips(mut self, ips: Vec<IpAddr>) -> Self {
        self.cf_ips = ips;
        self
    }

    pub fn with_cf_http_fallback(mut self, enabled: bool) -> Self {
        self.cf_http_fallback = enabled;
        self
    }

    pub fn with_cf_fail_cooldown(mut self, cooldown: Duration) -> Self {
        self.cf_fail_cooldown = cooldown;
        self
    }

    /// Настройте фронтинг домена. `domain: None` оставляет его отключенным.
    pub fn with_fronting(mut self, domain: Option<String>) -> Self {
        self.fronting_domain = domain;
        self
    }

    pub fn outbound(&self) -> &OutboundConnector {
        &self.outbound
    }

    // Перезапущенный прокси-сервер в устройстве для внедрения может иметь другую емкость. При
    // обновлении списка доменов на одном сервере должна сохраняться история повторов.
    pub(crate) fn faketls_replays(&self, capacity: usize) -> &Mutex<ReplayCache> {
        self.faketls_replays
            .get_or_init(|| Mutex::new(ReplayCache::with_capacity(capacity)))
    }

    pub(crate) fn direct_dc_target<'a>(&self, config: &'a Config, dc: u32) -> Option<&'a str> {
        config
            .dc_ip
            .iter()
            .rev()
            .find_map(|(id, ip)| (*id == dc && self.can_dial_dc(ip)).then_some(ip.as_str()))
    }

    pub(crate) fn direct_dc_redirects(&self, config: &Config) -> HashMap<u32, String> {
        config
            .dc_ip
            .iter()
            .filter(|(_, ip)| self.can_dial_dc(ip))
            .cloned()
            .collect()
    }

    fn can_dial_dc(&self, host: &str) -> bool {
        let Ok(ip) = host.parse::<Ipv6Addr>() else {
            return true;
        };
        // Прокси-сервер или помеченный сокет TCP могут иметь другой маршрут к контроллеру домена.
        if self.outbound.firewall_mark().is_some() || !self.outbound.connects_directly(host, 443) {
            return true;
        }
        let mut routes = self.ipv6_routes.lock().unwrap();
        if let Some((checked, routed)) = routes.get(&ip)
            && checked.elapsed() < IPV6_ROUTE_TTL
        {
            return *routed;
        }
        // UDP Connect просит ядро   выбрать маршрут без отправки пакета.
        let routed = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))
            .and_then(|socket| socket.connect((ip, 443)))
            .is_ok();
        if !routed && routes.get(&ip).is_none_or(|(_, previous)| *previous) {
            tracing::info!("Skipping direct IPv6 DC target {ip}: no local route");
        }
        routes.insert(ip, (Instant::now(), routed));
        routed
    }

    pub fn cf_ips(&self) -> &[IpAddr] {
        &self.cf_ips
    }

    pub fn cf_fail_cooldown(&self) -> Duration {
        self.cf_fail_cooldown
    }

    pub fn websocket_dc(&self, dc: u32) -> u32 {
        websocket_dc(dc)
    }

    pub fn fallback_ip(&self, dc: u32) -> Option<&'static str> {
        default_dc_ip(dc)
    }

    /// Настроенный фронтинг SNI, если фронтинг включен.
    pub fn fronting_domain(&self) -> Option<&str> {
        self.fronting_domain.as_deref()
    }
}

#[cfg(test)]
mod tests;
