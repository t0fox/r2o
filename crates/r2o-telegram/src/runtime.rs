//! Общее состояние процесса.
//!
//! Содержит состояние, общее для прозрачного listener и маршрутов к узлам DC.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::cf_domain_pool::{CfDomainPool, CfDomainSnapshot};
use crate::config::websocket_dc;
use crate::dc_map::DcMapStore;
use crate::outbound::OutboundConnector;
use crate::stats::RuntimeStats;

pub struct Runtime {
    outbound: OutboundConnector,
    dc_map: Arc<DcMapStore>,
    cf_domain_pool: Arc<CfDomainPool>,
    /// Предпочтительные узлы Cloudflare из `--cf-ip`. Если список пуст,
    /// DNS выбирает anycast-узел, как обычно.
    cf_ips: Vec<IpAddr>,
    /// Пользовательские Worker общие для маршрутизации и DC discovery.
    cf_worker_domains: Vec<String>,
    /// Транспорт публичного CF proxy: auto/plain/tls.
    cf_transport: crate::config::CfTransportMode,
    /// Разбиение ClientHello для TLS к Cloudflare.
    tls_split: crate::tls_split::TlsSplitMode,
    cf_fail_cooldown: Duration,
    /// `TG_CA_BUNDLE`: доверенные корни для DoH, как C route_dns.
    ca_bundle: Option<std::path::PathBuf>,
    stats: Arc<RuntimeStats>,
}

impl Runtime {
    pub fn new(outbound: OutboundConnector) -> Self {
        Self {
            outbound,
            dc_map: Arc::new(DcMapStore::without_cache("/etc/r2o/telegram-dc-map.json")),
            cf_domain_pool: Arc::new(CfDomainPool::new(
                Vec::new(),
                false,
                PathBuf::from("/etc/r2o/telegram-cf-domains.json"),
            )),
            cf_ips: Vec::new(),
            cf_worker_domains: Vec::new(),
            cf_transport: crate::config::CfTransportMode::Auto,
            tls_split: crate::tls_split::TlsSplitMode::Auto,
            cf_fail_cooldown: Duration::from_secs(60),
            ca_bundle: None,
            stats: crate::stats::global(),
        }
    }

    /// Задать CA bundle для проверки TLS DoH (`TG_CA_BUNDLE`).
    pub fn with_ca_bundle(mut self, path: Option<std::path::PathBuf>) -> Self {
        self.ca_bundle = path;
        self
    }

    pub fn ca_bundle(&self) -> Option<&std::path::Path> {
        self.ca_bundle.as_deref()
    }

    /// Загрузить проверенный кэш карты DC из заданного файла.
    pub fn with_dc_map_path(mut self, path: PathBuf) -> Self {
        self.dc_map = Arc::new(DcMapStore::load(path));
        self
    }

    /// Настроить общий пул доменов Flowseal для маршрутизации и discovery.
    pub fn with_cf_domain_pool(
        mut self,
        manual_domains: Vec<String>,
        enabled: bool,
        path: PathBuf,
    ) -> Self {
        self.cf_domain_pool = Arc::new(CfDomainPool::new(manual_domains, enabled, path));
        self
    }

    pub(crate) fn with_configured_cf_pool(self, config: &crate::config::Config) -> Self {
        let mode = config.cf_proxy_mode();
        self.with_cf_domain_pool(
            if mode.uses_own() {
                config.cf_domains.clone()
            } else {
                Vec::new()
            },
            mode.uses_public(),
            config
                .dc_map_path
                .with_file_name("telegram-cf-domains.json"),
        )
    }

    /// Настроить предпочтительные узлы Cloudflare (`--cf-ip`).
    pub fn with_cf_ips(mut self, ips: Vec<IpAddr>) -> Self {
        self.cf_ips = ips;
        self
    }

    pub fn with_cf_worker_domains(mut self, domains: Vec<String>) -> Self {
        self.cf_worker_domains = domains;
        self
    }

    pub fn with_cf_transport(mut self, transport: crate::config::CfTransportMode) -> Self {
        self.cf_transport = transport;
        self
    }

    pub fn cf_transport(&self) -> crate::config::CfTransportMode {
        self.cf_transport
    }

    pub fn with_tls_split(mut self, mode: crate::tls_split::TlsSplitMode) -> Self {
        self.tls_split = mode;
        self
    }

    pub fn tls_split(&self) -> crate::tls_split::TlsSplitMode {
        self.tls_split
    }

    pub fn with_cf_fail_cooldown(mut self, cooldown: Duration) -> Self {
        self.cf_fail_cooldown = cooldown;
        self
    }

    pub fn outbound(&self) -> &OutboundConnector {
        &self.outbound
    }

    pub fn dc_map(&self) -> &Arc<DcMapStore> {
        &self.dc_map
    }

    pub fn cf_domain_pool(&self) -> &Arc<CfDomainPool> {
        &self.cf_domain_pool
    }

    pub fn cf_domains(&self) -> Arc<CfDomainSnapshot> {
        self.cf_domain_pool.snapshot()
    }

    pub fn cf_ips(&self) -> &[IpAddr] {
        &self.cf_ips
    }

    pub fn cf_worker_domains(&self) -> &[String] {
        &self.cf_worker_domains
    }

    pub fn cf_fail_cooldown(&self) -> Duration {
        self.cf_fail_cooldown
    }

    pub fn stats(&self) -> &Arc<RuntimeStats> {
        &self.stats
    }

    pub fn websocket_dc(&self, dc: u32) -> u32 {
        websocket_dc(dc)
    }
}
