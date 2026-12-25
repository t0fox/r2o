#![allow(deprecated)]
// rustls 0.23.49: R2O сознательно использует ring без пост-квантовых алгоритмов
//! Прокси-сервер уровня процесса: привязка, баннер, цикл принятия.
//!
//! Извлечено из двоичного файла, чтобы специалисты по внедрению (приложение Android, тесты) могли
//! запускать и останавливать тот же цикл принятия, что и CLI, без запуска процесса или дублирования
//! резервного варианта/пула/настройки FD-бюджета.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Semaphore, watch};
use tokio::time::{Instant, sleep_until};
use tracing::{error, info, warn};

use crate::check;
use crate::config::{Config, UpstreamTier};
use crate::default_domains;
use crate::inbound::socks::Socks5;
use crate::inbound::{self, Inbound, Listeners};
use crate::limits::{auto_max_connections, soft_nofile_limit};
use crate::pool::WsPool;
use crate::runtime::{AbortOnDrop, Runtime};

/// Почему [`run`]/[`run_with_listen`] остановились перед подачей или не смогли запуститься.
#[derive(Debug)]
pub enum RunError {
    /// `--outbound-proxy`/`NO_PROXY` не   удалось разобрать.
    InvalidOutbound(String),
    /// Закрепленный восходящий уровень (`--pinned-upstream`/`--pinned-media-upstream`) называет
    /// уровень, который ничего не настраивает.
    InvalidPin(String),
    /// `{host}:{port}` не   является допустимым адресом сокета.
    InvalidListenAddress(String),
    /// Не удалось привязать прослушиватель или управлять его прозрачной маршрутизацией.
    Bind {
        addr: SocketAddr,
        source: std::io::Error,
    },
    /// `--check` запустился, но по крайней мере один зонд вышел из строя.
    CheckFailed,
}

// Сохраняйте общедоступный RunError исчерпывающим для разработчиков, одновременно отличая ошибки
// маршрутизации от ошибок сокетов в диагностике запуска.
#[derive(Debug)]
struct TransparentError(std::io::Error);

impl std::fmt::Display for TransparentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "transparent mode failed: {}", self.0)
    }
}

impl std::error::Error for TransparentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidOutbound(e) => write!(f, "invalid outbound proxy config: {e}"),
            Self::InvalidPin(e) => write!(f, "invalid pinned upstream config: {e}"),
            Self::InvalidListenAddress(addr) => write!(f, "invalid listen address: {addr}"),
            Self::Bind { source, .. }
                if source.get_ref().is_some_and(|e| e.is::<TransparentError>()) =>
            {
                write!(f, "{source}")
            }
            Self::Bind { addr, source } => write!(f, "cannot bind {addr}: {source}"),
            Self::CheckFailed => write!(f, "connectivity check failed"),
        }
    }
}

impl std::error::Error for RunError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Bind { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Привязанный адрес и ссылка `tg://`, передаваемые [`run_with_listen`] после включения
/// прослушивателя и регистрации баннера запуска.
#[derive(Clone, Debug)]
pub struct ListenInfo {
    pub addr: SocketAddr,
    pub tg_link: String,
    /// Дополнительный прослушиватель SOCKS, включая фактический порт при привязке порта 0.
    pub socks_addr: Option<SocketAddr>,
    pub mtproto_addr: Option<SocketAddr>,
}

/// Установите провайдер Rusls `ring`, если еще ничего не установлено.
///
/// Безопасно звонить более одного раза — последующие вызовы игнорируются, в том числе, когда
/// тестовый комплект уже установлен у провайдера.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Ссылки на подключение каждого включенного прослушивателя для `config`, по одной строке
/// `inbound<TAB>label<TAB>url`: что печатает `--print-links`. Ничего не привязано, поэтому ссылки
/// используют настроенные порты.
pub fn connection_links(config: &Config) -> Result<Vec<String>, RunError> {
    Ok(inbound::planned(config)
        .map_err(RunError::InvalidListenAddress)?
        .iter()
        .flat_map(|plan| plan.links(config))
        .map(|link| format!("{}\t{}\t{}", link.inbound, link.label, link.url))
        .collect())
}

/// Запускайте прокси, пока `shutdown` не   завершится.
///
/// Тот же путь, что и у двоичного файла: выберите `--default-domains`, выберите `--check`,
/// привяжите, распечатайте баннер, прогрейте пул, затем примите клиентов. Завершение `shutdown`
/// разрывает цикл принятия и возвращает результат; Текущие соединения разрываются с помощью среды
/// выполнения Tokio, вызвавшей это.
pub async fn run(
    config: Config,
    shutdown: impl Future<Output = ()> + Send,
) -> Result<(), RunError> {
    run_with_listen(config, shutdown, |_| {}).await
}

/// Ожидает вердикта проверки, когда она выполняется, и никогда не завершается в противном случае,
/// поэтому цикл принятия может сохранять одну форму `select!` независимо от того, запрашивал ее
/// `--check-listener` или нет.
async fn check_verdict(rx: &mut Option<tokio::sync::oneshot::Receiver<bool>>) -> bool {
    match rx {
        Some(rx) => rx.await.unwrap_or(false),
        None => std::future::pending().await,
    }
}

/// [`run`] плюс одноразовый обратный вызов после привязки сокета прослушивания.
///
/// `on_listen` — это то, как специалист по внедрению узнает реальный порт (когда `--port 0`) и
/// ссылку `tg://proxy` без очистки строк журнала.
pub async fn run_with_listen(
    mut config: Config,
    shutdown: impl Future<Output = ()> + Send,
    on_listen: impl FnOnce(ListenInfo) + Send,
) -> Result<(), RunError> {
    install_crypto_provider();
    if config.interception_port().is_some() {
        inbound::planned(&config).map_err(RunError::InvalidListenAddress)?;
    }

    let outbound = config
        .outbound_connector()
        .map_err(RunError::InvalidOutbound)?;
    let runtime = Runtime::new(outbound)
        .with_cf_ips(config.cf_ips.clone())
        .with_cf_http_fallback(config.cf_http_fallback)
        .with_cf_fail_cooldown(Duration::from_secs(config.cf_fail_cooldown))
        .with_fronting(config.fronting_domain.clone());
    #[cfg(target_os = "linux")]
    let runtime = if config.interception_port().is_some() && config.router.is_none() {
        let mut runtime = runtime;
        runtime.transparent = Some(crate::transparent::Health::new(config.cf_domains.len()));
        config.default_domains |= config.transparent_default_domains();
        runtime
    } else {
        runtime
    };
    let runtime = Arc::new(runtime);

    tokio::pin!(shutdown);

    // ── Список доменов CF по умолчанию (--default-domains) ─────────────────────── Получите
    // запутанный список доменов из GitHub, деобфусцируйте его и добавьте полученные домены ко всем
    // доменам, поставляемым с --cf-domain. Здесь это сделано один раз, поэтому и режим --check, и
    // обычный путь к серверу используют один и тот же выбранный список. Выборка осуществляется на
    // `shutdown`, поэтому специалист по внедрению может отменить медленную выборку вместо
    // блокировки остановки на весь таймаут. Неудачная выборка выполняется из встроенного списка и
    // после обработки продолжает повторять попытки в фоновом режиме — см.
    // `default_domains::refetch_delays`.
    let mut refetch_onto = None;
    if config.default_domains && config.interception_port().is_some() && !config.check {
        // Маршрутизатор может загрузиться до того, как WAN или DNS будет готов. Начните
        // обслуживание с использованием встроенного списка и позвольте существующей задаче
        // обновления заменить его.
        refetch_onto = Some(config.cf_domains.clone());
        config
            .cf_domains
            .extend(default_domains::fallback_domains());
    } else if config.default_domains {
        info!("Fetching default CF proxy domain list from GitHub…");
        let fetched = tokio::select! {
            _ = &mut shutdown => {
                info!("proxy stopped");
                return Ok(());
            }
            fetched = default_domains::try_fetch_default_domains(runtime.outbound()) => fetched,
        };
        match fetched {
            Ok(fetched) => {
                info!("  Got {} default CF domain(s)", fetched.len());
                config.cf_domains.extend(fetched);
            }
            Err(e) => {
                let builtin = default_domains::fallback_domains();
                warn!(
                    "Failed to fetch default CF domain list ({}); using the {} built-in \
                     domain(s) until a background re-fetch succeeds",
                    e,
                    builtin.len()
                );
                refetch_onto = Some(config.cf_domains.clone());
                config.cf_domains.extend(builtin);
            }
        }
    }

    // ── Закрепленное вышестоящее здравомыслие ─────────────────────────────────────── После
    // выборки домена (поэтому вывод cfproxy плюс --default-domains оценивается в извлеченном
    // списке) и до того, как что-либо привязывается: класс, закрепленный на ненастроенном уровне,
    // будет отбрасывать все соединения во время выполнения.
    config
        .validate_pinned_upstreams()
        .map_err(RunError::InvalidPin)?;
    for (flag, tiers) in [
        ("--pinned-upstream", &config.pinned_upstreams),
        ("--pinned-media-upstream", &config.pinned_media_upstreams),
    ] {
        if let Some(pos) = tiers.iter().position(|t| *t == UpstreamTier::Tcp)
            && pos + 1 != tiers.len()
        {
            warn!(
                "{flag}: tcp is a terminal tier — everything listed after it \
                 ({}) is never reached",
                tiers[pos + 1..]
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            );
        }
    }

    // ── Режим проверки подключения (--check) ──────────────────────────────── Запустите зонды для
    // каждого настроенного домена CF и прокси-сервера MTProto, распечатайте результаты, затем
    // вернитесь. Это позволяет пользователю проверить свою конфигурацию перед запуском
    // прокси-сервера.
    //
    // В `--check-listener` есть собственный сокет для проверки, поэтому проверка выполняется после
    // привязки ниже, вместо прослушивателя, которому обслуживается этот процесс.
    if config.check && !config.check_listener {
        #[cfg(target_os = "linux")]
        if config.interception_port().is_some() {
            return tokio::select! {
                _ = &mut shutdown => Ok(()),
                ok = crate::transparent::check(&config, &runtime) => if ok { Ok(()) } else { Err(RunError::CheckFailed) },
            };
        }
        let all_ok = tokio::select! {
            _ = &mut shutdown => return Ok(()),
            all_ok = check::run_check_with_outbound(&config, runtime.outbound(), None) => all_ok,
        };
        return if all_ok {
            Ok(())
        } else {
            Err(RunError::CheckFailed)
        };
    }

    // ── Привязка сокета сервера ───────────────────────────────────────────
    let bind_host = if config.transparent {
        String::new()
    } else {
        config.bind_host()
    };
    let mut listeners = Vec::new();
    for plan in inbound::planned(&config).map_err(RunError::InvalidListenAddress)? {
        let addr = plan.addr;
        #[cfg(target_os = "linux")]
        let interception = config.interception_port() == Some(addr.port());
        #[cfg(target_os = "linux")]
        if interception
            && addr.is_ipv6()
            && std::fs::read_to_string("/proc/sys/net/ipv6/conf/lo/disable_ipv6")
                .is_ok_and(|value| value.trim() == "1")
        {
            info!("IPv6 is disabled on loopback; intercepting IPv4 Telegram connections");
            continue;
        }
        match plan.bind().await {
            Ok(listener) => listeners.push(listener),
            #[cfg(target_os = "linux")]
            Err(error)
                if interception
                    && addr.is_ipv6()
                    && matches!(
                        error.raw_os_error(),
                        Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT)
                    ) =>
            {
                info!("IPv6 is unavailable; intercepting IPv4 Telegram connections");
            }
            Err(source) => return Err(RunError::Bind { addr, source }),
        }
    }
    // `planned` ставит MTProto на первое место.
    let bound_addr = listeners[0].addr();
    let mtproto_addr = (!config.transparent).then_some(bound_addr);
    let mtproto_links = if config.router.is_none() {
        listeners[0].links(&config)
    } else {
        Vec::new()
    };
    #[cfg(target_os = "linux")]
    let transparent_error = |source: std::io::Error| RunError::Bind {
        addr: bound_addr,
        source: std::io::Error::new(source.kind(), TransparentError(source)),
    };
    #[cfg(target_os = "linux")]
    let transparent = if config.interception_port().is_some() && config.router.is_none() {
        let pick = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1())
            .map_err(transparent_error)?;
        let ipv6 = listeners.iter().any(|listener| {
            listener.addr().is_ipv6() && Some(listener.addr().port()) == config.interception_port()
        });
        let firewall = crate::transparent::Firewall::install(&config, ipv6)
            .await
            .map_err(transparent_error)?;
        Some((firewall, pick))
    } else {
        None
    };
    let mut socks_addr = None;
    for listener in &listeners[1..] {
        let bound = listener.addr();
        info!("{} Telegram listener: {}", listener.name(), bound);
        for link in listener.links(&config) {
            info!("  {}: {}", link.label, link.url);
        }
        if listener.name() == Socks5::NAME {
            if !bound.ip().is_loopback() {
                warn!(
                    "SOCKS5 has no authentication; restrict this listener to trusted LAN clients"
                );
            }
            socks_addr = Some(bound);
        }
    }
    let mut listeners = Listeners::new(listeners);

    // ── Бюджет FD и эффективный max_connections ─────────────────────────── Каждое активное
    // соединение использует 2 FD: принятый клиентский сокет и исходящее соединение с Telegram
    // (резервное соединение WS или TCP). В пул добавляются pool_size × dc_buckets × 2 FD (в режиме
    // ожидания + одно пополнение в полете на каждый сегмент). Автоматическое вычисление безопасного
    // значения по умолчанию, если пользователь не установил --max-connections, чтобы прокси
    // оставался в пределах мягкого ограничения файлового дескриптора процесса.
    let fd_limit = soft_nofile_limit();
    let dc_redirects = runtime.direct_dc_redirects(&config);
    // Включите немаршрутизируемые в данный момент цели: IPv6 может появиться после запуска.
    let dc_buckets = config.dc_redirects().len() * 2; // без медиа + медиа на каждый DC
    let max_connections = match config.max_connections {
        Some(n) if config.router.is_some() => {
            n.min(auto_max_connections(fd_limit, config.pool_size, dc_buckets))
        }
        Some(n) => {
            let safe = auto_max_connections(fd_limit, config.pool_size, dc_buckets);
            if n > safe {
                warn!(
                    "max-connections={} may exceed the safe limit for this system's \
                     FD budget (fd-limit={}, recommended ≤{}). \
                     Consider raising `ulimit -n` or reducing --max-connections.",
                    n, fd_limit, safe
                );
            }
            n
        }
        None => auto_max_connections(fd_limit, config.pool_size, dc_buckets),
    };

    // ── Печать стартового баннера ─────────────────────────────────────────────
    let (tg_link, extra_links) = match mtproto_links.split_first() {
        Some((first, rest)) => (first.url.clone(), rest),
        None => (String::new(), &[][..]),
    };

    info!("{}", "=".repeat(60));
    info!(
        "  Telegram MTProto WS Bridge Proxy  (tg-ws-proxy-rs v{})",
        env!("CARGO_PKG_VERSION")
    );
    info!("  Listening on   {}", bound_addr);
    if !config.transparent && config.router.is_none() {
        info!("  Secret:        {}", config.primary_secret());
    }
    if config.interception_port().is_some() {
        info!(
            "  Inbound mode:   transparent TCP on {}",
            config.transparent_interface.join(", ")
        );
    } else if let Some(domain) = config.listen_faketls_domain() {
        info!("  Inbound mode:   FakeTLS ee (SNI: {})", domain);
    } else {
        info!("  Inbound mode:   padded MTProto dd");
    }
    info!("  Target DC IPs:");
    let mut dcs: Vec<_> = dc_redirects.iter().collect();
    dcs.sort_by_key(|(k, _)| *k);
    for (dc, ip) in &dcs {
        info!("    DC{}: {}", dc, ip);
    }

    if config.skip_tls_verify {
        info!("  ⚠  TLS certificate verification DISABLED");
    }

    if !config.cf_domains.is_empty() {
        info!("  Cloudflare proxy domain(s):");
        for d in &config.cf_domains {
            info!("    {} (kws{{N}}.{} subdomains)", d, d);
        }
        if config.cf_balance && config.cf_domains.len() > 1 {
            info!("    ⚖  CF balance mode: connections are round-robin'd across domains");
        }
    }

    let cf_worker_domains = config.cf_worker_domains();
    if !cf_worker_domains.is_empty() {
        info!("  Cloudflare Worker domain(s):");
        for domain in cf_worker_domains {
            info!("    {}", domain);
        }
    }

    if config.cf_http_fallback && !config.cf_domains.is_empty() {
        warn!(
            "  CF HTTP fallback enabled: a timeout can expose the hostname and MTProto connection metadata on port 80"
        );
    }
    if config.cf_disable_tls && (!config.cf_domains.is_empty() || !cf_worker_domains.is_empty()) {
        warn!(
            "  ⚠  CF transport: plaintext ws:// on port 80 — the obfuscated MTProto stream is \
             on the wire in the clear: every frame's auth_key_id is readable and the \
             obfuscation is recoverable from captured bytes (#123), so connections are \
             identifiable. Route media through these tiers, not text."
        );
    }
    if !config.pinned_upstreams.is_empty() || !config.pinned_media_upstreams.is_empty() {
        info!("  Pinned upstream order (default ladder is used for the rest):");
        let names = |tiers: &[UpstreamTier]| {
            tiers
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        };
        if !config.pinned_upstreams.is_empty() {
            info!("    non-media: {}", names(&config.pinned_upstreams));
        }
        if !config.pinned_media_upstreams.is_empty() {
            info!("    media: {}", names(&config.pinned_media_upstreams));
        } else if !config.pinned_upstreams.is_empty() {
            info!("    media: inherits non-media pin above");
        }
    }

    if !config.cf_ips.is_empty() {
        info!(
            "  Cloudflare preferred IP(s): {}",
            config
                .cf_ips
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        );
        if config.cf_domains.is_empty() && cf_worker_domains.is_empty() {
            warn!(
                "  ⚠  --cf-ip has no effect: no --cf-domain, --default-domains, \
                 or --cf-worker-domain route is configured"
            );
        }
    }

    if !config.mtproto_proxies.is_empty() {
        info!("  Upstream MTProto proxies (WS fallback):");
        for p in &config.mtproto_proxies {
            info!("    {}:{}", p.host, p.port);
        }
    }

    if let Some(summary) = runtime.outbound().summary() {
        info!("  Outbound proxy: {}", summary);
    }

    if let Some(domain) = runtime.fronting_domain() {
        if dc_redirects.is_empty() {
            warn!(
                "  ⚠  --fronting-domain {} has no effect: no --dc-ip is configured. \
                 Fronting only applies to a direct connection to a DC's real IP \
                 (matching upstream tg-ws-proxy) — it is never used for CF proxy, \
                 CF Worker, or upstream MTProto proxy connections.",
                domain
            );
        } else {
            info!("  Domain fronting: always (SNI {})", domain);
        }
    }

    info!(
        "  Max connections: {} (fd-limit: {})",
        max_connections, fd_limit
    );
    info!("{}", "=".repeat(60));
    if !config.transparent && config.router.is_none() {
        let link_host = config.link_host();
        info!("  Telegram proxy link (use this on all devices):");
        info!("    {}", tg_link);
        if !extra_links.is_empty() {
            info!("  Additional per-user proxy links:");
            for link in extra_links {
                info!("    {}", link.url);
            }
        }

        if link_host != bind_host {
            info!(
                "  ℹ  Link uses auto-detected IP {}. \
             Use --link-ip <IP> to override.",
                link_host
            );
        } else if matches!(bind_host.as_str(), "127.0.0.1" | "::1") {
            warn!(
                "  ⚠  Link shows {} — only the local machine can use this link. \
             Run with --host 0.0.0.0 (or --link-ip <router-LAN-IP>) \
             so other devices on the network can connect.",
                bind_host
            );
        }
        info!("{}", "=".repeat(60));
    }

    on_listen(ListenInfo {
        addr: bound_addr,
        tg_link,
        socks_addr,
        mtproto_addr,
    });

    // ── Разминка пула соединений ──────────────────────────────────────────
    let pool = Arc::new(
        WsPool::with_runtime(
            config.pool_size,
            Duration::from_secs(config.pool_max_age),
            Arc::clone(&runtime),
        )
        .with_auto_renew(config.pool_auto_renew),
    );
    // Общий для остальной части процесса: каждое соединение считывает одни и те же настройки,
    // поэтому они находятся за одним `Arc`, а не за клоном для каждого соединения.
    let config = Arc::new(config);
    // Соединения берут свои настройки отсюда, поэтому повторно полученный список доменов достигает
    // каждого принятого соединения после его установки.
    let (config_tx, config_rx) = watch::channel(Arc::clone(&config));
    #[cfg(target_os = "linux")]
    let transparent = transparent.map(|(firewall, pick)| {
        let monitor = tokio::spawn(crate::transparent::monitor(
            config_rx.clone(),
            Arc::clone(&runtime),
            pick,
            firewall.status_path(),
        ));
        (firewall, AbortOnDrop(monitor))
    });
    let _refetch = match refetch_onto {
        Some(own_domains) if !config.check => Some(AbortOnDrop(tokio::spawn(refetch_domains(
            config_tx,
            own_domains,
            Arc::clone(&runtime),
        )))),
        _ => {
            drop(config_tx);
            None
        }
    };
    {
        let pool_clone = pool.clone();
        let config_clone = Arc::clone(&config);
        tokio::spawn(async move {
            pool_clone.warmup_and_renew(&config_clone).await;
        });
    }

    // ── Проверка собственного слушателя (--check --check-listener) ──────────────────── Зонды
    // запускаются как задача, а не перед привязкой: зонд слушателя должен быть принят приведенным
    // ниже циклом, поэтому оба выполняются вместе, и цикл останавливается на вердикте. Переданный
    // сокет - это только что связанный, поэтому обслуживаются секрет, адрес и режим входящего
    // трафика, а не копии, которые пользователь должен повторить.
    let (check_tx, check_rx) = tokio::sync::oneshot::channel::<bool>();
    let mut check_rx = Some(check_rx);
    let _check_keep = if config.check {
        let config = Arc::clone(&config);
        let runtime = Arc::clone(&runtime);
        tokio::spawn(async move {
            let all_ok =
                check::run_check_with_outbound(&config, runtime.outbound(), Some(bound_addr)).await;
            let _ = check_tx.send(all_ok);
        });
        None
    } else {
        // Удерживается на протяжении всего цикла, поэтому приемник никогда не разрешается, а
        // выбранные ниже элементы сохраняют одну форму.
        Some(check_tx)
    };
    let mut check_ok = None;

    // ── Принять цикл ─────────────────────────────────────────────────── Получите разрешение перед
    // каждым accept() для ограничения одновременных соединений. Это предотвращает EMFILE (слишком
    // много открытых файлов), ограничивая использование файлового дескриптора: максимум клиентских
    // сокетов `max_connections` и соединений пула могут быть открыты одновременно.
    const EMFILE: i32 = 24; // too many open files (per-process fd limit)
    const ENFILE: i32 = 23; // file table overflow (system-wide fd limit)
    let semaphore = Arc::new(Semaphore::new(max_connections));
    let mut warn_fd_error_at = Instant::now();
    #[cfg(target_os = "linux")]
    let mut check_fd_budget_at = Instant::now();
    let mut warn_limit_at = Instant::now();
    loop {
        // Заблокируйте здесь, когда мы уже достигли лимита подключений. Ожидающие соединения TCP
        // стоят в очереди ядра до тех пор, пока не освободится емкость.
        let permit = tokio::select! {
            _ = &mut shutdown => break,
            all_ok = check_verdict(&mut check_rx) => {
                check_ok = Some(all_ok);
                break;
            }
            permit = Arc::clone(&semaphore).acquire_owned() => {
                permit.expect("semaphore closed unexpectedly")
            }
            _ = sleep_until(warn_limit_at), if semaphore.available_permits() == 0 => {
                warn!(max_connections, "Client connection limit reached; waiting for a free slot");
                warn_limit_at = Instant::now() + Duration::from_secs(30);
                continue;
            }
        };

        tokio::select! {
            _ = &mut shutdown => break,
            all_ok = check_verdict(&mut check_rx) => {
                check_ok = Some(all_ok);
                break;
            }
            (listener, accepted) = listeners.accept() => {
                match accepted {
                    // Задача сохраняет разрешение на время существования соединения, поэтому слот
                    // освобождается после его завершения.
                    Ok((stream, peer_addr)) => {
                        #[cfg(target_os = "linux")]
                        if Instant::now() >= check_fd_budget_at {
                            crate::limits::warn_fd_pressure(fd_limit);
                            check_fd_budget_at = Instant::now() + Duration::from_secs(30);
                        }
                        listener.spawn(
                        stream,
                        peer_addr,
                        permit,
                        Arc::clone(&config_rx.borrow()),
                        pool.clone(),
                        Arc::clone(&runtime),
                        );
                    }
                    Err(e) => {
                        // EMFILE / ENFILE: у процесса закончились файловые дескрипторы (например,
                        // из подключений к пулу). Отойдите на более длительное время, чтобы
                        // позволить существующим соединениям закрыться, и ведите журнал на уровне
                        // предупреждения, чтобы избежать переполнения журнала повторяющимися
                        // одинаковыми сообщениями.
                        if matches!(e.raw_os_error(), Some(EMFILE) | Some(ENFILE)) {
                            if Instant::now() >= warn_fd_error_at {
                                warn!("accept error: {} — discarding idle pool sockets and backing off", e);
                                warn_fd_error_at = Instant::now() + Duration::from_secs(30);
                            }
                            pool.discard_idle().await;
                            tokio::time::sleep(Duration::from_millis(500)).await;
                        } else {
                            error!("accept error: {}", e);
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    if let Some((firewall, mut monitor)) = transparent {
        monitor.0.abort();
        let _ = (&mut monitor.0).await;
        firewall.remove().await.map_err(transparent_error)?;
    }
    if let Some(all_ok) = check_ok {
        return if all_ok {
            Ok(())
        } else {
            Err(RunError::CheckFailed)
        };
    }

    info!("proxy stopped");
    Ok(())
}

/// Повторно получите список `--default-domains` после сбоя при загрузке и замените его на
/// встроенный, как только он появится.
///
/// `own_domains` — это список `--cf-domain`, к которому добавляется полученный файл, точно так же,
/// как при запуске. Запасные пулы были открыты через встроенные домены и оставлены в покое: они
/// по-прежнему работают и пополняются через тот домен, на который отвечает следующее соединение.
async fn refetch_domains(
    config_tx: watch::Sender<Arc<Config>>,
    own_domains: Vec<String>,
    runtime: Arc<Runtime>,
) {
    let fetched = default_domains::refetch(default_domains::refetch_delays(), || {
        default_domains::try_fetch_default_domains(runtime.outbound())
    })
    .await;
    let Some(fetched) = fetched else {
        warn!(
            "Giving up on re-fetching the default CF domain list; the built-in list stays in use"
        );
        return;
    };

    info!(
        "Re-fetched the default CF domain list: {} domain(s) now in use",
        fetched.len()
    );
    let mut next = Config::clone(&config_tx.borrow());
    next.cf_domains = own_domains;
    next.cf_domains.extend(fetched);
    config_tx.send_replace(Arc::new(next));
}
