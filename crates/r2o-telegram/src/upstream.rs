//! R2O's router policy and service lifecycle around the upstream Telegram engine.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::future::BoxFuture;
use ring::rand::{SecureRandom, SystemRandom};
use tg_ws_proxy_rs::router::{
    BridgeEnd, InterceptedRoute, MediaBridge, MediaClient, RouteRequest, RouterPolicy,
    RouterUpstream, TcpObserver, WorkerPort, WsObserver,
};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::warn;
use zeroize::Zeroizing;

use crate::config::{CfTransportMode, Config};
use crate::crypto::ProtoTag;
use crate::dc_map::RouteLookupError;
use crate::response_observer::MtprotoResponseObserver;
use crate::routing::{self, RouteFeedback, Upstream, WsFraming};
use crate::runtime::Runtime;
use crate::server::RunError;
use crate::stats::{
    ConnectionGuard, ConnectionTelemetry, RouteAttemptGuard, RuntimeStats, WssConnectionGuard,
};
use crate::transparent::{self, TransparentSelection};
use crate::transparent_proxy::{self, DirectRecoveryKey};

struct Policy {
    config: Arc<Config>,
    runtime: Arc<Runtime>,
    interception_ip: Option<IpAddr>,
}

impl fmt::Debug for Policy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("R2O REDIRECT and dcOption policy")
    }
}

impl RouterPolicy for Policy {
    fn interception_ip(&self) -> Option<IpAddr> {
        self.interception_ip
    }

    fn original_destination(&self, stream: &TcpStream) -> Option<SocketAddr> {
        let address = transparent::original_destination(stream).ok()?;
        let address = SocketAddr::new(address.ip().to_canonical(), address.port());
        let in_policy = transparent::destination_allowed(
            address,
            &self.config.transparent_ports,
            &self.config.transparent_cidrs,
        );
        let ports = &self.config.transparent_ports;
        (in_policy
            || (address.port() == 5222
                && transparent::supports_destination_port(address.port(), ports)
                && !transparent::is_self_dial_destination(address)
                && self.runtime.dc_map().has_exact_endpoint(address)))
        .then_some(address)
    }

    fn intercepted_route(
        &self,
        destination: SocketAddr,
        header: &mut [u8; 64],
    ) -> Option<InterceptedRoute> {
        let map = self.runtime.dc_map();
        let secrets = map.handshake_secrets_for(destination.ip(), destination.port());
        // Some iOS builds put the plain Abridged marker in the random prefix.
        // Byte zero is outside both AES keys/IVs. Keep every other prefix check.
        let abridged_prefix = header[0] == 0xef;
        if abridged_prefix {
            header[0] = 0;
        }
        let init = transparent::parse_client_init_with_secrets(header, &secrets)?;
        let resolved = map.resolve_transparent_client(destination.ip(), destination.port(), &init);
        if abridged_prefix && resolved.is_err() {
            return None;
        }
        let worker_port = match &resolved {
            Ok((ep, crate::dc_map::RouteMapSource::OfficialCache))
                if destination.port() == 5222 && ep.port == 5222 =>
            {
                if ep.this_port_only || ep.cdn || ep.tcpo_only || init.used_official_secret {
                    WorkerPort::Require5222
                } else {
                    WorkerPort::Prefer5222
                }
            }
            _ => WorkerPort::Standard,
        };
        let direct = |dc, media| {
            let key = (
                destination,
                dc,
                media,
                init.proto,
                self.runtime.outbound().network().generation(),
            );
            (self.config.tcp_fallback_timeout != 0 && !transparent_proxy::direct_tcp_cooling(&key))
                .then(|| {
                    InterceptedRoute::Direct(Arc::new(TcpFeedback::new(
                        destination,
                        TcpPath::Passthrough(key),
                        Arc::clone(self.runtime.stats()),
                        self.runtime.stats().connection_started(),
                    )))
                })
        };
        let choice = match resolved {
            Ok((endpoint, _)) => {
                let choice = transparent::select_transparent_route(&init, Some(&endpoint));
                match choice {
                    TransparentSelection::DirectTcp { is_media, .. }
                        if worker_port == WorkerPort::Require5222 =>
                    {
                        TransparentSelection::Wss {
                            dc: endpoint.id,
                            is_media,
                        }
                    }
                    TransparentSelection::DirectTcp { is_media, .. } => {
                        return direct(Some(endpoint.id), is_media);
                    }
                    other => other,
                }
            }
            Err(error) if transparent_proxy::should_forward_unmapped_direct(&error, &init) => {
                map.request_refresh();
                if error == RouteLookupError::AddressNotListed
                    && let Some(dc) = transparent_proxy::dc_candidate_for_unmapped(destination)
                    && crate::routing::has_cf_fallback(&self.config, &self.runtime)
                {
                    TransparentSelection::Wss {
                        dc,
                        is_media: init.is_media,
                    }
                } else {
                    return direct(init.dc, init.is_media);
                }
            }
            Err(_) => return None,
        };
        match choice {
            TransparentSelection::Reject | TransparentSelection::DirectTcp { .. } => None,
            TransparentSelection::Wss { dc, is_media } => {
                let dc = i16::try_from(dc).ok()?;
                let dc_idx = if is_media { -dc } else { dc };
                let proto = match init.proto {
                    ProtoTag::Abridged => tg_ws_proxy_rs::crypto::ProtoTag::Abridged,
                    ProtoTag::Intermediate => tg_ws_proxy_rs::crypto::ProtoTag::Intermediate,
                    ProtoTag::PaddedIntermediate => {
                        tg_ws_proxy_rs::crypto::ProtoTag::PaddedIntermediate
                    }
                };
                let secret = if init.used_official_secret {
                    Some(
                        secrets
                            .into_iter()
                            .find(|key| crate::crypto::parse_handshake(header, key).is_some())?,
                    )
                } else {
                    None
                };
                Some(InterceptedRoute::Tunnel {
                    dc_idx,
                    proto,
                    worker_port,
                    secret,
                })
            }
        }
    }

    fn dc_destination(&self, dc: u32, media: bool) -> Option<SocketAddr> {
        self.runtime.dc_map().mtproto_destination(dc, media)
    }

    fn select_upstream(&self, request: RouteRequest) -> BoxFuture<'_, Option<RouterUpstream>> {
        Box::pin(async move {
            let RouteRequest {
                peer,
                destination,
                dc,
                media,
                intercepted,
                worker_port,
            } = request;
            let guard = self.runtime.stats().connection_started();
            let telemetry = guard.telemetry();
            telemetry.set_dc(dc, media);
            telemetry.set_stage("routing");
            let target = destination.ip().to_string();
            let mut route = routing::Route::new(
                peer,
                &self.config,
                &self.runtime,
                dc,
                media,
                Some(telemetry.clone()),
            );
            if media
                && worker_port == WorkerPort::Standard
                && !self.config.cf_worker_domains().is_empty()
            {
                route.worker_media_fallback =
                    self.runtime.dc_map().worker_media_fallback(dc, destination);
            }
            let unlisted_cf = intercepted
                && transparent_proxy::dc_candidate_for_unmapped(destination) == Some(dc)
                && self
                    .runtime
                    .dc_map()
                    .resolve(destination.ip(), destination.port(), media, Some(dc))
                    .is_err();
            let worker = if worker_port != WorkerPort::Standard {
                route.worker_5222(destination).await
            } else {
                None
            };
            let selected = if let Some(worker) = worker {
                Some(worker)
            } else if worker_port == WorkerPort::Require5222 {
                route.tcp_last_resort(&destination.to_string(), "точный TCP 5222")
            } else if unlisted_cf {
                route
                    .cf_tiers(&target, "адрес отсутствует в карте DC")
                    .await
                    .or_else(|| route.tcp_last_resort(&target, "облачные маршруты недоступны"))
            } else {
                routing::select_upstream(&route, &target).await
            }?;
            Some(match selected {
                Upstream::Ws {
                    ws,
                    framing,
                    route_type,
                    feedback,
                } => {
                    let (branch, transport) = match route_type {
                        "прямой WSS" => ("direct", "direct_wss"),
                        "WSS через Cloudflare Worker" => ("fallback", "cloudflare_worker"),
                        _ => ("fallback", "cloudflare_proxy"),
                    };
                    telemetry.select_transport(branch, transport);
                    if let Some((host, edge)) = feedback.edge() {
                        telemetry.set_upstream(
                            Some(host),
                            edge.ip(),
                            if edge.port() == 80 {
                                "ws/80"
                            } else {
                                "wss/443"
                            },
                        );
                    }
                    tracing::debug!(ingress = if intercepted { "redirect" } else { "mtproto" },
                        dc, media, %destination, transport, edge = ?feedback.edge(),
                        "выбран маршрут Telegram");
                    RouterUpstream::Ws {
                        stream: *ws,
                        packet_framing: framing == WsFraming::Packets,
                        observer: Arc::new(WssFeedback {
                            feedback,
                            telemetry,
                            _guard: guard,
                            _wss: self.runtime.stats().wss_connection(),
                            pending: Mutex::new(WssResponse::default()),
                            request: Notify::new(),
                            watch_media: media || unlisted_cf,
                        }),
                    }
                }
                Upstream::H2 {
                    client,
                    zone,
                    route,
                } => {
                    telemetry.select_transport("fallback", "cloudflare_h2");
                    telemetry.set_upstream(Some(&client.host), client.peer.ip(), "h2/443");
                    RouterUpstream::Media(Box::new(RouterMedia {
                        client,
                        zone,
                        route,
                        telemetry,
                        _guard: guard,
                        runtime: Arc::clone(&self.runtime),
                    }))
                }
                Upstream::Tcp(_) => RouterUpstream::Tcp {
                    observer: Arc::new(TcpFeedback::new(
                        destination,
                        TcpPath::Fallback {
                            dc,
                            media,
                            target: if worker_port == WorkerPort::Require5222 {
                                destination.to_string()
                            } else {
                                target
                            },
                            cooldown: route.tcp_fallback_failure_cooldown(),
                        },
                        Arc::clone(self.runtime.stats()),
                        guard,
                    )),
                },
            })
        })
    }
}

enum TcpPath {
    Passthrough(DirectRecoveryKey),
    Fallback {
        dc: u32,
        media: bool,
        target: String,
        cooldown: Duration,
    },
}

impl TcpPath {
    fn labels(&self) -> (&'static str, &'static str) {
        match self {
            Self::Passthrough(_) => ("direct", "tcp_passthrough"),
            Self::Fallback { .. } => ("fallback", "tcp_fallback"),
        }
    }
}

struct TcpFeedback {
    destination: SocketAddr,
    path: TcpPath,
    stats: Arc<RuntimeStats>,
    telemetry: ConnectionTelemetry,
    attempt: Mutex<Option<RouteAttemptGuard>>,
    _guard: ConnectionGuard,
}

impl TcpFeedback {
    fn new(
        destination: SocketAddr,
        path: TcpPath,
        stats: Arc<RuntimeStats>,
        guard: ConnectionGuard,
    ) -> Self {
        let telemetry = guard.telemetry();
        if let TcpPath::Passthrough((_, Some(dc), media, _, _)) = &path {
            telemetry.set_dc(*dc, *media);
        }
        let (branch, transport) = path.labels();
        let attempt = Mutex::new(Some(telemetry.begin_attempt(branch, transport)));
        Self {
            destination,
            path,
            stats,
            telemetry,
            attempt,
            _guard: guard,
        }
    }

    fn finish_attempt(&self, status: &'static str) {
        if let Some(attempt) = self.attempt.lock().expect("TCP attempt lock").take() {
            attempt.finish(status);
        }
    }
}

impl TcpObserver for TcpFeedback {
    fn connected(&self) {
        if let TcpPath::Fallback {
            dc, media, target, ..
        } = &self.path
        {
            routing::record_tcp_connect_success(*dc, *media, target);
        }
        self.finish_attempt("connected");
        let (branch, transport) = self.path.labels();
        self.telemetry.select_transport(branch, transport);
        self.telemetry
            .set_upstream(None, self.destination.ip(), "tcp");
    }

    fn failed(&self, timed_out: bool) {
        match &self.path {
            TcpPath::Passthrough(key) => transparent_proxy::record_direct_tcp_failure(*key),
            TcpPath::Fallback {
                dc,
                media,
                target,
                cooldown,
            } => {
                routing::record_tcp_connect_failure(*dc, *media, target, *cooldown);
            }
        }
        self.finish_attempt("failed");
        let (branch, transport) = self.path.labels();
        self.telemetry.mark_cooldown(branch, transport);
        self.stats
            .record_failure(if timed_out { "tcp_timeout" } else { "tcp" });
    }

    fn upload(&self, bytes: usize) {
        self.telemetry.record_client_bytes(bytes as u64);
    }

    fn download(&self, bytes: usize) {
        self.telemetry.record_upstream_bytes(bytes as u64);
    }
}

fn local_proto(proto: tg_ws_proxy_rs::crypto::ProtoTag) -> ProtoTag {
    match proto {
        tg_ws_proxy_rs::crypto::ProtoTag::Abridged => ProtoTag::Abridged,
        tg_ws_proxy_rs::crypto::ProtoTag::Intermediate => ProtoTag::Intermediate,
        tg_ws_proxy_rs::crypto::ProtoTag::PaddedIntermediate => ProtoTag::PaddedIntermediate,
    }
}

#[derive(Default)]
struct WssResponse {
    observer: Option<MtprotoResponseObserver>,
    first_sent: Option<Instant>,
    pending_since: Option<Instant>,
    confirmed: bool,
}

struct WssFeedback {
    feedback: RouteFeedback,
    telemetry: ConnectionTelemetry,
    pending: Mutex<WssResponse>,
    request: Notify,
    watch_media: bool,
    _guard: ConnectionGuard,
    _wss: WssConnectionGuard,
}

impl WsObserver for WssFeedback {
    fn start(
        &self,
        proto: tg_ws_proxy_rs::crypto::ProtoTag,
        reply_cipher: Option<crate::crypto::AesCtr256>,
    ) {
        let proto = local_proto(proto);
        self.pending.lock().expect("MTProto response lock").observer =
            Some(MtprotoResponseObserver::with_cipher(reply_cipher, proto));
    }

    fn upload(&self, bytes: usize) {
        self.telemetry.record_client_bytes(bytes as u64);
        let mut state = self.pending.lock().expect("MTProto response lock");
        if state.pending_since.is_none() && (!state.confirmed || self.watch_media) {
            let now = Instant::now();
            state.first_sent.get_or_insert(now);
            state.pending_since = Some(now);
            self.request.notify_one();
        }
    }

    fn download(&self, payload: &[u8]) {
        if payload.is_empty() {
            return;
        }
        self.telemetry.record_upstream_bytes(payload.len() as u64);
        let mut state = self.pending.lock().expect("MTProto response lock");
        let Some(observer) = &mut state.observer else {
            return;
        };
        let Ok(complete) = observer.observe(payload) else {
            // Keep the outstanding deadline when this stream cannot be verified.
            state.observer = None;
            return;
        };
        let partial = observer.packet_pending();
        let Some(started) = state.first_sent else {
            return;
        };
        if complete && !state.confirmed {
            let latency = started.elapsed();
            state.confirmed = true;
            self.telemetry.mark_mtproto_response(latency);
            routing::record_mtproto_response_with_client_latency(
                &self.feedback,
                latency,
                self.telemetry.client_elapsed_us(),
            );
            if !self.watch_media {
                state.observer = None;
            }
        }
        if state.confirmed && (!self.watch_media || (complete && !partial)) {
            state.pending_since = None;
        } else if partial || state.pending_since.is_some() {
            // Quick ACKs and fragments are progress, but do not finish a response.
            if state.pending_since.replace(Instant::now()).is_none() {
                self.request.notify_one();
            }
        }
    }

    fn client_write_resumed(&self) {
        let mut state = self.pending.lock().expect("MTProto response lock");
        if let Some(last) = &mut state.pending_since {
            *last = Instant::now();
        }
    }

    fn finished(&self, reason: BridgeEnd) {
        let state = self.pending.lock().expect("MTProto response lock");
        let (stage, message) = match reason {
            BridgeEnd::Stalled if state.confirmed => ("media_stall", "загрузка медиа остановилась"),
            BridgeEnd::Stalled => ("mtproto_timeout", "истекло ожидание первого ответа MTProto"),
            BridgeEnd::UpstreamClosed if state.pending_since.is_some() => {
                ("mtproto_upstream_error", "WSS закрыт до полного ответа")
            }
            BridgeEnd::UpstreamReadError => ("mtproto_upstream_error", "ошибка чтения WSS"),
            BridgeEnd::UpstreamSendError => ("mtproto_upstream_error", "ошибка отправки WSS"),
            _ => return,
        };
        drop(state);
        routing::record_mtproto_failure(&self.feedback, message);
        self.telemetry.set_stage(stage);
    }

    fn wait_for_stall(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            loop {
                let deadline = {
                    let state = self.pending.lock().expect("MTProto response lock");
                    state.pending_since.map(|last| {
                        last + if state.confirmed {
                            crate::bridge::MEDIA_RESPONSE_TIMEOUT
                        } else {
                            crate::bridge::FIRST_RESPONSE_TIMEOUT
                        }
                    })
                };
                match deadline {
                    Some(end) if end <= Instant::now() => return,
                    Some(end) => tokio::time::sleep_until(end).await,
                    None => self.request.notified().await,
                }
            }
        })
    }
}

struct RouterMedia {
    client: Box<crate::cf_h2::MediaClient>,
    zone: String,
    route: crate::cf_h2::LiveRoute,
    telemetry: ConnectionTelemetry,
    runtime: Arc<Runtime>,
    _guard: ConnectionGuard,
}

impl MediaBridge for RouterMedia {
    fn relay(self: Box<Self>, client: MediaClient) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            let Self {
                client: upstream,
                zone,
                mut route,
                telemetry,
                runtime,
                _guard,
            } = *self;
            if let Err(error) = upstream
                .relay_with_ciphers(
                    (client.reader, client.writer),
                    (client.decrypt, client.encrypt),
                    local_proto(client.proto),
                    &mut route,
                    &telemetry,
                )
                .await
            {
                if error.is_upstream_failure() {
                    route.failed(&zone);
                    runtime.stats().record_mtproto_failure(error.stage);
                    if error.http_status == Some(429) {
                        runtime.cf_domain_pool().mark_rate_limited(&zone);
                    }
                    telemetry.set_stage("mtproto_upstream_error");
                }
                warn!(
                    "Telegram HTTP/2 через {zone}: {}: {}",
                    error.stage, error.reason
                );
            }
        })
    }
}

fn load_or_create_secret(path: &Path) -> io::Result<Zeroizing<[u8; 16]>> {
    use r2o_core::telegram_mtproto::read_secret;

    match read_secret(path) {
        Ok(secret) => return Ok(Zeroizing::new(secret)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut secret = Zeroizing::new([0; 16]);
    SystemRandom::new()
        .fill(&mut secret[..])
        .map_err(|_| io::Error::other("не удалось сгенерировать секрет Telegram"))?;
    match crate::identity::save_no_replace(path, parent, &secret[..]) {
        Ok(()) => Ok(secret),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            read_secret(path).map(Zeroizing::new)
        }
        Err(error) => Err(error),
    }
}

pub(crate) async fn run(
    config: Config,
    shutdown: impl Future<Output = ()> + Send,
) -> Result<(), RunError> {
    let interception_ip = if config.no_transparent {
        None
    } else {
        match config.host.as_deref() {
            None | Some("::") => None,
            Some(host) => Some(
                host.parse::<IpAddr>()
                    .map_err(|_| RunError::InvalidListenAddress(host.to_owned()))?,
            ),
        }
    };
    if let Some(path) = config.ca_bundle.as_deref() {
        crate::cf_proxy_doh::validate_doh_ca_bundle(path).map_err(RunError::CaBundle)?;
    }
    let runtime = Arc::new(
        Runtime::new(config.outbound_connector())
            .with_dc_map_path(config.dc_map_path.clone())
            .with_configured_cf_pool(&config)
            .with_cf_ips(config.cf_ips.clone())
            .with_cf_worker_domains(config.cf_worker_domains.clone())
            .with_cf_transport(config.cf_transport)
            .with_cf_fail_cooldown(Duration::from_secs(config.cf_fail_cooldown))
            .with_ca_bundle(config.ca_bundle.clone()),
    );
    let fd_limit = crate::limits::soft_nofile_limit();
    let memory_budget_bytes = crate::limits::proxy_memory_budget();
    let configured_max = config
        .max_connections
        .unwrap_or(crate::limits::R2O_CONFIGURED_MAX_CONNECTIONS);
    let reserve = crate::limits::connection_reserve_bytes();
    let max = crate::limits::auto_max_connections(
        fd_limit,
        memory_budget_bytes,
        reserve.saturating_add(crate::limits::WS_RX_INITIAL),
        0,
        configured_max,
    );
    if max == 0 {
        return Err(RunError::ResourceLimits {
            fd_limit,
            memory_budget_bytes,
            configured_max,
        });
    }
    runtime.stats().set_max_connections(max);
    runtime
        .stats()
        .set_memory_budget(Arc::new(crate::memory_budget::MemoryBudget::new(
            memory_budget_bytes.saturating_sub(max.saturating_mul(reserve)),
        )));
    if let Some(snapshot) = runtime.dc_map().current() {
        runtime
            .stats()
            .set_dc_map(snapshot.config_date as u64, snapshot.fetched_at);
    }
    let domains = runtime.cf_domains();
    runtime
        .stats()
        .set_cf_pool(&domains.domains, domains.fetched_at);

    let config = Arc::new(config);
    let mut proxy = tg_ws_proxy_rs::config::Config::embedded_defaults();
    if let Some(address) = config.mtproto_listen {
        if address.port() == 0
            || !r2o_core::telegram_mtproto::valid_bind_ip(address.ip())
            || (!config.no_transparent && address.port() == config.port)
        {
            return Err(RunError::InvalidListenAddress(address.to_string()));
        }
        let path = config
            .mtproto_secret_file
            .as_deref()
            .ok_or_else(|| RunError::Upstream("для MTProto требуется файл секрета".into()))?;
        let secret = load_or_create_secret(path).map_err(|source| {
            RunError::Upstream(format!("секрет MTProto {}: {source}", path.display()))
        })?;
        proxy.secrets.push(hex::encode(&secret[..]));
        proxy.port = address.port();
        proxy.host = Some(address.ip().to_string());
        if !config.no_transparent {
            proxy.transparent_port = Some(config.port);
        }
    } else {
        if config.no_transparent {
            return Err(RunError::Upstream(
                "Telegram требует хотя бы один вход".into(),
            ));
        }
        proxy.port = config.port;
        proxy.transparent = true;
    }
    proxy.pool_size = 0;
    proxy.max_connections = Some(max);
    proxy.no_outbound_proxy = true;
    proxy.outbound_mark = Some(0x31);
    proxy.cf_domains = domains.domains.clone();
    proxy.cf_worker_domains = config.cf_worker_domains.clone();
    proxy.cf_ips = config.cf_ips.clone();
    proxy.cf_balance = config.cf_balance;
    proxy.cf_disable_tls = config.cf_transport == CfTransportMode::Plain;
    proxy.handshake_timeout = config.handshake_timeout;
    proxy.ws_connect_timeout = config.ws_connect_timeout;
    proxy.ws_fail_probe_timeout = config.ws_fail_probe_timeout;
    proxy.ws_fail_cooldown = config.ws_fail_cooldown;
    proxy.ws_redirect_cooldown = config.ws_redirect_cooldown;
    proxy.ip_fail_cooldown = config.ip_fail_cooldown;
    proxy.tcp_fallback_timeout = config.tcp_fallback_timeout;
    proxy.cf_connect_timeout = config.cf_connect_timeout;
    proxy.cf_fail_cooldown = config.cf_fail_cooldown;
    proxy.router = Some(Arc::new(Policy {
        config: Arc::clone(&config),
        runtime: Arc::clone(&runtime),
        interception_ip,
    }));

    let mut background = JoinSet::new();
    #[cfg(target_os = "linux")]
    if let Ok(events) = crate::outbound::NetworkEvents::subscribe(runtime.outbound().network()) {
        let runtime = Arc::clone(&runtime);
        background.spawn(async move {
            while events.changed(runtime.outbound().network()).await.is_ok() {
                crate::routing::network_changed();
                runtime.dc_map().request_refresh();
            }
        });
    }
    if runtime.cf_domain_pool().enabled() {
        background.spawn(crate::cf_domain_pool::refresh_loop(Arc::clone(&runtime)));
    }
    background.spawn(crate::dc_discovery::refresh_loop(
        Arc::clone(&runtime),
        config.dc_map_refresh_secs,
        config.dc_map_endpoints_path.clone(),
        config.transparent_ports.clone(),
    ));
    if !config.no_transparent
        && !config.transparent_ports.is_empty()
        && let Some(sync_path) =
            std::env::var_os("R2O_TG_DC_MAP_SYNC").map(std::path::PathBuf::from)
    {
        background.spawn(crate::dc_discovery::periodic_platform_sync_loop(
            Arc::clone(runtime.dc_map()),
            config.dc_map_endpoints_path.clone(),
            config.transparent_ports.clone(),
            sync_path,
        ));
    }
    {
        let config = Arc::clone(&config);
        let runtime = Arc::clone(&runtime);
        background.spawn(async move {
            if let Err(error) = crate::stats::serve_with_runtime(
                config.stats_socket_path.clone(),
                Arc::clone(runtime.stats()),
                Some(runtime),
                config.direct_wss,
                config.check_progress_path.clone(),
            )
            .await
            {
                warn!("Локальный сокет статистики Telegram: {error}");
            }
        });
    }
    if let Some(path) = &config.health_file {
        let writer = crate::health::HealthWriter::new(path.clone())
            .map_err(|source| RunError::Upstream(format!("файл состояния Telegram: {source}")))?;
        let stats = Arc::clone(runtime.stats());
        background.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            loop {
                ticker.tick().await;
                if let Err(error) = writer.write(
                    stats.active_connections() > 0,
                    stats.listener_ready(),
                    false,
                ) {
                    warn!("Файл состояния Telegram: {error}");
                }
            }
        });
    }

    let stats = Arc::clone(runtime.stats());
    let result = tg_ws_proxy_rs::server::run_with_listen(proxy.with_defaults(), shutdown, |info| {
        stats.set_mtproto_address(info.mtproto_addr);
        stats.set_listener_ready(true);
    })
    .await;
    stats.set_listener_ready(false);
    stats.set_mtproto_address(None);
    background.shutdown().await;
    result.map_err(|error| RunError::Upstream(error.to_string()))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    use std::sync::Barrier;

    #[test]
    fn redirect_repairs_only_recognized_prefix_at_known_destination() {
        let policy = Policy {
            config: Arc::new(Config::try_from_cli_line("r2o-telegram").unwrap()),
            runtime: Arc::new(Runtime::new(crate::outbound::OutboundConnector::direct())),
            interception_ip: None,
        };
        let known = "149.154.175.100:443".parse().unwrap();
        for tag in [
            ProtoTag::Abridged,
            ProtoTag::Intermediate,
            ProtoTag::PaddedIntermediate,
        ] {
            let init = crate::crypto::generate_relay_init(tag, -3);
            let mut input = init;
            assert!(policy.intercepted_route(known, &mut input).is_some());
            assert_eq!(input, init);
            input[0] = 0xef;
            assert!(
                policy
                    .intercepted_route("149.154.165.254:443".parse().unwrap(), &mut input.clone())
                    .is_none()
            );
            assert!(policy.intercepted_route(known, &mut input).is_some());
            assert_ne!(input[0], 0xef);
            assert_eq!(input[1..], init[1..]);
            input[0] = 0xef;
            input[56] ^= 1;
            assert!(policy.intercepted_route(known, &mut input).is_none());
            input = init;
            input[0] = 0xef;
            input[4..8].fill(0);
            assert!(policy.intercepted_route(known, &mut input).is_none());
        }
    }

    #[tokio::test]
    async fn cf_proxy_chat_reconnects_on_another_ip_after_close_before_reply() {
        check_cf_reconnect(false).await;
    }

    #[tokio::test]
    async fn cf_proxy_media_reconnects_on_another_host_after_close_before_reply() {
        check_cf_reconnect(true).await;
    }

    #[allow(clippy::result_large_err)]
    async fn check_cf_reconnect(media: bool) {
        use futures_util::{SinkExt, StreamExt};
        use tokio::net::TcpListener;
        use tungstenite::Message;
        use tungstenite::handshake::server::{Request, Response};

        // Один домен, без Worker, direct WSS и TCP. Первый узел принимает
        // Upgrade, затем закрывает соединение до ответа на запрос.
        let mut config = Config::try_from_cli_line(
            "--cf-domain retry.example --cf-ip 127.0.0.1 --cf-transport plain --tcp-fallback-timeout 0",
        ).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let backup = if media {
            None
        } else {
            // До первого обрыва закрепляем исходный IP независимо от ротации.
            let peer = SocketAddr::from(([127, 0, 0, 1], 80));
            crate::ws_client::confirm_cf_ws(
                "kws2.retry.example",
                &crate::ws_client::cf_proxy_scope(2, false),
                peer,
            );
            let backup = SocketAddr::from(([127, 0, 0, 2], port));
            config.cf_ips.push(backup.ip());
            Some(TcpListener::bind(backup).await.unwrap())
        };
        let runtime = Runtime::new(crate::outbound::OutboundConnector::direct())
            .with_cf_ips(config.cf_ips.clone())
            .with_cf_transport(config.cf_transport)
            .with_cf_domain_pool(config.cf_domains.clone(), false, Default::default());
        let policy = Policy {
            config: Arc::new(config),
            runtime: Arc::new(runtime),
            interception_ip: None,
        };
        let server = tokio::spawn(async move {
            let first_host = if media {
                "kws2-1.retry.example"
            } else {
                "kws2.retry.example"
            };
            for (index, host) in [first_host, "kws2.retry.example"].into_iter().enumerate() {
                let accept = if index == 0 {
                    &listener
                } else {
                    backup.as_ref().unwrap_or(&listener)
                };
                let (tcp, _) = accept.accept().await.unwrap();
                let mut ws =
                    tokio_tungstenite::accept_hdr_async(tcp, |req: &Request, mut res: Response| {
                        assert_eq!(req.headers()["Host"], host);
                        res.headers_mut()
                            .insert("Sec-WebSocket-Protocol", "binary".parse().unwrap());
                        Ok(res)
                    })
                    .await
                    .unwrap();
                assert!(matches!(ws.next().await, Some(Ok(Message::Binary(_)))));
                if index == 0 {
                    ws.close(None).await.unwrap();
                } else {
                    let mut reply = vec![40, 0, 0, 0];
                    reply.resize(44, 1);
                    ws.send(Message::Binary(reply)).await.unwrap();
                }
            }
        });
        let stats = policy.runtime.stats();
        let before = stats.snapshot();
        let run = async {
            for attempt in 0..2 {
                let selected = policy
                    .select_upstream(RouteRequest {
                        peer: "127.0.0.1:32000".parse().unwrap(),
                        destination: "192.0.2.82:443".parse().unwrap(),
                        dc: 2,
                        media,
                        intercepted: false,
                        worker_port: WorkerPort::Standard,
                    })
                    .await;
                let Some(RouterUpstream::Ws {
                    mut stream,
                    observer,
                    packet_framing: true,
                }) = selected
                else {
                    panic!("CF Proxy недоступен при попытке {}", attempt + 1);
                };
                observer.start(tg_ws_proxy_rs::crypto::ProtoTag::Intermediate, None);
                observer.upload(44);
                let mut request = vec![40, 0, 0, 0];
                request.resize(44, 1);
                stream.send(Message::Binary(request)).await.unwrap();
                let message = stream.next().await.unwrap().unwrap();
                if attempt == 0 {
                    assert!(matches!(message, Message::Close(_)));
                    observer.finished(BridgeEnd::UpstreamClosed);
                    assert!(stats.snapshot().mtproto_failure > before.mtproto_failure);
                } else {
                    let Message::Binary(reply) = message else {
                        panic!("нет ответа через резервный узел")
                    };
                    observer.download(&reply);
                    let snapshot = stats.snapshot();
                    assert!(snapshot.mtproto_failure > before.mtproto_failure);
                    assert!(snapshot.mtproto_success > before.mtproto_success);
                    assert!(
                        snapshot
                            .active_sessions
                            .iter()
                            .any(|session| session.telegram_response_seen)
                    );
                }
            }
            server.await.unwrap();
        };
        tokio::time::timeout(
            Duration::from_secs(5),
            crate::ws_client::TEST_WS_PORT.scope(port, run),
        )
        .await
        .unwrap();
    }

    fn ws_feedback(media: bool) -> (WssFeedback, Arc<RuntimeStats>) {
        let stats = Arc::new(RuntimeStats::new());
        let guard = stats.connection_started();
        let feedback = WssFeedback {
            feedback: RouteFeedback::direct(983, media, "192.0.2.3", Duration::from_secs(30)),
            telemetry: guard.telemetry(),
            pending: Mutex::default(),
            request: Notify::new(),
            watch_media: media,
            _guard: guard,
            _wss: stats.wss_connection(),
        };
        feedback.start(tg_ws_proxy_rs::crypto::ProtoTag::Intermediate, None);
        (feedback, stats)
    }

    #[tokio::test(start_paused = true)]
    async fn first_reply_deadline_survives_fragment_and_empty_frame_on_regular_dc() {
        let (feedback, stats) = ws_feedback(false);
        feedback.upload(44);
        let timeout = feedback.wait_for_stall();
        tokio::pin!(timeout);
        assert!(futures_util::poll!(&mut timeout).is_pending());
        tokio::time::advance(Duration::from_secs(8)).await;
        feedback.download(&[40, 0, 0, 0, 1]);
        tokio::time::advance(Duration::from_secs(8)).await;
        feedback.download(&[]);
        feedback.upload(44);
        assert!(futures_util::poll!(&mut timeout).is_pending());
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(futures_util::poll!(&mut timeout).is_ready());
        feedback.finished(BridgeEnd::Stalled);
        let session = &stats.snapshot().active_sessions[0];
        assert!(!session.telegram_response_seen);
        assert_eq!(session.stage, "mtproto_timeout");
    }

    #[tokio::test(start_paused = true)]
    async fn confirmed_media_waits_only_for_outstanding_or_incomplete_packets() {
        let (feedback, stats) = ws_feedback(true);
        feedback.upload(44);
        let mut response = vec![40, 0, 0, 0];
        response.resize(44, 1);
        feedback.download(&response);
        let timeout = feedback.wait_for_stall();
        tokio::pin!(timeout);
        tokio::time::advance(Duration::from_secs(30)).await;
        assert!(futures_util::poll!(&mut timeout).is_pending());
        feedback.download(&response[..2]);
        tokio::time::advance(Duration::from_secs(19)).await;
        feedback.download(&response[2..6]);
        tokio::time::advance(Duration::from_secs(19)).await;
        assert!(futures_util::poll!(&mut timeout).is_pending());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(futures_util::poll!(&mut timeout).is_ready());
        feedback.finished(BridgeEnd::Stalled);
        let session = &stats.snapshot().active_sessions[0];
        assert!(session.telegram_response_seen);
        assert_eq!(session.stage, "media_stall");
    }

    #[tokio::test(start_paused = true)]
    async fn time_blocked_writing_to_client_is_not_a_dc_timeout() {
        let (feedback, _) = ws_feedback(true);
        feedback.upload(44);
        feedback.download(&[40, 0, 0, 0, 1]);
        tokio::time::advance(Duration::from_secs(30)).await;
        feedback.client_write_resumed();
        let timeout = feedback.wait_for_stall();
        tokio::pin!(timeout);
        assert!(futures_util::poll!(&mut timeout).is_pending());
        tokio::time::advance(crate::bridge::FIRST_RESPONSE_TIMEOUT).await;
        assert!(futures_util::poll!(&mut timeout).is_ready());
    }

    #[test]
    fn concurrent_startups_preserve_the_same_private_secret() {
        let path = std::env::temp_dir().join(format!(
            "r2o-mtproto-secret-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>(),
        ));
        let barrier = Barrier::new(4);
        let keys = std::thread::scope(|scope| {
            (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        *load_or_create_secret(&path).unwrap()
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|task| task.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert!(keys.windows(2).all(|pair| pair[0] == pair[1]));
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(*load_or_create_secret(&path).unwrap(), keys[0]);
        fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn rejects_equal_ingress_ports_before_creating_a_secret() {
        let config = Config::try_from_cli_line(
            "r2o-telegram --port 1443 --mtproto-listen 127.0.0.1:1443 --mtproto-secret-file should-not-exist"
        ).unwrap();
        assert!(matches!(
            run(config, std::future::pending()).await,
            Err(RunError::InvalidListenAddress(_))
        ));
    }
}
