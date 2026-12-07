use crate::{
    MTU, Protocol,
    dns_observer::Observer,
    duration_ms,
    echo::Echo,
    exit_policy,
    game_runtime::LiveGames,
    invalid,
    linux::{self, Routes},
    masque::ServerName,
    masque_carrier::MasqueRoute,
    measure::{ObservedExit, Probe},
    operation::{CONNECT_REQUEST, Operation},
    routing::Routing,
    scan::{self, Candidate, Endpoint, ExitPolicy},
    state,
    transport::{Account, Tunnel},
    wireguard::HandshakeDiagnostics,
};
use r2o_core::process_diagnostics::{ProcStat, status_number};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const TICK: Duration = Duration::from_millis(250);
const HEARTBEAT: Duration = Duration::from_secs(3);
const HEALTH_TIMEOUT: Duration = Duration::from_secs(9);
const DOMAIN_REFRESH: Duration = Duration::from_secs(60);
const NO_FOREIGN_EXIT: &str = "подтверждённый зарубежный выход WARP не найден";
const NO_FOREIGN_EDGE: &str = "зарубежный узел для прямого подключения WARP не найден";
const MAX_RETRY: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    protocol: Protocol,
    preferred: Option<SocketAddr>,
    via_masque: Option<SocketAddr>,
    automatic: bool,
    exit_policy: ExitPolicy,
}

impl Request {
    pub fn parse(protocol: &str, options: &[&str]) -> io::Result<Self> {
        let protocol = Protocol::parse(protocol)?;
        let auto = options.strip_prefix(&["--auto"]);
        let (exit_policy, options) = match auto {
            Some(options) => exit_policy(protocol, options)?,
            None => (ExitPolicy::Any, options),
        };
        let parse_endpoint = |value: &str| {
            value
                .parse()
                .map_err(|_| invalid("ожидался адрес узла IP:порт"))
        };
        let (preferred, via_masque) = match options {
            [] => (None, None),
            ["--endpoint", endpoint] => (Some(parse_endpoint(endpoint)?), None),
            ["--endpoint", endpoint, "--via-masque", carrier] => (
                Some(parse_endpoint(endpoint)?),
                Some(parse_endpoint(carrier)?),
            ),
            _ => return Err(crate::usage()),
        };
        Self {
            protocol,
            preferred,
            via_masque,
            automatic: auto.is_some(),
            exit_policy,
        }
        .validate()
    }

    fn validate(self) -> io::Result<Self> {
        if (!self.automatic && self.exit_policy != ExitPolicy::Any)
            || (self.protocol.masque().is_some() && self.exit_policy == ExitPolicy::ForeignEdge)
        {
            return Err(invalid("некорректный режим выхода WARP"));
        }
        if let Some(address) = self.preferred {
            scan::validate_endpoint(self.protocol, address)?;
        }
        if let Some(carrier) = self.via_masque {
            if self.automatic || self.protocol.masque().is_some() {
                return Err(invalid(
                    "путь через MASQUE требует ручного WireGuard или AmneziaWG",
                ));
            }
            if !self.preferred.is_some_and(|address| address.is_ipv4()) {
                return Err(invalid("для WireGuard через MASQUE нужен IPv4-адрес узла"));
            }
            scan::validate_endpoint(Protocol::MasqueH2, carrier)?;
        }
        Ok(self)
    }

    pub fn load(dir: &Path) -> io::Result<Option<Self>> {
        match state::read(&dir.join(CONNECT_REQUEST), 1024) {
            Ok(bytes) => serde_json::from_slice::<Self>(&bytes)
                .map_err(io::Error::other)?
                .validate()
                .map(Some),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn save(self, dir: &Path) -> io::Result<()> {
        state::write(
            &dir.join(CONNECT_REQUEST),
            &serde_json::to_vec(&self).map_err(io::Error::other)?,
        )
    }
}

#[derive(Serialize)]
struct Status<'a> {
    phase: &'static str,
    protocol: Protocol,
    endpoint: Option<SocketAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    via_masque: Option<SocketAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    handshake_diagnostics: Option<HandshakeDiagnostics>,
    latency_ms: Option<u64>,
    region: Option<&'a str>,
    exit: Option<&'a ObservedExit>,
    exit_ipv6: Option<&'a ObservedExit>,
    node: Option<&'a str>,
    node_city: Option<&'a str>,
    node_country: Option<&'a str>,
    rx_bps: u64,
    tx_bps: u64,
    rss_kib: Option<u64>,
    cpu_percent: Option<f64>,
    error: Option<String>,
    sampled_at_ms: u64,
}

impl<'a> Status<'a> {
    fn new(protocol: Protocol, via_masque: Option<SocketAddr>) -> Self {
        Self {
            phase: "connecting",
            protocol,
            endpoint: None,
            via_masque,
            handshake_diagnostics: None,
            latency_ms: None,
            region: None,
            exit: None,
            exit_ipv6: None,
            node: None,
            node_city: None,
            node_country: None,
            rx_bps: 0,
            tx_bps: 0,
            rss_kib: None,
            cpu_percent: None,
            error: None,
            sampled_at_ms: 0,
        }
    }

    fn write(&mut self, dir: &Path) -> io::Result<()> {
        self.sampled_at_ms = duration_ms(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default(),
        );
        state::snapshot(
            dir,
            "tunnel.json",
            &serde_json::to_vec(self).map_err(io::Error::other)?,
        )
    }
}

pub(crate) fn run(
    dir: &Path,
    request: Request,
    restore: bool,
    operation: &Operation,
) -> io::Result<()> {
    let mut status = Status::new(request.protocol, request.via_masque);
    status.write(dir)?;
    let mut retry = Duration::from_secs(1);
    let result = loop {
        if operation.stopped() {
            break Ok(());
        }
        match supervise(dir, request, restore, operation) {
            Err(error) if restore && !operation.stopped() => {
                recovering(dir, request.protocol, request.via_masque, error)?;
                operation.wait(retry);
                retry = (retry * 2).min(MAX_RETRY);
            }
            result => break result,
        }
    };
    status.error = result.as_ref().err().map(ToString::to_string);
    status.phase = match status.error.as_deref() {
        Some(NO_FOREIGN_EXIT) => "foreign-unavailable",
        Some(NO_FOREIGN_EDGE) => "foreign-edge-unavailable",
        _ => "stopped",
    };
    status.write(dir)?;
    result
}

fn supervise(dir: &Path, request: Request, restore: bool, operation: &Operation) -> io::Result<()> {
    let Request {
        protocol,
        preferred,
        via_masque,
        automatic,
        exit_policy,
    } = request;
    let account = if automatic && !restore {
        Account::load_or_register(dir, protocol)?
    } else {
        Account::load(dir, protocol)?
    };
    let automatic = automatic && protocol.masque().is_none();
    let strict = exit_policy != ExitPolicy::Any;
    let routing = Routing::load_or_default(dir)?;
    linux::check(&routing)?;
    let mut selection =
        Selection::new(routing, LiveGames::new(dir)?, (!restore).then_some(request));
    let mut retry = Duration::from_secs(1);
    let mut lost = None;
    let mut direct = DirectSweep::default();
    'retry: while !operation.stopped() {
        let probe = match Probe::new() {
            Ok(probe) => probe,
            Err(error) if strict => return Err(error),
            Err(error) => {
                recovering(dir, protocol, via_masque, error)?;
                operation.wait(retry);
                retry = (retry * 2).min(MAX_RETRY);
                continue;
            }
        };
        let previous = lost.take();
        let probe_carrier =
            automatic && exit_policy.allows_carrier() && (direct.is_empty() || previous.is_some());
        let mut last_error = None;
        for discover in [false, true]
            .into_iter()
            .take(1 + usize::from(probe_carrier || strict))
        {
            let candidates = if strict {
                if discover && !operation.stopped() {
                    let found = scan::run(
                        dir,
                        protocol,
                        false,
                        None,
                        automatic,
                        exit_policy,
                        operation,
                    )?;
                    if !found
                        && automatic
                        && exit_policy.allows_carrier()
                        && !operation.stopped()
                        && let Err(error) = scan::find_carrier(
                            dir,
                            &account,
                            protocol,
                            operation,
                            None,
                            exit_policy,
                        )
                    {
                        eprintln!("r2o-warp: не удалось проверить запасной путь: {error}");
                    }
                }
                let mut candidates =
                    scan::foreign_direct(dir, &account, protocol, preferred, exit_policy)?;
                if automatic && exit_policy.allows_carrier() {
                    candidates.extend(
                        scan::carrier_routes(dir, &account, protocol, None, exit_policy)
                            .unwrap_or_default()
                            .into_iter()
                            .take(3),
                    );
                }
                prefer_verified_exits(&mut candidates, preferred);
                candidates
            } else if discover {
                match scan::find_carrier(dir, &account, protocol, operation, None, exit_policy) {
                    Ok(Some(candidate)) => vec![candidate],
                    Ok(None) => break,
                    Err(error) => {
                        last_error = Some(error);
                        break;
                    }
                }
            } else if let Some(outer) = via_masque {
                let address =
                    preferred.ok_or_else(|| crate::invalid("укажите внутренний узел WireGuard"))?;
                vec![Candidate {
                    endpoint: Endpoint { protocol, address },
                    name: None,
                    via_masque: Some(outer),
                    foreign: false,
                }]
            } else {
                let mut candidates = Vec::new();
                if probe_carrier {
                    match scan::carrier_routes(dir, &account, protocol, preferred, exit_policy) {
                        Ok(routes) => candidates.extend(routes.into_iter().take(3)),
                        Err(error) => last_error = Some(error),
                    }
                }
                let ranked = || scan::best(dir, &account, protocol, preferred);
                if automatic {
                    candidates.extend(direct.next_batch(ranked)?);
                    prefer_verified_exits(&mut candidates, preferred);
                } else {
                    candidates = ranked()?;
                }
                candidates
            };
            for &Candidate {
                endpoint,
                name,
                via_masque: outer,
                ..
            } in candidates
                .iter()
                .filter(|candidate| Some((candidate.endpoint, candidate.via_masque)) != previous)
                .chain(candidates.iter().filter(|candidate| {
                    Some((candidate.endpoint, candidate.via_masque)) == previous
                }))
            {
                if operation.stopped() {
                    return Ok(());
                }
                let mut connecting = Status::new(protocol, outer);
                connecting.endpoint = Some(endpoint.address);
                connecting.write(dir)?;
                let carrier = match outer
                    .map(|address| MasqueRoute::load(dir, address))
                    .transpose()
                {
                    Ok(carrier) => carrier,
                    Err(error) => {
                        last_error = Some(error);
                        continue;
                    }
                };
                match session(
                    dir,
                    operation,
                    &account,
                    &mut selection,
                    &probe,
                    (endpoint, name, exit_policy),
                    carrier.as_ref(),
                ) {
                    Ok(()) => return Ok(()),
                    Err(SessionError::Routing(error)) => return Err(error),
                    Err(SessionError::Probe(error)) => last_error = Some(error),
                    Err(SessionError::Lost(error)) => {
                        lost = Some((endpoint, outer));
                        recovering(dir, protocol, outer, error)?;
                        retry = Duration::from_secs(1);
                        operation.wait(retry);
                        continue 'retry;
                    }
                }
            }
        }
        if strict && !operation.stopped() {
            return Err(io::Error::other(
                if exit_policy == ExitPolicy::ForeignEdge {
                    NO_FOREIGN_EDGE
                } else {
                    NO_FOREIGN_EXIT
                },
            ));
        }
        if let Some(error) = last_error {
            recovering(dir, protocol, via_masque, error)?;
        }
        if automatic && !direct.is_empty() {
            operation.wait(Duration::from_secs(1));
        } else {
            operation.wait(retry);
            retry = (retry * 2).min(MAX_RETRY);
        }
    }
    Ok(())
}

fn prefer_verified_exits(candidates: &mut [Candidate], preferred: Option<SocketAddr>) {
    candidates.sort_by_key(|candidate| {
        (
            Some(candidate.endpoint.address) != preferred,
            !candidate.foreign,
        )
    });
}

#[derive(Default)]
struct DirectSweep(VecDeque<Candidate>);

impl DirectSweep {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn next_batch(
        &mut self,
        ranked: impl FnOnce() -> io::Result<Vec<Candidate>>,
    ) -> io::Result<std::collections::vec_deque::Drain<'_, Candidate>> {
        if self.0.is_empty() {
            self.0 = ranked()?.into();
        }
        Ok(self.0.drain(..self.0.len().min(2)))
    }
}

fn recovering(
    dir: &Path,
    protocol: Protocol,
    via_masque: Option<SocketAddr>,
    error: io::Error,
) -> io::Result<()> {
    let mut status = Status::new(protocol, via_masque);
    status.phase = "recovering";
    status.error = Some(error.to_string());
    status.write(dir)
}

enum SessionError {
    Probe(io::Error),
    Routing(io::Error),
    Lost(io::Error),
}

fn session(
    dir: &Path,
    operation: &Operation,
    account: &Account,
    selection: &mut Selection,
    probe: &Probe,
    target: (Endpoint, Option<ServerName>, ExitPolicy),
    carrier: Option<&MasqueRoute>,
) -> Result<(), SessionError> {
    let (endpoint, name, exit_policy) = target;
    let mut tunnel = match carrier {
        Some(carrier) => crate::transport::open_with_carrier(
            account,
            endpoint.address,
            endpoint.protocol,
            carrier,
        ),
        None => Tunnel::open(
            account,
            endpoint.address,
            endpoint.protocol,
            name,
            exit_policy.direct_path(),
        ),
    }
    .map_err(SessionError::Probe)?;
    let result = tunnel.handshake(Instant::now() + Tunnel::HANDSHAKE_BUDGET);
    let diagnostics = tunnel.handshake_diagnostics();
    let handshake = result.map_err(|error| {
        let error = match diagnostics {
            Some(stats) => io::Error::new(
                    error.kind(),
                    format!(
                        "{error}. WireGuard: отправлено {}, получено {}, отклонено {}, cookie принято {}/{}, повторов с cookie {}",
                        stats.initiation_sent, stats.datagrams_received, stats.rejected_packets,
                        stats.cookies_accepted, stats.cookies_received, stats.cookie_retries
                    ),
                ),
            None => error,
        };
        SessionError::Probe(error)
    })?;
    let (warmup, _) = probe
        .metadata_ipv4(&mut tunnel, account)
        .map_err(SessionError::Probe)?;
    if operation.stopped() {
        return Ok(());
    }
    let (second, meta) = probe
        .metadata_ipv4(&mut tunnel, account)
        .map_err(SessionError::Probe)?;
    let latency = (warmup + second) / 2;
    let observe = |tunnel: &mut Tunnel, ipv6| {
        (!operation.stopped())
            .then(|| {
                probe
                    .observed_exit(
                        tunnel,
                        account,
                        ipv6,
                        Instant::now() + Duration::from_secs(2),
                    )
                    .ok()
            })
            .flatten()
    };
    let exit = observe(&mut tunnel, false);
    let node_country = Some(meta.colo.cca2.as_str());
    if !exit_policy.accepts(exit.as_ref(), node_country) && !operation.stopped() {
        let reason = if exit_policy == ExitPolicy::ForeignEdge {
            "не подтверждена зарубежная площадка Cloudflare"
        } else {
            "узел не подтвердил зарубежную страну выхода IPv4"
        };
        return Err(SessionError::Probe(io::Error::other(reason)));
    }
    let exit_ipv6 = account.ipv6().and_then(|_| observe(&mut tunnel, true));
    let ipv6 = account
        .ipv6()
        .filter(|_| exit_ipv6.is_some() && exit_policy.accepts(exit_ipv6.as_ref(), node_country));
    if operation.stopped() {
        return Ok(());
    }
    let mut status = Status::new(endpoint.protocol, carrier.map(|route| route.endpoint));
    status.phase = "ready";
    status.endpoint = Some(endpoint.address);
    status.handshake_diagnostics = diagnostics;
    status.latency_ms = Some(duration_ms(latency));
    status.region = exit.as_ref().map(|value| value.country.as_str());
    status.exit = exit.as_ref();
    status.exit_ipv6 = ipv6.and(exit_ipv6.as_ref());
    status.node = Some(&meta.colo.iata);
    status.node_city = Some(&meta.colo.city);
    status.node_country = Some(&meta.colo.cca2);
    tunnel.enable_readiness().map_err(SessionError::Routing)?;
    selection.poll().map_err(SessionError::Routing)?;
    let mut routes = Routes::open(
        &selection.routing,
        carrier.map_or(endpoint.address, |route| route.endpoint),
        account.ipv4(),
        ipv6,
        &selection.addresses,
    )
    .map_err(SessionError::Routing)?;
    if selection.games.changed()
        || !selection.games.plan.targets.is_empty()
        || !selection.games.plan.devices.is_empty()
    {
        routes
            .profiles(&selection.routing, &selection.games.plan)
            .map_err(SessionError::Routing)?;
        selection.games.applied();
    }
    routes
        .lease(&selection.routing, None)
        .map_err(SessionError::Routing)?;
    if let Some(request) = selection.save_on_ready.take() {
        request.save(dir).map_err(SessionError::Routing)?;
    }
    status.write(dir).map_err(SessionError::Routing)?;
    if carrier.is_none()
        && let Err(error) = scan::remember(
            dir,
            account,
            endpoint,
            (handshake, latency),
            &meta,
            tunnel.server_name(),
            exit.as_ref(),
        )
    {
        eprintln!("r2o-warp: не удалось сохранить проверенную точку: {error}");
    }
    let result = pump(
        dir,
        operation,
        selection,
        account.ipv4(),
        &mut routes,
        &mut tunnel,
        &mut status,
    );
    drop(routes);
    result.map_err(SessionError::Lost)
}

fn pump(
    dir: &Path,
    operation: &Operation,
    selection: &mut Selection,
    source: Ipv4Addr,
    routes: &mut Routes,
    tunnel: &mut Tunnel,
    status: &mut Status<'_>,
) -> io::Result<()> {
    let mut packet = [0; MTU];
    let mut last_check = Instant::now();
    let mut last_health = last_check;
    let mut next_heartbeat = last_check;
    let mut last_sent = None;
    let mut echo = Echo::new(source)?;
    let mut rx = 0;
    let mut tx = 0;
    let mut meter = Cpu::new();
    let mut tick = last_check;
    let mut domains_changed = false;
    let mut observer: Option<Observer> = None;
    let mut observed_generation = 0;
    let mut next_rule_update = last_check;
    let outer = tunnel
        .raw_fd()
        .ok_or_else(|| io::Error::other("туннель не открыл дескриптор готовности"))?;
    loop {
        let now = Instant::now();
        if now >= tick {
            tick = now + TICK;
            if operation.stopped() {
                return Ok(());
            }
            match tunnel.tick() {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
            domains_changed |= selection.poll()?;
            if let Err(error) = selection.games.poll(dir) {
                status.error = Some(error.to_string());
            }
            if observed_generation != selection.games.generation() {
                let patterns = selection.games.dns_patterns();
                if patterns.is_empty() {
                    observer = None;
                } else if let Some(observer) = &mut observer {
                    observer.set_patterns(&patterns);
                } else {
                    match Observer::open(&selection.routing.lan, &patterns) {
                        Ok(socket) => observer = Some(socket),
                        Err(error) => status.error = Some(format!("наблюдение DNS WARP: {error}")),
                    }
                }
                observed_generation = selection.games.generation();
            }
        }
        if now >= next_heartbeat {
            next_heartbeat = now + HEARTBEAT;
            if last_health.elapsed() >= HEALTH_TIMEOUT {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "туннель перестал отвечать на контрольные пакеты",
                ));
            }
            match tunnel.write(echo.request()) {
                Ok(()) => last_sent = Some(now),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => last_sent = None,
                Err(error) => return Err(error),
            }
            let elapsed = duration_ms(last_check.elapsed());
            if elapsed > 0 {
                status.rx_bps = rx * 8000 / elapsed.max(1);
                status.tx_bps = tx * 8000 / elapsed.max(1);
                status.cpu_percent = meter.sample(last_check.elapsed());
                status.rss_kib = std::fs::read_to_string("/proc/self/status")
                    .ok()
                    .and_then(|text| status_number(&text, "VmRSS"));
                rx = 0;
                tx = 0;
            }
            last_check = now;
            status.write(dir)?;
        }
        if selection.games.changed()
            && now >= next_rule_update
            && last_health.elapsed() < HEALTH_TIMEOUT
        {
            match routes.profiles(&selection.routing, &selection.games.plan) {
                Ok(()) => {
                    selection.games.applied();
                    next_rule_update = Instant::now() + Duration::from_millis(100);
                }
                Err(error) => {
                    status.error = Some(error.to_string());
                    next_rule_update = Instant::now() + HEARTBEAT;
                }
            }
        }
        let (outbound, inbound, dns_ready) = linux::wait(
            routes.tun().as_raw_fd(),
            outer,
            observer.as_ref().map(AsRawFd::as_raw_fd),
            TICK,
        )?;
        if dns_ready
            && let Some(reader) = &mut observer
            && let Err(error) =
                reader.drain(|host, address, ttl| selection.games.observe(host, address, ttl))
        {
            status.error = Some(format!("наблюдение DNS WARP: {error}"));
            observer = None;
        }
        if outbound {
            match routes.tun().read(&mut packet) {
                Ok(0) => return Err(io::ErrorKind::BrokenPipe.into()),
                Ok(size) => match tunnel.write(&packet[..size]) {
                    Ok(()) => tx += size as u64,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => return Err(error),
                },
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
        }
        if inbound {
            let size = match tunnel.receive(&mut packet, Instant::now() + Duration::from_millis(1))
            {
                Ok(size) => size,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    0
                }
                Err(error) => return Err(error),
            };
            if size > 0 && last_sent.is_some() && echo.matches(&packet[..size]) {
                let sent = last_sent.take().expect("ожидался ответ проверки");
                last_health = Instant::now();
                status.latency_ms = Some(duration_ms(sent.elapsed()));
                routes.lease(
                    &selection.routing,
                    domains_changed.then_some(&selection.addresses),
                )?;
                domains_changed = false;
            } else if size > 0 {
                match routes.tun().write(&packet[..size]) {
                    Ok(bytes) => rx += bytes as u64,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => return Err(error),
                }
            }
        }
    }
}

struct Selection {
    routing: Routing,
    next_lookup: Instant,
    pending: Option<Receiver<Vec<IpAddr>>>,
    addresses: Vec<IpAddr>,
    games: LiveGames,
    save_on_ready: Option<Request>,
}

impl Selection {
    fn new(routing: Routing, games: LiveGames, save_on_ready: Option<Request>) -> Self {
        Self {
            routing,
            next_lookup: Instant::now(),
            pending: None,
            addresses: Vec::new(),
            games,
            save_on_ready,
        }
    }

    fn poll(&mut self) -> io::Result<bool> {
        if let Some(pending) = &self.pending {
            match pending.try_recv() {
                Ok(addresses) => {
                    self.pending = None;
                    self.addresses = addresses;
                    return Ok(true);
                }
                Err(TryRecvError::Empty) => return Ok(false),
                Err(TryRecvError::Disconnected) => self.pending = None,
            }
        }
        let now = Instant::now();
        if now >= self.next_lookup && !self.routing.domains.is_empty() {
            self.pending = Some(resolve(self.routing.domains.clone())?);
            self.next_lookup = now + DOMAIN_REFRESH;
        }
        Ok(false)
    }
}

fn resolve(domains: Vec<String>) -> io::Result<Receiver<Vec<IpAddr>>> {
    let (sender, receiver) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("r2o-warp-dns".into())
        .stack_size(128 * 1024)
        .spawn(move || {
            let mut addresses = Vec::new();
            for domain in domains {
                if let Ok(lookup) = (domain.as_str(), 0).to_socket_addrs() {
                    addresses.extend(
                        lookup
                            .map(|socket| socket.ip())
                            .filter(|ip| {
                                !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast()
                            })
                            .take(24),
                    );
                }
            }
            addresses.sort_unstable();
            addresses.dedup();
            let _ = sender.send(addresses);
        })?;
    Ok(receiver)
}

struct Cpu {
    hertz: f64,
    last: Option<u64>,
}

impl Cpu {
    fn new() -> Self {
        // SAFETY: sysconf не принимает указателей.
        let hertz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
        let last = ProcStat::read(Path::new("/proc/self")).and_then(|stat| stat.cpu_ticks);
        Self { hertz, last }
    }

    fn sample(&mut self, elapsed: Duration) -> Option<f64> {
        let now = ProcStat::read(Path::new("/proc/self"))?.cpu_ticks?;
        let previous = self.last.replace(now)?;
        (self.hertz > 0.0 && !elapsed.is_zero()).then(|| {
            now.saturating_sub(previous) as f64 * 100.0 / self.hertz / elapsed.as_secs_f64()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Scratch(std::path::PathBuf);

    impl Scratch {
        fn new() -> Self {
            let mut nonce = [0; 8];
            assert!(r2o_core::random::fill_exact(&mut nonce));
            let dir = std::env::temp_dir()
                .join(format!("r2o-warp-restore-{:x}", u64::from_ne_bytes(nonce)));
            state::prepare(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn reconnect_preserves_protocol_endpoints_and_exit_policy_until_manual_stop() {
        let scratch = Scratch::new();
        let dir = &scratch.0;
        assert_eq!(Request::load(dir).unwrap(), None);
        for request in [
            Request::parse(
                "wireguard",
                &[
                    "--auto",
                    "--foreign-edge",
                    "--endpoint",
                    "162.159.192.1:2408",
                ],
            ),
            Request::parse(
                "amnezia-wg",
                &[
                    "--endpoint",
                    "162.159.192.10:2408",
                    "--via-masque",
                    "162.159.198.2:443",
                ],
            ),
            Request::parse(
                "masque-h3",
                &["--auto", "--foreign", "--endpoint", "162.159.198.2:443"],
            ),
        ] {
            let request = request.unwrap();
            request.save(dir).unwrap();
            crate::operation::stop(dir, true).unwrap();
            assert_eq!(Request::load(dir).unwrap(), Some(request));
        }
        crate::operation::stop(dir, false).unwrap();
        assert_eq!(Request::load(dir).unwrap(), None);
    }

    #[test]
    fn restore_keeps_retrying_a_startup_error_until_stopped() {
        let scratch = Scratch::new();
        let dir = &scratch.0;
        let request = Request::parse("wireguard", &[]).unwrap();
        request.save(dir).unwrap();
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                let _lock = state::lock(dir).unwrap();
                let operation = Operation::start(dir, "connect").unwrap();
                run(dir, Request::load(dir).unwrap().unwrap(), true, &operation).unwrap();
            });
            let deadline = Instant::now() + Duration::from_secs(8);
            let mut first_attempt = None;
            let mut retried = false;
            while Instant::now() < deadline && !worker.is_finished() {
                let status = crate::operation::status(dir);
                let tunnel = &status["tunnel"];
                if tunnel["phase"] == "recovering"
                    && let Some(sample) = tunnel["sampled_at_ms"].as_u64()
                {
                    if *first_attempt.get_or_insert(sample) != sample {
                        retried = true;
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            crate::operation::stop(dir, false).unwrap();
            worker.join().unwrap();
            assert!(retried);
        });
        assert_eq!(Request::load(dir).unwrap(), None);
    }

    #[test]
    fn automatic_direct_sweep_reaches_later_endpoints_before_repeating() {
        let ranked = (1..=5)
            .map(|host| Candidate {
                endpoint: Endpoint {
                    protocol: Protocol::Wireguard,
                    address: (Ipv4Addr::new(192, 0, 2, host), 2408).into(),
                },
                name: None,
                via_masque: None,
                foreign: false,
            })
            .collect::<Vec<_>>();
        let mut sweep = DirectSweep::default();
        let mut builds = 0;
        let mut next = || {
            sweep
                .next_batch(|| {
                    builds += 1;
                    Ok(ranked.clone())
                })
                .unwrap()
                .collect::<Vec<_>>()
        };
        assert_eq!(next(), ranked[..2]);
        assert_eq!(next(), ranked[2..4]);
        assert_eq!(next(), ranked[4..]);
        assert_eq!(next(), ranked[..2]);
        assert_eq!(builds, 2);
    }

    #[test]
    fn automatic_selection_compares_public_exit_across_carrier_and_direct_routes() {
        let candidate = |host, via_masque, foreign| Candidate {
            endpoint: Endpoint {
                protocol: Protocol::Wireguard,
                address: (Ipv4Addr::new(192, 0, 2, host), 2408).into(),
            },
            name: None,
            via_masque,
            foreign,
        };
        let carrier = candidate(1, Some("162.159.198.2:443".parse().unwrap()), false);
        let direct = candidate(2, None, true);
        let mut candidates = [carrier, direct];
        prefer_verified_exits(&mut candidates, None);
        assert_eq!(candidates, [direct, carrier]);
        prefer_verified_exits(&mut candidates, Some(carrier.endpoint.address));
        assert_eq!(candidates, [carrier, direct]);
    }
}
