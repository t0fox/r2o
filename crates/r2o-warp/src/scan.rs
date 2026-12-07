use crate::{
    MTU, Protocol, duration_ms,
    echo::Echo,
    invalid,
    masque::ServerName,
    measure::{ObservedExit, Probe, iso_country},
    operation::Operation,
    state,
    transport::{Account, Tunnel},
    wireguard::{DirectPath, HandshakeDiagnostics},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
    mpsc,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_TARGETS: usize = 48;
const MAX_THREADS: usize = 8;
const CONFIRMATIONS: u8 = 3;
const MIN_SAMPLE: usize = 12;
const ENOUGH_CONFIRMED: usize = 6;
const SCAN_LIMIT: Duration = Duration::from_secs(90);
const AUTO_DIRECT_LIMIT: Duration = Duration::from_secs(12);
const FOREIGN_DIRECT_LIMIT: Duration = Duration::from_secs(30);
const FOREIGN_EDGE_LIMIT: Duration = Duration::from_secs(75);
const AUTO_DIRECT_TARGETS: usize = 12;
const CATALOG_TTL: u64 = 7 * 24 * 60 * 60;
const MAX_CATALOG: u64 = 128 * 1024;
const WG_PORTS: [u16; 4] = [2408, 500, 1701, 4500];
const WG_ALTERNATE_PORT: u16 = 854;
const WG_ANYCAST_PORT: u16 = 8854;
const WG_ANYCAST_V4: [Ipv4Addr; 2] = [Ipv4Addr::new(8, 6, 112, 0), Ipv4Addr::new(8, 47, 69, 0)];
const WG_NETWORKS_V4: [[u8; 3]; 15] = [
    [8, 6, 112],
    [8, 47, 69],
    [188, 114, 96],
    [188, 114, 97],
    [162, 159, 192],
    [188, 114, 98],
    [188, 114, 99],
    [8, 34, 70],
    [8, 34, 146],
    [8, 35, 211],
    [8, 39, 125],
    [8, 39, 204],
    [8, 39, 214],
    [162, 159, 195],
    [162, 159, 193],
];
const WG_NETWORKS_V6: [u16; 3] = [0xd0, 0xd1, 0x100];
const MASQUE_PORTS: [u16; 7] = [443, 500, 1701, 4500, 4443, 8443, 8095];

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ExitPolicy {
    Any,
    Foreign,
    ForeignEdge,
}

impl ExitPolicy {
    pub fn accepts(self, exit: Option<&ObservedExit>, node_country: Option<&str>) -> bool {
        match self {
            Self::Any => true,
            Self::Foreign => exit.is_some_and(ObservedExit::is_foreign),
            Self::ForeignEdge => node_country.is_some_and(|code| code != "RU" && iso_country(code)),
        }
    }

    pub fn allows_carrier(self) -> bool {
        self != Self::ForeignEdge
    }

    pub fn direct_path(self) -> DirectPath {
        if self == Self::ForeignEdge {
            // Системный маршрут позволяет R2O обработать UDP к зарубежному узлу.
            DirectPath::System
        } else {
            DirectPath::Marked
        }
    }

    fn accepts_row(self, row: &ResultRow) -> bool {
        self.accepts(row.exit.as_ref(), row.node_country.as_deref())
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
pub(crate) struct Endpoint {
    pub protocol: Protocol,
    pub address: SocketAddr,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Candidate {
    pub endpoint: Endpoint,
    pub name: Option<ServerName>,
    pub via_masque: Option<SocketAddr>,
    pub foreign: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Outcome {
    LocalError,
    NoHandshake,
    Handshake,
    Unstable,
    Confirmed,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum HandshakeError {
    TimedOut,
    NetworkUnreachable,
    HostUnreachable,
    AddressUnavailable,
    ConnectionRefused,
    ConnectionReset,
    PermissionDenied,
    Other,
}

impl From<io::ErrorKind> for HandshakeError {
    fn from(kind: io::ErrorKind) -> Self {
        match kind {
            io::ErrorKind::TimedOut => Self::TimedOut,
            io::ErrorKind::NetworkUnreachable => Self::NetworkUnreachable,
            io::ErrorKind::HostUnreachable => Self::HostUnreachable,
            io::ErrorKind::AddrNotAvailable => Self::AddressUnavailable,
            io::ErrorKind::ConnectionRefused => Self::ConnectionRefused,
            io::ErrorKind::ConnectionReset => Self::ConnectionReset,
            io::ErrorKind::PermissionDenied => Self::PermissionDenied,
            _ => Self::Other,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct ResultRow {
    pub endpoint: Endpoint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_masque: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<ObservedExit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    masque_name: Option<ServerName>,
    outcome: Outcome,
    handshake_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    handshake_diagnostics: Option<HandshakeDiagnostics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    handshake_error: Option<HandshakeError>,
    https_ms: Option<u64>,
    loss_percent: Option<u8>,
    #[serde(default)]
    https_loss_percent: Option<u8>,
    region: Option<String>,
    node: Option<String>,
    node_city: Option<String>,
    node_country: Option<String>,
    speed_bps: Option<u64>,
    tested_at: u64,
}

#[derive(Default, Deserialize, Serialize)]
struct Catalog {
    account_id: String,
    rows: Vec<ResultRow>,
}

#[derive(Serialize)]
struct ScanStatus<'a> {
    protocol: Protocol,
    phase: &'static str,
    done: usize,
    total: usize,
    parallel: usize,
    elapsed_ms: u64,
    foreign_only: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    foreign_edge_only: bool,
    rows: &'a [ResultRow],
}

pub(crate) fn run(
    dir: &Path,
    protocol: Protocol,
    speed: bool,
    target: Option<SocketAddr>,
    quick: bool,
    exit_policy: ExitPolicy,
    operation: &Operation,
) -> io::Result<bool> {
    let start = Instant::now();
    let account = Account::load(dir, protocol)?;
    let mut catalog = read_catalog(dir, &account, protocol)?;
    let mut candidates = match target {
        Some(address) => {
            validate_endpoint(protocol, address)?;
            vec![Endpoint { protocol, address }]
        }
        None => candidates(&account, protocol, &catalog, None)?,
    };
    if quick {
        let limit = if exit_policy != ExitPolicy::Any {
            16
        } else {
            AUTO_DIRECT_TARGETS
        };
        prioritize_distinct_networks(&mut candidates, limit);
        candidates.truncate(limit);
    }
    let total = candidates.len();
    // Сессии с одним ключом могут перехватить ответы друг у друга.
    let (parallel, enough) = if exit_policy == ExitPolicy::ForeignEdge {
        (1, 1)
    } else {
        (parallelism(total), ENOUGH_CONFIRMED)
    };
    let mut current = Vec::with_capacity(total);
    let probe = Probe::new()?;
    let queue = Mutex::new(VecDeque::from(candidates));
    let confirmed = AtomicUsize::new(0);
    let deadline = start
        + match (quick, exit_policy) {
            (_, ExitPolicy::ForeignEdge) => FOREIGN_EDGE_LIMIT,
            (true, ExitPolicy::Foreign) => FOREIGN_DIRECT_LIMIT,
            (true, ExitPolicy::Any) => AUTO_DIRECT_LIMIT,
            (false, _) => SCAN_LIMIT,
        };
    let publish = |rows: &[ResultRow], phase| -> io::Result<()> {
        let report = ScanStatus {
            protocol,
            phase,
            done: rows.len(),
            total: if phase == "complete" {
                rows.len()
            } else {
                total
            },
            parallel,
            elapsed_ms: duration_ms(start.elapsed()),
            foreign_only: exit_policy == ExitPolicy::Foreign,
            foreign_edge_only: exit_policy == ExitPolicy::ForeignEdge,
            rows,
        };
        state::snapshot(
            dir,
            "scan.json",
            &serde_json::to_vec(&report).map_err(io::Error::other)?,
        )
    };
    publish(&current, "scanning")?;
    std::thread::scope(|scope| {
        let (sender, receiver) = mpsc::sync_channel(parallel);
        for _ in 0..parallel {
            let (sender, queue, probe, account, confirmed, catalog) = (
                sender.clone(),
                &queue,
                &probe,
                &account,
                &confirmed,
                &catalog,
            );
            std::thread::Builder::new()
                .name("r2o-warp-probe".into())
                .stack_size(384 * 1024)
                .spawn_scoped(scope, move || {
                    let endpoints = std::iter::from_fn(|| {
                        let mut pending = queue.lock().expect("очередь целей WARP");
                        if (enough == 1 || pending.len() + MIN_SAMPLE <= total)
                            && confirmed.load(Ordering::Relaxed) >= enough
                            || operation.stopped()
                            || Instant::now() >= deadline
                        {
                            return None;
                        }
                        pending.pop_front()
                    });
                    for endpoint in endpoints {
                        let row = measure(
                            account,
                            probe,
                            endpoint,
                            Tunnel::open(
                                account,
                                endpoint.address,
                                endpoint.protocol,
                                catalog.name(endpoint),
                                exit_policy.direct_path(),
                            ),
                            operation,
                            deadline,
                        );
                        if row.outcome == Outcome::Confirmed && exit_policy.accepts_row(&row) {
                            confirmed.fetch_add(1, Ordering::Relaxed);
                        }
                        if sender.send(row).is_err() {
                            break;
                        }
                    }
                })?;
        }
        drop(sender);
        let mut last_update = Instant::now();
        for row in receiver {
            current.push(row);
            if last_update.elapsed() >= Duration::from_millis(400) {
                publish(&current, "scanning")?;
                last_update = Instant::now();
            }
        }
        Ok::<_, io::Error>(())
    })?;
    rank(&mut current);
    if operation.stopped() {
        publish(&current, "stopped")?;
        return Ok(false);
    }
    if speed {
        publish(&current, "speed")?;
        for row in current
            .iter_mut()
            .filter(|row| row.outcome == Outcome::Confirmed && exit_policy.accepts_row(row))
            .take(3)
        {
            if operation.stopped() {
                break;
            }
            let endpoint = row.endpoint;
            row.speed_bps = (|| {
                let mut tunnel = Tunnel::open(
                    &account,
                    endpoint.address,
                    endpoint.protocol,
                    row.masque_name,
                    exit_policy.direct_path(),
                )?;
                tunnel.handshake(Instant::now() + Tunnel::HANDSHAKE_BUDGET)?;
                probe.speed(&mut tunnel, &account)
            })()
            .ok();
        }
    }
    catalog.rows.retain(|old| {
        !current.iter().any(|row| {
            row.endpoint == old.endpoint
                && matches!(
                    row.outcome,
                    Outcome::Confirmed | Outcome::Unstable | Outcome::Handshake
                )
        })
    });
    catalog.rows.extend(
        current
            .iter()
            .filter(|row| row.outcome == Outcome::Confirmed)
            .cloned(),
    );
    rank(&mut catalog.rows);
    catalog.rows.truncate(MAX_TARGETS * 2);
    state::write(
        &dir.join(catalog_name(protocol)),
        &serde_json::to_vec(&catalog).map_err(io::Error::other)?,
    )?;
    publish(
        &current,
        if operation.stopped() {
            "stopped"
        } else {
            "complete"
        },
    )?;
    Ok(current
        .iter()
        .any(|row| row.outcome == Outcome::Confirmed && exit_policy.accepts_row(row)))
}

#[cfg(target_os = "linux")]
pub(crate) fn remember(
    dir: &Path,
    account: &Account,
    endpoint: Endpoint,
    (handshake, latency): (Duration, Duration),
    metadata: &crate::measure::Metadata,
    masque_name: Option<ServerName>,
    exit: Option<&ObservedExit>,
) -> io::Result<()> {
    let mut catalog = read_catalog(dir, account, endpoint.protocol)?;
    if let Some(row) = catalog.rows.iter_mut().find(|row| row.endpoint == endpoint) {
        row.tested_at = now();
        row.masque_name = masque_name;
        row.exit = exit.cloned();
        row.region = exit.map(|value| value.country.clone());
        row.node = Some(metadata.colo.iata.clone());
        row.node_city = Some(metadata.colo.city.clone());
        row.node_country = Some(metadata.colo.cca2.clone());
    } else {
        catalog.rows.push(ResultRow {
            endpoint,
            via_masque: None,
            exit: exit.cloned(),
            masque_name,
            outcome: Outcome::Confirmed,
            handshake_ms: Some(duration_ms(handshake)),
            handshake_diagnostics: None,
            handshake_error: None,
            https_ms: Some(duration_ms(latency)),
            loss_percent: None,
            https_loss_percent: Some(0),
            region: exit.map(|value| value.country.clone()),
            node: Some(metadata.colo.iata.clone()),
            node_city: Some(metadata.colo.city.clone()),
            node_country: Some(metadata.colo.cca2.clone()),
            speed_bps: None,
            tested_at: now(),
        });
    }
    rank(&mut catalog.rows);
    catalog.rows.truncate(MAX_TARGETS * 2);
    state::write(
        &dir.join(catalog_name(endpoint.protocol)),
        &serde_json::to_vec(&catalog).map_err(io::Error::other)?,
    )
}

fn read_catalog(dir: &Path, account: &Account, protocol: Protocol) -> io::Result<Catalog> {
    read_catalog_file(&dir.join(catalog_name(protocol)), account.id())
}

fn read_catalog_file(path: &Path, account_id: &str) -> io::Result<Catalog> {
    let data = state::read(path, MAX_CATALOG).and_then(|bytes| {
        serde_json::from_slice::<Catalog>(&bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    });
    let mut catalog = match data {
        Ok(catalog) => catalog,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Catalog::default(),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            eprintln!("r2o-warp: пропущен повреждённый каталог узлов: {error}");
            Catalog::default()
        }
        Err(error) => return Err(error),
    };
    if catalog.account_id != account_id {
        catalog.account_id = account_id.to_owned();
        catalog.rows.clear();
    }
    let time = now();
    catalog.rows.retain(|row| {
        row.outcome == Outcome::Confirmed
            && time.saturating_sub(row.tested_at) < CATALOG_TTL
            && row.tested_at <= time
            && validate_endpoint(row.endpoint.protocol, row.endpoint.address).is_ok()
    });
    rank(&mut catalog.rows);
    Ok(catalog)
}

#[cfg(target_os = "linux")]
pub(crate) fn best(
    dir: &Path,
    account: &Account,
    protocol: Protocol,
    preferred: Option<SocketAddr>,
) -> io::Result<Vec<Candidate>> {
    let catalog = read_catalog(dir, account, protocol)?;
    Ok(candidates(account, protocol, &catalog, preferred)?
        .into_iter()
        .map(|endpoint| {
            catalog
                .rows
                .iter()
                .find(|row| row.endpoint == endpoint)
                .map_or(
                    Candidate {
                        endpoint,
                        name: None,
                        via_masque: None,
                        foreign: false,
                    },
                    ResultRow::candidate,
                )
        })
        .collect())
}

#[cfg(target_os = "linux")]
pub(crate) fn foreign_direct(
    dir: &Path,
    account: &Account,
    protocol: Protocol,
    preferred: Option<SocketAddr>,
    policy: ExitPolicy,
) -> io::Result<Vec<Candidate>> {
    let mut catalog = read_catalog(dir, account, protocol)?;
    catalog
        .rows
        .retain(|row| row.endpoint.protocol == protocol && policy.accepts_row(row));
    if let Some(index) = catalog
        .rows
        .iter()
        .position(|row| Some(row.endpoint.address) == preferred)
    {
        catalog.rows[..=index].rotate_right(1);
    }
    let mut candidates: Vec<_> = catalog
        .rows
        .iter()
        .take(3)
        .map(ResultRow::candidate)
        .collect();
    if policy == ExitPolicy::ForeignEdge
        && let Some(address) = preferred
        && !candidates
            .iter()
            .any(|candidate| candidate.endpoint.address == address)
    {
        validate_endpoint(protocol, address)?;
        candidates.insert(
            0,
            Candidate {
                endpoint: Endpoint { protocol, address },
                name: None,
                via_masque: None,
                foreign: false,
            },
        );
    }
    Ok(candidates)
}

#[cfg(target_os = "linux")]
fn carrier_catalog(
    dir: &Path,
    account: &Account,
    masque: &Account,
    protocol: Protocol,
) -> io::Result<(std::path::PathBuf, Catalog)> {
    let path = dir.join(match protocol {
        Protocol::Wireguard => "endpoints-wireguard-via-masque.json",
        Protocol::AmneziaWg => "endpoints-amneziawg-via-masque.json",
        _ => {
            return Err(invalid(
                "внешний MASQUE предназначен для WireGuard и AmneziaWG",
            ));
        }
    });
    let mut catalog = read_catalog_file(&path, &format!("{}/{}", account.id(), masque.id()))?;
    catalog.rows.retain(|row| {
        row.endpoint.protocol == protocol
            && row.endpoint.address.is_ipv4()
            && row.via_masque.is_some_and(|outer| {
                outer.port() == 443 && validate_endpoint(Protocol::MasqueH2, outer).is_ok()
            })
    });
    Ok((path, catalog))
}

#[cfg(target_os = "linux")]
pub(crate) fn carrier_routes(
    dir: &Path,
    account: &Account,
    protocol: Protocol,
    preferred: Option<SocketAddr>,
    exit_policy: ExitPolicy,
) -> io::Result<Vec<Candidate>> {
    let masque = match Account::load(dir, Protocol::MasqueH2) {
        Ok(account) => account,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let (_, mut catalog) = carrier_catalog(dir, account, &masque, protocol)?;
    if let Some(preferred) = preferred {
        catalog.rows.retain(|row| row.endpoint.address == preferred);
    }
    Ok(catalog
        .rows
        .iter()
        .filter(|row| exit_policy.accepts_row(row))
        .map(ResultRow::candidate)
        .collect())
}

#[cfg(target_os = "linux")]
pub(crate) fn find_carrier(
    dir: &Path,
    account: &Account,
    protocol: Protocol,
    operation: &Operation,
    scan: Option<(bool, Instant)>,
    exit_policy: ExitPolicy,
) -> io::Result<Option<Candidate>> {
    use crate::{masque_carrier::MasqueRoute, transport::open_with_carrier};

    let start = Instant::now();
    let mut rows = Vec::new();
    let publish = |rows: &[ResultRow], phase, total| -> io::Result<()> {
        if let Some((_, started)) = scan {
            let report = ScanStatus {
                protocol,
                phase,
                done: rows.len(),
                total,
                parallel: 1,
                elapsed_ms: duration_ms(started.elapsed()),
                foreign_only: exit_policy == ExitPolicy::Foreign,
                foreign_edge_only: false,
                rows,
            };
            state::snapshot(
                dir,
                "scan.json",
                &serde_json::to_vec(&report).map_err(io::Error::other)?,
            )?;
        }
        Ok(())
    };
    let masque = Account::load_or_register(dir, Protocol::MasqueH2)?;
    let (path, mut catalog) = carrier_catalog(dir, account, &masque, protocol)?;
    let direct = read_catalog(dir, account, protocol)?;
    let mut inner = Vec::new();
    for endpoint in catalog
        .rows
        .iter()
        .map(|row| row.endpoint)
        .chain(candidates(account, protocol, &direct, None)?)
    {
        if endpoint.address.is_ipv4()
            && endpoint.address.port() == WG_PORTS[0]
            && !inner.contains(&endpoint)
        {
            inner.push(endpoint);
            if inner.len() == 8 {
                break;
            }
        }
    }
    let mut outer = Vec::new();
    for address in catalog.rows.iter().filter_map(|row| row.via_masque).chain(
        best(dir, &masque, Protocol::MasqueH2, None)?
            .into_iter()
            .map(|candidate| candidate.endpoint.address),
    ) {
        if address.port() == 443 && !outer.contains(&address) {
            outer.push(address);
            if outer.len() == 3 {
                break;
            }
        }
    }
    let total = inner.len() * outer.len();
    let probe = Probe::new()?;
    let deadline = start + Duration::from_secs(30);
    publish(&rows, "carrier", total)?;
    let mut accepted = 0;
    'outer: for address in outer {
        let carrier = MasqueRoute::load(dir, address)?;
        for &endpoint in &inner {
            if operation.stopped() || Instant::now() >= deadline {
                break 'outer;
            }
            let mut row = measure(
                account,
                &probe,
                endpoint,
                open_with_carrier(account, endpoint.address, protocol, &carrier),
                operation,
                deadline,
            );
            row.via_masque = Some(address);
            if row.outcome == Outcome::Confirmed && exit_policy.accepts_row(&row) {
                accepted += 1;
            }
            rows.push(row);
            publish(&rows, "carrier", total)?;
            if accepted >= if scan.is_some() { 3 } else { 1 } {
                break 'outer;
            }
        }
        if accepted != 0 {
            break;
        }
    }
    rank(&mut rows);
    if scan.is_some_and(|(speed, _)| speed) && !operation.stopped() {
        publish(&rows, "speed", total)?;
        for row in rows
            .iter_mut()
            .filter(|row| row.outcome == Outcome::Confirmed)
            .take(3)
        {
            if operation.stopped() {
                break;
            }
            row.speed_bps = (|| {
                let carrier =
                    MasqueRoute::load(dir, row.via_masque.expect("известен внешний узел"))?;
                let mut tunnel =
                    open_with_carrier(account, row.endpoint.address, protocol, &carrier)?;
                tunnel.handshake(Instant::now() + Tunnel::HANDSHAKE_BUDGET)?;
                probe.speed(&mut tunnel, account)
            })()
            .ok();
        }
    }
    let confirmed = rows
        .iter()
        .take_while(|row| row.outcome == Outcome::Confirmed);
    let fresh = confirmed
        .clone()
        .find(|row| exit_policy.accepts_row(row))
        .map(ResultRow::candidate);
    if confirmed.clone().next().is_some() {
        for row in confirmed {
            catalog
                .rows
                .retain(|old| old.endpoint != row.endpoint || old.via_masque != row.via_masque);
            catalog.rows.push(row.clone());
        }
        rank(&mut catalog.rows);
        catalog.rows.truncate(MAX_TARGETS);
        state::write(
            &path,
            &serde_json::to_vec(&catalog).map_err(io::Error::other)?,
        )?;
    }
    publish(
        &rows,
        if operation.stopped() {
            "stopped"
        } else {
            "complete"
        },
        rows.len(),
    )?;
    Ok(fresh)
}

#[cfg(target_os = "linux")]
impl ResultRow {
    fn candidate(&self) -> Candidate {
        Candidate {
            endpoint: self.endpoint,
            name: self.masque_name,
            via_masque: self.via_masque,
            foreign: self.exit.as_ref().is_some_and(ObservedExit::is_foreign),
        }
    }
}

impl Catalog {
    fn name(&self, endpoint: Endpoint) -> Option<ServerName> {
        self.rows
            .iter()
            .find(|row| row.endpoint == endpoint)
            .and_then(|row| row.masque_name)
    }
}

fn candidates(
    account: &Account,
    protocol: Protocol,
    catalog: &Catalog,
    preferred: Option<SocketAddr>,
) -> io::Result<Vec<Endpoint>> {
    let mut known = BTreeSet::new();
    let mut result = Vec::with_capacity(MAX_TARGETS);
    let mut push = |address| {
        let endpoint = Endpoint { protocol, address };
        if result.len() < MAX_TARGETS
            && validate_endpoint(protocol, address).is_ok()
            && known.insert(address)
        {
            result.push(endpoint);
        }
    };
    if let Some(address) = preferred
        && catalog
            .rows
            .iter()
            .any(|row| row.endpoint == Endpoint { protocol, address })
    {
        push(address);
    }
    for row in catalog
        .rows
        .iter()
        .filter(|row| row.endpoint.protocol == protocol)
        .take(MAX_TARGETS / 3)
    {
        push(row.endpoint.address);
    }
    if let Some(mut address) = account.endpoint() {
        if address.port() == 0 {
            for port in WG_PORTS {
                address.set_port(port);
                push(address);
            }
        } else {
            push(address);
        }
    }
    if protocol.masque().is_none() {
        wireguard_candidates(account.ipv6().is_some(), push)?;
        return Ok(result);
    }

    let (blocks, prefixes): (&[u8], &[u16]) = (&[198, 199], &[0x103, 0x104]);
    for port in MASQUE_PORTS {
        if protocol == Protocol::MasqueH3 {
            for host in [1, 2] {
                push((Ipv4Addr::new(162, 159, 198, host), port).into());
            }
        } else {
            for host in [2, 1] {
                for &block in blocks {
                    push((Ipv4Addr::new(162, 159, block, host), port).into());
                }
            }
        }
        if account.ipv6().is_some() && protocol == Protocol::MasqueH3 {
            for &prefix in prefixes {
                for host in [1, 2] {
                    push(
                        (
                            std::net::Ipv6Addr::new(0x2606, 0x4700, prefix, 0, 0, 0, 0, host),
                            port,
                        )
                            .into(),
                    );
                }
            }
        }
    }
    let mut random = [0; 24];
    if !r2o_core::random::fill_exact(&mut random) {
        return Err(io::Error::other("источник случайных чисел недоступен"));
    }
    for (index, sample) in random.as_chunks::<2>().0.iter().enumerate() {
        let host = 1 + sample[0] % 254;
        let block = blocks[index % blocks.len()];
        let port = MASQUE_PORTS[index % MASQUE_PORTS.len()];
        if protocol != Protocol::MasqueH3 {
            push((Ipv4Addr::new(162, 159, block, host), port).into());
        }
        if account.ipv6().is_some() && protocol != Protocol::MasqueH3 {
            let prefix = prefixes[index % prefixes.len()];
            let host = u16::from_be_bytes([sample[0], sample[1]]).max(1);
            push(SocketAddr::new(
                IpAddr::V6(std::net::Ipv6Addr::new(
                    0x2606, 0x4700, prefix, 0, 0, 0, 0, host,
                )),
                port,
            ));
        }
    }
    Ok(result)
}

fn prioritize_distinct_networks(candidates: &mut [Endpoint], limit: usize) {
    fn network(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V4(ip) => Ipv4Addr::from(u32::from(ip) & 0xffff_ff00).into(),
            IpAddr::V6(ip) => std::net::Ipv6Addr::from(u128::from(ip) & (u128::MAX << 80)).into(),
        }
    }
    for next in 1..candidates.len().min(limit) {
        let fresh = candidates[next..].iter().position(|candidate| {
            let prefix = network(candidate.address.ip());
            !candidates[..next]
                .iter()
                .any(|earlier| network(earlier.address.ip()) == prefix)
        });
        if let Some(offset) = fresh {
            candidates[next..=next + offset].rotate_right(1);
        } else {
            break;
        }
    }
}

fn wireguard_candidates(ipv6: bool, mut push: impl FnMut(SocketAddr)) -> io::Result<()> {
    let mut random = [0; WG_NETWORKS_V4.len()];
    if !r2o_core::random::fill_exact(&mut random) {
        return Err(io::Error::other("источник случайных чисел недоступен"));
    }
    // Сначала проверяем разные сети, затем меняем адрес и порт внутри каждой сети.
    for (index, ([a, b, c], sample)) in WG_NETWORKS_V4.into_iter().zip(random).enumerate() {
        let host = if index < 5 { 1 } else { 2 + sample % 253 };
        push((Ipv4Addr::new(a, b, c, host), WG_PORTS[0]).into());
    }
    if ipv6 {
        for prefix in WG_NETWORKS_V6 {
            for port in [WG_PORTS[0], WG_ALTERNATE_PORT] {
                push(
                    (
                        std::net::Ipv6Addr::new(0x2606, 0x4700, prefix, 0, 0, 0, 0, 1),
                        port,
                    )
                        .into(),
                );
            }
        }
    }
    for port in [WG_ANYCAST_PORT, WG_PORTS[0], WG_ALTERNATE_PORT] {
        for address in WG_ANYCAST_V4 {
            push((address, port).into());
        }
    }
    for port in [WG_ALTERNATE_PORT, WG_PORTS[1], WG_PORTS[2], WG_PORTS[3]] {
        for [a, b, c] in WG_NETWORKS_V4.into_iter().take(4) {
            push((Ipv4Addr::new(a, b, c, 1), port).into());
        }
    }
    for (index, ([a, b, c], sample)) in WG_NETWORKS_V4.into_iter().zip(random).enumerate() {
        let host = if index < 5 { 2 + sample % 253 } else { 1 };
        push((Ipv4Addr::new(a, b, c, host), WG_PORTS[0]).into());
    }
    Ok(())
}

fn catalog_name(protocol: Protocol) -> &'static str {
    if protocol.masque().is_some() {
        "endpoints-masque.json"
    } else {
        "endpoints.json"
    }
}

pub(crate) fn validate_endpoint(protocol: Protocol, address: SocketAddr) -> io::Result<()> {
    let masque = protocol.masque().is_some();
    let allowed_ip = match address.ip() {
        IpAddr::V4(ip) if protocol == Protocol::MasqueH3 => {
            matches!(ip.octets(), [162, 159, 198, 1 | 2])
        }
        IpAddr::V4(ip) if masque => matches!(ip.octets(), [162, 159, 198 | 199, 1..=254]),
        IpAddr::V4(ip) => {
            let [a, b, c, host] = ip.octets();
            WG_ANYCAST_V4.contains(&ip)
                || ((1..=254).contains(&host) && WG_NETWORKS_V4.contains(&[a, b, c]))
        }
        IpAddr::V6(ip) if protocol == Protocol::MasqueH3 => matches!(
            ip.segments(),
            [0x2606, 0x4700, 0x103 | 0x104, 0, 0, 0, 0, 1 | 2]
        ),
        IpAddr::V6(ip) if masque => matches!(ip.segments()[..3], [0x2606, 0x4700, 0x103 | 0x104]),
        IpAddr::V6(ip) => {
            let [a, b, c, ..] = ip.segments();
            [a, b] == [0x2606, 0x4700] && WG_NETWORKS_V6.contains(&c)
        }
    };
    let port = address.port();
    let allowed_port = if masque {
        MASQUE_PORTS.contains(&port)
    } else {
        WG_PORTS.contains(&port) || matches!(port, WG_ALTERNATE_PORT | WG_ANYCAST_PORT)
    };
    if !allowed_ip || !allowed_port {
        return Err(invalid("endpoint находится вне диапазонов Cloudflare WARP"));
    }
    Ok(())
}

fn measure(
    account: &Account,
    probe: &Probe,
    endpoint: Endpoint,
    tunnel: io::Result<Tunnel>,
    operation: &Operation,
    deadline: Instant,
) -> ResultRow {
    let mut row = ResultRow {
        endpoint,
        via_masque: None,
        exit: None,
        masque_name: None,
        outcome: Outcome::LocalError,
        handshake_ms: None,
        handshake_diagnostics: None,
        handshake_error: None,
        https_ms: None,
        loss_percent: None,
        https_loss_percent: None,
        region: None,
        node: None,
        node_city: None,
        node_country: None,
        speed_bps: None,
        tested_at: now(),
    };
    let mut tunnel = match tunnel {
        Ok(tunnel) => tunnel,
        Err(error) => {
            row.handshake_error = Some(error.kind().into());
            return row;
        }
    };
    let result = tunnel.handshake(deadline);
    row.handshake_diagnostics = tunnel.handshake_diagnostics();
    let latency = match result {
        Ok(latency) => latency,
        Err(error) => {
            let kind = error.kind();
            row.handshake_error = Some(kind.into());
            if matches!(
                kind,
                io::ErrorKind::TimedOut
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::ConnectionReset
            ) {
                row.outcome = Outcome::NoHandshake;
            }
            return row;
        }
    };
    row.handshake_ms = Some(duration_ms(latency));
    row.masque_name = tunnel.server_name();
    let mut good = 0;
    let mut samples = [Duration::ZERO; CONFIRMATIONS as usize];
    let mut final_ok = false;
    for _ in 0..CONFIRMATIONS {
        if operation.stopped() || Instant::now() >= deadline {
            break;
        }
        final_ok = false;
        if let Ok((latency, metadata)) = probe.metadata(&mut tunnel, account) {
            samples[good] = latency;
            good += 1;
            final_ok = true;
            row.node = Some(metadata.colo.iata);
            row.node_city = Some(metadata.colo.city);
            row.node_country = Some(metadata.colo.cca2);
        }
    }
    row.https_loss_percent = Some((CONFIRMATIONS - good as u8) * 100 / CONFIRMATIONS);
    row.outcome = if good >= 2 && final_ok {
        Outcome::Confirmed
    } else if good > 0 {
        Outcome::Unstable
    } else {
        Outcome::Handshake
    };
    if good != 0 {
        samples[..good].sort_unstable();
        row.https_ms = Some(duration_ms(samples[good / 2]));
        if row.outcome == Outcome::Confirmed && !operation.stopped() && Instant::now() < deadline {
            row.exit = probe
                .observed_exit(&mut tunnel, account, false, deadline)
                .ok();
            row.region = row.exit.as_ref().map(|exit| exit.country.clone());
        }
        if Instant::now() < deadline {
            row.loss_percent = measure_loss(&mut tunnel, account, operation).ok();
        }
    }
    row
}

fn measure_loss(tunnel: &mut Tunnel, account: &Account, operation: &Operation) -> io::Result<u8> {
    let mut echo = Echo::new(account.ipv4())?;
    let mut packet = [0; MTU];
    let mut received = 0;
    for _ in 0..CONFIRMATIONS {
        if operation.stopped() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        tunnel.write(echo.request())?;
        let deadline = Instant::now() + Duration::from_millis(450);
        loop {
            match tunnel.receive(&mut packet, deadline) {
                Ok(len) if echo.matches(&packet[..len]) => {
                    received += 1;
                    break;
                }
                Ok(_) if Instant::now() < deadline => continue,
                Ok(_) => break,
                Err(error) if error.kind() == io::ErrorKind::TimedOut => break,
                Err(error) => return Err(error),
            }
        }
    }
    Ok((CONFIRMATIONS - received) * 100 / CONFIRMATIONS)
}

fn rank(rows: &mut [ResultRow]) {
    // Учитываем географию только после сквозного подтверждения выхода.
    rows.sort_unstable_by_key(|row| {
        (
            row.outcome != Outcome::Confirmed,
            match row.exit.as_ref() {
                Some(exit) if exit.is_foreign() => 0,
                Some(exit) if exit.country == "RU" => 1,
                _ => 2,
            },
            row.https_loss_percent.unwrap_or(u8::MAX),
            row.loss_percent.unwrap_or(u8::MAX),
            row.https_ms.unwrap_or(u64::MAX),
            row.handshake_ms.unwrap_or(u64::MAX),
            row.endpoint,
        )
    });
}

fn parallelism(total: usize) -> usize {
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let available_kib = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|data| r2o_core::process_diagnostics::status_number(&data, "MemAvailable"));
    let memory_limit = available_kib.map_or(4, |kib| {
        usize::try_from(kib.saturating_sub(8 * 1024) / (2 * 1024))
            .unwrap_or(MAX_THREADS)
            .max(1)
    });
    total
        .min((cores * 2).min(memory_limit).min(MAX_THREADS))
        .max(1)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn account() -> Account {
        let peer = boringtun::x25519::PublicKey::from([2; 32]);
        Account::Wireguard(crate::account::Account::fixture([1; 32], peer))
    }

    #[test]
    fn recommends_verified_foreign_exit_before_faster_domestic_or_unknown_exit() {
        let endpoint = |address| Endpoint {
            protocol: Protocol::Wireguard,
            address,
        };
        let row = |address, dc, country: Option<&str>, loss| -> ResultRow {
            serde_json::from_value(json!({
                "endpoint": endpoint(address),
                "node_country": dc,
                "region": "DE",
                "exit": country.map(|country| json!({"ip": "104.28.15.23", "country": country})),
                "outcome": "confirmed",
                "https_loss_percent": loss,
                "https_ms": 10,
                "tested_at": now()
            }))
            .unwrap()
        };
        let domestic = "162.159.192.10:2408".parse().unwrap();
        let foreign = "188.114.96.1:2408".parse().unwrap();
        let legacy = "8.6.112.1:2408".parse().unwrap();
        let mut rows = [
            row(domestic, "FI", Some("RU"), 0),
            row(legacy, "NL", None::<&str>, 0),
            row(foreign, "RU", Some("FI"), 33),
        ];
        rank(&mut rows);
        assert_eq!(
            rows.map(|row| row.endpoint.address),
            [foreign, domestic, legacy]
        );
    }

    #[test]
    fn quick_scan_checks_distinct_networks_before_alternate_ports() {
        let mut endpoints = [
            "162.159.192.10:2408",
            "162.159.192.10:500",
            "162.159.192.11:2408",
            "188.114.96.1:2408",
            "8.6.112.1:2408",
        ]
        .map(|address| Endpoint {
            protocol: Protocol::Wireguard,
            address: address.parse().unwrap(),
        });
        prioritize_distinct_networks(&mut endpoints, 3);
        let addresses = endpoints.map(|endpoint| endpoint.address.to_string());
        assert_eq!(
            addresses,
            [
                "162.159.192.10:2408",
                "188.114.96.1:2408",
                "8.6.112.1:2408",
                "162.159.192.10:500",
                "162.159.192.11:2408"
            ]
        );
    }

    #[test]
    fn registration_addresses_with_port_zero_are_tried_first_for_both_wireguard_modes() {
        for host in ["162.159.192.10:0", "[2606:4700:100::10]:0"] {
            let host: SocketAddr = host.parse().unwrap();
            let Account::Wireguard(mut account) = account() else {
                unreachable!();
            };
            account.endpoint = Some(host);
            let account = Account::Wireguard(account);
            for protocol in [Protocol::Wireguard, Protocol::AmneziaWg] {
                let rows = candidates(&account, protocol, &Catalog::default(), None).unwrap();
                for (row, port) in rows[..WG_PORTS.len()].iter().zip(WG_PORTS) {
                    assert_eq!(row.address, SocketAddr::new(host.ip(), port));
                }
            }
        }
    }

    #[test]
    fn wireguard_search_samples_reserve_networks_and_alternate_port() {
        let account = account();
        let rows = candidates(&account, Protocol::Wireguard, &Catalog::default(), None).unwrap();
        let addresses = |address: &str| {
            rows.iter()
                .any(|row| row.address == address.parse::<SocketAddr>().unwrap())
        };
        assert!(rows.len() <= MAX_TARGETS);
        assert!(addresses("8.6.112.1:2408"));
        assert!(addresses("188.114.96.1:854"));
        assert!(addresses("188.114.99.1:2408"));
        assert!(addresses("8.6.112.0:8854"));
        assert!(addresses("8.47.69.0:8854"));
        assert!(
            validate_endpoint(Protocol::AmneziaWg, "188.114.96.0:8854".parse().unwrap()).is_err()
        );
        assert!(
            validate_endpoint(Protocol::Wireguard, "188.114.100.1:2408".parse().unwrap()).is_err()
        );
        assert!(
            validate_endpoint(Protocol::MasqueH3, "188.114.96.1:2408".parse().unwrap()).is_err()
        );
    }

    #[test]
    fn preferred_endpoint_has_priority_only_for_the_confirmed_transport() {
        let account = account();
        let first = "162.159.192.5:2408".parse().unwrap();
        let chosen = "[2606:4700:100::a2]:2408".parse().unwrap();
        let other_transport = "162.159.192.6:4500".parse().unwrap();
        let row = |protocol, address| {
            serde_json::from_value(json!({
                "endpoint": Endpoint { protocol, address },
                "outcome": "confirmed",
                "tested_at": now()
            }))
            .unwrap()
        };
        let catalog = Catalog {
            account_id: account.id().to_owned(),
            rows: vec![
                row(Protocol::Wireguard, first),
                row(Protocol::Wireguard, chosen),
                row(Protocol::AmneziaWg, other_transport),
            ],
        };
        let addresses = |preferred| {
            candidates(&account, Protocol::Wireguard, &catalog, Some(preferred))
                .unwrap()
                .into_iter()
                .map(|endpoint| endpoint.address)
                .collect::<Vec<_>>()
        };
        assert_eq!(&addresses(chosen)[..2], &[chosen, first]);
        assert_eq!(&addresses(other_transport)[..2], &[first, chosen]);
    }

    #[test]
    fn damaged_catalog_does_not_prevent_search() {
        let mut nonce = [0; 8];
        assert!(r2o_core::random::fill_exact(&mut nonce));
        let dir = std::env::temp_dir().join(format!(
            "r2o-warp-catalog-{:016x}",
            u64::from_ne_bytes(nonce)
        ));
        state::prepare(&dir).unwrap();
        let account = account();
        let protocol = Protocol::Wireguard;
        let path = dir.join(catalog_name(protocol));
        let oversized = vec![b' '; MAX_CATALOG as usize + 1];
        for bytes in [b"{\"rows\":".as_slice(), oversized.as_slice()] {
            state::write(&path, bytes).unwrap();
            let catalog = read_catalog(&dir, &account, protocol).unwrap();
            assert!(catalog.rows.is_empty());
            assert!(
                !candidates(&account, protocol, &catalog, None)
                    .unwrap()
                    .is_empty()
            );
        }
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(read_catalog(&dir, &account, protocol).is_err());
        std::fs::remove_dir(&path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }
}
