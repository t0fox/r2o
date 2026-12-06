use crate::{
    MTU, Protocol, duration_ms,
    echo::Echo,
    invalid,
    masque::ServerName,
    measure::Probe,
    operation::Operation,
    state,
    transport::{Account, Tunnel},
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
const CATALOG_TTL: u64 = 7 * 24 * 60 * 60;
const MAX_CATALOG: u64 = 128 * 1024;
const WG_PORTS: [u16; 4] = [2408, 500, 1701, 4500];
const MASQUE_PORTS: [u16; 7] = [443, 500, 1701, 4500, 4443, 8443, 8095];

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
pub(crate) struct Endpoint {
    pub protocol: Protocol,
    pub address: SocketAddr,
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

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct ResultRow {
    pub endpoint: Endpoint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    masque_name: Option<ServerName>,
    outcome: Outcome,
    handshake_ms: Option<u64>,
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
    rows: &'a [ResultRow],
}

pub(crate) fn run(
    dir: &Path,
    protocol: Protocol,
    speed: bool,
    operation: &Operation,
) -> io::Result<()> {
    let start = Instant::now();
    let account = Account::load(dir, protocol)?;
    let mut catalog = read_catalog(dir, &account, protocol)?;
    let candidates = candidates(&account, protocol, &catalog, None)?;
    let total = candidates.len();
    let parallel = parallelism(total);
    let mut current = Vec::with_capacity(total);
    let probe = Probe::new()?;
    let queue = Mutex::new(VecDeque::from(candidates));
    let confirmed = AtomicUsize::new(0);
    let deadline = start + SCAN_LIMIT;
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
                        if pending.len() + MIN_SAMPLE <= total
                            && confirmed.load(Ordering::Relaxed) >= ENOUGH_CONFIRMED
                            || operation.stopped()
                            || Instant::now() >= deadline
                        {
                            return None;
                        }
                        pending.pop_front()
                    });
                    for endpoint in endpoints {
                        let row =
                            measure(account, probe, endpoint, catalog.name(endpoint), operation);
                        if row.outcome == Outcome::Confirmed {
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
        return publish(&current, "stopped");
    }
    if speed {
        publish(&current, "speed")?;
        for row in current
            .iter_mut()
            .filter(|row| row.outcome == Outcome::Confirmed)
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
                )?;
                tunnel.handshake(Instant::now() + Duration::from_secs(2))?;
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
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn remember(
    dir: &Path,
    account: &Account,
    endpoint: Endpoint,
    handshake: Duration,
    latency: Duration,
    metadata: &crate::measure::Metadata,
    masque_name: Option<ServerName>,
) -> io::Result<()> {
    let mut catalog = read_catalog(dir, account, endpoint.protocol)?;
    if let Some(row) = catalog.rows.iter_mut().find(|row| row.endpoint == endpoint) {
        row.tested_at = now();
        row.masque_name = masque_name;
    } else {
        catalog.rows.push(ResultRow {
            endpoint,
            masque_name,
            outcome: Outcome::Confirmed,
            handshake_ms: Some(duration_ms(handshake)),
            https_ms: Some(duration_ms(latency)),
            loss_percent: None,
            https_loss_percent: Some(0),
            region: Some(metadata.country.clone()),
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
    let data = state::read(&dir.join(catalog_name(protocol)), MAX_CATALOG).and_then(|bytes| {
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
    if catalog.account_id != account.id() {
        catalog.account_id = account.id().to_owned();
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
) -> io::Result<Vec<(Endpoint, Option<ServerName>)>> {
    let catalog = read_catalog(dir, account, protocol)?;
    Ok(candidates(account, protocol, &catalog, preferred)?
        .into_iter()
        .map(|endpoint| (endpoint, catalog.name(endpoint)))
        .collect())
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
    if let Some(address) = account.endpoint() {
        push(address);
    }
    let ports: &[u16] = if protocol.masque().is_some() {
        &MASQUE_PORTS
    } else {
        &WG_PORTS
    };
    let (blocks, prefixes): (&[u8], &[u16]) = if protocol.masque().is_some() {
        (&[198, 199], &[0x103, 0x104])
    } else {
        (&[192, 193], &[0x100])
    };
    for &port in ports {
        if protocol == Protocol::MasqueH3 {
            for host in [1, 2] {
                push((Ipv4Addr::new(162, 159, 198, host), port).into());
            }
        } else if protocol == Protocol::MasqueH2 {
            for host in [2, 1] {
                for &block in blocks {
                    push((Ipv4Addr::new(162, 159, block, host), port).into());
                }
            }
        } else {
            for &block in blocks {
                push((Ipv4Addr::new(162, 159, block, 1), port).into());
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
        let port = ports[index % ports.len()];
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
        IpAddr::V4(ip) => matches!(ip.octets(), [162, 159, 192 | 193, 1..=254]),
        IpAddr::V6(ip) if protocol == Protocol::MasqueH3 => matches!(
            ip.segments(),
            [0x2606, 0x4700, 0x103 | 0x104, 0, 0, 0, 0, 1 | 2]
        ),
        IpAddr::V6(ip) if masque => matches!(ip.segments()[..3], [0x2606, 0x4700, 0x103 | 0x104]),
        IpAddr::V6(ip) => ip.segments()[..3] == [0x2606, 0x4700, 0x100],
    };
    let ports: &[u16] = if masque { &MASQUE_PORTS } else { &WG_PORTS };
    if !allowed_ip || !ports.contains(&address.port()) {
        return Err(invalid("endpoint находится вне диапазонов Cloudflare WARP"));
    }
    Ok(())
}

fn measure(
    account: &Account,
    probe: &Probe,
    endpoint: Endpoint,
    preferred_name: Option<ServerName>,
    operation: &Operation,
) -> ResultRow {
    let mut row = ResultRow {
        endpoint,
        masque_name: None,
        outcome: Outcome::LocalError,
        handshake_ms: None,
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
    let Ok(mut tunnel) = Tunnel::open(account, endpoint.address, endpoint.protocol, preferred_name)
    else {
        return row;
    };
    let latency = match tunnel.handshake(Instant::now() + Duration::from_secs(2)) {
        Ok(latency) => latency,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::TimedOut
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::ConnectionReset
            ) =>
        {
            row.outcome = Outcome::NoHandshake;
            return row;
        }
        Err(_) => return row,
    };
    row.handshake_ms = Some(duration_ms(latency));
    row.masque_name = tunnel.server_name();
    let mut good = 0;
    let mut elapsed = Duration::ZERO;
    let mut final_ok = false;
    for _ in 0..CONFIRMATIONS {
        if operation.stopped() {
            return row;
        }
        final_ok = false;
        if let Ok((latency, metadata)) = probe.metadata(&mut tunnel, account) {
            good += 1;
            elapsed += latency;
            final_ok = true;
            row.region = Some(metadata.country);
            row.node = Some(metadata.colo.iata);
            row.node_city = Some(metadata.colo.city);
            row.node_country = Some(metadata.colo.cca2);
        }
    }
    row.https_loss_percent = Some((CONFIRMATIONS - good) * 100 / CONFIRMATIONS);
    row.outcome = if good >= 2 && final_ok {
        Outcome::Confirmed
    } else if good > 0 {
        Outcome::Unstable
    } else {
        Outcome::Handshake
    };
    if good != 0 {
        row.https_ms = Some(duration_ms(elapsed / u32::from(good)));
        row.loss_percent = measure_loss(&mut tunnel, account, operation).ok();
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
    rows.sort_unstable_by_key(|row| {
        (
            row.outcome != Outcome::Confirmed,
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
