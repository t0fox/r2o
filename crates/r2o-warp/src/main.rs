mod account;
#[cfg(target_os = "linux")]
mod devices;
#[cfg(target_os = "linux")]
mod dns_observer;
mod echo;
#[cfg(target_os = "linux")]
mod game_runtime;
mod games;
mod inner_tcp;
mod masque;
#[cfg(target_os = "linux")]
mod masque_carrier;
mod measure;
mod operation;
mod registration;
mod routing;
mod transport;

#[cfg(target_os = "linux")]
mod connect;
#[cfg(target_os = "linux")]
mod linux;
mod scan;
mod state;
mod wireguard;

use account::Account;
use scan::ExitPolicy;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;

const MTU: usize = 1280;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Protocol {
    Wireguard,
    AmneziaWg,
    MasqueH2,
    MasqueH3,
}

impl Protocol {
    fn parse(name: &str) -> io::Result<Self> {
        match name {
            "wireguard" => Ok(Self::Wireguard),
            "amnezia-wg" => Ok(Self::AmneziaWg),
            "masque" | "masque-h2" => Ok(Self::MasqueH2),
            "masque-h3" => Ok(Self::MasqueH3),
            _ => Err(invalid("неподдерживаемый протокол WARP")),
        }
    }

    fn masque(self) -> Option<masque::Protocol> {
        match self {
            Self::MasqueH2 => Some(masque::Protocol::H2),
            Self::MasqueH3 => Some(masque::Protocol::H3),
            Self::Wireguard | Self::AmneziaWg => None,
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn exit_policy<'a>(
    protocol: Protocol,
    options: &'a [&'a str],
) -> io::Result<(ExitPolicy, &'a [&'a str])> {
    match options {
        ["--foreign", rest @ ..] => Ok((ExitPolicy::Foreign, rest)),
        ["--foreign-edge", rest @ ..] if protocol.masque().is_none() => {
            Ok((ExitPolicy::ForeignEdge, rest))
        }
        ["--foreign-edge", ..] => Err(invalid(
            "зарубежный узел требует прямого WireGuard или AmneziaWG",
        )),
        _ => Ok((ExitPolicy::Any, options)),
    }
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("r2o-warp: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn run() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let command = args.next().ok_or_else(usage)?;
    if command == "--version" && args.next().is_none() {
        println!("r2o-warp {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let dir = PathBuf::from(args.next().ok_or_else(usage)?);
    let options = args
        .map(|arg| arg.into_string().map_err(|_| usage()))
        .collect::<Result<Vec<_>, _>>()?;
    let options = options.iter().map(String::as_str).collect::<Vec<_>>();
    match (command.to_str(), options.as_slice()) {
        (Some("stop" | "disconnect"), []) => return operation::stop(&dir),
        (Some("game-list"), []) => {
            println!("{}", games::list(&dir)?);
            return Ok(());
        }
        (Some("game-settings"), []) => {
            println!(
                "{}",
                serde_json::to_string(&games::Settings::load(&dir)?).map_err(io::Error::other)?
            );
            return Ok(());
        }
        (Some("configure-games"), []) => {
            state::prepare(&dir)?;
            let _lock = state::lock_named(&dir, "games-config.lock")?;
            let mut bytes = Vec::new();
            io::stdin()
                .take(games::MAX_CONFIG + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > games::MAX_CONFIG {
                return Err(invalid("превышен размер конфигурации игровых профилей"));
            }
            return games::Settings::parse(&bytes)?.save(&dir);
        }
        #[cfg(target_os = "linux")]
        (Some("devices"), []) => {
            println!(
                "{}",
                serde_json::to_string(&devices::discover(&dir)?).map_err(io::Error::other)?
            );
            return Ok(());
        }
        (Some("status"), []) => {
            println!("{}", operation::status(&dir));
            return Ok(());
        }
        _ => {}
    }
    state::prepare(&dir)?;
    if let (Some("scan"), [protocol, "--auto", "--replace", rest @ ..]) =
        (command.to_str(), options.as_slice())
    {
        let (_, rest) = exit_policy(Protocol::parse(protocol)?, rest)?;
        if !matches!(rest, [] | ["--speed"]) {
            return Err(usage());
        }
        operation::stop(&dir)?;
    }
    let _lock = state::lock(&dir)?;
    match (command.to_str(), options.as_slice()) {
        (Some("register"), []) => Account::register(&dir),
        (Some("enable-account"), []) => Account::load(&dir)?.retry_enable(),
        (Some("revoke"), []) => Account::load(&dir)?.revoke(&dir),
        (Some("register"), ["masque"]) => masque::Account::register(&dir),
        (Some("enable-account"), ["masque"]) => masque::Account::retry_enable(&dir),
        (Some("revoke"), ["masque"]) => match masque::Account::load(&dir) {
            Ok(account) => account.revoke(&dir),
            Err(_) => masque::Account::revoke_pending(&dir),
        },
        (Some("scan"), [protocol, options @ ..]) => {
            let protocol = Protocol::parse(protocol)?;
            #[cfg(target_os = "linux")]
            if let Some(options) = options.strip_prefix(&["--auto"]) {
                let options = options.strip_prefix(&["--replace"]).unwrap_or(options);
                let (exit_policy, options) = exit_policy(protocol, options)?;
                let speed = match options {
                    [] => false,
                    ["--speed"] => true,
                    _ => return Err(usage()),
                };
                let operation = operation::Operation::start(&dir, "scan")?;
                let account = transport::Account::load_or_register(&dir, protocol)?;
                let quick = protocol.masque().is_none();
                let started = std::time::Instant::now();
                if !scan::run(&dir, protocol, speed, None, quick, exit_policy, &operation)?
                    && !operation.stopped()
                    && quick
                    && exit_policy.allows_carrier()
                {
                    return scan::find_carrier(
                        &dir,
                        &account,
                        protocol,
                        &operation,
                        Some((speed, started)),
                        exit_policy,
                    )
                    .map(drop);
                }
                return Ok(());
            }
            let (target, speed) = match options {
                [] => (None, false),
                ["--speed"] => (None, true),
                ["--endpoint", address] | ["--endpoint", address, "--speed"] => {
                    let address = address
                        .parse::<SocketAddr>()
                        .map_err(|_| invalid("ожидался адрес узла IP:порт"))?;
                    (Some(address), options.len() == 3)
                }
                _ => return Err(usage()),
            };
            let operation = operation::Operation::start(&dir, "scan")?;
            scan::run(
                &dir,
                protocol,
                speed,
                target,
                false,
                ExitPolicy::Any,
                &operation,
            )
            .map(drop)
        }
        (Some("configure"), []) => {
            let mut bytes = Vec::new();
            io::stdin()
                .take(routing::MAX_CONFIG + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > routing::MAX_CONFIG {
                return Err(invalid("превышен размер конфигурации WARP"));
            }
            routing::Routing::parse(&bytes)?.save(&dir)
        }
        #[cfg(target_os = "linux")]
        (Some("connect"), [protocol, options @ ..]) => {
            let protocol = Protocol::parse(protocol)?;
            let automatic = options.first() == Some(&"--auto");
            let options = options.strip_prefix(&["--auto"]).unwrap_or(options);
            let (exit_policy, options) = if automatic {
                exit_policy(protocol, options)?
            } else {
                (ExitPolicy::Any, options)
            };
            let parse_endpoint = |value: &str, protocol| -> io::Result<SocketAddr> {
                let address = value
                    .parse()
                    .map_err(|_| invalid("ожидался адрес узла IP:порт"))?;
                scan::validate_endpoint(protocol, address)?;
                Ok(address)
            };
            let (preferred, carrier) = match options {
                [] => (None, None),
                ["--endpoint", endpoint] => (Some(parse_endpoint(endpoint, protocol)?), None),
                ["--endpoint", endpoint, "--via-masque", carrier]
                    if !automatic && protocol.masque().is_none() =>
                {
                    let endpoint = parse_endpoint(endpoint, protocol)?;
                    if !endpoint.is_ipv4() {
                        return Err(invalid("для WireGuard через MASQUE нужен IPv4-адрес узла"));
                    }
                    let carrier = parse_endpoint(carrier, Protocol::MasqueH2)?;
                    (Some(endpoint), Some(carrier))
                }
                _ => return Err(usage()),
            };
            let operation = operation::Operation::start(&dir, "connect")?;
            connect::run(
                &dir,
                protocol,
                preferred,
                carrier,
                automatic,
                exit_policy,
                &operation,
            )
        }
        #[cfg(not(target_os = "linux"))]
        (Some("connect"), [_]) => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "маршрутизация WARP требует Linux",
        )),
        (Some("export"), [protocol, endpoint, path]) => {
            let protocol = Protocol::parse(protocol)?;
            let endpoint = endpoint
                .parse::<SocketAddr>()
                .map_err(|_| invalid("ожидался endpoint IP:порт"))?;
            scan::validate_endpoint(protocol, endpoint)?;
            let config = if let Some(mode) = protocol.masque() {
                masque::Account::load(&dir)?.export(endpoint, mode)?
            } else {
                let text = Account::load(&dir)?.export(endpoint, protocol);
                zeroize::Zeroizing::new(text.as_bytes().to_vec())
            };
            let mut file = state::new_private(std::path::Path::new(path))?;
            file.write_all(&config)?;
            file.sync_all()
        }
        _ => Err(usage()),
    }
}

fn usage() -> io::Error {
    invalid(
        "ожидалась команда register, revoke, status, scan, configure, connect, stop или export и каталог состояния",
    )
}

fn duration_ms(duration: std::time::Duration) -> u64 {
    duration.as_millis().min(u128::from(u64::MAX)) as u64
}

/// Возвращает криптопровайдер ring для TLS-конфигураций R2O.
pub(crate) fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::provider()
}
