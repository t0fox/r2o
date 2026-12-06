use crate::{
    MTU, Protocol, account, masque,
    wireguard::{HandshakeDiagnostics, Wireguard},
};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};

pub(crate) enum Account {
    Wireguard(account::Account),
    Masque(masque::Account),
}

impl Account {
    pub fn load(dir: &Path, protocol: Protocol) -> io::Result<Self> {
        if protocol.masque().is_some() {
            masque::Account::load(dir).map(Self::Masque)
        } else {
            account::Account::load(dir).map(Self::Wireguard)
        }
    }

    #[cfg(target_os = "linux")]
    pub fn load_or_register(dir: &Path, protocol: Protocol) -> io::Result<Self> {
        if protocol.masque().is_some() {
            return masque::Account::load_or_register(dir).map(Self::Masque);
        }
        match Self::load(dir, protocol) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                account::Account::register(dir)?;
                Self::load(dir, protocol)
            }
            result => result,
        }
    }

    pub fn id(&self) -> &str {
        match self {
            Self::Wireguard(account) => &account.id,
            Self::Masque(account) => &account.id,
        }
    }

    pub fn ipv4(&self) -> Ipv4Addr {
        match self {
            Self::Wireguard(account) => account.ipv4,
            Self::Masque(account) => account.ipv4,
        }
    }

    pub fn ipv6(&self) -> Option<Ipv6Addr> {
        match self {
            Self::Wireguard(account) => account.ipv6,
            Self::Masque(account) => account.ipv6,
        }
    }

    pub fn endpoint(&self) -> Option<SocketAddr> {
        match self {
            Self::Wireguard(account) => account.endpoint,
            Self::Masque(_) => None,
        }
    }
}

pub(crate) enum Tunnel {
    Wireguard(Box<Wireguard>),
    Masque(Box<masque::Tunnel>),
}

impl Tunnel {
    pub const HANDSHAKE_BUDGET: Duration = crate::wireguard::HANDSHAKE_BUDGET;

    pub fn open(
        account: &Account,
        endpoint: SocketAddr,
        protocol: Protocol,
        preferred_name: Option<masque::ServerName>,
        path: crate::wireguard::DirectPath,
    ) -> io::Result<Self> {
        match account {
            Account::Wireguard(account) => Wireguard::open(account, endpoint, protocol, path)
                .map(|tunnel| Self::Wireguard(Box::new(tunnel))),
            Account::Masque(account) => {
                let mode = protocol.masque().expect("ожидался протокол MASQUE");
                masque::Tunnel::open(account, endpoint, mode, preferred_name)
                    .map(|tunnel| Self::Masque(Box::new(tunnel)))
            }
        }
    }

    pub fn handshake(&mut self, deadline: Instant) -> io::Result<Duration> {
        match self {
            Self::Wireguard(tunnel) => {
                tunnel.handshake(deadline.min(Instant::now() + Self::HANDSHAKE_BUDGET))
            }
            Self::Masque(tunnel) => {
                tunnel.handshake(deadline.min(Instant::now() + Duration::from_secs(2)))
            }
        }
    }

    pub fn handshake_diagnostics(&self) -> Option<HandshakeDiagnostics> {
        match self {
            Self::Wireguard(tunnel) => Some(tunnel.handshake_diagnostics()),
            Self::Masque(_) => None,
        }
    }

    pub fn server_name(&self) -> Option<masque::ServerName> {
        match self {
            Self::Wireguard(_) => None,
            Self::Masque(tunnel) => Some(tunnel.server_name()),
        }
    }

    pub fn write(&mut self, packet: &[u8]) -> io::Result<()> {
        match self {
            Self::Wireguard(tunnel) => tunnel.write(packet),
            Self::Masque(tunnel) => tunnel.write(packet),
        }
    }

    pub fn receive(&mut self, packet: &mut [u8; MTU], deadline: Instant) -> io::Result<usize> {
        match self {
            Self::Wireguard(tunnel) => tunnel.receive(packet, deadline),
            Self::Masque(tunnel) => tunnel.receive(packet, deadline),
        }
    }

    #[cfg(target_os = "linux")]
    pub fn tick(&mut self) -> io::Result<()> {
        match self {
            Self::Wireguard(tunnel) => tunnel.tick(),
            Self::Masque(tunnel) => tunnel.tick(),
        }
    }

    #[cfg(target_os = "linux")]
    pub fn enable_readiness(&mut self) -> io::Result<()> {
        match self {
            Self::Wireguard(tunnel) => tunnel.enable_readiness(),
            Self::Masque(tunnel) => tunnel.enable_readiness(),
        }
    }

    #[cfg(target_os = "linux")]
    pub fn raw_fd(&self) -> Option<std::os::fd::RawFd> {
        match self {
            Self::Wireguard(tunnel) => tunnel.raw_fd(),
            Self::Masque(tunnel) => tunnel.raw_fd(),
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn open_with_carrier(
    account: &Account,
    endpoint: SocketAddr,
    protocol: Protocol,
    carrier: &crate::masque_carrier::MasqueRoute,
) -> io::Result<Tunnel> {
    match account {
        Account::Wireguard(account) => {
            Wireguard::through_masque(account, endpoint, protocol, carrier)
                .map(|tunnel| Tunnel::Wireguard(Box::new(tunnel)))
        }
        Account::Masque(_) => Err(crate::invalid(
            "внешний MASQUE предназначен для WireGuard и AmneziaWG",
        )),
    }
}
