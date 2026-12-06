use crate::{invalid, masque};
use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr},
};
use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::os::fd::RawFd;
use std::path::Path;
use std::time::{Duration, Instant};

pub(crate) struct MasqueRoute {
    account: masque::Account,
    pub endpoint: SocketAddr,
}

impl MasqueRoute {
    pub fn load(dir: &Path, endpoint: SocketAddr) -> io::Result<Self> {
        let account = masque::Account::load(dir).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                io::Error::new(
                    error.kind(),
                    "зарегистрируйте отдельный аккаунт WARP для MASQUE",
                )
            } else {
                error
            }
        })?;
        Ok(Self { account, endpoint })
    }

    pub fn connect(&self, peer: SocketAddr) -> io::Result<MasqueDatagrams> {
        let SocketAddr::V4(peer) = peer else {
            return Err(invalid("для WireGuard через MASQUE нужен IPv4-адрес узла"));
        };
        let mut tunnel = masque::Tunnel::open(
            &self.account,
            self.endpoint,
            masque::Protocol::H2,
            Some(masque::ServerName::Cloudflare),
        )?;
        tunnel.handshake(Instant::now() + Duration::from_secs(3))?;
        tunnel.enable_readiness()?;
        let mut port = [0; 2];
        if !r2o_core::random::fill_exact(&mut port) {
            return Err(io::Error::other("источник случайных чисел недоступен"));
        }
        Ok(MasqueDatagrams {
            tunnel,
            local: SocketAddrV4::new(self.account.ipv4, 49152 | u16::from_ne_bytes(port)),
            peer,
            incoming: [0; masque::MAX_H2_PACKET],
            outgoing: [0; masque::MAX_H2_PACKET],
        })
    }
}

pub(crate) struct MasqueDatagrams {
    tunnel: masque::Tunnel,
    local: SocketAddrV4,
    peer: SocketAddrV4,
    incoming: [u8; masque::MAX_H2_PACKET],
    outgoing: [u8; masque::MAX_H2_PACKET],
}

impl MasqueDatagrams {
    pub fn send(&mut self, data: &[u8]) -> io::Result<()> {
        let ip = Ipv4Repr {
            src_addr: *self.local.ip(),
            dst_addr: *self.peer.ip(),
            next_header: IpProtocol::Udp,
            payload_len: 8 + data.len(),
            hop_limit: 64,
        };
        let header = ip.buffer_len();
        let len = header + ip.payload_len;
        if len > self.outgoing.len() {
            return Err(invalid(
                "датаграмма WireGuard больше внешнего пакета MASQUE",
            ));
        }
        let checksum = ChecksumCapabilities::default();
        ip.emit(
            &mut Ipv4Packet::new_unchecked(&mut self.outgoing[..len]),
            &checksum,
        );
        UdpRepr {
            src_port: self.local.port(),
            dst_port: self.peer.port(),
        }
        .emit(
            &mut UdpPacket::new_unchecked(&mut self.outgoing[header..len]),
            &IpAddress::from(*self.local.ip()),
            &IpAddress::from(*self.peer.ip()),
            data.len(),
            |out| out.copy_from_slice(data),
            &checksum,
        );
        self.tunnel.write(&self.outgoing[..len])
    }

    pub fn receive(&mut self, out: &mut [u8], deadline: Instant) -> io::Result<usize> {
        loop {
            let len = self.tunnel.receive(&mut self.incoming, deadline)?;
            if let Some(data) = received_udp(&self.incoming[..len], self.peer, self.local)
                && data.len() <= out.len()
            {
                out[..data.len()].copy_from_slice(data);
                return Ok(data.len());
            }
        }
    }

    pub fn raw_fd(&self) -> Option<RawFd> {
        self.tunnel.raw_fd()
    }

    pub fn check(&mut self) -> io::Result<()> {
        self.tunnel.tick()
    }
}

fn received_udp(frame: &[u8], from: SocketAddrV4, to: SocketAddrV4) -> Option<&[u8]> {
    let ip = Ipv4Packet::new_checked(frame).ok()?;
    if ip.version() != 4
        || ip.src_addr() != *from.ip()
        || ip.dst_addr() != *to.ip()
        || ip.next_header() != IpProtocol::Udp
        || ip.more_frags()
        || ip.frag_offset() != 0
    {
        return None;
    }
    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
    if (udp.src_port(), udp.dst_port()) != (from.port(), to.port()) {
        return None;
    }
    Some(udp.payload())
}
