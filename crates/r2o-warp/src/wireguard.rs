use crate::{MTU, Protocol, account::Account};
use boringtun::noise::{Tunn, TunnResult};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

pub(crate) const JUNK_COUNT: usize = 4;
pub(crate) const JUNK_MIN: usize = 40;
pub(crate) const JUNK_MAX: usize = 80;
const PACKET_BUFFER: usize = MTU + 128;
const MAX_INPUTS: usize = 32;

pub(crate) struct Wireguard {
    socket: UdpSocket,
    peer: SocketAddr,
    tunnel: Tunn,
    reserved: [u8; 3],
    protocol: Protocol,
    streaming: bool,
    input: [u8; PACKET_BUFFER],
    output: [u8; PACKET_BUFFER],
}

impl Wireguard {
    pub fn open(account: &Account, endpoint: SocketAddr, protocol: Protocol) -> io::Result<Self> {
        let socket = UdpSocket::bind(if endpoint.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })?;
        #[cfg(target_os = "linux")]
        if !endpoint.ip().is_loopback() {
            r2o_core::warp::mark_outer(&socket)?;
        }
        socket.connect(endpoint)?;
        let mut index = [0; 4];
        if !r2o_core::random::fill_exact(&mut index) {
            return Err(io::Error::other("источник случайных чисел недоступен"));
        }
        let tunnel = Tunn::new(
            account.secret(),
            account.peer(),
            None,
            Some(25),
            u32::from_ne_bytes(index) & 0x00ff_ffff,
            None,
        );
        Ok(Self {
            socket,
            peer: endpoint,
            tunnel,
            reserved: account.reserved,
            protocol,
            streaming: false,
            input: [0; PACKET_BUFFER],
            output: [0; PACKET_BUFFER],
        })
    }

    #[cfg(target_os = "linux")]
    pub fn enable_readiness(&mut self) -> io::Result<()> {
        self.socket.set_nonblocking(true)?;
        self.streaming = true;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn raw_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd;
        self.socket.as_raw_fd()
    }

    pub fn handshake(&mut self, deadline: Instant) -> io::Result<Duration> {
        let start = Instant::now();
        let TunnResult::WriteToNetwork(frame) = self
            .tunnel
            .format_handshake_initiation(&mut self.output, false)
        else {
            return Err(io::Error::other("не удалось начать рукопожатие WireGuard"));
        };
        send(&self.socket, self.reserved, self.protocol, frame)?;
        let mut scratch = [0; MTU];
        loop {
            self.receive(&mut scratch, deadline)?;
            if self.tunnel.time_since_last_handshake().is_some() {
                return Ok(start.elapsed());
            }
        }
    }

    pub fn write(&mut self, packet: &[u8]) -> io::Result<()> {
        if packet.len() > MTU {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "пакет больше MTU WARP",
            ));
        }
        let result = self.tunnel.encapsulate(packet, &mut self.output);
        send_result(&self.socket, self.reserved, self.protocol, result)
    }

    #[cfg(target_os = "linux")]
    pub fn tick(&mut self) -> io::Result<()> {
        let result = self.tunnel.update_timers(&mut self.output);
        send_result(&self.socket, self.reserved, self.protocol, result)
    }

    pub fn receive(&mut self, packet: &mut [u8; MTU], deadline: Instant) -> io::Result<usize> {
        for _ in 0..MAX_INPUTS {
            let time = deadline.saturating_duration_since(Instant::now());
            if time.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if !self.streaming {
                self.socket.set_read_timeout(Some(time))?;
            }
            let n = self.socket.recv(&mut self.input).map_err(receive_error)?;
            let frame = &mut self.input[..n];
            if frame.len() < 4 || !(1..=4).contains(&frame[0]) {
                continue;
            }
            // Тег регистрации WARP занимает зарезервированные байты WireGuard.
            frame[1..4].fill(0);
            match self
                .tunnel
                .decapsulate(Some(self.peer.ip()), frame, &mut self.output)
            {
                TunnResult::WriteToNetwork(data) => {
                    send(&self.socket, self.reserved, self.protocol, data)?;
                    // После рукопожатия библиотека может вернуть отложенные пакеты.
                    for _ in 0..MAX_INPUTS {
                        let TunnResult::WriteToNetwork(data) =
                            self.tunnel.decapsulate(None, &[], &mut self.output)
                        else {
                            break;
                        };
                        send(&self.socket, self.reserved, self.protocol, data)?;
                    }
                    return Ok(0);
                }
                TunnResult::WriteToTunnelV4(data, _) | TunnResult::WriteToTunnelV6(data, _)
                    if data.len() <= MTU =>
                {
                    packet[..data.len()].copy_from_slice(data);
                    return Ok(data.len());
                }
                TunnResult::Done => return Ok(0),
                _ => continue,
            }
        }
        Ok(0)
    }
}

fn receive_error(error: io::Error) -> io::Error {
    if matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    ) {
        io::ErrorKind::TimedOut.into()
    } else {
        error
    }
}

fn send(
    socket: &UdpSocket,
    reserved: [u8; 3],
    protocol: Protocol,
    data: &mut [u8],
) -> io::Result<()> {
    if data.len() < 4 || data.len() > PACKET_BUFFER {
        return Err(io::Error::other("некорректный кадр WireGuard"));
    }
    if data[0] == 1 && protocol == Protocol::AmneziaWg {
        let mut junk = [0; JUNK_MAX + 1];
        for _ in 0..JUNK_COUNT {
            if !r2o_core::random::fill_exact(&mut junk) {
                return Err(io::Error::other("источник случайных чисел недоступен"));
            }
            let len = JUNK_MIN + usize::from(junk[JUNK_MAX]) % (JUNK_MAX - JUNK_MIN + 1);
            socket.send(&junk[..len])?;
        }
    }
    data[1..4].copy_from_slice(&reserved);
    socket.send(data)?;
    Ok(())
}

fn send_result(
    socket: &UdpSocket,
    reserved: [u8; 3],
    protocol: Protocol,
    result: TunnResult<'_>,
) -> io::Result<()> {
    match result {
        TunnResult::WriteToNetwork(data) => send(socket, reserved, protocol, data),
        TunnResult::Done => Ok(()),
        TunnResult::Err(error) => Err(io::Error::other(format!("WireGuard: {error:?}"))),
        TunnResult::WriteToTunnelV4(..) | TunnResult::WriteToTunnelV6(..) => {
            Err(io::Error::other("неожиданный пакет WireGuard"))
        }
    }
}

#[cfg(test)]
#[path = "wireguard_tests.rs"]
mod tests;
