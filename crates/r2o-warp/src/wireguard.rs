use crate::{MTU, Protocol, account::Account};
use boringtun::noise::{Tunn, TunnResult};
use serde::{Deserialize, Serialize};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

pub(crate) const JUNK_COUNT: usize = 4;
pub(crate) const JUNK_MIN: usize = 40;
pub(crate) const JUNK_MAX: usize = 80;
const PACKET_BUFFER: usize = MTU + 128;
const MAX_INPUTS: usize = 32;
const RETRY_AFTER: Duration = Duration::from_secs(5);
pub(crate) const HANDSHAKE_BUDGET: Duration = Duration::from_secs(7);

const WARP_PREAMBLE: &[u8] = b"\x85\x80\x00\x01\x00\x01\x00\x00\x00\x00\x06icloud\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x10\x5a\x00\x04MX77";

#[derive(Clone, Copy)]
enum Preamble {
    None,
    Cloudflare,
    Amnezia,
}

impl Preamble {
    fn for_protocol(protocol: Protocol) -> Self {
        if protocol == Protocol::AmneziaWg {
            Self::Amnezia
        } else {
            Self::None
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum DirectPath {
    Marked,
    System,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct HandshakeDiagnostics {
    pub initiation_sent: u8,
    pub datagrams_received: u32,
    pub responses_received: u32,
    pub cookies_received: u32,
    pub cookies_accepted: u32,
    pub cookie_retries: u8,
    pub rejected_packets: u32,
    pub authenticated: bool,
}

enum Received {
    Ignored,
    Cookie,
    Response,
    Packet(usize),
}

pub(crate) struct Wireguard {
    socket: DatagramSocket,
    peer: SocketAddr,
    tunnel: Tunn,
    reserved: [u8; 3],
    preamble: Preamble,
    streaming: bool,
    retry_after: Duration,
    handshake_diagnostics: HandshakeDiagnostics,
    input: [u8; PACKET_BUFFER],
    output: [u8; PACKET_BUFFER],
}

enum DatagramSocket {
    Direct(UdpSocket),
    #[cfg(target_os = "linux")]
    Masque(Box<crate::masque_carrier::MasqueDatagrams>),
}

impl DatagramSocket {
    fn send(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Direct(socket) => socket.send(data).map(drop),
            #[cfg(target_os = "linux")]
            Self::Masque(carrier) => carrier.send(data),
        }
    }

    fn receive(&mut self, out: &mut [u8], deadline: Instant, streaming: bool) -> io::Result<usize> {
        match self {
            Self::Direct(socket) => {
                let time = deadline.saturating_duration_since(Instant::now());
                if time.is_zero() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                if !streaming {
                    socket.set_read_timeout(Some(time))?;
                }
                socket.recv(out).map_err(receive_error)
            }
            #[cfg(target_os = "linux")]
            Self::Masque(carrier) => carrier.receive(out, deadline),
        }
    }
}

impl Wireguard {
    pub fn open(
        account: &Account,
        endpoint: SocketAddr,
        protocol: Protocol,
        path: DirectPath,
    ) -> io::Result<Self> {
        let socket = UdpSocket::bind(if endpoint.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })?;
        #[cfg(target_os = "linux")]
        if !endpoint.ip().is_loopback() && path == DirectPath::Marked {
            r2o_core::warp::mark_outer(&socket)?;
        }
        socket.connect(endpoint)?;
        let preamble = if protocol == Protocol::Wireguard && path == DirectPath::System {
            Preamble::Cloudflare
        } else {
            Preamble::for_protocol(protocol)
        };
        Self::with_socket(account, endpoint, preamble, DatagramSocket::Direct(socket))
    }

    #[cfg(target_os = "linux")]
    pub fn through_masque(
        account: &Account,
        endpoint: SocketAddr,
        protocol: Protocol,
        carrier: &crate::masque_carrier::MasqueRoute,
    ) -> io::Result<Self> {
        let socket = DatagramSocket::Masque(Box::new(carrier.connect(endpoint)?));
        Self::with_socket(account, endpoint, Preamble::for_protocol(protocol), socket)
    }

    fn with_socket(
        account: &Account,
        endpoint: SocketAddr,
        preamble: Preamble,
        socket: DatagramSocket,
    ) -> io::Result<Self> {
        let mut index = [0; 4];
        if !r2o_core::random::fill_exact(&mut index) {
            return Err(io::Error::other("источник случайных чисел недоступен"));
        }
        let index = u32::from_ne_bytes(index);
        let tunnel = Tunn::new(
            account.secret(),
            account.peer(),
            None,
            Some(25),
            index & 0x00ff_ffff,
            None,
        );
        Ok(Self {
            socket,
            peer: endpoint,
            tunnel,
            reserved: account.reserved,
            preamble,
            streaming: false,
            retry_after: RETRY_AFTER + Duration::from_millis(u64::from(index % 334)),
            handshake_diagnostics: HandshakeDiagnostics::default(),
            input: [0; PACKET_BUFFER],
            output: [0; PACKET_BUFFER],
        })
    }

    #[cfg(target_os = "linux")]
    pub fn enable_readiness(&mut self) -> io::Result<()> {
        if let DatagramSocket::Direct(socket) = &self.socket {
            socket.set_nonblocking(true)?;
        }
        self.streaming = true;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn raw_fd(&self) -> Option<std::os::fd::RawFd> {
        use std::os::fd::AsRawFd;
        match &self.socket {
            DatagramSocket::Direct(socket) => Some(socket.as_raw_fd()),
            DatagramSocket::Masque(carrier) => carrier.raw_fd(),
        }
    }

    pub fn handshake(&mut self, deadline: Instant) -> io::Result<Duration> {
        let start = Instant::now();
        self.handshake_diagnostics = HandshakeDiagnostics::default();
        if start >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.initiate(false)?;
        let retry_at = Instant::now() + self.retry_after;
        let mut cookie_pending = false;
        let mut scratch = [0; MTU];
        loop {
            let waiting_to_retry = self.handshake_diagnostics.initiation_sent == 1;
            let wait_until = if waiting_to_retry {
                deadline.min(retry_at)
            } else {
                deadline
            };
            let len = match self.read_datagram(wait_until) {
                Ok(len) => len,
                Err(error)
                    if error.kind() == io::ErrorKind::TimedOut
                        && waiting_to_retry
                        && Instant::now() < deadline =>
                {
                    if Instant::now() >= retry_at {
                        // BoringTun строит новое сообщение и сам заполняет MAC2 сохранённым cookie.
                        self.initiate(true)?;
                        self.handshake_diagnostics.cookie_retries = u8::from(cookie_pending);
                    }
                    continue;
                }
                Err(error) => return Err(error),
            };
            let diagnostics = &mut self.handshake_diagnostics;
            diagnostics.datagrams_received = diagnostics.datagrams_received.saturating_add(1);
            match self.input[..len].first() {
                Some(2) => {
                    diagnostics.responses_received =
                        diagnostics.responses_received.saturating_add(1);
                }
                Some(3) => {
                    diagnostics.cookies_received = diagnostics.cookies_received.saturating_add(1);
                }
                _ => {}
            }
            match self.process_datagram(len, &mut scratch)? {
                Received::Response => {
                    self.handshake_diagnostics.authenticated = true;
                    return Ok(start.elapsed());
                }
                Received::Cookie => {
                    let accepted = &mut self.handshake_diagnostics.cookies_accepted;
                    *accepted = accepted.saturating_add(1);
                    cookie_pending = true;
                }
                Received::Ignored => {
                    let rejected = &mut self.handshake_diagnostics.rejected_packets;
                    *rejected = rejected.saturating_add(1);
                }
                Received::Packet(_) => {}
            }
        }
    }

    fn initiate(&mut self, retry: bool) -> io::Result<()> {
        let TunnResult::WriteToNetwork(frame) = self
            .tunnel
            .format_handshake_initiation(&mut self.output, retry)
        else {
            return Err(io::Error::other("не удалось начать рукопожатие WireGuard"));
        };
        send(&mut self.socket, self.reserved, self.preamble, frame)?;
        self.handshake_diagnostics.initiation_sent += 1;
        Ok(())
    }

    pub fn handshake_diagnostics(&self) -> HandshakeDiagnostics {
        self.handshake_diagnostics
    }

    pub fn write(&mut self, packet: &[u8]) -> io::Result<()> {
        if packet.len() > MTU {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "пакет больше MTU WARP",
            ));
        }
        let result = self.tunnel.encapsulate(packet, &mut self.output);
        send_result(&mut self.socket, self.reserved, self.preamble, result)
    }

    #[cfg(target_os = "linux")]
    pub fn tick(&mut self) -> io::Result<()> {
        if let DatagramSocket::Masque(carrier) = &mut self.socket {
            carrier.check()?;
        }
        let result = self.tunnel.update_timers(&mut self.output);
        send_result(&mut self.socket, self.reserved, self.preamble, result)
    }

    pub fn receive(&mut self, packet: &mut [u8; MTU], deadline: Instant) -> io::Result<usize> {
        for _ in 0..MAX_INPUTS {
            let len = self.read_datagram(deadline)?;
            match self.process_datagram(len, packet)? {
                Received::Packet(len) => return Ok(len),
                Received::Cookie | Received::Response => return Ok(0),
                Received::Ignored => {}
            }
        }
        Ok(0)
    }

    fn read_datagram(&mut self, deadline: Instant) -> io::Result<usize> {
        self.socket
            .receive(&mut self.input, deadline, self.streaming)
    }

    fn process_datagram(&mut self, len: usize, packet: &mut [u8; MTU]) -> io::Result<Received> {
        let frame = &mut self.input[..len];
        if frame.len() < 4 || !(1..=4).contains(&frame[0]) {
            return Ok(Received::Ignored);
        }
        let kind = frame[0];
        // Тег регистрации WARP занимает зарезервированные байты WireGuard.
        frame[1..4].fill(0);
        match self
            .tunnel
            .decapsulate(Some(self.peer.ip()), frame, &mut self.output)
        {
            TunnResult::WriteToNetwork(data) => {
                // После подлинного ответа BoringTun отправляет зашифрованный keepalive.
                let accepted = matches!((kind, data.first()), (1, Some(2)) | (2, Some(4)));
                send(&mut self.socket, self.reserved, self.preamble, data)?;
                // После рукопожатия библиотека может вернуть отложенные пакеты.
                for _ in 0..MAX_INPUTS {
                    let TunnResult::WriteToNetwork(data) =
                        self.tunnel.decapsulate(None, &[], &mut self.output)
                    else {
                        break;
                    };
                    send(&mut self.socket, self.reserved, self.preamble, data)?;
                }
                Ok(if accepted {
                    Received::Response
                } else {
                    Received::Packet(0)
                })
            }
            TunnResult::WriteToTunnelV4(data, _) | TunnResult::WriteToTunnelV6(data, _)
                if data.len() <= MTU =>
            {
                packet[..data.len()].copy_from_slice(data);
                Ok(Received::Packet(data.len()))
            }
            TunnResult::Done if kind == 3 => Ok(Received::Cookie),
            TunnResult::Done => Ok(Received::Packet(0)),
            _ => Ok(Received::Ignored),
        }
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
    socket: &mut DatagramSocket,
    reserved: [u8; 3],
    preamble: Preamble,
    data: &mut [u8],
) -> io::Result<()> {
    if data.len() < 4 || data.len() > PACKET_BUFFER {
        return Err(io::Error::other("некорректный кадр WireGuard"));
    }
    if data[0] == 1 {
        match preamble {
            Preamble::None => {}
            Preamble::Cloudflare => {
                // Формат первого обмена совпадает с проверенным путём z2OW.
                let mut random = [0; 2 + 6 * 51];
                if !r2o_core::random::fill_exact(&mut random) {
                    return Err(io::Error::other("источник случайных чисел недоступен"));
                }
                let mut first = [0; 2 + WARP_PREAMBLE.len()];
                first[..2].copy_from_slice(&random[..2]);
                first[2..].copy_from_slice(WARP_PREAMBLE);
                socket.send(&first)?;
                for block in random[2..].as_chunks::<51>().0 {
                    let len = 10 + usize::from(block[50]) % 41;
                    socket.send(&block[..len])?;
                }
            }
            Preamble::Amnezia => {
                let mut junk = [0; JUNK_MAX + 1];
                for _ in 0..JUNK_COUNT {
                    if !r2o_core::random::fill_exact(&mut junk) {
                        return Err(io::Error::other("источник случайных чисел недоступен"));
                    }
                    let len = JUNK_MIN + usize::from(junk[JUNK_MAX]) % (JUNK_MAX - JUNK_MIN + 1);
                    socket.send(&junk[..len])?;
                }
            }
        }
    }
    data[1..4].copy_from_slice(&reserved);
    socket.send(data)?;
    Ok(())
}

fn send_result(
    socket: &mut DatagramSocket,
    reserved: [u8; 3],
    preamble: Preamble,
    result: TunnResult<'_>,
) -> io::Result<()> {
    match result {
        TunnResult::WriteToNetwork(data) => send(socket, reserved, preamble, data),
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
