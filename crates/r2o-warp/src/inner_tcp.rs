use crate::{
    MTU,
    transport::{Account, Tunnel},
};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as Clock;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

pub(crate) struct Stream<'a> {
    device: TunnelDevice<'a>,
    iface: Interface,
    sockets: SocketSet<'a>,
    handle: SocketHandle,
    epoch: Instant,
    deadline: Instant,
}

impl<'a> Stream<'a> {
    pub fn connect(
        tunnel: &'a mut Tunnel,
        account: &Account,
        target: SocketAddr,
        deadline: Instant,
    ) -> io::Result<Self> {
        let epoch = Instant::now();
        let mut device = TunnelDevice {
            tunnel,
            rx: [0; MTU],
            rx_len: 0,
            tx: [0; MTU],
            error: None,
        };
        let mut random = [0; 8];
        if !r2o_core::random::fill_exact(&mut random) {
            return Err(io::Error::other("источник случайных чисел недоступен"));
        }
        let seed = u64::from_ne_bytes(random);
        let port = 49152 + (seed >> 40) as u16 % 16384;
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = seed;
        let mut iface = Interface::new(config, &mut device, Clock::from_millis(0));
        match target.ip() {
            IpAddr::V4(_) => {
                let source = account.ipv4();
                iface.update_ip_addrs(|addresses| {
                    let _ = addresses.push(IpCidr::new(IpAddress::Ipv4(source), 32));
                });
                iface
                    .routes_mut()
                    .add_default_ipv4_route(source)
                    .map_err(io::Error::other)?;
            }
            IpAddr::V6(_) => {
                let source = account
                    .ipv6()
                    .ok_or_else(|| io::Error::other("регистрация без адреса IPv6"))?;
                iface.update_ip_addrs(|addresses| {
                    let _ = addresses.push(IpCidr::new(IpAddress::Ipv6(source), 128));
                });
                iface
                    .routes_mut()
                    .add_default_ipv6_route(source)
                    .map_err(io::Error::other)?;
            }
        }
        let mut sockets = SocketSet::new(Vec::new());
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 32 * 1024]),
            tcp::SocketBuffer::new(vec![0; 8 * 1024]),
        );
        socket.set_nagle_enabled(false);
        socket
            .connect(
                iface.context(),
                (IpAddress::from(target.ip()), target.port()),
                port,
            )
            .map_err(io::Error::other)?;
        let handle = sockets.add(socket);
        Ok(Self {
            device,
            iface,
            sockets,
            handle,
            epoch,
            deadline,
        })
    }

    fn socket(&mut self) -> &mut tcp::Socket<'a> {
        self.sockets.get_mut(self.handle)
    }

    fn clock(&self) -> Clock {
        Clock::from_millis(self.epoch.elapsed().as_millis() as i64)
    }

    fn poll(&mut self) -> io::Result<()> {
        if Instant::now() >= self.deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let now = self.clock();
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        self.device.error.take().map_or(Ok(()), Err)
    }

    fn wait(&mut self) -> io::Result<()> {
        let now = self.clock();
        let interval = self
            .iface
            .poll_delay(now, &self.sockets)
            .map_or(Duration::from_secs(1), |time| {
                Duration::from_millis(time.total_millis())
            })
            .max(Duration::from_millis(1))
            .min(Duration::from_secs(1));
        let next = self.deadline.min(Instant::now() + interval);
        self.device.rx_len = match self.device.tunnel.receive(&mut self.device.rx, next) {
            Ok(len) => len,
            Err(error) if error.kind() == io::ErrorKind::TimedOut => 0,
            Err(error) => return Err(error),
        };
        self.poll()
    }
}

impl Read for Stream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.poll()?;
        loop {
            let socket = self.socket();
            if socket.can_recv() {
                let size = socket.recv_slice(buf).map_err(io::Error::other)?;
                self.poll()?;
                return Ok(size);
            }
            if socket.state() == tcp::State::Closed
                || !socket.may_recv() && socket.state() != tcp::State::SynSent
            {
                return Ok(0);
            }
            self.wait()?;
        }
    }
}

impl Write for Stream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.poll()?;
        loop {
            let socket = self.socket();
            if socket.can_send() {
                let size = socket.send_slice(buf).map_err(io::Error::other)?;
                self.poll()?;
                return Ok(size);
            }
            if socket.state() == tcp::State::Closed
                || !socket.may_send() && socket.state() != tcp::State::SynSent
            {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.wait()?;
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.poll()
    }
}

struct TunnelDevice<'a> {
    tunnel: &'a mut Tunnel,
    rx: [u8; MTU],
    rx_len: usize,
    tx: [u8; MTU],
    error: Option<io::Error>,
}

struct Inbound<'a>(&'a [u8]);

struct Outbound<'a> {
    tunnel: &'a mut Tunnel,
    buffer: &'a mut [u8; MTU],
    error: &'a mut Option<io::Error>,
}

impl RxToken for Inbound<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, read: F) -> R {
        read(self.0)
    }
}

impl TxToken for Outbound<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, write: F) -> R {
        let packet = &mut self.buffer[..len];
        let result = write(packet);
        if let Err(error) = self.tunnel.write(packet) {
            *self.error = Some(error);
        }
        result
    }
}

impl Device for TunnelDevice<'_> {
    type RxToken<'b>
        = Inbound<'b>
    where
        Self: 'b;
    type TxToken<'b>
        = Outbound<'b>
    where
        Self: 'b;

    fn receive(&mut self, _: Clock) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let len = std::mem::take(&mut self.rx_len);
        if len == 0 {
            return None;
        }
        Some((
            Inbound(&self.rx[..len]),
            Outbound {
                tunnel: self.tunnel,
                buffer: &mut self.tx,
                error: &mut self.error,
            },
        ))
    }

    fn transmit(&mut self, _: Clock) -> Option<Self::TxToken<'_>> {
        Some(Outbound {
            tunnel: self.tunnel,
            buffer: &mut self.tx,
            error: &mut self.error,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = MTU;
        caps.max_burst_size = Some(8);
        caps
    }
}
