mod account;
mod capsule;
mod http2;
mod http3;
#[cfg(target_os = "linux")]
mod readiness;
mod tls;

pub(crate) use account::Account;
pub(crate) const MAX_H2_PACKET: usize = 1360;

use crate::{MTU, invalid};
use serde::{Deserialize, Serialize};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Protocol {
    H2,
    H3,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub(crate) enum ServerName {
    #[default]
    #[serde(rename = "consumer-masque.cloudflareclient.com")]
    Consumer,
    #[serde(rename = "www.cloudflare.com")]
    Cloudflare,
}

impl ServerName {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Consumer => "consumer-masque.cloudflareclient.com",
            Self::Cloudflare => "www.cloudflare.com",
        }
    }

    fn alternate(self) -> Self {
        match self {
            Self::Consumer => Self::Cloudflare,
            Self::Cloudflare => Self::Consumer,
        }
    }
}

pub(crate) struct Tunnel {
    endpoint: SocketAddr,
    protocol: Protocol,
    tls: Arc<rustls::ClientConfig>,
    server_name: ServerName,
    session: Option<Session>,
    runtime: Option<tokio::runtime::Runtime>,
    #[cfg(target_os = "linux")]
    worker: Option<readiness::Worker>,
}

enum Session {
    H2(Box<http2::Session>),
    H3(http3::Session),
}

impl Tunnel {
    pub fn open(
        account: &Account,
        endpoint: SocketAddr,
        protocol: Protocol,
        preferred_name: Option<ServerName>,
    ) -> io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let alpn = match protocol {
            Protocol::H2 => b"h2",
            Protocol::H3 => b"h3",
        };
        Ok(Self {
            endpoint,
            protocol,
            tls: Arc::new(tls::client_config(account, alpn)?),
            server_name: preferred_name.unwrap_or_default(),
            session: None,
            runtime: Some(runtime),
            #[cfg(target_os = "linux")]
            worker: None,
        })
    }

    pub fn handshake(&mut self, deadline: Instant) -> io::Result<Duration> {
        let runtime = self.runtime.as_ref().ok_or(io::ErrorKind::AlreadyExists)?;
        self.session.take();
        let (session, latency, name) = runtime.block_on(async {
            // Обе попытки используют ключ сервера из регистрации и общий лимит времени.
            let remaining = time_left(deadline)?;
            let first_budget = (remaining / 2).min(Duration::from_millis(800));
            let first = self.connect(self.server_name, first_budget).await;
            match first {
                Ok((session, elapsed)) => Ok((session, elapsed, self.server_name)),
                Err(error) if retry_server_name(error.kind()) => {
                    let name = self.server_name.alternate();
                    let (session, elapsed) = self
                        .connect(name, time_left(deadline)?)
                        .await
                        .map_err(|alternate| {
                            if error.kind() == io::ErrorKind::TimedOut {
                                alternate
                            } else {
                                error
                            }
                        })?;
                    Ok((session, elapsed, name))
                }
                Err(error) => Err(error),
            }
        })?;
        self.session = Some(session);
        self.server_name = name;
        Ok(latency)
    }

    async fn connect(&self, name: ServerName, budget: Duration) -> io::Result<(Session, Duration)> {
        let start = Instant::now();
        let session = tokio::time::timeout(budget, async {
            Ok::<_, io::Error>(match self.protocol {
                Protocol::H2 => Session::H2(Box::new(
                    http2::Session::connect(self.endpoint, self.tls.clone(), name).await?,
                )),
                Protocol::H3 => {
                    Session::H3(http3::Session::connect(self.endpoint, &self.tls, name).await?)
                }
            })
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
        Ok((session, start.elapsed()))
    }

    pub fn server_name(&self) -> ServerName {
        self.server_name
    }

    #[cfg(target_os = "linux")]
    pub fn enable_readiness(&mut self) -> io::Result<()> {
        if self.worker.is_none() {
            let session = self.session.take().ok_or(io::ErrorKind::NotConnected)?;
            let runtime = self.runtime.take().ok_or(io::ErrorKind::NotConnected)?;
            self.worker = Some(readiness::Worker::spawn(runtime, session)?);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn raw_fd(&self) -> Option<std::os::fd::RawFd> {
        self.worker.as_ref().map(readiness::Worker::raw_fd)
    }

    pub fn write(&mut self, packet: &[u8]) -> io::Result<()> {
        let limit = match self.protocol {
            Protocol::H2 => MAX_H2_PACKET,
            Protocol::H3 => MTU,
        };
        if packet.len() > limit || !valid_ip(packet) {
            return Err(invalid("некорректный IP-пакет для туннеля MASQUE"));
        }
        #[cfg(target_os = "linux")]
        if let Some(worker) = &self.worker {
            return worker.write(packet);
        }
        let session = self.session.as_mut().ok_or(io::ErrorKind::NotConnected)?;
        let runtime = self.runtime.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        let result = runtime.block_on(session.write(packet));
        if result.is_err() {
            // После частично переданной капсулы HTTP/2 повтор повредит границы следующих пакетов.
            self.session.take();
        }
        result
    }

    pub fn receive(&mut self, packet: &mut [u8], deadline: Instant) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        if let Some(worker) = &self.worker {
            return worker.receive(packet, deadline);
        }
        let session = self.session.as_mut().ok_or(io::ErrorKind::NotConnected)?;
        let runtime = self.runtime.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        let time = time_left(deadline)?;
        runtime.block_on(async {
            tokio::time::timeout(time, session.receive(packet))
                .await
                .map_err(|_| io::ErrorKind::TimedOut)?
        })
    }

    #[cfg(target_os = "linux")]
    pub fn tick(&mut self) -> io::Result<()> {
        if let Some(worker) = &self.worker {
            return worker.check();
        }
        let session = self.session.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        let runtime = self.runtime.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        runtime.block_on(tokio::task::yield_now());
        match session {
            Session::H2(session) => session.check(),
            Session::H3(session) => session.check(),
        }
    }
}

fn retry_server_name(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::TimedOut
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::InvalidData
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::Other
    )
}

impl Session {
    async fn write(&mut self, packet: &[u8]) -> io::Result<()> {
        tokio::time::timeout(Duration::from_millis(250), async {
            match self {
                Session::H2(session) => session.write(packet).await,
                Session::H3(session) => session.write(packet).await,
            }
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
    }

    async fn receive(&mut self, packet: &mut [u8]) -> io::Result<usize> {
        match self {
            Session::H2(session) => session.receive(packet).await,
            Session::H3(session) => session.receive(packet).await,
        }
    }
}

fn time_left(deadline: Instant) -> io::Result<Duration> {
    let time = deadline.saturating_duration_since(Instant::now());
    if time.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(time)
}

fn check_response(status: u16) -> io::Result<()> {
    if !(200..300).contains(&status) {
        return Err(io::Error::other(format!(
            "MASQUE CONNECT-IP вернул HTTP {status}"
        )));
    }
    Ok(())
}

fn valid_ip(packet: &[u8]) -> bool {
    match packet.first().map(|value| value >> 4) {
        Some(4) if packet.len() >= 20 => {
            let header_len = usize::from(packet[0] & 15) * 4;
            (20..=packet.len()).contains(&header_len)
                && usize::from(u16::from_be_bytes([packet[2], packet[3]])) == packet.len()
        }
        Some(6) if packet.len() >= 40 => {
            usize::from(u16::from_be_bytes([packet[4], packet[5]])) + 40 == packet.len()
        }
        _ => false,
    }
}

#[cfg(target_os = "linux")]
fn set_outer_mark(fd: std::os::fd::RawFd, _target: SocketAddr) -> io::Result<()> {
    #[cfg(test)]
    if _target.ip().is_loopback() {
        return Ok(());
    }

    let mark = r2o_core::warp::OUTER_MARK;
    // SAFETY: Дескриптор открыт вызывающим кодом, а переменная mark доступна ядру до возврата setsockopt.
    let result = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&mark as *const u32).cast(),
            std::mem::size_of_val(&mark) as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
pub(crate) use capsule::{Decoder as FixtureDecoder, encode_packet as fixture_encode_packet};
