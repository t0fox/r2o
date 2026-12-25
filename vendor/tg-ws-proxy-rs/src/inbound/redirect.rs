//! Вход REDIRECT для встроенного роутера со своим firewall.

use std::io;
use std::net::SocketAddr;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

use super::{
    ClientReader, ClientWriter, Inbound, Intercepted, Link, MtprotoTransport, Reject, Session,
};
use crate::config::Config;
use crate::crypto::{build_client_ciphers, build_raw_ciphers};
use crate::router::InterceptedRoute;

pub(super) fn bind(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}

pub(super) struct Redirect;

impl Inbound for Redirect {
    const NAME: &'static str = "REDIRECT";

    async fn handshake(
        &self,
        mut stream: TcpStream,
        _: SocketAddr,
        config: &Config,
        _runtime: &crate::runtime::Runtime,
    ) -> Result<Session, Reject> {
        let router = config.router.as_ref().ok_or(Reject::Close)?;
        let destination = router.original_destination(&stream).ok_or(Reject::Close)?;
        let mut header = [0; 64];
        stream
            .read_exact(&mut header)
            .await
            .map_err(|_| Reject::Close)?;
        let (transport, tcp_observer, worker_port) = match router
            .intercepted_route(destination, &mut header)
            .ok_or(Reject::Close)?
        {
            InterceptedRoute::Direct(observer) => {
                (None, Some(observer), crate::router::WorkerPort::Standard)
            }
            InterceptedRoute::Tunnel {
                dc_idx,
                proto,
                worker_port,
                secret,
            } => {
                let (decrypt, encrypt) = match secret {
                    Some(secret) => {
                        build_client_ciphers(header[8..56].try_into().unwrap(), &secret)
                    }
                    None => build_raw_ciphers(&header),
                };
                (
                    Some(MtprotoTransport {
                        dc_idx,
                        proto,
                        obfuscation: Some((decrypt, encrypt)),
                    }),
                    None,
                    worker_port,
                )
            }
        };
        let dc_idx = transport.as_ref().map(|transport| transport.dc_idx);
        let (reader, writer) = stream.into_split();
        Ok(Session {
            reader: ClientReader::new(reader, None),
            writer: ClientWriter::new(writer, false),
            transport,
            intercepted: Some(Box::new(Intercepted {
                destination,
                header: header.to_vec(),
                worker_port,
                dc_idx,
                tcp_observer,
            })),
        })
    }

    fn links(&self, _: SocketAddr, _: &Config) -> Vec<Link> {
        Vec::new()
    }
}
