#![allow(deprecated)] // rustls 0.23.49: R2O сознательно использует ring без пост-квантовых алгоритмов
use super::{ServerName, capsule::varint, check_response, valid_ip};
use crate::MTU;
use bytes::{BufMut as _, Bytes, BytesMut};
use quinn::crypto::rustls::QuicClientConfig;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

const MAX_HEADERS: usize = 8192;
const DATAGRAM_WINDOW: usize = 128 * 1024;
// Управляющий поток: SETTINGS_H3_DATAGRAM и прежний идентификатор 0x276.
const CONTROL: &[u8] = &[0, 4, 5, 0x33, 1, 0x42, 0x76, 1];

pub(super) struct Session {
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    _control: quinn::SendStream,
    _send: quinn::SendStream,
    recv: quinn::RecvStream,
    quarter_stream_id: u8,
}

impl Session {
    pub async fn connect(
        target: SocketAddr,
        tls: &Arc<rustls::ClientConfig>,
        name: ServerName,
    ) -> io::Result<Self> {
        let local = if target.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        };
        let socket = std::net::UdpSocket::bind(local)?;
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            super::set_outer_mark(socket.as_raw_fd(), target)?;
        }
        let mut endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )?;
        let mut transport = quinn::TransportConfig::default();
        transport
            .initial_mtu(1350)
            .keep_alive_interval(Some(Duration::from_secs(20)))
            .max_idle_timeout(Some(
                Duration::from_secs(45)
                    .try_into()
                    .map_err(io::Error::other)?,
            ))
            .stream_receive_window(65536_u32.into())
            .receive_window(262144_u32.into())
            .max_concurrent_uni_streams(4_u32.into())
            .max_concurrent_bidi_streams(0_u32.into())
            .datagram_receive_buffer_size(Some(DATAGRAM_WINDOW))
            .datagram_send_buffer_size(DATAGRAM_WINDOW);
        let crypto = QuicClientConfig::try_from(tls.clone()).map_err(io::Error::other)?;
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        config.transport_config(Arc::new(transport));
        endpoint.set_default_client_config(config);
        let connection = endpoint
            .connect(target, name.as_str())
            .map_err(io::Error::other)?
            .await
            .map_err(io::Error::other)?;
        let mut control = connection.open_uni().await.map_err(io::Error::other)?;
        control.write_all(CONTROL).await.map_err(io::Error::other)?;
        let (mut send, mut recv) = connection.open_bi().await.map_err(io::Error::other)?;
        // Это первый клиентский двунаправленный поток; его Quarter Stream ID занимает один байт.
        let quarter_stream_id = u8::try_from(send.id().index())
            .ok()
            .filter(|id| *id < 64)
            .ok_or_else(|| io::Error::other("некорректный идентификатор CONNECT-IP"))?;
        send.write_all(&connect_request())
            .await
            .map_err(io::Error::other)?;
        let mut response = Vec::new();
        let status = loop {
            let frame = recv
                .read_chunk(1024, true)
                .await
                .map_err(io::Error::other)?
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            if frame.bytes.len() > MAX_HEADERS - response.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "слишком большой ответ CONNECT-IP",
                ));
            }
            response.extend_from_slice(&frame.bytes);
            if let Some(status) = r2o_core::h3::status(&response) {
                break status;
            }
        };
        check_response(status)?;
        Ok(Self {
            endpoint,
            connection,
            _control: control,
            _send: send,
            recv,
            quarter_stream_id,
        })
    }

    pub async fn write(&self, packet: &[u8]) -> io::Result<()> {
        self.check()?;
        let mut datagram = BytesMut::with_capacity(packet.len() + 2);
        datagram.put_u8(self.quarter_stream_id);
        datagram.put_u8(0);
        datagram.put_slice(packet);
        self.connection
            .send_datagram_wait(datagram.freeze())
            .await
            .map_err(io::Error::other)?;
        tokio::task::yield_now().await;
        Ok(())
    }

    pub async fn receive(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            tokio::select! {
                packet = self.connection.read_datagram() => {
                    let packet = packet.map_err(io::Error::other)?;
                    if let Some(packet) = decode_datagram(&packet, self.quarter_stream_id)
                        && packet.len() <= out.len()
                    {
                        out[..packet.len()].copy_from_slice(packet);
                        return Ok(packet.len());
                    }
                }
                data = self.recv.read_chunk(1024, true) => {
                    // Адреса получены из регистрации, а окончание CONNECT закрывает туннель.
                    data.map_err(io::Error::other)?.ok_or(io::ErrorKind::UnexpectedEof)?;
                }
            }
        }
    }

    pub fn check(&self) -> io::Result<()> {
        if let Some(error) = self.connection.close_reason() {
            return Err(io::Error::other(error));
        }
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.endpoint.close(0_u32.into(), b"");
    }
}

fn connect_request() -> Bytes {
    // QPACK без таблицы: CONNECT (15), https (23), имя :authority (0), :path / (1).
    let mut section = BytesMut::with_capacity(96);
    section.put_slice(&[0x00, 0x00, 0xcf, 0xd7, 0x50]);
    let authority = b"cloudflareaccess.com";
    section.put_u8(authority.len() as u8);
    section.put_slice(authority);
    section.put_u8(0xc1);
    literal(&mut section, b":protocol", b"cf-connect-ip");
    literal(&mut section, b"capsule-protocol", b"?1");
    let mut request = BytesMut::with_capacity(section.len() + 3);
    request.put_u8(1);
    request.put_u16(0x4000 | section.len() as u16);
    request.put_slice(&section);
    request.freeze()
}

fn literal(section: &mut BytesMut, name: &[u8], value: &[u8]) {
    // Оба имени помещаются в один байт продолжения 3-битного префикса, значения короче 127 байт.
    section.put_u8(0x27);
    section.put_u8(name.len() as u8 - 7);
    section.put_slice(name);
    section.put_u8(value.len() as u8);
    section.put_slice(value);
}

fn decode_datagram(bytes: &[u8], expected_stream: u8) -> Option<&[u8]> {
    let (stream_id, offset) = varint(bytes)?;
    if stream_id != u64::from(expected_stream) {
        return None;
    }
    let (context, used) = varint(&bytes[offset..])?;
    if context != 0 {
        return None;
    }
    let packet = &bytes[offset + used..];
    (packet.len() <= MTU && valid_ip(packet)).then_some(packet)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::masque::{Account, Protocol, Tunnel};
    use bytes::Buf as _;
    use quinn::crypto::rustls::QuicServerConfig;
    use std::time::Instant;

    #[test]
    fn native_h3_connect_ip_datagram_roundtrip() {
        let server_runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["fixture.local".into()]).unwrap();
        let account = Account::fixture(cert.get_key_pair().public_key_der());
        let provider = rustls::crypto::ring::default_provider();
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.serialize_der().unwrap().into()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.serialize_private_key_der())
                    .into(),
            )
            .unwrap();
        tls.alpn_protocols.push(b"h3".to_vec());
        let crypto = QuicServerConfig::try_from(tls).unwrap();
        let server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let server = {
            let _context = server_runtime.enter();
            quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap()
        };
        let target = server.local_addr().unwrap();
        let server_thread = std::thread::spawn(move || {
            server_runtime.block_on(async move {
                tokio::time::timeout(Duration::from_secs(4), async move {
                    let conn = server.accept().await.unwrap().await.unwrap();
                    let mut control = conn.accept_uni().await.unwrap();
                    let mut settings = [0; CONTROL.len()];
                    control.read_exact(&mut settings).await.unwrap();
                    assert_eq!(&settings, CONTROL);
                    let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                    let mut request = vec![0; connect_request().len()];
                    recv.read_exact(&mut request).await.unwrap();
                    assert!(request.windows(13).any(|window| window == b"cf-connect-ip"));
                    send.write_all(&[0x01, 0x03, 0, 0, 0xd9]).await.unwrap();
                    let datagram = conn.read_datagram().await.unwrap();
                    let mut packet = decode_datagram(&datagram, 0).unwrap().to_vec();
                    assert_eq!(packet[19], 13);
                    packet[19] = 17;
                    let mut reply = BytesMut::from(&[0_u8, 0][..]);
                    reply.put_slice(&packet);
                    conn.send_datagram_wait(reply.freeze()).await.unwrap();
                    assert_eq!(conn.read_datagram().await.unwrap().get_u8(), 0);
                })
                .await
                .unwrap()
            })
        });
        let mut tunnel =
            Tunnel::open(&account, target, Protocol::H3, Some(ServerName::Cloudflare)).unwrap();
        tunnel
            .handshake(Instant::now() + Duration::from_secs(3))
            .unwrap();
        #[cfg(target_os = "linux")]
        {
            tunnel.enable_readiness().unwrap();
            assert!(tunnel.raw_fd().is_some());
        }
        let mut packet = [0; MTU];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(MTU as u16).to_be_bytes());
        packet[19] = 13;
        tunnel.write(&packet).unwrap();
        let mut reply = [0; MTU];
        let count = tunnel
            .receive(&mut reply, Instant::now() + Duration::from_secs(2))
            .unwrap();
        assert_eq!(count, packet.len());
        assert_eq!(reply[19], 17);
        tunnel.write(&packet).unwrap();
        server_thread.join().unwrap();
    }
}
