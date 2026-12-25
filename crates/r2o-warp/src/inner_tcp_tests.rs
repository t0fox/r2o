#![allow(deprecated)] // rustls 0.23.49: R2O сознательно использует ring без пост-квантовых алгоритмов
use super::{HOST, Probe, parse_trace, probe_addresses};
use crate::{MTU, Protocol, masque, transport};
use bytes::Bytes;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, RootCertStore, ServerConfig,
    ServerConnection, SignatureScheme,
};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as Clock;
use smoltcp::wire::{HardwareAddress, IpCidr};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[test]
fn https_metadata_exchange_over_authenticated_masque() {
    probe_fixture("192.0.2.45".parse().unwrap(), None);
    probe_fixture("2001:db8:2::45".parse().unwrap(), None);
}

#[test]
fn https_metadata_uses_another_address_if_first_is_unreachable() {
    probe_fixture(
        "192.0.2.45".parse().unwrap(),
        Some("192.0.2.46".parse().unwrap()),
    );
}

#[cfg(target_os = "linux")]
#[test]
fn ipv4_https_does_not_authorize_ipv6_routing() {
    let ipv4 = "192.0.2.45".parse().unwrap();
    let ipv6 = "2001:db8:2::45".parse().unwrap();
    with_probe_fixture(ipv4, [ipv4, ipv6], |probe, tunnel, account| {
        assert!(probe.metadata_ipv4(tunnel, account).is_ok());
        assert!(account.ipv6().is_some());
        assert!(
            probe
                .observed_exit(
                    tunnel,
                    account,
                    true,
                    Instant::now() + Duration::from_millis(150)
                )
                .is_err()
        );
    });
    with_probe_fixture(ipv6, [ipv6], |probe, tunnel, account| {
        assert!(probe.metadata_ipv4(tunnel, account).is_err());
        let exit = probe
            .observed_exit(
                tunnel,
                account,
                true,
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        assert_eq!(exit.country, "FI");
        assert_eq!(exit.ip.to_string(), "2a09:bac0::1");
    });
}

#[test]
fn trace_verifies_public_exit_over_authenticated_tunnel() {
    let target = "192.0.2.45".parse().unwrap();
    with_probe_fixture(target, [target], |probe, tunnel, account| {
        let exit = probe
            .observed_exit(
                tunnel,
                account,
                false,
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        assert_eq!(exit.country, "RU");
        assert_eq!(exit.ip.to_string(), "104.28.15.23");
        assert!(!exit.is_foreign());
    });
}

#[test]
fn trace_keeps_edge_country_out_of_strict_exit_policy() {
    use crate::scan::ExitPolicy;
    let domestic = b"colo=HEL\nloc=RU\nip=104.28.15.23\nwarp=on\n";
    let foreign = b"colo=DME\nloc=FI\nip=104.28.15.23\nwarp=plus\n";
    assert!(parse_trace(foreign, true).is_err());
    let domestic = parse_trace(domestic, false).unwrap();
    let foreign = parse_trace(foreign, false).unwrap();
    assert!(!ExitPolicy::Foreign.accepts(Some(&domestic), Some("DE")));
    assert!(ExitPolicy::Foreign.accepts(Some(&foreign), Some("RU")));
    assert!(!ExitPolicy::Foreign.accepts(None, Some("DE")));
    assert!(ExitPolicy::ForeignEdge.accepts(Some(&domestic), Some("DE")));
    assert!(!ExitPolicy::ForeignEdge.accepts(Some(&foreign), Some("RU")));
    assert!(!ExitPolicy::ForeignEdge.accepts(Some(&foreign), Some("XX")));
    assert!(!ExitPolicy::ForeignEdge.allows_carrier());
    for rejected in [
        "colo=HEL\nloc=FI\nip=104.28.15.23\nwarp=off\n",
        "colo=HEL\nloc=FI\nip=10.16.0.2\nwarp=on\n",
        "colo=HEL\nloc=FI\nip=100.64.5.2\nwarp=on\n",
        "colo=HEL\nloc=XX\nip=104.28.15.23\nwarp=on\n",
        "colo=HEL\nloc=FI\nloc=RU\nip=104.28.15.23\nwarp=on\n",
        "colo=HEL\nloc=FI\nip=104.28.15.23\nxwarp=on\n",
    ] {
        assert!(
            parse_trace(rejected.as_bytes(), false).is_err(),
            "{rejected}"
        );
    }
}

#[test]
fn metadata_keeps_ipv4_after_many_ipv6_addresses_and_dns_policy_replies() {
    let public_v4: SocketAddr = "192.0.2.45:443".parse().unwrap();
    let addresses = (1..=10).map(|id| format!("[2001:db8:2::{id}]:443").parse().unwrap());
    let result = probe_addresses(addresses.chain([
        "0.0.0.0:443".parse().unwrap(),
        "127.0.0.1:443".parse().unwrap(),
        public_v4,
        public_v4,
    ]));
    assert_eq!(
        result,
        [
            public_v4,
            "[2001:db8:2::1]:443".parse().unwrap(),
            "[2001:db8:2::2]:443".parse().unwrap()
        ]
    );
}

fn probe_fixture(target: IpAddr, first: Option<IpAddr>) {
    with_probe_fixture(
        target,
        first.into_iter().chain([target]),
        |probe, tunnel, account| {
            let (_, response) = probe.metadata(tunnel, account).unwrap();
            assert_eq!(response.country, "NL");
            assert_eq!(response.colo.iata, "FRA");
            assert_eq!(response.colo.city, "Frankfurt");
            assert_eq!(response.colo.cca2, "DE");
        },
    );
}

fn with_probe_fixture(
    target: IpAddr,
    addresses: impl IntoIterator<Item = IpAddr>,
    check: impl FnOnce(&Probe, &mut transport::Tunnel, &transport::Account),
) {
    let outer_cert = rcgen::generate_simple_self_signed(vec!["masque.test".into()]).unwrap();
    let account = masque::Account::fixture(outer_cert.get_key_pair().public_key_der());
    let verifier = Arc::new(PinnedClient {
        spki: account.fixture_client_spki(),
        algorithms: provider().signature_verification_algorithms,
    });
    let account = transport::Account::Masque(account);
    let inner_cert = rcgen::generate_simple_self_signed(vec![HOST.into()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots
        .add(inner_cert.serialize_der().unwrap().into())
        .unwrap();
    let tls = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let probe = Probe {
        addresses: addresses
            .into_iter()
            .map(|address| (address, 443).into())
            .collect(),
        tls: Arc::new(tls),
    };
    let (endpoint, worker) = connect_fixture(outer_cert, inner_cert, target, verifier);
    let mut tunnel = transport::Tunnel::open(
        &account,
        endpoint,
        Protocol::MasqueH2,
        None,
        crate::wireguard::DirectPath::Marked,
    )
    .unwrap();
    tunnel
        .handshake(Instant::now() + Duration::from_secs(3))
        .unwrap();
    check(&probe, &mut tunnel, &account);
    drop(tunnel);
    worker.join().unwrap().unwrap();
}

fn connect_fixture(
    outer_cert: rcgen::Certificate,
    inner_cert: rcgen::Certificate,
    target: IpAddr,
    verifier: Arc<PinnedClient>,
) -> (SocketAddr, std::thread::JoinHandle<io::Result<()>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let thread = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async move {
            tokio::time::timeout(Duration::from_secs(7), async {
                let listener = tokio::net::TcpListener::from_std(listener)?;
                let (outer, _) = listener.accept().await?;
                let tls = tokio_rustls::TlsAcceptor::from(server_config(
                    outer_cert,
                    Some(b"h2"),
                    Some(verifier),
                ));
                let outer = tls.accept(outer).await?;
                let mut connection = h2::server::handshake(outer)
                    .await
                    .map_err(io::Error::other)?;
                let (request, mut respond) = connection
                    .accept()
                    .await
                    .ok_or(io::ErrorKind::UnexpectedEof)?
                    .map_err(io::Error::other)?;
                assert_eq!(request.headers()["cf-connect-proto"], "cf-connect-ip");
                let mut send = respond
                    .send_response(http::Response::new(()), false)
                    .map_err(io::Error::other)?;
                let mut receive = request.into_body();
                let _driver = tokio::spawn(async move {
                    let _ = connection.accept().await;
                });
                let mut inner = HttpServer::new(inner_cert, target);
                let mut decode = masque::FixtureDecoder::<MTU>::new();
                let mut packet = [0; MTU];
                while let Some(Ok(mut chunk)) = receive.data().await {
                    receive
                        .flow_control()
                        .release_capacity(chunk.len())
                        .map_err(io::Error::other)?;
                    while let Some(len) = decode.feed(&mut chunk, &mut packet)? {
                        for response in inner.on_packet(&packet[..len])? {
                            send.send_data(masque::fixture_encode_packet(&response), false)
                                .map_err(io::Error::other)?;
                        }
                    }
                }
                if !inner.responded {
                    return Err(io::Error::other("тестовый сервер не получил запрос /meta"));
                }
                Ok(())
            })
            .await
            .map_err(|_| io::ErrorKind::TimedOut)?
        })
    });
    (endpoint, thread)
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn server_config(
    certificate: rcgen::Certificate,
    alpn: Option<&[u8]>,
    verifier: Option<Arc<PinnedClient>>,
) -> Arc<ServerConfig> {
    let cert = certificate.serialize_der().unwrap().into();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.serialize_private_key_der());
    let tls = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap();
    let tls = match verifier {
        Some(verifier) => tls.with_client_cert_verifier(verifier),
        None => tls.with_no_client_auth(),
    };
    let mut tls = tls.with_single_cert(vec![cert], key.into()).unwrap();
    if let Some(alpn) = alpn {
        tls.alpn_protocols.push(alpn.to_vec());
    }
    Arc::new(tls)
}

struct HttpServer {
    device: FixtureDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    handle: SocketHandle,
    epoch: Instant,
    tls: ServerConnection,
    request: Vec<u8>,
    responded: bool,
    ipv6: bool,
}

impl HttpServer {
    fn new(certificate: rcgen::Certificate, target: IpAddr) -> Self {
        let mut device = FixtureDevice::default();
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = 0x7efe_690a;
        let mut iface = Interface::new(config, &mut device, Clock::from_millis(0));
        let prefix = if target.is_ipv4() { 32 } else { 128 };
        iface.update_ip_addrs(|addresses| {
            addresses.push(IpCidr::new(target.into(), prefix)).unwrap();
        });
        match target {
            IpAddr::V4(address) => {
                iface.routes_mut().add_default_ipv4_route(address).unwrap();
            }
            IpAddr::V6(address) => {
                iface.routes_mut().add_default_ipv6_route(address).unwrap();
            }
        }
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 8192]),
            tcp::SocketBuffer::new(vec![0; 8192]),
        );
        socket.set_nagle_enabled(false);
        socket.listen(443).unwrap();
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(socket);
        Self {
            device,
            iface,
            sockets,
            handle,
            epoch: Instant::now(),
            tls: ServerConnection::new(server_config(certificate, None, None)).unwrap(),
            request: Vec::new(),
            responded: false,
            ipv6: target.is_ipv6(),
        }
    }

    fn on_packet(&mut self, packet: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        self.device.incoming = Some(Bytes::copy_from_slice(packet));
        let now = Clock::from_millis(self.epoch.elapsed().as_millis() as i64);
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        let socket = self.sockets.get_mut::<tcp::Socket>(self.handle);
        while socket.can_recv() {
            let count = socket
                .recv(|data| {
                    let mut input: &[u8] = data;
                    match self.tls.read_tls(&mut input) {
                        Ok(count) => (count, Ok(count)),
                        Err(error) => (0, Err(error)),
                    }
                })
                .map_err(io::Error::other)??;
            self.tls.process_new_packets().map_err(io::Error::other)?;
            if count == 0 {
                break;
            }
        }
        let mut bytes = [0; 256];
        while !self.responded {
            match self.tls.reader().read(&mut bytes) {
                Ok(0) => break,
                Ok(count) => self.request.extend_from_slice(&bytes[..count]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
            if self.request.windows(4).any(|window| window == b"\r\n\r\n") {
                let trace = self.request.starts_with(b"GET /cdn-cgi/trace HTTP/1.1\r\n");
                assert!(trace || self.request.starts_with(b"GET /meta HTTP/1.1\r\n"));
                assert!(
                    self.request
                        .windows(HOST.len())
                        .any(|window| window == HOST.as_bytes())
                );
                let body: &[u8] = match (trace, self.ipv6) {
                    (true, false) => b"colo=HEL\nloc=RU\nip=104.28.15.23\nwarp=on\n",
                    (true, true) => b"colo=DME\nloc=FI\nip=2a09:bac0::1\nwarp=on\n",
                    _ => {
                        br#"{"country":"NL","colo":{"iata":"FRA","city":"Frankfurt","cca2":"DE"}}"#
                    }
                };
                let expected_referer = format!("Referer: https://{HOST}");
                let has_referer = std::str::from_utf8(&self.request)
                    .unwrap()
                    .lines()
                    .any(|line| line == expected_referer);
                let mut output = self.tls.writer();
                if has_referer {
                    let part = body.len() / 2;
                    output.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")?;
                    write!(output, "{part:x}\r\n")?;
                    output.write_all(&body[..part])?;
                    write!(output, "\r\n{:x}\r\n", body.len() - part)?;
                    output.write_all(&body[part..])?;
                    output.write_all(b"\r\n0\r\n\r\n")?;
                } else {
                    output.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")?;
                }
                self.tls.send_close_notify();
                self.responded = true;
            }
        }
        while self.tls.wants_write() && socket.can_send() {
            let count = socket
                .send(|mut data| match self.tls.write_tls(&mut data) {
                    Ok(count) => (count, Ok(count)),
                    Err(error) => (0, Err(error)),
                })
                .map_err(io::Error::other)??;
            if count == 0 {
                break;
            }
        }
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        Ok(std::mem::take(&mut self.device.outgoing))
    }
}

#[derive(Default)]
struct FixtureDevice {
    incoming: Option<Bytes>,
    outgoing: Vec<Vec<u8>>,
}

struct Incoming(Bytes);
struct Outgoing<'a>(&'a mut Vec<Vec<u8>>);

impl RxToken for Incoming {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, read: F) -> R {
        read(&self.0)
    }
}

impl TxToken for Outgoing<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, write: F) -> R {
        let mut packet = vec![0; len];
        let result = write(&mut packet);
        self.0.push(packet);
        result
    }
}

impl Device for FixtureDevice {
    type RxToken<'a> = Incoming;
    type TxToken<'a> = Outgoing<'a>;

    fn receive(&mut self, _: Clock) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.incoming
            .take()
            .map(|packet| (Incoming(packet), Outgoing(&mut self.outgoing)))
    }

    fn transmit(&mut self, _: Clock) -> Option<Self::TxToken<'_>> {
        Some(Outgoing(&mut self.outgoing))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = MTU;
        caps
    }
}

#[derive(Debug)]
struct PinnedClient {
    spki: Vec<u8>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for PinnedClient {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let cert = rustls::server::ParsedCertificate::try_from(leaf)?;
        assert_eq!(cert.subject_public_key_info().as_ref(), self.spki);
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, signature, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}
