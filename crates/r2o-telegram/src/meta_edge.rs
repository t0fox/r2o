//! Проверка доступности Meta edge без передачи заблокированного SNI.

use std::fmt;
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConnection, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(5);
const NEUTRAL_SNI: &str = "example.com";

pub const META_HOSTS: &[&str] = &[
    "www.facebook.com",
    "graph.facebook.com",
    "www.messenger.com",
    "edge-chat.facebook.com",
    "www.threads.com",
    "www.threads.net",
    "www.meta.com",
    "auth.meta.com",
    "www.oculus.com",
    "graph.oculus.com",
    "oculus.com",
    "instagram.com",
    "www.instagram.com",
    "graph.instagram.com",
    "api.instagram.com",
    "i.instagram.com",
    "static.cdninstagram.com",
    "scontent.cdninstagram.com",
    "static.xx.fbcdn.net",
    "scontent.xx.fbcdn.net",
    "web.whatsapp.com",
    "www.whatsapp.com",
    "scontent.whatsapp.net",
    "graph.whatsapp.com",
    "v.whatsapp.com",
    "static.whatsapp.net",
    "mmg.whatsapp.net",
    "pps.whatsapp.net",
];

/// Возвращает точное имя HTTPS-сервиса из списка для ручной проверки.
pub fn certificate_name(host: &str) -> Option<&'static str> {
    META_HOSTS
        .iter()
        .copied()
        .find(|&candidate| candidate == host)
}

/// Подключается к IPv4:443 с нейтральным SNI, но проверяет сертификат для `host`.
pub async fn check_meta_edge(
    host: &str,
    address: Ipv4Addr,
    ca_bundle: &Path,
) -> Result<(), String> {
    let verify_name =
        certificate_name(host).ok_or_else(|| "unsupported Meta hostname".to_string())?;
    let peer = SocketAddr::V4(SocketAddrV4::new(address, 443));
    timeout(
        TOTAL_TIMEOUT,
        check_meta_edge_at(verify_name, peer, ca_bundle, None),
    )
    .await
    .map_err(|_| "истёк тайм-аут проверки Meta через TLS".to_string())?
}

pub(crate) struct MetaTls {
    ca_bundle: Option<std::path::PathBuf>,
}

pub(crate) struct MetaEdgeEvidence {
    pub certificate_names: Vec<String>,
    pub http_status: Option<u16>,
}

impl MetaTls {
    pub fn new(ca_bundle: Option<&Path>) -> Result<Self, String> {
        if let Some(path) = ca_bundle {
            root_certs(path)?;
        }
        Ok(Self {
            ca_bundle: ca_bundle.map(Path::to_path_buf),
        })
    }

    pub async fn check(
        &self,
        service: &str,
        peer: SocketAddr,
        plan: Option<&r2o_core::plan::Plan>,
    ) -> Result<MetaEdgeEvidence, String> {
        // На сетях с DPI точный SNI режется, а сертификат можно проверить и
        // с нейтральным SNI, привязав его к точному имени. Нейтральная
        // проверка идёт первой, точный SNI остаётся запасным путём.
        match self
            .check_with(service, peer, NEUTRAL_SNI, Some(service), plan)
            .await
        {
            Ok(evidence) => Ok(evidence),
            Err(neutral) => self
                .check_with(service, peer, service, None, plan)
                .await
                .map_err(|exact| format!("{neutral}; проверка с точным SNI: {exact}")),
        }
    }

    async fn check_with(
        &self,
        host: &str,
        peer: SocketAddr,
        sni: &str,
        bound_name: Option<&str>,
        plan: Option<&r2o_core::plan::Plan>,
    ) -> Result<MetaEdgeEvidence, String> {
        let config = Arc::new(tls_config_optional(self.ca_bundle.as_deref(), bound_name)?);
        let name = ServerName::try_from(sni.to_owned())
            .map_err(|error| format!("недопустимое имя Meta: {error}"))?;
        let (mut tls, mut conn) = split_tls_handshake(config, name, peer, plan).await?;
        let names = conn
            .peer_certificates()
            .and_then(|certs| certs.first())
            .and_then(|cert| {
                let (_, x509) = x509_parser::parse_x509_certificate(cert.as_ref()).ok()?;
                let ext = x509.subject_alternative_name().ok().flatten()?;
                Some(
                    ext.value
                        .general_names
                        .iter()
                        .filter_map(|name| match name {
                            x509_parser::extensions::GeneralName::DNSName(name) => {
                                let name = name.to_ascii_lowercase();
                                r2o_core::meta::product(&name).is_some().then_some(name)
                            }
                            _ => None,
                        })
                        .take(8)
                        .collect::<Vec<_>>(),
                )
            });
        // Проверяется только ответ HTTP. Нативная авторизация и медиасеансы
        // требуют клиента, поэтому рукопожатие остаётся отдельным результатом.
        let request = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        conn.writer()
            .write_all(request.as_bytes())
            .map_err(|error| format!("TLS: {error}"))?;
        let http_status = timeout(Duration::from_millis(800), async {
            while conn.wants_write() {
                let mut pending = Vec::new();
                conn.write_tls(&mut pending).ok()?;
                if pending.is_empty() {
                    break;
                }
                tls.write_all(&pending).await.ok()?;
            }
            let mut buffer = [0u8; 256];
            let mut used = 0;
            let mut wire = [0u8; 4096];
            while used < buffer.len() {
                let plain = conn.reader().read(&mut buffer[used..]).unwrap_or(0);
                used += plain;
                if used > 0 && buffer[..used].contains(&b'\n') {
                    break;
                }
                if used == buffer.len() {
                    break;
                }
                let read = tls.read(&mut wire).await.ok()?;
                if read == 0 {
                    break;
                }
                conn.read_tls(&mut &wire[..read]).ok()?;
                conn.process_new_packets().ok()?;
            }
            let end = memchr::memchr(b'\n', &buffer[..used])?;
            let line = std::str::from_utf8(&buffer[..end]).ok()?.trim_end();
            let (version, status) = line.split_once(' ')?;
            if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
                return None;
            }
            status
                .split_ascii_whitespace()
                .next()?
                .parse::<u16>()
                .ok()
                .filter(|code| (100..=599).contains(code))
        })
        .await
        .ok()
        .flatten();
        Ok(MetaEdgeEvidence {
            certificate_names: names.unwrap_or_default(),
            http_status,
        })
    }

    pub async fn verify(
        &self,
        host: &str,
        ip: IpAddr,
        plan: Option<&r2o_core::plan::Plan>,
    ) -> Result<MetaEdgeEvidence, String> {
        self.check(host, SocketAddr::new(ip, 443), plan).await
    }
}

async fn check_meta_edge_at(
    verify_name: &str,
    peer: SocketAddr,
    ca_bundle: &Path,
    plan: Option<&r2o_core::plan::Plan>,
) -> Result<(), String> {
    let config = Arc::new(tls_config(ca_bundle, verify_name)?);
    let server_name = ServerName::try_from(NEUTRAL_SNI.to_string())
        .map_err(|error| format!("недопустимое нейтральное имя SNI: {error}"))?;
    split_tls_handshake(config, server_name, peer, plan)
        .await
        .map(|_| ())
        .map_err(|error| format!("проверка TLS-сертификата Meta не пройдена: {error}"))
}

async fn split_tls_handshake(
    config: Arc<rustls::ClientConfig>,
    name: ServerName<'static>,
    peer: SocketAddr,
    plan: Option<&r2o_core::plan::Plan>,
) -> Result<(TcpStream, ClientConnection), String> {
    let mut conn = ClientConnection::new(config, name).map_err(|error| format!("TLS: {error}"))?;
    let mut hello = Vec::new();
    conn.write_tls(&mut hello)
        .map_err(|error| format!("TLS: {error}"))?;
    let mut send = match plan.and_then(|plan| stream_plan_segments(plan, &hello)) {
        Some(segments) => segments,
        None => vec![hello.clone()],
    };
    if send.is_empty() {
        send.push(hello.clone());
    }
    let mut stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(peer))
        .await
        .map_err(|_| "TCP: тайм-аут".to_string())?
        .map_err(|error| format!("TCP: {error}"))?;
    stream
        .set_nodelay(true)
        .map_err(|error| format!("TCP: {error}"))?;
    timeout(TOTAL_TIMEOUT - CONNECT_TIMEOUT, async {
        for segment in &send {
            stream
                .write_all(segment)
                .await
                .map_err(|error| format!("TCP: {error}"))?;
        }
        let mut buffer = [0u8; 4096];
        loop {
            while conn.wants_write() {
                let mut pending = Vec::new();
                conn.write_tls(&mut pending)
                    .map_err(|error| format!("TLS: {error}"))?;
                if pending.is_empty() {
                    break;
                }
                stream
                    .write_all(&pending)
                    .await
                    .map_err(|error| format!("TCP: {error}"))?;
            }
            if !conn.is_handshaking() {
                break;
            }
            let read = stream
                .read(&mut buffer)
                .await
                .map_err(|error| format!("TCP: {error}"))?;
            if read == 0 {
                return Err("TLS: соединение закрыто".to_string());
            }
            conn.read_tls(&mut &buffer[..read])
                .map_err(|error| format!("TLS: {error}"))?;
            conn.process_new_packets()
                .map_err(|error| format!("TLS: {error}"))?;
        }
        Ok(())
    })
    .await
    .map_err(|_| "TLS: тайм-аут".to_string())??;
    Ok((stream, conn))
}

/// Превращает план в последовательность TCP-записей, только если он делит
/// исходный ClientHello без подмены байтов. Seqovl, фальшивки и tcpord
/// требуют сырых пакетов с чужими sequence number и через обычный сокет
/// исказили бы рукопожатие.
fn stream_plan_segments(plan: &r2o_core::plan::Plan, hello: &[u8]) -> Option<Vec<Vec<u8>>> {
    let parsed = r2o_core::tls::parse(hello);
    let sni = r2o_core::tls::complete_sni(hello);
    let mut input = r2o_core::plan::PacketInput::new(hello, 0);
    if let Some(sni) = sni {
        input.have_sni = true;
        input.sni_off = sni.start;
        input.sni_len = sni.len();
    }
    input.is_tls13 = parsed.is_tls13;
    input.segment_cap = 1400;
    let actions = plan.apply(&input).ok()?;
    let mut segments = Vec::new();
    let mut expected = 0usize;
    let mut total = 0usize;
    for emission in actions.emits {
        if emission.kind != r2o_core::plan::EmitKind::Payload
            || !emission.prefix.is_empty()
            || emission.poison != 0
            || emission.ttl != 0
            || emission.urgent
            || emission.ipfrag != 0
            || emission.seq as usize != expected
        {
            return None;
        }
        expected = expected.checked_add(emission.bytes.len())?;
        total = total.checked_add(emission.bytes.len())?;
        segments.push(emission.bytes);
    }
    if total != hello.len() {
        return None;
    }
    let mut joined = Vec::with_capacity(hello.len());
    for segment in &segments {
        joined.extend_from_slice(segment);
    }
    (joined == hello).then_some(segments)
}

fn root_certs(ca_bundle: &Path) -> Result<RootCertStore, String> {
    let file = File::open(ca_bundle).map_err(|error| {
        format!(
            "не удалось прочитать набор сертификатов CA {}: {error}",
            ca_bundle.display()
        )
    })?;
    let mut reader = BufReader::new(file);
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<CertificateDer<'static>>, _>>()
        .map_err(|error| {
            format!(
                "не удалось разобрать набор сертификатов CA {}: {error}",
                ca_bundle.display()
            )
        })?;
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(format!(
            "CA bundle {} has no usable certificates",
            ca_bundle.display()
        ));
    }

    Ok(roots)
}

fn tls_config(ca_bundle: &Path, verify_name: &str) -> Result<rustls::ClientConfig, String> {
    tls_config_optional(Some(ca_bundle), Some(verify_name))
}

fn tls_config_optional(
    ca_bundle: Option<&Path>,
    bound_name: Option<&str>,
) -> Result<rustls::ClientConfig, String> {
    let roots = match ca_bundle {
        Some(path) => root_certs(path)?,
        None => RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    };
    let Some(verify_name) = bound_name else {
        return Ok(
            rustls::ClientConfig::builder_with_provider(
                std::sync::Arc::new(crate::ring_provider()),
            )
            .with_safe_default_protocol_versions()
            .expect("rustls: поддерживаемые версии TLS")
            .with_root_certificates(roots)
            .with_no_client_auth(),
        );
    };
    let standard = WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        std::sync::Arc::new(crate::ring_provider()),
    )
    .build()
    .map_err(|error| format!("не удалось создать проверку сертификатов Meta: {error}"))?;
    let expected_name = verify_name.to_owned();
    let verifier = Arc::new(HostBoundVerifier {
        standard,
        expected_name,
    });
    Ok(
        rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(crate::ring_provider()))
            .with_safe_default_protocol_versions()
            .expect("rustls: поддерживаемые версии TLS")
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
    )
}

#[derive(Debug)]
struct HostBoundVerifier {
    standard: Arc<WebPkiServerVerifier>,
    expected_name: String,
}

impl ServerCertVerifier for HostBoundVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _sni_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let expected_name = ServerName::try_from(self.expected_name.clone())
            .map_err(|_| Error::General("недопустимое имя узла в сертификате".to_string()))?;
        self.standard.verify_server_cert(
            end_entity,
            intermediates,
            &expected_name,
            ocsp_response,
            now,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.standard.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.standard.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.standard.supported_verify_schemes()
    }
}

impl fmt::Display for HostBoundVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "certificate bound to {}", self.expected_name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::generate_simple_self_signed;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    fn test_certificate(
        domain: &str,
    ) -> (
        std::path::PathBuf,
        CertificateDer<'static>,
        PrivateKeyDer<'static>,
    ) {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let certificate = generate_simple_self_signed(vec![domain.to_string()]).unwrap();
        let path =
            std::env::temp_dir().join(format!("r2o-meta-edge-{}-{id}.pem", std::process::id()));
        std::fs::write(&path, certificate.serialize_pem().unwrap()).unwrap();
        (
            path,
            CertificateDer::from(certificate.serialize_der().unwrap()),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                certificate.serialize_private_key_der(),
            )),
        )
    }

    #[test]
    fn список_ручных_проверок_содержит_исходное_https_имя() {
        assert_eq!(certificate_name("instagram.com"), Some("instagram.com"));
        assert_eq!(certificate_name("instagram.c10r.instagram.com"), None);
        assert_eq!(certificate_name("example.com"), None);
        assert_eq!(certificate_name("Instagram.com"), None);
    }

    fn compiled_plan(text: &str) -> r2o_core::plan::Plan {
        let bytes = r2o_core::plan_text::compile_text(text).unwrap();
        r2o_core::plan::Plan::parse(&bytes).unwrap()
    }

    #[test]
    fn план_делит_hello_только_без_подмены_байтов() {
        let hello = b"abcdefgh";
        let split = compiled_plan(
            "r2o-plan 1 1\n\
             id 00000000000000000000000000000000\n\
             proto tcp tls\n\
             split payload_start +1\n\
             order forward\n",
        );
        assert_eq!(
            stream_plan_segments(&split, hello).unwrap(),
            vec![b"a".to_vec(), b"bcdefgh".to_vec()]
        );

        let overlay = compiled_plan(
            "r2o-plan 1 5\n\
             id 00000000000000000000000000000000\n\
             proto tcp tls\n\
             wire detect-tcp-v1\n\
             payload-pad64 2 4 15\n\
             seqovl payload=2 poison=0\n\
             order forward\n",
        );
        assert!(stream_plan_segments(&overlay, hello).is_none());
    }

    #[tokio::test]
    async fn successful_tls_without_http_remains_unconfirmed() {
        let _ = crate::ring_provider().install_default();
        let host = "instagram.com";
        let (ca, leaf, key) = test_certificate(host);
        let config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            crate::ring_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("rustls: поддерживаемые версии TLS")
        .with_no_client_auth()
        .with_single_cert(vec![leaf], key)
        .unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = TlsAcceptor::from(Arc::new(config))
                .accept(stream)
                .await
                .unwrap();
            let mut request = [0; 6];
            tls.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"HEAD /");
            // Держим TLS-сессию открытой до HTTP-дедлайна клиента.
            let mut buf = [0; 512];
            while let Ok(1..) = tls.read(&mut buf).await {}
        });
        let result = MetaTls::new(Some(&ca))
            .unwrap()
            .check(host, address, None)
            .await
            .unwrap();
        assert_eq!(result.http_status, None);
        timeout(TOTAL_TIMEOUT, server).await.unwrap().unwrap();
        let _ = std::fs::remove_file(ca);
    }

    #[tokio::test]
    async fn neutral_sni_still_requires_the_requested_certificate_name() {
        let _ = crate::ring_provider().install_default();
        let (ca_path, leaf, key) = test_certificate("instagram.com");
        let server_config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            crate::ring_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("rustls: поддерживаемые версии TLS")
        .with_no_client_auth()
        .with_single_cert(vec![leaf], key)
        .unwrap();

        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = TlsAcceptor::from(Arc::new(server_config));
            let tls = acceptor.accept(stream).await.unwrap();
            tls.get_ref().1.server_name().map(str::to_owned)
        });

        check_meta_edge_at("instagram.com", address, &ca_path, None)
            .await
            .unwrap();
        assert_eq!(server.await.unwrap().as_deref(), Some(NEUTRAL_SNI));
        let _ = std::fs::remove_file(ca_path);
    }

    /// Сервер с захватом SNI из ClientHello до проверки сертификата.
    async fn sni_capture_server(
        server_config: Arc<rustls::ServerConfig>,
        ip: IpAddr,
        attempts: usize,
    ) -> (SocketAddr, tokio::task::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind(SocketAddr::new(ip, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut names = Vec::new();
            for _ in 0..attempts {
                let (stream, _) = timeout(TOTAL_TIMEOUT, listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let start = tokio_rustls::LazyConfigAcceptor::new(
                    rustls::server::Acceptor::default(),
                    stream,
                )
                .await
                .unwrap();
                names.extend(start.client_hello().server_name().map(str::to_owned));
                let _ = start.into_stream(Arc::clone(&server_config)).await;
            }
            names
        });
        (address, handle)
    }

    #[tokio::test]
    async fn ipv4_и_ipv6_проверяют_сертификат_исходного_сервиса() {
        let _ = crate::ring_provider().install_default();
        let (ca, leaf, key) = test_certificate("www.threads.com");
        let config = Arc::new(
            rustls::ServerConfig::builder_with_provider(
                std::sync::Arc::new(crate::ring_provider()),
            )
            .with_safe_default_protocol_versions()
            .expect("rustls: поддерживаемые версии TLS")
            .with_no_client_auth()
            .with_single_cert(vec![leaf], key)
            .unwrap(),
        );
        let client = MetaTls::new(Some(&ca)).unwrap();
        for ip in [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()] {
            let (endpoint, sni) = sni_capture_server(config.clone(), ip, 1).await;
            client
                .check("www.threads.com", endpoint, None)
                .await
                .unwrap();
            assert_eq!(sni.await.unwrap(), [NEUTRAL_SNI]);

            // Доверенный сертификат покрывает другое имя, поэтому оба прохода
            // должны отвергнуть его для исходного HTTPS-сервиса.
            let (endpoint, sni) = sni_capture_server(config.clone(), ip, 2).await;
            let error = client
                .check("www.threads.net", endpoint, None)
                .await
                .err()
                .unwrap();
            assert!(error.contains("certificate not valid for name"), "{error}");
            assert_eq!(sni.await.unwrap(), [NEUTRAL_SNI, "www.threads.net"]);
        }
        std::fs::remove_file(ca).unwrap();
    }

    #[tokio::test]
    async fn wrong_certificate_name_is_rejected_even_with_valid_ca() {
        let _ = crate::ring_provider().install_default();
        let (ca_path, leaf, key) = test_certificate("example.com");
        let server_config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            crate::ring_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("rustls: поддерживаемые версии TLS")
        .with_no_client_auth()
        .with_single_cert(vec![leaf], key)
        .unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = TlsAcceptor::from(Arc::new(server_config));
            let _ = acceptor.accept(stream).await;
        });

        assert!(
            check_meta_edge_at("instagram.com", address, &ca_path, None)
                .await
                .is_err()
        );
        let _ = server.await;
        let _ = std::fs::remove_file(ca_path);
    }
}
