//! Проверка доступности Meta edge без передачи заблокированного SNI.

use std::fmt;
use std::fs::File;
use std::io::BufReader;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error, RootCertStore, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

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
    "instagram.c10r.instagram.com",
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

/// Возвращает имя, которому должен соответствовать сертификат.
/// `instagram.c10r.instagram.com` — единственный alias с отдельным именем.
pub fn certificate_name(host: &str) -> Option<&'static str> {
    META_HOSTS.iter().find(|&&candidate| candidate == host)?;
    Some(if host == "instagram.c10r.instagram.com" {
        "instagram.com"
    } else {
        META_HOSTS
            .iter()
            .copied()
            .find(|&candidate| candidate == host)?
    })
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
        check_meta_edge_at(verify_name, peer, ca_bundle),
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

    pub async fn check(&self, host: &str, peer: SocketAddr) -> Result<MetaEdgeEvidence, String> {
        // Точный SNI может вырезать ТСПУ, хотя адрес и сертификат исправны.
        // Поэтому после обычной проверки повторяем рукопожатие с нейтральным
        // SNI, а сертификат по-прежнему привязываем к точному имени.
        match self.check_with(host, peer, host, None).await {
            Ok(evidence) => Ok(evidence),
            Err(exact) => self
                .check_with(host, peer, NEUTRAL_SNI, Some(host))
                .await
                .map_err(|neutral| {
                    format!("{exact}; резервная проверка с нейтральным SNI: {neutral}")
                }),
        }
    }

    async fn check_with(
        &self,
        host: &str,
        peer: SocketAddr,
        sni: &str,
        bound_name: Option<&str>,
    ) -> Result<MetaEdgeEvidence, String> {
        let config = tls_config_optional(self.ca_bundle.as_deref(), bound_name)?;
        let name = ServerName::try_from(sni.to_owned())
            .map_err(|error| format!("недопустимое имя Meta: {error}"))?;
        let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(peer))
            .await
            .map_err(|_| "TCP: тайм-аут".to_string())?
            .map_err(|error| format!("TCP: {error}"))?;
        stream
            .set_nodelay(true)
            .map_err(|error| format!("TCP: {error}"))?;
        let mut tls = timeout(
            TOTAL_TIMEOUT - CONNECT_TIMEOUT,
            TlsConnector::from(Arc::new(config)).connect(name, stream),
        )
        .await
        .map_err(|_| "TLS: тайм-аут".to_string())?
        .map_err(|error| format!("TLS: {error}"))?;
        let names = tls
            .get_ref()
            .1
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
                                r2k_core::meta::product(&name).is_some().then_some(name)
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
        let http_status = timeout(Duration::from_millis(800), async {
            tls.write_all(request.as_bytes()).await.ok()?;
            let mut buffer = [0u8; 256];
            let mut used = 0;
            while used < buffer.len() {
                let n = tls.read(&mut buffer[used..]).await.ok()?;
                if n == 0 {
                    break;
                }
                used += n;
                if let Some(end) = buffer[..used].iter().position(|&byte| byte == b'\n') {
                    let line = std::str::from_utf8(&buffer[..end]).ok()?.trim_end();
                    let (version, status) = line.split_once(' ')?;
                    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
                        return None;
                    }
                    return status
                        .split_ascii_whitespace()
                        .next()?
                        .parse::<u16>()
                        .ok()
                        .filter(|code| (100..=599).contains(code));
                }
            }
            None
        })
        .await
        .ok()
        .flatten();
        Ok(MetaEdgeEvidence {
            certificate_names: names.unwrap_or_default(),
            http_status,
        })
    }

    pub async fn verify(&self, host: &str, ip: IpAddr) -> Result<MetaEdgeEvidence, String> {
        self.check(host, SocketAddr::new(ip, 443)).await
    }
}

async fn check_meta_edge_at(
    verify_name: &str,
    peer: SocketAddr,
    ca_bundle: &Path,
) -> Result<(), String> {
    let tls_config = tls_config(ca_bundle, verify_name)?;
    let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(peer))
        .await
        .map_err(|_| "истёк тайм-аут подключения TCP к Meta".to_string())?
        .map_err(|error| format!("не удалось подключиться к Meta по TCP: {error}"))?;
    stream
        .set_nodelay(true)
        .map_err(|error| format!("не удалось настроить TCP для Meta: {error}"))?;

    let connector = TlsConnector::from(Arc::new(tls_config));
    let server_name = ServerName::try_from(NEUTRAL_SNI.to_string())
        .map_err(|error| format!("недопустимое нейтральное имя SNI: {error}"))?;
    timeout(TOTAL_TIMEOUT, connector.connect(server_name, stream))
        .await
        .map_err(|_| "истёк тайм-аут рукопожатия TLS с Meta".to_string())?
        .map(|_| ())
        .map_err(|error| format!("проверка TLS-сертификата Meta не пройдена: {error}"))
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
        return Ok(rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth());
    };
    let standard = WebPkiServerVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|error| format!("не удалось создать проверку сертификатов Meta: {error}"))?;
    let expected_name = verify_name.to_owned();
    let verifier = Arc::new(HostBoundVerifier {
        standard,
        expected_name,
    });
    Ok(rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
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
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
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
    fn allowlist_maps_the_c10r_alias_to_instagram_certificate_name() {
        assert_eq!(certificate_name("instagram.com"), Some("instagram.com"));
        assert_eq!(
            certificate_name("instagram.c10r.instagram.com"),
            Some("instagram.com")
        );
        assert_eq!(certificate_name("example.com"), None);
        assert_eq!(certificate_name("Instagram.com"), None);
    }

    #[tokio::test]
    async fn neutral_sni_still_requires_the_requested_certificate_name() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (ca_path, leaf, key) = test_certificate("instagram.com");
        let server_config = rustls::ServerConfig::builder()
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

        check_meta_edge_at("instagram.com", address, &ca_path)
            .await
            .unwrap();
        assert_eq!(server.await.unwrap().as_deref(), Some(NEUTRAL_SNI));
        let _ = std::fs::remove_file(ca_path);
    }

    /// Сервер с захватом SNI из ClientHello до проверки сертификата.
    async fn sni_capture_server(
        server_config: Arc<rustls::ServerConfig>,
    ) -> (SocketAddr, tokio::task::JoinHandle<Option<String>>) {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.ok()?;
            let acceptor =
                tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream);
            tokio::pin!(acceptor);
            let start = acceptor.as_mut().await.ok()?;
            let sni = start.client_hello().server_name().map(str::to_owned);
            // Для неверного имени/CA клиент прерывает рукопожатие; сервер
            // должен лишь зафиксировать SNI и не зависнуть.
            let _ = start.into_stream(server_config).await;
            sni
        });
        (address, handle)
    }

    #[tokio::test]
    async fn protection_sends_exact_sni_and_rejects_sibling_certificate() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (ca, leaf, key) = test_certificate("www.threads.com");
        let config = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![leaf], key)
                .unwrap(),
        );
        let client = MetaTls::new(Some(&ca)).unwrap();
        let (endpoint, sni) = sni_capture_server(config.clone()).await;
        client.check("www.threads.com", endpoint).await.unwrap();
        assert_eq!(sni.await.unwrap().as_deref(), Some("www.threads.com"));
        let (endpoint, sni) = sni_capture_server(config).await;
        assert!(client.check("www.threads.net", endpoint).await.is_err());
        assert_eq!(sni.await.unwrap().as_deref(), Some("www.threads.net"));
        std::fs::remove_file(ca).unwrap();
    }

    #[tokio::test]
    #[ignore = "run through scripts/test-telegram-tls-sni-differential.sh"]
    async fn d2o_tls_sni_and_hostname_verification_matches_c_trace() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert_path = std::env::var("R2O_TG_TLS_CERT").expect("cert path");
        let key_path = std::env::var("R2O_TG_TLS_KEY").expect("key path");
        let good_ca = std::env::var("R2O_TG_TLS_GOOD_CA").expect("good CA");
        let other_ca = std::env::var("R2O_TG_TLS_OTHER_CA").expect("other CA");
        let c_trace =
            std::fs::read_to_string(std::env::var("R2O_TG_TLS_C_TRACE").expect("C trace")).unwrap();

        let certs = rustls_pemfile::certs(&mut std::io::BufReader::new(
            std::fs::File::open(&cert_path).unwrap(),
        ))
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
        let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(
            std::fs::File::open(&key_path).unwrap(),
        ))
        .unwrap()
        .expect("private key");
        let server_config = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap(),
        );

        let mut trace = String::new();
        for (name, verify_name, ca) in [
            ("valid", "instagram.com", good_ca.as_str()),
            ("wrong-name", "api.instagram.com", good_ca.as_str()),
            ("untrusted", "instagram.com", other_ca.as_str()),
        ] {
            let (address, server) = sni_capture_server(Arc::clone(&server_config)).await;
            let result = check_meta_edge_at(verify_name, address, Path::new(ca)).await;
            let sni = tokio::time::timeout(Duration::from_secs(5), server)
                .await
                .ok()
                .and_then(Result::ok)
                .flatten()
                .unwrap_or_default();
            trace.push_str(&format!(
                "{name} ok={} sni={sni}\n",
                u8::from(result.is_ok())
            ));
        }
        assert_eq!(trace, c_trace);
    }

    #[tokio::test]
    async fn wrong_certificate_name_is_rejected_even_with_valid_ca() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (ca_path, leaf, key) = test_certificate("example.com");
        let server_config = rustls::ServerConfig::builder()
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
            check_meta_edge_at("instagram.com", address, &ca_path)
                .await
                .is_err()
        );
        let _ = server.await;
        let _ = std::fs::remove_file(ca_path);
    }
}
