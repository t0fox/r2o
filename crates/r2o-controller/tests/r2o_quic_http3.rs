use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

async fn spawn_quic_drop_proxy(
    upstream: SocketAddr,
    drop_requests: Arc<AtomicBool>,
    drop_replies: Arc<AtomicBool>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut client = None;
        let mut packet = [0; 65_535];
        loop {
            let Ok((length, source)) = socket.recv_from(&mut packet).await else {
                break;
            };
            if source == upstream {
                if !drop_replies.load(Ordering::Acquire) {
                    if let Some(client) = client {
                        let _ = socket.send_to(&packet[..length], client).await;
                    }
                }
            } else {
                client = Some(source);
                if !drop_requests.load(Ordering::Acquire)
                    && socket.send_to(&packet[..length], upstream).await.is_err()
                {
                    break;
                }
            }
        }
    });
    (address, task)
}
use h3_quinn::quinn;
use r2o_controller::fetch::{FetchOptions, r2o_fetch_quic_with_roots_and_budget};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};

use r2o_controller::r2o_quic_http3::{
    r2o_quic_http3_get, r2o_quic_http3_get_with_max_duration, r2o_quic_http3_measure,
};

#[tokio::test]
async fn r2o_http3_соблюдает_оставшийся_срок_задачи() {
    let certificate_params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]);
    let certificate = rcgen::Certificate::from_params(certificate_params).unwrap();
    let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certificate.serialize_private_key_der(),
    ));
    let mut tls =
        ServerConfig::builder_with_provider(std::sync::Arc::new(r2o_controller::ring_provider()))
            .with_safe_default_protocol_versions()
            .expect("rustls: поддерживаемые версии TLS")
            .with_no_client_auth()
            .with_single_cert(vec![certificate_der.clone()], private_key)
            .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let server_endpoint =
        quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server_address = server_endpoint.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let incoming = server_endpoint.accept().await.unwrap();
        let connection = incoming.await.unwrap();
        let mut h3_connection = h3::server::builder()
            .build(h3_quinn::Connection::new(connection))
            .await
            .unwrap();
        let resolver = h3_connection.accept().await.unwrap().unwrap();
        let (_, mut stream) = resolver.resolve_request().await.unwrap();
        stream
            .send_response(
                http::Response::builder()
                    .status(200)
                    .header(http::header::CONTENT_LENGTH, "16")
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        let _ = stream
            .send_data(bytes::Bytes::from_static("проверка".as_bytes()))
            .await;
    });

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(server_address).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate_der).unwrap();
    let started = tokio::time::Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(4),
        r2o_quic_http3_get_with_max_duration(
            socket,
            server_address,
            "localhost",
            "/",
            Duration::from_secs(3),
            roots,
            Duration::from_secs(2),
        ),
    )
    .await
    .expect("HTTP/3-замер превысил общий срок задачи");

    assert!(result.handshake_confirmed, "результат HTTP/3: {result:?}");
    assert_eq!(result.status, 200, "результат HTTP/3: {result:?}");
    assert!(result.error.is_some(), "результат HTTP/3: {result:?}");
    assert!(started.elapsed() < Duration::from_secs(4));
    server.abort();
}

#[tokio::test]
async fn r2o_http3_transport_close_is_not_stall() {
    let certificate_params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]);
    let certificate = rcgen::Certificate::from_params(certificate_params).unwrap();
    let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certificate.serialize_private_key_der(),
    ));
    let mut tls =
        ServerConfig::builder_with_provider(std::sync::Arc::new(r2o_controller::ring_provider()))
            .with_safe_default_protocol_versions()
            .expect("rustls: поддерживаемые версии TLS")
            .with_no_client_auth()
            .with_single_cert(vec![certificate_der.clone()], private_key)
            .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let server_endpoint =
        quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server_address = server_endpoint.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let incoming = server_endpoint.accept().await.unwrap();
        let connection = incoming.await.unwrap();
        let mut h3_connection = h3::server::builder()
            .build::<_, bytes::Bytes>(h3_quinn::Connection::new(connection.clone()))
            .await
            .unwrap();
        let resolver = h3_connection.accept().await.unwrap().unwrap();
        let _ = resolver.resolve_request().await.unwrap();
        connection.close(quinn::VarInt::from_u32(1), b"test transport close");
        tokio::time::sleep(Duration::from_millis(100)).await;
    });

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(server_address).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate_der).unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        r2o_quic_http3_get(
            socket,
            server_address,
            "localhost",
            "/",
            Duration::from_secs(2),
            roots,
        ),
    )
    .await
    .expect("HTTP/3 transport-close test timed out");

    assert!(result.handshake_confirmed, "result: {result:?}");
    assert_eq!(result.status, 0, "result: {result:?}");
    assert!(result.error.is_some(), "result: {result:?}");
    assert!(!result.r2o_quic_stalled, "result: {result:?}");
    assert_eq!(
        format!(
            "{:?}",
            r2o_controller::quic_replay::r2o_quic_trial_data_verdict(&result)
        ),
        "NotRun"
    );
    server.abort();
}

async fn spawn_quic_udp_reply_drop_fixture() -> (
    SocketAddr,
    CertificateDer<'static>,
    Arc<AtomicBool>,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let certificate_params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]);
    let certificate = rcgen::Certificate::from_params(certificate_params).unwrap();
    let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certificate.serialize_private_key_der(),
    ));
    let mut tls =
        ServerConfig::builder_with_provider(std::sync::Arc::new(r2o_controller::ring_provider()))
            .with_safe_default_protocol_versions()
            .expect("rustls: поддерживаемые версии TLS")
            .with_no_client_auth()
            .with_single_cert(vec![certificate_der.clone()], private_key)
            .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let server_endpoint =
        quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server_address = server_endpoint.local_addr().unwrap();
    let drop_replies = Arc::new(AtomicBool::new(false));
    let server_drop_replies = Arc::clone(&drop_replies);
    let (shutdown_sender, shutdown_receiver) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let incoming = server_endpoint.accept().await.unwrap();
        let connection = incoming.await.unwrap();
        let mut h3_connection = h3::server::builder()
            .build::<_, bytes::Bytes>(h3_quinn::Connection::new(connection))
            .await
            .unwrap();
        let resolver = h3_connection.accept().await.unwrap().unwrap();
        let (_, mut stream) = resolver.resolve_request().await.unwrap();
        stream
            .send_response(
                http::Response::builder()
                    .status(200)
                    .header(http::header::CONTENT_LENGTH, "16")
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        server_drop_replies.store(true, Ordering::Release);
        let _ = shutdown_receiver.await;
    });
    (
        server_address,
        certificate_der,
        drop_replies,
        shutdown_sender,
        server,
    )
}

#[tokio::test]
#[ignore = "длительная проверка остановки ответа UDP"]
async fn r2o_http3_udp_reply_drop_is_a_stall() {
    let (rust_server_address, certificate_der, rust_drop_replies, rust_shutdown, rust_server) =
        spawn_quic_udp_reply_drop_fixture().await;
    let (rust_proxy_address, rust_proxy) = spawn_quic_drop_proxy(
        rust_server_address,
        Arc::new(AtomicBool::new(false)),
        Arc::clone(&rust_drop_replies),
    )
    .await;
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(rust_proxy_address).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate_der).unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(8),
        r2o_quic_http3_get_with_max_duration(
            socket,
            rust_proxy_address,
            "localhost",
            "/",
            Duration::from_secs(1),
            roots,
            Duration::from_secs(6),
        ),
    )
    .await
    .expect("HTTP/3 UDP-drop test timed out");

    assert!(result.handshake_confirmed, "R2O result: {result:?}");
    assert_eq!(result.status, 200, "R2O result: {result:?}");
    assert!(result.r2o_quic_stalled, "R2O result: {result:?}");
    assert!(!result.r2o_quic_one_way, "R2O result: {result:?}");
    assert!(result.r2o_ping_probes >= 2, "R2O result: {result:?}");
    let verdict = r2o_controller::quic_replay::r2o_quic_trial_data_verdict(&result);
    assert_eq!(format!("{verdict:?}"), "Cut", "R2O={result:?}");
    let _ = rust_shutdown.send(());
    rust_proxy.abort();
    rust_server.abort();
}

#[tokio::test]
async fn r2o_http3_не_проверяет_content_length_вне_правила_r2o() {
    let certificate_params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]);
    let certificate = rcgen::Certificate::from_params(certificate_params).unwrap();
    let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certificate.serialize_private_key_der(),
    ));
    let mut tls =
        ServerConfig::builder_with_provider(std::sync::Arc::new(r2o_controller::ring_provider()))
            .with_safe_default_protocol_versions()
            .expect("rustls: поддерживаемые версии TLS")
            .with_no_client_auth()
            .with_single_cert(vec![certificate_der.clone()], private_key)
            .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let server_endpoint =
        quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server_address = server_endpoint.local_addr().unwrap();
    let (shutdown_sender, shutdown_receiver) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let incoming = server_endpoint.accept().await.unwrap();
        let connection = incoming.await.unwrap();
        let mut h3_connection = h3::server::builder()
            .build(h3_quinn::Connection::new(connection))
            .await
            .unwrap();
        let resolver = h3_connection.accept().await.unwrap().unwrap();
        let (_, mut stream) = resolver.resolve_request().await.unwrap();
        stream
            .send_response(
                http::Response::builder()
                    .status(200)
                    .header(http::header::CONTENT_LENGTH, "100")
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        stream
            .send_data(bytes::Bytes::from_static(b"ok"))
            .await
            .unwrap();
        stream.finish().await.unwrap();
        let _ = shutdown_receiver.await;
    });

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(server_address).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate_der).unwrap();
    let result = r2o_quic_http3_get(
        socket,
        server_address,
        "localhost",
        "/",
        Duration::from_secs(3),
        roots,
    )
    .await;

    assert!(result.handshake_confirmed, "результат HTTP/3: {result:?}");
    assert_eq!(result.status, 200, "результат HTTP/3: {result:?}");
    assert_eq!(result.body_bytes, 2, "результат HTTP/3: {result:?}");
    assert!(result.complete, "результат HTTP/3: {result:?}");
    assert!(result.error.is_none(), "результат HTTP/3: {result:?}");
    let _ = shutdown_sender.send(());
    server.abort();
}

#[tokio::test]
async fn r2o_http3_не_обрезает_ответ_на_16_миб() {
    const BODY_LEN: usize = 16 * 1024 * 1024 + 1;
    let certificate_params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]);
    let certificate = rcgen::Certificate::from_params(certificate_params).unwrap();
    let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certificate.serialize_private_key_der(),
    ));
    let mut tls =
        ServerConfig::builder_with_provider(std::sync::Arc::new(r2o_controller::ring_provider()))
            .with_safe_default_protocol_versions()
            .expect("rustls: поддерживаемые версии TLS")
            .with_no_client_auth()
            .with_single_cert(vec![certificate_der.clone()], private_key)
            .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let server_endpoint =
        quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server_address = server_endpoint.local_addr().unwrap();
    let (shutdown_sender, shutdown_receiver) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let incoming = server_endpoint.accept().await.unwrap();
        let connection = incoming.await.unwrap();
        let mut h3_connection = h3::server::builder()
            .build(h3_quinn::Connection::new(connection))
            .await
            .unwrap();
        let resolver = h3_connection.accept().await.unwrap().unwrap();
        let (_, mut stream) = resolver.resolve_request().await.unwrap();
        stream
            .send_response(
                http::Response::builder()
                    .status(200)
                    .header(http::header::CONTENT_LENGTH, BODY_LEN.to_string())
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        stream
            .send_data(bytes::Bytes::from(vec![b'x'; BODY_LEN]))
            .await
            .unwrap();
        stream.finish().await.unwrap();
        let _ = shutdown_receiver.await;
    });

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(server_address).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate_der).unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(20),
        r2o_quic_http3_get(
            socket,
            server_address,
            "localhost",
            "/",
            Duration::from_secs(10),
            roots,
        ),
    )
    .await
    .expect("HTTP/3-замер превысил срок теста");

    assert!(result.handshake_confirmed, "результат HTTP/3: {result:?}");
    assert_eq!(result.status, 200, "результат HTTP/3: {result:?}");
    assert_eq!(
        result.body_bytes, BODY_LEN as u64,
        "результат HTTP/3: {result:?}"
    );
    assert!(result.complete, "результат HTTP/3: {result:?}");
    assert!(result.error.is_none(), "результат HTTP/3: {result:?}");
    let _ = shutdown_sender.send(());
    server.abort();
}

#[tokio::test]
async fn r2o_http3_учитывает_заголовки_потока_при_росте_бюджета() {
    let certificate_params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]);
    let certificate = rcgen::Certificate::from_params(certificate_params).unwrap();
    let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certificate.serialize_private_key_der(),
    ));
    let mut tls =
        ServerConfig::builder_with_provider(std::sync::Arc::new(r2o_controller::ring_provider()))
            .with_safe_default_protocol_versions()
            .expect("rustls: поддерживаемые версии TLS")
            .with_no_client_auth()
            .with_single_cert(vec![certificate_der.clone()], private_key)
            .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let server_endpoint =
        quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server_address = server_endpoint.local_addr().unwrap();
    let (shutdown_sender, shutdown_receiver) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let incoming = server_endpoint.accept().await.unwrap();
        let connection = incoming.await.unwrap();
        let mut h3_connection = h3::server::builder()
            .build::<_, bytes::Bytes>(h3_quinn::Connection::new(connection))
            .await
            .unwrap();
        for _ in 0..16 {
            let resolver = h3_connection.accept().await.unwrap().unwrap();
            let (_, mut stream) = resolver.resolve_request().await.unwrap();
            stream
                .send_response(http::Response::builder().status(204).body(()).unwrap())
                .await
                .unwrap();
            stream.finish().await.unwrap();
        }
        let _ = shutdown_receiver.await;
    });

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(server_address).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate_der).unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(6),
        r2o_quic_http3_measure(
            socket,
            server_address,
            "localhost",
            "/",
            Duration::from_millis(100),
            roots,
            1,
        ),
    )
    .await
    .expect("HTTP/3-замер превысил срок теста");

    assert!(result.handshake_confirmed, "результат HTTP/3: {result:?}");
    assert_eq!(result.body_bytes, 0, "результат HTTP/3: {result:?}");
    assert!(
        result.app_bytes > 0,
        "HEADERS и framing — байты потока: {result:?}"
    );
    assert!(
        result.budget_passed,
        "заголовки и framing — прогресс потока: {result:?}"
    );
    assert!(
        result.requests >= 2,
        "нужен новый поток после порога: {result:?}"
    );
    let _ = shutdown_sender.send(());
    server.abort();
}

#[tokio::test]
async fn r2o_http3_повторяет_get_до_прохождения_пакетного_бюджета() {
    let mut certificate_params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]);
    certificate_params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap()));
    let certificate = rcgen::Certificate::from_params(certificate_params).unwrap();
    let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certificate.serialize_private_key_der(),
    ));
    let mut tls =
        ServerConfig::builder_with_provider(std::sync::Arc::new(r2o_controller::ring_provider()))
            .with_safe_default_protocol_versions()
            .expect("rustls: поддерживаемые версии TLS")
            .with_no_client_auth()
            .with_single_cert(vec![certificate_der.clone()], private_key)
            .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let server_endpoint =
        quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server_address = server_endpoint.local_addr().unwrap();
    let (shutdown_sender, shutdown_receiver) = tokio::sync::oneshot::channel();
    let mut shutdown_receiver = Some(shutdown_receiver);
    let server = tokio::spawn(async move {
        for connection_index in 0..4 {
            let incoming = server_endpoint.accept().await.unwrap();
            let connection = incoming.await.unwrap();
            let mut h3_connection = h3::server::builder()
                .build(h3_quinn::Connection::new(connection))
                .await
                .unwrap();
            let (request_sender, mut request_receiver) = tokio::sync::mpsc::channel(3);
            tokio::spawn(async move {
                while let Ok(Some(resolver)) = h3_connection.accept().await {
                    let (_, stream) = match resolver.resolve_request().await {
                        Ok(request) => request,
                        Err(_) => break,
                    };
                    if request_sender.send(stream).await.is_err() {
                        break;
                    }
                }
            });
            for _ in 0..3 {
                let mut stream = match request_receiver.recv().await {
                    Some(stream) => stream,
                    _ => break,
                };
                let response = http::Response::builder()
                    .status(200)
                    .header(http::header::CONTENT_LENGTH, "16")
                    .body(())
                    .unwrap();
                stream.send_response(response).await.unwrap();
                if connection_index == 1 {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                stream
                    .send_data(bytes::Bytes::from_static("проверка".as_bytes()))
                    .await
                    .unwrap();
                stream.finish().await.unwrap();
            }
            if connection_index == 3 {
                let _ = shutdown_receiver.take().unwrap().await;
            }
        }
    });

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(server_address).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate_der).unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        r2o_quic_http3_measure(
            socket,
            server_address,
            "localhost",
            "/",
            Duration::from_secs(3),
            roots.clone(),
            1,
        ),
    )
    .await
    .unwrap();

    assert!(result.handshake_confirmed);
    assert_eq!(result.status, 200, "результат HTTP/3: {result:?}");
    assert_eq!(
        result.body_bytes, 16,
        "бюджет может пройти по росту заголовков следующего потока до чтения его DATA: {result:?}"
    );
    assert!(
        result.app_bytes > result.body_bytes,
        "результат HTTP/3: {result:?}"
    );
    assert!((2..=3).contains(&result.requests));
    assert!(result.budget_passed);
    assert!(!result.complete);

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(server_address).unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        r2o_quic_http3_get(
            socket,
            server_address,
            "localhost",
            "/",
            Duration::from_secs(3),
            roots.clone(),
        ),
    )
    .await
    .unwrap();
    assert!(result.handshake_confirmed);
    assert_eq!(result.status, 200, "результат HTTP/3: {result:?}");
    assert_eq!(result.body_bytes, 16);
    assert_eq!(result.requests, 1);
    assert!(result.complete);
    assert!(result.r2o_ping_probes > 0, "результат HTTP/3: {result:?}");
    assert!(result.r2o_ping_acks > 0, "результат HTTP/3: {result:?}");

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(server_address).unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        r2o_quic_http3_get(
            socket,
            server_address,
            "127.0.0.1",
            "/",
            Duration::from_secs(3),
            roots.clone(),
        ),
    )
    .await
    .unwrap();
    assert!(
        result.handshake_confirmed,
        "результат HTTP/3 по IP: {result:?}"
    );
    assert_eq!(result.status, 200, "результат HTTP/3 по IP: {result:?}");
    assert!(result.complete);

    let options = FetchOptions {
        name: "localhost".into(),
        ip: Some(server_address.ip()),
        port: server_address.port(),
        path: "/".into(),
        deadline: Duration::from_secs(3),
        tls12: false,
        wire_len: None,
        mark: None,
    };
    let result = tokio::task::spawn_blocking(move || {
        r2o_fetch_quic_with_roots_and_budget(&options, roots, 1)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(result.data.status, 200, "результат r2o-fetch: {result:?}");
    assert!(result.data.body_bytes >= 16);
    assert!(result.data.requests > 1);
    assert!(result.data.budget_required);
    assert!(result.data.budget_passed);
    assert!(!result.data.complete);
    assert_ne!(result.local_port, 0);

    let _ = shutdown_sender.send(());
    server.abort();
}

#[tokio::test]
async fn r2o_http3_обычный_get_не_принимает_неожиданный_206() {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let certificate_der = CertificateDer::from(certificate.serialize_der().unwrap());
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certificate.serialize_private_key_der(),
    ));
    let mut tls =
        ServerConfig::builder_with_provider(std::sync::Arc::new(r2o_controller::ring_provider()))
            .with_safe_default_protocol_versions()
            .expect("rustls: поддерживаемые версии TLS")
            .with_no_client_auth()
            .with_single_cert(vec![certificate_der.clone()], private_key)
            .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let server_endpoint =
        quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server_address = server_endpoint.local_addr().unwrap();
    let (shutdown_sender, shutdown_receiver) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let incoming = server_endpoint.accept().await.unwrap();
        let connection = incoming.await.unwrap();
        let mut h3_connection = h3::server::builder()
            .build(h3_quinn::Connection::new(connection))
            .await
            .unwrap();
        let resolver = h3_connection.accept().await.unwrap().unwrap();
        let (request, mut stream) = resolver.resolve_request().await.unwrap();
        assert!(request.headers().get(http::header::RANGE).is_none());
        stream
            .send_response(
                http::Response::builder()
                    .status(206)
                    .header(http::header::CONTENT_RANGE, "bytes 0-0/1000000")
                    .header(http::header::CONTENT_LENGTH, "1")
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        stream
            .send_data(bytes::Bytes::from_static(b"a"))
            .await
            .unwrap();
        stream.finish().await.unwrap();
        let _ = shutdown_receiver.await;
    });
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(server_address).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate_der).unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        r2o_quic_http3_get(
            socket,
            server_address,
            "localhost",
            "/",
            Duration::from_secs(3),
            roots,
        ),
    )
    .await
    .expect("HTTP/3-замер превысил срок теста");
    assert!(result.handshake_confirmed, "{result:?}");
    assert_eq!(result.status, 206, "{result:?}");
    assert_eq!(result.body_bytes, 1, "{result:?}");
    assert!(result.complete, "{result:?}");
    assert!(
        !result.partial_content_ok,
        "206 без отправленного Range не подтверждён: {result:?}"
    );
    assert_eq!(
        r2o_controller::quic_replay::r2o_quic_trial_data_verdict(&result),
        r2o_core::quic::R2oQuicDataVerdict::ServerRefused
    );
    let _ = shutdown_sender.send(());
    server.abort();
}

/// Запускается из сетевого стенда с действующим router datapath в apply.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires router, LAN and WAN network namespaces"]
fn r2o_http3_lan() {
    use r2o_core::control::{
        COMMAND_SET_NAME, EVENT_APPLIED, EVENT_HELLO, KEY_LEN, SHAPE_QUIC, decode_ack,
        decode_applied, decode_hello, encode_set_name, read_frame,
    };
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    fn in_namespace<T: Send + 'static>(
        namespace: String,
        task: impl FnOnce() -> T + Send + 'static,
    ) -> std::thread::JoinHandle<T> {
        std::thread::spawn(move || {
            let fd = std::fs::File::open(format!("/run/netns/{namespace}")).unwrap();
            let rc = unsafe { libc::setns(fd.as_raw_fd(), libc::CLONE_NEWNET) };
            assert_eq!(rc, 0, "setns: {}", std::io::Error::last_os_error());
            task()
        })
    }
    fn run<T>(task: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(task)
    }
    let lan = std::env::var("R2O_H3_LAN").unwrap();
    let wan = std::env::var("R2O_H3_WAN").unwrap();
    let address: SocketAddr = std::env::var("R2O_H3_ORIGIN").unwrap().parse().unwrap();
    let expect_applied = std::env::var("R2O_H3_EXPECT_APPLIED").unwrap() == "1";
    let install_plan = std::env::var("R2O_H3_INSTALL_PLAN").as_deref() == Ok("1");
    let status = if std::env::var("R2O_H3_ORIGIN_FAIL").as_deref() == Ok("1") {
        503
    } else {
        200
    };
    let mut control = UnixStream::connect(std::env::var("R2O_H3_CONTROL").unwrap()).unwrap();
    control
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    read_frame(&mut control).expect("приветствие datapath");
    const HOST: &str = "h3-lan.example";
    const BODY: &[u8] = b"HTTP/3 from the isolated WAN origin";
    const PLAN_ID: [u8; 16] = [0x91; 16];
    if install_plan {
        let plan = r2o_controller::plan_text::compile_text(&format!(
            "r2o-plan 1 10\nid {}\nproto udp quic\nquicsplit 1\n",
            "91".repeat(16),
        ))
        .unwrap();
        let family = if address.is_ipv4() { 4 } else { 6 };
        control
            .write_all(&encode_set_name(HOST, SHAPE_QUIC, family, &plan).unwrap())
            .unwrap();
        loop {
            let frame = read_frame(&mut control).expect("ACK плана HTTP/3");
            if let Ok(ack) = decode_ack(&frame)
                && ack.command == COMMAND_SET_NAME
            {
                assert!(ack.ok, "{ack:?}");
                break;
            }
        }
    }
    let certificate =
        rcgen::Certificate::from_params(rcgen::CertificateParams::new(vec![HOST.into()])).unwrap();
    let der = CertificateDer::from(certificate.serialize_der().unwrap());
    let key = PrivatePkcs8KeyDer::from(certificate.serialize_private_key_der());
    let mut roots = RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let (ready, started) = std::sync::mpsc::channel();
    let (done, finished) = tokio::sync::oneshot::channel();
    let origin = in_namespace(wan, move || {
        run(async move {
            let mut tls = ServerConfig::builder_with_provider(std::sync::Arc::new(
                r2o_controller::ring_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("rustls: поддерживаемые версии TLS")
            .with_no_client_auth()
            .with_single_cert(vec![der], PrivateKeyDer::Pkcs8(key))
            .unwrap();
            tls.alpn_protocols = vec![b"h3".to_vec()];
            let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
            let endpoint = quinn::Endpoint::server(
                quinn::ServerConfig::with_crypto(Arc::new(crypto)),
                address,
            )
            .unwrap();
            ready.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(8), async {
                let connection = endpoint.accept().await.unwrap().await.unwrap();
                let mut h3 = h3::server::builder()
                    .build(h3_quinn::Connection::new(connection))
                    .await
                    .unwrap();
                let (request, mut stream) = h3
                    .accept()
                    .await
                    .unwrap()
                    .unwrap()
                    .resolve_request()
                    .await
                    .unwrap();
                assert_eq!(request.uri().authority().unwrap().host(), HOST);
                assert_eq!(request.uri().path(), "/lan");
                stream
                    .send_response(
                        http::Response::builder()
                            .status(status)
                            .header(http::header::CONTENT_LENGTH, BODY.len())
                            .body(())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                stream
                    .send_data(bytes::Bytes::from_static(BODY))
                    .await
                    .unwrap();
                stream.finish().await.unwrap();
                let _ = finished.await;
            })
            .await
            .unwrap();
        })
    });
    started.recv_timeout(Duration::from_secs(3)).unwrap();
    let client = in_namespace(lan, move || {
        run(async move {
            let bind = if address.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let socket = UdpSocket::bind(bind).unwrap();
            socket.connect(address).unwrap();
            let local = socket.local_addr().unwrap();
            let result =
                r2o_quic_http3_get(socket, address, HOST, "/lan", Duration::from_secs(5), roots)
                    .await;
            (local, result)
        })
    });
    let (local, result) = client.join().unwrap();
    let _ = done.send(());
    origin.join().unwrap();
    assert!(result.handshake_confirmed && result.complete, "{result:?}");
    assert_eq!(
        (result.status, result.body_bytes, result.peer_name),
        (status, BODY.len() as u64, 1)
    );
    control
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let mut saw_hello = false;
    let mut saw_applied = false;
    let mut applied_events = Vec::new();
    let mut endpoints =
        [local, address].map(|addr| (r2o_core::addr::Address::new(addr.ip()).bytes(), addr.port()));
    endpoints.sort_unstable();
    let [(low, low_port), (high, high_port)] = endpoints;
    let matches_flow = |key: &[u8; KEY_LEN]| {
        key[0] == if address.is_ipv4() { 4 } else { 6 }
            && key[1..17] == low
            && key[17..33] == high
            && key[33..35] == low_port.to_be_bytes()
            && key[35..37] == high_port.to_be_bytes()
            && key[37] == 17
    };
    while let Ok(frame) = read_frame(&mut control) {
        if frame.kind == EVENT_HELLO {
            let hello = decode_hello(&frame).unwrap();
            if matches_flow(&hello.key)
                && hello.host.as_deref() == Some(HOST.as_bytes())
                && hello.quic_snapshot.is_some()
            {
                saw_hello = true;
            }
        } else if frame.kind == EVENT_APPLIED {
            let applied = decode_applied(&frame).unwrap();
            saw_applied |= matches_flow(&applied.key) && applied.plan_id == PLAN_ID;
            applied_events.push(applied);
        }
        if expect_applied && saw_hello && saw_applied {
            break;
        }
    }
    assert!(
        saw_hello,
        "ClientHello должен наблюдаться на обоих маршрутах"
    );
    assert_eq!(
        saw_applied, expect_applied,
        "APPLIED для {local} → {address}, события {applied_events:?}"
    );
    let application_available = (200..300).contains(&result.status) && result.complete;
    assert_eq!(application_available, status == 200);
    println!(
        "HTTP/3 {address}: {status}, {} байт, QUIC ClientHello={saw_hello}, APPLIED={saw_applied}, LAN application={application_available}",
        BODY.len()
    );
}
