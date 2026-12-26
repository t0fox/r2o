use super::*;
use crate::outbound::OutboundConnector;
use grammers_tl_types::Serializable;
use tokio::net::TcpListener;

/// Короткий предел заголовков для проверки тайм-аута без ожидания минуты.
const TEST_HEADERS_TIMEOUT: Duration = Duration::from_millis(200);

fn response_for(request: &[u8]) -> Bytes {
    let nonce = request[24..40].try_into().unwrap();
    let packet = grammers_tl_types::enums::ResPq::Pq(grammers_tl_types::types::ResPq {
        nonce,
        server_nonce: [1; 16],
        pq: vec![0x11, 0x22],
        server_public_key_fingerprints: vec![1],
    })
    .to_bytes();
    let mut bytes = vec![0; 8];
    bytes.extend_from_slice(&1_i64.to_le_bytes());
    bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&packet);
    Bytes::from(bytes)
}

#[tokio::test]
async fn media_post_по_tls_h2_проверяет_nonce_ошибку_http_и_параллельную_загрузку() {
    const MEDIA_BLOCK: usize = 64 * 1024;
    let ready_to_send = Arc::new(tokio::sync::Barrier::new(MAX_REQUESTS));
    let provider = Arc::new(crate::ring_provider());
    let cert = rcgen::generate_simple_self_signed(vec!["zone.example".into()]).unwrap();
    let der = rustls_pki_types::CertificateDer::from(cert.serialize_der().unwrap());
    let key = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.serialize_private_key_der());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let mut server_config = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key.into())
        .unwrap();
    server_config.alpn_protocols = vec![b"h2".to_vec()];
    let mut client_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"h2".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(server_config))
            .accept(tcp)
            .await
            .unwrap();
        assert_eq!(tls.get_ref().1.server_name(), Some("zone.example"));
        let mut conn = h2::server::handshake(tls).await.unwrap();
        let mut number = 0;
        while let Some(request) = conn.accept().await {
            let (request, mut reply) = request.unwrap();
            assert_eq!(request.method(), http::Method::POST);
            assert_eq!(request.uri().path(), "/api");
            assert_eq!(request.uri().authority().unwrap(), "kws4.zone.example");
            number += 1;
            let ready_to_send = Arc::clone(&ready_to_send);
            tokio::spawn(async move {
                let mut body = request.into_body();
                let mut data = Vec::new();
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.unwrap();
                    body.flow_control().release_capacity(chunk.len()).unwrap();
                    data.extend_from_slice(&chunk);
                }
                if number == 1 {
                    let response = response_for(&data);
                    let head = http::Response::builder()
                        .header("content-length", response.len())
                        .body(())
                        .unwrap();
                    let mut stream = reply.send_response(head, false).unwrap();
                    stream.send_data(response, true).unwrap();
                } else if number == 2 {
                    let head = http::Response::builder().status(503).body(()).unwrap();
                    reply.send_response(head, true).unwrap();
                } else if data == [0x54; 40] {
                    let head = http::Response::builder().status(404).body(()).unwrap();
                    reply.send_response(head, true).unwrap();
                } else if data == [0x51; 40] {
                    tokio::time::sleep(TEST_HEADERS_TIMEOUT * 4).await;
                    drop(reply);
                } else if data == [0x52; 40] || data == [0x53; 40] {
                    let mut stream = reply.send_response(http::Response::new(()), false).unwrap();
                    stream.send_data(Bytes::from_static(b"abc"), false).unwrap();
                    if data == [0x53; 40] {
                        let gap = RESPONSE_IDLE_TIMEOUT / 2 + Duration::from_millis(100);
                        tokio::time::sleep(gap).await;
                        stream.send_data(Bytes::from_static(b"def"), false).unwrap();
                        tokio::time::sleep(gap).await;
                        stream.send_data(Bytes::from_static(b"ghi"), true).unwrap();
                    } else {
                        tokio::time::sleep(RESPONSE_IDLE_TIMEOUT * 2).await;
                        drop(stream);
                    }
                } else {
                    let head = http::Response::builder()
                        .header("content-length", MEDIA_BLOCK)
                        .body(())
                        .unwrap();
                    let mut stream = reply.send_response(head, false).unwrap();
                    stream.reserve_capacity(MEDIA_BLOCK);
                    poll_fn(|cx| stream.poll_capacity(cx))
                        .await
                        .unwrap()
                        .unwrap();
                    assert!(
                        stream.capacity() >= MEDIA_BLOCK,
                        "окно {} меньше блока медиа {MEDIA_BLOCK}",
                        stream.capacity()
                    );
                    // Ни один запрос не отправляет DATA, пока все параллельные запросы не получили кредит.
                    ready_to_send.wait().await;
                    stream
                        .send_data(Bytes::from(vec![0xa5; MEDIA_BLOCK]), true)
                        .unwrap();
                }
            });
        }
    });
    let budget = Arc::new(MemoryBudget::new(WINDOW * 2 + MEDIA_BLOCK * MAX_REQUESTS));
    let buffers = Some(Arc::clone(&budget));
    let permit = CONNECTIONS.try_acquire().unwrap();
    let window = reserve_media_window(&buffers).unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (client, _) = open(
        tcp,
        "kws4.zone.example",
        "zone.example",
        tokio::time::Instant::now() + SETUP_TIMEOUT,
        buffers,
        permit,
        window,
        crate::tls_split::TlsSplitMode::Auto,
        Arc::new(client_config),
    )
    .await
    .unwrap();
    assert_eq!(budget.used(), WINDOW * 2);
    let result = tokio::time::timeout(
        SETUP_TIMEOUT,
        client.post(Bytes::from_static(&[0; 40]), 1024),
    )
    .await
    .unwrap();
    assert_eq!(result.err().unwrap().http_status, Some(503));
    let missing = client
        .post(Bytes::from_static(&[0x54; 40]), 1024)
        .await
        .err()
        .unwrap();
    assert_eq!(missing.http_status, Some(404));
    assert!(missing.is_upstream_failure());
    let packet = Bytes::from_static(&[0; 40]);
    let replies = tokio::time::timeout(
        SETUP_TIMEOUT,
        futures_util::future::try_join_all(
            (0..MAX_REQUESTS).map(|_| client.post(packet.clone(), MEDIA_BLOCK)),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(budget.used(), WINDOW * 2 + MEDIA_BLOCK * MAX_REQUESTS);
    for reply in replies {
        assert_eq!(reply.bytes, vec![0xa5; MEDIA_BLOCK]);
    }
    let (headers, body, advancing) = tokio::time::timeout(RESPONSE_IDLE_TIMEOUT * 2, async {
        TEST_RESPONSE_HEADERS_TIMEOUT
            .scope(TEST_HEADERS_TIMEOUT, async {
                tokio::join!(
                    client.post(Bytes::from_static(&[0x51; 40]), 1024),
                    client.post(Bytes::from_static(&[0x52; 40]), 1024),
                    client.post(Bytes::from_static(&[0x53; 40]), 1024),
                )
            })
            .await
    })
    .await
    .unwrap();
    assert_eq!(
        headers.err().unwrap().reason,
        "тайм-аут заголовков POST /api"
    );
    assert_eq!(
        body.err().unwrap().reason,
        "тайм-аут передачи тела POST /api"
    );
    assert_eq!(advancing.unwrap().bytes, b"abcdefghi");
    assert_eq!(budget.used(), WINDOW * 2);
    drop(client);
    tokio::time::timeout(SETUP_TIMEOUT, async {
        while budget.used() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("отменённый HTTP/2 driver должен освободить память и сокет");
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn h2_после_сбоя_разрешает_одну_живую_проверку_и_наращивает_паузу() {
    let zone = "h2-recovery.example";
    let mut first = LiveRoute::admit(5).unwrap();
    assert!(LiveRoute::admit(5).is_none());
    assert!(LiveRoute::admit(3).is_some());

    first.failed(zone);
    assert!(cooling(5, zone));
    clear_cooldown(5, zone);
    first.confirmed();
    tokio::time::advance(Duration::from_secs(10)).await;
    assert!(LiveRoute::admit(5).is_none());

    tokio::time::advance(WS_FALLBACK_DELAY - Duration::from_secs(10)).await;
    let second = LiveRoute::admit(5).unwrap();
    assert!(LiveRoute::admit(5).is_none());
    second.failed(zone);
    tokio::time::advance(WS_FALLBACK_DELAY).await;
    assert!(LiveRoute::admit(5).is_none());

    tokio::time::advance(WS_FALLBACK_DELAY).await;
    let mut recovered = LiveRoute::admit(5).unwrap();
    assert!(LiveRoute::admit(5).is_none());
    recovered.confirmed();
    let concurrent = LiveRoute::admit(5).unwrap();
    second.failed(zone);
    assert!(LiveRoute::admit(5).is_some());

    concurrent.failed(zone);
    assert!(LiveRoute::admit(5).is_none());
    tokio::time::advance(WS_FALLBACK_DELAY).await;
    assert!(LiveRoute::admit(5).is_some());
    clear_cooldown(5, zone);
}

#[tokio::test(start_paused = true)]
async fn h2_отключение_клиента_не_оставляет_постоянную_паузу() {
    let cancelled = LiveRoute::admit(4).unwrap();
    drop(cancelled);
    assert!(LiveRoute::admit(4).is_none());
    tokio::time::advance(CANCELLED_TRIAL_DELAY).await;
    let idle = LiveRoute::admit(4).unwrap();
    assert!(LiveRoute::admit(4).is_none());
    tokio::time::advance(TRIAL_LEASE).await;
    let current = LiveRoute::admit(4).unwrap();
    drop(idle);
    tokio::time::advance(CANCELLED_TRIAL_DELAY).await;
    assert!(LiveRoute::admit(4).is_none());
    drop(current);
}

#[test]
fn media_выбирает_малое_окно_при_нехватке_памяти() {
    let budget = Arc::new(MemoryBudget::new(SMALL_WINDOW * 2));
    let buffers = Some(Arc::clone(&budget));
    let (window, reservation) = reserve_media_window(&buffers).unwrap();
    assert_eq!(window, SMALL_WINDOW);
    assert_eq!(budget.used(), SMALL_WINDOW * 2);
    assert!(reserve_media_window(&buffers).is_err());
    drop(reservation);
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn читает_и_восстанавливает_кадрирование_media() {
    for proto in [
        ProtoTag::Abridged,
        ProtoTag::Intermediate,
        ProtoTag::PaddedIntermediate,
    ] {
        let key = [0x55; 32];
        let iv = [0x23; 16];
        let mut body = vec![0x55; 600];
        let mut input = response_header(body.len(), proto);
        input.append(&mut body);
        crate::crypto::make_cipher(&key, &iv).apply_keystream(&mut input);
        let mut cipher = crate::crypto::make_cipher(&key, &iv);
        let budget = Arc::new(MemoryBudget::new(1024));
        let (payload, memory) = read_packet(
            &mut input.as_slice(),
            &mut cipher,
            proto,
            &Some(Arc::clone(&budget)),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(payload.as_ref(), &[0x55; 600]);
        assert_eq!(budget.used(), 600);
        drop(memory);
        assert_eq!(budget.used(), 0);
    }
}

#[test]
fn ожидание_заголовков_post_api_рассчитано_на_долгий_ответ_telegram() {
    assert!(RESPONSE_HEADERS_TIMEOUT >= Duration::from_secs(30));
    assert!(RESPONSE_HEADERS_TIMEOUT > RESPONSE_IDLE_TIMEOUT * 4);
    assert!(REQUEST_TIMEOUT > RESPONSE_HEADERS_TIMEOUT);
    assert_eq!(response_headers_timeout(), RESPONSE_HEADERS_TIMEOUT);
}

#[tokio::test]
async fn тестовый_предел_заголовков_действует_только_в_scope() {
    TEST_RESPONSE_HEADERS_TIMEOUT
        .scope(TEST_HEADERS_TIMEOUT, async {
            assert_eq!(response_headers_timeout(), TEST_HEADERS_TIMEOUT);
        })
        .await;
    assert_eq!(response_headers_timeout(), RESPONSE_HEADERS_TIMEOUT);
}

#[test]
fn transport_errors_не_считаются_сбоем_маршрута() {
    assert!(is_mtproto_transport_status(404));
    assert!(is_mtproto_transport_status(444));
    assert!(!is_mtproto_transport_status(403));
    assert!(!is_mtproto_transport_status(429));
    let mut transport = MediaError::new("transport", "POST /api: HTTP 404");
    transport.http_status = Some(404);
    assert!(!transport.is_upstream_failure());
    assert!(MediaError::new("http", "POST /api: HTTP 500").is_upstream_failure());
}

/// H2 /api: HTTP 403 на SNI базового домена повторяется с полным
/// `kwsN.<zone>` в SNI, а зона запоминает этот выбор.
#[tokio::test]
async fn h2_повторяет_подключение_с_полным_sni_после_403() {
    let zone = "fallback-h2.example";
    let host = "kws1.fallback-h2.example";
    let provider = Arc::new(crate::ring_provider());
    let cert =
        rcgen::generate_simple_self_signed(vec![zone.to_string(), host.to_string()]).unwrap();
    let der = rustls_pki_types::CertificateDer::from(cert.serialize_der().unwrap());
    let key = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.serialize_private_key_der());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let mut server_config = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key.into())
        .unwrap();
    server_config.alpn_protocols = vec![b"h2".to_vec()];
    let server_config = Arc::new(server_config);
    let mut client_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"h2".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        // Первое TLS-соединение с SNI зоны Cloudflare отклоняет POST /api с HTTP 403.
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(Arc::clone(&server_config))
            .accept(tcp)
            .await
            .unwrap();
        assert_eq!(tls.get_ref().1.server_name(), Some(zone));
        let mut conn = h2::server::handshake(tls).await.unwrap();
        let mut handled = Vec::new();
        while let Some(request) = conn.accept().await {
            let (request, mut reply) = request.unwrap();
            assert_eq!(request.method(), http::Method::POST);
            assert_eq!(request.uri().path(), "/api");
            assert_eq!(request.uri().authority().unwrap(), host);
            handled.push(tokio::spawn(async move {
                let mut body = request.into_body();
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.unwrap();
                    body.flow_control().release_capacity(chunk.len()).unwrap();
                }
                let denied = http::Response::builder().status(403).body(()).unwrap();
                let _ = reply.send_response(denied, true).unwrap();
            }));
        }
        for task in handled {
            task.await.unwrap();
        }

        // Повтор с полным именем хоста в SNI доходит до записи kws1.
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(server_config)
            .accept(tcp)
            .await
            .unwrap();
        assert_eq!(tls.get_ref().1.server_name(), Some(host));
        let mut conn = h2::server::handshake(tls).await.unwrap();
        let mut handled = Vec::new();
        while let Some(request) = conn.accept().await {
            let (request, mut reply) = request.unwrap();
            assert_eq!(request.method(), http::Method::POST);
            assert_eq!(request.uri().path(), "/api");
            assert_eq!(request.uri().authority().unwrap(), host);
            handled.push(tokio::spawn(async move {
                let mut body = request.into_body();
                let mut data = Vec::new();
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.unwrap();
                    body.flow_control().release_capacity(chunk.len()).unwrap();
                    data.extend_from_slice(&chunk);
                }
                let response = response_for(&data);
                let head = http::Response::builder()
                    .header("content-length", response.len())
                    .body(())
                    .unwrap();
                let mut stream = reply.send_response(head, false).unwrap();
                stream.send_data(response, true).unwrap();
            }));
        }
        for task in handled {
            task.await.unwrap();
        }
    });

    let runtime = Runtime::new(OutboundConnector::direct()).with_cf_ips(vec![local.ip()]);
    let deadline = tokio::time::Instant::now() + SETUP_TIMEOUT;
    let connect = connect(&runtime, 1, zone, deadline);
    let result = TEST_H2_PORT
        .scope(
            local.port(),
            TEST_H2_TLS_CONFIG.scope(Arc::new(client_config), connect),
        )
        .await;
    let (client, _) = result.unwrap().unwrap();
    assert_eq!(client.host, host);
    assert_eq!(client.sni, host);
    assert_eq!(
        crate::ws_client::cf_proxy_sni_name(host),
        host,
        "зона должна запомнить отказ apex-SNI"
    );
    drop(client);
    server.await.unwrap();
}

/// Клиент закрыл соединение, пока один из POST /api ещё ждёт заголовки:
/// relay должен завершиться сразу, не удерживая слот HTTP/2 до тайм-аута.
#[tokio::test]
async fn закрытие_клиента_освобождает_h2_не_дожидаясь_зависшего_post() {
    use tokio::io::AsyncWriteExt;

    let provider = Arc::new(crate::ring_provider());
    let cert = rcgen::generate_simple_self_signed(vec!["zone.example".into()]).unwrap();
    let der = rustls_pki_types::CertificateDer::from(cert.serialize_der().unwrap());
    let key = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.serialize_private_key_der());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let mut server_config = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key.into())
        .unwrap();
    server_config.alpn_protocols = vec![b"h2".to_vec()];
    let mut client_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"h2".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (held_tx, held_rx) = tokio::sync::oneshot::channel();
    let held_tx = Arc::new(std::sync::Mutex::new(Some(held_tx)));
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(server_config))
            .accept(tcp)
            .await
            .unwrap();
        let mut conn = h2::server::handshake(tls).await.unwrap();
        let mut probes = 0usize;
        while let Some(request) = conn.accept().await {
            let (request, mut reply) = request.unwrap();
            let held_tx = Arc::clone(&held_tx);
            let probe = probes == 0;
            probes += 1;
            tokio::spawn(async move {
                let mut body = request.into_body();
                let mut data = Vec::new();
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.unwrap();
                    body.flow_control().release_capacity(chunk.len()).unwrap();
                    data.extend_from_slice(&chunk);
                }
                if probe {
                    let response = response_for(&data);
                    let head = http::Response::builder()
                        .header("content-length", response.len())
                        .body(())
                        .unwrap();
                    let mut stream = reply.send_response(head, false).unwrap();
                    stream.send_data(response, true).unwrap();
                    return;
                }
                // Второй POST — пакет relay: тело принято, заголовки не отправляются.
                held_tx
                    .lock()
                    .unwrap()
                    .take()
                    .expect("сигнал ожидания POST")
                    .send(())
                    .unwrap();
                let _held = reply;
                std::future::pending::<()>().await;
            });
        }
    });

    let permit = CONNECTIONS.try_acquire().unwrap();
    let window = reserve_media_window(&None).unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (client, _) = open(
        tcp,
        "kws2.zone.example",
        "zone.example",
        tokio::time::Instant::now() + SETUP_TIMEOUT,
        None,
        permit,
        window,
        crate::tls_split::TlsSplitMode::Auto,
        Arc::new(client_config),
    )
    .await
    .unwrap();

    let stats = Arc::new(crate::stats::RuntimeStats::new());
    let connection = stats.connection_started();
    let telemetry = connection.telemetry();
    let mut route = LiveRoute::admit(1).unwrap();
    let (client_side, proxy_side) = tokio::io::duplex(64 * 1024);
    let (_client_reader, mut client_writer) = tokio::io::split(client_side);
    let (proxy_reader, proxy_writer) = tokio::io::split(proxy_side);
    let cipher_key = [0x42; 32];
    let cipher_iv = [0x24; 16];
    let mut client_encrypt = crate::crypto::make_cipher(&cipher_key, &cipher_iv);
    let decrypt = crate::crypto::make_cipher(&cipher_key, &cipher_iv);
    let encrypt = crate::crypto::make_cipher(&[0x43; 32], &[0x25; 16]);
    let mut packet = vec![0u8; 4 + 40];
    packet[..4].copy_from_slice(&40u32.to_le_bytes());
    packet[4..].fill(0x33);
    client_encrypt.apply_keystream(&mut packet);
    client_writer.write_all(&packet).await.unwrap();

    let relay = client.relay_with_ciphers(
        (proxy_reader, proxy_writer),
        (decrypt, encrypt),
        ProtoTag::Intermediate,
        &mut route,
        &telemetry,
    );
    tokio::pin!(relay);
    tokio::time::timeout(Duration::from_secs(3), async {
        tokio::select! {
            result = &mut relay => panic!("relay завершился до отправки POST: {result:?}"),
            signal = held_rx => signal.unwrap(),
        }
    })
    .await
    .expect("сервер должен получить POST /api");

    // Закрываем клиентскую сторону, пока POST ещё висит без заголовков.
    drop(client_writer);
    let result = tokio::time::timeout(Duration::from_secs(2), &mut relay)
        .await
        .expect("relay не должен ждать тайм-аут зависшего POST после закрытия клиента");
    assert!(
        result.is_ok(),
        "ожидалось завершение по клиенту: {result:?}"
    );
    server.abort();
}
