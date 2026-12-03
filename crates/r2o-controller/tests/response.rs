use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

use r2o_controller::classify::{ClassifyOptions, ClassifyResult, Trigger, Verdict, run};
use r2o_controller::response::{
    HttpsProbeState, ResponseOptions, ResponseResult, ResponseVerdict, Scan12, decide,
    probe_https_name, probe_https_state, probe_response, scan_server_hello, scan12,
};

fn record(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut output = vec![kind, 3, 3];
    output.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    output.extend_from_slice(payload);
    output
}

fn self_signed_tls_server(name: &str) -> (SocketAddr, thread::JoinHandle<()>) {
    let certificate = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
    let cert = rustls::pki_types::CertificateDer::from(certificate.serialize_der().unwrap());
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.serialize_private_key_der());
    let config = std::sync::Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.into())
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut connection =
                rustls::ServerConnection::new(std::sync::Arc::clone(&config)).unwrap();
            while connection.is_handshaking() {
                if connection.complete_io(&mut stream).is_err() {
                    break;
                }
            }
        }
    });
    (address, server)
}

#[test]
fn https_probe_does_not_accept_a_plain_http_listener() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut hello = [0; 5];
        let _ = stream.read(&mut hello);
        stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
    });

    assert_eq!(
        probe_https_state("example.test", address, Some(0)),
        HttpsProbeState::TlsBlocked
    );
    assert!(!probe_https_name("example.test", address, Some(0)));
    server.join().unwrap();
}

#[test]
fn https_probe_matches_the_leaf_name_without_requiring_a_trust_chain() {
    let (address, server) = self_signed_tls_server("example.test");

    assert_eq!(
        probe_https_state("example.test", address, Some(0)),
        HttpsProbeState::Served
    );
    server.join().unwrap();
}

#[test]
fn https_probe_classifies_a_different_leaf_name_after_tls() {
    let (address, server) = self_signed_tls_server("other.test");

    assert_eq!(
        probe_https_state("example.test", address, Some(0)),
        HttpsProbeState::OtherName
    );
    server.join().unwrap();
}

#[test]
fn https_probe_classifies_a_refused_port_as_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);

    assert_eq!(
        probe_https_state("example.test", address, Some(0)),
        HttpsProbeState::Closed
    );
}

fn fragmented(records: &[&[u8]]) -> Vec<u8> {
    records
        .iter()
        .flat_map(|record| record.iter().copied())
        .collect()
}

fn read_client_hello(stream: &mut impl Read) -> Vec<u8> {
    let mut record_header = [0_u8; 5];
    stream.read_exact(&mut record_header).unwrap();
    let record_len = usize::from(u16::from_be_bytes([record_header[3], record_header[4]]));
    let mut hello = record_header.to_vec();
    hello.resize(5 + record_len, 0);
    stream.read_exact(&mut hello[5..]).unwrap();
    hello
}

#[test]
fn противоречивый_tls_не_ждёт_третьей_пробы() {
    for (stop_on_mixed_baseline, expected_probes) in [(false, 3), (true, 2)] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for attempt in 0..expected_probes {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                read_client_hello(&mut stream);
                match attempt {
                    0 => stream.write_all(&record(22, &[2, 0, 0, 1, 0xaa])).unwrap(),
                    1 => (),
                    _ => assert_eq!(stream.read(&mut [0]).unwrap(), 0),
                }
            }
        });
        let result = run(
            &address.to_string(),
            &Trigger::tls("probe.example").unwrap(),
            ClassifyOptions {
                timeout: Duration::from_secs(2),
                mark: Some(0),
                allow_loopback: true,
                stop_on_mixed_baseline,
                ..ClassifyOptions::default()
            },
        );
        assert_eq!(result.verdict, Verdict::Flaky);
        assert_eq!(result.probes, expected_probes);
        assert_eq!(
            (result.trace[0].pass, result.trace[0].fail),
            (1, expected_probes - 1)
        );
        server.join().unwrap();
        eprintln!(
            "Замер базовой серии: {} проб, {} мкс",
            result.probes,
            result.duration.as_micros()
        );
    }
}

fn start_response_classification(
    probe_limit: usize,
    cancel: Arc<AtomicBool>,
) -> (TcpListener, thread::JoinHandle<ClassifyResult>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let worker = thread::spawn(move || {
        run(
            &address,
            &Trigger::tls("probe.example").unwrap(),
            ClassifyOptions {
                repeats: 3,
                timeout: Duration::from_secs(2),
                mark: Some(0),
                allow_loopback: true,
                probe_limit,
                cancel: Some(cancel),
                ..ClassifyOptions::default()
            },
        )
    });
    for _ in 0..3 {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        read_client_hello(&mut stream);
        stream.write_all(&record(22, &[2, 0, 0, 1, 0xaa])).unwrap();
    }
    (listener, worker)
}

#[test]
fn отмена_ответного_tls_освобождает_сокет_и_прекращает_повторы() {
    let cancel = Arc::new(AtomicBool::new(false));
    let (listener, worker) = start_response_classification(20, Arc::clone(&cancel));
    let (mut stream, _) = listener.accept().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    read_client_hello(&mut stream);

    let stopped_at = Instant::now();
    cancel.store(true, Ordering::Relaxed);
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    let closed = stopped_at.elapsed();
    let result = worker.join().unwrap();
    let finished = stopped_at.elapsed();
    listener.set_nonblocking(true).unwrap();
    let additional_connection = listener.accept().is_ok();
    println!(
        "Отмена ответной TLS-пробы: сокет закрыт за {} мкс, задача завершена за {} мкс, проб {}, повторное соединение {}",
        closed.as_micros(),
        finished.as_micros(),
        result.probes,
        additional_connection
    );
    assert!(finished < Duration::from_millis(500), "{finished:?}");
    assert!(!additional_connection);
    assert_eq!(result.probes, 4);
    assert_eq!(result.verdict, Verdict::Inconclusive);
    assert!(result.stopped);
    assert!(result.response.is_none());
}

#[test]
fn ответный_tls_не_начинается_без_бюджета_на_обе_серии() {
    let (listener, worker) = start_response_classification(8, Arc::new(AtomicBool::new(false)));
    let result = worker.join().unwrap();
    listener.set_nonblocking(true).unwrap();
    let additional_connection = listener.accept().is_ok();
    println!(
        "Остаток бюджета ответной TLS-пробы: проб {}, повторное соединение {}",
        result.probes, additional_connection
    );
    assert_eq!(result.probes, 3);
    assert!(!additional_connection);
    assert_eq!(result.verdict, Verdict::Inconclusive);
    assert!(result.probe_budget_exhausted);
    assert!(result.response.is_none());
}

#[test]
fn ответный_tls_принимает_поздний_ответ_без_отмены() {
    let (listener, worker) = start_response_classification(10, Arc::new(AtomicBool::new(false)));
    for _ in 0..6 {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        read_client_hello(&mut stream);
        thread::sleep(Duration::from_millis(180));
        stream
            .write_all(&record(22, &[2, 0, 0, 1, 0xaa, 14, 0, 0, 0]))
            .unwrap();
    }

    let result = worker.join().unwrap();
    assert_eq!(result.probes, 9);
    assert_eq!(result.verdict, Verdict::Clear);
    assert!(!result.stopped);
    assert!(!result.probe_budget_exhausted);
    let response = result.response.unwrap();
    assert_eq!(response.verdict, ResponseVerdict::Clear);
    assert_eq!((response.target, response.control), (3, 3));
}

#[test]
fn scans_handshake_messages_across_tls_records_and_large_certificates() {
    let mut handshake = vec![2, 0, 0, 10];
    handshake.extend_from_slice(&[0x22; 10]);
    handshake.extend_from_slice(&[11, 0, 0x4e, 0x20]);
    handshake.extend_from_slice(&vec![0xab; 20_000]);
    handshake.extend_from_slice(&[14, 0, 0, 0]);

    let first = record(22, &handshake[..16_384]);
    let second = record(22, &handshake[16_384..]);
    assert_eq!(
        scan12(&fragmented(&[&first, &second])),
        Scan12::ServerHelloDone
    );
}

#[test]
fn ignores_server_hello_done_bytes_inside_certificate_body() {
    let mut handshake = vec![11, 0, 0x4e, 0x20];
    handshake.extend_from_slice(&vec![0xab; 20_000]);
    handshake[16_380..16_384].copy_from_slice(&[14, 0, 0, 0]);
    let first = record(22, &handshake[..16_384]);
    let second = record(22, &handshake[16_384..]);
    assert_eq!(scan12(&fragmented(&[&first, &second])), Scan12::NeedMore);

    let mut at_record_start = handshake;
    at_record_start[16_384..16_388].copy_from_slice(&[14, 0, 0, 0]);
    let first = record(22, &at_record_start[..16_384]);
    let second = record(22, &at_record_start[16_384..]);
    assert_eq!(scan12(&fragmented(&[&first, &second])), Scan12::NeedMore);
}

fn serve_responses(mut server: impl FnMut(&[u8]) -> bool + Send + 'static) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let hello = read_client_hello(&mut stream);
            if server(&hello) {
                stream
                    .write_all(&record(22, &[2, 0, 0, 1, 0xaa, 14, 0, 0, 0]))
                    .unwrap();
            }
        }
    });
    port
}

#[test]
fn response_limit_is_unmeasured_instead_of_a_block_verdict() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_client_hello(&mut stream);
            let mut first = vec![0xaa; 32_768];
            first[..4].copy_from_slice(&[11, 0xff, 0xff, 0xff]);
            let second = vec![0xbb; 32_768];
            let first = record(22, &first);
            let second = record(22, &second);
            stream.write_all(&fragmented(&[&first, &second])).unwrap();
        }
    });
    let result = probe_response(
        "127.0.0.1",
        port,
        "youtube.com",
        ResponseOptions {
            repeats: 1,
            timeout: Duration::from_secs(1),
            mark: Some(0),
        },
    );
    assert_eq!(result.verdict, ResponseVerdict::NotApplicable);
    assert_eq!((result.target, result.control), (0, 0));
    assert_eq!(result.probes, 2);
    assert!(result.reason.contains("2 прогонах"));
}

#[test]
fn loopback_probe_uses_same_address_control_and_reports_clear() {
    let port = serve_responses(|_| true);
    let result = probe_response(
        "127.0.0.1",
        port,
        "youtube.com",
        ResponseOptions {
            repeats: 1,
            timeout: Duration::from_secs(1),
            mark: Some(0),
        },
    );
    assert_eq!(result.verdict, ResponseVerdict::Clear);
    assert_eq!((result.target, result.control), (1, 1));
    assert_eq!(result.probes, 2);
}

#[test]
fn loopback_probe_requires_target_failure_and_control_success_for_blocked() {
    let port = serve_responses(|hello| !hello.windows(11).any(|window| window == b"youtube.com"));
    let result = probe_response(
        "127.0.0.1",
        port,
        "youtube.com",
        ResponseOptions {
            repeats: 1,
            timeout: Duration::from_millis(75),
            mark: Some(0),
        },
    );
    assert_eq!(result.verdict, ResponseVerdict::Blocked);
    assert_eq!((result.target, result.control), (0, 1));
    assert_eq!(result.probes, 2);
}

#[test]
#[ignore = "run by test-d2o-shared-fixtures.sh with the rotating getaddrinfo fixture"]
fn d2o_tls_response_dns_rotation_matches_c_probe() {
    use std::net::Ipv4Addr;

    let listener = TcpListener::bind(("0.0.0.0", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let mut accepted = 0;
        let deadline = Instant::now() + Duration::from_secs(3);
        while accepted < 2 && Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    accepted += 1;
                    if stream.local_addr().unwrap().ip() == Ipv4Addr::new(127, 0, 0, 2) {
                        stream
                            .write_all(&record(22, &[2, 0, 0, 1, 0xaa, 14, 0, 0, 0]))
                            .unwrap();
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("accept TLS response connection: {error}"),
            }
        }
        accepted
    });

    let result = probe_response(
        "r2o-response-rotate.test",
        port,
        "rotate.example",
        ResponseOptions {
            repeats: 1,
            timeout: Duration::from_millis(250),
            mark: None,
        },
    );
    let accepted = server.join().unwrap();
    let verdict = match result.verdict {
        ResponseVerdict::NotApplicable => "not_applicable",
        ResponseVerdict::Clear => "clear",
        ResponseVerdict::Blocked => "blocked",
        ResponseVerdict::Flaky => "flaky",
    };
    let output = format!(
        "verdict={verdict} target={} control={}\n",
        result.target, result.control
    );
    std::fs::write(
        std::env::var_os("R2O_TLS_RESPONSE_DNS_ROTATION_OUTPUT")
            .expect("set response comparison output path"),
        output,
    )
    .unwrap();
    println!(
        "TLS_RESPONSE_DNS_ROTATION=verdict={verdict} target={} control={} accepted={accepted}",
        result.target, result.control
    );
    assert_eq!(result.verdict, ResponseVerdict::Blocked);
    assert_eq!(accepted, 2);
    assert_eq!((result.target, result.control, result.probes), (0, 1, 2));
}

#[test]
fn server_hello_without_server_hello_done_is_not_a_completed_response() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        for index in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_client_hello(&mut stream);
            let response = if index == 0 {
                record(22, &[2, 0, 0, 1, 0xaa])
            } else {
                record(22, &[2, 0, 0, 1, 0xaa, 14, 0, 0, 0])
            };
            stream.write_all(&response).unwrap();
        }
    });

    let result = probe_response(
        "127.0.0.1",
        port,
        "youtube.com",
        ResponseOptions {
            repeats: 1,
            timeout: Duration::from_secs(1),
            mark: Some(0),
        },
    );
    server.join().unwrap();
    assert_eq!(result.verdict, ResponseVerdict::Blocked);
    assert_eq!((result.target, result.control), (0, 1));
    assert_eq!(result.probes, 2);
}

#[test]
fn accepts_a_message_header_split_across_records_and_recognizes_alerts() {
    let first = record(22, &[14]);
    let second = record(22, &[0, 0, 0]);
    assert_eq!(
        scan12(&fragmented(&[&first, &second])),
        Scan12::ServerHelloDone
    );
    assert_eq!(scan12(&record(21, &[2, 40])), Scan12::FatalAlert);
    let server_hello = fragmented(&[&record(22, &[2]), &record(22, &[0, 0, 1, 0xaa])]);
    assert_eq!(scan_server_hello(&server_hello), Scan12::ServerHello);
}

#[test]
fn r2o_tls_измеритель_сверяется_с_независимым_tls_parser() {
    let server_done = record(22, &[14, 0, 0, 0]);
    let (remaining, parsed) = tls_parser::parse_tls_plaintext(&server_done).unwrap();
    assert!(remaining.is_empty());
    assert!(matches!(
        parsed.msg.as_slice(),
        [tls_parser::TlsMessage::Handshake(
            tls_parser::TlsMessageHandshake::ServerDone(_)
        )]
    ));
    assert_eq!(scan12(&server_done), Scan12::ServerHelloDone);

    let alert = record(21, &[2, 40]);
    let (remaining, parsed) = tls_parser::parse_tls_plaintext(&alert).unwrap();
    assert!(remaining.is_empty());
    assert!(matches!(
        parsed.msg.as_slice(),
        [tls_parser::TlsMessage::Alert(_)]
    ));
    assert_eq!(scan12(&alert), Scan12::FatalAlert);
}

proptest::proptest! {
    #[test]
    fn r2o_tls_измеритель_не_паникует_на_произвольных_ответах(
        bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..4096)
    ) {
        let _ = scan12(&bytes);
        let _ = scan_server_hello(&bytes);
    }
}

#[test]
fn missing_target_server_hello_is_blocked_when_the_same_address_control_completes() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for index in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let hello = read_client_hello(&mut stream);
            if index == 1 || !hello.windows(11).any(|window| window == b"youtube.com") {
                stream
                    .write_all(&record(22, &[2, 0, 0, 1, 0xaa, 14, 0, 0, 0]))
                    .unwrap();
            }
        }
    });
    let result = probe_response(
        "127.0.0.1",
        port,
        "youtube.com",
        ResponseOptions {
            repeats: 1,
            timeout: Duration::from_millis(75),
            mark: Some(0),
        },
    );
    assert_eq!(result.verdict, ResponseVerdict::Blocked);
    assert_eq!((result.target, result.control, result.probes), (0, 1, 2));
}

#[test]
fn incomplete_tls_record_is_not_mistaken_for_a_completed_handshake() {
    let mut bytes = record(22, &[14, 0, 0, 0]);
    bytes.pop();
    assert_eq!(scan12(&bytes), Scan12::NeedMore);
    assert_eq!(scan12(&[]), Scan12::NeedMore);
}

#[test]
fn response_verdicts_keep_unmeasured_control_and_flaky_cases_distinct() {
    let cases = [
        (
            0,
            3,
            1,
            3,
            ResponseVerdict::NotApplicable,
            "ответ сервера не поместился в локальный предел буфера (64 КБ) в 1 прогонах — про ответное направление вывода нет",
        ),
        (
            0,
            0,
            0,
            3,
            ResponseVerdict::NotApplicable,
            "контрольное рукопожатие по TLS 1.2 не завершается — сервер его не поддерживает или мешает что-то ещё; про ответное направление вывода нет",
        ),
        (
            3,
            3,
            0,
            3,
            ResponseVerdict::Clear,
            "рукопожатие TLS 1.2 доходит до конца — сертификат не режут",
        ),
        (
            0,
            3,
            0,
            3,
            ResponseVerdict::Blocked,
            "запрос проходит, а рукопожатие не завершается: с нейтральным именем на тот же адрес оно завершается каждый раз. Значит режут ОТВЕТ — сертификат в TLS 1.2 идёт открытым текстом",
        ),
        (
            2,
            3,
            0,
            3,
            ResponseVerdict::Flaky,
            "рукопожатий дошло 2 из 3 — не воспроизводится",
        ),
    ];
    for (target, control, unmeasured, repeats, verdict, reason) in cases {
        assert_eq!(
            decide(target, control, unmeasured, repeats),
            ResponseResult {
                verdict,
                target,
                control,
                reason: reason.into(),
                probes: 0,
            }
        );
    }
}

#[test]
fn d2o_shared_tls_response_vectors_match() {
    let fixture = include_str!("fixtures/d2o/tls-response-vectors.tsv");
    let mut cases = 0;
    for line in fixture
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let fields: Vec<_> = line.split('\t').collect();
        match fields.as_slice() {
            [
                "decide",
                target,
                control,
                unmeasured,
                repeats,
                expected,
                reason,
            ] => {
                let result = decide(
                    target.parse().unwrap(),
                    control.parse().unwrap(),
                    unmeasured.parse().unwrap(),
                    repeats.parse().unwrap(),
                );
                let verdict = match *expected {
                    "not_applicable" => ResponseVerdict::NotApplicable,
                    "clear" => ResponseVerdict::Clear,
                    "blocked" => ResponseVerdict::Blocked,
                    "flaky" => ResponseVerdict::Flaky,
                    other => panic!("unknown fixture verdict: {other}"),
                };
                assert_eq!(result.verdict, verdict, "fixture: {line}");
                assert_eq!(
                    result.target,
                    target.parse::<i32>().unwrap(),
                    "fixture: {line}"
                );
                assert_eq!(
                    result.control,
                    control.parse::<i32>().unwrap(),
                    "fixture: {line}"
                );
                assert_eq!(result.reason, *reason, "fixture: {line}");
            }
            ["scan", hex, expected] => {
                let bytes: Vec<_> = hex
                    .as_bytes()
                    .chunks_exact(2)
                    .map(|pair| {
                        let digit = |byte: u8| match byte {
                            b'0'..=b'9' => byte - b'0',
                            b'a'..=b'f' => byte - b'a' + 10,
                            b'A'..=b'F' => byte - b'A' + 10,
                            _ => panic!("invalid hex byte in fixture: {line}"),
                        };
                        digit(pair[0]) * 16 + digit(pair[1])
                    })
                    .collect();
                assert_eq!(hex.len() % 2, 0, "fixture has odd hex length: {line}");
                let actual = match scan12(&bytes) {
                    Scan12::NeedMore => "need_more",
                    Scan12::ServerHelloDone => "done",
                    Scan12::FatalAlert => "fatal_alert",
                    Scan12::ServerHello => panic!("scan12 returned ServerHello"),
                };
                assert_eq!(actual, *expected, "fixture: {line}");
            }
            _ => panic!("malformed d2o TLS response fixture line: {line}"),
        }
        cases += 1;
    }
    assert_eq!(cases, 13);
}

#[cfg(target_os = "linux")]
#[test]
fn d2o_tls_response_poll_interruption_matches_c_failure() {
    extern "C" fn ignore_sigusr1(_: libc::c_int) {}

    let fixture: std::collections::HashMap<&'static str, &'static str> =
        include_str!("fixtures/d2o_tls_response_eintr.tsv")
            .lines()
            .map(|line| {
                let (key, value) = line.split_once('=').expect("fixture key=value");
                (key, value)
            })
            .collect();
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = ignore_sigusr1 as *const () as usize;
    action.sa_flags = 0;
    unsafe { libc::sigemptyset(&mut action.sa_mask) };
    let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { libc::sigaction(libc::SIGUSR1, &action, &mut previous) },
        0
    );

    struct RestoreSignal(libc::sigaction);
    impl Drop for RestoreSignal {
        fn drop(&mut self) {
            unsafe { libc::sigaction(libc::SIGUSR1, &self.0, std::ptr::null_mut()) };
        }
    }
    let _restore = RestoreSignal(previous);

    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
    let address = listener.local_addr().unwrap();
    let target_thread = unsafe { libc::pthread_self() as usize };
    let repeats = fixture["repeats"].parse::<usize>().unwrap();
    let interrupt_delay_ms = fixture["interrupt_delay_ms"].parse::<u64>().unwrap();
    let response_delay_ms = fixture["response_delay_ms"].parse::<u64>().unwrap();
    let server = thread::spawn(move || {
        for index in 0..repeats * 2 {
            let (mut stream, _) = listener.accept().expect("accept TLS response probe");
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let _hello = read_client_hello(&mut stream);
            if index == 0 {
                thread::sleep(Duration::from_millis(interrupt_delay_ms));
                assert_eq!(
                    unsafe { libc::pthread_kill(target_thread as libc::pthread_t, libc::SIGUSR1) },
                    0
                );
                thread::sleep(Duration::from_millis(
                    response_delay_ms - interrupt_delay_ms,
                ));
            }
            let sent = stream.write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x0e, 0x00, 0x00, 0x00]);
            assert!(sent.is_ok() || index == 0, "send TLS response: {sent:?}");
        }
    });

    let result = probe_response(
        "127.0.0.1",
        address.port(),
        "eintr.example",
        ResponseOptions {
            repeats,
            timeout: Duration::from_millis(fixture["timeout_ms"].parse().unwrap()),
            mark: None,
        },
    );
    server.join().unwrap();
    println!(
        "D2O_TLS_RESPONSE_EINTR_ACTUAL=verdict={:?} target={} control={}",
        result.verdict, result.target, result.control
    );
    assert_eq!(result.verdict, ResponseVerdict::Flaky);
    assert_eq!(
        (result.target, result.control, result.probes),
        (
            fixture["target"].parse::<i32>().unwrap(),
            fixture["control"].parse::<i32>().unwrap(),
            6
        )
    );
    if let Some(output_path) = std::env::var_os("R2O_TLS_RESPONSE_EINTR_OUTPUT") {
        std::fs::write(
            output_path,
            format!(
                "verdict=flaky target={} control={}\n",
                result.target, result.control
            ),
        )
        .expect("write normalized response result");
    }
}

#[test]
fn d2o_tls_response_full_probe_verdicts_match_c() {
    let cases = [
        ("clear", ResponseVerdict::Clear, 3, 3),
        ("blocked", ResponseVerdict::Blocked, 0, 3),
        ("flaky", ResponseVerdict::Flaky, 1, 3),
        ("not_applicable", ResponseVerdict::NotApplicable, 3, 0),
        ("unmeasured", ResponseVerdict::NotApplicable, 0, 0),
    ];
    let mut output = String::new();

    for (scenario, expected_verdict, expected_target, expected_control) in cases {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("loopback TLS response listener");
        listener
            .set_nonblocking(true)
            .expect("set loopback listener nonblocking");
        let port = listener.local_addr().unwrap().port();
        let scenario_for_server = scenario.to_owned();
        let server = thread::spawn(move || {
            let mut target_attempts = 0;
            let mut control_attempts = 0;

            for _ in 0..6 {
                let deadline = Instant::now() + Duration::from_secs(5);
                let (mut stream, _) = loop {
                    match listener.accept() {
                        Ok(connection) => break connection,
                        Err(error)
                            if error.kind() == std::io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(error) => panic!("accept TLS response probe: {error}"),
                    }
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .expect("set TLS ClientHello read timeout");
                let hello = read_client_hello(&mut stream);
                let target = hello.windows(11).any(|window| window == b"youtube.com");
                let attempt = if target {
                    let attempt = target_attempts;
                    target_attempts += 1;
                    attempt
                } else {
                    let attempt = control_attempts;
                    control_attempts += 1;
                    attempt
                };
                let bytes = if scenario_for_server == "unmeasured" {
                    let mut oversized = vec![0x41; 65_535];
                    oversized[..4].copy_from_slice(&[0x0b, 0xff, 0xff, 0xff]);
                    record(22, &oversized)
                } else {
                    let completes = match scenario_for_server.as_str() {
                        "clear" => true,
                        "blocked" => !target,
                        "flaky" => !target || attempt == 0,
                        "not_applicable" => target,
                        _ => panic!("unknown TLS response fixture"),
                    };
                    if completes {
                        record(22, &[2, 0, 0, 1, 0xaa, 14, 0, 0, 0])
                    } else {
                        record(21, &[2, 40])
                    }
                };
                stream
                    .write_all(&bytes)
                    .expect("write synthetic TLS response");
            }
            assert_eq!(target_attempts, 3);
            assert_eq!(control_attempts, 3);
        });

        let result = probe_response(
            "127.0.0.1",
            port,
            "youtube.com",
            ResponseOptions {
                repeats: 3,
                timeout: Duration::from_millis(500),
                mark: Some(0),
            },
        );
        server.join().expect("TLS response fixture server");
        if scenario == "unmeasured" {
            assert!(
                result.reason.contains("не поместился"),
                "reason={}",
                result.reason
            );
        }
        assert_eq!(result.verdict, expected_verdict, "scenario={scenario}");
        assert_eq!(
            (result.target, result.control, result.probes),
            (expected_target, expected_control, 6),
            "scenario={scenario}"
        );

        let verdict = match result.verdict {
            ResponseVerdict::NotApplicable => "not_applicable",
            ResponseVerdict::Clear => "clear",
            ResponseVerdict::Blocked => "blocked",
            ResponseVerdict::Flaky => "flaky",
        };
        output.push_str(&format!(
            "{scenario} verdict={verdict} target={} control={} probes={}\n",
            result.target, result.control, result.probes
        ));
    }

    if let Some(output_path) = std::env::var_os("R2O_TLS_RESPONSE_PROBE_OUTPUT") {
        std::fs::write(output_path, output).expect("write normalized TLS response results");
    }
}
struct AcceptAllClassifierBackend {
    probes: usize,
}

impl r2o_controller::classify::ProbeBackend for AcceptAllClassifierBackend {
    fn probe(
        &mut self,
        _request: r2o_controller::classify::ProbeRequest<'_>,
    ) -> Result<bool, r2o_controller::classify::ProbeError> {
        self.probes += 1;
        Ok(true)
    }
}

#[test]
fn d2o_tls_response_classifier_clear_follow_up_matches_c() {
    use r2o_controller::classify::{Accept, ClassifyOptions, Trigger, Verdict, run_with_backend};

    let cases = [
        (
            "response-blocked",
            "blocked",
            Verdict::Response,
            ResponseVerdict::Blocked,
            0,
            3,
            true,
        ),
        (
            "response-flaky",
            "flaky",
            Verdict::Clear,
            ResponseVerdict::Flaky,
            1,
            3,
            true,
        ),
        (
            "response-not-applicable",
            "not-applicable",
            Verdict::Clear,
            ResponseVerdict::NotApplicable,
            3,
            0,
            true,
        ),
        (
            "response-clear",
            "clear",
            Verdict::Clear,
            ResponseVerdict::Clear,
            3,
            3,
            false,
        ),
    ];
    let mut output = String::new();

    for (
        case,
        scenario,
        expected_overall,
        expected_response,
        expected_target,
        expected_control,
        expected_reason_visible,
    ) in cases
    {
        let listener =
            TcpListener::bind(("127.0.0.1", 0)).expect("loopback classifier response listener");
        listener
            .set_nonblocking(true)
            .expect("set classifier listener nonblocking");
        let port = listener.local_addr().unwrap().port();
        let scenario = scenario.to_owned();
        let server = thread::spawn(move || {
            let mut target_attempts = 0;
            let mut control_attempts = 0;

            for _ in 0..6 {
                let deadline = Instant::now() + Duration::from_secs(5);
                let (mut stream, _) = loop {
                    match listener.accept() {
                        Ok(connection) => break connection,
                        Err(error)
                            if error.kind() == std::io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(error) => panic!("accept classifier response probe: {error}"),
                    }
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .expect("set classifier ClientHello timeout");
                let hello = read_client_hello(&mut stream);
                let target = hello.windows(11).any(|window| window == b"youtube.com");
                let attempt = if target {
                    let attempt = target_attempts;
                    target_attempts += 1;
                    attempt
                } else {
                    let attempt = control_attempts;
                    control_attempts += 1;
                    attempt
                };
                let completes = match scenario.as_str() {
                    "clear" => true,
                    "blocked" => !target,
                    "flaky" => !target || attempt == 0,
                    "not-applicable" => target,
                    _ => panic!("unknown TLS response classifier fixture"),
                };
                let bytes = if completes {
                    record(22, &[2, 0, 0, 1, 0xaa, 14, 0, 0, 0])
                } else {
                    record(21, &[2, 40])
                };
                stream
                    .write_all(&bytes)
                    .expect("write classifier TLS response");
            }
            assert_eq!((target_attempts, control_attempts), (3, 3));
        });

        let mut backend = AcceptAllClassifierBackend { probes: 0 };
        let result = run_with_backend(
            &format!("127.0.0.1:{port}"),
            &Trigger {
                name: "tls:youtube.com".into(),
                payload: b"fixture TLS trigger".to_vec(),
                accept: Accept::ServerHello,
            },
            ClassifyOptions {
                repeats: 3,
                timeout: Duration::from_millis(500),
                allow_loopback: true,
                no_raw: true,
                confirm_clear: false,
                mark: Some(0),
                ..ClassifyOptions::default()
            },
            &mut backend,
        );
        server.join().expect("classifier response fixture server");

        let response = result
            .response
            .expect("TLS CLEAR follow-up response result");
        let reason_visible = result.reason.contains(&response.reason);
        assert_eq!(backend.probes, 3, "case={case}");
        assert_eq!(result.probes, 9, "case={case}");
        assert_eq!(result.verdict, expected_overall, "case={case}");
        assert_eq!(response.verdict, expected_response, "case={case}");
        assert_eq!(
            (response.target, response.control, response.probes),
            (expected_target, expected_control, 6),
            "case={case}"
        );
        assert_eq!(reason_visible, expected_reason_visible, "case={case}");

        let response_name = match response.verdict {
            ResponseVerdict::NotApplicable => "not_applicable",
            ResponseVerdict::Clear => "clear",
            ResponseVerdict::Blocked => "blocked",
            ResponseVerdict::Flaky => "flaky",
        };
        output.push_str(&format!(
            "{}|{}|{}|{}|{}|{}\n",
            result.verdict.as_str(),
            result.probes,
            response_name,
            response.target,
            response.control,
            u8::from(reason_visible)
        ));
    }

    if let Some(output_path) = std::env::var_os("R2O_TLS_RESPONSE_CLASSIFY_OUTPUT") {
        std::fs::write(output_path, output).expect("write classifier response results");
    }
}
