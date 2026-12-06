use super::*;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::x25519::{PublicKey, StaticSecret};
use std::sync::Arc;
use std::thread;

const CLIENT_KEY: [u8; 32] = [11; 32];
const PEER_KEY: [u8; 32] = [29; 32];
const PACKETS: usize = 8192;
const BATCH: usize = 8;
const SIZE: usize = 1200;

fn echo(protocol: Protocol, count: usize, path: DirectPath) {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let endpoint = peer.local_addr().unwrap();
    let peer_secret = StaticSecret::from(PEER_KEY);
    let account = Account::fixture(CLIENT_KEY, PublicKey::from(&peer_secret));
    let client_pub = PublicKey::from(&StaticSecret::from(CLIENT_KEY));
    let expected_tag = account.reserved;
    let receiver = thread::spawn(move || {
        let mut remote = Tunn::new(peer_secret, client_pub, None, None, 1, None);
        let mut input = [0; PACKET_BUFFER];
        let mut output = [0; PACKET_BUFFER];
        let mut data = [0; MTU];
        let mut done = 0;
        let mut junk = 0;
        if path == DirectPath::System {
            let (len, _) = peer.recv_from(&mut input).unwrap();
            assert_eq!(&input[2..len], WARP_PREAMBLE);
            for _ in 0..6 {
                let (len, _) = peer.recv_from(&mut input).unwrap();
                assert!((10..=50).contains(&len));
            }
        }
        while done < count {
            let (len, from) = peer.recv_from(&mut input).unwrap();
            let wire = &mut input[..len];
            if (JUNK_MIN..=JUNK_MAX).contains(&len) && wire.len() != 64 {
                junk += 1;
                continue;
            }
            if len < 4 || !(1..=4).contains(&wire[0]) || wire[1..4] != expected_tag {
                junk += 1;
                continue;
            }
            wire[1..4].fill(0);
            match remote.decapsulate(Some(from.ip()), wire, &mut output) {
                TunnResult::WriteToNetwork(frame) => {
                    peer.send_to(frame, from).unwrap();
                }
                TunnResult::WriteToTunnelV4(packet, _) => {
                    let len = packet.len();
                    data[..len].copy_from_slice(packet);
                    let TunnResult::WriteToNetwork(frame) =
                        remote.encapsulate(&data[..len], &mut output)
                    else {
                        panic!("исходящий пакет стенда WireGuard");
                    };
                    peer.send_to(frame, from).unwrap();
                    done += 1;
                }
                TunnResult::Done => {}
                _ => panic!("некорректный пакет стенда WireGuard"),
            }
        }
        junk
    });
    let mut tunnel = Wireguard::open(&account, endpoint, protocol, path).unwrap();
    let handshake = tunnel
        .handshake(Instant::now() + Duration::from_secs(1))
        .unwrap();
    let mut outbound = [0x71; SIZE];
    outbound[0] = 0x45;
    outbound[2..4].copy_from_slice(&(SIZE as u16).to_be_bytes());
    outbound[12..16].copy_from_slice(&[192, 0, 2, 1]);
    outbound[16..20].copy_from_slice(&[192, 0, 2, 2]);
    let mut inbound = [0; MTU];
    let begin = Instant::now();
    for offset in (0..count).step_by(BATCH) {
        let end = (offset + BATCH).min(count);
        for id in offset..end {
            outbound[20..24].copy_from_slice(&(id as u32).to_be_bytes());
            tunnel.write(&outbound).unwrap();
        }
        for id in offset..end {
            let deadline = Instant::now() + Duration::from_secs(1);
            let mut size = tunnel.receive(&mut inbound, deadline).unwrap();
            while size == 0 {
                size = tunnel.receive(&mut inbound, deadline).unwrap();
            }
            assert_eq!(size, SIZE);
            assert_eq!(inbound[20..24], (id as u32).to_be_bytes());
            assert_eq!(&inbound[24..size], &outbound[24..]);
        }
    }
    let elapsed = begin.elapsed();
    let junk = receiver.join().unwrap();
    assert_eq!(
        junk,
        if protocol == Protocol::AmneziaWg && path == DirectPath::Marked {
            JUNK_COUNT
        } else {
            0
        }
    );
    println!(
        "WARP_LOOPBACK protocol={protocol:?} packets={count} loss=0 payload_bytes={} elapsed_ms={} handshake_us={} mbps={:.2}",
        count * SIZE * 2,
        elapsed.as_millis(),
        handshake.as_micros(),
        (count * SIZE * 16) as f64 / elapsed.as_secs_f64() / 1e6,
    );
}

#[test]
fn wireguard_authenticated_loopback() {
    echo(Protocol::Wireguard, PACKETS, DirectPath::Marked);
}

#[test]
fn amnezia_wireguard_sends_junk_and_transfers_data() {
    echo(Protocol::AmneziaWg, 128, DirectPath::Marked);
}

#[test]
fn direct_warp_preamble_preserves_wireguard_handshake_and_transit() {
    echo(Protocol::Wireguard, 128, DirectPath::System);
    echo(Protocol::AmneziaWg, 128, DirectPath::System);
}

fn check_retransmission(protocol: Protocol, challenge: bool) {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(HANDSHAKE_BUDGET)).unwrap();
    let endpoint = peer.local_addr().unwrap();
    let peer_secret = StaticSecret::from(PEER_KEY);
    let peer_public = PublicKey::from(&peer_secret);
    let account = Account::fixture(CLIENT_KEY, peer_public);
    let client_pub = PublicKey::from(&StaticSecret::from(CLIENT_KEY));
    let reserved = account.reserved;
    let mut payload = [0x71; 28];
    payload[0] = 0x45;
    payload[2..4].copy_from_slice(&28_u16.to_be_bytes());
    payload[12..20].copy_from_slice(&[192, 0, 2, 1, 192, 0, 2, 2]);
    let server = thread::spawn(move || {
        let limiter = challenge.then(|| Arc::new(RateLimiter::new(&peer_public, 0)));
        let mut remote = Tunn::new(peer_secret, client_pub, None, None, 1, limiter);
        let mut input = [0; PACKET_BUFFER];
        let mut output = [0; PACKET_BUFFER];
        let mut original_source = None;
        let mut junk = 0;
        for attempt in 0..2 {
            let source = loop {
                let (len, source) = peer.recv_from(&mut input).unwrap();
                if len == 148 && input[0] == 1 {
                    break source;
                }
                assert!((JUNK_MIN..=JUNK_MAX).contains(&len));
                junk += 1;
            };
            assert_eq!(input[1..4], reserved);
            assert_eq!(input[132..148] != [0; 16], attempt == 1 && challenge);
            if attempt == 0 {
                original_source = Some(source);
                if !challenge {
                    continue;
                }
            } else {
                assert_eq!(original_source, Some(source));
            }
            input[1..4].fill(0);
            let TunnResult::WriteToNetwork(frame) =
                remote.decapsulate(Some(source.ip()), &input[..148], &mut output)
            else {
                panic!("стенд не принял сообщение WireGuard");
            };
            assert_eq!(frame[0], if attempt == 0 { 3 } else { 2 });
            peer.send_to(frame, source).unwrap();
        }
        assert_eq!(
            junk,
            if protocol == Protocol::AmneziaWg {
                2 * JUNK_COUNT
            } else {
                0
            }
        );
        loop {
            let (len, source) = peer.recv_from(&mut input).unwrap();
            assert_eq!(Some(source), original_source);
            assert_eq!(input[1..4], reserved);
            input[1..4].fill(0);
            match remote.decapsulate(Some(source.ip()), &input[..len], &mut output) {
                TunnResult::Done => {}
                TunnResult::WriteToTunnelV4(received, _) => {
                    assert_eq!(received, payload);
                    break;
                }
                _ => panic!("стенд не получил данные после повтора рукопожатия"),
            }
        }
    });
    let mut tunnel = Wireguard::open(&account, endpoint, protocol, DirectPath::Marked).unwrap();
    let elapsed = tunnel.handshake(Instant::now() + HANDSHAKE_BUDGET).unwrap();
    assert!(elapsed >= RETRY_AFTER);
    tunnel.write(&payload).unwrap();
    server.join().unwrap();
    assert_eq!(
        tunnel.handshake_diagnostics(),
        HandshakeDiagnostics {
            initiation_sent: 2,
            datagrams_received: 1 + u32::from(challenge),
            responses_received: 1,
            cookies_received: u32::from(challenge),
            cookies_accepted: u32::from(challenge),
            cookie_retries: u8::from(challenge),
            rejected_packets: 0,
            authenticated: true,
        }
    );
}

#[test]
fn wireguard_retries_after_first_initiation_is_lost() {
    check_retransmission(Protocol::Wireguard, false);
}

#[test]
fn wireguard_retries_with_authenticated_cookie() {
    check_retransmission(Protocol::Wireguard, true);
}

#[test]
fn amnezia_wireguard_retries_with_authenticated_cookie() {
    check_retransmission(Protocol::AmneziaWg, true);
}

#[test]
fn invalid_response_does_not_confirm_handshake() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let address = peer.local_addr().unwrap();
    let account = Account::fixture(CLIENT_KEY, PublicKey::from(&StaticSecret::from(PEER_KEY)));
    let server = thread::spawn(move || {
        let (_, client) = peer.recv_from(&mut [0; PACKET_BUFFER]).unwrap();
        let mut counterfeit_cookie = [0; 64];
        counterfeit_cookie[0] = 3;
        peer.send_to(&counterfeit_cookie, client).unwrap();
        let mut counterfeit = [0; 92];
        counterfeit[0] = 2;
        peer.send_to(&counterfeit, client).unwrap();
        thread::sleep(Duration::from_millis(120));
    });
    let mut tunnel =
        Wireguard::open(&account, address, Protocol::Wireguard, DirectPath::Marked).unwrap();
    assert_eq!(
        tunnel
            .handshake(Instant::now() + Duration::from_millis(100))
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(
        tunnel.handshake_diagnostics(),
        HandshakeDiagnostics {
            initiation_sent: 1,
            datagrams_received: 2,
            responses_received: 1,
            cookies_received: 1,
            rejected_packets: 2,
            ..HandshakeDiagnostics::default()
        }
    );
    server.join().unwrap();
}

#[test]
#[ignore = "длительный замер для изолированного стенда"]
fn wireguard_loopback_soak() {
    echo(Protocol::Wireguard, 131_072, DirectPath::Marked);
}
