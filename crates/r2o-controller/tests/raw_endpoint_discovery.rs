use r2o_controller::catalog::Catalog;
use r2o_controller::r2o_resource_limit::R2oMeasurementGate;
use r2o_controller::raw_discovery::{Trials, candidate, save_confirmed};
use r2o_core::control::{ACK_OK, decode_ack, encode_ack_for_trial, read_frame};
use r2o_core::packet::PacketView;
use r2o_core::raw_flow::{COMMAND_RAW_TRIAL, LEASE, MAX_ACTIVE, Report, ResultKind, Sample, Trial};
use r2o_datapath::engine::{PacketDecision, TcpSessions, decide_raw_tcp_packet};
use r2o_datapath::raw_discovery::{Observation, QueueReception, RawDiscovery};
use std::time::{Duration, Instant};

const DATA: &[u8] = b"\x01opaque sample, faithfully retransmitted";
const TICK: Duration = Duration::from_millis(300);
const WALL: u64 = 1_800_000_000_000_000_000;

fn captured(step: u32) -> u64 {
    WALL + (TICK * step).as_nanos() as u64
}

#[derive(Clone, Copy)]
struct Flow {
    client: [u8; 4],
    port: u16,
    source_port: u16,
}

impl Default for Flow {
    fn default() -> Self {
        Self {
            client: [192, 0, 2, 1],
            port: 7755,
            source_port: 40_000,
        }
    }
}

impl Flow {
    fn tcp(self, from_client: bool, seq: u32, ack: u32, flags: u8, text: &[u8]) -> Vec<u8> {
        let server = [198, 51, 100, 2];
        let (src, dst, sport, dport) = if from_client {
            (self.client, server, self.source_port, self.port)
        } else {
            (server, self.client, self.port, self.source_port)
        };
        let len = 40 + text.len();
        let mut p = vec![0; len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&ack.to_be_bytes());
        p[32] = 0x50;
        p[33] = flags;
        p[34..36].copy_from_slice(&32768_u16.to_be_bytes());
        p[40..].copy_from_slice(text);
        p
    }

    fn udp(self, from_client: bool, text: &[u8]) -> Vec<u8> {
        let mut p = self.tcp(from_client, 0, 0, 0, &[]);
        p.truncate(28);
        p.extend_from_slice(text);
        let len = p.len() as u16;
        p[2..4].copy_from_slice(&len.to_be_bytes());
        p[9] = 17;
        p[24..26].copy_from_slice(&(len - 20).to_be_bytes());
        p[26..28].fill(0);
        p
    }

    fn open(self, sessions: &mut TcpSessions, client_isn: u32) {
        sessions.r2o_observe_tcp_packet(&self.tcp(true, client_isn, 0, 2, b""));
        sessions.r2o_observe_tcp_packet(&self.tcp(false, 2000, client_isn + 1, 0x12, b""));
    }
}

struct Harness {
    sessions: TcpSessions,
    raw: RawDiscovery,
    controller: Trials,
    start: Instant,
}

impl Harness {
    fn new() -> Self {
        Self {
            sessions: TcpSessions::default(),
            raw: RawDiscovery::new([0x73; 16]).unwrap(),
            controller: Trials::default(),
            start: Instant::now(),
        }
    }

    fn feed(&mut self, p: &[u8], step: u32) -> Option<Observation> {
        self.feed_captured(p, step, Some(captured(step)))
    }

    fn feed_captured(&mut self, p: &[u8], step: u32, stamp: Option<u64>) -> Option<Observation> {
        self.feed_queued(p, step, step, stamp)
    }

    fn feed_queued(
        &mut self,
        p: &[u8],
        step: u32,
        batch: u32,
        stamp: Option<u64>,
    ) -> Option<Observation> {
        self.sessions.r2o_observe_tcp_packet(p);
        let received = self.start + TICK * step;
        self.raw.tcp(
            p,
            self.sessions.raw_context(p),
            QueueReception {
                id: step,
                batch: u64::from(batch),
                received,
                kernel_ns: stamp,
            },
        )
    }

    fn measure(&mut self, flow: Flow, seq: u32, step: u32, text: &[u8]) -> Sample {
        let p = flow.tcp(true, seq, 2001, 0x18, text);
        assert!(self.feed_captured(&p, step, None).is_none());
        let Some(Observation::Measured(sample)) = self.feed_captured(&p, step + 1, None) else {
            panic!("expected a measurement from the exact retransmission");
        };
        Sample::decode(&sample.encode()).unwrap()
    }

    fn install(&mut self, sample: Sample, plan: [u8; 16], step: u32) -> Trial {
        let trial = Trial {
            sample,
            token: [0x42; 16],
            plan,
        };
        let wire = trial.frame().unwrap();
        let wire = read_frame(&mut wire.as_slice()).unwrap();
        let command = Trial::from_frame(&wire).unwrap();
        let now = self.start + TICK * step;
        assert!(
            self.raw
                .arm(command, now, u64::from(step), captured(step) + 1)
        );
        assert!(
            self.raw
                .arm(command, now, u64::from(step), captured(step) + 2)
        );
        let ack = encode_ack_for_trial(COMMAND_RAW_TRIAL, true, ACK_OK, Some(trial.token)).unwrap();
        let ack = decode_ack(&read_frame(&mut ack.as_slice()).unwrap()).unwrap();
        assert_eq!(ack.trial_id, Some(trial.token));
        let permit = R2oMeasurementGate::new(1).r2o_try_acquire().unwrap();
        self.controller.installed(trial, permit, now);
        trial
    }
}

#[test]
fn raw_tcp_measures_executes_and_reuses_an_atomic_endpoint_binding() {
    let mut h = Harness::new();
    let flow = Flow::default();
    flow.open(&mut h.sessions, 1000);
    let sample = h.measure(flow, 1001, 0, DATA);
    assert_eq!(sample.server().port(), flow.port);
    let mut catalog = Catalog::default();
    let (plan, own) = candidate(&catalog, sample).unwrap();
    assert!(!own);
    let trial = h.install(sample, plan, 1);
    let sent = flow.tcp(true, 1001, 2001, 0x18, DATA);
    assert!(h.feed_queued(&sent, 2, 1, None).is_none());
    assert!(h.feed_queued(&sent, 1, 2, None).is_none());
    assert!(h.feed_captured(&sent, 2, Some(captured(1))).is_none());
    let Some(Observation::Attempt(armed)) = h.feed_captured(&sent, 2, None) else {
        panic!("trial did not apply")
    };
    assert_eq!(armed, trial);
    assert!(matches!(
        decide_raw_tcp_packet(
            plan,
            sample.profile,
            sample.cut,
            &sent,
            40 + DATA.len() / 2 - 1
        ),
        PacketDecision::Accept
    ));
    let PacketDecision::Transmit { packets, fate } =
        decide_raw_tcp_packet(plan, sample.profile, sample.cut, &sent, 1400)
    else {
        panic!("split did not produce wire packets")
    };
    assert_eq!(fate, r2o_core::plan::OriginalFate::Drop);
    assert_eq!(packets.len(), 2);
    assert_eq!(sample.cut, 1);
    assert_eq!(packets[0].packet.len(), 41);
    let rebuilt = packets
        .iter()
        .flat_map(|packet| {
            let view = PacketView::parse(&packet.packet).unwrap();
            let tcp = view.tcp_segment(&packet.packet).unwrap();
            &packet.packet[tcp.payload]
        })
        .copied()
        .collect::<Vec<_>>();
    assert_eq!(rebuilt, DATA);

    let id = 99;
    let bogus_proof = Report {
        trial,
        execution: id,
        kind: ResultKind::TransportAck,
    };
    assert!(
        h.controller
            .report(bogus_proof, h.start + 2 * TICK)
            .is_none()
    );
    let executed = h
        .raw
        .finish(trial, Some(id), h.start + 2 * TICK, captured(2) + 1)
        .unwrap();
    assert!(
        h.controller
            .report(
                Report::decode(&executed.encode()).unwrap(),
                h.start + 2 * TICK
            )
            .is_none()
    );

    let ack_end = 1001 + DATA.len() as u32;
    let foreign = Flow {
        client: [192, 0, 2, 3],
        ..flow
    };
    assert!(
        h.feed(&foreign.tcp(false, 2001, ack_end, 0x10, b""), 3)
            .is_none()
    );
    assert!(
        h.controller
            .report(
                Report {
                    execution: 15,
                    ..bogus_proof
                },
                h.start + 3 * TICK
            )
            .is_none()
    );
    assert!(
        h.feed(&flow.tcp(false, 2001, ack_end, 0x10, b""), 3)
            .is_none()
    );
    assert!(
        h.controller
            .report(bogus_proof, h.start + 3 * TICK)
            .is_none()
    );
    let response = flow.tcp(false, 2001, ack_end, 0x18, b"ok");
    let Some(Observation::Confirmed(report)) = h.feed(&response, 3) else {
        panic!("server data with matching ACK not accepted")
    };
    let report = Report::decode(&report.encode()).unwrap();
    assert_eq!(
        h.controller.report(report, h.start + 3 * TICK),
        Some(report)
    );
    assert!(h.controller.report(report, h.start + 3 * TICK).is_none());
    assert!(h.feed(&response, 3).is_none());

    save_confirmed(&mut catalog, report, 100).unwrap();
    let dir = std::env::temp_dir().join(format!(
        "r2o-raw-catalog-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("catalog.json");
    let baseline = Catalog::default();
    baseline.save_atomic(&path, 90).unwrap();
    let baseline_bytes = std::fs::read(&path).unwrap();
    catalog.save_atomic(&path, 100).unwrap();
    let loaded = Catalog::load(&path).unwrap();
    let binding = &loaded.boxes[0].bindings[0];
    assert_eq!(binding.port, flow.port);
    assert_eq!(binding.kind, "raw");
    assert_eq!(candidate(&loaded, sample), Some((plan, true)));
    let mut other_port = sample;
    other_port.key[35..37].copy_from_slice(&8443_u16.to_be_bytes());
    assert!(!candidate(&loaded, other_port).unwrap().1);
    let mut other_profile = sample;
    other_profile.profile.tcp = 2;
    assert!(!candidate(&loaded, other_profile).unwrap().1);
    let mut udp = sample;
    udp.key[37] = 17;
    assert!(candidate(&loaded, udp).is_none());
    let mut ipv6 = sample;
    ipv6.key[0] = 6;
    ipv6.key[1..17].copy_from_slice(
        &"2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    ipv6.key[17..33].copy_from_slice(
        &"2001:db8::2"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    assert!(!candidate(&loaded, ipv6).unwrap().1);

    flow.open(&mut h.sessions, 3000);
    let next = h.measure(flow, 3001, 4, DATA);
    assert_ne!(next.generation, sample.generation);
    assert_eq!(candidate(&loaded, next), Some((plan, true)));
    let reused = h.install(next, plan, 5);
    let packet = flow.tcp(true, 3001, 2001, 0x18, DATA);
    assert!(matches!(h.feed(&packet, 6), Some(Observation::Attempt(armed)) if armed == reused));
    baseline.save_atomic(&path, 90).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), baseline_bytes);
    assert!(!candidate(&Catalog::load(&path).unwrap(), next).unwrap().1);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn raw_tcp_rejects_stale_range_rst_reused_tuple_and_expired_lease() {
    let flow = Flow::default();
    for close in [
        "partial",
        "rst",
        "generation",
        "deadline",
        "disconnect",
        "different-bytes",
        "queued-ack",
        "undated-ack",
        "same-batch-ack",
        "pre-execution",
        "send-failed",
    ] {
        let mut h = Harness::new();
        flow.open(&mut h.sessions, 1000);
        let sample = h.measure(flow, 1001, 0, DATA);
        let trial = h.install(sample, [3; 16], 1);
        let mut old_epoch = trial;
        old_epoch.sample.epoch[0] ^= 1;
        assert!(!h.raw.arm(old_epoch, h.start + TICK, 1, captured(1)));
        let sent = flow.tcp(true, 1001, 2001, 0x18, DATA);
        let end = 1001 + DATA.len() as u32;
        match close {
            "partial" => {
                assert!(h.feed(&flow.tcp(false, 2001, 1009, 0x10, b""), 2).is_none());
                assert!(!h.raw.arm(trial, h.start + 2 * TICK, 2, captured(2)));
                let new_sample = h.measure(flow, 1009, 3, &DATA[8..]);
                assert_ne!(new_sample.measurement, sample.measurement);
                assert_eq!(new_sample.seq, 1009);
            }
            "rst" => {
                assert!(h.feed(&flow.tcp(false, 2001, end, 0x14, b""), 2).is_none());
            }
            "generation" => {
                flow.open(&mut h.sessions, 3000);
            }
            "deadline" => {
                h.raw.expire(h.start + LEASE);
            }
            "disconnect" => {
                h.raw.disconnect();
            }
            "different-bytes" => {
                let mut other = DATA.to_vec();
                other[1] ^= 1;
                assert!(
                    h.feed(&flow.tcp(true, 1001, 2001, 0x18, &other), 2)
                        .is_none()
                );
            }
            "send-failed" => {
                assert!(matches!(h.feed(&sent, 2), Some(Observation::Attempt(_))));
                assert!(
                    h.raw
                        .finish(trial, None, h.start + 2 * TICK, captured(2))
                        .is_none()
                );
            }
            "queued-ack" | "undated-ack" | "same-batch-ack" => {
                assert!(matches!(h.feed(&sent, 2), Some(Observation::Attempt(_))));
                assert!(
                    h.raw
                        .finish(trial, Some(23), h.start + 2 * TICK, captured(2) + 1)
                        .is_some()
                );
                let ack = flow.tcp(false, 2001, end, 0x10, b"");
                let (batch, stamp) = match close {
                    "queued-ack" => (3, Some(captured(1))),
                    "same-batch-ack" => (2, Some(captured(3))),
                    _ => (3, None),
                };
                assert!(matches!(
                    h.feed_queued(&ack, 3, batch, stamp),
                    Some(Observation::UnprovenAck(_))
                ));
            }
            _ => {
                assert!(h.feed(&flow.tcp(false, 2001, end, 0x10, b""), 2).is_none());
            }
        }
        assert!(h.feed(&sent, 6).is_none(), "{close}");
        assert!(
            h.raw
                .finish(trial, Some(23), h.start + 6 * TICK, captured(6))
                .is_none(),
            "{close}"
        );
        assert!(
            h.feed(&flow.tcp(false, 2001, end, 0x10, b""), 7).is_none(),
            "{close}"
        );
    }
}

#[test]
fn raw_udp_saturation_preserves_tcp_slots_and_lease_cleanup() {
    let mut h = Harness::new();
    let mut udp = r2o_datapath::r2o_udp_sessions::R2oUdpSessions::new().unwrap();
    let hook = Some(r2o_datapath::netlink::R2O_NF_INET_POST_ROUTING);
    let udp_flows = (0..MAX_ACTIVE + 2)
        .map(|i| Flow {
            source_port: 39_000 + i as u16,
            ..Flow::default()
        })
        .collect::<Vec<_>>();
    for (step, now) in [h.start, h.start + TICK].into_iter().enumerate() {
        let reported = udp_flows
            .iter()
            .filter(|flow| {
                let packet = flow.udp(true, DATA);
                udp.r2o_observe_packet_at_hook(&packet, now, hook);
                h.raw
                    .udp(&packet, udp.raw_context(&packet).unwrap(), now)
                    .is_some()
            })
            .count();
        assert_eq!(
            reported, step,
            "at most one passive UDP observation is admitted"
        );
    }

    for i in 0..MAX_ACTIVE - 1 {
        let flow = Flow {
            source_port: 40_000 + i as u16,
            port: 7755 + i as u16,
            ..Flow::default()
        };
        flow.open(&mut h.sessions, 1000);
        assert_eq!(
            h.measure(flow, 1001, 2 + 2 * i as u32, DATA)
                .server()
                .port(),
            flow.port
        );
    }
    let fourth = Flow {
        port: 8000,
        ..Flow::default()
    };
    fourth.open(&mut h.sessions, 3000);
    let packet = fourth.tcp(true, 3001, 2001, 0x18, DATA);
    assert!(h.feed(&packet, 8).is_none());
    assert!(h.feed(&packet, 9).is_none());

    h.raw.expire(h.start + LEASE);
    fourth.open(&mut h.sessions, 5000);
    assert_eq!(
        h.measure(fourth, 5001, 40, DATA).server().port(),
        fourth.port
    );
}

#[test]
fn partial_tls_and_recognized_udp_keep_their_path() {
    let mut h = Harness::new();
    let flow = Flow::default();
    flow.open(&mut h.sessions, 1000);
    let partial = flow.tcp(
        true,
        1001,
        2001,
        0x18,
        b"\x16\x03\x01\x01\x00\x01\x00\x00\xfc\x03\x03",
    );
    for i in 0..3 {
        assert!(h.feed(&partial, i).is_none());
    }

    let mut udp = r2o_datapath::r2o_udp_sessions::R2oUdpSessions::new().unwrap();
    let udp_packet = flow.udp(true, DATA);
    let hook = Some(r2o_datapath::netlink::R2O_NF_INET_POST_ROUTING);
    udp.r2o_observe_packet_at_hook(&udp_packet, h.start, hook);
    assert!(
        h.raw
            .udp(&udp_packet, udp.raw_context(&udp_packet).unwrap(), h.start)
            .is_none()
    );
    udp.r2o_observe_packet_at_hook(&udp_packet, h.start + TICK, hook);
    assert!(matches!(
        h.raw.udp(&udp_packet, udp.raw_context(&udp_packet).unwrap(), h.start + TICK),
        Some((sample, false)) if sample.key[37] == 17 && sample.server().port() == flow.port
    ));
    let dns = Flow { port: 53, ..flow }.udp(true, DATA);
    for i in 0..2 {
        let now = h.start + TICK * i;
        udp.r2o_observe_packet_at_hook(&dns, now, hook);
        assert!(
            h.raw
                .udp(&dns, udp.raw_context(&dns).unwrap(), now)
                .is_none()
        );
    }
}

#[test]
fn raw_retry_moves_once_and_checks_fresh_sequence() {
    for reuse in [false, true] {
        let mut h = Harness::new();
        let first = Flow::default();
        first.open(&mut h.sessions, 1000);
        let sample = h.measure(first, 1001, 0, DATA);
        let mut catalog = Catalog::default();
        let (plan, own) = candidate(&catalog, sample).unwrap();
        assert!(!own);
        let trial = h.install(sample, plan, 1);
        let other = Flow {
            client: [192, 0, 2, 5],
            ..first
        };
        other.open(&mut h.sessions, 1200);
        assert!(
            h.feed(&other.tcp(true, 1201, 2001, 0x18, DATA), 2)
                .is_none()
        );
        let next = Flow {
            source_port: if reuse { first.source_port } else { 42111 },
            ..first
        };
        next.open(&mut h.sessions, 3000);
        let Some(Observation::Attempt(actual)) = h.feed(&next.tcp(true, 3001, 2001, 0x18, DATA), 3)
        else {
            panic!("no transfer to new connection")
        };
        assert_eq!(actual.token, trial.token);
        assert_eq!(actual.sample.seq, 3001);
        let executed = h
            .raw
            .finish(actual, Some(12), h.start + 3 * TICK, captured(3) + 1)
            .unwrap();
        assert!(h.controller.report(executed, h.start + 3 * TICK).is_none());
        let end = 3001 + DATA.len() as u32;
        assert!(h.feed(&next.tcp(false, 2001, end, 0x10, b""), 4).is_none());
        let response = next.tcp(false, 2001, end, 0x18, b"server");
        let Some(Observation::Confirmed(report)) = h.feed(&response, 5) else {
            panic!("no response proof")
        };
        let verified = h.controller.report(report, h.start + 5 * TICK).unwrap();
        save_confirmed(&mut catalog, verified, 101).unwrap();
        assert_eq!(candidate(&catalog, sample), Some((plan, true)));
        assert!(h.feed(&response, 6).is_none());
    }
}

#[test]
fn raw_ack_without_data_does_not_confirm_or_outlive_lease() {
    let mut h = Harness::new();
    let flow = Flow::default();
    flow.open(&mut h.sessions, 1000);
    let sample = h.measure(flow, 1001, 0, DATA);
    let trial = h.install(sample, candidate(&Catalog::default(), sample).unwrap().0, 1);
    let sent = flow.tcp(true, 1001, 2001, 0x18, DATA);
    assert!(matches!(h.feed(&sent, 2), Some(Observation::Attempt(_))));
    h.raw
        .finish(trial, Some(11), h.start + 2 * TICK, captured(2) + 1)
        .unwrap();
    let end = 1001 + DATA.len() as u32;
    assert!(h.feed(&flow.tcp(false, 2001, end, 0x10, b""), 3).is_none());
    h.controller.expire(h.start + TICK + LEASE);
    assert_eq!(h.controller.diagnostic_counts()[0], 0);
    assert!(
        h.feed(&flow.tcp(false, 2001, end, 0x18, b"late"), 41)
            .is_none()
    );
}

#[test]
fn raw_boundary_depends_on_header_and_rejects_invalid_wire_offsets() {
    for prefix in [2, 3, 7] {
        let mut h = Harness::new();
        let flow = Flow::default();
        flow.open(&mut h.sessions, 1000);
        let mut data = [0x88; 45];
        data[prefix - 2..prefix].copy_from_slice(&((45 - prefix) as u16).to_be_bytes());
        let mut sample = h.measure(flow, 1001, 0, &data);
        assert_eq!(sample.cut, prefix as u16);
        assert!(!sample.encode().windows(data.len()).any(|w| w == data));
        for cut in [0, 45, 46, u16::MAX] {
            sample.cut = cut;
            assert!(Sample::decode(&sample.encode()).is_none());
            assert!(candidate(&Catalog::default(), sample).is_none());
        }
    }
}

#[test]
fn raw_reply_requires_ack_of_entire_executed_range() {
    for diff in [-1, 1] {
        let mut h = Harness::new();
        let flow = Flow::default();
        flow.open(&mut h.sessions, 1000);
        let sample = h.measure(flow, 1001, 0, DATA);
        let trial = h.install(sample, candidate(&Catalog::default(), sample).unwrap().0, 1);
        assert!(matches!(
            h.feed(&flow.tcp(true, 1001, 2001, 0x18, DATA), 2),
            Some(Observation::Attempt(_))
        ));
        h.raw
            .finish(trial, Some(12), h.start + 2 * TICK, captured(2) + 1)
            .unwrap();
        let end = 1001 + DATA.len() as u32;
        assert!(
            h.feed(
                &flow.tcp(false, 2001, end.wrapping_add_signed(diff), 0x18, b"wrong"),
                3
            )
            .is_none()
        );
        assert!(
            h.feed(&flow.tcp(false, 2001, end, 0x18, b"late"), 4)
                .is_none()
        );
    }
}

#[test]
fn raw_ipv6_retry_splits_first_payload_and_warms_only_the_v6_endpoint() {
    fn v6(flow: Flow, client: bool, seq: u32, ack: u32, flags: u8, data: &[u8]) -> Vec<u8> {
        let v4 = flow.tcp(client, seq, ack, flags, data);
        let mut bytes = vec![0; 40];
        bytes[0] = 0x60;
        bytes[4..6].copy_from_slice(&((v4.len() - 20) as u16).to_be_bytes());
        bytes[6] = 6;
        bytes[7] = 64;
        for (start, src) in [(8, 12), (24, 16)] {
            bytes[start..start + 4].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
            bytes[start + 12..start + 16].copy_from_slice(&v4[src..src + 4]);
        }
        bytes.extend_from_slice(&v4[20..]);
        bytes
    }
    let mut h = Harness::new();
    let mut catalog = Catalog::default();
    let flow = Flow::default();
    let open = |h: &mut Harness, f, seq| {
        h.sessions
            .r2o_observe_tcp_packet(&v6(f, true, seq, 0, 2, b""));
        h.sessions
            .r2o_observe_tcp_packet(&v6(f, false, 2000, seq + 1, 0x12, b""));
    };
    open(&mut h, flow, 1000);
    let request = v6(flow, true, 1001, 2001, 0x18, DATA);
    assert!(h.feed(&request, 0).is_none());
    let Some(Observation::Measured(sample)) = h.feed(&request, 1) else {
        panic!("no v6 sample")
    };
    assert!(sample.server().is_ipv6());
    let (plan, own) = candidate(&catalog, sample).unwrap();
    assert!(!own);
    h.install(sample, plan, 1);
    let next = Flow {
        source_port: 40123,
        ..flow
    };
    open(&mut h, next, 3000);
    let retry = v6(next, true, 3001, 2001, 0x18, DATA);
    let Some(Observation::Attempt(actual)) = h.feed(&retry, 2) else {
        panic!("no v6 retry")
    };
    let PacketDecision::Transmit { packets, .. } =
        decide_raw_tcp_packet(plan, sample.profile, sample.cut, &retry, 1280)
    else {
        panic!("v6 split")
    };
    assert_eq!(packets.len(), 2);
    let executed = h
        .raw
        .finish(actual, Some(12), h.start + 2 * TICK, captured(2) + 1)
        .unwrap();
    assert!(h.controller.report(executed, h.start + 2 * TICK).is_none());
    let reply = v6(next, false, 2001, 3001 + DATA.len() as u32, 0x18, b"server");
    let Some(Observation::Confirmed(report)) = h.feed(&reply, 3) else {
        panic!("no v6 reply")
    };
    let verified = h.controller.report(report, h.start + 3 * TICK).unwrap();
    save_confirmed(&mut catalog, verified, 101).unwrap();
    assert_eq!(candidate(&catalog, sample), Some((plan, true)));
    flow.open(&mut h.sessions, 1000);
    let v4 = h.measure(flow, 1001, 4, DATA);
    assert!(!candidate(&catalog, v4).unwrap().1);
}
