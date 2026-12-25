//! Одно пассивное наблюдение клиента, специфичное для конечной точки, после неоднозначного
//! зондирования CDN.
use super::{R2oLateRxInput, R2oLateRxKey, R2oLateRxOutcome, flow_socket_addresses};
use r2o_controller::discovery::DiscoveryTarget;
use r2o_controller::fetch::{FetchOptions, R2oFetchHttpOutcome};
use r2o_controller::r2o_late_rx::LateRxSignal;
use r2o_core::control::{HelloEvent, KEY_LEN, R2oTcpExchangeEvent, SHAPE_LEGACY};
use r2o_datapath::conntrack::{R2oConntrackClient, R2oConntrackTuple, tuple_from_socket_addrs};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const CAPACITY: usize = 16;
const LIFETIME: Duration = Duration::from_secs(60);
const INTERVAL: Duration = Duration::from_millis(500);

#[derive(Default)]
pub(super) struct Followups {
    slots: Vec<Slot>,
    socket: Option<R2oConntrackClient>,
    next_poll: Option<Instant>,
}

struct Slot {
    origin: R2oLateRxKey,
    until: Instant,
    threshold: u64,
    state: State,
}

enum State {
    Waiting,
    Watching(Transfer),
    Finished,
}

struct Transfer {
    key: [u8; KEY_LEN],
    tuple: R2oConntrackTuple,
    target: DiscoveryTarget,
    wire_len: usize,
    tls: bool,
    planned: bool,
    baseline: Option<Sample>,
    last_sent: u64,
    last_growth: Option<Instant>,
}

#[derive(Clone, Copy)]
struct Sample {
    id: u32,
    sent: u64,
    received: u64,
    at: Instant,
}

#[derive(Debug, PartialEq)]
enum Verdict {
    Pending,
    Progress,
    Recheck,
    Lost,
}

impl Transfer {
    fn observe(&mut self, sample: Sample, threshold: u64) -> Verdict {
        let Some(base) = self.baseline else {
            self.baseline = Some(sample);
            self.last_sent = sample.sent;
            return Verdict::Pending;
        };
        let reset = sample.sent < self.last_sent || sample.received < base.received;
        if sample.id != base.id || reset {
            return Verdict::Lost;
        }
        // Conntrack подсчитывает байты передачи, включая повторные передачи. Это свидетельствует
        // только о трафике и никогда не должно подтверждать привязку каталога.
        if self.tls && sample.received >= threshold && sample.received > base.received {
            return Verdict::Progress;
        }
        let sent = std::mem::replace(&mut self.last_sent, sample.sent);
        if sample.received != base.received {
            self.last_growth = None;
            self.baseline = Some(sample);
        } else if self.tls && sample.sent > sent {
            let previous = self.last_growth.replace(sample.at);
            let gap = Duration::from_secs(5);
            if previous.is_none_or(|t| sample.at.saturating_duration_since(t) > gap) {
                self.baseline = Some(Sample { sent, ..sample });
            } else if sample.sent - base.sent >= 3
                && sample.at.saturating_duration_since(base.at) >= Duration::from_secs(3)
            {
                return Verdict::Recheck;
            }
        }
        Verdict::Pending
    }
}

impl Followups {
    pub(super) fn arm(&mut self, outcome: &R2oLateRxOutcome, now: Instant) {
        let rx = &outcome.result;
        let short = rx.short_bytes.is_some()
            && rx.first.as_ref().is_some_and(|response| {
                response.complete
                    && matches!(response.status, 403 | 404)
                    && !response.cloudflare_challenge
                    && response.http_outcome != R2oFetchHttpOutcome::LegalDenial
            });
        if !short && rx.evidence.is_none() {
            return;
        }
        let limit = rx.evidence.as_ref().map_or(0, |cut| u64::from(cut.cut_kb));
        self.reserve(&outcome.key, (limit + 16) * 1024, now);
    }

    fn reserve(&mut self, key: &R2oLateRxKey, threshold: u64, now: Instant) {
        self.slots.retain(|slot| now < slot.until);
        if self.slots.len() >= CAPACITY
            || self.slots.iter().any(|slot| {
                slot.origin.client == key.client
                    && slot.origin.target.host == key.target.host
                    && slot.origin.target.shape == key.target.shape
                    && slot.origin.target.tcp_profile == key.target.tcp_profile
                    && slot.origin.mark == key.mark
                    && port(&slot.origin.target) == port(&key.target)
            })
        {
            return;
        }
        self.slots.push(Slot {
            origin: key.clone(),
            until: now + LIFETIME,
            threshold,
            state: State::Waiting,
        });
    }

    pub(super) fn hello(&mut self, hello: &HelloEvent, mark: Option<u32>, now: Instant) {
        if self.slots.is_empty() || hello.key[37] != 6 {
            return;
        }
        // Новый HELLO для повторно используемого кортежа делает предыдущее наблюдение
        // недействительным.
        for slot in &mut self.slots {
            if matches!(&slot.state, State::Watching(flow) if flow.key == hello.key) {
                slot.state = State::Finished;
            }
        }
        let (Some(low), Some(wire_len)) = (hello.tcp_client_is_low, hello.r2o_wire_len) else {
            return;
        };
        let (client, server) = flow_socket_addresses(&hello.key, low);
        let Some(slot) = self.slots.iter_mut().find(|slot| {
            let origin = &slot.origin;
            now < slot.until
                && matches!(slot.state, State::Waiting)
                && client.ip() == origin.client
                && origin.mark == mark.unwrap_or(0)
                && hello.shape == Some(origin.target.shape)
                && hello.key[0] == origin.target.family
                && origin.target.tcp_profile
                    == r2o_core::control::tcp_profile_from_has_timestamp(hello.tcp_has_timestamp)
                && port(&origin.target) == Some(server.port())
                && hello
                    .host
                    .as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case(origin.target.host.as_bytes()))
        }) else {
            return;
        };
        let Some(target) = DiscoveryTarget::from_event(hello) else {
            return;
        };
        let Some(tuple) = tuple_from_socket_addrs(client, server) else {
            return;
        };
        if slot.origin.target.endpoint != target.endpoint {
            println!("RX {}: адрес CDN изменился, проверяю {server}", target.host);
        }
        slot.state = State::Watching(Transfer {
            key: hello.key,
            tuple,
            target,
            wire_len,
            tls: false,
            planned: false,
            baseline: None,
            last_sent: 0,
            last_growth: None,
        });
    }

    pub(super) fn exchange(&mut self, event: &R2oTcpExchangeEvent) {
        for slot in &mut self.slots {
            if let State::Watching(flow) = &mut slot.state
                && flow.key == event.key
            {
                flow.tls |= event.server_hello && event.record_types & 8 != 0;
                flow.planned |= event.planned;
            }
        }
    }

    pub(super) fn poll(&mut self, now: Instant, mark: Option<u32>) -> Option<R2oLateRxInput> {
        if self.slots.is_empty() || self.next_poll.is_some_and(|next| now < next) {
            return None;
        }
        self.next_poll = Some(now + INTERVAL);
        self.slots.retain(|slot| now < slot.until);
        if self.slots.is_empty() {
            self.socket = None;
        }
        let socket = &mut self.socket;
        Self::sample(&mut self.slots, now, mark, |tuple| {
            if socket.is_none() {
                *socket = R2oConntrackClient::open_unprobed();
            }
            socket.as_mut()?.tcp_download(tuple)
        })
    }

    fn sample(
        slots: &mut [Slot],
        now: Instant,
        mark: Option<u32>,
        mut read: impl FnMut(&R2oConntrackTuple) -> Option<(u32, u64, u64)>,
    ) -> Option<R2oLateRxInput> {
        for slot in slots {
            let State::Watching(flow) = &mut slot.state else {
                continue;
            };
            if slot.origin.mark != mark.unwrap_or(0) {
                slot.state = State::Finished;
                continue;
            }
            let Some((id, sent, received)) = read(&flow.tuple) else {
                slot.state = State::Finished;
                continue;
            };
            let sample = Sample {
                id,
                sent,
                received,
                at: now,
            };
            match flow.observe(sample, slot.threshold) {
                Verdict::Pending => continue,
                Verdict::Lost => {}
                Verdict::Progress => {
                    println!(
                        "RX {} {}: трафик продолжается, получено {received} байт по conntrack",
                        flow.target.host, flow.target.endpoint
                    );
                }
                Verdict::Recheck => {
                    let target = flow.target.clone();
                    let peer = target.endpoint.parse::<SocketAddr>().ok()?;
                    let input = R2oLateRxInput {
                        signal: LateRxSignal::Stall {
                            server_hello: true,
                            packets: 0,
                        },
                        client: slot.origin.client,
                        planned: flow.planned,
                        options: FetchOptions {
                            name: target.host.to_string(),
                            ip: Some(peer.ip()),
                            port: peer.port(),
                            path: "/".into(),
                            deadline: Duration::from_secs(6),
                            tls12: target.shape == SHAPE_LEGACY,
                            wire_len: Some(flow.wire_len),
                            mark,
                        },
                        discovery_target: Some(target),
                        alternate_path: None,
                    };
                    slot.state = State::Finished;
                    input.options.validate().ok()?;
                    return Some(input);
                }
            }
            slot.state = State::Finished;
        }
        None
    }
}

fn port(target: &DiscoveryTarget) -> Option<u16> {
    Some(target.endpoint.parse::<SocketAddr>().ok()?.port())
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2o_core::control::SHAPE_MODERN;

    fn hello() -> HelloEvent {
        let mut key = [0; KEY_LEN];
        key[0] = 4;
        key[1..5].copy_from_slice(&[10, 0, 0, 1]);
        key[17..21].copy_from_slice(&[93, 184, 216, 34]);
        key[33..35].copy_from_slice(&50100_u16.to_be_bytes());
        key[35..37].copy_from_slice(&443_u16.to_be_bytes());
        key[37] = 6;
        HelloEvent {
            key,
            host: Some(b"example.com".to_vec()),
            shape: Some(SHAPE_MODERN),
            r2o_wire_len: Some(1530),
            tcp_client_is_low: Some(true),
            tcp_has_timestamp: Some(true),
            quic_snapshot: None,
        }
    }

    fn reserve(now: Instant) -> Followups {
        let mut target = DiscoveryTarget::from_event(&hello()).unwrap();
        target.endpoint = "93.184.216.33:443".into();
        let key = R2oLateRxKey {
            target,
            client: "10.0.0.1".parse().unwrap(),
            signal: LateRxSignal::Reset,
            planned: false,
            wire_len: Some(1510),
            mark: 7,
            route: None,
        };
        let mut checks = Followups::default();
        checks.reserve(&key, 16384, now);
        checks.reserve(&key, 16384, now);
        assert_eq!(checks.slots.len(), 1);
        checks
    }

    #[test]
    fn only_one_compatible_client_attempt_can_move_to_another_cdn_ip() {
        let now = Instant::now();
        let mut checks = reserve(now);
        let mut other = hello();
        other.key[4] = 2;
        checks.hello(&other, Some(7), now);
        other = hello();
        other.shape = Some(SHAPE_LEGACY);
        checks.hello(&other, Some(7), now);
        other = hello();
        other.key[36] = 1;
        checks.hello(&other, Some(7), now);
        checks.hello(&hello(), Some(8), now);
        assert!(matches!(checks.slots[0].state, State::Waiting));
        checks.hello(&hello(), Some(7), now);
        let mut next = hello();
        next.key[20] = 35;
        checks.hello(&next, Some(7), now);
        let State::Watching(flow) = &checks.slots[0].state else {
            panic!("missing follow-up");
        };
        assert_eq!(flow.target.endpoint, "93.184.216.34:443");
        assert_eq!(flow.wire_len, 1530);
        checks.hello(&hello(), Some(7), now);
        assert!(matches!(checks.slots[0].state, State::Finished));
        let mut expired = reserve(now);
        expired.hello(&hello(), Some(7), now + LIFETIME);
        assert!(matches!(expired.slots[0].state, State::Waiting));
    }

    #[test]
    fn recheck_uses_the_new_endpoint_and_runs_once() {
        let start = Instant::now();
        let mut checks = reserve(start);
        checks.hello(&hello(), Some(7), start);
        checks.exchange(&R2oTcpExchangeEvent {
            key: hello().key,
            first_record_type: 22,
            bytes_after_client_hello: 6000,
            record_types: 12,
            server_hello: true,
            planned: true,
        });
        let mut sample = |seconds, sent| {
            let now = start + Duration::from_secs(seconds);
            Followups::sample(&mut checks.slots, now, Some(7), |tuple| {
                assert_eq!(&tuple.destination[..4], &[93, 184, 216, 34]);
                Some((42, sent, 6000))
            })
        };
        assert!(sample(0, 5).is_none());
        assert!(sample(1, 6).is_none());
        let retry = sample(4, 8).unwrap();
        assert_eq!(retry.options.ip.unwrap().to_string(), "93.184.216.34");
        assert_eq!(retry.options.wire_len, Some(1530));
        assert_eq!(retry.options.mark, Some(7));
        assert!(retry.planned);
        assert!(sample(8, 12).is_none());
    }

    #[test]
    fn idle_bursts_missing_tls_and_recycled_connections_are_not_stalls() {
        let start = Instant::now();
        let mut checks = reserve(start);
        checks.hello(&hello(), Some(7), start);
        let State::Watching(flow) = &mut checks.slots[0].state else {
            panic!("missing flow");
        };
        let sample = |seconds, sent, received| Sample {
            id: 11,
            sent,
            received,
            at: start + Duration::from_secs(seconds),
        };
        let pending = Verdict::Pending;
        assert_eq!(flow.observe(sample(0, 5, 6000), 16384), pending);
        assert_eq!(flow.observe(sample(4, 9, 6000), 16384), pending);
        flow.tls = true;
        assert_eq!(flow.observe(sample(5, 10, 6000), 16384), pending);
        assert_eq!(flow.observe(sample(9, 10, 6000), 16384), pending);
        assert_eq!(flow.observe(sample(15, 15, 6000), 16384), pending);
        assert_eq!(flow.observe(sample(18, 16, 6000), 16384), Verdict::Recheck);
        let mut recycled = sample(19, 17, 20000);
        recycled.id = 12;
        assert_eq!(flow.observe(recycled, 16384), Verdict::Lost);
        assert_eq!(flow.observe(sample(19, 2, 6000), 16384), Verdict::Lost);
        assert_eq!(
            flow.observe(sample(19, 17, 20000), 16384),
            Verdict::Progress
        );
    }
}
