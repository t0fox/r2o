use std::collections::VecDeque;
use std::net::SocketAddr;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use r2o_controller::direct_protection;
use r2o_controller::discovery::DiscoveryTarget;
use r2o_controller::ech::{R2oEchDnsAnswer, resolve_recovery_ech_dns};
use r2o_controller::fetch::{FetchOptions, FetchResult, verify_initial_https};
use r2o_controller::r2o_resource_limit::R2oMeasurementGate;
use r2o_core::control::{self, KEY_LEN, R2oTcpExchangeEvent};
use r2o_core::direct_guard::DirectClass;

use super::{ControlClient, R2O_SYN_PROBE_TTL, R2oSynProbe, R2oTcpHelloCache};

const CAPACITY: usize = 16;
const RETRY_DELAY: Duration = Duration::from_secs(20);

#[derive(Clone, Debug, Eq, PartialEq)]
struct Target {
    name: String,
    endpoint: SocketAddr,
    shape: u8,
}

impl Target {
    fn from_discovery(target: &DiscoveryTarget) -> Option<Self> {
        let endpoint = target.endpoint.parse::<SocketAddr>().ok()?;
        let shape = control::r2o_link_shape_tcp_context(
            control::r2o_link_shape_tcp_base(target.shape),
            target.tcp_profile(),
        );
        if target.is_excluded()
            || endpoint.port() != 443
            || !super::r2o_public_resource_ip(endpoint.ip())
            || !control::is_tcp_context_shape(shape)
        {
            return None;
        }
        r2o_controller::domain::registrable_domain(&target.host)?;
        Some(Self {
            name: target.host.to_string(),
            endpoint,
            shape,
        })
    }

    fn from_flow(target: DiscoveryTarget, probe: &R2oSynProbe) -> Option<Self> {
        if probe.host != target.endpoint {
            return None;
        }
        Self::from_discovery(&target)
    }

    /// Проверка прямого HTTPS с классификацией исхода этапа 2.
    /// Одиночная сетевая ошибка не считается подтверждённой блокировкой.
    fn verify_class(&self, mark: u32) -> (DirectClass, Option<Instant>, u8) {
        let shape = control::r2o_link_shape_tcp_base(self.shape);
        let deadline = if shape == control::SHAPE_ECH_TCP {
            let Ok(answer) = resolve_recovery_ech_dns(&self.name, mark) else {
                return (DirectClass::Inconclusive, None, self.shape);
            };
            let R2oEchDnsAnswer::NoConfig { ttl } = answer else {
                return (DirectClass::Inconclusive, None, self.shape);
            };
            Some(Instant::now() + ttl.min(control::initial_https_lease(self.shape)))
        } else {
            None
        };
        let options = FetchOptions {
            name: self.name.clone(),
            ip: Some(self.endpoint.ip()),
            port: self.endpoint.port(),
            path: "/".into(),
            deadline: Duration::from_secs(3),
            tls12: shape == control::SHAPE_LEGACY,
            wire_len: None,
            mark: Some(mark),
        };
        match verify_initial_https(&options, self.shape) {
            Ok((result, measured_shape)) => {
                if result.address != self.endpoint {
                    return (DirectClass::Inconclusive, None, measured_shape);
                }
                let mut class = direct_protection::classify_fetch_result(&result);
                if result.peer_name_ok != Some(true) && class == DirectClass::Working {
                    class = DirectClass::TlsOnly;
                }
                let expires = (class == DirectClass::Working).then(|| {
                    deadline.unwrap_or_else(|| {
                        Instant::now() + control::initial_https_lease(measured_shape)
                    })
                });
                (class, expires, measured_shape)
            }
            Err(error) => (
                direct_protection::classify_fetch_error(&error),
                None,
                self.shape,
            ),
        }
    }

    /// Сравнение прямого пути с планом: при сетевой/TLS-ошибке без
    /// локальной/DNS/тайм-аут причины делается вторая попытка, чтобы
    /// одиночный сбой не считался подтверждённой блокировкой.
    fn verify_comparison(&self, mark: u32) -> (DirectClass, Option<Instant>, u8) {
        let (first, expires, measured_shape) = self.verify_class(mark);
        if first != DirectClass::Inconclusive {
            return (first, expires, measured_shape);
        }
        let (second, second_expires, second_shape) = self.verify_class(mark);
        match second {
            DirectClass::Inconclusive | DirectClass::Blocked => {
                (DirectClass::Blocked, None, second_shape)
            }
            other => (other, second_expires, second_shape),
        }
    }

    fn verify(&self, mark: u32) -> Option<(Instant, u8)> {
        let shape = control::r2o_link_shape_tcp_base(self.shape);
        let deadline = if shape == control::SHAPE_ECH_TCP {
            // Синтетический GREASE сопоставим только при свежем отсутствии ECHConfig.
            let R2oEchDnsAnswer::NoConfig { ttl } =
                resolve_recovery_ech_dns(&self.name, mark).ok()?
            else {
                return None;
            };
            Some(Instant::now() + ttl.min(control::initial_https_lease(self.shape)))
        } else {
            None
        };
        let (result, measured_shape) = verify_initial_https(
            &FetchOptions {
                name: self.name.clone(),
                ip: Some(self.endpoint.ip()),
                port: self.endpoint.port(),
                path: "/".into(),
                deadline: Duration::from_secs(3),
                tls12: shape == control::SHAPE_LEGACY,
                wire_len: None,
                mark: Some(mark),
            },
            self.shape,
        )
        .ok()?;
        self.accepts(&result).then(|| {
            (
                deadline.unwrap_or_else(|| {
                    Instant::now() + control::initial_https_lease(measured_shape)
                }),
                measured_shape,
            )
        })
    }

    fn accepts(&self, result: &FetchResult) -> bool {
        let expected_tls = if control::r2o_link_shape_tcp_base(self.shape) == control::SHAPE_LEGACY
        {
            "1.2"
        } else {
            "1.3"
        };
        result.address == self.endpoint
            && result.tls == Some(expected_tls)
            && (200..400).contains(&result.status)
            && super::r2o_named_https_verified(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn требуется_полный_https_с_сертификатом_и_тем_же_адресом() {
        let mut response = super::super::tests::r2o_test_fetch_result();
        let target = Target {
            name: "site.example.com".into(),
            endpoint: response.address,
            shape: control::SHAPE_MODERN_TS,
        };
        assert!(!target.accepts(&response));
        response.peer_name_ok = Some(true);
        assert!(target.accepts(&response));
        response.body_bytes -= 1;
        assert!(!target.accepts(&response));
        response.body_bytes += 1;
        response.status = 302;
        response.location = "/home".into();
        assert!(target.accepts(&response));
        response.status = 451;
        assert!(!target.accepts(&response));
        response.status = 200;
        response.address.set_port(8443);
        assert!(!target.accepts(&response));
    }

    #[test]
    fn ранний_ответ_ожидает_hello_и_точное_applied() {
        let now = Instant::now();
        let (socket, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut client = ControlClient {
            socket,
            input: Default::default(),
            send_maxlen: 0,
            send_cap: Default::default(),
            pending_events: Default::default(),
            pending_applied_events: Default::default(),
            dropped_events: Default::default(),
            http_search_started: Default::default(),
            http_acknowledged_bindings: Default::default(),
            deferred_writes: Default::default(),
        };
        let endpoint = "198.51.100.20:443".parse().unwrap();
        let key = super::super::r2o_ask_flow_key("192.0.2.10".parse().unwrap(), 50_000, endpoint);
        let probes = [R2oSynProbe {
            trial_id: [1; 16],
            plan_id: [2; 16],
            flow_key: key,
            host: endpoint.to_string(),
            probe_host: endpoint.to_string(),
            family: 4,
            port: 50_000,
            shape: 0,
            candidate: 0,
            rtc_only: false,
            installed_at: now,
            deadline: now + R2O_SYN_PROBE_TTL,
        }];
        let mut hellos = R2oTcpHelloCache::default();
        let gate = R2oMeasurementGate::new(1);
        let _busy = gate.r2o_try_acquire().unwrap();
        let mut recovery = Recovery::default();
        let mut reply = R2oTcpExchangeEvent {
            key,
            first_record_type: 22,
            bytes_after_client_hello: 12,
            record_types: 4,
            server_hello: true,
            planned: false,
        };
        recovery.observe(reply, &probes, now);
        assert!(recovery.replies.is_empty());
        reply.first_record_type = b'H';
        reply.record_types = 0;
        reply.server_hello = false;
        recovery.observe(reply, &probes, now);
        recovery.service(&mut client, now, &hellos, &probes, &gate, 47);
        assert_eq!(recovery.replies.len(), 1);
        assert!(recovery.checks.is_empty());
        hellos.note(
            control::HelloEvent {
                key,
                host: Some(b"site.example.com".to_vec()),
                shape: Some(control::SHAPE_MODERN),
                r2o_wire_len: None,
                quic_snapshot: None,
                tcp_has_timestamp: Some(true),
                tcp_client_is_low: Some(true),
            },
            now,
        );
        let mut applied = control::AppliedEvent {
            key,
            plan_id: [2; 16],
            trial_id: [99; 16],
            execution_id: 1,
            binding: control::BindingContext {
                generation: 1,
                kind: 1,
                family: 4,
                shape: 0,
                temporary: true,
                epoch: [3; 16],
            },
        };
        client.remember_applied_event(applied.clone());
        recovery.service(&mut client, now, &hellos, &probes, &gate, 47);
        assert!(recovery.checks.is_empty());
        applied.trial_id = [1; 16];
        client.remember_applied_event(applied);
        recovery.service(&mut client, now, &hellos, &probes, &gate, 47);
        assert!(recovery.replies.is_empty());
        assert_eq!(
            recovery.checks.front().unwrap().0,
            Target {
                name: "site.example.com".into(),
                endpoint,
                shape: control::SHAPE_MODERN_TS,
            }
        );
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ComparisonKind {
    SynCandidate,
    OldBinding,
}

#[derive(Clone)]
struct ComparisonRequest {
    target: DiscoveryTarget,
    check: Target,
    flow_key: Option<[u8; KEY_LEN]>,
    plan_id: Option<[u8; 16]>,
    kind: ComparisonKind,
}

pub(super) struct ComparisonDone {
    pub(super) target: DiscoveryTarget,
    pub(super) flow_key: Option<[u8; KEY_LEN]>,
    pub(super) plan_id: Option<[u8; 16]>,
    pub(super) kind: ComparisonKind,
    pub(super) class: DirectClass,
}

type DirectRecoveryJob = JoinHandle<Option<(Instant, u8)>>;
type ComparisonJob = JoinHandle<(DirectClass, Option<Instant>, u8)>;

#[derive(Default)]
pub(super) struct Recovery {
    replies: Vec<(R2oTcpExchangeEvent, Instant)>,
    checks: VecDeque<(Target, Instant)>,
    attempted: VecDeque<(Target, Instant)>,
    active: Option<(Target, DirectRecoveryJob)>,
    comparisons: VecDeque<ComparisonRequest>,
    comparison_active: Option<(ComparisonRequest, ComparisonJob)>,
    completed_comparisons: VecDeque<ComparisonDone>,
}

impl Recovery {
    /// Поставить ограниченное сравнение прямого доступа с планом или
    /// перепроверку сомнительной привязки старого каталога.
    pub(super) fn queue_comparison(
        &mut self,
        target: DiscoveryTarget,
        flow_key: Option<[u8; KEY_LEN]>,
        plan_id: Option<[u8; 16]>,
        kind: ComparisonKind,
        now: Instant,
    ) -> bool {
        let Some(check) = Target::from_discovery(&target) else {
            return false;
        };
        self.comparisons.retain(|request| {
            request.flow_key != flow_key
                || request.plan_id != plan_id
                || request.target != target
                || request.kind != kind
        });
        if self.comparisons.len() >= CAPACITY {
            return false;
        }
        self.comparisons.push_back(ComparisonRequest {
            target,
            check,
            flow_key,
            plan_id,
            kind,
        });
        let _ = now;
        true
    }

    pub(super) fn take_comparison(&mut self) -> Option<ComparisonDone> {
        self.completed_comparisons.pop_front()
    }

    pub(super) fn observe(
        &mut self,
        event: R2oTcpExchangeEvent,
        probes: &[R2oSynProbe],
        now: Instant,
    ) {
        // Открытый ответ может прийти до ClientHello-события или APPLIED.
        // Он допускает только независимый замер, исключение из него не создаётся.
        if event.server_hello
            || event.record_types != 0
            || event.bytes_after_client_hello == 0
            || !event.first_record_type.is_ascii_graphic()
            || !probes
                .iter()
                .any(|probe| probe.flow_key == event.key && now < probe.deadline && !probe.rtc_only)
        {
            return;
        }
        self.replies
            .retain(|(old, expires)| now < *expires && old.key != event.key);
        if self.replies.len() < CAPACITY {
            self.replies.push((event, now + R2O_SYN_PROBE_TTL));
        }
    }

    pub(super) fn service(
        &mut self,
        client: &mut ControlClient,
        now: Instant,
        hellos: &R2oTcpHelloCache,
        probes: &[R2oSynProbe],
        gate: &R2oMeasurementGate,
        mark: u32,
    ) {
        if self
            .active
            .as_ref()
            .is_some_and(|(_, job)| job.is_finished())
            && let Some((mut target, job)) = self.active.take()
            && let Ok(Some((expires, measured_shape))) = job.join()
        {
            // Опция в первом SYN — предложение клиента. Исключение действует
            // только на профиль, который сервер согласовал на прямом сокете.
            target.shape = measured_shape;
            self.install(client, &target, expires);
        }
        if self
            .comparison_active
            .as_ref()
            .is_some_and(|(_, job)| job.is_finished())
            && let Some((mut request, job)) = self.comparison_active.take()
            && let Ok((class, expires, measured_shape)) = job.join()
        {
            request.check.shape = measured_shape;
            if class == DirectClass::Working
                && let Some(expires) = expires
            {
                self.install(client, &request.check, expires);
            }
            if self.completed_comparisons.len() >= CAPACITY {
                self.completed_comparisons.pop_front();
            }
            self.completed_comparisons.push_back(ComparisonDone {
                target: request.target,
                flow_key: request.flow_key,
                plan_id: request.plan_id,
                kind: request.kind,
                class,
            });
        }
        if self.replies.is_empty()
            && self.checks.is_empty()
            && self.comparisons.is_empty()
            && self.comparison_active.is_none()
        {
            return;
        }

        self.checks.retain(|(_, expires)| now < *expires);
        self.attempted
            .retain(|(_, started)| now.saturating_duration_since(*started) < RETRY_DELAY);
        self.replies.retain(|(reply, expires)| {
            let Some(probe) = probes.iter().find(|probe| probe.flow_key == reply.key) else {
                return false;
            };
            if now >= *expires || now >= probe.deadline {
                return false;
            }
            if !reply.planned && client.r2o_executed_syn_probe(&reply.key, probes).is_none() {
                return true;
            }
            let Some(flow) = hellos.target_for_tcp_flow(&reply.key, now) else {
                return true;
            };
            if let Some(target) = Target::from_flow(flow, probe)
                && self.checks.len() < CAPACITY
                && !self
                    .checks
                    .iter()
                    .chain(&self.attempted)
                    .any(|(item, _)| item == &target)
                && !self
                    .active
                    .as_ref()
                    .is_some_and(|(item, _)| item == &target)
            {
                self.checks.push_back((target, *expires));
            }
            false
        });
        if self.active.is_none()
            && !self.checks.is_empty()
            && let Some(permit) = gate.r2o_try_acquire_queued()
            && let Some((target, _)) = self.checks.pop_front()
        {
            let query = target.clone();
            if let Ok(job) = std::thread::Builder::new()
                .name("r2o-direct-https".into())
                .spawn(move || {
                    let _permit = permit;
                    query.verify(mark)
                })
            {
                if self.attempted.len() == CAPACITY {
                    self.attempted.pop_front();
                }
                self.attempted.push_back((target.clone(), now));
                self.active = Some((target, job));
            }
        }
        if self.comparison_active.is_none()
            && !self.comparisons.is_empty()
            && let Some(permit) = gate.r2o_try_acquire_queued()
            && let Some(request) = self.comparisons.pop_front()
        {
            let query = request.check.clone();
            if let Ok(job) = std::thread::Builder::new()
                .name("r2o-direct-compare".into())
                .spawn(move || {
                    let _permit = permit;
                    query.verify_comparison(mark)
                })
            {
                self.comparison_active = Some((request, job));
            }
        }
    }

    fn install(&self, client: &mut ControlClient, target: &Target, expires: Instant) {
        let lease = expires.saturating_duration_since(Instant::now());
        let Ok(command) = control::encode_set_initial_https_direct(
            &target.name,
            target.endpoint,
            target.shape,
            lease,
        ) else {
            return;
        };
        let result = super::random_id()
            .map_err(|error| error.to_string())
            .and_then(|id| {
                super::control_frame_with_area_id(&command, id).map_err(|error| error.to_string())
            })
            .and_then(|command| {
                client
                    .exchange_command_with_timeout(
                        &command,
                        control::COMMAND_SET_BYPASS,
                        Duration::from_millis(250),
                    )
                    .map_err(|error| error.to_string())
            });
        match result {
            Ok(ack) if ack.ok => println!(
                "{} {}: прямой HTTPS подтверждён, стартовая проба пропускается на {} с",
                target.name,
                target.endpoint,
                lease.as_secs()
            ),
            other => eprintln!(
                "{} {}: исключение стартовой пробы не подтверждено: {other:?}",
                target.name, target.endpoint
            ),
        }
    }
}
