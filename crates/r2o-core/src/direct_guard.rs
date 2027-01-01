//! Точечная защита подтверждённого прямого доступа от автоматических планов.
//!
//! Модуль не зависит от каталога и сетевых типов контроллера: он хранит
//! ограниченное состояние в памяти процесса и отвечает на один вопрос —
//! подтверждён ли прямой путь для точной области `GuardScope`.
//!
//! Область задают имя, точный адрес и порт, семейство, транспорт, базовая форма
//! TLS, TCP-профиль и WAN (`network_id`). CDN-кластер хранится только как
//! подсказка для выбора кандидата и не расширяет область защиты: смена IP,
//! порта или WAN требует свежей проверки. Нулевые старые `tcp_profile`/`network_id`
//! остаются совместимыми wildcard-значениями; неизвестная сеть
//! (`UNKNOWN_NETWORK_ID`) чужую известную сеть не наследует.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::control::r2o_link_shape_tcp_base;

/// Предел записей прямых исходов в памяти процесса.
pub const DIRECT_RECORD_CAPACITY: usize = 256;
/// Срок прямого подтверждения в памяти.
pub const DIRECT_RECORD_TTL_MS: u64 = 6 * 60 * 60 * 1000;
/// Короткий срок подтверждённого блока: после него защита снова проверяется.
pub const BLOCKED_RECORD_TTL_MS: u64 = 10 * 60 * 1000;
/// Значение `network_id`, когда текущая сеть ещё не определена.
pub const UNKNOWN_NETWORK_ID: u64 = u64::MAX - 1;

/// Область действия прямого подтверждения и автоматического плана.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuardScope {
    host: Arc<str>,
    endpoint: Option<SocketAddr>,
    family: u8,
    transport: u8,
    /// Базовая форма потока: контекстные формы 8–13 приводятся к 1/2/6.
    shape: u8,
    tcp_profile: u8,
    network_id: u64,
    cluster_id: u32,
    cluster_id_legacy: u32,
}

impl GuardScope {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        host: impl Into<Arc<str>>,
        endpoint: Option<SocketAddr>,
        family: u8,
        transport: u8,
        shape: u8,
        tcp_profile: u8,
        network_id: u64,
        cluster_id: u32,
        cluster_id_legacy: u32,
    ) -> Self {
        let host = host.into();
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        Self {
            host: Arc::from(host),
            endpoint,
            family,
            transport,
            shape: if shape == 0 {
                0
            } else {
                r2o_link_shape_tcp_base(shape)
            },
            tcp_profile,
            network_id,
            cluster_id,
            cluster_id_legacy,
        }
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn endpoint(&self) -> Option<SocketAddr> {
        self.endpoint
    }

    pub fn family(&self) -> u8 {
        self.family
    }

    pub fn transport(&self) -> u8 {
        self.transport
    }

    pub fn shape(&self) -> u8 {
        self.shape
    }

    pub fn tcp_profile(&self) -> u8 {
        self.tcp_profile
    }

    pub fn network_id(&self) -> u64 {
        self.network_id
    }

    pub fn cluster_id(&self) -> u32 {
        self.cluster_id
    }

    pub fn cluster_id_legacy(&self) -> u32 {
        self.cluster_id_legacy
    }

    /// Совместимость сохранённой области с текущим наблюдением.
    ///
    /// ECH и обычный TLS 1.3 одной базовой формы считаются совместимыми,
    /// как и в `GroupKey::shape_fits`; TLS 1.2 и QUIC не смешиваются.
    /// Адрес, порт, профиль TCP, транспорт, семейство и WAN проверяются
    /// раздельно. CDN-кластер намеренно не участвует в сравнении: это лишь
    /// подсказка ранжирования, а не доказательство прямого доступа.
    pub fn matches(&self, other: &Self) -> bool {
        self.host.eq_ignore_ascii_case(&other.host)
            && self.endpoint == other.endpoint
            && self.family == other.family
            && self.transport == other.transport
            && shape_fits(self.shape, other.shape)
            && profile_fits(self.tcp_profile, other.tcp_profile)
            && network_fits(self.network_id, other.network_id)
    }

    /// Точное совпадение области подтверждения без CDN-подсказки.
    /// Используется для адресных записей вроде `SET_BYPASS`, которые
    /// нельзя переносить на другой endpoint, порт, профиль или WAN.
    pub fn same_exact_scope(&self, other: &Self) -> bool {
        self.host.eq_ignore_ascii_case(&other.host)
            && self.endpoint == other.endpoint
            && self.family == other.family
            && self.transport == other.transport
            && self.shape == other.shape
            && self.tcp_profile == other.tcp_profile
            && self.network_id == other.network_id
    }
}

fn shape_fits(left: u8, right: u8) -> bool {
    if left == 0 || right == 0 {
        return true;
    }
    let left = r2o_link_shape_tcp_base(left);
    let right = r2o_link_shape_tcp_base(right);
    left == right
        || matches!(
            (left, right),
            (crate::control::SHAPE_MODERN, crate::control::SHAPE_ECH_TCP)
                | (crate::control::SHAPE_ECH_TCP, crate::control::SHAPE_MODERN)
        )
}

fn profile_fits(saved: u8, observed: u8) -> bool {
    // 0 — только явный wildcard старых записей и QUIC/неизвестного профиля.
    saved == observed || saved == 0 && observed == 0
}

fn network_fits(saved: u64, observed: u64) -> bool {
    if saved == 0 || observed == 0 {
        return true;
    }
    if saved == UNKNOWN_NETWORK_ID || observed == UNKNOWN_NETWORK_ID {
        // Неизвестная сеть не наследует известную, но совпадает сама с собой
        // до первого определения сети.
        return saved == observed;
    }
    saved == observed
}

/// Итог классификации одного замера прямого доступа.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DirectClass {
    /// Полный полезный прикладной обмен (например, 2xx/3xx с проверенным телом).
    Working,
    /// Сервер ответил полностью, но это не доказательство полезного обмена:
    /// 4xx/5xx, CAPTCHA или иной полный ответ без `application_verified`.
    /// Для защиты прямого доступа адрес рабочий, план не нужен.
    Reachable,
    /// Видно только TLS-рукопожатие/ServerHello без прикладного обмена.
    TlsOnly,
    /// Подтверждённый блок: фильтр-страница или доказанный обрыв.
    Blocked,
    /// Локальная ошибка сокета, маршрута или ресурса замера.
    LocalError,
    /// Ошибка DNS/имени.
    DnsFailure,
    /// Одиночный тайм-аут или временный сетевой сбой.
    Timeout,
    /// Ответ получен не полностью.
    Incomplete,
    /// Неопределённый исход.
    #[default]
    Inconclusive,
}

impl DirectClass {
    /// Прямой путь признан рабочим для защиты от автоматических планов.
    pub fn protects_direct(self) -> bool {
        matches!(self, Self::Working | Self::Reachable)
    }

    /// Исход не доказывает ни прямой работоспособности, ни блокировки.
    pub fn uncertain(self) -> bool {
        matches!(
            self,
            Self::TlsOnly
                | Self::LocalError
                | Self::DnsFailure
                | Self::Timeout
                | Self::Incomplete
                | Self::Inconclusive
        )
    }
}

/// Наблюдение, из которого выводится [`DirectClass`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProbeObservation {
    pub tls_verified: bool,
    pub name_verified: bool,
    pub endpoint_mismatch: bool,
    pub complete: bool,
    pub application_verified: bool,
    pub status: u16,
    pub challenge: bool,
    pub blocked_response: bool,
    pub legal_denial: bool,
    pub local_error: bool,
    pub dns_error: bool,
    pub timed_out: bool,
    pub network_transient: bool,
    pub server_hello: bool,
    /// Подтверждённый повторяемый обрыв, а не одиночный тайм-аут.
    pub definite_block: bool,
}

/// Классифицировать прямой замер: рабочий/отвечающий путь защищается,
/// неопределённые и локальные ошибки не считаются блокировкой.
pub fn classify_probe(observation: &ProbeObservation) -> DirectClass {
    let o = observation;
    if o.local_error {
        return DirectClass::LocalError;
    }
    if o.dns_error {
        return DirectClass::DnsFailure;
    }
    if o.network_transient {
        return DirectClass::Timeout;
    }
    if o.endpoint_mismatch {
        return DirectClass::Inconclusive;
    }
    if o.challenge {
        return if o.complete || o.status > 0 {
            DirectClass::Reachable
        } else {
            DirectClass::Incomplete
        };
    }
    if o.blocked_response {
        return if o.complete {
            DirectClass::Blocked
        } else {
            DirectClass::Incomplete
        };
    }
    if o.legal_denial && o.status > 0 {
        return if o.complete {
            DirectClass::Reachable
        } else {
            DirectClass::Incomplete
        };
    }
    if o.status > 0 {
        if !o.complete {
            return DirectClass::Incomplete;
        }
        if o.application_verified
            && o.tls_verified
            && o.name_verified
            && (o.status == 101 || (200..400).contains(&o.status))
        {
            return DirectClass::Working;
        }
        return DirectClass::Reachable;
    }
    if o.timed_out {
        return DirectClass::Timeout;
    }
    if o.definite_block {
        return DirectClass::Blocked;
    }
    if o.server_hello || o.tls_verified {
        return DirectClass::TlsOnly;
    }
    DirectClass::Inconclusive
}

#[derive(Clone, Debug)]
struct DirectRecord {
    scope: GuardScope,
    class: DirectClass,
    expires_at_ms: u64,
}

/// Ограниченное состояние защиты прямого доступа в памяти процесса.
#[derive(Default)]
pub struct DirectGuard {
    direct: VecDeque<DirectRecord>,
}

impl DirectGuard {
    pub fn new() -> Self {
        Self::default()
    }

    fn prune(&mut self, now_ms: u64) {
        while self
            .direct
            .front()
            .is_some_and(|record| record.expires_at_ms <= now_ms)
        {
            self.direct.pop_front();
        }
    }

    /// Записать прямой исход. Неопределённые исходы не перекрывают уже
    /// подтверждённую работоспособность, а подтверждённый блок снимает её.
    pub fn note_direct(&mut self, scope: GuardScope, class: DirectClass, now_ms: u64) {
        self.prune(now_ms);
        if class.uncertain() && class != DirectClass::TlsOnly {
            return;
        }
        if class == DirectClass::TlsOnly {
            // TLS-восстановление хранится отдельно от прикладного успеха:
            // оно не защищает прямой путь и не считается блокировкой, но
            // позволяет сравнить стадию плана с прямым замером. Более
            // сильные подтверждения (Working/Reachable/Blocked) не понижаем.
            if self.direct.iter().any(|record| {
                record.expires_at_ms > now_ms
                    && record.class != DirectClass::TlsOnly
                    && record.scope.matches(&scope)
            }) {
                return;
            }
            if let Some(record) = self.direct.iter_mut().rev().find(|record| {
                record.scope.matches(&scope)
                    && record.class == DirectClass::TlsOnly
                    && record.expires_at_ms > now_ms
            }) {
                record.expires_at_ms = record
                    .expires_at_ms
                    .max(now_ms.saturating_add(DIRECT_RECORD_TTL_MS));
                return;
            }
            self.direct.push_back(DirectRecord {
                scope,
                class,
                expires_at_ms: now_ms.saturating_add(DIRECT_RECORD_TTL_MS),
            });
            while self.direct.len() > DIRECT_RECORD_CAPACITY {
                self.direct.pop_front();
            }
            return;
        }
        if class == DirectClass::Blocked {
            self.direct.retain(|record| {
                !(record.scope.matches(&scope)
                    && record.expires_at_ms > now_ms
                    && record.class.protects_direct())
            });
            self.direct.push_back(DirectRecord {
                scope,
                class,
                expires_at_ms: now_ms.saturating_add(BLOCKED_RECORD_TTL_MS),
            });
            while self.direct.len() > DIRECT_RECORD_CAPACITY {
                self.direct.pop_front();
            }
            return;
        }
        let ttl = DIRECT_RECORD_TTL_MS;
        // Не понижаем Working до Reachable.
        if class == DirectClass::Reachable
            && self.direct.iter().any(|record| {
                record.class == DirectClass::Working
                    && record.expires_at_ms > now_ms
                    && record.scope.matches(&scope)
            })
        {
            return;
        }
        self.direct.retain(|record| {
            !(record.scope.matches(&scope)
                && record.expires_at_ms > now_ms
                && record.class != class)
        });
        if let Some(record) = self
            .direct
            .iter_mut()
            .rev()
            .find(|record| record.scope.matches(&scope) && record.class == class)
        {
            record.expires_at_ms = record.expires_at_ms.max(now_ms.saturating_add(ttl));
            return;
        }
        self.direct.push_back(DirectRecord {
            scope,
            class,
            expires_at_ms: now_ms.saturating_add(ttl),
        });
        while self.direct.len() > DIRECT_RECORD_CAPACITY {
            self.direct.pop_front();
        }
    }

    /// Последний известный прямой исход для совместимой области.
    pub fn direct_state(&self, scope: &GuardScope, now_ms: u64) -> Option<DirectClass> {
        self.direct
            .iter()
            .rev()
            .find(|record| record.expires_at_ms > now_ms && record.scope.matches(scope))
            .map(|record| record.class)
    }

    /// Прямой доступ подтверждён как рабочий (включая полный HTTP-ответ
    /// 4xx/5xx/CAPTCHA): автоматические планы для этой области не нужны.
    pub fn direct_protected(&self, scope: &GuardScope, now_ms: u64) -> bool {
        self.direct.iter().any(|record| {
            record.expires_at_ms > now_ms
                && record.class.protects_direct()
                && record.scope.matches(scope)
        })
    }

    /// Проверить защиту по произвольному предикату области без создания
    /// временных `GuardScope` для каждой формы/профиля (ранний SYN).
    pub fn direct_protected_matching(
        &self,
        now_ms: u64,
        mut predicate: impl FnMut(&GuardScope) -> bool,
    ) -> bool {
        self.direct.iter().any(|record| {
            record.expires_at_ms > now_ms
                && record.class.protects_direct()
                && predicate(&record.scope)
        })
    }

    /// Независимое наблюдение работоспособности другого транспорта (TCP/QUIC)
    /// в совместимом контексте: то же имя, точный endpoint, семейство и WAN.
    /// Профиль TCP и форма относятся к своему транспорту и между TCP/QUIC не
    /// смешиваются; CDN-кластер не расширяет область.
    pub fn other_transport_protected(&self, scope: &GuardScope, now_ms: u64) -> bool {
        self.direct.iter().any(|record| {
            record.expires_at_ms > now_ms
                && record.class.protects_direct()
                && record.scope.host.eq_ignore_ascii_case(&scope.host)
                && record.scope.endpoint == scope.endpoint
                && record.scope.family == scope.family
                && record.scope.transport != scope.transport
                && network_fits(record.scope.network_id, scope.network_id)
                && match record.scope.transport {
                    17 => record.scope.shape == crate::control::SHAPE_QUIC,
                    6 => {
                        record.scope.shape != crate::control::SHAPE_QUIC
                            && record.scope.shape != crate::control::SHAPE_VOICE
                    }
                    _ => false,
                }
        })
    }

    /// Есть ли подтверждённый прямой доступ того же имени в совместимом
    /// транспорте/форме/профиле/WAN, но на другом endpoint (IP или порт).
    /// Широкая именная привязка в таком конфликте не должна устанавливаться
    /// автоматически и снимать защиту рабочего адреса.
    pub fn other_endpoint_protected(&self, scope: &GuardScope, now_ms: u64) -> bool {
        self.direct.iter().any(|record| {
            record.expires_at_ms > now_ms
                && record.class.protects_direct()
                && record.scope.host.eq_ignore_ascii_case(&scope.host)
                && record.scope.family == scope.family
                && record.scope.transport == scope.transport
                && shape_fits(record.scope.shape, scope.shape)
                && profile_fits(record.scope.tcp_profile, scope.tcp_profile)
                && network_fits(record.scope.network_id, scope.network_id)
                && record.scope.endpoint != scope.endpoint
        })
    }
}

#[cfg(test)]
impl DirectGuard {
    fn len(&self) -> usize {
        self.direct.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(host: &str, shape: u8, profile: u8) -> GuardScope {
        GuardScope::new(
            host,
            Some("198.51.100.10:443".parse().unwrap()),
            4,
            6,
            shape,
            profile,
            77,
            0x100,
            0,
        )
    }

    #[test]
    fn classification_separates_direct_working_reachable_and_false_triggers() {
        let working = ProbeObservation {
            tls_verified: true,
            name_verified: true,
            complete: true,
            application_verified: true,
            status: 200,
            ..ProbeObservation::default()
        };
        assert_eq!(classify_probe(&working), DirectClass::Working);

        for status in [403, 404, 500] {
            let reachable = ProbeObservation {
                complete: true,
                status,
                ..ProbeObservation::default()
            };
            assert_eq!(classify_probe(&reachable), DirectClass::Reachable);
        }

        for observation in [
            ProbeObservation {
                complete: false,
                status: 403,
                ..ProbeObservation::default()
            },
            ProbeObservation {
                timed_out: true,
                ..ProbeObservation::default()
            },
            ProbeObservation {
                local_error: true,
                ..ProbeObservation::default()
            },
            ProbeObservation {
                dns_error: true,
                ..ProbeObservation::default()
            },
            ProbeObservation::default(),
            ProbeObservation {
                server_hello: true,
                ..ProbeObservation::default()
            },
        ] {
            let class = classify_probe(&observation);
            assert!(!class.protects_direct());
            assert_ne!(class, DirectClass::Blocked);
            assert!(class.uncertain());
        }
    }

    #[test]
    fn guard_keeps_direct_protection_exact_and_bounded() {
        let mut guard = DirectGuard::new();
        let target = scope("direct.example", 6, 2);
        guard.note_direct(target.clone(), DirectClass::Reachable, 10);
        assert!(guard.direct_protected(&target, 11));
        assert_eq!(
            guard.direct_state(&target, 11),
            Some(DirectClass::Reachable)
        );

        // Другой профиль, форма, семейство, адрес, порт или WAN не наследуют
        // защиту. CDN-кластер — только подсказка и область не расширяет.
        assert!(!guard.direct_protected(&scope("direct.example", 6, 1), 11));
        assert!(!guard.direct_protected(&scope("other.example", 6, 2), 11));
        let other_cdn = GuardScope::new(
            "direct.example",
            Some("198.51.100.10:443".parse().unwrap()),
            4,
            6,
            6,
            2,
            77,
            0x200,
            0,
        );
        assert!(guard.direct_protected(&other_cdn, 11));
        let other_ip = GuardScope::new(
            "direct.example",
            Some("198.51.100.11:443".parse().unwrap()),
            4,
            6,
            6,
            2,
            77,
            0x100,
            0,
        );
        assert!(!guard.direct_protected(&other_ip, 11));
        let other_port = GuardScope::new(
            "direct.example",
            Some("198.51.100.10:8443".parse().unwrap()),
            4,
            6,
            6,
            2,
            77,
            0x100,
            0,
        );
        assert!(!guard.direct_protected(&other_port, 11));
        assert!(guard.other_endpoint_protected(&other_ip, 11));
        assert!(guard.other_endpoint_protected(&other_port, 11));
        assert!(!guard.other_endpoint_protected(&target, 11));
        assert!(!guard.other_endpoint_protected(&scope("other.example", 6, 2), 11));
        let other_wan = GuardScope::new(
            "direct.example",
            Some("198.51.100.10:443".parse().unwrap()),
            4,
            6,
            6,
            2,
            78,
            0x100,
            0,
        );
        assert!(!guard.direct_protected(&other_wan, 11));
        assert!(!guard.other_endpoint_protected(&other_wan, 11));

        // Working не понижается до Reachable/TlsOnly, неопределённый исход
        // не стирает защиту.
        guard.note_direct(target.clone(), DirectClass::Working, 12);
        guard.note_direct(target.clone(), DirectClass::Reachable, 13);
        guard.note_direct(target.clone(), DirectClass::Timeout, 14);
        guard.note_direct(target.clone(), DirectClass::TlsOnly, 14);
        assert_eq!(guard.direct_state(&target, 15), Some(DirectClass::Working));
        assert!(guard.direct_protected(&target, 15));

        // TLS-only сохраняется только как стадия для сравнения, не защищает
        // прямой путь и не является блокировкой.
        let tls_only = GuardScope::new(
            "tls-only.example",
            Some("198.51.100.10:443".parse().unwrap()),
            4,
            6,
            1,
            2,
            77,
            0x300,
            0,
        );
        guard.note_direct(tls_only.clone(), DirectClass::TlsOnly, 15);
        assert_eq!(
            guard.direct_state(&tls_only, 16),
            Some(DirectClass::TlsOnly)
        );
        assert!(!guard.direct_protected(&tls_only, 16));

        // Подтверждённый блок снимает защиту, но не навсегда; TLS-only его не
        // понижает.
        guard.note_direct(target.clone(), DirectClass::Blocked, 16);
        guard.note_direct(target.clone(), DirectClass::TlsOnly, 17);
        assert!(!guard.direct_protected(&target, 17));
        assert_eq!(guard.direct_state(&target, 17), Some(DirectClass::Blocked));
        assert_eq!(guard.len(), 2);

        // Срок действия ограничен.
        assert!(!guard.direct_protected(&target, 16 + DIRECT_RECORD_TTL_MS + 1));
        for index in 0..(DIRECT_RECORD_CAPACITY + 16) {
            guard.note_direct(
                GuardScope::new(
                    format!("h{index}.example"),
                    Some("198.51.100.10:443".parse().unwrap()),
                    4,
                    6,
                    1,
                    2,
                    77,
                    1,
                    0,
                ),
                DirectClass::Working,
                index as u64,
            );
        }
        assert!(guard.len() <= DIRECT_RECORD_CAPACITY);
    }
}
