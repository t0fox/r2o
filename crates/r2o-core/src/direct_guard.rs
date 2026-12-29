//! Политика защиты подтверждённого прямого доступа от ошибочных
//! автоматических планов.
//!
//! Модуль намеренно не зависит от каталога и сетевых типов контроллера:
//! классификация исхода, допуск временного кандидата к постоянной привязке,
//! сравнение прямого пути с планом, автооткат и повторная проверка описаны
//! чистыми функциями и ограниченным состоянием. Контроллер передаёт сюда
//! измеренные факты и применяет решения к `DIRECT_CLEAR`, runtime и каталогу.
//!
//! Границы области задаёт [`GuardScope`]: имя, семейство, транспорт, базовая
//! форма TLS, TCP-профиль, сеть и CDN-кластер. Нулевые `tcp_profile`,
//! `network_id` и `cluster_id` совместимы со старыми записями как wildcard;
//! неизвестная сеть (`UNKNOWN_NETWORK_ID`) чужую известную сеть не наследует.

use std::collections::VecDeque;
use std::sync::Arc;

use crate::control::r2o_link_shape_tcp_base;

/// Предел записей прямых исходов в памяти процесса.
pub const DIRECT_RECORD_CAPACITY: usize = 256;
/// Срок прямого подтверждения в памяти. Постоянная защита хранится в
/// `DIRECT_CLEAR` каталога и переживает перезапуск.
pub const DIRECT_RECORD_TTL_MS: u64 = 6 * 60 * 60 * 1000;
/// Короткий срок для подтверждённого блока: он не должен перекрывать
/// более свежее прямое подтверждение дольше одного окна Discovery.
pub const BLOCKED_RECORD_TTL_MS: u64 = 10 * 60 * 1000;
/// Предел запретов плохих автоматических планов.
pub const DENIED_PLAN_CAPACITY: usize = 128;
/// Предел обратных связей сравнения «прямо против плана».
pub const COMPARISON_CAPACITY: usize = 64;
/// Окно, в котором повторное сравнение той же области не запускается.
pub const COMPARISON_COOLDOWN_MS: u64 = 10 * 60 * 1000;
/// Предел отметок перепроверки сомнительных привязок.
pub const RECHECK_CAPACITY: usize = 128;
/// Срок, в течение которого одна и та же сомнительная привязка не
/// перепроверяется повторно без изменения её состояния.
pub const RECHECK_TTL_MS: u64 = 6 * 60 * 60 * 1000;

/// Значение `network_id`, когда текущая сеть ещё не определена.
pub const UNKNOWN_NETWORK_ID: u64 = u64::MAX - 1;

/// Область действия прямого подтверждения и автоматического плана.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuardScope {
    host: Arc<str>,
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
    /// Профиль TCP, транспорт, семейство, сеть и CDN-кластер проверяются
    /// раздельно, чтобы ошибка на одном CDN/профиле/сети не переносилась на
    /// другой.
    pub fn matches(&self, other: &Self) -> bool {
        self.host.eq_ignore_ascii_case(&other.host)
            && self.family == other.family
            && self.transport == other.transport
            && shape_fits(self.shape, other.shape)
            && profile_fits(self.tcp_profile, other.tcp_profile)
            && network_fits(self.network_id, other.network_id)
            && cluster_fits(self, other)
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
    saved == 0 || observed == 0 || saved == observed
}

fn network_fits(saved: u64, observed: u64) -> bool {
    if saved == 0 || observed == 0 {
        return true;
    }
    saved != UNKNOWN_NETWORK_ID && observed != UNKNOWN_NETWORK_ID && saved == observed
}

fn cluster_fits(left: &GuardScope, right: &GuardScope) -> bool {
    if left.cluster_id == 0 || right.cluster_id == 0 {
        return true;
    }
    if left.cluster_id == right.cluster_id {
        return true;
    }
    // ECH и обычный TLS 1.3 одной базовой формы совместимы по shape_fits;
    // различие cluster_id из-за базовой формы ECH_TCP/MODERN не является
    // переносом на другой CDN.
    if shape_fits(left.shape, right.shape) && left.shape != right.shape {
        return true;
    }
    let legacy_matches = |legacy: u32, other: &GuardScope| {
        legacy != 0
            && (legacy == other.cluster_id
                || other.cluster_id_legacy != 0 && legacy == other.cluster_id_legacy)
    };
    legacy_matches(left.cluster_id_legacy, right) || legacy_matches(right.cluster_id_legacy, left)
}

/// Итог классификации одного замера прямого доступа.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DirectClass {
    /// Полный полезный прикладной обмен (например, 2xx/3xx с проверенным телом).
    Working,
    /// Сервер ответил полностью, но это не доказательство полезного обмена:
    /// 4xx/5xx, CAPTCHA или иной полный ответ без `application_verified`.
    /// Для защиты прямого доступа адрес рабочий, план не нужен; для
    /// постоянной привязки плана такой ответ недостаточен.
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
    /// Прямой путь признан рабочим для целей защиты от автоматических планов.
    pub fn protects_direct(self) -> bool {
        matches!(self, Self::Working | Self::Reachable)
    }

    /// Есть доказательство полезного обмена, достаточное для постоянной
    /// привязки и группового обучения (только при подтверждённой нужде в плане).
    pub fn useful_exchange(self) -> bool {
        matches!(self, Self::Working)
    }

    pub fn confirmed_block(self) -> bool {
        matches!(self, Self::Blocked)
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

    /// Ложный триггер классификации: одиночный тайм-аут, локальная или
    /// DNS-ошибка, неполный ответ. Не должен запускать постоянную привязку,
    /// групповое обучение или откат.
    pub fn false_trigger(self) -> bool {
        matches!(
            self,
            Self::LocalError | Self::DnsFailure | Self::Timeout | Self::Incomplete
        )
    }
}

/// Наблюдение, из которого выводится [`DirectClass`]. Поля заполняет
/// контроллер по `FetchResult`/результату объёмной пробы.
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

/// Классифицировать прямой замер по правилам этапа 2.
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

/// Факты о временном кандидате перед повышением в постоянную привязку.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CandidateEvidence {
    pub applied: bool,
    pub server_hello: bool,
    /// Полезный обмен именно под планом (прикладной ответ либо
    /// подтверждённые TLS app-data в реальном потоке клиента).
    pub useful_exchange: bool,
    pub direct: DirectClass,
    pub plan: DirectClass,
    pub plan_failure_confirmed: bool,
}

/// Решение о временном кандидате (этап 3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PromotionDecision {
    /// Оставить временным: нет APPLIED/ServerHello или полезного обмена.
    KeepTemporary,
    /// Нужно сравнение прямого пути и плана в одинаковых условиях.
    NeedsComparison,
    /// Подтверждённый полезный обмен при доказанной нужде в плане.
    Promote { learn_group: bool },
    /// Прямой путь работает (или отвечает полностью): план не нужен.
    PreferDirect,
    /// План не дал полезного обмена или подтверждённо ухудшил прямой путь.
    RejectPlan,
}

/// Проверить, достаточен ли временный кандидат для постоянной привязки и
/// группового обучения.
pub fn evaluate_candidate(evidence: &CandidateEvidence) -> PromotionDecision {
    if evidence.plan_failure_confirmed && evidence.direct.protects_direct() {
        return PromotionDecision::PreferDirect;
    }
    if !evidence.applied || !evidence.server_hello {
        return PromotionDecision::KeepTemporary;
    }
    if evidence.plan_failure_confirmed {
        return PromotionDecision::RejectPlan;
    }
    if evidence.direct == DirectClass::Working || evidence.direct == DirectClass::Reachable {
        return PromotionDecision::PreferDirect;
    }
    let useful = evidence.useful_exchange || evidence.plan.useful_exchange();
    if !useful {
        return PromotionDecision::KeepTemporary;
    }
    match evidence.direct {
        DirectClass::Blocked => PromotionDecision::Promote { learn_group: true },
        class if class.uncertain() => PromotionDecision::NeedsComparison,
        _ => PromotionDecision::KeepTemporary,
    }
}

/// Итог сравнения прямого пути и плана в одинаковых условиях (этап 4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Comparison {
    /// При равном успехе или при рабочем прямом пути выбирается прямое.
    PreferDirect,
    /// Прямое подтверждённо заблокировано, план дал полезный обмен.
    PreferPlan,
    /// Нужен повтор/сравнение: исходы неполны или противоречивы.
    Inconclusive,
}

/// Сравнить прямой замер и замер под планом. При равном успехе (оба
/// `Working`) выбирается прямое соединение.
pub fn compare_direct_plan(direct: DirectClass, plan: DirectClass) -> Comparison {
    if direct == DirectClass::Working || direct == DirectClass::Reachable {
        return Comparison::PreferDirect;
    }
    if plan == DirectClass::Working && direct == DirectClass::Blocked {
        return Comparison::PreferPlan;
    }
    Comparison::Inconclusive
}

/// Решение об автооткате (этап 6).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RollbackDecision {
    None,
    /// Снять автоматический план, вернуть прямое соединение; повторное
    /// применение плана без новых доказательств запрещено.
    PreferDirect {
        deny_plan: bool,
    },
    /// Снять ошибочный автоматический план и восстановить предыдущее
    /// рабочее состояние; при повторной попытке нужны новые доказательства.
    RestorePrevious {
        deny_plan: bool,
    },
}

/// Оценить необходимость автоотката по подтверждённой деградации.
///
/// Локальные ошибки, DNS, одиночные тайм-ауты, HTTP 403/404/5xx и CAPTCHA
/// сами по себе не запускают откат. Подтверждённая деградация — это
/// доказанный отказ автоматического плана или прямая работоспособность при
/// уже установленном автоматическом плане.
pub fn rollback_decision(
    plan_applied: bool,
    direct: DirectClass,
    confirmed_plan_failure: bool,
) -> RollbackDecision {
    if !plan_applied || direct == DirectClass::Blocked {
        return RollbackDecision::None;
    }
    if direct.protects_direct() {
        return RollbackDecision::PreferDirect {
            deny_plan: confirmed_plan_failure
                || direct == DirectClass::Working
                || direct == DirectClass::Reachable,
        };
    }
    if confirmed_plan_failure {
        return RollbackDecision::RestorePrevious { deny_plan: true };
    }
    RollbackDecision::None
}

#[derive(Clone, Debug)]
struct DirectRecord {
    scope: GuardScope,
    class: DirectClass,
    expires_at_ms: u64,
}

#[derive(Clone, Debug)]
struct DeniedPlanRecord {
    scope: GuardScope,
    plan_id: Arc<str>,
}

#[derive(Clone, Debug)]
struct ComparisonRecord {
    scope: GuardScope,
    until_ms: u64,
}

#[derive(Clone, Debug)]
struct RecheckRecord {
    scope: GuardScope,
    binding_key: u64,
    until_ms: u64,
}

/// Ограниченное состояние защиты прямого доступа в памяти процесса.
#[derive(Default)]
pub struct DirectGuard {
    direct: VecDeque<DirectRecord>,
    denied: VecDeque<DeniedPlanRecord>,
    comparisons: VecDeque<ComparisonRecord>,
    rechecks: VecDeque<RecheckRecord>,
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
        while self
            .comparisons
            .front()
            .is_some_and(|record| record.until_ms <= now_ms)
        {
            self.comparisons.pop_front();
        }
        while self
            .rechecks
            .front()
            .is_some_and(|record| record.until_ms <= now_ms)
        {
            self.rechecks.pop_front();
        }
    }

    /// Записать прямой исход. Неопределённые и ложные исходы не перекрывают
    /// уже подтверждённую работоспособность.
    pub fn note_direct(&mut self, scope: GuardScope, class: DirectClass, now_ms: u64) {
        self.prune(now_ms);
        if class.uncertain() || class == DirectClass::Blocked {
            // Одиночный тайм-аут/локальная ошибка не снимают защиту.
            // Подтверждённый блок хранится только как диагностический факт
            // и не перекрывает более свежее прямое подтверждение.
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
            }
            return;
        }
        let ttl = match class {
            DirectClass::Working | DirectClass::Reachable => DIRECT_RECORD_TTL_MS,
            _ => BLOCKED_RECORD_TTL_MS,
        };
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

    /// Есть только строгое доказательство полезного обмена (2xx/3xx).
    pub fn direct_working(&self, scope: &GuardScope, now_ms: u64) -> bool {
        self.direct.iter().any(|record| {
            record.expires_at_ms > now_ms
                && record.class == DirectClass::Working
                && record.scope.matches(scope)
        })
    }

    /// Запретить автоматический план для области до новых доказательств.
    pub fn deny_plan(&mut self, scope: GuardScope, plan_id: &str, _now_ms: u64) {
        let plan_id = plan_id.to_ascii_lowercase();
        if plan_id.is_empty() {
            return;
        }
        self.denied.retain(|record| {
            !(record.scope.matches(&scope) && record.plan_id.eq_ignore_ascii_case(&plan_id))
        });
        self.denied.push_back(DeniedPlanRecord {
            scope,
            plan_id: Arc::from(plan_id),
        });
        while self.denied.len() > DENIED_PLAN_CAPACITY {
            self.denied.pop_front();
        }
    }

    /// Снять запрет только после нового подтверждённого доказательства.
    pub fn clear_denied_plan(&mut self, scope: &GuardScope, plan_id: &str) {
        let plan_id = plan_id.to_ascii_lowercase();
        self.denied.retain(|record| {
            !(record.scope.matches(scope) && record.plan_id.eq_ignore_ascii_case(&plan_id))
        });
    }

    pub fn plan_denied(&self, scope: &GuardScope, plan_id: &str) -> bool {
        self.denied.iter().any(|record| {
            record.plan_id.eq_ignore_ascii_case(plan_id) && record.scope.matches(scope)
        })
    }

    pub fn denied_len(&self) -> usize {
        self.denied.len()
    }

    /// Разрешить одно сравнение для области и записать окно против повторов.
    pub fn begin_comparison(&mut self, scope: &GuardScope, now_ms: u64) -> bool {
        self.prune(now_ms);
        if self
            .comparisons
            .iter()
            .any(|record| record.until_ms > now_ms && record.scope.matches(scope))
        {
            return false;
        }
        self.comparisons.push_back(ComparisonRecord {
            scope: scope.clone(),
            until_ms: now_ms.saturating_add(COMPARISON_COOLDOWN_MS),
        });
        while self.comparisons.len() > COMPARISON_CAPACITY {
            self.comparisons.pop_front();
        }
        true
    }

    /// Проверка сомнительной привязки не чаще одного раза на состояние.
    pub fn recheck_due(
        &mut self,
        scope: &GuardScope,
        binding_key: u64,
        now_ms: u64,
        ttl_ms: u64,
    ) -> bool {
        self.prune(now_ms);
        if self.rechecks.iter().any(|record| {
            record.binding_key == binding_key
                && record.until_ms > now_ms
                && record.scope.matches(scope)
        }) {
            return false;
        }
        self.rechecks.push_back(RecheckRecord {
            scope: scope.clone(),
            binding_key,
            until_ms: now_ms.saturating_add(ttl_ms),
        });
        while self.rechecks.len() > RECHECK_CAPACITY {
            self.rechecks.pop_front();
        }
        true
    }

    /// Число записей для диагностики и ограниченных проверок.
    pub fn len(&self) -> usize {
        self.direct.len() + self.denied.len() + self.comparisons.len() + self.rechecks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn memory_bytes(&self) -> usize {
        let scope_bytes = |scope: &GuardScope| scope.host.len() + std::mem::size_of::<GuardScope>();
        self.direct
            .iter()
            .map(|record| scope_bytes(&record.scope) + 32)
            .sum::<usize>()
            + self
                .denied
                .iter()
                .map(|record| scope_bytes(&record.scope) + record.plan_id.len() + 16)
                .sum::<usize>()
            + self
                .comparisons
                .iter()
                .map(|record| scope_bytes(&record.scope) + 16)
                .sum::<usize>()
            + self
                .rechecks
                .iter()
                .map(|record| scope_bytes(&record.scope) + 24)
                .sum::<usize>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(host: &str, shape: u8, profile: u8) -> GuardScope {
        GuardScope::new(host, 4, 6, shape, profile, 77, 0x100, 0)
    }

    fn full_observation() -> ProbeObservation {
        ProbeObservation {
            tls_verified: true,
            name_verified: true,
            complete: true,
            application_verified: true,
            status: 200,
            ..ProbeObservation::default()
        }
    }

    #[test]
    fn classification_separates_false_triggers_from_working_direct_and_block() {
        assert_eq!(classify_probe(&full_observation()), DirectClass::Working);

        // 403/404/5xx/CAPTCHA — полный ответ сервера: для защиты прямой путь
        // рабочий, но полезного прикладного обмена и повода к плану нет.
        for status in [400, 403, 404, 429, 500, 503] {
            let mut o = full_observation();
            o.status = status;
            o.application_verified = false;
            assert_eq!(classify_probe(&o), DirectClass::Reachable, "{status}");
        }
        let mut challenge = full_observation();
        challenge.status = 403;
        challenge.application_verified = false;
        challenge.challenge = true;
        assert_eq!(classify_probe(&challenge), DirectClass::Reachable);

        // Ложные триггеры: тайм-аут, локальная/DNS-ошибка, неполный ответ,
        // временный сбой сети. Ни один не является блоком или работоспособностью.
        let mut local = full_observation();
        local.local_error = true;
        assert_eq!(classify_probe(&local), DirectClass::LocalError);
        let mut dns = full_observation();
        dns.dns_error = true;
        assert_eq!(classify_probe(&dns), DirectClass::DnsFailure);
        let mut timeout = ProbeObservation {
            tls_verified: true,
            timed_out: true,
            ..ProbeObservation::default()
        };
        assert_eq!(classify_probe(&timeout), DirectClass::Timeout);
        timeout.network_transient = true;
        assert_eq!(classify_probe(&timeout), DirectClass::Timeout);
        let mut incomplete = full_observation();
        incomplete.complete = false;
        assert_eq!(classify_probe(&incomplete), DirectClass::Incomplete);
        for class in [
            DirectClass::LocalError,
            DirectClass::DnsFailure,
            DirectClass::Timeout,
            DirectClass::Incomplete,
        ] {
            assert!(class.false_trigger());
            assert!(!class.protects_direct());
            assert!(!class.useful_exchange());
            assert!(!class.confirmed_block());
        }

        // ServerHello без приложения — не полезный обмен и не блок.
        let tls_only = ProbeObservation {
            tls_verified: true,
            name_verified: true,
            server_hello: true,
            ..ProbeObservation::default()
        };
        assert_eq!(classify_probe(&tls_only), DirectClass::TlsOnly);
        assert!(!classify_probe(&tls_only).protects_direct());
        assert!(!classify_probe(&tls_only).useful_exchange());

        let mut blocked = full_observation();
        blocked.status = 403;
        blocked.application_verified = false;
        blocked.blocked_response = true;
        assert_eq!(classify_probe(&blocked), DirectClass::Blocked);
        assert!(DirectClass::Blocked.confirmed_block());
        assert!(!DirectClass::Blocked.protects_direct());

        let mut definite = tls_only;
        definite.definite_block = true;
        assert_eq!(classify_probe(&definite), DirectClass::Blocked);
    }

    #[test]
    fn candidate_promotion_requires_useful_exchange_and_need() {
        let mut evidence = CandidateEvidence {
            applied: true,
            server_hello: true,
            useful_exchange: false,
            direct: DirectClass::Blocked,
            plan: DirectClass::TlsOnly,
            plan_failure_confirmed: false,
        };
        // APPLIED и ServerHello без полезного обмена недостаточны.
        assert_eq!(
            evaluate_candidate(&evidence),
            PromotionDecision::KeepTemporary
        );

        evidence.useful_exchange = true;
        evidence.plan = DirectClass::Working;
        assert_eq!(
            evaluate_candidate(&evidence),
            PromotionDecision::Promote { learn_group: true }
        );

        // Равный успех прямого и плана: предпочитается прямое.
        evidence.direct = DirectClass::Working;
        assert_eq!(
            evaluate_candidate(&evidence),
            PromotionDecision::PreferDirect
        );

        // Полный 403/404/5xx/CAPTCHA прямого: план не нужен.
        evidence.direct = DirectClass::Reachable;
        assert_eq!(
            evaluate_candidate(&evidence),
            PromotionDecision::PreferDirect
        );

        // Прямое не определено (тайм-аут/локальная/DNS/неполный) — нужно
        // сравнение в одинаковых условиях, а не постоянная привязка.
        for class in [
            DirectClass::Timeout,
            DirectClass::LocalError,
            DirectClass::DnsFailure,
            DirectClass::Incomplete,
            DirectClass::TlsOnly,
            DirectClass::Inconclusive,
        ] {
            evidence.direct = class;
            assert_eq!(
                evaluate_candidate(&evidence),
                PromotionDecision::NeedsComparison,
                "{class:?}"
            );
        }

        // Полезный обмен только под планом, но план без APPLIED/ServerHello
        // или с подтверждённым отказом не повышается.
        evidence.direct = DirectClass::Blocked;
        evidence.plan = DirectClass::Working;
        evidence.applied = false;
        assert_eq!(
            evaluate_candidate(&evidence),
            PromotionDecision::KeepTemporary
        );
        evidence.applied = true;
        evidence.plan_failure_confirmed = true;
        assert_eq!(evaluate_candidate(&evidence), PromotionDecision::RejectPlan);
    }

    #[test]
    fn plan_without_useful_exchange_or_under_reachable_direct_is_not_saved() {
        let evidence = CandidateEvidence {
            applied: true,
            server_hello: true,
            useful_exchange: false,
            direct: DirectClass::Reachable,
            plan: DirectClass::Reachable,
            plan_failure_confirmed: false,
        };
        assert_eq!(
            evaluate_candidate(&evidence),
            PromotionDecision::PreferDirect
        );
        let mut plan_only = evidence;
        plan_only.direct = DirectClass::Blocked;
        // 404 под планом при заблокированном прямом — не полезный обмен.
        assert_eq!(
            evaluate_candidate(&plan_only),
            PromotionDecision::KeepTemporary
        );
        plan_only.plan = DirectClass::Working;
        // Флаг useful_exchange остаётся ложным, но класс плана — Working.
        assert_eq!(
            evaluate_candidate(&plan_only),
            PromotionDecision::Promote { learn_group: true }
        );
    }

    #[test]
    fn comparison_prefers_direct_on_equal_success_and_requires_block_for_plan() {
        assert_eq!(
            compare_direct_plan(DirectClass::Working, DirectClass::Working),
            Comparison::PreferDirect
        );
        assert_eq!(
            compare_direct_plan(DirectClass::Working, DirectClass::TlsOnly),
            Comparison::PreferDirect
        );
        assert_eq!(
            compare_direct_plan(DirectClass::Reachable, DirectClass::Working),
            Comparison::PreferDirect
        );
        assert_eq!(
            compare_direct_plan(DirectClass::Blocked, DirectClass::Working),
            Comparison::PreferPlan
        );
        for direct in [
            DirectClass::Timeout,
            DirectClass::LocalError,
            DirectClass::DnsFailure,
            DirectClass::TlsOnly,
            DirectClass::Incomplete,
            DirectClass::Inconclusive,
        ] {
            assert_eq!(
                compare_direct_plan(direct, DirectClass::Working),
                Comparison::Inconclusive,
                "{direct:?}"
            );
        }
        assert_eq!(
            compare_direct_plan(DirectClass::Blocked, DirectClass::Reachable),
            Comparison::Inconclusive
        );
    }

    #[test]
    fn rollback_requires_confirmed_degradation_and_denies_bad_plan() {
        assert_eq!(
            rollback_decision(false, DirectClass::Working, true),
            RollbackDecision::None
        );
        for direct in [
            DirectClass::LocalError,
            DirectClass::DnsFailure,
            DirectClass::Timeout,
            DirectClass::Incomplete,
            DirectClass::Inconclusive,
        ] {
            assert_eq!(
                rollback_decision(true, direct, false),
                RollbackDecision::None,
                "{direct:?}"
            );
        }
        // Подтверждённая деградация плана при неопределённом прямом:
        // восстановить предыдущее рабочее состояние и запретить плохой план.
        assert_eq!(
            rollback_decision(true, DirectClass::Inconclusive, true),
            RollbackDecision::RestorePrevious { deny_plan: true }
        );
        // Прямое работает при установленном автоматическом плане.
        for direct in [DirectClass::Working, DirectClass::Reachable] {
            assert_eq!(
                rollback_decision(true, direct, false),
                RollbackDecision::PreferDirect { deny_plan: true }
            );
            assert_eq!(
                rollback_decision(true, direct, true),
                RollbackDecision::PreferDirect { deny_plan: true }
            );
        }
        assert_eq!(
            rollback_decision(true, DirectClass::Blocked, true),
            RollbackDecision::None
        );
    }

    #[test]
    fn guard_scope_isolation_keeps_cdn_profile_protocol_and_network_separate() {
        let base = GuardScope::new("api.example.com", 4, 6, 1, 1, 10, 0x111, 0);
        assert!(base.matches(&GuardScope::new(
            "API.EXAMPLE.COM.",
            4,
            6,
            1,
            1,
            10,
            0x111,
            0
        )));
        assert!(!base.matches(&GuardScope::new(
            "other.example.com",
            4,
            6,
            1,
            1,
            10,
            0x111,
            0
        )));
        assert!(!base.matches(&GuardScope::new(
            "api.example.com",
            6,
            6,
            1,
            1,
            10,
            0x111,
            0
        )));
        assert!(!base.matches(&GuardScope::new(
            "api.example.com",
            4,
            17,
            3,
            0,
            10,
            0x111,
            0
        )));
        assert!(!base.matches(&GuardScope::new(
            "api.example.com",
            4,
            6,
            1,
            2,
            10,
            0x111,
            0
        )));
        assert!(!base.matches(&GuardScope::new(
            "api.example.com",
            4,
            6,
            1,
            1,
            11,
            0x111,
            0
        )));
        assert!(!base.matches(&GuardScope::new(
            "api.example.com",
            4,
            6,
            1,
            1,
            10,
            0x222,
            0
        )));
        // Контекстные формы 8–13 сводятся к базовой; ECH и TLS 1.3 совместимы.
        assert!(base.matches(&GuardScope::new(
            "api.example.com",
            4,
            6,
            8,
            1,
            10,
            0x111,
            0
        )));
        assert!(base.matches(&GuardScope::new(
            "api.example.com",
            4,
            6,
            6,
            1,
            10,
            0x111,
            0
        )));
        assert!(!base.matches(&GuardScope::new(
            "api.example.com",
            4,
            6,
            2,
            1,
            10,
            0x111,
            0
        )));
        // Старые нулевые поля — wildcard, неизвестная сеть не наследует чужую.
        let legacy = GuardScope::new("api.example.com", 4, 6, 1, 0, 0, 0, 0);
        assert!(legacy.matches(&base));
        let unknown = GuardScope::new("api.example.com", 4, 6, 1, 1, UNKNOWN_NETWORK_ID, 0x111, 0);
        assert!(!unknown.matches(&base));
        let old_cluster = GuardScope::new("api.example.com", 4, 6, 1, 1, 10, 0x222, 0x111);
        assert!(old_cluster.matches(&base));
    }

    #[test]
    fn guard_keeps_direct_protection_bounded_and_does_not_downgrade_on_transient() {
        let mut guard = DirectGuard::new();
        let target = scope("tiktok.example", 1, 1);
        guard.note_direct(target.clone(), DirectClass::Reachable, 100);
        assert!(guard.direct_protected(&target, 100));
        assert!(!guard.direct_working(&target, 100));

        // Одиночный тайм-аут/локальная ошибка не снимает защиту.
        guard.note_direct(target.clone(), DirectClass::Timeout, 200);
        guard.note_direct(target.clone(), DirectClass::LocalError, 201);
        guard.note_direct(target.clone(), DirectClass::DnsFailure, 202);
        assert!(guard.direct_protected(&target, 203));

        // Working сильнее Reachable и не понижается.
        let other = scope("tiktok.example", 1, 1);
        guard.note_direct(other.clone(), DirectClass::Working, 300);
        guard.note_direct(other.clone(), DirectClass::Reachable, 301);
        assert!(guard.direct_working(&other, 302));
        guard.note_direct(other.clone(), DirectClass::Working, 302);
        assert!(guard.direct_working(&other, 302));

        // Другая область не защищена.
        let different = scope("other.example", 1, 1);
        assert!(!guard.direct_protected(&different, 303));

        for index in 0..(DIRECT_RECORD_CAPACITY + 32) {
            let scope = GuardScope::new(
                format!("g{index}.example"),
                4,
                6,
                1,
                1,
                10,
                index as u32 + 1,
                0,
            );
            guard.note_direct(scope, DirectClass::Reachable, 400 + index as u64);
        }
        assert!(guard.direct.len() <= DIRECT_RECORD_CAPACITY);
        // Истёкшая запись не защищает.
        assert!(!guard.direct_protected(&different, DIRECT_RECORD_TTL_MS + 1_000_000));
        assert!(guard.memory_bytes() > 0);
    }

    #[test]
    fn denied_plan_is_cleared_only_by_new_evidence_and_bounded() {
        let mut guard = DirectGuard::new();
        let target = scope("media.example", 1, 1);
        for index in 0..(DENIED_PLAN_CAPACITY + 16) {
            guard.deny_plan(target.clone(), &format!("{index:032x}"), 10);
        }
        assert!(guard.denied_len() <= DENIED_PLAN_CAPACITY);
        let plan = format!("{:032x}", DENIED_PLAN_CAPACITY + 15);
        assert!(guard.plan_denied(&target, &plan));
        // Другая область/профиль не наследует запрет.
        assert!(!guard.plan_denied(&scope("media.example", 1, 2), &plan));
        assert!(!guard.plan_denied(&scope("other.example", 1, 1), &plan));
        // Время само не снимает запрет: только новые доказательства.
        assert!(guard.plan_denied(&target, &plan));
        guard.clear_denied_plan(&target, &plan);
        assert!(!guard.plan_denied(&target, &plan));
    }

    #[test]
    fn comparison_and_recheck_are_rate_limited_and_bounded() {
        let mut guard = DirectGuard::new();
        let target = scope("cdn.example", 1, 1);
        assert!(guard.begin_comparison(&target, 100));
        assert!(!guard.begin_comparison(&target, 101));
        assert!(!guard.begin_comparison(&target, 100 + COMPARISON_COOLDOWN_MS - 1));
        assert!(guard.begin_comparison(&target, 100 + COMPARISON_COOLDOWN_MS));
        assert!(guard.begin_comparison(&scope("cdn.example", 1, 2), 101));

        let binding = scope("old.example", 1, 1);
        assert!(guard.recheck_due(&binding, 42, 100, RECHECK_TTL_MS));
        assert!(!guard.recheck_due(&binding, 42, 101, RECHECK_TTL_MS));
        // Новое состояние привязки (другой ключ) перепроверяется отдельно.
        assert!(guard.recheck_due(&binding, 43, 101, RECHECK_TTL_MS));
        assert!(guard.recheck_due(&binding, 42, 100 + RECHECK_TTL_MS, RECHECK_TTL_MS));
        assert!(
            guard.len()
                <= DIRECT_RECORD_CAPACITY
                    + DENIED_PLAN_CAPACITY
                    + COMPARISON_CAPACITY
                    + RECHECK_CAPACITY
        );
    }
}
