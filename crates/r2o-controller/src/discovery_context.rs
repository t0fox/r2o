//! Контекстная диагностика перемежающихся и многослойных сбоев Discovery.
//!
//! Модуль не запускает фоновых проверок и не меняет подтверждённые привязки:
//! он сопоставляет уже наблюдаемые события по точному адресу, порту,
//! семейству, транспорту, форме/профилю клиента и сетевому пути.

use std::net::SocketAddr;

/// Точная область наблюдения Discovery. Смена любого поля, кроме самого
/// наблюдения, делает перенос доказательства недопустимым.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oDiscoveryContextScope {
    pub host: String,
    pub endpoint: Option<SocketAddr>,
    pub family: u8,
    pub transport: u8,
    pub shape: u8,
    pub tcp_profile: u8,
    pub network_id: u64,
    pub path: [u8; 16],
}

impl R2oDiscoveryContextScope {
    pub fn same_target(&self, other: &Self) -> bool {
        self.host == other.host
            && self.endpoint == other.endpoint
            && self.family == other.family
            && self.transport == other.transport
            && self.shape == other.shape
            && self.tcp_profile == other.tcp_profile
    }

    pub fn same_network_path(&self, other: &Self) -> bool {
        self.network_id == other.network_id && self.path == other.path
    }

    /// Отдельный адресный диагноз: другой IP/порт не наследует отказ домена.
    pub fn same_address(&self, other: &Self) -> bool {
        self.endpoint == other.endpoint
            && self.family == other.family
            && self.transport == other.transport
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oContextSignal {
    ProfileMismatch,
    AddressSilentOtherAnswers,
    MediaHostOnly,
    PartialProgressThenFailure,
    TransportDivergence,
    NoProgress,
    DnsUnavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oContextAction {
    /// Не менять подтверждённый профиль/транспорт другого контекста.
    KeepConfirmed,
    /// Продолжить только на проблемной цели и её точной области.
    RecheckScopedTarget,
    /// Слабое или локальное событие: наблюдать, не расходуя доверие/бюджет.
    ObserveOnly,
    /// Не тратить бюджет TLS на отсутствующую цель DNS.
    DoNotSpendTls,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct R2oContextEvidence {
    pub repeatable: bool,
    pub independent_signal: bool,
    pub local_error: bool,
    /// Локальная перегрузка, медленный сервер или пауза не являются отказом.
    pub slow_or_overloaded: bool,
    pub cancelled: bool,
    pub dns_available: bool,
    pub other_transport_works: bool,
    pub progress_grew: bool,
}

/// Решение по таблице контекстных сценариев аудита. Локальные ошибки,
/// перегрузка/медленный сервер, отмена и одиночное событие без независимого
/// сигнала нейтральны.
pub fn r2o_context_action(
    signal: R2oContextSignal,
    evidence: R2oContextEvidence,
) -> R2oContextAction {
    if evidence.local_error || evidence.slow_or_overloaded || evidence.cancelled {
        return R2oContextAction::ObserveOnly;
    }
    if signal == R2oContextSignal::DnsUnavailable || !evidence.dns_available {
        return R2oContextAction::DoNotSpendTls;
    }
    let repeatable_signal = evidence.repeatable && evidence.independent_signal;
    match signal {
        R2oContextSignal::ProfileMismatch => R2oContextAction::KeepConfirmed,
        R2oContextSignal::TransportDivergence => {
            if evidence.other_transport_works && repeatable_signal {
                R2oContextAction::KeepConfirmed
            } else {
                R2oContextAction::ObserveOnly
            }
        }
        R2oContextSignal::AddressSilentOtherAnswers
        | R2oContextSignal::MediaHostOnly
        | R2oContextSignal::PartialProgressThenFailure => {
            if repeatable_signal {
                R2oContextAction::RecheckScopedTarget
            } else {
                R2oContextAction::ObserveOnly
            }
        }
        R2oContextSignal::NoProgress => {
            if repeatable_signal && !evidence.progress_grew {
                R2oContextAction::RecheckScopedTarget
            } else {
                R2oContextAction::ObserveOnly
            }
        }
        R2oContextSignal::DnsUnavailable => R2oContextAction::DoNotSpendTls,
    }
}

/// Совместимость формы TLS и TCP-профиля клиента с профилем зонда на одном
/// адресе и WAN. Несовместимый профиль не должен переписывать подтверждённый
/// другой профиль.
pub fn r2o_context_profile_compatible(
    client_shape: u8,
    probe_shape: u8,
    client_tcp_profile: u8,
    probe_tcp_profile: u8,
) -> bool {
    use r2o_core::control::{TCP_PROFILE_UNKNOWN, r2o_link_shape_tcp_base};
    r2o_link_shape_tcp_base(client_shape) == r2o_link_shape_tcp_base(probe_shape)
        && (client_tcp_profile == TCP_PROFILE_UNKNOWN
            || probe_tcp_profile == TCP_PROFILE_UNKNOWN
            || client_tcp_profile == probe_tcp_profile)
}

/// Не-http ALPN клиента (например, DNS/голос) нельзя проверять полным
/// HTTP-ответом, но можно подтверждать рукопожатием в совместимом профиле.
pub fn r2o_context_alpn_compatible(client_non_http_alpn: bool, probe_is_http: bool) -> bool {
    !(client_non_http_alpn && probe_is_http)
}

/// Сохраняет максимальный достигнутый уровень подтверждения внутри задачи:
/// частичный прогресс не должен теряться при следующей неудачной стадии.
pub fn r2o_context_achieved_level(previous: i32, observed: i32) -> i32 {
    if observed < 0 {
        previous
    } else {
        previous.max(observed)
    }
}

/// Следующая проверка выбирается по максимальному достигнутому уровню:
/// пока подтверждён только транспорт — нужны базовые проверки и свойства;
/// после рукопожатия — проверка приложения/кандидатов; после приложения —
/// только точная область и установка подтверждённого плана.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oContextNextCheck {
    TransportAndDiagnostics,
    HandshakeAndApplication,
    ApplicationAndScope,
}

pub fn r2o_context_next_check(achieved_level: i32) -> R2oContextNextCheck {
    const LEVEL_HANDSHAKE: i32 = 2;
    const LEVEL_APPLICATION: i32 = 3;
    if achieved_level >= LEVEL_APPLICATION {
        R2oContextNextCheck::ApplicationAndScope
    } else if achieved_level >= LEVEL_HANDSHAKE {
        R2oContextNextCheck::HandshakeAndApplication
    } else {
        R2oContextNextCheck::TransportAndDiagnostics
    }
}

/// Отличает отсутствие DNS-цели или DNS-политику от сетевого отказа:
/// TLS-бюджет не тратится.
pub fn r2o_context_dns_target_available(
    dns_policy_blocked: bool,
    has_valid_address: bool,
    family_matches: bool,
) -> bool {
    !dns_policy_blocked && has_valid_address && family_matches
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2o_core::control::{
        SHAPE_ECH_TCP, SHAPE_LEGACY, SHAPE_MODERN, SHAPE_MODERN_TS, TCP_PROFILE_NO_TS,
        TCP_PROFILE_TS, TCP_PROFILE_UNKNOWN,
    };

    fn scope(host: &str, endpoint: &str, network: u64, path: u8) -> R2oDiscoveryContextScope {
        R2oDiscoveryContextScope {
            host: host.into(),
            endpoint: Some(endpoint.parse().unwrap()),
            family: 4,
            transport: 6,
            shape: 1,
            tcp_profile: 1,
            network_id: network,
            path: [path; 16],
        }
    }

    #[test]
    fn context_table_matches_audit_scenarios() {
        let base = R2oContextEvidence {
            repeatable: true,
            independent_signal: true,
            dns_available: true,
            ..Default::default()
        };
        assert_eq!(
            r2o_context_action(R2oContextSignal::ProfileMismatch, base),
            R2oContextAction::KeepConfirmed
        );
        assert_eq!(
            r2o_context_action(R2oContextSignal::AddressSilentOtherAnswers, base),
            R2oContextAction::RecheckScopedTarget
        );
        assert_eq!(
            r2o_context_action(R2oContextSignal::MediaHostOnly, base),
            R2oContextAction::RecheckScopedTarget
        );
        assert_eq!(
            r2o_context_action(R2oContextSignal::PartialProgressThenFailure, base),
            R2oContextAction::RecheckScopedTarget
        );
        assert_eq!(
            r2o_context_action(
                R2oContextSignal::TransportDivergence,
                R2oContextEvidence {
                    other_transport_works: true,
                    ..base
                }
            ),
            R2oContextAction::KeepConfirmed
        );
        assert_eq!(
            r2o_context_action(
                R2oContextSignal::NoProgress,
                R2oContextEvidence {
                    progress_grew: true,
                    ..base
                }
            ),
            R2oContextAction::ObserveOnly
        );
        assert_eq!(
            r2o_context_action(
                R2oContextSignal::NoProgress,
                R2oContextEvidence {
                    independent_signal: false,
                    ..base
                }
            ),
            R2oContextAction::ObserveOnly
        );
        assert_eq!(
            r2o_context_action(
                R2oContextSignal::DnsUnavailable,
                R2oContextEvidence {
                    dns_available: false,
                    ..base
                }
            ),
            R2oContextAction::DoNotSpendTls
        );
    }

    #[test]
    fn repeatable_and_independent_signals_gate_recheck_and_keep_confirmed() {
        let strong = R2oContextEvidence {
            repeatable: true,
            independent_signal: true,
            dns_available: true,
            other_transport_works: true,
            ..Default::default()
        };
        for weak in [
            R2oContextEvidence {
                repeatable: false,
                ..strong
            },
            R2oContextEvidence {
                independent_signal: false,
                ..strong
            },
        ] {
            for signal in [
                R2oContextSignal::AddressSilentOtherAnswers,
                R2oContextSignal::MediaHostOnly,
                R2oContextSignal::PartialProgressThenFailure,
                R2oContextSignal::TransportDivergence,
                R2oContextSignal::NoProgress,
            ] {
                assert_eq!(
                    r2o_context_action(signal, weak),
                    R2oContextAction::ObserveOnly,
                    "signal={signal:?} weak={weak:?}"
                );
            }
        }
        assert_eq!(
            r2o_context_action(R2oContextSignal::TransportDivergence, strong),
            R2oContextAction::KeepConfirmed
        );
        assert_eq!(
            r2o_context_action(
                R2oContextSignal::TransportDivergence,
                R2oContextEvidence {
                    other_transport_works: false,
                    ..strong
                }
            ),
            R2oContextAction::ObserveOnly
        );
        // Для TransportDivergence недостаточно вердикта текущей пробы: нужно
        // реальное независимое наблюдение другого транспорта.
        assert_eq!(
            r2o_context_action(
                R2oContextSignal::TransportDivergence,
                R2oContextEvidence {
                    other_transport_works: false,
                    independent_signal: true,
                    ..strong
                }
            ),
            R2oContextAction::ObserveOnly
        );
    }

    #[test]
    fn local_errors_overload_cancellation_and_lack_of_dns_stay_neutral() {
        let evidence = R2oContextEvidence {
            repeatable: true,
            independent_signal: true,
            local_error: true,
            dns_available: true,
            ..Default::default()
        };
        assert_eq!(
            r2o_context_action(R2oContextSignal::NoProgress, evidence),
            R2oContextAction::ObserveOnly
        );
        assert_eq!(
            r2o_context_action(
                R2oContextSignal::MediaHostOnly,
                R2oContextEvidence {
                    slow_or_overloaded: true,
                    ..evidence
                }
            ),
            R2oContextAction::ObserveOnly
        );
        assert_eq!(
            r2o_context_action(
                R2oContextSignal::MediaHostOnly,
                R2oContextEvidence {
                    cancelled: true,
                    ..evidence
                }
            ),
            R2oContextAction::ObserveOnly
        );
        assert_eq!(
            r2o_context_action(
                R2oContextSignal::AddressSilentOtherAnswers,
                R2oContextEvidence {
                    dns_available: false,
                    local_error: false,
                    ..evidence
                }
            ),
            R2oContextAction::DoNotSpendTls
        );
        assert!(!r2o_context_dns_target_available(true, true, true));
        assert!(!r2o_context_dns_target_available(false, false, true));
        assert!(!r2o_context_dns_target_available(false, true, false));
        assert!(r2o_context_dns_target_available(false, true, true));
    }

    #[test]
    fn profile_and_scope_isolate_addresses_ports_profiles_and_wan() {
        assert!(r2o_context_profile_compatible(
            SHAPE_MODERN,
            SHAPE_MODERN_TS,
            TCP_PROFILE_UNKNOWN,
            TCP_PROFILE_TS
        ));
        assert!(r2o_context_profile_compatible(
            SHAPE_MODERN,
            SHAPE_MODERN,
            TCP_PROFILE_NO_TS,
            TCP_PROFILE_NO_TS
        ));
        assert!(!r2o_context_profile_compatible(
            SHAPE_MODERN,
            SHAPE_MODERN,
            TCP_PROFILE_NO_TS,
            TCP_PROFILE_TS
        ));
        assert!(!r2o_context_profile_compatible(
            SHAPE_LEGACY,
            SHAPE_MODERN,
            TCP_PROFILE_NO_TS,
            TCP_PROFILE_NO_TS
        ));
        assert!(!r2o_context_profile_compatible(
            SHAPE_ECH_TCP,
            SHAPE_MODERN,
            TCP_PROFILE_NO_TS,
            TCP_PROFILE_NO_TS
        ));
        assert!(r2o_context_alpn_compatible(false, true));
        assert!(r2o_context_alpn_compatible(true, false));
        assert!(!r2o_context_alpn_compatible(true, true));
        assert_eq!(r2o_context_achieved_level(2, 1), 2);
        assert_eq!(r2o_context_achieved_level(2, 4), 4);
        assert_eq!(r2o_context_achieved_level(2, -1), 2);
        assert_eq!(
            r2o_context_next_check(0),
            R2oContextNextCheck::TransportAndDiagnostics
        );
        assert_eq!(
            r2o_context_next_check(1),
            R2oContextNextCheck::TransportAndDiagnostics
        );
        assert_eq!(
            r2o_context_next_check(2),
            R2oContextNextCheck::HandshakeAndApplication
        );
        assert_eq!(
            r2o_context_next_check(3),
            R2oContextNextCheck::ApplicationAndScope
        );

        let a = scope("media.example", "198.51.100.10:443", 7, 1);
        let b = scope("media.example", "198.51.100.10:8443", 7, 1);
        let c = scope("media.example", "198.51.100.10:443", 8, 2);
        let d = scope("other.example", "198.51.100.10:443", 7, 1);
        assert!(!a.same_target(&b));
        assert!(!a.same_network_path(&c));
        assert!(!a.same_target(&d));
        assert!(!a.same_address(&b));
        assert!(a.same_target(&scope("media.example", "198.51.100.10:443", 7, 1)));
    }
}
