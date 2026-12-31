pub(crate) const R2O_VOLUME_MIN_BYTES: u64 = 12 * 1024;
const R2O_VOLUME_BYTE_SLACK: u64 = 4 * 1024;
const R2O_VOLUME_PACKET_SLACK: u32 = 3;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum R2oVolumeProbeStage {
    #[default]
    Transport,
    Handshake,
    Application,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum R2oVolumeRxEncoding {
    #[default]
    Identity,
    Gzip,
    Other,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum R2oVolumePacketBudget {
    #[default]
    NotMeasured,
    NotApplicable,
    Cut,
    Passed,
}

/// C `budget_say`: исход бюджета и заметка с числами/причиной.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oPacketBudgetOutcome {
    pub budget: R2oVolumePacketBudget,
    pub note: String,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct R2oVolumeObservation {
    pub stage: R2oVolumeProbeStage,
    pub name_valid: bool,
    pub negotiated_tls: Option<u16>,
    pub replay_proof: bool,
    pub local_limit: bool,
    pub status: u16,
    pub body_complete: bool,
    pub body_encoding: R2oVolumeRxEncoding,
    pub body_framing_valid: bool,
    pub resource_mismatch: bool,
    pub body_has_length: bool,
    pub body_chunked: bool,
    pub body_expected: u64,
    pub body_bytes: u64,
    pub rx_tls_wire_bytes: u64,
    pub rx_tls_record_missing: u32,
    pub data_packets: u32,
    pub packet_budget: R2oVolumePacketBudget,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oVolumeRxDomain {
    HttpBody,
    TlsWire,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oVolumeRxEvidence {
    pub domain: R2oVolumeRxDomain,
    pub cut_kb: u32,
    pub expected_kb: u32,
    pub cut_packets: u32,
    pub compressed_complete: bool,
    pub reason: String,
}

/// Определяет подозрение на обрыв только по одному измерению.
pub fn r2o_volume_rx_partial(observation: &R2oVolumeObservation) -> bool {
    !observation.resource_mismatch
        && (r2o_volume_rx_wire_partial(observation)
            || (!observation.local_limit
                && (200..300).contains(&observation.status)
                && !observation.body_complete
                && observation.body_encoding == R2oVolumeRxEncoding::Identity
                && observation.body_framing_valid
                && observation.body_has_length != observation.body_chunked
                && observation.body_bytes >= R2O_VOLUME_MIN_BYTES
                && (!observation.body_has_length
                    || observation.body_expected > observation.body_bytes)))
}

/// Повторяемый обрыв малого identity-тела (включая 8 КиБ), полученный
/// явным безопасным Range-запросом 206. Сам по себе такой ответ ничего не
/// подтверждает: нужен второй независимый такой же сигнал и отдельная проверка.
pub fn r2o_volume_rx_small_partial(observation: &R2oVolumeObservation) -> bool {
    !observation.local_limit
        && !observation.resource_mismatch
        && observation.status == 206
        && observation.body_encoding == R2oVolumeRxEncoding::Identity
        && observation.body_framing_valid
        && !observation.body_complete
        && observation.body_has_length
        && !observation.body_chunked
        && observation.body_bytes >= 1024
        && observation.body_bytes < R2O_VOLUME_MIN_BYTES
        && observation.body_expected > observation.body_bytes
}

/// Два малых Range-обрыва совместимы по представлению и границе.
pub fn r2o_volume_rx_small_pair_agrees(
    first: &R2oVolumeObservation,
    second: &R2oVolumeObservation,
) -> bool {
    r2o_volume_rx_small_partial(first)
        && r2o_volume_rx_small_partial(second)
        && first.body_expected == second.body_expected
        && first.negotiated_tls == second.negotiated_tls
        && first.body_bytes.abs_diff(second.body_bytes) <= R2O_VOLUME_BYTE_SLACK
}

/// Дополнительная проверка для малого обрыва: завершённый ответ 206 на тот же
/// Range с тем же Content-Range, тем же TLS-представлением и прохождением
/// прежней границы. Отсутствие Range/206 оставляет исход неопределённым.
pub fn r2o_volume_rx_small_range_evidence(
    first: &R2oVolumeObservation,
    second: &R2oVolumeObservation,
    range_check: &R2oVolumeObservation,
) -> Option<R2oVolumeRxEvidence> {
    if !r2o_volume_rx_small_pair_agrees(first, second) {
        return None;
    }
    if range_check.local_limit
        || range_check.resource_mismatch
        || range_check.status != 206
        || range_check.body_encoding != R2oVolumeRxEncoding::Identity
        || !range_check.body_framing_valid
        || !range_check.body_complete
        || !range_check.body_has_length
        || range_check.negotiated_tls != first.negotiated_tls
        || range_check.body_expected != first.body_expected
        || range_check.body_bytes < range_check.body_expected
    {
        return None;
    }
    let cut =
        first.body_bytes.min(second.body_bytes) + first.body_bytes.abs_diff(second.body_bytes) / 2;
    if range_check.body_bytes <= cut {
        return None;
    }
    let cut_kb = r2o_volume_kilobytes(cut);
    Some(R2oVolumeRxEvidence {
        domain: R2oVolumeRxDomain::HttpBody,
        cut_kb,
        expected_kb: r2o_volume_kilobytes(first.body_expected),
        cut_packets: r2o_volume_min_known_packets(first.data_packets, second.data_packets),
        compressed_complete: false,
        reason: format!(
            "identity-тело дважды оборвалось около {cut_kb} КБ при безопасном Range 206; отдельный завершённый 206 прошёл прежнюю границу с тем же представлением"
        ),
    })
}

/// Сравнивает два обрыва в одном измерительном домене и контексте.
pub fn r2o_volume_rx_pair_agrees(
    first: &R2oVolumeObservation,
    second: &R2oVolumeObservation,
) -> bool {
    if !r2o_volume_rx_partial(first) || !r2o_volume_rx_partial(second) {
        return false;
    }
    let first_is_wire = r2o_volume_rx_wire_partial(first);
    let second_is_wire = r2o_volume_rx_wire_partial(second);
    if first_is_wire != second_is_wire {
        return false;
    }
    if first_is_wire {
        first.negotiated_tls == second.negotiated_tls
            && first.rx_tls_wire_bytes.abs_diff(second.rx_tls_wire_bytes) <= R2O_VOLUME_BYTE_SLACK
    } else {
        first.body_has_length == second.body_has_length
            && first.body_chunked == second.body_chunked
            && r2o_volume_rx_range_agrees(first, second)
            && first.body_bytes.abs_diff(second.body_bytes) <= R2O_VOLUME_BYTE_SLACK
    }
}

/// Повтор в многослойном пути кандидатов использует поля тела в точности как r2o.
pub fn r2o_volume_rx_layered_repeat_agrees(
    first: &R2oVolumeObservation,
    second: &R2oVolumeObservation,
) -> bool {
    r2o_volume_rx_partial(first)
        && r2o_volume_rx_partial(second)
        && first.body_has_length == second.body_has_length
        && first.body_chunked == second.body_chunked
        && r2o_volume_rx_range_agrees(first, second)
        && first.body_bytes.abs_diff(second.body_bytes) <= R2O_VOLUME_BYTE_SLACK
}

fn r2o_volume_rx_range_agrees(first: &R2oVolumeObservation, second: &R2oVolumeObservation) -> bool {
    if first.status != 206 && second.status != 206 {
        return true;
    }
    first.status == second.status && first.body_expected == second.body_expected
}

/// Запрашивает третий identity-замер только при противоречии двух первых.
pub fn r2o_volume_rx_needs_repeat(
    first: &R2oVolumeObservation,
    second: &R2oVolumeObservation,
) -> bool {
    r2o_volume_rx_partial(first)
        && !r2o_volume_rx_partial(second)
        && !second.resource_mismatch
        && (200..300).contains(&second.status)
        && second.body_complete
        && second.body_framing_valid
        && second.body_bytes >= R2O_VOLUME_MIN_BYTES
}

/// Выдаёт вердикт только по паре identity-обрывов и отдельному gzip-контролю.
pub fn r2o_volume_rx_evidence(
    first: &R2oVolumeObservation,
    second: &R2oVolumeObservation,
    gzip: &R2oVolumeObservation,
) -> Option<R2oVolumeRxEvidence> {
    if gzip.resource_mismatch || !r2o_volume_rx_pair_agrees(first, second) {
        return None;
    }
    if r2o_volume_rx_wire_partial(first) {
        return r2o_volume_rx_wire_evidence(first, second, gzip);
    }
    r2o_volume_rx_body_evidence(first, second, gzip)
}

fn r2o_volume_rx_wire_partial(observation: &R2oVolumeObservation) -> bool {
    observation.stage == R2oVolumeProbeStage::Handshake
        && observation.name_valid
        && observation.status == 0
        && !observation.replay_proof
        && !observation.local_limit
        && matches!(observation.negotiated_tls, Some(0x0303 | 0x0304))
        && observation.rx_tls_record_missing != 0
        && observation.rx_tls_wire_bytes >= R2O_VOLUME_MIN_BYTES
}

fn r2o_volume_rx_wire_evidence(
    first: &R2oVolumeObservation,
    second: &R2oVolumeObservation,
    gzip: &R2oVolumeObservation,
) -> Option<R2oVolumeRxEvidence> {
    let tls = first.negotiated_tls?;
    if gzip.negotiated_tls != Some(tls)
        || gzip.stage != R2oVolumeProbeStage::Application
        || !gzip.name_valid
        || gzip.local_limit
        || !(200..300).contains(&gzip.status)
        || !gzip.body_complete
        || !gzip.body_framing_valid
        || gzip.body_encoding != R2oVolumeRxEncoding::Gzip
        || gzip.body_bytes == 0
        || gzip.rx_tls_wire_bytes == 0
        || gzip.rx_tls_record_missing != 0
        || gzip.rx_tls_wire_bytes >= first.rx_tls_wire_bytes
        || gzip.rx_tls_wire_bytes >= second.rx_tls_wire_bytes
    {
        return None;
    }
    let lower = first.rx_tls_wire_bytes.min(second.rx_tls_wire_bytes);
    let upper = first.rx_tls_wire_bytes.max(second.rx_tls_wire_bytes);
    let cut_kb = r2o_volume_kilobytes(lower + (upper - lower) / 2);
    Some(R2oVolumeRxEvidence {
        domain: R2oVolumeRxDomain::TlsWire,
        cut_kb,
        expected_kb: 0,
        cut_packets: r2o_volume_min_known_packets(first.data_packets, second.data_packets),
        compressed_complete: true,
        reason: format!(
            "TLS RX дважды оборвался внутри записи около {cut_kb} КБ; меньший gzip завершился"
        ),
    })
}

fn r2o_volume_rx_body_evidence(
    first: &R2oVolumeObservation,
    second: &R2oVolumeObservation,
    gzip: &R2oVolumeObservation,
) -> Option<R2oVolumeRxEvidence> {
    if gzip.local_limit
        || !(200..300).contains(&gzip.status)
        || !gzip.body_framing_valid
        || gzip.body_encoding != R2oVolumeRxEncoding::Gzip
        || gzip.body_bytes == 0
    {
        return None;
    }

    let packet_budget = if gzip.body_complete {
        false
    } else {
        if first.data_packets == 0 || second.data_packets == 0 || gzip.data_packets == 0 {
            return None;
        }
        let lowest = first
            .data_packets
            .min(second.data_packets)
            .min(gzip.data_packets);
        let highest = first
            .data_packets
            .max(second.data_packets)
            .max(gzip.data_packets);
        if highest - lowest > R2O_VOLUME_PACKET_SLACK {
            return None;
        }
        true
    };

    let midpoint =
        first.body_bytes.min(second.body_bytes) + first.body_bytes.abs_diff(second.body_bytes) / 2;
    let cut_kb = r2o_volume_kilobytes(midpoint);
    let expected_kb = if first.body_has_length && first.body_expected <= i32::MAX as u64 * 1024 {
        r2o_volume_kilobytes(first.body_expected)
    } else {
        0
    };
    let mut cut_packets = r2o_volume_min_known_packets(first.data_packets, second.data_packets);
    if packet_budget {
        cut_packets = cut_packets.min(gzip.data_packets);
    }
    let reason = if packet_budget {
        format!(
            "identity (около {cut_kb} КБ) и gzip оборвались на одном бюджете: ~{cut_packets} пакетов с данными на поток"
        )
    } else if expected_kb > 0 {
        format!(
            "identity-тело повторно оборвалось около {cut_kb}/{expected_kb} КБ; gzip завершился"
        )
    } else {
        format!("chunked identity-тело повторно оборвалось около {cut_kb} КБ; gzip завершился")
    };

    Some(R2oVolumeRxEvidence {
        domain: R2oVolumeRxDomain::HttpBody,
        cut_kb,
        expected_kb,
        cut_packets,
        compressed_complete: !packet_budget,
        reason,
    })
}

fn r2o_volume_min_known_packets(first: u32, second: u32) -> u32 {
    match (first, second) {
        (0, 0) => 0,
        (0, packets) | (packets, 0) => packets,
        (first, second) => first.min(second),
    }
}

fn r2o_volume_kilobytes(bytes: u64) -> u32 {
    (bytes / 1024).min(i32::MAX as u64) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn малый_повторяемый_обрыв_требует_отдельного_range_206_через_прежнюю_границу() {
        for cut_kb in [8_u64] {
            let cut = cut_kb * 1024;
            let first = R2oVolumeObservation {
                status: 206,
                negotiated_tls: Some(0x0304),
                body_encoding: R2oVolumeRxEncoding::Identity,
                body_framing_valid: true,
                body_has_length: true,
                body_bytes: cut,
                body_expected: 24 * 1024,
                data_packets: 12,
                ..Default::default()
            };
            let second = R2oVolumeObservation {
                body_bytes: cut + 512,
                ..first
            };
            assert!(r2o_volume_rx_small_partial(&first));
            assert!(r2o_volume_rx_small_pair_agrees(&first, &second));
            let passed = R2oVolumeObservation {
                body_complete: true,
                body_bytes: 24 * 1024,
                ..first
            };
            let evidence =
                r2o_volume_rx_small_range_evidence(&first, &second, &passed).expect("range proof");
            assert_eq!(evidence.cut_kb, cut_kb as u32);
            assert_eq!(evidence.expected_kb, 24);
            // 200 вместо 206, незавершённый ответ и слишком короткое тело не
            // подтверждают прохождение границы.
            for bad in [
                R2oVolumeObservation {
                    status: 200,
                    ..passed
                },
                R2oVolumeObservation {
                    body_complete: false,
                    ..passed
                },
                R2oVolumeObservation {
                    body_bytes: cut,
                    body_expected: 24 * 1024,
                    ..passed
                },
                R2oVolumeObservation {
                    body_expected: 20 * 1024,
                    ..passed
                },
                R2oVolumeObservation {
                    local_limit: true,
                    ..passed
                },
                R2oVolumeObservation {
                    resource_mismatch: true,
                    ..passed
                },
            ] {
                assert!(r2o_volume_rx_small_range_evidence(&first, &second, &bad).is_none());
            }
        }
    }

    #[test]
    fn малый_обрыв_отличает_паузу_локальный_лимит_и_смену_представления() {
        let cut = 8 * 1024;
        let first = R2oVolumeObservation {
            status: 206,
            negotiated_tls: Some(0x0304),
            body_encoding: R2oVolumeRxEncoding::Identity,
            body_framing_valid: true,
            body_has_length: true,
            body_bytes: cut,
            body_expected: 24 * 1024,
            // Счётчики TLS/пакетов не должны подменять байты HTTP-тела.
            rx_tls_wire_bytes: 1024 * 1024,
            rx_tls_record_missing: 7,
            data_packets: 42,
            ..Default::default()
        };
        let second = R2oVolumeObservation {
            body_bytes: cut + 256,
            ..first
        };
        assert!(r2o_volume_rx_small_pair_agrees(&first, &second));
        for bad in [
            // Обычная пауза сервера без корректного framing/длины.
            R2oVolumeObservation {
                body_framing_valid: false,
                ..first
            },
            R2oVolumeObservation {
                body_has_length: false,
                body_expected: 0,
                ..first
            },
            R2oVolumeObservation {
                body_chunked: true,
                ..first
            },
            R2oVolumeObservation {
                body_bytes: 0,
                ..first
            },
            // Ответ 200 вместо 206 не подтверждает Range-проверку.
            R2oVolumeObservation {
                status: 200,
                ..first
            },
            // Локальное ограничение чтения и отмена/нехватка времени.
            R2oVolumeObservation {
                local_limit: true,
                ..first
            },
            R2oVolumeObservation {
                body_encoding: R2oVolumeRxEncoding::Gzip,
                ..first
            },
        ] {
            assert!(!r2o_volume_rx_small_partial(&bad));
            assert!(!r2o_volume_rx_small_pair_agrees(&first, &bad));
        }
        // Смена ожидаемого представления или TLS-версии ломает согласованность
        // пары, даже если сам ответ остаётся частичным 206.
        for mismatch in [
            R2oVolumeObservation {
                body_expected: 20 * 1024,
                ..first
            },
            R2oVolumeObservation {
                negotiated_tls: Some(0x0303),
                ..first
            },
        ] {
            assert!(!r2o_volume_rx_small_pair_agrees(&first, &mismatch));
        }
        let passed = R2oVolumeObservation {
            body_complete: true,
            body_bytes: 24 * 1024,
            ..first
        };
        let evidence =
            r2o_volume_rx_small_range_evidence(&first, &second, &passed).expect("range proof");
        // Разные счётчики TLS/conntrack не смешиваются с байтами HTTP-тела.
        assert_eq!(evidence.cut_kb, 8);
        assert_eq!(evidence.cut_packets, 42);
        assert_eq!(evidence.expected_kb, 24);
        assert!(!evidence.compressed_complete);
        assert!(!evidence.reason.contains("http://"));
        assert!(!evidence.reason.contains("https://"));
        assert!(!evidence.reason.contains('?'));
        for bad in [
            R2oVolumeObservation {
                status: 200,
                ..passed
            },
            R2oVolumeObservation {
                body_complete: false,
                ..passed
            },
            R2oVolumeObservation {
                body_bytes: cut,
                ..passed
            },
            R2oVolumeObservation {
                body_expected: 20 * 1024,
                ..passed
            },
            R2oVolumeObservation {
                negotiated_tls: Some(0x0303),
                ..passed
            },
            R2oVolumeObservation {
                local_limit: true,
                ..passed
            },
            R2oVolumeObservation {
                resource_mismatch: true,
                ..passed
            },
            R2oVolumeObservation {
                body_encoding: R2oVolumeRxEncoding::Gzip,
                ..passed
            },
        ] {
            assert!(r2o_volume_rx_small_range_evidence(&first, &second, &bad).is_none());
        }
    }

    #[test]
    fn повтор_tls_сверяет_порог_перед_контролем_gzip() {
        let first = R2oVolumeObservation {
            stage: R2oVolumeProbeStage::Handshake,
            name_valid: true,
            negotiated_tls: Some(0x0304),
            rx_tls_wire_bytes: 16 * 1024,
            rx_tls_record_missing: 1,
            ..Default::default()
        };
        let gzip = R2oVolumeObservation {
            stage: R2oVolumeProbeStage::Application,
            name_valid: true,
            negotiated_tls: Some(0x0304),
            status: 200,
            body_complete: true,
            body_encoding: R2oVolumeRxEncoding::Gzip,
            body_framing_valid: true,
            body_bytes: 2048,
            rx_tls_wire_bytes: 4096,
            ..Default::default()
        };
        for (difference, expected) in [(4096, true), (4097, false)] {
            let second = R2oVolumeObservation {
                rx_tls_wire_bytes: first.rx_tls_wire_bytes + difference,
                ..first
            };
            assert_eq!(r2o_volume_rx_pair_agrees(&first, &second), expected);
            assert_eq!(
                r2o_volume_rx_evidence(&first, &second, &gzip).is_some(),
                expected
            );
        }
    }

    #[test]
    fn повтор_206_подтверждает_только_тот_же_диапазон() {
        let first = R2oVolumeObservation {
            status: 206,
            body_encoding: R2oVolumeRxEncoding::Identity,
            body_framing_valid: true,
            body_has_length: true,
            body_bytes: 16 * 1024,
            body_expected: 24 * 1024,
            ..Default::default()
        };
        let gzip = R2oVolumeObservation {
            body_encoding: R2oVolumeRxEncoding::Gzip,
            body_complete: true,
            body_bytes: 4 * 1024,
            body_expected: 4 * 1024,
            ..first
        };
        assert!(r2o_volume_rx_evidence(&first, &first, &gzip).is_some());
        for failed_repeat in [
            R2oVolumeObservation {
                body_expected: 20 * 1024,
                ..first
            },
            R2oVolumeObservation {
                status: 200,
                ..first
            },
            R2oVolumeObservation {
                resource_mismatch: true,
                ..first
            },
            R2oVolumeObservation {
                local_limit: true,
                ..first
            },
        ] {
            assert!(!r2o_volume_rx_pair_agrees(&first, &failed_repeat));
            assert!(!r2o_volume_rx_layered_repeat_agrees(&first, &failed_repeat));
            assert!(r2o_volume_rx_evidence(&first, &failed_repeat, &gzip).is_none());
        }
    }
}

#[cfg(test)]
mod layout_tests {
    #[test]
    fn компактная_раскладка_структур() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(std::mem::size_of::<super::R2oVolumeObservation>(), 56);
            assert_eq!(std::mem::align_of::<super::R2oVolumeObservation>(), 8);
        }
        #[cfg(target_pointer_width = "32")]
        {
            assert_eq!(std::mem::size_of::<super::R2oVolumeObservation>(), 52);
            assert_eq!(std::mem::align_of::<super::R2oVolumeObservation>(), 4);
        }
    }
}
