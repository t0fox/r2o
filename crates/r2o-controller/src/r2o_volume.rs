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
pub struct R2oVolumeContentRange {
    pub start: u64,
    pub end: u64,
    /// Полный размер ресурса из `Content-Range`; 0 — размер не определён.
    pub total: u64,
}

impl R2oVolumeContentRange {
    pub const fn len(self) -> u64 {
        self.end.saturating_sub(self.start).saturating_add(1)
    }

    pub const fn identity_known(self) -> bool {
        self.start == 0 && self.total > 0 && self.total > self.end
    }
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
    /// Полный разбор `Content-Range` для ответа 206.
    pub content_range: Option<R2oVolumeContentRange>,
    /// Стабильный хеш доступных ETag/Last-Modified; 0 — валидаторы отсутствуют.
    pub validator_hash: u64,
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

const R2O_VOLUME_SMALL_SLACK_FLOOR: u64 = 256;

/// Малые ответы сравниваются с ограниченным относительным допуском (1/8
/// меньшего размера, но не более 4 КиБ). Это не даёт фиксированным 4 КиБ
/// скрывать изменение содержимого на границе 8–32 КиБ.
fn r2o_volume_body_byte_slack(first: &R2oVolumeObservation, second: &R2oVolumeObservation) -> u64 {
    let base = first.body_bytes.min(second.body_bytes);
    (base / 8).clamp(R2O_VOLUME_SMALL_SLACK_FLOOR, R2O_VOLUME_BYTE_SLACK)
}

fn r2o_volume_content_range_ok(observation: &R2oVolumeObservation) -> bool {
    let Some(range) = observation.content_range else {
        return false;
    };
    range.identity_known()
        && range.len() == observation.body_expected
        && observation.body_has_length
        && !observation.body_chunked
}

/// Идентичность представления: кодирование, TLS, доступные валидаторы,
/// полный Content-Range/размер ресурса и границы тела.
fn r2o_volume_representation_agrees(
    first: &R2oVolumeObservation,
    second: &R2oVolumeObservation,
) -> bool {
    if first.resource_mismatch
        || second.resource_mismatch
        || first.status != second.status
        || first.negotiated_tls != second.negotiated_tls
        || first.body_encoding != second.body_encoding
        || first.validator_hash != second.validator_hash
        || first.body_has_length != second.body_has_length
        || first.body_chunked != second.body_chunked
    {
        return false;
    }
    if first.body_has_length && first.body_expected != second.body_expected {
        return false;
    }
    match (first.content_range, second.content_range) {
        (Some(a), Some(b)) => {
            a == b
                && a.identity_known()
                && a.len() == first.body_expected
                && b.len() == second.body_expected
        }
        (None, None) => first.status != 206 && second.status != 206,
        _ => false,
    }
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
                && (observation.status != 206 || r2o_volume_content_range_ok(observation))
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
        && observation.body_bytes >= 1024
        && observation.body_bytes < R2O_VOLUME_MIN_BYTES
        && r2o_volume_content_range_ok(observation)
        && observation.body_expected > observation.body_bytes
}

/// Два малых Range-обрыва совместимы по представлению и границе.
pub fn r2o_volume_rx_small_pair_agrees(
    first: &R2oVolumeObservation,
    second: &R2oVolumeObservation,
) -> bool {
    r2o_volume_rx_small_partial(first)
        && r2o_volume_rx_small_partial(second)
        && r2o_volume_representation_agrees(first, second)
        && first.body_bytes.abs_diff(second.body_bytes) <= r2o_volume_body_byte_slack(first, second)
}

/// Дополнительная проверка для малого обрыва: завершённый ответ 206 на тот же
/// Range с тем же Content-Range, тем же TLS-представлением, валидаторами и
/// прохождением прежней границы. Отсутствие Range/206 или неопределённость
/// оставляют исход неопределённым.
pub fn r2o_volume_rx_small_range_evidence(
    first: &R2oVolumeObservation,
    second: &R2oVolumeObservation,
    range_check: &R2oVolumeObservation,
) -> Option<R2oVolumeRxEvidence> {
    if !r2o_volume_rx_small_pair_agrees(first, second) {
        return None;
    }
    let Some(range) = first.content_range else {
        return None;
    };
    if range_check.local_limit
        || range_check.resource_mismatch
        || range_check.status != 206
        || range_check.body_encoding != R2oVolumeRxEncoding::Identity
        || !range_check.body_framing_valid
        || !range_check.body_complete
        || !r2o_volume_content_range_ok(range_check)
        || range_check.content_range != Some(range)
        || range_check.negotiated_tls != first.negotiated_tls
        || range_check.validator_hash != first.validator_hash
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
            "identity-тело дважды оборвалось около {cut_kb} КБ при безопасном Range 206; отдельный завершённый 206 прошёл прежнюю границу с тем же представлением и Content-Range"
        ),
    })
}

/// Сравнивает два обрыва в одном измерительном домене и контексте.
pub fn r2o_volume_rx_pair_agrees(
    first: &R2oVolumeObservation,
    second: &R2oVolumeObservation,
) -> bool {
    if !r2o_volume_rx_partial(first)
        || !r2o_volume_rx_partial(second)
        || !r2o_volume_representation_agrees(first, second)
    {
        return false;
    }
    let first_is_wire = r2o_volume_rx_wire_partial(first);
    let second_is_wire = r2o_volume_rx_wire_partial(second);
    if first_is_wire != second_is_wire {
        return false;
    }
    if first_is_wire {
        first.rx_tls_wire_bytes.abs_diff(second.rx_tls_wire_bytes) <= R2O_VOLUME_BYTE_SLACK
    } else {
        first.body_bytes.abs_diff(second.body_bytes) <= r2o_volume_body_byte_slack(first, second)
    }
}

/// Повтор в многослойном пути кандидатов использует поля тела в точности как r2o.
pub fn r2o_volume_rx_layered_repeat_agrees(
    first: &R2oVolumeObservation,
    second: &R2oVolumeObservation,
) -> bool {
    r2o_volume_rx_partial(first)
        && r2o_volume_rx_partial(second)
        && r2o_volume_representation_agrees(first, second)
        && first.body_bytes.abs_diff(second.body_bytes) <= r2o_volume_body_byte_slack(first, second)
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
        || gzip.resource_mismatch
        || gzip.negotiated_tls != first.negotiated_tls
        || !(200..300).contains(&gzip.status)
        || !gzip.body_framing_valid
        || gzip.body_encoding != R2oVolumeRxEncoding::Gzip
        || gzip.body_bytes == 0
    {
        return None;
    }
    if let Some(gzip_range) = gzip.content_range {
        let Some(first_range) = first.content_range else {
            return None;
        };
        if !first_range.identity_known()
            || !gzip_range.identity_known()
            || gzip_range.total != first_range.total
        {
            return None;
        }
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
                content_range: Some(R2oVolumeContentRange {
                    start: 0,
                    end: 24 * 1024 - 1,
                    total: 24 * 1024,
                }),
                validator_hash: 77,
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
            content_range: Some(R2oVolumeContentRange {
                start: 0,
                end: 24 * 1024 - 1,
                total: 24 * 1024,
            }),
            validator_hash: 55,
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
    fn относительный_допуск_и_валидаторы_проверяют_8_16_32_киби() {
        for cut_kb in [8_u64, 16, 32] {
            let cut = cut_kb * 1024;
            let total = 128 * 1024;
            let first = R2oVolumeObservation {
                status: 206,
                negotiated_tls: Some(0x0304),
                body_encoding: R2oVolumeRxEncoding::Identity,
                body_framing_valid: true,
                body_has_length: true,
                body_bytes: cut,
                body_expected: 64 * 1024,
                content_range: Some(R2oVolumeContentRange {
                    start: 0,
                    end: 64 * 1024 - 1,
                    total,
                }),
                validator_hash: 0x55aa,
                ..Default::default()
            };
            let slack = super::r2o_volume_body_byte_slack(&first, &first);
            assert!(slack > 0 && slack <= 4 * 1024);
            assert!(slack < 4 * 1024 || cut >= 32 * 1024);
            let within = R2oVolumeObservation {
                body_bytes: cut + slack,
                ..first
            };
            assert!(r2o_volume_rx_small_partial(&first) == (cut_kb < 12));
            if cut_kb < 12 {
                assert!(!r2o_volume_rx_partial(&first));
                assert!(r2o_volume_rx_small_pair_agrees(&first, &within));
                assert!(!r2o_volume_rx_pair_agrees(&first, &within));
            } else {
                assert!(!r2o_volume_rx_small_partial(&first));
                assert!(r2o_volume_rx_partial(&first));
                assert!(r2o_volume_rx_pair_agrees(&first, &within));
            }

            // Смена ETag/Last-Modified, размера ресурса, Content-Range или
            // кодирования делает представление неопределённым.
            for changed in [
                R2oVolumeObservation {
                    validator_hash: 0x55ab,
                    ..first
                },
                R2oVolumeObservation {
                    content_range: Some(R2oVolumeContentRange {
                        start: 0,
                        end: 24 * 1024 - 1,
                        total: 256 * 1024,
                    }),
                    ..first
                },
                R2oVolumeObservation {
                    content_range: Some(R2oVolumeContentRange {
                        start: 0,
                        end: 24 * 1024 - 1,
                        total: 0,
                    }),
                    ..first
                },
                R2oVolumeObservation {
                    content_range: None,
                    ..first
                },
                R2oVolumeObservation {
                    body_encoding: R2oVolumeRxEncoding::Gzip,
                    ..first
                },
            ] {
                assert!(!r2o_volume_rx_pair_agrees(&first, &changed));
            }
            // Разница больше относительного допуска не подтверждает общий
            // обрыв даже при совпадающих заголовках.
            let outside = R2oVolumeObservation {
                body_bytes: cut + slack + 1,
                ..first
            };
            assert!(!r2o_volume_rx_pair_agrees(&first, &outside));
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
            content_range: Some(R2oVolumeContentRange {
                start: 0,
                end: 24 * 1024 - 1,
                total: 24 * 1024,
            }),
            validator_hash: 31,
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
            assert_eq!(std::mem::size_of::<super::R2oVolumeObservation>(), 96);
            assert_eq!(std::mem::align_of::<super::R2oVolumeObservation>(), 8);
        }
        #[cfg(target_pointer_width = "32")]
        {
            assert_eq!(std::mem::size_of::<super::R2oVolumeObservation>(), 88);
            assert_eq!(std::mem::align_of::<super::R2oVolumeObservation>(), 4);
        }
    }
}
