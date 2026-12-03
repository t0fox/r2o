//! Честное измерение активного Discord voice-потока.

use crate::voice_targets::{R2oVoiceTarget, r2o_read_exact_voice_target, r2o_read_voice_targets};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const R2O_VOICE_REPEATS: u8 = 3;
pub const R2O_VOICE_DEFAULT_WAIT: Duration = Duration::from_secs(3);
pub const R2O_VOICE_DEFAULT_CONTROL: &str = "stun.cloudflare.com:3478";
const R2O_VOICE_ARM_MAX: usize = 1600;
const R2O_VOICE_ARM_PROFILES: [(&str, Option<&[u8]>); 3] = [
    ("active_discord_udp", None),
    ("stun", Some(include_bytes!("../assets/voice/stun.bin"))),
    (
        "quic_dbankcloud",
        Some(include_bytes!(
            "../assets/voice/quic_initial_dbankcloud_ru.bin"
        )),
    ),
];
const R2O_VOICE_ARM_COPIES: [u8; 2] = [1, 6];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oVoiceVerdict {
    Clear,
    Blocked,
    NoUdp,
    NoCall,
    Flaky,
    NoOracle,
    Unmeasured,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oVoiceArm {
    pub name: &'static str,
    pub bytes: &'static [u8],
    pub copies: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oVoiceMeasurement {
    pub verdict: R2oVoiceVerdict,
    pub reason: String,
    pub address: Option<SocketAddrV4>,
    pub probes: u32,
    pub marked: bool,
    pub discovery_verified: bool,
    pub discovery_prefix: Option<[u8; 20]>,
    pub arm: Option<R2oVoiceArm>,
}

pub struct R2oVoiceFlowMeasurement {
    pub measurement: R2oVoiceMeasurement,
    pub client_port: u16,
    pub observed: Result<Option<R2oVoiceTarget>, std::io::ErrorKind>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oVoiceOptions {
    pub address: Option<SocketAddrV4>,
    pub control: String,
    pub conntrack_path: Option<PathBuf>,
    pub wait: Duration,
    pub mark: Option<u32>,
    pub discovery: bool,
}

impl Default for R2oVoiceOptions {
    fn default() -> Self {
        Self {
            address: None,
            control: R2O_VOICE_DEFAULT_CONTROL.into(),
            conntrack_path: None,
            wait: R2O_VOICE_DEFAULT_WAIT,
            mark: None,
            discovery: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct R2oVoiceTally {
    passed: u8,
    errors: u8,
    rtt_ms: Option<u32>,
    marked: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum R2oVoiceObservation {
    Answers,
    Silent { packets: i32 },
    Young { packets: i32 },
    Unseen,
    ExactFlowAbsent,
    ConntrackReadError(std::io::ErrorKind),
}

pub fn r2o_parse_voice_options(
    r2o_arguments: &[std::ffi::OsString],
) -> Result<R2oVoiceOptions, String> {
    let mut r2o_options = R2oVoiceOptions::default();
    let mut r2o_index = 0;
    while r2o_index < r2o_arguments.len() {
        let r2o_argument = r2o_arguments[r2o_index]
            .to_str()
            .ok_or("параметр проверки голоса должен быть в UTF-8")?;
        match r2o_argument {
            "--addr" => {
                let r2o_value = r2o_voice_option_value(r2o_arguments, &mut r2o_index, "--addr")?;
                r2o_options.address = Some(r2o_parse_voice_address(r2o_value)?);
            }
            "--control" => {
                r2o_options.control =
                    r2o_voice_option_value(r2o_arguments, &mut r2o_index, "--control")?.to_owned();
            }
            "--conntrack" => {
                r2o_index += 1;
                let r2o_path = r2o_arguments
                    .get(r2o_index)
                    .ok_or("--conntrack требует путь к файлу")?;
                r2o_options.conntrack_path = Some(PathBuf::from(r2o_path));
            }
            "--wait" => {
                let r2o_value = r2o_voice_option_value(r2o_arguments, &mut r2o_index, "--wait")?;
                // C `strtoul(value, NULL, 10)` без проверки errno: мусор даёт
                // 0, хвост после цифр игнорируется.
                let r2o_millis = u64::from(r2o_voice_strtoul(r2o_value, 10));
                // C `d2k_voice_run`: 0 — «не задано», подставляется 3000 мс.
                r2o_options.wait = if r2o_millis == 0 {
                    R2O_VOICE_DEFAULT_WAIT
                } else {
                    Duration::from_millis(r2o_millis)
                };
            }
            "--mark" => {
                let r2o_value = r2o_voice_option_value(r2o_arguments, &mut r2o_index, "--mark")?;
                // C `strtoul(value, NULL, 0)`: decimal, 0x hex, ведущий 0 octal.
                // Мусор и хвост — как strtoul: 0 / только цифры.
                r2o_options.mark = Some(r2o_voice_strtoul(r2o_value, 0));
            }
            "--discovery" => r2o_options.discovery = true,
            _ => {
                return Err(format!(
                    "неизвестный параметр проверки голоса: {r2o_argument}"
                ));
            }
        }
        r2o_index += 1;
    }
    Ok(r2o_options)
}

pub fn r2o_measure_voice(r2o_options: &R2oVoiceOptions) -> R2oVoiceMeasurement {
    let r2o_control = r2o_resolve_voice_control(&r2o_options.control);
    let r2o_targets = r2o_read_voice_targets(r2o_options.conntrack_path.as_deref());
    let Some((r2o_address, r2o_flow)) =
        r2o_select_voice_target(r2o_options.address, &r2o_targets, r2o_control)
    else {
        return R2oVoiceMeasurement {
            verdict: R2oVoiceVerdict::NoCall,
            reason: "живого разговора не видно. Начните звонок и повторите замер: у голоса нет имени, которое можно вписать, и адрес берётся из идущего разговора".into(),
            address: None,
            probes: 0,
            marked: r2o_options.mark.is_some_and(|r2o_mark| r2o_mark != 0),
            discovery_verified: false,
            discovery_prefix: None,
            arm: None,
        };
    };
    let mut r2o_result = R2oVoiceMeasurement {
        verdict: R2oVoiceVerdict::Unmeasured,
        reason: String::new(),
        address: Some(r2o_address),
        probes: 0,
        marked: r2o_options.mark.is_some_and(|r2o_mark| r2o_mark != 0),
        discovery_verified: false,
        discovery_prefix: None,
        arm: None,
    };

    if r2o_options.discovery {
        #[cfg(target_os = "linux")]
        {
            let r2o_discovery = crate::voice_discovery::r2o_search_discovery_endpoint(
                r2o_address,
                None,
                r2o_options.wait,
                r2o_options.mark,
            );
            r2o_result.probes = r2o_discovery
                .trace
                .known_prefix_probe
                .iter()
                .chain(r2o_discovery.trace.direct_probes.iter())
                .chain(r2o_discovery.trace.candidate_probes.iter())
                .map(|r2o_probe| u32::from(r2o_probe.sent))
                .sum();
            if r2o_discovery
                .trace
                .known_prefix_probe
                .iter()
                .chain(r2o_discovery.trace.direct_probes.iter())
                .chain(r2o_discovery.trace.candidate_probes.iter())
                .any(|r2o_probe| r2o_probe.sent != 0 && !r2o_probe.marked)
            {
                r2o_result.marked = false;
            }
            match r2o_discovery.verdict {
                crate::voice_discovery::R2oDiscoveryVerdict::Continue => {}
                crate::voice_discovery::R2oDiscoveryVerdict::Clear => {
                    r2o_result.verdict = R2oVoiceVerdict::Clear;
                    r2o_result.reason = "Discord IP Discovery отвечает напрямую; поздний обрыв не воспроизведён (звук отдельно)".into();
                    return r2o_result;
                }
                crate::voice_discovery::R2oDiscoveryVerdict::Flaky => {
                    r2o_result.verdict = R2oVoiceVerdict::Flaky;
                    r2o_result.reason = "Discord IP Discovery: граница прекращения ответов не повторилась; вердикт не выношу".into();
                    return r2o_result;
                }
                crate::voice_discovery::R2oDiscoveryVerdict::Unmeasured => {
                    r2o_result.verdict = R2oVoiceVerdict::Unmeasured;
                    r2o_result.reason = r2o_discovery.error.unwrap_or_else(|| {
                        "Discord IP Discovery завершился без подтверждённого измерения".into()
                    });
                    return r2o_result;
                }
                crate::voice_discovery::R2oDiscoveryVerdict::Blocked { cutoff, prefix } => {
                    r2o_result.verdict = R2oVoiceVerdict::Blocked;
                    r2o_result.reason = format!(
                        "Discord IP Discovery: прямой поток устойчиво обрывается после {cutoff} ответов; STUN-префикс трижды дал полную серию. Проверка медиасессии отдельно"
                    );
                    r2o_record_voice_discovery_arm(&mut r2o_result, prefix);
                    return r2o_result;
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            r2o_result.reason = "Discord IP Discovery поддерживается только в Linux".into();
            return r2o_result;
        }
    }

    let r2o_current_targets = r2o_read_voice_targets(r2o_options.conntrack_path.as_deref());
    let r2o_observation = r2o_voice_observation(r2o_address, r2o_flow, &r2o_current_targets);
    let r2o_evaluated = r2o_evaluate_voice(
        r2o_options,
        r2o_address,
        r2o_observation,
        || r2o_control,
        |r2o_server, r2o_wait, r2o_mark, r2o_arm| {
            r2o_ask_voice_with_arm(r2o_server, r2o_wait, r2o_mark, r2o_arm)
        },
    );
    R2oVoiceMeasurement {
        probes: r2o_result.probes.saturating_add(r2o_evaluated.probes),
        marked: r2o_result.marked && r2o_evaluated.marked,
        ..r2o_evaluated
    }
}

pub fn r2o_measure_voice_for_flow(
    r2o_options: &R2oVoiceOptions,
    r2o_flow: R2oVoiceTarget,
) -> R2oVoiceFlowMeasurement {
    r2o_measure_voice_for_flow_with_cancel(r2o_options, r2o_flow, None)
}

pub fn r2o_measure_voice_for_flow_cancelable(
    r2o_options: &R2oVoiceOptions,
    r2o_flow: R2oVoiceTarget,
    r2o_cancel: &AtomicBool,
) -> R2oVoiceFlowMeasurement {
    r2o_measure_voice_for_flow_with_cancel(r2o_options, r2o_flow, Some(r2o_cancel))
}

fn r2o_measure_voice_for_flow_with_cancel(
    r2o_options: &R2oVoiceOptions,
    r2o_flow: R2oVoiceTarget,
    r2o_cancel: Option<&AtomicBool>,
) -> R2oVoiceFlowMeasurement {
    let r2o_cancelled = || r2o_cancel.is_some_and(|flag| flag.load(Ordering::Relaxed));
    let r2o_address = r2o_voice_target_address(&r2o_flow);
    // Уже начатое синхронное чтение conntrack нельзя прервать флагом.
    let r2o_current_target = if r2o_cancelled() {
        Err(std::io::ErrorKind::Interrupted)
    } else {
        r2o_read_exact_voice_target(r2o_options.conntrack_path.as_deref(), r2o_flow)
            .map_err(|error| error.kind())
    };
    let r2o_observation = match &r2o_current_target {
        Ok(Some(target)) => {
            r2o_voice_observation(r2o_address, Some(r2o_flow), std::slice::from_ref(target))
        }
        Ok(None) => R2oVoiceObservation::ExactFlowAbsent,
        Err(error) => R2oVoiceObservation::ConntrackReadError(*error),
    };
    let mut measurement = r2o_evaluate_voice(
        r2o_options,
        r2o_address,
        r2o_observation,
        || {
            // Системный DNS-вызов синхронный. После его возврата флаг
            // проверяется перед открытием сокета контрольной пробы.
            if r2o_cancelled() {
                return None;
            }
            r2o_resolve_voice_control(&r2o_options.control)
        },
        |r2o_server, r2o_wait, r2o_mark, r2o_arm| {
            r2o_ask_voice_with_arm_cancel(r2o_server, r2o_wait, r2o_mark, r2o_arm, r2o_cancel)
        },
    );
    if r2o_cancelled() {
        measurement.verdict = R2oVoiceVerdict::Unmeasured;
        measurement.reason = "Голосовой замер отменён".into();
        measurement.arm = None;
    }
    R2oVoiceFlowMeasurement {
        measurement,
        client_port: r2o_flow.client_port,
        observed: r2o_current_target,
    }
}

pub fn r2o_measured_voice_arm_plan_text(r2o_arm: R2oVoiceArm) -> Result<String, String> {
    if r2o_arm.bytes.is_empty()
        || r2o_arm.bytes.len() > R2O_VOICE_ARM_MAX
        || r2o_arm.copies == 0
        || r2o_arm.copies > 32
    {
        return Err("измеренный голосовой arm выходит за пределы поддерживаемого плана".into());
    }
    let r2o_payload_hex: String = r2o_arm
        .bytes
        .iter()
        .map(|r2o_byte| format!("{r2o_byte:02x}"))
        .collect();
    let r2o_id = crate::http_search::stable_id(&format!(
        "r2o-voice-arm:{}:{}:{}",
        r2o_arm.name, r2o_arm.copies, r2o_payload_hex
    ));
    let r2o_id_hex: String = r2o_id
        .iter()
        .map(|r2o_byte| format!("{r2o_byte:02x}"))
        .collect();
    Ok(format!(
        "r2o-plan 1 1\nid {r2o_id_hex}\nproto udp voice\npayload 1 {r2o_payload_hex}\npoison 1\nfake payload=1 poison=1 repeats={} gap_us=0 place=before\norder forward\npace 15000\n",
        r2o_arm.copies
    ))
}

/// C `verdict_word` (`core/d2kvoice.c:50-61`): русские подписи вердикта.
pub const fn r2o_voice_verdict_word(r2o_verdict: R2oVoiceVerdict) -> &'static str {
    match r2o_verdict {
        R2oVoiceVerdict::Clear => "резать нечего",
        R2oVoiceVerdict::Blocked => "режут этот поток",
        R2oVoiceVerdict::NoUdp => "UDP не ходит вовсе",
        R2oVoiceVerdict::NoCall => "мерить нечего",
        R2oVoiceVerdict::Flaky => "не воспроизводится",
        R2oVoiceVerdict::NoOracle => "мерить этим зондом нечем",
        R2oVoiceVerdict::Unmeasured => "измерение не закончено",
    }
}

pub fn r2o_format_voice_measurement(r2o_result: &R2oVoiceMeasurement) -> String {
    let r2o_verdict = r2o_voice_verdict_word(r2o_result.verdict);
    let mut r2o_output = String::new();
    if let Some(r2o_address) = r2o_result.address {
        r2o_output.push_str(&format!("Разговор:  {r2o_address}\n"));
    }
    r2o_output.push_str(&format!(
        "Вердикт:   {r2o_verdict} — {}\n",
        r2o_result.reason
    ));
    if r2o_result.probes != 0 {
        r2o_output.push_str(&format!(
            "Зондов:    {} (по {R2O_VOICE_REPEATS} повтора)\n",
            r2o_result.probes
        ));
    }
    if !r2o_result.marked {
        r2o_output.push_str(
            "ВНИМАНИЕ:  сокет не помечен — замер прошёл через наш же обход и недостоверен\n",
        );
    }
    if r2o_result.discovery_prefix.is_some() {
        r2o_output.push_str(
            "\nПриём:     stun-before-discovery ×1; серия Discovery проверена, звук проверяется в приложении\n",
        );
    } else if r2o_result.discovery_verified {
        r2o_output
            .push_str("\nПриём:     Discovery-серия подтверждена; звук проверяется в приложении\n");
    } else if let Some(r2o_arm) = r2o_result.arm {
        r2o_output.push_str(&format!(
            "\nПриманка:  кандидат {} ({} копий, {} байт); ответы STUN не подтверждают работу голосовой сессии\n",
            r2o_arm.name,
            r2o_arm.copies,
            r2o_arm.bytes.len()
        ));
    } else if r2o_result.verdict == R2oVoiceVerdict::Blocked {
        r2o_output.push_str(
            "\nПриём:     зондом не проверяется — голосовая точка молчит посторонним;\n           проверять можно только на самом разговоре, через датапат\n",
        );
    }
    r2o_output
}

fn r2o_record_voice_discovery_arm(r2o_result: &mut R2oVoiceMeasurement, r2o_prefix: [u8; 20]) {
    r2o_result.discovery_verified = true;
    r2o_result.discovery_prefix = Some(r2o_prefix);
}

fn r2o_evaluate_voice<F>(
    r2o_options: &R2oVoiceOptions,
    r2o_address: SocketAddrV4,
    r2o_observation: R2oVoiceObservation,
    r2o_resolve_control: impl FnOnce() -> Option<SocketAddrV4>,
    mut r2o_ask: F,
) -> R2oVoiceMeasurement
where
    F: FnMut(SocketAddrV4, Duration, Option<u32>, Option<R2oVoiceArm>) -> R2oVoiceTally,
{
    let mut r2o_result = R2oVoiceMeasurement {
        verdict: R2oVoiceVerdict::Unmeasured,
        reason: String::new(),
        address: Some(r2o_address),
        probes: 0,
        marked: r2o_options.mark.is_some_and(|r2o_mark| r2o_mark != 0),
        discovery_verified: false,
        discovery_prefix: None,
        arm: None,
    };
    match r2o_observation {
        R2oVoiceObservation::Answers => {
            r2o_result.verdict = R2oVoiceVerdict::Clear;
            r2o_result.reason =
                format!("разговор с {} идёт, и сервер по нему отвечает", r2o_address);
        }
        R2oVoiceObservation::Young { packets } => {
            r2o_result.reason = format!(
                "поток к {r2o_address} без ответа, но ушло {packets} из 4 пакетов, после которых молчание что-то значит — рано судить, повторите замер через несколько секунд разговора"
            );
        }
        R2oVoiceObservation::Silent { packets: _ } => {
            let r2o_direct = r2o_ask(r2o_address, r2o_options.wait, r2o_options.mark, None);
            r2o_record_voice_tally(&mut r2o_result, r2o_direct);
            if r2o_direct.passed == R2O_VOICE_REPEATS {
                r2o_result.verdict = R2oVoiceVerdict::Clear;
                r2o_result.reason = format!(
                    "точка {r2o_address} отвечает на прямой STUN-зонд ({}/{} за {} мс) — резать нечего",
                    r2o_direct.passed,
                    R2O_VOICE_REPEATS,
                    r2o_direct.rtt_ms.unwrap_or(0)
                );
            } else if r2o_direct.passed != 0 {
                r2o_result.verdict = R2oVoiceVerdict::Flaky;
                r2o_result.reason = format!(
                    "прямой STUN-зонд к {r2o_address}: ответов {} из {} — не воспроизводится, вердикт выносить нельзя",
                    r2o_direct.passed, R2O_VOICE_REPEATS
                );
            } else if r2o_direct.errors != 0 {
                r2o_result.reason = format!(
                    "прямой STUN-зонд к {r2o_address} не завершён: ошибки сокета в {} из {} проб",
                    r2o_direct.errors, R2O_VOICE_REPEATS
                );
            } else if let Some(r2o_control_address) = r2o_resolve_control() {
                let r2o_control_tally = r2o_ask(
                    r2o_control_address,
                    r2o_options.wait,
                    r2o_options.mark,
                    None,
                );
                r2o_record_voice_tally(&mut r2o_result, r2o_control_tally);
                if r2o_control_tally.passed == 0 && r2o_control_tally.errors != 0 {
                    r2o_result.reason = format!(
                        "поток к {r2o_address} без ответа, контрольный зонд к {} не завершён из-за ошибки сокета",
                        r2o_options.control
                    );
                } else if r2o_control_tally.passed == 0 {
                    r2o_result.verdict = R2oVoiceVerdict::NoUdp;
                    r2o_result.reason = format!(
                        "поток к {r2o_address} идёт без единого ответа, и публичный STUN {} тоже молчит: на этом канале не ходит UDP или его режут целиком — обходить голос отдельно бессмысленно",
                        r2o_options.control
                    );
                } else {
                    r2o_result.verdict = R2oVoiceVerdict::Blocked;
                    r2o_result.reason = format!(
                        "поток к {r2o_address} идёт, а ответов нет НИ ОДНОГО, при живом публичном STUN: режут именно этот поток"
                    );
                    r2o_search_voice_arms(
                        &mut r2o_result,
                        r2o_address,
                        r2o_options.wait,
                        r2o_options.mark,
                        &mut r2o_ask,
                    );
                    if let Some(r2o_arm) = r2o_result.arm {
                        r2o_result.reason.push_str(&format!(
                            "; исходный поиск нашёл {} ({} копий), {} байт",
                            r2o_arm.name,
                            r2o_arm.copies,
                            r2o_arm.bytes.len()
                        ));
                    } else {
                        r2o_result
                            .reason
                            .push_str("; исходный перебор голосовых приманок ответа не получил");
                    }
                }
            } else {
                r2o_result.reason = format!(
                    "поток к {r2o_address} идёт без единого ответа, но контроль {} не разрешился: отделить блокировку этого потока от полного отказа UDP нечем — измерение не закончено",
                    r2o_options.control
                );
            }
            if !r2o_result.marked && !r2o_result.reason.contains("СОКЕТ НЕ ПОМЕЧЕН") {
                r2o_result
                    .reason
                    .push_str("; СОКЕТ НЕ ПОМЕЧЕН — зонд шёл через наш же обход");
            }
        }
        R2oVoiceObservation::Unseen => {
            let r2o_direct = r2o_ask(r2o_address, r2o_options.wait, r2o_options.mark, None);
            r2o_record_voice_tally(&mut r2o_result, r2o_direct);
            if r2o_direct.passed == R2O_VOICE_REPEATS {
                r2o_result.verdict = R2oVoiceVerdict::Clear;
                r2o_result.reason = format!(
                    "точка {r2o_address} отвечает на зонд ({}/{} за {} мс) — резать нечего",
                    r2o_direct.passed,
                    R2O_VOICE_REPEATS,
                    r2o_direct.rtt_ms.unwrap_or(0)
                );
            } else if r2o_direct.passed != 0 {
                r2o_result.verdict = R2oVoiceVerdict::Flaky;
                r2o_result.reason = format!(
                    "ответов {} из {} — не воспроизводится, вердикт выносить нельзя",
                    r2o_direct.passed, R2O_VOICE_REPEATS
                );
            } else if r2o_direct.errors != 0 {
                r2o_result.reason = format!(
                    "зонд к {r2o_address} не завершён: ошибки сокета в {} из {} проб",
                    r2o_direct.errors, R2O_VOICE_REPEATS
                );
            } else {
                r2o_result.verdict = R2oVoiceVerdict::NoOracle;
                r2o_result.reason = format!(
                    "зонд к {r2o_address} молчит (0/{}), а разговора к этой точке ядро не видит — опровергнуть молчание нечем. Голосовая точка не отвечает посторонним и на исправной линии, поэтому её молчание блокировкой НЕ является: мерить этим способом нечем",
                    R2O_VOICE_REPEATS
                );
            }
            if !r2o_result.marked && !r2o_result.reason.contains("СОКЕТ НЕ ПОМЕЧЕН") {
                r2o_result.reason.push_str(
                    "; СОКЕТ НЕ ПОМЕЧЕН — зонд шёл через наш же обход, замер не про коробку провайдера",
                );
            }
        }
        R2oVoiceObservation::ExactFlowAbsent => {
            r2o_result.reason = format!(
                "точный UDP-поток к {r2o_address} отсутствует в conntrack; исход клиентского соединения неизвестен"
            );
        }
        R2oVoiceObservation::ConntrackReadError(std::io::ErrorKind::InvalidData) => {
            r2o_result.reason = format!(
                "точному UDP-потоку к {r2o_address} соответствует несколько строк conntrack; исход клиентского соединения неизвестен"
            );
        }
        R2oVoiceObservation::ConntrackReadError(error) => {
            let error = std::io::Error::from(error);
            r2o_result.reason = format!(
                "не удалось прочитать таблицу conntrack для потока к {r2o_address}: {error}"
            );
        }
    }
    // C `say_reason`/`add_reason`: `char reason[D2K_REASON_MAX]` (384),
    // vsnprintf пишет не больше 383 байт. Хвост за пределом не появляется,
    // даже если это часть нашего суффикса.
    if r2o_result.reason.len() >= 384 {
        let mut r2o_end = 383;
        while r2o_end > 0 && !r2o_result.reason.is_char_boundary(r2o_end) {
            r2o_end -= 1;
        }
        r2o_result.reason.truncate(r2o_end);
    }
    r2o_result
}

fn r2o_search_voice_arms<F>(
    r2o_result: &mut R2oVoiceMeasurement,
    r2o_address: SocketAddrV4,
    r2o_wait: Duration,
    r2o_mark: Option<u32>,
    r2o_ask: &mut F,
) where
    F: FnMut(SocketAddrV4, Duration, Option<u32>, Option<R2oVoiceArm>) -> R2oVoiceTally,
{
    for (r2o_name, r2o_bytes) in R2O_VOICE_ARM_PROFILES {
        let Some(r2o_bytes) = r2o_bytes else {
            continue;
        };
        if r2o_bytes.is_empty() || r2o_bytes.len() > R2O_VOICE_ARM_MAX {
            continue;
        }
        for r2o_copies in R2O_VOICE_ARM_COPIES {
            let r2o_arm = R2oVoiceArm {
                name: r2o_name,
                bytes: r2o_bytes,
                copies: r2o_copies,
            };
            let r2o_tally = r2o_ask(r2o_address, r2o_wait, r2o_mark, Some(r2o_arm));
            r2o_record_voice_tally(r2o_result, r2o_tally);
            if r2o_tally.passed == R2O_VOICE_REPEATS {
                r2o_result.arm = Some(r2o_arm);
                return;
            }
        }
    }
}

fn r2o_record_voice_tally(r2o_result: &mut R2oVoiceMeasurement, r2o_tally: R2oVoiceTally) {
    r2o_result.probes = r2o_result.probes.saturating_add(u32::from(
        R2O_VOICE_REPEATS.saturating_sub(r2o_tally.errors),
    ));
    r2o_result.marked &= r2o_tally.marked;
}

fn r2o_select_voice_target(
    r2o_requested: Option<SocketAddrV4>,
    r2o_targets: &[R2oVoiceTarget],
    r2o_control: Option<SocketAddrV4>,
) -> Option<(SocketAddrV4, Option<R2oVoiceTarget>)> {
    if let Some(r2o_requested) = r2o_requested {
        let r2o_flow = r2o_targets
            .iter()
            .find(|r2o_target| {
                r2o_voice_target_address(r2o_target) == r2o_requested
                    && r2o_control
                        .is_none_or(|r2o_control| r2o_target.server_ip != *r2o_control.ip())
            })
            .copied();
        return Some((r2o_requested, r2o_flow));
    }
    r2o_targets
        .iter()
        .find(|r2o_target| {
            r2o_control.is_none_or(|r2o_control| r2o_target.server_ip != *r2o_control.ip())
        })
        .copied()
        .map(|r2o_target| (r2o_voice_target_address(&r2o_target), Some(r2o_target)))
}

fn r2o_voice_target_address(r2o_target: &R2oVoiceTarget) -> SocketAddrV4 {
    SocketAddrV4::new(r2o_target.server_ip, r2o_target.server_port)
}

fn r2o_voice_observation(
    r2o_address: SocketAddrV4,
    r2o_flow: Option<R2oVoiceTarget>,
    r2o_targets: &[R2oVoiceTarget],
) -> R2oVoiceObservation {
    let r2o_target = r2o_targets.iter().find(|r2o_target| {
        r2o_voice_target_address(r2o_target) == r2o_address
            && r2o_flow.is_none_or(|r2o_flow| {
                r2o_target.client_ip == r2o_flow.client_ip
                    && r2o_target.client_port == r2o_flow.client_port
            })
    });
    let Some(r2o_target) = r2o_target else {
        return R2oVoiceObservation::Unseen;
    };
    if r2o_target.replied {
        R2oVoiceObservation::Answers
    } else if r2o_target.packets >= 4 {
        R2oVoiceObservation::Silent {
            packets: r2o_target.packets,
        }
    } else {
        R2oVoiceObservation::Young {
            packets: r2o_target.packets,
        }
    }
}

/// C `voice_resolve`: `strtoul(colon + 1, NULL, 10)` без `endptr`.
/// Поэтому C принимает ведущие пробелы, `+`, цифровой префикс (`443abc`)
/// и молча игнорирует хвост; `0`, значения > 65535 и отрицательные
/// (через переполнение `unsigned long`) отвергаются.
fn r2o_voice_port_like_c(r2o_text: &str) -> Option<u16> {
    let r2o_bytes = r2o_text.as_bytes();
    let mut r2o_index = 0;
    while r2o_index < r2o_bytes.len() && r2o_bytes[r2o_index].is_ascii_whitespace() {
        r2o_index += 1;
    }
    let mut r2o_negative = false;
    if r2o_index < r2o_bytes.len() && matches!(r2o_bytes[r2o_index], b'+' | b'-') {
        r2o_negative = r2o_bytes[r2o_index] == b'-';
        r2o_index += 1;
    }
    let mut r2o_value = 0_u64;
    let mut r2o_digits = 0_usize;
    while r2o_index < r2o_bytes.len() && r2o_bytes[r2o_index].is_ascii_digit() {
        r2o_digits += 1;
        r2o_value = r2o_value
            .saturating_mul(10)
            .saturating_add(u64::from(r2o_bytes[r2o_index] - b'0'))
            .min(u64::from(u16::MAX) + 1);
        r2o_index += 1;
    }
    if r2o_digits == 0 || r2o_negative || r2o_value == 0 || r2o_value > u64::from(u16::MAX) {
        return None;
    }
    Some(r2o_value as u16)
}

fn r2o_resolve_voice_control(r2o_control: &str) -> Option<SocketAddrV4> {
    let (r2o_host, r2o_port) = r2o_control.rsplit_once(':')?;
    if r2o_host.is_empty() || r2o_host.len() >= 256 {
        return None;
    }
    let r2o_port = r2o_voice_port_like_c(r2o_port)?;
    (r2o_host, r2o_port)
        .to_socket_addrs()
        .ok()?
        .find_map(|r2o_address| match r2o_address {
            SocketAddr::V4(r2o_address) => Some(r2o_address),
            SocketAddr::V6(_) => None,
        })
}

#[cfg(test)]
type R2oVoiceAskFn = fn(SocketAddrV4, Duration, Option<u32>) -> R2oVoiceTally;

#[cfg(test)]
fn r2o_voice_ask_real(
    r2o_server: SocketAddrV4,
    r2o_wait: Duration,
    r2o_mark: Option<u32>,
) -> R2oVoiceTally {
    r2o_ask_voice_with_arm(r2o_server, r2o_wait, r2o_mark, None)
}

/// C `voice_ask_real`: указатель на production-функцию голосового зонда.
#[cfg(test)]
fn voice_ask_real() -> R2oVoiceAskFn {
    r2o_voice_ask_real
}

#[cfg(test)]
fn r2o_ask_voice(
    r2o_server: SocketAddrV4,
    r2o_wait: Duration,
    r2o_mark: Option<u32>,
) -> R2oVoiceTally {
    r2o_ask_voice_with_arm(r2o_server, r2o_wait, r2o_mark, None)
}

fn r2o_ask_voice_with_arm(
    r2o_server: SocketAddrV4,
    r2o_wait: Duration,
    r2o_mark: Option<u32>,
    r2o_arm: Option<R2oVoiceArm>,
) -> R2oVoiceTally {
    r2o_ask_voice_with_arm_cancel(r2o_server, r2o_wait, r2o_mark, r2o_arm, None)
}

fn r2o_ask_voice_with_arm_cancel(
    r2o_server: SocketAddrV4,
    r2o_wait: Duration,
    r2o_mark: Option<u32>,
    r2o_arm: Option<R2oVoiceArm>,
    r2o_cancel: Option<&AtomicBool>,
) -> R2oVoiceTally {
    #[cfg(target_os = "linux")]
    {
        use std::io::Read;
        use std::os::fd::AsRawFd;

        struct R2oPendingProbe {
            socket: UdpSocket,
            txid: [u8; 12],
        }

        let r2o_cancelled = || r2o_cancel.is_some_and(|flag| flag.load(Ordering::Relaxed));
        let r2o_cancelled_tally = R2oVoiceTally {
            errors: R2O_VOICE_REPEATS,
            ..R2oVoiceTally::default()
        };
        if r2o_cancelled() {
            return r2o_cancelled_tally;
        }
        let mut r2o_tally = R2oVoiceTally {
            marked: true,
            ..R2oVoiceTally::default()
        };
        if r2o_arm.is_some_and(|r2o_arm| {
            r2o_arm.bytes.is_empty()
                || r2o_arm.bytes.len() > R2O_VOICE_ARM_MAX
                || r2o_arm.copies == 0
        }) {
            r2o_tally.errors = R2O_VOICE_REPEATS;
            r2o_tally.marked = false;
            return r2o_tally;
        }
        let r2o_started = Instant::now();
        let mut r2o_random = match std::fs::File::open("/dev/urandom") {
            Ok(r2o_random) => r2o_random,
            Err(_) => {
                r2o_tally.errors = R2O_VOICE_REPEATS;
                r2o_tally.marked = false;
                return r2o_tally;
            }
        };
        let r2o_wait = if r2o_wait.is_zero() {
            R2O_VOICE_DEFAULT_WAIT
        } else {
            r2o_wait
        };
        let r2o_plan = match r2o_arm {
            Some(r2o_arm) => {
                let r2o_text = match r2o_measured_voice_arm_plan_text(r2o_arm) {
                    Ok(text) => text,
                    Err(_) => {
                        r2o_tally.errors = R2O_VOICE_REPEATS;
                        r2o_tally.marked = false;
                        return r2o_tally;
                    }
                };
                let r2o_bytes = match crate::plan_text::compile_text(&r2o_text) {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        r2o_tally.errors = R2O_VOICE_REPEATS;
                        r2o_tally.marked = false;
                        return r2o_tally;
                    }
                };
                match r2k_core::plan::Plan::parse(&r2o_bytes) {
                    Ok(plan) => Some(plan),
                    Err(_) => {
                        r2o_tally.errors = R2O_VOICE_REPEATS;
                        r2o_tally.marked = false;
                        return r2o_tally;
                    }
                }
            }
            None => None,
        };
        let mut r2o_pending = Vec::with_capacity(usize::from(R2O_VOICE_REPEATS));

        for _ in 0..R2O_VOICE_REPEATS {
            if r2o_cancelled() {
                return r2o_cancelled_tally;
            }
            let mut r2o_txid = [0; 12];
            if r2o_random.read_exact(&mut r2o_txid).is_err() {
                r2o_tally.errors = r2o_tally.errors.saturating_add(1);
                r2o_tally.marked = false;
                continue;
            }
            let r2o_socket = match UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::UNSPECIFIED,
                0,
            ))) {
                Ok(r2o_socket) => r2o_socket,
                Err(_) => {
                    r2o_tally.errors = r2o_tally.errors.saturating_add(1);
                    r2o_tally.marked = false;
                    continue;
                }
            };
            let mut r2o_marked = false;
            if let Some(r2o_mark) = r2o_mark.filter(|r2o_mark| *r2o_mark != 0)
                && crate::voice_discovery::r2o_set_socket_mark(r2o_socket.as_raw_fd(), r2o_mark)
                    .is_ok()
            {
                r2o_marked = true;
            }
            r2o_tally.marked &= r2o_marked;
            if r2o_cancelled() {
                return r2o_cancelled_tally;
            }
            if r2o_socket.connect(SocketAddr::V4(r2o_server)).is_err()
                || r2o_socket.set_nonblocking(true).is_err()
            {
                r2o_tally.errors = r2o_tally.errors.saturating_add(1);
                continue;
            }
            let r2o_request = r2k_core::stun::binding_request(r2o_txid);
            if r2o_cancelled() {
                return r2o_cancelled_tally;
            }
            if let Some(r2o_plan) = r2o_plan.as_ref() {
                // C `send_one`: arm plan + STUN request одним
                // `d2k_udp_plan_send`; отдельных копий arm и send(req) нет.
                if r2k_core::udp_plan::r2o_udp_plan_send(
                    &r2o_socket,
                    r2o_plan,
                    &r2o_request,
                    r2o_mark.unwrap_or(0),
                )
                .is_err()
                {
                    r2o_tally.errors = r2o_tally.errors.saturating_add(1);
                    continue;
                }
            } else if r2o_socket.send(&r2o_request).ok() != Some(r2o_request.len()) {
                r2o_tally.errors = r2o_tally.errors.saturating_add(1);
                continue;
            }
            r2o_pending.push(Some(R2oPendingProbe {
                socket: r2o_socket,
                txid: r2o_txid,
            }));
        }

        while r2o_pending.iter().any(Option::is_some) {
            if r2o_cancelled() {
                return r2o_cancelled_tally;
            }
            let r2o_remaining = r2o_wait.saturating_sub(r2o_started.elapsed());
            if r2o_remaining.is_zero() {
                break;
            }
            let mut r2o_indices = Vec::with_capacity(r2o_pending.len());
            let mut r2o_pollfds: Vec<libc::pollfd> = r2o_pending
                .iter()
                .enumerate()
                .filter_map(|(r2o_index, r2o_probe)| {
                    r2o_probe.as_ref().map(|r2o_probe| {
                        r2o_indices.push(r2o_index);
                        libc::pollfd {
                            fd: r2o_probe.socket.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        }
                    })
                })
                .collect();
            if r2o_pollfds.is_empty() {
                break;
            }
            let r2o_poll_wait = r2o_cancel.map_or(r2o_remaining, |_| {
                r2o_remaining.min(crate::response::PROBE_CANCEL_INTERVAL)
            });
            let r2o_timeout = r2o_poll_wait.as_millis().clamp(1, i32::MAX as u128) as i32;
            let r2o_ready = unsafe {
                libc::poll(
                    r2o_pollfds.as_mut_ptr(),
                    r2o_pollfds.len() as libc::nfds_t,
                    r2o_timeout,
                )
            };
            if r2o_cancelled() {
                return r2o_cancelled_tally;
            }
            if r2o_ready == 0 && r2o_poll_wait < r2o_remaining {
                continue;
            }
            if r2o_ready < 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    // CLI завершает серию по правилам D2O. Фоновая проба
                    // пережидает сигнал, сохраняя исходный срок и отмену.
                    if r2o_cancel.is_some() {
                        continue;
                    }
                    break;
                }
                r2o_tally.errors = r2o_tally.errors.saturating_add(r2o_pollfds.len() as u8);
                break;
            }
            if r2o_ready == 0 {
                break;
            }
            for (r2o_poll_index, r2o_pollfd) in r2o_pollfds.iter().enumerate() {
                let failed =
                    r2o_pollfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0;
                if r2o_pollfd.revents & libc::POLLIN == 0 && !failed {
                    continue;
                }
                let r2o_index = r2o_indices[r2o_poll_index];
                let Some(r2o_probe) = r2o_pending[r2o_index].as_ref() else {
                    continue;
                };
                let mut r2o_response = [0; 1500];
                match r2o_probe.socket.recv(&mut r2o_response) {
                    Ok(length)
                        if r2k_core::stun::parse_binding_response(
                            &r2o_response[..length],
                            &r2o_probe.txid,
                        )
                        .is_ok() =>
                    {
                        r2o_tally.passed = r2o_tally.passed.saturating_add(1);
                        let r2o_rtt_ms =
                            r2o_started.elapsed().as_millis().clamp(1, u32::MAX as u128) as u32;
                        r2o_tally.rtt_ms = Some(
                            r2o_tally
                                .rtt_ms
                                .map_or(r2o_rtt_ms, |r2o_prior| r2o_prior.min(r2o_rtt_ms)),
                        );
                    }
                    Ok(_) if !failed => continue,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::Interrupted
                            || (!failed && error.kind() == std::io::ErrorKind::WouldBlock) =>
                    {
                        continue;
                    }
                    _ => r2o_tally.errors = r2o_tally.errors.saturating_add(1),
                }
                r2o_pending[r2o_index] = None;
            }
        }
        return r2o_tally;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (r2o_server, r2o_wait, r2o_mark, r2o_arm, r2o_cancel);
        R2oVoiceTally {
            errors: R2O_VOICE_REPEATS,
            marked: false,
            ..R2oVoiceTally::default()
        }
    }
}

/// Провести один STUN Binding-обмен на уже подключённом UDP-сокете.
#[cfg(unix)]
pub fn probe_stun_on(
    socket: &UdpSocket,
    timeout: Duration,
) -> std::io::Result<Option<r2k_core::stun::MappedAddress>> {
    use std::io::{Error, ErrorKind};

    if timeout.is_zero() {
        return Err(Error::new(ErrorKind::TimedOut, "исчерпан срок STUN-зонда"));
    }
    let request = r2k_core::stun::random_binding_request()
        .ok_or_else(|| Error::other("не получен случайный STUN ID"))?;
    let txid: [u8; 12] = request[8..].try_into().unwrap();
    let started = Instant::now();
    if socket.send(&request)? != request.len() {
        return Err(Error::new(ErrorKind::WriteZero, "неполная STUN-датаграмма"));
    }
    let mut response = [0; 2049];
    loop {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Ok(None);
        }
        socket.set_read_timeout(Some(remaining))?;
        match socket.recv(&mut response) {
            Ok(size) if size < response.len() => {
                let packet = &response[..size];
                if let Some(mapped) = r2k_core::stun::verified_binding_address(packet, &txid) {
                    return Ok(Some(mapped));
                }
                if r2k_core::stun::is_binding_error_for(packet, &txid) {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "получен STUN Binding Error",
                    ));
                }
            }
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(all(test, unix))]
#[test]
fn адресный_stun_ждёт_полный_binding_response_своей_транзакции() {
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let receiver = UdpSocket::bind(address).unwrap();
        let sender = UdpSocket::bind(address).unwrap();
        sender.connect(receiver.local_addr().unwrap()).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let responder = std::thread::spawn(move || {
            let mut request = [0; 20];
            let (size, client) = receiver.recv_from(&mut request).unwrap();
            assert_eq!(size, request.len());
            assert!(r2k_core::stun::is_binding_request(&request));
            receiver.send_to(b"raw UDP", client).unwrap();
            let mut response = request.to_vec();
            response[..2].copy_from_slice(&[1, 1]);
            receiver.send_to(&response, client).unwrap();
            let mapped = match client.ip() {
                std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
                std::net::IpAddr::V6(ip) => ip.octets().to_vec(),
            };
            let family = if client.is_ipv4() { 1 } else { 2 };
            let attribute_len = (4 + mapped.len()) as u16;
            response[2..4].copy_from_slice(&(attribute_len + 4).to_be_bytes());
            response.extend_from_slice(&[0, 0x20]);
            response.extend_from_slice(&attribute_len.to_be_bytes());
            response.extend_from_slice(&[0, family]);
            response.extend_from_slice(&(client.port() ^ 0x2112).to_be_bytes());
            response.extend(
                mapped
                    .iter()
                    .zip(&request[4..])
                    .map(|(byte, key)| byte ^ key),
            );

            let mut foreign = response.clone();
            foreign[8] ^= 1;
            assert!(
                r2k_core::stun::verified_binding_address(
                    &foreign,
                    request[8..].try_into().unwrap()
                )
                .is_none()
            );
            receiver.send_to(&foreign, client).unwrap();
            let mut malformed = response.clone();
            malformed[2..4].copy_from_slice(&(attribute_len + 8).to_be_bytes());
            malformed.extend_from_slice(&[0x80, 0x01, 0, 16]);
            assert!(
                r2k_core::stun::verified_binding_address(
                    &malformed,
                    request[8..].try_into().unwrap()
                )
                .is_none()
            );
            receiver.send_to(&malformed, client).unwrap();
            receiver.send_to(&response, client).unwrap();
        });
        let actual = probe_stun_on(&sender, Duration::from_secs(2))
            .unwrap()
            .unwrap();
        let local = sender.local_addr().unwrap();
        match (actual, local.ip()) {
            (r2k_core::stun::MappedAddress::V4 { address, port }, std::net::IpAddr::V4(ip)) => {
                assert_eq!((address, port), (ip.octets(), local.port()));
            }
            (r2k_core::stun::MappedAddress::V6 { address, port }, std::net::IpAddr::V6(ip)) => {
                assert_eq!((address, port), (ip.octets(), local.port()));
            }
            _ => panic!("STUN вернул другое семейство"),
        }
        responder.join().unwrap();
    }
}

fn r2o_voice_option_value<'a>(
    r2o_arguments: &'a [std::ffi::OsString],
    r2o_index: &mut usize,
    r2o_option: &str,
) -> Result<&'a str, String> {
    *r2o_index += 1;
    r2o_arguments
        .get(*r2o_index)
        .and_then(|r2o_value| r2o_value.to_str())
        .ok_or_else(|| format!("{r2o_option} требует значение в UTF-8"))
}

/// C `split_hostport` (`core/d2kvoice.c:39-48`): последний `:`, непустой
/// хост, порт через `strtoul(...,10)` (хвост после цифр игнорируется),
/// затем 1..65535.
fn r2o_split_voice_hostport(r2o_value: &str) -> Option<(&str, u16)> {
    let (r2o_host, r2o_port_text) = r2o_value.rsplit_once(':')?;
    if r2o_host.is_empty() {
        return None;
    }
    let bytes = r2o_port_text.as_bytes();
    let mut position = 0;
    while position < bytes.len() && bytes[position].is_ascii_whitespace() {
        position += 1;
    }
    let mut negative = false;
    if position < bytes.len() && (bytes[position] == b'+' || bytes[position] == b'-') {
        negative = bytes[position] == b'-';
        position += 1;
    }
    let digits_start = position;
    let mut value: u128 = 0;
    while position < bytes.len() && bytes[position].is_ascii_digit() {
        value = value
            .saturating_mul(10)
            .saturating_add(u128::from(bytes[position] - b'0'));
        if value > u128::from(u64::MAX) {
            value = u128::from(u64::MAX);
        }
        position += 1;
    }
    if position == digits_start {
        return None;
    }
    let parsed = if negative {
        // `strtoul` возвращает беззнаковое дополнение: отрицательное
        // значение заведомо выходит за 1..65535.
        u64::MAX
    } else {
        value as u64
    };
    let port = u16::try_from(parsed).ok()?;
    (port != 0).then_some((r2o_host, port))
}

fn r2o_parse_voice_address(r2o_value: &str) -> Result<SocketAddrV4, String> {
    let (r2o_host, r2o_port) =
        r2o_split_voice_hostport(r2o_value).ok_or("--addr должен быть в формате IPv4:ПОРТ")?;
    // C после `split_hostport` зовёт `d2k_ip4_parse`, который принимает
    // ведущие нули октетов.
    let r2o_ip =
        r2k_core::addr::parse_ipv4_legacy(r2o_host).ok_or("--addr должен содержать IPv4-адрес")?;
    Ok(SocketAddrV4::new(r2o_ip, r2o_port))
}

/// C `strtoul(value, NULL, radix)` в объёме CLI d2kvoice: ведущие пробелы и
/// `+`, затем только цифры выбранного основания; мусор/пусто — 0, хвост
/// игнорируется, переполнение — `u32::MAX` (низшие 32 бита ULONG_MAX).
fn r2o_voice_strtoul(r2o_value: &str, r2o_radix: u32) -> u32 {
    let r2o_value = r2o_value.trim_start();
    let r2o_value = r2o_value.strip_prefix('+').unwrap_or(r2o_value);
    let (r2o_digits, r2o_radix) = if r2o_radix == 0 {
        if let Some(r2o_hex) = r2o_value
            .strip_prefix("0x")
            .or_else(|| r2o_value.strip_prefix("0X"))
        {
            (r2o_hex, 16)
        } else if r2o_value.len() > 1 && r2o_value.starts_with('0') {
            (&r2o_value[1..], 8)
        } else {
            (r2o_value, 10)
        }
    } else {
        (r2o_value, r2o_radix)
    };
    let r2o_end = r2o_digits
        .find(|r2o_character: char| !r2o_character.is_digit(r2o_radix))
        .unwrap_or(r2o_digits.len());
    if r2o_end == 0 {
        return 0;
    }
    u32::from_str_radix(&r2o_digits[..r2o_end], r2o_radix).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::{
        R2O_VOICE_REPEATS, R2oVoiceArm, R2oVoiceMeasurement, R2oVoiceObservation, R2oVoiceOptions,
        R2oVoiceTally, R2oVoiceVerdict, r2o_ask_voice, r2o_ask_voice_with_arm, r2o_evaluate_voice,
        r2o_format_voice_measurement, r2o_measured_voice_arm_plan_text, r2o_parse_voice_options,
        r2o_record_voice_discovery_arm, r2o_select_voice_target, r2o_voice_observation,
        r2o_voice_verdict_word,
    };

    #[test]
    fn voice_split_hostport_matches_c_d2kvoice() {
        // C `split_hostport`: strtoul игнорирует хвост после цифр.
        assert_eq!(
            super::r2o_split_voice_hostport("1.2.3.4:443"),
            Some(("1.2.3.4", 443))
        );
        assert_eq!(
            super::r2o_split_voice_hostport("1.2.3.4:443junk"),
            Some(("1.2.3.4", 443))
        );
        assert_eq!(
            super::r2o_split_voice_hostport("1.2.3.4:+443"),
            Some(("1.2.3.4", 443))
        );
        assert_eq!(
            super::r2o_split_voice_hostport("1.2.3.4: 443"),
            Some(("1.2.3.4", 443))
        );
        assert_eq!(super::r2o_split_voice_hostport(":443"), None);
        assert_eq!(super::r2o_split_voice_hostport("1.2.3.4:"), None);
        assert_eq!(super::r2o_split_voice_hostport("1.2.3.4:0"), None);
        assert_eq!(super::r2o_split_voice_hostport("1.2.3.4:65536"), None);
        assert_eq!(super::r2o_split_voice_hostport("1.2.3.4:-1"), None);

        // C после split зовёт d2k_ip4_parse: ведущие нули допустимы.
        let address = super::r2o_parse_voice_address("010.0.0.1:443").unwrap();
        assert_eq!(
            address,
            std::net::SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 443)
        );
        assert!(super::r2o_parse_voice_address("voice.example:443").is_err());
    }

    #[test]
    fn voice_verdict_words_match_c_d2kvoice() {
        // Все семь текстов C `verdict_word` (`core/d2kvoice.c:50-61`).
        assert_eq!(
            r2o_voice_verdict_word(R2oVoiceVerdict::Clear),
            "резать нечего"
        );
        assert_eq!(
            r2o_voice_verdict_word(R2oVoiceVerdict::Blocked),
            "режут этот поток"
        );
        assert_eq!(
            r2o_voice_verdict_word(R2oVoiceVerdict::NoUdp),
            "UDP не ходит вовсе"
        );
        assert_eq!(
            r2o_voice_verdict_word(R2oVoiceVerdict::NoCall),
            "мерить нечего"
        );
        assert_eq!(
            r2o_voice_verdict_word(R2oVoiceVerdict::Flaky),
            "не воспроизводится"
        );
        assert_eq!(
            r2o_voice_verdict_word(R2oVoiceVerdict::NoOracle),
            "мерить этим зондом нечем"
        );
        assert_eq!(
            r2o_voice_verdict_word(R2oVoiceVerdict::Unmeasured),
            "измерение не закончено"
        );
    }
    use crate::voice_targets::R2oVoiceTarget;
    use std::ffi::OsString;
    use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
    use std::sync::Mutex;
    use std::time::Duration;

    static R2O_VOICE_SIGNAL_LOCK: Mutex<()> = Mutex::new(());

    extern "C" fn r2o_ignore_sigusr1(_: libc::c_int) {}

    #[test]
    fn discovery_measurement_keeps_the_verified_prefix_arm() {
        let r2o_prefix = [0x35; 20];
        let mut r2o_result = R2oVoiceMeasurement {
            verdict: R2oVoiceVerdict::Blocked,
            reason: String::new(),
            address: None,
            probes: 0,
            marked: true,
            discovery_verified: false,
            discovery_prefix: None,
            arm: None,
        };

        r2o_record_voice_discovery_arm(&mut r2o_result, r2o_prefix);

        assert!(r2o_result.discovery_verified);
        assert_eq!(r2o_result.discovery_prefix, Some(r2o_prefix));
        assert!(r2o_format_voice_measurement(&r2o_result).contains(
            "Приём:     stun-before-discovery ×1; серия Discovery проверена, звук проверяется в приложении"
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn voice_poll_interruption_matches_d2o_timeout() {
        let _r2o_signal_lock = R2O_VOICE_SIGNAL_LOCK.lock().unwrap();
        let r2o_fixture = include_str!("../tests/fixtures/d2o_voice_poll_eintr.tsv")
            .lines()
            .map(|r2o_line| {
                let (r2o_key, r2o_value) = r2o_line.split_once('=').unwrap();
                (r2o_key, r2o_value.parse::<u64>().unwrap())
            })
            .collect::<std::collections::HashMap<_, _>>();
        let mut r2o_action: libc::sigaction = unsafe { std::mem::zeroed() };
        r2o_action.sa_sigaction = r2o_ignore_sigusr1 as *const () as usize;
        r2o_action.sa_flags = 0;
        unsafe { libc::sigemptyset(&mut r2o_action.sa_mask) };
        let mut r2o_previous: libc::sigaction = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::sigaction(libc::SIGUSR1, &r2o_action, &mut r2o_previous) },
            0
        );
        struct R2oRestoreSignal(libc::sigaction);
        impl Drop for R2oRestoreSignal {
            fn drop(&mut self) {
                unsafe { libc::sigaction(libc::SIGUSR1, &self.0, std::ptr::null_mut()) };
            }
        }
        let _r2o_restore_signal = R2oRestoreSignal(r2o_previous);

        let r2o_listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        r2o_listener
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let r2o_server = match r2o_listener.local_addr().unwrap() {
            std::net::SocketAddr::V4(r2o_server) => r2o_server,
            std::net::SocketAddr::V6(_) => panic!("голосовой fixture требует IPv4"),
        };
        let r2o_client_thread = unsafe { libc::pthread_self() as usize };
        let r2o_repeats = r2o_fixture["repeats"] as usize;
        let r2o_interrupt_delay_ms = r2o_fixture["interrupt_delay_ms"];
        let r2o_response_delay_ms = r2o_fixture["response_delay_ms"];
        assert_eq!(r2o_repeats, usize::from(R2O_VOICE_REPEATS));
        let r2o_server_thread = std::thread::spawn(move || {
            let mut r2o_requests = Vec::with_capacity(r2o_repeats);
            let mut r2o_peers = Vec::with_capacity(r2o_repeats);
            for _ in 0..r2o_repeats {
                let mut r2o_request = [0; 1500];
                let (r2o_received, r2o_peer) = r2o_listener
                    .recv_from(&mut r2o_request)
                    .expect("получить голосовой STUN-запрос");
                assert_eq!(r2o_received, 20);
                r2o_requests.push(r2o_request[..r2o_received].to_vec());
                r2o_peers.push(r2o_peer);
            }
            std::thread::sleep(Duration::from_millis(r2o_interrupt_delay_ms));
            assert_eq!(
                unsafe { libc::pthread_kill(r2o_client_thread as libc::pthread_t, libc::SIGUSR1) },
                0
            );
            std::thread::sleep(Duration::from_millis(
                r2o_response_delay_ms - r2o_interrupt_delay_ms,
            ));
            for (r2o_request, r2o_peer) in r2o_requests.iter().zip(r2o_peers) {
                let mut r2o_response = [0; 32];
                let r2o_cookie = [0x21, 0x12, 0xa4, 0x42];
                let r2o_address = [192, 0, 2, 1];
                r2o_response[..4].copy_from_slice(&[1, 1, 0, 12]);
                r2o_response[4..8].copy_from_slice(&r2o_cookie);
                r2o_response[8..20].copy_from_slice(&r2o_request[8..20]);
                r2o_response[20..24].copy_from_slice(&[0, 0x20, 0, 8]);
                r2o_response[24..28].copy_from_slice(&[
                    0,
                    1,
                    ((3478_u16 ^ 0x2112) >> 8) as u8,
                    (3478_u16 ^ 0x2112) as u8,
                ]);
                for (r2o_index, r2o_byte) in r2o_address.iter().enumerate() {
                    r2o_response[28 + r2o_index] = *r2o_byte ^ r2o_cookie[r2o_index];
                }
                r2o_listener
                    .send_to(&r2o_response, r2o_peer)
                    .expect("отправить STUN-ответ после сигнала");
            }
        });

        let r2o_result = r2o_ask_voice_with_arm(
            r2o_server,
            Duration::from_millis(r2o_fixture["wait_ms"]),
            None,
            None,
        );
        r2o_server_thread.join().unwrap();
        let r2o_normalized = format!(
            "C_RESULT:pass={} fail={} errors={} marked={}\n",
            r2o_result.passed,
            r2o_repeats.saturating_sub(usize::from(r2o_result.passed)),
            r2o_result.errors,
            u8::from(r2o_result.marked)
        );
        if let Some(r2o_output) = std::env::var_os("R2O_VOICE_EINTR_OUTPUT") {
            std::fs::write(r2o_output, &r2o_normalized).unwrap();
        }
        println!(
            "RUST_RESULT:{}",
            r2o_normalized.trim_start_matches("C_RESULT:")
        );
        assert_eq!(r2o_normalized, "C_RESULT:pass=0 fail=3 errors=0 marked=0\n");
    }

    fn r2o_flow(
        server: [u8; 4],
        client: [u8; 4],
        sport: u16,
        packets: i32,
        replied: bool,
    ) -> R2oVoiceTarget {
        R2oVoiceTarget {
            server_ip: Ipv4Addr::from(server),
            server_port: 50_004,
            client_ip: Ipv4Addr::from(client),
            client_port: sport,
            packets,
            replied,
        }
    }

    fn r2o_tally(passed: u8, errors: u8) -> R2oVoiceTally {
        R2oVoiceTally {
            passed,
            errors,
            rtt_ms: (passed != 0).then_some(5),
            marked: true,
        }
    }

    #[test]
    fn measured_voice_arm_plan_preserves_payload_copy_count_and_voice_shape() {
        let r2o_arm = R2oVoiceArm {
            name: "stun",
            bytes: &[0x80, 0x01, 0x00, 0x00],
            copies: 6,
        };
        let r2o_text = r2o_measured_voice_arm_plan_text(r2o_arm).unwrap();
        let r2o_bytes = crate::plan_text::compile_text(&r2o_text).unwrap();
        let r2o_plan = r2k_core::plan::Plan::parse(&r2o_bytes).unwrap();

        assert_eq!(r2o_plan.transport, 17);
        assert_eq!(r2o_plan.proto, r2k_core::plan::PROTO_VOICE);
        assert_eq!(r2o_plan.payloads.len(), 1);
        assert_eq!(r2o_plan.payloads[0].bytes, [0x80, 0x01, 0x00, 0x00]);
        assert_eq!(r2o_plan.poisons.len(), 1);
        assert_eq!(r2o_plan.fakes.len(), 1);
        assert_eq!(r2o_plan.fakes[0].repeats, 6);
    }

    #[test]
    fn разбирает_параметры_адреса_контроля_ожидания_метки_и_discovery() {
        let r2o_arguments = [
            "--addr",
            "35.217.0.67:50004",
            "--control",
            "stun.example:3478",
            "--conntrack",
            "таблица",
            "--wait",
            "25",
            "--mark",
            "0x2d",
            "--discovery",
        ]
        .map(OsString::from);
        let r2o_options = r2o_parse_voice_options(&r2o_arguments).unwrap();

        assert_eq!(
            r2o_options.address,
            Some(SocketAddrV4::new(Ipv4Addr::new(35, 217, 0, 67), 50_004))
        );
        assert_eq!(r2o_options.control, "stun.example:3478");
        assert_eq!(
            r2o_options.conntrack_path.unwrap().as_path(),
            std::path::Path::new("таблица")
        );
        assert_eq!(r2o_options.wait, Duration::from_millis(25));
        assert_eq!(r2o_options.mark, Some(45));
        assert!(r2o_options.discovery);
    }

    #[test]
    fn нулевое_ожидание_означает_донорские_3000_мс() {
        let zero =
            r2o_parse_voice_options(&[OsString::from("--wait"), OsString::from("0")]).unwrap();
        assert_eq!(zero.wait, Duration::from_secs(3));
        let one =
            r2o_parse_voice_options(&[OsString::from("--wait"), OsString::from("1")]).unwrap();
        assert_eq!(one.wait, Duration::from_millis(1));
    }

    #[test]
    fn wait_и_mark_повторяют_strtoul_как_d2kvoice() {
        let junk = r2o_parse_voice_options(&[
            OsString::from("--wait"),
            OsString::from("abc"),
            OsString::from("--mark"),
            OsString::from("zz"),
        ])
        .unwrap();
        assert_eq!(junk.wait, Duration::from_secs(3));
        assert_eq!(junk.mark, Some(0));

        let tail = r2o_parse_voice_options(&[
            OsString::from("--wait"),
            OsString::from("25xyz"),
            OsString::from("--mark"),
            OsString::from("0x2djunk"),
        ])
        .unwrap();
        assert_eq!(tail.wait, Duration::from_millis(25));
        assert_eq!(tail.mark, Some(45));

        let octal =
            r2o_parse_voice_options(&[OsString::from("--mark"), OsString::from("057")]).unwrap();
        assert_eq!(octal.mark, Some(0o57));
    }

    #[test]
    fn отклоняет_неполный_адрес_и_неверный_порт() {
        assert!(r2o_parse_voice_options(&[OsString::from("--addr")]).is_err());
        assert!(
            r2o_parse_voice_options(&[OsString::from("--addr"), OsString::from("35.217.0.67:0")])
                .is_err()
        );
        assert!(
            r2o_parse_voice_options(&[
                OsString::from("--addr"),
                OsString::from("discord.example:50004")
            ])
            .is_err()
        );
    }

    #[test]
    fn выбирает_самый_нагруженный_поток_кроме_контрольного_сервера() {
        let r2o_targets = [
            r2o_flow([104, 16, 58, 100], [192, 168, 1, 2], 50_001, 50, false),
            r2o_flow([104, 16, 58, 99], [192, 168, 1, 3], 50_002, 15, false),
        ];
        let r2o_control = Some(SocketAddrV4::new(Ipv4Addr::new(104, 16, 58, 100), 3478));
        let r2o_chosen = r2o_select_voice_target(None, &r2o_targets, r2o_control).unwrap();

        assert_eq!(r2o_chosen.0.ip(), &Ipv4Addr::new(104, 16, 58, 99));
        assert_eq!(r2o_chosen.1.unwrap().client_port, 50_002);
    }

    #[test]
    fn заданная_точка_остаётся_доступной_даже_без_строки_conntrack() {
        let r2o_address = SocketAddrV4::new(Ipv4Addr::new(35, 217, 0, 67), 50_004);
        assert_eq!(
            r2o_select_voice_target(Some(r2o_address), &[], None),
            Some((r2o_address, None))
        );
    }

    #[test]
    fn явная_цель_не_принимает_поток_к_контрольному_stun_ip_за_discord() {
        let r2o_address = SocketAddrV4::new(Ipv4Addr::new(104, 16, 58, 100), 50_004);
        let r2o_control = Some(SocketAddrV4::new(*r2o_address.ip(), 3478));
        let r2o_control_flow = R2oVoiceTarget {
            server_ip: *r2o_address.ip(),
            server_port: r2o_address.port(),
            client_ip: Ipv4Addr::new(192, 168, 1, 2),
            client_port: 50_001,
            packets: 50,
            replied: true,
        };

        assert_eq!(
            r2o_select_voice_target(Some(r2o_address), &[r2o_control_flow], r2o_control),
            Some((r2o_address, None))
        );
    }

    #[test]
    fn ответный_флаг_и_порог_пакетов_сверяются_с_точным_клиентским_потоком() {
        let r2o_selected_flow = r2o_flow([35, 217, 0, 67], [192, 168, 1, 2], 50_001, 4, false);
        let r2o_address =
            SocketAddrV4::new(r2o_selected_flow.server_ip, r2o_selected_flow.server_port);
        assert_eq!(
            r2o_voice_observation(r2o_address, Some(r2o_selected_flow), &[r2o_selected_flow]),
            R2oVoiceObservation::Silent { packets: 4 }
        );
        let r2o_other_client = r2o_flow([35, 217, 0, 67], [192, 168, 1, 3], 50_002, 50, true);
        assert_eq!(
            r2o_voice_observation(r2o_address, Some(r2o_selected_flow), &[r2o_other_client]),
            R2oVoiceObservation::Unseen
        );
        let r2o_young = R2oVoiceTarget {
            packets: 3,
            ..r2o_selected_flow
        };
        assert_eq!(
            r2o_voice_observation(r2o_address, Some(r2o_selected_flow), &[r2o_young]),
            R2oVoiceObservation::Young { packets: 3 }
        );
        let r2o_answered = R2oVoiceTarget {
            replied: true,
            ..r2o_selected_flow
        };
        assert_eq!(
            r2o_voice_observation(r2o_address, Some(r2o_selected_flow), &[r2o_answered]),
            R2oVoiceObservation::Answers
        );
    }

    #[test]
    fn ошибка_открытия_conntrack_завершает_голосовой_замер_без_зондов() {
        let flow = r2o_flow([127, 0, 0, 1], [192, 168, 1, 2], 50_001, 3, false);
        let options = R2oVoiceOptions {
            conntrack_path: Some(std::env::current_exe().unwrap().join("conntrack")),
            wait: Duration::ZERO,
            ..R2oVoiceOptions::default()
        };
        let result = super::r2o_measure_voice_for_flow(&options, flow);
        assert!(result.observed.is_err());
        assert_eq!(result.measurement.verdict, R2oVoiceVerdict::Unmeasured);
        assert_eq!(result.measurement.probes, 0);
        assert!(
            result
                .measurement
                .reason
                .contains("не удалось прочитать таблицу conntrack")
        );
    }

    #[test]
    fn отмена_голосового_замера_пропускает_чтение_conntrack() {
        use std::sync::atomic::AtomicBool;

        let flow = r2o_flow([127, 0, 0, 1], [192, 168, 1, 2], 50_001, 4, false);
        let options = R2oVoiceOptions {
            conntrack_path: Some(std::env::current_exe().unwrap().join("conntrack")),
            ..R2oVoiceOptions::default()
        };
        let cancel = AtomicBool::new(true);
        let result = super::r2o_measure_voice_for_flow_cancelable(&options, flow, &cancel);
        assert_eq!(result.observed, Err(std::io::ErrorKind::Interrupted));
        assert_eq!(result.measurement.verdict, R2oVoiceVerdict::Unmeasured);
        assert_eq!(result.measurement.reason, "Голосовой замер отменён");
        assert_eq!(result.measurement.probes, 0);
    }

    #[test]
    fn неоднозначный_conntrack_завершает_голосовой_замер_без_зондов() {
        let address = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 40), 50_004);
        let result = super::r2o_evaluate_voice(
            &R2oVoiceOptions::default(),
            address,
            super::R2oVoiceObservation::ConntrackReadError(std::io::ErrorKind::InvalidData),
            || panic!("неоднозначный поток не требует контрольного адреса"),
            |_, _, _, _| panic!("неоднозначный поток не допускает резервную отправку"),
        );
        assert_eq!(result.verdict, R2oVoiceVerdict::Unmeasured);
        assert_eq!(result.probes, 0);
        assert!(result.reason.contains("несколько строк conntrack"));
    }

    #[test]
    fn пустой_conntrack_завершает_автоматический_замер_без_зондов() {
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        receiver.set_nonblocking(true).unwrap();
        let flow = R2oVoiceTarget {
            server_port: receiver.local_addr().unwrap().port(),
            ..r2o_flow([127, 0, 0, 1], [192, 0, 2, 1], 50_001, 3, false)
        };
        let path = std::env::temp_dir().join(format!(
            "r2o-voice-no-flow-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::File::create_new(&path).unwrap();
        let options = R2oVoiceOptions {
            conntrack_path: Some(path.clone()),
            wait: Duration::from_millis(30),
            ..R2oVoiceOptions::default()
        };
        let result = super::r2o_measure_voice_for_flow(&options, flow);
        std::fs::remove_file(path).unwrap();

        assert_eq!(result.observed.unwrap(), None);
        assert_eq!(result.measurement.verdict, R2oVoiceVerdict::Unmeasured);
        assert_eq!(result.measurement.probes, 0);
        assert!(result.measurement.reason.contains("точный UDP-поток"));
        assert_eq!(
            receiver.recv(&mut [0]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn ответы_на_живом_потоке_не_создают_зондов() {
        let r2o_options = R2oVoiceOptions::default();
        let r2o_address = SocketAddrV4::new(Ipv4Addr::new(35, 217, 0, 67), 50_004);
        let mut r2o_calls = 0;
        let r2o_result = r2o_evaluate_voice(
            &r2o_options,
            r2o_address,
            R2oVoiceObservation::Answers,
            || panic!("ответы на живом потоке не требуют контрольной точки"),
            |_, _, _, _| {
                r2o_calls += 1;
                R2oVoiceTally::default()
            },
        );

        assert_eq!(r2o_result.verdict, R2oVoiceVerdict::Clear);
        assert_eq!(r2o_result.probes, 0);
        assert_eq!(r2o_calls, 0);
    }

    #[test]
    fn молодой_поток_не_объявляется_заблокированным() {
        let r2o_result = r2o_evaluate_voice(
            &R2oVoiceOptions::default(),
            SocketAddrV4::new(Ipv4Addr::new(35, 217, 0, 67), 50_004),
            R2oVoiceObservation::Young { packets: 3 },
            || panic!("молодой поток не должен ждать разрешения контрольного адреса"),
            |_, _, _, _| panic!("молодой поток не должен запускать зонды"),
        );
        assert_eq!(r2o_result.verdict, R2oVoiceVerdict::Unmeasured);
        assert_eq!(r2o_result.probes, 0);
    }

    #[test]
    fn три_ответа_на_прямой_зонд_дают_чистый_вердикт() {
        let r2o_address = SocketAddrV4::new(Ipv4Addr::new(35, 217, 0, 67), 50_004);
        let r2o_result = r2o_evaluate_voice(
            &R2oVoiceOptions::default(),
            r2o_address,
            R2oVoiceObservation::Unseen,
            || panic!("точка без живого потока проверяется прямым зондом"),
            |r2o_server, _, _, r2o_arm| {
                assert_eq!(r2o_server, r2o_address);
                assert!(r2o_arm.is_none());
                r2o_tally(R2O_VOICE_REPEATS, 0)
            },
        );
        assert_eq!(r2o_result.verdict, R2oVoiceVerdict::Clear);
        assert_eq!(r2o_result.probes, 3);
    }

    #[test]
    fn прямой_ответ_цели_не_запускает_перебор_голосовых_приманок() {
        let r2o_address = SocketAddrV4::new(Ipv4Addr::new(35, 217, 0, 67), 50_004);
        let mut r2o_calls = 0;
        let r2o_result = r2o_evaluate_voice(
            &R2oVoiceOptions::default(),
            r2o_address,
            R2oVoiceObservation::Silent { packets: 4 },
            || panic!("прямой ответ не требует контрольной точки"),
            |_, _, _, r2o_arm| {
                r2o_calls += 1;
                assert!(r2o_arm.is_none());
                r2o_tally(R2O_VOICE_REPEATS, 0)
            },
        );

        assert_eq!(r2o_result.verdict, R2oVoiceVerdict::Clear);
        assert_eq!(r2o_result.arm, None);
        assert_eq!(r2o_calls, 1);
    }

    #[test]
    fn частичный_ответ_не_становится_успехом_или_блокировкой() {
        let r2o_result = r2o_evaluate_voice(
            &R2oVoiceOptions::default(),
            SocketAddrV4::new(Ipv4Addr::new(35, 217, 0, 67), 50_004),
            R2oVoiceObservation::Unseen,
            || panic!("частичный ответ не требует контрольной точки"),
            |_, _, _, _| r2o_tally(1, 0),
        );
        assert_eq!(r2o_result.verdict, R2oVoiceVerdict::Flaky);
    }

    #[test]
    fn местная_ошибка_прямого_зонда_не_выдаётся_за_блокировку() {
        let r2o_result = r2o_evaluate_voice(
            &R2oVoiceOptions::default(),
            SocketAddrV4::new(Ipv4Addr::new(35, 217, 0, 67), 50_004),
            R2oVoiceObservation::Silent { packets: 4 },
            || panic!("локальная ошибка прямого зонда не запускает контроль"),
            |_, _, _, _| r2o_tally(0, R2O_VOICE_REPEATS),
        );
        assert_eq!(r2o_result.verdict, R2oVoiceVerdict::Unmeasured);
        assert_eq!(r2o_result.probes, 0);
    }

    #[test]
    fn молчание_цели_и_контроля_означает_отказ_udp() {
        let r2o_control = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 3478);
        let mut r2o_calls = Vec::new();
        let r2o_direct_sent = std::cell::Cell::new(false);
        let r2o_result = r2o_evaluate_voice(
            &R2oVoiceOptions::default(),
            SocketAddrV4::new(Ipv4Addr::new(35, 217, 0, 67), 50_004),
            R2oVoiceObservation::Silent { packets: 4 },
            || {
                assert!(r2o_direct_sent.get());
                Some(r2o_control)
            },
            |r2o_server, _, _, r2o_arm| {
                r2o_direct_sent.set(true);
                r2o_calls.push((r2o_server, r2o_arm.is_some()));
                R2oVoiceTally {
                    marked: true,
                    ..R2oVoiceTally::default()
                }
            },
        );
        assert_eq!(r2o_result.verdict, R2oVoiceVerdict::NoUdp);
        assert_eq!(
            r2o_calls,
            [(r2o_result.address.unwrap(), false), (r2o_control, false)]
        );
    }

    #[test]
    fn молчащий_поток_при_живом_stun_считается_заблокированным() {
        let r2o_control = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 3478);
        let mut r2o_calls = Vec::new();
        let r2o_result = r2o_evaluate_voice(
            &R2oVoiceOptions {
                mark: Some(45),
                ..R2oVoiceOptions::default()
            },
            SocketAddrV4::new(Ipv4Addr::new(35, 217, 0, 67), 50_004),
            R2oVoiceObservation::Silent { packets: 5 },
            || Some(r2o_control),
            |r2o_server, _, _, r2o_arm| {
                r2o_calls.push((
                    r2o_server,
                    r2o_arm.map(|r2o_arm| (r2o_arm.name, r2o_arm.copies)),
                ));
                if r2o_arm.is_some() {
                    if r2o_arm.is_some_and(|r2o_arm| {
                        r2o_arm.name == "quic_dbankcloud" && r2o_arm.copies == 1
                    }) {
                        r2o_tally(R2O_VOICE_REPEATS, 0)
                    } else {
                        r2o_tally(0, 0)
                    }
                } else if r2o_server == r2o_control {
                    r2o_tally(1, 0)
                } else {
                    r2o_tally(0, 0)
                }
            },
        );
        assert_eq!(r2o_result.verdict, R2oVoiceVerdict::Blocked);
        assert!(r2o_result.marked);
        assert_eq!(
            r2o_calls,
            [
                (r2o_result.address.unwrap(), None),
                (r2o_control, None),
                (r2o_result.address.unwrap(), Some(("stun", 1))),
                (r2o_result.address.unwrap(), Some(("stun", 6))),
                (r2o_result.address.unwrap(), Some(("quic_dbankcloud", 1))),
            ]
        );
        assert_eq!(
            r2o_result.arm,
            Some(R2oVoiceArm {
                name: "quic_dbankcloud",
                bytes: include_bytes!("../assets/voice/quic_initial_dbankcloud_ru.bin"),
                copies: 1,
            })
        );
        assert_eq!(r2o_result.probes, 15);
        let r2o_output = super::r2o_format_voice_measurement(&r2o_result);
        assert!(r2o_output.contains("кандидат quic_dbankcloud"));
        assert!(r2o_output.contains("не подтверждают работу голосовой сессии"));
    }

    #[test]
    fn непринятая_приманка_не_меняет_вердикт_и_перебирает_оба_числа_копий() {
        let r2o_control = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 3478);
        let r2o_result = r2o_evaluate_voice(
            &R2oVoiceOptions::default(),
            SocketAddrV4::new(Ipv4Addr::new(35, 217, 0, 67), 50_004),
            R2oVoiceObservation::Silent { packets: 4 },
            || Some(r2o_control),
            |r2o_server, _, _, r2o_arm| {
                if r2o_arm.is_none() && r2o_server == r2o_control {
                    r2o_tally(1, 0)
                } else {
                    r2o_tally(0, 0)
                }
            },
        );

        assert_eq!(r2o_result.verdict, R2oVoiceVerdict::Blocked);
        assert_eq!(r2o_result.arm, None);
        assert!(r2o_result.reason.contains("перебор голосовых приманок"));
        assert_eq!(r2o_result.probes, 18);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn отказ_udp_порта_отличается_от_молчания() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let std::net::SocketAddr::V4(address) = server.local_addr().unwrap() else {
            unreachable!();
        };
        let wait = Duration::from_millis(200);
        let silent = r2o_ask_voice(address, wait, None);
        assert_eq!((silent.passed, silent.errors), (0, 0));

        drop(server);
        let refused = r2o_ask_voice(address, wait, None);
        assert_eq!((refused.passed, refused.errors), (0, R2O_VOICE_REPEATS));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn отмена_останавливает_ожидание_ответов_на_нескольких_udp_сокетах() {
        use std::net::SocketAddr;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread;
        use std::time::Instant;

        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let SocketAddr::V4(address) = server.local_addr().unwrap() else {
            unreachable!();
        };
        let cancel = AtomicBool::new(false);
        thread::scope(|scope| {
            let worker = scope.spawn(|| {
                super::r2o_ask_voice_with_arm_cancel(
                    address,
                    Duration::from_secs(3),
                    None,
                    None,
                    Some(&cancel),
                )
            });
            let mut request = [0; 128];
            for _ in 0..R2O_VOICE_REPEATS {
                assert_eq!(server.recv_from(&mut request).unwrap().0, 20);
            }
            let cancelled_at = Instant::now();
            cancel.store(true, Ordering::Relaxed);
            let tally = worker.join().unwrap();
            assert!(cancelled_at.elapsed() < Duration::from_secs(1));
            assert_eq!(tally.passed, 0);
            assert_eq!(tally.errors, R2O_VOICE_REPEATS);
        });
    }

    #[test]
    fn соединённый_udp_оракул_проверяет_каждый_stun_id_на_arm64_linux() {
        let r2o_server = UdpSocket::bind("127.0.0.1:0").unwrap();
        r2o_server
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        let r2o_address = match r2o_server.local_addr().unwrap() {
            std::net::SocketAddr::V4(r2o_address) => r2o_address,
            std::net::SocketAddr::V6(_) => unreachable!(),
        };
        let r2o_thread = std::thread::spawn(move || {
            let mut r2o_buffer = [0; 1500];
            for _ in 0..R2O_VOICE_REPEATS {
                let (r2o_size, r2o_client) = r2o_server.recv_from(&mut r2o_buffer).unwrap();
                assert_eq!(r2o_size, 20);
                let mut r2o_response = [0; 20];
                r2o_response[..2].copy_from_slice(&0x0101_u16.to_be_bytes());
                r2o_response[4..8].copy_from_slice(&0x2112_a442_u32.to_be_bytes());
                r2o_response[8..].copy_from_slice(&r2o_buffer[8..20]);
                let mut r2o_wrong = r2o_response;
                r2o_wrong[19] ^= 1;
                r2o_server.send_to(&r2o_wrong, r2o_client).unwrap();
                r2o_server.send_to(&r2o_response, r2o_client).unwrap();
            }
        });
        let r2o_result = r2o_ask_voice(r2o_address, Duration::from_secs(2), None);
        r2o_thread.join().unwrap();

        assert_eq!(r2o_result.passed, R2O_VOICE_REPEATS);
        assert_eq!(r2o_result.errors, 0);
        assert!(!r2o_result.marked);
        assert!(r2o_result.rtt_ms.is_some());
    }

    #[test]
    fn отправляет_копии_приманки_перед_каждым_stun_запросом_arm64_linux() {
        const R2O_TEST_ARM: &[u8] = b"r2o-test-voice-arm";
        let r2o_server = UdpSocket::bind("127.0.0.1:0").unwrap();
        r2o_server
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        let r2o_address = match r2o_server.local_addr().unwrap() {
            std::net::SocketAddr::V4(r2o_address) => r2o_address,
            std::net::SocketAddr::V6(_) => unreachable!(),
        };
        let r2o_thread = std::thread::spawn(move || {
            let mut r2o_sequences = std::collections::HashMap::new();
            let mut r2o_buffer = [0; 1500];
            for _ in 0..usize::from(R2O_VOICE_REPEATS) * 3 {
                let (r2o_size, r2o_client) = r2o_server.recv_from(&mut r2o_buffer).unwrap();
                let r2o_payload = r2o_buffer[..r2o_size].to_vec();
                let r2o_sequence = r2o_sequences
                    .entry(r2o_client)
                    .or_insert_with(Vec::<Vec<u8>>::new);
                if r2o_payload == R2O_TEST_ARM {
                    assert!(r2o_sequence.len() < 2);
                    r2o_sequence.push(r2o_payload);
                    continue;
                }
                assert_eq!(r2o_payload.len(), 20);
                assert_eq!(r2o_sequence.len(), 2);
                assert!(r2o_sequence.iter().all(|r2o_copy| r2o_copy == R2O_TEST_ARM));
                let mut r2o_response = [0; 20];
                r2o_response[..2].copy_from_slice(&0x0101_u16.to_be_bytes());
                r2o_response[4..8].copy_from_slice(&0x2112_a442_u32.to_be_bytes());
                r2o_response[8..].copy_from_slice(&r2o_payload[8..20]);
                r2o_server.send_to(&r2o_response, r2o_client).unwrap();
            }
            assert_eq!(r2o_sequences.len(), usize::from(R2O_VOICE_REPEATS));
        });
        let r2o_result = r2o_ask_voice_with_arm(
            r2o_address,
            Duration::from_secs(2),
            None,
            Some(R2oVoiceArm {
                name: "test",
                bytes: R2O_TEST_ARM,
                copies: 2,
            }),
        );
        r2o_thread.join().unwrap();

        assert_eq!(r2o_result.passed, R2O_VOICE_REPEATS);
        assert_eq!(r2o_result.errors, 0);
        assert!(!r2o_result.marked);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn voice_send_one_diagnostic_trace_matches_c() {
        const R2O_TRACE_ARM: &[u8] = b"r2o-test-voice-arm!!";
        let Ok(server) = std::env::var("R2O_VOICE_SEND_SERVER") else {
            return;
        };
        let copies: u8 = std::env::var("R2O_VOICE_SEND_COPIES")
            .unwrap()
            .parse()
            .unwrap();
        let wait_ms: u64 = std::env::var("R2O_VOICE_SEND_WAIT_MS")
            .unwrap()
            .parse()
            .unwrap();
        let arm = (copies > 0).then_some(R2oVoiceArm {
            name: "trace",
            bytes: R2O_TRACE_ARM,
            copies,
        });
        let result = r2o_ask_voice_with_arm(
            server.parse().unwrap(),
            Duration::from_millis(wait_ms),
            None,
            arm,
        );
        let fail = R2O_VOICE_REPEATS.saturating_sub(result.passed);
        let line = format!(
            "tally pass={} fail={fail} err={} marked={} rtt={}\n",
            result.passed,
            result.errors,
            u8::from(result.marked),
            result.rtt_ms.unwrap_or(0)
        );
        print!("{line}");
        if let Ok(path) = std::env::var("R2O_VOICE_SEND_OUTPUT") {
            std::fs::write(path, line).unwrap();
        }
    }

    #[test]
    fn voice_control_port_parses_like_c_strtoul() {
        for (text, expected) in [
            ("443", Some(443)),
            (" 443", Some(443)),
            ("\t+443", Some(443)),
            ("443abc", Some(443)),
            ("443 99", Some(443)),
            ("65535", Some(65535)),
            ("65536", None),
            ("0", None),
            ("0x1bb", None),
            ("-1", None),
            ("-0", None),
            ("", None),
            ("+", None),
            ("abc", None),
            ("999999999999999999999999999999", None),
        ] {
            assert_eq!(
                super::r2o_voice_port_like_c(text),
                expected,
                "порт {text:?} должен разбираться как C strtoul"
            );
        }
        assert_eq!(
            super::r2o_resolve_voice_control("192.0.2.10:443abc"),
            Some(std::net::SocketAddrV4::new(
                std::net::Ipv4Addr::new(192, 0, 2, 10),
                443
            ))
        );
        assert!(super::r2o_resolve_voice_control("192.0.2.10:0").is_none());
        assert!(super::r2o_resolve_voice_control(&format!("{}:443", "a".repeat(256))).is_none());
    }

    #[test]
    fn voice_ask_real_points_to_production_probe() {
        let ask = super::voice_ask_real();
        assert_eq!(
            ask as *const () as usize,
            super::r2o_voice_ask_real as *const () as usize
        );
    }
}
