//! Повторить ограниченный снимок QUIC Initial через заранее занятый UDP-сокет.

use r2o_core::plan::Plan;
use r2o_core::quic::{
    R2oQuicDataVerdict, r2o_quic_data_judge_complete_http3, r2o_quic_data_judge_http3,
};
use r2o_core::quic_snapshot::{
    r2o_quic_snapshot_parse, r2o_quic_snapshot_reseal, r2o_quic_snapshot_verify_bound_response,
};
use r2o_core::udp_plan::{R2oUdpRawSink, r2o_udp_plan_send_with_sink};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const R2O_QUIC_REPLAY_DEFAULT_TIMEOUT: Duration = Duration::from_secs(3);
const R2O_QUIC_REPLAY_MAX_TIMEOUT: Duration = Duration::from_secs(10);
const R2O_QUIC_REPLAY_MAX_RESPONSE: usize = 65_535;
const R2O_QUIC_PROFILE_RANDOM: std::ops::Range<usize> = 6..38;
const R2O_QUIC_PROFILE_SCID: std::ops::Range<usize> = 142..150;
const R2O_QUIC_PROFILE_KEY_SHARE: std::ops::Range<usize> = 243..275;
const R2O_QUIC_PROFILE_HELLO: &[u8] = include_bytes!("profiles/quic_probe_client_hello.bin");
pub const R2O_QUIC_MAX_ADDRS: usize = 8;
pub const R2O_QUIC_RESIDUAL_GAP: Duration = Duration::from_millis(60);
pub const R2O_QUIC_FRAGMENT_CONTROL_NAME: &str = "контроль прохождения IP-фрагментов, форма 1";

/// C `qp_addr_parse` (`core/quicprobe.c:173-179`): голый IPv4/IPv6-литерал,
/// `%` запрещён, выход 16 байт; семейство 4/6.
pub fn r2o_qp_addr_parse(text: &str) -> Option<(u8, [u8; 16])> {
    if text.contains('%') {
        return None;
    }
    match text.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(address)) => {
            let mut bytes = [0u8; 16];
            bytes[..4].copy_from_slice(&address.octets());
            Some((4, bytes))
        }
        Ok(std::net::IpAddr::V6(address)) => Some((6, address.octets())),
        Err(_) => None,
    }
}

/// Сопоставьте r2o `r2o_ip4_private` / `r2o_ip6_private` для целей QUIC.
/// C `replay_now_ms`: монотонные миллисекунды процесса для QUIC-replay.
pub fn replay_now_ms() -> i64 {
    use std::sync::OnceLock;

    static START: OnceLock<std::time::Instant> = OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

pub fn r2o_quic_address_is_local(address: SocketAddr) -> bool {
    fn ipv4_is_local(address: std::net::Ipv4Addr) -> bool {
        let [a, b, _, _] = address.octets();
        address.is_unspecified()
            || a == 10
            || a == 127
            || (a == 172 && (16..=31).contains(&b))
            || (a == 192 && b == 168)
            || (a == 169 && b == 254)
            || (a == 100 && (64..=127).contains(&b))
    }

    match address.ip() {
        std::net::IpAddr::V4(address) => ipv4_is_local(address),
        std::net::IpAddr::V6(address) => {
            let octets = address.octets();
            let mapped_v4 = octets[..10] == [0; 10] && octets[10..12] == [0xff, 0xff];
            if mapped_v4 {
                let mapped =
                    std::net::Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]);
                return ipv4_is_local(mapped);
            }

            address.is_unspecified()
                || address.is_loopback()
                || (octets[0] & 0xfe) == 0xfc
                || (octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80)
                || octets[0] == 0xff
        }
    }
}

/// Создайте пул дедуплицированных адресов того же семейства, который используется r2o `build_pool`.
///
/// C `classify_run` (`quicprobe.c`, текущий основной `7a5fab9`): для порта DoQ 853 измеряемый
/// преобразователь может быть единственным восходящим каналом системы, поэтому пул представляет
/// собой именно перехваченный IP-адрес, и `r2o_quic_build_pool` не   вызывается.
pub fn r2o_quic_address_pool_for_port(
    primary: SocketAddr,
    resolved: impl IntoIterator<Item = SocketAddr>,
    port: u16,
) -> Vec<SocketAddr> {
    r2o_quic_address_pool_with_resolver(primary, port, || resolved.into_iter().collect())
}

/// Вариант с ленивым резолвером: для DoQ 853 резолвер не вызывается вообще,
/// как в C `classify_run` (иначе запрос к измеряемому DNS был бы лишним).
pub fn r2o_quic_address_pool_with_resolver(
    primary: SocketAddr,
    port: u16,
    resolver: impl FnOnce() -> Vec<SocketAddr>,
) -> Vec<SocketAddr> {
    if port == 853 {
        return vec![primary];
    }
    let mut pool = vec![primary];
    for address in resolver()
        .into_iter()
        .filter(|address| address.is_ipv4() == primary.is_ipv4())
        .take(R2O_QUIC_MAX_ADDRS)
    {
        if pool.len() == R2O_QUIC_MAX_ADDRS {
            break;
        }
        let address = SocketAddr::new(address.ip(), primary.port());
        if !pool.iter().any(|known| known.ip() == address.ip()) {
            pool.push(address);
        }
    }
    pool
}

/// Совместимая обёртка для вызовов без явного порта: порт цели — это порт
/// `primary`, поэтому DoQ-правило 853 срабатывает и в production-вызове
/// `main.rs:22063`.
pub fn r2o_quic_address_pool(
    primary: SocketAddr,
    resolved: impl IntoIterator<Item = SocketAddr>,
) -> Vec<SocketAddr> {
    r2o_quic_address_pool_for_port(primary, resolved, primary.port())
}

/// Выберите адрес для одного вопроса, используя правила r2o `qp_pinned_or_next`.
pub fn r2o_quic_next_question_address(
    primary: SocketAddr,
    pool: &[SocketAddr],
    next: &mut usize,
    residual_detected: bool,
) -> Option<SocketAddr> {
    if !residual_detected {
        return Some(primary);
    }
    let address = pool.get(*next).copied()?;
    *next += 1;
    Some(address)
}

/// `classify_run` рассматривает любое завершенное бесшумное управление как остаточную блокировку.
pub fn r2o_quic_residual_detected(pass: usize, err: usize) -> Option<bool> {
    (err == 0).then_some(pass == 0)
}

/// Сформировать донорский Go crypto/tls ClientHello и QUIC v1 Initial.
/// C `quic_ask_srcport`: вопрос с исходным портом `port - 1`. Ниже 1024
/// bind может отказать — это локальный отказ, порт не подменяется.
pub fn r2o_quic_ask_srcport(
    endpoint: SocketAddr,
    snapshot: &[u8],
    mark: Option<u32>,
    timeout: std::time::Duration,
) -> io::Result<QuicReplayResult> {
    let src_port = endpoint
        .port()
        .checked_sub(1)
        .filter(|port| *port != 0)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "исходный порт вопроса должен быть ниже порта назначения",
            )
        })?;
    let (mut probe, _) =
        QuicReplayProbe::prepare_fresh_src_port(endpoint, snapshot, mark, src_port)?;
    probe.run(timeout)
}

pub fn r2o_quic_profile_snapshot(server_name: Option<&str>) -> Option<Vec<u8>> {
    r2o_quic_profile_snapshot_sized(server_name, 1200)
}

/// Тот же
/// донорский профиль, но датаграмма ровно 1300 байт.
pub fn r2o_quic_profile_snapshot_longer(server_name: Option<&str>) -> Option<Vec<u8>> {
    r2o_quic_profile_snapshot_sized(server_name, 1300)
}

fn r2o_quic_profile_snapshot_sized(
    server_name: Option<&str>,
    target_len: usize,
) -> Option<Vec<u8>> {
    if server_name.is_some_and(str::is_empty) {
        return None;
    }
    let provider = crate::ring_provider();
    let mut client_hello = R2O_QUIC_PROFILE_HELLO.to_vec();
    if client_hello.len() != 275 {
        return None;
    }
    #[cfg(any(target_arch = "mips", target_arch = "mips64"))]
    if client_hello.get(39..41)? == [0, 6] {
        client_hello[41..47].copy_from_slice(&[0x13, 0x03, 0x13, 0x01, 0x13, 0x02]);
    }

    let mut random = [0; 32];
    provider.secure_random.fill(&mut random).ok()?;
    client_hello
        .get_mut(R2O_QUIC_PROFILE_RANDOM.clone())?
        .copy_from_slice(&random);
    let mut source_connection_id = [0; 8];
    provider
        .secure_random
        .fill(&mut source_connection_id)
        .ok()?;
    client_hello
        .get_mut(R2O_QUIC_PROFILE_SCID.clone())?
        .copy_from_slice(&source_connection_id);
    let key_exchange = rustls::crypto::ring::kx_group::X25519.start().ok()?;
    let public_key: [u8; 32] = key_exchange.pub_key().try_into().ok()?;
    client_hello
        .get_mut(R2O_QUIC_PROFILE_KEY_SHARE.clone())?
        .copy_from_slice(&public_key);
    let server_name = server_name.filter(|name| name.parse::<std::net::Ipv4Addr>().is_err());
    let client_hello =
        r2o_core::quic::r2o_quic_client_hello_rename_sni(&client_hello, server_name)?;
    let initial =
        r2o_core::quic::r2o_quic_initial_build(&client_hello, &source_connection_id, target_len)?;
    r2o_core::quic_snapshot::r2o_quic_snapshot_pack(&[&initial])
}

/// Пачка `QSN` не
/// пересобирается — отказ; переименовываемый одиночный Initial даёт
/// `used_sample=1`; иначе свежий донорский профиль (`used_sample=0`).
/// Результат — упакованный снимок R2O (одна датаграмма).
pub fn r2o_quic_prepare_target(
    sample: Option<&[u8]>,
    sni: Option<&str>,
) -> Option<(Vec<u8>, bool)> {
    let sni = sni.filter(|name| !name.is_empty())?;
    if let Some(sample) = sample.filter(|bytes| !bytes.is_empty()) {
        if r2o_core::quic_snapshot::r2o_quic_snapshot_is(sample) {
            return None;
        }
        if let Some(initial) = r2o_core::quic::r2o_quic_initial_rename_sni(sample, sni)
            && let Some(packed) = r2o_core::quic_snapshot::r2o_quic_snapshot_pack(&[&initial])
        {
            return Some((packed, true));
        }
    }
    r2o_quic_profile_snapshot(Some(sni)).map(|snapshot| (snapshot, false))
}

/// Сформировать три свежих нейтральных SNI, как `neutralName()` в r2o.
pub fn r2o_quic_neutral_control_snapshots() -> Option<Vec<Vec<u8>>> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let provider = crate::ring_provider();
    let mut snapshots = Vec::with_capacity(3);
    for _ in 0..3 {
        let mut random = [0; 5];
        provider.secure_random.fill(&mut random).ok()?;
        let mut name = String::with_capacity(23);
        name.push('z');
        for byte in random {
            name.push(char::from(HEX[usize::from(byte >> 4)]));
            name.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        name.push_str(".example.com");
        snapshots.push(r2o_quic_profile_snapshot(Some(&name))?);
    }
    Some(snapshots)
}

/// Создайте дополненный пакет версии GREASE донора и его ключ ответа CID.
fn r2o_quic_build_vn_probe() -> Option<(Vec<u8>, Vec<u8>)> {
    const GREASE_VERSION: u32 = 0x1a2a_3a4a;
    const PACKET_LEN: usize = 1200;
    let provider = crate::ring_provider();
    let mut dcid = vec![0; 8];
    let mut scid = [0; 8];
    provider.secure_random.fill(&mut dcid).ok()?;
    provider.secure_random.fill(&mut scid).ok()?;
    let mut packet = vec![0; PACKET_LEN];
    packet[0] = 0xc0;
    packet[1..5].copy_from_slice(&GREASE_VERSION.to_be_bytes());
    packet[5] = 8;
    packet[6..14].copy_from_slice(&dcid);
    packet[14] = 8;
    packet[15..23].copy_from_slice(&scid);
    Some((packet, dcid))
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QuicReplayResult {
    pub sent_datagrams: usize,
    pub foreign_responses: usize,
    pub handshake_confirmed: bool,
    /// C `ttl_in_out`/`r2o_quic_props.server_ttl_in`: TTL или hop limit
    /// первого аутентифицированного ответа. 0 — не измерено.
    pub server_ttl_in: u8,
}

/// C `qp_ask`: TTL пишется только один раз — с первого подтверждённого
/// ответа. Ноль и отсутствие control-сообщения означают «не измерено».
fn r2o_quic_record_server_ttl(result: &mut QuicReplayResult, ttl: Option<u8>) {
    if result.server_ttl_in == 0
        && let Some(ttl) = ttl.filter(|ttl| *ttl > 0)
    {
        result.server_ttl_in = ttl;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oQuicFilterDecision {
    Pass,
    No,
    Retry,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oQuicCandidateKind {
    TtlStrategy,
    Clearance,
    SplitCrypto,
    UdpLength,
    FragmentControl,
    FragmentShape(u8),
    OriginalSingle(u8),
    OriginalRepeats { blob: u8, copies: u8 },
    AdaptiveSplit,
    OriginalTtl(u8),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oQuicDiscoveryCandidate {
    pub kind: R2oQuicCandidateKind,
    pub name: String,
    pub directives: String,
    /// Полный текст плана из production `r2o_quic_compose_plan` (C
    /// `r2o_quic_compose_plan`); `None` — собрать из kind/directives.
    pub plan_text: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oQuicFilterResult {
    pub decision: R2oQuicFilterDecision,
    pub answered: usize,
    pub measured: usize,
    /// Сколько датаграмм реально ушло в провод за все повторы вопроса.
    pub sent: usize,
}

pub const R2O_QUIC_REASON_MAX: usize = 384;

/// C `reason_set`/`reason_append` (`core/quicprobe.c:1957-1973`): фиксированный
/// буфер причины, побайтовое усечение без NUL.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct R2oQuicReason {
    bytes: Vec<u8>,
}

impl R2oQuicReason {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&mut self, text: &str) {
        self.bytes.clear();
        self.bytes.extend(
            text.as_bytes()
                .iter()
                .take(R2O_QUIC_REASON_MAX.saturating_sub(1))
                .copied(),
        );
    }

    pub fn append(&mut self, text: &str) {
        if self.bytes.len() >= R2O_QUIC_REASON_MAX.saturating_sub(1) {
            return;
        }
        let remaining = R2O_QUIC_REASON_MAX
            .saturating_sub(1)
            .saturating_sub(self.bytes.len());
        self.bytes
            .extend(text.as_bytes().iter().take(remaining).copied());
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn as_str(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }
}

/// C `qp_outcome` (`core/quicprobe.c:2111-2116`): единогласие 3/3 → YES,
/// ошибка или частичный проход → UNKNOWN, иначе NO.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oQuicPropOutcome {
    Unknown = 0,
    No = 1,
    Yes = 2,
}

pub fn r2o_quic_qp_outcome(pass: usize, err: usize, repeats: usize) -> R2oQuicPropOutcome {
    if err > 0 || (pass > 0 && pass < repeats) {
        R2oQuicPropOutcome::Unknown
    } else if pass == repeats {
        R2oQuicPropOutcome::Yes
    } else {
        R2oQuicPropOutcome::No
    }
}

/// C `budget_left` (`core/quicprobe.c:1984-1999`): limit=0 — сразу исчерпан;
/// иначе истёкшим считается только `elapsed > limit`.
pub fn r2o_quic_budget_left_elapsed(
    elapsed: std::time::Duration,
    limit: std::time::Duration,
) -> bool {
    !limit.is_zero() && elapsed.as_millis() <= limit.as_millis()
}

pub fn r2o_quic_budget_left(
    start: std::time::Instant,
    limit: std::time::Duration,
    now: std::time::Instant,
) -> bool {
    r2o_quic_budget_left_elapsed(now.saturating_duration_since(start), limit)
}

/// C `qp_progress` (`core/quicprobe.c:1432-1435`): ход вопроса отдаётся только
/// при `sent > 0`; нулевая отправка не двигает live-вопрос.
pub fn r2o_quic_qp_progress<'a>(sent: usize, question: &'a str) -> Option<(&'a str, usize)> {
    (sent > 0).then_some((question, sent))
}

pub const R2O_QUIC_WAIT_MS_DEFAULT: u32 = 3000;
pub const R2O_QUIC_GAP_MS: u32 = 60;
/// `2 + R2O_QUIC_STRATEGY_ASKS_MAX(9) + R2O_QUIC_ARM_QUESTIONS_MAX(18) +
/// QP_N_QUESTIONS(6)`.
pub const R2O_QUIC_RUN_DYN_POLLS: u32 = 35;

pub fn r2o_quic_budget_ms_with(rtt_ms: u32, wait_ms: u32, budget_s: Option<u32>) -> u32 {
    if let Some(budget_s) = budget_s {
        return budget_s.saturating_mul(1000);
    }
    let per_poll = r2o_core::quic::r2o_quic_dynamic_wait_ms(rtt_ms).saturating_add(R2O_QUIC_GAP_MS);
    wait_ms.saturating_add(R2O_QUIC_RUN_DYN_POLLS.saturating_mul(per_poll))
}

pub fn r2o_quic_budget_ms(rtt_ms: u32) -> u32 {
    r2o_quic_budget_ms_with(rtt_ms, R2O_QUIC_WAIT_MS_DEFAULT, None)
}

/// C `qp_now_ms` (`core/quicprobe.c:1510-1514`): монотонные миллисекунды.
pub fn r2o_quic_qp_now_ms() -> i64 {
    replay_now_ms().max(1)
}

/// C `budget_left` в миллисекундах: `limit=0` — исчерпан.
pub fn r2o_quic_budget_left_ms(start_ms: i64, limit_ms: u32, now_ms: i64) -> bool {
    limit_ms != 0 && now_ms.saturating_sub(start_ms) <= i64::from(limit_ms)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oQuicBaseResult {
    pub clear: bool,
    pub base_blocked: bool,
    pub probes: usize,
    pub reason: String,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct R2oQuicRawAskResult {
    pub pass: usize,
    pub err: usize,
    pub refused: usize,
    pub sent: usize,
    pub marked: bool,
    pub rtt_ms: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oQuicDirectAction {
    Stop,
    Candidates,
    Data,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oQuicDirectDataAction {
    Clear,
    Repeat,
    Flaky,
    Inconclusive,
    CutConfirmed,
    HandshakeStall,
}

/// Следуйте прямым воротам HTTP/3 с двумя свежими соединениями r2o `classify_run`.
pub fn r2o_quic_direct_data_action(
    first: R2oQuicDataVerdict,
    repeated: Option<R2oQuicDataVerdict>,
) -> R2oQuicDirectDataAction {
    match first {
        R2oQuicDataVerdict::Pass => R2oQuicDirectDataAction::Clear,
        R2oQuicDataVerdict::ServerRefused | R2oQuicDataVerdict::IdentityMismatch => {
            R2oQuicDirectDataAction::Inconclusive
        }
        R2oQuicDataVerdict::Cut | R2oQuicDataVerdict::NoHandshake => match repeated {
            None => R2oQuicDirectDataAction::Repeat,
            Some(R2oQuicDataVerdict::Pass) => R2oQuicDirectDataAction::Flaky,
            Some(R2oQuicDataVerdict::Cut) if first == R2oQuicDataVerdict::Cut => {
                R2oQuicDirectDataAction::CutConfirmed
            }
            Some(R2oQuicDataVerdict::NoHandshake) if first == R2oQuicDataVerdict::NoHandshake => {
                R2oQuicDirectDataAction::HandshakeStall
            }
            Some(
                R2oQuicDataVerdict::Cut
                | R2oQuicDataVerdict::NoHandshake
                | R2oQuicDataVerdict::NotRun
                | R2oQuicDataVerdict::ServerRefused
                | R2oQuicDataVerdict::IdentityMismatch,
            ) => R2oQuicDirectDataAction::Inconclusive,
        },
        R2oQuicDataVerdict::NotRun => R2oQuicDirectDataAction::Inconclusive,
    }
}

/// Следуйте веткам Direct-Initial в r2o `classify_run`.
pub fn r2o_quic_direct_action(pass: usize, err: usize, repeats: usize) -> R2oQuicDirectAction {
    if err != 0 {
        R2oQuicDirectAction::Stop
    } else if pass == repeats {
        R2oQuicDirectAction::Data
    } else if pass == 0 {
        R2oQuicDirectAction::Candidates
    } else {
        R2oQuicDirectAction::Stop
    }
}

/// Классифицировать контроль живости и прямой QUIC Initial как r2o `r2o_quic_base`.
pub fn r2o_quic_base_result(
    control_pass: usize,
    control_sent: usize,
    trigger: Option<(usize, usize, usize)>,
    repeats: usize,
) -> Option<R2oQuicBaseResult> {
    if control_pass == 0 {
        let mut reason = R2oQuicReason::new();
        reason.set("базовый вопрос: ");
        reason.append(&format!(
            "контроль молчит (0/{repeats}) — блокировка имени не доказана"
        ));
        return Some(R2oQuicBaseResult {
            clear: false,
            base_blocked: false,
            probes: control_sent,
            reason: reason.as_str(),
        });
    }
    let (trigger_pass, trigger_err, trigger_sent) = trigger?;
    let base_blocked = trigger_pass == 0 && trigger_err == 0;
    let mut reason = R2oQuicReason::new();
    reason.set("базовый вопрос: ");
    if base_blocked {
        reason.append(&format!(
            "контроль отвечает ({control_pass}/{repeats}), наш Initial молчит (0/{repeats})"
        ));
    } else {
        reason.append(&format!(
            "контроль {control_pass}/{repeats}, наш Initial {trigger_pass}/{repeats} — блокировки рукопожатия нет"
        ));
    }
    Some(R2oQuicBaseResult {
        clear: trigger_pass == repeats,
        base_blocked,
        probes: control_sent.saturating_add(trigger_sent),
        reason: reason.as_str(),
    })
}

const R2O_QUIC_ORIGINAL_BLOBS: [&[u8]; 4] = [
    include_bytes!("../../r2o-core/src/quic/quic_ttl_probe.bin"),
    include_bytes!("../../r2o-core/src/quic/quic_google.bin"),
    include_bytes!("../../r2o-core/src/quic/quic_rutracker.bin"),
    include_bytes!("../../r2o-core/src/quic/quic_default.bin"),
];

/// Классифицировать серию повторов для одного QUIC-вопроса.
pub fn r2o_quic_filter_round_decision(
    answered: usize,
    measured: usize,
    attempt: usize,
    repeats: usize,
) -> R2oQuicFilterDecision {
    if repeats == 0 || answered > measured || measured > repeats || attempt > 1 {
        return R2oQuicFilterDecision::Unknown;
    }
    if measured != repeats {
        return if attempt == 0 {
            R2oQuicFilterDecision::Retry
        } else {
            R2oQuicFilterDecision::Unknown
        };
    }
    if answered == repeats {
        R2oQuicFilterDecision::Pass
    } else if answered == 0 {
        R2oQuicFilterDecision::No
    } else if attempt == 0 {
        R2oQuicFilterDecision::Retry
    } else {
        R2oQuicFilterDecision::Unknown
    }
}

/// Разрешить формы IP-фрагментации только после успешного фильтра и точного подтверждения.
pub fn r2o_quic_fragment_control_succeeded(
    filter_decision: R2oQuicFilterDecision,
    exact_applied: bool,
) -> bool {
    filter_decision == R2oQuicFilterDecision::Pass && exact_applied
}

/// Учесть результат фильтра и этапа данных для одного вопроса стратегии.
pub fn r2o_quic_strategy_attempt_decision(
    filter_decision: R2oQuicFilterDecision,
    data_verdict: Option<R2oQuicDataVerdict>,
    attempt: usize,
) -> R2oQuicFilterDecision {
    if attempt > 1 {
        return R2oQuicFilterDecision::Unknown;
    }
    if filter_decision == R2oQuicFilterDecision::No {
        return R2oQuicFilterDecision::No;
    }
    if filter_decision == R2oQuicFilterDecision::Unknown {
        return R2oQuicFilterDecision::Unknown;
    }
    if filter_decision == R2oQuicFilterDecision::Retry {
        return if attempt == 0 {
            R2oQuicFilterDecision::Retry
        } else {
            R2oQuicFilterDecision::Unknown
        };
    }
    if filter_decision != R2oQuicFilterDecision::Pass {
        return R2oQuicFilterDecision::Unknown;
    }
    let Some(data_verdict) = data_verdict else {
        return R2oQuicFilterDecision::Unknown;
    };
    if data_verdict == R2oQuicDataVerdict::Pass {
        return R2oQuicFilterDecision::Pass;
    }
    if matches!(
        data_verdict,
        R2oQuicDataVerdict::NoHandshake
            | R2oQuicDataVerdict::Cut
            | R2oQuicDataVerdict::ServerRefused
            | R2oQuicDataVerdict::IdentityMismatch
    ) {
        return R2oQuicFilterDecision::No;
    }
    if data_verdict == R2oQuicDataVerdict::NotRun && attempt == 0 {
        return R2oQuicFilterDecision::Retry;
    }
    R2oQuicFilterDecision::Unknown
}

/// Разрешить сохранение QUIC-плана только при рукопожатии, HTTP/3-успехе и точном APPLIED.
pub fn r2o_quic_data_proof_confirmed(
    handshake_confirmed: bool,
    applied: bool,
    data_verdict: R2oQuicDataVerdict,
) -> bool {
    handshake_confirmed && applied && matches!(data_verdict, R2oQuicDataVerdict::Pass)
}

/// Первый кандидат с фильтром 3/3, живым
/// рукопожатием, HTTP/3-данными и точным APPLIED останавливает перебор.
pub fn r2o_quic_candidate_proves_selection(
    decision: R2oQuicFilterDecision,
    applied: bool,
    stalled: bool,
    handshake_confirmed: bool,
    data_verdict: R2oQuicDataVerdict,
) -> bool {
    decision == R2oQuicFilterDecision::Pass
        && !stalled
        && r2o_quic_data_proof_confirmed(handshake_confirmed, applied, data_verdict)
}

/// Идентичность цели: для имени требуется совпадение сертификата (включая ECH
/// public name); для адресной цели отдельно допускается отсутствие имени в
/// сертификате, но несовпадение уже наблюдённого имени отклоняется.
pub fn r2o_quic_result_identity_ok(result: &crate::r2o_quic_http3::R2oQuicHttp3Result) -> bool {
    if result.address_target {
        result.peer_name != 0
    } else {
        result.peer_name == 1
    }
}

/// Общая проверка вердикта: транспорт, идентичность сервера и приложение
/// разделены. Совпадение имени проверяется отдельно: несовпадение даёт
/// `IdentityMismatch`, неизвестное имя для именованной цели — `NotRun`.
fn r2o_quic_result_verdict(
    result: &crate::r2o_quic_http3::R2oQuicHttp3Result,
    complete_only: bool,
) -> R2oQuicDataVerdict {
    if result.client_auth_refused || result.local_refusal {
        return R2oQuicDataVerdict::NotRun;
    }
    if !result.handshake_confirmed {
        return R2oQuicDataVerdict::NoHandshake;
    }
    if result.peer_name == 0 {
        return R2oQuicDataVerdict::IdentityMismatch;
    }
    if !result.address_target && result.peer_name != 1 {
        return R2oQuicDataVerdict::NotRun;
    }
    let application_ok = !result.challenge;
    if complete_only {
        r2o_quic_data_judge_complete_http3(
            result.handshake_confirmed,
            result.status,
            result.complete,
            result.r2o_quic_stalled,
            application_ok,
            result.partial_content_ok,
            result.redirect_ok,
        )
    } else {
        r2o_quic_data_judge_http3(
            result.handshake_confirmed,
            result.status,
            result.current_app_bytes,
            result.complete,
            result.r2o_quic_stalled,
            result.budget_required,
            false,
            result.budget_passed,
            application_ok,
            result.partial_content_ok,
            result.redirect_ok,
        )
    }
}

/// Применить вердикт HTTP/3 с ограничением полноты для повторного бюджета.
pub fn r2o_quic_trial_data_verdict(
    result: &crate::r2o_quic_http3::R2oQuicHttp3Result,
) -> R2oQuicDataVerdict {
    r2o_quic_result_verdict(result, false)
}

/// Строгий вердикт для ветки после двух прямых опытов без рукопожатия:
/// только полный HTTP/3-ответ без пропущенных диапазонов.
pub fn r2o_quic_trial_data_verdict_complete(
    result: &crate::r2o_quic_http3::R2oQuicHttp3Result,
) -> R2oQuicDataVerdict {
    r2o_quic_result_verdict(result, true)
}

/// Короткий контрольный ответ засчитывается только после получения FIN.
pub fn r2o_quic_short_control_data_verdict(
    result: &crate::r2o_quic_http3::R2oQuicHttp3Result,
) -> R2oQuicDataVerdict {
    if result.client_auth_refused || result.local_refusal {
        return R2oQuicDataVerdict::NotRun;
    }
    if !result.handshake_confirmed {
        return R2oQuicDataVerdict::NoHandshake;
    }
    if result.peer_name == 0 {
        return R2oQuicDataVerdict::IdentityMismatch;
    }
    if !result.address_target && result.peer_name != 1 {
        return R2oQuicDataVerdict::NotRun;
    }
    r2o_quic_data_judge_http3(
        result.handshake_confirmed,
        result.status,
        result.current_app_bytes,
        result.complete,
        result.r2o_quic_stalled,
        true,
        false,
        result.budget_passed,
        !result.challenge,
        result.partial_content_ok,
        result.redirect_ok,
    )
}

/// Маршрут и поколение сети известны: нулевой путь и нулевое поколение —
/// неопределённость, а не подтверждённый маршрут.
pub fn r2o_quic_route_known(route: [u8; 16], generation: u64) -> bool {
    route != [0; 16] && generation != 0
}

/// Проверить, что доказательство относится к тому же адресу, порту, маршруту
/// и поколению сети. Смена WAN или порта делает доказательство неприменимым;
/// неизвестный маршрут или поколение не подтверждают совпадение.
pub fn r2o_quic_proof_scope_matches(
    probe_server: std::net::SocketAddr,
    expected_server: std::net::SocketAddr,
    probe_route: [u8; 16],
    probe_generation: u64,
    current_route: [u8; 16],
    current_generation: u64,
) -> bool {
    probe_server == expected_server
        && r2o_quic_route_known(probe_route, probe_generation)
        && r2o_quic_route_known(current_route, current_generation)
        && probe_generation == current_generation
        && probe_route == current_route
}

/// Трёхзначный итог сравнения маршрута и поколения сети до/после попытки:
/// неизвестность не должна смешиваться ни с подтверждённой стабильностью,
/// ни с установленной сменой маршрута.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oQuicRouteVerdict {
    Stable,
    Changed,
    Unknown,
}

/// Сравнить известные маршрут и поколение сети до и после измерения.
/// Два неизвестных значения дают `Unknown`, а не `Stable`; при известных
/// значениях расхождение даёт `Changed`.
pub fn r2o_quic_route_verdict(
    before_route: [u8; 16],
    before_generation: u64,
    after_route: [u8; 16],
    after_generation: u64,
) -> R2oQuicRouteVerdict {
    if !r2o_quic_route_known(before_route, before_generation)
        || !r2o_quic_route_known(after_route, after_generation)
    {
        return R2oQuicRouteVerdict::Unknown;
    }
    if before_route == after_route && before_generation == after_generation {
        R2oQuicRouteVerdict::Stable
    } else {
        R2oQuicRouteVerdict::Changed
    }
}

/// Маршрут и поколение сети должны быть известны и совпадать до и после
/// измерения: смена WAN во время пробы или два неизвестных маршрута не
/// подтверждают стабильность.
pub fn r2o_quic_route_stable(
    before_route: [u8; 16],
    before_generation: u64,
    after_route: [u8; 16],
    after_generation: u64,
) -> bool {
    r2o_quic_route_verdict(
        before_route,
        before_generation,
        after_route,
        after_generation,
    ) == R2oQuicRouteVerdict::Stable
}

/// Состояние `quic_plan_text` (`core/udpplan.c:69-171`).
pub struct R2oQuicPlanState<'a> {
    pub kind: Option<R2oQuicCandidateKind>,
    pub directives: &'a str,
    pub plan_id: Option<&'a str>,
    pub udplen: u32,
    pub junk: bool,
    pub non_original: bool,
    pub frag_survives: bool,
}

const R2O_QUIC_JUNK_LEN: usize = 16;
const R2O_QUIC_PACE_SETTLE_US: u32 = 15_000;

fn r2o_quic_plan_id<'a>(state: &'a R2oQuicPlanState<'a>) -> &'a str {
    state
        .plan_id
        .filter(|id| id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .unwrap_or("00000000000000000000000000000000")
}

/// C `emit_header_proto` (`core/udpplan.c:28-34`): шапка
/// `r2o-plan 1 <schema>`, id ровно 32 символа, `proto <proto>`.
/// Бренд R2O — осознанное отличие от C; парсер `plan_text` принимает оба
/// заголовка, а C/Rust differential нормализует бренд перед сравнением.
/// C `%.32s` обрезает id; Rust делает то же по ASCII-границе.
pub fn r2o_plan_header(schema: u8, plan_id: &str, proto: &str) -> String {
    let plan_id = plan_id.get(..32).unwrap_or(plan_id);
    format!("r2o-plan 1 {schema}\nid {plan_id}\nproto {proto}\n")
}

/// C `quic_split_plan_text` (`core/udpplan.c:59-64`): фиксированный план
/// разреза CRYPTO, schema 10.
pub fn r2o_quic_split_plan_text() -> String {
    "r2o-plan 1 10\nid 00000000000000000000000000000000\nproto udp quic\nquicsplit 1\norder forward\n"
        .to_string()
}

/// Производство `quic_plan_text`: minexec 1/7/9/10, полезная нагрузка/яд/удплен/
/// order/pace так же, как C `core/udpplan.c`.
pub fn r2o_quic_plan_text_from_state(state: &R2oQuicPlanState<'_>) -> Result<String, String> {
    let plan_id = r2o_quic_plan_id(state);
    let split = matches!(
        state.kind,
        Some(R2oQuicCandidateKind::SplitCrypto | R2oQuicCandidateKind::AdaptiveSplit)
    );
    let fragment = matches!(
        state.kind,
        Some(R2oQuicCandidateKind::FragmentControl | R2oQuicCandidateKind::FragmentShape(_))
    );
    if fragment && (!state.frag_survives || state.non_original) {
        return Err("QUIC fragment plan без выжившей формы".into());
    }
    if matches!(state.kind, Some(R2oQuicCandidateKind::SplitCrypto))
        && (state.non_original || state.directives.is_empty())
    {
        return Err("split CRYPTO без payload/fake не plan".into());
    }
    if matches!(state.kind, Some(R2oQuicCandidateKind::AdaptiveSplit))
        && state.directives.is_empty()
    {
        return Err("адаптивный split без payload/fake не plan".into());
    }
    // C `if (frag) { udplen = 0; }`: фрагментация гасит удлинение.
    let udplen = if fragment { 0 } else { state.udplen };

    let mut text = String::new();
    if split {
        text.push_str(&r2o_plan_header(10, &plan_id, "udp quic"));
        text.push_str("quicsplit 1\n");
    } else if let Some(R2oQuicCandidateKind::FragmentShape(shape)) = state.kind {
        text.push_str(&r2o_plan_header(7, &plan_id, "udp quic"));
        text.push_str(&format!("ipfrag {shape}\n"));
    } else if let Some(R2oQuicCandidateKind::FragmentControl) = state.kind {
        text.push_str(&r2o_plan_header(7, &plan_id, "udp quic"));
        text.push_str("ipfrag 1\n");
    } else if udplen != 0 {
        text.push_str(&r2o_plan_header(9, &plan_id, "udp quic"));
    } else {
        text.push_str(&r2o_plan_header(1, &plan_id, "udp quic"));
    }

    // Мусорная приманка C подставляется только когда фальшивки плеча нет.
    if state.junk && state.directives.trim().is_empty() {
        let payload = "00".repeat(R2O_QUIC_JUNK_LEN);
        text.push_str(&format!("payload 1 {payload}\npoison 1\n"));
        text.push_str("fake payload=1 poison=1 repeats=1 gap_us=0 place=before\n");
    } else {
        // quicsplit/udplen/order/pace принадлежат шапке и хвосту сборщика.
        for line in state.directives.lines() {
            let line = line.trim();
            if line.is_empty()
                || line == "quicsplit 1"
                || line.starts_with("udplen ")
                || (fragment && line.starts_with("ipfrag "))
                || line.starts_with("order ")
                || line.starts_with("pace ")
            {
                continue;
            }
            text.push_str(line);
            text.push('\n');
        }
    }
    if udplen != 0 {
        text.push_str(&format!("udplen {udplen}\n"));
    }
    text.push_str("order forward\n");
    if state.non_original && !split && !fragment {
        text.push_str(&format!("pace {R2O_QUIC_PACE_SETTLE_US}\n"));
    }
    Ok(text)
}

/// Вид измеренного
/// плеча. FLAKY и NOT_FOUND не являются планами, но нужны для compose.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oQuicArmKind {
    Blob,
    Copies,
    Ttl,
    Frag,
    NotFound,
    Flaky,
    Split,
    Udplen,
}

impl R2oQuicArmKind {
    /// C `quic_arm_found`: какие виды плеча компилируются в plan text.
    fn r2o_quic_arm_found(self) -> bool {
        matches!(
            self,
            Self::Blob | Self::Copies | Self::Ttl | Self::Frag | Self::Split | Self::Udplen
        )
    }
}

/// C `r2o_quic_arm` в части, нужной компилятору плана. `bytes` — точные
/// байты измеренной приманки; для UDPLEN/FRAG пусто.
#[derive(Clone, Copy, Debug)]
pub struct R2oQuicArm<'a> {
    pub kind: R2oQuicArmKind,
    pub bytes: &'a [u8],
    pub original: bool,
    pub frag_kind: i32,
    pub ttl: i32,
    pub copies: i32,
    pub udplen: u32,
    /// С `frag_survives == R2O_PROP_YES`.
    pub frag_survives: bool,
}

/// C `r2o_quic_props` в части, нужной `r2o_quic_compose_plan`.
#[derive(Clone, Copy, Debug, Default)]
pub struct R2oQuicPlanProps {
    /// С `junk_ahead == R2O_PROP_YES`.
    pub junk_ahead: bool,
    /// С `longer == R2O_PROP_YES`.
    pub longer: bool,
}

/// Строки payload/poison/fake для измеренной приманки. Вынесены из arm_plan,
/// чтобы текст собирал один `r2o_quic_plan_text_from_state`, как в C — один
/// `quic_plan_text` на оба входа.
fn r2o_quic_arm_directives(blob: &[u8], ttl: i32, copies: i32) -> String {
    let payload: String = blob.iter().map(|byte| format!("{byte:02x}")).collect();
    let mut text = format!("payload 1 {payload}\n");
    if ttl != 0 {
        text.push_str(&format!("poison 1 ttl={ttl}\n"));
    } else {
        text.push_str("poison 1\n");
    }
    text.push_str(&format!(
        "fake payload=1 poison=1 repeats={copies} gap_us=0 place=before\n"
    ));
    text
}

/// UDPLEN — только отдельное
/// удлинение; SPLIT без len — фиксированный split-план; иначе обычный
/// plan text с измеренной приманкой. Текст собирает production
/// `r2o_quic_plan_text_from_state`, здесь остаются только проверки C.
pub fn r2o_quic_arm_plan(arm: &R2oQuicArm<'_>, blob: &[u8]) -> Result<String, String> {
    if !arm.original {
        return Err("QUIC arm plan: плечо не original".into());
    }
    if !arm.kind.r2o_quic_arm_found() {
        return Err("QUIC arm plan: плечо не найдено".into());
    }
    if arm.kind == R2oQuicArmKind::Udplen {
        if arm.udplen != 100
            || !arm.bytes.is_empty()
            || !blob.is_empty()
            || arm.ttl != 0
            || arm.frag_kind != 0
            || arm.copies != 0
        {
            return Err("QUIC arm plan: udplen смешан с другим воздействием".into());
        }
        return r2o_quic_plan_text_from_state(&R2oQuicPlanState {
            kind: Some(R2oQuicCandidateKind::UdpLength),
            directives: "",
            plan_id: None,
            udplen: 100,
            junk: false,
            non_original: false,
            frag_survives: true,
        });
    }
    if arm.udplen != 0 {
        return Err("QUIC arm plan: udplen только отдельным плечом".into());
    }
    // C проверяет этот случай до quic_plan_text и не смотрит на ttl/frag/
    // copies: split без len — одно фиксированное действие.
    if arm.kind == R2oQuicArmKind::Split && arm.bytes.is_empty() {
        if !blob.is_empty() {
            return Err("QUIC arm plan: split без len не принимает blob".into());
        }
        return Ok(r2o_quic_split_plan_text());
    }
    if arm.kind == R2oQuicArmKind::Split && (arm.frag_kind != 0 || arm.ttl != 0) {
        return Err("QUIC arm plan: split не сочетается с frag/ttl".into());
    }
    let fragment = arm.frag_kind;
    if fragment != 0 && (!(1..=4).contains(&fragment) || !arm.frag_survives) {
        return Err("QUIC arm plan: неподтверждённая форма фрагментации".into());
    }
    let has_fake = arm.kind != R2oQuicArmKind::Frag;
    let mut ttl = 0;
    if has_fake {
        if !(1..=255).contains(&arm.copies) {
            return Err("QUIC arm plan: copies вне 1..=255".into());
        }
        if arm.bytes.is_empty() || arm.bytes.len() > 2048 || blob != arm.bytes {
            return Err("QUIC arm plan: приманка не совпадает с arm.bytes".into());
        }
        if arm.kind == R2oQuicArmKind::Ttl {
            if !(1..=255).contains(&arm.ttl) {
                return Err("QUIC arm plan: ttl вне 1..=255".into());
            }
            ttl = arm.ttl;
        }
    } else if !arm.bytes.is_empty() || !blob.is_empty() {
        return Err("QUIC arm plan: fragment не несёт приманку".into());
    }
    if !has_fake && fragment == 0 {
        return Err("QUIC arm plan: нет воздействия".into());
    }
    let directives = if has_fake {
        r2o_quic_arm_directives(blob, ttl, arm.copies)
    } else {
        String::new()
    };
    // C склеивает fragment с любым fake-плечом; тогда шапка плана — ipfrag.
    let kind = if fragment != 0 {
        R2oQuicCandidateKind::FragmentShape(fragment as u8)
    } else {
        match arm.kind {
            R2oQuicArmKind::Blob => R2oQuicCandidateKind::OriginalSingle(0),
            R2oQuicArmKind::Copies => R2oQuicCandidateKind::OriginalRepeats {
                blob: 0,
                copies: arm.copies as u8,
            },
            R2oQuicArmKind::Ttl => R2oQuicCandidateKind::OriginalTtl(ttl as u8),
            R2oQuicArmKind::Split => R2oQuicCandidateKind::SplitCrypto,
            R2oQuicArmKind::Frag
            | R2oQuicArmKind::Udplen
            | R2oQuicArmKind::NotFound
            | R2oQuicArmKind::Flaky => unreachable!(),
        }
    };
    r2o_quic_plan_text_from_state(&R2oQuicPlanState {
        kind: Some(kind),
        directives: &directives,
        plan_id: None,
        udplen: 0,
        junk: false,
        non_original: false,
        frag_survives: true,
    })
}

/// FLAKY всегда отказ;
/// SPLIT без len — split-план; годное плечо — arm_plan; иначе подтверждённые
/// свойства (junk важнее longer, произведение не выдумывается).
pub fn r2o_quic_compose_plan(
    arm: Option<&R2oQuicArm<'_>>,
    props: &R2oQuicPlanProps,
) -> Result<String, String> {
    if let Some(arm) = arm {
        if arm.udplen != 0 && arm.kind != R2oQuicArmKind::Udplen {
            return Err("QUIC compose: udplen смешан с плечом".into());
        }
        if arm.kind == R2oQuicArmKind::Flaky {
            return Err("QUIC compose: измерению нельзя верить".into());
        }
        if arm.kind == R2oQuicArmKind::Split && arm.bytes.is_empty() {
            return if arm.original {
                Ok(r2o_quic_split_plan_text())
            } else {
                Err("QUIC compose: split не original".into())
            };
        }
        if arm.kind.r2o_quic_arm_found() {
            return r2o_quic_arm_plan(arm, arm.bytes);
        }
    }
    // C `quic_plan_text(NULL, …, junk=0, udplen=0)` отказывает: пустые
    // свойства не образуют план.
    if !props.junk_ahead && !props.longer {
        return Err("QUIC compose: нет подтверждённых свойств".into());
    }
    let udplen = if props.junk_ahead { 0 } else { 100 };
    r2o_quic_plan_text_from_state(&R2oQuicPlanState {
        kind: if udplen != 0 {
            Some(R2oQuicCandidateKind::UdpLength)
        } else {
            None
        },
        directives: "",
        plan_id: None,
        udplen,
        junk: props.junk_ahead,
        non_original: false,
        frag_survives: true,
    })
}

/// Построить начальные QUIC-вопросы по порядку донорской стратегии.
pub fn r2o_quic_discovery_candidates(
    baseline: Option<&crate::r2o_quic_http3::R2oQuicHttp3Result>,
    split_applicable: bool,
) -> Vec<R2oQuicDiscoveryCandidate> {
    let stalled =
        baseline.is_some_and(|result| result.handshake_confirmed && result.r2o_quic_stalled);
    let mut candidates = Vec::with_capacity(4);
    if stalled {
        candidates.push(r2o_quic_blob_candidate(
            R2oQuicCandidateKind::TtlStrategy,
            "фальшивка quic5 ×2, TTL 3",
            0,
            2,
            Some(3),
            false,
        ));
    }
    candidates.push(r2o_quic_blob_candidate(
        R2oQuicCandidateKind::Clearance,
        "безобидная датаграмма",
        4,
        1,
        None,
        false,
    ));
    if split_applicable {
        candidates.push(R2oQuicDiscoveryCandidate {
            kind: R2oQuicCandidateKind::SplitCrypto,
            name: "разрез ClientHello по CRYPTO".to_owned(),
            directives: "quicsplit 1\n".to_owned(),
            plan_text: r2o_quic_composed_split_plan(),
        });
    }
    candidates.push(R2oQuicDiscoveryCandidate {
        kind: R2oQuicCandidateKind::UdpLength,
        name: "удлинение UDP на 100 байт".to_owned(),
        directives: "udplen 100\n".to_owned(),
        plan_text: r2o_quic_composed_longer_plan(),
    });
    candidates
}

/// Построить отдельный контроль и формы фрагментации по очереди.
pub fn r2o_quic_fragment_candidates() -> Vec<R2oQuicDiscoveryCandidate> {
    let mut candidates = Vec::with_capacity(5);
    candidates.push(R2oQuicDiscoveryCandidate {
        kind: R2oQuicCandidateKind::FragmentControl,
        name: R2O_QUIC_FRAGMENT_CONTROL_NAME.to_owned(),
        directives: "ipfrag 1\n".to_owned(),
        plan_text: None,
    });
    candidates.extend((1..=4).map(|shape| R2oQuicDiscoveryCandidate {
        kind: R2oQuicCandidateKind::FragmentShape(shape),
        name: format!("IP-фрагментация, форма {shape}"),
        directives: format!("ipfrag {shape}\n"),
        plan_text: None,
    }));
    candidates
}

/// Построить резервный перебор образцов и пропустить уже заданные вопросы.
pub fn r2o_quic_original_fallback_candidates(
    benign_asked: bool,
    ttl_three_answered_no: bool,
    fragment_questions_used: bool,
) -> Vec<R2oQuicDiscoveryCandidate> {
    let mut candidates = Vec::with_capacity(18);
    for blob in 0..5 {
        if blob == 4 && benign_asked {
            continue;
        }
        candidates.push(r2o_quic_blob_candidate(
            R2oQuicCandidateKind::OriginalSingle(blob),
            r2o_quic_blob_name(blob),
            blob,
            1,
            None,
            false,
        ));
    }
    for blob in [0, 3] {
        for copies in [6, 11] {
            candidates.push(r2o_quic_blob_candidate(
                R2oQuicCandidateKind::OriginalRepeats { blob, copies },
                format!("{} ×{copies}", r2o_quic_blob_name(blob)),
                blob,
                copies,
                None,
                false,
            ));
        }
    }
    for ttl in [3, 5, 8, 12] {
        if ttl == 3 && ttl_three_answered_no {
            continue;
        }
        candidates.push(r2o_quic_blob_candidate(
            R2oQuicCandidateKind::OriginalTtl(ttl),
            format!("quic5 ×2, TTL {ttl}"),
            0,
            2,
            Some(ttl),
            false,
        ));
    }
    if !fragment_questions_used {
        candidates.extend(r2o_quic_fragment_candidates());
    }
    candidates
}

/// Создать измеряемое сочетание исходной приманки и разреза CRYPTO.
pub fn r2o_quic_adaptive_split_candidate() -> R2oQuicDiscoveryCandidate {
    r2o_quic_blob_candidate(
        R2oQuicCandidateKind::AdaptiveSplit,
        "fake_default ×11 с разрезом CRYPTO",
        3,
        11,
        None,
        true,
    )
}

/// Проверить точное условие адаптивного вопроса `fake_default ×11` с CRYPTO.
pub fn r2o_quic_adaptive_split_eligible(
    split_decision: R2oQuicFilterDecision,
    split_applicable: bool,
    answered: usize,
    measured: usize,
    data_verdict: Option<R2oQuicDataVerdict>,
) -> bool {
    split_decision == R2oQuicFilterDecision::No
        && split_applicable
        && answered > 0
        && ((measured == 3 && answered < 3)
            || matches!(
                data_verdict,
                Some(R2oQuicDataVerdict::Cut | R2oQuicDataVerdict::NoHandshake)
            ))
}

fn r2o_quic_composed_blob_plan(
    kind: R2oQuicCandidateKind,
    blob: u8,
    copies: u8,
    ttl: Option<u8>,
) -> Option<String> {
    if blob == 4
        || !matches!(
            kind,
            R2oQuicCandidateKind::TtlStrategy | R2oQuicCandidateKind::OriginalTtl(_)
        )
    {
        return None;
    }
    let arm_kind = R2oQuicArmKind::Ttl;
    let arm = R2oQuicArm {
        kind: arm_kind,
        bytes: R2O_QUIC_ORIGINAL_BLOBS[usize::from(blob)],
        original: true,
        frag_kind: 0,
        ttl: i32::from(ttl.unwrap_or(0)),
        copies: i32::from(copies),
        udplen: 0,
        frag_survives: false,
    };
    r2o_quic_compose_plan(Some(&arm), &R2oQuicPlanProps::default()).ok()
}

fn r2o_quic_composed_split_plan() -> Option<String> {
    let arm = R2oQuicArm {
        kind: R2oQuicArmKind::Split,
        bytes: &[],
        original: true,
        frag_kind: 0,
        ttl: 0,
        copies: 0,
        udplen: 0,
        frag_survives: false,
    };
    r2o_quic_compose_plan(Some(&arm), &R2oQuicPlanProps::default()).ok()
}

fn r2o_quic_composed_longer_plan() -> Option<String> {
    r2o_quic_compose_plan(
        None,
        &R2oQuicPlanProps {
            junk_ahead: false,
            longer: true,
        },
    )
    .ok()
}

fn r2o_quic_blob_candidate(
    kind: R2oQuicCandidateKind,
    name: impl Into<String>,
    blob: u8,
    copies: u8,
    ttl: Option<u8>,
    split: bool,
) -> R2oQuicDiscoveryCandidate {
    let benign = blob == 4;
    let bytes: &[u8] = if benign {
        &[0; 16]
    } else {
        R2O_QUIC_ORIGINAL_BLOBS[usize::from(blob)]
    };
    let payload = bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let mut directives = format!("payload 1 {payload}\n");
    if split {
        directives.push_str("quicsplit 1\n");
    }
    let poison_id = if let Some(ttl) = ttl {
        directives.push_str(&format!("poison 1 ttl={ttl}\n"));
        1
    } else {
        0
    };
    if benign {
        directives.push_str("fake payload=1 poison=0 repeats=1 gap_us=0 place=before\n");
    } else {
        directives.push_str(&format!(
            "fake payload=1 poison={poison_id} repeats={copies} gap_us=0 place=before\n"
        ));
    }
    R2oQuicDiscoveryCandidate {
        kind,
        name: name.into(),
        directives,
        plan_text: if split {
            None
        } else {
            r2o_quic_composed_blob_plan(kind, blob, copies, ttl)
        },
    }
}

fn r2o_quic_blob_name(blob: u8) -> &'static str {
    match blob {
        0 => "исходная приманка quic5",
        1 => "исходная приманка quic_google",
        2 => "исходная приманка quic_rutracker",
        3 => "исходная приманка fake_default_quic",
        4 => "безобидная датаграмма",
        _ => unreachable!(),
    }
}

pub struct QuicReplayProbe {
    socket: UdpSocket,
    endpoint: SocketAddr,
    local_endpoint: SocketAddr,
    mark: u32,
    snapshot: Vec<u8>,
    datagrams: Vec<Vec<u8>>,
}

/// Controller-адаптер fragment-sink для `r2o_udp_plan_send_with_sink`.
/// QUIC planned probe — IPv4; IPv6-фрагменты сюда не входят.
struct R2oQuicPlanSink {
    raw: Option<r2o_datapath::raw::RawSocket>,
}

impl R2oQuicPlanSink {
    fn new() -> Self {
        Self { raw: None }
    }
}

impl R2oUdpRawSink for R2oQuicPlanSink {
    fn r2o_prepare(&mut self, packet: &[u8], mark: u32) -> Result<(), i32> {
        if packet.first().is_none_or(|byte| byte >> 4 != 4) {
            return Err(-1);
        }
        if self.raw.is_none() {
            self.raw = Some(
                r2o_datapath::raw::RawSocket::open(libc::AF_INET, mark, None).map_err(|_| -1)?,
            );
        }
        Ok(())
    }

    fn r2o_send(&mut self, packet: &[u8], _mark: u32) -> Result<(), i32> {
        self.raw
            .as_ref()
            .ok_or(-1)?
            .send_packet(packet)
            .map_err(|_| -1)
    }
}

impl QuicReplayProbe {
    /// Подготовить UDP-сокет и перепечатать снимок, не отправляя датаграммы.
    pub fn prepare(endpoint: SocketAddr, snapshot: &[u8], mark: Option<u32>) -> io::Result<Self> {
        if endpoint.port() == 0 || endpoint.ip().is_unspecified() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "адрес QUIC-узла имеет нулевой порт или неопределённый IP",
            ));
        }
        let socket = crate::r2o_quic_http3::r2o_quic_http3_udp_socket(endpoint, mark)?;
        Self::from_socket(endpoint, snapshot, socket, mark.unwrap_or(0))
    }

    /// Подготовить снимок на новом UDP-порту с best-effort SO_MARK, как r2o.
    pub fn prepare_fresh(
        endpoint: SocketAddr,
        snapshot: &[u8],
        mark: Option<u32>,
    ) -> io::Result<(Self, bool)> {
        Self::prepare_fresh_src_port(endpoint, snapshot, mark, 0)
    }

    /// C `qp_open_fresh` с явным локальным портом (`quic_ask_srcport`).
    pub fn prepare_fresh_src_port(
        endpoint: SocketAddr,
        snapshot: &[u8],
        mark: Option<u32>,
        src_port: u16,
    ) -> io::Result<(Self, bool)> {
        let (socket, marked) = crate::r2o_quic_http3::r2o_quic_http3_udp_socket_fresh_src_port(
            endpoint, mark, src_port,
        )
        .map_err(|error| error.source)?;
        Ok((
            Self::from_socket(endpoint, snapshot, socket, mark.unwrap_or(0))?,
            marked,
        ))
    }

    fn from_socket(
        endpoint: SocketAddr,
        snapshot: &[u8],
        socket: UdpSocket,
        mark: u32,
    ) -> io::Result<Self> {
        if endpoint.port() == 0 || endpoint.ip().is_unspecified() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "адрес QUIC-узла имеет нулевой порт или неопределённый IP",
            ));
        }
        let snapshot = r2o_quic_snapshot_reseal(snapshot).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "снимок QUIC Initial не прошёл проверку или повторную упаковку",
            )
        })?;
        let parsed = r2o_quic_snapshot_parse(&snapshot).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "перезапечатанный снимок QUIC повреждён",
            )
        })?;
        let datagrams = parsed
            .datagrams()
            .iter()
            .map(|datagram| datagram.to_vec())
            .collect();

        let local_endpoint = socket.local_addr()?;
        // C `qp_send_one`: отказ setsockopt не важен. Без опции TTL
        // остаётся «не измерено», а не выдуманным нулём.
        let _ = crate::recv_ttl::enable_recv_ttl(&socket);
        Ok(Self {
            socket,
            endpoint,
            local_endpoint,
            mark,
            snapshot,
            datagrams,
        })
    }

    /// Вернуть точную локальную пару, которую нужно указать во временной пробе.
    pub fn local_endpoint(&self) -> SocketAddr {
        self.local_endpoint
    }

    /// Создать ещё одну ссылку на тот же UDP-сокет для HTTP/3-клиента.
    pub fn try_clone_socket(&self) -> io::Result<UdpSocket> {
        self.socket.try_clone()
    }

    /// Перезапечатать и отправить новый полёт, ожидая связанный Initial или подлинный Retry.
    pub fn run(&mut self, timeout: Duration) -> io::Result<QuicReplayResult> {
        let result = self.r2o_run_inner(timeout);
        let reset_timeout = self.socket.set_read_timeout(None);
        match result {
            Err(error) => Err(error),
            Ok(result) => {
                reset_timeout?;
                Ok(result)
            }
        }
    }

    /// C `qp_ask_ex` с планом: head-датаграмма уходит `r2o_udp_plan_send`,
    /// хвост пачки — обычным send.
    pub fn run_with_plan(
        &mut self,
        plan: &Plan,
        timeout: Duration,
    ) -> io::Result<QuicReplayResult> {
        let result = self.r2o_run_inner_with_plan(Some(plan), timeout);
        let reset_timeout = self.socket.set_read_timeout(None);
        match result {
            Err(error) => Err(error),
            Ok(result) => {
                reset_timeout?;
                Ok(result)
            }
        }
    }

    fn r2o_run_inner(&mut self, timeout: Duration) -> io::Result<QuicReplayResult> {
        self.r2o_run_inner_with_plan(None, timeout)
    }

    fn r2o_run_inner_with_plan(
        &mut self,
        plan: Option<&Plan>,
        timeout: Duration,
    ) -> io::Result<QuicReplayResult> {
        let snapshot = r2o_quic_snapshot_reseal(&self.snapshot).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "не удалось создать новый идентификатор соединения QUIC",
            )
        })?;
        let parsed = r2o_quic_snapshot_parse(&snapshot).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "перезапечатанный снимок QUIC повреждён",
            )
        })?;
        let datagrams = parsed
            .datagrams()
            .iter()
            .map(|datagram| datagram.to_vec())
            .collect();
        self.snapshot = snapshot;
        self.datagrams = datagrams;

        let mut result = QuicReplayResult::default();
        let mut sink = R2oQuicPlanSink::new();
        for (index, datagram) in self.datagrams.iter().enumerate() {
            if index == 0
                && let Some(plan) = plan
            {
                r2o_udp_plan_send_with_sink(&self.socket, plan, datagram, self.mark, &mut sink)
                    .map_err(|code| {
                        io::Error::new(
                            if code == -2 {
                                io::ErrorKind::ConnectionRefused
                            } else {
                                io::ErrorKind::Other
                            },
                            format!("QUIC plan-send отказал ({code})"),
                        )
                    })?;
            } else {
                let sent = self.socket.send(datagram)?;
                if sent != datagram.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "датаграмма QUIC Initial отправлена не полностью",
                    ));
                }
            }
            result.sent_datagrams += 1;
        }

        let timeout = if timeout.is_zero() {
            R2O_QUIC_REPLAY_DEFAULT_TIMEOUT
        } else {
            timeout.min(R2O_QUIC_REPLAY_MAX_TIMEOUT)
        };
        let deadline = Instant::now() + timeout;
        let mut response = vec![0; R2O_QUIC_REPLAY_MAX_RESPONSE];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(result);
            }
            self.socket.set_read_timeout(Some(remaining))?;
            match crate::recv_ttl::recv_with_ttl(&self.socket, &mut response) {
                // C `qp_ask` не считает нулевую датаграмму ни ответом, ни
                // чужим пакетом: она просто не продвигает обмен.
                Ok((0, _)) => continue,
                Ok((length, ttl)) => {
                    if r2o_quic_snapshot_verify_bound_response(&self.snapshot, &response[..length])
                    {
                        result.handshake_confirmed = true;
                        // C пишет TTL только первого подтверждённого ответа;
                        // 0 у него означает «не измерено».
                        r2o_quic_record_server_ttl(&mut result, ttl);
                        return Ok(result);
                    }
                    result.foreign_responses = result.foreign_responses.saturating_add(1);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Ok(result);
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Выполнить три сетевые пробы и классифицировать один раунд вопроса.
    pub fn r2o_quic_probe_filter(
        &mut self,
        timeout: Duration,
        attempt: usize,
    ) -> R2oQuicFilterResult {
        self.r2o_quic_probe_filter_inner(None, timeout, attempt)
    }

    /// C `qp_ask` с планом: head-датаграмма каждого повтора идёт
    /// `r2o_udp_plan_send`.
    pub fn r2o_quic_probe_filter_with_plan(
        &mut self,
        plan: &Plan,
        timeout: Duration,
        attempt: usize,
    ) -> R2oQuicFilterResult {
        self.r2o_quic_probe_filter_inner(Some(plan), timeout, attempt)
    }

    fn r2o_quic_probe_filter_inner(
        &mut self,
        plan: Option<&Plan>,
        timeout: Duration,
        attempt: usize,
    ) -> R2oQuicFilterResult {
        const REPEATS: usize = 3;
        let mut answered = 0;
        let mut measured = 0;
        let mut sent = 0;
        for _ in 0..REPEATS {
            let result = match plan {
                Some(plan) => self.run_with_plan(plan, timeout),
                None => self.run(timeout),
            };
            match result {
                Ok(result) if result.sent_datagrams > 0 => {
                    measured += 1;
                    sent += result.sent_datagrams;
                    answered += usize::from(result.handshake_confirmed);
                }
                Ok(_) | Err(_) => {}
            }
        }
        R2oQuicFilterResult {
            decision: r2o_quic_filter_round_decision(answered, measured, attempt, REPEATS),
            answered,
            measured,
            sent,
        }
    }

    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }
}

type R2oQuicPendingDonorAsk = (tokio::net::UdpSocket, u32, Vec<u8>, Instant);

enum R2oQuicDonorReceive {
    Answer(Duration),
    Refused,
    Silent,
}

async fn r2o_quic_collect_donor_answers(
    pending: Vec<R2oQuicPendingDonorAsk>,
    timeout: Duration,
    result: &mut R2oQuicRawAskResult,
) {
    let timeout = if timeout.is_zero() {
        Duration::from_millis(1500)
    } else {
        timeout
    };
    let deadline = tokio::time::Instant::now() + timeout;
    let mut tasks = tokio::task::JoinSet::new();
    for (socket, version, dcid, sent_at) in pending {
        tasks.spawn(async move {
            let mut response = [0; 2048];
            loop {
                match socket.recv(&mut response).await {
                    Ok(length)
                        if r2o_core::quic::r2o_quic_donor_response_matches(
                            version,
                            &dcid,
                            &response[..length],
                        ) =>
                    {
                        return R2oQuicDonorReceive::Answer(sent_at.elapsed());
                    }
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                        return R2oQuicDonorReceive::Refused;
                    }
                    Err(_) => return R2oQuicDonorReceive::Silent,
                }
            }
        });
    }
    while !tasks.is_empty() {
        match tokio::time::timeout_at(deadline, tasks.join_next()).await {
            Ok(Some(Ok(R2oQuicDonorReceive::Answer(rtt)))) => {
                result.pass = result.pass.saturating_add(1);
                let rtt_ms = u32::try_from(rtt.as_millis()).unwrap_or(u32::MAX);
                if result.rtt_ms == 0 || rtt_ms < result.rtt_ms {
                    result.rtt_ms = rtt_ms;
                }
            }
            Ok(Some(Ok(R2oQuicDonorReceive::Refused))) => {
                result.refused = result.refused.saturating_add(1);
            }
            Ok(Some(Ok(R2oQuicDonorReceive::Silent) | Err(_))) => {}
            Ok(None) => break,
            Err(_) => break,
        }
    }
}

/// Выполнить параллельные raw Initial-пробы с критерием ответа r2o.
/// Начальное состояние QUIC-опроса: метка считается выставленной, пока
/// конкретный сокет не докажет обратное. Иначе `false & true` скрывает
/// успешный SO_MARK при `mark != 0` и останавливает data-stage.
fn r2o_quic_raw_ask_initial() -> R2oQuicRawAskResult {
    R2oQuicRawAskResult {
        marked: true,
        ..R2oQuicRawAskResult::default()
    }
}

pub async fn r2o_quic_ask_donor_parallel(
    endpoint: SocketAddr,
    snapshots: &[Vec<u8>],
    mark: Option<u32>,
    timeout: Duration,
) -> R2oQuicRawAskResult {
    let mut result = r2o_quic_raw_ask_initial();
    let mut pending = Vec::with_capacity(snapshots.len());
    for snapshot in snapshots {
        let (socket, marked) =
            match crate::r2o_quic_http3::r2o_quic_http3_udp_socket_fresh(endpoint, mark) {
                Ok(socket) => socket,
                Err(_) => {
                    result.err = result.err.saturating_add(1);
                    result.marked = false;
                    continue;
                }
            };
        result.marked &= marked;
        let probe =
            match QuicReplayProbe::from_socket(endpoint, snapshot, socket, mark.unwrap_or(0)) {
                Ok(probe) => probe,
                Err(_) => {
                    result.err = result.err.saturating_add(1);
                    continue;
                }
            };
        let Some(client_initial) = probe.datagrams.first() else {
            result.err = result.err.saturating_add(1);
            continue;
        };
        let Some((version, dcid)) = r2o_core::quic::r2o_quic_initial_flight_id(client_initial)
        else {
            result.err = result.err.saturating_add(1);
            continue;
        };
        let sent = probe.datagrams.iter().try_for_each(|datagram| {
            let written = probe.socket.send(datagram)?;
            if written == datagram.len() {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "датаграмма QUIC Initial отправлена не полностью",
                ))
            }
        });
        if sent.is_err() {
            result.err = result.err.saturating_add(1);
            continue;
        }
        result.sent = result.sent.saturating_add(1);
        let sent_at = Instant::now();
        if probe.socket.set_nonblocking(true).is_err() {
            continue;
        }
        let socket = match tokio::net::UdpSocket::from_std(probe.socket) {
            Ok(socket) => socket,
            Err(_) => continue,
        };
        pending.push((socket, version, dcid, sent_at));
    }
    r2o_quic_collect_donor_answers(pending, timeout, &mut result).await;
    result
}

/// Проверьте работоспособность пути с помощью вопроса согласования версии GREASE донора.
pub async fn r2o_quic_ask_donor_version_negotiation(
    endpoint: SocketAddr,
    mark: Option<u32>,
    timeout: Duration,
) -> R2oQuicRawAskResult {
    let mut result = r2o_quic_raw_ask_initial();
    let mut pending = Vec::with_capacity(3);
    for _ in 0..3 {
        let Some((packet, dcid)) = r2o_quic_build_vn_probe() else {
            result.err = result.err.saturating_add(1);
            continue;
        };
        let (socket, marked) =
            match crate::r2o_quic_http3::r2o_quic_http3_udp_socket_fresh(endpoint, mark) {
                Ok(socket) => socket,
                Err(_) => {
                    result.err = result.err.saturating_add(1);
                    result.marked = false;
                    continue;
                }
            };
        result.marked &= marked;
        match socket.send(&packet) {
            Ok(length) if length == packet.len() => {}
            _ => {
                result.err = result.err.saturating_add(1);
                continue;
            }
        }
        result.sent = result.sent.saturating_add(1);
        let sent_at = Instant::now();
        if socket.set_nonblocking(true).is_err() {
            continue;
        }
        let socket = match tokio::net::UdpSocket::from_std(socket) {
            Ok(socket) => socket,
            Err(_) => continue,
        };
        pending.push((socket, 1, dcid, sent_at));
    }
    r2o_quic_collect_donor_answers(pending, timeout, &mut result).await;
    result
}

#[cfg(test)]
mod tests {
    #[test]
    fn plan_header_matches_c() {
        let Some(path) = std::env::var_os("R2O_UDDPLAN_HEADER_DIFF_OUTPUT") else {
            return;
        };
        let zero_id = "0".repeat(32);
        let cases = [
            ("udp_quic", "udp quic"),
            ("tcp_tls", "tcp tls"),
            ("empty", ""),
            ("long", "udp quic extra words"),
        ];
        let mut output = String::new();
        for (label, proto) in cases {
            let text = super::r2o_plan_header(1, &zero_id, proto);
            assert!(
                text.starts_with("r2o-plan 1 "),
                "production-заголовок должен быть бренда R2O"
            );
            let hex: String = text.bytes().map(|byte| format!("{byte:02x}")).collect();
            output.push_str(&format!("{label} 0 {} {hex}\n", text.len()));
        }
        std::fs::write(path, &output).unwrap();
        print!("{output}");
    }

    #[test]
    fn replay_now_ms_is_monotonic_like_c() {
        let first = super::replay_now_ms();
        assert!(first >= 0);
        std::thread::sleep(std::time::Duration::from_millis(2));
        let second = super::replay_now_ms();
        assert!(second > first);
    }
    use super::{
        QuicReplayProbe, R2oQuicCandidateKind, R2oQuicFilterDecision, R2oQuicRouteVerdict,
        r2o_quic_adaptive_split_eligible, r2o_quic_ask_donor_parallel,
        r2o_quic_data_proof_confirmed, r2o_quic_direct_action, r2o_quic_discovery_candidates,
        r2o_quic_filter_round_decision, r2o_quic_fragment_control_succeeded,
        r2o_quic_neutral_control_snapshots, r2o_quic_original_fallback_candidates,
        r2o_quic_proof_scope_matches, r2o_quic_raw_ask_initial, r2o_quic_route_stable,
        r2o_quic_route_verdict, r2o_quic_short_control_data_verdict,
        r2o_quic_strategy_attempt_decision, r2o_quic_trial_data_verdict,
    };
    use r2o_core::quic::R2oQuicDataVerdict;
    use std::net::{SocketAddr, UdpSocket};
    use std::time::Duration;

    #[test]
    fn r2o_quic_raw_ask_starts_marked_for_nonzero_mark() {
        // Регрессия: начальное `marked = mark.is_none_or(|m| m == 0)`
        // давало false при mark=Some(46), и `false & true` после успешного
        // SO_MARK навсегда скрывал метку. QUIC-воркер останавливался до
        // HTTP/3 — этап данных.
        assert!(r2o_quic_raw_ask_initial().marked);
        assert_eq!(
            r2o_quic_raw_ask_initial().marked,
            true,
            "метка должна начинаться как подтверждённая"
        );
    }

    #[test]
    fn r2o_quic_base_result_matches_r2o() {
        let mut output = String::new();
        for (name, control_pass, control_sent, trigger, expected_calls) in [
            ("blocked", 3, 3, Some((0, 0, 3)), 1),
            ("clear", 1, 3, Some((3, 0, 3)), 1),
            ("control-silent", 0, 3, None, 0),
            ("target-error", 3, 3, Some((0, 1, 3)), 1),
        ] {
            let result =
                super::r2o_quic_base_result(control_pass, control_sent, trigger, 3).unwrap();
            output.push_str(&format!(
                "case={name}\nclear={}\nbase_blocked={}\nprobes={}\ncontrol_calls=1\ntrigger_calls={expected_calls}\nreason={}\n",
                u8::from(result.clear),
                u8::from(result.base_blocked),
                result.probes,
                result.reason,
            ));
        }
        if let Ok(path) = std::env::var("R2O_QUIC_BASE_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }

    #[test]
    fn r2o_quic_direct_action_classify_run() {
        let mut output = String::new();
        for (pass, err) in [(0, 0), (1, 0), (2, 0), (3, 0), (0, 1)] {
            let action = r2o_quic_direct_action(pass, err, 3);
            let name = match action {
                super::R2oQuicDirectAction::Stop => "stop",
                super::R2oQuicDirectAction::Candidates => "candidates",
                super::R2oQuicDirectAction::Data => "data",
            };
            output.push_str(&format!("pass={pass} err={err} next={name}\n"));
        }
        if let Ok(path) = std::env::var("R2O_QUIC_DIRECT_ACTION_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }

    #[test]
    fn r2o_quic_direct_http3_repeat_gate_classify_run() {
        use r2o_core::quic::R2oQuicDataVerdict as Data;

        let cases = [
            ("pass", Data::Pass, None, "clear", 1, false),
            ("cut-pass", Data::Cut, Some(Data::Pass), "flaky", 2, false),
            (
                "cut-not-run",
                Data::Cut,
                Some(Data::NotRun),
                "inconclusive",
                2,
                false,
            ),
            (
                "cut-no-handshake",
                Data::Cut,
                Some(Data::NoHandshake),
                "inconclusive",
                2,
                false,
            ),
            ("no-handshake", Data::NoHandshake, None, "repeat", 1, false),
            (
                "no-handshake-no-handshake",
                Data::NoHandshake,
                Some(Data::NoHandshake),
                "handshake-stall",
                2,
                false,
            ),
            (
                "no-handshake-pass",
                Data::NoHandshake,
                Some(Data::Pass),
                "flaky",
                2,
                false,
            ),
            (
                "cut-cut",
                Data::Cut,
                Some(Data::Cut),
                "cut-confirmed",
                2,
                true,
            ),
        ];
        let mut output = String::new();
        for (case, first, repeated, expected, calls, cut_seen) in cases {
            let mut action = super::r2o_quic_direct_data_action(first, None);
            if action == super::R2oQuicDirectDataAction::Repeat {
                action = super::r2o_quic_direct_data_action(first, repeated);
            }
            let verdict = match action {
                super::R2oQuicDirectDataAction::Clear => "clear",
                super::R2oQuicDirectDataAction::Repeat => "repeat",
                super::R2oQuicDirectDataAction::Flaky => "flaky",
                super::R2oQuicDirectDataAction::Inconclusive => "inconclusive",
                super::R2oQuicDirectDataAction::CutConfirmed => "cut-confirmed",
                super::R2oQuicDirectDataAction::HandshakeStall => "handshake-stall",
            };
            assert_eq!(verdict, expected, "{case}");
            output.push_str(&format!(
                "case={case} verdict={verdict} direct_data_calls={calls} probes={} data_cut_seen={}\n",
                6 + calls,
                u8::from(cut_seen),
            ));
        }
        if let Ok(path) = std::env::var("R2O_QUIC_DIRECT_HTTP3_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }

    #[test]
    fn r2o_quic_doq_pool_c_differential_matches_resolver_calls() {
        fn run(name: &str, primary: std::net::SocketAddr, port: u16) -> String {
            let mut calls = 0_u32;
            let _pool = super::r2o_quic_address_pool_with_resolver(primary, port, || {
                calls += 1;
                vec![
                    "192.0.2.2:443".parse().unwrap(),
                    "[2001:db8::2]:443".parse().unwrap(),
                ]
            });
            format!("case={name} port={port} resolve_calls={calls}\n")
        }
        let mut output = String::new();
        output.push_str(&run("doq-v4", "192.0.2.10:853".parse().unwrap(), 853));
        output.push_str(&run("regular-v4", "192.0.2.10:443".parse().unwrap(), 443));
        output.push_str(&run("doq-v6", "[2001:db8::10]:853".parse().unwrap(), 853));
        if let Ok(path) = std::env::var("R2O_QUIC_DOQ_POOL_DIFF_OUTPUT") {
            std::fs::write(path, &output).unwrap();
        }
        assert!(output.contains("case=doq-v4 port=853 resolve_calls=0"));
        assert!(output.contains("case=regular-v4 port=443 resolve_calls=1"));
    }

    #[test]
    fn r2o_quic_doq_port_853_keeps_only_the_intercepted_ip_like_current_donor() {
        for primary in [
            "192.0.2.10:853".parse::<std::net::SocketAddr>().unwrap(),
            "[2001:db8::10]:853".parse().unwrap(),
        ] {
            let resolved = [
                "192.0.2.11:853".parse().unwrap(),
                "[2001:db8::11]:853".parse().unwrap(),
                primary,
            ];
            assert_eq!(
                super::r2o_quic_address_pool_for_port(primary, resolved, 853),
                vec![primary],
                "DoQ должен игнорировать резолвер и дубли: {primary}"
            );
            assert_eq!(
                super::r2o_quic_address_pool(primary, resolved),
                vec![primary],
                "production-обёртка берёт порт цели"
            );
        }

        // Не-853 и явный порт сохраняют прежний same-family пул.
        let primary: std::net::SocketAddr = "192.0.2.10:443".parse().unwrap();
        let resolved = [
            "192.0.2.11:443".parse().unwrap(),
            "192.0.2.11:8443".parse().unwrap(),
            "[2001:db8::11]:443".parse().unwrap(),
        ];
        assert_eq!(
            super::r2o_quic_address_pool_for_port(primary, resolved, 443),
            [
                "192.0.2.10:443".parse().unwrap(),
                "192.0.2.11:443".parse().unwrap()
            ]
        );
        // Явный port=853 при другом порте primary — тоже DoQ-правило.
        assert_eq!(
            super::r2o_quic_address_pool_for_port(primary, resolved, 853),
            vec![primary]
        );
    }

    #[test]
    fn r2o_quic_residual_control_and_address_pool_match_r2o() {
        let primary: std::net::SocketAddr = "192.0.2.1:443".parse().unwrap();
        let resolved = [
            "[2001:db8::1]:443".parse().unwrap(),
            "192.0.2.1:8443".parse().unwrap(),
            "192.0.2.2:8443".parse().unwrap(),
            "192.0.2.2:443".parse().unwrap(),
            "192.0.2.3:443".parse().unwrap(),
            "192.0.2.4:443".parse().unwrap(),
            "192.0.2.5:443".parse().unwrap(),
            "192.0.2.6:443".parse().unwrap(),
            "192.0.2.7:443".parse().unwrap(),
            "192.0.2.8:443".parse().unwrap(),
        ];
        let pool = super::r2o_quic_address_pool(primary, resolved);
        assert_eq!(
            pool,
            [
                "192.0.2.1:443",
                "192.0.2.2:443",
                "192.0.2.3:443",
                "192.0.2.4:443",
                "192.0.2.5:443",
                "192.0.2.6:443",
                "192.0.2.7:443",
            ]
            .map(|address| address.parse().unwrap())
        );

        let mut next = 1;
        assert_eq!(
            super::r2o_quic_next_question_address(primary, &pool, &mut next, false),
            Some(primary)
        );
        assert_eq!(next, 1, "pinned questions do not consume the address pool");
        assert_eq!(
            super::r2o_quic_next_question_address(primary, &pool, &mut next, true),
            Some("192.0.2.2:443".parse().unwrap())
        );
        assert_eq!(next, 2);
        let mut exhausted_next = 1;
        assert_eq!(
            super::r2o_quic_next_question_address(primary, &pool[..1], &mut exhausted_next, true),
            None,
            "residual questions are unasked when the donor pool has no fresh address"
        );
        assert_eq!(super::r2o_quic_residual_detected(0, 0), Some(true));
        assert_eq!(super::r2o_quic_residual_detected(2, 0), Some(false));
        assert_eq!(super::r2o_quic_residual_detected(0, 1), None);

        let mut output = String::new();
        for (pass, err, pool, expected) in [
            (3, 0, &pool[..1], "pinned"),
            (0, 0, &pool[..1], "unasked"),
            (0, 0, &pool[..], "fresh"),
            (0, 1, &pool[..], "stop"),
        ] {
            let action = match super::r2o_quic_residual_detected(pass, err) {
                None => "stop",
                Some(residual) => {
                    let mut next = 1;
                    match super::r2o_quic_next_question_address(primary, pool, &mut next, residual)
                    {
                        Some(address) if address == primary => "pinned",
                        Some(_) => "fresh",
                        None => "unasked",
                    }
                }
            };
            assert_eq!(action, expected);
            output.push_str(&format!("same_pass={pass} err={err} next={action}\n"));
        }
        if let Ok(path) = std::env::var("R2O_QUIC_RESIDUAL_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }

    #[test]
    fn r2o_quic_local_address_policy() {
        let fixture = include_str!("../tests/fixtures/quic_local_address.tsv");
        let mut output = String::new();
        for line in fixture.lines().filter(|line| !line.trim().is_empty()) {
            let (name, address, expected) = {
                let mut fields = line.split('\t');
                (
                    fields.next().unwrap(),
                    fields.next().unwrap(),
                    fields.next().unwrap().parse::<bool>().unwrap(),
                )
            };
            let address = SocketAddr::new(address.parse().unwrap(), 443);
            let actual = super::r2o_quic_address_is_local(address);
            assert_eq!(actual, expected, "{name}: {address}");
            output.push_str(&format!("{name}={}\n", u8::from(actual)));
        }
        if let Ok(path) = std::env::var("R2O_QUIC_LOCAL_ADDRESS_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }

    #[test]
    fn r2o_quic_version_negotiation_probe_wire_shape() {
        let (packet, dcid) = super::r2o_quic_build_vn_probe().unwrap();
        assert_eq!(packet.len(), 1200);
        assert_eq!(packet[0], 0xc0);
        assert_eq!(&packet[1..5], &[0x1a, 0x2a, 0x3a, 0x4a]);
        assert_eq!(packet[5], 8);
        assert_eq!(&packet[6..14], dcid.as_slice());
        assert_eq!(packet[14], 8);
        assert_eq!(packet[23], 0);
        assert!(packet[24..].iter().all(|byte| *byte == 0));
        assert!(r2o_core::quic::r2o_quic_donor_response_matches(
            1,
            &dcid,
            &[0x80, 0, 0, 0, 0, 0, 0]
        ));

        let output = format!(
            "len={}\nfirst={:02x}\nversion={}\ndcid_len={}\nscid_len={}\ntoken={}\nzero_padding={}\n",
            packet.len(),
            packet[0],
            u32::from_be_bytes(packet[1..5].try_into().unwrap()),
            packet[5],
            packet[14],
            packet[23],
            u8::from(packet[24..].iter().all(|byte| *byte == 0)),
        );
        if let Ok(path) = std::env::var("R2O_QUIC_VN_SHAPE_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }

    #[test]
    fn r2o_quic_version_negotiation_uses_donor_parallel_answers() {
        let server = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let endpoint = server.local_addr().unwrap();
        let server_thread = std::thread::spawn(move || {
            let mut first_request = Vec::new();
            let response = [0x80, 0, 0, 0, 0, 0, 0];
            let mut received = 0;
            for _ in 0..3 {
                let mut packet = [0; 1500];
                let (length, peer) = server.recv_from(&mut packet).unwrap();
                if received == 0 {
                    first_request.extend_from_slice(&packet[..length]);
                }
                received += 1;
                server.send_to(&response, peer).unwrap();
            }
            (received, first_request)
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(super::r2o_quic_ask_donor_version_negotiation(
            endpoint,
            None,
            Duration::from_secs(1),
        ));
        let (received, packet) = server_thread.join().unwrap();
        assert_eq!(received, 3);
        assert_eq!(result.pass, 3);
        assert_eq!(result.err, 0);
        assert_eq!(result.refused, 0);
        assert_eq!(result.sent, 3);
        assert!(result.marked);

        let zero_padding = packet[24..].iter().all(|byte| *byte == 0);
        let answer = usize::from(result.pass > 0);
        let verdict = if answer == 1 { "no_quic" } else { "address" };
        let output = format!(
            "received={received}\nlen={}\nfirst={:02x}\nversion={}\ndcid_len={}\nscid_len={}\ntoken={}\nzero_padding={}\nanswer={answer}\nsent={}\nverdict={verdict}\nprobes=6\ntrigger_calls=0\n",
            packet.len(),
            packet[0],
            u32::from_be_bytes(packet[1..5].try_into().unwrap()),
            packet[5],
            packet[14],
            packet[23],
            u8::from(zero_padding),
            result.sent,
        );
        if let Ok(path) = std::env::var("R2O_QUIC_VN_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }

    #[test]
    fn r2o_quic_donor_parallel_control() {
        let server = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let endpoint = server.local_addr().unwrap();
        let server_thread = std::thread::spawn(move || {
            let mut source_ports = Vec::new();
            let mut peers = Vec::new();
            let response = [0x80, 0, 0, 0, 0, 0, 0];
            for _ in 0..3 {
                let mut request = [0; 2048];
                let (length, peer) = server.recv_from(&mut request).unwrap();
                assert!(length > 0);
                source_ports.push(peer.port());
                peers.push(peer);
            }
            for peer in peers {
                server.send_to(&response, peer).unwrap();
            }
            source_ports
        });
        let snapshots = r2o_quic_neutral_control_snapshots().unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(r2o_quic_ask_donor_parallel(
            endpoint,
            &snapshots,
            None,
            Duration::from_secs(1),
        ));
        let source_ports = server_thread.join().unwrap();
        let unique_ports = source_ports
            .iter()
            .copied()
            .collect::<std::collections::HashSet<_>>();
        assert_eq!(result.pass, 3);
        assert_eq!(result.err, 0);
        assert_eq!(result.sent, 3);
        assert!(result.marked);
        assert_eq!(unique_ports.len(), 3);
        if let Ok(path) = std::env::var("R2O_QUIC_DONOR_PARALLEL_DIFF_OUTPUT") {
            std::fs::write(
                path,
                format!(
                    "pass={}\nerr={}\nsent={}\nmarked={}\nunique_ports={}\n",
                    result.pass,
                    result.err,
                    result.sent,
                    u8::from(result.marked),
                    u8::from(unique_ports.len() == 3),
                ),
            )
            .unwrap();
        }
    }

    #[test]
    fn r2o_quic_profile_clienthello_donor_shape() {
        let packed = super::r2o_quic_profile_snapshot(Some("disk.rzd.ru")).unwrap();
        let snapshot = r2o_core::quic_snapshot::r2o_quic_snapshot_parse(&packed).unwrap();
        let mut client_hello =
            r2o_core::quic::r2o_quic_initial_client_hello_from_datagrams(snapshot.datagrams())
                .unwrap();
        assert_eq!(client_hello.len(), 271);
        client_hello[6..38].fill(0);
        client_hello[138..146].fill(0);
        client_hello[239..271].fill(0);
        let mut output = client_hello
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        output.push('\n');
        if let Ok(path) = std::env::var("R2O_QUIC_PROFILE_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }

    #[test]
    fn quic_profile_longer_matches_c() {
        let Some(path) = std::env::var_os("R2O_QUIC_PROFILE_OUTPUT") else {
            return;
        };
        let mut output = String::new();
        let mut run = |label: &str, snapshot: Option<Vec<u8>>| {
            let Some(snapshot) = snapshot else {
                output.push_str(&format!("{label},-1\n"));
                return;
            };
            let parsed = r2o_core::quic_snapshot::r2o_quic_snapshot_parse(&snapshot).unwrap();
            assert_eq!(parsed.datagrams().len(), 1);
            let datagram = parsed.datagrams()[0];
            let client_hello =
                r2o_core::quic::r2o_quic_initial_client_hello_from_datagrams(&[datagram]);
            let name = r2o_core::quic::r2o_quic_initial_sni_result_from_datagrams(&[datagram])
                .ok()
                .flatten()
                .and_then(|name| String::from_utf8(name).ok())
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| "-".to_owned());
            output.push_str(&format!(
                "{label},0,{},{name},{},{},{}\n",
                datagram.len(),
                u8::from(client_hello.is_some()),
                client_hello.as_ref().map_or(0, Vec::len),
                u8::from(r2o_core::quic::r2o_quic_hello_incomplete(datagram))
            ));
        };
        run(
            "profile-1200",
            super::r2o_quic_profile_snapshot(Some("target.example")),
        );
        run(
            "profile-1300",
            super::r2o_quic_profile_snapshot_longer(Some("target.example")),
        );
        run(
            "profile-ip",
            super::r2o_quic_profile_snapshot(Some("203.0.113.7")),
        );
        run("profile-empty", super::r2o_quic_profile_snapshot(Some("")));
        std::fs::write(path, &output).unwrap();
        print!("{output}");
    }

    #[test]
    fn prepare_fresh_src_port_binds_requested_port() {
        let endpoint: std::net::SocketAddr = "127.0.0.1:443".parse().unwrap();
        let snapshot = super::r2o_quic_profile_snapshot(Some("srcport.example")).unwrap();
        let temporary = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = temporary.local_addr().unwrap().port();
        drop(temporary);
        let (probe, _) =
            super::QuicReplayProbe::prepare_fresh_src_port(endpoint, &snapshot, None, port)
                .unwrap();
        assert_eq!(probe.local_endpoint().port(), port);
    }

    #[test]
    fn quic_ask_srcport_uses_port_minus_one() {
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(std::time::Duration::from_millis(200)))
            .unwrap();
        let endpoint = receiver.local_addr().unwrap();
        let snapshot = super::r2o_quic_profile_snapshot(Some("srcport-ask.example")).unwrap();
        let _ = super::r2o_quic_ask_srcport(
            endpoint,
            &snapshot,
            None,
            std::time::Duration::from_millis(30),
        );
        let mut buffer = [0_u8; 2048];
        let (_, peer) = receiver.recv_from(&mut buffer).unwrap();
        assert_eq!(peer.port(), endpoint.port() - 1);
    }

    #[test]
    fn quic_prepare_target_matches_c() {
        let Some(output_path) = std::env::var_os("R2O_QUIC_PREPARE_DIFF_OUTPUT") else {
            return;
        };
        let sample_hex =
            std::fs::read_to_string(std::env::var("R2O_QUIC_PREPARE_SAMPLE").expect("sample path"))
                .unwrap();
        let sample: Vec<u8> = (0..sample_hex.trim().len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&sample_hex.trim()[index..index + 2], 16).unwrap())
            .collect();
        let mut output = String::new();
        let mut run = |label: &str, sample: Option<&[u8]>, sni: &str, print_hello: bool| {
            match super::r2o_quic_prepare_target(sample, Some(sni)) {
                None => output.push_str(&format!("{label},-1,0,-\n")),
                Some((packed, used)) => {
                    let parsed = r2o_core::quic_snapshot::r2o_quic_snapshot_parse(&packed).unwrap();
                    assert_eq!(parsed.datagrams().len(), 1);
                    let datagram = parsed.datagrams()[0];
                    let client_hello =
                        r2o_core::quic::r2o_quic_initial_client_hello_from_datagrams(&[datagram])
                            .unwrap();
                    let name =
                        r2o_core::quic::r2o_quic_initial_sni_result_from_datagrams(&[datagram])
                            .unwrap()
                            .and_then(|name| String::from_utf8(name).ok())
                            .unwrap_or_else(|| "-".to_owned());
                    output.push_str(&format!(
                        "{label},0,{},{name},{},{}\n",
                        u8::from(used),
                        client_hello.len(),
                        if print_hello {
                            client_hello
                                .iter()
                                .map(|byte| format!("{byte:02x}"))
                                .collect::<String>()
                        } else {
                            "-".to_owned()
                        }
                    ));
                }
            }
        };

        run("sample-name", Some(&sample), "target.example", true);
        run("sample-same", Some(&sample), "example.com", true);
        run("sample-ip", Some(&sample), "203.0.113.7", true);
        let qsn = [b'Q', b'S', b'N', 1];
        run("qsn", Some(&qsn), "target.example", false);
        run("truncated", Some(&sample[..100]), "target.example", false);
        run("garbage", Some(&[0xaa; 20]), "target.example", false);
        run("null", None, "target.example", false);
        run("empty-sni", Some(&sample), "", false);

        std::fs::write(output_path, &output).unwrap();
        print!("{output}");
    }

    #[test]
    fn r2o_quic_ttl_кандидат_добавляется_только_после_подтверждённого_зависания() {
        let no_handshake = crate::r2o_quic_http3::R2oQuicHttp3Result {
            r2o_quic_stalled: true,
            ..Default::default()
        };
        let handshake_without_stall = crate::r2o_quic_http3::R2oQuicHttp3Result {
            handshake_confirmed: true,
            ..Default::default()
        };
        assert_eq!(
            r2o_quic_discovery_candidates(Some(&no_handshake), true).len(),
            3
        );
        assert_eq!(r2o_quic_discovery_candidates(None, true).len(), 3);
        assert_eq!(
            r2o_quic_discovery_candidates(Some(&handshake_without_stall), true).len(),
            3
        );

        let stalled = crate::r2o_quic_http3::R2oQuicHttp3Result {
            handshake_confirmed: true,
            r2o_quic_stalled: true,
            ..Default::default()
        };
        let candidates = r2o_quic_discovery_candidates(Some(&stalled), true);
        assert_eq!(candidates.len(), 4);
        assert_eq!(candidates[0].kind, R2oQuicCandidateKind::TtlStrategy);
        assert_eq!(candidates[1].kind, R2oQuicCandidateKind::Clearance);
        assert_eq!(candidates[2].kind, R2oQuicCandidateKind::SplitCrypto);
        assert_eq!(candidates[3].kind, R2oQuicCandidateKind::UdpLength);

        let no_split = r2o_quic_discovery_candidates(Some(&stalled), false);
        assert_eq!(no_split.len(), 3);
        assert_eq!(no_split[1].kind, R2oQuicCandidateKind::Clearance);
        assert_eq!(no_split[2].kind, R2oQuicCandidateKind::UdpLength);

        let plan_text = format!(
            "r2o-plan 1 10\nproto udp quic\n{}",
            candidates[0].directives
        );
        let plan =
            r2o_core::plan::Plan::parse(&crate::plan_text::compile_text(&plan_text).unwrap())
                .unwrap();
        assert!(plan.r2o_is_quic_ttl_probe());
    }

    #[test]
    fn r2o_quic_резервная_лестница_повторяет_порядок_донора() {
        let candidates = r2o_quic_original_fallback_candidates(false, false, false);
        let kinds = candidates
            .iter()
            .map(|candidate| candidate.kind)
            .collect::<Vec<_>>();
        assert_eq!(
            kinds,
            [
                R2oQuicCandidateKind::OriginalSingle(0),
                R2oQuicCandidateKind::OriginalSingle(1),
                R2oQuicCandidateKind::OriginalSingle(2),
                R2oQuicCandidateKind::OriginalSingle(3),
                R2oQuicCandidateKind::OriginalSingle(4),
                R2oQuicCandidateKind::OriginalRepeats { blob: 0, copies: 6 },
                R2oQuicCandidateKind::OriginalRepeats {
                    blob: 0,
                    copies: 11
                },
                R2oQuicCandidateKind::OriginalRepeats { blob: 3, copies: 6 },
                R2oQuicCandidateKind::OriginalRepeats {
                    blob: 3,
                    copies: 11
                },
                R2oQuicCandidateKind::OriginalTtl(3),
                R2oQuicCandidateKind::OriginalTtl(5),
                R2oQuicCandidateKind::OriginalTtl(8),
                R2oQuicCandidateKind::OriginalTtl(12),
                R2oQuicCandidateKind::FragmentControl,
                R2oQuicCandidateKind::FragmentShape(1),
                R2oQuicCandidateKind::FragmentShape(2),
                R2oQuicCandidateKind::FragmentShape(3),
                R2oQuicCandidateKind::FragmentShape(4),
            ]
        );

        let filtered = r2o_quic_original_fallback_candidates(true, true, true);
        assert!(!filtered.iter().any(|candidate| matches!(
            candidate.kind,
            R2oQuicCandidateKind::OriginalSingle(4)
                | R2oQuicCandidateKind::OriginalTtl(3)
                | R2oQuicCandidateKind::FragmentControl
                | R2oQuicCandidateKind::FragmentShape(_)
        )));

        for (candidate, expected) in [
            (&candidates[5], (0, 6)),
            (&candidates[6], (0, 11)),
            (&candidates[7], (3, 6)),
            (&candidates[8], (3, 11)),
        ] {
            let plan_text = format!("r2o-plan 1 10\nproto udp quic\n{}", candidate.directives);
            let plan =
                r2o_core::plan::Plan::parse(&crate::plan_text::compile_text(&plan_text).unwrap())
                    .unwrap();
            assert_eq!(plan.fakes[0].repeats, expected.1);
            assert_eq!(
                plan.payloads[0].bytes.len(),
                if expected.0 == 0 { 1200 } else { 620 }
            );
        }

        let adaptive = super::r2o_quic_adaptive_split_candidate();
        assert_eq!(adaptive.kind, R2oQuicCandidateKind::AdaptiveSplit);
        let plan_text = format!("r2o-plan 1 10\nproto udp quic\n{}", adaptive.directives);
        let plan =
            r2o_core::plan::Plan::parse(&crate::plan_text::compile_text(&plan_text).unwrap())
                .unwrap();
        assert_eq!(plan.qsplit, 1);
        assert_eq!(plan.fakes[0].repeats, 11);
        assert_eq!(plan.payloads[0].bytes.len(), 620);
    }

    #[test]
    fn r2o_quic_адаптивный_разрез_запускается_только_по_контрасту_донора() {
        use R2oQuicDataVerdict::{Cut, NoHandshake, NotRun, Pass};

        assert!(r2o_quic_adaptive_split_eligible(
            R2oQuicFilterDecision::No,
            true,
            1,
            3,
            None,
        ));
        assert!(r2o_quic_adaptive_split_eligible(
            R2oQuicFilterDecision::No,
            true,
            3,
            3,
            Some(Cut),
        ));
        assert!(r2o_quic_adaptive_split_eligible(
            R2oQuicFilterDecision::No,
            true,
            3,
            3,
            Some(NoHandshake),
        ));
        for (split, applicable, answered, measured, verdict) in [
            (R2oQuicFilterDecision::Unknown, true, 1, 3, None),
            (R2oQuicFilterDecision::Pass, true, 1, 3, None),
            (R2oQuicFilterDecision::No, false, 1, 3, None),
            (R2oQuicFilterDecision::No, true, 0, 3, Some(Cut)),
            (R2oQuicFilterDecision::No, true, 3, 3, Some(Pass)),
            (R2oQuicFilterDecision::No, true, 2, 1, Some(NotRun)),
        ] {
            assert!(!r2o_quic_adaptive_split_eligible(
                split, applicable, answered, measured, verdict,
            ));
        }
    }

    #[test]
    fn r2o_quic_контроль_фрагментов_требует_фильтр_и_applied() {
        assert!(r2o_quic_fragment_control_succeeded(
            R2oQuicFilterDecision::Pass,
            true
        ));
        assert!(!r2o_quic_fragment_control_succeeded(
            R2oQuicFilterDecision::Pass,
            false
        ));
        for decision in [
            R2oQuicFilterDecision::No,
            R2oQuicFilterDecision::Retry,
            R2oQuicFilterDecision::Unknown,
        ] {
            assert!(!r2o_quic_fragment_control_succeeded(decision, true));
        }
    }

    #[test]
    fn r2o_quic_профиль_собирает_проверяемый_clienthello_с_sni_и_без_него() {
        for server_name in [Some("quic.example"), None] {
            let packed = super::r2o_quic_profile_snapshot(server_name).unwrap();
            let snapshot = r2o_core::quic_snapshot::r2o_quic_snapshot_parse(&packed).unwrap();
            let datagrams = snapshot.datagrams();
            assert_eq!(datagrams.len(), 1);
            assert_eq!(datagrams[0].len(), 1200);
            assert!(r2o_core::quic::is_authenticated_initial(datagrams[0]));
            assert_eq!(
                r2o_core::quic::r2o_quic_initial_sni_result_from_datagrams(datagrams).unwrap(),
                server_name.map(|name| name.as_bytes().to_vec())
            );

            let client_hello =
                r2o_core::quic::r2o_quic_initial_client_hello_from_datagrams(datagrams).unwrap();
            let scid_length_offset = 6 + usize::from(datagrams[0][5]);
            let scid_length = usize::from(datagrams[0][scid_length_offset]);
            let scid_start = scid_length_offset + 1;
            let scid = &datagrams[0][scid_start..scid_start + scid_length];
            assert!(client_hello.windows(56).any(|extension| {
                extension[..4] == [0, 0x39, 0, 52]
                    && extension[4..46]
                        == [
                            0x01, 0x04, 0x80, 0x00, 0x75, 0x30, 0x03, 0x02, 0x45, 0xc0, 0x04, 0x04,
                            0x80, 0x10, 0x00, 0x00, 0x05, 0x04, 0x80, 0x04, 0x00, 0x00, 0x06, 0x04,
                            0x80, 0x04, 0x00, 0x00, 0x07, 0x04, 0x80, 0x04, 0x00, 0x00, 0x08, 0x02,
                            0x40, 0x64, 0x09, 0x02, 0x40, 0x64,
                        ]
                    && extension[46..48] == [0x0f, 0x08]
                    && &extension[48..] == scid
            }));
            let mut record = vec![22, 3, 1];
            record.extend_from_slice(&(client_hello.len() as u16).to_be_bytes());
            record.extend_from_slice(&client_hello);
            let (remaining, messages) = tls_parser::parse_tls_plaintext(&record).unwrap();
            assert!(remaining.is_empty());
            assert!(matches!(
                messages.msg.as_slice(),
                [tls_parser::TlsMessage::Handshake(
                    tls_parser::TlsMessageHandshake::ClientHello(_)
                )]
            ));
        }
    }

    #[test]
    fn r2o_quic_решение_повтора_сохраняет_нет_неполный_ответ_и_unknown() {
        assert_eq!(
            r2o_quic_filter_round_decision(3, 3, 0, 3),
            R2oQuicFilterDecision::Pass
        );
        assert_eq!(
            r2o_quic_filter_round_decision(0, 3, 0, 3),
            R2oQuicFilterDecision::No
        );
        assert_eq!(
            r2o_quic_filter_round_decision(2, 3, 0, 3),
            R2oQuicFilterDecision::Retry
        );
        assert_eq!(
            r2o_quic_filter_round_decision(2, 3, 1, 3),
            R2oQuicFilterDecision::Unknown
        );
        assert_eq!(
            r2o_quic_filter_round_decision(2, 2, 0, 3),
            R2oQuicFilterDecision::Retry
        );
        assert_eq!(
            r2o_quic_filter_round_decision(2, 2, 1, 3),
            R2oQuicFilterDecision::Unknown
        );
    }

    #[test]
    fn r2o_quic_повторяет_этап_данных_только_при_not_run() {
        assert_eq!(
            r2o_quic_strategy_attempt_decision(
                R2oQuicFilterDecision::Pass,
                Some(R2oQuicDataVerdict::NotRun),
                0,
            ),
            R2oQuicFilterDecision::Retry
        );
        assert_eq!(
            r2o_quic_strategy_attempt_decision(
                R2oQuicFilterDecision::Pass,
                Some(R2oQuicDataVerdict::NotRun),
                1,
            ),
            R2oQuicFilterDecision::Unknown
        );
        assert_eq!(
            r2o_quic_strategy_attempt_decision(
                R2oQuicFilterDecision::Pass,
                Some(R2oQuicDataVerdict::Pass),
                1,
            ),
            R2oQuicFilterDecision::Pass
        );
        assert_eq!(
            r2o_quic_strategy_attempt_decision(
                R2oQuicFilterDecision::Pass,
                Some(R2oQuicDataVerdict::NoHandshake),
                0,
            ),
            R2oQuicFilterDecision::No
        );
        assert_eq!(
            r2o_quic_strategy_attempt_decision(R2oQuicFilterDecision::No, None, 0,),
            R2oQuicFilterDecision::No
        );
    }

    #[test]
    fn r2o_quic_ноль_ответов_после_трёх_проб_даёт_нет() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let endpoint = server.local_addr().unwrap();
        let receiver = std::thread::spawn(move || {
            let mut received = Vec::new();
            for _ in 0..3 {
                let mut packet = [0; 1500];
                let (length, peer) = server.recv_from(&mut packet).expect("приём QUIC-пробы");
                let (_, dcid) =
                    r2o_core::quic::r2o_quic_initial_flight_id(&packet[..length]).unwrap();
                received.push((dcid, peer));
            }
            received
        });
        let initial = include_bytes!("../../r2o-core/tests/fixtures/quic_v1_initial.bin");
        let snapshot = r2o_core::quic_snapshot::r2o_quic_snapshot_pack(&[&initial[..]]).unwrap();
        let mut probe = QuicReplayProbe::prepare(endpoint, &snapshot, None).unwrap();

        assert_eq!(
            probe.r2o_quic_probe_filter(Duration::from_millis(20), 0),
            super::R2oQuicFilterResult {
                decision: R2oQuicFilterDecision::No,
                answered: 0,
                measured: 3,
                sent: 3,
            }
        );
        let received = receiver.join().unwrap();
        assert_eq!(received.len(), 3);
        assert_ne!(received[0].0, received[1].0);
        assert_ne!(received[1].0, received[2].0);
        assert_eq!(received[0].1, received[2].1);
        assert_eq!(
            probe.try_clone_socket().unwrap().read_timeout().unwrap(),
            None
        );
    }

    #[test]
    fn server_ttl_records_only_first_measured_authenticated_response() {
        let mut result = super::QuicReplayResult::default();
        super::r2o_quic_record_server_ttl(&mut result, None);
        assert_eq!(result.server_ttl_in, 0, "нет cmsg — не измерено");
        super::r2o_quic_record_server_ttl(&mut result, Some(0));
        assert_eq!(result.server_ttl_in, 0, "ноль — не измерено");
        super::r2o_quic_record_server_ttl(&mut result, Some(64));
        assert_eq!(result.server_ttl_in, 64);
        super::r2o_quic_record_server_ttl(&mut result, Some(32));
        assert_eq!(
            result.server_ttl_in, 64,
            "TTL первого ответа не перезаписывается"
        );
    }

    #[test]
    fn quic_replay_probe_records_ttl_of_accepted_retry() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let endpoint = server.local_addr().unwrap();
        let server_thread = std::thread::spawn(move || {
            let mut packet = [0_u8; 2048];
            let (length, peer) = server.recv_from(&mut packet).unwrap();
            let (version, original_dcid) =
                r2o_core::quic::r2o_quic_initial_flight_id(&packet[..length]).unwrap();
            // SCID клиента — это DCID ответа; Retry обязан быть привязан к нему.
            let dcid_len = usize::from(packet[5]);
            let scid_len_offset = 6 + dcid_len;
            let scid_len = usize::from(packet[scid_len_offset]);
            let scid = packet[scid_len_offset + 1..scid_len_offset + 1 + scid_len].to_vec();
            let retry = r2o_core::quic::build_retry(
                version,
                &original_dcid,
                &scid,
                b"r2o-srv",
                b"token",
                1500,
            )
            .unwrap();
            server.send_to(&retry, peer).unwrap();
        });

        let initial = include_bytes!("../../r2o-core/tests/fixtures/quic_v1_initial.bin");
        let snapshot = r2o_core::quic_snapshot::r2o_quic_snapshot_pack(&[&initial[..]]).unwrap();
        let mut probe = QuicReplayProbe::prepare(endpoint, &snapshot, None).unwrap();
        let result = probe.run(Duration::from_secs(1)).unwrap();
        server_thread.join().unwrap();

        assert!(
            result.handshake_confirmed,
            "подлинный Retry обязан подтвердить обмен"
        );
        assert!(
            result.server_ttl_in > 0,
            "TTL подтверждённого ответа обязан быть измерен"
        );
    }

    #[test]
    fn рукопожатие_и_applied_без_http3_ответа_не_подтверждают_обход() {
        assert!(!r2o_quic_data_proof_confirmed(
            true,
            true,
            r2o_core::quic::R2oQuicDataVerdict::NotRun,
        ));
        assert!(r2o_quic_data_proof_confirmed(
            true,
            true,
            r2o_core::quic::R2oQuicDataVerdict::Pass,
        ));
        assert!(!r2o_quic_data_proof_confirmed(
            false,
            true,
            r2o_core::quic::R2oQuicDataVerdict::Pass,
        ));
    }

    #[test]
    fn quic_application_verdict_requires_identity_expected_status_and_redirect() {
        use crate::r2o_quic_http3::R2oQuicHttp3Result;
        use r2o_core::quic::R2oQuicDataVerdict::{IdentityMismatch, NotRun, Pass, ServerRefused};
        let base = R2oQuicHttp3Result {
            handshake_confirmed: true,
            peer_name: 1,
            status: 200,
            complete: true,
            ..Default::default()
        };
        assert_eq!(r2o_quic_trial_data_verdict(&base), Pass);
        let mut wrong_name = base.clone();
        wrong_name.peer_name = 0;
        assert_eq!(r2o_quic_trial_data_verdict(&wrong_name), IdentityMismatch);
        let mut unknown_name = base.clone();
        unknown_name.peer_name = -1;
        assert_eq!(r2o_quic_trial_data_verdict(&unknown_name), NotRun);
        for status in [201, 204, 205, 299, 304, 403, 404, 429, 451, 503] {
            let mut result = base.clone();
            result.status = status;
            result.redirect_ok = status == 304;
            assert_eq!(
                r2o_quic_trial_data_verdict(&result),
                ServerRefused,
                "HTTP {status}"
            );
        }
        let mut challenge = base.clone();
        challenge.challenge = true;
        assert_eq!(r2o_quic_trial_data_verdict(&challenge), ServerRefused);
        let mut partial_content = base.clone();
        partial_content.status = 206;
        assert_eq!(
            r2o_quic_trial_data_verdict(&partial_content),
            ServerRefused,
            "206 без проверенного Content-Range"
        );
        partial_content.partial_content_ok = true;
        assert_eq!(r2o_quic_trial_data_verdict(&partial_content), Pass);
        let mut redirect = base.clone();
        redirect.status = 302;
        assert_eq!(r2o_quic_trial_data_verdict(&redirect), ServerRefused);
        redirect.redirect_ok = true;
        assert_eq!(r2o_quic_trial_data_verdict(&redirect), Pass);
        for address in ["192.0.2.10:443", "[2001:db8::10]:443"] {
            let mut address_target = base.clone();
            address_target.address_target = true;
            address_target.peer_name = -1;
            assert_eq!(
                r2o_quic_trial_data_verdict(&address_target),
                Pass,
                "address target {address}"
            );
            address_target.peer_name = 0;
            assert_eq!(
                r2o_quic_trial_data_verdict(&address_target),
                IdentityMismatch,
                "wrong observed name for {address}"
            );
        }
        let ordinary = "198.51.100.10:443".parse().unwrap();
        let other = "198.51.100.11:443".parse().unwrap();
        let other_port = "198.51.100.10:8443".parse().unwrap();
        assert!(r2o_quic_proof_scope_matches(
            ordinary, ordinary, [7; 16], 3, [7; 16], 3,
        ));
        assert!(!r2o_quic_proof_scope_matches(
            other, ordinary, [7; 16], 3, [7; 16], 3,
        ));
        assert!(!r2o_quic_proof_scope_matches(
            ordinary, other_port, [7; 16], 3, [7; 16], 3,
        ));
        assert!(!r2o_quic_proof_scope_matches(
            ordinary, ordinary, [7; 16], 3, [8; 16], 3,
        ));
        assert!(!r2o_quic_proof_scope_matches(
            ordinary, ordinary, [7; 16], 3, [7; 16], 4,
        ));
        // Маршрут до и после измерения должен совпадать.
        assert!(r2o_quic_route_stable([7; 16], 3, [7; 16], 3));
        assert!(!r2o_quic_route_stable([7; 16], 3, [8; 16], 3));
        assert!(!r2o_quic_route_stable([7; 16], 3, [7; 16], 4));
        // Два неизвестных маршрута не подтверждают стабильность.
        assert!(!r2o_quic_route_stable([0; 16], 0, [0; 16], 0));
        assert!(!r2o_quic_route_stable([0; 16], 3, [0; 16], 3));
        assert!(!r2o_quic_route_stable([7; 16], 0, [7; 16], 0));
        assert_eq!(
            r2o_quic_route_verdict([0; 16], 0, [0; 16], 0),
            R2oQuicRouteVerdict::Unknown
        );
        assert_eq!(
            r2o_quic_route_verdict([7; 16], 3, [7; 16], 3),
            R2oQuicRouteVerdict::Stable
        );
        assert_eq!(
            r2o_quic_route_verdict([7; 16], 3, [8; 16], 3),
            R2oQuicRouteVerdict::Changed
        );
        assert!(!r2o_quic_proof_scope_matches(
            ordinary, ordinary, [0; 16], 0, [0; 16], 0,
        ));
        assert!(!r2o_quic_proof_scope_matches(
            ordinary, ordinary, [7; 16], 0, [7; 16], 0,
        ));
    }

    #[test]
    fn повторный_замер_не_проходит_только_по_порогу_32_киби() {
        let result = crate::r2o_quic_http3::R2oQuicHttp3Result {
            handshake_confirmed: true,
            peer_name: 1,
            status: 200,
            body_bytes: 32_768,
            budget_required: true,
            budget_passed: false,
            ..crate::r2o_quic_http3::R2oQuicHttp3Result::default()
        };

        assert_eq!(
            r2o_quic_trial_data_verdict(&result),
            R2oQuicDataVerdict::NotRun
        );
    }

    #[test]
    fn короткий_контроль_требует_полный_ответ_как_r2o() {
        let incomplete = crate::r2o_quic_http3::R2oQuicHttp3Result {
            handshake_confirmed: true,
            peer_name: 1,
            status: 200,
            app_bytes: 32_768,
            current_app_bytes: 32_768,
            ..Default::default()
        };
        assert_eq!(
            r2o_quic_short_control_data_verdict(&incomplete),
            R2oQuicDataVerdict::NotRun
        );

        let complete = crate::r2o_quic_http3::R2oQuicHttp3Result {
            complete: true,
            ..incomplete
        };
        assert_eq!(
            r2o_quic_short_control_data_verdict(&complete),
            R2oQuicDataVerdict::Pass
        );
    }

    #[test]
    fn незавершённый_http3_порог_использует_байты_потока_как_r2o() {
        let result = crate::r2o_quic_http3::R2oQuicHttp3Result {
            handshake_confirmed: true,
            peer_name: 1,
            status: 200,
            app_bytes: 32 * 1024,
            current_app_bytes: 32 * 1024,
            budget_required: false,
            ..Default::default()
        };

        assert_eq!(
            r2o_quic_trial_data_verdict(&result),
            R2oQuicDataVerdict::Pass
        );
        if let Ok(path) = std::env::var("R2O_QUIC_HTTP3_STREAM_BYTES_DIFF_OUTPUT") {
            std::fs::write(path, "stream-bytes=Pass\n").unwrap();
        }
    }

    #[test]
    fn каждый_повтор_использует_новый_dcid_на_том_же_udp_сокете() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let endpoint = server.local_addr().unwrap();
        let receiver = std::thread::spawn(move || {
            let mut received = Vec::new();
            for _ in 0..2 {
                let mut packet = [0; 1500];
                let (length, peer) = server.recv_from(&mut packet).unwrap();
                let (_, dcid) =
                    r2o_core::quic::r2o_quic_initial_flight_id(&packet[..length]).unwrap();
                received.push((dcid, peer));
            }
            received
        });

        let initial = include_bytes!("../../r2o-core/tests/fixtures/quic_v1_initial.bin");
        let snapshot = r2o_core::quic_snapshot::r2o_quic_snapshot_pack(&[&initial[..]]).unwrap();
        let mut probe = QuicReplayProbe::prepare(endpoint, &snapshot, None).unwrap();
        let local = probe.local_endpoint();

        assert!(
            !probe
                .run(Duration::from_millis(20))
                .unwrap()
                .handshake_confirmed
        );
        assert!(
            !probe
                .run(Duration::from_millis(20))
                .unwrap()
                .handshake_confirmed
        );

        let received = receiver.join().unwrap();
        assert_eq!(received.len(), 2);
        assert_ne!(received[0].0, received[1].0);
        assert_eq!(received[0].1, local);
        assert_eq!(received[1].1, local);
        assert_eq!(probe.local_endpoint(), local);
    }

    #[test]
    fn qp_addr_parse_matches_c() {
        let (family, bytes) = super::r2o_qp_addr_parse("192.0.2.1").unwrap();
        assert_eq!(family, 4);
        assert_eq!(&bytes[..4], &[192, 0, 2, 1]);
        assert_eq!(bytes[4..], [0; 12]);
        let (family, bytes) = super::r2o_qp_addr_parse("2001:db8::1").unwrap();
        assert_eq!(family, 6);
        assert_eq!(
            bytes,
            "2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
        );
        // C запрещает `%`, не-IP и пустую строку.
        assert_eq!(super::r2o_qp_addr_parse("fe80::1%eth0"), None);
        assert_eq!(super::r2o_qp_addr_parse("not-an-ip"), None);
        assert_eq!(super::r2o_qp_addr_parse(""), None);
    }

    #[test]
    fn quic_plan_text_from_state_matches_c_oracle() {
        use super::{
            R2oQuicArm, R2oQuicArmKind, R2oQuicCandidateKind, R2oQuicPlanProps, R2oQuicPlanState,
            r2o_quic_arm_plan, r2o_quic_compose_plan, r2o_quic_plan_text_from_state,
        };

        fn emit(name: &str, state: R2oQuicPlanState<'_>, output: &mut String) {
            match r2o_quic_plan_text_from_state(&state) {
                Ok(text) => {
                    output.push_str(&format!("plan|{name}|0\n"));
                    output.push_str(&text);
                }
                Err(_) => output.push_str(&format!("plan|{name}|-1\n")),
            }
        }

        fn emit_arm(name: &str, arm: &R2oQuicArm<'_>, blob: &[u8], output: &mut String) {
            match r2o_quic_arm_plan(arm, blob) {
                Ok(text) => {
                    output.push_str(&format!("plan|{name}|0\n"));
                    output.push_str(&text);
                }
                Err(_) => output.push_str(&format!("plan|{name}|-1\n")),
            }
        }

        fn emit_compose(
            name: &str,
            arm: Option<&R2oQuicArm<'_>>,
            props: &R2oQuicPlanProps,
            output: &mut String,
        ) {
            match r2o_quic_compose_plan(arm, props) {
                Ok(text) => {
                    output.push_str(&format!("plan|{name}|0\n"));
                    output.push_str(&text);
                }
                Err(_) => output.push_str(&format!("plan|{name}|-1\n")),
            }
        }

        fn arm<'a>(kind: R2oQuicArmKind, bytes: &'a [u8], copies: i32) -> R2oQuicArm<'a> {
            R2oQuicArm {
                kind,
                bytes,
                original: true,
                frag_kind: 0,
                ttl: 0,
                copies,
                udplen: 0,
                frag_survives: false,
            }
        }
        let payload = "payload 1 aabbccdd\n";
        let mut output = String::new();
        emit(
            "split",
            R2oQuicPlanState {
                kind: Some(R2oQuicCandidateKind::SplitCrypto),
                directives: "",
                plan_id: None,
                udplen: 0,
                junk: false,
                non_original: false,
                frag_survives: true,
            },
            &mut output,
        );
        output.push_str("plan|split-wrapper|0\n");
        output.push_str(&super::r2o_quic_split_plan_text());
        let split_blob_directives = "payload 1 aabbccdd\nquicsplit 1\npoison 1\nfake payload=1 poison=1 repeats=2 gap_us=0 place=before\n";
        emit(
            "split-blob",
            R2oQuicPlanState {
                kind: Some(R2oQuicCandidateKind::SplitCrypto),
                directives: &split_blob_directives,
                plan_id: None,
                udplen: 0,
                junk: false,
                non_original: false,
                frag_survives: true,
            },
            &mut output,
        );
        emit(
            "split-blob-udplen",
            R2oQuicPlanState {
                kind: Some(R2oQuicCandidateKind::SplitCrypto),
                directives: &split_blob_directives,
                plan_id: None,
                udplen: 100,
                junk: false,
                non_original: false,
                frag_survives: true,
            },
            &mut output,
        );
        for copies in [2_u8, 3_u8] {
            let directives = format!(
                "{payload}poison 1\nfake payload=1 poison=1 repeats={copies} gap_us=0 place=before\n"
            );
            emit(
                &format!("copies{copies}"),
                R2oQuicPlanState {
                    kind: Some(R2oQuicCandidateKind::OriginalRepeats { blob: 0, copies }),
                    directives: &directives,
                    plan_id: None,
                    udplen: 0,
                    junk: false,
                    non_original: false,
                    frag_survives: true,
                },
                &mut output,
            );
        }
        let ttl_directives = format!(
            "{payload}poison 1 ttl=3\nfake payload=1 poison=1 repeats=2 gap_us=0 place=before\n"
        );
        emit(
            "ttl3",
            R2oQuicPlanState {
                kind: Some(R2oQuicCandidateKind::OriginalTtl(3)),
                directives: &ttl_directives,
                plan_id: None,
                udplen: 0,
                junk: false,
                non_original: false,
                frag_survives: true,
            },
            &mut output,
        );
        emit(
            "frag2",
            R2oQuicPlanState {
                kind: Some(R2oQuicCandidateKind::FragmentShape(2)),
                directives: "",
                plan_id: None,
                udplen: 0,
                junk: false,
                non_original: false,
                frag_survives: true,
            },
            &mut output,
        );
        emit(
            "frag2-udplen",
            R2oQuicPlanState {
                kind: Some(R2oQuicCandidateKind::FragmentShape(2)),
                directives: "",
                plan_id: None,
                udplen: 100,
                junk: false,
                non_original: false,
                frag_survives: true,
            },
            &mut output,
        );
        emit(
            "junk",
            R2oQuicPlanState {
                kind: None,
                directives: "",
                plan_id: None,
                udplen: 0,
                junk: true,
                non_original: false,
                frag_survives: true,
            },
            &mut output,
        );
        emit(
            "udplen",
            R2oQuicPlanState {
                kind: Some(R2oQuicCandidateKind::UdpLength),
                directives: "",
                plan_id: None,
                udplen: 100,
                junk: false,
                non_original: false,
                frag_survives: true,
            },
            &mut output,
        );
        let non_original =
            format!("{payload}poison 1\nfake payload=1 poison=1 repeats=1 gap_us=0 place=before\n");
        emit(
            "non-original",
            R2oQuicPlanState {
                kind: Some(R2oQuicCandidateKind::OriginalRepeats { blob: 0, copies: 1 }),
                directives: &non_original,
                plan_id: None,
                udplen: 0,
                junk: false,
                non_original: true,
                frag_survives: true,
            },
            &mut output,
        );
        emit(
            "frag-no-survive",
            R2oQuicPlanState {
                kind: Some(R2oQuicCandidateKind::FragmentShape(2)),
                directives: "",
                plan_id: None,
                udplen: 0,
                junk: false,
                non_original: false,
                frag_survives: false,
            },
            &mut output,
        );
        emit(
            "split-non-original",
            R2oQuicPlanState {
                kind: Some(R2oQuicCandidateKind::SplitCrypto),
                directives: "",
                plan_id: None,
                udplen: 0,
                junk: false,
                non_original: true,
                frag_survives: true,
            },
            &mut output,
        );
        let blob = [0xaa_u8, 0xbb, 0xcc, 0xdd];
        let arm_blob = arm(R2oQuicArmKind::Blob, &blob, 2);
        emit_arm("arm-blob", &arm_blob, &blob, &mut output);
        let arm_copies = arm(R2oQuicArmKind::Copies, &blob, 3);
        emit_arm("arm-copies3", &arm_copies, &blob, &mut output);
        let arm_ttl = R2oQuicArm {
            ttl: 3,
            ..arm(R2oQuicArmKind::Ttl, &blob, 2)
        };
        emit_arm("arm-ttl3", &arm_ttl, &blob, &mut output);
        let arm_frag = R2oQuicArm {
            frag_kind: 2,
            frag_survives: true,
            ..arm(R2oQuicArmKind::Frag, &[], 0)
        };
        emit_arm("arm-frag2", &arm_frag, &[], &mut output);
        let arm_udplen = R2oQuicArm {
            udplen: 100,
            ..arm(R2oQuicArmKind::Udplen, &[], 0)
        };
        emit_arm("arm-udplen", &arm_udplen, &[], &mut output);
        let arm_udplen_len = R2oQuicArm {
            udplen: 100,
            ..arm(R2oQuicArmKind::Udplen, &blob, 0)
        };
        emit_arm("arm-udplen-len", &arm_udplen_len, &blob, &mut output);
        let arm_split = arm(R2oQuicArmKind::Split, &[], 0);
        emit_arm("arm-split", &arm_split, &[], &mut output);
        let arm_split_blob = arm(R2oQuicArmKind::Split, &blob, 2);
        emit_arm("arm-split-blob", &arm_split_blob, &blob, &mut output);
        let arm_frag_nosurvive = R2oQuicArm {
            frag_kind: 2,
            ..arm(R2oQuicArmKind::Frag, &[], 0)
        };
        emit_arm("arm-frag-nosurvive", &arm_frag_nosurvive, &[], &mut output);
        let props_none = R2oQuicPlanProps::default();
        let props_junk_longer = R2oQuicPlanProps {
            junk_ahead: true,
            longer: true,
        };
        let arm_flaky = arm(R2oQuicArmKind::Flaky, &[], 0);
        emit_compose(
            "compose-flaky",
            Some(&arm_flaky),
            &props_junk_longer,
            &mut output,
        );
        emit_compose("compose-split", Some(&arm_split), &props_none, &mut output);
        emit_compose("compose-blob", Some(&arm_blob), &props_none, &mut output);
        emit_compose("compose-junk", None, &props_junk_longer, &mut output);
        emit_compose(
            "compose-longer",
            None,
            &R2oQuicPlanProps {
                junk_ahead: false,
                longer: true,
            },
            &mut output,
        );
        emit_compose("compose-empty", None, &props_none, &mut output);
        let arm_notfound = arm(R2oQuicArmKind::NotFound, &[], 0);
        emit_compose(
            "compose-notfound-junk",
            Some(&arm_notfound),
            &R2oQuicPlanProps {
                junk_ahead: true,
                longer: false,
            },
            &mut output,
        );
        emit_compose("compose-frag", Some(&arm_frag), &props_none, &mut output);
        let arm_udplen_blob = R2oQuicArm {
            udplen: 100,
            ..arm(R2oQuicArmKind::Blob, &[], 0)
        };
        emit_compose(
            "compose-udplen-blob",
            Some(&arm_udplen_blob),
            &props_none,
            &mut output,
        );
        if let Ok(path) = std::env::var("R2O_QUIC_PLAN_TEXT_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }

    #[test]
    fn quic_adaptive_split_plan_keeps_schema_ten_quicsplit() {
        use super::{R2oQuicCandidateKind, R2oQuicPlanState, r2o_quic_plan_text_from_state};
        use r2o_core::plan::Plan;

        let text = r2o_quic_plan_text_from_state(&R2oQuicPlanState {
            kind: Some(R2oQuicCandidateKind::AdaptiveSplit),
            directives: "payload 1 aabbccdd\nquicsplit 1\npoison 1\nfake payload=1 poison=1 repeats=2 gap_us=0 place=before\n",
            plan_id: None,
            udplen: 0,
            junk: false,
            non_original: true,
            frag_survives: true,
        })
        .unwrap();
        assert!(text.starts_with("r2o-plan 1 10\n"));
        assert_eq!(text.matches("quicsplit 1").count(), 1);
        let plan = Plan::parse(&crate::plan_text::compile_text(&text).unwrap()).unwrap();
        assert_eq!(plan.minexec, 10);
        assert_eq!(plan.qsplit, 1);
        assert!(r2o_datapath::engine::validate_runtime_plan(&plan).is_ok());
    }

    #[test]
    fn quic_run_with_plan_sends_ttl_fakes_head_and_plain_tail() {
        use super::{R2oQuicCandidateKind, R2oQuicPlanState, r2o_quic_plan_text_from_state};
        use r2o_core::plan::Plan;
        use std::net::UdpSocket;
        use std::time::Duration;

        let first = super::r2o_quic_profile_snapshot(Some("quic-a.example")).unwrap();
        let first_parsed = r2o_core::quic_snapshot::r2o_quic_snapshot_parse(&first).unwrap();
        let head = first_parsed.datagrams()[0].to_vec();
        let tail = head.clone();
        let snapshot =
            r2o_core::quic_snapshot::r2o_quic_snapshot_pack(&[&head[..], &tail[..]]).unwrap();

        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let endpoint = server.local_addr().unwrap();
        let receiver = std::thread::spawn(move || {
            let mut packets = Vec::new();
            for _ in 0..5 {
                let mut packet = [0_u8; 2048];
                match server.recv_from(&mut packet) {
                    Ok((length, _)) => packets.push(packet[..length].to_vec()),
                    Err(_) => break,
                }
            }
            packets
        });

        let directives = "payload 1 aabbccdd\npoison 1 ttl=3\nfake payload=1 poison=1 repeats=2 gap_us=0 place=before\n";
        let text = r2o_quic_plan_text_from_state(&R2oQuicPlanState {
            kind: Some(R2oQuicCandidateKind::OriginalTtl(3)),
            directives,
            plan_id: None,
            udplen: 0,
            junk: false,
            non_original: false,
            frag_survives: true,
        })
        .unwrap();
        let plan = Plan::parse(&crate::plan_text::compile_text(&text).unwrap()).unwrap();
        let mut probe = QuicReplayProbe::prepare(endpoint, &snapshot, None).unwrap();
        probe
            .run_with_plan(&plan, Duration::from_millis(30))
            .unwrap();
        let packets = receiver.join().unwrap();
        assert_eq!(packets.len(), 4, "2 fake + head + tail");
        assert_eq!(&packets[0], b"\xaa\xbb\xcc\xdd");
        assert_eq!(&packets[1], b"\xaa\xbb\xcc\xdd");
        assert_eq!(packets[2].len(), head.len());
        assert_eq!(packets[3].len(), tail.len());
    }

    #[test]
    fn quic_plan_send_routes_ipfrag_to_sink_and_plain_to_socket() {
        use super::{R2oQuicCandidateKind, R2oQuicPlanState, r2o_quic_plan_text_from_state};
        use r2o_core::plan::Plan;
        use r2o_core::udp_plan::{R2oUdpRawSink, r2o_udp_plan_send_with_sink};

        #[derive(Default)]
        struct R2oCaptureSink {
            prepared: usize,
            sent: Vec<Vec<u8>>,
        }

        impl R2oUdpRawSink for R2oCaptureSink {
            fn r2o_prepare(&mut self, packet: &[u8], _mark: u32) -> Result<(), i32> {
                if packet.first().is_none_or(|byte| byte >> 4 != 4) {
                    return Err(-1);
                }
                self.prepared += 1;
                Ok(())
            }

            fn r2o_send(&mut self, packet: &[u8], _mark: u32) -> Result<(), i32> {
                self.sent.push(packet.to_vec());
                Ok(())
            }
        }

        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(receiver.local_addr().unwrap()).unwrap();
        sender.set_ttl(64).unwrap();
        let payload = vec![0x5a; 1200];

        // C `qp_ask`: схема 7 (`ipfrag 1`) уходит только во fragment-sink.
        let frag_text = r2o_quic_plan_text_from_state(&R2oQuicPlanState {
            kind: Some(R2oQuicCandidateKind::FragmentControl),
            directives: "",
            plan_id: None,
            udplen: 0,
            junk: false,
            non_original: false,
            frag_survives: true,
        })
        .unwrap();
        let frag_plan = Plan::parse(&crate::plan_text::compile_text(&frag_text).unwrap()).unwrap();
        let mut sink = R2oCaptureSink::default();
        r2o_udp_plan_send_with_sink(&sender, &frag_plan, &payload, 0, &mut sink).unwrap();
        assert_eq!(sink.prepared, 2, "ipfrag 1 даёт два фрагмента");
        assert_eq!(sink.sent.len(), 2);
        let mut whole = [0_u8; 64];
        assert!(
            receiver.recv_from(&mut whole).is_err(),
            "фрагментный план не отправляет целую датаграмму"
        );

        // Схема 1 идёт обычным UDP-путём, sink не задействован.
        let plain_text = "r2o-plan 1 1\nproto udp quic\npayload 1 00000000000000000000000000000000\nfake payload=1 poison=0 repeats=1 gap_us=0 place=before\n";
        let plain_plan = Plan::parse(&crate::plan_text::compile_text(plain_text).unwrap()).unwrap();
        let mut sink = R2oCaptureSink::default();
        r2o_udp_plan_send_with_sink(&sender, &plain_plan, &payload, 0, &mut sink).unwrap();
        assert_eq!(sink.prepared, 0);
        assert!(sink.sent.is_empty());
        let mut fake = [0_u8; 2048];
        let (fake_len, _) = receiver.recv_from(&mut fake).unwrap();
        assert_eq!(
            fake_len, 16,
            "clearance сначала отправляет безобидную приманку"
        );
        let mut original = [0_u8; 2048];
        let (original_len, _) = receiver.recv_from(&mut original).unwrap();
        assert_eq!(&original[..original_len], payload.as_slice());
    }

    /// По запросу собирает QSN-снимки и трассу отправки через имитацию ввода-вывода.
    #[test]
    fn export_quic_send_trace() {
        #[cfg(not(target_os = "linux"))]
        {
            return;
        }
        #[cfg(target_os = "linux")]
        {
            use super::{
                QuicReplayProbe, R2oQuicCandidateKind, R2oQuicPlanState,
                r2o_quic_plan_text_from_state, r2o_quic_split_plan_text,
            };
            use r2o_core::plan::Plan;
            use r2o_core::quic_snapshot::{r2o_quic_snapshot_pack, r2o_quic_snapshot_parse};
            use r2o_core::udp_plan::{R2oUdpRawSink, r2o_udp_plan_send_with_sink};
            use std::io;
            use std::os::fd::AsRawFd;
            use std::path::{Path, PathBuf};
            use std::time::Duration;

            let Some(dir) = std::env::var_os("R2O_QUIC_SEND_ONE_DIR").map(PathBuf::from) else {
                return;
            };
            std::fs::create_dir_all(&dir).unwrap();

            #[derive(Default)]
            struct CaptureSink {
                prepared: usize,
                sent: Vec<Vec<u8>>,
            }

            impl R2oUdpRawSink for CaptureSink {
                fn r2o_prepare(&mut self, packet: &[u8], _mark: u32) -> Result<(), i32> {
                    if packet.first().is_none_or(|byte| byte >> 4 != 4) {
                        return Err(-1);
                    }
                    self.prepared += 1;
                    Ok(())
                }

                fn r2o_send(&mut self, packet: &[u8], _mark: u32) -> Result<(), i32> {
                    self.sent.push(packet.to_vec());
                    Ok(())
                }
            }

            fn set_ttl(socket: &UdpSocket, ttl: i32) {
                let value = ttl;
                let rc = unsafe {
                    libc::setsockopt(
                        socket.as_raw_fd(),
                        libc::IPPROTO_IP,
                        libc::IP_TTL,
                        &value as *const _ as *const _,
                        std::mem::size_of::<libc::c_int>() as _,
                    )
                };
                assert_eq!(rc, 0, "IP_TTL={ttl} не выставлен");
            }

            fn socket_ttl(socket: &UdpSocket) -> i32 {
                let mut value: libc::c_int = 0;
                let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                let rc = unsafe {
                    libc::getsockopt(
                        socket.as_raw_fd(),
                        libc::IPPROTO_IP,
                        libc::IP_TTL,
                        &mut value as *mut _ as *mut _,
                        &mut length,
                    )
                };
                assert_eq!(rc, 0, "IP_TTL не прочитан");
                value
            }

            fn enable_recvttl(socket: &UdpSocket) {
                let on: libc::c_int = 1;
                let rc = unsafe {
                    libc::setsockopt(
                        socket.as_raw_fd(),
                        libc::IPPROTO_IP,
                        libc::IP_RECVTTL,
                        &on as *const _ as *const _,
                        std::mem::size_of::<libc::c_int>() as _,
                    )
                };
                assert_eq!(rc, 0, "IP_RECVTTL не включён");
            }

            fn recv_with_ttl(socket: &UdpSocket) -> io::Result<Option<(Vec<u8>, i32)>> {
                let mut buffer = vec![0_u8; 65_535];
                let mut control = [0_u8; 256];
                let mut iov = libc::iovec {
                    iov_base: buffer.as_mut_ptr().cast(),
                    iov_len: buffer.len(),
                };
                let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
                message.msg_iov = &mut iov;
                message.msg_iovlen = 1;
                message.msg_control = control.as_mut_ptr().cast();
                message.msg_controllen = control.len() as _;
                let length = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut message, 0) };
                if length < 0 {
                    let error = io::Error::last_os_error();
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) {
                        return Ok(None);
                    }
                    return Err(error);
                }
                let mut ttl = 0_i32;
                let mut header = unsafe { libc::CMSG_FIRSTHDR(&message) };
                while !header.is_null() {
                    unsafe {
                        if (*header).cmsg_level == libc::IPPROTO_IP
                            && (*header).cmsg_type == libc::IP_TTL
                        {
                            ttl = *(libc::CMSG_DATA(header) as *const libc::c_int);
                        }
                        header = libc::CMSG_NXTHDR(&message, header);
                    }
                }
                Ok(Some((buffer[..length as usize].to_vec(), ttl)))
            }

            fn capture(socket: &UdpSocket) -> Vec<(Vec<u8>, i32)> {
                let mut packets = Vec::new();
                while let Ok(Some(packet)) = recv_with_ttl(socket) {
                    packets.push(packet);
                }
                packets
            }

            fn hex(bytes: &[u8]) -> String {
                let mut text = String::with_capacity(bytes.len() * 2);
                for byte in bytes {
                    text.push_str(&format!("{byte:02x}"));
                }
                text
            }

            fn write_trace(
                path: &Path,
                name: &str,
                code: i32,
                packets: &[(Vec<u8>, i32)],
                restored_ttl: i32,
            ) {
                let mut text = format!(
                    "case|{name}|code={code}|marked=1|n={}|restored={restored_ttl}\n",
                    packets.len()
                );
                for (index, (bytes, ttl)) in packets.iter().enumerate() {
                    text.push_str(&format!(
                        "dg|{name}|{index}|len={}|ttl={ttl}|hex={}\n",
                        bytes.len(),
                        hex(bytes)
                    ));
                }
                std::fs::write(path, text).unwrap();
            }

            fn write_snapshot(path: &Path, probe: &QuicReplayProbe) {
                let datagrams: Vec<&[u8]> = probe.datagrams.iter().map(Vec::as_slice).collect();
                let packed = r2o_quic_snapshot_pack(&datagrams).unwrap();
                std::fs::write(path, packed).unwrap();
            }

            fn make_snapshot(two: bool) -> Vec<u8> {
                let profile =
                    super::r2o_quic_profile_snapshot(Some("quic-send-one.example")).unwrap();
                let parsed = r2o_quic_snapshot_parse(&profile).unwrap();
                let datagram = parsed.datagrams()[0];
                if two {
                    r2o_quic_snapshot_pack(&[datagram, datagram]).unwrap()
                } else {
                    r2o_quic_snapshot_pack(&[datagram]).unwrap()
                }
            }

            fn compile(text: &str) -> Plan {
                Plan::parse(&crate::plan_text::compile_text(text).unwrap()).unwrap()
            }

            fn run_code(result: io::Result<super::QuicReplayResult>) -> i32 {
                match result {
                    Ok(_) => 0,
                    Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => -2,
                    Err(_) => -1,
                }
            }

            fn plan_code(result: Result<(), i32>) -> i32 {
                match result {
                    Ok(()) => 0,
                    Err(code) if code == -2 => -2,
                    Err(_) => -1,
                }
            }

            let one = make_snapshot(false);
            let two = make_snapshot(true);
            let ttl_text = r2o_quic_plan_text_from_state(&R2oQuicPlanState {
                kind: Some(R2oQuicCandidateKind::OriginalTtl(3)),
                directives: "payload 1 aabbccdd\npoison 1 ttl=3\nfake payload=1 poison=1 repeats=2 gap_us=0 place=before\n",
                plan_id: None,
                udplen: 0,
                junk: false,
                non_original: false,
                frag_survives: true,
            })
            .unwrap();
            let ttl_plan = compile(&ttl_text);
            let split_plan = compile(&r2o_quic_split_plan_text());

            let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
            receiver
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            enable_recvttl(&receiver);

            for (name, snapshot, plan) in [
                ("plain", &one, None),
                ("tail", &two, None),
                ("ttl", &two, Some(&ttl_plan)),
                ("split", &two, Some(&split_plan)),
            ] {
                let mut probe =
                    QuicReplayProbe::prepare(receiver.local_addr().unwrap(), snapshot, None)
                        .unwrap();
                set_ttl(&probe.socket, 47);
                let code = match plan {
                    Some(plan) => run_code(probe.run_with_plan(plan, Duration::from_millis(30))),
                    None => run_code(probe.run(Duration::from_millis(30))),
                };
                let packets = capture(&receiver);
                let restored = socket_ttl(&probe.socket);
                write_snapshot(&dir.join(format!("{name}.qsn")), &probe);
                write_trace(
                    &dir.join(format!("{name}.rust")),
                    name,
                    code,
                    &packets,
                    restored,
                );
            }

            {
                let probe =
                    QuicReplayProbe::prepare(receiver.local_addr().unwrap(), &one, None).unwrap();
                set_ttl(&probe.socket, 47);
                let mut sink = CaptureSink::default();
                let code = plan_code(r2o_udp_plan_send_with_sink(
                    &probe.socket,
                    &ttl_plan,
                    &probe.datagrams[0],
                    0,
                    &mut sink,
                ));
                let packets = capture(&receiver);
                let restored = socket_ttl(&probe.socket);
                write_snapshot(&dir.join("arm-ttl.qsn"), &probe);
                write_trace(
                    &dir.join("arm-ttl.rust"),
                    "arm-ttl",
                    code,
                    &packets,
                    restored,
                );
            }

            {
                let (mut probe, _) = QuicReplayProbe::prepare_fresh_src_port(
                    receiver.local_addr().unwrap(),
                    &one,
                    None,
                    45_000,
                )
                .unwrap();
                set_ttl(&probe.socket, 47);
                let code = run_code(probe.run(Duration::from_millis(30)));
                let packets = capture(&receiver);
                let restored = socket_ttl(&probe.socket);
                let local = probe.local_endpoint().port();
                write_snapshot(&dir.join("srcport.qsn"), &probe);
                let trace_path = dir.join("srcport.rust");
                write_trace(&trace_path, "srcport", code, &packets, restored);
                assert_eq!(local, 45_000);
            }

            for shape in 1_u8..=4 {
                let frag_text = r2o_quic_plan_text_from_state(&R2oQuicPlanState {
                    kind: Some(R2oQuicCandidateKind::FragmentShape(shape)),
                    directives: "",
                    plan_id: None,
                    udplen: 0,
                    junk: false,
                    non_original: false,
                    frag_survives: true,
                })
                .unwrap();
                let frag_plan = compile(&frag_text);
                let name = format!("frag{shape}");
                let probe =
                    QuicReplayProbe::prepare(receiver.local_addr().unwrap(), &one, None).unwrap();
                set_ttl(&probe.socket, 47);
                let mut sink = CaptureSink::default();
                let code = plan_code(r2o_udp_plan_send_with_sink(
                    &probe.socket,
                    &frag_plan,
                    &probe.datagrams[0],
                    0,
                    &mut sink,
                ));
                let packets: Vec<(Vec<u8>, i32)> = sink
                    .sent
                    .iter()
                    .map(|packet| {
                        let ttl = if packet[0] >> 4 == 6 {
                            packet[7] as i32
                        } else {
                            packet[8] as i32
                        };
                        (packet.clone(), ttl)
                    })
                    .collect();
                write_snapshot(&dir.join(format!("{name}.qsn")), &probe);
                let restored = socket_ttl(&probe.socket);
                write_trace(
                    &dir.join(format!("{name}.rust")),
                    &name,
                    code,
                    &packets,
                    restored,
                );
                std::fs::write(
                    dir.join(format!("{name}.meta")),
                    format!(
                        "{} {}\n",
                        probe.socket.local_addr().unwrap().port(),
                        probe.socket.peer_addr().unwrap().port()
                    ),
                )
                .unwrap();
            }

            let mut refused_code = 0;
            let mut refused_probe = None;
            for _ in 0..10 {
                let closed = UdpSocket::bind("127.0.0.1:0")
                    .unwrap()
                    .local_addr()
                    .unwrap();
                let mut probe = QuicReplayProbe::prepare(closed, &one, None).unwrap();
                set_ttl(&probe.socket, 47);
                let _ = probe.socket.send(b"x");
                std::thread::sleep(Duration::from_millis(20));
                refused_code = run_code(probe.run(Duration::from_millis(20)));
                refused_probe = Some(probe);
                if refused_code == -2 {
                    break;
                }
            }
            let refused_probe = refused_probe.unwrap();
            write_snapshot(&dir.join("refused.qsn"), &refused_probe);
            let restored = socket_ttl(&refused_probe.socket);
            write_trace(
                &dir.join("refused.rust"),
                "refused",
                refused_code,
                &[],
                restored,
            );
            assert_eq!(refused_code, -2, "ECONNREFUSED не воспроизведён");
        }
    }

    #[test]
    fn quicprobe_helpers_match_c() {
        use super::{
            R2oQuicPropOutcome, R2oQuicReason, r2o_quic_budget_left_elapsed, r2o_quic_qp_outcome,
        };
        let mut output = String::new();
        let mut dump = |label: &str, reason: &R2oQuicReason| {
            let hex: String = reason
                .as_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            output.push_str(&format!("{label},{},{hex}\n", reason.as_bytes().len()));
        };
        let mut reason = R2oQuicReason::new();
        reason.set("abc");
        dump("set-abc", &reason);
        reason.append("-def");
        dump("append-abc-def", &reason);
        reason.set(&"a".repeat(400));
        dump("set-long-400", &reason);
        reason.set(&"я".repeat(300));
        dump("set-utf8-300", &reason);
        reason.set(&"x".repeat(400));
        reason.append("tail");
        dump("append-full", &reason);
        reason.set(&"y".repeat(380));
        reason.append("0123456789");
        dump("append-partial", &reason);

        for (label, elapsed, limit) in [
            ("budget-zero", 0_u64, 0_u64),
            ("budget-now", 0, 100),
            ("budget-expired", 200, 100),
            ("budget-99ms", 99, 100),
        ] {
            output.push_str(&format!(
                "{label},{}\n",
                u8::from(r2o_quic_budget_left_elapsed(
                    std::time::Duration::from_millis(elapsed),
                    std::time::Duration::from_millis(limit),
                ))
            ));
        }
        for (pass, err) in [(3, 0), (0, 0), (1, 0), (2, 0), (0, 1), (2, 1), (4, 0)] {
            let outcome = match r2o_quic_qp_outcome(pass, err, 3) {
                R2oQuicPropOutcome::Unknown => 0,
                R2oQuicPropOutcome::No => 1,
                R2oQuicPropOutcome::Yes => 2,
            };
            output.push_str(&format!("outcome-{pass}-{err},{outcome}\n"));
        }
        for rtt in [0_u32, 1, 500, 1000, 2000, 3000, 10000] {
            output.push_str(&format!(
                "budget-ms-{rtt},{}\n",
                super::r2o_quic_budget_ms(rtt)
            ));
        }
        for (label, budget_s) in [
            ("budget-ms-s1", 1_u32),
            ("budget-ms-s5", 5),
            ("budget-ms-sat", 5_000_000),
        ] {
            output.push_str(&format!(
                "{label},{}\n",
                super::r2o_quic_budget_ms_with(
                    1000,
                    super::R2O_QUIC_WAIT_MS_DEFAULT,
                    Some(budget_s)
                )
            ));
        }
        let mut hook_calls = 0_usize;
        let mut hook_q = String::new();
        let mut hook_sent = 0_i64;
        for (label, sent, question) in [
            ("progress-0", 0_usize, "q0"),
            ("progress-1", 1, "q1"),
            ("progress-3", 3, "q3"),
        ] {
            if let Some((question, sent)) = super::r2o_quic_qp_progress(sent, question) {
                hook_calls += 1;
                hook_q = question.to_owned();
                hook_sent = sent as i64;
            }
            output.push_str(&format!(
                "{label},{hook_calls},{},{hook_sent}\n",
                if hook_q.is_empty() {
                    "-"
                } else {
                    hook_q.as_str()
                }
            ));
        }
        let now1 = super::r2o_quic_qp_now_ms();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let now2 = super::r2o_quic_qp_now_ms();
        output.push_str(&format!(
            "qp-now,{},{},{}\n",
            u8::from(now1 > 0),
            u8::from(now2 >= now1),
            u8::from(now2 - now1 < 1000)
        ));
        if let Some(path) = std::env::var_os("R2O_QUICPROBE_HELPERS_OUTPUT") {
            std::fs::write(path, &output).unwrap();
        }
        print!("{output}");
    }

    #[test]
    fn composed_candidates_match_directive_text() {
        let mut candidates = super::r2o_quic_discovery_candidates(None, true);
        candidates.extend(super::r2o_quic_original_fallback_candidates(
            false, false, false,
        ));
        let mut checked = 0;
        for candidate in candidates {
            let Some(text) = candidate.plan_text.as_deref() else {
                continue;
            };
            let udplen = candidate
                .directives
                .lines()
                .find_map(|line| line.strip_prefix("udplen "))
                .and_then(|value| value.trim().parse::<u32>().ok())
                .unwrap_or(0);
            let old = super::r2o_quic_plan_text_from_state(&super::R2oQuicPlanState {
                kind: Some(candidate.kind),
                directives: &candidate.directives,
                plan_id: None,
                udplen,
                junk: false,
                non_original: matches!(candidate.kind, super::R2oQuicCandidateKind::AdaptiveSplit),
                frag_survives: true,
            })
            .unwrap();
            assert_eq!(text, old, "{}", candidate.name);
            checked += 1;
        }
        assert!(checked >= 6, "проверено только {checked} кандидатов");
    }

    #[test]
    fn quic_original_arms_match_c() {
        fn blob_len(blob: u8) -> usize {
            if blob == 4 {
                16
            } else {
                super::R2O_QUIC_ORIGINAL_BLOBS[usize::from(blob)].len()
            }
        }

        let mut output = String::new();
        for (label, benign_asked, ttl_three_no, frag_used, control_ok) in [
            ("base", false, false, false, true),
            ("benign-ttl", true, true, false, true),
            ("frag-used", false, false, true, true),
            ("control-fail", false, false, false, false),
        ] {
            output.push_str(&format!("scenario {label}\n"));
            let candidates =
                super::r2o_quic_original_fallback_candidates(benign_asked, ttl_three_no, frag_used);
            let mut asked = 0_usize;
            for candidate in &candidates {
                // Гейт runner'а: формы фрагментации исполняются только
                // после успешного контроля фрагментов.
                if matches!(
                    candidate.kind,
                    super::R2oQuicCandidateKind::FragmentShape(_)
                ) && !control_ok
                {
                    continue;
                }
                let (control, frag, ttl, copies, split, benign, udplen, length) =
                    match candidate.kind {
                        super::R2oQuicCandidateKind::OriginalSingle(blob) => {
                            (0, 0, 0, 1, 0, 0, 0, blob_len(blob))
                        }
                        super::R2oQuicCandidateKind::OriginalRepeats { blob, copies } => {
                            (0, 0, 0, i32::from(copies), 0, 0, 0, blob_len(blob))
                        }
                        super::R2oQuicCandidateKind::OriginalTtl(ttl) => {
                            (0, 0, i32::from(ttl), 2, 0, 0, 0, blob_len(0))
                        }
                        super::R2oQuicCandidateKind::FragmentControl => (1, 1, 0, 0, 0, 0, 0, 0),
                        super::R2oQuicCandidateKind::FragmentShape(shape) => {
                            (0, i32::from(shape), 0, 0, 0, 0, 0, 0)
                        }
                        _ => continue,
                    };
                output.push_str(&format!(
                    "ask {asked} control={control} frag={frag} ttl={ttl} copies={copies} split={split} benign={benign} udplen={udplen} blob_len={length}\n"
                ));
                asked += 1;
            }
            output.push_str(&format!("end {label} asked={asked} trace={asked}\n"));
        }

        if let Some(path) = std::env::var_os("R2O_QUIC_ORIGINAL_ARMS_OUTPUT") {
            std::fs::write(path, &output).unwrap();
        }
        print!("{output}");
    }

    #[test]
    fn quic_original_arms_selection_matches_c() {
        use r2o_core::quic::R2oQuicDataVerdict;
        use std::collections::VecDeque;

        #[derive(Clone, Copy, Eq, PartialEq)]
        enum Scenario {
            FirstSingle,
            Pair0x6,
            AdaptivePass,
            AdaptiveFail,
            NoAdaptive,
        }

        fn probe_pass(scenario: Scenario, kind: super::R2oQuicCandidateKind) -> usize {
            match (scenario, kind) {
                (Scenario::FirstSingle, super::R2oQuicCandidateKind::OriginalSingle(0)) => 3,
                (
                    Scenario::Pair0x6,
                    super::R2oQuicCandidateKind::OriginalRepeats { blob: 0, copies: 6 },
                ) => 3,
                (
                    Scenario::AdaptivePass | Scenario::AdaptiveFail | Scenario::NoAdaptive,
                    super::R2oQuicCandidateKind::OriginalRepeats {
                        blob: 3,
                        copies: 11,
                    },
                ) => 1,
                (Scenario::AdaptivePass, super::R2oQuicCandidateKind::AdaptiveSplit) => 3,
                _ => 0,
            }
        }

        fn blob_len(blob: u8) -> usize {
            if blob == 4 {
                16
            } else {
                super::R2O_QUIC_ORIGINAL_BLOBS[usize::from(blob)].len()
            }
        }

        #[allow(clippy::type_complexity)]
        fn ask_fields(kind: super::R2oQuicCandidateKind) -> (u8, u8, i32, u8, u8, u8, u32, usize) {
            match kind {
                super::R2oQuicCandidateKind::OriginalSingle(blob) => {
                    (0, 0, 0, 1, 0, 0, 0, blob_len(blob))
                }
                super::R2oQuicCandidateKind::OriginalRepeats { blob, copies } => {
                    (0, 0, 0, copies, 0, 0, 0, blob_len(blob))
                }
                super::R2oQuicCandidateKind::OriginalTtl(ttl) => {
                    (0, 0, i32::from(ttl), 2, 0, 0, 0, blob_len(0))
                }
                super::R2oQuicCandidateKind::FragmentControl => (1, 1, 0, 0, 0, 0, 0, 0),
                super::R2oQuicCandidateKind::FragmentShape(shape) => (0, shape, 0, 0, 0, 0, 0, 0),
                super::R2oQuicCandidateKind::AdaptiveSplit => (0, 0, 0, 11, 1, 0, 0, blob_len(3)),
                _ => (0, 0, 0, 0, 0, 0, 0, 0),
            }
        }

        fn selected_fields(
            kind: super::R2oQuicCandidateKind,
        ) -> (&'static str, i32, i32, i32, usize) {
            match kind {
                super::R2oQuicCandidateKind::OriginalSingle(blob) => {
                    ("copies", 1, 0, 0, blob_len(blob))
                }
                super::R2oQuicCandidateKind::OriginalRepeats { blob, copies } => {
                    ("copies", i32::from(copies), 0, 0, blob_len(blob))
                }
                super::R2oQuicCandidateKind::OriginalTtl(ttl) => {
                    ("ttl", 2, i32::from(ttl), 0, blob_len(0))
                }
                super::R2oQuicCandidateKind::AdaptiveSplit => ("split", 11, 0, 0, blob_len(3)),
                super::R2oQuicCandidateKind::FragmentShape(shape) => {
                    ("frag", 0, 0, i32::from(shape), 0)
                }
                _ => ("none", 0, 0, 0, 0),
            }
        }

        let mut output = String::new();
        for (label, scenario) in [
            ("first-single", Scenario::FirstSingle),
            ("pair-0x6", Scenario::Pair0x6),
            ("adaptive-pass", Scenario::AdaptivePass),
            ("adaptive-fail", Scenario::AdaptiveFail),
            ("no-adaptive", Scenario::NoAdaptive),
        ] {
            output.push_str(&format!("scenario {label}\n"));
            let mut fallback: VecDeque<_> =
                super::r2o_quic_original_fallback_candidates(false, false, false).into();
            let mut asked = 0_usize;
            let mut control_passed = false;
            let mut selected = None;
            while let Some(candidate) = fallback.pop_front() {
                // Гейт runner'а: формы фрагментации — только после контроля.
                if matches!(
                    candidate.kind,
                    super::R2oQuicCandidateKind::FragmentShape(_)
                ) && !control_passed
                {
                    continue;
                }
                let (control, frag, ttl, copies, split, benign, udplen, length) =
                    ask_fields(candidate.kind);
                output.push_str(&format!(
                    "ask {asked} control={control} frag={frag} ttl={ttl} copies={copies} split={split} benign={benign} udplen={udplen} blob_len={length}\n"
                ));
                asked += 1;
                let pass = probe_pass(scenario, candidate.kind);
                if matches!(candidate.kind, super::R2oQuicCandidateKind::FragmentControl) {
                    control_passed = pass == 3;
                    continue;
                }
                // C встраивает adaptive сразу после частичного ответа на
                // fake_default ×11; runner делает fallback.push_front.
                if matches!(
                    candidate.kind,
                    super::R2oQuicCandidateKind::OriginalRepeats {
                        blob: 3,
                        copies: 11
                    }
                ) {
                    let split_decision = if scenario == Scenario::NoAdaptive {
                        super::R2oQuicFilterDecision::Unknown
                    } else {
                        super::R2oQuicFilterDecision::No
                    };
                    if super::r2o_quic_adaptive_split_eligible(split_decision, true, pass, 3, None)
                    {
                        fallback.push_front(super::r2o_quic_adaptive_split_candidate());
                    }
                    continue;
                }
                if pass == 3
                    && super::r2o_quic_candidate_proves_selection(
                        super::R2oQuicFilterDecision::Pass,
                        true,
                        false,
                        true,
                        R2oQuicDataVerdict::Pass,
                    )
                {
                    selected = Some(candidate.kind);
                    break;
                }
            }
            let (kind, copies, ttl, frag, length) = match selected {
                Some(kind) => selected_fields(kind),
                None => ("none", 0, 0, 0, 0),
            };
            output.push_str(&format!(
                "selected {label} kind={kind} copies={copies} ttl={ttl} frag={frag} blob_len={length} trace={asked}\n"
            ));
        }

        if let Some(path) = std::env::var_os("R2O_QUIC_ARMS_SELECTION_OUTPUT") {
            std::fs::write(path, &output).unwrap();
        }
        print!("{output}");
    }

    #[test]
    fn quic_strategy_ask_matches_c() {
        use r2o_core::quic::R2oQuicDataVerdict;

        #[derive(Clone, Copy)]
        struct Step {
            pass: usize,
            sent: usize,
            err: usize,
            data: R2oQuicDataVerdict,
        }

        fn run(label: &str, steps: &[Step], can_ask: bool) -> String {
            let mut asked = false;
            let mut probes = 0_usize;
            let mut trace = 0_usize;
            let mut final_decision = super::R2oQuicFilterDecision::Unknown;
            for attempt in 0..2 {
                trace += 1;
                if !can_ask {
                    break;
                }
                asked = true;
                let step = steps[attempt.min(steps.len() - 1)];
                probes = probes.saturating_add(step.sent);
                let measured = if step.sent == 3 && step.err == 0 {
                    3
                } else {
                    0
                };
                let filter = super::r2o_quic_filter_round_decision(step.pass, measured, attempt, 3);
                let verdict = (filter == super::R2oQuicFilterDecision::Pass).then_some(step.data);
                let decision = super::r2o_quic_strategy_attempt_decision(filter, verdict, attempt);
                match decision {
                    super::R2oQuicFilterDecision::Pass => {
                        final_decision = decision;
                        break;
                    }
                    super::R2oQuicFilterDecision::No => {
                        final_decision = decision;
                        break;
                    }
                    super::R2oQuicFilterDecision::Retry if attempt == 0 => continue,
                    _ => {
                        final_decision = super::R2oQuicFilterDecision::Unknown;
                        break;
                    }
                }
            }
            let name = match final_decision {
                super::R2oQuicFilterDecision::Pass => "YES",
                super::R2oQuicFilterDecision::No => "NO",
                _ => "UNKNOWN",
            };
            format!(
                "strategy {label} rc={name} asked={} probes={probes} trace={trace}\n",
                u8::from(asked)
            )
        }

        use R2oQuicDataVerdict::{NoHandshake, NotRun, Pass};
        let mut output = String::new();
        output.push_str(&run(
            "pass-data",
            &[Step {
                pass: 3,
                sent: 3,
                err: 0,
                data: Pass,
            }],
            true,
        ));
        output.push_str(&run(
            "no",
            &[Step {
                pass: 0,
                sent: 3,
                err: 0,
                data: NotRun,
            }],
            true,
        ));
        output.push_str(&run(
            "partial-pass",
            &[
                Step {
                    pass: 1,
                    sent: 3,
                    err: 0,
                    data: NotRun,
                },
                Step {
                    pass: 3,
                    sent: 3,
                    err: 0,
                    data: Pass,
                },
            ],
            true,
        ));
        output.push_str(&run(
            "unsent-no",
            &[
                Step {
                    pass: 0,
                    sent: 2,
                    err: 0,
                    data: NotRun,
                },
                Step {
                    pass: 0,
                    sent: 3,
                    err: 0,
                    data: NotRun,
                },
            ],
            true,
        ));
        output.push_str(&run(
            "partial-twice",
            &[
                Step {
                    pass: 1,
                    sent: 3,
                    err: 0,
                    data: NotRun,
                },
                Step {
                    pass: 1,
                    sent: 3,
                    err: 0,
                    data: NotRun,
                },
            ],
            true,
        ));
        output.push_str(&run(
            "data-nohandshake",
            &[Step {
                pass: 3,
                sent: 3,
                err: 0,
                data: NoHandshake,
            }],
            true,
        ));
        output.push_str(&run(
            "notrun-pass",
            &[
                Step {
                    pass: 3,
                    sent: 3,
                    err: 0,
                    data: NotRun,
                },
                Step {
                    pass: 3,
                    sent: 3,
                    err: 0,
                    data: Pass,
                },
            ],
            true,
        ));
        output.push_str(&run(
            "budget",
            &[Step {
                pass: 3,
                sent: 3,
                err: 0,
                data: Pass,
            }],
            false,
        ));
        output.push_str(&run(
            "err-pass",
            &[
                Step {
                    pass: 0,
                    sent: 3,
                    err: 1,
                    data: NotRun,
                },
                Step {
                    pass: 3,
                    sent: 3,
                    err: 0,
                    data: Pass,
                },
            ],
            true,
        ));
        if let Some(path) = std::env::var_os("R2O_QUIC_STRATEGY_ASK_OUTPUT") {
            std::fs::write(path, &output).unwrap();
        }
        print!("{output}");
    }

    #[test]
    fn quic_strategy_arms_matches_c() {
        use crate::r2o_quic_http3::R2oQuicHttp3Result;
        use r2o_core::quic::R2oQuicDataVerdict;
        use std::collections::VecDeque;

        #[derive(Clone, Copy, Eq, PartialEq)]
        enum Scenario {
            TtlYes,
            ClearanceYes,
            SplitYes,
            UdplenYes,
            FragYes,
            Fallback,
            NoSplit,
        }

        fn blob_len(blob: u8) -> usize {
            if blob == 4 {
                16
            } else {
                super::R2O_QUIC_ORIGINAL_BLOBS[usize::from(blob)].len()
            }
        }

        fn probe_pass(scenario: Scenario, kind: super::R2oQuicCandidateKind) -> usize {
            match (scenario, kind) {
                (Scenario::TtlYes, super::R2oQuicCandidateKind::TtlStrategy) => 3,
                (Scenario::ClearanceYes, super::R2oQuicCandidateKind::Clearance) => 3,
                (Scenario::SplitYes, super::R2oQuicCandidateKind::SplitCrypto) => 3,
                (Scenario::UdplenYes, super::R2oQuicCandidateKind::UdpLength) => 3,
                (Scenario::FragYes, super::R2oQuicCandidateKind::FragmentControl) => 3,
                (Scenario::FragYes, super::R2oQuicCandidateKind::FragmentShape(2)) => 3,
                _ => 0,
            }
        }

        #[allow(clippy::type_complexity)]
        fn ask_fields(kind: super::R2oQuicCandidateKind) -> (u8, u8, i32, u8, u8, u8, u32, usize) {
            match kind {
                super::R2oQuicCandidateKind::TtlStrategy => (0, 0, 3, 2, 0, 0, 0, blob_len(0)),
                super::R2oQuicCandidateKind::Clearance => (0, 0, 0, 1, 0, 1, 0, 16),
                super::R2oQuicCandidateKind::SplitCrypto => (0, 0, 0, 0, 1, 0, 0, 0),
                super::R2oQuicCandidateKind::UdpLength => (0, 0, 0, 0, 0, 0, 100, 0),
                super::R2oQuicCandidateKind::FragmentControl => (1, 1, 0, 0, 0, 0, 0, 0),
                super::R2oQuicCandidateKind::FragmentShape(shape) => (0, shape, 0, 0, 0, 0, 0, 0),
                super::R2oQuicCandidateKind::OriginalSingle(blob) => {
                    (0, 0, 0, 1, 0, 0, 0, blob_len(blob))
                }
                super::R2oQuicCandidateKind::OriginalRepeats { blob, copies } => {
                    (0, 0, 0, copies, 0, 0, 0, blob_len(blob))
                }
                super::R2oQuicCandidateKind::OriginalTtl(ttl) => {
                    (0, 0, i32::from(ttl), 2, 0, 0, 0, blob_len(0))
                }
                _ => (0, 0, 0, 0, 0, 0, 0, 0),
            }
        }

        #[allow(clippy::type_complexity)]
        fn selected_fields(
            kind: super::R2oQuicCandidateKind,
        ) -> (&'static str, &'static str, i32, i32, i32, u32, usize) {
            match kind {
                super::R2oQuicCandidateKind::TtlStrategy => {
                    ("ttl-lifetime", "ttl", 2, 3, 0, 0, blob_len(0))
                }
                super::R2oQuicCandidateKind::Clearance => ("clearance", "blob", 1, 0, 0, 0, 16),
                super::R2oQuicCandidateKind::SplitCrypto => ("split", "split", 0, 0, 0, 0, 0),
                super::R2oQuicCandidateKind::UdpLength => ("length", "udplen", 0, 0, 0, 100, 0),
                super::R2oQuicCandidateKind::FragmentShape(shape) => {
                    ("frag", "frag", 0, 0, i32::from(shape), 0, 0)
                }
                _ => ("none", "none", 0, 0, 0, 0, 0),
            }
        }

        let mut output = String::new();
        for (label, scenario, need_complete, no_split) in [
            ("ttl-yes", Scenario::TtlYes, true, false),
            ("clearance-yes", Scenario::ClearanceYes, false, false),
            ("split-yes", Scenario::SplitYes, false, false),
            ("udplen-yes", Scenario::UdplenYes, false, false),
            ("frag-yes", Scenario::FragYes, false, false),
            ("fallback", Scenario::Fallback, false, false),
            ("no-split", Scenario::NoSplit, false, true),
        ] {
            output.push_str(&format!("scenario {label}\n"));
            let baseline = need_complete.then(|| R2oQuicHttp3Result {
                handshake_confirmed: true,
                r2o_quic_stalled: true,
                ..R2oQuicHttp3Result::default()
            });
            let mut asked = 0_usize;
            let mut selected = None;
            let mut ran_fallback = false;

            for candidate in super::r2o_quic_discovery_candidates(baseline.as_ref(), !no_split) {
                let (control, frag, ttl, copies, split, benign, udplen, length) =
                    ask_fields(candidate.kind);
                output.push_str(&format!(
                    "ask control={control} frag={frag} ttl={ttl} copies={copies} split={split} benign={benign} udplen={udplen} blob_len={length}\n"
                ));
                asked += 1;
                if probe_pass(scenario, candidate.kind) == 3
                    && super::r2o_quic_candidate_proves_selection(
                        super::R2oQuicFilterDecision::Pass,
                        true,
                        false,
                        true,
                        R2oQuicDataVerdict::Pass,
                    )
                {
                    selected = Some(candidate.kind);
                    break;
                }
            }

            if selected.is_none() {
                let mut fragment: VecDeque<_> = super::r2o_quic_fragment_candidates().into();
                let mut control_passed = false;
                while let Some(candidate) = fragment.pop_front() {
                    if matches!(
                        candidate.kind,
                        super::R2oQuicCandidateKind::FragmentShape(_)
                    ) && !control_passed
                    {
                        continue;
                    }
                    let (control, frag, ttl, copies, split, benign, udplen, length) =
                        ask_fields(candidate.kind);
                    output.push_str(&format!(
                        "ask control={control} frag={frag} ttl={ttl} copies={copies} split={split} benign={benign} udplen={udplen} blob_len={length}\n"
                    ));
                    asked += 1;
                    let pass = probe_pass(scenario, candidate.kind);
                    if matches!(candidate.kind, super::R2oQuicCandidateKind::FragmentControl) {
                        control_passed = pass == 3;
                        continue;
                    }
                    if pass == 3 {
                        selected = Some(candidate.kind);
                        break;
                    }
                }
            }

            if selected.is_none() {
                ran_fallback = true;
                for candidate in super::r2o_quic_original_fallback_candidates(true, false, true) {
                    let (control, frag, ttl, copies, split, benign, udplen, length) =
                        ask_fields(candidate.kind);
                    output.push_str(&format!(
                        "ask control={control} frag={frag} ttl={ttl} copies={copies} split={split} benign={benign} udplen={udplen} blob_len={length}\n"
                    ));
                    asked += 1;
                }
            }

            let (strategy, kind, copies, ttl, frag, udplen, length) = match selected {
                Some(kind) => selected_fields(kind),
                None if ran_fallback => ("ladder", "none", 0, 0, 0, 0, 0),
                None => ("none", "none", 0, 0, 0, 0, 0),
            };
            output.push_str(&format!(
                "selected {label} strategy={strategy} kind={kind} copies={copies} ttl={ttl} frag={frag} udplen={udplen} blob_len={length} trace={asked} probes={}\n",
                asked * 3
            ));
        }

        if let Some(path) = std::env::var_os("R2O_QUIC_STRATEGY_ARMS_OUTPUT") {
            std::fs::write(path, &output).unwrap();
        }
        print!("{output}");
    }

    #[test]
    fn quic_ask_q_decisions_match_c() {
        use r2o_core::quic::R2oQuicDataVerdict;
        use r2o_core::quic::R2oQuicDataVerdict::{NoHandshake, NotRun, Pass};

        #[derive(Clone, Copy)]
        struct Case {
            label: &'static str,
            pass: usize,
            sent: usize,
            err: usize,
            data: R2oQuicDataVerdict,
            budget: bool,
        }

        let mut output = String::new();
        for case in [
            Case {
                label: "budget",
                pass: 3,
                sent: 3,
                err: 0,
                data: Pass,
                budget: true,
            },
            Case {
                label: "unsent",
                pass: 0,
                sent: 2,
                err: 0,
                data: NotRun,
                budget: false,
            },
            Case {
                label: "err",
                pass: 0,
                sent: 3,
                err: 1,
                data: NotRun,
                budget: false,
            },
            Case {
                label: "no",
                pass: 0,
                sent: 3,
                err: 0,
                data: NotRun,
                budget: false,
            },
            Case {
                label: "partial",
                pass: 1,
                sent: 3,
                err: 0,
                data: NotRun,
                budget: false,
            },
            Case {
                label: "yes",
                pass: 3,
                sent: 3,
                err: 0,
                data: Pass,
                budget: false,
            },
            Case {
                label: "nohandshake",
                pass: 3,
                sent: 3,
                err: 0,
                data: NoHandshake,
                budget: false,
            },
            Case {
                label: "notrun",
                pass: 3,
                sent: 3,
                err: 0,
                data: NotRun,
                budget: false,
            },
        ] {
            let mut measured = usize::from(case.sent == 3 && case.err == 0);
            let mut retry = 0_usize;
            let mut nm = 0_u8;
            let mut probes = case.sent;
            let mut progress = case.sent;
            let mut ok = false;
            if case.budget {
                measured = 0;
                nm = 2;
                probes = 0;
                progress = 0;
            } else {
                let filter = super::r2o_quic_filter_round_decision(
                    case.pass,
                    if measured == 1 { 3 } else { 0 },
                    0,
                    3,
                );
                let verdict = (filter == super::R2oQuicFilterDecision::Pass).then_some(case.data);
                let decision = super::r2o_quic_strategy_attempt_decision(filter, verdict, 0);
                ok = decision == super::R2oQuicFilterDecision::Pass;
                retry = usize::from(decision == super::R2oQuicFilterDecision::Retry);
                if measured == 0 {
                    nm = 3;
                }
                if filter == super::R2oQuicFilterDecision::Pass && case.data == NotRun {
                    measured = 0;
                    retry = 1;
                    nm = 3;
                }
            }
            output.push_str(&format!(
                "askq {} ok={} measured={measured} retry={retry} nm={nm} probes={probes} trace=1 spent=0 progress={progress}\n",
                case.label,
                u8::from(ok)
            ));
        }
        if let Some(path) = std::env::var_os("R2O_QUIC_ASKQ_OUTPUT") {
            std::fs::write(path, &output).unwrap();
        }
        print!("{output}");
    }

    #[test]
    fn quic_question_plan_matches_c() {
        fn body(text: &str) -> &str {
            text.split_once("\nproto udp quic\n")
                .map(|(_, body)| body)
                .unwrap_or("")
        }
        fn dump(output: &mut String, label: &str, text: Option<&str>) {
            match text {
                Some(text) => {
                    output.push_str(&format!("--{label} rc=0--\n{}", body(text)));
                }
                None => output.push_str(&format!("--{label} rc=-1--\n")),
            }
        }

        let mut output = String::new();
        let candidates = super::r2o_quic_discovery_candidates(None, true);
        let udplen = candidates
            .iter()
            .find(|candidate| candidate.kind == super::R2oQuicCandidateKind::UdpLength)
            .and_then(|candidate| candidate.plan_text.as_deref());
        let split = candidates
            .iter()
            .find(|candidate| candidate.kind == super::R2oQuicCandidateKind::SplitCrypto)
            .and_then(|candidate| candidate.plan_text.as_deref());
        dump(&mut output, "udplen", udplen);
        dump(&mut output, "split", split);
        for shape in 1..=4_u8 {
            let directives = format!("ipfrag {shape}\n");
            let text = super::r2o_quic_plan_text_from_state(&super::R2oQuicPlanState {
                kind: Some(super::R2oQuicCandidateKind::FragmentShape(shape)),
                directives: &directives,
                plan_id: None,
                udplen: 0,
                junk: false,
                non_original: false,
                frag_survives: true,
            })
            .ok();
            dump(&mut output, &format!("frag{shape}"), text.as_deref());
        }
        let fallback = super::r2o_quic_original_fallback_candidates(false, false, false);
        let ttl = fallback
            .iter()
            .find(|candidate| candidate.kind == super::R2oQuicCandidateKind::OriginalTtl(3))
            .and_then(|candidate| candidate.plan_text.as_deref());
        dump(&mut output, "ttl3", ttl);

        if let Some(path) = std::env::var_os("R2O_QUIC_QUESTION_PLAN_OUTPUT") {
            std::fs::write(path, &output).unwrap();
        }
        print!("{output}");
    }
}
