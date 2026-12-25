//! Наблюдение молчания IPv4-потоков Discord voice.

use crate::flow_capacity::R2oFlowCapacity;
use r2o_core::addr::Address;
use r2o_core::capacity::{CapacityPolicy, CapacityRelease, MaintenanceBudget, maintain_slab_map};
use r2o_core::control::{
    AppliedEvent, KEY_LEN, R2oVoiceDiscoveryObservation, R2oVoiceSuspectEvent,
};
use r2o_core::packet::PacketView;
use r2o_core::slab_map::SlabMap;
use std::collections::HashMap;
use std::time::{Duration, Instant};

const VOICE_SILENCE: Duration = Duration::from_secs(2);
const DISCOVERY_START_SILENCE: Duration = Duration::from_millis(500);
const VOICE_IDLE: Duration = Duration::from_secs(120);
const VOICE_TRIAL_LIMIT: usize = 1024;
/// Срок ожидания ответа после исполнения временного голосового плана.
pub const VOICE_TRIAL_TTL: Duration = Duration::from_secs(120);
const VOICE_RTP_PROOF_PACKETS: u8 = r2o_core::control::VOICE_RTP_PROOF_MIN_PACKETS;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Endpoint {
    address: Address,
    port: u16,
}

impl Endpoint {
    fn order_key(self) -> (u8, [u8; 16], u16) {
        (self.address.family(), self.address.bytes(), self.port)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct FlowKey {
    low: Endpoint,
    high: Endpoint,
}

impl FlowKey {
    fn new(source: Endpoint, destination: Endpoint) -> (Self, bool) {
        if source.order_key() <= destination.order_key() {
            (
                Self {
                    low: source,
                    high: destination,
                },
                true,
            )
        } else {
            (
                Self {
                    low: destination,
                    high: source,
                },
                false,
            )
        }
    }

    fn wire_key(self) -> [u8; KEY_LEN] {
        let mut key = [0; KEY_LEN];
        key[0] = self.low.address.family();
        key[1..17].copy_from_slice(&self.low.address.bytes());
        key[17..33].copy_from_slice(&self.high.address.bytes());
        key[33..35].copy_from_slice(&self.low.port.to_be_bytes());
        key[35..37].copy_from_slice(&self.high.port.to_be_bytes());
        key[37] = 17;
        key
    }
}

bitflags::bitflags! {
    /// Признаки состояния голосового UDP-потока.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    struct VoiceFlowFlags: u8 {
        const CLIENT_IS_LOW = 1 << 0;
        const DISCOVERY_PENDING = 1 << 1;
        const HAS_FOLLOWUP = 1 << 2;
        const SUSPECTED = 1 << 3;
    }
}

struct FlowState {
    client: Endpoint,
    server: Endpoint,
    voice_ssrc: Option<[u8; 4]>,
    stun_ids: Option<Box<std::collections::VecDeque<[u8; 12]>>>,
    discovery_observation: DiscordDiscoveryObservation,
    unanswered_since: Option<Instant>,
    last_seen: Instant,
    flags: VoiceFlowFlags,
}

#[derive(Clone, Copy)]
enum DiscordDiscoveryObservation {
    Unavailable,
    RequestSeen,
    RequestAccepted(Option<Instant>),
    Tagged { generation: u64, connection: u64 },
}

#[derive(Clone, Copy)]
pub struct DiscordDiscoveryPacket {
    key: FlowKey,
    ssrc: [u8; 4],
    answer_generation: Option<u64>,
}

/// Ограниченное состояние для наблюдения за голосовыми UDP-потоками.
pub struct R2oVoiceSessions {
    flows: SlabMap<FlowKey, FlowState>,
    flows_release: CapacityRelease,
    flow_limit: usize,
    r2o_idle_timeout: Duration,
    next_observation_generation: u64,
    next_discovery_check: Option<Instant>,
}

struct PendingVoiceProof {
    client: Endpoint,
    server: Endpoint,
    proof: PendingVoiceProofKind,
    trial_id: [u8; 16],
    expires: Instant,
    response_confirmed: bool,
    response_event: Option<r2o_core::control::R2oVoiceProofEvent>,
    stun_execution: Option<Box<AppliedEvent>>,
    client_ssrc: Option<[u8; 4]>,
    outbound: RtpSequenceProgress,
    inbound: RtpSequenceProgress,
}

#[derive(Clone, Copy, PartialEq)]
enum PendingVoiceProofKind {
    DiscordDiscovery { ssrc: [u8; 4] },
    StunBinding { transaction_id: [u8; 12] },
}

fn discord_discovery_address(payload: &[u8], ssrc: &[u8; 4]) -> Option<(std::net::Ipv4Addr, u16)> {
    if !r2o_core::stun::is_discord_ip_discovery_response(payload, ssrc) {
        return None;
    }
    let mapped_end = payload[8..72].iter().position(|byte| *byte == 0)? + 8;
    let mapped_ip = std::str::from_utf8(&payload[8..mapped_end])
        .ok()?
        .parse()
        .ok()?;
    let mapped_port = u16::from_be_bytes([payload[72], payload[73]]);
    Some((mapped_ip, mapped_port))
}

#[derive(Default)]
struct RtpSequenceProgress {
    ssrc: Option<[u8; 4]>,
    last_sequence: Option<u16>,
    packets: u8,
}

impl RtpSequenceProgress {
    fn observe(&mut self, ssrc: [u8; 4], sequence: u16) {
        match (self.ssrc, self.last_sequence) {
            (Some(current_ssrc), Some(last_sequence)) if current_ssrc == ssrc => {
                let advance = sequence.wrapping_sub(last_sequence);
                if advance == 0 || advance >= 0x8000 {
                    return;
                }
                self.last_sequence = Some(sequence);
                self.packets = self.packets.saturating_add(1).min(VOICE_RTP_PROOF_PACKETS);
            }
            _ => {
                self.ssrc = Some(ssrc);
                self.last_sequence = Some(sequence);
                self.packets = 1;
            }
        }
    }
}

struct RtpHeader {
    ssrc: [u8; 4],
    sequence: u16,
}

fn parse_rtp_header(payload: &[u8]) -> Option<RtpHeader> {
    if payload.len() < 12 || payload[0] >> 6 != 2 {
        return None;
    }
    // При мультиплексировании RTCP типы полезной нагрузки RTP 64–95 перекрывают типы пакетов RTCP.
    if (64..=95).contains(&(payload[1] & 0x7f)) {
        return None;
    }
    let csrc_count = usize::from(payload[0] & 0x0f);
    let mut header_length = 12_usize.checked_add(csrc_count.checked_mul(4)?)?;
    if header_length > payload.len() {
        return None;
    }
    if payload[0] & 0x10 != 0 {
        let extension = payload.get(header_length..header_length.checked_add(4)?)?;
        let extension_words = usize::from(u16::from_be_bytes([extension[2], extension[3]]));
        header_length = header_length.checked_add(4 + extension_words.checked_mul(4)?)?;
        if header_length > payload.len() {
            return None;
        }
    }
    let padding = if payload[0] & 0x20 != 0 {
        let padding = usize::from(*payload.last()?);
        if padding == 0 {
            return None;
        }
        padding
    } else {
        0
    };
    if padding > payload.len().saturating_sub(header_length)
        || payload.len().saturating_sub(header_length + padding) == 0
    {
        return None;
    }
    Some(RtpHeader {
        ssrc: payload[8..12].try_into().ok()?,
        sequence: u16::from_be_bytes([payload[2], payload[3]]),
    })
}

/// Ждёт валидный Discovery-ответ только для успешно исполненного временного плана.
#[derive(Default)]
pub struct R2oVoiceTrialProofs {
    pending: HashMap<FlowKey, PendingVoiceProof>,
}

impl R2oVoiceTrialProofs {
    pub fn note_applied(&mut self, packet: &[u8], event: &AppliedEvent, now: Instant) -> bool {
        if event.binding.kind != 2
            || event.binding.shape != r2o_core::control::SHAPE_VOICE
            || !event.binding.temporary
            || event.trial_id.iter().all(|byte| *byte == 0)
        {
            return false;
        }
        let Some(view) = PacketView::parse(packet).filter(|view| {
            view.family == event.binding.family
                && view.protocol == 17
                && view.fragment & 0x3fff == 0
        }) else {
            return false;
        };
        let Some(udp) = packet.get(view.l4_offset..view.total_len) else {
            return false;
        };
        if udp.len() < 8 {
            return false;
        }
        let source = Endpoint {
            address: view.src,
            port: u16::from_be_bytes([udp[0], udp[1]]),
        };
        let destination = Endpoint {
            address: view.dst,
            port: u16::from_be_bytes([udp[2], udp[3]]),
        };
        let Some(payload_range) = view.udp_payload_range(packet) else {
            return false;
        };
        let Some(payload) = packet.get(payload_range) else {
            return false;
        };
        let mut stun_execution = None;
        let proof = if view.family == 4 && r2o_core::stun::is_discord_ip_discovery_request(payload)
        {
            PendingVoiceProofKind::DiscordDiscovery {
                ssrc: payload[4..8]
                    .try_into()
                    .expect("SSRC Discovery имеет 4 байта"),
            }
        } else if r2o_core::stun::is_binding_request(payload) {
            let Some(transaction_id) = payload.get(8..20).and_then(|bytes| bytes.try_into().ok())
            else {
                return false;
            };
            if view.family != 4
                || !r2o_core::stun::is_discord_voice_request(payload, destination.port)
            {
                if !event.is_stun_trial_execution() {
                    return false;
                }
                stun_execution = Some(Box::new(event.clone()));
            }
            PendingVoiceProofKind::StunBinding { transaction_id }
        } else {
            return false;
        };
        let client_ssrc = match proof {
            PendingVoiceProofKind::DiscordDiscovery { ssrc } => Some(ssrc),
            PendingVoiceProofKind::StunBinding { .. } => None,
        };
        let (key, _) = FlowKey::new(source, destination);
        if key.wire_key() != event.key {
            return false;
        }
        self.pending.retain(|_, pending| pending.expires > now);
        if !self.pending.contains_key(&key) && self.pending.len() >= VOICE_TRIAL_LIMIT {
            return false;
        }
        if let Some(pending) = self.pending.get_mut(&key).filter(|pending| {
            pending.trial_id == event.trial_id
                && pending.proof == proof
                && pending.response_confirmed
                && pending.stun_execution == stun_execution
        }) {
            pending.expires = now + VOICE_TRIAL_TTL;
            return true;
        }
        self.pending.insert(
            key,
            PendingVoiceProof {
                client: source,
                server: destination,
                proof,
                trial_id: event.trial_id,
                expires: now + VOICE_TRIAL_TTL,
                response_confirmed: false,
                response_event: None,
                stun_execution,
                client_ssrc,
                outbound: RtpSequenceProgress::default(),
                inbound: RtpSequenceProgress::default(),
            },
        );
        true
    }

    #[cfg(test)]
    fn observe_response(
        &mut self,
        packet: &[u8],
        now: Instant,
    ) -> Option<r2o_core::control::R2oVoiceProofEvent> {
        self.observe_response_with_stun_evidence(packet, now, || true)
    }

    pub fn observe_response_with_stun_evidence(
        &mut self,
        packet: &[u8],
        now: Instant,
        address_stun_provable: impl FnOnce() -> bool,
    ) -> Option<r2o_core::control::R2oVoiceProofEvent> {
        let view = PacketView::parse(packet)
            .filter(|view| view.protocol == 17 && view.fragment & 0x3fff == 0)?;
        let udp = packet.get(view.l4_offset..view.total_len)?;
        if udp.len() < 8 {
            return None;
        }
        let source = Endpoint {
            address: view.src,
            port: u16::from_be_bytes([udp[0], udp[1]]),
        };
        let destination = Endpoint {
            address: view.dst,
            port: u16::from_be_bytes([udp[2], udp[3]]),
        };
        let (key, _) = FlowKey::new(source, destination);
        if self
            .pending
            .get(&key)
            .is_some_and(|pending| pending.expires <= now)
        {
            self.pending.remove(&key);
            return None;
        }
        let pending = self.pending.get_mut(&key)?;
        if pending.response_confirmed {
            return None;
        }
        if source != pending.server || destination != pending.client {
            return None;
        }
        let payload = packet.get(view.udp_payload_range(packet)?)?;
        let proof = match pending.proof {
            PendingVoiceProofKind::DiscordDiscovery { ssrc } => {
                let (mapped_ip, mapped_port) = discord_discovery_address(payload, &ssrc)?;
                r2o_core::control::R2oVoiceProofKind::DiscordDiscovery {
                    mapped_ip,
                    mapped_port,
                }
            }
            PendingVoiceProofKind::StunBinding { transaction_id } => {
                if pending.stun_execution.is_some() {
                    pending.response_confirmed = address_stun_provable()
                        && r2o_core::stun::verified_binding_address(payload, &transaction_id)
                            .is_some();
                    return None;
                }
                if !r2o_core::stun::is_binding_response_for(payload, &transaction_id) {
                    return None;
                }
                r2o_core::control::R2oVoiceProofKind::StunBinding
            }
        };
        let event = r2o_core::control::R2oVoiceProofEvent {
            key: key.wire_key(),
            trial_id: pending.trial_id,
            proof,
        };
        pending.response_confirmed = true;
        pending.response_event = Some(event.clone());
        Some(event)
    }

    /// Учесть принятый NFQUEUE-пакет и подтвердить RTP только при прогрессе в обоих направлениях.
    pub fn observe_forwarded_rtp_packet(
        &mut self,
        packet: &[u8],
        now: Instant,
    ) -> Option<r2o_core::control::R2oVoiceProofEvent> {
        let view = PacketView::parse(packet).filter(|view| {
            view.family == 4 && view.protocol == 17 && view.fragment & 0x3fff == 0
        })?;
        let udp = packet.get(view.l4_offset..view.total_len)?;
        if udp.len() < 8 {
            return None;
        }
        let source = Endpoint {
            address: view.src,
            port: u16::from_be_bytes([udp[0], udp[1]]),
        };
        let destination = Endpoint {
            address: view.dst,
            port: u16::from_be_bytes([udp[2], udp[3]]),
        };
        let (key, _) = FlowKey::new(source, destination);
        if self
            .pending
            .get(&key)
            .is_some_and(|pending| pending.expires <= now)
        {
            self.pending.remove(&key);
            return None;
        }
        let pending = self.pending.get_mut(&key)?;
        if !pending.response_confirmed || pending.stun_execution.is_some() {
            return None;
        }
        let header = parse_rtp_header(packet.get(view.udp_payload_range(packet)?)?)?;
        if source == pending.client && destination == pending.server {
            if pending
                .client_ssrc
                .is_some_and(|expected| expected != header.ssrc)
            {
                return None;
            }
            pending.client_ssrc.get_or_insert(header.ssrc);
            pending.outbound.observe(header.ssrc, header.sequence);
        } else if source == pending.server && destination == pending.client {
            pending.inbound.observe(header.ssrc, header.sequence);
        } else {
            return None;
        }
        if pending.outbound.packets < VOICE_RTP_PROOF_PACKETS
            || pending.inbound.packets < VOICE_RTP_PROOF_PACKETS
            || pending.response_event.is_some()
        {
            return None;
        }
        Some(r2o_core::control::R2oVoiceProofEvent {
            key: key.wire_key(),
            trial_id: pending.trial_id,
            proof: r2o_core::control::R2oVoiceProofKind::RtpMedia {
                outbound_packets: pending.outbound.packets,
                inbound_packets: pending.inbound.packets,
            },
        })
    }

    /// Возвращает события, которые ещё не удалось поставить в управляющий канал.
    pub fn pending_proof_events(
        &mut self,
        now: Instant,
    ) -> Vec<r2o_core::control::R2oVoiceProofEvent> {
        self.pending.retain(|_, pending| pending.expires > now);
        self.pending
            .iter()
            .filter_map(|(key, pending)| {
                if let Some(event) = &pending.response_event {
                    return Some(event.clone());
                }
                (pending.response_confirmed
                    && pending.outbound.packets >= VOICE_RTP_PROOF_PACKETS
                    && pending.inbound.packets >= VOICE_RTP_PROOF_PACKETS)
                    .then(|| r2o_core::control::R2oVoiceProofEvent {
                        key: key.wire_key(),
                        trial_id: pending.trial_id,
                        proof: r2o_core::control::R2oVoiceProofKind::RtpMedia {
                            outbound_packets: pending.outbound.packets,
                            inbound_packets: pending.inbound.packets,
                        },
                    })
            })
            .collect()
    }

    pub fn pending_stun_exchanges(&self) -> impl Iterator<Item = &AppliedEvent> {
        self.pending.values().filter_map(|pending| {
            if pending.response_confirmed {
                pending.stun_execution.as_deref()
            } else {
                None
            }
        })
    }

    pub fn acknowledge_stun_exchange(&mut self, event: &AppliedEvent) {
        self.pending
            .retain(|_, pending| pending.stun_execution.as_deref() != Some(event));
    }

    /// Удалить или продвинуть доказательство только после постановки в управляющий канал.
    pub fn acknowledge_proof_event(
        &mut self,
        event: &r2o_core::control::R2oVoiceProofEvent,
    ) -> bool {
        let Some(key) = self.pending.iter().find_map(|(key, pending)| {
            (key.wire_key() == event.key && pending.trial_id == event.trial_id).then_some(*key)
        }) else {
            return false;
        };
        match event.proof {
            r2o_core::control::R2oVoiceProofKind::DiscordDiscovery { .. }
            | r2o_core::control::R2oVoiceProofKind::StunBinding => {
                let Some(pending) = self.pending.get_mut(&key) else {
                    return false;
                };
                if pending.response_event.as_ref() != Some(event) {
                    return false;
                }
                pending.response_event = None;
                true
            }
            r2o_core::control::R2oVoiceProofKind::RtpMedia { .. } => {
                self.pending.remove(&key).is_some()
            }
        }
    }

    /// Удалить RTP-доказательство после его постановки в управляющий канал.
    pub fn acknowledge_rtp_proof(&mut self, event: &r2o_core::control::R2oVoiceProofEvent) -> bool {
        matches!(
            event.proof,
            r2o_core::control::R2oVoiceProofKind::RtpMedia { .. }
        ) && self.acknowledge_proof_event(event)
    }
}

impl R2oVoiceSessions {
    /// Адаптивно освободить избыточную ёмкость голосовой таблицы после пиков.
    pub fn maintain(&mut self, now: Instant, budget: &mut MaintenanceBudget) {
        maintain_slab_map(
            &mut self.flows,
            &mut self.flows_release,
            now,
            CapacityPolicy::STREAMING,
            budget,
        );
    }

    /// Создать состояние с тем же пределом потоков, что и у UDP-таблицы.
    pub fn try_with_capacity(
        flow_capacity: R2oFlowCapacity,
    ) -> Result<Self, std::collections::TryReserveError> {
        let flow_limit = flow_capacity.limit();
        Ok(Self {
            flows: SlabMap::new(),
            flows_release: CapacityRelease::default(),
            flow_limit,
            r2o_idle_timeout: VOICE_IDLE,
            next_observation_generation: 1,
            next_discovery_check: None,
        })
    }

    /// Настроить срок хранения состояния голосовых UDP-потоков.
    pub fn r2o_set_idle_timeout(&mut self, timeout: Duration) {
        self.r2o_idle_timeout = timeout;
    }

    #[cfg(test)]
    fn observe_packet(&mut self, packet: &[u8], now: Instant) {
        let _ = self.observe_packet_for_discovery(packet, now);
    }

    /// Забудьте о предыдущем выполнении, даже если выбор для этого нового запроса не удался.
    pub fn observe_with_trials(
        &mut self,
        packet: &[u8],
        now: Instant,
        proofs: &mut R2oVoiceTrialProofs,
    ) -> (Option<DiscordDiscoveryPacket>, bool) {
        let mut changed = None;
        let observation = self.observe_request(packet, now, &mut changed);
        if let Some(key) = changed {
            // Сообщения поддержки активности ICE могут перекрывать пробную версию IP Discovery.
            // Только фактическое новое Открытие или новый поток лишает законной силы его
            // свидетельства.
            let keep_discovery = observation.is_none()
                && self
                    .flows
                    .get(&key)
                    .is_some_and(|flow| flow.voice_ssrc.is_some())
                && proofs.pending.get(&key).is_some_and(|p| {
                    matches!(p.proof, PendingVoiceProofKind::DiscordDiscovery { .. })
                });
            if !keep_discovery {
                proofs.pending.remove(&key);
            }
        }
        (observation, changed.is_some())
    }

    /// Запомнить движение потока и выделить Discord Discovery для проверки вердикта.
    pub fn observe_packet_for_discovery(
        &mut self,
        packet: &[u8],
        now: Instant,
    ) -> Option<DiscordDiscoveryPacket> {
        self.observe_request(packet, now, &mut None)
    }

    fn observe_request(
        &mut self,
        packet: &[u8],
        now: Instant,
        changed: &mut Option<FlowKey>,
    ) -> Option<DiscordDiscoveryPacket> {
        let view = PacketView::parse(packet).filter(|view| {
            view.protocol == 17 && view.family == 4 && view.fragment & 0x3fff == 0
        })?;
        let udp = packet.get(view.l4_offset..view.total_len)?;
        if udp.len() < 8 {
            return None;
        }
        let source = Endpoint {
            address: view.src,
            port: u16::from_be_bytes([udp[0], udp[1]]),
        };
        let destination = Endpoint {
            address: view.dst,
            port: u16::from_be_bytes([udp[2], udp[3]]),
        };
        let payload = packet.get(view.udp_payload_range(packet)?)?;
        let (key, client_is_low) = FlowKey::new(source, destination);
        let voice_ssrc = r2o_core::stun::is_discord_ip_discovery_request(payload).then(|| {
            payload[4..8]
                .try_into()
                .expect("Discord Discovery SSRC состоит из четырёх байтов")
        });
        let is_voice_request = r2o_core::stun::is_discord_voice_request(payload, destination.port);

        let idle_timeout = self.r2o_idle_timeout;
        let expired =
            |flow: &FlowState| now.saturating_duration_since(flow.last_seen) >= idle_timeout;
        if is_voice_request {
            // Таблица растёт по мере появления потоков; нехватка памяти равна отказу по ёмкости.
            let at_capacity = self.flows.len() >= self.flow_limit
                || (!self.flows.contains_key(&key) && self.flows.try_reserve(1).is_err());
            let new_flow = || {
                let mut flags = if client_is_low {
                    VoiceFlowFlags::CLIENT_IS_LOW
                } else {
                    VoiceFlowFlags::empty()
                };
                flags.set(VoiceFlowFlags::DISCOVERY_PENDING, voice_ssrc.is_some());
                FlowState {
                    client: source,
                    server: destination,
                    voice_ssrc,
                    stun_ids: None,
                    discovery_observation: if voice_ssrc.is_some() {
                        DiscordDiscoveryObservation::RequestSeen
                    } else {
                        DiscordDiscoveryObservation::Unavailable
                    },
                    unanswered_since: Some(now),
                    last_seen: now,
                    flags,
                }
            };
            let flow = if let Some(flow) = self.flows.get_mut(&key) {
                // Срок состояния определяется последним пакетом, даже если
                // очередной обход таблицы ещё не успел его удалить.
                if expired(flow) {
                    *changed = Some(key);
                    // При повторном использовании того же SSRC поздние ответы неразличимы.
                    let reused_ssrc = voice_ssrc.is_some() && flow.voice_ssrc == voice_ssrc;
                    let mut replacement = new_flow();
                    if reused_ssrc {
                        replacement.discovery_observation =
                            DiscordDiscoveryObservation::Unavailable;
                    }
                    *flow = replacement;
                } else if source == flow.client && destination == flow.server {
                    if voice_ssrc.is_some()
                        && (flow.voice_ssrc != voice_ssrc
                            || !flow.flags.contains(VoiceFlowFlags::DISCOVERY_PENDING))
                    {
                        *flow = new_flow();
                        *changed = Some(key);
                    } else {
                        flow.flags.insert(VoiceFlowFlags::HAS_FOLLOWUP);
                        flow.unanswered_since.get_or_insert(now);
                        flow.last_seen = now;
                    }
                } else {
                    flow.discovery_observation = DiscordDiscoveryObservation::Unavailable;
                }
                flow
            } else {
                if at_capacity {
                    return None;
                }
                *changed = Some(key);
                self.flows.insert(key, new_flow());
                self.flows.get_mut(&key)?
            };
            if source != flow.client {
                return None;
            }
            if voice_ssrc.is_none() {
                let id: [u8; 12] = payload.get(8..20)?.try_into().ok()?;
                let ids = flow
                    .stun_ids
                    .get_or_insert_with(|| Box::new(std::collections::VecDeque::with_capacity(4)));
                if !ids.contains(&id) {
                    if ids.len() == 4 {
                        ids.pop_front();
                    }
                    ids.push_back(id);
                    *changed = Some(key);
                }
                // Меняйте идентификаторы для корреляции ответов, сохраняйте таймер молчания во
                // время попыток ICE.
                return None;
            }
            if matches!(
                flow.discovery_observation,
                DiscordDiscoveryObservation::RequestSeen
            ) {
                return Some(DiscordDiscoveryPacket {
                    key,
                    ssrc: voice_ssrc?,
                    answer_generation: None,
                });
            }
            return None;
        }

        let flow = self.flows.get_mut(&key).filter(|flow| !expired(flow))?;
        let mut answer = None;
        if source == flow.client && destination == flow.server {
            flow.flags.insert(VoiceFlowFlags::HAS_FOLLOWUP);
            flow.unanswered_since.get_or_insert(now);
        } else if source == flow.server && destination == flow.client {
            if payload.starts_with(&[0, 2, 0, 70]) {
                let ssrc = flow.voice_ssrc?;
                discord_discovery_address(payload, &ssrc)?;
            } else if payload.get(4..8) == Some(&[0x21, 0x12, 0xa4, 0x42]) {
                let ids = flow.stun_ids.as_mut()?;
                if !ids.iter().any(|id| {
                    r2o_core::stun::is_binding_response_for(payload, id)
                        || r2o_core::stun::is_binding_error_for(payload, id)
                }) {
                    return None;
                }
                ids.clear();
                if flow.flags.contains(VoiceFlowFlags::DISCOVERY_PENDING) {
                    return None;
                }
            }
            flow.flags.remove(VoiceFlowFlags::DISCOVERY_PENDING);
            flow.unanswered_since = None;
            flow.flags.remove(VoiceFlowFlags::SUSPECTED);
            flow.flags.remove(VoiceFlowFlags::HAS_FOLLOWUP);
            if let DiscordDiscoveryObservation::RequestAccepted(deadline) =
                &mut flow.discovery_observation
            {
                *deadline = None;
            }
            if let DiscordDiscoveryObservation::Tagged { generation, .. } =
                flow.discovery_observation
                && view.fragment & 0x3fff == 0
                && let Some(ssrc) = flow.voice_ssrc
                && discord_discovery_address(payload, &ssrc).is_some()
            {
                answer = Some(DiscordDiscoveryPacket {
                    key,
                    ssrc,
                    answer_generation: Some(generation),
                });
            }
        } else {
            return None;
        }
        flow.last_seen = now;
        answer
    }

    /// Метка действует только после приёма пары кадров в очередь текущего соединения.
    pub fn tag_discovery_suspect(
        &mut self,
        suspect: &R2oVoiceSuspectEvent,
        connection: u64,
        publish: impl FnOnce(&R2oVoiceDiscoveryObservation) -> bool,
    ) -> bool {
        let Some(key) = self.flows.keys().copied().find(|key| {
            key.wire_key() == suspect.key
                && self.flows.get(key).is_some_and(|flow| {
                    flow.flags.contains(VoiceFlowFlags::CLIENT_IS_LOW) == suspect.client_is_low
                })
        }) else {
            return false;
        };
        let Some(flow) = self.flows.get_mut(&key) else {
            return false;
        };
        if flow.flags.contains(VoiceFlowFlags::SUSPECTED)
            || !matches!(
                flow.discovery_observation,
                DiscordDiscoveryObservation::RequestAccepted(_)
            )
        {
            return false;
        }
        let generation = self.next_observation_generation;
        let Some(next_generation) = generation.checked_add(1) else {
            return false;
        };
        let observation = R2oVoiceDiscoveryObservation {
            flow: suspect.clone(),
            generation,
            answered: false,
        };
        if !publish(&observation) {
            return false;
        }
        self.next_observation_generation = next_generation;
        flow.discovery_observation = DiscordDiscoveryObservation::Tagged {
            generation,
            connection,
        };
        true
    }

    /// Учитывать исходный пакет только после успешного обычного NF_ACCEPT.
    pub fn observe_accepted_discovery(
        &mut self,
        packet: DiscordDiscoveryPacket,
        connection: u64,
    ) -> Option<R2oVoiceDiscoveryObservation> {
        let flow = self.flows.get_mut(&packet.key)?;
        if flow.voice_ssrc != Some(packet.ssrc) {
            return None;
        }
        match flow.discovery_observation {
            DiscordDiscoveryObservation::RequestSeen if packet.answer_generation.is_none() => {
                let deadline = flow
                    .unanswered_since
                    .map(|first| first + DISCOVERY_START_SILENCE);
                flow.discovery_observation = DiscordDiscoveryObservation::RequestAccepted(deadline);
                if let Some(deadline) = deadline {
                    self.next_discovery_check = Some(
                        self.next_discovery_check
                            .map_or(deadline, |next| next.min(deadline)),
                    );
                }
                None
            }
            DiscordDiscoveryObservation::Tagged {
                generation,
                connection: owner,
            } if connection == owner && packet.answer_generation == Some(generation) => {
                flow.discovery_observation = DiscordDiscoveryObservation::Unavailable;
                Some(R2oVoiceDiscoveryObservation {
                    flow: R2oVoiceSuspectEvent {
                        key: packet.key.wire_key(),
                        client_is_low: flow.flags.contains(VoiceFlowFlags::CLIENT_IS_LOW),
                    },
                    generation,
                    answered: true,
                })
            }
            _ => None,
        }
    }

    pub fn next_discovery_check(&self) -> Option<Instant> {
        self.next_discovery_check
    }

    /// Выдать одно подозрение после наблюдаемого обратного пути и истёкшего окна молчания.
    pub fn sweep(
        &mut self,
        now: Instant,
        reverse_queue_visible: bool,
    ) -> Vec<R2oVoiceSuspectEvent> {
        let mut events = Vec::new();
        self.next_discovery_check = None;
        if reverse_queue_visible {
            let keys: Vec<FlowKey> = self.flows.keys().copied().collect();
            for key in keys {
                let Some(flow) = self.flows.get_mut(&key) else {
                    continue;
                };
                if flow.flags.contains(VoiceFlowFlags::SUSPECTED) {
                    continue;
                }
                let deadline = match flow.discovery_observation {
                    // Первый запрос уже отправлен. Замер можно начать до повтора клиента.
                    DiscordDiscoveryObservation::RequestAccepted(Some(deadline)) => Some(deadline),
                    _ if flow.flags.contains(VoiceFlowFlags::HAS_FOLLOWUP) => {
                        flow.unanswered_since.map(|first| first + VOICE_SILENCE)
                    }
                    _ => None,
                };
                let Some(deadline) = deadline else { continue };
                if now < deadline {
                    if matches!(
                        flow.discovery_observation,
                        DiscordDiscoveryObservation::RequestAccepted(Some(_))
                    ) {
                        self.next_discovery_check = Some(
                            self.next_discovery_check
                                .map_or(deadline, |next| next.min(deadline)),
                        );
                    }
                    continue;
                }
                events.push(R2oVoiceSuspectEvent {
                    key: key.wire_key(),
                    client_is_low: flow.flags.contains(VoiceFlowFlags::CLIENT_IS_LOW),
                });
            }
        }
        self.expire(now);
        events
    }

    /// Отметить событие отправленным только после успешной передачи контроллеру.
    pub fn mark_suspected(&mut self, key: &[u8; KEY_LEN]) {
        let Some(flow_key) = self
            .flows
            .keys()
            .copied()
            .find(|flow_key| flow_key.wire_key() == *key)
        else {
            return;
        };
        if let Some(flow) = self.flows.get_mut(&flow_key)
            && !flow.flags.contains(VoiceFlowFlags::SUSPECTED)
        {
            flow.flags.insert(VoiceFlowFlags::SUSPECTED);
            crate::session_stats::r2o_note_session_suspect();
        }
    }

    /// Повторно выдавать неразрешённые потоки после возврата control-соединения.
    pub fn rearm_pending_suspicions(&mut self) {
        for flow in self.flows.values_mut() {
            flow.flags.remove(VoiceFlowFlags::SUSPECTED);
            if matches!(
                flow.discovery_observation,
                DiscordDiscoveryObservation::Tagged { .. }
            ) {
                flow.discovery_observation = DiscordDiscoveryObservation::RequestAccepted(None);
            }
        }
    }

    pub fn expire(&mut self, now: Instant) -> usize {
        let before = self.flows.len();
        let idle_timeout = self.r2o_idle_timeout;
        self.flows
            .retain(|_, flow| now.saturating_duration_since(flow.last_seen) < idle_timeout);
        before - self.flows.len()
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }
}

impl Default for R2oVoiceSessions {
    fn default() -> Self {
        Self {
            flows: SlabMap::new(),
            flows_release: CapacityRelease::default(),
            flow_limit: R2oFlowCapacity::default().limit(),
            r2o_idle_timeout: VOICE_IDLE,
            next_observation_generation: 1,
            next_discovery_check: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DISCOVERY_START_SILENCE, R2oVoiceSessions, R2oVoiceTrialProofs, VOICE_SILENCE,
        VOICE_TRIAL_TTL,
    };
    use crate::flow_capacity::R2oFlowCapacity;
    use r2o_core::control::{BindingContext, decode_r2o_voice_suspect};
    use r2o_core::stun::is_discord_ip_discovery_request;
    use std::net::Ipv4Addr;
    use std::time::{Duration, Instant};

    fn packet(
        source: [u8; 4],
        destination: [u8; 4],
        source_port: u16,
        destination_port: u16,
        body: &[u8],
    ) -> Vec<u8> {
        let total = 20 + 8 + body.len();
        let mut packet = vec![0; total];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet[24..26].copy_from_slice(&((8 + body.len()) as u16).to_be_bytes());
        packet[28..].copy_from_slice(body);
        packet
    }

    fn discovery_request(ssrc: [u8; 4]) -> [u8; 74] {
        let mut packet = [0; 74];
        packet[..4].copy_from_slice(&[0, 1, 0, 70]);
        packet[4..8].copy_from_slice(&ssrc);
        packet
    }

    fn rtp_packet(ssrc: [u8; 4], sequence: u16) -> [u8; 16] {
        let mut packet = [0; 16];
        packet[0] = 0x80;
        packet[1] = 0x60;
        packet[2..4].copy_from_slice(&sequence.to_be_bytes());
        packet[4..8].copy_from_slice(&(u32::from(sequence) * 960).to_be_bytes());
        packet[8..12].copy_from_slice(&ssrc);
        packet[12..].copy_from_slice(&[1, 2, 3, 4]);
        packet
    }

    fn trial_applied() -> r2o_core::control::AppliedEvent {
        let mut key = [0; r2o_core::control::KEY_LEN];
        key[0] = 4;
        key[1..5].copy_from_slice(&[192, 0, 2, 10]);
        key[17..21].copy_from_slice(&[198, 51, 100, 20]);
        key[33..35].copy_from_slice(&50_000_u16.to_be_bytes());
        key[35..37].copy_from_slice(&50_004_u16.to_be_bytes());
        key[37] = 17;
        r2o_core::control::AppliedEvent {
            key,
            plan_id: [1; 16],
            trial_id: [0x55; 16],
            execution_id: 42,
            binding: BindingContext {
                generation: 9,
                kind: 2,
                family: 4,
                shape: r2o_core::control::SHAPE_VOICE,
                temporary: true,
                epoch: [0x11; 16],
            },
        }
    }

    fn event_packet(event: &r2o_core::control::R2oVoiceSuspectEvent) -> r2o_core::control::Frame {
        r2o_core::control::Frame {
            kind: r2o_core::control::EVENT_R2O_VOICE_SUSPECT,
            body: (event.event_body().unwrap()).into(),
        }
    }

    #[test]
    fn поздний_discovery_подтверждает_точный_поток_и_поколение() {
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let client_port = 50_000;
        let server_port = 50_004;
        let ssrc = [1, 2, 3, 4];
        let request = packet(
            client,
            server,
            client_port,
            server_port,
            &discovery_request(ssrc),
        );
        let make_reply = |port: u16, reply_ssrc: [u8; 4]| {
            let mut payload = [0; 74];
            payload[..4].copy_from_slice(&[0, 2, 0, 70]);
            payload[4..8].copy_from_slice(&reply_ssrc);
            payload[8..19].copy_from_slice(b"203.0.113.7");
            payload[72..74].copy_from_slice(&client_port.to_be_bytes());
            packet(server, client, server_port, port, &payload)
        };
        let reply = make_reply(client_port, ssrc);
        let start = Instant::now();
        let suspected_at = start + VOICE_SILENCE;
        let reply_at = suspected_at + Duration::from_millis(100);
        let mut sessions = R2oVoiceSessions::default();
        let accepted_request = sessions
            .observe_packet_for_discovery(&request, start)
            .unwrap();
        sessions.observe_packet(&request, start + Duration::from_millis(100));
        let suspect = sessions.sweep(suspected_at, true).pop().unwrap();
        assert!(!sessions.tag_discovery_suspect(&suspect, 1, |_| panic!("нет NF_ACCEPT")));
        assert!(
            sessions
                .observe_accepted_discovery(accepted_request, 1)
                .is_none()
        );
        assert!(!sessions.tag_discovery_suspect(&suspect, 1, |_| false));
        assert!(
            sessions
                .observe_packet_for_discovery(&reply, reply_at)
                .is_none()
        );

        let mut tag = None;
        assert!(sessions.tag_discovery_suspect(&suspect, 1, |observation| {
            tag = Some(observation.clone());
            true
        }));
        let tag = tag.unwrap();
        sessions.mark_suspected(&suspect.key);
        assert!(!tag.answered);
        let accepted_reply = sessions
            .observe_packet_for_discovery(&reply, reply_at)
            .unwrap();
        assert!(
            sessions
                .observe_accepted_discovery(accepted_reply, 2)
                .is_none()
        );
        assert!(
            sessions
                .observe_packet_for_discovery(&make_reply(client_port + 1, ssrc), reply_at)
                .is_none()
        );
        assert!(
            sessions
                .observe_packet_for_discovery(&make_reply(client_port, [5, 6, 7, 8]), reply_at)
                .is_none()
        );
        let answer = sessions
            .observe_accepted_discovery(accepted_reply, 1)
            .unwrap();
        assert_eq!(answer.flow, suspect);
        assert_eq!(answer.generation, tag.generation);
        assert!(answer.answered);
        assert!(
            sessions
                .observe_accepted_discovery(accepted_reply, 1)
                .is_none()
        );
    }

    #[test]
    fn stun_after_discovery_does_not_report_false_silence_or_lose_the_proof() {
        let (c, s) = ([192, 0, 2, 10], [198, 51, 100, 20]);
        let now = Instant::now();
        let mut sessions = R2oVoiceSessions::default();
        let mut proofs = R2oVoiceTrialProofs::default();
        let request = packet(c, s, 50000, 50004, &discovery_request([4; 4]));
        let (d, _) = sessions.observe_with_trials(&request, now, &mut proofs);
        sessions.observe_accepted_discovery(d.unwrap(), 1);
        assert!(proofs.note_applied(&request, &trial_applied(), now));
        let mut answer = [0; 74];
        answer[..8].copy_from_slice(&[0, 2, 0, 70, 4, 4, 4, 4]);
        answer[8..19].copy_from_slice(b"203.0.113.7");
        answer[72..].copy_from_slice(&50000u16.to_be_bytes());
        let reply = packet(s, c, 50004, 50000, &answer);
        sessions.observe_with_trials(&reply, now, &mut proofs);
        assert!(proofs.observe_response(&reply, now).is_some());
        for n in 1..=4 {
            let mut body = r2o_core::stun::binding_request([n; 12]);
            sessions.observe_with_trials(&packet(c, s, 50000, 50004, &body), now, &mut proofs);
            body[0] = 1;
            sessions.observe_with_trials(&packet(s, c, 50004, 50000, &body), now, &mut proofs);
        }
        assert!(sessions.sweep(now + VOICE_SILENCE, true).is_empty());
        assert_eq!(proofs.pending_proof_events(now).len(), 1);
        assert!(
            sessions
                .observe_with_trials(&request, now + VOICE_SILENCE, &mut proofs)
                .1
        );
        assert!(proofs.pending_proof_events(now + VOICE_SILENCE).is_empty());
    }

    #[test]
    fn rotating_stun_and_late_discovery_have_separate_attempts() {
        let (c, s) = ([192, 0, 2, 10], [198, 51, 100, 20]);
        let start = Instant::now();
        let mut sessions = R2oVoiceSessions::default();
        let mut proofs = R2oVoiceTrialProofs::default();
        for n in 0..10u8 {
            let req = packet(
                c,
                s,
                50000,
                50004,
                &r2o_core::stun::binding_request([n; 12]),
            );
            let (_, fresh) = sessions.observe_with_trials(
                &req,
                start + Duration::from_millis(n as u64 * 100),
                &mut proofs,
            );
            assert!(fresh);
        }
        let event = sessions.sweep(start + VOICE_SILENCE, true).pop().unwrap();
        sessions.mark_suspected(&event.key);
        let late = start + VOICE_SILENCE;
        let req = packet(c, s, 50000, 50004, &discovery_request([4; 4]));
        let (d, fresh) = sessions.observe_with_trials(&req, late, &mut proofs);
        assert!(fresh);
        sessions.observe_accepted_discovery(d.unwrap(), 1);
        let mut stale = [0; 74];
        stale[..8].copy_from_slice(&[0, 2, 0, 70, 1, 1, 1, 1]);
        stale[8..19].copy_from_slice(b"203.0.113.7");
        stale[72..].copy_from_slice(&50000u16.to_be_bytes());
        sessions.observe_packet(&packet(s, c, 50004, 50000, &stale), late);
        assert_eq!(
            sessions.sweep(late + DISCOVERY_START_SILENCE, true).len(),
            1
        );
    }

    #[test]
    fn новый_ssrc_снимает_метку_при_повторном_использовании_портов() {
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let ssrc = [1, 2, 3, 4];
        let request = packet(client, server, 50_000, 50_004, &discovery_request(ssrc));
        let changed = packet(
            client,
            server,
            50_000,
            50_004,
            &discovery_request([5, 6, 7, 8]),
        );
        let start = Instant::now();
        let later = start + VOICE_SILENCE;
        let mut sessions = R2oVoiceSessions::default();
        let accepted_request = sessions
            .observe_packet_for_discovery(&request, start)
            .unwrap();
        let _ = sessions.observe_accepted_discovery(accepted_request, 1);
        sessions.observe_packet(&request, start + Duration::from_millis(100));
        let suspect = sessions.sweep(later, true).pop().unwrap();
        assert!(sessions.tag_discovery_suspect(&suspect, 1, |_| true));
        sessions.mark_suspected(&suspect.key);

        let mut response = [0; 74];
        response[..8].copy_from_slice(&[0, 2, 0, 70, 1, 2, 3, 4]);
        response[8..19].copy_from_slice(b"203.0.113.7");
        response[72..74].copy_from_slice(&50_000_u16.to_be_bytes());
        let old_reply = packet(server, client, 50_004, 50_000, &response);
        let old_packet = sessions
            .observe_packet_for_discovery(&old_reply, later)
            .unwrap();
        sessions.observe_packet(&changed, later);
        assert!(sessions.observe_accepted_discovery(old_packet, 1).is_none());
        assert!(
            sessions
                .observe_packet_for_discovery(&old_reply, later)
                .is_none()
        );
        assert!(sessions.sweep(later + VOICE_SILENCE, true).is_empty());
    }

    #[test]
    fn voice_таблица_растёт_лениво() {
        let capacity = R2oFlowCapacity::from_requested(64).unwrap();
        let mut sessions = R2oVoiceSessions::try_with_capacity(capacity).unwrap();
        assert_eq!(sessions.flows.capacity(), 0);
        let now = Instant::now();
        let request = discovery_request([1, 2, 3, 4]);
        sessions.observe_packet(
            &packet(
                [192, 0, 2, 10],
                [198, 51, 100, 20],
                40_000,
                50_004,
                &request,
            ),
            now,
        );
        assert_eq!(sessions.len(), 1);
        assert!(sessions.flows.capacity() < capacity.slots());
    }

    #[test]
    fn discord_учёт_не_превышает_порог_ёмкости_udp_таблицы() {
        let now = Instant::now();
        let limit = R2oFlowCapacity::default().limit();
        let mut sessions = R2oVoiceSessions::default();
        let request = discovery_request([1, 2, 3, 4]);
        for offset in 0..=limit {
            sessions.observe_packet(
                &packet(
                    [192, 0, 2, 10],
                    [198, 51, 100, 20],
                    40_000 + offset as u16,
                    50_004,
                    &request,
                ),
                now,
            );
        }
        assert_eq!(sessions.len(), limit);
    }

    #[test]
    fn discord_учёт_поддерживает_увеличенную_настройку_ёмкости() {
        let now = Instant::now();
        let capacity = R2oFlowCapacity::from_requested(4096).unwrap();
        let mut sessions = R2oVoiceSessions::try_with_capacity(capacity).unwrap();
        let request = discovery_request([1, 2, 3, 4]);
        for offset in 0..2049 {
            sessions.observe_packet(
                &packet(
                    [192, 0, 2, 10],
                    [198, 51, 100, 20],
                    40_000 + offset as u16,
                    50_004,
                    &request,
                ),
                now,
            );
        }
        assert_eq!(sessions.len(), 2049);
    }

    #[test]
    fn r2o_discord_срок_хранения_состояния_настраивается() {
        let start = Instant::now();
        let mut sessions = R2oVoiceSessions::default();
        sessions.r2o_set_idle_timeout(Duration::from_secs(5));
        let request = discovery_request([1, 2, 3, 4]);
        sessions.observe_packet(
            &packet(
                [192, 0, 2, 10],
                [198, 51, 100, 20],
                50_000,
                50_004,
                &request,
            ),
            start,
        );

        assert_eq!(sessions.expire(start + Duration::from_secs(4)), 0);
        assert_eq!(sessions.expire(start + Duration::from_secs(5)), 1);
    }

    #[test]
    fn голосовое_подозрение_требует_пакет_клиента_и_видимость_ответов() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut sessions = R2oVoiceSessions::default();
        let request = discovery_request([1, 2, 3, 4]);
        assert!(is_discord_ip_discovery_request(&request));
        sessions.observe_packet(&packet(client, server, 50000, 50004, &request), start);
        assert!(sessions.sweep(start + VOICE_SILENCE, true).is_empty());
        sessions.observe_packet(
            &packet(client, server, 50000, 50004, b"media"),
            start + Duration::from_millis(100),
        );
        assert!(sessions.sweep(start + VOICE_SILENCE, false).is_empty());
        let events = sessions.sweep(start + VOICE_SILENCE, true);
        assert_eq!(events.len(), 1);
        let decoded = decode_r2o_voice_suspect(&event_packet(&events[0])).unwrap();
        assert!(decoded.client_is_low);
        assert_eq!(decoded.key[0], 4);
        assert_eq!(
            Ipv4Addr::new(
                decoded.key[1],
                decoded.key[2],
                decoded.key[3],
                decoded.key[4]
            ),
            Ipv4Addr::from(client)
        );
        sessions.mark_suspected(&decoded.key);
        assert!(
            sessions
                .sweep(start + VOICE_SILENCE + Duration::from_secs(1), true)
                .is_empty()
        );
    }

    #[test]
    fn принятый_discovery_без_ответа_запускает_замер_до_повтора_клиента() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let request = packet(
            client,
            server,
            50_000,
            50_004,
            &discovery_request([1, 2, 3, 4]),
        );
        let mut sessions = R2oVoiceSessions::default();
        let observed = sessions
            .observe_packet_for_discovery(&request, start)
            .unwrap();
        let deadline = start + DISCOVERY_START_SILENCE;

        assert!(sessions.sweep(deadline, true).is_empty());
        assert_eq!(sessions.next_discovery_check(), None);
        assert!(sessions.observe_accepted_discovery(observed, 1).is_none());
        assert_eq!(sessions.next_discovery_check(), Some(deadline));
        assert!(
            sessions
                .sweep(deadline - Duration::from_millis(1), true)
                .is_empty()
        );
        let events = sessions.sweep(deadline, true);
        assert_eq!(events.len(), 1);
        sessions.mark_suspected(&events[0].key);
        assert!(sessions.sweep(start + VOICE_SILENCE, true).is_empty());

        let mut sessions = R2oVoiceSessions::default();
        let observed = sessions
            .observe_packet_for_discovery(&request, start)
            .unwrap();
        let _ = sessions.observe_accepted_discovery(observed, 1);
        let reply = packet(server, client, 50_004, 50_000, b"reply");
        sessions.observe_packet(&reply, start + Duration::from_millis(100));
        assert!(sessions.sweep(deadline, true).is_empty());
        assert_eq!(sessions.next_discovery_check(), None);
    }

    #[test]
    fn переподключение_control_повторно_выдаёт_неразрешённое_подозрение() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut sessions = R2oVoiceSessions::default();
        sessions.observe_packet(
            &packet(
                client,
                server,
                50_000,
                50_004,
                &discovery_request([1, 2, 3, 4]),
            ),
            start,
        );
        sessions.observe_packet(
            &packet(client, server, 50_000, 50_004, b"media"),
            start + Duration::from_millis(100),
        );
        let first = sessions.sweep(start + VOICE_SILENCE, true);
        assert_eq!(first.len(), 1);
        sessions.mark_suspected(&first[0].key);
        assert!(
            sessions
                .sweep(start + Duration::from_secs(3), true)
                .is_empty()
        );

        sessions.rearm_pending_suspicions();
        assert!(
            sessions
                .sweep(start + Duration::from_secs(3), false)
                .is_empty()
        );
        let retried = sessions.sweep(start + Duration::from_secs(3), true);
        assert_eq!(retried.len(), 1);
        assert_eq!(retried[0].key, first[0].key);
    }

    #[test]
    fn r2o_discord_проверяет_тишину_до_удаления_по_idle() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut sessions = R2oVoiceSessions::default();
        sessions.r2o_set_idle_timeout(Duration::from_secs(1));
        let request = discovery_request([1, 2, 3, 4]);
        sessions.observe_packet(&packet(client, server, 50_000, 50_004, &request), start);
        sessions.observe_packet(
            &packet(client, server, 50_000, 50_004, b"media"),
            start + Duration::from_millis(100),
        );

        let events = sessions.sweep(start + VOICE_SILENCE, true);
        assert_eq!(events.len(), 1);
        assert!(sessions.is_empty());
    }

    #[test]
    fn ответ_после_последнего_пакета_клиента_снимает_подозрение() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut sessions = R2oVoiceSessions::default();
        sessions.observe_packet(
            &packet(
                client,
                server,
                50000,
                50004,
                &discovery_request([1, 2, 3, 4]),
            ),
            start,
        );
        sessions.observe_packet(
            &packet(client, server, 50000, 50004, b"media"),
            start + Duration::from_millis(100),
        );
        sessions.observe_packet(
            &packet(server, client, 50004, 50000, b"reply"),
            start + Duration::from_millis(200),
        );
        assert!(sessions.sweep(start + VOICE_SILENCE, true).is_empty());
    }

    #[test]
    fn после_ответа_окно_молчания_начинается_с_нового_пакета() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let request = packet(
            client,
            server,
            50_000,
            50_004,
            &discovery_request([1, 2, 3, 4]),
        );
        let forward = packet(client, server, 50_000, 50_004, b"media");
        let reply = packet(server, client, 50_004, 50_000, b"reply");
        let mut sessions = R2oVoiceSessions::default();
        sessions.observe_packet(&request, start);
        sessions.observe_packet(&reply, start + Duration::from_millis(50));

        let heartbeat = start + Duration::from_secs(3);
        sessions.observe_packet(&forward, heartbeat);
        assert!(
            sessions
                .sweep(heartbeat + Duration::from_millis(10), true)
                .is_empty()
        );
        sessions.observe_packet(&reply, heartbeat + Duration::from_millis(50));
        assert!(sessions.sweep(heartbeat + VOICE_SILENCE, true).is_empty());

        let interruption = heartbeat + Duration::from_secs(3);
        sessions.observe_packet(&forward, interruption);
        sessions.observe_packet(&forward, interruption + Duration::from_secs(1));
        assert!(
            sessions
                .sweep(
                    interruption + VOICE_SILENCE - Duration::from_millis(1),
                    true
                )
                .is_empty()
        );
        assert_eq!(sessions.sweep(interruption + VOICE_SILENCE, true).len(), 1);
    }

    #[test]
    fn временный_план_подтверждается_только_ответом_для_своего_ssrc() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let ssrc = [7, 8, 9, 10];
        let mut proofs = R2oVoiceTrialProofs::default();
        let request = discovery_request(ssrc);
        let sent = packet(client, server, 50_000, 50_004, &request);
        assert!(proofs.note_applied(&sent, &trial_applied(), start));
        assert!(
            proofs
                .observe_response(&sent, start + Duration::from_millis(1))
                .is_none()
        );

        let mut wrong_response = [0; 74];
        wrong_response[..8].copy_from_slice(&[0, 2, 0, 70, 1, 2, 3, 4]);
        wrong_response[8..19].copy_from_slice(b"203.0.113.7");
        wrong_response[72..74].copy_from_slice(&52_000_u16.to_be_bytes());
        assert!(
            proofs
                .observe_response(
                    &packet(server, client, 50_004, 50_000, &wrong_response),
                    start + Duration::from_millis(2),
                )
                .is_none()
        );

        wrong_response[4..8].copy_from_slice(&ssrc);
        let proof = proofs
            .observe_response(
                &packet(server, client, 50_004, 50_000, &wrong_response),
                start + Duration::from_millis(3),
            )
            .unwrap();
        assert_eq!(proof.trial_id, [0x55; 16]);
        assert_eq!(
            proof.proof,
            r2o_core::control::R2oVoiceProofKind::DiscordDiscovery {
                mapped_ip: Ipv4Addr::new(203, 0, 113, 7),
                mapped_port: 52_000,
            }
        );
        assert!(proofs.acknowledge_proof_event(&proof));
        assert!(
            proofs
                .observe_response(
                    &packet(server, client, 50_004, 50_000, &wrong_response),
                    start + Duration::from_millis(3),
                )
                .is_none()
        );
    }

    #[test]
    fn discovery_сам_не_подтверждает_rtp_а_двусторонний_поток_требует_прогресса() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let client_ssrc = [7, 8, 9, 10];
        let mut proofs = R2oVoiceTrialProofs::default();
        assert!(proofs.note_applied(
            &packet(
                client,
                server,
                50_000,
                50_004,
                &discovery_request(client_ssrc),
            ),
            &trial_applied(),
            start,
        ));

        let mut discovery_response = [0; 74];
        discovery_response[..8].copy_from_slice(&[0, 2, 0, 70, 7, 8, 9, 10]);
        discovery_response[8..19].copy_from_slice(b"203.0.113.7");
        discovery_response[72..74].copy_from_slice(&52_000_u16.to_be_bytes());
        let discovery = proofs
            .observe_response(
                &packet(server, client, 50_004, 50_000, &discovery_response),
                start + Duration::from_millis(1),
            )
            .unwrap();
        assert!(matches!(
            discovery.proof,
            r2o_core::control::R2oVoiceProofKind::DiscordDiscovery { .. }
        ));
        assert!(
            proofs
                .observe_response(
                    &packet(server, client, 50_004, 50_000, &discovery_response),
                    start + Duration::from_millis(2),
                )
                .is_none()
        );
        assert_eq!(
            proofs.pending_proof_events(start + Duration::from_millis(2)),
            vec![discovery.clone()]
        );
        assert!(proofs.acknowledge_proof_event(&discovery));
        assert!(
            proofs
                .pending_proof_events(start + Duration::from_millis(3))
                .is_empty()
        );

        let remote_ssrc = [1, 2, 3, 4];
        for (index, sequence) in [u16::MAX - 1, u16::MAX, 0].into_iter().enumerate() {
            assert!(
                proofs
                    .observe_forwarded_rtp_packet(
                        &packet(
                            client,
                            server,
                            50_000,
                            50_004,
                            &rtp_packet(client_ssrc, sequence),
                        ),
                        start + Duration::from_millis(10 + index as u64),
                    )
                    .is_none()
            );
        }
        assert!(
            proofs
                .observe_forwarded_rtp_packet(
                    &packet(
                        server,
                        client,
                        50_004,
                        50_000,
                        &rtp_packet(remote_ssrc, u16::MAX - 1),
                    ),
                    start + Duration::from_millis(20),
                )
                .is_none()
        );
        assert!(
            proofs
                .observe_forwarded_rtp_packet(
                    &packet(
                        server,
                        client,
                        50_004,
                        50_000,
                        &rtp_packet(remote_ssrc, u16::MAX),
                    ),
                    start + Duration::from_millis(21),
                )
                .is_none()
        );
        let rtp = proofs
            .observe_forwarded_rtp_packet(
                &packet(server, client, 50_004, 50_000, &rtp_packet(remote_ssrc, 0)),
                start + Duration::from_millis(22),
            )
            .unwrap();
        assert_eq!(rtp.trial_id, [0x55; 16]);
        assert_eq!(
            rtp.proof,
            r2o_core::control::R2oVoiceProofKind::RtpMedia {
                outbound_packets: 3,
                inbound_packets: 3,
            }
        );
        assert_eq!(
            proofs.pending_proof_events(start + Duration::from_millis(23)),
            vec![rtp.clone()]
        );
        assert_eq!(
            proofs.observe_forwarded_rtp_packet(
                &packet(client, server, 50_000, 50_004, &rtp_packet(client_ssrc, 4),),
                start + Duration::from_millis(23),
            ),
            Some(rtp.clone()),
            "достигнутое RTP-доказательство должно остаться доступным для повтора доставки"
        );
        assert!(proofs.acknowledge_rtp_proof(&rtp));
        assert!(
            proofs
                .pending_proof_events(start + Duration::from_millis(24))
                .is_empty()
        );
        assert!(
            proofs
                .observe_forwarded_rtp_packet(
                    &packet(client, server, 50_000, 50_004, &rtp_packet(client_ssrc, 5),),
                    start + Duration::from_millis(24),
                )
                .is_none()
        );
    }

    #[test]
    fn ожидающее_voice_proof_истекает_до_повторной_отправки() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut proofs = R2oVoiceTrialProofs::default();
        assert!(proofs.note_applied(
            &packet(
                client,
                server,
                50_000,
                50_004,
                &discovery_request([7, 8, 9, 10]),
            ),
            &trial_applied(),
            start,
        ));
        let mut response = [0; 74];
        response[..8].copy_from_slice(&[0, 2, 0, 70, 7, 8, 9, 10]);
        response[8..19].copy_from_slice(b"203.0.113.7");
        response[72..74].copy_from_slice(&52_000_u16.to_be_bytes());
        let event = proofs
            .observe_response(
                &packet(server, client, 50_004, 50_000, &response),
                start + Duration::from_millis(1),
            )
            .unwrap();
        assert_eq!(
            proofs.pending_proof_events(start + Duration::from_millis(1)),
            vec![event]
        );
        for pending in proofs.pending.values_mut() {
            pending.expires = start;
        }

        assert!(
            proofs.pending_proof_events(Instant::now()).is_empty(),
            "просроченное proof событие нельзя повторно поставить в control outbox"
        );
    }

    #[test]
    fn разрыв_control_сокета_оставляет_свежее_proof_для_повтора() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut proofs = R2oVoiceTrialProofs::default();
        assert!(proofs.note_applied(
            &packet(
                client,
                server,
                50_000,
                50_004,
                &discovery_request([7, 8, 9, 10]),
            ),
            &trial_applied(),
            start,
        ));
        let mut response = [0; 74];
        response[..8].copy_from_slice(&[0, 2, 0, 70, 7, 8, 9, 10]);
        response[8..19].copy_from_slice(b"203.0.113.7");
        response[72..74].copy_from_slice(&52_000_u16.to_be_bytes());
        let event = proofs
            .observe_response(
                &packet(server, client, 50_004, 50_000, &response),
                start + Duration::from_millis(1),
            )
            .unwrap();

        assert_eq!(
            proofs.pending_proof_events(start + Duration::from_secs(5)),
            vec![event],
            "после переподключения контроллер должен получить то же proof событие"
        );

        assert!(
            proofs
                .pending_proof_events(start + VOICE_TRIAL_TTL)
                .is_empty()
        );
    }

    #[test]
    fn rtp_trial_отвергает_чужой_flow_ssrc_malformed_rtcp_и_непродвигающиеся_пакеты() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let client_ssrc = [7, 8, 9, 10];
        let remote_ssrc = [1, 2, 3, 4];
        let mut proofs = R2oVoiceTrialProofs::default();
        assert!(proofs.note_applied(
            &packet(
                client,
                server,
                50_000,
                50_004,
                &discovery_request(client_ssrc),
            ),
            &trial_applied(),
            start,
        ));

        let mut discovery_response = [0; 74];
        discovery_response[..8].copy_from_slice(&[0, 2, 0, 70, 7, 8, 9, 10]);
        discovery_response[8..19].copy_from_slice(b"203.0.113.7");
        discovery_response[72..74].copy_from_slice(&52_000_u16.to_be_bytes());
        assert!(
            proofs
                .observe_response(
                    &packet(server, client, 50_004, 50_000, &discovery_response),
                    start + Duration::from_millis(1),
                )
                .is_some()
        );
        let response_event = proofs
            .pending_proof_events(start + Duration::from_millis(2))
            .pop()
            .unwrap();
        assert!(proofs.acknowledge_proof_event(&response_event));

        let valid = rtp_packet(client_ssrc, 100);
        let mut malformed = valid;
        malformed[0] = 0x40;
        assert!(
            proofs
                .observe_forwarded_rtp_packet(
                    &packet(client, server, 50_000, 50_004, &malformed),
                    start + Duration::from_millis(2),
                )
                .is_none()
        );
        let mut rtcp_mux_collision = valid;
        rtcp_mux_collision[1] = 72;
        assert!(
            proofs
                .observe_forwarded_rtp_packet(
                    &packet(client, server, 50_000, 50_004, &rtcp_mux_collision),
                    start + Duration::from_millis(3),
                )
                .is_none()
        );
        assert!(
            proofs
                .observe_forwarded_rtp_packet(
                    &packet(client, server, 50_000, 50_004, &valid[..12]),
                    start + Duration::from_millis(4),
                )
                .is_none()
        );
        let mut truncated_csrc = valid[..15].to_vec();
        truncated_csrc[0] |= 1;
        assert!(
            proofs
                .observe_forwarded_rtp_packet(
                    &packet(client, server, 50_000, 50_004, &truncated_csrc),
                    start + Duration::from_millis(4),
                )
                .is_none()
        );
        let mut truncated_extension = valid;
        truncated_extension[0] |= 0x10;
        truncated_extension[14..16].copy_from_slice(&1_u16.to_be_bytes());
        assert!(
            proofs
                .observe_forwarded_rtp_packet(
                    &packet(client, server, 50_000, 50_004, &truncated_extension),
                    start + Duration::from_millis(4),
                )
                .is_none()
        );
        let mut zero_padding = valid;
        zero_padding[0] |= 0x20;
        zero_padding[15] = 0;
        assert!(
            proofs
                .observe_forwarded_rtp_packet(
                    &packet(client, server, 50_000, 50_004, &zero_padding),
                    start + Duration::from_millis(4),
                )
                .is_none()
        );
        let mut excessive_padding = valid;
        excessive_padding[0] |= 0x20;
        excessive_padding[15] = 5;
        assert!(
            proofs
                .observe_forwarded_rtp_packet(
                    &packet(client, server, 50_000, 50_004, &excessive_padding),
                    start + Duration::from_millis(4),
                )
                .is_none()
        );
        assert!(
            proofs
                .observe_forwarded_rtp_packet(
                    &packet(client, server, 50_000, 50_005, &valid),
                    start + Duration::from_millis(5),
                )
                .is_none()
        );
        assert!(
            proofs
                .observe_forwarded_rtp_packet(
                    &packet(
                        client,
                        server,
                        50_000,
                        50_004,
                        &rtp_packet([8, 8, 9, 10], 100),
                    ),
                    start + Duration::from_millis(6),
                )
                .is_none()
        );
        assert_eq!(proofs.pending.values().next().unwrap().outbound.packets, 0);

        for sequence in [100, 100, 99, 101, 101] {
            assert!(
                proofs
                    .observe_forwarded_rtp_packet(
                        &packet(
                            client,
                            server,
                            50_000,
                            50_004,
                            &rtp_packet(client_ssrc, sequence),
                        ),
                        start + Duration::from_millis(u64::from(sequence)),
                    )
                    .is_none()
            );
        }
        assert_eq!(proofs.pending.values().next().unwrap().outbound.packets, 2);
        assert!(
            proofs
                .observe_forwarded_rtp_packet(
                    &packet(
                        client,
                        server,
                        50_000,
                        50_004,
                        &rtp_packet(client_ssrc, 102),
                    ),
                    start + Duration::from_millis(103),
                )
                .is_none()
        );

        assert!(
            proofs
                .observe_forwarded_rtp_packet(
                    &packet(server, client, 50_004, 50_000, &rtp_packet(remote_ssrc, 1)),
                    start + Duration::from_millis(104),
                )
                .is_none()
        );
        assert!(
            proofs
                .observe_forwarded_rtp_packet(
                    &packet(server, client, 50_004, 50_000, &rtp_packet(remote_ssrc, 1)),
                    start + Duration::from_millis(105),
                )
                .is_none()
        );
        assert!(
            proofs
                .observe_forwarded_rtp_packet(
                    &packet(server, client, 50_004, 50_000, &rtp_packet(remote_ssrc, 0)),
                    start + Duration::from_millis(106),
                )
                .is_none()
        );
        assert!(
            proofs
                .observe_forwarded_rtp_packet(
                    &packet(server, client, 50_004, 50_000, &rtp_packet(remote_ssrc, 2)),
                    start + Duration::from_millis(107),
                )
                .is_none()
        );
        let proof = proofs
            .observe_forwarded_rtp_packet(
                &packet(server, client, 50_004, 50_000, &rtp_packet(remote_ssrc, 3)),
                start + Duration::from_millis(108),
            )
            .unwrap();
        assert_eq!(
            proof.proof,
            r2o_core::control::R2oVoiceProofKind::RtpMedia {
                outbound_packets: 3,
                inbound_packets: 3,
            }
        );
    }

    #[test]
    fn истёкшая_после_stun_проба_не_подтверждает_rtp() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let transaction_id = [0x75; 12];
        let mut proofs = R2oVoiceTrialProofs::default();
        assert!(proofs.note_applied(
            &packet(
                client,
                server,
                50_000,
                50_004,
                &r2o_core::stun::binding_request(transaction_id),
            ),
            &trial_applied(),
            start,
        ));
        let mut response = [0; 20];
        response[..2].copy_from_slice(&0x0101_u16.to_be_bytes());
        response[4..8].copy_from_slice(&0x2112_a442_u32.to_be_bytes());
        response[8..].copy_from_slice(&transaction_id);
        let response_event = proofs
            .observe_response(
                &packet(server, client, 50_004, 50_000, &response),
                start + Duration::from_millis(1),
            )
            .unwrap();
        assert!(proofs.acknowledge_proof_event(&response_event));

        assert!(
            proofs
                .observe_forwarded_rtp_packet(
                    &packet(
                        client,
                        server,
                        50_000,
                        50_004,
                        &rtp_packet([7, 8, 9, 10], 1),
                    ),
                    start + super::VOICE_TRIAL_TTL,
                )
                .is_none()
        );
        assert!(proofs.pending.is_empty());
    }

    #[test]
    fn повторное_applied_того_же_trial_продлевает_ожидание_rtp() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let request = r2o_core::stun::binding_request([0x76; 12]);
        let applied_packet = packet(client, server, 50_000, 50_004, &request);
        let mut proofs = R2oVoiceTrialProofs::default();
        assert!(proofs.note_applied(&applied_packet, &trial_applied(), start));
        let mut response = [0; 20];
        response[..2].copy_from_slice(&0x0101_u16.to_be_bytes());
        response[4..8].copy_from_slice(&0x2112_a442_u32.to_be_bytes());
        response[8..].copy_from_slice(&request[8..20]);
        let response_event = proofs
            .observe_response(
                &packet(server, client, 50_004, 50_000, &response),
                start + Duration::from_millis(1),
            )
            .unwrap();
        assert!(proofs.acknowledge_proof_event(&response_event));

        assert!(proofs.note_applied(
            &applied_packet,
            &trial_applied(),
            start + super::VOICE_TRIAL_TTL - Duration::from_secs(1),
        ));
        let proof_time = start + super::VOICE_TRIAL_TTL + Duration::from_secs(1);
        for sequence in 1..=3 {
            assert!(
                proofs
                    .observe_forwarded_rtp_packet(
                        &packet(
                            client,
                            server,
                            50_000,
                            50_004,
                            &rtp_packet([7, 8, 9, 10], sequence)
                        ),
                        proof_time,
                    )
                    .is_none()
            );
        }
        for sequence in 1..=2 {
            assert!(
                proofs
                    .observe_forwarded_rtp_packet(
                        &packet(
                            server,
                            client,
                            50_004,
                            50_000,
                            &rtp_packet([1, 2, 3, 4], sequence)
                        ),
                        proof_time,
                    )
                    .is_none()
            );
        }
        let proof = proofs
            .observe_forwarded_rtp_packet(
                &packet(server, client, 50_004, 50_000, &rtp_packet([1, 2, 3, 4], 3)),
                proof_time,
            )
            .unwrap();
        assert_eq!(
            proof.proof,
            r2o_core::control::R2oVoiceProofKind::RtpMedia {
                outbound_packets: 3,
                inbound_packets: 3,
            }
        );
    }

    #[test]
    fn stun_создаёт_trial_proof_только_на_медиапорту_и_для_временного_плана() {
        let start = Instant::now();
        let mut event = trial_applied();
        let mut proofs = R2oVoiceTrialProofs::default();
        let request = r2o_core::stun::binding_request([0x61; 12]);
        assert!(!proofs.note_applied(
            &packet([192, 0, 2, 10], [198, 51, 100, 20], 50_000, 3478, &request),
            &event,
            start,
        ));
        assert!(proofs.note_applied(
            &packet(
                [192, 0, 2, 10],
                [198, 51, 100, 20],
                50_000,
                50_004,
                &request,
            ),
            &event,
            start,
        ));
        event.binding.temporary = false;
        assert!(!proofs.note_applied(
            &packet(
                [192, 0, 2, 10],
                [198, 51, 100, 20],
                50_000,
                50_004,
                &discovery_request([1, 2, 3, 4]),
            ),
            &event,
            start,
        ));
    }

    #[test]
    fn stun_trial_подтверждается_только_ответом_своей_транзакции_и_пятёрки() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let transaction_id = [0x72; 12];
        let request = r2o_core::stun::binding_request(transaction_id);
        let mut proofs = R2oVoiceTrialProofs::default();
        assert!(proofs.note_applied(
            &packet(client, server, 50_000, 50_004, &request),
            &trial_applied(),
            start,
        ));

        let response = |transaction_id: [u8; 12]| {
            let mut response = [0; 20];
            response[..2].copy_from_slice(&0x0101_u16.to_be_bytes());
            response[4..8].copy_from_slice(&0x2112_a442_u32.to_be_bytes());
            response[8..].copy_from_slice(&transaction_id);
            response
        };
        let wrong_id = response([0x73; 12]);
        assert!(
            proofs
                .observe_response(
                    &packet(server, client, 50_004, 50_000, &wrong_id),
                    start + Duration::from_millis(1),
                )
                .is_none()
        );
        let valid = response(transaction_id);
        assert!(
            proofs
                .observe_response(
                    &packet(server, client, 50_005, 50_000, &valid),
                    start + Duration::from_millis(2),
                )
                .is_none()
        );
        assert!(
            proofs
                .observe_response(
                    &packet(server, client, 50_004, 50_000, &valid[..19]),
                    start + Duration::from_millis(3),
                )
                .is_none()
        );
        let proof = proofs
            .observe_response(
                &packet(server, client, 50_004, 50_000, &valid),
                start + Duration::from_millis(4),
            )
            .unwrap();
        assert_eq!(proof.trial_id, [0x55; 16]);
        assert_eq!(
            proof.proof,
            r2o_core::control::R2oVoiceProofKind::StunBinding
        );
        assert!(proofs.acknowledge_proof_event(&proof));
        assert!(
            proofs
                .observe_response(
                    &packet(server, client, 50_004, 50_000, &valid),
                    start + Duration::from_millis(5),
                )
                .is_none()
        );
    }

    #[test]
    fn истёкший_stun_trial_не_подтверждается() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let transaction_id = [0x74; 12];
        let request = r2o_core::stun::binding_request(transaction_id);
        let mut proofs = R2oVoiceTrialProofs::default();
        assert!(proofs.note_applied(
            &packet(client, server, 50_000, 50_004, &request),
            &trial_applied(),
            start,
        ));
        let mut response = [0; 20];
        response[..2].copy_from_slice(&0x0101_u16.to_be_bytes());
        response[4..8].copy_from_slice(&0x2112_a442_u32.to_be_bytes());
        response[8..].copy_from_slice(&transaction_id);
        assert!(
            proofs
                .observe_response(
                    &packet(server, client, 50_004, 50_000, &response),
                    start + Duration::from_secs(120),
                )
                .is_none()
        );
    }

    #[test]
    fn ipv6_и_обычный_udp_не_создают_голосовой_поток() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut sessions = R2oVoiceSessions::default();
        sessions.observe_packet(&packet(client, server, 50000, 50004, b"ordinary"), start);
        assert_eq!(sessions.len(), 0);
        assert!(
            sessions
                .sweep(start + Duration::from_secs(3), true)
                .is_empty()
        );
    }

    #[test]
    fn повторный_discovery_запрос_считается_пакетом_клиента() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let request = discovery_request([1, 2, 3, 4]);
        let mut sessions = R2oVoiceSessions::default();
        sessions.observe_packet(&packet(client, server, 50000, 50004, &request), start);
        sessions.observe_packet(
            &packet(client, server, 50000, 50004, &request),
            start + Duration::from_millis(100),
        );
        assert_eq!(sessions.sweep(start + VOICE_SILENCE, true).len(), 1);
    }

    #[test]
    fn смена_discord_endpoint_создаёт_отдельное_подозрение() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let mut sessions = R2oVoiceSessions::default();
        let request = discovery_request([1, 2, 3, 4]);

        sessions.observe_packet(
            &packet(client, [198, 51, 100, 20], 50_000, 50_004, &request),
            start,
        );
        sessions.observe_packet(
            &packet(client, [198, 51, 100, 20], 50_000, 50_004, b"media"),
            start + Duration::from_millis(100),
        );
        let first = sessions.sweep(start + VOICE_SILENCE, true);
        assert_eq!(first.len(), 1);
        sessions.mark_suspected(&first[0].key);

        sessions.observe_packet(
            &packet(client, [198, 51, 100, 21], 50_000, 50_005, &request),
            start + Duration::from_secs(3),
        );
        sessions.observe_packet(
            &packet(client, [198, 51, 100, 21], 50_000, 50_005, b"media"),
            start + Duration::from_millis(3_100),
        );

        let changed = sessions.sweep(start + Duration::from_millis(5_100), true);
        assert_eq!(changed.len(), 1);
        assert_ne!(changed[0].key, first[0].key);
        assert_eq!(&changed[0].key[17..21], &[198, 51, 100, 21]);
        assert_eq!(&changed[0].key[35..37], &50_005_u16.to_be_bytes());
    }

    #[test]
    fn длительная_rtp_сессия_остаётся_активной_и_истекает_после_простоя() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let client_ssrc = [7, 8, 9, 10];
        let remote_ssrc = [1, 2, 3, 4];
        let mut sessions = R2oVoiceSessions::default();

        sessions.observe_packet(
            &packet(
                client,
                server,
                50_000,
                50_004,
                &discovery_request(client_ssrc),
            ),
            start,
        );

        for interval in 1..=20 {
            let now = start + Duration::from_secs(interval * 30);
            sessions.observe_packet(
                &packet(
                    client,
                    server,
                    50_000,
                    50_004,
                    &rtp_packet(client_ssrc, interval as u16),
                ),
                now,
            );
            sessions.observe_packet(
                &packet(
                    server,
                    client,
                    50_004,
                    50_000,
                    &rtp_packet(remote_ssrc, interval as u16),
                ),
                now,
            );

            assert!(
                sessions.sweep(now, true).is_empty(),
                "двусторонний RTP не должен выглядеть как односторонний обрыв"
            );
            assert_eq!(
                sessions.len(),
                1,
                "поток активен на отметке {interval} × 30 с"
            );
        }

        let last_packet = start + Duration::from_secs(600);
        assert_eq!(sessions.expire(last_packet + Duration::from_secs(119)), 0);
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions.expire(last_packet + Duration::from_secs(120)), 1);
        assert!(sessions.is_empty());
    }

    #[test]
    fn повторное_подключение_с_новым_клиентским_портом_создаёт_новый_поток() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut sessions = R2oVoiceSessions::default();
        let request = discovery_request([1, 2, 3, 4]);

        sessions.observe_packet(&packet(client, server, 50_000, 50_004, &request), start);
        sessions.observe_packet(
            &packet(client, server, 50_000, 50_004, b"media"),
            start + Duration::from_millis(100),
        );
        let first = sessions.sweep(start + VOICE_SILENCE, true);
        assert_eq!(first.len(), 1);
        sessions.mark_suspected(&first[0].key);

        sessions.observe_packet(
            &packet(client, server, 50_001, 50_004, &request),
            start + Duration::from_secs(3),
        );
        sessions.observe_packet(
            &packet(client, server, 50_001, 50_004, b"media"),
            start + Duration::from_millis(3_100),
        );

        let reconnected = sessions.sweep(start + Duration::from_millis(5_100), true);
        assert_eq!(reconnected.len(), 1);
        assert_ne!(reconnected[0].key, first[0].key);
        assert_eq!(&reconnected[0].key[33..35], &50_001_u16.to_be_bytes());
    }

    #[test]
    fn новый_ssrc_начинает_замер_на_прежних_портах() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut sessions = R2oVoiceSessions::default();

        sessions.observe_packet(
            &packet(
                client,
                server,
                50_000,
                50_004,
                &discovery_request([1, 2, 3, 4]),
            ),
            start,
        );
        sessions.observe_packet(
            &packet(client, server, 50_000, 50_004, b"media"),
            start + Duration::from_millis(100),
        );
        let first = sessions.sweep(start + VOICE_SILENCE, true);
        assert_eq!(first.len(), 1);
        sessions.mark_suspected(&first[0].key);

        sessions.observe_packet(
            &packet(
                client,
                server,
                50_000,
                50_004,
                &discovery_request([1, 2, 3, 4]),
            ),
            start + Duration::from_secs(3),
        );
        sessions.observe_packet(
            &packet(client, server, 50_000, 50_004, b"media"),
            start + Duration::from_millis(3_100),
        );
        assert!(
            sessions
                .sweep(start + Duration::from_millis(5_100), true)
                .is_empty(),
            "повтор Discovery с тем же SSRC остаётся той же подозреваемой сессией"
        );

        sessions.observe_packet(
            &packet(
                client,
                server,
                50_000,
                50_004,
                &discovery_request([5, 6, 7, 8]),
            ),
            start + Duration::from_secs(6),
        );
        sessions.observe_packet(
            &packet(client, server, 50_000, 50_004, b"media"),
            start + Duration::from_millis(6_100),
        );

        let reconnected = sessions.sweep(start + Duration::from_millis(8_100), true);
        assert_eq!(reconnected.len(), 1);
    }

    #[test]
    fn повторный_discovery_начинает_новый_поток_после_истечения_срока() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let mut sessions = R2oVoiceSessions::default();
        let media = packet(client, server, 50_000, 50_004, b"media");
        let last = start + Duration::from_millis(100);
        sessions.observe_packet(
            &packet(
                client,
                server,
                50_000,
                50_004,
                &discovery_request([1, 2, 3, 4]),
            ),
            start,
        );
        sessions.observe_packet(&media, last);
        let first = sessions.sweep(start + VOICE_SILENCE, true);
        assert_eq!(first.len(), 1);
        sessions.mark_suspected(&first[0].key);

        let restart = last + super::VOICE_IDLE;
        assert!(
            sessions
                .sweep(restart - Duration::from_millis(1), true)
                .is_empty()
        );
        assert_eq!(sessions.len(), 1);
        sessions.observe_packet(
            &packet(
                client,
                server,
                50_000,
                50_004,
                &discovery_request([5, 6, 7, 8]),
            ),
            restart,
        );
        assert_eq!(
            sessions.flows.values().next().unwrap().voice_ssrc,
            Some([5, 6, 7, 8])
        );
        assert!(
            sessions
                .sweep(restart + Duration::from_millis(1), true)
                .is_empty()
        );
        sessions.observe_packet(&media, restart + Duration::from_millis(100));
        let second = sessions.sweep(restart + VOICE_SILENCE, true);
        assert_eq!(second, first);
    }

    #[test]
    fn обычный_udp_после_истечения_срока_не_продлевает_голосовой_поток() {
        let start = Instant::now();
        let client = [192, 0, 2, 10];
        let server = [198, 51, 100, 20];
        let request = packet(
            client,
            server,
            50_000,
            50_004,
            &discovery_request([1, 2, 3, 4]),
        );
        let response = packet(server, client, 50_004, 50_000, b"media");
        for idle in [Duration::ZERO, super::VOICE_IDLE] {
            let mut sessions = R2oVoiceSessions::default();
            sessions.r2o_set_idle_timeout(idle);
            sessions.observe_packet(&request, start);
            let expired = start + idle + Duration::from_millis(1);
            sessions.observe_packet(&response, expired);
            assert!(sessions.sweep(expired, true).is_empty());
            assert!(sessions.is_empty());
        }
    }
}

#[cfg(test)]
mod layout_tests {
    #[test]
    fn компактная_раскладка_структур() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(std::mem::size_of::<super::FlowState>(), 112);
            assert_eq!(std::mem::align_of::<super::FlowState>(), 8);
            assert_eq!(std::mem::size_of::<super::FlowKey>(), 40);
            assert_eq!(std::mem::align_of::<super::FlowKey>(), 2);
            assert_eq!(std::mem::size_of::<super::R2oVoiceSessions>(), 184);
            assert_eq!(std::mem::align_of::<super::R2oVoiceSessions>(), 8);
        }
        #[cfg(target_pointer_width = "32")]
        {
            assert_eq!(std::mem::size_of::<super::FlowState>(), 96);
            assert_eq!(std::mem::align_of::<super::FlowState>(), 4);
            assert_eq!(std::mem::size_of::<super::FlowKey>(), 40);
            assert_eq!(std::mem::align_of::<super::FlowKey>(), 2);
            assert_eq!(std::mem::size_of::<super::R2oVoiceSessions>(), 120);
            assert_eq!(std::mem::align_of::<super::R2oVoiceSessions>(), 4);
        }
    }
}
