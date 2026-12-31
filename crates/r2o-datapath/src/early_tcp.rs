//! Экспериментальная ранняя предполетная подготовка TCP: ограниченная корреляция DNS и удержание
//! SYN.
//!
//! В таблице намеренно не реализован второй стек TCP. Он сохраняет первый клиент SYN в NFQUEUE
//! только до тех пор, пока контроллер либо не установит план конечной точки, либо не произойдет
//! сбой при открытии. Ровно после одного выпуска существующий механизм `TcpSessions`/`tcp_state`
//! владеет квитированием, повторными передачами, FIN/RST и поколениями.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use r2o_core::capacity::{CapacityPolicy, CapacityRelease, MaintenanceBudget, maintain_vec};
use r2o_core::control::R2oEarlyTcpEvent;
use r2o_core::dns::{observed_address_question, parse_address_reply_with_chain_ttl};
use r2o_core::packet::PacketView;

use crate::capture::TcpFlowKey;

pub const EARLY_SYN_SLOTS: usize = 64;
pub const EARLY_SYN_HOLD: Duration = Duration::from_millis(1_500);
const EARLY_TCP_PORT: u16 = 443;
const DNS_QUERY_SLOTS: usize = 128;
const DNS_NAME_SLOTS: usize = 512;
const DNS_QUERY_TTL: Duration = Duration::from_secs(10);
const DNS_NAME_MAX_TTL: Duration = Duration::from_secs(600);
const CLIENT_MAC_SLOTS: usize = 64;
const CLIENT_MAC_TTL: Duration = Duration::from_secs(10);

/// Дешёвая проверка до полного разбора: только DNS-порты. Вызывается для
/// каждого пакета, поэтому не должна выделять память и ходить по цепочке
/// расширений IPv6.
fn dns_packet_hint(packet: &[u8]) -> bool {
    let Some(version) = packet.first().map(|byte| byte >> 4) else {
        return false;
    };
    match version {
        4 if packet.len() >= 28 && packet[9] == 17 => {
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            if ihl < 20 || packet.len() < ihl + 4 {
                return false;
            }
            let source = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
            let destination = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
            matches!(source, 53 | 853) || matches!(destination, 53 | 853)
        }
        6 if packet.len() >= 44 && packet[6] == 17 => {
            let source = u16::from_be_bytes([packet[40], packet[41]]);
            let destination = u16::from_be_bytes([packet[42], packet[43]]);
            matches!(source, 53 | 853) || matches!(destination, 53 | 853)
        }
        _ => false,
    }
}

/// Дешёвый фильтр до полного разбора: early preflight интересуют только
/// TCP-пакеты, у которых один из портов 443. Всё остальное не может быть
/// удержанным SYN или его продолжением.
fn tcp_443_hint(packet: &[u8]) -> bool {
    let Some(version) = packet.first().map(|byte| byte >> 4) else {
        return false;
    };
    match version {
        4 if packet.len() >= 24 && packet[9] == 6 => {
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            if ihl < 20 || packet.len() < ihl + 4 {
                return false;
            }
            let source = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
            let destination = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
            source == 443 || destination == 443
        }
        6 if packet.len() >= 44 && packet[6] == 6 => {
            let source = u16::from_be_bytes([packet[40], packet[41]]);
            let destination = u16::from_be_bytes([packet[42], packet[43]]);
            source == 443 || destination == 443
        }
        _ => false,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EarlyVerdict {
    /// Пакет принадлежит обычному каналу передачи данных.
    Pass,
    /// Первый SYN теперь принадлежит таблице; вызывающий абонент должен оставить свой идентификатор
    /// NFQUEUE без вердикта до освобождения или таймаута.
    Hold,
    /// Дубликат SYN уже представлен удерживаемым оригиналом.
    Drop,
}

#[derive(Clone, Debug, Default)]
pub struct EarlyFeed {
    pub verdict: Option<EarlyVerdict>,
    /// Удержанные оригиналы, которые необходимо вернуть с NF_ACCEPT сейчас.
    pub released: Vec<u32>,
    pub event: Option<R2oEarlyTcpEvent>,
}

impl EarlyFeed {
    fn pass(released: Vec<u32>) -> Self {
        Self {
            verdict: Some(EarlyVerdict::Pass),
            released,
            event: None,
        }
    }
}

impl Default for EarlyVerdict {
    fn default() -> Self {
        Self::Pass
    }
}

#[derive(Clone, Debug)]
struct HeldSyn {
    key: TcpFlowKey,
    sequence: u32,
    packet_id: u32,
    client_is_low: bool,
    deadline: Instant,
    seen: Instant,
    duplicates: u32,
}

#[derive(Clone, Debug)]
struct DnsQuery {
    client: IpAddr,
    mac: Option<[u8; 6]>,
    id: u16,
    name: Vec<u8>,
    query: Vec<u8>,
    expires: Instant,
}

#[derive(Clone, Debug)]
struct DnsName {
    client: IpAddr,
    mac: Option<[u8; 6]>,
    address: IpAddr,
    name: Vec<u8>,
    /// Срок конечной A/AAAA-записи.
    expires: Instant,
    /// Срок цепочки CNAME; для прямого ответа отсутствует.
    cname_expires: Option<Instant>,
}

impl DnsName {
    fn valid_at(&self, now: Instant) -> bool {
        self.expires > now && self.cname_expires.is_none_or(|expires| expires > now)
    }
}

#[derive(Clone, Debug)]
struct ClientMac {
    client: IpAddr,
    mac: [u8; 6],
    expires: Instant,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EarlyTcpStats {
    pub held: u64,
    pub released: u64,
    pub timed_out: u64,
    pub duplicates: u64,
    pub cancelled: u64,
    pub full: u64,
    pub no_candidate: u64,
    pub dns_names: u64,
    pub dns_queries: u64,
    pub dns_answers: u64,
    pub dns_rejected: u64,
}

pub struct EarlyTcpTable {
    held: Vec<HeldSyn>,
    dns_queries: Vec<DnsQuery>,
    dns_names: Vec<DnsName>,
    client_macs: Vec<ClientMac>,
    stats: EarlyTcpStats,
    next_deadline: Option<Instant>,
    /// Поколение маршрутов датапата, с которым подписываются события SYN.
    route_generation: u64,
    held_release: CapacityRelease,
    dns_queries_release: CapacityRelease,
    dns_names_release: CapacityRelease,
    client_macs_release: CapacityRelease,
}

impl Default for EarlyTcpTable {
    fn default() -> Self {
        Self::new()
    }
}

impl EarlyTcpTable {
    pub fn new() -> Self {
        Self {
            held: Vec::with_capacity(EARLY_SYN_SLOTS),
            dns_queries: Vec::with_capacity(DNS_QUERY_SLOTS),
            dns_names: Vec::with_capacity(DNS_NAME_SLOTS),
            client_macs: Vec::with_capacity(CLIENT_MAC_SLOTS),
            stats: EarlyTcpStats::default(),
            next_deadline: None,
            route_generation: 0,
            held_release: CapacityRelease::default(),
            dns_queries_release: CapacityRelease::default(),
            dns_names_release: CapacityRelease::default(),
            client_macs_release: CapacityRelease::default(),
        }
    }

    fn refresh_deadline(&mut self) {
        self.next_deadline = self.held.iter().map(|entry| entry.deadline).min();
    }

    /// Обновить поколение маршрутов, которое попадёт в следующие события SYN.
    pub fn set_route_generation(&mut self, generation: u64) {
        self.route_generation = generation;
    }

    pub fn stats(&self) -> EarlyTcpStats {
        self.stats
    }

    pub fn pending(&self) -> usize {
        self.held.len()
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.next_deadline
    }

    /// Адаптивно сжать рабочие списки ранней TCP-проверки после пиков.
    pub fn maintain(&mut self, now: Instant, budget: &mut MaintenanceBudget) {
        maintain_vec(
            &mut self.held,
            &mut self.held_release,
            now,
            CapacityPolicy::STREAMING,
            budget,
        );
        maintain_vec(
            &mut self.dns_queries,
            &mut self.dns_queries_release,
            now,
            CapacityPolicy::CACHE,
            budget,
        );
        maintain_vec(
            &mut self.dns_names,
            &mut self.dns_names_release,
            now,
            CapacityPolicy::CACHE,
            budget,
        );
        maintain_vec(
            &mut self.client_macs,
            &mut self.client_macs_release,
            now,
            CapacityPolicy::CACHE,
            budget,
        );
    }

    /// Сопоставляет простой ответ DNS A/AAAA с клиентом, который его задал. Только полные и
    /// проверенные ответы обновляют кеш. Адрес канального уровня из NFQUEUE
    /// связывает ответ, полученный по другому семейству адресов, с устройством LAN.
    pub fn observe_dns(&mut self, packet: &[u8], now: Instant, mac: Option<[u8; 6]>) {
        if std::env::var_os("R2O_EARLY_TCP_DEBUG").is_some()
            && packet.len() >= 28
            && packet[0] >> 4 == 4
            && packet[9] == 17
        {
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            if ihl >= 20 && packet.len() >= ihl + 4 {
                let source = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
                let destination = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
                if matches!(source, 53 | 853) || matches!(destination, 53 | 853) {
                    eprintln!(
                        "r2o-datapath: dns reached {source} -> {destination} len={}",
                        packet.len()
                    );
                }
            }
        }
        if !dns_packet_hint(packet) {
            return;
        }
        let Some(view) = PacketView::parse(packet) else {
            return;
        };
        if view.protocol != 17 || view.fragment & 0x3fff != 0 {
            return;
        }
        let (source_port, destination_port) = packet
            .get(view.l4_offset..view.l4_offset + 4)
            .and_then(|ports| {
                Some((
                    u16::from_be_bytes([ports[0], ports[1]]),
                    u16::from_be_bytes([ports[2], ports[3]]),
                ))
            })
            .unwrap_or((0, 0));
        if source_port != 53 && destination_port != 53 {
            return;
        }
        if std::env::var_os("R2O_EARLY_TCP_DEBUG").is_some() {
            eprintln!(
                "r2o-datapath: dns {}:{} -> {}:{}",
                view.src, source_port, view.dst, destination_port
            );
        }
        let Some(payload) = view
            .udp_payload_range(packet)
            .and_then(|range| packet.get(range))
        else {
            return;
        };
        if payload.len() < 12 || payload[2] & 0x02 != 0 {
            return;
        }
        let id = u16::from_be_bytes([payload[0], payload[1]]);
        if payload[2] & 0x80 == 0 {
            let Some((name, query_prefix)) = observed_address_question(payload) else {
                return;
            };
            let client = view.src.as_ip_addr();
            if let Some(mac) = mac {
                self.remember_client_mac(client, mac, now);
            }
            let previous_mac = self
                .dns_queries
                .iter()
                .find(|query| query.client == client && query.id == id && query.expires > now)
                .and_then(|query| query.mac);
            let query_mac = mac
                .or(previous_mac)
                .or_else(|| self.client_mac(client, now));
            self.dns_queries
                .retain(|query| query.expires > now && !(query.client == client && query.id == id));
            if self.dns_queries.len() >= DNS_QUERY_SLOTS {
                self.dns_queries.remove(0);
            }
            if self.dns_queries.try_reserve(1).is_err() {
                return;
            }
            let mut name_bytes = name.into_bytes();
            name_bytes.make_ascii_lowercase();
            self.stats.dns_queries = self.stats.dns_queries.saturating_add(1);
            self.dns_queries.push(DnsQuery {
                client,
                mac: query_mac,
                id,
                name: name_bytes,
                query: query_prefix.to_vec(),
                expires: now + DNS_QUERY_TTL,
            });
            return;
        }

        let client = view.dst.as_ip_addr();
        // Ответ уже содержит вопрос и A/AAAA-записи. Если запрос не попал
        // в NFQUEUE (клиент ходит в dnsmasq на самом роутере), имени из
        // кэша запросов нет — разбираем вопрос из ответа. Это тот же
        // DNS-ответ локального прокси, без второго источника имён.
        let (name, query_prefix, query_mac) = if let Some(query) = self
            .dns_queries
            .iter()
            .find(|query| query.client == client && query.id == id && query.expires > now)
            .cloned()
        {
            (query.name, query.query, query.mac)
        } else {
            let mut probe = payload.to_vec();
            if probe.len() < 3 {
                return;
            }
            probe[2] &= 0x7f;
            let Some((name, prefix)) = observed_address_question(&probe) else {
                return;
            };
            let mut name = name.into_bytes();
            name.make_ascii_lowercase();
            (name, prefix.to_vec(), None)
        };
        let Ok(reply) = parse_address_reply_with_chain_ttl(
            payload,
            &query_prefix,
            &String::from_utf8_lossy(&name),
        ) else {
            self.stats.dns_rejected = self.stats.dns_rejected.saturating_add(1);
            return;
        };
        let cname_expires = reply
            .cname_ttl()
            .map(|ttl| now + Duration::from_secs(u64::from(ttl)).min(DNS_NAME_MAX_TTL));
        let cname_valid = cname_expires.is_none_or(|expires| expires > now);
        let answers = if cname_valid {
            reply.addresses
        } else {
            Vec::new()
        };
        if std::env::var_os("R2O_EARLY_TCP_DEBUG").is_some() {
            eprintln!(
                "r2o-datapath: dns answer id={id} name={:?} answers={answers:?} cname_expires={cname_expires:?}",
                String::from_utf8_lossy(&name)
            );
        }
        self.stats.dns_answers = self.stats.dns_answers.saturating_add(1);
        let answer_mac = query_mac.or_else(|| self.client_mac(client, now));
        let qtype = query_prefix
            .len()
            .checked_sub(4)
            .and_then(|at| query_prefix.get(at..at + 2))
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]));
        let answer_ipv4 = match qtype {
            Some(1) => Some(true),
            Some(28) => Some(false),
            _ => None,
        }
        .or_else(|| {
            answers
                .iter()
                .find(|(_, ttl)| *ttl > 0)
                .map(|(address, _)| address.is_ipv4())
        });
        let keep: Vec<IpAddr> = answers
            .iter()
            .filter(|(_, ttl)| *ttl > 0)
            .map(|(address, _)| *address)
            .collect();
        if let Some(ipv4) = answer_ipv4 {
            self.dns_names.retain(|known| {
                !(known.client == client
                    && known.name.eq_ignore_ascii_case(&name)
                    && known.address.is_ipv4() == ipv4
                    && !keep.contains(&known.address))
            });
        }
        for (address, ttl) in answers {
            let ttl = Duration::from_secs(u64::from(ttl)).min(DNS_NAME_MAX_TTL);
            if ttl.is_zero() {
                continue;
            }
            self.dns_names.retain(|known| {
                known.valid_at(now)
                    && !(known.client == client && known.address == address && known.name == name)
            });
            if self.dns_names.len() >= DNS_NAME_SLOTS {
                if let Some((index, _)) = self
                    .dns_names
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, known)| known.expires)
                {
                    self.dns_names.remove(index);
                }
            }
            if self.dns_names.try_reserve(1).is_err() {
                return;
            }
            self.stats.dns_names = self.stats.dns_names.saturating_add(1);
            self.dns_names.push(DnsName {
                client,
                mac: answer_mac,
                address,
                name: name.clone(),
                expires: now + ttl,
                cname_expires,
            });
        }
    }

    fn remember_client_mac(&mut self, client: IpAddr, mac: [u8; 6], now: Instant) {
        self.client_macs
            .retain(|entry| entry.expires > now && entry.client != client);
        if self.client_macs.len() >= CLIENT_MAC_SLOTS {
            self.client_macs.remove(0);
        }
        if self.client_macs.try_reserve(1).is_err() {
            return;
        }
        self.client_macs.push(ClientMac {
            client,
            mac,
            expires: now + CLIENT_MAC_TTL,
        });
    }

    fn client_mac(&self, client: IpAddr, now: Instant) -> Option<[u8; 6]> {
        self.client_macs
            .iter()
            .find(|entry| entry.expires > now && entry.client == client)
            .map(|entry| entry.mac)
    }

    fn dns_has_ipv4_answer(&self, host: &[u8], now: Instant) -> bool {
        !host.is_empty()
            && self.dns_names.iter().any(|known| {
                known.valid_at(now)
                    && known.address.is_ipv4()
                    && known.name.eq_ignore_ascii_case(host)
            })
    }

    fn dns_name(&self, client: IpAddr, address: IpAddr, now: Instant) -> Vec<u8> {
        let mut chosen: Option<(&[u8], Instant)> = None;
        for name in self
            .dns_names
            .iter()
            .filter(|name| name.valid_at(now) && name.client == client && name.address == address)
        {
            match chosen {
                Some((known, expires)) if known.eq_ignore_ascii_case(&name.name) => {
                    if name.expires > expires {
                        chosen = Some((&name.name, name.expires));
                    }
                }
                Some(_) => return Vec::new(),
                None => chosen = Some((&name.name, name.expires)),
            }
        }
        chosen.map(|(name, _)| name.to_vec()).unwrap_or_default()
    }

    /// Имя для SYN: сначала точная пара клиент+адрес, затем тот же MAC
    /// устройства LAN для ответа, полученного через DNS другого семейства.
    fn dns_name_for_syn(
        &self,
        client: IpAddr,
        mac: Option<[u8; 6]>,
        address: IpAddr,
        now: Instant,
    ) -> Vec<u8> {
        let exact = self.dns_name(client, address, now);
        if !exact.is_empty() {
            return exact;
        }
        let Some(mac) = mac else {
            return Vec::new();
        };
        let mut chosen: Option<(&[u8], Instant)> = None;
        for name in self
            .dns_names
            .iter()
            .filter(|name| name.valid_at(now) && name.mac == Some(mac) && name.address == address)
        {
            match chosen {
                Some((known, expires)) if known.eq_ignore_ascii_case(&name.name) => {
                    if name.expires > expires {
                        chosen = Some((&name.name, name.expires));
                    }
                }
                Some(_) => return Vec::new(),
                None => chosen = Some((&name.name, name.expires)),
            }
        }
        chosen.map(|(name, _)| name.to_vec()).unwrap_or_default()
    }

    /// Подайте один пакет NFQUEUE. `eligible` вызывается только в случае первого SYN, который
    /// удалось удержать; он не должен изменять пакет или таблицу плана.
    pub fn feed(
        &mut self,
        packet_id: u32,
        packet: &[u8],
        now: Instant,
        hold_enabled: bool,
        mac: Option<[u8; 6]>,
        mut eligible: impl FnMut(&R2oEarlyTcpEvent) -> bool,
    ) -> EarlyFeed {
        let mut released = if self.next_deadline.is_some_and(|deadline| now >= deadline) {
            self.sweep(now)
        } else {
            Vec::new()
        };
        self.observe_dns(packet, now, mac);
        if !tcp_443_hint(packet) {
            return EarlyFeed::pass(released);
        }
        let Some(view) = PacketView::parse(packet) else {
            return EarlyFeed::pass(released);
        };
        if view.protocol != 6 {
            return EarlyFeed::pass(released);
        }
        let Some(tcp) = view.tcp_segment(packet) else {
            return EarlyFeed::pass(released);
        };
        let Some(key) = TcpFlowKey::from_packet(packet) else {
            return EarlyFeed::pass(released);
        };
        let client_is_low = (view.src, tcp.source_port) == (key.low_address, key.low_port);
        let Some(index) = self.held.iter().position(|entry| entry.key == key) else {
            if !hold_enabled
                || tcp.flags != 0x02
                || tcp.destination_port != EARLY_TCP_PORT
                || !tcp.payload.is_empty()
                || self.held.len() >= EARLY_SYN_SLOTS
            {
                if self.held.len() >= EARLY_SYN_SLOTS
                    && hold_enabled
                    && tcp.flags == 0x02
                    && tcp.payload.is_empty()
                {
                    self.stats.full = self.stats.full.saturating_add(1);
                }
                return EarlyFeed::pass(released);
            }
            let host =
                self.dns_name_for_syn(view.src.as_ip_addr(), mac, view.dst.as_ip_addr(), now);
            if std::env::var_os("R2O_EARLY_TCP_DEBUG").is_some() {
                eprintln!(
                    "r2o-datapath: early SYN {}:{} -> {}:{} host={:?}",
                    view.src.as_ip_addr(),
                    tcp.source_port,
                    view.dst.as_ip_addr(),
                    tcp.destination_port,
                    String::from_utf8_lossy(&host)
                );
            }
            let event = R2oEarlyTcpEvent {
                key: key.wire_key(),
                client_is_low,
                has_ipv4_answer: self.dns_has_ipv4_answer(&host, now),
                host,
                route_generation: self.route_generation,
            };
            if event.event_body().is_none() || !eligible(&event) {
                self.stats.no_candidate = self.stats.no_candidate.saturating_add(1);
                return EarlyFeed::pass(released);
            }
            if self.held.try_reserve(1).is_err() {
                self.stats.full = self.stats.full.saturating_add(1);
                return EarlyFeed::pass(released);
            }
            self.stats.held = self.stats.held.saturating_add(1);
            self.held.push(HeldSyn {
                key,
                sequence: tcp.sequence,
                packet_id,
                client_is_low,
                deadline: now + EARLY_SYN_HOLD,
                seen: now,
                duplicates: 0,
            });
            self.refresh_deadline();
            return EarlyFeed {
                verdict: Some(EarlyVerdict::Hold),
                released,
                event: Some(event),
            };
        };

        self.held[index].seen = now;
        let entry_client_is_low = self.held[index].client_is_low;
        let client_endpoint = if entry_client_is_low {
            (key.low_address, key.low_port)
        } else {
            (key.high_address, key.high_port)
        };
        if (view.src, tcp.source_port) != client_endpoint {
            // Обратный пакет перед передачей обслуживания является устаревшим для клиента.
            return EarlyFeed {
                verdict: Some(EarlyVerdict::Drop),
                released,
                event: None,
            };
        }
        if tcp.flags & 0x04 != 0 {
            // Клиент прервал работу до выпуска SYN. Отбросьте сохраненный оригинал; Сам RST следует
            // обычным путем.
            let entry = self.held.remove(index);
            self.refresh_deadline();
            self.stats.cancelled = self.stats.cancelled.saturating_add(1);
            released.push(entry.packet_id);
            return EarlyFeed::pass(released);
        }
        if tcp.flags == 0x02 {
            if tcp.sequence == self.held[index].sequence {
                self.held[index].duplicates = self.held[index].duplicates.saturating_add(1);
                self.stats.duplicates = self.stats.duplicates.saturating_add(1);
                return EarlyFeed {
                    verdict: Some(EarlyVerdict::Drop),
                    released,
                    event: None,
                };
            }
            // Генерация нового соединения на том же кортеже: отбросьте старый оригинал и сохраните
            // новый SYN только тогда, когда он подходит.
            let old = self.held.remove(index);
            self.refresh_deadline();
            self.stats.cancelled = self.stats.cancelled.saturating_add(1);
            released.push(old.packet_id);
            if !hold_enabled
                || tcp.destination_port != EARLY_TCP_PORT
                || !tcp.payload.is_empty()
                || self.held.len() >= EARLY_SYN_SLOTS
            {
                return EarlyFeed::pass(released);
            }
            let host =
                self.dns_name_for_syn(view.src.as_ip_addr(), mac, view.dst.as_ip_addr(), now);
            let event = R2oEarlyTcpEvent {
                key: key.wire_key(),
                client_is_low,
                has_ipv4_answer: self.dns_has_ipv4_answer(&host, now),
                host,
                route_generation: self.route_generation,
            };
            if event.event_body().is_none() || !eligible(&event) {
                self.stats.no_candidate = self.stats.no_candidate.saturating_add(1);
                return EarlyFeed::pass(released);
            }
            self.stats.held = self.stats.held.saturating_add(1);
            self.held.push(HeldSyn {
                key,
                sequence: tcp.sequence,
                packet_id,
                client_is_low,
                deadline: now + EARLY_SYN_HOLD,
                seen: now,
                duplicates: 0,
            });
            self.refresh_deadline();
            return EarlyFeed {
                verdict: Some(EarlyVerdict::Hold),
                released,
                event: Some(event),
            };
        }
        // Клиентский пакет, отличный от SYN, пока удерживается первый SYN, не может быть частью
        // этого рукопожатия. Выпустите оригинал один раз и позвольте существующему конечному
        // автомату TCP определить текущий пакет.
        let entry = self.held.remove(index);
        self.refresh_deadline();
        self.stats.cancelled = self.stats.cancelled.saturating_add(1);
        released.push(entry.packet_id);
        EarlyFeed::pass(released)
    }

    /// Контроллер установил план (или сдался): выпустить оригинал ровно один раз.
    pub fn release(&mut self, key: &[u8; r2o_core::control::KEY_LEN]) -> Vec<u32> {
        let Some(index) = self
            .held
            .iter()
            .position(|entry| entry.key.wire_key() == *key)
        else {
            return Vec::new();
        };
        let entry = self.held.remove(index);
        self.refresh_deadline();
        self.stats.released = self.stats.released.saturating_add(1);
        vec![entry.packet_id]
    }

    /// Отбросьте удерживаемый SYN, который больше не нужен (контроллер отключен).
    pub fn cancel(&mut self, key: &[u8; r2o_core::control::KEY_LEN]) -> Vec<u32> {
        let Some(index) = self
            .held
            .iter()
            .position(|entry| entry.key.wire_key() == *key)
        else {
            return Vec::new();
        };
        let entry = self.held.remove(index);
        self.refresh_deadline();
        self.stats.cancelled = self.stats.cancelled.saturating_add(1);
        vec![entry.packet_id]
    }

    /// Выпускайте каждый просроченный SYN. У диспетчера нет второго шанса.
    pub fn sweep(&mut self, now: Instant) -> Vec<u32> {
        let mut released = Vec::new();
        let mut index = 0;
        while index < self.held.len() {
            if now >= self.held[index].deadline {
                let entry = self.held.swap_remove(index);
                self.stats.timed_out = self.stats.timed_out.saturating_add(1);
                released.push(entry.packet_id);
            } else {
                index += 1;
            }
        }
        self.refresh_deadline();
        self.dns_queries.retain(|query| query.expires > now);
        self.dns_names.retain(|name| name.valid_at(now));
        self.client_macs.retain(|entry| entry.expires > now);
        released
    }

    /// Освободите все удерживаемые SYN, используемые при выключении и отключении управления.
    pub fn flush(&mut self) -> Vec<u32> {
        let released = self.held.drain(..).map(|entry| entry.packet_id).collect();
        self.next_deadline = None;
        self.dns_queries.clear();
        self.dns_names.clear();
        self.client_macs.clear();
        released
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn syn(
        source: [u8; 4],
        source_port: u16,
        destination: [u8; 4],
        destination_port: u16,
    ) -> Vec<u8> {
        let mut packet = vec![0_u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40_u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet[24..28].copy_from_slice(&7_u32.to_be_bytes());
        packet[32] = 0x50;
        packet[33] = 0x02;
        packet[34..36].copy_from_slice(&65_535_u16.to_be_bytes());
        let sum = {
            packet[10] = 0;
            packet[11] = 0;
            let mut sum = 0_u32;
            for pair in packet.chunks_exact(2) {
                sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
            }
            while sum >> 16 != 0 {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            !(sum as u16)
        };
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet
    }

    #[test]
    fn first_syn_is_held_once_and_released_once() {
        let now = Instant::now();
        let mut table = EarlyTcpTable::new();
        let packet = syn([192, 0, 2, 10], 40_000, [198, 51, 100, 20], 443);
        let key = TcpFlowKey::from_packet(&packet).unwrap().wire_key();
        let event = R2oEarlyTcpEvent {
            key,
            client_is_low: true,
            has_ipv4_answer: false,
            host: Vec::new(),
            route_generation: 0,
        };
        let feed = table.feed(11, &packet, now, true, None, |_| true);
        assert_eq!(feed.verdict, Some(EarlyVerdict::Hold));
        assert_eq!(feed.event.unwrap(), event);
        assert!(feed.released.is_empty());
        let duplicate = table.feed(12, &packet, now, true, None, |_| true);
        assert_eq!(duplicate.verdict, Some(EarlyVerdict::Drop));
        assert_eq!(table.release(&key), vec![11]);
        assert!(table.release(&key).is_empty());
        assert_eq!(table.stats().held, 1);
        assert_eq!(table.stats().released, 1);
        assert_eq!(table.stats().duplicates, 1);

        let mut next_generation = EarlyTcpTable::new();
        next_generation.set_route_generation(9);
        let other = syn([192, 0, 2, 10], 40_001, [198, 51, 100, 20], 443);
        let feed = next_generation.feed(14, &other, now, true, None, |event| {
            assert_eq!(event.route_generation, 9);
            true
        });
        assert_eq!(feed.verdict, Some(EarlyVerdict::Hold));
        assert_eq!(feed.event.unwrap().route_generation, 9);
    }

    #[test]
    fn timeout_and_control_disconnect_fail_open() {
        let now = Instant::now();
        let mut table = EarlyTcpTable::new();
        let packet = syn([192, 0, 2, 10], 40_001, [198, 51, 100, 21], 443);
        assert_eq!(
            table.feed(21, &packet, now, true, None, |_| true).verdict,
            Some(EarlyVerdict::Hold)
        );
        assert_eq!(
            table.sweep(now + EARLY_SYN_HOLD - Duration::from_millis(1)),
            Vec::<u32>::new()
        );
        assert_eq!(table.sweep(now + EARLY_SYN_HOLD), vec![21]);
        assert_eq!(table.stats().timed_out, 1);

        assert_eq!(
            table
                .feed(22, &packet, now + EARLY_SYN_HOLD, true, None, |_| true)
                .verdict,
            Some(EarlyVerdict::Hold)
        );
        assert_eq!(table.flush(), vec![22]);
    }

    #[test]
    fn tcp_443_hint_accepts_only_https_tcp() {
        let https = syn([192, 0, 2, 10], 40_004, [198, 51, 100, 24], 443);
        assert!(tcp_443_hint(&https));
        let http = syn([192, 0, 2, 10], 40_005, [198, 51, 100, 24], 80);
        assert!(!tcp_443_hint(&http));
        assert!(!tcp_443_hint(&[0x45; 10]));
    }

    #[test]
    fn next_deadline_tracks_hold_and_release() {
        let now = Instant::now();
        let mut table = EarlyTcpTable::new();
        let packet = syn([192, 0, 2, 10], 40_003, [198, 51, 100, 23], 443);
        let feed = table.feed(41, &packet, now, true, None, |_| true);
        let key = feed.event.expect("held event").key;
        assert_eq!(table.next_deadline(), Some(now + EARLY_SYN_HOLD));
        assert_eq!(table.release(&key), vec![41]);
        assert_eq!(table.next_deadline(), None);
    }

    #[test]
    fn ineligible_or_disabled_syn_passes_without_ownership() {
        let now = Instant::now();
        let mut table = EarlyTcpTable::new();
        let packet = syn([192, 0, 2, 10], 40_002, [198, 51, 100, 22], 443);
        assert_eq!(
            table.feed(31, &packet, now, true, None, |_| false).verdict,
            Some(EarlyVerdict::Pass)
        );
        assert_eq!(
            table.feed(32, &packet, now, false, None, |_| true).verdict,
            Some(EarlyVerdict::Pass)
        );
        assert_eq!(table.pending(), 0);
    }

    #[test]
    fn ipv4_answer_for_the_same_name_sets_the_preference_flag() {
        let now = Instant::now();
        let mut table = EarlyTcpTable::new();
        table.dns_names.push(DnsName {
            client: IpAddr::V4([192, 0, 2, 10].into()),
            mac: None,
            address: IpAddr::V4([198, 51, 100, 20].into()),
            name: b"example.test".to_vec(),
            expires: now + std::time::Duration::from_secs(60),
            cname_expires: None,
        });
        assert!(table.dns_has_ipv4_answer(b"example.test", now));
        assert!(table.dns_has_ipv4_answer(b"EXAMPLE.TEST", now));
        assert!(!table.dns_has_ipv4_answer(b"other.test", now));
    }

    #[test]
    fn dns_answer_is_bound_to_the_asking_client_and_address() {
        let mut table = EarlyTcpTable::new();
        let now = Instant::now();
        let mut query = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in ["example", "test"] {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0, 0, 1, 0, 1]);
        let query_packet_len = 20 + 8 + query.len();
        let mut query_packet = vec![0_u8; query_packet_len];
        query_packet[0] = 0x45;
        query_packet[2..4].copy_from_slice(&(query_packet_len as u16).to_be_bytes());
        query_packet[9] = 17;
        query_packet[12..16].copy_from_slice(&[192, 0, 2, 10]);
        query_packet[16..20].copy_from_slice(&[192, 0, 2, 53]);
        query_packet[20..22].copy_from_slice(&40_000_u16.to_be_bytes());
        query_packet[22..24].copy_from_slice(&53_u16.to_be_bytes());
        query_packet[24..26].copy_from_slice(&((8 + query.len()) as u16).to_be_bytes());
        query_packet[28..].copy_from_slice(&query);
        table.observe_dns(&query_packet, now, None);
        assert_eq!(
            table.dns_name(
                IpAddr::V4([192, 0, 2, 10].into()),
                IpAddr::V4([198, 51, 100, 20].into()),
                now
            ),
            Vec::<u8>::new()
        );

        let mut answer = query.clone();
        answer[2] = 0x81;
        answer[3] = 0x80;
        answer[6..8].copy_from_slice(&1_u16.to_be_bytes());
        answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 20]);
        let answer_packet_len = 20 + 8 + answer.len();
        let mut answer_packet = vec![0_u8; answer_packet_len];
        answer_packet[0] = 0x45;
        answer_packet[2..4].copy_from_slice(&(answer_packet_len as u16).to_be_bytes());
        answer_packet[9] = 17;
        answer_packet[12..16].copy_from_slice(&[192, 0, 2, 53]);
        answer_packet[16..20].copy_from_slice(&[192, 0, 2, 10]);
        answer_packet[20..22].copy_from_slice(&53_u16.to_be_bytes());
        answer_packet[22..24].copy_from_slice(&40_000_u16.to_be_bytes());
        answer_packet[24..26].copy_from_slice(&((8 + answer.len()) as u16).to_be_bytes());
        answer_packet[28..].copy_from_slice(&answer);
        table.observe_dns(&answer_packet, now, None);
        assert_eq!(
            table.dns_name(
                IpAddr::V4([192, 0, 2, 10].into()),
                IpAddr::V4([198, 51, 100, 20].into()),
                now
            ),
            b"example.test"
        );
        assert_eq!(
            table.dns_name(
                IpAddr::V4([192, 0, 2, 11].into()),
                IpAddr::V4([198, 51, 100, 20].into()),
                now
            ),
            b""
        );
    }

    #[test]
    fn dns_answer_without_query_still_teaches_name() {
        let mut table = EarlyTcpTable::new();
        let now = Instant::now();
        let mut answer = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in ["example", "test"] {
            answer.push(label.len() as u8);
            answer.extend_from_slice(label.as_bytes());
        }
        answer.extend_from_slice(&[0, 0, 1, 0, 1]);
        answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 20]);
        let packet_len = 20 + 8 + answer.len();
        let mut packet = vec![0_u8; packet_len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(packet_len as u16).to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[192, 0, 2, 53]);
        packet[16..20].copy_from_slice(&[192, 0, 2, 10]);
        packet[20..22].copy_from_slice(&53_u16.to_be_bytes());
        packet[22..24].copy_from_slice(&40_000_u16.to_be_bytes());
        packet[24..26].copy_from_slice(&((8 + answer.len()) as u16).to_be_bytes());
        packet[28..].copy_from_slice(&answer);
        table.observe_dns(&packet, now, None);
        assert_eq!(
            table.dns_name(
                IpAddr::V4([192, 0, 2, 10].into()),
                IpAddr::V4([198, 51, 100, 20].into()),
                now
            ),
            b"example.test"
        );
    }

    fn dns_payload(
        id: u16,
        response: bool,
        name: &str,
        qtype: u16,
        answers: &[(IpAddr, u32)],
    ) -> Vec<u8> {
        let mut wire = Vec::new();
        wire.extend_from_slice(&id.to_be_bytes());
        wire.extend_from_slice(if response {
            &[0x81, 0x80]
        } else {
            &[0x01, 0x00]
        });
        wire.extend_from_slice(&[0, 1]);
        wire.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        wire.extend_from_slice(&[0, 0, 0, 0]);
        for label in name.split('.') {
            wire.push(label.len() as u8);
            wire.extend_from_slice(label.as_bytes());
        }
        wire.push(0);
        wire.extend_from_slice(&qtype.to_be_bytes());
        wire.extend_from_slice(&[0, 1]);
        for (address, ttl) in answers {
            wire.extend_from_slice(&[0xc0, 0x0c]);
            wire.extend_from_slice(&qtype.to_be_bytes());
            wire.extend_from_slice(&[0, 1]);
            wire.extend_from_slice(&ttl.to_be_bytes());
            match address {
                IpAddr::V4(ip) => {
                    wire.extend_from_slice(&4_u16.to_be_bytes());
                    wire.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    wire.extend_from_slice(&16_u16.to_be_bytes());
                    wire.extend_from_slice(&ip.octets());
                }
            }
        }
        wire
    }

    fn udp4_dns(
        source: [u8; 4],
        destination: [u8; 4],
        source_port: u16,
        destination_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut packet = vec![0; 28 + payload.len()];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&((28 + payload.len()) as u16).to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        packet[28..].copy_from_slice(payload);
        packet
    }

    fn udp6_dns(
        source: [u8; 16],
        destination: [u8; 16],
        source_port: u16,
        destination_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut packet = vec![0; 48 + payload.len()];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        packet[6] = 17;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&source);
        packet[24..40].copy_from_slice(&destination);
        packet[40..42].copy_from_slice(&source_port.to_be_bytes());
        packet[42..44].copy_from_slice(&destination_port.to_be_bytes());
        packet[44..46].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        packet[48..].copy_from_slice(payload);
        packet
    }

    fn syn6(
        source: [u8; 16],
        source_port: u16,
        destination: [u8; 16],
        destination_port: u16,
    ) -> Vec<u8> {
        let mut packet = vec![0; 60];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&20_u16.to_be_bytes());
        packet[6] = 6;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&source);
        packet[24..40].copy_from_slice(&destination);
        packet[40..42].copy_from_slice(&source_port.to_be_bytes());
        packet[42..44].copy_from_slice(&destination_port.to_be_bytes());
        packet[44..48].copy_from_slice(&7_u32.to_be_bytes());
        packet[52] = 0x50;
        packet[53] = 0x02;
        packet[54..56].copy_from_slice(&65_535_u16.to_be_bytes());
        packet
    }

    #[test]
    fn a_over_ipv6_uses_lan_mac_for_ipv4_syn_without_extending_ttl() {
        let mut table = EarlyTcpTable::new();
        let now = Instant::now();
        let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let other = [0x02, 0x11, 0x22, 0x33, 0x44, 0x66];
        let client6 = "fd00::10".parse::<std::net::Ipv6Addr>().unwrap().octets();
        let resolver6 = "fd00::53".parse::<std::net::Ipv6Addr>().unwrap().octets();
        let query = dns_payload(0x2201, false, "example.test", 1, &[]);
        table.observe_dns(
            &udp6_dns(client6, resolver6, 40_000, 53, &query),
            now,
            Some(mac),
        );
        let answer = dns_payload(
            0x2201,
            true,
            "example.test",
            1,
            &[("198.51.100.20".parse().unwrap(), 5)],
        );
        table.observe_dns(
            &udp6_dns(resolver6, client6, 53, 40_000, &answer),
            now + Duration::from_millis(20),
            None,
        );
        let client4 = IpAddr::V4([192, 0, 2, 10].into());
        let address4 = IpAddr::V4([198, 51, 100, 20].into());
        assert_eq!(
            table.dns_name_for_syn(client4, Some(mac), address4, now + Duration::from_secs(1)),
            b"example.test"
        );
        assert!(
            table
                .dns_name_for_syn(client4, Some(other), address4, now + Duration::from_secs(1))
                .is_empty()
        );
        assert!(
            table
                .dns_name_for_syn(client4, None, address4, now + Duration::from_secs(1))
                .is_empty()
        );

        let syn_packet = syn([192, 0, 2, 10], 40_010, [198, 51, 100, 20], 443);
        let held = table.feed(
            51,
            &syn_packet,
            now + Duration::from_secs(1),
            true,
            Some(mac),
            |event| !event.host.is_empty(),
        );
        assert_eq!(held.verdict, Some(EarlyVerdict::Hold));
        assert_eq!(held.event.unwrap().host, b"example.test");
        assert_eq!(
            table.dns_name_for_syn(client4, Some(mac), address4, now + Duration::from_secs(5)),
            b"example.test"
        );
        assert!(
            table
                .dns_name_for_syn(client4, Some(mac), address4, now + Duration::from_secs(6))
                .is_empty()
        );
    }

    #[test]
    fn aaaa_over_ipv4_uses_lan_mac_for_ipv6_syn() {
        let mut table = EarlyTcpTable::new();
        let now = Instant::now();
        let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        let query = dns_payload(0x2202, false, "v6.example.test", 28, &[]);
        table.observe_dns(
            &udp4_dns([192, 0, 2, 10], [192, 0, 2, 53], 40_001, 53, &query),
            now,
            Some(mac),
        );
        let address: IpAddr = "2001:db8::20".parse().unwrap();
        let answer = dns_payload(0x2202, true, "v6.example.test", 28, &[(address, 60)]);
        table.observe_dns(
            &udp4_dns([192, 0, 2, 53], [192, 0, 2, 10], 53, 40_001, &answer),
            now + Duration::from_millis(20),
            None,
        );
        let source = "2001:db8::99"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        let destination = "2001:db8::20"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        let packet = syn6(source, 40_002, destination, 443);
        let held = table.feed(
            52,
            &packet,
            now + Duration::from_secs(1),
            true,
            Some(mac),
            |event| !event.host.is_empty(),
        );
        assert_eq!(held.verdict, Some(EarlyVerdict::Hold));
        assert_eq!(held.event.unwrap().host, b"v6.example.test");
    }

    fn dns_payload_cname(
        id: u16,
        original: &str,
        alias: &str,
        address: IpAddr,
        cname_ttl: u32,
        address_ttl: u32,
    ) -> Vec<u8> {
        fn push_name(wire: &mut Vec<u8>, name: &str) {
            for label in name.split('.') {
                wire.push(label.len() as u8);
                wire.extend_from_slice(label.as_bytes());
            }
            wire.push(0);
        }
        let mut wire = Vec::new();
        wire.extend_from_slice(&id.to_be_bytes());
        wire.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0]);
        push_name(&mut wire, original);
        wire.extend_from_slice(&[0, 1, 0, 1]);
        wire.extend_from_slice(&[0xc0, 0x0c, 0, 5, 0, 1]);
        wire.extend_from_slice(&cname_ttl.to_be_bytes());
        let mut alias_wire = Vec::new();
        push_name(&mut alias_wire, alias);
        wire.extend_from_slice(&(alias_wire.len() as u16).to_be_bytes());
        wire.extend_from_slice(&alias_wire);
        push_name(&mut wire, alias);
        wire.extend_from_slice(&[0, 1, 0, 1]);
        wire.extend_from_slice(&address_ttl.to_be_bytes());
        match address {
            IpAddr::V4(ip) => {
                wire.extend_from_slice(&4_u16.to_be_bytes());
                wire.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                wire.extend_from_slice(&16_u16.to_be_bytes());
                wire.extend_from_slice(&ip.octets());
            }
        }
        wire
    }

    #[test]
    fn shared_ip_dns_names_are_ambiguous_for_same_client_and_expire_by_ttl() {
        let mut table = EarlyTcpTable::new();
        let now = Instant::now();
        let client = IpAddr::V4([192, 0, 2, 10].into());
        let resolver = IpAddr::V4([192, 0, 2, 53].into());
        let shared = IpAddr::V4([198, 51, 100, 30].into());
        for (id, name, ttl) in [
            (0x2301, "one.example.test", 30_u32),
            (0x2302, "two.example.test", 120_u32),
        ] {
            let query = dns_payload(id, false, name, 1, &[]);
            table.observe_dns(
                &udp4_dns([192, 0, 2, 10], [192, 0, 2, 53], 40_010, 53, &query),
                now,
                None,
            );
            let answer = dns_payload(id, true, name, 1, &[(shared, ttl)]);
            table.observe_dns(
                &udp4_dns([192, 0, 2, 53], [192, 0, 2, 10], 53, 40_010, &answer),
                now + Duration::from_millis(10),
                None,
            );
        }
        assert!(
            table
                .dns_name(client, shared, now + Duration::from_secs(1))
                .is_empty()
        );
        assert!(
            table
                .dns_name_for_syn(
                    client,
                    Some([0x02, 1, 2, 3, 4, 5]),
                    shared,
                    now + Duration::from_secs(1)
                )
                .is_empty()
        );
        // После истечения общего IP остаётся только запись с большим TTL.
        assert_eq!(
            table.dns_name(client, shared, now + Duration::from_secs(31)),
            b"two.example.test"
        );
        assert!(
            table
                .dns_name(client, shared, now + Duration::from_secs(121))
                .is_empty()
        );
        assert_eq!(resolver, IpAddr::V4([192, 0, 2, 53].into()));
    }

    #[test]
    fn dns_withdrawal_and_ambiguous_mac_names_are_not_bound() {
        let mut table = EarlyTcpTable::new();
        let now = Instant::now();
        let mac = [0x02, 0x01, 0x02, 0x03, 0x04, 0x05];
        let client6 = "fd00::10".parse::<std::net::Ipv6Addr>().unwrap().octets();
        let resolver6 = "fd00::53".parse::<std::net::Ipv6Addr>().unwrap().octets();
        let client4 = IpAddr::V4([192, 0, 2, 10].into());
        let first = IpAddr::V4([198, 51, 100, 20].into());
        let second = IpAddr::V4([198, 51, 100, 21].into());
        let query = dns_payload(0x2203, false, "rotate.example.test", 1, &[]);
        table.observe_dns(
            &udp6_dns(client6, resolver6, 40_003, 53, &query),
            now,
            Some(mac),
        );
        let answer = dns_payload(
            0x2203,
            true,
            "rotate.example.test",
            1,
            &[(first, 60), (second, 60)],
        );
        table.observe_dns(
            &udp6_dns(resolver6, client6, 53, 40_003, &answer),
            now + Duration::from_millis(20),
            None,
        );
        assert_eq!(
            table.dns_name_for_syn(client4, Some(mac), first, now + Duration::from_secs(1)),
            b"rotate.example.test"
        );
        assert_eq!(
            table.dns_name_for_syn(client4, Some(mac), second, now + Duration::from_secs(1)),
            b"rotate.example.test"
        );

        let replacement = dns_payload(0x2204, true, "rotate.example.test", 1, &[(second, 30)]);
        table.observe_dns(
            &udp6_dns(resolver6, client6, 53, 40_004, &replacement),
            now + Duration::from_secs(2),
            None,
        );
        assert!(
            table
                .dns_name_for_syn(client4, Some(mac), first, now + Duration::from_secs(3))
                .is_empty()
        );
        assert_eq!(
            table.dns_name_for_syn(client4, Some(mac), second, now + Duration::from_secs(3)),
            b"rotate.example.test"
        );
        let withdrawn = dns_payload(0x2204, true, "rotate.example.test", 1, &[(second, 0)]);
        table.observe_dns(
            &udp6_dns(resolver6, client6, 53, 40_004, &withdrawn),
            now + Duration::from_secs(4),
            None,
        );
        assert!(
            table
                .dns_name_for_syn(client4, Some(mac), second, now + Duration::from_secs(5))
                .is_empty()
        );

        let shared = IpAddr::V4([198, 51, 100, 30].into());
        for (id, name) in [(0x2205, "one.example.test"), (0x2206, "two.example.test")] {
            let query = dns_payload(id, false, name, 1, &[]);
            table.observe_dns(
                &udp6_dns(client6, resolver6, 40_005, 53, &query),
                now + Duration::from_secs(10),
                Some(mac),
            );
            let answer = dns_payload(id, true, name, 1, &[(shared, 60)]);
            table.observe_dns(
                &udp6_dns(resolver6, client6, 53, 40_005, &answer),
                now + Duration::from_secs(10) + Duration::from_millis(20),
                None,
            );
        }
        assert!(
            table
                .dns_name_for_syn(client4, Some(mac), shared, now + Duration::from_secs(11))
                .is_empty()
        );
    }
    #[test]
    fn cname_and_address_ttl_expire_separately_and_new_ip_replaces_old() {
        let mut table = EarlyTcpTable::new();
        let now = Instant::now();
        let client = IpAddr::V4([192, 0, 2, 10].into());
        let alias = "edge.cdn.example";
        let old_ip = IpAddr::V4([198, 51, 100, 40].into());
        let new_ip = IpAddr::V4([198, 51, 100, 41].into());
        let original = "service.example.test";
        let answer = dns_payload_cname(0x2401, original, alias, old_ip, 30, 120);
        table.observe_dns(
            &udp4_dns([192, 0, 2, 53], [192, 0, 2, 10], 53, 40_001, &answer),
            now,
            None,
        );
        let entry = table
            .dns_names
            .iter()
            .find(|entry| entry.name == original.as_bytes())
            .expect("запись исходного имени");
        assert_eq!(entry.expires, now + Duration::from_secs(120));
        assert_eq!(entry.cname_expires, Some(now + Duration::from_secs(30)));
        assert_eq!(
            table.dns_name(client, old_ip, now + Duration::from_secs(10)),
            original.as_bytes()
        );
        // CNAME истёк раньше адреса: исходное имя больше не привязывается,
        // даже если A-запись формально ещё жива.
        assert!(
            table
                .dns_name(client, old_ip, now + Duration::from_secs(31))
                .is_empty()
        );
        // Тот же адрес с новым прямым ответом оживает по новому TTL.
        let direct = dns_payload(0x2402, true, original, 1, &[(old_ip, 60)]);
        table.observe_dns(
            &udp4_dns([192, 0, 2, 53], [192, 0, 2, 10], 53, 40_002, &direct),
            now + Duration::from_secs(40),
            None,
        );
        assert_eq!(
            table.dns_name(client, old_ip, now + Duration::from_secs(41)),
            original.as_bytes()
        );
        // Новый IP в цепочке CNAME для исходного имени заменяет старый адрес.
        let rotated = dns_payload_cname(0x2403, original, alias, new_ip, 30, 120);
        table.observe_dns(
            &udp4_dns([192, 0, 2, 53], [192, 0, 2, 10], 53, 40_003, &rotated),
            now + Duration::from_secs(50),
            None,
        );
        assert_eq!(
            table.dns_name(client, new_ip, now + Duration::from_secs(51)),
            original.as_bytes()
        );
        assert!(
            table
                .dns_name(client, old_ip, now + Duration::from_secs(51))
                .is_empty()
        );
        // Битый CNAME-ответ отклоняется и не подменяет отображение.
        let mut broken = dns_payload_cname(0x2404, original, alias, old_ip, 30, 120);
        let tail = broken.len() - 4;
        broken[6..8].copy_from_slice(&1_u16.to_be_bytes());
        broken.truncate(tail + 4);
        // Ответ с одним CNAME без адреса не даёт нового IP и убирает старый.
        table.observe_dns(
            &udp4_dns([192, 0, 2, 53], [192, 0, 2, 10], 53, 40_004, &broken),
            now + Duration::from_secs(60),
            None,
        );
        assert!(
            table
                .dns_name(client, new_ip, now + Duration::from_secs(61))
                .is_empty()
        );
    }
}
