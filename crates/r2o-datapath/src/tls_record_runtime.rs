use crate::conntrack::{R2oConntrackClient, R2oConntrackTuple, tuple_from_packet};
use crate::netlink::{MessageIter, QueuePacket, R2O_NF_INET_PRE_ROUTING, REPLACEMENT_MAX};
use crate::nfqueue::QueueSocket;
use crate::tls_record::RecordSequence;
use r2o_core::control::AppliedEvent;
use r2o_core::packet::PacketView;
use r2o_core::plan::TlsRecordSplit;
use r2o_core::tls::{ClientHelloRecordSplit, complete_sni, parse};
use std::collections::HashMap;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const CAPACITY: usize = 128;
const RETIRE_AFTER: Duration = Duration::from_secs(120);
const DROP: u32 = 0;
const ACCEPT: u32 = 1;

pub struct RecordBackend {
    parameters: Option<(u16, u16, i32)>,
    owner: Option<Box<RecordFlows>>,
}

impl RecordBackend {
    pub fn new(queue: u16, family: u16, receive_buffer: i32, apply: bool) -> Self {
        // Основная очередь уже занята этим процессом. Убираем правила после аварийной остановки.
        let table = table_name(queue);
        if let Err(error) = nft(&format!(
            "add table inet {table}\ndelete table inet {table}\n"
        )) && error.kind() != io::ErrorKind::NotFound
        {
            eprintln!("r2o-datapath: не очищена таблица записей TLS при запуске: {error}");
        }
        Self {
            parameters: apply.then_some((queue, family, receive_buffer)),
            owner: None,
        }
    }

    pub fn available(&self) -> bool {
        self.owner.is_some() || self.parameters.is_some()
    }

    pub fn fd(&self) -> Option<RawFd> {
        self.owner.as_ref().map(|owner| owner.fd())
    }

    pub fn active(&mut self) -> Option<&mut RecordFlows> {
        self.owner.as_deref_mut()
    }

    pub fn open(&mut self) -> Option<&mut RecordFlows> {
        if let Some((queue, family, receive_buffer)) = self.parameters.take() {
            match RecordFlows::open(queue, family, receive_buffer) {
                Ok(owner) => self.owner = Some(Box::new(owner)),
                Err(error) => {
                    eprintln!("r2o-datapath: обработка границ записей TLS недоступна: {error}")
                }
            }
        }
        self.active()
    }
}

struct Flow {
    original: R2oConntrackTuple,
    conntrack_id: Option<u32>,
    client_syn: u32,
    retiring: bool,
    sequence: RecordSequence,
    packet_limit: usize,
    event: Option<AppliedEvent>,
    first_header_forwarded: u8,
    second_header_forwarded: bool,
    idle_since: Instant,
}

pub struct RecordFlows {
    queue: QueueSocket,
    packet_type: u16,
    table: String,
    input: Vec<u8>,
    replacement: Vec<u8>,
    conntrack: R2oConntrackClient,
    flows: HashMap<R2oConntrackTuple, Flow>,
    originals: HashMap<R2oConntrackTuple, R2oConntrackTuple>,
    next_sweep: Instant,
}

impl RecordFlows {
    pub fn open(primary_queue: u16, family: u16, receive_buffer: i32) -> io::Result<Self> {
        let queue_number = primary_queue ^ 0x8000;
        let queue = QueueSocket::open(queue_number, family, 65_535, 1024, false, receive_buffer)?;
        let conntrack = R2oConntrackClient::open_unprobed()
            .ok_or_else(|| io::Error::other("conntrack недоступен"))?;
        let table = table_name(primary_queue);
        let (address_field, address_kind) = if family == libc::AF_INET6 as u16 {
            ("ip6", "ipv6_addr")
        } else {
            ("ip", "ipv4_addr")
        };
        // Входящий ACK возвращается в исходную нумерацию перед conntrack.
        // Исходящий пакет получает новую нумерацию после conntrack и SNAT.
        nft(&format!(
            "add table inet {table}\ndelete table inet {table}\nadd table inet {table}\n\
             add set inet {table} flows {{ type {address_kind} . inet_service . {address_kind} . inet_service; size {CAPACITY}; }}\n\
             add chain inet {table} reply {{ type filter hook prerouting priority -210; policy accept; }}\n\
             add chain inet {table} outgoing {{ type filter hook postrouting priority 110; policy accept; }}\n\
             add rule inet {table} reply {address_field} saddr . tcp sport . {address_field} daddr . tcp dport @flows tcp flags & syn == 0 queue num {queue_number}\n\
             add rule inet {table} outgoing {address_field} daddr . tcp dport . {address_field} saddr . tcp sport @flows tcp flags & syn == 0 queue num {queue_number}\n",
        ))?;
        Ok(Self {
            queue,
            packet_type: crate::netlink::message_type(crate::netlink::NFQNL_MSG_PACKET),
            table,
            input: vec![0; 128 * 1024],
            replacement: Vec::with_capacity(REPLACEMENT_MAX),
            conntrack,
            flows: HashMap::new(),
            originals: HashMap::new(),
            next_sweep: Instant::now() + Duration::from_secs(1),
        })
    }

    pub fn fd(&self) -> RawFd {
        self.queue.as_raw_fd()
    }

    pub fn contains_original(&mut self, packet: &[u8]) -> bool {
        if self.originals.is_empty() {
            return false;
        }
        let Some(original) = tuple_from_packet(packet).filter(|tuple| tuple.protocol == 6) else {
            return false;
        };
        let Some(&wire) = self.originals.get(&original) else {
            return false;
        };
        let new_syn = PacketView::parse(packet)
            .and_then(|view| view.tcp_segment(packet))
            .filter(|tcp| tcp.flags & 0x17 == 0x02);
        if let Some(syn) = new_syn
            && let Some(flow) = self.flows.get_mut(&wire)
            && syn.sequence != flow.client_syn
        {
            flow.retiring = true;
            self.remove(wire);
            return false;
        }
        true
    }

    pub fn start<'a>(
        &mut self,
        plan: &TlsRecordSplit,
        packet: &[u8],
        originals: impl IntoIterator<Item = &'a [u8]>,
        sequence_start: u32,
        packet_limit: usize,
        event: AppliedEvent,
        now: Instant,
    ) -> bool {
        let Some(view) = PacketView::parse(packet) else {
            return false;
        };
        let Some(tcp) = view.tcp_segment(packet) else {
            return false;
        };
        let hello = &packet[tcp.payload];
        let Some(layout) = ClientHelloRecordSplit::near_end(hello, plan.tail)
            .or_else(|| ClientHelloRecordSplit::at_prefix(hello))
        else {
            return refused("записи TLS: нет подходящей полной записи ClientHello");
        };
        let original = tuple_from_packet(packet).expect("пакет TCP уже разобран");
        let sni = complete_sni(&hello[..layout.end.min(hello.len())])
            .or_else(|| parse(hello).sni_range)
            .filter(|range| range.end <= hello.len());
        if tcp.sequence != sequence_start
            || tcp.flags & 0x17 != 0x10
            || SocketAddr::new(view.dst.as_ip_addr(), tcp.destination_port) != plan.endpoint
            || !sni.is_some_and(|range| hello[range].eq_ignore_ascii_case(plan.host.as_bytes()))
            || self.originals.contains_key(&original)
            || self.flows.len() >= CAPACITY
        {
            return refused("записи TLS: неподходящий поток или исчерпана ёмкость");
        }
        let Some((wire, window_scale, conntrack_id)) = self
            .conntrack
            .query_entry(&original)
            .ok()
            .flatten()
            .and_then(|entry| Some((entry.reply?, entry.reply_window_scale?, entry.id)))
            .filter(|(wire, _, _)| wire.protocol == 6 && wire.family == original.family)
        else {
            return refused("записи TLS: нет двустороннего кортежа и окна conntrack");
        };
        if self.flows.contains_key(&wire) {
            return false;
        }
        let sequence = RecordSequence::new(sequence_start, layout, window_scale);
        let packet_limit = packet_limit.min(REPLACEMENT_MAX);
        let mut seen = false;
        let fits = originals.into_iter().all(|packet| {
            let headers = sequence.forwarded_headers(packet);
            seen |= headers.1;
            let translated = sequence
                .rewrite(packet, false, &mut self.replacement)
                .is_some();
            translated
                && self.replacement.len() <= REPLACEMENT_MAX
                && (!headers.1 || self.replacement.len() <= packet_limit)
        });
        if !fits || !seen {
            return refused("записи TLS: удержанные сегменты не помещаются в предел маршрута");
        }
        if let Err(error) = self.change_set("add", wire) {
            eprintln!("r2o-datapath: не установлен маршрут обработки записей TLS: {error}");
            return false;
        }
        self.originals.insert(original, wire);
        self.flows.insert(
            wire,
            Flow {
                original,
                conntrack_id,
                client_syn: sequence_start.wrapping_sub(1),
                retiring: false,
                sequence,
                packet_limit,
                event: Some(event),
                first_header_forwarded: 0,
                second_header_forwarded: false,
                idle_since: now,
            },
        );
        true
    }

    pub fn receive(&mut self, now: Instant) -> Vec<AppliedEvent> {
        let mut events = Vec::new();
        let length = match self.queue.receive_timeout(&mut self.input, 0) {
            Ok(Some(length)) => length,
            Ok(None) => return events,
            Err(error) => {
                eprintln!("r2o-datapath: ошибка очереди записей TLS: {error:?}");
                return events;
            }
        };
        for message in MessageIter::new(&self.input[..length]) {
            if message.kind != self.packet_type {
                continue;
            }
            let Some(packet) = QueuePacket::parse(&message) else {
                continue;
            };
            let Some(id) = packet.id else { continue };
            let reply = packet.hook == Some(R2O_NF_INET_PRE_ROUTING);
            let flow_packet = packet
                .payload
                .filter(|_| !packet.truncated)
                .and_then(|bytes| {
                    let wire = tuple_from_packet(bytes)?;
                    let wire = if reply { wire } else { reverse(wire) };
                    let flow = self.flows.get_mut(&wire)?;
                    (!flow.retiring).then_some((flow, bytes))
                });
            let Some((flow, bytes)) = flow_packet else {
                let _ = self.queue.send_verdict(id, DROP);
                continue;
            };
            if flow
                .sequence
                .rewrite(bytes, reply, &mut self.replacement)
                .is_none()
                || self.replacement.len() > REPLACEMENT_MAX
                || (!reply
                    && self.replacement.len() > bytes.len()
                    && self.replacement.len() > flow.packet_limit)
            {
                let _ = self.queue.send_verdict(id, DROP);
                continue;
            }
            let sent = if bytes == self.replacement {
                self.queue.send_verdict(id, ACCEPT)
            } else {
                self.queue.send_replacement(id, &self.replacement)
            };
            if let Err(error) = sent {
                eprintln!("r2o-datapath: не передан пакет с переводом записей TLS: {error}");
                let _ = self.queue.send_verdict(id, DROP);
                continue;
            }
            flow.sequence.note_forwarded(bytes, reply);
            if !reply && flow.event.is_some() {
                let (first_header, second_header) = flow.sequence.forwarded_headers(bytes);
                flow.first_header_forwarded |= first_header;
                flow.second_header_forwarded |= second_header;
                if flow.first_header_forwarded == 3 && flow.second_header_forwarded {
                    events.extend(flow.event.take());
                }
            }
            flow.idle_since = now;
        }
        events
    }

    pub fn sweep(&mut self, now: Instant) {
        if now < self.next_sweep {
            return;
        }
        self.next_sweep = now + Duration::from_secs(1);
        let wire = self
            .flows
            .iter()
            .filter(|(_, flow)| {
                flow.retiring || now.saturating_duration_since(flow.idle_since) >= RETIRE_AFTER
            })
            .min_by_key(|(_, flow)| flow.idle_since)
            .map(|(wire, _)| *wire);
        if let Some(wire) = wire
            && let Some(flow) = self.flows.get_mut(&wire)
        {
            flow.idle_since = now;
            let obsolete = flow.retiring
                || match self.conntrack.query_entry(&flow.original) {
                    Ok(None) => true,
                    Ok(Some(entry)) => {
                        entry.reply.is_some_and(|reply| reply != wire)
                            || flow
                                .conntrack_id
                                .zip(entry.id)
                                .is_some_and(|(old, current)| old != current)
                    }
                    Err(_) => false,
                };
            if obsolete {
                self.remove(wire);
            }
        }
    }

    fn remove(&mut self, wire: R2oConntrackTuple) {
        if self.change_set("delete", wire).is_ok()
            && let Some(flow) = self.flows.remove(&wire)
        {
            self.originals.remove(&flow.original);
        }
    }

    fn change_set(&self, operation: &str, wire: R2oConntrackTuple) -> io::Result<()> {
        let address = |bytes: [u8; 16]| {
            if wire.family == 4 {
                IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[..4]).unwrap()))
            } else {
                IpAddr::V6(Ipv6Addr::from(bytes))
            }
        };
        let server = address(wire.source);
        let client = address(wire.destination);
        nft(&format!(
            "{operation} element inet {} flows {{ {server} . {} . {client} . {} }}\n",
            self.table, wire.source_port, wire.destination_port
        ))
    }
}

impl Drop for RecordFlows {
    fn drop(&mut self) {
        if let Err(error) = nft(&format!("delete table inet {}\n", self.table)) {
            eprintln!("r2o-datapath: не удалена таблица обработки записей TLS: {error}");
        }
    }
}

fn table_name(queue: u16) -> String {
    format!("r2o_tls_{queue}")
}

fn reverse(tuple: R2oConntrackTuple) -> R2oConntrackTuple {
    R2oConntrackTuple {
        source: tuple.destination,
        destination: tuple.source,
        source_port: tuple.destination_port,
        destination_port: tuple.source_port,
        ..tuple
    }
}

fn nft(commands: &str) -> io::Result<()> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let write = child
        .stdin
        .take()
        .expect("канал ввода nft")
        .write_all(commands.as_bytes());
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ));
    }
    write
}

fn refused(reason: &'static str) -> bool {
    crate::reason_stats::record_reason(reason);
    false
}
