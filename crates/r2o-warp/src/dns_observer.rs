use r2o_core::dns::{observed_address_question, parse_address_reply_with_ttl};
use r2o_core::packet::PacketView;
use std::collections::VecDeque;
use std::ffi::CStr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

const DNS_PORT: u16 = 53;
const MAX_CAPTURE_BYTES: usize = 4096 + 60 + 8;
const MAX_DRAIN_PACKETS: usize = 64;
const MAX_QUESTIONS: usize = 192;
const QUESTION_LIFETIME: Duration = Duration::from_secs(8);
const RECEIVE_BUFFER: libc::c_int = 16 * 1024;

pub(crate) struct Observer {
    socket: OwnedFd,
    lan: Vec<(i32, IpAddr)>,
    observation: Observation,
}

#[derive(Default)]
struct Observation {
    patterns: Vec<String>,
    pending: VecDeque<Pending>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct QueryKey {
    interface: i32,
    client: SocketAddr,
    resolver: IpAddr,
    id: u16,
}

struct Pending {
    key: QueryKey,
    expires_at: Instant,
    name: String,
    question: Box<[u8]>,
}

struct Frame<'a> {
    source: SocketAddr,
    destination: SocketAddr,
    wire: &'a [u8],
}

impl Observer {
    pub fn open(lan: &[String], patterns: &[String]) -> io::Result<Self> {
        let lan = interface_addresses(lan)?;
        let mut interfaces: Vec<_> = lan.iter().map(|(index, _)| *index).collect();
        interfaces.sort_unstable();
        interfaces.dedup();
        let socket = open_socket(&interfaces)?;
        let mut observer = Self {
            socket,
            lan,
            observation: Observation::default(),
        };
        observer.set_patterns(patterns);
        Ok(observer)
    }

    pub fn set_patterns(&mut self, patterns: &[String]) {
        self.observation.patterns.clear();
        self.observation.patterns.extend_from_slice(patterns);
        self.observation.patterns.sort_unstable();
        self.observation.patterns.dedup();
        self.observation.pending.clear();
        if self.observation.patterns.is_empty() {
            self.observation.patterns.shrink_to(0);
        }
        if self.observation.pending.is_empty() {
            self.observation.pending.shrink_to(0);
        }
    }

    pub fn drain(&mut self, mut emit: impl FnMut(&str, IpAddr, Duration)) -> io::Result<()> {
        let mut buffer = [0; MAX_CAPTURE_BYTES];
        for _ in 0..MAX_DRAIN_PACKETS {
            // SAFETY: буфер и адрес действительны на всё время recvfrom.
            let (len, metadata) = unsafe {
                let mut metadata: libc::sockaddr_ll = std::mem::zeroed();
                let mut addr_len = size_of::<libc::sockaddr_ll>() as libc::socklen_t;
                let len = libc::recvfrom(
                    self.socket.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    libc::MSG_TRUNC,
                    std::ptr::from_mut(&mut metadata).cast(),
                    &mut addr_len,
                );
                (len, metadata)
            };
            if len < 0 {
                let error = io::Error::last_os_error();
                match error.kind() {
                    io::ErrorKind::WouldBlock => return Ok(()),
                    io::ErrorKind::Interrupted => continue,
                    _ => return Err(error),
                }
            }
            if let Some(packet) = buffer.get(..len as usize) {
                self.observation.observe(
                    &self.lan,
                    metadata.sll_ifindex,
                    metadata.sll_pkttype,
                    packet,
                    Instant::now(),
                    &mut emit,
                );
            }
        }
        Ok(())
    }
}

impl AsRawFd for Observer {
    fn as_raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }
}

impl Observation {
    fn matches(&self, name: &str) -> bool {
        self.patterns
            .binary_search_by(|pattern| pattern.as_str().cmp(name))
            .is_ok()
            || self.patterns.iter().any(|pattern| {
                pattern.strip_prefix("*.").is_some_and(|suffix| {
                    name.strip_suffix(suffix)
                        .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1)
                })
            })
    }

    fn observe(
        &mut self,
        lan: &[(i32, IpAddr)],
        interface: i32,
        direction: u8,
        packet: &[u8],
        now: Instant,
        emit: &mut impl FnMut(&str, IpAddr, Duration),
    ) {
        while self
            .pending
            .front()
            .is_some_and(|pending| pending.expires_at <= now)
        {
            self.pending.pop_front();
        }
        let Some(frame) = Frame::parse(packet) else {
            return;
        };
        let (client, resolver) = match direction {
            libc::PACKET_HOST if frame.destination.port() == DNS_PORT => {
                (frame.source, frame.destination.ip())
            }
            libc::PACKET_OUTGOING if frame.source.port() == DNS_PORT => {
                (frame.destination, frame.source.ip())
            }
            _ => return,
        };
        if !lan.contains(&(interface, resolver))
            || client.port() == 0
            || client.ip().is_unspecified()
            || client.ip().is_multicast()
        {
            return;
        }
        let id = u16::from_be_bytes([frame.wire[0], frame.wire[1]]);
        let key = QueryKey {
            interface,
            resolver,
            client,
            id,
        };
        if direction == libc::PACKET_HOST {
            let Some((name, question)) = observed_address_question(frame.wire) else {
                return;
            };
            if !self.matches(&name) {
                return;
            }
            if let Some(pos) = self
                .pending
                .iter()
                .position(|pending| pending.key == key && pending.question[12..] == question[12..])
            {
                self.pending.remove(pos);
            } else if self.pending.len() == MAX_QUESTIONS {
                self.pending.pop_front();
            }
            self.pending.push_back(Pending {
                key,
                expires_at: now + QUESTION_LIFETIME,
                name,
                question: question.into(),
            });
            return;
        }

        let Some(index) = self.pending.iter().position(|pending| {
            pending.key == key
                && frame.wire.get(12..pending.question.len()) == Some(&pending.question[12..])
        }) else {
            return;
        };
        let pending = &self.pending[index];
        let Ok(addresses) =
            parse_address_reply_with_ttl(frame.wire, &pending.question, &pending.name)
        else {
            return;
        };
        for (ip, ttl) in addresses {
            // Нулевые TTL и ответы-заглушки DNS-политики пропускаем.
            if ttl != 0 && !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() {
                emit(&pending.name, ip, Duration::from_secs(u64::from(ttl)));
            }
        }
        self.pending.remove(index);
    }
}

impl<'a> Frame<'a> {
    fn parse(packet: &'a [u8]) -> Option<Self> {
        let view = PacketView::parse(packet)?;
        if view.fragment & 0x3fff != 0 {
            return None;
        }
        let wire = packet.get(view.udp_payload_range(packet)?)?;
        if !(12..=4096).contains(&wire.len()) {
            return None;
        }
        let ports = packet.get(view.l4_offset..view.l4_offset + 4)?;
        Some(Self {
            source: SocketAddr::new(view.src.into(), u16::from_be_bytes([ports[0], ports[1]])),
            destination: SocketAddr::new(view.dst.into(), u16::from_be_bytes([ports[2], ports[3]])),
            wire,
        })
    }
}

fn interface_addresses(names: &[String]) -> io::Result<Vec<(i32, IpAddr)>> {
    struct IfAddrs(*mut libc::ifaddrs);
    impl Drop for IfAddrs {
        fn drop(&mut self) {
            // SAFETY: список принадлежит этому объекту до вызова freeifaddrs.
            unsafe { libc::freeifaddrs(self.0) };
        }
    }

    let mut list = std::ptr::null_mut();
    // SAFETY: ядро возвращает указатель на список, которым затем владеет IfAddrs.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let list = IfAddrs(list);
    let mut current = list.0;
    let mut result = Vec::new();
    // SAFETY: узлы, имена и адреса принадлежат живому списку IfAddrs. Семейство
    // определяет тип sockaddr; пустые адреса и невыбранные интерфейсы пропускаем.
    unsafe {
        while let Some(item) = current.as_ref() {
            current = item.ifa_next;
            if item.ifa_addr.is_null()
                || item.ifa_name.is_null()
                || !names
                    .iter()
                    .any(|name| name.as_bytes() == CStr::from_ptr(item.ifa_name).to_bytes())
            {
                continue;
            }
            let ip = match i32::from((*item.ifa_addr).sa_family) {
                libc::AF_INET => {
                    let addr = &*item.ifa_addr.cast::<libc::sockaddr_in>();
                    IpAddr::V4(Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()))
                }
                libc::AF_INET6 => {
                    let addr = &*item.ifa_addr.cast::<libc::sockaddr_in6>();
                    IpAddr::V6(Ipv6Addr::from(addr.sin6_addr.s6_addr))
                }
                _ => continue,
            };
            let index = libc::if_nametoindex(item.ifa_name) as i32;
            if index > 0 && !ip.is_unspecified() {
                result.push((index, ip));
            }
        }
    }
    result.sort_unstable();
    result.dedup();
    if result.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "у выбранных LAN-интерфейсов нет адресов DNS-прокси",
        ));
    }
    Ok(result)
}

fn open_socket(interfaces: &[i32]) -> io::Result<OwnedFd> {
    // SAFETY: протокол 0 откладывает приём до установки фильтра и bind.
    let fd = checked(unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    })?;
    // SAFETY: новый дескриптор переходит к единственному владельцу.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut filter = capture_filter(interfaces);
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: ядро копирует фильтр, параметры и адрес во время вызовов.
    unsafe {
        checked(libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            std::ptr::from_ref(&program).cast(),
            size_of::<libc::sock_fprog>() as _,
        ))?;
        checked(libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            std::ptr::from_ref(&RECEIVE_BUFFER).cast(),
            size_of::<libc::c_int>() as _,
        ))?;
        let mut address: libc::sockaddr_ll = std::mem::zeroed();
        address.sll_family = libc::AF_PACKET as _;
        address.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        address.sll_ifindex = if interfaces.len() == 1 {
            interfaces[0]
        } else {
            0
        };
        checked(libc::bind(
            fd,
            std::ptr::from_ref(&address).cast(),
            size_of::<libc::sockaddr_ll>() as _,
        ))?;
    }
    Ok(socket)
}

fn checked(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

fn capture_filter(interfaces: &[i32]) -> Vec<libc::sock_filter> {
    use libc::*;

    fn insn(code: u32, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
        libc::sock_filter {
            code: code as u16,
            jt,
            jf,
            k,
        }
    }

    let eq = BPF_JMP | BPF_JEQ | BPF_K;
    let reject = insn(BPF_RET | BPF_K, 0, 0, 0);
    let accept = insn(BPF_RET | BPF_K, MAX_CAPTURE_BYTES as u32, 0, 0);
    let mut filter = Vec::new();
    if interfaces.len() > 1 {
        filter.push(insn(
            BPF_LD | BPF_W | BPF_ABS,
            (SKF_AD_OFF + SKF_AD_IFINDEX) as u32,
            0,
            0,
        ));
        for (position, interface) in interfaces.iter().enumerate() {
            filter.push(insn(
                eq,
                *interface as u32,
                (interfaces.len() - position) as u8,
                0,
            ));
        }
        filter.push(reject);
    }
    filter.push(insn(
        BPF_LD | BPF_B | BPF_ABS,
        (SKF_AD_OFF + SKF_AD_PKTTYPE) as u32,
        0,
        0,
    ));
    filter.push(insn(eq, u32::from(PACKET_HOST), 2, 0));
    filter.push(insn(eq, u32::from(PACKET_OUTGOING), 1, 0));
    filter.push(reject);
    filter.push(insn(BPF_LD | BPF_B | BPF_ABS, 0, 0, 0));
    filter.push(insn(BPF_ALU | BPF_AND | BPF_K, 0xf0, 0, 0));
    for (version, offset) in [(4_u32, 9), (6_u32, 6)] {
        let guard = filter.len();
        filter.push(insn(eq, version << 4, 0, 0));
        filter.push(insn(BPF_LD | BPF_B | BPF_ABS, offset, 0, 0));
        filter.push(insn(eq, IPPROTO_UDP as u32, 1, 0));
        filter.push(reject);
        let (port, mode) = if version == 4 {
            filter.push(insn(BPF_LD | BPF_H | BPF_ABS, 6, 0, 0));
            filter.push(insn(BPF_JMP | BPF_JSET | BPF_K, 0x3fff, 0, 1));
            filter.push(reject);
            filter.push(insn(BPF_LDX | BPF_B | BPF_MSH, 0, 0, 0));
            (0, BPF_IND)
        } else {
            (40, BPF_ABS)
        };
        filter.push(insn(BPF_LD | BPF_H | mode, port, 0, 0));
        filter.push(insn(eq, u32::from(DNS_PORT), 3, 0));
        filter.push(insn(BPF_LD | BPF_H | mode, port + 2, 0, 0));
        filter.push(insn(eq, u32::from(DNS_PORT), 1, 0));
        filter.push(reject);
        filter.push(accept);
        filter[guard].jf = (filter.len() - guard - 1) as u8;
    }
    filter.push(reject);
    filter
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2o_core::dns::build_a_query;
    use std::net::UdpSocket;

    fn response(question: &[u8]) -> Vec<u8> {
        let mut answer = question.to_vec();
        answer[2..4].copy_from_slice(&[0x81, 0x80]);
        answer[6..8].copy_from_slice(&2_u16.to_be_bytes());
        answer.extend_from_slice(&[0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 12, 0, 5]);
        let alias = answer.len() as u16;
        answer.extend_from_slice(&[2, b's', b'1', 0xc0, 0x11]);
        answer.extend_from_slice(&(0xc000 | alias).to_be_bytes());
        answer.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 80, 0, 4, 198, 51, 100, 8]);
        answer
    }

    fn ipv4_datagram(
        src: [u8; 4],
        dst: [u8; 4],
        source_port: u16,
        dst_port: u16,
        dns: &[u8],
    ) -> Vec<u8> {
        let mut packet = vec![0; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&((28 + dns.len()) as u16).to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&src);
        packet[16..20].copy_from_slice(&dst);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&dst_port.to_be_bytes());
        packet[24..26].copy_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
        packet.extend_from_slice(dns);
        packet
    }

    #[test]
    fn принимает_только_связанный_ответ_с_точным_ttl() {
        let now = Instant::now();
        let resolver = [192, 0, 2, 1];
        let client = [192, 0, 2, 2];
        let lan = [(5, IpAddr::from(resolver))];
        let host = "game.example.test";
        let question = build_a_query(0xbb77, host).unwrap();
        let mut edns_question = question.clone();
        edns_question[10..12].copy_from_slice(&1_u16.to_be_bytes());
        edns_question.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
        let query = ipv4_datagram(client, resolver, 48231, DNS_PORT, &edns_question);
        let answer = response(&question);
        let reply = ipv4_datagram(resolver, client, DNS_PORT, 48231, &answer);
        let wrong_client = ipv4_datagram(resolver, [192, 0, 2, 3], DNS_PORT, 48231, &answer);
        let other_resolver = ipv4_datagram([192, 0, 2, 9], client, DNS_PORT, 48231, &answer);
        let mut truncated = answer.clone();
        truncated[2] |= 0x02;
        let truncated = ipv4_datagram(resolver, client, DNS_PORT, 48231, &truncated);
        let mut observer = Observation {
            patterns: vec!["*.example.test".into()],
            ..Observation::default()
        };
        assert!(!observer.matches("example.test"));
        assert!(!observer.matches("game.notexample.test"));
        assert!(observer.matches("foo.game.example.test"));
        {
            let mut reject = |_: &str, _: IpAddr, _: Duration| panic!("неподтверждённый DNS-ответ");
            observer.observe(&lan, 5, libc::PACKET_OUTGOING, &reply, now, &mut reject);
            observer.observe(&lan, 5, libc::PACKET_HOST, &query, now, &mut reject);
            for (index, direction, wire) in [
                (6, libc::PACKET_OUTGOING, reply.as_slice()),
                (5, libc::PACKET_HOST, reply.as_slice()),
                (5, libc::PACKET_OUTGOING, wrong_client.as_slice()),
                (5, libc::PACKET_OUTGOING, other_resolver.as_slice()),
                (5, libc::PACKET_OUTGOING, truncated.as_slice()),
            ] {
                observer.observe(&lan, index, direction, wire, now, &mut reject);
            }
        }
        let mut seen = Vec::new();
        let mut emit = |name: &str, ip, ttl| seen.push((name.to_string(), ip, ttl));
        observer.observe(&lan, 5, libc::PACKET_OUTGOING, &reply, now, &mut emit);
        observer.observe(&lan, 5, libc::PACKET_OUTGOING, &reply, now, &mut emit);
        observer.observe(&lan, 5, libc::PACKET_HOST, &query, now, &mut emit);
        observer.observe(
            &lan,
            5,
            libc::PACKET_OUTGOING,
            &reply,
            now + QUESTION_LIFETIME,
            &mut emit,
        );
        assert_eq!(
            seen,
            [(
                host.into(),
                IpAddr::from([198, 51, 100, 8]),
                Duration::from_secs(12)
            )]
        );
    }

    #[test]
    #[ignore = "требуются CAP_NET_RAW и свободный порт 53 в отдельной VM"]
    fn linux_видны_dns_вопрос_и_ответ_в_loopback() {
        let resolver = UdpSocket::bind("127.0.0.1:53").unwrap();
        resolver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let host = "game.example.test";
        let mut observer = Observer::open(&["lo".into()], &["*.example.test".into()]).unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        let query = build_a_query(0xba7c, host).unwrap();
        client
            .send_to(&query, resolver.local_addr().unwrap())
            .unwrap();
        let mut buffer = [0; 512];
        let (size, peer) = resolver.recv_from(&mut buffer).unwrap();
        assert_eq!(size, query.len());
        resolver.send_to(&response(&buffer[..size]), peer).unwrap();
        let mut replies = Vec::new();
        observer
            .drain(|name, ip, ttl| replies.push((name.to_string(), ip, ttl)))
            .unwrap();
        assert_eq!(
            replies,
            [(
                host.into(),
                IpAddr::from([198, 51, 100, 8]),
                Duration::from_secs(12)
            )]
        );
    }
}
