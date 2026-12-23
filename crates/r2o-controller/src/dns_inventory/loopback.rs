use super::{Instance, same_upstream};
use r2o_core::bitmap::Bitmap;
use r2o_core::dns_config::{DNS_SERVICE_MAX, DnsService};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const CAPTURE_BYTES: usize = 160;
const MAX_PACKETS_PER_SAMPLE: usize = 64;

#[derive(Default)]
pub(super) struct Observation {
    socket: Option<OwnedFd>,
    listeners: Vec<(SocketAddr, ListenerScope)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ListenerScope {
    Profile(usize),
    Shared(Vec<usize>),
}

impl Observation {
    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }

    pub(super) fn sample(
        &mut self,
        services: &[DnsService],
        instances: &[Instance],
        same_inventory: bool,
        observed: &mut Bitmap<1>,
        shared_observed: &mut Bitmap<1>,
    ) -> bool {
        if !same_inventory || self.socket.is_none() {
            self.clear();
            self.listeners = profile_listeners(services, instances);
            if self.listeners.is_empty() {
                return false;
            }
            self.socket = open(&self.listeners).ok();
        }
        let Some(socket) = &self.socket else {
            return false;
        };
        let mut bytes = [0; CAPTURE_BYTES];
        for _ in 0..MAX_PACKETS_PER_SAMPLE {
            // Сокет неблокирующий, а размер записи ограничен фильтром ядра.
            let len = unsafe {
                libc::recv(
                    socket.as_raw_fd(),
                    bytes.as_mut_ptr().cast(),
                    bytes.len(),
                    0,
                )
            };
            if len < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock {
                    break;
                }
                self.clear();
                return false;
            }
            if let Some(listener) = dns_query_listener(&bytes[..len as usize])
                && let Ok(index) = self.listeners.binary_search_by_key(&listener, |row| row.0)
            {
                match &self.listeners[index].1 {
                    ListenerScope::Profile(profile) => {
                        observed.insert(*profile);
                    }
                    ListenerScope::Shared(profiles) => {
                        for &profile in profiles {
                            shared_observed.insert(profile);
                        }
                    }
                }
            }
        }
        true
    }
}

fn profile_listeners(
    services: &[DnsService],
    instances: &[Instance],
) -> Vec<(SocketAddr, ListenerScope)> {
    let mut listeners = Vec::new();
    for (instance_index, instance) in instances.iter().enumerate() {
        if instance.listeners.is_empty() {
            continue;
        }
        let profiles: Vec<_> = services
            .iter()
            .enumerate()
            .filter_map(|(index, service)| instance.matches(service).then_some(index))
            .collect();
        let scope = match profiles.as_slice() {
            [] => continue,
            [profile]
                if instance
                    .upstreams
                    .iter()
                    .all(|upstream| same_upstream(&services[*profile], upstream)) =>
            {
                ListenerScope::Profile(*profile)
            }
            // На общем входе виден запрос к прокси. Выбор upstream происходит внутри службы.
            _ => ListenerScope::Shared(profiles),
        };
        for &listener in &instance.listeners {
            if listeners.len() == DNS_SERVICE_MAX {
                break;
            }
            if !instances.iter().enumerate().any(|(index, other)| {
                index != instance_index && other.listeners.contains(&listener)
            }) {
                listeners.push((listener, scope.clone()));
            }
        }
    }
    listeners.sort_unstable_by_key(|row| row.0);
    listeners.dedup();
    listeners
}

fn open(listeners: &[(SocketAddr, ListenerScope)]) -> io::Result<OwnedFd> {
    fn check(result: libc::c_int) -> io::Result<libc::c_int> {
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(result)
        }
    }
    // Нулевой протокол откладывает приём до установки фильтра и привязки.
    let fd = check(unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    })?;
    // Дескриптор создан выше и переходит к единственному владельцу.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut filter = capture_filter(listeners);
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    let buffer: libc::c_int = 8 * 1024;
    // Ядро копирует фильтр, параметры сокета и адрес в пределах вызовов.
    unsafe {
        check(libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            std::ptr::from_ref(&program).cast(),
            size_of::<libc::sock_fprog>() as _,
        ))?;
        check(libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            std::ptr::from_ref(&buffer).cast(),
            size_of::<libc::c_int>() as _,
        ))?;
        let interface = libc::if_nametoindex(c"lo".as_ptr());
        if interface == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut address: libc::sockaddr_ll = std::mem::zeroed();
        address.sll_family = libc::AF_PACKET as _;
        address.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        address.sll_ifindex = interface as _;
        check(libc::bind(
            fd,
            std::ptr::from_ref(&address).cast(),
            size_of::<libc::sockaddr_ll>() as _,
        ))?;
    }
    Ok(socket)
}

fn capture_filter(listeners: &[(SocketAddr, ListenerScope)]) -> Vec<libc::sock_filter> {
    use libc::*;
    fn insn(code: u32, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
        libc::sock_filter {
            code: code as u16,
            jt,
            jf,
            k,
        }
    }
    let mut filter = Vec::new();
    // Отбрасываем исходящую копию loopback-пакета, затем проверяем IP и порт.
    filter.push(insn(
        BPF_LD | BPF_B | BPF_ABS,
        (SKF_AD_OFF + SKF_AD_PKTTYPE) as u32,
        0,
        0,
    ));
    filter.push(insn(
        BPF_JMP | BPF_JEQ | BPF_K,
        u32::from(PACKET_HOST),
        1,
        0,
    ));
    filter.push(insn(BPF_RET | BPF_K, 0, 0, 0));
    for (version, protocol_offset) in [(4, 9), (6, 6)] {
        let mut ports: Vec<_> = listeners
            .iter()
            .filter(|(addr, _)| addr.is_ipv4() == (version == 4))
            .map(|(addr, _)| addr.port())
            .collect();
        ports.sort_unstable();
        ports.dedup();
        if ports.is_empty() {
            continue;
        }
        filter.push(insn(BPF_LD | BPF_B | BPF_ABS, 0, 0, 0));
        filter.push(insn(BPF_ALU | BPF_AND | BPF_K, 0xf0, 0, 0));
        let guard = filter.len();
        filter.push(insn(BPF_JMP | BPF_JEQ | BPF_K, version << 4, 0, 0));
        filter.push(insn(BPF_LD | BPF_B | BPF_ABS, protocol_offset, 0, 0));
        filter.push(insn(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_UDP as u32, 2, 0));
        filter.push(insn(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_TCP as u32, 1, 0));
        filter.push(insn(BPF_RET | BPF_K, 0, 0, 0));
        if version == 4 {
            filter.push(insn(BPF_LDX | BPF_B | BPF_MSH, 0, 0, 0));
            filter.push(insn(BPF_LD | BPF_H | BPF_IND, 2, 0, 0));
        } else {
            filter.push(insn(BPF_LD | BPF_H | BPF_ABS, 42, 0, 0));
        }
        for port in ports {
            filter.push(insn(BPF_JMP | BPF_JEQ | BPF_K, u32::from(port), 0, 1));
            filter.push(insn(BPF_RET | BPF_K, CAPTURE_BYTES as u32, 0, 0));
        }
        filter.push(insn(BPF_RET | BPF_K, 0, 0, 0));
        filter[guard].jf = (filter.len() - guard - 1) as u8;
    }
    filter.push(insn(BPF_RET | BPF_K, 0, 0, 0));
    filter
}

fn dns_query_listener(packet: &[u8]) -> Option<SocketAddr> {
    let (destination, protocol, transport) = match *packet.first()? >> 4 {
        4 if packet.get(6)? & 0x3f == 0 && *packet.get(7)? == 0 => (
            IpAddr::from(Ipv4Addr::from(
                <[u8; 4]>::try_from(packet.get(16..20)?).ok()?,
            )),
            *packet.get(9)?,
            packet.get(usize::from(packet[0] & 15) * 4..)?,
        ),
        6 => (
            IpAddr::from(Ipv6Addr::from(
                <[u8; 16]>::try_from(packet.get(24..40)?).ok()?,
            )),
            packet[6],
            &packet[40..],
        ),
        _ => return None,
    };
    let port = u16::from_be_bytes(transport.get(2..4)?.try_into().ok()?);
    let dns = match i32::from(protocol) {
        libc::IPPROTO_UDP => transport.get(8..)?,
        libc::IPPROTO_TCP => {
            let payload = transport.get(usize::from(transport.get(12)? >> 4) * 4..)?;
            let length = u16::from_be_bytes(payload.get(..2)?.try_into().ok()?);
            if length < 12 {
                return None;
            }
            &payload[2..]
        }
        _ => return None,
    };
    let header = dns.get(..12)?;
    (destination.is_loopback() && header[2] & 0xf8 == 0 && header[4..6] != [0, 0])
        .then_some(SocketAddr::new(destination, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2o_core::bitmap::Bitmap;
    use r2o_core::dns_config::dns_uri_parse;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::time::Duration;

    fn services() -> Vec<DnsService> {
        [
            ("https://resolver.example/dns-query", "https-dns-proxy"),
            ("tls://resolver.example", "stubby"),
            ("quic://resolver.example", "doqd"),
        ]
        .map(|(uri, source)| dns_uri_parse(uri, Some(source)).unwrap())
        .into()
    }

    fn instance(listener: SocketAddr, service: &DnsService) -> Instance {
        Instance {
            source: service.source.to_string(),
            pid: None,
            upstreams: vec![service.clone()],
            listeners: vec![listener],
            parallel: false,
        }
    }

    #[test]
    fn общий_слушатель_не_подтверждает_отдельный_профиль() {
        let services = services();
        let dot = "127.0.0.1:5053".parse().unwrap();
        let doq = "[::1]:5054".parse().unwrap();
        let mut instances = [instance(dot, &services[1]), instance(doq, &services[2])];
        assert_eq!(
            profile_listeners(&services, &instances),
            [
                (dot, ListenerScope::Profile(1)),
                (doq, ListenerScope::Profile(2))
            ]
        );
        instances[1].upstreams.push(services[0].clone());
        assert_eq!(
            profile_listeners(&services, &instances),
            [
                (dot, ListenerScope::Profile(1)),
                (doq, ListenerScope::Shared(vec![2]))
            ]
        );
        instances[1].listeners.push(dot);
        assert_eq!(
            profile_listeners(&services, &instances),
            [(doq, ListenerScope::Shared(vec![2]))]
        );
    }

    #[test]
    #[ignore = "требуется CAP_NET_RAW"]
    fn openwrt_dnsproxy_parallel_наблюдает_общий_вход_doh_и_dot() {
        let services = ["https://doh.example/dns-query", "tls://dot.example"]
            .map(|uri| dns_uri_parse(uri, Some("dnsproxy")).unwrap());
        let proxy4 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = proxy4.local_addr().unwrap().port();
        let proxy6 = UdpSocket::bind((Ipv6Addr::LOCALHOST, port)).unwrap();
        let response = serde_json::json!({"dnsproxy":{"instances":{"dnsproxy":{
            "running": true, "pid": 80,
            "command": ["/usr/bin/dnsproxy",
                "--listen", "127.0.0.1", "--listen", "::1", "--port", port.to_string(),
                "--upstream", "https://doh.example/dns-query", "--upstream", "tls://dot.example",
                "--upstream-mode", "parallel"]
        }}}});
        let instances = super::super::procd_instances("dnsproxy", &response.to_string()).unwrap();

        let mut activity = Observation::default();
        let mut observed = Bitmap::<1>::new();
        let mut shared = Bitmap::<1>::new();
        assert!(activity.sample(&services, &instances, false, &mut observed, &mut shared));
        assert_eq!(shared, super::super::r2o_service_mask(&[false; 2]));
        let wire = r2o_core::dns::build_a_query(73, "fixture.example").unwrap();
        for (proxy, ip) in [
            (proxy4, IpAddr::V4(Ipv4Addr::LOCALHOST)),
            (proxy6, IpAddr::V6(Ipv6Addr::LOCALHOST)),
        ] {
            let client = UdpSocket::bind((ip, 0)).unwrap();
            client.send_to(&wire, proxy.local_addr().unwrap()).unwrap();
            proxy
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            assert_eq!(proxy.recv(&mut [0; 128]).unwrap(), wire.len());
            shared.clear();
            assert!(activity.sample(&services, &instances, true, &mut observed, &mut shared));
            assert_eq!(shared, super::super::r2o_service_mask(&[true; 2]));
            assert_eq!(observed, super::super::r2o_service_mask(&[false; 2]));
        }
    }

    #[test]
    #[ignore = "требуются гостевая OpenWrt, dnsmasq и CAP_NET_RAW"]
    fn openwrt_dnsmasq_видны_запросы_к_doh_dot_doq() {
        use std::process::{Child, Command, Stdio};
        use std::thread;

        struct Dnsmasq(Child);
        impl Drop for Dnsmasq {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let services = services();
        let dnsmasq = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = dnsmasq.local_addr().unwrap();
        drop(dnsmasq);
        let domains = ["doh.test", "dot.test", "doq.test"];
        let mut command = Command::new("/usr/sbin/dnsmasq");
        command
            .args([
                "--keep-in-foreground",
                "--conf-file=/dev/null",
                "--no-resolv",
                "--no-hosts",
                "--user=root",
                "--listen-address=127.0.0.1",
                "--bind-interfaces",
                "--log-facility=-",
            ])
            .arg(format!("--port={}", address.port()))
            .arg(format!(
                "--pid-file=/tmp/r2o-dnsmasq-{}.pid",
                address.port()
            ));
        let mut responders = Vec::new();
        let mut instances = Vec::new();
        for (domain, service) in domains.into_iter().zip(&services) {
            let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
            let endpoint = peer.local_addr().unwrap();
            command.arg(format!("--server=/{domain}/127.0.0.1#{}", endpoint.port()));
            instances.push(instance(endpoint, service));
            responders.push(thread::spawn(move || {
                peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut wire = [0; 512];
                let (size, from) = peer.recv_from(&mut wire).unwrap();
                wire[2..4].copy_from_slice(&[0x81, 0x80]);
                peer.send_to(&wire[..size], from).unwrap();
            }));
        }
        let _dnsmasq = Dnsmasq(command.stdout(Stdio::null()).spawn().unwrap());
        let mut activity = Observation::default();
        let mut observed = Bitmap::<1>::new();
        let mut shared = Bitmap::<1>::new();
        assert!(activity.sample(&services, &instances, false, &mut observed, &mut shared));
        assert_eq!(observed, super::super::r2o_service_mask(&[false; 3]));
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        for (index, domain) in domains.into_iter().enumerate() {
            let query = r2o_core::dns::build_a_query(73, domain).unwrap();
            let mut answer = [0; 512];
            assert!(
                (0..10).any(|_| {
                    if client.send(&query).is_ok() && client.recv(&mut answer).is_ok() {
                        return true;
                    }
                    thread::sleep(Duration::from_millis(25));
                    false
                }),
                "dnsmasq не ответил на запрос к {domain}"
            );
            assert!(activity.sample(&services, &instances, true, &mut observed, &mut shared));
            assert_eq!(
                observed,
                super::super::r2o_service_mask(&std::array::from_fn::<bool, 3, _>(
                    |profile| profile <= index
                ))
            );
            assert_eq!(shared, super::super::r2o_service_mask(&[false; 3]));
        }
        for responder in responders {
            responder.join().unwrap();
        }
    }

    #[test]
    #[ignore = "требуется CAP_NET_RAW"]
    fn loopback_dns_видит_tcp_ipv6_и_пропускает_ответы() {
        let services = services();
        let proxy = TcpListener::bind("[::1]:0").unwrap();
        let endpoint = proxy.local_addr().unwrap();
        let instances = [instance(endpoint, &services[1])];
        let mut activity = Observation::default();
        let mut observed = Bitmap::<1>::new();
        let mut shared = Bitmap::<1>::new();
        assert!(activity.sample(&services, &instances, false, &mut observed, &mut shared));
        let mut tcp = TcpStream::connect(endpoint).unwrap();
        let _server = proxy.accept().unwrap();
        let wire = r2o_core::dns::build_a_query(73, "dot.test").unwrap();
        let mut frame = (wire.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(&wire);
        frame[4] |= 0x80;
        tcp.write_all(&frame).unwrap();
        assert!(activity.sample(&services, &instances, true, &mut observed, &mut shared));
        assert_eq!(observed, super::super::r2o_service_mask(&[false; 3]));
        frame[4] &= 0x7f;
        tcp.write_all(&frame).unwrap();
        assert!(activity.sample(&services, &instances, true, &mut observed, &mut shared));
        assert_eq!(
            observed,
            super::super::r2o_service_mask(&[false, true, false])
        );
        assert_eq!(shared, super::super::r2o_service_mask(&[false; 3]));
    }
}
