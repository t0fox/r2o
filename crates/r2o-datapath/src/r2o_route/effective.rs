use super::*;
use r2o_core::packet::PacketView;

const RTA_SRC: u16 = 2;
const RTA_IIF: u16 = 3;
const RTA_GATEWAY: u16 = 5;
const RTA_PREFSRC: u16 = 7;
const RTA_MARK: u16 = 16;
const RTA_VIA: u16 = 18;
const RTA_NEWDST: u16 = 19;
const RTA_ENCAP_TYPE: u16 = 21;
const RTA_ENCAP: u16 = 22;
const RTA_IP_PROTO: u16 = 27;
const RTA_SPORT: u16 = 28;
const RTA_DPORT: u16 = 29;
const RTA_NH_ID: u16 = 30;
const RTN_LOCAL: u8 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2oEffectiveRoute {
    Equivalent,
    Different,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct R2oRouteCheck {
    source: Address,
    destination: Address,
    output: u32,
    client_mark: u32,
    probe_mark: u32,
    measure_mark: u32,
    raw_mark: u32,
    tos: u8,
    local: bool,
}

impl R2oRouteCheck {
    pub fn new(packet: &[u8], context: R2oRoutePacket, measure_mark: u32) -> Option<Self> {
        let view = PacketView::parse(packet)?;
        let [client_mark, probe_mark, raw_mark, measure] = context.route_marks(measure_mark);
        Some(Self {
            source: view.src,
            destination: view.dst,
            output: context.output_ifindex.filter(|&index| index != 0)?,
            client_mark,
            probe_mark,
            measure_mark: measure,
            raw_mark,
            tos: view.traffic_class & 0xfc,
            local: context.local_probe(measure_mark),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct NextHop {
    interface: u32,
    gateway: Option<Address>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Lookup {
    Route(NextHop, Option<Address>),
    Local,
    Unreachable,
    Unavailable,
}

impl R2oRouteMonitor {
    /// Snapshot of the marked local verifier route. Its source, gateway and
    /// interface name distinguish uplinks without persisting a bare ifindex.
    pub fn r2o_local_probe_route(
        &mut self,
        destination: IpAddr,
        mark: u32,
    ) -> Option<(String, Option<IpAddr>, IpAddr)> {
        let Lookup::Route(path, Some(source)) =
            self.r2o_effective_lookup(destination.into(), None, None, mark, 0)
        else {
            return None;
        };
        Some((
            r2o_interface_name(path.interface)?,
            path.gateway.map(Into::into),
            source.into(),
        ))
    }

    /// Найти выходной маршрут TCP-зонда по адресам и портам подключённого сокета.
    pub fn r2o_local_tcp_probe_route(
        &mut self,
        source: std::net::SocketAddr,
        destination: std::net::SocketAddr,
        mark: u32,
    ) -> Option<(String, Option<IpAddr>)> {
        if source.is_ipv4() != destination.is_ipv4() {
            return None;
        }
        let destination_ip = destination.ip().into();
        let sequence = self.r2o_next_sequence();
        let mut query = request(
            sequence,
            destination_ip,
            Some(source.ip().into()),
            None,
            mark,
            0,
        );
        route_attribute(&mut query, RTA_IP_PROTO, &[libc::IPPROTO_TCP as u8]);
        route_attribute(&mut query, RTA_SPORT, &source.port().to_be_bytes());
        route_attribute(&mut query, RTA_DPORT, &destination.port().to_be_bytes());
        set_request_size(&mut query);
        let Lookup::Route(path, _) = self.r2o_receive_lookup(destination_ip, query) else {
            return None;
        };
        Some((
            r2o_interface_name(path.interface)?,
            path.gateway.map(Into::into),
        ))
    }

    pub fn r2o_check_effective_route(&mut self, query: R2oRouteCheck) -> R2oEffectiveRoute {
        let result = self.r2o_compare_paths(query);
        result.unwrap_or(R2oEffectiveRoute::Unavailable)
    }

    fn r2o_compare_paths(&mut self, query: R2oRouteCheck) -> Option<R2oEffectiveRoute> {
        if query.destination.family() == 4
            && std::fs::read_to_string("/proc/sys/net/ipv4/fib_multipath_hash_policy")
                .is_ok_and(|value| value.trim() != "0")
        {
            // Старое ядро не принимает порты в RTM_GETROUTE.
            return None;
        }
        let input = if query.local {
            None
        } else {
            // POSTROUTING не передаёт iif. При правилах, независимых от iif,
            // используем непосредственно подключённую сеть источника.
            match self.r2o_effective_lookup(query.source, None, None, 0, 0) {
                Lookup::Local => None,
                Lookup::Route(lan, _) if lan.gateway.is_none() && lan.interface != query.output => {
                    Some(lan.interface)
                }
                _ => return None,
            }
        };
        let Lookup::Route(original, _) = self.r2o_effective_lookup(
            query.destination,
            Some(query.source),
            input,
            query.client_mark,
            query.tos,
        ) else {
            return None;
        };
        if original.interface != query.output {
            return None;
        }

        if query.destination.family() == 6 {
            // IPv6-фрагменты идут через AF_PACKET с поиском по адресу пакета.
            match self.r2o_effective_lookup(
                query.destination,
                Some(query.source),
                None,
                query.raw_mark,
                0,
            ) {
                Lookup::Route(path, _) if path == original => (),
                Lookup::Route(..) | Lookup::Local | Lookup::Unreachable => {
                    return Some(R2oEffectiveRoute::Different);
                }
                Lookup::Unavailable => return None,
            }
        }

        let marks = [
            Some(query.raw_mark),
            Some(query.probe_mark),
            (query.measure_mark != 0).then_some(query.measure_mark),
        ];
        for (index, mark) in marks.iter().copied().enumerate() {
            let Some(mark) = mark else {
                continue;
            };
            if marks[..index].contains(&Some(mark)) {
                continue;
            }
            let first = self.r2o_effective_lookup(query.destination, None, None, mark, 0);
            let Lookup::Route(path, source) = first else {
                return matches!(first, Lookup::Local | Lookup::Unreachable)
                    .then_some(R2oEffectiveRoute::Different);
            };
            if path != original {
                return Some(R2oEffectiveRoute::Different);
            }
            if marks[1..].contains(&Some(mark)) {
                // Зонд TCP/UDP выбирает локальный адрес до последующих посылок.
                let selected =
                    self.r2o_effective_lookup(query.destination, Some(source?), None, mark, 0);
                match selected {
                    Lookup::Route(path, _) if path == original => (),
                    Lookup::Route(..) | Lookup::Local | Lookup::Unreachable => {
                        return Some(R2oEffectiveRoute::Different);
                    }
                    Lookup::Unavailable => return None,
                }
            }
        }
        Some(R2oEffectiveRoute::Equivalent)
    }

    fn r2o_effective_lookup(
        &mut self,
        destination: Address,
        source: Option<Address>,
        input: Option<u32>,
        mark: u32,
        tos: u8,
    ) -> Lookup {
        let sequence = self.r2o_next_sequence();
        let request = request(sequence, destination, source, input, mark, tos);
        self.r2o_receive_lookup(destination, request)
    }

    fn r2o_receive_lookup(&mut self, destination: Address, request: Vec<u8>) -> Lookup {
        let mut result = Lookup::Unavailable;
        if self
            .r2o_receive_request(request, R2O_LOOKUP_BUFFER, R2O_LOOKUP_ROUNDS, |bytes| {
                for message in r2o_route_messages(bytes).map_err(r2o_parse_io_error)? {
                    match message.kind {
                        R2O_NLMSG_ERROR => {
                            let error =
                                r2o_kernel_error(message.body).map_err(r2o_parse_io_error)?;
                            // На MIPS номера сетевых errno отличаются от x86.
                            result = if [-libc::EACCES, -libc::ENETUNREACH, -libc::EHOSTUNREACH]
                                .contains(&error)
                            {
                                Lookup::Unreachable
                            } else {
                                Lookup::Unavailable
                            };
                            return Ok(true);
                        }
                        R2O_RTM_NEWROUTE => {
                            result = parse_path(message.body, destination)
                                .unwrap_or(Lookup::Unavailable);
                            return Ok(true);
                        }
                        _ => (),
                    }
                }
                Ok(false)
            })
            .is_err()
        {
            return Lookup::Unavailable;
        }
        result
    }
}

fn request(
    sequence: u32,
    destination: Address,
    source: Option<Address>,
    input: Option<u32>,
    mark: u32,
    tos: u8,
) -> Vec<u8> {
    let family = if destination.family() == 4 {
        R2oRouteFamily::Ipv4
    } else {
        R2oRouteFamily::Ipv6
    };
    let width = family.r2o_probe().len();
    let mut request = r2o_route_lookup_request(family, sequence);
    let dst_start = R2O_NLMSG_HEADER_LEN + R2O_ROUTE_HEADER_LEN + R2O_NLA_HEADER_LEN;
    request[dst_start..].copy_from_slice(&destination.bytes()[..width]);
    request[R2O_NLMSG_HEADER_LEN + 3] = tos;
    if let Some(source) = source {
        route_attribute(&mut request, RTA_SRC, &source.bytes()[..width]);
    }
    if let Some(input) = input {
        route_attribute(&mut request, RTA_IIF, &input.to_ne_bytes());
    }
    if mark != 0 {
        route_attribute(&mut request, RTA_MARK, &mark.to_ne_bytes());
    }
    if source.is_some() {
        request[R2O_NLMSG_HEADER_LEN + 2] = (width * 8) as u8;
    }
    set_request_size(&mut request);
    request
}

fn route_attribute(request: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let length = R2O_NLA_HEADER_LEN + value.len();
    request.extend_from_slice(&(length as u16).to_ne_bytes());
    request.extend_from_slice(&kind.to_ne_bytes());
    request.extend_from_slice(value);
    request.resize(request.len().next_multiple_of(4), 0);
}

fn set_request_size(request: &mut [u8]) {
    let size = request.len() as u32;
    request[..4].copy_from_slice(&size.to_ne_bytes());
}

fn parse_path(body: &[u8], destination: Address) -> Option<Lookup> {
    let header = body.get(..R2O_ROUTE_HEADER_LEN)?;
    let mut interface = None;
    let mut gateway = None;
    let mut preferred_source = None;
    let mut dst_matches = false;
    let family = if destination.family() == 4 { 2 } else { 10 };
    if header[0] != family {
        return None;
    }
    if header[7] != R2O_RTN_UNICAST {
        return match header[7] {
            RTN_LOCAL => Some(Lookup::Local),
            6..=9 => Some(Lookup::Unreachable),
            _ => None,
        };
    }
    for (kind, value) in r2o_route_attributes(body, R2O_ROUTE_HEADER_LEN).ok()? {
        match kind {
            R2O_RTA_DST => {
                dst_matches =
                    r2o_route_key_address(destination.family(), Some(value))? == destination
            }
            R2O_RTA_OIF => interface = Some(u32::from_ne_bytes(value.try_into().ok()?)),
            RTA_GATEWAY => {
                gateway = Some(r2o_route_key_address(destination.family(), Some(value))?)
            }
            RTA_PREFSRC => {
                preferred_source = Some(r2o_route_key_address(destination.family(), Some(value))?)
            }
            // Via, multipath, LWT, новый объект nexthop. Скалярный снимок недостаточен.
            R2O_RTA_MULTIPATH | RTA_VIA | RTA_NEWDST | RTA_ENCAP_TYPE | RTA_ENCAP | RTA_NH_ID => {
                return None;
            }
            _ => (),
        }
    }
    let interface = interface.filter(|&value| value != 0)?;
    dst_matches.then_some(Lookup::Route(
        NextHop { interface, gateway },
        preferred_source,
    ))
}

/// Routing inputs captured at the execution of the client's ClientHello.
#[derive(Clone, Copy, Debug)]
pub struct R2oClientRoute {
    query: R2oRouteCheck,
    input: Option<u32>,
}

impl R2oClientRoute {
    pub fn new(
        packet: &[u8],
        context: R2oRoutePacket,
        input: Option<u32>,
        gate: &R2oRouteGate,
    ) -> Option<Self> {
        // The main loop invalidates policy before its asynchronous refresh.
        gate.r2o_context[usize::from(context.family == R2oRouteFamily::Ipv6)].as_ref()?;
        Some(Self {
            query: R2oRouteCheck::new(packet, context, 0)?,
            input: input.filter(|index| *index != 0),
        })
    }
}

/// The same key is used by the local verifier and by comparable client evidence.
pub fn r2o_probe_route_key(
    mark: u32,
    interface: &str,
    gateway: Option<IpAddr>,
    source: IpAddr,
) -> [u8; 16] {
    use sha2::{Digest, Sha256};
    let mut path = Sha256::new();
    path.update(mark.to_be_bytes());
    path.update(interface.as_bytes());
    path.update([0]);
    path.update(source.to_string());
    path.update([0]);
    if let Some(gateway) = gateway {
        path.update(gateway.to_string());
    }
    path.finalize()[..16].try_into().unwrap()
}

impl R2oRouteMonitor {
    /// Observe once on explicit client evidence. This result never gates packet execution.
    pub fn r2o_client_verifier_path(
        &mut self,
        gate: &R2oRouteGate,
        context: R2oClientRoute,
    ) -> r2o_core::control::ClientTlsPath {
        use r2o_core::control::ClientTlsPath::*;
        let q = context.query;
        let ipv6 = q.destination.family() == 6;
        let Some(rules) = &gate.r2o_context[usize::from(ipv6)] else {
            return Unknown;
        };
        // The lookup has no L4/UID selectors. Without observed ingress it is
        // meaningful only when policy cannot distinguish transit interfaces.
        if rules
            .iter()
            .any(|rule| rule.opaque || rule.contextual && context.input.is_none())
        {
            return Unknown;
        }
        let multipath = if ipv6 {
            "/proc/sys/net/ipv6/fib_multipath_hash_policy"
        } else {
            "/proc/sys/net/ipv4/fib_multipath_hash_policy"
        };
        if std::fs::read_to_string(multipath).is_ok_and(|value| value.trim() != "0") {
            return Unknown;
        }
        let input = match context.input {
            Some(input) => input,
            None => match self.r2o_effective_lookup(q.source, None, None, 0, 0) {
                Lookup::Route(lan, _) if lan.gateway.is_none() => lan.interface,
                _ => return Unknown,
            },
        };
        if input == q.output {
            return Unknown;
        }
        let Lookup::Route(client, _) = self.r2o_effective_lookup(
            q.destination,
            Some(q.source),
            Some(input),
            q.client_mark,
            q.tos,
        ) else {
            return Unknown;
        };
        if client.interface != q.output {
            return Unknown;
        }
        let Lookup::Route(probe, Some(source)) =
            self.r2o_effective_lookup(q.destination, None, None, q.probe_mark, 0)
        else {
            return Unknown;
        };
        if probe != client {
            return Different;
        }
        for (mark, source) in [
            (q.probe_mark, Some(source)),
            (q.raw_mark, ipv6.then_some(q.source)),
        ] {
            match self.r2o_effective_lookup(q.destination, source, None, mark, 0) {
                Lookup::Route(path, _) if path == client => {}
                Lookup::Route(..) | Lookup::Local | Lookup::Unreachable => return Different,
                Lookup::Unavailable => return Unknown,
            }
        }
        let Some(interface) = r2o_interface_name(probe.interface) else {
            return Unknown;
        };
        Comparable(r2o_probe_route_key(
            q.probe_mark,
            &interface,
            probe.gateway.map(Into::into),
            source.into(),
        ))
    }
}
