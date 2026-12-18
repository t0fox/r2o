use super::{numeric_endpoint, same_upstream};
use r2o_core::dns_config::{DnsService, dns_uri_parse};
use std::net::{IpAddr, SocketAddr};

pub(super) fn keenetic_counts(
    status: &str,
    services: &[DnsService],
    doqd: Option<SocketAddr>,
    doh_listener: impl FnMut(SocketAddr) -> Option<DnsService>,
) -> Vec<Option<u64>> {
    keenetic_routes(status, services, doqd, doh_listener, |_, _| {})
}

pub(super) fn keenetic_routes(
    status: &str,
    services: &[DnsService],
    doqd: Option<SocketAddr>,
    mut doh_listener: impl FnMut(SocketAddr) -> Option<DnsService>,
    mut matched: impl FnMut(usize, SocketAddr),
) -> Vec<Option<u64>> {
    let mut counts = vec![None; services.len()];
    for proxy in status.split("proxy-status:").skip(1) {
        let Some((header, contents)) = proxy.split_once("proxy-config:") else {
            continue;
        };
        let Some((config, stats)) = contents.split_once("proxy-stat:") else {
            continue;
        };
        let Some(name) = header
            .lines()
            .find_map(|line| line.trim().strip_prefix("proxy-name:").map(str::trim))
        else {
            continue;
        };
        let source = if name == "System" {
            "keenetic-system"
        } else {
            "keenetic-filter"
        };
        let Some((_, stats)) = stats.split_once("DNS Servers") else {
            continue;
        };
        for line in stats
            .lines()
            .take_while(|line| !line.trim_start().starts_with("proxy-"))
        {
            let mut fields = line.split_ascii_whitespace();
            let Some((listener, sent)) = (|| {
                let ip: IpAddr = fields.next()?.parse().ok()?;
                let port: u16 = fields.next()?.parse().ok()?;
                let sent: u64 = fields.next()?.parse().ok()?;
                fields.next()?.parse::<u64>().ok()?;
                fields.next()?.parse::<u64>().ok()?;
                (ip.is_loopback() && port != 0).then_some((SocketAddr::new(ip, port), sent))
            })() else {
                continue;
            };
            let mut routes = config.lines().filter_map(|line| {
                let (setting, comment) = line.split_once('#').unwrap_or((line, ""));
                let (key, value) = setting.split_once('=')?;
                (key.trim() == "dns_server"
                    && value
                        .split_ascii_whitespace()
                        .next()
                        .and_then(numeric_endpoint)
                        == Some(listener))
                .then_some(comment.trim())
            });
            let Some(hint) = routes.next() else {
                continue;
            };
            if routes.any(|other| other != hint) {
                continue;
            }
            if Some(listener) == doqd {
                if let Some(index) = single_match(services, |service| service.source == "doqd") {
                    add_count(&mut counts[index], sent);
                }
                continue;
            }
            let upstream = if hint.is_empty() {
                doh_listener(listener)
            } else if let Some((address, sni)) =
                hint.split_once('@').filter(|_| !hint.contains("://"))
            {
                let address = match address.parse::<IpAddr>() {
                    Ok(ip) => SocketAddr::new(ip, 853).to_string(),
                    Err(_) => address.to_owned(),
                };
                let mut upstream = dns_uri_parse(&format!("tls://{address}"), Some(source));
                if let Some(upstream) = &mut upstream {
                    upstream.sni = sni.to_owned();
                }
                upstream
            } else {
                dns_uri_parse(hint, Some(source))
            };
            if let Some(upstream) = upstream
                && let Some(index) = single_match(services, |service| {
                    service.source == source && same_upstream(service, &upstream)
                })
            {
                matched(index, listener);
                add_count(&mut counts[index], sent);
            }
        }
    }
    counts
}

pub(super) fn keenetic_doh_listener(command: &str) -> Option<(SocketAddr, DnsService)> {
    let mut args = command.split('\0').skip(1);
    let mut address = "127.0.0.1";
    let mut port = 5053;
    let mut upstream = None;
    while let Some(arg) = args.next() {
        match arg {
            "-a" => address = args.next()?,
            "-p" => port = args.next()?.parse().ok()?,
            "-r" => upstream = dns_uri_parse(args.next()?, None),
            "-u" | "-g" | "-b" | "-i" | "-t" | "-l" | "-c" | "-s" => {
                args.next()?;
            }
            _ => {}
        }
    }
    let address = address.parse::<IpAddr>().ok()?;
    let upstream = upstream.filter(|entry| entry.protocol == "doh")?;
    (address.is_loopback() && port != 0).then_some((SocketAddr::new(address, port), upstream))
}

fn single_match(
    services: &[DnsService],
    mut matches: impl FnMut(&DnsService) -> bool,
) -> Option<usize> {
    let mut matching = services.iter().enumerate().filter(|(_, s)| matches(s));
    let (index, _) = matching.next()?;
    matching.next().is_none().then_some(index)
}

fn add_count(count: &mut Option<u64>, sent: u64) {
    *count = Some(count.unwrap_or(0).saturating_add(sent));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn services(sources: [&str; 3]) -> Vec<DnsService> {
        [
            "https://doh.example/dns-query",
            "tls://192.0.2.10",
            "quic://doq.example",
        ]
        .into_iter()
        .zip(sources)
        .map(|(uri, source)| dns_uri_parse(uri, Some(source)).unwrap())
        .collect()
    }

    #[test]
    fn keenetic_читает_счётчики_doh_dot_doq_по_точным_слушателям() {
        let mut services = services(["keenetic-system", "keenetic-system", "doqd"]);
        services[1].sni = "dot.example".into();
        let status = r#"
proxy-status:
  proxy-name: System
  proxy-config:
    dns_server = 127.0.0.1:40500 . # 192.0.2.10@dot.example
    dns_server = 127.0.0.1:40501 . # https://doh.example/dns-query
    dns_server = 127.0.0.1:5454 .
    dns_server = 192.0.2.10 .
  proxy-stat:
    DNS Servers
    Ip Port R.Sent A.Rcvd NX.Rcvd Med.Resp Avg.Resp Rank
    127.0.0.1 40500 42 39 1 32ms 35ms 10
    127.0.0.1 40501 0 0 0 0ms 0ms 10
    127.0.0.1 5454 7 6 0 21ms 24ms 10
    192.0.2.10 53 99 99 0 25ms 24ms 10
  proxy-safe:
"#;
        let mut routes = Vec::new();
        keenetic_routes(
            status,
            &services,
            None,
            |_| None,
            |index, listener| routes.push((index, listener)),
        );
        assert_eq!(
            routes,
            [
                (1, "127.0.0.1:40500".parse().unwrap()),
                (0, "127.0.0.1:40501".parse().unwrap())
            ]
        );
        let doqd = Some("127.0.0.1:5454".parse().unwrap());
        assert_eq!(
            keenetic_counts(status, &services, doqd, |_| None),
            [Some(0), Some(42), Some(7)]
        );
        assert_eq!(
            keenetic_counts(status, &services, None, |_| None),
            [Some(0), Some(42), None]
        );
        services[1].sni = "some-other-dot.example".into();
        assert_eq!(
            keenetic_counts(status, &services, doqd, |_| None),
            [Some(0), None, Some(7)]
        );
        let status = status.replace(" # https://doh.example/dns-query", "");
        let command = [
            "/usr/sbin/https_dns_proxy",
            "-a",
            "127.0.0.1",
            "-p",
            "40501",
            "-r",
            "https://doh.example/dns-query",
            "",
        ]
        .join("\0");
        let (endpoint, upstream) = keenetic_doh_listener(&command).unwrap();
        let counts = keenetic_counts(&status, &services, doqd, |listener| {
            (listener == endpoint).then(|| upstream.clone())
        });
        assert_eq!(counts, [Some(0), None, Some(7)]);
    }
}
