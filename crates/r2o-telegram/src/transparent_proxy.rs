//! Прозрачный MTProto перехват и выбор проверенного маршрута Cloudflare.
//!
//! Здесь осталась только общая политика распознавания REDIRECT/порта 80;
//! приём соединений и мосты выполняет встроенный движок `tg-ws-proxy-rs`.

use crate::config::Config;
use crate::dc_map::{DcMapStore, RouteLookupError, RouteMapSource};
use crate::transparent::{self, TransparentSelection};
use std::net::{Ipv4Addr, SocketAddr};
use tg_ws_proxy_rs::router::WorkerPort;

pub(crate) fn resolve_intercept(
    map: &DcMapStore,
    config: &Config,
    destination: SocketAddr,
    init: &transparent::ClientInit,
    repaired_prefix: bool,
) -> Result<(u32, bool, WorkerPort), &'static str> {
    // Порт 80 не определяет ни HTTP, ни конкретный транспорт MTProto.
    // Принимаем только разобранный obfuscated2 в той же политике, что и REDIRECT.
    if destination.port() == 80
        && (config.port == 80
            || !transparent::destination_allowed(
                destination,
                &config.transparent_ports,
                &config.transparent_cidrs,
            ))
    {
        return Err("port_not_allowed");
    }
    let (ep, source) =
        match map.resolve_transparent_client(destination.ip(), destination.port(), init) {
            Ok(value) => value,
            Err(error) => {
                if matches!(
                    error,
                    RouteLookupError::AddressNotListed | RouteLookupError::Ambiguous
                ) {
                    map.request_refresh();
                }
                if !repaired_prefix
                    && !init.used_official_secret
                    && error == RouteLookupError::AddressNotListed
                    && destination.port() == 443
                {
                    if let Some(dc) = dc_candidate_for_unmapped(destination) {
                        return Ok((dc, init.is_media, WorkerPort::Standard));
                    }
                    // Worker может доставить исходные байты на тот же IP:443
                    // без знания DC. Требуем и локальную политику, и диапазоны Telegram.
                    // Ноль только для внутреннего использования; без KWS, медиа-резерва и TCP fallback.
                    if !config.cf_worker_domains().is_empty()
                        && transparent::destination_allowed(
                            destination,
                            &config.transparent_ports,
                            &config.transparent_cidrs,
                        )
                        && tg_ws_proxy_rs::inbound::socks::is_telegram(
                            destination.ip().to_canonical(),
                        )
                    {
                        return Ok((0, false, WorkerPort::Require443));
                    }
                }
                return Err(match error {
                    RouteLookupError::AddressNotListed => "address_not_listed",
                    RouteLookupError::Ambiguous => "ambiguous",
                    RouteLookupError::PortNotAllowed => "port_not_allowed",
                    RouteLookupError::MediaFlagMismatch => "media_mismatch",
                    RouteLookupError::DcMismatch => "dc_mismatch",
                    RouteLookupError::CdnEndpoint => "cdn_endpoint",
                });
            }
        };
    // Ни CF Proxy, ни текущий Worker не имеют маршрута на точный порт 80.
    // Не подменяем молча порт-ограниченный вариант обычным WSS.
    if destination.port() == 80 && ep.this_port_only {
        return Err("unsupported_worker_port");
    }
    let (dc, media, worker_only) = match transparent::select_transparent_route(init, Some(&ep)) {
        TransparentSelection::Wss { dc, is_media } => (dc, is_media, false),
        TransparentSelection::WorkerOnly { dc, is_media } => (dc, is_media, true),
        TransparentSelection::Reject => return Err("unconfirmed_dc"),
    };
    let mode =
        if destination.port() == 5222 && ep.port == 5222 && source == RouteMapSource::OfficialCache
        {
            if ep.this_port_only || worker_only {
                WorkerPort::Require5222
            } else {
                WorkerPort::Prefer5222
            }
        } else if worker_only {
            if destination.port() != 443 || ep.port != 443 {
                return Err("unsupported_worker_port");
            }
            WorkerPort::Require443
        } else {
            WorkerPort::Standard
        };
    Ok((dc, media, mode))
}

pub(crate) fn dc_candidate_for_unmapped(destination: SocketAddr) -> Option<u32> {
    // Оба адреса подтвердили this_dc=5 в зашифрованном help.getConfig,
    // но отсутствуют в dcOptions. Не распространять на всю подсеть.
    const DC5: [Ipv4Addr; 2] = [
        Ipv4Addr::new(91, 108, 56, 137),
        Ipv4Addr::new(91, 108, 56, 140),
    ];
    match (destination.ip().to_canonical(), destination.port()) {
        (std::net::IpAddr::V4(ip), 443) if DC5.contains(&ip) => Some(5),
        _ => None,
    }
}
#[cfg(test)]
mod tests {
    use super::dc_candidate_for_unmapped;
    use crate::dc_map::{DcEndpoint, DcMapStore, DcSnapshot, RouteLookupError, lookup_endpoint};
    use std::net::IpAddr;
    #[test]
    fn unmapped_addresses_cannot_be_confirmed_by_hint_alone() {
        let store = DcMapStore::without_cache("/tmp/tg-transparent-unmapped-test.json");
        for (address, dc) in [
            ("149.154.167.43", 2),
            ("91.108.56.137", 5),
            ("91.108.56.140", 5),
        ] {
            for hint in [None, Some(dc)] {
                let error = store
                    .resolve_for_transparent_with_source(address.parse().unwrap(), 443, true, hint)
                    .unwrap_err();
                assert_eq!(error, RouteLookupError::AddressNotListed, "{address}");
            }
        }
    }

    #[test]
    fn dc2_media_80_443_and_5222_ignore_unsecret_padding_without_weakening_proxy_checks() {
        use crate::crypto::{ProtoTag, generate_client_handshake, generate_relay_init};
        use crate::transparent::{parse_client_init, parse_client_init_with_secrets};

        let store = DcMapStore::without_cache("unused");
        let address = "149.154.167.151".parse().unwrap();
        for port in [80, 443, 5222] {
            for padding in [0, 222, 572, -222, -572] {
                let packet = generate_relay_init(ProtoTag::Intermediate, padding);
                let init = parse_client_init(&packet).unwrap();
                let (endpoint, _) = store
                    .resolve_transparent_client(address, port, &init)
                    .unwrap();
                assert_eq!(
                    (endpoint.id, endpoint.media_only, endpoint.port),
                    (2, true, port)
                );
            }
            for (dc, expected) in [
                (222, RouteLookupError::MediaFlagMismatch),
                (572, RouteLookupError::MediaFlagMismatch),
                (-222, RouteLookupError::DcMismatch),
                (-572, RouteLookupError::DcMismatch),
            ] {
                let secret = vec![0x12, 0x34, 0x56, 0x78];
                let (packet, _, _) = generate_client_handshake(&secret, dc, ProtoTag::Intermediate);
                let init = parse_client_init_with_secrets(&packet, &[secret]).unwrap();
                assert_eq!(
                    store.resolve_transparent_client(address, port, &init),
                    Err(expected)
                );
            }
        }
    }

    #[test]
    fn official_regular_dc_option_keeps_media_session_and_media_only_validation() {
        let now = 1_800_000_000;
        let regular = DcEndpoint {
            id: 2,
            address: "149.154.167.151".parse::<IpAddr>().unwrap(),
            port: 443,
            ipv6: false,
            media_only: false,
            tcpo_only: false,
            cdn: false,
            is_static: false,
            this_port_only: false,
            secret: None,
            last_seen: now,
        };
        let snapshot = DcSnapshot {
            schema_version: 1,
            fetched_at: now,
            config_date: now,
            config_expires: now + 86_400,
            this_dc: 2,
            endpoints: vec![regular],
        };
        let route = lookup_endpoint(
            &snapshot,
            "149.154.167.151".parse().unwrap(),
            443,
            true,
            Some(2),
        )
        .unwrap();
        assert!(!route.media_only);

        let mut media_only_snapshot = snapshot;
        media_only_snapshot.endpoints[0].media_only = true;
        assert_eq!(
            lookup_endpoint(
                &media_only_snapshot,
                "149.154.167.151".parse().unwrap(),
                443,
                false,
                Some(2),
            ),
            Err(RouteLookupError::MediaFlagMismatch)
        );
    }

    #[test]
    fn unmapped_cloudflare_route_requires_the_exact_verified_endpoint() {
        for address in [
            "91.108.56.137:443",
            "[::ffff:91.108.56.137]:443",
            "91.108.56.140:443",
            "[::ffff:91.108.56.140]:443",
        ] {
            assert_eq!(dc_candidate_for_unmapped(address.parse().unwrap()), Some(5));
        }
        for address in [
            "91.108.56.137:5222",
            "91.108.56.140:5222",
            "91.108.56.141:443",
            "8.8.8.8:443",
            "149.154.167.199:443",
            "[2001:b28:f23c:f001::be]:443",
        ] {
            assert_eq!(dc_candidate_for_unmapped(address.parse().unwrap()), None);
        }
    }
}
