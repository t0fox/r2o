use r2o_controller::catalog::Catalog;
use r2o_controller::discovery::{
    DiscoveryTarget, add_measured_binding, load_exclusions, resolve_unspecified_endpoint_with,
};
use r2o_core::cidr::USER_FILE;
use r2o_core::control::SHAPE_MODERN;
use std::fs;

#[test]
fn excluded_addresses_are_never_resolved_for_discovery_or_saved() {
    // Собственный процесс теста, как у нового поколения контроллера.
    let dir = std::env::temp_dir().join(format!("r2o-exclusions-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join(USER_FILE), "192.0.2.0/24 # VPN\n2001:db8::7").unwrap();
    let path = dir.join("catalog.json");
    load_exclusions(&path).unwrap();
    load_exclusions(&path).unwrap();
    fs::remove_dir_all(&dir).unwrap();

    let plan =
        "r2o-plan 1 11\nid 00000000000000000000000000000000\nproto tcp tls\nsplit sni_middle +0\n";
    for (family, wildcard, excluded, allowed) in [
        (4, "0.0.0.0:443", "192.0.2.7", "198.51.100.1"),
        (6, "[::]:443", "2001:db8::7", "2001:db8::8"),
    ] {
        let endpoint = |ip: &str| std::net::SocketAddr::new(ip.parse().unwrap(), 443).to_string();
        let mut target = DiscoveryTarget {
            host: "shared.example.org".into(),
            endpoint: endpoint(excluded),
            family,
            shape: SHAPE_MODERN,
            tcp_profile: 0,
        };
        let mut catalog = Catalog::default();
        assert!(resolve_unspecified_endpoint_with(&target, |_, _, _| unreachable!()).is_err());
        assert!(add_measured_binding(&mut catalog, &target, plan, 123).is_err());
        assert!(catalog.boxes.is_empty());
        target.endpoint = wildcard.into();
        let resolved = resolve_unspecified_endpoint_with(&target, |_, _, _| {
            Ok(vec![excluded.parse().unwrap(), allowed.parse().unwrap()])
        })
        .unwrap();
        assert_eq!(resolved.endpoint, endpoint(allowed));
        add_measured_binding(&mut catalog, &resolved, plan, 124).unwrap();
        assert_eq!(catalog.boxes[0].bindings[0].endpoint, resolved.endpoint);
    }
}
