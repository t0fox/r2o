//! Separate process: the controller loads one immutable user policy at startup.
#![cfg(target_os = "linux")]

use r2o_controller::classify::{
    ClassifyOptions, TcpProbeBackend, Trigger, run_base_with_backend_progress,
};
use r2o_controller::discovery::{self, DiscoveryTarget};
use r2o_controller::response::{ResponseOptions, probe_response};
use r2o_core::control::SHAPE_MODERN;
use std::net::TcpListener;
use std::time::Duration;

fn probe(listener: &TcpListener, name: &str) -> bool {
    let addr = listener.local_addr().unwrap();
    let trigger = Trigger::tls13(name).unwrap();
    run_base_with_backend_progress(
        &addr.to_string(),
        &trigger,
        ClassifyOptions {
            repeats: 1,
            timeout: Duration::from_millis(40),
            allow_loopback: true,
            mark: Some(0),
            no_raw: true,
            ..Default::default()
        },
        &mut TcpProbeBackend,
        &mut |_, _, _, _| {},
    );
    listener.set_nonblocking(true).unwrap();
    match listener.accept() {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => false,
        Err(e) => panic!("{e}"),
    }
}

#[test]
fn video_dial_respects_name_and_user_networks_on_shared_addresses() {
    let dir = std::env::temp_dir().join(format!("r2o-video-exclusions-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    std::fs::create_dir(dir.join("lists")).unwrap();
    std::fs::write(dir.join("lists/ru-cidr.txt"), "127.0.0.0/8\n").unwrap();
    std::fs::write(
        dir.join("user-cidr.txt"),
        "127.0.0.2/31\n2001:db8:1::/48\nprivate.example\n",
    )
    .unwrap();
    discovery::load_exclusions(&dir.join("catalog")).unwrap();
    std::fs::remove_dir_all(dir).unwrap();

    let name = "rr2---sn-test.video.example";
    let shared = TcpListener::bind("127.0.0.1:0").unwrap();
    assert!(discovery::excluded(shared.local_addr().unwrap().ip()));
    assert!(!probe(&shared, "normal.example"));
    assert!(
        probe(&shared, name),
        "CDN target lost between admission and TCP connect"
    );
    assert!(!probe(&shared, "rr2---sn-test.private.example"));
    assert!(!probe(&shared, "normal.example"));
    // A neutral ClientHello must still use the original destination policy.
    let response = probe_response(
        "127.0.0.1",
        shared.local_addr().unwrap().port(),
        name,
        ResponseOptions {
            repeats: 1,
            timeout: Duration::from_millis(40),
            mark: Some(0),
        },
    );
    assert_eq!(response.probes, 2);
    assert!(shared.accept().is_ok());
    assert!(shared.accept().is_ok());
    let private = TcpListener::bind("127.0.0.2:0").unwrap();
    assert!(!probe(&private, name));
    let local6 = TcpListener::bind("[::1]:0").unwrap();
    assert!(probe(&local6, name));
    assert!(!probe(&local6, "r1---sn-test.private.example"));

    for (family, unresolved, denied, permitted) in [
        (4, "0.0.0.0:443", "127.0.0.2", "127.0.0.1"),
        (6, "[::]:443", "2001:db8:1::1", "2001:db8:2::1"),
    ] {
        let mut target = video_target(family);
        target.endpoint = unresolved.into();
        let resolved = discovery::resolve_unspecified_endpoint_with(&target, |_, _, _| {
            Ok(vec![denied.parse().unwrap(), permitted.parse().unwrap()])
        })
        .unwrap();
        assert_eq!(
            resolved
                .endpoint
                .parse::<std::net::SocketAddr>()
                .unwrap()
                .ip(),
            permitted.parse::<std::net::IpAddr>().unwrap()
        );
        target.endpoint = std::net::SocketAddr::new(denied.parse().unwrap(), 443).to_string();
        assert!(
            discovery::resolve_unspecified_endpoint_with(&target, |_, _, _| unreachable!())
                .is_err()
        );
    }
}

fn video_target(family: u8) -> DiscoveryTarget {
    DiscoveryTarget {
        host: "rr2---sn-test.video.example".into(),
        endpoint: if family == 4 {
            "192.0.2.3:443"
        } else {
            "[2001:db8:2::3]:443"
        }
        .into(),
        family,
        tcp_profile: 2,
        shape: SHAPE_MODERN,
    }
}
