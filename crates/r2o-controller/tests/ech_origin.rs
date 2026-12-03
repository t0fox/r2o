//! Полевая проверка ECH в новом соединении.

#![cfg(unix)]

use std::net::ToSocketAddrs;
use std::time::Duration;

const PUBLIC_NAME: &str = "cloudflare-ech.com";

#[test]
#[ignore = "живой ECH: нужен сетевой доступ и актуальный HTTPS RR"]
fn ech_live_origin_completes_the_application_exchange() {
    if std::env::var_os("R2O_ECH_LIVE").is_none() {
        return;
    }
    let origin = "crypto.cloudflare.com";
    let address = (origin, 443)
        .to_socket_addrs()
        .unwrap()
        .find(|address| address.is_ipv4())
        .unwrap();
    let config = r2o_controller::ech::resolve_ech_config(origin, None).unwrap();
    let outcome = r2o_controller::fetch::r2o_verify_probe_ech_origin_on(
        None,
        address.ip(),
        address.port(),
        Some(&config.public_name),
        Some(origin),
        Duration::from_secs(8),
        None,
        None,
        None,
    );
    println!(
        "live level={} name={} ech={} status={} complete={} body={} reason={}",
        outcome.level,
        outcome.name_ok,
        u8::from(outcome.ech_accepted),
        outcome.status,
        u8::from(outcome.body_complete),
        outcome.body_bytes,
        outcome.reason
    );
    assert_eq!(config.public_name, PUBLIC_NAME);
    assert!(outcome.ech_accepted);
    assert_eq!(outcome.name_ok, 1);
    assert_eq!(outcome.level, r2o_controller::live::R2O_VER_APPLICATION);
    assert!(outcome.body_complete);
}
