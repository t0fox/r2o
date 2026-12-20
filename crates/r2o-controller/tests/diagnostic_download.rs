//! Exercise the real panel and both recorders in the same Linux process.
#![cfg(target_os = "linux")]

use r2o_controller::diagnostics::{Counts, Recorder};
use r2o_panel::server::{Config, handle_request};
use serde_json::{Value, json};
use std::fs;
use std::time::{Duration, Instant};

#[test]
fn export_includes_events_since_the_last_minute_sample() {
    let path = std::env::temp_dir().join(format!("r2o-export-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    let mut config = Config::default();
    config.state_dir = path.clone();
    config.control_enabled = true;
    let enabled=handle_request(&config,b"POST /api/diagnostics?enable HTTP/1.1\r\nHost: router.local\r\nOrigin: http://router.local\r\nContent-Length: 0\r\n\r\n");
    assert_eq!(enabled.status, 200);
    let dir = path.join("diagnostics");
    let mut recorders = [4, 6].map(|family| {
        let mut r = Recorder::new(dir.clone(), path.join("run"));
        r.configure_family(Some(family), family == 6);
        r.tick(Counts::default);
        for id in 1..=128 {
            r.record(json!({
                "target":"node.example",
                "outcome":"direct-clear",
                "family":family,
                "id":id,
                "reason_detail":"x".repeat(960)
            }));
        }
        r
    });
    let started = Instant::now();
    let response = std::thread::scope(|scope| {
        let response = scope.spawn(|| {
            handle_request(
                &config,
                b"GET /api/diagnostics?download HTTP/1.1\r\nHost: router.local\r\n\r\n",
            )
        });
        while !response.is_finished() {
            for r in &mut recorders {
                r.tick(|| Counts {
                    discovery_signals_received: 357,
                    ..Default::default()
                });
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        response.join().unwrap()
    });
    assert_eq!(response.status, 200);
    let report: Value = serde_json::from_slice(response.body.as_ref()).unwrap();
    eprintln!(
        "elapsed={:?} refresh={}",
        started.elapsed(),
        report["refresh"]
    );
    assert_eq!(report["refresh"]["status"], "ok");
    let request_id = &report["refresh"]["request_id"];
    assert!(request_id.is_u64());
    assert_eq!(report["runtime"]["request_id"], *request_id);
    for key in ["primary", "ipv6"] {
        let family = &report["controller_reports"][key];
        assert_eq!(family["request_id"], *request_id);
        assert_eq!(family["status"], "ok");
        assert_eq!(family["counters"]["discovery_signals_received"], 357);
    }
    let events = report["events"].as_array().unwrap();
    assert_eq!(events.len(), 256);
    for (family, source) in [(4, &report), (6, &report["ipv6_controller"])] {
        assert_eq!(source["event_capacity"], 128);
        assert_eq!(source["events_overwritten"], 0);
        let bytes = source["collection"]["event_bytes"].as_u64().unwrap();
        assert!((120 * 1024..=160 * 1024).contains(&bytes));
        let ids = events
            .iter()
            .filter(|row| row["family"] == family)
            .map(|row| row["id"].as_u64().unwrap());
        assert!(ids.eq(1..=128));
    }
    assert_eq!(report["samples"].as_array().unwrap().len(), 1);
    drop(recorders);
    fs::remove_dir_all(path).unwrap();
}
