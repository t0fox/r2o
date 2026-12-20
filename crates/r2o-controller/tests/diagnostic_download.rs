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
        r.record(json!({"target":"node.example","outcome":"direct-clear","family":family}));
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
    assert_eq!(report["events"].as_array().unwrap().len(), 2);
    assert_eq!(report["samples"].as_array().unwrap().len(), 1);
    drop(recorders);
    fs::remove_dir_all(path).unwrap();
}
