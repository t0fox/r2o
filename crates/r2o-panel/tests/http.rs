use r2o_panel::server::{Config, handle_request, parse_config};
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

static NEXT_TEMP: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "r2o-panel-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn request(config: &Config, raw: &str) -> (u16, String, String) {
    let response = handle_request(config, raw.as_bytes());
    (
        response.status,
        response.content_type,
        String::from_utf8(response.body).unwrap(),
    )
}

#[test]
fn panel_default_bind_matches_d2o_config_and_server_fallback() {
    let d2o_default = include_str!("fixtures/d2o-panel-listen-default.txt")
        .lines()
        .find_map(|line| line.strip_prefix("PANEL_LISTEN="))
        .unwrap();
    assert_eq!(Config::default().panel_listen, d2o_default);
}

#[cfg(unix)]
#[test]
fn diagnostics_api_matches_d2o_opt_in_download_and_same_origin_contract() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new();
    let state = temp.file("state");
    fs::create_dir(&state).unwrap();
    let mut config = Config::default();
    config.state_dir = state.clone();
    config.control_enabled = true;

    let disabled = handle_request(
        &config,
        b"GET /api/diagnostics?report HTTP/1.1\r\nHost: router.local\r\n\r\n",
    );
    assert_eq!(disabled.status, 200);
    assert_eq!(disabled.body, br#"{"enabled":false}"#);
    assert!(
        disabled
            .headers
            .iter()
            .any(|(name, value)| name == "Cache-Control" && value == "no-store")
    );

    let forged = handle_request(
        &config,
        b"POST /api/diagnostics?enable HTTP/1.1\r\nHost: router.local\r\nOrigin: http://attacker.local\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(forged.status, 403);

    let enabled = handle_request(
        &config,
        b"POST /api/diagnostics?enable HTTP/1.1\r\nHost: router.local\r\nOrigin: http://router.local\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(enabled.status, 200);
    let dir = state.join("diagnostics");
    assert_eq!(
        fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(dir.join("enabled"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let pending = handle_request(
        &config,
        b"GET /api/diagnostics?report HTTP/1.1\r\nHost: router.local\r\n\r\n",
    );
    assert_eq!(pending.status, 503);
    assert_eq!(pending.body, br#"{"enabled":true,"pending":true}"#);
    fs::write(
        dir.join("report.json"),
        br#"{"schema":1,"events":[],"samples":[]}"#,
    )
    .unwrap();
    let download = handle_request(
        &config,
        b"GET /api/diagnostics?download HTTP/1.1\r\nHost: router.local\r\n\r\n",
    );
    assert_eq!(download.status, 200);
    assert!(download.headers.iter().any(
        |(name, value)| name == "Content-Disposition" && value.contains("r2o-diagnostics.json")
    ));
    assert!(
        download
            .headers
            .iter()
            .any(|(name, value)| name == "Cache-Control" && value == "no-store")
    );

    let disabled = handle_request(
        &config,
        b"POST /api/diagnostics?disable HTTP/1.1\r\nHost: router.local\r\nOrigin: http://router.local\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(disabled.status, 200);
    assert!(!dir.join("enabled").exists());
    assert!(!dir.join("report.json").exists());
}

#[test]
#[ignore = "C/Rust differential fixture"]
fn d2o_diagnostics_default_query_trace() {
    let state = std::env::var_os("R2O_PANEL_DIAGNOSTICS_STATE_DIR")
        .expect("test must provide the E: diagnostics state directory");
    let c_trace = std::env::var_os("R2O_PANEL_DIAGNOSTICS_C_TRACE")
        .expect("test must provide the C oracle trace");
    let rust_trace = std::env::var_os("R2O_PANEL_DIAGNOSTICS_TRACE_OUTPUT")
        .expect("test must provide the Rust trace output path");
    let mut config = Config::default();
    config.state_dir = PathBuf::from(state);
    config.control_enabled = true;

    let requests = [
        "GET /api/diagnostics HTTP/1.1\r\nHost: router.local\r\n\r\n",
        "GET /api/diagnostics? HTTP/1.1\r\nHost: router.local\r\n\r\n",
        "GET /api/diagnostics?status HTTP/1.1\r\nHost: router.local\r\n\r\n",
        "GET /api/diagnostics?download HTTP/1.1\r\nHost: router.local\r\n\r\n",
        "GET /api/diagnostics?unknown HTTP/1.1\r\nHost: router.local\r\n\r\n",
        "POST /api/diagnostics?disable HTTP/1.1\r\nHost: router.local\r\nOrigin: http://router.local\r\nContent-Length: 0\r\n\r\n",
        "GET /api/diagnostics HTTP/1.1\r\nHost: router.local\r\n\r\n",
        "POST /api/diagnostics?enable HTTP/1.1\r\nHost: router.local\r\nOrigin: http://router.local\r\nContent-Length: 0\r\n\r\n",
        "POST /api/diagnostics?bogus HTTP/1.1\r\nHost: router.local\r\nOrigin: http://router.local\r\nContent-Length: 0\r\n\r\n",
        "POST /api/diagnostics?enable HTTP/1.1\r\nHost: router.local\r\nContent-Length: 0\r\n\r\n",
    ];
    let mut trace = String::new();
    for request_line in requests {
        let (status, _, body) = request(&config, request_line);
        trace.push_str(&format!("{status}\n{body}\n"));
    }
    fs::write(rust_trace, &trace).unwrap();
    let c_trace = PathBuf::from(c_trace);
    let c_output = fs::read_to_string(&c_trace)
        .unwrap_or_else(|error| panic!("cannot read C trace {:?}: {error}", c_trace));
    assert_eq!(trace, c_output);
}

#[cfg(unix)]
#[test]
fn z2kow_tunnel_routes_follow_telegram_contract() {
    let mut config = Config::default();
    config.control_enabled = true;
    config.config_path = PathBuf::from("/nonexistent/r2o-panel-test-config");

    let (status, _, body) = request(
        &config,
        "POST /tunnel/enable HTTP/1.1\r\nHost: localhost:8090\r\nOrigin: http://localhost:8090\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(status, 409);
    assert!(body.contains("TG_MODE=local"));

    config.control_enabled = false;
    let (status, _, _) = request(
        &config,
        "POST /tunnel/disable HTTP/1.1\r\nHost: localhost:8090\r\nOrigin: http://localhost:8090\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(status, 403);
    config.control_enabled = true;

    let (status, _, body) = request(
        &config,
        "GET /tunnel/check HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert!(body.contains("not_checked") || body.contains("state"));

    let mut config = Config::default();
    config.telegram_stats_path = PathBuf::from("/nonexistent/r2o-stats.sock");
    let (status, _, body) = request(
        &config,
        "GET /tunnel/stats HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(status, 503);
    assert!(body.contains("не вернул статистику"));
}

#[cfg(unix)]
#[test]
fn tunnel_stats_returns_z2kow_snapshot() {
    use std::io::{Read, Write};
    use std::net::Shutdown;
    use std::os::unix::net::UnixListener;

    let directory = TempDir::new();
    let path = directory.file("stats.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let payload = br#"{"active_connections":1,"max_connections":64,"accepted_connections":9,"process_started_at":1800000000,"active_sessions":[],"route_sessions_truncated":false,"connections_started":9,"bytes_from_clients":1234,"bytes_from_upstreams":5678,"wss_attempts":8,"wss_failures":2,"wss_responses":5,"cf_wss_responses":3}"#.to_vec();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0u8; 9];
        stream.read_exact(&mut request).unwrap();
        stream.write_all(&payload).unwrap();
        let _ = stream.shutdown(Shutdown::Write);
    });
    let mut config = Config::default();
    config.telegram_stats_path = path;
    let (status, _, body) = request(
        &config,
        "GET /tunnel/stats HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(status, 200);
    let stats: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(stats["active_connections"], 1);
    server.join().unwrap();
}

#[test]
fn status_without_live_file_returns_the_panel_contract() {
    let mut config = Config::default();
    config.live_path =
        std::env::temp_dir().join(format!("r2o-missing-live-{}", std::process::id()));
    let (status, content_type, body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert!(content_type.starts_with("application/json"));
    let value: Value = serde_json::from_str(&body).unwrap();
    assert!(value["snapshot"].is_object());
    assert!(value["knowledge"].is_object());
    assert_eq!(value["knowledge"]["linked"], false);
    assert_eq!(value["knowledge"]["boxes"], serde_json::json!([]));
    for counter in ["targets", "confirms", "probes_used", "client_unfit"] {
        assert_eq!(
            value["knowledge"][counter],
            Value::from(0),
            "{counter} uses D2O's unavailable-state sentinel"
        );
    }
    assert_eq!(value["snapshot"]["controls_enabled"], false);
}

#[test]
fn status_reports_configured_release_metadata() {
    let mut config = Config::default();
    config.version = "R2O 19.11.2026 (test)".into();
    config.commit = "0123456789abcdef".into();
    config.built = "2026-11-19T17:00:00Z".into();
    config.live_path =
        std::env::temp_dir().join(format!("r2o-missing-live-meta-{}", std::process::id()));
    let (status, _, body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(status, 200);
    let value: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["snapshot"]["version"], "R2O 19.11.2026 (test)");
    assert_eq!(value["snapshot"]["commit"], "0123456789abcdef");
    assert_eq!(value["snapshot"]["built"], "2026-11-19T17:00:00Z");
}

#[test]
#[ignore = "run through scripts/test-panel-live-status-size-differential.sh"]
fn d2o_status_live_file_size_limit_matches_rust_route() {
    let live_path: PathBuf = std::env::var_os("R2O_PANEL_LIVE_SIZE_PATH")
        .expect("test helper provides an oversized live snapshot")
        .into();
    let mut config = Config::default();
    config.live_path = live_path;
    let (status, _, body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    let rust_value: Value = serde_json::from_str(&body).unwrap();
    let c_value: Value = serde_json::from_slice(
        &fs::read(
            std::env::var_os("R2O_PANEL_LIVE_SIZE_C_BODY")
                .expect("test helper provides the D2O status body"),
        )
        .unwrap(),
    )
    .unwrap();
    let rust_catalog_at = rust_value["knowledge"]["catalog_at"].clone();
    let c_catalog_at = c_value["knowledge"]["catalog_at"].clone();
    let trace = format!("{status}\n{rust_catalog_at}\n");
    if let Some(path) = std::env::var_os("R2O_PANEL_LIVE_SIZE_TRACE_OUTPUT") {
        fs::write(path, &trace).unwrap();
    }
    assert_eq!(status, 200);
    assert_eq!(c_catalog_at, rust_catalog_at);
    assert_eq!(c_catalog_at, "");
}

#[cfg(unix)]
#[test]
fn status_accepts_rust_telegram_stats_snapshot() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    let temp = TempDir::new();
    let socket_path = temp.file("telegram-stats.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();
    let stats = serde_json::json!({
        "process_started_at": 1_800_000_000_u64,
        "listener_ready": true,
        "active_connections": 1,
        "active_sessions": [{
            "id": 1,
            "dc": 2,
            "is_media": false,
            "stage": "upstream_ready",
            "direct_state": "connected",
            "direct_transport": "direct_wss",
            "fallback_state": "idle",
            "fallback_transport": null,
            "selected_transport": "direct_wss",
            "telegram_response_seen": true,
            "events": []
        }],
        "route_sessions_truncated": false,
        "max_connections": 128,
        "accepted_connections": 7,
        "wss_established": 5,
        "mtproto_success": 4,
        "mtproto_failure": 1,
        "last_mtproto_response_at": 1_800_000_001_u64,
        "dc_map": {"generation": 1, "fetched_at": 1, "freshness_seconds": 5},
        "cf_domain_pool": {"domains": [], "fetched_at": 1, "freshness_seconds": 5},
        "workers": {},
        "sessions_by_dc_transport": {"dc2:direct-wss": 4},
        "failures": {"tls": 1},
        "ttfb": {},
        "rss_kib": 1024,
        "rss_hwm_kib": 2048
    });
    let encoded = serde_json::to_vec(&stats).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0; 32];
        let _ = stream.read(&mut request).unwrap();
        stream.write_all(&encoded).unwrap();
    });
    let mut config = Config::default();
    config.telegram_stats_path = socket_path;
    let (_, _, body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    server.join().unwrap();
    let value: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["snapshot"]["telegram_stats"]["mtproto_success"], 4);
    assert_eq!(
        value["snapshot"]["telegram_stats"]["ttfb"],
        serde_json::json!({})
    );
}

#[cfg(unix)]
#[test]
#[ignore = "run through scripts/test-panel-telegram-stats-size-differential.sh"]
fn d2o_telegram_stats_size_limit_matches_rust_route() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    for suffix in ["", "_LIMIT"] {
        let socket_path: PathBuf =
            std::env::var_os(format!("R2O_PANEL_TELEGRAM_STATS_SIZE{suffix}_SOCKET"))
                .expect("test helper provides the stats socket path")
                .into();
        let stats_path = std::env::var_os(format!("R2O_PANEL_TELEGRAM_STATS_SIZE{suffix}_DATA"))
            .expect("test helper provides the shared stats snapshot");
        let encoded = fs::read(stats_path).unwrap();
        assert!(encoded.len() > 8192 && encoded.len() <= 131_071);
        let listener = UnixListener::bind(&socket_path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 32];
            stream.read_exact(&mut request[..9]).unwrap();
            assert_eq!(&request[..9], b"snapshot\n");
            stream.write_all(&encoded).unwrap();
        });
        let mut config = Config::default();
        config.telegram_stats_path = socket_path;
        let (status, _, body) = request(
            &config,
            "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        server.join().unwrap();
        let rust_value: Value = serde_json::from_str(&body).unwrap();
        let c_stats: Value = serde_json::from_slice(
            &fs::read(
                std::env::var_os(format!("R2O_PANEL_TELEGRAM_STATS_SIZE{suffix}_C_BODY"))
                    .expect("test helper provides the D2O stats response"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(status, 200);
        let rust_stats = &rust_value["snapshot"]["telegram_stats"];
        assert!(
            rust_stats == &c_stats,
            "D2O stats length={}, Rust stats length={}, case={suffix:?}",
            serde_json::to_vec(&c_stats).unwrap().len(),
            serde_json::to_vec(rust_stats).unwrap().len()
        );
        assert_eq!(rust_stats.is_object(), suffix.is_empty());
    }
}

#[test]
fn control_requires_same_origin() {
    let mut config = Config::default();
    config.control_enabled = true;
    let (status, _, _) = request(
        &config,
        "POST /api/control/start HTTP/1.1\r\nHost: router.local\r\nOrigin: http://attacker.local\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(status, 403);
}

#[test]
fn telegram_start_failure_is_reported_as_stopped_like_d2o() {
    let temp = TempDir::new();
    let config_path = temp.file("config");
    fs::write(&config_path, "TG_ENABLED=1\nTG_MODE=local\n").unwrap();
    let telegram_status_path = temp.file("telegram.status");
    fs::write(&telegram_status_path, "error\n").unwrap();
    let mut config = Config::default();
    config.config_path = config_path;
    config.telegram_status_path = telegram_status_path.clone();
    config.telegram_pid_path = temp.file("missing-telegram.pid");

    let (status, _, body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(status, 200);
    let value: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["snapshot"]["telegram_running"], false);
    // D2O отдаёт `stopped` при отсутствующем PID, даже если status-файл
    // содержит `error`; исходный файл не перезаписывается.
    assert_eq!(value["snapshot"]["telegram_status"], "stopped");
    assert_eq!(fs::read_to_string(telegram_status_path).unwrap(), "error\n");
}

#[test]
fn control_routes_reject_get() {
    let (status, _, _) = request(
        &Config::default(),
        "GET /api/control/start HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(status, 405);
}

#[test]
fn root_serves_panel_layout_without_non_d2o_settings_controls() {
    let temp = TempDir::new();
    let mut config = Config::default();
    config.asset_dir = temp.file("missing-assets");
    let (status, content_type, body) =
        request(&config, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert_eq!(status, 200);
    assert!(content_type.starts_with("text/html"));
    assert!(body.contains("<!doctype html") || body.contains("<!DOCTYPE html"));
    assert!(body.contains(r#"<main id="app">"#));
    assert!(body.contains("id=\"diagnostics\""));
    assert!(body.contains("id=\"diagnostic-memory-title\">История памяти<"));
    assert!(body.contains("id=\"diagnostic-memory-process\""));
    assert!(body.contains("id=\"diagnostic-process-tables\""));
    assert!(!body.contains("id=\"diagnostic-memory-title\">Память контроллера IPv4<"));
    assert!(!body.contains("href=\"#r2o-settings\""));
    assert!(!body.contains("id=\"r2o-settings\""));
    assert!(!body.contains("id=\"r2o-settings-form\""));
    let (status, _, _) = request(
        &Config::default(),
        "GET /api/config HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(
        status, 404,
        "панель не должна предоставлять API управления настройками"
    );
}

#[test]
#[ignore = "run through scripts/test-panel-update-state-differential.sh"]
fn d2o_update_state_matches_rust_route() {
    let env = |name: &str| {
        std::env::var(name).unwrap_or_else(|_| panic!("missing {name} from differential script"))
    };
    let body = |path: &str| fs::read_to_string(path).unwrap();
    let updater = env("R2O_PANEL_UPDATE_UPDATER");
    let valid = env("R2O_PANEL_UPDATE_STATE_VALID");
    let invalid = env("R2O_PANEL_UPDATE_STATE_INVALID");
    let broken = env("R2O_PANEL_UPDATE_STATE_BROKEN");
    let absent_c = body(&env("R2O_PANEL_UPDATE_ABSENT_C"));
    let never_c = body(&env("R2O_PANEL_UPDATE_NEVER_C"));
    let valid_c = body(&env("R2O_PANEL_UPDATE_VALID_C"));
    let invalid_c = body(&env("R2O_PANEL_UPDATE_INVALID_C"));
    let broken_c = body(&env("R2O_PANEL_UPDATE_BROKEN_C"));

    let temp = TempDir::new();
    let missing_updater = temp.file("missing-updater");
    let missing_manager = temp.file("missing-manager");
    let get = |config: &Config| {
        let (status, _, body) = request(
            config,
            "GET /api/update HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert_eq!(status, 200);
        body
    };

    let mut config = Config::default();
    config.updater_path = missing_updater;
    config.manager_path = missing_manager.clone();
    assert_eq!(get(&config), absent_c);

    config.updater_path = updater.clone().into();
    config.update_state_path = temp.file("missing-state.json");
    assert_eq!(get(&config), never_c);

    for (state, expected) in [(valid, valid_c), (invalid, invalid_c), (broken, broken_c)] {
        config.update_state_path = state.into();
        assert_eq!(get(&config), expected);
    }
}

#[test]
fn updater_absence_is_reported_as_json() {
    let mut config = Config::default();
    config.updater_path =
        std::env::temp_dir().join(format!("r2o-no-updater-{}", std::process::id()));
    let (status, content_type, body) = request(
        &config,
        "GET /api/update HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert!(content_type.starts_with("application/json"));
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["absent"],
        true
    );
}

#[cfg(unix)]
#[test]
fn installed_manager_exposes_update_state_and_drives_update_actions() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new();
    let manager = temp.file("r2o-manager");
    let arguments = temp.file("manager-arguments");
    let finish_check = temp.file("finish-check");
    fs::write(
        &manager,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\ni=0; while [ ! -e '{}' ] && [ $i -lt 150 ]; do sleep .02; i=$((i+1)); done\n",
            arguments.display(), finish_check.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&manager, fs::Permissions::from_mode(0o700)).unwrap();
    let root = temp.file("install-root");
    let service_arguments = temp.file("service-arguments");
    let service = temp.file("S99r2o");
    fs::write(
        &service,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\n",
            service_arguments.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&service, fs::Permissions::from_mode(0o700)).unwrap();
    let mut config = Config::default();
    config.manager_path = manager;
    config.manager_root = root.clone();
    config.update_state_path = root.join("state/update.json");
    config.service_path = service.clone();
    config.control_enabled = true;

    let (status, _, body) = request(
        &config,
        "GET /api/update HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["never"], true);

    let (status, _, body) = request(
        &config,
        "POST /api/control/update-check HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(status, 202);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["ok"], true);
    let deadline = Instant::now() + Duration::from_secs(2);
    while !arguments.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        fs::read_to_string(arguments).unwrap(),
        format!("update-check\n--root\n{}\n", root.display())
    );

    for action in [
        "update-auto-on",
        "update-auto-off",
        "meta-protection-on",
        "meta-protection-off",
        "meta-product/whatsapp/off",
    ] {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let (status, _, body) = request(
                &config,
                &format!(
                    "POST /api/control/{action} HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\nContent-Length: 0\r\n\r\n"
                ),
            );
            if status == 202 {
                break;
            }
            assert_eq!(status, 409, "{body}");
            assert!(Instant::now() < deadline, "service action stayed busy");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while !fs::read_to_string(&service_arguments)
        .is_ok_and(|args| args.contains("meta-protection-product\nwhatsapp\noff\n"))
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(10));
    }
    fs::write(&finish_check, []).unwrap();
    let service_log = fs::read_to_string(&service_arguments).unwrap();
    assert!(service_log.contains("update-auto-on\n"));
    assert!(service_log.contains("update-auto-off\n"));
    assert!(service_log.contains("meta-protection-on\n"));
    assert!(service_log.contains("meta-protection-off\n"));
    assert!(service_log.contains("meta-protection-product\nwhatsapp\noff\n"));
    let (status, _, _) = request(
        &config,
        "POST /api/control/meta-product/whatsapp/bad HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(status, 404);

    let mut install_config = Config::default();
    install_config.manager_path = config.manager_path.clone();
    install_config.manager_root = root;
    install_config.service_path = service;
    install_config.control_enabled = true;
    let (status, _, _) = request(
        &install_config,
        "POST /api/control/update-install HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(status, 202);
    let deadline = Instant::now() + Duration::from_secs(2);
    while !fs::read_to_string(&service_arguments)
        .is_ok_and(|arguments| arguments.ends_with("update-install\n"))
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        fs::read_to_string(service_arguments)
            .unwrap()
            .ends_with("update-install\n")
    );
}

#[cfg(unix)]
#[test]
#[ignore = "run through scripts/test-panel-control-response-differential.sh"]
fn d2o_control_action_response_trace() {
    let service = std::env::var_os("R2O_PANEL_CONTROL_SERVICE")
        .expect("test helper provides a fake service")
        .into();
    let mut config = Config::default();
    config.service_path = service;
    config.control_enabled = true;
    config.mode = "apply".into();

    let stop_request = "POST /api/control/stop HTTP/1.1\r\nHost: localhost:8090\r\nOrigin: http://localhost:8090\r\nContent-Length: 0\r\n\r\n";
    let start_request = "POST /api/control/start HTTP/1.1\r\nHost: localhost:8090\r\nOrigin: http://localhost:8090\r\nContent-Length: 0\r\n\r\n";
    let mut responses: Vec<(u16, String)> = Vec::new();
    {
        let mut run = |config: &Config, request_line: &str| {
            let (status, _, body) = request(config, request_line);
            responses.push((status, body.trim_end_matches(['\n', '\r']).to_owned()));
        };
        run(&config, stop_request);
        run(&config, stop_request);
        config.service_path.clear();
        run(&config, stop_request);
        run(
            &config,
            "POST /api/control/bogus HTTP/1.1\r\nHost: localhost:8090\r\nOrigin: http://localhost:8090\r\nContent-Length: 0\r\n\r\n",
        );
        config.control_enabled = false;
        run(&config, stop_request);
        config.control_enabled = true;
        run(
            &config,
            "POST /api/control/stop HTTP/1.1\r\nHost: localhost:8090\r\nOrigin: http://evil.example\r\nContent-Length: 0\r\n\r\n",
        );
        config.mode = "off".into();
        run(&config, start_request);
        config.mode = "apply".into();
        config.config_path = PathBuf::from("/nonexistent/r2o-panel-test-config");
        run(
            &config,
            "POST /api/control/telegram-enable HTTP/1.1\r\nHost: localhost:8090\r\nOrigin: http://localhost:8090\r\nContent-Length: 0\r\n\r\n",
        );
        config.config_path = PathBuf::new();
        run(
            &config,
            "POST /api/control/stop HTTP/1.1\r\nHost: localhost:8090\r\nOrigin: http://localhost:8090\r\nContent-Length: 1\r\n\r\nx",
        );
        run(
            &config,
            "POST /api/control/stop HTTP/1.1\r\nHost: localhost:8090\r\nOrigin: http://localhost:8090\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        );
        run(
            &config,
            "GET /api/control/stop HTTP/1.1\r\nHost: localhost:8090\r\n\r\n",
        );
    }
    let trace = responses
        .iter()
        .map(|(status, body)| format!("{status}\n{body}\n"))
        .collect::<String>();
    println!("{trace}");
    #[derive(Debug, PartialEq)]
    enum TraceBody {
        Json(Value),
        Text(String),
    }
    let parse_trace = |trace: &str| {
        let lines = trace.lines().collect::<Vec<_>>();
        assert_eq!(lines.len() % 2, 0, "control response trace has pairs");
        lines
            .chunks_exact(2)
            .map(|pair| {
                let body = match serde_json::from_str::<Value>(pair[1]) {
                    Ok(value) => TraceBody::Json(value),
                    Err(_) => TraceBody::Text(pair[1].to_owned()),
                };
                (pair[0].parse::<u16>().unwrap(), body)
            })
            .collect::<Vec<_>>()
    };
    if let Some(path) = std::env::var_os("R2O_PANEL_CONTROL_TRACE_OUTPUT") {
        fs::write(path, &trace).unwrap();
    }
    let c_path = std::env::var_os("R2O_PANEL_CONTROL_C_TRACE")
        .expect("test helper provides the D2O C trace");
    let c_trace = fs::read_to_string(c_path).unwrap();
    assert_eq!(parse_trace(&c_trace), parse_trace(&trace));
    assert_eq!(responses[0].0, 202);
    assert_eq!(responses[1].0, 409);
    assert_eq!(responses[2].0, 500);
}

#[cfg(unix)]
#[test]
#[ignore = "run through scripts/test-panel-telegram-config-gate-differential.sh"]
fn d2o_telegram_config_gate_trace() {
    let service_path: PathBuf = std::env::var_os("R2O_PANEL_TG_CONFIG_SERVICE")
        .expect("test helper provides the fake service")
        .into();

    let parse_trace = |trace: &str| {
        let mut lines = trace.lines();
        let status = lines.next().unwrap().parse::<u16>().unwrap();
        let body = serde_json::from_str::<Value>(lines.next().unwrap()).unwrap();
        assert!(lines.next().is_none(), "config gate trace has two lines");
        (status, body)
    };
    let cases = [
        (
            "malformed_quote",
            "R2O_PANEL_TG_CONFIG_QUOTE_PATH",
            "R2O_PANEL_TG_CONFIG_C_QUOTE_TRACE",
            409,
        ),
        (
            "long_physical_line",
            "R2O_PANEL_TG_CONFIG_LONG_LINE_PATH",
            "R2O_PANEL_TG_CONFIG_C_LONG_LINE_TRACE",
            409,
        ),
        (
            "non_utf8_unrelated_value",
            "R2O_PANEL_TG_CONFIG_NONUTF8_PATH",
            "R2O_PANEL_TG_CONFIG_C_NONUTF8_TRACE",
            202,
        ),
    ];
    let mut traces = Vec::new();
    for &(name, config_var, _, _) in &cases {
        let mut config = Config::default();
        config.config_path = std::env::var_os(config_var)
            .unwrap_or_else(|| panic!("test helper provides {config_var}"))
            .into();
        config.service_path = service_path.clone();
        config.control_enabled = true;
        let response = request(
            &config,
            "POST /api/control/telegram-enable HTTP/1.1\r\nHost: localhost:8090\r\nOrigin: http://localhost:8090\r\nContent-Length: 0\r\n\r\n",
        );
        let trace = format!("{}\n{}\n", response.0, response.2);
        traces.push((name, response, trace));
    }
    let combined = traces
        .iter()
        .map(|(name, _, trace)| format!("{name}\n{trace}"))
        .collect::<String>();
    println!("{combined}");
    fs::write(
        std::env::var_os("R2O_PANEL_TG_CONFIG_TRACE_OUTPUT")
            .expect("test helper provides the Rust trace path"),
        &combined,
    )
    .unwrap();
    for ((name, response, trace), (expected_name, _, c_trace_var, expected_status)) in
        traces.iter().zip(cases)
    {
        assert_eq!(*name, expected_name);
        let c_trace = fs::read_to_string(
            std::env::var_os(c_trace_var)
                .unwrap_or_else(|| panic!("test helper provides {c_trace_var}")),
        )
        .unwrap();
        assert_eq!(
            parse_trace(&c_trace),
            parse_trace(trace),
            "C/Rust config gate differs for {name}"
        );
        assert_eq!(response.0, expected_status, "unexpected status for {name}");
    }
}

#[cfg(unix)]
#[test]
#[ignore = "run through scripts/test-panel-workers-busy-differential.sh"]
fn d2o_worker_busy_response_does_not_persist_new_domains() {
    let service = std::env::var_os("R2O_PANEL_WORKER_SERVICE")
        .expect("test helper provides a fake service")
        .into();
    let config_path = PathBuf::from(
        std::env::var_os("R2O_PANEL_WORKER_CONFIG").expect("test helper provides a config file"),
    );
    let mut config = Config::default();
    config.service_path = service;
    config.config_path = config_path;
    config.control_enabled = true;

    let stop = request(
        &config,
        "POST /api/control/stop HTTP/1.1\r\nHost: localhost:8090\r\nOrigin: http://localhost:8090\r\nContent-Length: 0\r\n\r\n",
    );
    let body = r#"{"domains":["new.example"]}"#;
    let worker_request = format!(
        "POST /api/telegram/workers HTTP/1.1\r\nHost: localhost:8090\r\nOrigin: http://localhost:8090\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    let workers = request(&config, &worker_request);
    let current_config = fs::read_to_string(&config.config_path).unwrap();
    let normalized_config = current_config.replace('\n', "|");
    let trace = format!(
        "{}\n{}\n{}\n{}\nconfig:{}\n",
        stop.0, stop.2, workers.0, workers.2, normalized_config
    );
    println!("{trace}");
    if let Some(path) = std::env::var_os("R2O_PANEL_WORKER_TRACE_OUTPUT") {
        fs::write(path, &trace).unwrap();
    }
    let c_trace = fs::read_to_string(
        std::env::var_os("R2O_PANEL_WORKER_C_TRACE").expect("test helper provides the D2O C trace"),
    )
    .unwrap();
    let parse_trace = |trace: &str| {
        let lines = trace.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 5, "worker busy trace has five lines");
        let responses = lines[..4]
            .chunks_exact(2)
            .map(|pair| {
                (
                    pair[0].parse::<u16>().unwrap(),
                    serde_json::from_str::<Value>(pair[1]).unwrap(),
                )
            })
            .collect::<Vec<_>>();
        (responses, lines[4].to_owned())
    };
    assert_eq!(parse_trace(&c_trace), parse_trace(&trace));
    assert_eq!(stop.0, 202);
    assert_eq!(workers.0, 409);
    assert_eq!(
        current_config,
        "MODE=apply\nTG_CF_WORKER_DOMAIN=old.example\n"
    );
}

#[cfg(unix)]
#[test]
#[ignore = "run through scripts/test-panel-workers-config-differential.sh"]
fn d2o_worker_config_read_ignores_non_domain_bytes() {
    let config_path = std::env::var_os("R2O_PANEL_WORKER_CONFIG")
        .expect("test helper provides a config file")
        .into();
    let mut config = Config::default();
    config.config_path = config_path;

    let response = request(
        &config,
        "GET /api/telegram/workers HTTP/1.1\r\nHost: localhost:8090\r\n\r\n",
    );
    let trace = format!("{}\n{}\n", response.0, response.2);
    println!("{trace}");
    if let Some(path) = std::env::var_os("R2O_PANEL_WORKER_TRACE_OUTPUT") {
        fs::write(path, &trace).unwrap();
    }
    let c_trace = fs::read_to_string(
        std::env::var_os("R2O_PANEL_WORKER_C_TRACE").expect("test helper provides the D2O C trace"),
    )
    .unwrap();
    let parse = |trace: &str| {
        let mut lines = trace.lines();
        let status = lines.next().unwrap().parse::<u16>().unwrap();
        let body: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
        assert!(lines.next().is_none());
        (status, body)
    };
    assert_eq!(parse(&c_trace), parse(&trace));
    assert_eq!(response.0, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&response.2).unwrap()["domains"],
        serde_json::json!(["old.example"])
    );
}

#[cfg(unix)]
#[test]
#[ignore = "run through scripts/test-panel-workers-config-size-differential.sh"]
fn d2o_worker_config_size_limit_matches_rust_route() {
    let config_path = std::env::var_os("R2O_PANEL_WORKER_SIZE_CONFIG")
        .expect("test helper provides an oversized config file")
        .into();
    let mut config = Config::default();
    config.config_path = config_path;

    let response = request(
        &config,
        "GET /api/telegram/workers HTTP/1.1\r\nHost: localhost:8090\r\n\r\n",
    );
    let trace = format!("{}\n{}\n", response.0, response.2);
    println!("{trace}");
    if let Some(path) = std::env::var_os("R2O_PANEL_WORKER_SIZE_TRACE_OUTPUT") {
        fs::write(path, &trace).unwrap();
    }
    let c_trace = fs::read_to_string(
        std::env::var_os("R2O_PANEL_WORKER_SIZE_C_TRACE")
            .expect("test helper provides the D2O C response"),
    )
    .unwrap();
    let parse = |trace: &str| {
        let mut lines = trace.lines();
        let status = lines.next().unwrap().parse::<u16>().unwrap();
        let body: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
        assert!(lines.next().is_none());
        (status, body)
    };
    assert_eq!(parse(&c_trace), parse(&trace));
    assert_eq!(response.0, 500);
}

#[cfg(unix)]
#[test]
#[ignore = "run through scripts/test-panel-workers-config-size-differential.sh"]
fn d2o_worker_config_write_size_limit_matches_rust_route() {
    let config_path: PathBuf = std::env::var_os("R2O_PANEL_WORKER_SIZE_WRITE_CONFIG")
        .expect("test helper provides a copy of the oversized config")
        .into();
    let mut config = Config::default();
    config.config_path = config_path.clone();
    config.service_path = std::env::var_os("R2O_PANEL_WORKER_SIZE_WRITE_SERVICE")
        .expect("test helper provides a missing service path")
        .into();
    config.control_enabled = true;

    let body = r#"{"domains":["New.Example"],"note":"Привет"}"#;
    let raw = format!(
        "POST /api/telegram/workers HTTP/1.1\r\nHost: localhost:8090\r\nOrigin: http://localhost:8090\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let response = request(&config, &raw);
    let saved = fs::read(config_path).unwrap();
    let config_prefix = saved
        .iter()
        .take(4095)
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let trace = format!("{}\n{}\nconfig:{config_prefix}\n", response.0, response.2);
    if let Some(path) = std::env::var_os("R2O_PANEL_WORKER_SIZE_WRITE_TRACE_OUTPUT") {
        fs::write(path, &trace).unwrap();
    }
    let c_trace = fs::read_to_string(
        std::env::var_os("R2O_PANEL_WORKER_SIZE_WRITE_C_TRACE")
            .expect("test helper provides the D2O C response and config prefix"),
    )
    .unwrap();
    let parse = |trace: &str| {
        let mut lines = trace.lines();
        let status = lines.next().unwrap().parse::<u16>().unwrap();
        let body: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
        let config_prefix = lines.next().unwrap().to_owned();
        assert!(lines.next().is_none());
        (status, body, config_prefix)
    };
    assert_eq!(parse(&trace), parse(&c_trace));
    assert_eq!(response.0, 500);
}

#[cfg(unix)]
#[test]
#[ignore = "run through scripts/test-panel-workers-json-differential.sh"]
fn d2o_worker_json_accepts_utf8_unknown_properties() {
    let service = std::env::var_os("R2O_PANEL_WORKER_SERVICE")
        .expect("test helper provides a fake service")
        .into();
    let config_path = std::env::var_os("R2O_PANEL_WORKER_CONFIG")
        .expect("test helper provides a config file")
        .into();
    let mut config = Config::default();
    config.service_path = service;
    config.config_path = config_path;
    config.control_enabled = true;

    let body = r#"{"domains":["New.Example"],"note":"Привет"}"#;
    let raw = format!(
        "POST /api/telegram/workers HTTP/1.1\r\nHost: localhost:8090\r\nOrigin: http://localhost:8090\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let response = request(&config, &raw);
    let saved = fs::read(&config.config_path).unwrap();
    let config_hex = saved
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let trace = format!("{}\n{}\nconfig:{}\n", response.0, response.2, config_hex);
    println!("{trace}");
    if let Some(path) = std::env::var_os("R2O_PANEL_WORKER_TRACE_OUTPUT") {
        fs::write(path, &trace).unwrap();
    }
    let c_trace = fs::read_to_string(
        std::env::var_os("R2O_PANEL_WORKER_C_TRACE").expect("test helper provides the D2O C trace"),
    )
    .unwrap();
    let parse = |trace: &str| {
        let lines = trace.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 3, "worker JSON trace has three lines");
        (
            lines[0].parse::<u16>().unwrap(),
            serde_json::from_str::<Value>(lines[1]).unwrap(),
            lines[2].to_owned(),
        )
    };
    assert_eq!(parse(&c_trace), parse(&trace));
    assert_eq!(response.0, 202);
    assert!(
        saved
            .windows(b"TG_CF_WORKER_DOMAIN=new.example\n".len())
            .any(|window| window == b"TG_CF_WORKER_DOMAIN=new.example\n")
    );
}

#[cfg(unix)]
#[test]
#[ignore = "run through scripts/test-panel-workers-config-write-differential.sh"]
fn d2o_worker_config_write_preserves_non_utf8_comments() {
    let service = std::env::var_os("R2O_PANEL_WORKER_SERVICE")
        .expect("test helper provides a fake service")
        .into();
    let config_path = PathBuf::from(
        std::env::var_os("R2O_PANEL_WORKER_CONFIG").expect("test helper provides a config file"),
    );
    let mut config = Config::default();
    config.service_path = service;
    config.config_path = config_path.clone();
    config.control_enabled = true;

    let body = r#"{"domains":["New.Example"]}"#;
    let raw = format!(
        "POST /api/telegram/workers HTTP/1.1\r\nHost: localhost:8090\r\nOrigin: http://localhost:8090\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let response = request(&config, &raw);
    let saved = fs::read(&config_path).unwrap();
    let config_hex = saved
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let trace = format!("{}\n{}\nconfig:{}\n", response.0, response.2, config_hex);
    println!("{trace}");
    if let Some(path) = std::env::var_os("R2O_PANEL_WORKER_TRACE_OUTPUT") {
        fs::write(path, &trace).unwrap();
    }
    let c_trace = fs::read_to_string(
        std::env::var_os("R2O_PANEL_WORKER_C_TRACE").expect("test helper provides the D2O C trace"),
    )
    .unwrap();
    let parse = |trace: &str| {
        let lines = trace.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 3, "worker config write trace has three lines");
        (
            lines[0].parse::<u16>().unwrap(),
            serde_json::from_str::<Value>(lines[1]).unwrap(),
            lines[2].to_owned(),
        )
    };
    assert_eq!(parse(&c_trace), parse(&trace));
    assert_eq!(response.0, 202);
    assert!(
        saved
            .windows(b"TG_CF_WORKER_DOMAIN=new.example\n".len())
            .any(|window| window == b"TG_CF_WORKER_DOMAIN=new.example\n")
    );
}

#[cfg(unix)]
#[test]
fn router_actions_use_service_when_manager_is_installed() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new();
    let manager = temp.file("r2o-manager");
    fs::write(&manager, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&manager, fs::Permissions::from_mode(0o700)).unwrap();
    let service_arguments = temp.file("service-arguments");
    let service = temp.file("S99r2o");
    fs::write(
        &service,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\n",
            service_arguments.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&service, fs::Permissions::from_mode(0o700)).unwrap();

    for (enabled, action) in [
        ("0", "telegram-enable"),
        ("1", "telegram-disable"),
        ("0", "clear-found"),
    ] {
        let config_name = format!("config-{enabled}");
        let config_path = temp.file(&config_name);
        fs::write(
            &config_path,
            format!("TG_ENABLED={enabled}\nTG_MODE=local\n"),
        )
        .unwrap();
        let mut config = Config::default();
        config.manager_path = manager.clone();
        config.service_path = service.clone();
        config.config_path = config_path;
        config.control_enabled = true;

        let (status, _, body) = request(
            &config,
            &format!(
                "POST /api/control/{action} HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\nContent-Length: 0\r\n\r\n"
            ),
        );
        assert_eq!(status, 202, "{body}");
        let expected = format!("{action}\n");
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if fs::read_to_string(&service_arguments).is_ok_and(|args| args.ends_with(&expected)) {
                break;
            }
            assert!(Instant::now() < deadline, "router service was not called");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[test]
fn live_catalog_revision_reuses_only_catalog_arrays() {
    let temp = TempDir::new();
    let live = temp.file("live.json");
    let engine_pid = temp.file("engine.pid");
    let controller_pid = temp.file("controller.pid");
    fs::write(&engine_pid, format!("{}\n", std::process::id())).unwrap();
    fs::write(&controller_pid, format!("{}\n", std::process::id())).unwrap();
    let source = "{ \"linked\":true, \"catalog_at\":\"now\", \"boxes\":[{\"id\": \"one\"}], \"groups\":[{\"suffix\":\"example.test\"}], \"searches\":[], \"probes_used\":7 }";
    fs::write(&live, source).unwrap();
    let mut config = Config::default();
    config.live_path = live;
    config.engine_pid_path = engine_pid;
    config.controller_pid_path = controller_pid;

    let (_, _, full_body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    let full: Value = serde_json::from_str(&full_body).unwrap();
    let revision = full["catalog_revision"].as_str().unwrap();
    #[cfg(unix)]
    {
        assert_eq!(full["snapshot"]["live_fresh"], true);
        assert_eq!(full["knowledge"]["linked"], true);
    }
    assert_eq!(full["knowledge"]["probes_used"], 7);

    let (_, _, slim_body) = request(
        &config,
        &format!("GET /api/status?catalog_revision={revision} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
    );
    let slim: Value = serde_json::from_str(&slim_body).unwrap();
    assert_eq!(slim["catalog_unchanged"], true);
    assert_eq!(slim["knowledge"]["boxes"], Value::Null);
    assert_eq!(slim["knowledge"]["groups"], Value::Null);
    assert_eq!(slim["knowledge"]["probes_used"], 7);
}

#[test]
fn status_merges_independent_controller_live_snapshots() {
    let temp = TempDir::new();
    let live4 = temp.file("live4.json");
    let live6 = temp.file("live6.json");
    let engine_pid = temp.file("engine.pid");
    let controller_pid = temp.file("controller.pid");
    fs::write(&engine_pid, format!("{}\n", std::process::id())).unwrap();
    fs::write(&controller_pid, format!("{}\n", std::process::id())).unwrap();
    fs::write(
        &live4,
        r#"{"linked":true,"catalog_at":"catalog.json","boxes":[],"groups":[],"searches":[{"target":"v4.example","family":4,"transport":6,"ip":"192.0.2.4","port":443,"phase":"проверка"}],"measurements":{"active":2,"queued":1,"discovery_queued":3,"limit":4,"cores":2,"free_pct":90,"scheduler_cpu_available_millicores":1050,"nfqueue":[{"queue":2000,"depth":0}],"cpu_usage_pct":48,"busiest_core_usage_pct":null,"scheduler_cpu_reserve_pct":90},"autopick":{"datapath_events":12,"suspect_events":3,"target":"v4.example"},"targets":0,"confirms":0,"probes_used":7,"client_unfit":1}"#,
    )
    .unwrap();
    fs::write(
        &live6,
        r#"{"linked":true,"catalog_at":"catalog.json","boxes":[{"id":"box6"}],"groups":[{"suffix":"ipv6.example"}],"searches":[{"target":"v6.example","family":6,"transport":6,"ip":"2001:db8::6","port":443,"phase":"кандидат"}],"measurements":{"active":1,"queued":0,"discovery_queued":4,"limit":2,"cores":2,"free_pct":88,"scheduler_cpu_available_millicores":540,"cpu_cores":[{"cpu":0,"usage_pct":100}],"nfqueue":[{"queue":2001,"depth":12}],"cpu_usage_pct":74,"busiest_core_usage_pct":100,"scheduler_cpu_reserve_pct":88},"autopick":{"datapath_events":8,"suspect_events":2,"target":"v6.example"},"targets":1,"confirms":1,"probes_used":5,"client_unfit":2}"#,
    )
    .unwrap();
    let connection = |family, ip, state, checked| {
        serde_json::json!({
            "family": family, "resolved_ip": ip, "state": state, "checked_at": checked,
        })
    };
    let profile = |id, connections: Vec<Value>| {
        serde_json::json!({
            "profile_id": id, "scope": "router", "configured": true, "service_active": true,
            "connections": connections,
        })
    };
    let recent = Some("2026-11-25T08:00:00Z");
    for (path, dns_services) in [
        (
            &live4,
            vec![
                profile("a", vec![connection(4, "192.0.2.42", "direct_ok", recent)]),
                profile("b", vec![]),
                profile("c", vec![connection(4, "192.0.2.42", "failed", recent)]),
            ],
        ),
        (
            &live6,
            vec![
                profile(
                    "a",
                    vec![
                        connection(6, "2001:db8::6", "recovered", recent),
                        connection(4, "192.0.2.43", "detected", None),
                    ],
                ),
                profile("b", vec![connection(6, "2001:db8::7", "direct_ok", recent)]),
                serde_json::json!({
                    "profile_id":"c", "scope":"router", "configured":true, "service_active":true,
                    "host":"resolver.example", "resolved_ip":"2001:db8::8", "failure":"no_route",
                    "availability":"unavailable", "checked_at":recent,
                }),
                profile(
                    "obsolete",
                    vec![connection(6, "2001:db8::f", "direct_ok", recent)],
                ),
            ],
        ),
    ] {
        let mut snapshot: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        snapshot["dns_source_status"] = serde_json::json!("known");
        snapshot["dns_services"] = serde_json::json!(dns_services);
        fs::write(path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
    }
    let mut config = Config::default();
    config.live_path = live4;
    config.live_extra_paths = vec![live6];
    config.engine_pid_path = engine_pid;
    config.controller_pid_path = controller_pid;

    let (status, _, body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(status, 200);
    let value: Value = serde_json::from_str(&body).unwrap();
    let knowledge = &value["knowledge"];
    assert_eq!(knowledge["searches"].as_array().unwrap().len(), 2);
    assert_eq!(knowledge["measurements"]["active"], 3);
    assert_eq!(knowledge["measurements"]["queued"], 1);
    assert_eq!(knowledge["measurements"]["limit"], 6);
    assert_eq!(knowledge["measurements"]["cpu_usage_pct"], 48);
    assert_eq!(knowledge["measurements"]["busiest_core_usage_pct"], 100);
    assert_eq!(knowledge["measurements"]["scheduler_cpu_reserve_pct"], 88);
    assert_eq!(
        knowledge["measurements"]["scheduler_cpu_available_millicores"],
        540
    );
    assert_eq!(knowledge["measurements"]["discovery_queued"], 7);
    assert_eq!(knowledge["measurements"]["cpu_cores"][0]["usage_pct"], 100);
    assert_eq!(knowledge["measurements"]["nfqueue"][0]["queue"], 2000);
    assert_eq!(knowledge["measurements"]["nfqueue"][1]["queue"], 2001);
    assert_eq!(knowledge["probes_used"], 12);
    assert_eq!(knowledge["confirms"], 1);
    assert_eq!(knowledge["client_unfit"], 3);
    assert_eq!(knowledge["autopick"]["datapath_events"], 20);
    assert_eq!(knowledge["boxes"][0]["id"], "box6");
    let dns = knowledge["dns_services"].as_array().unwrap();
    assert_eq!(dns.len(), 3);
    assert_eq!(dns[0]["profile_id"], "a");
    assert_eq!(dns[0]["connections"].as_array().unwrap().len(), 2);
    assert_eq!(dns[0]["connections"][0]["resolved_ip"], "192.0.2.42");
    assert_eq!(dns[0]["connections"][0]["state"], "direct_ok");
    assert_eq!(dns[0]["connections"][1]["resolved_ip"], "2001:db8::6");
    assert_eq!(dns[0]["connections"][1]["state"], "recovered");
    assert_eq!(dns[1]["connections"].as_array().unwrap().len(), 1);
    assert_eq!(dns[1]["connections"][0]["family"], 6);
    assert_eq!(dns[1]["connections"][0]["resolved_ip"], "2001:db8::7");
    assert_eq!(dns[2]["connections"].as_array().unwrap().len(), 1);
    assert_eq!(dns[2]["connections"][0]["family"], 4);
    assert_eq!(dns[2]["connections"][0]["state"], "failed");
    let revision = value["catalog_revision"].as_str().unwrap();
    let (_, _, cached_body) = request(
        &config,
        &format!("GET /api/status?catalog_revision={revision} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
    );
    let cached: Value = serde_json::from_str(&cached_body).unwrap();
    assert_eq!(cached["catalog_unchanged"], true);
    assert_eq!(cached["knowledge"]["boxes"], Value::Null);
    assert_eq!(cached["knowledge"]["searches"].as_array().unwrap().len(), 2);

    for (path, reason, finishing, sequence) in [
        (&config.live_path, "память", 1, 21),
        (&config.live_extra_paths[0], "IRQ/softirq", 2, 22),
    ] {
        let mut snapshot: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let measurements = &mut snapshot["measurements"];
        measurements["shared"] = Value::Bool(true);
        measurements["limited_by"] = json!(reason);
        measurements["worker_threads_finishing"] = json!(finishing);
        measurements["resource_sequence"] = json!(sequence);
        if path == &config.live_path {
            measurements["limit"] = json!(1);
            snapshot["confirms"] = json!(2);
        }
        fs::write(path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
    }
    let (_, _, body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    let shared: Value = serde_json::from_str(&body).unwrap();
    let measurements = &shared["knowledge"]["measurements"];
    assert_eq!(measurements["active"], 2);
    assert_eq!(measurements["limit"], 1);
    assert_eq!(measurements["worker_threads_finishing"], 3);
    assert_eq!(measurements["discovery_queued"], 7);
    assert_eq!(measurements["resource_sequence"], 21);
    assert_eq!(measurements["limited_by"], "память");
    assert_eq!(measurements["scheduler_cpu_reserve_pct"], 90);
    assert_eq!(measurements["scheduler_cpu_available_millicores"], 1050);
    assert_eq!(measurements["busiest_core_usage_pct"], Value::Null);
    assert_eq!(measurements["nfqueue"].as_array().unwrap().len(), 1);
    assert_eq!(shared["knowledge"]["confirms"], 3);
    assert_eq!(shared["knowledge"]["searches"].as_array().unwrap().len(), 2);
}

#[test]
fn static_assets_use_etag_and_return_not_modified() {
    let temp = TempDir::new();
    let mut config = Config::default();
    config.asset_dir = temp.file("missing-assets");
    let first = handle_request(
        &config,
        b"GET /assets/panel.js HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(first.status, 200);
    let etag = first
        .headers
        .iter()
        .find(|(name, _)| name == "ETag")
        .unwrap()
        .1
        .clone();
    assert_eq!(
        first
            .headers
            .iter()
            .find(|(name, _)| name == "Cache-Control")
            .unwrap()
            .1,
        "no-cache"
    );
    let raw = format!(
        "GET /assets/panel.js HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: {etag}\r\n\r\n"
    );
    let unchanged = handle_request(&config, raw.as_bytes());
    assert_eq!(unchanged.status, 304);
    assert!(unchanged.body.is_empty());
}

#[test]
fn embedded_gzip_asset_preserves_identity_bytes_and_has_a_distinct_etag() {
    use std::io::Read;

    let temp = TempDir::new();
    let mut config = Config::default();
    config.asset_dir = temp.file("missing-assets");
    let get = |encoding| {
        handle_request(
            &config,
            format!("GET /assets/panel.js HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: {encoding}\r\n\r\n").as_bytes(),
        )
    };
    let compressed = get("br, gzip;q=0.5");
    let identity = get("gzip;q=0");
    assert_eq!(compressed.status, 200);
    assert_eq!(identity.status, 200);
    fn header<'a>(response: &'a r2o_panel::server::Response, name: &str) -> Option<&'a str> {
        response
            .headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
    assert_eq!(header(&compressed, "Content-Encoding"), Some("gzip"));
    assert_eq!(header(&identity, "Content-Encoding"), None);
    assert_eq!(header(&compressed, "Vary"), Some("Accept-Encoding"));
    assert_ne!(header(&compressed, "ETag"), header(&identity, "ETag"));

    let mut decoded = Vec::new();
    flate2::read::GzDecoder::new(compressed.body.as_slice())
        .read_to_end(&mut decoded)
        .unwrap();
    assert_eq!(decoded, identity.body);
    assert_eq!(decoded, include_bytes!("../assets/panel.js"));
}

#[test]
#[ignore = "run through scripts/test-panel-static-asset-fallback-differential.sh"]
fn d2o_static_asset_missing_or_symlink_returns_404() {
    let asset_dir = PathBuf::from(
        std::env::var_os("R2O_PANEL_ASSET_STATUS_DIR")
            .expect("test helper provides asset directory"),
    );
    let c_trace = fs::read_to_string(
        std::env::var_os("R2O_PANEL_ASSET_STATUS_C_TRACE").expect("test helper provides D2O trace"),
    )
    .unwrap();
    let mut config = Config::default();
    config.asset_dir = asset_dir;
    let response = handle_request(&config, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let trace = format!(
        "{} {}",
        response.status,
        String::from_utf8_lossy(&response.body).trim()
    );
    assert_eq!(trace, c_trace.trim());
    assert_eq!(response.status, 404);
}

#[test]
#[ignore = "run through scripts/test-panel-static-asset-fallback-differential.sh"]
fn embedded_static_assets_are_an_explicit_extension_without_asset_dir() {
    let asset_dir = PathBuf::from(
        std::env::var_os("R2O_PANEL_ASSET_ABSENT_DIR")
            .expect("test helper provides absent asset directory"),
    );
    let mut config = Config::default();
    config.asset_dir = asset_dir;
    let response = handle_request(&config, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert_eq!(response.status, 200);
    assert!(
        String::from_utf8_lossy(&response.body).contains("id=\"app\""),
        "embedded index.html must be served when the asset directory is absent"
    );
}

#[test]
fn embedded_diagnostics_asset_is_served_without_asset_dir() {
    let mut config = Config::default();
    config.asset_dir = PathBuf::from("/nonexistent/r2o-panel-assets");
    let response = handle_request(
        &config,
        b"GET /assets/diagnostics.js HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(response.status, 200);
    let body = String::from_utf8_lossy(&response.body);
    assert!(
        body.contains("Локальная история отключена"),
        "diagnostics.js должен отдаваться из встроенных ресурсов"
    );
}

#[test]
fn worker_domains_are_normalized_and_saved_without_losing_other_config() {
    let temp = TempDir::new();
    let config_path = temp.file("config");
    let service_path = temp.file("service.sh");
    fs::write(
        &config_path,
        "MODE=apply\nKEEP_ME=yes\nTG_CF_WORKER_DOMAIN=https://Example.COM/path,media.example.net\n",
    )
    .unwrap();
    fs::write(&service_path, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&service_path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut config = Config::default();
    config.config_path = config_path.clone();
    config.service_path = service_path;
    config.control_enabled = true;
    let (status, _, body) = request(
        &config,
        "GET /api/telegram/workers HTTP/1.1\r\nHost: router.local\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["domains"],
        serde_json::json!(["example.com", "media.example.net"])
    );

    let body = r#"{"domains":["New.Workers.Dev","new.workers.dev"]}"#;
    let raw = format!(
        "POST /api/telegram/workers HTTP/1.1\r\nHost: router.local\r\nOrigin: http://router.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let response = handle_request(&config, raw.as_bytes());
    assert_eq!(response.status, 202);
    let saved = fs::read_to_string(config_path).unwrap();
    assert!(saved.contains("KEEP_ME=yes"));
    assert_eq!(saved.matches("TG_CF_WORKER_DOMAIN=").count(), 1);
    assert!(saved.contains("TG_CF_WORKER_DOMAIN=new.workers.dev\n"));
}

#[test]
fn status_accepts_only_complete_telegram_diagnostics() {
    let temp = TempDir::new();
    let state = temp.file("state");
    fs::create_dir(&state).unwrap();
    let report_path = state.join("telegram-diagnostics.json");
    let report = serde_json::json!({
        "checked_at": 1_800_000_000_u64,
        "state": "partial",
        "data_centers": [
            {"dc":1,"state":"healthy","routes":[{"transport":"direct-wss","state":"healthy"}]},
            {"dc":2,"state":"blocked","routes":[]},
            {"dc":3,"state":"unavailable","routes":[]},
            {"dc":4,"state":"unverified","routes":[]},
            {"dc":5,"state":"healthy","routes":[]}
        ]
    });
    fs::write(&report_path, serde_json::to_vec(&report).unwrap()).unwrap();
    let mut config = Config::default();
    config.state_dir = state;

    let (_, _, body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    let value: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["snapshot"]["telegram_diagnostics"], report);

    fs::write(
        &report_path,
        br#"{"checked_at":1800000000,"state":"healthy","data_centers":[]}"#,
    )
    .unwrap();
    let (_, _, body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    let value: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["snapshot"]["telegram_diagnostics"]["state"], "never");
}

#[cfg(unix)]
#[test]
fn telegram_check_runs_as_an_authenticated_async_service_action() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new();
    let config_path = temp.file("config");
    let service = temp.file("service.sh");
    let started = temp.file("started");
    let release = temp.file("release");
    fs::write(&config_path, "TG_ENABLED=0\nTG_MODE=local\n").unwrap();
    fs::write(
        &service,
        format!(
            "#!/bin/sh\n[ \"$1\" = telegram-check-extended ] || exit 8\nprintf started > '{}'\nwhile [ ! -e '{}' ]; do sleep 0.01; done\n",
            started.display(),
            release.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&service, fs::Permissions::from_mode(0o700)).unwrap();
    let mut config = Config::default();
    config.config_path = config_path;
    config.service_path = service;
    config.state_dir = temp.file("state");
    config.live_path = temp.file("live.json");
    config.control_enabled = true;

    let raw = b"POST /api/control/telegram-check HTTP/1.1\r\nHost: router.local\r\nOrigin: http://other.local\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(handle_request(&config, raw).status, 403);
    let raw = b"POST /api/control/telegram-check-extended HTTP/1.1\r\nHost: router.local\r\nOrigin: http://router.local\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(handle_request(&config, raw).status, 202);

    let deadline = Instant::now() + Duration::from_secs(10);
    while !started.exists() {
        assert!(
            Instant::now() < deadline,
            "проверка Telegram не запустилась"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let (_, _, body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    let value: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        value["snapshot"]["telegram_diagnostics"]["state"],
        "running"
    );
    let progress = json!({
        "state":"partial", "checked_at":1, "running":true, "phase":"extended",
        "data_centers": (1..=5).map(|dc| json!({
            "dc":dc, "state":if dc == 1 { "partial" } else { "unverified" },
            "routes": if dc == 1 { vec![json!({"transport":"cf-worker","state":"healthy"})] } else { vec![] }
        })).collect::<Vec<_>>()
    });
    fs::write(
        temp.file("telegram-diagnostics-progress.json"),
        progress.to_string(),
    )
    .unwrap();
    let (_, _, body) = request(
        &config,
        "GET /tunnel/check HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), progress);
    fs::create_dir(&config.state_dir).unwrap();
    fs::write(
        config.state_dir.join("telegram-diagnostics.json"),
        progress.to_string(),
    )
    .unwrap();
    fs::write(&release, "done").unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (_, _, body) = request(
            &config,
            "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        let value: Value = serde_json::from_str(&body).unwrap();
        let report = &value["snapshot"]["telegram_diagnostics"];
        if value["snapshot"]["control_state"] == "done" && report["running"] != true {
            assert_eq!(report["state"], "partial");
            assert_eq!(report["interrupted"], true);
            assert_eq!(report["running"], false);
            assert_eq!(report["data_centers"], progress["data_centers"]);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "проверка Telegram не завершилась"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(unix)]
#[test]
fn r2o_служебная_команда_панели_остаётся_асинхронной() {
    use std::os::unix::fs::PermissionsExt;
    let temp = TempDir::new();
    let service = temp.file("service.sh");
    let r2o_started_marker = temp.file("r2o-started");
    let r2o_release_marker = temp.file("r2o-release");
    fs::write(
        &service,
        "#!/bin/sh\nr2o_base=${0%/*}\nprintf started >\"$r2o_base/r2o-started\"\nr2o_count=0\nwhile [ ! -e \"$r2o_base/r2o-release\" ] && [ \"$r2o_count\" -lt 300 ]; do\n sleep 0.01\n r2o_count=$((r2o_count + 1))\ndone\nexit 7\n",
    )
    .unwrap();
    fs::set_permissions(&service, fs::Permissions::from_mode(0o700)).unwrap();
    let mut config = Config::default();
    config.service_path = service;
    config.control_enabled = true;
    let raw = b"POST /api/control/stop HTTP/1.1\r\nHost: router.local\r\nOrigin: http://router.local\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(handle_request(&config, raw).status, 202);
    // The service starts on a background thread; allow a loaded CI worker to schedule it.
    let started_deadline = Instant::now() + Duration::from_secs(30);
    while !r2o_started_marker.exists() {
        let (_, _, current) = request(
            &config,
            "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        let state = serde_json::from_str::<Value>(&current).unwrap()["snapshot"]["control_state"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            state, "running",
            "service action stopped before its start marker"
        );
        assert!(
            Instant::now() < started_deadline,
            "команда службы не запустилась"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let (_, _, running) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(
        serde_json::from_str::<Value>(&running).unwrap()["snapshot"]["control_state"],
        "running"
    );
    fs::write(r2o_release_marker, "готово").unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (_, _, finished) = request(
            &config,
            "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        let state = serde_json::from_str::<Value>(&finished).unwrap()["snapshot"]["control_state"]
            .as_str()
            .unwrap()
            .to_owned();
        if state == "failed" {
            break;
        }
        assert_eq!(state, "running");
        assert!(
            Instant::now() < deadline,
            "slow service action did not finish"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn config_parser_accepts_all_shipped_and_donor_known_keys() {
    let temp = TempDir::new();
    let path = temp.file("config");
    fs::write(&path, include_str!("../../../router/config.default")).unwrap();
    let mut config = Config::default();
    parse_config(&path, &mut config, &[]).unwrap();
    assert!(config.unknown_keys.is_empty(), "{:?}", config.unknown_keys);

    fs::write(
        &path,
        "SCHEMA=1\nMODE=apply\nPANEL_LISTEN=127.0.0.1:8090\nSTATE_DIR=/opt/r2o/state\nQUEUE_NUM=2000\nQUEUE_NUM6=2001\nR2O_FLOW_CAPACITY=2048\nR2O_MEASUREMENT_LIMIT=64\nIPV6_ENABLED=1\nMARK=45\nPROBE_MARK=46\nMEASURE_MARK=0x30\nONLY_MARK=\nAUTOUPDATE=1\nLOGMAX=2097152\nLOGKEEP=1048576\nLOG_EVERY=60\nFW_BACKEND=auto\nPORTS=0:65535\nCONNBYTES=0:8\nVOICE_PORTS=50000:50099\nVOICE_CONNBYTES=0:4\nHTTP_KEEPALIVE_PORTS=80\nDNS_PORTS=53,853\nD2K_GATE=\nTG_ENABLED=1\nTG_MODE=local\nTG_PORT=1443\nTG_RELAY_URL=\nTG_RELAY_SECRET=\nTG_ENROLL_PORT=9443\nD2K_PPE_DEOFFLOAD=1\nR2O_PPE_DEOFFLOAD=1\n",
    )
    .unwrap();
    let mut config = Config::default();
    parse_config(&path, &mut config, &[]).unwrap();
    assert!(config.unknown_keys.is_empty(), "{:?}", config.unknown_keys);
    fs::write(&path, "CONNBYTES=auto\n").unwrap();
    config.connbytes = "0:1".into();
    parse_config(&path, &mut config, &[]).unwrap();
    assert_eq!(config.connbytes, "0:8");
}

#[test]
fn config_parser_honors_overrides_and_keeps_unknown_keys_visible() {
    let temp = TempDir::new();
    let path = temp.file("config");
    fs::write(
        &path,
        concat!(
            "MODE=apply\nQUEUE_NUM=1234\nR2O_PPE_DEOFFLOAD=1\n",
            "DNS_DISCOVERY_ENDPOINTS='192.0.2.53:53 tcp://[2001:db8::53]:53'\n",
            "FUTURE_KEY='not parsed'\n",
        ),
    )
    .unwrap();
    let mut config = Config::default();
    parse_config(&path, &mut config, &["mode"]).unwrap();
    assert_eq!(config.mode, "observe");
    assert_eq!(config.queue_num, 1234);
    assert_eq!(config.unknown_keys, ["FUTURE_KEY"]);
    let (code, _, body) = request(
        &config,
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(code, 200);
    let status: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        status["snapshot"]["unknown_keys"],
        serde_json::json!(["FUTURE_KEY"])
    );
    fs::write(&path, "MODE=broken\n").unwrap();
    assert!(parse_config(&path, &mut config, &["mode"]).is_err());
    fs::write(&path, "SCHEMA=+1\n").unwrap();
    assert!(parse_config(&path, &mut config, &[]).is_err());
    fs::write(&path, "QUEUE_NUM=+2000\n").unwrap();
    assert!(parse_config(&path, &mut config, &[]).is_err());
    fs::write(&path, format!("FUTURE_KEY={}\n", "x".repeat(2040))).unwrap();
    assert!(parse_config(&path, &mut config, &[]).is_err());
}

#[test]
#[ignore = "run through scripts/test-panel-config-comment-bytes-differential.sh"]
fn d2o_config_parser_matches_ignored_non_utf8_bytes() {
    assert_d2o_config_trace(
        "R2O_PANEL_CONFIG_BYTES_PATH",
        "R2O_PANEL_CONFIG_BYTES_C_TRACE",
    );
}

#[test]
#[ignore = "run through scripts/test-panel-config-comment-bytes-differential.sh"]
fn d2o_config_parser_matches_quoted_trailing_comments() {
    assert_d2o_config_trace(
        "R2O_PANEL_CONFIG_QUOTED_PATH",
        "R2O_PANEL_CONFIG_QUOTED_C_TRACE",
    );
}

#[test]
#[ignore = "run through scripts/test-panel-config-comment-bytes-differential.sh"]
fn d2o_config_parser_matches_unquoted_tab_comments() {
    assert_d2o_config_trace("R2O_PANEL_CONFIG_TAB_PATH", "R2O_PANEL_CONFIG_TAB_C_TRACE");
}

#[test]
#[ignore = "run through scripts/test-panel-config-comment-bytes-differential.sh"]
fn d2o_config_parser_matches_ignored_known_values() {
    assert_d2o_config_trace(
        "R2O_PANEL_CONFIG_IGNORED_PATH",
        "R2O_PANEL_CONFIG_IGNORED_C_TRACE",
    );
}

#[test]
#[ignore = "run through scripts/test-panel-config-unquoted-quote-differential.sh"]
fn d2o_config_parser_rejects_unquoted_trailing_quote() {
    let config_path = PathBuf::from(
        std::env::var_os("R2O_PANEL_CONFIG_UNQUOTED_QUOTE_PATH")
            .expect("test helper provides config"),
    );
    let c_trace = fs::read_to_string(
        std::env::var_os("R2O_PANEL_CONFIG_UNQUOTED_QUOTE_C_TRACE")
            .expect("test helper provides D2O trace"),
    )
    .unwrap();
    let mut config = Config::default();
    config.config_path = config_path.clone();
    let result = parse_config(&config_path, &mut config, &[]);
    let trace = format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
        if result.is_ok() { 0 } else { -1 },
        config.mode,
        config.panel_listen,
        config.state_dir.display(),
        config.queue_num,
        u8::from(config.config_exists),
        config.unknown_keys.len()
    );
    assert_eq!(trace, c_trace);
    assert!(result.is_err(), "unquoted trailing quote must be rejected");
}

#[test]
#[ignore = "run through scripts/test-panel-request-semantics-differential.sh"]
fn d2o_unknown_route_method_version_matches() {
    let c_trace = fs::read_to_string(
        std::env::var_os("R2O_PANEL_SEMANTICS_C_TRACE")
            .expect("test helper provides D2O response bytes"),
    )
    .unwrap();
    let requests: [&[u8]; 9] = [
        b"GET /nope HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"GET /nope HTTP/1.0\r\n\r\n",
        b"POST /nope HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
        b"PUT / HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
        b"GET /nope HTTP/2.0\r\n\r\n",
        b"DELETE /assets/missing.js HTTP/1.1\r\n\r\n",
        b"GET /api/unknown HTTP/1.1\r\n\r\n",
        b"BREW /api/status HTTP/1.1\r\n\r\n",
        b"GET /api/control/heal HTTP/1.1\r\n\r\n",
    ];
    let mut rust_trace = String::new();
    for request in requests {
        let response = handle_request(&Config::default(), request);
        for byte in response.to_http_bytes() {
            write!(&mut rust_trace, "{byte:02x}").unwrap();
        }
        rust_trace.push('\n');
    }
    assert_eq!(rust_trace, c_trace);
}

#[test]
#[ignore = "run through scripts/test-panel-status-structure-differential.sh"]
fn d2o_status_snapshot_structure_matches() {
    let state_dir = PathBuf::from(
        std::env::var_os("R2O_PANEL_STATUS_STATE_DIR")
            .expect("test helper provides state directory"),
    );
    let mut config = Config::default();
    config.live_path = PathBuf::from("/nonexistent/r2o-live.json");
    config.version = "9.9.9".into();
    config.commit = "abc123".into();
    config.built = "2026-11-08".into();
    config.mode = "apply".into();
    config.panel_listen = "127.0.0.1:8090".into();
    config.config_path = PathBuf::from("/tmp/r2o-panel-status/config");
    config.state_dir = state_dir;
    config.unknown_keys = vec!["Z-KEY".into(), "A-KEY".into()];
    config.started_epoch = 0;
    config.queue_num = 2000;
    config.config_exists = true;
    config.dirty = false;
    config.control_enabled = false;
    let response = handle_request(
        &config,
        b"GET /api/status HTTP/1.1\r\nHost: localhost:8090\r\n\r\n",
    );
    assert_eq!(response.status, 200);
    std::fs::write(
        std::env::var_os("R2O_PANEL_STATUS_RUST_BODY")
            .expect("test helper provides Rust body path"),
        &response.body,
    )
    .unwrap();
}

#[test]
#[ignore = "run through scripts/test-panel-known-keys-differential.sh"]
fn d2o_known_config_keys_match() {
    let config_path = PathBuf::from(
        std::env::var_os("R2O_PANEL_KNOWN_KEYS_CONFIG").expect("test helper provides config path"),
    );
    let c_trace = fs::read_to_string(
        std::env::var_os("R2O_PANEL_KNOWN_KEYS_C_TRACE").expect("test helper provides D2O trace"),
    )
    .unwrap();
    let mut config = Config::default();
    let result = parse_config(&config_path, &mut config, &[]);
    assert!(result.is_ok(), "parse_config: {result:?}");
    let trace = format!(
        "result={} mode={} listen={} state={} queue={} exists={} unknown={}\n",
        if result.is_ok() { 0 } else { -1 },
        config.mode,
        config.panel_listen,
        config.state_dir.display(),
        config.queue_num,
        u8::from(config.config_exists),
        config.unknown_keys.join(",")
    );
    assert_eq!(trace, c_trace);
    if let Some(path) = std::env::var_os("R2O_PANEL_KNOWN_KEYS_DEFAULT_CONFIG") {
        let mut default = Config::default();
        parse_config(PathBuf::from(path).as_path(), &mut default, &[]).unwrap();
        assert!(
            default.unknown_keys.is_empty(),
            "R2O config.default даёт unknown_keys: {:?}",
            default.unknown_keys
        );
    }
}

fn assert_d2o_config_trace(config_path_env: &str, c_trace_env: &str) {
    let config_path =
        PathBuf::from(std::env::var_os(config_path_env).expect("test helper provides config"));
    let mut config = Config::default();
    config.config_path = config_path.clone();
    let result = parse_config(&config_path, &mut config, &[]);
    let trace = format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
        if result.is_ok() { 0 } else { -1 },
        config.mode,
        config.panel_listen,
        config.state_dir.display(),
        config.queue_num,
        u8::from(config.config_exists),
        config.unknown_keys.len()
    );
    println!("{trace}");
    let c_trace =
        fs::read_to_string(std::env::var_os(c_trace_env).expect("test helper provides D2O trace"))
            .unwrap();
    assert_eq!(trace, c_trace);
    assert_eq!(result.unwrap(), ());
    assert_eq!(config.mode, "apply");
    assert_eq!(config.panel_listen, "192.168.1.1:8090");
}
