use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};
use serde_json::value::RawValue;
use serde_json::{Value, json};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{IoSlice, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const REQUEST_MAX: usize = 32 * 1024;
const BODY_MAX: usize = 4 * 1024 * 1024;
const LIVE_STATUS_MAX: usize = 8 * 1024 * 1024;
const LIVE_CATALOG_MAX: usize = 8 * 1024 * 1024;
const STATIC_ASSET_MAX: usize = 1024 * 1024;
const WORKER_CONFIG_MAX: usize = 1024 * 1024;
const TELEGRAM_BODY_MAX: usize = 4096;
const WORKER_MAX: usize = 8;
const TELEGRAM_DIAGNOSTICS_MAX: usize = 256 * 1024;
// R2O резервирует последний байт своего 131072-байтового буфера и требует отдельного чтения EOF.
const TELEGRAM_STATS_MAX: usize = 131_071;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(60);
const LISTS_REFRESH_TIMEOUT: Duration = Duration::from_secs(10 * 60);
// Включает предел фаз диагностики Telegram и передачу отчёта через локальный сокет.
const TELEGRAM_CHECK_TIMEOUT: Duration = Duration::from_secs(255);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);
const UPDATE_INSTALL_TIMEOUT: Duration = Duration::from_secs(30 * 60);
static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
static LAST_HEARTBEAT: Mutex<u64> = Mutex::new(0);
#[cfg(test)]
std::thread_local! {
    static LEGACY_PARSE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[path = "cpu_history.rs"]
mod cpu_history;
#[path = "exclusions.rs"]
mod exclusions;
#[path = "policies.rs"]
mod policies;
#[path = "process_memory.rs"]
mod process_memory;
#[path = "remote_access.rs"]
mod remote_access;
pub(crate) use remote_access::{AccessChange, access_status, change_access};
#[path = "telegram_proxy.rs"]
mod telegram_proxy;
#[path = "warp.rs"]
mod warp;

#[derive(Clone, Debug)]
pub struct Config {
    pub live_path: PathBuf,
    pub live_extra_paths: Vec<PathBuf>,
    pub config_path: PathBuf,
    pub state_dir: PathBuf,
    pub asset_dir: PathBuf,
    pub health_path: PathBuf,
    pub service_path: PathBuf,
    pub update_state_path: PathBuf,
    pub updater_path: PathBuf,
    pub manager_path: PathBuf,
    pub manager_root: PathBuf,
    pub engine_pid_path: PathBuf,
    pub engine_pid_fallback: Option<PathBuf>,
    pub controller_pid_path: PathBuf,
    pub controller_pid_fallback: Option<PathBuf>,
    pub telegram_pid_path: PathBuf,
    pub telegram_status_path: PathBuf,
    pub telegram_stats_path: PathBuf,
    pub mode: String,
    pub panel_listen: String,
    pub keenetic: bool,
    pub openwrt: bool,
    pub version: String,
    pub commit: String,
    pub built: String,
    pub queue_num: u16,
    pub queue_num6: u16,
    pub flow_capacity: u32,
    pub ipv6_enabled: bool,
    pub mark: String,
    pub probe_mark: String,
    pub only_mark: String,
    pub firewall_backend: String,
    pub ports: String,
    pub connbytes: String,
    pub voice_ports: String,
    pub voice_connbytes: String,
    pub http_keepalive_ports: String,
    pub dns_ports: String,
    pub tg_port: u16,
    pub ppe_deoffload: bool,
    pub log_max: u32,
    pub log_keep: u32,
    pub log_every: u16,
    pub config_exists: bool,
    pub dirty: bool,
    pub control_enabled: bool,
    pub started_epoch: i64,
    pub unknown_keys: Vec<String>,
    telegram_check_running: Arc<AtomicBool>,
    telegram_proxy_check_running: Arc<AtomicBool>,
    update_worker_running: Arc<AtomicBool>,
    action: Arc<Mutex<String>>,
    cpu_history: Arc<Mutex<cpu_history::History>>,
    process_memory: Arc<Mutex<process_memory::Cache>>,
    remote_sessions: Arc<Mutex<remote_access::Sessions>>,
    warp_work: Arc<Mutex<warp::Work>>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            live_path: "/opt/r2o/state/live.json".into(),
            live_extra_paths: Vec::new(),
            config_path: "/opt/r2o/config".into(),
            state_dir: "/opt/r2o/state".into(),
            asset_dir: "/opt/r2o/panel".into(),
            health_path: "/tmp/r2o/r2o-panel.health".into(),
            service_path: "/opt/etc/init.d/S99r2o".into(),
            update_state_path: "/opt/r2o/state/update.json".into(),
            updater_path: "/opt/r2o/r2o-update.sh".into(),
            manager_path: "/opt/r2o/r2o-manager".into(),
            manager_root: "/opt/r2o".into(),
            engine_pid_path: "/opt/r2o/run/r2o-datapath.pid".into(),
            engine_pid_fallback: None,
            controller_pid_path: "/opt/r2o/run/r2o.pid".into(),
            controller_pid_fallback: None,
            telegram_pid_path: "/opt/r2o/run/r2o-telegram.pid".into(),
            telegram_status_path: "/opt/r2o/state/telegram.status".into(),
            telegram_stats_path: "/opt/r2o/state/telegram.stats.sock".into(),
            mode: "observe".into(),
            panel_listen: "127.0.0.1:8090".into(),
            keenetic: false,
            openwrt: false,
            version: "dev".into(),
            commit: String::new(),
            built: String::new(),
            queue_num: 2000,
            queue_num6: 2001,
            flow_capacity: 2048,
            ipv6_enabled: true,
            mark: "45".into(),
            probe_mark: "0".into(),
            only_mark: String::new(),
            firewall_backend: "auto".into(),
            ports: "0:65535".into(),
            connbytes: "0:8".into(),
            voice_ports: "50000:50099,1400,3478:3481,5349,19294:19344".into(),
            voice_connbytes: "0:4".into(),
            http_keepalive_ports: "80".into(),
            dns_ports: "53,853".into(),
            tg_port: 1443,
            ppe_deoffload: true,
            log_max: 2_097_152,
            log_keep: 1_048_576,
            log_every: 60,
            config_exists: false,
            dirty: false,
            control_enabled: false,
            started_epoch: 0,
            unknown_keys: Vec::new(),
            telegram_check_running: Arc::new(AtomicBool::new(false)),
            telegram_proxy_check_running: Arc::new(AtomicBool::new(false)),
            update_worker_running: Arc::new(AtomicBool::new(false)),
            action: Arc::new(Mutex::new("idle".into())),
            cpu_history: Default::default(),
            process_memory: Arc::new(Mutex::new(process_memory::Cache::default())),
            remote_sessions: Arc::new(Mutex::new(remote_access::Sessions::default())),
            warp_work: Arc::new(Mutex::new(warp::Work::default())),
        }
    }
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub content_type: String,
    pub body: Cow<'static, [u8]>,
    pub headers: Vec<(String, String)>,
}

impl Response {
    fn new(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Self {
        Self::with_body(status, content_type, Cow::Owned(body.into()))
    }

    fn with_body(status: u16, content_type: &str, body: Cow<'static, [u8]>) -> Self {
        Self {
            status,
            content_type: content_type.into(),
            body,
            headers: Vec::new(),
        }
    }

    fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Полные байты HTTP/1.1-ответа в том же порядке заголовков, что C
    /// `response_ex`. Нужен differential-тестам и не скрывает extra-заголовки.
    pub fn to_http_bytes(&self) -> Vec<u8> {
        let mut bytes = self.http_head();
        bytes.extend_from_slice(&self.body);
        bytes
    }

    fn http_head(&self) -> Vec<u8> {
        let reason = match self.status {
            200 => "OK",
            202 => "Accepted",
            304 => "Not Modified",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            408 => "Request Timeout",
            415 => "Unsupported Media Type",
            429 => "Too Many Requests",
            431 => "Request Header Fields Too Large",
            409 => "Conflict",
            500 => "Internal Server Error",
            503 => "Service Unavailable",
            _ => "Error",
        };
        let mut bytes = Vec::new();
        write!(
            &mut bytes,
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nContent-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; script-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n",
            self.status,
            reason,
            self.content_type,
            self.body.len()
        )
        .expect("Vec writer is infallible");
        for (name, value) in &self.headers {
            write!(&mut bytes, "{name}: {value}\r\n").expect("Vec writer is infallible");
        }
        bytes.extend_from_slice(b"\r\n");
        bytes
    }

    fn send(self, stream: &mut TcpStream) -> std::io::Result<()> {
        self.send_before(stream, std::time::Instant::now() + RESPONSE_TIMEOUT)
    }

    fn send_before(
        self,
        stream: &mut TcpStream,
        deadline: std::time::Instant,
    ) -> std::io::Result<()> {
        let head = self.http_head();
        let mut parts = [IoSlice::new(&head), IoSlice::new(&self.body)];
        let mut remaining_parts = &mut parts[..];

        // R2O `response_ex`: один абсолютный дедлайн на заголовки и тело,
        // включая повторные частичные записи.
        while !remaining_parts.is_empty() {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "panel response deadline",
                ));
            }
            stream.set_write_timeout(Some(remaining))?;
            match stream.write_vectored(remaining_parts) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "panel response write returned zero",
                    ));
                }
                Ok(written) => IoSlice::advance_slices(&mut remaining_parts, written),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    if std::time::Instant::now() >= deadline {
                        return Err(error);
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
struct Request<'a> {
    method: &'a str,
    path: &'a str,
    query: &'a str,
    query_present: bool,
    headers: Vec<(&'a str, &'a str)>,
    body: &'a [u8],
    https_proxy: bool,
    keendns_host: Option<&'a str>,
    any_network: bool,
    remote: bool,
}

impl<'a> Request<'a> {
    fn parse(raw: &'a [u8]) -> Result<Self, u16> {
        let end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or(400u16)?;
        if end > REQUEST_MAX {
            return Err(431);
        }
        let head = std::str::from_utf8(&raw[..end]).map_err(|_| 400u16)?;
        let mut lines = head.split("\r\n");
        let mut first = lines.next().ok_or(400u16)?.split_ascii_whitespace();
        let method = first.next().ok_or(400u16)?;
        let target = first.next().ok_or(400u16)?;
        let version = first.next().ok_or(400u16)?;
        if first.next().is_some()
            || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
            || !target.starts_with('/')
            || target.len() > 255
        {
            return Err(400);
        }
        let mut headers = Vec::new();
        for line in lines {
            let (name, value) = line.split_once(':').ok_or(400u16)?;
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return Err(400);
            }
            headers.push((name, value.trim_matches([' ', '\t'])));
        }
        let query_present = target.contains('?');
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        Ok(Self {
            method,
            path,
            query,
            query_present,
            headers,
            body: &raw[end + 4..],
            https_proxy: false,
            keendns_host: None,
            any_network: false,
            remote: false,
        })
    }

    fn header(&self, name: &str) -> Option<&'a str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| *value)
    }

    fn panel_authority(&self) -> Option<&'a str> {
        self.keendns_host.or_else(|| self.unique_header("Host"))
    }

    fn unique_header(&self, name: &str) -> Option<&'a str> {
        let mut values = self
            .headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| *value);
        let value = values.next()?;
        values.next().is_none().then_some(value)
    }
}

pub fn handle_request(config: &Config, raw: &[u8]) -> Response {
    handle_request_at(config, raw, None)
}

fn handle_request_at(config: &Config, raw: &[u8], stream: Option<&TcpStream>) -> Response {
    let request = match Request::parse(raw) {
        Ok(request) => request,
        Err(431) => return text_response(431, "request too large\n"),
        Err(_) => return text_response(400, "bad request\n"),
    };
    remote_access::route(config, request, stream)
}

fn route_request(config: &Config, request: Request<'_>, stream: Option<&TcpStream>) -> Response {
    if request.path.starts_with("/assets/warp/") {
        return warp::asset(config, &request, stream);
    }
    if request.path == "/api/warp" || request.path.starts_with("/api/warp/") {
        return warp::api(config, &request, stream);
    }
    if request.path == "/api/telegram/mtproto-link" {
        return telegram_mtproto_link(config, &request);
    }
    if request.path == policies::PATH {
        return policies::handle(config, &request, stream);
    }
    if request.path == exclusions::PATH {
        return exclusions::handle(config, &request);
    }
    if request.path == "/api/telegram/workers" {
        if !matches!(request.method, "GET" | "POST") {
            return text_response(405, "method not allowed\n");
        }
        return api_workers(config, &request);
    }
    if matches!(
        request.path,
        telegram_proxy::SETTINGS_PATH | telegram_proxy::CHECK_PATH
    ) {
        return telegram_proxy::handle(config, &request);
    }
    if matches!(request.path, "/api/update" | "/api/update/catalog") {
        if request.method != "GET" {
            return text_response(405, "method not allowed\n");
        }
        if request.path == "/api/update/catalog" {
            return match read_regular_file(
                &config.manager_root.join("state/update-catalog.json"),
                1024 * 1024,
            ) {
                Ok(bytes) => Response::new(200, "application/json; charset=utf-8", bytes)
                    .header("Cache-Control", "no-store"),
                Err(_) => static_json_response(200, r#"{"releases":[]}"#),
            };
        }
        return api_update(config);
    }
    if request.path == "/api/diagnostics" {
        if !matches!(request.method, "GET" | "POST") {
            return Response::new(405, "text/plain; charset=utf-8", Vec::new())
                .header("Cache-Control", "no-store");
        }
        return api_diagnostics(config, &request);
    }
    if request.path == "/tunnel/history" {
        if request.method != "GET" {
            return text_response(405, "method not allowed\n");
        }
        return match read_telegram_history(&config.telegram_stats_path) {
            Some(rows) => diagnostic_response(200, serde_json::to_vec(&rows).unwrap_or_default()),
            None => diagnostic_response(503, b"{\"available\":false}".to_vec()),
        };
    }
    if request.path == "/tunnel/stats" {
        if request.method != "GET" {
            return text_response(405, "method not allowed\n");
        }
        return match read_telegram_stats(&config.telegram_stats_path) {
            Some(stats) => json_response(200, &stats),
            None => static_json_response(
                503,
                r#"{"error":"процесс Telegram не вернул статистику","ok":false}"#,
            ),
        };
    }
    if request.path == "/tunnel/check" {
        if request.method == "GET" {
            return json_response(200, &telegram_diagnostics_snapshot(config));
        }
        if request.method == "POST" {
            return match start_telegram_check(config, "telegram-check") {
                Ok(()) => static_json_response(202, r#"{"ok":true}"#),
                Err(ActionError::Busy) => static_json_response(
                    409,
                    r#"{"error":"диагностика Telegram уже выполняется","ok":false}"#,
                ),
                Err(_) => static_json_response(
                    500,
                    r#"{"error":"не удалось запустить диагностику Telegram","ok":false}"#,
                ),
            };
        }
        return text_response(405, "method not allowed\n");
    }
    if request.path == "/tunnel/enable" || request.path == "/tunnel/disable" {
        if request.method != "POST" {
            return text_response(405, "method not allowed\n");
        }
        let control_path = if request.path.ends_with("enable") {
            "/api/control/telegram-enable"
        } else {
            "/api/control/telegram-disable"
        };
        return api_control_path(config, &request, control_path);
    }
    if request.path.starts_with("/api/control/") {
        if request.method != "POST" {
            return text_response(405, "method not allowed\n");
        }
        return api_control(config, &request);
    }
    if request.method != "GET" {
        return text_response(405, "method not allowed\n");
    }
    if request.path == "/api/status" {
        return api_status(config, request.query, false);
    }
    panel_asset(config, &request)
}

fn panel_asset(config: &Config, request: &Request<'_>) -> Response {
    if request.path == "/" {
        return static_asset(config, request, "index.html", "text/html; charset=utf-8");
    }
    let Some(name) = request.path.strip_prefix("/assets/") else {
        return text_response(404, "not found\n");
    };
    // Подавайте только имена из белого списка. Шрифты также используют плоские URL-адреса.
    const ASSETS: &[(&str, &[&str])] = &[
        (
            "image/svg+xml",
            &["favicon.svg", "favicon-newyear.svg", "refresh-mask.svg"],
        ),
        ("image/webp", &["meta-marks.webp"]),
        (
            "text/css; charset=utf-8",
            &["panel.css", "supporter-gallery.css"],
        ),
        (
            "application/javascript; charset=utf-8",
            &[
                "panel.js",
                "marked.js",
                "release-markdown.js",
                "diagnostics.js",
                "telegram-flow.js",
                "telegram-flow-prototype.js",
                "gsap.js",
                "panel-motion.js",
                "panel-snow.js",
                "supporter-gallery.js",
                "supporter-art.js",
                "supporters.js",
            ],
        ),
        (
            "font/woff2",
            &[
                "fonts/onest.woff2",
                "fonts/jbmono.woff2",
                "fonts/nunito-cyrillic.woff2",
                "fonts/nunito-latin.woff2",
                "fonts/manrope-cyrillic.woff2",
                "fonts/manrope-latin.woff2",
                "fonts/unbounded-cyrillic.woff2",
                "fonts/unbounded-latin.woff2",
                "fonts/unbounded-wordmark.woff2",
                "fonts/plexmono-cyrillic.woff2",
                "fonts/plexmono-latin.woff2",
                "fonts/plexmono-semibold-cyrillic.woff2",
                "fonts/plexmono-semibold-latin.woff2",
            ],
        ),
    ];
    for &(content_type, files) in ASSETS {
        for &file in files {
            if name == file.strip_prefix("fonts/").unwrap_or(file) {
                return static_asset(config, request, file, content_type);
            }
        }
    }
    text_response(404, "not found\n")
}

pub fn serve(listener: TcpListener, config: Config) -> std::io::Result<()> {
    STOP_REQUESTED.store(false, Ordering::Release);
    #[cfg(unix)]
    unsafe {
        let handler = stop_signal as *const () as libc::sighandler_t;
        libc::signal(libc::SIGINT, handler);
        libc::signal(libc::SIGTERM, handler);
    }
    listener.set_nonblocking(true)?;
    let mut next_cpu = std::time::Instant::now();
    while !STOP_REQUESTED.load(Ordering::Acquire) {
        let now = std::time::Instant::now();
        if now >= next_cpu {
            next_cpu = now + cpu_history::INTERVAL;
            let sample = cpu_history::read_cpu();
            config
                .cpu_history
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record(now, sample);
        }
        let _ = runtime_heartbeat(&config.health_path);
        let mut stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                wait_for_connection(&listener)?;
                continue;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if handle_connection(&mut stream, &config).is_err() {
            continue;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn wait_for_connection(listener: &TcpListener) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    let mut watch = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // Таймаут сохраняет период проверки heartbeat, а входящее соединение будит панель раньше.
    if unsafe { libc::poll(&mut watch, 1, 100) } < 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn wait_for_connection(_: &TcpListener) -> std::io::Result<()> {
    std::thread::sleep(Duration::from_millis(100));
    Ok(())
}

fn handle_connection(stream: &mut TcpStream, config: &Config) -> std::io::Result<()> {
    if stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .is_err()
        || stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .is_err()
    {
        return Ok(());
    }
    let request = read_request(stream)?;
    let response = match request {
        Ok(raw)
            if Request::parse(&raw)
                .is_ok_and(|r| r.method == "POST" && r.path == telegram_proxy::CHECK_PATH) =>
        {
            return telegram_proxy::serve_check(stream, config, raw);
        }
        Ok(raw) => handle_request_at(config, &raw, Some(stream)),
        Err(status) => text_response(
            status,
            if status == 408 {
                "request timeout\n"
            } else if status == 431 {
                "request too large\n"
            } else {
                "bad request\n"
            },
        ),
    };
    response.send(stream)
}

#[cfg(unix)]
extern "C" fn stop_signal(_: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::Release);
}

#[cfg(unix)]
fn runtime_heartbeat(path: &Path) -> std::io::Result<()> {
    let now = monotonic_ms();
    let mut last = LAST_HEARTBEAT.lock().expect("heartbeat clock lock");
    if *last != 0 && now >= *last && now - *last < 1000 {
        return Ok(());
    }
    let pid = std::process::id();
    let start_ticks = fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|stat| {
            let close = stat.rfind(')')?;
            stat[close + 1..]
                .split_whitespace()
                .nth(19)?
                .parse::<u64>()
                .ok()
        })
        .unwrap_or(0);
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "local".into());
    let release = option_env!("R2O_RELEASE_ID").unwrap_or("dev");
    let body = format!("R2OH1 {pid} {start_ticks} {now} {boot} {release} 20 - 0 1 1\n");
    let temp = PathBuf::from(format!("{}.tmp.{pid}", path.display()));
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(0o600);
    let mut file = options.open(&temp)?;
    if let Err(error) = file
        .write_all(body.as_bytes())
        .and_then(|_| file.sync_all())
    {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    drop(file);
    if let Err(error) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    *last = now;
    static LAST_MEMORY: Mutex<u64> = Mutex::new(0);
    r2o_core::memory_diagnostics::from_heartbeat(
        path,
        start_ticks,
        now,
        &mut LAST_MEMORY.lock().expect("memory heartbeat clock lock"),
    );
    Ok(())
}

#[cfg(not(unix))]
fn runtime_heartbeat(_: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn monotonic_ms() -> u64 {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) } != 0 {
        return 0;
    }
    (time.tv_sec as u64)
        .saturating_mul(1000)
        .saturating_add((time.tv_nsec as u64) / 1_000_000)
}

fn read_request(stream: &mut TcpStream) -> std::io::Result<Result<Vec<u8>, u16>> {
    let mut raw = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        if raw.len() >= REQUEST_MAX {
            return Ok(Err(431));
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Ok(Err(408));
        }
        stream.set_read_timeout(Some(remaining))?;
        let available = chunk.len().min(REQUEST_MAX + 1 - raw.len());
        match stream.read(&mut chunk[..available]) {
            Ok(0) => return Ok(Err(400)),
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Ok(Err(408));
            }
            Err(e) => return Err(e),
        }
        if let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = end + 4;
            break;
        }
    }
    let header = String::from_utf8_lossy(&raw[..header_end]);
    let post_path = header
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("POST "))
        .and_then(|line| line.split_once(' '))
        .map(|(path, _)| path);
    let limit = match post_path {
        Some(exclusions::PATH) => exclusions::MAX_REQUEST,
        Some(
            "/api/panel/access"
            | remote_access::RCI_TOKEN
            | "/api/panel/policies"
            | "/api/panel/login"
            | "/api/panel/keendns/login"
            | "/api/panel/keendns",
        ) => remote_access::MAX_BODY,
        Some(
            "/api/telegram/workers" | telegram_proxy::SETTINGS_PATH | telegram_proxy::CHECK_PATH,
        ) => TELEGRAM_BODY_MAX,
        Some("/api/warp/configure") => warp::ROUTING_MAX,
        Some("/api/warp/configure-games") => warp::GAMES_MAX,
        Some(path)
            if path.starts_with("/api/warp/connect/")
                || path.starts_with("/api/warp/connect-auto/")
                || path.starts_with("/api/warp/connect-foreign/")
                || path.starts_with("/api/warp/connect-foreign-edge/") =>
        {
            warp::CONNECT_MAX
        }
        _ => return Ok(Ok(raw)),
    };
    let length = header
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    if length > limit {
        return Ok(Err(400));
    }
    let expected = header_end.saturating_add(length);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while raw.len() < expected {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Ok(Err(400));
        }
        stream.set_read_timeout(Some(remaining))?;
        let available = (expected - raw.len()).min(chunk.len());
        match stream.read(&mut chunk[..available]) {
            Ok(0) => return Ok(Err(400)),
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Ok(Err(400));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(Ok(raw))
}

fn text_response(status: u16, body: &str) -> Response {
    Response::new(
        status,
        "text/plain; charset=utf-8",
        body.as_bytes().to_vec(),
    )
}
fn json_response<T: Serialize>(status: u16, value: &T) -> Response {
    Response::new(
        status,
        "application/json; charset=utf-8",
        serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec()),
    )
}

#[inline(never)]
fn static_json_response(status: u16, body: &'static str) -> Response {
    Response::new(
        status,
        "application/json; charset=utf-8",
        body.as_bytes().to_vec(),
    )
}

fn json_error(status: u16, message: &str) -> Response {
    json_response(status, &json!({"ok":false,"message":message}))
}

#[path = "diagnostic_export.rs"]
mod diagnostic_export;

fn diagnostic_response(status: u16, body: impl Into<Vec<u8>>) -> Response {
    Response::new(status, "application/json; charset=utf-8", body)
        .header("Cache-Control", "no-store")
}

fn api_diagnostics(config: &Config, request: &Request<'_>) -> Response {
    let dir = config.state_dir.join("diagnostics");
    if request.method == "POST" {
        if !config.control_enabled || !same_origin(request) {
            return diagnostic_response(
                403,
                "{\"error\":\"требуется запрос с того же источника\"}"
                    .as_bytes()
                    .to_vec(),
            );
        }
        if !matches!(request.query, "enable" | "disable" | "pause" | "clear") {
            return diagnostic_response(400, b"{}".to_vec());
        }
        if diagnostics_control(&dir, request.query).is_err() {
            return diagnostic_response(
                500,
                "{\"error\":\"не удалось изменить состояние диагностики\"}"
                    .as_bytes()
                    .to_vec(),
            );
        }
        return diagnostic_response(
            200,
            if diagnostics_enabled(&dir) {
                b"{\"enabled\":true}".to_vec()
            } else {
                b"{\"enabled\":false}".to_vec()
            },
        )
        .header("X-R2O-Diagnostics-Paused", diagnostics_paused(&dir));
    }
    if !diagnostics_enabled(&dir) {
        return diagnostic_response(200, b"{\"enabled\":false}".to_vec());
    }
    if !request.query_present || request.query == "status" {
        return diagnostic_response(200, b"{\"enabled\":true}".to_vec())
            .header("X-R2O-Diagnostics-Paused", diagnostics_paused(&dir));
    }
    let paused = diagnostics_paused(&dir);
    let Some(mut report) =
        diagnostic_export::collect(&dir, request.query == "download", paused == "true")
    else {
        return diagnostic_response(503, b"{\"enabled\":true,\"pending\":true}".to_vec())
            .header("X-R2O-Diagnostics-Paused", paused);
    };
    if request.query == "download"
        && paused != "true"
        && report.is_object()
        && let Some(history) = read_telegram_history(&config.telegram_stats_path)
    {
        report["telegram_sessions"] = history;
    }
    let response = diagnostic_response(200, serde_json::to_vec(&report).unwrap_or_default())
        .header("X-R2O-Diagnostics-Paused", paused);
    if request.query == "download" {
        response.header(
            "Content-Disposition",
            "attachment; filename=\"r2o-diagnostics.json\"",
        )
    } else {
        response
    }
}

fn diagnostics_dir_valid(dir: &Path, create: bool) -> bool {
    if create {
        match fs::create_dir(dir) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).is_err() {
                        return false;
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return false,
        }
    }
    let Ok(metadata) = fs::symlink_metadata(dir) else {
        return false;
    };
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        metadata.uid() == unsafe { libc::geteuid() } && metadata.permissions().mode() & 0o077 == 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn diagnostics_enabled(dir: &Path) -> bool {
    if !diagnostics_dir_valid(dir, false) {
        return false;
    }
    let Ok(metadata) = fs::symlink_metadata(dir.join("enabled")) else {
        return false;
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        metadata.uid() == unsafe { libc::geteuid() } && metadata.permissions().mode() & 0o077 == 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn diagnostics_paused(dir: &Path) -> &'static str {
    if dir.join("paused").is_file() {
        "true"
    } else {
        "false"
    }
}

fn diagnostics_control(dir: &Path, action: &str) -> std::io::Result<()> {
    if !diagnostics_dir_valid(dir, true) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "каталог диагностики небезопасен",
        ));
    }
    #[cfg(unix)]
    let _guard = {
        let dir = File::open(dir)?;
        dir.lock()?;
        dir
    };
    fn create(path: &Path) -> std::io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(path)?.sync_all()
    }
    fn remove(dir: &Path, names: &[&str]) -> std::io::Result<()> {
        for name in names {
            match fs::remove_file(dir.join(name)) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
    let enabled = diagnostics_enabled(dir);
    match action {
        "pause" if enabled && diagnostics_paused(dir) == "false" => create(&dir.join("paused")),
        "enable" => {
            if !enabled {
                create(&dir.join("enabled"))?;
            }
            remove(dir, &["paused"])
        }
        "clear" if enabled => {
            remove(dir, &["enabled.next"])?;
            create(&dir.join("enabled.next"))?;
            fs::rename(dir.join("enabled.next"), dir.join("enabled"))?;
            remove(
                dir,
                &[
                    "report.json",
                    "report.new",
                    "report6.json",
                    "report6.new",
                    "runtime.json",
                    "refresh.request",
                ],
            )
        }
        "disable" => remove(
            dir,
            &[
                "enabled",
                "paused",
                "report.json",
                "report.new",
                "enabled.next",
            ],
        ),
        _ => Ok(()),
    }
}

fn live_split_catalog_path(path: &Path) -> PathBuf {
    path.with_extension("catalog.json")
}

fn live_split_status_path(path: &Path) -> PathBuf {
    path.with_extension("status.json")
}

const LIVE_FNV_OFFSET: u64 = 14_695_981_039_346_656_037;
const LIVE_FNV_PRIME: u64 = 1_099_511_628_211;

fn live_fnv_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(LIVE_FNV_PRIME);
    }
    hash
}

fn live_revision_after_boxes(boxes: &[u8]) -> u64 {
    let mut hash = LIVE_FNV_OFFSET;
    hash ^= 1;
    hash = hash.wrapping_mul(LIVE_FNV_PRIME);
    hash ^= boxes.len() as u64;
    hash = hash.wrapping_mul(LIVE_FNV_PRIME);
    live_fnv_update(hash, boxes)
}

fn live_revision_with_groups(boxes_state: u64, groups: &[u8]) -> String {
    let mut hash = boxes_state;
    hash ^= 2;
    hash = hash.wrapping_mul(LIVE_FNV_PRIME);
    hash ^= groups.len() as u64;
    hash = hash.wrapping_mul(LIVE_FNV_PRIME);
    hash = live_fnv_update(hash, groups);
    format!("{hash:016x}")
}

fn parse_simple_u64(raw: &[u8]) -> Option<u64> {
    if raw.is_empty() {
        return None;
    }
    let mut value = 0u64;
    for &byte in raw {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u64::from(byte - b'0'))?;
    }
    Some(value)
}

fn parse_live_revision_string(raw: &[u8]) -> Option<String> {
    let inner = raw.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    if inner.is_empty()
        || inner.len() > 64
        || !inner
            .iter()
            .all(|byte| byte.is_ascii_graphic() && *byte != b'"' && *byte != b'\\')
    {
        return None;
    }
    // Все байты выше проверены как ASCII graphic, поэтому UTF-8 корректен;
    // безопасное преобразование сохраняет ту же проверку без unsafe.
    std::str::from_utf8(inner).ok().map(str::to_owned)
}

fn is_hex16_revision(revision: &str) -> bool {
    revision.len() == 16 && revision.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn metadata_fingerprint(metadata: Option<&fs::Metadata>) -> u64 {
    let Some(metadata) = metadata else {
        return 0;
    };
    let mut value = metadata.len().wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mix = |value: &mut u64, part: u64| {
        *value = value.rotate_left(13) ^ part.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    };
    if let Ok(modified) = metadata.modified()
        && let Ok(duration) = modified.duration_since(UNIX_EPOCH)
    {
        mix(&mut value, duration.as_secs());
        mix(&mut value, u64::from(duration.subsec_nanos()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        mix(&mut value, metadata.dev());
        mix(&mut value, metadata.ino());
        mix(&mut value, metadata.ctime() as u64);
        mix(&mut value, metadata.ctime_nsec() as u64);
    }
    #[cfg(not(unix))]
    {
        if let Ok(created) = metadata.created()
            && let Ok(duration) = created.duration_since(UNIX_EPOCH)
        {
            mix(&mut value, duration.as_secs());
            mix(&mut value, u64::from(duration.subsec_nanos()));
        }
    }
    value.max(1)
}

struct SplitCatalog {
    revision: String,
    boxes_revision: String,
    boxes: Arc<RawValue>,
    boxes_state: u64,
    targets: u64,
}

struct SplitStatus {
    dynamic: Arc<Value>,
    revision: String,
    boxes_revision: String,
    targets: u64,
    groups_raw: Vec<u8>,
}

struct LegacyLive {
    dynamic: Arc<Value>,
    boxes: Option<Arc<Value>>,
    revision: Option<String>,
}

#[derive(Default)]
enum LegacyCache {
    #[default]
    Missing,
    Unparsed(Option<u64>),
    Parsed(LegacyLive),
    Invalid,
}

#[derive(Clone)]
enum BoxesFragment {
    Raw(Arc<RawValue>),
    Owned(Arc<Value>),
    Null,
}

impl Serialize for BoxesFragment {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Raw(raw) => raw.serialize(serializer),
            Self::Owned(value) => value.serialize(serializer),
            Self::Null => serializer.serialize_unit(),
        }
    }
}

struct LiveSnapshot {
    dynamic: Arc<Value>,
    boxes: BoxesFragment,
    include_boxes: bool,
    revision: Option<String>,
    modified: Option<SystemTime>,
    weight: usize,
}

#[derive(Clone, Copy, Default)]
struct LiveComponentStamp {
    stamp: u64,
    content_hash: u64,
    byte_len: usize,
    modified: Option<SystemTime>,
}

#[derive(Default)]
struct CachedLivePath {
    catalog_stamp: LiveComponentStamp,
    catalog: Option<SplitCatalog>,
    status_stamp: LiveComponentStamp,
    status: Option<SplitStatus>,
    legacy_stamp: LiveComponentStamp,
    legacy: LegacyCache,
    snapshot: Option<Arc<LiveSnapshot>>,
    last_good: Option<Arc<LiveSnapshot>>,
    weight: usize,
    tick: u64,
}

// Кэш ограничен и по числу путей, и по оценочному объёму памяти; старые
// записи вытесняются по LRU, а не очищаются все сразу.
const LIVE_CACHE_MAX_WEIGHT: usize = 48 * 1024 * 1024;
const LIVE_CACHE_MAX_ENTRIES: usize = 48;

#[derive(Default)]
struct LiveCache {
    paths: HashMap<PathBuf, CachedLivePath>,
    weight: usize,
    tick: u64,
}

impl LiveCache {
    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    fn take_path(&mut self, path: &Path) -> Option<CachedLivePath> {
        let entry = self.paths.remove(path)?;
        self.weight = self.weight.saturating_sub(entry.weight);
        Some(entry)
    }

    fn remove_path(&mut self, path: &Path) {
        self.take_path(path);
        if self.paths.is_empty() {
            self.paths.shrink_to(0);
        }
    }

    fn insert_path(&mut self, path: PathBuf, entry: CachedLivePath) {
        let weight = entry.weight;
        if let Some(previous) = self.paths.insert(path, entry) {
            self.weight = self.weight.saturating_sub(previous.weight);
        }
        self.weight = self.weight.saturating_add(weight);
        while self.paths.len() > LIVE_CACHE_MAX_ENTRIES || self.weight > LIVE_CACHE_MAX_WEIGHT {
            let Some(oldest) = self
                .paths
                .iter()
                .min_by_key(|(_, entry)| entry.tick)
                .map(|(path, _)| path.clone())
            else {
                break;
            };
            self.remove_path(&oldest);
        }
    }
}

fn live_cache() -> &'static Mutex<LiveCache> {
    static CACHE: OnceLock<Mutex<LiveCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(LiveCache::default()))
}

fn parse_split_header(raw: &[u8]) -> Option<(String, String, u64)> {
    if parse_simple_u64(top_level_raw_value(raw, "schema")?)? != 1 {
        return None;
    }
    Some((
        parse_live_revision_string(top_level_raw_value(raw, "revision")?)?,
        parse_live_revision_string(top_level_raw_value(raw, "boxes_revision")?)?,
        parse_simple_u64(top_level_raw_value(raw, "targets")?)?,
    ))
}

fn parse_split_catalog(raw: &[u8]) -> Option<SplitCatalog> {
    let (revision, boxes_revision, targets) = parse_split_header(raw)?;
    let boxes_raw = top_level_raw_value(raw, "boxes")?;
    // Сырой фрагмент проверяет и принимает сам serde_json, без transmute
    // между Arc<str> и Arc<RawValue>.
    if boxes_raw.first() != Some(&b'[') {
        return None;
    }
    let boxes_text = std::str::from_utf8(boxes_raw).ok()?;
    let boxes_json: Box<RawValue> = serde_json::from_str(boxes_text).ok()?;
    let boxes: Arc<RawValue> = Arc::from(boxes_json);
    let boxes_state = live_revision_after_boxes(boxes.get().as_bytes());
    Some(SplitCatalog {
        revision,
        boxes_revision,
        boxes,
        boxes_state,
        targets,
    })
}

fn parse_split_status(raw: &[u8]) -> Option<SplitStatus> {
    let (revision, boxes_revision, targets) = parse_split_header(raw)?;
    let groups_raw = top_level_raw_value(raw, "groups")?.to_vec();
    let mut value: Value = serde_json::from_slice(raw).ok()?;
    if !value
        .as_object()?
        .get("groups")
        .is_some_and(Value::is_array)
    {
        return None;
    }
    normalize_dns_profiles(&mut value);
    if let Some(object) = value.as_object_mut() {
        for key in ["schema", "revision", "boxes_revision", "boxes"] {
            object.remove(key);
        }
    }
    Some(SplitStatus {
        dynamic: Arc::new(value),
        revision,
        boxes_revision,
        targets,
        groups_raw,
    })
}

fn parse_legacy_live(raw: &[u8]) -> Option<LegacyLive> {
    #[cfg(test)]
    LEGACY_PARSE_CALLS.with(|calls| calls.set(calls.get() + 1));
    let mut value: Value = serde_json::from_slice(raw).ok()?;
    let object = value.as_object_mut()?;
    let boxes = object.remove("boxes");
    if boxes.as_ref().is_some_and(|boxes| !boxes.is_array()) {
        return None;
    }
    let revision = if boxes.is_some() && object.get("groups").is_some_and(Value::is_array) {
        catalog_revision(raw)
    } else {
        None
    };
    normalize_dns_profiles(&mut value);
    Some(LegacyLive {
        dynamic: Arc::new(value),
        boxes: boxes.map(Arc::new),
        revision,
    })
}

fn live_mtime(modified: Option<SystemTime>) -> Option<u64> {
    modified
        .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs())
}

fn rfc3339_utc(seconds: u64, nanos: u32) -> Option<String> {
    let days = (seconds / 86_400) as i64;
    let day_seconds = seconds % 86_400;
    let (hour, minute, second) = (
        day_seconds / 3_600,
        day_seconds % 3_600 / 60,
        day_seconds % 60,
    );
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_part = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_part + 2) / 5 + 1;
    let month = month_part + if month_part < 10 { 3 } else { -9 };
    let year = year + i64::from(month <= 2);
    if !(0..=9999).contains(&year) {
        return None;
    }
    let mut text = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}");
    if nanos != 0 {
        let mut fraction = format!("{nanos:09}");
        while fraction.ends_with('0') {
            fraction.pop();
        }
        text.push('.');
        text.push_str(&fraction);
    }
    text.push('Z');
    Some(text)
}

fn live_file_stamp(path: &Path, limit: usize) -> u64 {
    metadata_fingerprint(
        open_regular_file(path, limit)
            .ok()
            .map(|(_, metadata)| metadata)
            .as_ref(),
    )
}

enum LiveComponentRead {
    Missing,
    Unchanged(LiveComponentStamp),
    Changed(LiveComponentStamp, Vec<u8>),
}

fn read_live_component(path: &Path, cached: LiveComponentStamp, limit: usize) -> LiveComponentRead {
    // В Windows метаданные файла имеют грубое разрешение по времени и не
    // содержат inode/ctime, поэтому быстрый путь по штампу там может не
    // заметить перезапись того же размера. Проверяем содержимое хэшем:
    // неизменённый каталог всё равно не разбирается повторно.
    if !cfg!(windows) && cached.stamp != 0 && live_file_stamp(path, limit) == cached.stamp {
        return LiveComponentRead::Unchanged(cached);
    }
    let Ok((bytes, metadata, _)) = read_open_file(path, limit) else {
        return LiveComponentRead::Missing;
    };
    let stamp = LiveComponentStamp {
        stamp: metadata_fingerprint(Some(&metadata)),
        content_hash: live_fnv_update(LIVE_FNV_OFFSET, &bytes),
        byte_len: bytes.len(),
        modified: metadata.modified().ok(),
    };
    if cached.content_hash == stamp.content_hash && cached.byte_len == stamp.byte_len {
        // Файл переписан или тронут без изменения содержимого: разбор не нужен.
        return LiveComponentRead::Unchanged(stamp);
    }
    LiveComponentRead::Changed(stamp, bytes)
}

fn split_snapshot(
    catalog: &SplitCatalog,
    status: &SplitStatus,
    catalog_stamp: LiveComponentStamp,
    status_stamp: LiveComponentStamp,
) -> Option<Arc<LiveSnapshot>> {
    let consistent = catalog.revision == status.revision
        && catalog.boxes_revision == status.boxes_revision
        && catalog.targets == status.targets
        && (!is_hex16_revision(&status.revision)
            || !is_hex16_revision(&status.boxes_revision)
            || live_revision_with_groups(catalog.boxes_state, &status.groups_raw)
                == status.revision);
    if !consistent {
        return None;
    }
    let weight = catalog_stamp
        .byte_len
        .saturating_add(status_stamp.byte_len.saturating_mul(2))
        .saturating_add(512);
    Some(Arc::new(LiveSnapshot {
        dynamic: Arc::clone(&status.dynamic),
        boxes: BoxesFragment::Raw(Arc::clone(&catalog.boxes)),
        include_boxes: true,
        revision: Some(status.revision.clone()),
        modified: status_stamp.modified,
        weight,
    }))
}

fn legacy_snapshot(legacy: &LegacyLive, legacy_stamp: LiveComponentStamp) -> Arc<LiveSnapshot> {
    let (boxes, include_boxes) = match &legacy.boxes {
        Some(boxes) => (BoxesFragment::Owned(Arc::clone(boxes)), true),
        None => (BoxesFragment::Null, false),
    };
    let weight = legacy_stamp.byte_len.saturating_mul(2).saturating_add(512);
    Arc::new(LiveSnapshot {
        dynamic: Arc::clone(&legacy.dynamic),
        boxes,
        include_boxes,
        revision: legacy.revision.clone(),
        modified: legacy_stamp.modified,
        weight,
    })
}

#[cold]
fn status_only_snapshot(
    status: &SplitStatus,
    status_stamp: LiveComponentStamp,
) -> Arc<LiveSnapshot> {
    let weight = status_stamp.byte_len.saturating_mul(2).saturating_add(512);
    Arc::new(LiveSnapshot {
        dynamic: Arc::clone(&status.dynamic),
        boxes: BoxesFragment::Null,
        include_boxes: false,
        revision: None,
        modified: status_stamp.modified,
        weight,
    })
}

fn live_cache_entry_weight(entry: &CachedLivePath) -> usize {
    let mut weight = live_snapshot_weight(entry.snapshot.as_ref(), entry.last_good.as_ref());
    let split_snapshot = entry.snapshot.as_ref().filter(|snapshot| {
        entry
            .status
            .as_ref()
            .is_some_and(|status| Arc::ptr_eq(&snapshot.dynamic, &status.dynamic))
    });
    if let Some(catalog) = &entry.catalog
        && !split_snapshot.is_some_and(|snapshot| {
            matches!(&snapshot.boxes, BoxesFragment::Raw(raw) if Arc::ptr_eq(raw, &catalog.boxes))
        })
    {
        weight = weight
            .saturating_add(catalog.boxes.get().len())
            .saturating_add(256);
    }
    if let Some(status) = &entry.status
        && split_snapshot.is_none()
    {
        weight = weight
            .saturating_add(status.groups_raw.len())
            .saturating_add(entry.status_stamp.byte_len.saturating_mul(2))
            .saturating_add(256);
    }
    if let LegacyCache::Unparsed(Some(_)) = &entry.legacy {
        weight = weight.saturating_add(40);
    }
    weight
}

fn legacy_revision_hint(raw: &[u8]) -> Option<u64> {
    let boxes = top_level_raw_value(raw, "boxes")?;
    if boxes.first() != Some(&b'[') {
        return None;
    }
    let groups = top_level_raw_value(raw, "groups")?;
    if groups.first() != Some(&b'[') {
        return None;
    }
    catalog_revision_hash_from_parts(Some(boxes), Some(groups))
}

fn ensure_legacy_parsed(
    path: &Path,
    entry: &mut CachedLivePath,
    pending: &mut Option<Vec<u8>>,
) -> bool {
    match &entry.legacy {
        LegacyCache::Parsed(_) => return true,
        LegacyCache::Missing | LegacyCache::Invalid => return false,
        LegacyCache::Unparsed(_) => {}
    }
    let bytes = if let Some(bytes) = pending.take() {
        bytes
    } else {
        let Ok((bytes, metadata, _)) = read_open_file(path, LIVE_STATUS_MAX) else {
            entry.legacy_stamp = LiveComponentStamp::default();
            entry.legacy = LegacyCache::Missing;
            return false;
        };
        entry.legacy_stamp = LiveComponentStamp {
            stamp: metadata_fingerprint(Some(&metadata)),
            content_hash: live_fnv_update(LIVE_FNV_OFFSET, &bytes),
            byte_len: bytes.len(),
            modified: metadata.modified().ok(),
        };
        bytes
    };
    match parse_legacy_live(&bytes) {
        Some(legacy) => {
            entry.legacy = LegacyCache::Parsed(legacy);
            true
        }
        None => {
            entry.legacy = LegacyCache::Invalid;
            false
        }
    }
}

fn drop_parsed_legacy(entry: &mut CachedLivePath) {
    if let LegacyCache::Parsed(legacy) = &entry.legacy {
        let revision_hint = legacy
            .revision
            .as_deref()
            .and_then(|revision| u64::from_str_radix(revision, 16).ok());
        entry.legacy = LegacyCache::Unparsed(revision_hint);
    }
}

fn live_snapshot_weight(
    snapshot: Option<&Arc<LiveSnapshot>>,
    last_good: Option<&Arc<LiveSnapshot>>,
) -> usize {
    match (snapshot, last_good) {
        (Some(snapshot), Some(last_good)) if Arc::ptr_eq(snapshot, last_good) => snapshot.weight,
        (Some(snapshot), Some(last_good)) => snapshot.weight.saturating_add(last_good.weight),
        (Some(snapshot), None) => snapshot.weight,
        (None, Some(last_good)) => last_good.weight,
        (None, None) => 0,
    }
}

fn refresh_live_snapshot_modified(entry: &mut CachedLivePath) -> bool {
    let Some(current) = entry.snapshot.as_ref().map(Arc::clone) else {
        return false;
    };
    let split_modified = entry
        .status
        .as_ref()
        .filter(|status| Arc::ptr_eq(&current.dynamic, &status.dynamic))
        .map(|_| entry.status_stamp.modified);
    let source_modified = split_modified.or_else(|| match &entry.legacy {
        LegacyCache::Parsed(legacy) if Arc::ptr_eq(&current.dynamic, &legacy.dynamic) => {
            Some(entry.legacy_stamp.modified)
        }
        _ => None,
    });
    let Some(modified) = source_modified else {
        return false;
    };
    if current.modified == modified {
        return false;
    }
    let last_good_same = entry
        .last_good
        .as_ref()
        .is_some_and(|last_good| Arc::ptr_eq(last_good, &current));
    let refreshed = Arc::new(LiveSnapshot {
        dynamic: Arc::clone(&current.dynamic),
        boxes: current.boxes.clone(),
        include_boxes: current.include_boxes,
        revision: current.revision.clone(),
        modified,
        weight: current.weight,
    });
    entry.snapshot = Some(Arc::clone(&refreshed));
    if last_good_same {
        entry.last_good = Some(refreshed);
    }
    true
}

fn load_live_snapshot(path: &Path) -> Option<Arc<LiveSnapshot>> {
    let mut entry = {
        let mut cache = live_cache()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let tick = cache.next_tick();
        match cache.take_path(path) {
            Some(mut entry) => {
                entry.tick = tick;
                entry
            }
            None => CachedLivePath {
                tick,
                ..CachedLivePath::default()
            },
        }
    };
    let mut content_changed = false;
    let mut pending_legacy: Option<Vec<u8>> = None;
    match read_live_component(
        &live_split_catalog_path(path),
        entry.catalog_stamp,
        LIVE_CATALOG_MAX,
    ) {
        LiveComponentRead::Missing => {
            entry.catalog_stamp = LiveComponentStamp::default();
            entry.catalog = None;
            content_changed = true;
        }
        LiveComponentRead::Unchanged(stamp) => entry.catalog_stamp = stamp,
        LiveComponentRead::Changed(stamp, bytes) => {
            entry.catalog_stamp = stamp;
            entry.catalog = parse_split_catalog(&bytes);
            content_changed = true;
        }
    }
    match read_live_component(
        &live_split_status_path(path),
        entry.status_stamp,
        LIVE_STATUS_MAX,
    ) {
        LiveComponentRead::Missing => {
            entry.status_stamp = LiveComponentStamp::default();
            entry.status = None;
            content_changed = true;
        }
        LiveComponentRead::Unchanged(stamp) => entry.status_stamp = stamp,
        LiveComponentRead::Changed(stamp, bytes) => {
            entry.status_stamp = stamp;
            entry.status = parse_split_status(&bytes);
            content_changed = true;
        }
    }
    match read_live_component(path, entry.legacy_stamp, LIVE_STATUS_MAX) {
        LiveComponentRead::Missing => {
            entry.legacy_stamp = LiveComponentStamp::default();
            entry.legacy = LegacyCache::Missing;
            content_changed = true;
        }
        LiveComponentRead::Unchanged(stamp) => entry.legacy_stamp = stamp,
        LiveComponentRead::Changed(stamp, bytes) => {
            entry.legacy_stamp = stamp;
            entry.legacy = LegacyCache::Unparsed(legacy_revision_hint(&bytes));
            pending_legacy = Some(bytes);
            content_changed = true;
        }
    }
    if content_changed {
        let split = match (entry.catalog.as_ref(), entry.status.as_ref()) {
            (Some(catalog), Some(status)) => {
                split_snapshot(catalog, status, entry.catalog_stamp, entry.status_stamp)
            }
            _ => None,
        };
        if let Some(split) = split {
            let mut selected_legacy = None;
            let legacy_newer = matches!(
                (entry.legacy_stamp.modified, split.modified),
                (Some(legacy_modified), Some(split_modified)) if legacy_modified > split_modified
            );
            if legacy_newer && !matches!(entry.legacy, LegacyCache::Missing | LegacyCache::Invalid)
            {
                let hint_matches_split = match &entry.legacy {
                    LegacyCache::Unparsed(Some(hint)) => {
                        split.revision.as_deref().is_some_and(|revision| {
                            is_hex16_revision(revision)
                                && revision.bytes().all(|byte| {
                                    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
                                })
                                && u64::from_str_radix(revision, 16).ok() == Some(*hint)
                        })
                    }
                    _ => false,
                };
                if !hint_matches_split {
                    let _ = ensure_legacy_parsed(path, &mut entry, &mut pending_legacy);
                    if let LegacyCache::Parsed(legacy) = &entry.legacy
                        && legacy.revision.as_deref() != split.revision.as_deref()
                    {
                        selected_legacy = Some(legacy_snapshot(legacy, entry.legacy_stamp));
                    }
                }
            }
            entry.last_good = Some(Arc::clone(&split));
            if let Some(legacy) = selected_legacy {
                entry.snapshot = Some(legacy);
            } else {
                drop_parsed_legacy(&mut entry);
                entry.snapshot = Some(split);
            }
        } else {
            let _ = ensure_legacy_parsed(path, &mut entry, &mut pending_legacy);
            if let LegacyCache::Parsed(value) = &entry.legacy {
                let legacy = legacy_snapshot(value, entry.legacy_stamp);
                entry.snapshot = Some(legacy);
            } else if entry.catalog.is_none()
                && let Some(status) = entry.status.as_ref()
                && entry.last_good.as_ref().is_none_or(|last_good| {
                    last_good.revision.as_deref() != Some(status.revision.as_str())
                        || entry.status_stamp.modified > last_good.modified
                })
            {
                // Большой, отсутствующий или повреждённый каталог без
                // актуального согласованного снимка не должен скрывать свежий
                // обзор и состояние связи с датапатом.
                entry.snapshot = Some(status_only_snapshot(status, entry.status_stamp));
            } else {
                entry.snapshot = entry.last_good.clone();
            }
        }
        entry.weight = live_cache_entry_weight(&entry);
    } else {
        let _ = refresh_live_snapshot_modified(&mut entry);
    }
    let snapshot = entry.snapshot.clone();
    let mut cache = live_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    cache.insert_path(path.to_path_buf(), entry);
    snapshot
}

fn extra_is_fresh(mtime: Option<u64>, now: u64, engine_pid: Option<(u32, u64)>) -> bool {
    mtime.is_some_and(|modified| {
        let within_window = if modified > now {
            modified - now <= 5
        } else {
            now - modified <= 15
        };
        let after_engine = engine_pid.is_none_or(|(_, started)| modified >= started);
        within_window && after_engine
    })
}

fn prepare_live(
    config: &Config,
    now: u64,
    engine_pid: Option<(u32, u64)>,
) -> Option<Arc<LiveSnapshot>> {
    let primary = load_live_snapshot(&config.live_path)?;
    let mut extras = Vec::new();
    for path in &config.live_extra_paths {
        let Some(extra) = load_live_snapshot(path) else {
            continue;
        };
        if extra_is_fresh(live_mtime(extra.modified), now, engine_pid)
            && extra.dynamic.get("linked").and_then(Value::as_bool) == Some(true)
        {
            extras.push(extra);
        }
    }
    if extras.is_empty() {
        return Some(primary);
    }
    let mut dynamic = (*primary.dynamic).clone();
    let mut boxes = primary.boxes.clone();
    let mut include_boxes = primary.include_boxes;
    let mut revision = primary.revision.clone();
    for extra in extras {
        let extra_dynamic = extra.dynamic.as_ref();
        let use_extra_catalog = extra_dynamic["confirms"].as_u64().unwrap_or(0)
            > dynamic["confirms"].as_u64().unwrap_or(0)
            || extra_dynamic["targets"].as_u64().unwrap_or(0)
                > dynamic["targets"].as_u64().unwrap_or(0);
        if use_extra_catalog {
            let has_catalog =
                extra.include_boxes && extra_dynamic.get("groups").is_some_and(Value::is_array);
            if has_catalog {
                boxes = extra.boxes.clone();
                include_boxes = true;
                revision = extra.revision.clone();
            } else {
                revision = None;
            }
        }
        merge_live_dynamic(&mut dynamic, extra_dynamic, use_extra_catalog);
    }
    Some(Arc::new(LiveSnapshot {
        dynamic: Arc::new(dynamic),
        boxes,
        include_boxes,
        revision,
        modified: primary.modified,
        weight: primary.weight,
    }))
}

struct KnowledgeBorrowed<'a> {
    dynamic: &'a Value,
    linked: bool,
    boxes: &'a BoxesFragment,
    include_boxes: bool,
    null_groups: bool,
}

impl Serialize for KnowledgeBorrowed<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let Some(object) = self.dynamic.as_object() else {
            return Err(serde::ser::Error::custom("live knowledge is not an object"));
        };
        let mut map = serializer.serialize_map(None)?;
        for (key, value) in object {
            if key == "boxes" {
                continue;
            }
            if key == "linked" {
                map.serialize_entry("linked", &self.linked)?;
                continue;
            }
            if self.null_groups && key == "groups" {
                map.serialize_entry("groups", &Option::<()>::None)?;
                continue;
            }
            map.serialize_entry(key, value)?;
        }
        if self.include_boxes {
            if self.null_groups {
                map.serialize_entry("boxes", &Option::<()>::None)?;
            } else {
                map.serialize_entry("boxes", self.boxes)?;
            }
        }
        map.end()
    }
}

enum KnowledgeResponse<'a> {
    Borrowed(KnowledgeBorrowed<'a>),
    Owned(Value),
}

impl Serialize for KnowledgeResponse<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Borrowed(knowledge) => knowledge.serialize(serializer),
            Self::Owned(value) => value.serialize(serializer),
        }
    }
}

struct StatusResponse<'a> {
    snapshot: &'a Value,
    knowledge: KnowledgeResponse<'a>,
    catalog_revision: Option<&'a str>,
    catalog_unchanged: Option<bool>,
}

impl Serialize for StatusResponse<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("snapshot", self.snapshot)?;
        map.serialize_entry("knowledge", &self.knowledge)?;
        if let Some(revision) = self.catalog_revision {
            map.serialize_entry("catalog_revision", revision)?;
            if let Some(unchanged) = self.catalog_unchanged {
                map.serialize_entry("catalog_unchanged", &unchanged)?;
            }
        }
        map.end()
    }
}

fn api_status(config: &Config, query: &str, monitor: bool) -> Response {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    let engine_pid = pid_path_running(&config.engine_pid_path).or_else(|| {
        config
            .engine_pid_fallback
            .as_deref()
            .and_then(pid_path_running)
    });
    let controller_running = pid_path_running(&config.controller_pid_path).is_some()
        || config
            .controller_pid_fallback
            .as_deref()
            .and_then(pid_path_running)
            .is_some();

    let prepared = prepare_live(config, now, engine_pid);
    let primary_mtime = prepared.as_ref().and_then(|live| live_mtime(live.modified));
    let live_fresh = extra_is_fresh(primary_mtime, now, engine_pid);
    let have_catalog = prepared.as_ref().is_some_and(|live| {
        live.include_boxes
            && live
                .dynamic
                .get("catalog_at")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.is_empty())
    });
    let raw_linked = prepared
        .as_ref()
        .and_then(|live| live.dynamic.get("linked"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let linked = raw_linked && live_fresh && engine_pid.is_some() && controller_running;
    let revision = prepared.as_ref().and_then(|live| live.revision.clone());
    let unchanged = revision
        .as_ref()
        .is_some_and(|revision| query.strip_prefix("catalog_revision=") == Some(revision.as_str()));

    // Создавайте обзор на основе счетчиков, а не на основе отредактированной копии текущего отчета.
    // Неизвестные поля, имена хостов, конфигурация и идентификаторы процессов остаются
    // конфиденциальными.
    let mut snapshot = snapshot(config, linked, have_catalog, monitor);
    if !monitor {
        let mut meta_searches = Vec::new();
        if let Some(live) = prepared.as_ref()
            && let Some(searches) = live.dynamic["searches"].as_array()
        {
            for search in searches {
                let Some(target) = search["target"].as_str() else {
                    continue;
                };
                let Some(product) = r2o_core::meta::product(target) else {
                    continue;
                };
                meta_searches.push(json!({
                    "product":product,"host":search["target"],"phase":search["phase"],
                    "plan":search["plan"],"last_result":search["last_result"],
                    "application":search["application"],"transport":search["transport"],
                }));
                if meta_searches.len() >= 20 {
                    break;
                }
            }
        }
        snapshot["meta_protection"]["searches"] = Value::Array(meta_searches);
    }
    snapshot["version"] = Value::String(config.version.clone());
    snapshot["mode"] = Value::String(config.mode.clone());
    for (name, value) in [
        ("controls_enabled", !monitor && config.control_enabled),
        ("engine_running", engine_pid.is_some()),
        ("controller_running", controller_running),
        ("live_fresh", live_fresh),
    ] {
        snapshot[name] = Value::Bool(value);
    }
    snapshot["cpu_history"] = config
        .cpu_history
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .snapshot(std::time::Instant::now());
    snapshot["memory"] = config
        .process_memory
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .snapshot(config);
    if monitor {
        if let Some(rows) = snapshot["memory"]["components"].as_array_mut() {
            for row in rows {
                if let Some(fields) = row.as_object_mut() {
                    fields.remove("identity");
                }
            }
        }
    }

    let knowledge = if monitor {
        let fallback;
        let dynamic = match prepared.as_ref() {
            Some(live) => live.dynamic.as_ref(),
            None => {
                fallback = unavailable_knowledge();
                &fallback
            }
        };
        let mut queued = 0_u64;
        let active = dynamic["searches"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|row| {
                row["completed_at"].is_null()
                    && row["phase"] != "подтверждено, смотрим живой трафик"
            })
            .inspect(|row| {
                if row["phase"] == "ожидает безопасного слота замера" {
                    queued += 1;
                }
            })
            .count();
        let mut counters = numeric_fields(dynamic, &["confirms", "probes_used", "client_unfit"]);
        counters["linked"] = Value::Bool(linked);
        counters["active_searches"] = active.into();
        counters["queued_searches"] = queued.into();
        counters["measurements"] = numeric_fields(
            &dynamic["measurements"],
            &[
                "limit",
                "active",
                "cpu_usage_pct",
                "busiest_core_usage_pct",
                "scheduler_cpu_reserve_pct",
                "free_pct",
                "discovery_queued",
                "worker_threads_finishing",
            ],
        );
        KnowledgeResponse::Owned(counters)
    } else if let Some(live) = prepared.as_ref() {
        KnowledgeResponse::Borrowed(KnowledgeBorrowed {
            dynamic: live.dynamic.as_ref(),
            linked,
            boxes: &live.boxes,
            include_boxes: live.include_boxes,
            null_groups: unchanged,
        })
    } else {
        KnowledgeResponse::Owned(unavailable_knowledge())
    };
    let (catalog_revision, catalog_unchanged) = if !monitor {
        match revision.as_deref() {
            Some(revision) => (Some(revision), Some(unchanged)),
            None => (None, None),
        }
    } else {
        (None, None)
    };
    json_response(
        200,
        &StatusResponse {
            snapshot: &snapshot,
            knowledge,
            catalog_revision,
            catalog_unchanged,
        },
    )
}

fn numeric_fields(source: &Value, names: &[&str]) -> Value {
    let mut fields = serde_json::Map::new();
    for &name in names {
        if let Value::Number(number) = &source[name] {
            fields.insert(name.into(), Value::Number(number.clone()));
        }
    }
    Value::Object(fields)
}

fn merge_live_dynamic(primary: &mut Value, extra: &Value, use_extra_catalog: bool) {
    let extra_measurements = &extra["measurements"];
    let primary_has_searches = primary
        .get("searches")
        .and_then(Value::as_array)
        .is_some_and(|searches| !searches.is_empty());
    let extra_searches = extra.get("searches").and_then(Value::as_array);
    let extra_has_searches = extra_searches.is_some_and(|searches| !searches.is_empty());
    let primary_events = primary["autopick"]["datapath_events"].as_u64().unwrap_or(0);
    let extra_autopick = &extra["autopick"];
    let extra_events = extra_autopick["datapath_events"].as_u64().unwrap_or(0);
    let primary_suspects = primary["autopick"]["suspect_events"].as_u64().unwrap_or(0);
    let extra_suspects = extra_autopick["suspect_events"].as_u64().unwrap_or(0);
    let take_extra_autopick = extra_has_searches && !primary_has_searches
        || (extra_has_searches == primary_has_searches && extra_events > primary_events);

    let mut seen = HashSet::new();
    if let Some(searches) = primary.get("searches").and_then(Value::as_array) {
        for search in searches {
            seen.insert(live_search_key(search));
        }
    }
    if let Some(searches) = primary.get_mut("searches").and_then(Value::as_array_mut) {
        if let Some(extra_searches) = extra_searches {
            for search in extra_searches {
                if seen.insert(live_search_key(search)) {
                    searches.push(search.clone());
                }
            }
        }
    }
    merge_live_dns(primary, extra);
    merge_live_recipes(primary, extra);

    for key in ["probes_used", "client_unfit"] {
        add_live_counter(primary, extra, key);
    }
    if let Some(primary_autopick) = primary.get_mut("autopick").and_then(Value::as_object_mut) {
        for key in ["datapath_events", "suspect_events"] {
            let sum = primary_autopick
                .get(key)
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .saturating_add(extra_autopick[key].as_u64().unwrap_or(0));
            primary_autopick.insert(key.into(), Value::from(sum));
        }
    }
    if take_extra_autopick && let Some(autopick) = extra.get("autopick") {
        primary["autopick"] = autopick.clone();
        if let Some(primary_autopick) = primary.get_mut("autopick").and_then(Value::as_object_mut) {
            primary_autopick.insert(
                "datapath_events".into(),
                Value::from(primary_events.saturating_add(extra_events)),
            );
            primary_autopick.insert(
                "suspect_events".into(),
                Value::from(primary_suspects.saturating_add(extra_suspects)),
            );
        }
    }

    if let Some(primary_measurements) = primary
        .get_mut("measurements")
        .and_then(Value::as_object_mut)
    {
        let shared = primary_measurements.get("shared").and_then(Value::as_bool) == Some(true)
            && extra_measurements["shared"].as_bool() == Some(true);
        for key in ["discovery_queued", "worker_threads_finishing"] {
            if let Some(extra_count) = extra_measurements[key].as_u64() {
                let count = primary_measurements
                    .get(key)
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                primary_measurements
                    .insert(key.into(), Value::from(count.saturating_add(extra_count)));
            }
        }
        // Общий допуск уже целиком присутствует в основном снимке.
        if !shared {
            for key in ["active", "queued", "limit"] {
                let sum = primary_measurements
                    .get(key)
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    .saturating_add(extra_measurements[key].as_u64().unwrap_or(0));
                primary_measurements.insert(key.into(), Value::from(sum));
            }
            merge_live_u64(primary_measurements, extra_measurements, "free_pct", true);
            merge_live_u64(
                primary_measurements,
                extra_measurements,
                "scheduler_cpu_available_millicores",
                true,
            );
            merge_live_u64(
                primary_measurements,
                extra_measurements,
                "scheduler_cpu_headroom_millicores",
                true,
            );
            merge_live_u64(
                primary_measurements,
                extra_measurements,
                "discovery_cost_millicores",
                false,
            );
            if primary_measurements
                .get("cpu_cores")
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty)
                && let Some(cores) = extra_measurements["cpu_cores"].as_array()
            {
                primary_measurements.insert("cpu_cores".into(), Value::Array(cores.clone()));
            }
            if let Some(queues) = extra_measurements["nfqueue"].as_array()
                && let Some(current) = primary_measurements
                    .entry("nfqueue")
                    .or_insert_with(|| Value::Array(Vec::new()))
                    .as_array_mut()
            {
                for queue in queues.iter().filter(|row| row["queue"].is_number()) {
                    if !current.iter().any(|row| row["queue"] == queue["queue"]) {
                        current.push(queue.clone());
                    }
                }
            }
            merge_live_u64(
                primary_measurements,
                extra_measurements,
                "scheduler_cpu_reserve_pct",
                true,
            );
            if let Some(explicit) = primary_measurements
                .get("scheduler_cpu_reserve_pct")
                .and_then(Value::as_u64)
                && let Some(legacy) = primary_measurements.get("free_pct").and_then(Value::as_u64)
            {
                primary_measurements.insert(
                    "scheduler_cpu_reserve_pct".into(),
                    Value::from(explicit.min(legacy)),
                );
            }
            for key in ["cpu_usage_pct", "busiest_core_usage_pct"] {
                if primary_measurements
                    .get(key)
                    .and_then(Value::as_u64)
                    .is_none()
                    && let Some(value) = extra_measurements[key].as_u64()
                {
                    primary_measurements.insert(key.into(), Value::from(value));
                }
            }
            merge_live_u64(
                primary_measurements,
                extra_measurements,
                "mem_avail_mb",
                true,
            );
            merge_live_u64(primary_measurements, extra_measurements, "cores", false);
            merge_live_u64(
                primary_measurements,
                extra_measurements,
                "mem_total_mb",
                false,
            );
            merge_live_u64(
                primary_measurements,
                extra_measurements,
                "conntrack_pct",
                false,
            );
            if primary_measurements
                .get("limited_by")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
                && let Some(value) = extra_measurements.get("limited_by")
            {
                primary_measurements.insert("limited_by".into(), value.clone());
            }
        }
    }

    if use_extra_catalog && let Some(object) = extra.as_object() {
        // boxes переносится отдельно как RawValue/Arc, чтобы не строить
        // дерево serde_json::Value для всего статического каталога.
        for key in ["groups", "targets"] {
            if let Some(value) = object.get(key) {
                primary[key] = value.clone();
            }
        }
    }
    add_live_counter(primary, extra, "confirms");
}

// Старые живые файлы все еще можно читать во время обновления контроллера.
fn normalize_dns_profiles(snapshot: &mut Value) {
    let Some(rows) = snapshot
        .get_mut("dns_services")
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    if rows.iter().all(|row| row["connections"].is_array()) {
        return;
    }
    let mut profiles: Vec<Value> = Vec::with_capacity(rows.len());
    for mut row in std::mem::take(rows) {
        if row["scope"] != "router" || row["profile_id"].as_str().is_none() {
            continue;
        }
        if !row["connections"].is_array() {
            let configured = row["host"].as_str().and_then(|host| host.parse().ok());
            let resolved = row["resolved_ip"].as_str().and_then(|ip| ip.parse().ok());
            let endpoint = configured.or_else(|| {
                (row["dns_answer_confirmed"] == true && row["failure"] != "no_route")
                    .then_some(resolved)
                    .flatten()
            });
            let mut profile = json!({ "connections": [] });
            let fields = row.as_object_mut().expect("legacy DNS object");
            for key in [
                "profile_id",
                "protocol",
                "host",
                "port",
                "sni",
                "path",
                "source",
                "scope",
                "configured",
                "service_active",
                "parallel",
                "usage_observed",
                "requests_sent",
                "shared_listener_observed",
                "router_seen_at",
            ] {
                if let Some(value) = fields.remove(key) {
                    profile[key] = value;
                }
            }
            if let Some(address) = endpoint {
                let address: std::net::IpAddr = address;
                row["family"] = json!(if address.is_ipv4() { 4 } else { 6 });
                row["resolved_ip"] = json!(address.to_string());
                profile["connections"] = json!([row]);
            }
            row = profile;
        }
        if let Some(current) = profiles
            .iter_mut()
            .find(|current| current["profile_id"] == row["profile_id"])
        {
            merge_dns_connections(current, &row);
        } else {
            profiles.push(row);
        }
    }
    *rows = profiles;
}

#[inline(never)]
fn merge_live_dns(primary: &mut Value, extra: &Value) {
    let configured = |status| matches!(status, Some("known" | "activity_unknown"));
    if !configured(primary["dns_source_status"].as_str())
        || !configured(extra["dns_source_status"].as_str())
    {
        return;
    }
    let Some(extra_rows) = extra["dns_services"].as_array() else {
        return;
    };
    let Some(rows) = primary
        .get_mut("dns_services")
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    for row in extra_rows {
        let Some(profile) = row["profile_id"].as_str() else {
            continue;
        };
        if let Some(current) = rows.iter_mut().find(|current| {
            current["profile_id"].as_str() == Some(profile) && current["configured"] == true
        }) {
            if row["configured"] == true
                && current["service_active"] != false
                && row["service_active"] != false
            {
                if current["requests_sent"].as_u64().is_none() {
                    if let Some(sent) = row["requests_sent"].as_u64() {
                        current["requests_sent"] = json!(sent);
                        current["usage_observed"] = json!(
                            sent > 0
                                || current["usage_observed"] == true
                                || row["usage_observed"] == true
                        );
                    } else if row["usage_observed"] == true {
                        current["usage_observed"] = json!(true);
                    }
                }
                if row["shared_listener_observed"] == true {
                    current["shared_listener_observed"] = json!(true);
                }
                if row["parallel"] == true {
                    current["parallel"] = json!(true);
                }
                merge_dns_connections(current, row);
            }
        }
    }
}

const PANEL_RECIPES_MAX: usize = 16;
const PANEL_HISTORY_MAX: usize = 64;

#[inline(never)]
fn merge_live_recipes(primary: &mut Value, extra: &Value) {
    let Some(extra_recipes) = extra.get("recipes").filter(|value| value.is_object()) else {
        return;
    };
    if primary.get("recipes").and_then(Value::as_object).is_none() {
        primary["recipes"] = extra_recipes.clone();
        return;
    }
    let usable = |value: &str| matches!(value, "ok" | "empty");
    let primary_state = recipe_panel_state(&primary["recipes"]);
    let extra_state = recipe_panel_state(extra_recipes);
    if !usable(primary_state) && usable(extra_state) {
        primary["recipes"] = extra_recipes.clone();
        return;
    }
    if !usable(extra_state) {
        return;
    }
    let Some(primary_recipes) = primary.get_mut("recipes").and_then(Value::as_object_mut) else {
        return;
    };
    let Some(extra_recipes) = extra_recipes.as_object() else {
        return;
    };
    let mut rows = primary_recipes
        .get("rows")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if let Some(incoming) = extra_recipes.get("rows").and_then(Value::as_array) {
        for row in incoming {
            let key = recipe_row_key(row);
            if let Some(existing) = rows
                .iter_mut()
                .find(|current| recipe_row_key(current) == key)
            {
                let current_at = existing["confirmed_at"].as_u64().unwrap_or(0);
                let next_at = row["confirmed_at"].as_u64().unwrap_or(0);
                if next_at > current_at
                    || (next_at == current_at && row["state"].as_str() == Some("confirmed"))
                {
                    *existing = row.clone();
                }
            } else if rows.len() < PANEL_RECIPES_MAX {
                rows.push(row.clone());
            }
        }
    }
    rows.truncate(PANEL_RECIPES_MAX);

    let has_history =
        primary_recipes.contains_key("history") || extra_recipes.contains_key("history");
    let mut history_rows = primary_recipes
        .get("history")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if let Some(incoming) = extra_recipes.get("history").and_then(Value::as_array) {
        for row in incoming {
            let key = history_row_key(row);
            if let Some(existing) = history_rows
                .iter_mut()
                .find(|current| history_row_key(current) == key)
            {
                let current_at = existing["confirmed_at"].as_u64().unwrap_or(0);
                let next_at = row["confirmed_at"].as_u64().unwrap_or(0);
                if next_at > current_at
                    || (next_at == current_at && row["state"].as_str() == Some("confirmed"))
                {
                    *existing = row.clone();
                }
            } else if history_rows.len() < PANEL_HISTORY_MAX {
                history_rows.push(row.clone());
            }
        }
    }
    history_rows.truncate(PANEL_HISTORY_MAX);

    let history = merge_recipe_count(primary_recipes, extra_recipes, "history_records", true);
    let count_fields = [
        ("known_plan_records", true),
        ("orphan_records", true),
        ("modeled_records", true),
        ("saved_bindings", false),
        ("active_bindings", false),
        ("ech_bindings", false),
        ("supported_plans", false),
        ("supported_history", true),
    ];
    let counts = count_fields
        .map(|(field, sum)| merge_recipe_count(primary_recipes, extra_recipes, field, sum));
    let saved_plans = merge_recipe_count(primary_recipes, extra_recipes, "saved_plans", false);
    let unique = rows
        .iter()
        .filter_map(|row| row["id"].as_str())
        .collect::<HashSet<_>>()
        .len();
    let fresh = rows
        .iter()
        .filter(|row| row["state"].as_str() == Some("confirmed"))
        .filter_map(|row| row["id"].as_str())
        .collect::<HashSet<_>>()
        .len();
    let state = if rows.is_empty() && history == 0 && saved_plans == 0 {
        "empty"
    } else {
        "ok"
    };
    primary_recipes.insert("state".into(), Value::from(state));
    primary_recipes.insert("history_records".into(), Value::from(history));
    for ((field, _), value) in count_fields.into_iter().zip(counts) {
        primary_recipes.insert(field.into(), Value::from(value));
    }
    primary_recipes.insert("saved_plans".into(), Value::from(saved_plans));
    primary_recipes.insert("recipe_rows".into(), Value::from(rows.len()));
    primary_recipes.insert("unique_recipes".into(), Value::from(unique));
    primary_recipes.insert("fresh_recipes".into(), Value::from(fresh));
    primary_recipes.insert("rows".into(), Value::Array(rows));
    if has_history {
        let truncated = history_rows.len() < history as usize;
        primary_recipes.insert("history".into(), Value::Array(history_rows));
        primary_recipes.insert("history_truncated".into(), Value::from(truncated));
    }
    merge_recipe_families(primary_recipes, extra_recipes);
    let has_diagnostics = primary_recipes
        .get("diagnostics")
        .is_some_and(|value| !value.is_null());
    if has_diagnostics {
        if let (Some(current), Some(incoming)) = (
            primary_recipes
                .get_mut("diagnostics")
                .and_then(Value::as_object_mut),
            extra_recipes.get("diagnostics").and_then(Value::as_object),
        ) {
            merge_live_recipe_diagnostics(current, incoming);
        }
    } else if let Some(incoming) = extra_recipes.get("diagnostics") {
        primary_recipes.insert("diagnostics".into(), incoming.clone());
    }
}

fn merge_recipe_count(
    primary: &serde_json::Map<String, Value>,
    extra: &serde_json::Map<String, Value>,
    field: &str,
    sum: bool,
) -> u64 {
    let first = primary.get(field).and_then(Value::as_u64).unwrap_or(0);
    let second = extra.get(field).and_then(Value::as_u64).unwrap_or(0);
    if sum {
        first.saturating_add(second)
    } else {
        first.max(second)
    }
}

#[inline(never)]
fn merge_recipe_families(
    primary: &mut serde_json::Map<String, Value>,
    extra: &serde_json::Map<String, Value>,
) {
    if !primary.contains_key("families") && !extra.contains_key("families") {
        return;
    }
    let mut families = primary
        .get("families")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if let Some(incoming) = extra.get("families").and_then(Value::as_array) {
        for row in incoming {
            let name = row
                .get("family")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if let Some(existing) = families
                .iter_mut()
                .find(|current| current.get("family").and_then(Value::as_str) == Some(name))
            {
                for field in ["plans", "plans_without_history", "bindings", "ech_bindings"] {
                    let first = existing.get(field).and_then(Value::as_u64).unwrap_or(0);
                    let second = row.get(field).and_then(Value::as_u64).unwrap_or(0);
                    existing[field] = Value::from(first.max(second));
                }
                for field in [
                    "history",
                    "history_known",
                    "history_orphan",
                    "history_modeled",
                    "recipe_rows",
                ] {
                    let first = existing.get(field).and_then(Value::as_u64).unwrap_or(0);
                    let second = row.get(field).and_then(Value::as_u64).unwrap_or(0);
                    existing[field] = Value::from(first.saturating_add(second));
                }
                if let Some(incoming) = row.get("outcomes").and_then(Value::as_object) {
                    if let Some(current) =
                        existing.get_mut("outcomes").and_then(Value::as_object_mut)
                    {
                        for (field, count) in incoming {
                            if let Some(count) = count.as_u64() {
                                let previous =
                                    current.get(field).and_then(Value::as_u64).unwrap_or(0);
                                current.insert(
                                    field.clone(),
                                    Value::from(previous.saturating_add(count)),
                                );
                            }
                        }
                    } else {
                        existing["outcomes"] = Value::Object(incoming.clone());
                    }
                }
            } else if families.len() < 16 {
                families.push(row.clone());
            }
        }
    }
    families.sort_by(|left, right| {
        left.get("family")
            .and_then(Value::as_str)
            .cmp(&right.get("family").and_then(Value::as_str))
    });
    let represented = families
        .iter()
        .filter(|row| {
            row.get("family").and_then(Value::as_str) != Some("unknown")
                && ["plans", "history", "recipe_rows"]
                    .iter()
                    .any(|field| row.get(field).and_then(Value::as_u64).unwrap_or(0) > 0)
        })
        .count();
    primary.insert("families".into(), Value::Array(families));
    primary.insert("represented_families".into(), Value::from(represented));
}

fn history_row_key(row: &Value) -> String {
    let value = |field: &str| row.get(field).and_then(Value::as_str).unwrap_or_default();
    let scope = row.get("scope").and_then(Value::as_object);
    let scope_value = |field: &str| {
        scope
            .and_then(|scope| scope.get(field))
            .and_then(|value| match value {
                Value::String(text) => Some(text.clone()),
                other => serde_json::to_string(other).ok(),
            })
            .unwrap_or_default()
    };
    format!(
        "{}:{}:{}:{}:{}:{}:{}",
        value("plan_hash"),
        value("program_hash"),
        scope_value("route"),
        scope_value("port"),
        scope_value("family"),
        scope_value("shape"),
        scope_value("profile")
    )
}

fn recipe_panel_state(value: &Value) -> &str {
    value
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

// Сравните исходные поля JSON, не выделяя форматированный ключ для каждой пары.
fn recipe_row_key(row: &Value) -> [&Value; 6] {
    let scope = &row["scope"];
    [
        &row["id"],
        &scope["family"],
        &scope["port"],
        &scope["shape"],
        &scope["profile"],
        &scope["route"],
    ]
}

#[inline(never)]
fn merge_live_recipe_diagnostics(
    current: &mut serde_json::Map<String, Value>,
    incoming: &serde_json::Map<String, Value>,
) {
    for key in [
        "events",
        "application",
        "handshake",
        "transport_ack",
        "protocol_response",
        "transport_rejected",
        "rejected",
        "unknown",
        "local_error",
        "cancelled",
        "applied",
        "transport_established",
        "probes",
        "ranked_searches",
        "changed_first",
        "recipe_lookups",
        "recipe_selected",
        "recipe_load_errors",
        "history_saves",
        "history_save_errors",
    ] {
        let sum = current
            .get(key)
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .saturating_add(incoming.get(key).and_then(Value::as_u64).unwrap_or(0));
        current.insert(key.into(), Value::from(sum));
    }
    for group in ["recipe_rejections", "recipe_skipped"] {
        let (Some(current), Some(incoming)) = (
            current.get_mut(group).and_then(Value::as_object_mut),
            incoming.get(group).and_then(Value::as_object),
        ) else {
            continue;
        };
        for (key, value) in incoming {
            let sum = current
                .get(key)
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .saturating_add(value.as_u64().unwrap_or(0));
            current.insert(key.clone(), Value::from(sum));
        }
    }
    if let Some(incoming) = incoming.get("tls_evidence").and_then(Value::as_object) {
        let modes = current.entry("tls_evidence").or_insert_with(|| json!({}));
        if let Some(modes) = modes.as_object_mut() {
            for (mode, counts) in incoming {
                let existing = modes.entry(mode.clone()).or_insert_with(|| json!({}));
                let Some(existing) = existing.as_object_mut() else {
                    continue;
                };
                for proof in ["application", "handshake"] {
                    let sum = existing
                        .get(proof)
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        .saturating_add(counts[proof].as_u64().unwrap_or(0));
                    existing.insert(proof.into(), Value::from(sum));
                }
            }
        }
    }
    for key in [
        "last_result",
        "last_family",
        "last_found_family",
        "recipe_last_rejection",
        "last_recipe_skip",
    ] {
        if current.get(key).is_none_or(Value::is_null)
            && let Some(value) = incoming.get(key)
        {
            current.insert(key.into(), value.clone());
        }
    }
}

#[inline(never)]
fn merge_dns_connections(profile: &mut Value, extra: &Value) {
    let (Some(current), Some(incoming)) = (
        profile["connections"].as_array_mut(),
        extra["connections"].as_array(),
    ) else {
        return;
    };
    for connection in incoming {
        let family = connection["family"].as_u64();
        if !matches!(family, Some(4 | 6)) {
            continue;
        }
        if let Some(existing) = current.iter_mut().find(|c| c["family"].as_u64() == family) {
            if connection["checked_at"].as_str() > existing["checked_at"].as_str()
                || (existing["availability"] == "unknown"
                    && connection["availability"] == "checking")
            {
                *existing = connection.clone();
            }
        } else {
            current.push(connection.clone());
        }
    }
    current.sort_by_key(|connection| connection["family"].as_u64());
}

fn live_search_key(search: &Value) -> String {
    let identity = ["target", "family", "transport", "ip", "port"]
        .map(|field| search.get(field).cloned().unwrap_or(Value::Null));
    serde_json::to_string(&identity).unwrap_or_default()
}

fn add_live_counter(primary: &mut Value, extra: &Value, key: &str) {
    let sum = primary[key]
        .as_u64()
        .unwrap_or(0)
        .saturating_add(extra[key].as_u64().unwrap_or(0));
    primary[key] = Value::from(sum);
}

fn merge_live_u64(
    primary: &mut serde_json::Map<String, Value>,
    measurements: &Value,
    key: &str,
    take_min: bool,
) {
    if let Some(value) = measurements[key].as_u64() {
        let current = primary.get(key).and_then(Value::as_u64).unwrap_or(value);
        let merged = if take_min {
            current.min(value)
        } else {
            current.max(value)
        };
        primary.insert(key.into(), Value::from(merged));
    }
}

fn unavailable_knowledge() -> Value {
    serde_json::from_str(
        r#"{"linked":false,"link_note":"движок не отдаёт состояние","catalog_at":"","boxes":[],"searches":[],"targets":0,"confirms":0,"probes_used":0,"client_unfit":0}"#,
    )
    .unwrap_or(Value::Null)
}

fn snapshot(config: &Config, linked: bool, have_catalog: bool, monitor: bool) -> Value {
    let telegram_config = read_regular_file(&config.config_path, BODY_MAX).ok();
    let (tg_enabled, tg_configured) = telegram_config
        .as_deref()
        .map(telegram_config_flags_from_bytes)
        .unwrap_or_default();
    let tg_running = pid_path_running(&config.telegram_pid_path).is_some();
    let tg_mtproto = telegram_config
        .as_deref()
        .is_some_and(telegram_mtproto_enabled);
    let tg_status = telegram_status(config, tg_enabled || tg_mtproto, tg_configured, tg_running);
    if monitor {
        // Принимайте только известное состояние, даже из устаревшего или некорректного сокета
        // статистики.
        let status = match tg_status {
            "local" | "connecting" | "connected" => {
                let reply = read_telegram_socket(
                    &config.telegram_stats_path,
                    b"monitor\n",
                    Duration::from_millis(150),
                    64,
                );
                reply
                    .filter(|s| {
                        matches!(
                            s.as_str(),
                            Some("local" | "connected" | "connecting" | "unavailable")
                        )
                    })
                    .unwrap_or(Value::Null)
            }
            _ => tg_status.into(),
        };
        let mut snapshot = json!({"monitor_only":true});
        snapshot["telegram_status"] = status;
        return snapshot;
    }
    let now = SystemTime::now();
    let (now_secs, now_nanos) = now
        .duration_since(UNIX_EPOCH)
        .map(|duration| (duration.as_secs(), duration.subsec_nanos()))
        .unwrap_or((0, 0));
    let taken = rfc3339_utc(now_secs, now_nanos).unwrap_or_else(|| "1970-01-01T00:00:00Z".into());
    let started = if config.started_epoch > 0 {
        rfc3339_utc(config.started_epoch as u64, 0).unwrap_or_else(|| "0001-01-01T00:00:00Z".into())
    } else {
        "0001-01-01T00:00:00Z".into()
    };
    let uptime = if config.started_epoch > 0 {
        (now_secs as i64)
            .saturating_sub(config.started_epoch)
            .max(0) as u64
    } else {
        0
    };
    let proxy_settings = telegram_config
        .as_deref()
        .and_then(|raw| telegram_proxy::Settings::read(raw).ok())
        .map(|settings| settings.json());
    let worker_domains = telegram_config
        .as_deref()
        .and_then(|raw| worker_domains_from_bytes(raw).ok());
    let action = config
        .action
        .lock()
        .map(|s| s.clone())
        .unwrap_or_else(|_| "failed".into());
    let stages = vec![
        stage(
            "config",
            "Конфигурация",
            true,
            if config.config_exists {
                "Прочитана из конфигурационного файла."
            } else {
                "Файла конфигурации нет, действуют умолчания."
            },
        ),
        stage(
            "capture",
            "Чтение пакетов",
            linked,
            if linked {
                "Очередь ядра открыта, пакеты читаются: контроллер получает события датапата."
            } else {
                "Контроллер не подключён к датапату — сказать, читаются ли пакеты, нечем."
            },
        ),
        stage(
            "flow",
            "Состояние потоков",
            linked,
            if linked {
                "Датапат ведёт учёт соединений и сообщает о подозрениях."
            } else {
                "Контроллер не подключён к датапату."
            },
        ),
        stage(
            "plan",
            "Исполнение планов",
            linked,
            if linked {
                "Планы ставятся датапату и исполняются на живых соединениях."
            } else {
                "Контроллер не подключён к датапату: применяется ли обход, отсюда не видно."
            },
        ),
        stage(
            "boxes",
            "Каталог коробок",
            have_catalog,
            if have_catalog {
                "Каталог открыт: изученные коробки и цели доступны."
            } else {
                "Каталог не открыт."
            },
        ),
        stage("panel", "Панель", true, "Показывает этот снимок."),
    ];
    let mut absent = vec![stage(
        "outages",
        "Здоровье наблюдения",
        false,
        "Нечем: сколько пакетов не дошло до очереди, снаружи не измеряется.",
    )];
    if !linked {
        absent.push(stage("traffic", "Наблюдаемый трафик", false, "Нечем: контроллер не подключён к датапату. Это не «ноль соединений», а отсутствие измерения."));
    }
    let meta_enabled = r2o_core::meta::protection_enabled(&config.state_dir);
    let meta_running = meta_enabled
        && pid_path_running(&config.manager_root.join("run/meta-dns-scheduler.pid")).is_some();
    let mut meta = read_json_object(&config.state_dir.join("meta-status.json"), 64 * 1024)
        .unwrap_or_else(|| json!({}));
    meta["enabled"] = json!(meta_enabled);
    meta["running"] = json!(meta_running);
    if let Some(runtime) = config.live_path.parent() {
        let check = meta_enabled
            .then(|| pid_path_running(&runtime.join(r2o_core::meta::CHECK_PID_FILE)))
            .flatten();
        meta["checking"] = json!(check.is_some());
        if let Some((pid, started)) = check {
            let stage = read_regular_file(&runtime.join(r2o_core::meta::CHECK_STAGE_FILE), 64)
                .ok()
                .and_then(|raw| meta_check_stage(&raw, pid));
            meta["check_stage"] = json!(stage);
            meta["check_elapsed_seconds"] = json!(now_secs.saturating_sub(started));
        }
        meta["list_refresh_requested"] = json!(runtime.join("meta-list-refresh.request").is_file());
        if let Some(lists) =
            read_json_object(&runtime.join(r2o_core::meta::LIST_STATUS_FILE), 32 * 1024)
        {
            meta["list_sync"] = lists;
        }
    }
    meta["disabled_products"] = json!(r2o_core::meta::disabled_products(&config.state_dir));
    let mut snapshot = json!({
        "config_path":config.config_path, "state_dir":config.state_dir,
        "unknown_keys":config.unknown_keys,
        "stages":stages,"absent":absent,
        "telegram_worker_count":worker_domains.as_ref().map(Vec::len),
        "telegram_worker_domains":worker_domains
    });
    for (name, value) in [
        ("config_exists", config.config_exists),
        ("dirty", config.dirty),
        ("catalog_available", have_catalog),
        ("telegram_enabled", tg_enabled || tg_mtproto),
        ("telegram_transparent_enabled", tg_enabled),
        ("telegram_mtproto_enabled", tg_mtproto),
        ("telegram_configured", tg_configured),
        ("telegram_running", tg_running),
    ] {
        snapshot[name] = Value::Bool(value);
    }
    for (name, value) in [
        ("commit", &config.commit),
        ("built", &config.built),
        ("panel_listen", &config.panel_listen),
    ] {
        snapshot[name] = Value::String(value.clone());
    }
    snapshot["taken"] = taken.into();
    snapshot["started_at"] = started.into();
    snapshot["uptime_seconds"] = uptime.into();
    snapshot["control_state"] = action.into();
    // Время сохранения каталога на диске. catalog_at в live-снимке содержит путь.
    if have_catalog {
        let modified = fs::metadata(config.state_dir.join("catalog.json"))
            .and_then(|meta| meta.modified())
            .ok();
        snapshot["catalog_saved_at"] = live_mtime(modified).into();
    }
    snapshot["state_dir_note"] = state_dir_note(&config.state_dir).into();
    snapshot["queue_num"] = config.queue_num.into();
    snapshot["meta_protection"] = meta;
    snapshot["telegram_port"] = config.tg_port.into();
    snapshot["telegram_status"] = tg_status.into();
    snapshot["telegram_stats"] = read_telegram_stats(&config.telegram_stats_path).into();
    snapshot["telegram_diagnostics"] = telegram_diagnostics_snapshot(config);
    snapshot["telegram_cf_proxy"] = proxy_settings.into();
    if let Some(asn) = read_json_object(&config.state_dir.join("asn-status.json"), 4096) {
        snapshot["asn"] = asn;
    }
    snapshot
}

fn meta_check_stage(raw: &[u8], pid: u32) -> Option<&'static str> {
    let (writer, phase) = std::str::from_utf8(raw).ok()?.trim().split_once(' ')?;
    if writer.parse::<u32>().ok()? != pid {
        return None;
    }
    match phase {
        "preparing" => Some("preparing"),
        "stored" => Some("stored"),
        "resolving" => Some("resolving"),
        "verifying" => Some("verifying"),
        "applying" => Some("applying"),
        _ => None,
    }
}

#[test]
fn этап_meta_засчитывается_только_для_текущего_процесса() {
    assert_eq!(meta_check_stage(b"42 applying\n", 42), Some("applying"));
    assert_eq!(meta_check_stage(b"41 verifying\n", 42), None);
    assert_eq!(meta_check_stage(b"42 unknown\n", 42), None);
}

fn stage(key: &str, title: &str, built: bool, detail: &str) -> Value {
    json!({"key":key,"title":title,"built":built,"detail":detail})
}
fn state_dir_note(path: &Path) -> &'static str {
    match fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => "не создан",
        Err(_) => "недоступен",
        Ok(m) if !m.is_dir() => "существует, но это не каталог",
        Ok(_) => "есть",
    }
}

fn api_update(config: &Config) -> Response {
    let updater_present = is_executable_file(&config.updater_path);
    let manager_present = is_executable_file(&config.manager_path);
    if !updater_present && !manager_present {
        return static_json_response(200, r#"{"absent":true}"#);
    }
    match read_update_state_body(&config.update_state_path) {
        Some(body) => {
            if let Some(progress) = read_json_object(
                &config.manager_root.join("state/update-transfer.json"),
                2048,
            ) && let Ok(mut state) = serde_json::from_slice::<Value>(&body)
                && state["busy"] == "staging"
                && state["install_stage"] == 0
            {
                state["transfer"] = progress;
                return json_response(200, &state);
            }
            Response::new(200, "application/json; charset=utf-8", body)
        }
        None => static_json_response(200, r#"{"never":true}"#),
    }
}

fn api_control(config: &Config, request: &Request<'_>) -> Response {
    api_control_path(config, request, request.path)
}

fn api_control_path(config: &Config, request: &Request<'_>, path: &str) -> Response {
    let actions = [
        ("/api/control/start", "engine-start", "Запуск движка"),
        ("/api/control/stop", "engine-stop", "Остановка движка"),
        (
            "/api/control/restart",
            "engine-restart",
            "Перезапуск движка",
        ),
        ("/api/control/reapply", "reapply", "Восстановление правил"),
        (
            "/api/control/clear-found",
            "clear-found",
            "Очистка подобранного",
        ),
        (
            "/api/control/telegram-enable",
            "telegram-enable",
            "Включение Telegram-туннеля",
        ),
        (
            "/api/control/telegram-disable",
            "telegram-disable",
            "Отключение Telegram-туннеля",
        ),
        (
            "/api/control/telegram-mtproto-enable",
            "telegram-mtproto-enable",
            "Включение входа MTProto",
        ),
        (
            "/api/control/telegram-mtproto-disable",
            "telegram-mtproto-disable",
            "Отключение входа MTProto",
        ),
        (
            "/api/control/telegram-check",
            "telegram-check",
            "Проверка Telegram-туннеля",
        ),
        (
            "/api/control/telegram-check-extended",
            "telegram-check-extended",
            "Расширенная проверка Telegram-туннеля",
        ),
        (
            "/api/control/meta-protection-on",
            "meta-protection-on",
            "Включение Meta Protection",
        ),
        (
            "/api/control/meta-protection-off",
            "meta-protection-off",
            "Отключение Meta Protection",
        ),
        (
            "/api/control/meta-lists-refresh",
            "meta-lists-refresh",
            "Обновление базы Meta",
        ),
        (
            "/api/control/lists-refresh",
            "lists-refresh",
            "Обновление базы IP РФ",
        ),
        (
            "/api/control/update-check",
            "update-check",
            "Проверка обновлений",
        ),
        (
            "/api/control/update-install",
            "update-install",
            "Установка обновления",
        ),
        (
            "/api/control/update-rollback",
            "update-rollback",
            "Откат обновления",
        ),
        (
            "/api/control/update-cancel",
            "update-cancel",
            "Отмена обновления",
        ),
        (
            "/api/control/update-auto-on",
            "update-auto-on",
            "Включение автообновления",
        ),
        (
            "/api/control/update-auto-off",
            "update-auto-off",
            "Выключение автообновления",
        ),
    ];
    let meta_product = path
        .strip_prefix("/api/control/meta-product/")
        .and_then(|rest| rest.split_once('/'))
        .filter(|(product, state)| {
            r2o_core::meta::PRODUCTS.contains(product) && matches!(*state, "on" | "off")
        });
    let update_window = path
        .strip_prefix("/api/control/update-window/")
        .and_then(|rest| rest.split_once('/'))
        .and_then(|(start, end)| {
            let digits = |value: &str| {
                !value.is_empty() && value.len() <= 4 && value.bytes().all(|b| b.is_ascii_digit())
            };
            if !digits(start) || !digits(end) {
                return None;
            }
            let start = start.parse::<u16>().ok()?;
            let end = end.parse::<u16>().ok()?;
            (start < end && end <= 23 * 60 + 59 && end - start >= 30).then_some((start, end))
        });
    let selection = path
        .strip_prefix("/api/control/update-select/")
        .and_then(|rest| rest.split_once('/'))
        .filter(|(tag, source)| {
            tag.starts_with("r2o-")
                && tag.len() <= 128
                && tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                && matches!(
                    *source,
                    "auto" | "github" | "r2" | "gh-proxy" | "ghproxy" | "ghfast"
                )
        });
    let action = actions.iter().copied().find(|(route, _, _)| *route == path);
    let (command, label) = if let Some((_, command, label)) = action {
        (command, label)
    } else if selection.is_some() {
        ("update-install", "Установка выбранного выпуска")
    } else if update_window.is_some() {
        ("update-window", "Расписание автообновления")
    } else if let Some((_, state)) = meta_product {
        let label = if state == "on" {
            "Включение защиты сервиса Meta"
        } else {
            "Отключение защиты сервиса Meta"
        };
        ("meta-protection-product", label)
    } else {
        return json_error(404, "Неизвестная операция");
    };
    if !config.control_enabled || !same_origin(request) {
        return json_error(403, "Управление разрешено только с этой панели");
    }
    if matches!(command, "engine-start" | "engine-restart") && config.mode == "off" {
        return json_error(
            409,
            "В config задан MODE=off; сначала измените режим движка",
        );
    }
    let telegram_check = matches!(command, "telegram-check" | "telegram-check-extended");
    if (matches!(command, "telegram-enable" | "telegram-mtproto-enable") || telegram_check)
        && !telegram_config_flags(&config.config_path).1
    {
        return json_error(409, "Укажите TG_MODE=local в конфигурации Telegram");
    }
    if request.header("Transfer-Encoding").is_some()
        || request.header("Content-Length").is_some_and(|v| v != "0")
    {
        return json_error(400, "Тело запроса запрещено");
    }
    let manager_present = is_executable_file(&config.manager_path);
    let result = if let Some((start, end)) = update_window {
        let clock = |minutes: u16| format!("{:02}:{:02}", minutes / 60, minutes % 60);
        let (start, end) = (clock(start), clock(end));
        start_service_action(config, command, &[&start, &end])
    } else if let Some((product, state)) = meta_product {
        start_service_action(config, command, &[product, state])
    } else if telegram_check {
        start_telegram_check(config, command)
    } else if manager_present
        && matches!(
            command,
            "update-check" | "update-install" | "update-rollback" | "update-cancel"
        )
    {
        if matches!(command, "update-install" | "update-rollback")
            && !is_executable_file(&config.service_path)
        {
            return json_error(409, "Недоступен адаптер роутера");
        }
        start_update_worker(config, command, selection)
    } else if selection.is_some() || matches!(command, "update-rollback" | "update-cancel") {
        return json_error(409, "Менеджер обновлений недоступен");
    } else {
        start_service_action(config, command, &[])
    };
    match result {
        Ok(()) => json_response(
            202,
            &json!({"ok":true,"action":label,"message":"Команда запущена"}),
        ),
        Err(ActionError::Busy) => json_error(409, "Предыдущая команда ещё выполняется"),
        Err(ActionError::Start | ActionError::ConfigWrite) => {
            json_error(500, "Команда службы завершилась ошибкой")
        }
    }
}

fn same_origin(request: &Request<'_>) -> bool {
    let Some(host) = request.panel_authority() else {
        return false;
    };
    if (request.https_proxy || request.any_network)
        && request.header("Sec-Fetch-Site").is_some()
        && request.unique_header("Sec-Fetch-Site") != Some("same-origin")
    {
        return false;
    }
    // KeenDNS может удалить Origin и заменить Host. Межсайтовая форма не может предоставить этот
    // заголовок, и R2O никогда не предоставляет предварительную проверку CORS. Устаревший пароль
    // по-прежнему требует точного соответствия настроенному имени.
    if (request.any_network || request.keendns_host.is_some())
        && request.header("X-R2O-Origin").is_some()
    {
        let Some(page) = request.unique_header("X-R2O-Origin") else {
            return false;
        };
        if request.header("Origin").is_some() && request.unique_header("Origin") != Some(page) {
            return false;
        }
        if request.any_network {
            return page
                .strip_prefix("https://")
                .or_else(|| page.strip_prefix("http://"))
                .is_some_and(remote_access::valid_authority);
        }
        return https_origin(page, host);
    }
    let Some(origin) = request.unique_header("Origin") else {
        return false;
    };
    if request.https_proxy {
        return https_origin(origin, host);
    }
    origin
        .strip_prefix("http://")
        .is_some_and(|authority| !authority.is_empty() && authority == host)
}

fn https_origin(origin: &str, host: &str) -> bool {
    origin.strip_prefix("https://").is_some_and(|authority| {
        authority.eq_ignore_ascii_case(host.strip_suffix(":443").unwrap_or(host))
    })
}

#[derive(Debug)]
enum ActionError {
    Busy,
    Start,
    ConfigWrite,
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return false;
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn start_service_action(config: &Config, command: &str, args: &[&str]) -> Result<(), ActionError> {
    if config.service_path.as_os_str().is_empty() {
        return Err(ActionError::Start);
    }
    let mut child_command = Command::new(config.service_path.clone());
    child_command.arg(command).args(args);
    let timeout = match command {
        "update-install" => UPDATE_INSTALL_TIMEOUT,
        "lists-refresh" => LISTS_REFRESH_TIMEOUT,
        _ => CONTROL_TIMEOUT,
    };
    start_action_command(config, child_command, timeout)
}

fn start_telegram_check(config: &Config, action: &str) -> Result<(), ActionError> {
    if config.service_path.as_os_str().is_empty() {
        return Err(ActionError::Start);
    }
    if config
        .telegram_check_running
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err(ActionError::Busy);
    }
    let running = Arc::clone(&config.telegram_check_running);
    let mut command = Command::new(config.service_path.clone());
    command.arg(action);
    let result =
        start_action_command_with_completion(config, command, TELEGRAM_CHECK_TIMEOUT, move || {
            running.store(false, Ordering::Release)
        });
    if result.is_err() {
        config
            .telegram_check_running
            .store(false, Ordering::Release);
    }
    result
}

#[cfg(unix)]
fn manager_update_busy(root: &Path) -> Result<bool, ActionError> {
    use std::fs::TryLockError;
    use std::io::ErrorKind;
    use std::os::unix::fs::OpenOptionsExt;

    let lock = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(root.join("state/update-router.lock"))
    {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(ActionError::Start),
    };
    if !lock.metadata().map_err(|_| ActionError::Start)?.is_file() {
        return Err(ActionError::Start);
    }
    // Менеджер и процесс восстановления удерживают исключительную блокировку.
    loop {
        match lock.try_lock_shared() {
            Ok(()) => return Ok(false),
            Err(TryLockError::WouldBlock) => return Ok(true),
            Err(TryLockError::Error(error)) if error.kind() == ErrorKind::Interrupted => {}
            Err(TryLockError::Error(_)) => return Err(ActionError::Start),
        }
    }
}

#[cfg(not(unix))]
fn manager_update_busy(_root: &Path) -> Result<bool, ActionError> {
    Ok(false)
}

fn start_update_worker(
    config: &Config,
    action: &str,
    selection: Option<(&str, &str)>,
) -> Result<(), ActionError> {
    let running = (action != "update-cancel").then(|| Arc::clone(&config.update_worker_running));
    if let Some(flag) = &running {
        if manager_update_busy(&config.manager_root)? {
            return Err(ActionError::Busy);
        }
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| ActionError::Busy)?;
    }

    let mut command = if matches!(action, "update-install" | "update-rollback") {
        let mut command = Command::new(&config.service_path);
        command.arg(action);
        if let Some((tag, source)) = selection {
            command.args(["--release", tag, "--source", source]);
        }
        command
    } else {
        let mut command = Command::new(&config.manager_path);
        command.arg(action).arg("--root").arg(&config.manager_root);
        command
    };
    command.stdin(Stdio::null());
    // Вывод установки и отката сохраняется в журнале панели после её остановки.
    if !matches!(action, "update-install" | "update-rollback") {
        command.stdout(Stdio::null()).stderr(Stdio::null());
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let worker_running = running.clone();
    std::thread::Builder::new()
        .name("r2o-update-reaper".into())
        .spawn(move || {
            if let Ok(mut child) = command.spawn() {
                let _ = child.wait();
            }
            if let Some(flag) = worker_running {
                flag.store(false, Ordering::Release);
            }
        })
        .map_err(|_| {
            if let Some(flag) = running {
                flag.store(false, Ordering::Release);
            }
            ActionError::Start
        })?;
    Ok(())
}

fn start_action_command(
    config: &Config,
    child_command: Command,
    timeout: Duration,
) -> Result<(), ActionError> {
    start_action_command_with_completion(config, child_command, timeout, || {})
}

fn start_action_command_with_completion<F>(
    config: &Config,
    child_command: Command,
    timeout: Duration,
    on_complete: F,
) -> Result<(), ActionError>
where
    F: FnOnce() + Send + 'static,
{
    start_action_command_with_setup(config, child_command, timeout, || Ok(()), on_complete)
}

fn start_action_command_with_setup<F, S>(
    config: &Config,
    mut child_command: Command,
    timeout: Duration,
    setup: S,
    on_complete: F,
) -> Result<(), ActionError>
where
    F: FnOnce() + Send + 'static,
    S: FnOnce() -> Result<(), ActionError>,
{
    let mut state = config.action.lock().map_err(|_| ActionError::Start)?;
    if *state == "running" {
        return Err(ActionError::Busy);
    }
    let previous_state = state.clone();
    *state = "running".into();
    if let Err(error) = setup() {
        *state = previous_state;
        return Err(error);
    }
    let shared = Arc::clone(&config.action);
    std::thread::Builder::new()
        .name("r2o-panel-action".into())
        .spawn(move || {
            child_command
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                child_command.process_group(0);
            }
            let outcome = child_command
                .spawn()
                .ok()
                .and_then(|mut child| {
                    let start = std::time::Instant::now();
                    loop {
                        match child.try_wait() {
                            Ok(Some(status)) => {
                                return Some(if status.success() {
                                    "done"
                                } else if status.code() == Some(124) {
                                    "timeout"
                                } else {
                                    "failed"
                                });
                            }
                            Ok(None) if start.elapsed() < timeout => {
                                std::thread::sleep(Duration::from_millis(20))
                            }
                            Ok(None) => {
                                #[cfg(unix)]
                                unsafe {
                                    libc::kill(-(child.id() as i32), libc::SIGTERM);
                                }
                                #[cfg(not(unix))]
                                {
                                    let _ = child.kill();
                                }
                                std::thread::sleep(Duration::from_secs(1));
                                #[cfg(unix)]
                                unsafe {
                                    libc::kill(-(child.id() as i32), libc::SIGKILL);
                                }
                                #[cfg(not(unix))]
                                {
                                    let _ = child.kill();
                                }
                                let _ = child.wait();
                                return Some("timeout");
                            }
                            Err(_) => return Some("failed"),
                        }
                    }
                })
                .unwrap_or("failed");
            if let Ok(mut state) = shared.lock() {
                *state = outcome.into();
            }
            on_complete();
        })
        .map_err(|_| {
            *state = "failed".into();
            ActionError::Start
        })?;
    Ok(())
}

/// Прочтите проверенный кеш dcOption демона, а не манифест брандмауэра: последний также расширяет
/// гибкие для портов записи 443 до 5222.
fn worker_5222_targets(state_dir: &Path) -> Option<Value> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as i64);
    for name in ["telegram-dc-map.json", "telegram-dc-map.json.last-good"] {
        let path = state_dir.join(name);
        let Ok(bytes) = read_regular_file(&path, 1024 * 1024) else {
            continue;
        };
        if let Some(value) = parse_worker_5222_map(&bytes, now) {
            return Some(value);
        }
    }
    None
}

fn parse_worker_5222_map(bytes: &[u8], now: i64) -> Option<Value> {
    let map: Value = serde_json::from_slice(bytes).ok()?;
    if map["schema_version"] != 1 {
        return None;
    }
    let date = map["config_date"].as_i64()?;
    let fetched = map["fetched_at"].as_i64()?;
    if date <= 0 || fetched <= 0 || fetched > now + 300 || date > now + 300 {
        return None;
    }
    let stale = now.saturating_sub(fetched) > 90 * 86400;
    let mut addresses = std::collections::BTreeSet::new();
    if !stale {
        for entry in map["endpoints"].as_array()? {
            if entry["port"].as_u64() == Some(5222) {
                let ip: std::net::IpAddr = entry["address"].as_str()?.parse().ok()?;
                addresses.insert(ip.to_canonical());
            }
        }
    }
    Some(json!({"date": date, "stale": stale, "addresses": addresses}))
}

fn api_workers(config: &Config, request: &Request<'_>) -> Response {
    if request.method == "GET" {
        return match worker_domains_from_config(&config.config_path) {
            Ok(domains) => json_response(
                200,
                &json!({"domains":domains, "tcp_5222":worker_5222_targets(&config.state_dir)}),
            ),
            Err(_) => json_error(500, "Не удалось прочитать настройки Workers"),
        };
    }
    if !config.control_enabled || !same_origin(request) {
        return json_error(403, "Изменять настройки можно только с этой панели");
    }
    if !request.header("Content-Type").is_some_and(|s| {
        s.get(..16)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("application/json"))
    }) {
        return json_error(415, "Ожидается JSON со списком доменов");
    }
    if request.header("Transfer-Encoding").is_some() {
        return json_error(400, "Проверьте домены: до 8 имён без URL и пути");
    }
    let length = request.header("Content-Length").and_then(|s| {
        (!s.is_empty() && s.len() <= 4 && s.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| s.parse::<usize>().ok())
            .flatten()
    });
    if length.is_none_or(|n| n == 0 || n > TELEGRAM_BODY_MAX) || length != Some(request.body.len())
    {
        return json_error(400, "Проверьте домены: до 8 имён без URL и пути");
    }
    let domains = match worker_domains_from_json(request.body) {
        Ok(domains) => domains,
        Err(_) => {
            return json_error(400, "Проверьте домены: до 8 имён без URL и пути");
        }
    };
    let config_path = config.config_path.clone();
    let service_missing = config.service_path.as_os_str().is_empty();
    let mut command = Command::new(config.service_path.clone());
    command.arg(telegram_proxy::APPLY_SETTINGS_ACTION);
    match start_action_command_with_setup(
        config,
        command,
        CONTROL_TIMEOUT,
        || {
            write_worker_config(&config_path, &domains).map_err(|_| ActionError::ConfigWrite)?;
            if service_missing {
                return Err(ActionError::Start);
            }
            Ok(())
        },
        || {},
    ) {
        Ok(()) => static_json_response(
            202,
            r#"{"message":"Настройки сохранены. Обновляется локальный прокси.","ok":true}"#,
        ),
        Err(ActionError::Busy) => json_error(409, "Дождитесь завершения текущей команды"),
        Err(ActionError::Start) => json_error(
            500,
            "Настройки сохранены, но прокси не удалось перезапустить",
        ),
        Err(ActionError::ConfigWrite) => json_error(500, "Не удалось сохранить настройки Workers"),
    }
}

fn worker_domains_from_json(body: &[u8]) -> Result<Vec<String>, ()> {
    if body.len() > TELEGRAM_BODY_MAX {
        return Err(());
    }
    let value: Value = serde_json::from_slice(body).map_err(|_| ())?;
    if !value.is_object() {
        return Err(());
    }
    let list = top_level_raw_value(body, "domains").ok_or(())?;
    let mut domains = Vec::new();
    let mut at = skip_ws(list, 0);
    if list.get(at) != Some(&b'[') {
        return Err(());
    }
    at = skip_ws(list, at + 1);
    if list.get(at) == Some(&b']') {
        return Ok(domains);
    }
    loop {
        if list.get(at) != Some(&b'"') {
            return Err(());
        }
        let start = at + 1;
        at = start;
        while at < list.len() && list[at] != b'"' {
            if list[at] == b'\\' || !list[at].is_ascii() {
                return Err(());
            }
            at += 1;
        }
        if at >= list.len() {
            return Err(());
        }
        let raw = std::str::from_utf8(&list[start..at]).map_err(|_| ())?;
        if raw.contains(['/', '?', '#']) {
            return Err(());
        }
        add_domain(&mut domains, raw, false)?;
        at = skip_ws(list, at + 1);
        match list.get(at) {
            Some(b',') => at = skip_ws(list, at + 1),
            Some(b']') if skip_ws(list, at + 1) == list.len() => return Ok(domains),
            _ => return Err(()),
        }
    }
}

fn worker_domains_from_config(path: &Path) -> Result<Vec<String>, ()> {
    let raw = read_regular_file(path, WORKER_CONFIG_MAX).map_err(|_| ())?;
    worker_domains_from_bytes(&raw)
}

fn worker_domains_from_bytes(raw: &[u8]) -> Result<Vec<String>, ()> {
    let text = String::from_utf8_lossy(raw);
    let mut domains = Vec::new();
    for line in text.lines() {
        let line = line.trim_start_matches([' ', '\t']);
        if worker_line(line) {
            let value = line.split_once('=').ok_or(())?.1.trim();
            let value = strip_config_quotes(value)?;
            let mut found = Vec::new();
            for item in value.split(',').filter(|s| !s.is_empty()) {
                add_domain(&mut found, item, true)?;
            }
            domains = found;
        }
    }
    Ok(domains)
}

fn worker_line(line: &str) -> bool {
    worker_line_bytes(line.as_bytes())
}

fn worker_line_bytes(line: &[u8]) -> bool {
    config_key_bytes(line) == Some(b"TG_CF_WORKER_DOMAIN")
}

fn config_key_bytes(line: &[u8]) -> Option<&[u8]> {
    let mut start = 0;
    while line
        .get(start)
        .is_some_and(|byte| matches!(*byte, b' ' | b'\t'))
    {
        start += 1;
    }
    if start == line.len() || line[start] == b'#' {
        return None;
    }
    let equal = line[start..].iter().position(|byte| *byte == b'=')?;
    let mut end = start + equal;
    while end > start && matches!(line[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    Some(&line[start..end])
}

fn strip_config_quotes(value: &str) -> Result<&str, ()> {
    let value = value.trim();
    if value.starts_with('"') || value.starts_with('\'') {
        let quote = value.as_bytes()[0] as char;
        let close = value[1..].find(quote).map(|i| i + 1).ok_or(())?;
        if value
            .as_bytes()
            .get(close + 1)
            .is_some_and(|byte| !byte.is_ascii_whitespace())
        {
            return Err(());
        }
        let tail = value[close + 1..].trim();
        if !tail.is_empty() && !tail.starts_with('#') {
            return Err(());
        }
        Ok(&value[1..close])
    } else {
        let cut = value.char_indices().find_map(|(i, c)| {
            (c == '#' && (i == 0 || value.as_bytes()[i - 1].is_ascii_whitespace())).then_some(i)
        });
        let plain = cut.map_or(value, |i| &value[..i]).trim();
        if plain.ends_with(['\'', '"']) {
            return Err(());
        }
        Ok(plain)
    }
}

fn add_domain(domains: &mut Vec<String>, input: &str, allow_url: bool) -> Result<(), ()> {
    let mut value = input.trim();
    if allow_url {
        if value
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        {
            value = &value[7..];
        } else if value
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        {
            value = &value[8..];
        }
        value = value.split(['/', '?', '#']).next().unwrap_or("");
    }
    if !r2o_core::telegram_cf::valid_proxy_domain(value) {
        return Err(());
    }
    let normalized = value.to_ascii_lowercase();
    if domains.iter().any(|domain| domain == &normalized) {
        return Ok(());
    }
    if domains.len() == WORKER_MAX {
        return Err(());
    }
    domains.push(normalized);
    Ok(())
}

fn write_worker_config(path: &Path, domains: &[String]) -> std::io::Result<()> {
    let (source, metadata) = read_regular_file_with_metadata(path, WORKER_CONFIG_MAX)?;
    if source.contains(&0) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "nul byte in config",
        ));
    }
    let mut output = Vec::with_capacity(source.len().saturating_add(64));
    let mut offset = 0;
    while offset < source.len() {
        let end = source[offset..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(source.len(), |length| offset + length);
        let mut line_end = end;
        if line_end > offset && source[line_end - 1] == b'\r' {
            line_end -= 1;
        }
        if !worker_line_bytes(&source[offset..line_end]) {
            let copy_end = if end < source.len() { end + 1 } else { end };
            output.extend_from_slice(&source[offset..copy_end]);
        }
        offset = if end < source.len() {
            end + 1
        } else {
            source.len()
        };
    }
    // Пустая настройка перекрывает домены, унаследованные от предыдущего запуска.
    if !output.is_empty() && !output.ends_with(b"\n") {
        output.push(b'\n');
    }
    output.extend_from_slice(b"TG_CF_WORKER_DOMAIN=");
    for (index, domain) in domains.iter().enumerate() {
        if index != 0 {
            output.push(b',');
        }
        output.extend_from_slice(domain.as_bytes());
    }
    output.push(b'\n');
    r2o_write_config_atomically(path, &output, Some(&metadata), "workers")
}

fn r2o_write_config_atomically(
    path: &Path,
    output: &[u8],
    metadata: Option<&fs::Metadata>,
    suffix: &str,
) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "config filename"))?;
    for attempt in 0..8 {
        let temporary = parent.join(format!(
            ".{name}.{suffix}.{}.{}",
            std::process::id(),
            attempt
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        let desired_mode = {
            use std::os::unix::fs::PermissionsExt;
            metadata.map_or(0o600, |m| m.permissions().mode() & 0o777)
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(desired_mode);
        }
        match options.open(&temporary) {
            Ok(mut file) => {
                // C `worker_config_write`: fchmod(out, st.st_mode & 0777)
                // после mkstemp. `OpenOptions::mode` маскируется umask, поэтому
                // режим выставляется явно и не зависит от umask процесса.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Err(error) =
                        file.set_permissions(fs::Permissions::from_mode(desired_mode))
                    {
                        let _ = fs::remove_file(&temporary);
                        return Err(error);
                    }
                }
                let result = (|| {
                    file.write_all(output)?;
                    file.sync_all()?;
                    fs::rename(&temporary, path)?;
                    File::open(parent)?.sync_all()?;
                    Ok(())
                })();
                if result.is_err() {
                    let _ = fs::remove_file(&temporary);
                }
                return result;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "temporary config collision",
    ))
}

fn static_asset(
    config: &Config,
    request: &Request<'_>,
    name: &str,
    content_type: &str,
) -> Response {
    match fs::symlink_metadata(&config.asset_dir) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return embedded_response(request, name, content_type);
        }
        _ => return text_response(404, "not found\n"),
    }

    let Ok((bytes, metadata)) = read_asset(config, name) else {
        return text_response(404, "not found\n");
    };
    let etag = format!(
        "\"{:x}-{:x}\"",
        metadata.len(),
        asset_modified_time(&metadata)
    );
    let not_modified = request.header("If-None-Match") == Some(etag.as_str());
    asset_response(Cow::Owned(bytes), content_type, etag, false, not_modified)
}

fn accepts_gzip(request: &Request<'_>) -> bool {
    request.header("Accept-Encoding").is_some_and(|header| {
        header.split(',').any(|entry| {
            let (encoding, params) = entry.split_once(';').unwrap_or((entry, ""));
            encoding.trim().eq_ignore_ascii_case("gzip")
                && (params.is_empty()
                    || params
                        .trim()
                        .split_once('=')
                        .is_some_and(|(parameter, value)| {
                            parameter.trim().eq_ignore_ascii_case("q")
                                && positive_quality(value.trim())
                        }))
        })
    })
}

fn positive_quality(value: &str) -> bool {
    let (whole, digits) = value.split_once('.').unwrap_or((value, ""));
    if digits.len() > 3 || !digits.bytes().all(|digit| digit.is_ascii_digit()) {
        return false;
    }
    let nonzero = digits.bytes().any(|digit| digit != b'0');
    match whole {
        "0" => nonzero,
        "1" => !nonzero,
        _ => false,
    }
}

struct EmbeddedAsset {
    bytes: &'static [u8],
    etag: &'static str,
    plain: Option<(&'static str, usize)>,
}

include!(concat!(env!("OUT_DIR"), "/embedded_assets.rs"));

fn embedded_response(request: &Request<'_>, name: &str, content_type: &str) -> Response {
    let Some(asset) = embedded_asset(name) else {
        return text_response(404, "not found\n");
    };
    let gzip = asset.plain.is_some() && accepts_gzip(request);
    let plain = asset.plain.filter(|_| !gzip);
    let etag = plain.map_or(asset.etag, |(tag, _)| tag);
    let not_modified = request.header("If-None-Match") == Some(etag);
    let mut body = Cow::Borrowed(asset.bytes);
    if let Some((_, size)) = plain.filter(|_| !not_modified) {
        let deflate = &asset.bytes[10..asset.bytes.len() - 8];
        let Ok(decoded) = miniz_oxide::inflate::decompress_to_vec_with_limit(deflate, size) else {
            return text_response(404, "not found\n");
        };
        if decoded.len() != size {
            return text_response(404, "not found\n");
        }
        body = Cow::Owned(decoded);
    }
    asset_response(body, content_type, etag, gzip, not_modified)
}

fn asset_response(
    body: Cow<'static, [u8]>,
    content_type: &str,
    etag: impl Into<String>,
    gzip: bool,
    not_modified: bool,
) -> Response {
    let (status, body) = if not_modified {
        (304, Cow::Borrowed(&[][..]))
    } else {
        (200, body)
    };
    let mut response = Response::with_body(status, content_type, body)
        .header("Cache-Control", "no-cache")
        .header("ETag", etag)
        .header("Vary", "Accept-Encoding");
    if gzip {
        response = response.header("Content-Encoding", "gzip");
    }
    response
}

fn read_asset(config: &Config, name: &str) -> std::io::Result<(Vec<u8>, fs::Metadata)> {
    if name.starts_with("fonts/")
        && fs::symlink_metadata(config.asset_dir.join("fonts"))
            .is_ok_and(|m| !m.is_dir() || m.file_type().is_symlink())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "asset directory unsafe",
        ));
    }
    let path = config.asset_dir.join(name);
    if fs::symlink_metadata(&path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.len() > STATIC_ASSET_MAX as u64)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "asset exceeds static file limit",
        ));
    }
    read_regular_file_with_metadata(&path, STATIC_ASSET_MAX)
}

fn asset_modified_time(metadata: &fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        metadata.mtime() as u64
    }
    #[cfg(not(unix))]
    {
        metadata
            .modified()
            .ok()
            .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |duration| duration.as_secs())
    }
}

fn read_json_object(path: &Path, limit: usize) -> Option<Value> {
    let bytes = read_regular_file(path, limit).ok()?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    value.is_object().then_some(value)
}

/// R2O `api_update` не разбирает `state/update.json`: он обрезает хвостовые
/// CR/LF и проверяет только первую `{` и последнюю `}`. Тело отдаётся
/// байт-в-байт, поэтому порядок ключей и пробелы сохраняются.
fn read_update_state_body(path: &Path) -> Option<Vec<u8>> {
    let bytes = read_regular_file(path, 16 * 1024).ok()?;
    if bytes.len() >= 16 * 1024 {
        return None;
    }
    let mut end = bytes.len();
    while end > 0 && matches!(bytes[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
    if end < 2 || bytes[0] != b'{' || bytes[end - 1] != b'}' {
        return None;
    }
    Some(bytes[..end].to_vec())
}

fn read_regular_file(path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
    read_regular_file_with_metadata(path, limit).map(|(bytes, _)| bytes)
}

fn read_regular_file_with_metadata(
    path: &Path,
    limit: usize,
) -> std::io::Result<(Vec<u8>, fs::Metadata)> {
    read_open_file(path, limit).map(|(bytes, metadata, _)| (bytes, metadata))
}

fn open_regular_file(path: &Path, limit: usize) -> std::io::Result<(File, fs::Metadata)> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() as usize > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a bounded regular file",
        ));
    }
    Ok((file, metadata))
}

fn read_open_file(path: &Path, limit: usize) -> std::io::Result<(Vec<u8>, fs::Metadata, File)> {
    let (file, metadata) = open_regular_file(path, limit)?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    (&file).take((limit + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file too large",
        ));
    }
    Ok((bytes, metadata, file))
}

fn catalog_revision_hash_from_parts(boxes: Option<&[u8]>, groups: Option<&[u8]>) -> Option<u64> {
    let mut hash = 14_695_981_039_346_656_037u64;
    let mut found = false;
    for (index, raw_value) in [boxes, groups].into_iter().enumerate() {
        hash ^= (index + 1) as u64;
        hash = hash.wrapping_mul(1_099_511_628_211);
        hash ^= raw_value.map_or(0, <[u8]>::len) as u64;
        hash = hash.wrapping_mul(1_099_511_628_211);
        if let Some(value) = raw_value {
            found = true;
            for byte in value {
                hash ^= u64::from(*byte);
                hash = hash.wrapping_mul(1_099_511_628_211);
            }
        }
    }
    found.then_some(hash)
}

fn catalog_revision_from_parts(boxes: Option<&[u8]>, groups: Option<&[u8]>) -> Option<String> {
    catalog_revision_hash_from_parts(boxes, groups).map(|hash| format!("{hash:016x}"))
}

fn catalog_revision(raw: &[u8]) -> Option<String> {
    catalog_revision_from_parts(
        top_level_raw_value(raw, "boxes"),
        top_level_raw_value(raw, "groups"),
    )
}

fn top_level_raw_value<'a>(raw: &'a [u8], wanted: &str) -> Option<&'a [u8]> {
    let mut at = skip_ws(raw, 0);
    if raw.get(at)? != &b'{' {
        return None;
    }
    at += 1;
    loop {
        at = skip_ws(raw, at);
        if raw.get(at)? == &b'}' {
            return None;
        }
        let key_start = at;
        at = scan_string(raw, at)?;
        let key: String = serde_json::from_slice(&raw[key_start..at]).ok()?;
        at = skip_ws(raw, at);
        if raw.get(at)? != &b':' {
            return None;
        }
        at = skip_ws(raw, at + 1);
        let value_start = at;
        at = scan_json_value(raw, at)?;
        if key == wanted {
            return Some(&raw[value_start..at]);
        }
        at = skip_ws(raw, at);
        match raw.get(at)? {
            b',' => at += 1,
            b'}' => return None,
            _ => return None,
        }
    }
}

fn skip_ws(raw: &[u8], mut at: usize) -> usize {
    while raw.get(at).is_some_and(u8::is_ascii_whitespace) {
        at += 1;
    }
    at
}
fn scan_string(raw: &[u8], start: usize) -> Option<usize> {
    if raw.get(start)? != &b'"' {
        return None;
    }
    let mut at = start + 1;
    while at < raw.len() {
        match raw[at] {
            b'\\' => at += 2,
            b'"' => return Some(at + 1),
            _ => at += 1,
        }
    }
    None
}
fn scan_json_value(raw: &[u8], start: usize) -> Option<usize> {
    match *raw.get(start)? {
        b'"' => scan_string(raw, start),
        b'{' | b'[' => {
            let mut at = start;
            let mut depth = 0usize;
            let mut in_string = false;
            while at < raw.len() {
                let byte = raw[at];
                if in_string {
                    if byte == b'\\' {
                        at += 2;
                        continue;
                    }
                    if byte == b'"' {
                        in_string = false;
                    }
                } else {
                    match byte {
                        b'"' => in_string = true,
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth -= 1;
                            if depth == 0 {
                                return Some(at + 1);
                            }
                        }
                        _ => {}
                    }
                }
                at += 1;
            }
            None
        }
        _ => {
            let mut at = start;
            while at < raw.len()
                && !matches!(raw[at], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
            {
                at += 1;
            }
            (at > start).then_some(at)
        }
    }
}

fn pid_path_running(path: &Path) -> Option<(u32, u64)> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return None;
    }
    let started = metadata
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_secs();
    let raw = read_regular_file(path, 32).ok()?;
    let text = std::str::from_utf8(&raw).ok()?.trim();
    let pid: u32 = text.parse().ok()?;
    if pid <= 1 || pid > 4_194_304 {
        return None;
    }
    #[cfg(unix)]
    {
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) {
            return Some((pid, started));
        }
    }
    None
}

fn telegram_config_flags(path: &Path) -> (bool, bool) {
    let Ok(raw) = read_regular_file(path, BODY_MAX) else {
        return (false, false);
    };
    telegram_config_flags_from_bytes(&raw)
}

fn telegram_config_flags_from_bytes(raw: &[u8]) -> (bool, bool) {
    let mut enabled = false;
    let mut mode_seen = false;
    let mut configured = true;
    let mut local = false;
    for physical_line in raw.split(|byte| *byte == b'\n') {
        for line in physical_line.chunks(2047) {
            let line_end = line
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(line.len());
            let mut line = &line[..line_end];
            while line
                .first()
                .is_some_and(|byte| *byte == b' ' || *byte == b'\t')
            {
                line = &line[1..];
            }
            if line.first() == Some(&b'#') {
                continue;
            }
            let Some(equal) = line.iter().position(|byte| *byte == b'=') else {
                continue;
            };
            let mut key = &line[..equal];
            while key
                .last()
                .is_some_and(|byte| matches!(*byte, b' ' | b'\t' | b'\r' | b'\n'))
            {
                key = &key[..key.len() - 1];
            }
            let mut value = &line[equal + 1..];
            while value
                .first()
                .is_some_and(|byte| *byte == b' ' || *byte == b'\t')
            {
                value = &value[1..];
            }
            while value
                .last()
                .is_some_and(|byte| matches!(*byte, b' ' | b'\t' | b'\r' | b'\n'))
            {
                value = &value[..value.len() - 1];
            }
            if let Some(&quote) = value.first() {
                if quote == b'\'' || quote == b'"' {
                    if value.len() < 2 || value.last() != Some(&quote) {
                        return (false, false);
                    }
                    value = &value[1..value.len() - 1];
                    if value.contains(&quote) {
                        return (false, false);
                    }
                }
            }
            match key {
                b"TG_ENABLED" => enabled = value == b"1" || value == b"yes",
                b"TG_MODE" => {
                    if mode_seen {
                        configured = false;
                    }
                    mode_seen = true;
                    local = value == b"local";
                    if !local {
                        configured = false;
                    }
                }
                _ => {}
            }
        }
    }
    (enabled, configured && mode_seen && local)
}

fn telegram_mtproto_enabled(raw: &[u8]) -> bool {
    raw.split(|&byte| byte == b'\n')
        .filter(|line| config_key_bytes(line) == Some(b"TG_MTPROTO_ENABLED"))
        .filter_map(|line| {
            std::str::from_utf8(line)
                .ok()?
                .split_once('=')
                .map(|(_, value)| value)
        })
        .filter_map(|value| strip_config_quotes(value.trim()).ok())
        .last()
        .is_some_and(|value| matches!(value, "1" | "yes"))
}

fn telegram_mtproto_link(config: &Config, request: &Request<'_>) -> Response {
    use qrcodegen::{QrCode, QrCodeEcc};
    use r2o_core::telegram_mtproto::{SECRET_FILE, read_secret, valid_bind_ip};
    use std::fmt::Write as _;
    use std::net::SocketAddr;

    if request.method != "POST" {
        return text_response(405, "method not allowed\n");
    }
    if !config.control_enabled || !same_origin(request) {
        return static_json_response(403, r#"{"message":"Ссылка доступна из панели управления"}"#);
    }
    let unavailable = || {
        static_json_response(503, r#"{"message":"Вход MTProto ещё не готов"}"#)
            .header("Cache-Control", "no-store")
    };
    if !read_regular_file(&config.config_path, BODY_MAX)
        .is_ok_and(|config| telegram_mtproto_enabled(&config))
    {
        return unavailable();
    }
    let Some(address) = read_telegram_stats(&config.telegram_stats_path)
        .and_then(|stats| {
            stats["mtproto_address"]
                .as_str()?
                .parse::<SocketAddr>()
                .ok()
        })
        .filter(|address| valid_bind_ip(address.ip()))
    else {
        return unavailable();
    };
    let Ok(secret) = read_secret(&config.state_dir.join(SECRET_FILE)) else {
        return unavailable();
    };
    let ip = address.ip().to_string().replace(':', "%3A");
    let mut link = format!("tg://proxy?server={ip}&port={}&secret=dd", address.port());
    for byte in secret {
        write!(link, "{byte:02x}").expect("writing to a string");
    }
    // Камеры телефона распознают HTTPS URL, и приложение Telegram обрабатывает эту прокси-ссылку.
    // Кнопка локального действия напрямую использует схему tg:.
    let qr_link = link.replacen("tg://", "https://t.me/", 1);
    let Ok(qr) = QrCode::encode_text(&qr_link, QrCodeEcc::Medium) else {
        return unavailable();
    };
    let rows: Vec<String> = (0..qr.size())
        .map(|y| {
            (0..qr.size())
                .map(|x| if qr.get_module(x, y) { '1' } else { '0' })
                .collect()
        })
        .collect();
    json_response(
        200,
        &json!({"address":address.to_string(), "link":link, "qr":rows}),
    )
    .header("Cache-Control", "no-store")
    .header("Referrer-Policy", "no-referrer")
}

fn telegram_status(
    config: &Config,
    enabled: bool,
    configured: bool,
    running: bool,
) -> &'static str {
    if !configured {
        return "not_configured";
    }
    if !enabled || !running {
        return "stopped";
    }
    let stored = read_regular_file(&config.telegram_status_path, 64).ok();
    match stored
        .as_deref()
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .unwrap_or("")
        .trim_ascii_end()
    {
        "connected" => "connected",
        "connecting" => "connecting",
        "local" => "local",
        "firewall_error" => "firewall_error",
        "stopped" => "stopped",
        "not_configured" => "not_configured",
        _ => "connecting",
    }
}

fn read_telegram_socket(
    path: &Path,
    request: &[u8],
    timeout: Duration,
    limit: usize,
) -> Option<Value> {
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixStream;
        telegram_exchange(UnixStream::connect(path).ok()?, request, timeout, limit)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, request, timeout, limit);
        None
    }
}

#[cfg(unix)]
fn telegram_exchange(
    mut stream: std::os::unix::net::UnixStream,
    request: &[u8],
    timeout: Duration,
    limit: usize,
) -> Option<Value> {
    let deadline = std::time::Instant::now() + timeout;
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1250)));
    stream.write_all(request).ok()?;
    let mut raw = Vec::with_capacity(limit.min(2048));
    let mut chunk = [0u8; 4096];
    let mut complete = false;
    while raw.len() < limit {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut chunk) {
            Ok(0) => {
                complete = true;
                break;
            }
            Ok(read) => raw.extend_from_slice(&chunk[..read]),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return None;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    if !complete || raw.is_empty() || raw.len() >= limit {
        return None;
    }
    serde_json::from_slice(&raw).ok()
}

fn read_telegram_history(path: &Path) -> Option<Value> {
    read_telegram_socket(
        path,
        b"history\n",
        Duration::from_millis(350),
        r2o_core::telegram_cf::HISTORY_BYTES,
    )
    .and_then(telegram_history_fields)
}

fn telegram_code(value: &str, codes: &str) -> bool {
    codes.split_ascii_whitespace().any(|code| value == code)
}

fn telegram_attempts(value: &mut Value) -> bool {
    let Some(attempts) = value.as_array_mut() else {
        return false;
    };
    if attempts.len() > r2o_core::telegram_cf::ATTEMPT_LIMIT {
        return false;
    }
    attempts.retain_mut(|entry| filter_telegram_fields(entry, true));
    true
}

// Фильтруйте вложенных кандидатов и сеансы отдельно. Прокси-сервер передает здесь только пункт
// назначения Telegram, но не адрес клиента, пограничный хост или текст ошибки.
fn filter_telegram_fields(row: &mut Value, attempt: bool) -> bool {
    let Some(fields) = row.as_object_mut() else {
        return false;
    };
    fields.retain(|key, v| match key.as_str() {
        "destination_ip" => v.is_null() || v.as_str().is_some_and(|ip| ip.parse::<std::net::IpAddr>().is_ok()),
        "destination_port" => v.is_null() || matches!(v.as_u64(), Some(1..=65535)),
        "duration_ms" => v.is_u64(),
        key if attempt => match key {
            "transport" => telegram_code(v.as_str().unwrap_or_default(), "cloudflare_worker cloudflare_proxy cloudflare_h2"),
            "candidate" => v.is_null() || matches!(v.as_u64(), Some(1..=65535)),
            "start_ms" => v.is_u64(),
            "http_status" => matches!(v.as_u64(), Some(100..=599)),
            "result" => telegram_code(v.as_str().unwrap_or_default(), "connected cancelled timeout connect_timeout http_error dns_error transport_error cooldown busy capacity dns tcp tls http mtproto memory"),
            _ => false,
        },
        "attempts" => telegram_attempts(v),
        "dc_lookup" => v.is_null() || telegram_code(v.as_str().unwrap_or_default(), "resolved mtproto handshake invalid_handshake address_not_listed ambiguous port_not_allowed media_mismatch dc_mismatch cdn_endpoint unconfirmed_dc unsupported_worker_port"),
        "route_reason" => v.is_null() || telegram_code(v.as_str().unwrap_or_default(), "cloudflare_only unverified_destination prefer_worker_5222 require_worker_5222 require_worker_443"),
        key if telegram_code(key, "id attempts_dropped ended_at_ms dc worker last_progress_ms bytes_from_clients bytes_from_upstreams socket_errno ws_close_code") => v.is_null() || v.is_u64(),
        "is_media" | "telegram_response_seen" => v.is_null() || v.is_boolean(),
        "cf_ray" => v.is_null() || v.as_str().is_some_and(|id| id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit())),
        key if telegram_code(key, "route end timeout socket_error observer") => v.is_null() || v.as_str().is_some_and(|name| {
            name.len() <= 32 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        }),
        _ => false,
    });
    if attempt {
        ["transport", "result", "start_ms", "duration_ms"]
            .iter()
            .all(|&key| fields.contains_key(key))
    } else {
        fields.get("ended_at_ms").is_some_and(Value::is_u64)
    }
}

fn telegram_history_fields(mut history: Value) -> Option<Value> {
    let rows = history.as_array_mut()?;
    (rows.len() <= r2o_core::telegram_cf::HISTORY_LIMIT
        && rows
            .iter_mut()
            .all(|row| filter_telegram_fields(row, false)))
    .then_some(history)
}

fn read_telegram_stats(path: &Path) -> Option<Value> {
    read_telegram_socket(
        path,
        b"snapshot\n",
        Duration::from_millis(1250),
        TELEGRAM_STATS_MAX,
    )
    .filter(valid_telegram_stats)
}

#[cfg(test)]
mod http_tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn rfc3339_utc_matches_expected_contract() {
        assert_eq!(
            super::rfc3339_utc(0, 0).as_deref(),
            Some("1970-01-01T00:00:00Z")
        );
        assert_eq!(
            super::rfc3339_utc(951_782_400, 0).as_deref(),
            Some("2000-02-29T00:00:00Z")
        );
        assert_eq!(
            super::rfc3339_utc(1_709_210_096, 123_400_000).as_deref(),
            Some("2024-02-29T12:34:56.1234Z")
        );
        assert_eq!(
            super::rfc3339_utc(253_402_300_799, 0).as_deref(),
            Some("9999-12-31T23:59:59Z")
        );
        assert_eq!(super::rfc3339_utc(253_402_300_800, 0), None);
    }

    #[test]
    fn router_proxy_separates_monitoring_from_full_remote_access() {
        use sha2::{Digest, Sha256};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let backend = listener.local_addr().unwrap().to_string();
        let _client = TcpStream::connect(&backend).unwrap();
        let (proxy, _) = listener.accept().unwrap();
        let mut nonce = [0; 8];
        assert!(r2o_core::random::fill_exact(&mut nonce));
        let root = std::env::temp_dir().join(format!("r2o-proxy-{}", hex::encode(nonce)));
        fs::create_dir_all(root.join("state")).unwrap();
        let config = Config {
            keenetic: cfg!(feature = "keenetic"),
            openwrt: !cfg!(feature = "keenetic"),
            panel_listen: backend.clone(),
            live_path: root.join("live"),
            mode: "off".into(),
            control_enabled: true,
            manager_root: root.clone(),
            state_dir: root.join("state"),
            ..Config::default()
        };
        fs::write(
            &config.live_path,
            json!({
                "groups": [{"name":"hidden.example"}], "boxes": [], "confirms":12,
                "searches":[{"target":"hidden.example"},{"completed_at":12}],
                "access_key":"hidden.example","client_unfit":"hidden.example",
                "measurements":{"active":2,"cpu_usage_pct":{"data":"hidden.example"}}
            })
            .to_string(),
        )
        .unwrap();
        let access = |value: &str| {
            r2o_write_config_atomically(
                &root.join("state/panel-access.json"),
                value.as_bytes(),
                None,
                "fixture",
            )
            .unwrap()
        };
        let send = |target: &str, host: &str, headers: &str, body: &str| {
            let raw = format!("{target} HTTP/1.1\r\nHost: {host}\r\n{headers}\r\n{body}");
            handle_request_at(&config, raw.as_bytes(), Some(&proxy))
        };
        let public = "r2o.home.keenetic.pro";
        let ip = "X-Real-IP: 192.0.2.19\r\n";
        let page = "X-R2O-Origin: https://r2o.home.keenetic.pro\r\n";
        let post = "POST /api/control/start";
        let status = "GET /api/status";
        assert_eq!(send(status, &backend, ip, "").status, 200);
        assert_eq!(send("GET /api/update", &backend, "", "").status, 200);
        assert_eq!(
            send("GET /", &backend, "Sec-Fetch-Site: none\r\n", "").status,
            200
        );
        {
            for host in [public, &backend] {
                for proxy in [ip, ""] {
                    assert_eq!(send("GET /", host, proxy, "").status, 200);
                    assert_eq!(send("GET /assets/panel.js", host, proxy, "").status, 200);
                    let response = send("GET /api/status?catalog_revision=fake", host, proxy, "");
                    assert_eq!(response.status, 200);
                    assert!(
                        response
                            .headers
                            .iter()
                            .any(|(k, v)| k == "Cache-Control" && v == "no-store")
                    );
                    let data: Value = serde_json::from_slice(&response.body).unwrap();
                    assert_eq!(data["snapshot"]["monitor_only"], true);
                    assert_eq!(data["snapshot"]["controls_enabled"], false);
                    assert_eq!(data["knowledge"]["confirms"], 12);
                    assert_eq!(data["knowledge"]["active_searches"], 1);
                    assert_eq!(data["knowledge"]["queued_searches"], 0);
                    assert!(data["snapshot"].get("catalog_saved_at").is_none());
                    assert_eq!(data["knowledge"]["measurements"]["active"], 2);
                    assert!(data.get("catalog_revision").is_none());
                    assert!(data["snapshot"].get("memory").is_some());
                    let raw = String::from_utf8_lossy(&response.body);
                    for field in [
                        "hidden.example",
                        "identity",
                        "access_key",
                        "panel_listen",
                        "boxes",
                        "groups",
                    ] {
                        assert!(!raw.contains(&format!("\"{field}\"")), "{field}");
                    }
                    for path in [
                        post,
                        "POST /api/panel/login",
                        "GET /api/diagnostics",
                        "GET /api/panel/access",
                        "GET /api/panel/rci-token",
                        "GET /api/exclusions",
                        "GET /api/telegram/history",
                        "GET /tunnel/stats",
                        "POST /api/status",
                    ] {
                        assert_eq!(
                            send(path, host, &format!("{proxy}{page}"), "").status,
                            403,
                            "{path}"
                        );
                    }
                }
            }
            assert_eq!(send("GET /api/update", &backend, ip, "").status, 403);
            access("{}");
            assert_eq!(send(status, &backend, ip, "").status, 403);
            access(r#"{"networks":"10.8.0.2","without_key":true}"#);
            assert_eq!(send(status, &backend, ip, "").status, 403);
        }
        access(r#"{"any_network":true,"without_key":true}"#);
        for host in [public, &backend] {
            for proxy in [
                ip,
                "",
                "X-Forwarded-Proto: http\r\n",
                "X-Forwarded-Host: r2o.home.keenetic.pro\r\n",
            ] {
                assert_eq!(send(status, host, proxy, "").status, 200);
                for origin in ["", "Origin: https://r2o.home.keenetic.pro\r\n"] {
                    let headers = format!("{proxy}{origin}{page}Sec-Fetch-Site: same-origin\r\n");
                    // MODE=off достигает обработчика управления без запуска службы.
                    assert_eq!(send(post, host, &headers, "").status, 409);
                }
            }
        }
        let http = "X-R2O-Origin: http://panel.example.net:8080\r\nX-Forwarded-Proto: http\r\n";
        assert_eq!(send(post, &backend, http, "").status, 409);
        for bad in [
            "Sec-Fetch-Site: cross-site\r\n",
            "Sec-Fetch-Site: same-origin\r\nSec-Fetch-Site: cross-site\r\n",
            "Origin: null\r\n",
            "Origin: https://other.example\r\n",
            "Origin: https://r2o.home.keenetic.pro\r\nOrigin: https://other.example\r\n",
            page,
        ] {
            assert_eq!(
                send(post, &backend, &format!("{ip}{page}{bad}"), "").status,
                403
            );
        }
        for bad in [
            "",
            "X-R2O-Origin: null\r\n",
            "X-R2O-Origin: https://a.example/path\r\n",
        ] {
            assert_eq!(send(post, &backend, &format!("{ip}{bad}"), "").status, 403);
        }
        let settings = "POST /api/panel/access";
        let api = "GET /api/panel/access";
        let json_headers = format!("{page}Content-Type: application/json\r\n");
        for host in [public, &backend] {
            assert_eq!(send(api, host, ip, "").status, 200);
            assert_eq!(
                send(
                    settings,
                    host,
                    "Origin: https://other.example\r\n",
                    r#"{"disable":true}"#
                )
                .status,
                403
            );
        }
        let rci = "POST /api/panel/rci-token";
        #[cfg(all(unix, feature = "keenetic"))]
        {
            assert_eq!(send("GET /api/panel/keendns", &backend, ip, "").status, 200);
            let result = send(
                rci,
                &backend,
                &json_headers,
                r#"{"token":"fixture-secret"}"#,
            );
            assert_eq!(result.status, 200);
            assert!(!String::from_utf8_lossy(&result.body).contains("fixture-secret"));
            assert_eq!(
                fs::read_to_string(root.join("state/rci.token")).unwrap(),
                "fixture-secret"
            );
        }
        assert_eq!(
            send(
                settings,
                &backend,
                &json_headers,
                r#"{"networks":"10.8.0.1","accept_risk":true}"#
            )
            .status,
            409
        );
        assert_eq!(
            send(
                settings,
                &backend,
                &json_headers,
                r#"{"networks":"invalid","accept_risk":true,"replace_any":true}"#
            )
            .status,
            400
        );
        assert_eq!(send(api, &backend, ip, "").status, 200);
        assert_eq!(
            send(settings, &backend, &json_headers, r#"{"disable":true}"#).status,
            200
        );
        assert_eq!(send(api, &backend, ip, "").status, 403);
        access(
            &json!({"any_network":true, "digest":hex::encode(Sha256::digest(b"test-key"))})
                .to_string(),
        );
        assert_eq!(send(status, &backend, ip, "").status, 401);
        for route in [api, settings, rci, "GET /api/panel/keendns"] {
            assert_eq!(send(route, &backend, &json_headers, "").status, 401);
        }
        let login = send(
            "POST /api/panel/login",
            &backend,
            &format!("{ip}{page}Content-Type: application/json\r\n"),
            r#"{"password":"test-key"}"#,
        );
        assert_eq!(login.status, 200);
        let cookie = &login
            .headers
            .iter()
            .find(|h| h.0 == "Set-Cookie")
            .unwrap()
            .1;
        assert!(cookie.starts_with("__Host-r2o-panel=") && cookie.contains("; Secure;"));
        let headers = format!(
            "{ip}{page}Cookie: {}\r\n",
            cookie.split(';').next().unwrap()
        );
        assert_eq!(send(post, &backend, &headers, "").status, 409);
        let plain_hop = headers.replace(ip, "");
        assert_eq!(send(status, &backend, &plain_hop, "").status, 200);
        assert_eq!(send(post, &backend, &plain_hop, "").status, 409);
        let renamed = headers.replace("__Host-r2o-panel=", "r2o-vpn=");
        assert_eq!(send(status, &backend, &renamed, "").status, 401);
        let auth = format!("{headers}Content-Type: application/json\r\n");
        assert_eq!(send(api, &backend, &headers, "").status, 200);
        #[cfg(all(unix, feature = "keenetic"))]
        {
            assert_eq!(send(rci, &backend, &auth, r#"{"remove":true}"#).status, 200);
            assert!(!root.join("state/rci.token").exists());
        }
        let switch = r#"{"networks":"10.8.0.2","accept_risk":true,"replace_any":true}"#;
        let result = send(settings, &backend, &auth, switch);
        assert_eq!(result.status, 200);
        let reply: Value = serde_json::from_slice(&result.body).unwrap();
        assert_eq!(reply["key"].as_str().unwrap().len(), 48);
        let stored: Value =
            serde_json::from_slice(&fs::read(root.join("state/panel-access.json")).unwrap())
                .unwrap();
        assert_eq!(stored["networks"], "10.8.0.2");
        assert!(stored.get("any_network").is_none());
        assert_eq!(
            send(settings, &backend, &auth, r#"{"disable":true}"#).status,
            403
        );
        access("null");
        assert_eq!(send(status, &backend, &headers, "").status, 200);
        assert_eq!(send(post, &backend, &headers, "").status, 403);
        assert_eq!(send(post, &backend, page, "").status, 403);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(feature = "keendns")]
    #[test]
    fn keendns_requires_keenetic_local_configuration_and_a_password_session() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (proxy, _) = listener.accept().unwrap();
        let mut nonce = [0; 8];
        assert!(r2o_core::random::fill_exact(&mut nonce));
        let root = std::env::temp_dir().join(format!("r2o-keendns-{}", hex::encode(nonce)));
        fs::create_dir_all(root.join("state")).unwrap();
        let mut config = Config {
            mode: "off".into(),
            control_enabled: true,
            manager_root: root.clone(),
            ..Config::default()
        };
        let setup = b"GET /api/panel/keendns HTTP/1.1\r\nHost: 127.0.0.1:8090\r\n\r\n";
        assert_eq!(handle_request(&config, setup).status, 404);
        config.keenetic = true;
        assert_eq!(handle_request(&config, setup).status, 200);
        assert_eq!(handle_request_at(&config, setup, Some(&proxy)).status, 403);
        let remote = b"GET / HTTP/1.1\r\nHost: r2o.home.keenetic.pro\r\n\r\n";
        assert_eq!(handle_request_at(&config, remote, Some(&proxy)).status, 200);
        let rewritten =
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nX-Forwarded-Proto: https\r\n\r\n";
        assert_eq!(
            handle_request_at(&config, rewritten, Some(&proxy)).status,
            200
        );
        let enable = b"POST /api/panel/keendns HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nOrigin: http://127.0.0.1:8090\r\nContent-Type: application/json\r\n\r\n{\"host\":\"r2o.home.keenetic.pro\",\"password\":\"long-password-129\"}";
        assert_eq!(handle_request(&config, enable).status, 403);
        // Существующие развертывания сохраняют пароль и контракт сеанса только для HTTPS.
        remote_access::legacy_fixture(&config);
        // Отдельный пароль KeenDNS сохраняется при отключении режима любой сети.
        r2o_write_config_atomically(
            &root.join("state/panel-access.json"),
            br#"{"any_network":true,"without_key":true}"#,
            None,
            "fixture",
        )
        .unwrap();
        let disable_any = b"POST /api/panel/access HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nOrigin: http://127.0.0.1:8090\r\nContent-Type: application/json\r\n\r\n{\"disable\":true}";
        assert_eq!(handle_request(&config, disable_any).status, 200);
        let name = "X-Forwarded-Host: r2o.home.keenetic.pro\r\n";
        let page = "X-R2O-Origin: https://r2o.home.keenetic.pro\r\n";
        let forwarded = |target: &str, headers: &str| {
            format!("{target} HTTP/1.1\r\nHost: 127.0.0.1:8090\r\n{headers}\r\n")
        };
        let entry = forwarded("GET /", name);
        assert_eq!(handle_request(&config, entry.as_bytes()).status, 403);
        assert_eq!(
            handle_request_at(&config, entry.as_bytes(), Some(&proxy)).status,
            200
        );
        let status = forwarded("GET /api/status", name);
        assert_eq!(
            handle_request_at(&config, status.as_bytes(), Some(&proxy)).status,
            401
        );
        let record = fs::read_to_string(root.join("state/panel-keendns.json")).unwrap();
        assert!(!record.contains("long-password-129"));
        assert_eq!(handle_request(&config, remote).status, 403);
        assert_eq!(handle_request_at(&config, remote, Some(&proxy)).status, 200);
        let warp = b"GET /api/warp?summary HTTP/1.1\r\nHost: r2o.home.keenetic.pro\r\n\r\n";
        assert_eq!(handle_request_at(&config, warp, Some(&proxy)).status, 401);
        let login = |origin: &str, password: &str| {
            format!(
                "POST /api/panel/keendns/login HTTP/1.1\r\nHost: r2o.home.keenetic.pro\r\nOrigin: {origin}\r\nContent-Type: application/json\r\n\r\n{{\"password\":\"{password}\"}}"
            )
        };
        assert_eq!(
            handle_request_at(
                &config,
                login("http://r2o.home.keenetic.pro", "long-password-129").as_bytes(),
                Some(&proxy)
            )
            .status,
            403
        );
        let success = handle_request_at(
            &config,
            login("https://r2o.home.keenetic.pro", "long-password-129").as_bytes(),
            Some(&proxy),
        );
        assert_eq!(success.status, 200);
        let cookie = success
            .headers
            .iter()
            .find(|(name, _)| name == "Set-Cookie")
            .unwrap()
            .1
            .as_str();
        assert!(cookie.contains("; Secure; HttpOnly; SameSite=Strict"));
        let cookie = cookie.split(';').next().unwrap();

        let control_via_proxy = |headers: &str| {
            let raw = forwarded(
                "POST /api/control/start",
                &format!("Cookie: {cookie}\r\n{headers}"),
            );
            handle_request_at(&config, raw.as_bytes(), Some(&proxy)).status
        };
        assert_eq!(control_via_proxy(&format!("{name}{page}")), 409);
        for headers in [
            page.to_string(),
            format!("X-Forwarded-Host: other.example\r\n{page}"),
            format!("{name}{name}{page}"),
            format!("{name}{page}{page}"),
            format!("{name}X-R2O-Origin: http://r2o.home.keenetic.pro\r\n"),
            format!("{name}X-R2O-Origin: https://other.example\r\n"),
            format!("{name}{page}Origin: https://other.example\r\n"),
            format!("{name}{page}Sec-Fetch-Site: cross-site\r\n"),
        ] {
            assert_eq!(control_via_proxy(&headers), 403, "{headers}");
        }

        for headers in [
            "Origin: http://r2o.home.keenetic.pro\r\n",
            "Origin: https://other.home.keenetic.pro\r\n",
            "Origin: https://r2o.home.keenetic.pro\r\nSec-Fetch-Site: cross-site\r\n",
            "Origin: https://r2o.home.keenetic.pro\r\nOrigin: https://other.example\r\n",
            "Origin: https://r2o.home.keenetic.pro\r\nHost: other.example\r\n",
        ] {
            let raw = format!(
                "POST /api/control/start HTTP/1.1\r\nHost: r2o.home.keenetic.pro\r\nCookie: {cookie}\r\n{headers}\r\n"
            );
            assert_eq!(
                handle_request_at(&config, raw.as_bytes(), Some(&proxy)).status,
                if headers.contains("Host:") { 400 } else { 403 }
            );
        }
        let control = format!(
            "POST /api/control/start HTTP/1.1\r\nHost: r2o.home.keenetic.pro\r\nCookie: {cookie}\r\nOrigin: https://r2o.home.keenetic.pro\r\n\r\n"
        );
        // MODE=off достигает обработчика управления без запуска службы в этом тесте.
        assert_eq!(
            handle_request_at(&config, control.as_bytes(), Some(&proxy)).status,
            409
        );
        let warp = format!(
            "GET /api/warp?summary HTTP/1.1\r\nHost: r2o.home.keenetic.pro\r\nCookie: {cookie}\r\n\r\n"
        );
        let response = handle_request_at(&config, warp.as_bytes(), Some(&proxy));
        assert_eq!(response.status, 200);
        assert_eq!(
            serde_json::from_slice::<Value>(&response.body).unwrap()["controls"],
            true
        );
        let disable = b"POST /api/panel/keendns HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nOrigin: http://127.0.0.1:8090\r\nContent-Type: application/json\r\n\r\n{\"disable\":true}";
        assert_eq!(handle_request(&config, disable).status, 200);
        assert_eq!(
            handle_request_at(&config, warp.as_bytes(), Some(&proxy)).status,
            403
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn response_send_honors_absolute_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let _slow_client = TcpStream::connect(address).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let response = Response::new(
            200,
            "application/octet-stream",
            vec![0x5a; 16 * 1024 * 1024],
        );
        let started = Instant::now();
        let result = response.send_before(&mut server, started + Duration::from_millis(100));
        assert!(
            result.is_err(),
            "slow client must hit the absolute deadline"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn recipe_keys_keep_scope_and_history_field_types_compatible() {
        let row =
            json!({"id":"a","scope":{"family":4,"port":443,"shape":1,"profile":2,"route":"a:b"}});
        for field in ["family", "port", "shape", "profile", "route"] {
            let mut other = row.clone();
            other["scope"][field] = json!("different");
            assert_ne!(recipe_row_key(&row), recipe_row_key(&other));
        }
        let mut other = row.clone();
        other["scope"]["port"] = json!("443");
        assert_ne!(recipe_row_key(&row), recipe_row_key(&other));
        assert_eq!(history_row_key(&row), history_row_key(&other));
        other["scope"]["port"] = json!(443);
        other["state"] = json!("confirmed");
        assert_eq!(recipe_row_key(&row), recipe_row_key(&other));
        other["id"] = json!("b");
        assert_ne!(recipe_row_key(&row), recipe_row_key(&other));
    }

    #[test]
    fn live_recipe_merge_keeps_history_and_unique_recipe_counts_separate() {
        let mut primary = json!({
            "recipes": {
                "schema": 1,
                "state": "ok",
                "history_records": 5,
                "recipe_rows": 1,
                "unique_recipes": 1,
                "fresh_recipes": 1,
                "rows": [{
                    "id": "010203ffff00ea60",
                    "state": "confirmed",
                    "confirmed_at": 100,
                    "scope": {"family": 4, "port": 443, "shape": 1, "profile": 2, "route": "aa"}
                }],
                "diagnostics": {
                    "events": 2,
                    "application": 1,
                    "handshake": 0,
                    "transport_ack": 1,
                    "rejected": 0,
                    "unknown": 0,
                    "local_error": 0,
                    "cancelled": 0,
                    "applied": 1,
                    "transport_established": 1,
                    "probes": 2,
                    "ranked_searches": 2,
                    "changed_first": 1,
                    "recipe_lookups": 3,
                    "recipe_selected": 0,
                    "recipe_rejections": {"empty": 0},
                    "recipe_skipped": {"unsupported_family": 0}
                }
            }
        });
        let extra = json!({
            "recipes": {
                "schema": 1,
                "state": "ok",
                "history_records": 4,
                "rows": [
                    {
                        "id": "010203ffff00ea60",
                        "state": "stale",
                        "confirmed_at": 50,
                        "scope": {"family": 6, "port": 443, "shape": 1, "profile": 2, "route": "bb"}
                    },
                    {
                        "id": "010204ffff00ea60",
                        "state": "confirmed",
                        "confirmed_at": 200,
                        "scope": {"family": 6, "port": 443, "shape": 1, "profile": 2, "route": "cc"}
                    }
                ],
                "diagnostics": {
                    "events": 4,
                    "application": 1,
                    "handshake": 1,
                    "protocol_response": 1,
                    "rejected": 1,
                    "unknown": 0,
                    "local_error": 0,
                    "cancelled": 0,
                    "applied": 2,
                    "transport_established": 2,
                    "probes": 4,
                    "ranked_searches": 1,
                    "changed_first": 0,
                    "recipe_lookups": 2,
                    "recipe_selected": 1,
                    "recipe_rejections": {"empty": 1},
                    "recipe_skipped": {"unsupported_family": 2}
                }
            }
        });

        merge_live_recipes(&mut primary, &extra);

        let recipes = &primary["recipes"];
        assert_eq!(recipes["state"], "ok");
        assert_eq!(recipes["history_records"], 9);
        assert_eq!(recipes["recipe_rows"], 3);
        assert_eq!(recipes["unique_recipes"], 2);
        assert_eq!(recipes["fresh_recipes"], 2);
        assert_eq!(recipes["diagnostics"]["events"], 6);
        assert_eq!(recipes["diagnostics"]["application"], 2);
        assert_eq!(recipes["diagnostics"]["transport_ack"], 1);
        assert_eq!(recipes["diagnostics"]["protocol_response"], 1);
        assert_eq!(recipes["diagnostics"]["recipe_selected"], 1);
        assert_eq!(recipes["diagnostics"]["ranked_searches"], 3);
        assert_eq!(recipes["diagnostics"]["changed_first"], 1);
        assert_eq!(recipes["diagnostics"]["recipe_lookups"], 5);
        assert_eq!(recipes["diagnostics"]["recipe_rejections"]["empty"], 1);
        assert_eq!(
            recipes["diagnostics"]["recipe_skipped"]["unsupported_family"],
            2
        );
    }

    #[test]
    fn live_recipe_merge_keeps_saved_plans_and_history_rows_without_double_counting() {
        let mut primary = json!({
            "recipes": {
                "schema": 1,
                "state": "ok",
                "history_records": 2,
                "saved_plans": 1,
                "saved_bindings": 2,
                "active_bindings": 2,
                "ech_bindings": 0,
                "represented_families": 1,
                "supported_plans": 1,
                "supported_history": 2,
                "rows": [],
                "history": [
                    {
                        "plan_hash": "1111111111111111",
                        "program_hash": "2222222222222222",
                        "plan_id": "plan-1",
                        "family": "composite",
                        "plan_model": 7,
                        "state": "confirmed",
                        "confirmed_at": 100,
                        "scope": {"family": 4, "port": 443, "shape": 1, "profile": 2, "route": "aa"}
                    },
                    {
                        "plan_hash": "3333333333333333",
                        "program_hash": "4444444444444444",
                        "plan_id": null,
                        "family": null,
                        "plan_model": 0,
                        "state": "plan_missing",
                        "confirmed_at": 50,
                        "scope": {"family": 4, "port": 443, "shape": 1, "profile": 2, "route": "bb"}
                    }
                ],
                "families": [
                    {"family": "composite", "plans": 1, "bindings": 2, "history": 1, "history_orphan": 0,
                        "outcomes": {"events": 1, "probes": 4, "application": 1}, "recipe_supported": false},
                    {"family": "quic", "plans": 0, "history": 0, "outcomes": null},
                    {"family": "voice", "plans": 0, "history": 0, "outcomes": null}
                ]
            }
        });
        let extra = json!({
            "recipes": {
                "schema": 1,
                "state": "ok",
                "history_records": 2,
                "saved_plans": 1,
                "saved_bindings": 2,
                "active_bindings": 2,
                "ech_bindings": 1,
                "represented_families": 1,
                "supported_plans": 1,
                "supported_history": 1,
                "rows": [],
                "history": [
                    {
                        "plan_hash": "1111111111111111",
                        "program_hash": "2222222222222222",
                        "plan_id": "plan-1",
                        "family": "composite",
                        "plan_model": 7,
                        "state": "confirmed",
                        "confirmed_at": 150,
                        "scope": {"family": 4, "port": 443, "shape": 1, "profile": 2, "route": "aa"}
                    },
                    {
                        "plan_hash": "5555555555555555",
                        "program_hash": "6666666666666666",
                        "plan_id": null,
                        "family": "quic",
                        "plan_model": 9,
                        "state": "plan_missing",
                        "confirmed_at": 70,
                        "scope": {"family": 6, "port": 443, "shape": 3, "profile": 0, "route": "cc"}
                    }
                ],
                "families": [
                    {"family": "composite", "plans": 1, "bindings": 2, "history": 1, "history_orphan": 0,
                        "outcomes": {"events": 1, "probes": 2, "local_error": 1}, "recipe_supported": false},
                    {"family": "quic", "plans": 0, "bindings": 0, "history": 1, "history_orphan": 1,
                        "outcomes": {"events": 1, "protocol_response": 1}},
                    {"family": "voice", "plans": 0, "history": 0, "outcomes": null}
                ]
            }
        });

        merge_live_recipes(&mut primary, &extra);

        let recipes = &primary["recipes"];
        assert_eq!(recipes["state"], "ok");
        assert_eq!(recipes["history_records"], 4);
        assert_eq!(recipes["history"].as_array().unwrap().len(), 3);
        assert_eq!(recipes["history"][0]["confirmed_at"], 150);
        assert_eq!(recipes["saved_plans"], 1);
        assert_eq!(recipes["active_bindings"], 2);
        assert_eq!(recipes["ech_bindings"], 1);
        assert_eq!(recipes["supported_plans"], 1);
        assert_eq!(recipes["supported_history"], 3);
        assert_eq!(recipes["represented_families"], 2);
        let composite = recipes["families"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["family"] == "composite")
            .unwrap();
        assert_eq!(composite["plans"], 1);
        assert_eq!(composite["bindings"], 2);
        assert_eq!(composite["history"], 2);
        assert_eq!(composite["recipe_supported"], false);
        assert_eq!(
            composite["outcomes"],
            json!({"events": 2, "probes": 6, "application": 1, "local_error": 1})
        );
        let quic = recipes["families"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["family"] == "quic")
            .unwrap();
        assert_eq!(quic["plans"], 0);
        assert_eq!(quic["history"], 1);
        assert_eq!(quic["outcomes"]["protocol_response"], 1);
        assert_eq!(quic["history_orphan"], 1);

        let mut saved_only = json!({
            "recipes": {
                "schema": 1,
                "state": "empty",
                "history_records": 0,
                "saved_plans": 2,
                "active_bindings": 3,
                "rows": [],
                "history": []
            }
        });
        merge_live_recipes(
            &mut saved_only,
            &json!({"recipes": {"schema": 1, "state": "empty", "history_records": 0, "saved_plans": 2, "rows": [], "history": []}}),
        );
        assert_eq!(saved_only["recipes"]["state"], "ok");
        assert_eq!(saved_only["recipes"]["saved_plans"], 2);
    }

    #[test]
    fn connection_io_error_does_not_kill_serve() {
        STOP_REQUESTED.store(false, Ordering::Release);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let config = Config {
            asset_dir: Path::new(env!("CARGO_MANIFEST_DIR")).join("assets"),
            ..Config::default()
        };
        let handle = std::thread::spawn(move || serve(listener, config));

        let mut first = TcpStream::connect(address).unwrap();
        first
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let _ = first.shutdown(std::net::Shutdown::Both);
        drop(first);
        std::thread::sleep(Duration::from_millis(100));

        let mut second = TcpStream::connect(address).unwrap();
        second
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        second.shutdown(std::net::Shutdown::Write).unwrap();
        second
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut response = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match second.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => response.extend_from_slice(&chunk[..read]),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    if Instant::now() >= deadline {
                        panic!("second client did not receive a response");
                    }
                }
                Err(error) => panic!("second client read failed: {error}"),
            }
        }
        assert!(
            response.starts_with(b"HTTP/1.1 200"),
            "second request must be served after the first client abort"
        );
        STOP_REQUESTED.store(true, Ordering::Release);
        std::thread::sleep(Duration::from_millis(150));
        let _ = handle.join();
    }

    #[test]
    #[ignore = "проверка запускает и останавливает общий сервер панели"]
    fn client_disconnect_keeps_serve_alive() {
        STOP_REQUESTED.store(false, Ordering::Release);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || serve(listener, Config::default()));

        let mut first = TcpStream::connect(address).unwrap();
        first.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n").unwrap();
        let _ = first.shutdown(std::net::Shutdown::Both);
        drop(first);
        std::thread::sleep(Duration::from_millis(100));

        let mut second = TcpStream::connect(address).unwrap();
        second
            .write_all(b"GET /nope HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        second.shutdown(std::net::Shutdown::Write).unwrap();
        second
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut response = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match second.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => response.extend_from_slice(&chunk[..read]),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    if Instant::now() >= deadline {
                        panic!("second client did not receive a response");
                    }
                }
                Err(error) => panic!("second client read failed: {error}"),
            }
        }
        assert!(
            !handle.is_finished(),
            "serve завершился после обрыва клиента"
        );
        let status = std::str::from_utf8(&response)
            .unwrap()
            .lines()
            .next()
            .and_then(|line| line.split_ascii_whitespace().nth(1))
            .and_then(|status| status.parse::<u16>().ok())
            .expect("HTTP status");
        assert_eq!(status, 404);
        STOP_REQUESTED.store(true, Ordering::Release);
        std::thread::sleep(Duration::from_millis(150));
        let _ = handle.join();
    }

    #[test]
    #[ignore = "длительная проверка дедлайна записи в сокет"]
    fn response_send_stops_at_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let _slow_client = TcpStream::connect(address).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let response = Response::new(200, "application/octet-stream", vec![0x5a; 8 * 1024 * 1024]);
        let started = Instant::now();
        let result = response.send(&mut server);
        println!(
            "R2O_RESPONSE_DEADLINE rc={} elapsed_ms={}",
            result.is_err(),
            started.elapsed().as_millis()
        );
        assert!(result.is_err());
        assert!(started.elapsed() >= Duration::from_millis(4900));
        assert!(started.elapsed() < Duration::from_secs(7));
    }

    #[test]
    fn telegram_history_filters_legacy_data_and_bounds_rows() {
        let row = json!({"ended_at_ms":64,"worker":1,"cf_ray":"0123456789abcdef","upstream_host":"private","reason":"private","socket_error":"https://private"});
        assert!(telegram_history_fields(json!({"error":"unsupported request"})).is_none());
        assert!(telegram_history_fields(json!(vec![row.clone(); 25])).is_none());
        assert_eq!(
            telegram_history_fields(json!([row])),
            Some(json!([{"ended_at_ms":64,"worker":1,"cf_ray":"0123456789abcdef"}]))
        );
    }

    #[test]
    fn telegram_history_preserves_route_evidence_without_private_text() {
        let mut row = json!({"ended_at_ms":64, "route":null, "destination_ip":"2001:db8::1", "destination_port":5222,
            "dc_lookup":"address_not_listed", "route_reason":"unverified_destination", "attempts_dropped":1,
            "attempts":[{"candidate":2, "transport":"cloudflare_worker", "result":"http_error", "http_status":504,
                "start_ms":1, "duration_ms":60, "destination_ip":"2001:db8::1","destination_port":5222}]});
        let mut input = row.clone();
        input["attempts"][0]["host"] = json!("private.example");
        input["attempts"][0]["error"] = json!("secret");
        input["attempts"]
            .as_array_mut()
            .unwrap()
            .push(json!({"transport":"unknown", "result":"private"}));
        input["client_ip"] = json!("192.0.2.1");
        assert_eq!(telegram_history_fields(json!([input])), Some(json!([row])));
        row["attempts"] = json!(vec![row["attempts"][0].clone(); 9]);
        row["destination_ip"] = json!("private.example");
        row["destination_port"] = json!(65536);
        row["route_reason"] = json!("secret");
        row["dc_lookup"] = json!("private");
        let filtered = telegram_history_fields(json!([row])).unwrap();
        assert_eq!(
            filtered[0],
            json!({"ended_at_ms":64,"route":null,"attempts_dropped":1})
        );
    }

    #[cfg(unix)]
    #[test]
    fn telegram_history_reads_full_ring_larger_than_legacy_socket_limit() {
        use r2o_core::telegram_cf::{ATTEMPT_LIMIT, HISTORY_BYTES, HISTORY_LIMIT};
        use std::os::unix::net::UnixStream;
        let attempt = json!({"transport":"cloudflare_worker","candidate":2,
            "destination_ip":"2001:db8::1","destination_port":5222,"start_ms":123,
            "duration_ms":5600,"result":"http_error","http_status":504});
        let row = json!({"ended_at_ms":64,"destination_ip":"2001:db8::1","destination_port":5222,
            "route":null,"route_reason":"require_worker_5222","dc_lookup":"resolved","end":"cf_exhausted",
            "attempts":vec![attempt;ATTEMPT_LIMIT],"attempts_dropped":1});
        let history = json!(vec![row; HISTORY_LIMIT]);
        let raw = serde_json::to_vec(&history).unwrap();
        assert!((16 * 1024..HISTORY_BYTES).contains(&raw.len()));
        let (client, mut server) = UnixStream::pair().unwrap();
        let writer = std::thread::spawn(move || {
            let mut query = [0; 8];
            server.read_exact(&mut query).unwrap();
            assert_eq!(&query, b"history\n");
            server.write_all(&raw).unwrap();
        });
        let result = telegram_exchange(client, b"history\n", Duration::from_secs(2), HISTORY_BYTES)
            .and_then(telegram_history_fields);
        writer.join().unwrap();
        assert_eq!(result, Some(history));
    }

    #[cfg(unix)]
    #[test]
    fn telegram_history_handles_fragmented_and_truncated_streams() {
        use std::os::unix::net::UnixStream;
        for valid in [true, false] {
            let (client, mut server) = UnixStream::pair().unwrap();
            let writer = std::thread::spawn(move || {
                let mut request = [0; 8];
                server.read_exact(&mut request).unwrap();
                assert_eq!(&request, b"history\n");
                server
                    .write_all(br#"[{"ended_at_ms":64,"worker":2,"reason":""#)
                    .unwrap();
                if valid {
                    server.write_all(br#"private"}]"#).unwrap();
                }
            });
            let rows = telegram_exchange(client, b"history\n", Duration::from_secs(2), 16 * 1024)
                .and_then(telegram_history_fields);
            writer.join().unwrap();
            assert_eq!(rows, valid.then(|| json!([{"ended_at_ms":64,"worker":2}])));
        }
    }

    #[cfg(unix)]
    #[test]
    fn telegram_history_is_on_demand_and_skips_sensitive_fields() {
        use std::os::unix::net::UnixListener;
        let path = std::env::temp_dir().join(format!("tg-history-{}.sock", std::process::id()));
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut query = [0; 8];
            stream.read_exact(&mut query).unwrap();
            assert_eq!(&query, b"history\n");
            stream.write_all(br#"[{"ended_at_ms":64,"worker":1,"cf_ray":"0123456789abcdef","upstream_host":"private","reason":"private","socket_error":"https://private"}]"#).unwrap();
        });
        let config = Config {
            telegram_stats_path: path.clone(),
            ..Config::default()
        };
        let response = handle_request(
            &config,
            b"GET /tunnel/history HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert_eq!(response.status, 200);
        let rows: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(
            rows,
            json!([{"ended_at_ms":64,"worker":1,"cf_ray":"0123456789abcdef"}])
        );
        server.join().unwrap();
        fs::remove_file(path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn telegram_stats_read_has_absolute_deadline() {
        use std::os::unix::net::UnixListener;

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("r2o-stats-deadline-{}-{nonce}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let path = directory.join("stats.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 9];
            stream.read_exact(&mut request).unwrap();
            stream.write_all(b"{\"active_connections\":1").unwrap();
            std::thread::sleep(Duration::from_millis(2000));
        });
        let started = Instant::now();
        assert!(read_telegram_stats(&path).is_none());
        assert!(started.elapsed() < Duration::from_millis(1800));
        server.join().unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn split_live_files_preserve_status_contract_and_cache_catalog() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("r2o-split-{}-{nonce}", std::process::id()));
        fs::create_dir_all(root.join("state")).unwrap();
        let live4 = root.join("live4.json");
        let live6 = root.join("live6.json");
        let config = Config {
            live_path: live4.clone(),
            live_extra_paths: vec![live6.clone()],
            config_path: root.join("config"),
            state_dir: root.join("state"),
            manager_root: root.clone(),
            ..Config::default()
        };
        let write_split =
            |live: &Path, boxes: Value, revision: &str, boxes_revision: &str, searches: Value| {
                let catalog_path = super::live_split_catalog_path(live);
                let status_path = super::live_split_status_path(live);
                fs::write(
                    &catalog_path,
                    json!({
                        "schema": 1,
                        "revision": revision,
                        "boxes_revision": boxes_revision,
                        "linked": true,
                        "link_note": "",
                        "catalog_at": "catalog.json",
                        "boxes": boxes,
                        "targets": 1,
                    })
                    .to_string(),
                )
                .unwrap();
                fs::write(
                    &status_path,
                    json!({
                        "schema": 1,
                        "revision": revision,
                        "boxes_revision": boxes_revision,
                        "linked": true,
                        "link_note": "",
                        "catalog_at": "catalog.json",
                        "groups": [],
                        "searches": searches,
                        "measurements": {"active": 0},
                        "autopick": {"datapath_events": 4},
                        "targets": 1,
                        "confirms": 3,
                        "probes_used": 1,
                        "client_unfit": 0,
                        "dns_services": [],
                        "recipes": {"state": "disabled"},
                        "dns_source_status": "unknown",
                    })
                    .to_string(),
                )
                .unwrap();
            };
        write_split(
            &live4,
            json!([{"bindings": [{"target": "example.com"}]}]),
            "rev1",
            "boxes-rev1",
            json!([{"target": "active.example"}]),
        );

        fs::write(config.state_dir.join("catalog.json"), "{}").unwrap();
        let full = super::api_status(&config, "", false);
        assert_eq!(full.status, 200);
        let data: Value = serde_json::from_slice(&full.body).unwrap();
        assert!(data["snapshot"]["catalog_saved_at"].is_u64());
        assert_eq!(data["catalog_revision"], "rev1");
        assert_eq!(data["catalog_unchanged"], false);
        assert_eq!(
            data["knowledge"]["boxes"][0]["bindings"][0]["target"],
            "example.com"
        );
        assert_eq!(data["knowledge"]["groups"], json!([]));
        assert_eq!(data["knowledge"]["confirms"], 3);
        assert_eq!(data["knowledge"]["searches"][0]["target"], "active.example");
        assert_eq!(data["knowledge"]["recipes"]["state"], "disabled");
        assert!(data["knowledge"].get("schema").is_none());
        assert!(data["knowledge"].get("revision").is_none());
        assert!(data["knowledge"].get("boxes_revision").is_none());

        let unchanged = super::api_status(&config, "catalog_revision=rev1", false);
        let data: Value = serde_json::from_slice(&unchanged.body).unwrap();
        assert_eq!(data["catalog_revision"], "rev1");
        assert_eq!(data["catalog_unchanged"], true);
        assert_eq!(data["knowledge"]["boxes"], Value::Null);
        assert_eq!(data["knowledge"]["groups"], Value::Null);

        let monitor = super::api_status(&config, "", true);
        let data: Value = serde_json::from_slice(&monitor.body).unwrap();
        assert_eq!(data["snapshot"]["monitor_only"], true);
        assert_eq!(data["knowledge"]["confirms"], 3);
        assert!(data["knowledge"].get("boxes").is_none());

        write_split(
            &live4,
            json!([{"bindings": [{"target": "second.example"}]}]),
            "rev2",
            "boxes-rev2",
            json!([]),
        );
        let changed = super::api_status(&config, "catalog_revision=rev1", false);
        let data: Value = serde_json::from_slice(&changed.body).unwrap();
        assert_eq!(data["catalog_revision"], "rev2");
        assert_eq!(data["catalog_unchanged"], false);
        assert_eq!(
            data["knowledge"]["boxes"][0]["bindings"][0]["target"],
            "second.example"
        );

        // Старый путь остаётся доступным для прежнего контроллера и отката.
        fs::remove_file(super::live_split_status_path(&live4)).unwrap();
        fs::remove_file(super::live_split_catalog_path(&live4)).unwrap();
        fs::write(
            &live4,
            json!({"linked": true, "boxes": [{"id": "legacy"}], "groups": [], "targets": 1})
                .to_string(),
        )
        .unwrap();
        let legacy = super::api_status(&config, "", false);
        let data: Value = serde_json::from_slice(&legacy.body).unwrap();
        assert_eq!(data["knowledge"]["boxes"][0]["id"], "legacy");
        assert!(data.get("catalog_revision").is_some());

        fs::remove_dir_all(root).unwrap();
    }

    fn split_revision_for(boxes: &Value, groups: &Value) -> String {
        let boxes_raw = serde_json::to_vec(boxes).unwrap();
        let groups_raw = serde_json::to_vec(groups).unwrap();
        let mut hash = LIVE_FNV_OFFSET;
        hash ^= 1;
        hash = hash.wrapping_mul(LIVE_FNV_PRIME);
        hash ^= boxes_raw.len() as u64;
        hash = hash.wrapping_mul(LIVE_FNV_PRIME);
        hash = live_fnv_update(hash, &boxes_raw);
        hash ^= 2;
        hash = hash.wrapping_mul(LIVE_FNV_PRIME);
        hash ^= groups_raw.len() as u64;
        hash = hash.wrapping_mul(LIVE_FNV_PRIME);
        hash = live_fnv_update(hash, &groups_raw);
        format!("{hash:016x}")
    }

    fn split_catalog_body(boxes: &Value, revision: &str, boxes_revision: &str) -> String {
        json!({
            "schema": 1,
            "revision": revision,
            "boxes_revision": boxes_revision,
            "linked": true,
            "link_note": "",
            "catalog_at": "catalog.json",
            "boxes": boxes,
            "targets": 1,
        })
        .to_string()
    }

    fn split_status_body(
        groups: &Value,
        revision: &str,
        boxes_revision: &str,
        searches: &Value,
    ) -> String {
        json!({
            "schema": 1,
            "revision": revision,
            "boxes_revision": boxes_revision,
            "linked": true,
            "link_note": "",
            "catalog_at": "catalog.json",
            "groups": groups,
            "searches": searches,
            "measurements": {"active": 0},
            "autopick": {"datapath_events": 4},
            "targets": 1,
            "confirms": 3,
            "probes_used": 1,
            "client_unfit": 0,
            "dns_services": [],
            "recipes": {"state": "disabled"},
            "dns_source_status": "unknown",
        })
        .to_string()
    }

    fn write_consistent_split(live: &Path, boxes: &Value, searches: &Value) -> String {
        let groups = json!([]);
        let revision = split_revision_for(boxes, &groups);
        let boxes_revision = format!(
            "{:016x}",
            live_fnv_update(LIVE_FNV_OFFSET, &serde_json::to_vec(boxes).unwrap())
        );
        fs::write(
            live_split_catalog_path(live),
            split_catalog_body(boxes, &revision, &boxes_revision),
        )
        .unwrap();
        fs::write(
            live_split_status_path(live),
            split_status_body(&groups, &revision, &boxes_revision, searches),
        )
        .unwrap();
        revision
    }

    fn boxes_id(snapshot: &super::LiveSnapshot) -> String {
        let value = match &snapshot.boxes {
            super::BoxesFragment::Raw(raw) => serde_json::from_str(raw.get()).unwrap(),
            super::BoxesFragment::Owned(value) => (**value).clone(),
            super::BoxesFragment::Null => return "null".into(),
        };
        value[0]["id"].as_str().unwrap().to_owned()
    }

    fn panel_config(root: &Path, live: PathBuf) -> Config {
        Config {
            live_path: live,
            config_path: root.join("config"),
            state_dir: root.join("state"),
            manager_root: root.to_path_buf(),
            ..Config::default()
        }
    }

    fn status_json(config: &Config, query: &str) -> Value {
        let response = super::api_status(config, query, false);
        assert_eq!(response.status, 200);
        serde_json::from_slice(&response.body).unwrap()
    }

    #[test]
    fn split_live_snapshot_recovers_from_partial_and_corrupt_updates() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("r2o-race-{}-{nonce}", std::process::id()));
        fs::create_dir_all(root.join("state")).unwrap();
        let live = root.join("live4.json");
        let config = panel_config(&root, live.clone());

        let boxes1 = json!([{"id": "box-1", "bindings": [{"target": "one.example"}]}]);
        let boxes2 = json!([{"id": "box-2", "bindings": [{"target": "two.example"}]}]);
        let boxes3 = json!([{"id": "box-3", "bindings": [{"target": "three.example"}]}]);
        let searches = json!([{"target": "active.example"}]);
        let rev1 = write_consistent_split(&live, &boxes1, &searches);
        let full = status_json(&config, "");
        assert_eq!(full["catalog_revision"], rev1);
        assert_eq!(full["catalog_unchanged"], false);
        assert_eq!(full["knowledge"]["boxes"][0]["id"], "box-1");
        let unchanged = status_json(&config, &format!("catalog_revision={rev1}"));
        assert_eq!(unchanged["catalog_unchanged"], true);
        assert_eq!(unchanged["knowledge"]["boxes"], Value::Null);

        // Частичное обновление: новый статический каталог уже записан, статус
        // ещё от прошлого поколения. Не отдаём пустой каталог с его ревизией.
        let groups = json!([]);
        let rev2 = split_revision_for(&boxes2, &groups);
        let boxes_rev2 = format!(
            "{:016x}",
            live_fnv_update(LIVE_FNV_OFFSET, &serde_json::to_vec(&boxes2).unwrap())
        );
        fs::write(
            live_split_catalog_path(&live),
            split_catalog_body(&boxes2, &rev2, &boxes_rev2),
        )
        .unwrap();
        let partial = status_json(&config, "");
        assert_eq!(partial["catalog_revision"], rev1);
        assert_eq!(partial["knowledge"]["boxes"][0]["id"], "box-1");
        let cached = status_json(&config, &format!("catalog_revision={rev1}"));
        assert_eq!(cached["catalog_unchanged"], true);
        assert_eq!(cached["knowledge"]["boxes"], Value::Null);

        // Обратный порядок: статус следующего поколения раньше каталога.
        let rev1 = write_consistent_split(&live, &boxes1, &searches);
        let status_path = live_split_status_path(&live);
        fs::write(
            &status_path,
            split_status_body(&groups, &rev2, &boxes_rev2, &searches),
        )
        .unwrap();
        let out_of_order = status_json(&config, "");
        assert_eq!(out_of_order["catalog_revision"], rev1);
        assert_eq!(out_of_order["knowledge"]["boxes"][0]["id"], "box-1");
        fs::write(
            live_split_catalog_path(&live),
            split_catalog_body(&boxes2, &rev2, &boxes_rev2),
        )
        .unwrap();
        let recovered = status_json(&config, "");
        assert_eq!(recovered["catalog_revision"], rev2);
        assert_eq!(recovered["knowledge"]["boxes"][0]["id"], "box-2");

        // Повреждённый JSON каталога: используется последний корректный снимок.
        let rev3 = split_revision_for(&boxes3, &groups);
        let boxes_rev3 = format!(
            "{:016x}",
            live_fnv_update(LIVE_FNV_OFFSET, &serde_json::to_vec(&boxes3).unwrap())
        );
        fs::write(
            live_split_catalog_path(&live),
            split_catalog_body(&boxes3, &rev3, &boxes_rev3),
        )
        .unwrap();
        fs::write(
            &status_path,
            split_status_body(&groups, &rev3, &boxes_rev3, &searches),
        )
        .unwrap();
        assert_eq!(status_json(&config, "")["catalog_revision"], rev3);
        fs::write(live_split_catalog_path(&live), b"{broken").unwrap();
        let held = status_json(&config, "");
        assert_eq!(held["catalog_revision"], rev3);
        assert_eq!(held["knowledge"]["boxes"][0]["id"], "box-3");

        // После восстановления файлов панель сама возвращает актуальный каталог.
        let boxes4 = json!([{"id": "box-4", "bindings": [{"target": "four.example"}]}]);
        let rev4 = write_consistent_split(&live, &boxes4, &searches);
        let recovered = status_json(&config, &format!("catalog_revision={rev3}"));
        assert_eq!(recovered["catalog_revision"], rev4);
        assert_eq!(recovered["catalog_unchanged"], false);
        assert_eq!(recovered["knowledge"]["boxes"][0]["id"], "box-4");

        // Откат на старый live.json при отсутствии разделённых файлов.
        fs::remove_file(live_split_catalog_path(&live)).unwrap();
        fs::remove_file(&status_path).unwrap();
        let legacy = json!({
            "linked": true,
            "boxes": [{"id": "legacy"}],
            "groups": [],
            "searches": [],
            "targets": 1,
        });
        let legacy_raw = legacy.to_string();
        fs::write(&live, &legacy_raw).unwrap();
        let fallback = status_json(&config, "");
        assert_eq!(fallback["knowledge"]["boxes"][0]["id"], "legacy");
        assert_eq!(
            fallback["catalog_revision"],
            super::catalog_revision(legacy_raw.as_bytes()).unwrap()
        );

        // Если ни split-файлы, ни legacy не читаются, остаётся последний
        // согласованный снимок, а не пустой каталог с выдуманной ревизией.
        fs::remove_file(&live).unwrap();
        fs::write(live_split_catalog_path(&live), b"{broken").unwrap();
        fs::write(&status_path, b"{broken").unwrap();
        let last_good = status_json(&config, "");
        assert_eq!(last_good["catalog_revision"], rev4);
        assert_eq!(last_good["knowledge"]["boxes"][0]["id"], "box-4");

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn split_live_snapshot_without_good_state_does_not_confirm_revision() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("r2o-bad-{}-{nonce}", std::process::id()));
        fs::create_dir_all(root.join("state")).unwrap();
        let live = root.join("live4.json");
        let config = panel_config(&root, live.clone());
        let boxes = json!([{"id": "only-status"}]);
        let groups = json!([]);
        let revision = split_revision_for(&boxes, &groups);
        let boxes_revision = format!("{:016x}", live_fnv_update(LIVE_FNV_OFFSET, b"x"));
        fs::write(
            live_split_status_path(&live),
            split_status_body(&groups, &revision, &boxes_revision, &json!([])),
        )
        .unwrap();
        fs::write(&live, b"{broken legacy").unwrap();
        let missing = status_json(&config, &format!("catalog_revision={revision}"));
        assert!(missing.get("catalog_revision").is_none());
        assert!(missing.get("catalog_unchanged").is_none());
        assert_ne!(
            missing["knowledge"]["boxes"],
            json!([{"id": "only-status"}])
        );

        let legacy = json!({"linked": true, "boxes": [{"id": "legacy"}], "groups": []});
        fs::write(&live, legacy.to_string()).unwrap();
        let fallback = status_json(&config, &format!("catalog_revision={revision}"));
        assert_eq!(fallback["knowledge"]["boxes"][0]["id"], "legacy");
        assert_eq!(fallback["catalog_unchanged"], false);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn split_live_snapshot_detects_atomic_replacement_with_same_size_and_mtime() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("r2o-stamp-{}-{nonce}", std::process::id()));
        fs::create_dir_all(root.join("state")).unwrap();
        let live = root.join("live4.json");
        let config = panel_config(&root, live.clone());
        let groups = json!([]);
        let boxes_a = json!([{"id": "box-a"}]);
        let boxes_b = json!([{"id": "box-b"}]);
        let searches_a = json!([{"target": "aaaa"}]);
        let searches_b = json!([{"target": "bbbb"}]);
        let rev_a = split_revision_for(&boxes_a, &groups);
        let rev_b = split_revision_for(&boxes_b, &groups);
        let boxes_rev_a = format!("{:016x}", live_fnv_update(LIVE_FNV_OFFSET, b"a"));
        let boxes_rev_b = format!("{:016x}", live_fnv_update(LIVE_FNV_OFFSET, b"b"));
        let catalog_path = live_split_catalog_path(&live);
        let status_path = live_split_status_path(&live);
        let old_catalog = split_catalog_body(&boxes_a, &rev_a, &boxes_rev_a);
        let old_status = split_status_body(&groups, &rev_a, &boxes_rev_a, &searches_a);
        let new_catalog = split_catalog_body(&boxes_b, &rev_b, &boxes_rev_b);
        let new_status = split_status_body(&groups, &rev_b, &boxes_rev_b, &searches_b);
        assert_eq!(old_catalog.len(), new_catalog.len());
        assert_eq!(old_status.len(), new_status.len());
        fs::write(&catalog_path, old_catalog.as_bytes()).unwrap();
        fs::write(&status_path, old_status.as_bytes()).unwrap();
        let old_catalog_mtime = fs::metadata(&catalog_path).unwrap().modified().unwrap();
        let old_status_mtime = fs::metadata(&status_path).unwrap().modified().unwrap();

        let replace_with_same_stamp = |path: &Path, bytes: &[u8], modified: SystemTime| {
            let temporary = path.with_extension("next");
            fs::write(&temporary, bytes).unwrap();
            let file = OpenOptions::new().write(true).open(&temporary).unwrap();
            file.set_times(fs::FileTimes::new().set_modified(modified))
                .unwrap();
            drop(file);
            fs::rename(&temporary, path).unwrap();
        };
        replace_with_same_stamp(&catalog_path, new_catalog.as_bytes(), old_catalog_mtime);
        replace_with_same_stamp(&status_path, new_status.as_bytes(), old_status_mtime);

        let updated = status_json(&config, &format!("catalog_revision={rev_a}"));
        assert_eq!(updated["catalog_revision"], rev_b);
        assert_eq!(updated["catalog_unchanged"], false);
        assert_eq!(updated["knowledge"]["boxes"][0]["id"], "box-b");
        assert_eq!(updated["knowledge"]["searches"][0]["target"], "bbbb");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn live_cache_keeps_static_catalog_on_touch_and_separates_dynamic_status() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("r2o-live-split-{}-{nonce}", std::process::id()));
        fs::create_dir_all(root.join("state")).unwrap();
        let live = root.join("live4.json");
        let boxes = json!([{"id": "stable"}]);
        let groups = json!([]);
        let revision = write_consistent_split(&live, &boxes, &json!([{"target": "one"}]));
        let boxes_revision = format!(
            "{:016x}",
            live_fnv_update(LIVE_FNV_OFFSET, &serde_json::to_vec(&boxes).unwrap())
        );

        let first = super::load_live_snapshot(&live).unwrap();
        let super::BoxesFragment::Raw(first_raw) = &first.boxes else {
            panic!("ожидался RawValue каталога");
        };
        let first_raw = Arc::clone(first_raw);

        // Touch статического каталога меняет метаданные, но не содержимое.
        let catalog_path = super::live_split_catalog_path(&live);
        let file = OpenOptions::new().write(true).open(&catalog_path).unwrap();
        file.set_times(
            fs::FileTimes::new().set_modified(SystemTime::now() + Duration::from_secs(10)),
        )
        .unwrap();
        drop(file);
        let after_touch = super::load_live_snapshot(&live).unwrap();
        let super::BoxesFragment::Raw(touched_raw) = &after_touch.boxes else {
            panic!("ожидался RawValue каталога");
        };
        assert!(
            Arc::ptr_eq(&first_raw, touched_raw),
            "touch неизменённого каталога не должен вызывать повторный разбор"
        );

        // Меняется только динамический статус: каталог остаётся тем же.
        fs::write(
            super::live_split_status_path(&live),
            split_status_body(
                &groups,
                &revision,
                &boxes_revision,
                &json!([{"target": "two"}]),
            ),
        )
        .unwrap();
        let after_status = super::load_live_snapshot(&live).unwrap();
        let super::BoxesFragment::Raw(status_raw) = &after_status.boxes else {
            panic!("ожидался RawValue каталога");
        };
        assert!(Arc::ptr_eq(&first_raw, status_raw));
        assert_eq!(after_status.dynamic["searches"][0]["target"], "two");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn live_touch_refreshes_snapshot_modified_without_reparsing() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("r2o-live-touch-{}-{nonce}", std::process::id()));
        fs::create_dir_all(root.join("state")).unwrap();
        let live = root.join("live4.json");
        let boxes = json!([{"id": "stable"}]);
        let revision = write_consistent_split(&live, &boxes, &json!([{"target": "one"}]));
        let catalog_path = super::live_split_catalog_path(&live);
        let status_path = super::live_split_status_path(&live);
        let old = SystemTime::now() - Duration::from_secs(20);
        for path in [&catalog_path, &status_path] {
            let file = OpenOptions::new().write(true).open(path).unwrap();
            file.set_times(fs::FileTimes::new().set_modified(old))
                .unwrap();
        }

        let first = super::load_live_snapshot(&live).unwrap();
        let old_mtime = fs::metadata(&status_path).unwrap().modified().unwrap();
        assert_eq!(first.modified, Some(old_mtime));
        assert_eq!(first.revision.as_deref(), Some(revision.as_str()));
        let first_dynamic = Arc::clone(&first.dynamic);
        let super::BoxesFragment::Raw(first_raw) = &first.boxes else {
            panic!("ожидался RawValue каталога");
        };
        let first_raw = Arc::clone(first_raw);

        let file = OpenOptions::new().write(true).open(&status_path).unwrap();
        file.set_times(fs::FileTimes::new().set_modified(SystemTime::now()))
            .unwrap();
        drop(file);

        let after = super::load_live_snapshot(&live).unwrap();
        let new_mtime = fs::metadata(&status_path).unwrap().modified().unwrap();
        assert!(new_mtime > old_mtime);
        assert_eq!(after.modified, Some(new_mtime));
        assert!(
            Arc::ptr_eq(&first_dynamic, &after.dynamic),
            "touch без изменения содержимого не должен заново разбирать статус"
        );
        let super::BoxesFragment::Raw(after_raw) = &after.boxes else {
            panic!("ожидался RawValue каталога");
        };
        assert!(Arc::ptr_eq(&first_raw, after_raw));
        assert_eq!(after.dynamic["searches"][0]["target"], "one");

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let engine = Some((std::process::id(), 0));
        assert!(!super::extra_is_fresh(
            super::live_mtime(first.modified),
            now,
            engine
        ));
        assert!(super::extra_is_fresh(
            super::live_mtime(after.modified),
            now,
            engine
        ));
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn live_status_stays_linked_after_16s_when_unchanged_file_is_touched() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("r2o-live-linked-{}-{nonce}", std::process::id()));
        fs::create_dir_all(root.join("state")).unwrap();
        let live = root.join("live4.json");
        let mut config = panel_config(&root, live.clone());
        config.engine_pid_path = root.join("engine.pid");
        config.controller_pid_path = root.join("controller.pid");
        let pid = std::process::id();
        for path in [&config.engine_pid_path, &config.controller_pid_path] {
            fs::write(path, format!("{pid}\n")).unwrap();
            let file = OpenOptions::new().write(true).open(path).unwrap();
            file.set_times(
                fs::FileTimes::new().set_modified(SystemTime::now() - Duration::from_secs(60)),
            )
            .unwrap();
        }
        let boxes = json!([{"id": "stable"}]);
        let revision = write_consistent_split(&live, &boxes, &json!([]));
        let status_path = super::live_split_status_path(&live);
        let file = OpenOptions::new().write(true).open(&status_path).unwrap();
        file.set_times(
            fs::FileTimes::new().set_modified(SystemTime::now() - Duration::from_secs(20)),
        )
        .unwrap();
        drop(file);

        let stale = status_json(&config, "");
        assert_eq!(stale["knowledge"]["linked"], false);
        assert_eq!(stale["catalog_revision"], revision);

        let file = OpenOptions::new().write(true).open(&status_path).unwrap();
        file.set_times(fs::FileTimes::new().set_modified(SystemTime::now()))
            .unwrap();
        drop(file);
        let linked = status_json(&config, &format!("catalog_revision={revision}"));
        assert_eq!(linked["knowledge"]["linked"], true);
        assert_eq!(linked["catalog_unchanged"], true);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn live_snapshot_over_old_one_megabyte_limit_keeps_boxes() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("r2o-live-large-{}-{nonce}", std::process::id()));
        fs::create_dir_all(root.join("state")).unwrap();
        let live = root.join("live4.json");
        let large_target = "x".repeat(1100 * 1024);
        let boxes = json!([{"id": "large", "bindings": [{"target": large_target}]}]);
        let revision = write_consistent_split(&live, &boxes, &json!([]));

        let snapshot = super::load_live_snapshot(&live).unwrap();
        assert_eq!(snapshot.revision.as_deref(), Some(revision.as_str()));
        assert!(snapshot.include_boxes);
        let super::BoxesFragment::Raw(raw) = &snapshot.boxes else {
            panic!("ожидался RawValue каталога");
        };
        let boxes: Value = serde_json::from_str(raw.get()).unwrap();
        assert_eq!(
            boxes[0]["bindings"][0]["target"].as_str().map(str::len),
            Some(large_target.len())
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn legacy_live_snapshot_over_old_one_megabyte_limit_keeps_boxes() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "r2o-live-legacy-large-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(root.join("state")).unwrap();
        let live = root.join("live4.json");
        let large_target = "y".repeat(1100 * 1024);
        let legacy = json!({
            "linked": true,
            "catalog_at": "catalog.json",
            "boxes": [{"id": "legacy-large", "bindings": [{"target": large_target}]}],
            "groups": [],
            "targets": 1
        });
        fs::write(&live, legacy.to_string()).unwrap();

        let snapshot = super::load_live_snapshot(&live).unwrap();
        assert!(snapshot.include_boxes);
        assert_eq!(boxes_id(&snapshot), "legacy-large");
        let super::BoxesFragment::Owned(boxes) = &snapshot.boxes else {
            panic!("ожидался разобранный legacy-каталог");
        };
        assert_eq!(
            boxes[0]["bindings"][0]["target"].as_str().map(str::len),
            Some(large_target.len())
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn live_snapshot_api_keeps_link_fresh_and_catalog_with_large_boxes() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("r2o-live-large-api-{}-{nonce}", std::process::id()));
        fs::create_dir_all(root.join("state")).unwrap();
        let live = root.join("live4.json");
        let mut config = panel_config(&root, live.clone());
        config.engine_pid_path = root.join("engine.pid");
        config.controller_pid_path = root.join("controller.pid");
        let pid = std::process::id();
        for path in [&config.engine_pid_path, &config.controller_pid_path] {
            fs::write(path, format!("{pid}\n")).unwrap();
        }
        let large_target = "z".repeat(1100 * 1024);
        let boxes = json!([{"id": "large", "bindings": [{"target": large_target}]}]);
        let revision = write_consistent_split(&live, &boxes, &json!([]));

        let status = status_json(&config, "");
        assert_eq!(status["snapshot"]["live_fresh"], true);
        assert_eq!(status["snapshot"]["catalog_available"], true);
        assert_eq!(status["knowledge"]["linked"], true);
        assert_eq!(status["catalog_revision"], revision);
        assert_eq!(
            status["knowledge"]["boxes"][0]["bindings"][0]["target"]
                .as_str()
                .map(str::len),
            Some(large_target.len())
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn live_snapshot_api_stays_linked_with_status_only_fallback() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "r2o-live-status-api-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(root.join("state")).unwrap();
        let live = root.join("live4.json");
        let mut config = panel_config(&root, live.clone());
        config.engine_pid_path = root.join("engine.pid");
        config.controller_pid_path = root.join("controller.pid");
        let pid = std::process::id();
        for path in [&config.engine_pid_path, &config.controller_pid_path] {
            fs::write(path, format!("{pid}\n")).unwrap();
        }
        fs::write(
            live_split_status_path(&live),
            split_status_body(
                &json!([]),
                "0123456789abcdef",
                "fedcba9876543210",
                &json!([]),
            ),
        )
        .unwrap();

        let status = status_json(&config, "");
        assert_eq!(status["snapshot"]["live_fresh"], true);
        assert_eq!(status["snapshot"]["catalog_available"], false);
        assert_eq!(status["knowledge"]["linked"], true);
        assert_eq!(status["knowledge"]["confirms"], 3);
        assert!(status.get("catalog_revision").is_none());
        assert!(status["knowledge"].get("boxes").is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn live_status_only_fallback_keeps_live_overview_without_catalog() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "r2o-live-status-only-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(root.join("state")).unwrap();
        let live = root.join("live4.json");
        let revision = "0123456789abcdef";
        let boxes_revision = "fedcba9876543210";
        let status_path = super::live_split_status_path(&live);
        fs::write(
            &status_path,
            split_status_body(&json!([]), revision, boxes_revision, &json!([])),
        )
        .unwrap();

        let snapshot = super::load_live_snapshot(&live).unwrap();
        assert_eq!(snapshot.dynamic["linked"], true);
        assert_eq!(snapshot.dynamic["confirms"], 3);
        assert!(!snapshot.include_boxes);
        assert!(matches!(snapshot.boxes, super::BoxesFragment::Null));
        let first_modified = snapshot.modified;

        let file = OpenOptions::new().write(true).open(&status_path).unwrap();
        file.set_times(
            fs::FileTimes::new().set_modified(SystemTime::now() + Duration::from_secs(1)),
        )
        .unwrap();
        drop(file);
        let touched = super::load_live_snapshot(&live).unwrap();
        assert_eq!(touched.dynamic["linked"], true);
        assert_ne!(touched.modified, first_modified);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn live_snapshot_switches_to_fresh_status_when_catalog_becomes_unreadable() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "r2o-live-recover-status-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(root.join("state")).unwrap();
        let live = root.join("live4.json");
        let boxes1 = json!([{"id": "box-1"}]);
        let revision1 = write_consistent_split(&live, &boxes1, &json!([]));
        let initial = super::load_live_snapshot(&live).unwrap();
        assert_eq!(initial.revision.as_deref(), Some(revision1.as_str()));
        assert!(initial.include_boxes);

        let boxes2 = json!([{"id": "box-2"}]);
        let revision2 = split_revision_for(&boxes2, &json!([]));
        let boxes_revision2 = format!(
            "{:016x}",
            live_fnv_update(LIVE_FNV_OFFSET, &serde_json::to_vec(&boxes2).unwrap())
        );
        fs::write(live_split_catalog_path(&live), b"{broken").unwrap();
        fs::write(
            live_split_status_path(&live),
            split_status_body(&json!([]), &revision2, &boxes_revision2, &json!([])),
        )
        .unwrap();
        let degraded = super::load_live_snapshot(&live).unwrap();
        assert_eq!(degraded.dynamic["linked"], true);
        assert_eq!(degraded.dynamic["confirms"], 3);
        assert!(!degraded.include_boxes);
        assert!(degraded.revision.is_none());

        let revision_restored = write_consistent_split(&live, &boxes2, &json!([]));
        assert_eq!(revision_restored, revision2);
        let restored = super::load_live_snapshot(&live).unwrap();
        assert_eq!(boxes_id(&restored), "box-2");
        assert_eq!(restored.revision.as_deref(), Some(revision2.as_str()));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn split_live_cache_skips_legacy_parse_for_100_status_updates() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("r2o-live-100-{}-{nonce}", std::process::id()));
        fs::create_dir_all(root.join("state")).unwrap();
        let live = root.join("live4.json");
        let boxes = json!([{"id": "stable", "bindings": [{"target": "example.com"}]}]);
        let groups = json!([]);
        let revision = write_consistent_split(&live, &boxes, &json!([{"target": "search-000"}]));
        let boxes_revision = format!(
            "{:016x}",
            live_fnv_update(LIVE_FNV_OFFSET, &serde_json::to_vec(&boxes).unwrap())
        );
        let legacy_header = format!(
            r#"{{"linked":true,"boxes":{},"groups":{},"searches":"#,
            serde_json::to_string(&boxes).unwrap(),
            serde_json::to_string(&groups).unwrap()
        );
        super::LEGACY_PARSE_CALLS.with(|calls| calls.set(0));

        let mut first_raw = None;
        let mut stable_weight = None;
        for index in 0..100_u32 {
            let searches = json!([{"target": format!("search-{index:03}")}]);
            fs::write(
                super::live_split_status_path(&live),
                split_status_body(&groups, &revision, &boxes_revision, &searches),
            )
            .unwrap();
            let legacy = format!("{legacy_header}{}}}", searches);
            fs::write(&live, legacy).unwrap();
            let file = OpenOptions::new().write(true).open(&live).unwrap();
            file.set_times(fs::FileTimes::new().set_modified(SystemTime::now()))
                .unwrap();
            drop(file);

            let snapshot = super::load_live_snapshot(&live).unwrap();
            assert_eq!(snapshot.revision.as_deref(), Some(revision.as_str()));
            assert_eq!(
                snapshot.dynamic["searches"][0]["target"],
                format!("search-{index:03}")
            );
            let super::BoxesFragment::Raw(raw) = &snapshot.boxes else {
                panic!("ожидался RawValue каталога");
            };
            match &first_raw {
                Some(first) => assert!(Arc::ptr_eq(first, raw)),
                None => first_raw = Some(Arc::clone(raw)),
            }
            let cache = super::live_cache().lock().unwrap();
            let entry = cache.paths.get(&live).unwrap();
            let expected_hint = u64::from_str_radix(&revision, 16).unwrap();
            assert!(
                matches!(
                    &entry.legacy,
                    super::LegacyCache::Unparsed(Some(hint)) if *hint == expected_hint
                ),
                "legacy должен оставаться неразобранным при совпадающей ревизии"
            );
            match stable_weight {
                Some(weight) => assert_eq!(entry.weight, weight),
                None => stable_weight = Some(entry.weight),
            }
            assert!(entry.weight <= super::LIVE_CACHE_MAX_WEIGHT);
        }
        super::LEGACY_PARSE_CALLS.with(|calls| assert_eq!(calls.get(), 0));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn split_live_cache_parses_legacy_only_as_fallback_and_accounts_weight() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("r2o-live-lazy-{}-{nonce}", std::process::id()));
        fs::create_dir_all(root.join("state")).unwrap();
        let live = root.join("live4.json");
        let boxes1 = json!([{"id": "split-box-1"}]);
        let boxes2 = json!([{"id": "split-box-2"}]);
        let boxes3 = json!([{"id": "partial-box-3"}]);
        let legacy_boxes = json!([{"id": "legacy-box"}]);
        let groups = json!([]);
        let old = SystemTime::now() - Duration::from_secs(60);
        let legacy_raw = format!(
            r#"{{"linked":true,"boxes":{},"groups":{},"targets":1}}"#,
            serde_json::to_string(&legacy_boxes).unwrap(),
            serde_json::to_string(&groups).unwrap()
        );
        fs::write(&live, &legacy_raw).unwrap();
        let file = OpenOptions::new().write(true).open(&live).unwrap();
        file.set_times(fs::FileTimes::new().set_modified(old))
            .unwrap();
        drop(file);

        let rev1 = write_consistent_split(&live, &boxes1, &json!([]));
        super::LEGACY_PARSE_CALLS.with(|calls| calls.set(0));
        let first = super::load_live_snapshot(&live).unwrap();
        assert_eq!(first.revision.as_deref(), Some(rev1.as_str()));
        assert_eq!(boxes_id(&first), "split-box-1");
        super::LEGACY_PARSE_CALLS.with(|calls| assert_eq!(calls.get(), 0));
        {
            let cache = super::live_cache().lock().unwrap();
            let entry = cache.paths.get(&live).unwrap();
            assert!(matches!(entry.legacy, super::LegacyCache::Unparsed(_)));
        }

        // Без split-файлов legacy разбирается лениво и остаётся fallback-снимком.
        let catalog_path = super::live_split_catalog_path(&live);
        let status_path = super::live_split_status_path(&live);
        fs::remove_file(&catalog_path).unwrap();
        fs::remove_file(&status_path).unwrap();
        let fallback = super::load_live_snapshot(&live).unwrap();
        assert_eq!(boxes_id(&fallback), "legacy-box");
        assert_eq!(
            fallback.revision.as_deref(),
            super::catalog_revision(legacy_raw.as_bytes()).as_deref()
        );
        super::LEGACY_PARSE_CALLS.with(|calls| assert_eq!(calls.get(), 1));
        let fallback_weight = {
            let cache = super::live_cache().lock().unwrap();
            let entry = cache.paths.get(&live).unwrap();
            assert!(matches!(entry.legacy, super::LegacyCache::Parsed(_)));
            assert!(entry.last_good.is_some());
            assert!(!Arc::ptr_eq(
                entry.snapshot.as_ref().unwrap(),
                entry.last_good.as_ref().unwrap()
            ));
            entry.weight
        };

        // Восстановленный согласованный split снова главнее и освобождает разобранный legacy.
        let boxes_rev2 = format!(
            "{:016x}",
            live_fnv_update(LIVE_FNV_OFFSET, &serde_json::to_vec(&boxes2).unwrap())
        );
        let rev2 = split_revision_for(&boxes2, &groups);
        fs::write(
            &catalog_path,
            split_catalog_body(&boxes2, &rev2, &boxes_rev2),
        )
        .unwrap();
        fs::write(
            &status_path,
            split_status_body(&groups, &rev2, &boxes_rev2, &json!([])),
        )
        .unwrap();
        let recovered = super::load_live_snapshot(&live).unwrap();
        assert_eq!(boxes_id(&recovered), "split-box-2");
        super::LEGACY_PARSE_CALLS.with(|calls| assert_eq!(calls.get(), 1));
        let recovered_weight = {
            let cache = super::live_cache().lock().unwrap();
            let entry = cache.paths.get(&live).unwrap();
            assert!(matches!(entry.legacy, super::LegacyCache::Unparsed(_)));
            entry.weight
        };
        assert!(recovered_weight < fallback_weight);

        // Частичное обновление оставляет неразобранные split-компоненты в весе кэша.
        let boxes_rev3 = format!(
            "{:016x}",
            live_fnv_update(LIVE_FNV_OFFSET, &serde_json::to_vec(&boxes3).unwrap())
        );
        let rev3 = split_revision_for(&boxes3, &groups);
        fs::write(
            &catalog_path,
            split_catalog_body(&boxes3, &rev3, &boxes_rev3),
        )
        .unwrap();
        let partial = super::load_live_snapshot(&live).unwrap();
        assert_eq!(boxes_id(&partial), "legacy-box");
        super::LEGACY_PARSE_CALLS.with(|calls| assert_eq!(calls.get(), 2));
        {
            let cache = super::live_cache().lock().unwrap();
            let entry = cache.paths.get(&live).unwrap();
            let snapshot = entry.snapshot.as_ref().unwrap();
            let last_good = entry.last_good.as_ref().unwrap();
            assert_ne!(boxes_id(snapshot), boxes_id(last_good));
            assert!(boxes_id(snapshot) == "legacy-box");
            assert!(boxes_id(last_good) == "split-box-2");
            assert!(entry.catalog.is_some());
            assert!(entry.status.is_some());
            let catalog_weight = entry
                .catalog
                .as_ref()
                .unwrap()
                .boxes
                .get()
                .len()
                .saturating_add(256);
            let status_weight = entry
                .status
                .as_ref()
                .unwrap()
                .groups_raw
                .len()
                .saturating_add(entry.status_stamp.byte_len.saturating_mul(2))
                .saturating_add(256);
            let expected = snapshot
                .weight
                .saturating_add(last_good.weight)
                .saturating_add(catalog_weight)
                .saturating_add(status_weight);
            assert_eq!(entry.weight, expected);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn live_prefers_consistent_split_when_revisions_match_even_if_legacy_newer() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("r2o-live-pref-{}-{nonce}", std::process::id()));
        fs::create_dir_all(root.join("state")).unwrap();
        let live = root.join("live4.json");
        let boxes = json!([{"id": "split"}]);
        let groups = json!([]);
        let revision = write_consistent_split(&live, &boxes, &json!([]));
        let legacy = format!(
            r#"{{"linked":true,"boxes":{},"groups":{},"targets":1,"searches":[]}}"#,
            serde_json::to_string(&boxes).unwrap(),
            serde_json::to_string(&groups).unwrap()
        );
        fs::write(&live, &legacy).unwrap();
        assert_eq!(
            super::catalog_revision(legacy.as_bytes()).as_deref(),
            Some(revision.as_str())
        );
        let file = OpenOptions::new().write(true).open(&live).unwrap();
        file.set_times(
            fs::FileTimes::new().set_modified(SystemTime::now() + Duration::from_secs(10)),
        )
        .unwrap();
        drop(file);

        let snapshot = super::load_live_snapshot(&live).unwrap();
        assert!(
            matches!(snapshot.boxes, super::BoxesFragment::Raw(_)),
            "при совпадающих ревизиях должен выбираться согласованный split-снимок"
        );
        assert_eq!(snapshot.revision.as_deref(), Some(revision.as_str()));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn live_cache_weight_does_not_count_shared_snapshot_twice() {
        let snapshot = Arc::new(LiveSnapshot {
            dynamic: Arc::new(json!({})),
            boxes: BoxesFragment::Null,
            include_boxes: false,
            revision: Some("shared".into()),
            modified: None,
            weight: 1024,
        });
        assert_eq!(
            super::live_snapshot_weight(Some(&snapshot), Some(&snapshot)),
            1024
        );
        assert_eq!(super::live_snapshot_weight(Some(&snapshot), None), 1024);
        let other = Arc::new(LiveSnapshot {
            dynamic: Arc::new(json!({})),
            boxes: BoxesFragment::Null,
            include_boxes: false,
            revision: None,
            modified: None,
            weight: 2048,
        });
        assert_eq!(
            super::live_snapshot_weight(Some(&snapshot), Some(&other)),
            3072
        );

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("r2o-live-weight-{}-{nonce}", std::process::id()));
        fs::create_dir_all(root.join("state")).unwrap();
        let live = root.join("live4.json");
        write_consistent_split(&live, &json!([]), &json!([]));
        let loaded = super::load_live_snapshot(&live).unwrap();
        {
            let cache = super::live_cache().lock().unwrap();
            let entry = cache.paths.get(&live).unwrap();
            assert_eq!(entry.weight, loaded.weight);
            assert!(
                entry
                    .last_good
                    .as_ref()
                    .is_some_and(|last_good| Arc::ptr_eq(last_good, &loaded)),
                "согласованный split хранит одно поколение в snapshot и last_good"
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn split_catalog_keeps_raw_boxes_and_cache_is_bounded() {
        let raw_boxes = r#"{ "id": "raw", "nested": [1, 2] }"#;
        let raw = format!(
            r#"{{"schema":1,"revision":"rev","boxes_revision":"boxes","catalog_at":"catalog.json","boxes":[{raw_boxes}],"targets":1}}"#
        );
        let catalog = parse_split_catalog(raw.as_bytes()).unwrap();
        assert_eq!(catalog.boxes.get(), format!("[{raw_boxes}]"));
        assert_eq!(catalog.targets, 1);
        assert!(parse_split_catalog(br#"{"schema":1,"boxes":[broken]"#).is_none());
        assert!(
            parse_split_catalog(
                br#"{"schema":1,"revision":"rev","boxes_revision":"boxes","targets":1,"boxes":[1,]}"#
            )
            .is_none(),
            "некорректный JSON внутри boxes должен отклоняться serde_json"
        );

        let boxes = Arc::from(RawValue::from_string("[]".into()).unwrap());
        let snapshot = Arc::new(LiveSnapshot {
            dynamic: Arc::new(json!({})),
            boxes: BoxesFragment::Raw(boxes),
            include_boxes: true,
            revision: Some("rev".into()),
            modified: None,
            weight: 1024,
        });
        let mut cache = LiveCache::default();
        for index in 0..(LIVE_CACHE_MAX_ENTRIES + 2) {
            cache.insert_path(
                PathBuf::from(format!("raw-{index}.json")),
                CachedLivePath {
                    snapshot: Some(Arc::clone(&snapshot)),
                    weight: 1024,
                    tick: index as u64 + 1,
                    ..CachedLivePath::default()
                },
            );
        }
        assert_eq!(cache.paths.len(), LIVE_CACHE_MAX_ENTRIES);
        assert!(cache.weight <= LIVE_CACHE_MAX_WEIGHT);
        assert!(!cache.paths.contains_key(Path::new("raw-0.json")));

        let mut weighted = LiveCache::default();
        for index in 0..10 {
            weighted.insert_path(
                PathBuf::from(format!("big-{index}.json")),
                CachedLivePath {
                    snapshot: Some(Arc::clone(&snapshot)),
                    weight: 1024 * 1024,
                    tick: index as u64 + 1,
                    ..CachedLivePath::default()
                },
            );
        }
        assert!(weighted.paths.len() <= LIVE_CACHE_MAX_WEIGHT / (1024 * 1024));
        assert!(weighted.weight <= LIVE_CACHE_MAX_WEIGHT);

        // Два семейных снимка с каталогом максимального читаемого размера
        // должны одновременно помещаться в кэш, иначе каждый запрос заново
        // разбирает оба каталога и вытесняет соседний.
        let mut dual = LiveCache::default();
        let family_weight = LIVE_CATALOG_MAX * 2 + 2048;
        for (index, name) in ["live4.json", "live6.json"].into_iter().enumerate() {
            dual.insert_path(
                PathBuf::from(name),
                CachedLivePath {
                    snapshot: Some(Arc::clone(&snapshot)),
                    weight: family_weight,
                    tick: index as u64 + 1,
                    ..CachedLivePath::default()
                },
            );
        }
        assert_eq!(dual.paths.len(), 2);
        assert!(dual.weight <= LIVE_CACHE_MAX_WEIGHT);
    }
}

fn telegram_diagnostics_snapshot(config: &Config) -> Value {
    let progress = config
        .live_path
        .with_file_name("telegram-diagnostics-progress.json");
    let saved = config.state_dir.join("telegram-diagnostics.json");
    let mut report = if config.telegram_check_running.load(Ordering::Acquire) {
        read_telegram_diagnostics(&progress).unwrap_or_else(|| json!({"state":"running"}))
    } else {
        let mut report =
            read_telegram_diagnostics(&saved).unwrap_or_else(|| json!({"state":"never"}));
        if report["running"] == true {
            report["running"] = json!(false);
            report["interrupted"] = json!(true);
        }
        report
    };
    for (key, file) in [
        ("ipv4", "telegram-firewall.ipv4"),
        ("ipv6", "telegram-firewall.ipv6"),
    ] {
        let path = config.live_path.with_file_name(file);
        if let Ok(raw) = read_regular_file(&path, 4096) {
            let line = String::from_utf8_lossy(&raw);
            let (state, message) = line.trim_end().split_once(' ').unwrap_or(("", ""));
            if matches!(state, "active" | "unavailable") {
                report["firewall"][key] = json!({"state": state, "message": message});
            }
        }
    }
    report
}

fn read_telegram_diagnostics(path: &Path) -> Option<Value> {
    let report = read_json_object(path, TELEGRAM_DIAGNOSTICS_MAX)?;
    valid_telegram_diagnostics(&report).then_some(report)
}

fn valid_telegram_diagnostics(report: &Value) -> bool {
    match report.get("state").and_then(Value::as_str) {
        Some("error") => report.get("message").and_then(Value::as_str).is_some(),
        Some("healthy" | "partial" | "unavailable" | "unverified") => {
            report.get("checked_at").and_then(Value::as_u64).is_some()
                && report
                    .get("data_centers")
                    .and_then(Value::as_array)
                    .is_some_and(|centers| {
                        centers.len() == 5
                            && centers.iter().enumerate().all(|(index, center)| {
                                center.get("dc").and_then(Value::as_u64) == Some(index as u64 + 1)
                                    && center.get("state").and_then(Value::as_str).is_some_and(
                                        |state| {
                                            matches!(
                                                state,
                                                "healthy"
                                                    | "partial"
                                                    | "blocked"
                                                    | "unavailable"
                                                    | "unverified"
                                            )
                                        },
                                    )
                                    && center.get("routes").and_then(Value::as_array).is_some()
                            })
                    })
        }
        _ => false,
    }
}

fn valid_telegram_stats(stats: &Value) -> bool {
    let Some(object) = stats.as_object() else {
        return false;
    };
    let required_numbers = [
        "active_connections",
        "max_connections",
        "accepted_connections",
        "process_started_at",
    ];
    if required_numbers
        .iter()
        .any(|key| object.get(*key).and_then(Value::as_u64).is_none())
        || !object.get("active_sessions").is_some_and(Value::is_array)
        || !object
            .get("route_sessions_truncated")
            .is_some_and(Value::is_boolean)
    {
        return false;
    }

    let is_rust_snapshot =
        object.contains_key("mtproto_success") || object.contains_key("wss_established");
    if is_rust_snapshot {
        let required_rust_numbers = [
            "wss_established",
            "mtproto_success",
            "mtproto_failure",
            "last_mtproto_response_at",
        ];
        let required_objects = [
            "dc_map",
            "cf_domain_pool",
            "workers",
            "sessions_by_dc_transport",
            "failures",
            "ttfb",
        ];
        return object.get("listener_ready").is_some_and(Value::is_boolean)
            && required_rust_numbers
                .iter()
                .all(|key| object.get(*key).and_then(Value::as_u64).is_some())
            && required_objects
                .iter()
                .all(|key| object.get(*key).is_some_and(Value::is_object));
    }

    let required_legacy_numbers = [
        "connections_started",
        "bytes_from_clients",
        "bytes_from_upstreams",
        "wss_attempts",
        "wss_failures",
        "wss_responses",
        "cf_wss_responses",
    ];
    let optional_legacy_numbers = [
        "last_success_dc",
        "last_success_route",
        "last_success_latency_ms",
        "last_success_age_ms",
        "last_failure_dc",
        "last_failure_route",
        "last_failure_stage",
        "last_failure_age_ms",
    ];
    required_legacy_numbers
        .iter()
        .all(|key| object.get(*key).and_then(Value::as_u64).is_some())
        && !optional_legacy_numbers.iter().any(|key| {
            object
                .get(*key)
                .is_some_and(|value| value.as_u64().is_none())
        })
}

pub fn parse_config(
    path: &Path,
    config: &mut Config,
    cli_overrides: &[&str],
) -> std::io::Result<()> {
    let raw = match read_regular_file(path, BODY_MAX) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            config.config_exists = false;
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    config.config_exists = true;
    let known = [
        "SCHEMA",
        "MODE",
        "PANEL_LISTEN",
        "STATE_DIR",
        "QUEUE_NUM",
        "QUEUE_NUM6",
        "R2O_FLOW_CAPACITY",
        "R2O_MEASUREMENT_LIMIT",
        "IPV6_ENABLED",
        "CONTROL_SOCKET",
        "DECOY_SNI",
        "MARK",
        "PROBE_MARK",
        "MEASURE_MARK",
        "ONLY_MARK",
        "R2O_RCI_TOKEN_FILE",
        "KEENETIC_POLICY_MODE",
        "KEENETIC_POLICY",
        "FLOWS",
        "STATS_SEC",
        "HEAL_EVERY",
        "LOGMAX",
        "LOGKEEP",
        "LOG_EVERY",
        "FW_BACKEND",
        "R2O_RUNTIME_DIR",
        "R2O_RUNTIME_DIR",
        "PORTS",
        "CONNBYTES",
        "VOICE_PORTS",
        "VOICE_CONNBYTES",
        "HTTP_KEEPALIVE_PORTS",
        "DNS_PORTS",
        "DNS_DISCOVERY_ENDPOINTS",
        "AUTOUPDATE",
        "R2O_GATE",
        "R2O_GATE",
        "TG_ENABLED",
        "TG_MTPROTO_ENABLED",
        "TG_MTPROTO_PORT",
        "TG_MTPROTO_IP",
        "TG_MODE",
        "TG_DC_MAP_PATH",
        "TG_RELAY_URL",
        "TG_RELAY_SECRET",
        "TG_IDENTITY",
        "TG_CA_BUNDLE",
        "TG_STATUS",
        "TG_STATS_SOCKET",
        "TG_PORT",
        "TG_ENROLL_PORT",
        "TG_DIAGNOSTIC_DIRECT_TCP",
        "TG_CF_WORKER_DOMAIN",
        "TG_CF_DOMAIN",
        "TG_CF_PROXY_MODE",
        "TG_CF_WORKER_CHUNK_BYTES",
        "TG_CF_TLS_SPLIT",
        "TG_DEFAULT_DOMAINS",
        "R2O_PPE_DEOFFLOAD",
        "R2O_EARLY_TCP_PREFLIGHT",
        "R2O_ASN_DB",
        "R2O_EXCLUDE_RU",
        "R2O_IPV4_PREFERENCE",
        "R2O_SOFTWARE_PATH_ENDPOINTS",
        "R2O_PPE_DEOFFLOAD",
    ];
    let ignored = [
        "R2O_ASN_DB",
        "R2O_RCI_TOKEN_FILE",
        "KEENETIC_POLICY_MODE",
        "KEENETIC_POLICY",
        "CONTROL_SOCKET",
        "DECOY_SNI",
        "FLOWS",
        "STATS_SEC",
        "HEAL_EVERY",
        "R2O_RUNTIME_DIR",
        "R2O_RUNTIME_DIR",
        "DNS_DISCOVERY_ENDPOINTS",
        "AUTOUPDATE",
        "R2O_GATE",
        "R2O_GATE",
        "TG_ENABLED",
        "TG_MTPROTO_ENABLED",
        "TG_MTPROTO_PORT",
        "TG_MTPROTO_IP",
        "TG_MODE",
        "TG_DC_MAP_PATH",
        "TG_RELAY_URL",
        "TG_RELAY_SECRET",
        "TG_IDENTITY",
        "TG_CA_BUNDLE",
        "TG_STATUS",
        "TG_STATS_SOCKET",
        "TG_ENROLL_PORT",
        "TG_DIAGNOSTIC_DIRECT_TCP",
        "TG_CF_WORKER_DOMAIN",
        "TG_CF_DOMAIN",
        "TG_CF_PROXY_MODE",
        "TG_CF_WORKER_CHUNK_BYTES",
        "TG_CF_TLS_SPLIT",
        "TG_DEFAULT_DOMAINS",
        "R2O_EARLY_TCP_PREFLIGHT",
        "R2O_EXCLUDE_RU",
        "R2O_SOFTWARE_PATH_ENDPOINTS",
        "R2O_PPE_DEOFFLOAD",
    ];
    let sanitized;
    let bytes = if std::str::from_utf8(&raw).is_ok() {
        raw.as_slice()
    } else {
        sanitized = sanitize_config_bytes(&raw, &known, &ignored)?;
        sanitized.as_slice()
    };
    let text = std::str::from_utf8(bytes)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    for line in text.lines() {
        if line.len() >= 2047 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "configuration line exceeds 2046 bytes",
            ));
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, raw_value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if !known.contains(&key) {
            if config.unknown_keys.len() < 64
                && key.len() < 128
                && !config.unknown_keys.iter().any(|k| k == key)
            {
                config.unknown_keys.push(key.into());
            }
            continue;
        }
        if ignored.contains(&key) {
            continue;
        }
        let value = strip_shell_value(raw_value.trim()).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid config value for {key}"),
            )
        })?;
        match key {
            "SCHEMA" => {
                if value.is_empty()
                    || !value.bytes().all(|byte| byte.is_ascii_digit())
                    || value.parse::<u8>().map_or(true, |schema| schema > 1)
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid SCHEMA",
                    ));
                }
            }
            "MODE" => {
                if !matches!(value, "off" | "observe" | "apply") {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid MODE",
                    ));
                }
                if !cli_overrides.contains(&"mode") {
                    config.mode = value.into();
                }
            }
            "PANEL_LISTEN" if !cli_overrides.contains(&"listen") => {
                config.panel_listen = value.into()
            }
            "STATE_DIR" if !cli_overrides.contains(&"state-dir") => {
                if !value.is_empty() && !value.starts_with('/') {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "STATE_DIR must be absolute",
                    ));
                }
                config.state_dir = value.into();
            }
            "QUEUE_NUM" => {
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid QUEUE_NUM",
                    ));
                }
                let n: u16 = value
                    .parse()
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                if !cli_overrides.contains(&"queue") {
                    config.queue_num = n;
                }
            }
            "QUEUE_NUM6" => {
                config.queue_num6 = r2o_config_number(key, value)?;
            }
            "R2O_FLOW_CAPACITY" => {
                let capacity: u32 = r2o_config_number(key, value)?;
                if capacity == 0 {
                    return Err(r2o_invalid_config(key));
                }
                config.flow_capacity = capacity;
            }
            "IPV6_ENABLED" => {
                config.ipv6_enabled = match value {
                    "0" => false,
                    "1" => true,
                    _ => return Err(r2o_invalid_config(key)),
                };
            }
            "MARK" => {
                if !valid_mark(value) {
                    return Err(r2o_invalid_config(key));
                }
                config.mark = value.into();
            }
            "PROBE_MARK" => {
                if !valid_mark(value) {
                    return Err(r2o_invalid_config(key));
                }
                config.probe_mark = value.into();
            }
            "ONLY_MARK" => {
                if !valid_only_mark(value) {
                    return Err(r2o_invalid_config(key));
                }
                config.only_mark = value.into();
            }
            "FW_BACKEND" => {
                if !matches!(value, "auto" | "iptables" | "nft") {
                    return Err(r2o_invalid_config(key));
                }
                config.firewall_backend = value.into();
            }
            "PORTS" => {
                if !valid_port_list(value) {
                    return Err(r2o_invalid_config(key));
                }
                config.ports = value.into();
            }
            "CONNBYTES" => {
                let value = if value == "auto" { "0:8" } else { value };
                if !valid_connbytes_window(value) {
                    return Err(r2o_invalid_config(key));
                }
                config.connbytes = value.into();
            }
            "VOICE_PORTS" => {
                if !valid_port_list(value) {
                    return Err(r2o_invalid_config(key));
                }
                config.voice_ports = value.into();
            }
            "VOICE_CONNBYTES" => {
                if !valid_connbytes_window(value) {
                    return Err(r2o_invalid_config(key));
                }
                config.voice_connbytes = value.into();
            }
            "HTTP_KEEPALIVE_PORTS" => {
                if !valid_port_list(value) {
                    return Err(r2o_invalid_config(key));
                }
                config.http_keepalive_ports = value.into();
            }
            "DNS_PORTS" => {
                if !valid_port_list(value) {
                    return Err(r2o_invalid_config(key));
                }
                config.dns_ports = value.into();
            }
            "TG_PORT" => {
                let port: u16 = r2o_config_number(key, value)?;
                if port == 0 {
                    return Err(r2o_invalid_config(key));
                }
                config.tg_port = port;
            }
            "R2O_PPE_DEOFFLOAD" => {
                config.ppe_deoffload = match value {
                    "0" => false,
                    "1" => true,
                    _ => return Err(r2o_invalid_config(key)),
                };
            }
            "LOGMAX" => {
                config.log_max = r2o_config_log_size(key, value)?;
            }
            "LOGKEEP" => {
                config.log_keep = r2o_config_log_size(key, value)?;
            }
            "LOG_EVERY" => {
                let seconds: u16 = r2o_config_number(key, value)?;
                if !(1..=3600).contains(&seconds) {
                    return Err(r2o_invalid_config(key));
                }
                config.log_every = seconds;
            }
            _ => {}
        }
    }
    if config.queue_num == config.queue_num6
        || parse_mark(&config.probe_mark).is_some_and(|probe| {
            probe != 0 && parse_mark(&config.mark).is_some_and(|route| route == probe)
        })
    {
        return Err(r2o_invalid_config(
            "QUEUE_NUM/QUEUE_NUM6 or PROBE_MARK/MARK",
        ));
    }
    Ok(())
}

fn sanitize_config_bytes(raw: &[u8], known: &[&str], ignored: &[&str]) -> std::io::Result<Vec<u8>> {
    let mut sanitized = raw.to_vec();
    let mut line_start = 0;
    while line_start < raw.len() {
        let line_end = raw[line_start..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(raw.len(), |offset| line_start + offset);
        let line = &raw[line_start..line_end];
        if std::str::from_utf8(line).is_err() {
            let trimmed = trim_config_ascii(line);
            if trimmed.is_empty() || trimmed[0] == b'#' {
                sanitized[line_start..line_end].fill(b' ');
            } else if let Some(equals) = line.iter().position(|byte| *byte == b'=') {
                let key = trim_config_ascii(&line[..equals]);
                let Ok(key) = std::str::from_utf8(key) else {
                    for (offset, byte) in line[..equals].iter().enumerate() {
                        if !byte.is_ascii() {
                            sanitized[line_start + offset] = b'?';
                        }
                    }
                    sanitized[line_start + equals + 1..line_end].fill(b' ');
                    line_start = line_end.saturating_add(1);
                    continue;
                };
                if !known.contains(&key) || ignored.contains(&key) {
                    sanitized[line_start + equals + 1..line_end].fill(b' ');
                } else if let Some(comment) = config_comment_offset(&line[equals + 1..]) {
                    let value_prefix = &line[equals + 1..equals + 1 + comment];
                    if std::str::from_utf8(value_prefix).is_ok() {
                        sanitized[line_start + equals + 1 + comment..line_end].fill(b' ');
                    } else {
                        return Err(invalid_config_encoding());
                    }
                } else {
                    return Err(invalid_config_encoding());
                }
            } else {
                sanitized[line_start..line_end].fill(b' ');
            }
        }
        line_start = line_end.saturating_add(1);
    }
    std::str::from_utf8(&sanitized).map_err(|_| invalid_config_encoding())?;
    Ok(sanitized)
}

fn invalid_config_encoding() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "invalid UTF-8 config value",
    )
}

fn trim_config_ascii(mut bytes: &[u8]) -> &[u8] {
    while matches!(bytes.first(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        bytes = &bytes[1..];
    }
    while matches!(bytes.last(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

fn config_comment_offset(raw_value: &[u8]) -> Option<usize> {
    let value = trim_config_ascii(raw_value);
    let leading = raw_value
        .len()
        .saturating_sub(raw_value.trim_ascii_start().len());
    if matches!(value.first(), Some(b'\'' | b'"')) {
        let quote = value[0];
        let close = value[1..].iter().position(|byte| *byte == quote)? + 1;
        let after_quote = close + 1;
        if after_quote == value.len() || !matches!(value[after_quote], b' ' | b'\t') {
            return None;
        }
        let mut tail = after_quote;
        while matches!(value.get(tail), Some(b' ' | b'\t')) {
            tail += 1;
        }
        (value.get(tail) == Some(&b'#')).then_some(leading + tail)
    } else {
        value.iter().enumerate().find_map(|(index, byte)| {
            (*byte == b'#' && (index == 0 || matches!(value[index - 1], b' ' | b'\t')))
                .then_some(leading + index)
        })
    }
}

fn r2o_invalid_config(key: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("invalid config value for {key}"),
    )
}

fn r2o_config_number<T: std::str::FromStr>(key: &str, value: &str) -> std::io::Result<T> {
    value.parse().map_err(|_| r2o_invalid_config(key))
}

fn r2o_config_log_size(key: &str, value: &str) -> std::io::Result<u32> {
    let bytes: u32 = r2o_config_number(key, value)?;
    if !(1024..=67_108_864).contains(&bytes) {
        return Err(r2o_invalid_config(key));
    }
    Ok(bytes)
}

fn valid_port_list(value: &str) -> bool {
    let mut slots = 0;
    for item in value.split(',') {
        let (start, end) = match item.split_once(':') {
            Some((start, end)) if !end.contains(':') => (start, end),
            Some(_) => return false,
            None => (item, item),
        };
        let (Ok(start), Ok(end)) = (start.parse::<u16>(), end.parse::<u16>()) else {
            return false;
        };
        if start > end || (item.contains(':') && start == end) {
            return false;
        }
        slots += if item.contains(':') { 2 } else { 1 };
        if slots > 15 {
            return false;
        }
    }
    slots > 0
}

fn valid_connbytes_window(value: &str) -> bool {
    let Some((start, end)) = value.split_once(':') else {
        return false;
    };
    if end.contains(':') {
        return false;
    }
    let (Ok(start), Ok(end)) = (start.parse::<u64>(), end.parse::<u64>()) else {
        return false;
    };
    start < end
}

fn parse_mark(value: &str) -> Option<u32> {
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        if hex.is_empty() || hex.len() > 8 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(hex, 16).ok()
    } else {
        value.parse::<u32>().ok()
    }
}

fn valid_mark(value: &str) -> bool {
    parse_mark(value).is_some()
}

fn valid_only_mark(value: &str) -> bool {
    if value.is_empty() || value == "none" {
        return true;
    }
    if let Some((mark, mask)) = value.split_once('/') {
        !mask.contains('/') && valid_mark(mark) && parse_mark(mask).is_some_and(|mask| mask != 0)
    } else {
        valid_mark(value)
    }
}

fn strip_shell_value(raw: &str) -> Option<&str> {
    if raw.starts_with('"') || raw.starts_with('\'') {
        let quote = raw.as_bytes()[0] as char;
        let end = raw[1..].find(quote)? + 1;
        let tail = &raw[end + 1..];
        if !tail.is_empty() && !matches!(tail.as_bytes()[0], b' ' | b'\t') {
            return None;
        }
        let tail = tail.trim_matches([' ', '\t', '\r', '\n']);
        (tail.is_empty() || tail.starts_with('#')).then_some(&raw[1..end])
    } else {
        let bytes = raw.as_bytes();
        let comment = bytes.iter().enumerate().find_map(|(index, byte)| {
            (*byte == b'#' && (index == 0 || matches!(bytes[index - 1], b' ' | b'\t')))
                .then_some(index)
        });
        let value = raw[..comment.unwrap_or(raw.len())].trim_matches([' ', '\t', '\r', '\n']);
        // R2O `normalize_shell_value`: незакрытая кавычка в некавыченном
        // значении — ошибка конфигурации, а не часть значения.
        if value
            .as_bytes()
            .last()
            .is_some_and(|byte| matches!(byte, b'\'' | b'"'))
        {
            return None;
        }
        Some(value)
    }
}
