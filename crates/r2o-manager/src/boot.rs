//! Единый механизм восстановления автозапуска R2O.
//!
//! Механизм не дублирует управление конкретными процессами: он хранит состояние
//! попыток, ограниченный exponential backoff, единственный экземпляр по
//! `File::try_lock`, boot_id, событийное пробуждение и компактную диагностику.
//! Штатный адаптер `S99r2o boot-recover` выполняет одну идемпотентную попытку
//! согласования компонентов, а этот модуль решает, когда её повторить.

#![cfg_attr(not(unix), allow(dead_code))]

use serde::Serialize;
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::fs::{File, TryLockError};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::io::{Seek, SeekFrom};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::time::Instant;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::process::{Command, Stdio};

/// Ограниченная лестница повторов для временных ошибок зависимостей.
pub const BACKOFF_SECONDS: [u64; 6] = [1, 2, 4, 8, 15, 30];
const STATUS_FORMAT: u32 = 1;
const STATUS_NAME: &str = "boot-status.json";
const LOCK_NAME: &str = "boot-supervisor.lock";
const WAKE_NAME: &str = "boot.wake";
const DEFAULT_CHECK_INTERVAL: u64 = 60;
const MAX_CHECK_INTERVAL: u64 = 3600;
const OUTPUT_READ_LIMIT: u64 = 16 * 1024;
/// Серия событийных пробуждений в устойчивом состоянии коалесцируется,
/// чтобы поток hooks не порождал непрерывные проверки firewall.
const EVENT_COALESCE: Duration = Duration::from_secs(2);
#[cfg(unix)]
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Clone, Debug)]
pub struct SuperviseOptions {
    pub root: PathBuf,
    pub runtime: PathBuf,
    pub service: PathBuf,
    pub config: PathBuf,
    pub platform: Option<String>,
    pub check_interval: Duration,
    pub once: bool,
}

impl SuperviseOptions {
    pub fn new(root: PathBuf) -> Self {
        let runtime = std::env::var_os("R2O_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/tmp/r2o"));
        let service = std::env::var_os("R2O_INIT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/opt/etc/init.d/S99r2o"));
        let config = std::env::var_os("R2O_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|| root.join("config"));
        let platform = std::env::var("R2O_PLATFORM").ok().filter(|v| !v.is_empty());
        let seconds = std::env::var("R2O_RECOVERY_INTERVAL")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| (1..=MAX_CHECK_INTERVAL).contains(value))
            .unwrap_or(DEFAULT_CHECK_INTERVAL);
        Self {
            root,
            runtime,
            service,
            config,
            platform,
            check_interval: Duration::from_secs(seconds),
            once: false,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum AttemptResult {
    Ready {
        stage: String,
        reason: String,
        optional: Vec<String>,
    },
    Retry {
        stage: String,
        reason: String,
        optional: Vec<String>,
    },
    Idle {
        stage: String,
        reason: String,
    },
    Permanent {
        stage: String,
        reason: String,
    },
}

impl AttemptResult {
    fn state(&self) -> &'static str {
        match self {
            Self::Ready { .. } => "ready",
            Self::Retry { .. } => "retrying",
            Self::Idle { .. } => "idle",
            Self::Permanent { .. } => "failed",
        }
    }

    fn stage(&self) -> &str {
        match self {
            Self::Ready { stage, .. }
            | Self::Retry { stage, .. }
            | Self::Idle { stage, .. }
            | Self::Permanent { stage, .. } => stage,
        }
    }

    fn reason(&self) -> &str {
        match self {
            Self::Ready { reason, .. }
            | Self::Retry { reason, .. }
            | Self::Idle { reason, .. }
            | Self::Permanent { reason, .. } => reason,
        }
    }

    fn optional(&self) -> &[String] {
        match self {
            Self::Ready { optional, .. } | Self::Retry { optional, .. } => optional,
            Self::Idle { .. } | Self::Permanent { .. } => &[],
        }
    }
}

#[derive(Default)]
struct ParsedOutput {
    state: Option<String>,
    stage: Option<String>,
    reason: Option<String>,
    optional: Vec<String>,
}

fn token(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
        .take(48)
        .collect();
    if cleaned.is_empty() {
        "unknown".to_owned()
    } else {
        cleaned
    }
}

fn parse_output(text: &str) -> ParsedOutput {
    let mut parsed = ParsedOutput::default();
    for line in text.lines() {
        let line = line.trim();
        if !line.starts_with("state=") && !line.starts_with("optional=") {
            continue;
        }
        for part in line.split_ascii_whitespace() {
            let Some((key, value)) = part.split_once('=') else {
                continue;
            };
            let value = token(value);
            match key {
                "state" => parsed.state = Some(value),
                "stage" => parsed.stage = Some(value),
                "reason" => parsed.reason = Some(value),
                "optional" => parsed.optional.push(value),
                _ => {}
            }
        }
    }
    parsed.optional.sort();
    parsed.optional.dedup();
    parsed
}

/// Задержка перед следующей попыткой после `failure`-го подряд отказа.
pub fn backoff_delay(failure: u32) -> Duration {
    let index = usize::try_from(failure.saturating_sub(1))
        .unwrap_or(usize::MAX)
        .min(BACKOFF_SECONDS.len() - 1);
    Duration::from_secs(BACKOFF_SECONDS[index])
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn read_boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

#[cfg(unix)]
fn process_start_ticks(pid: u32) -> Option<u64> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = text.rfind(')')?;
    text[close + 1..]
        .split_whitespace()
        .nth(19)?
        .parse::<u64>()
        .ok()
}

fn ensure_runtime_dir(runtime: &Path) -> io::Result<()> {
    match fs::symlink_metadata(runtime) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            return Err(io::Error::other(
                "runtime-каталог не является обычным каталогом",
            ));
        }
        Ok(_) => return Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    fs::create_dir_all(runtime)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(runtime, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_status(runtime: &Path, status: &StatusRecord<'_>) -> io::Result<()> {
    ensure_runtime_dir(runtime)?;
    let bytes = serde_json::to_vec(&status)?;
    let temporary = runtime.join(format!(".boot-status.{}", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = options.open(&temporary)?;
    let result = file.write_all(&bytes).and_then(|()| file.write_all(b"\n"));
    drop(file);
    if let Err(error) = result {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    let destination = runtime.join(STATUS_NAME);
    if let Err(error) = fs::rename(&temporary, &destination) {
        #[cfg(not(unix))]
        {
            if error.kind() == io::ErrorKind::AlreadyExists
                || error.kind() == io::ErrorKind::PermissionDenied
            {
                let _ = fs::remove_file(&destination);
                if fs::rename(&temporary, &destination).is_ok() {
                    return Ok(());
                }
            }
        }
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    Ok(())
}

#[derive(Serialize)]
struct StatusRecord<'a> {
    format: u32,
    state: &'a str,
    stage: &'a str,
    reason: &'a str,
    attempt: u32,
    backoff_seconds: Option<u64>,
    attempts_total: u64,
    optional: &'a [String],
    boot_id: &'a str,
    pid: u32,
    release: Option<&'a str>,
    updated_utc: u64,
}

pub fn status(runtime: &Path) -> io::Result<Value> {
    let path = runtime.join(STATUS_NAME);
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = match options.open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut value = json!({"format": STATUS_FORMAT, "state": "unknown", "stage": "boot", "reason": "not_started"});
            if let Some(failure) = read_last_failure(runtime)
                && let Some(object) = value.as_object_mut()
            {
                object.insert("last_failure".into(), failure);
            }
            return Ok(value);
        }
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > 64 * 1024 {
        return Err(io::Error::other(
            "небезопасный файл состояния восстановления",
        ));
    }
    let capacity = usize::try_from(metadata.len())
        .map_err(|_| io::Error::other("файл состояния восстановления слишком велик"))?;
    let mut bytes = Vec::with_capacity(capacity);
    file.take(64 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 64 * 1024 {
        return Err(io::Error::other(
            "файл состояния восстановления слишком велик",
        ));
    }
    let mut value: Value = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    if let Some(object) = value.as_object_mut() {
        let record_boot = object
            .get("boot_id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let pid = object
            .get("pid")
            .and_then(Value::as_u64)
            .and_then(|pid| u32::try_from(pid).ok())
            .unwrap_or(0);
        let boot_matches = record_boot == read_boot_id();
        let alive = boot_matches && supervisor_alive(pid);
        object.insert("supervisor_alive".into(), json!(alive));
        object.insert("stale".into(), json!(!boot_matches || !alive));
        if let Some(failure) = read_last_failure(runtime) {
            object.insert("last_failure".into(), failure);
        }
    }
    Ok(value)
}

fn read_last_failure(runtime: &Path) -> Option<Value> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = options.open(runtime.join("last-failure.json")).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > 4096 {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(4097).read_to_end(&mut bytes).ok()?;
    if bytes.len() > 4096 {
        return None;
    }
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    value.is_object().then_some(value)
}

fn supervisor_alive(pid: u32) -> bool {
    if pid < 2 {
        return false;
    }
    #[cfg(unix)]
    {
        if unsafe { libc::kill(pid as libc::pid_t, 0) } != 0 {
            return false;
        }
        let text = match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(text) => text,
            Err(_) => return true,
        };
        let Some(close) = text.rfind(')') else {
            return true;
        };
        !matches!(
            text[close + 1..].trim_start().chars().next(),
            Some('Z' | 'X')
        )
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

/// Разбудить супервизор, не запуская его. Файл остаётся в RAM (runtime).
pub fn notify(runtime: &Path, reason: Option<&str>) -> io::Result<()> {
    ensure_runtime_dir(runtime)?;
    let path = runtime.join(WAKE_NAME);
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = options.open(path)?;
    let payload = reason.map(token).unwrap_or_else(|| "event".to_owned());
    file.write_all(payload.as_bytes())?;
    file.write_all(b"\n")
}

#[cfg(unix)]
struct BootLock {
    _file: File,
}

#[cfg(unix)]
impl BootLock {
    fn acquire(runtime: &Path, root: &Path, boot_id: &str) -> io::Result<Option<Self>> {
        ensure_runtime_dir(runtime)?;
        let path = runtime.join(LOCK_NAME);
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let mut file = options.open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::other(
                "блокировка восстановления не является обычным файлом",
            ));
        }
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Error(error)) => return Err(error),
        }
        let _ = file.set_len(0);
        let _ = file.seek(SeekFrom::Start(0));
        let record = json!({
            "format": 1,
            "pid": std::process::id(),
            "boot_id": boot_id,
            "start_ticks": process_start_ticks(std::process::id()),
            "root": root,
            "updated_utc": now_secs(),
        });
        let _ = file.write_all(
            serde_json::to_string(&record)
                .unwrap_or_default()
                .as_bytes(),
        );
        let _ = file.write_all(b"\n");
        let _ = file.flush();
        Ok(Some(Self { _file: file }))
    }
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EventKind {
    Timeout,
    Wake,
    ConfigChanged,
    RootChanged,
    SlotChanged,
}

#[cfg(target_os = "linux")]
struct EventWatcher {
    fd: libc::c_int,
    watches: Vec<(libc::c_int, WatchTarget)>,
    root: PathBuf,
    config: PathBuf,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WatchTarget {
    Runtime,
    Root,
    RootParent,
    ConfigDir,
}

#[cfg(target_os = "linux")]
impl Drop for EventWatcher {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl EventWatcher {
    fn new(runtime: &Path, root: &Path, config: &Path) -> io::Result<Self> {
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut watcher = Self {
            fd,
            watches: Vec::new(),
            root: root.to_owned(),
            config: config.to_owned(),
        };
        watcher.add_if_exists(runtime, WatchTarget::Runtime);
        watcher.add_if_exists(root, WatchTarget::Root);
        if let Some(parent) = root.parent()
            && !root.exists()
        {
            watcher.add_if_exists(parent, WatchTarget::RootParent);
        }
        if let Some(parent) = config.parent()
            && parent != root
        {
            watcher.add_if_exists(parent, WatchTarget::ConfigDir);
        }
        Ok(watcher)
    }

    fn add_if_exists(&mut self, path: &Path, target: WatchTarget) {
        use std::os::unix::ffi::OsStrExt;
        let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
            return;
        };
        let mask = libc::IN_CREATE
            | libc::IN_MODIFY
            | libc::IN_CLOSE_WRITE
            | libc::IN_MOVED_TO
            | libc::IN_MOVED_FROM
            | libc::IN_DELETE
            | libc::IN_ATTRIB
            | libc::IN_DELETE_SELF
            | libc::IN_MOVE_SELF;
        let wd = unsafe { libc::inotify_add_watch(self.fd, cpath.as_ptr(), mask) };
        if wd >= 0 {
            self.watches.push((wd, target));
        }
    }

    fn ensure_root_watch(&mut self) {
        if self.root.exists()
            && !self
                .watches
                .iter()
                .any(|(_, target)| *target == WatchTarget::Root)
        {
            let root = self.root.clone();
            self.add_if_exists(&root, WatchTarget::Root);
        }
    }

    fn classify(&self, wd: libc::c_int, name: &str) -> Option<EventKind> {
        let target = self
            .watches
            .iter()
            .find(|(id, _)| *id == wd)
            .map(|(_, target)| *target)?;
        match target {
            WatchTarget::Runtime => {
                (name == WAKE_NAME || name.is_empty()).then_some(EventKind::Wake)
            }
            WatchTarget::Root => {
                if name.is_empty() {
                    return Some(EventKind::RootChanged);
                }
                let config_name = self.config.file_name().and_then(|name| name.to_str());
                if config_name == Some(name) {
                    Some(EventKind::ConfigChanged)
                } else if name == "release-slots" {
                    Some(EventKind::SlotChanged)
                } else {
                    None
                }
            }
            WatchTarget::RootParent => {
                if name.is_empty() {
                    return Some(EventKind::RootChanged);
                }
                let root_name = self.root.file_name().and_then(|name| name.to_str());
                (root_name == Some(name)).then_some(EventKind::RootChanged)
            }
            WatchTarget::ConfigDir => {
                if name.is_empty() {
                    return Some(EventKind::ConfigChanged);
                }
                let config_name = self.config.file_name().and_then(|name| name.to_str());
                (config_name == Some(name)).then_some(EventKind::ConfigChanged)
            }
        }
    }

    fn drain(&mut self) -> Option<EventKind> {
        let mut best: Option<EventKind> = None;
        let mut buffer = [0_u8; 4096];
        loop {
            let count = unsafe { libc::read(self.fd, buffer.as_mut_ptr().cast(), buffer.len()) };
            if count <= 0 {
                break;
            }
            let mut offset = 0usize;
            let count = count as usize;
            while offset + std::mem::size_of::<libc::inotify_event>() <= count {
                let event = unsafe {
                    std::ptr::read_unaligned(
                        buffer[offset..].as_ptr().cast::<libc::inotify_event>(),
                    )
                };
                let header = std::mem::size_of::<libc::inotify_event>();
                let name_len = event.len as usize;
                if offset + header + name_len > count {
                    break;
                }
                if event.mask & libc::IN_IGNORED != 0 {
                    let removed = self
                        .watches
                        .iter()
                        .find(|(id, _)| *id == event.wd)
                        .map(|(_, target)| *target);
                    self.watches.retain(|(id, _)| *id != event.wd);
                    if matches!(
                        removed,
                        Some(WatchTarget::Root | WatchTarget::RootParent | WatchTarget::ConfigDir)
                    ) {
                        best = Some(EventKind::RootChanged);
                    } else if removed == Some(WatchTarget::Runtime) {
                        best = Some(EventKind::Wake);
                    }
                } else if event.mask & libc::IN_Q_OVERFLOW != 0 {
                    best = Some(EventKind::Wake);
                } else {
                    let raw = &buffer[offset + header..offset + header + name_len];
                    let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
                    let name = std::str::from_utf8(&raw[..end]).unwrap_or("");
                    if let Some(kind) = self.classify(event.wd, name) {
                        let rank = match kind {
                            EventKind::ConfigChanged => 5,
                            EventKind::SlotChanged => 4,
                            EventKind::RootChanged => 3,
                            EventKind::Wake => 2,
                            EventKind::Timeout => 0,
                        };
                        let current = best.map_or(0, |best| match best {
                            EventKind::ConfigChanged => 5,
                            EventKind::SlotChanged => 4,
                            EventKind::RootChanged => 3,
                            EventKind::Wake => 2,
                            EventKind::Timeout => 0,
                        });
                        if rank > current {
                            best = Some(kind);
                        }
                    }
                }
                offset += header + name_len;
                offset = (offset + 3) & !3;
            }
        }
        self.ensure_root_watch();
        best
    }

    fn wait(&mut self, timeout: Option<Duration>) -> EventKind {
        let deadline = timeout.map(|timeout| Instant::now() + timeout);
        loop {
            if let Some(kind) = self.drain() {
                return kind;
            }
            let wait_ms = match deadline {
                Some(deadline) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return EventKind::Timeout;
                    }
                    remaining.as_millis().min(i32::MAX as u128) as libc::c_int
                }
                None => -1,
            };
            let mut descriptor = libc::pollfd {
                fd: self.fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let result = unsafe { libc::poll(&mut descriptor, 1, wait_ms) };
            if result < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return EventKind::Timeout;
            }
            if result == 0 {
                return EventKind::Timeout;
            }
        }
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
struct EventWatcher;

#[cfg(all(unix, not(target_os = "linux")))]
impl EventWatcher {
    fn new(_runtime: &Path, _root: &Path, _config: &Path) -> io::Result<Self> {
        Ok(Self)
    }

    fn drain(&mut self) -> Option<EventKind> {
        None
    }

    fn wait(&mut self, timeout: Option<Duration>) -> EventKind {
        if let Some(timeout) = timeout {
            std::thread::sleep(timeout);
            EventKind::Timeout
        } else {
            std::thread::sleep(Duration::from_secs(3600));
            EventKind::Timeout
        }
    }
}

#[cfg(unix)]
fn file_fingerprint(path: &Path) -> Option<(u64, Option<SystemTime>)> {
    fs::metadata(path)
        .ok()
        .map(|meta| (meta.len(), meta.modified().ok()))
}

#[cfg(unix)]
fn slot_release(root: &Path) -> Result<Option<String>, String> {
    match crate::read_install_slots(root) {
        Ok(slots) => Ok(slots.map(|slots| slots.current)),
        Err(error) => Err(error.to_string()),
    }
}

#[cfg(unix)]
fn read_attempt_output(runtime: &Path, path: &Path) -> String {
    let Ok(mut file) = File::open(path) else {
        return String::new();
    };
    let Ok(metadata) = file.metadata() else {
        return String::new();
    };
    let start = metadata.len().saturating_sub(OUTPUT_READ_LIMIT);
    let _ = file.seek(SeekFrom::Start(start));
    let mut bytes = Vec::new();
    let _ = file.take(OUTPUT_READ_LIMIT).read_to_end(&mut bytes);
    let _ = fs::remove_file(path);
    let _ = runtime;
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(unix)]
fn run_service_step(options: &SuperviseOptions) -> Result<(Option<i32>, String), String> {
    let log_path = options
        .runtime
        .join(format!(".boot-attempt-{}.log", std::process::id()));
    let mut open = OpenOptions::new();
    open.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = open.open(&log_path).map_err(|error| error.to_string())?;
    let error_file = file.try_clone().map_err(|error| error.to_string())?;
    let mut command = Command::new(&options.service);
    command
        .arg("boot-recover")
        .env("R2O_DIR", &options.root)
        .env("R2O_CONFIG", &options.config)
        .env("R2O_RUNTIME_DIR", &options.runtime)
        .env("R2O_INIT", &options.service)
        .stdin(Stdio::null())
        .stdout(Stdio::from(file))
        .stderr(Stdio::from(error_file));
    if let Some(platform) = &options.platform {
        command.env("R2O_PLATFORM", platform);
    }
    let releases = options.root.join("releases");
    for (variable, relative) in [
        ("R2O_FIREWALL", "router/r2o-firewall.sh"),
        ("R2O_PPE_ADAPTER", "router/r2o-ppe-deoffload.sh"),
    ] {
        if std::env::var_os(variable).is_some_and(|value| {
            let path = Path::new(&value);
            path.starts_with(&releases) && path.ends_with(relative)
        }) {
            command.env_remove(variable);
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        let owner = std::process::id();
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() as u32 != owner {
                    return Err(io::Error::from_raw_os_error(libc::ECHILD));
                }
                Ok(())
            });
        }
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            let _ = fs::remove_file(&log_path);
            return Err(error.to_string());
        }
    };
    let deadline = Instant::now() + ATTEMPT_TIMEOUT;
    let mut poll_interval = Duration::from_millis(10);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(&log_path);
                return Err(error.to_string());
            }
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let output = read_attempt_output(&options.runtime, &log_path);
            return Ok((
                None,
                format!("{output}\nstate=retry stage=service reason=timeout\n"),
            ));
        }
        std::thread::sleep(poll_interval);
        poll_interval = (poll_interval * 2).min(Duration::from_millis(200));
    };
    let output = read_attempt_output(&options.runtime, &log_path);
    Ok((status.and_then(|status| status.code()), output))
}

fn attempt_status(code: Option<i32>, output: &str) -> AttemptResult {
    let parsed = parse_output(output);
    let stage = parsed.stage.clone().unwrap_or_else(|| "service".to_owned());
    let has_reason = parsed.reason.is_some();
    let reason = parsed.reason.clone().unwrap_or_else(|| match code {
        Some(code) => format!("exit_{}", code.unsigned_abs()),
        None => "terminated".to_owned(),
    });
    let state = parsed.state.as_deref();
    match (state, code) {
        (Some("ready"), Some(0)) | (None, Some(0)) => AttemptResult::Ready {
            stage: if state.is_some() {
                stage
            } else {
                "done".to_owned()
            },
            reason: if has_reason { reason } else { "ok".to_owned() },
            optional: parsed.optional,
        },
        (Some("idle"), _) | (None, Some(3)) => AttemptResult::Idle { stage, reason },
        (Some("failed"), _) | (None, Some(78)) | (None, Some(2)) => {
            AttemptResult::Permanent { stage, reason }
        }
        (Some("retry"), _) => AttemptResult::Retry {
            stage,
            reason,
            optional: parsed.optional,
        },
        (_, Some(_)) | (_, None) => AttemptResult::Retry {
            stage,
            reason,
            optional: parsed.optional,
        },
    }
}

#[cfg(unix)]
fn update_in_progress(root: &Path) -> bool {
    let Ok(file) = OpenOptions::new()
        .read(true)
        .write(true)
        .open(root.join("state/update-router.lock"))
    else {
        return false;
    };
    matches!(file.try_lock(), Err(TryLockError::WouldBlock))
}

#[cfg(unix)]
fn run_attempt(options: &SuperviseOptions) -> (AttemptResult, Option<String>) {
    if !options.root.is_dir() {
        return (
            AttemptResult::Retry {
                stage: "opt".to_owned(),
                reason: "missing".to_owned(),
                optional: Vec::new(),
            },
            None,
        );
    }
    let update_pending = options.root.join("state/update-pending.json");
    if update_pending.try_exists().unwrap_or(false)
        && crate::recover_router_update(&options.root).is_err()
    {
        let reason = if update_in_progress(&options.root) {
            "busy"
        } else {
            "failed"
        };
        return (
            AttemptResult::Retry {
                stage: "update".to_owned(),
                reason: reason.to_owned(),
                optional: Vec::new(),
            },
            None,
        );
    }
    let release = match slot_release(&options.root) {
        Ok(Some(release)) => Some(release),
        Ok(None) => {
            return (
                AttemptResult::Retry {
                    stage: "release".to_owned(),
                    reason: "missing".to_owned(),
                    optional: Vec::new(),
                },
                None,
            );
        }
        Err(_) => {
            return (
                AttemptResult::Permanent {
                    stage: "release".to_owned(),
                    reason: "invalid".to_owned(),
                },
                None,
            );
        }
    };
    let metadata = match fs::symlink_metadata(&options.service) {
        Ok(metadata) => metadata,
        Err(_) => {
            return (
                AttemptResult::Retry {
                    stage: "opt".to_owned(),
                    reason: "service_missing".to_owned(),
                    optional: Vec::new(),
                },
                release,
            );
        }
    };
    let executable = metadata.is_file() && {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            metadata.permissions().mode() & 0o111 != 0
        }
        #[cfg(not(unix))]
        {
            true
        }
    };
    if !executable {
        return (
            AttemptResult::Retry {
                stage: "opt".to_owned(),
                reason: "service_unusable".to_owned(),
                optional: Vec::new(),
            },
            release,
        );
    }
    match run_service_step(options) {
        Ok((code, output)) => (attempt_status(code, &output), release),
        Err(_) => (
            AttemptResult::Retry {
                stage: "service".to_owned(),
                reason: "spawn_failed".to_owned(),
                optional: Vec::new(),
            },
            release,
        ),
    }
}

#[cfg(unix)]
pub fn supervise(options: SuperviseOptions) -> Result<(), Box<dyn std::error::Error>> {
    ensure_runtime_dir(&options.runtime)?;
    let boot_id = read_boot_id();
    let Some(_lock) = BootLock::acquire(&options.runtime, &options.root, &boot_id)? else {
        return Ok(());
    };
    let mut watcher = EventWatcher::new(&options.runtime, &options.root, &options.config).ok();
    let mut consecutive_failures = 0_u32;
    let mut attempts_total = 0_u64;
    let mut recovery_started: Option<Instant> = None;
    let mut last_logged: Option<(String, String, String)> = None;
    let mut permanent = false;
    let mut idle = false;
    let mut idle_recheck_at: Option<Instant> = None;
    let mut next_attempt = Instant::now();
    let mut last_attempt_finished: Option<Instant> = None;
    let mut observed_release = slot_release(&options.root).ok().flatten();
    let mut last_optional: Vec<String> = Vec::new();

    if options.once {
        let _ = watcher.as_mut().map(|watcher| watcher.drain());
        let (result, release) = run_attempt(&options);
        attempts_total += 1;
        let backoff = match &result {
            AttemptResult::Retry { .. } => Some(backoff_delay(1).as_secs()),
            _ => None,
        };
        write_status(
            &options.runtime,
            &StatusRecord {
                format: STATUS_FORMAT,
                state: result.state(),
                stage: result.stage(),
                reason: result.reason(),
                attempt: u32::from(backoff.is_some()),
                backoff_seconds: backoff,
                attempts_total,
                optional: result.optional(),
                boot_id: &boot_id,
                pid: std::process::id(),
                release: release.as_deref(),
                updated_utc: now_secs(),
            },
        )?;
        log_transition(
            &mut last_logged,
            &result,
            attempts_total,
            None,
            backoff,
            &mut recovery_started,
        );
        return Ok(());
    }

    loop {
        if let Ok(Some(current)) = slot_release(&options.root) {
            match &observed_release {
                None => observed_release = Some(current),
                Some(previous) if *previous != current => {
                    write_status(
                        &options.runtime,
                        &StatusRecord {
                            format: STATUS_FORMAT,
                            state: "reloading",
                            stage: "release",
                            reason: "changed",
                            attempt: 0,
                            backoff_seconds: None,
                            attempts_total,
                            optional: &last_optional,
                            boot_id: &boot_id,
                            pid: std::process::id(),
                            release: Some(current.as_str()),
                            updated_utc: now_secs(),
                        },
                    )?;
                    if options.platform.as_deref() == Some("openwrt") {
                        // Ненулевой код заставляет procd поднять новый экземпляр
                        // с уже обновлённым openwrt-init и новым менеджером.
                        return Err("активный выпуск изменился; перезапуск выполняет procd".into());
                    }
                    // На Entware новый супервизор запускает update-start нового
                    // выпуска; старый процесс не должен перебирать неподходящий
                    // адаптер (например, после отката).
                    return Ok(());
                }
                _ => {}
            }
        }
        if permanent {
            match watcher.as_mut() {
                Some(watcher) => match watcher.wait(None) {
                    EventKind::ConfigChanged | EventKind::RootChanged | EventKind::SlotChanged => {
                        consecutive_failures = 0;
                    }
                    _ => continue,
                },
                None => std::thread::sleep(options.check_interval),
            }
        } else if idle {
            let timeout = idle_recheck_at.map(|at| at.saturating_duration_since(Instant::now()));
            match watcher.as_mut() {
                Some(watcher) => match watcher.wait(timeout) {
                    EventKind::ConfigChanged | EventKind::RootChanged | EventKind::SlotChanged => {
                        consecutive_failures = 0;
                    }
                    EventKind::Wake => {}
                    EventKind::Timeout => {}
                },
                None => std::thread::sleep(timeout.unwrap_or(options.check_interval)),
            }
        } else {
            let now = Instant::now();
            if next_attempt > now {
                let remaining = next_attempt.saturating_duration_since(now);
                let kind = watcher.as_mut().map_or_else(
                    || {
                        std::thread::sleep(remaining);
                        EventKind::Timeout
                    },
                    |watcher| watcher.wait(Some(remaining)),
                );
                match kind {
                    EventKind::Timeout => {}
                    EventKind::Wake => {
                        let now = Instant::now();
                        if consecutive_failures > 0 {
                            next_attempt = now;
                        } else {
                            let earliest = last_attempt_finished
                                .map_or(now, |finished| finished + EVENT_COALESCE);
                            next_attempt = next_attempt.min(earliest.max(now));
                        }
                    }
                    EventKind::ConfigChanged | EventKind::RootChanged | EventKind::SlotChanged => {
                        consecutive_failures = 0;
                        next_attempt = Instant::now();
                    }
                }
                if next_attempt > Instant::now() {
                    continue;
                }
            }
        }

        if let Some(watcher) = watcher.as_mut() {
            let _ = watcher.drain();
        }
        let fingerprint_before = file_fingerprint(&options.config);
        attempts_total = attempts_total.saturating_add(1);
        let (result, release) = run_attempt(&options);
        let config_changed =
            fingerprint_before.is_some() && fingerprint_before != file_fingerprint(&options.config);
        last_attempt_finished = Some(Instant::now());
        idle = false;
        permanent = false;
        let mut backoff_seconds = None;
        match &result {
            AttemptResult::Ready { .. } => {
                consecutive_failures = 0;
                next_attempt = Instant::now() + options.check_interval;
            }
            AttemptResult::Retry { .. } => {
                if config_changed {
                    consecutive_failures = 0;
                }
                consecutive_failures = consecutive_failures.saturating_add(1);
                let delay = backoff_delay(consecutive_failures);
                backoff_seconds = Some(delay.as_secs());
                next_attempt = Instant::now() + delay;
                if config_changed {
                    next_attempt = Instant::now();
                }
            }
            AttemptResult::Idle { stage, .. } => {
                consecutive_failures = 0;
                idle = true;
                // Снятие pending-маркера установки/обновления не обязано менять
                // отслеживаемые файлы, поэтому такие ожидания периодически
                // перепроверяются; ручная остановка и MODE=off ждут событий.
                idle_recheck_at = matches!(stage.as_str(), "integration" | "update")
                    .then(|| Instant::now() + options.check_interval);
                next_attempt = Instant::now();
            }
            AttemptResult::Permanent { .. } => {
                consecutive_failures = 0;
                permanent = true;
                idle_recheck_at = None;
                next_attempt = Instant::now();
            }
        }
        if result.optional() != last_optional.as_slice() {
            last_optional = result.optional().to_vec();
        }
        write_status(
            &options.runtime,
            &StatusRecord {
                format: STATUS_FORMAT,
                state: result.state(),
                stage: result.stage(),
                reason: result.reason(),
                attempt: consecutive_failures,
                backoff_seconds,
                attempts_total,
                optional: &last_optional,
                boot_id: &boot_id,
                pid: std::process::id(),
                release: release.as_deref(),
                updated_utc: now_secs(),
            },
        )?;
        let elapsed = recovery_started.map(|start| start.elapsed());
        log_transition(
            &mut last_logged,
            &result,
            attempts_total,
            elapsed,
            backoff_seconds,
            &mut recovery_started,
        );
        if matches!(result, AttemptResult::Retry { .. }) && recovery_started.is_none() {
            recovery_started = Some(Instant::now());
        }
        if matches!(result, AttemptResult::Ready { .. }) {
            recovery_started = None;
        }
    }
}

#[cfg(unix)]
fn log_transition(
    last_logged: &mut Option<(String, String, String)>,
    result: &AttemptResult,
    attempts_total: u64,
    elapsed: Option<Duration>,
    backoff_seconds: Option<u64>,
    recovery_started: &mut Option<Instant>,
) -> bool {
    let key = (
        result.state().to_owned(),
        result.stage().to_owned(),
        result.reason().to_owned(),
    );
    if last_logged.as_ref() == Some(&key) {
        return false;
    }
    *last_logged = Some(key);
    let mut line = format!(
        "r2o-recovery: state={} stage={} reason={} attempts={}",
        result.state(),
        result.stage(),
        result.reason(),
        attempts_total
    );
    if let Some(seconds) = backoff_seconds {
        line.push_str(&format!(" backoff={seconds}s"));
    }
    if let AttemptResult::Ready { .. } = result
        && let Some(elapsed) = elapsed
    {
        line.push_str(&format!(" elapsed_ms={}", elapsed.as_millis()));
        *recovery_started = None;
    }
    if !result.optional().is_empty() {
        line.push_str(&format!(" optional={}", result.optional().join(",")));
    }
    eprintln!("{line}");
    true
}

#[cfg(not(unix))]
pub fn supervise(_options: SuperviseOptions) -> Result<(), Box<dyn std::error::Error>> {
    Err("boot-supervise поддерживается только в Unix".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_is_bounded_and_matches_required_steps() {
        let delays: Vec<u64> = (1..=8)
            .map(|failure| backoff_delay(failure).as_secs())
            .collect();
        assert_eq!(delays, vec![1, 2, 4, 8, 15, 30, 30, 30]);
        assert_eq!(backoff_delay(u32::MAX).as_secs(), 30);
    }

    #[test]
    fn structured_output_is_compact_and_sanitized() {
        let parsed = parse_output(
            "noise\nstate=retry stage=firewall reason=xtables_busy optional=telegram\noptional=panel\n",
        );
        assert_eq!(parsed.state.as_deref(), Some("retry"));
        assert_eq!(parsed.stage.as_deref(), Some("firewall"));
        assert_eq!(parsed.reason.as_deref(), Some("xtables_busy"));
        assert_eq!(parsed.optional, vec!["panel", "telegram"]);
        assert_eq!(token("bad value!/../../"), "badvalue");
        assert_eq!(token(""), "unknown");
        assert_eq!(token("line\nnext"), "linenext");
    }

    #[test]
    fn exit_codes_distinguish_permanent_idle_retry_and_ready() {
        assert!(matches!(
            attempt_status(Some(0), "state=ready stage=done reason=ok\n"),
            AttemptResult::Ready { .. }
        ));
        assert!(matches!(
            attempt_status(Some(0), ""),
            AttemptResult::Ready { .. }
        ));
        assert!(matches!(
            attempt_status(Some(78), ""),
            AttemptResult::Permanent { .. }
        ));
        // Код 2 — usage/несовместимый адаптер (например, после отката):
        // не крутить бесконечные повторы до изменения слота или config.
        assert!(matches!(
            attempt_status(Some(2), "usage: S99r2o ...\n"),
            AttemptResult::Permanent { .. }
        ));
        assert!(matches!(
            attempt_status(Some(3), ""),
            AttemptResult::Idle { .. }
        ));
        assert!(matches!(
            attempt_status(Some(1), "state=retry stage=firewall reason=busy\n"),
            AttemptResult::Retry { .. }
        ));
        assert!(matches!(
            attempt_status(Some(42), ""),
            AttemptResult::Retry { .. }
        ));
        assert!(matches!(
            attempt_status(None, ""),
            AttemptResult::Retry { .. }
        ));
    }

    #[test]
    fn event_and_status_roundtrip_in_runtime_directory() {
        let base = std::env::temp_dir().join(format!(
            "r2o-boot-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let runtime = base.join("runtime");
        let initial = status(&runtime).unwrap();
        assert_eq!(initial["state"], "unknown");
        notify(&runtime, Some("firewall")).unwrap();
        assert!(runtime.join(WAKE_NAME).exists());
        let record = StatusRecord {
            format: STATUS_FORMAT,
            state: "retrying",
            stage: "firewall",
            reason: "busy",
            attempt: 2,
            backoff_seconds: Some(2),
            attempts_total: 3,
            optional: &[],
            boot_id: "test-boot",
            pid: 1234,
            release: Some("r2o-test"),
            updated_utc: 1,
        };
        write_status(&runtime, &record).unwrap();
        let value = status(&runtime).unwrap();
        assert_eq!(value["state"], "retrying");
        assert_eq!(value["attempt"], 2);
        assert_eq!(value["backoff_seconds"], 2);
        assert_eq!(value["release"], "r2o-test");
        let _ = fs::remove_dir_all(base);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn single_instance_lock_survives_stale_file_contents() {
        let base = std::env::temp_dir().join(format!(
            "r2o-boot-lock-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let runtime = base.join("runtime");
        ensure_runtime_dir(&runtime).unwrap();
        fs::write(
            runtime.join(LOCK_NAME),
            r#"{"pid":1,"boot_id":"old-boot","start_ticks":1}"#,
        )
        .unwrap();
        let root = base.join("root");
        fs::create_dir_all(&root).unwrap();
        let first = BootLock::acquire(&runtime, &root, "new-boot").unwrap();
        assert!(first.is_some());
        let second = BootLock::acquire(&runtime, &root, "new-boot").unwrap();
        assert!(second.is_none());
        drop(first);
        let third = BootLock::acquire(&runtime, &root, "new-boot").unwrap();
        assert!(third.is_some());
        drop(third);
        let _ = fs::remove_dir_all(base);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn watcher_wakes_for_wake_file_and_config_change() {
        let base = std::env::temp_dir().join(format!(
            "r2o-boot-watch-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let runtime = base.join("runtime");
        let root = base.join("root");
        ensure_runtime_dir(&runtime).unwrap();
        fs::create_dir_all(&root).unwrap();
        let config = root.join("config");
        fs::write(&config, "MODE=apply\n").unwrap();
        let mut watcher = EventWatcher::new(&runtime, &root, &config).unwrap();
        assert_eq!(
            watcher.wait(Some(Duration::from_millis(20))),
            EventKind::Timeout
        );
        notify(&runtime, Some("firewall")).unwrap();
        assert_eq!(watcher.wait(Some(Duration::from_secs(1))), EventKind::Wake);
        fs::write(&config, "MODE=observe\n").unwrap();
        assert_eq!(
            watcher.wait(Some(Duration::from_secs(1))),
            EventKind::ConfigChanged
        );
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn boot_status_includes_persisted_last_failure() {
        let base = std::env::temp_dir().join(format!(
            "r2o-boot-failure-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let runtime = base.join("runtime");
        ensure_runtime_dir(&runtime).unwrap();
        fs::write(
            runtime.join("last-failure.json"),
            r#"{"utc":7,"component":"r2o-controller","reason":"oom","detail":"test"}"#,
        )
        .unwrap();
        let record = StatusRecord {
            format: STATUS_FORMAT,
            state: "retrying",
            stage: "controller",
            reason: "restart_limited",
            attempt: 2,
            backoff_seconds: Some(2),
            attempts_total: 3,
            optional: &[],
            boot_id: "test-boot",
            pid: 1234,
            release: Some("r2o-test"),
            updated_utc: 1,
        };
        write_status(&runtime, &record).unwrap();
        let value = status(&runtime).unwrap();
        assert_eq!(value["last_failure"]["component"], "r2o-controller");
        assert_eq!(value["last_failure"]["reason"], "oom");
        fs::write(runtime.join("last-failure.json"), b"not json").unwrap();
        let value = status(&runtime).unwrap();
        assert!(value.get("last_failure").is_none());
        let _ = fs::remove_dir_all(base);
    }
}
