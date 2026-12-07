use crate::{
    routing::{MAX_CONFIG, Routing},
    state,
};
use r2o_core::process_diagnostics::ProcStat;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const ACTIVE: &str = "operation.json";
const STOP: &str = "stop.request";
pub(crate) const CONNECT_REQUEST: &str = "connect-request.json";

pub(crate) fn forget_connection(dir: &Path) -> io::Result<()> {
    match state::remove(&dir.join(CONNECT_REQUEST)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

#[derive(Serialize)]
pub(crate) struct Operation {
    kind: &'static str,
    pid: u32,
    start_ticks: Option<u64>,
    #[serde(skip)]
    dir: PathBuf,
}

impl Operation {
    pub fn start(dir: &Path, kind: &'static str) -> io::Result<Self> {
        let pid = std::process::id();
        let data = Self {
            kind,
            pid,
            start_ticks: ProcStat::read(Path::new("/proc/self")).map(|stat| stat.start_ticks),
            dir: dir.to_owned(),
        };
        match state::remove(&dir.join(STOP)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        state::write(
            &dir.join(ACTIVE),
            &serde_json::to_vec(&data).map_err(io::Error::other)?,
        )?;
        Ok(data)
    }

    pub fn stopped(&self) -> bool {
        self.dir.join(STOP).is_file()
    }

    #[cfg(target_os = "linux")]
    pub fn wait(&self, duration: Duration) {
        let end = Instant::now() + duration;
        while !self.stopped() {
            let time = end.saturating_duration_since(Instant::now());
            if time.is_zero() {
                break;
            }
            std::thread::sleep(time.min(Duration::from_millis(200)));
        }
    }
}

impl Drop for Operation {
    fn drop(&mut self) {
        let _ = state::remove(&self.dir.join(ACTIVE));
        let _ = state::remove(&self.dir.join(STOP));
    }
}

#[derive(Deserialize)]
struct Identity {
    kind: String,
    pid: u32,
    start_ticks: u64,
}

pub(crate) fn status(dir: &Path) -> Value {
    let identity = state::read(&dir.join(ACTIVE), 2048)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Identity>(&bytes).ok());
    let operation = identity
        .filter(|identity| {
            ProcStat::read(&Path::new("/proc").join(identity.pid.to_string()))
                .is_some_and(|stat| stat.state != b'Z' && stat.start_ticks == identity.start_ticks)
        })
        .map(|identity| identity.kind);
    let runtime = state::runtime_dir(dir);
    let status_file = |name, max| -> Option<Value> {
        let bytes = state::read(&runtime.join(name), max).ok()?;
        serde_json::from_slice(&bytes).ok()
    };
    json!({
        "wireguard_account": dir.join("account.json").symlink_metadata().is_ok_and(|meta| meta.is_file()),
        "masque_account": dir.join("masque-account.json").symlink_metadata().is_ok_and(|meta| meta.is_file()),
        "tunnel": if operation.as_deref() == Some("connect") { status_file("tunnel.json", 4096) } else { None },
        "operation": operation,
        "routing": Routing::load(dir).ok(),
        "scan": status_file("scan.json", MAX_CONFIG * 4),
    })
}

pub(crate) fn stop(dir: &Path, keep_connection: bool) -> io::Result<()> {
    match dir.symlink_metadata() {
        Ok(_) => state::prepare(dir)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    }
    if !keep_connection {
        forget_connection(dir)?;
    }
    let deadline = Instant::now() + Duration::from_secs(22);
    let mut signalled = false;
    loop {
        match state::lock(dir) {
            Ok(_lock) => {
                if !keep_connection {
                    // Запуск мог подтвердить туннель, пока stop ждал блокировку.
                    forget_connection(dir)?;
                }
                let active = dir.join(ACTIVE);
                #[cfg(target_os = "linux")]
                if state::read(&active, 2048)
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<Identity>(&bytes).ok())
                    .is_some_and(|identity| identity.kind == "connect")
                {
                    crate::linux::clean_stale()?;
                }
                if active.is_file() {
                    state::remove(&active)?;
                }
                let stop = dir.join(STOP);
                if stop.is_file() {
                    state::remove(&stop)?;
                }
                return Ok(());
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "операция WARP не остановилась",
            ));
        }
        if !signalled && dir.join(ACTIVE).is_file() {
            state::write(&dir.join(STOP), b"stop\n")?;
            signalled = true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}
