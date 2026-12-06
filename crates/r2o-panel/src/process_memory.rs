use super::{Config, read_regular_file, warp};
use r2o_core::process_diagnostics::{ProcStat, status_number};
use serde_json::{Value, json};
use std::fmt::Write;
use std::io::ErrorKind;
use std::path::Path;
use std::time::{Duration, Instant};

const CACHE_TTL: Duration = Duration::from_secs(5);
const PROC_TEXT_MAX: usize = 64 * 1024;
const OPTIONAL: [(&str, &str, Role); 4] = [
    (
        "meta-dns",
        "meta-dns-scheduler.pid",
        Role::WithArgument("r2o-telegram", "--meta-dns-scheduler"),
    ),
    (
        "telegram-watchdog",
        "r2o-telegram-watchdog.pid",
        Role::Script("r2o-telegram-watchdog.sh"),
    ),
    (
        "firewall-watchdog",
        "r2o-firewall-watchdog.pid",
        Role::Script("r2o-firewall-watchdog.sh"),
    ),
    (
        "log-maintenance",
        "r2o-log-maintenance.pid",
        Role::Script("r2o-log-maintenance.sh"),
    ),
];

#[derive(Debug, Default)]
pub(super) struct Cache {
    last: Option<(Instant, Value)>,
    observed_optional: [bool; OPTIONAL.len()],
}

impl Cache {
    pub(super) fn snapshot(&mut self, config: &Config) -> Value {
        self.snapshot_at(
            config,
            Path::new("/proc"),
            std::process::id(),
            Instant::now(),
        )
    }

    fn snapshot_at(&mut self, config: &Config, proc: &Path, self_pid: u32, now: Instant) -> Value {
        if let Some((at, value)) = &self.last
            && now.duration_since(*at) < CACHE_TTL
        {
            return value.clone();
        }
        let value = self.collect(config, proc, self_pid);
        self.last = Some((now, value.clone()));
        value
    }

    fn collect(&mut self, config: &Config, proc: &Path, self_pid: u32) -> Value {
        let proc_available = proc.join(self_pid.to_string()).join("stat").is_file();
        let run = config.manager_root.join("run");
        let datapath6 = run.join("r2o-datapath6.pid");
        let controller6 = run.join("r2o-controller6.pid");
        let manager = run.join("update-scheduler.pid");
        let mut sample = Sample {
            proc,
            proc_available,
            seen: Vec::with_capacity(12),
            components: Vec::with_capacity(6 + OPTIONAL.len()),
            total: None,
            complete: true,
        };
        sample.add(
            "datapath",
            false,
            Role::Binary("r2o-datapath"),
            &[
                Some(config.engine_pid_path.as_path()),
                config.engine_pid_fallback.as_deref(),
                Some(&datapath6),
            ],
            None,
        );
        sample.add(
            "controller",
            false,
            Role::Binary("r2o-controller"),
            &[
                Some(config.controller_pid_path.as_path()),
                config.controller_pid_fallback.as_deref(),
                Some(&controller6),
            ],
            None,
        );
        sample.add(
            "telegram",
            false,
            Role::WithoutArgument("r2o-telegram", "--meta-dns-scheduler"),
            &[Some(config.telegram_pid_path.as_path())],
            None,
        );
        sample.add("panel", false, Role::SelfProcess, &[], Some(self_pid));
        sample.add(
            "manager",
            false,
            Role::Binary("r2o-manager"),
            &[Some(&manager)],
            None,
        );
        for ((id, file, role), observed) in OPTIONAL.into_iter().zip(&mut self.observed_optional) {
            *observed |= sample.add(id, !*observed, role, &[Some(&run.join(file))], None);
        }
        if warp::installed_package(config).is_some() {
            let active = warp::read_operation(&config.manager_root.join("state/warp"));
            sample.add(
                "warp",
                false,
                Role::Warp(active.as_ref().map(|op| op.start_ticks)),
                &[],
                active.map(|op| op.pid),
            );
        }
        json!({
            "components": sample.components,
            "total_rss_bytes": sample.total,
            "complete": sample.complete,
        })
    }
}

struct Sample<'a> {
    proc: &'a Path,
    proc_available: bool,
    seen: Vec<u32>,
    components: Vec<Value>,
    total: Option<u64>,
    complete: bool,
}

impl Sample<'_> {
    fn add(
        &mut self,
        id: &str,
        omit_when_missing: bool,
        role: Role,
        pidfiles: &[Option<&Path>],
        own_pid: Option<u32>,
    ) -> bool {
        let mut unknown = false;
        let mut ids = Vec::new();
        let mut rss = None::<u64>;
        let mut checked = Vec::new();
        let multiple = pidfiles.len() + usize::from(own_pid.is_some()) > 1;
        for pid in pidfiles
            .iter()
            .copied()
            .flatten()
            .map(read_pid)
            .chain(own_pid.map(|pid| Ok(Some(pid))))
        {
            let pid = match pid {
                Ok(Some(pid)) if !checked.contains(&pid) && !self.seen.contains(&pid) => pid,
                Ok(_) => continue,
                Err(()) => {
                    unknown = true;
                    continue;
                }
            };
            if multiple {
                checked.push(pid);
            }
            if !self.proc_available {
                unknown = true;
                continue;
            }
            match read_process(&self.proc.join(pid.to_string()), pid, role) {
                Ok(Some((start_ticks, bytes))) => {
                    self.seen.push(pid);
                    let position = ids.partition_point(|(id, _)| *id < pid);
                    ids.insert(position, (pid, start_ticks));
                    if let Some(bytes) = bytes {
                        rss = Some(rss.unwrap_or(0).saturating_add(bytes));
                    } else {
                        unknown = true;
                    }
                }
                Ok(None) => {}
                Err(()) => unknown = true,
            }
        }
        if omit_when_missing && !unknown && ids.is_empty() {
            return false;
        }
        unknown |= !self.proc_available;
        let state = if unknown {
            "unavailable"
        } else if ids.is_empty() {
            "stopped"
        } else {
            "running"
        };
        let instance_count = ids.len();
        let identity = (!ids.is_empty()).then(|| {
            let mut identity = String::new();
            for (pid, ticks) in ids {
                if !identity.is_empty() {
                    identity.push(',');
                }
                let _ = write!(&mut identity, "{pid}:{ticks}");
            }
            identity
        });
        if let Some(bytes) = rss {
            self.total = Some(self.total.unwrap_or(0).saturating_add(bytes));
        }
        self.complete &= !unknown;
        self.components.push(json!({
            "id": id, "state": state, "rss_bytes": rss,
            "instances": instance_count, "identity": identity,
        }));
        true
    }
}

fn read_pid(file: &Path) -> Result<Option<u32>, ()> {
    read_proc(file, 32)?
        .map(|text| {
            text.trim()
                .parse::<u32>()
                .ok()
                .filter(|pid| (2..=4_194_304).contains(pid))
                .ok_or(())
        })
        .transpose()
}

fn read_proc(path: &Path, max: usize) -> Result<Option<String>, ()> {
    match read_regular_file(path, max) {
        Ok(bytes) => String::from_utf8(bytes).map(Some).map_err(|_| ()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
    }
}

#[derive(Clone, Copy)]
enum Role {
    SelfProcess,
    Binary(&'static str),
    Warp(Option<u64>),
    WithArgument(&'static str, &'static str),
    WithoutArgument(&'static str, &'static str),
    Script(&'static str),
}

impl Role {
    fn matches(self, base: &Path, comm: &str, start_ticks: u64) -> Result<bool, ()> {
        let binary = |name: &str| {
            comm == name
                || comm.len() == 15
                    && comm
                        .strip_prefix(name)
                        .is_some_and(|tail| "-linux-".starts_with(tail))
        };
        match self {
            Self::SelfProcess => Ok(true),
            Self::Binary(name) => Ok(binary(name)),
            Self::Warp(expected) => Ok(Some(start_ticks) == expected && binary("r2o-warp")),
            Self::WithArgument(name, flag) | Self::WithoutArgument(name, flag) => {
                if !binary(name) {
                    return Ok(false);
                }
                let cmdline = read_proc(&base.join("cmdline"), PROC_TEXT_MAX)?.ok_or(())?;
                let has_flag = cmdline.split('\0').skip(1).any(|arg| arg == flag);
                Ok(has_flag == matches!(self, Self::WithArgument(..)))
            }
            Self::Script(name) => {
                let cmdline = read_proc(&base.join("cmdline"), PROC_TEXT_MAX)?.ok_or(())?;
                let mut args = cmdline.split('\0');
                let first = args
                    .next()
                    .is_some_and(|arg| Path::new(arg).file_name().is_some_and(|arg| arg == name));
                let second = args
                    .next()
                    .is_some_and(|arg| Path::new(arg).file_name().is_some_and(|arg| arg == name));
                Ok(first || second)
            }
        }
    }
}

fn read_process(base: &Path, pid: u32, role: Role) -> Result<Option<(u64, Option<u64>)>, ()> {
    let Some(raw) = read_proc(&base.join("stat"), PROC_TEXT_MAX)? else {
        return Ok(None);
    };
    let (comm, stat) = ProcStat::parse(&raw).ok_or(())?;
    if matches!(stat.state, b'Z' | b'X' | b'x') || !role.matches(base, comm, stat.start_ticks)? {
        return Ok(None);
    }
    let rss = if let Some(raw) = read_proc(&base.join("status"), PROC_TEXT_MAX)? {
        let thread_group = status_number(&raw, "Tgid").ok_or(())?;
        if thread_group != u64::from(pid) {
            return Ok(None);
        }
        status_number(&raw, "VmRSS").and_then(|kib| kib.checked_mul(1024))
    } else {
        None
    };
    // Номер PID может быть переиспользован между чтением stat и status.
    let current = ProcStat::read(base).ok_or(())?;
    if current.start_ticks != stat.start_ticks || matches!(current.state, b'Z' | b'X' | b'x') {
        return Err(());
    }
    Ok(Some((stat.start_ticks, rss)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf, time::SystemTime};

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let nonce = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir()
                .join(format!("r2o-live-memory-{}-{nonce}", std::process::id()));
            fs::create_dir_all(root.join("run")).unwrap();
            Self(root)
        }

        fn pidfile(&self, name: &str, pid: u32) -> PathBuf {
            let path = self.0.join("run").join(name);
            fs::write(&path, format!("{pid}\n")).unwrap();
            path
        }

        fn process(
            &self,
            pid: u32,
            comm: &str,
            start: u64,
            group: u32,
            rss: Option<u64>,
        ) -> PathBuf {
            let path = self.0.join("proc").join(pid.to_string());
            fs::create_dir_all(&path).unwrap();
            fs::write(
                path.join("stat"),
                format!("{pid} ({comm}) S {} {start} 0\n", ["0"; 18].join(" ")),
            )
            .unwrap();
            fs::write(
                path.join("status"),
                format!(
                    "Tgid: {group}\n{}",
                    rss.map_or_else(String::new, |kib| format!("VmRSS: {kib} kB\n"))
                ),
            )
            .unwrap();
            path
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn groups_split_processes_and_distinguishes_partial_samples_and_pid_reuse() {
        let fixture = Fixture::new();
        let mut config = Config::default();
        config.manager_root = fixture.0.clone();
        config.engine_pid_path = fixture.pidfile("r2o-datapath.pid", 31);
        config.engine_pid_fallback = Some(fixture.pidfile("r2o-datapath4.pid", 31));
        fixture.pidfile("r2o-datapath6.pid", 32);
        config.controller_pid_path = fixture.pidfile("r2o-controller.pid", 51);
        config.telegram_pid_path = fixture.0.join("run/r2o-telegram.pid");
        fixture.pidfile("meta-dns-scheduler.pid", 41);
        fixture.pidfile("update-scheduler.pid", 61);
        fixture.process(20, "dev-panel", 1, 20, Some(40));
        fixture.process(31, "r2o-datapath-li", 2, 31, Some(64));
        fixture.process(32, "r2o-datapath-li", 3, 32, Some(128));
        fixture.process(51, "r2o-controller-", 4, 50, Some(4096));
        fixture.process(61, "r2o-manager-lin", 5, 61, Some(32));
        let meta = fixture.process(41, "r2o-telegram-li", 6, 41, None);
        fs::write(
            meta.join("cmdline"),
            b"r2o-telegram\0--meta-dns-scheduler\0",
        )
        .unwrap();

        let mut cache = Cache::default();
        let proc = fixture.0.join("proc");
        let first = cache.collect(&config, &proc, 20);
        assert_eq!(
            first["components"][0],
            json!({"id":"datapath", "state":"running", "rss_bytes":196608,"instances":2,"identity":"31:2,32:3"})
        );
        assert_eq!(first["components"][1]["state"], "stopped");
        assert_eq!(first["components"][3]["rss_bytes"], 40 * 1024);
        assert_eq!(first["components"][4]["rss_bytes"], 32 * 1024);
        assert_eq!(first["components"][5]["state"], "unavailable");
        assert_eq!(first["components"][5]["rss_bytes"], Value::Null);
        assert_eq!(first["complete"], false);
        assert_eq!(first["total_rss_bytes"], (64 + 128 + 40 + 32) * 1024);

        fixture.process(31, "r2o-datapath-li", 22, 31, Some(80));
        fixture.process(32, "r2o-datapath-li", 3, 32, None);
        fs::remove_file(fixture.0.join("run/meta-dns-scheduler.pid")).unwrap();
        let second = cache.collect(&config, &proc, 20);
        assert_eq!(second["components"][0]["identity"], "31:22,32:3");
        assert_eq!(second["components"][0]["state"], "unavailable");
        assert_eq!(second["components"][0]["rss_bytes"], 80 * 1024);
        assert_eq!(second["components"][5]["state"], "stopped");
    }

    #[test]
    fn fresh_cache_is_reused_and_an_expired_snapshot_is_read_again() {
        let fixture = Fixture::new();
        let mut config = Config::default();
        config.manager_root = fixture.0.clone();
        config.engine_pid_path = fixture.0.join("run/r2o-datapath.pid");
        config.controller_pid_path = fixture.0.join("run/r2o-controller.pid");
        config.telegram_pid_path = fixture.0.join("run/r2o-telegram.pid");
        let proc = fixture.0.join("proc");
        let now = Instant::now();
        let mut cache = Cache::default();
        fixture.process(20, "dev-panel", 1, 20, Some(40));
        let initial = cache.snapshot_at(&config, &proc, 20, now);
        fixture.process(20, "dev-panel", 1, 20, Some(52));

        assert_eq!(
            cache.snapshot_at(&config, &proc, 20, now + Duration::from_secs(4)),
            initial
        );
        assert_eq!(
            cache.snapshot_at(&config, &proc, 20, now + CACHE_TTL)["total_rss_bytes"],
            52 * 1024
        );
    }

    #[test]
    fn reports_warp_only_while_installed_and_checks_its_process_identity() {
        let fixture = Fixture::new();
        let config = Config {
            manager_root: fixture.0.clone(),
            engine_pid_path: fixture.0.join("run/r2o-datapath.pid"),
            controller_pid_path: fixture.0.join("run/r2o-controller.pid"),
            telegram_pid_path: fixture.0.join("run/r2o-telegram.pid"),
            ..Config::default()
        };
        let proc = fixture.0.join("proc");
        let executable = fixture.0.join("modules/warp/current/r2o-warp");
        let state = fixture.0.join("state/warp");
        fixture.process(20, "dev-panel", 1, 20, Some(40));
        fixture.process(31, "r2o-warp", 2, 31, Some(64));
        fs::create_dir_all(&state).unwrap();
        fs::write(
            state.join("operation.json"),
            r#"{"kind":"connect","pid":31,"start_ticks":2}"#,
        )
        .unwrap();

        let mut cache = Cache::default();
        let absent = cache.collect(&config, &proc, 20);
        assert_eq!(absent["components"].as_array().unwrap().len(), 5);
        assert_eq!(absent["total_rss_bytes"], 40 * 1024);

        fs::create_dir_all(executable.parent().unwrap()).unwrap();
        fs::write(&executable, []).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let active = cache.collect(&config, &proc, 20);
        assert_eq!(
            active["components"][5],
            json!({"id":"warp", "state":"running", "rss_bytes":65536,"instances":1,"identity":"31:2"})
        );
        assert_eq!(active["total_rss_bytes"], (40 + 64) * 1024);

        fixture.process(31, "r2o-warp", 3, 31, Some(128));
        let stopped = cache.collect(&config, &proc, 20);
        assert_eq!(stopped["components"][5]["state"], "stopped");
        assert_eq!(stopped["components"][5]["rss_bytes"], Value::Null);
        assert_eq!(stopped["total_rss_bytes"], 40 * 1024);

        fs::remove_file(executable).unwrap();
        assert_eq!(cache.collect(&config, &proc, 20), absent);
    }
}
