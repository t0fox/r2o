#![cfg(target_os = "linux")]

use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);

struct Fixture {
    base: PathBuf,
    root: PathBuf,
    runtime: PathBuf,
    service: PathBuf,
    config: PathBuf,
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Fixture {
    fn new() -> Self {
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "r2o-boot-supervisor-{}-{sequence}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("root");
        let runtime = base.join("runtime");
        let service = base.join("S99r2o");
        let config = root.join("config");
        fs::create_dir_all(root.join("releases/test-release/router")).unwrap();
        fs::create_dir_all(root.join("state")).unwrap();
        fs::create_dir_all(&runtime).unwrap();
        fs::write(
            root.join("release-slots"),
            "R2O-RELEASE-SLOTS-1\ntest-release\n-\n",
        )
        .unwrap();
        fs::write(&config, "MODE=apply\n").unwrap();
        fs::write(root.join("mode"), "retry\n").unwrap();
        fs::write(
            &service,
            r#"#!/bin/sh
[ "${1:-}" = boot-recover ] || exit 2
root=$R2O_DIR
runtime=$R2O_RUNTIME_DIR
count=0
[ ! -f "$runtime/count" ] || count=$(cat "$runtime/count")
count=$((count + 1))
printf '%s\n' "$count" > "$runtime/count"
mode=$(cat "$root/mode" 2>/dev/null || echo retry)
case "$mode" in
    ready) printf 'state=ready stage=done reason=ok\noptional=telegram\n' ; exit 0 ;;
    idle) printf 'state=idle stage=config reason=mode_off\n' ; exit 3 ;;
    failed) printf 'state=failed stage=config reason=invalid\n' ; exit 78 ;;
    *) printf 'state=retry stage=firewall reason=busy\n' ; exit 1 ;;
esac
"#,
        )
        .unwrap();
        fs::set_permissions(&service, fs::Permissions::from_mode(0o755)).unwrap();
        Self {
            base,
            root,
            runtime,
            service,
            config,
        }
    }

    fn set_mode(&self, mode: &str) {
        fs::write(self.root.join("mode"), format!("{mode}\n")).unwrap();
    }

    fn touch_config(&self) {
        let marker = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        fs::write(&self.config, format!("MODE=apply\n# {marker}\n")).unwrap();
    }

    fn set_release(&self, release: &str) {
        fs::create_dir_all(self.root.join("releases").join(release)).unwrap();
        fs::write(
            self.root.join("release-slots"),
            format!("R2O-RELEASE-SLOTS-1\n{release}\n-\n"),
        )
        .unwrap();
    }

    fn manager(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_r2o-manager"));
        command
            .arg("boot-supervise")
            .arg("--root")
            .arg(&self.root)
            .arg("--runtime")
            .arg(&self.runtime)
            .arg("--service")
            .arg(&self.service)
            .arg("--config")
            .arg(&self.config);
        command
    }

    fn spawn_supervisor(&self, platform: &str) -> ChildGuard {
        let log = fs::File::create(self.base.join("supervisor.log")).unwrap();
        let error_log = log.try_clone().unwrap();
        let child = self
            .manager()
            .arg("--platform")
            .arg(platform)
            .arg("--interval")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(error_log))
            .spawn()
            .unwrap();
        ChildGuard(child)
    }

    fn run_event(&self, reason: &str) {
        let status = Command::new(env!("CARGO_BIN_EXE_r2o-manager"))
            .arg("boot-event")
            .arg("--root")
            .arg(&self.root)
            .arg("--runtime")
            .arg(&self.runtime)
            .arg("--reason")
            .arg(reason)
            .status()
            .unwrap();
        assert!(status.success());
    }

    fn status(&self) -> Option<Value> {
        let text = fs::read_to_string(self.runtime.join("boot-status.json")).ok()?;
        serde_json::from_str(&text).ok()
    }

    fn cli_status(&self) -> Value {
        let output = Command::new(env!("CARGO_BIN_EXE_r2o-manager"))
            .arg("boot-status")
            .arg("--root")
            .arg(&self.root)
            .arg("--runtime")
            .arg(&self.runtime)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "boot-status завершился ошибкой: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn attempts(&self) -> u64 {
        fs::read_to_string(self.runtime.join("count"))
            .ok()
            .and_then(|text| text.trim().parse().ok())
            .unwrap_or(0)
    }

    fn wait_status(&self, timeout: Duration, predicate: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.status()
                && predicate(&status)
            {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "состояние не достигнуто за {timeout:?}; последнее: {:?}; лог: {}",
                self.status(),
                fs::read_to_string(self.base.join("supervisor.log")).unwrap_or_default()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn read_wait(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

#[test]
fn supervisor_backs_off_then_waits_for_events_and_reloads_release() {
    let fixture = Fixture::new();
    let mut child = fixture.spawn_supervisor("keenetic");
    let first = fixture.wait_status(Duration::from_secs(5), |status| {
        status["state"] == "retrying" && status["stage"] == "firewall" && status["reason"] == "busy"
    });
    assert_eq!(first["attempt"], 1);
    assert_eq!(first["backoff_seconds"], 1);
    assert_eq!(first["release"], "test-release");
    let live = fixture.cli_status();
    assert_eq!(live["stale"], false);
    assert_eq!(live["supervisor_alive"], true);
    assert_eq!(live["pid"], child.0.id());

    // Вторая неудача подряд увеличивает backoff до 2 секунд по лестнице.
    let second = fixture.wait_status(Duration::from_secs(5), |status| {
        status["state"] == "retrying" && status["attempt"] == 2
    });
    assert_eq!(second["backoff_seconds"], 2);

    // Постоянная ошибка конфигурации не перезапускается по кругу.
    fixture.set_mode("failed");
    fixture.touch_config();
    let failed = fixture.wait_status(Duration::from_secs(5), |status| status["state"] == "failed");
    assert_eq!(failed["stage"], "config");
    assert_eq!(failed["reason"], "invalid");
    let permanent_attempts = fixture.attempts();
    std::thread::sleep(Duration::from_millis(1400));
    assert_eq!(fixture.attempts(), permanent_attempts);
    assert_eq!(fixture.status().unwrap()["state"], "failed");

    // Изменение config возвращает из постоянной ошибки в обычную попытку.
    fixture.set_mode("idle");
    fixture.touch_config();
    fixture.wait_status(Duration::from_secs(5), |status| {
        status["state"] == "idle" && status["reason"] == "mode_off"
    });
    let idle_attempts = fixture.attempts();
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(fixture.attempts(), idle_attempts);

    // Событийное пробуждение без изменения config выводит из idle.
    fixture.set_mode("ready");
    fixture.run_event("firewall");
    let ready = fixture.wait_status(Duration::from_secs(5), |status| {
        status["state"] == "ready" && status["release"] == "test-release"
    });
    assert_eq!(ready["optional"], serde_json::json!(["telegram"]));
    assert_eq!(ready["attempt"], 0);
    assert_eq!(ready["backoff_seconds"], Value::Null);
    assert_eq!(fixture.attempts(), idle_attempts + 1);
    assert!(fixture.runtime.join("boot.wake").is_file());

    // Смена активного выпуска завершает прежний процесс супервизора: новый
    // менеджер запускает update-start, а старый не перебирает чужой адаптер.
    fixture.set_release("next-release");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(
            Instant::now() < deadline,
            "супервизор Keenetic не завершился при смене слота: {}",
            read_wait(&fixture.base.join("supervisor.log"))
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let reloaded = fixture.status().unwrap();
    assert_eq!(reloaded["state"], "reloading");
    assert_eq!(reloaded["release"], "next-release");
    assert_eq!(fixture.cli_status()["stale"], true);
    let restarted = fixture.spawn_supervisor("keenetic");
    let switched = fixture.wait_status(Duration::from_secs(5), |status| {
        status["state"] == "ready" && status["release"] == "next-release"
    });
    assert_eq!(switched["state"], "ready");
    assert_eq!(fixture.cli_status()["supervisor_alive"], true);
    assert!(restarted.0.id() != 0);
    drop(restarted);

    // На OpenWrt смена слота завершает процесс с ошибкой, чтобы procd поднял новый выпуск.
    let openwrt = Fixture::new();
    openwrt.set_mode("ready");
    let mut procd_child = openwrt.spawn_supervisor("openwrt");
    openwrt.wait_status(Duration::from_secs(5), |status| status["state"] == "ready");
    openwrt.set_release("next-release");
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = procd_child.0.try_wait().unwrap() {
            assert!(!status.success());
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "супервизор OpenWrt не завершился при смене слота: {}",
            read_wait(&openwrt.base.join("supervisor.log"))
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let _ = status;
    let reloading = openwrt.status().unwrap();
    assert_eq!(reloading["state"], "reloading");
    assert_eq!(reloading["stage"], "release");
    assert_eq!(reloading["reason"], "changed");
    assert_eq!(reloading["release"], "next-release");
    assert_eq!(openwrt.cli_status()["stale"], true);
}

#[test]
fn once_waits_for_delayed_opt_and_missing_release_slots() {
    let fixture = Fixture::new();
    let parked = fixture.base.join("root.parked");
    fs::rename(&fixture.root, &parked).unwrap();
    let output = fixture.manager().arg("--once").output().unwrap();
    assert!(output.status.success());
    let status = fixture.status().unwrap();
    assert_eq!(status["state"], "retrying");
    assert_eq!(status["stage"], "opt");
    assert_eq!(status["reason"], "missing");
    assert_eq!(fixture.attempts(), 0);

    fs::rename(&parked, &fixture.root).unwrap();
    fs::remove_file(fixture.root.join("release-slots")).unwrap();
    let output = fixture.manager().arg("--once").output().unwrap();
    assert!(output.status.success());
    let status = fixture.status().unwrap();
    assert_eq!(status["state"], "retrying");
    assert_eq!(status["stage"], "release");
    assert_eq!(status["reason"], "missing");

    fixture.set_mode("ready");
    fs::write(
        fixture.root.join("release-slots"),
        "R2O-RELEASE-SLOTS-1\ntest-release\n-\n",
    )
    .unwrap();
    let output = fixture.manager().arg("--once").output().unwrap();
    assert!(output.status.success());
    assert_eq!(fixture.status().unwrap()["state"], "ready");
}

#[test]
fn once_reports_each_outcome_without_touching_runtime_lock() {
    let fixture = Fixture::new();
    for (mode, state, attempt, backoff) in [
        ("ready", "ready", 0, Value::Null),
        ("idle", "idle", 0, Value::Null),
        ("failed", "failed", 0, Value::Null),
        ("retry", "retrying", 1, serde_json::json!(1)),
    ] {
        fixture.set_mode(mode);
        let output = fixture.manager().arg("--once").output().unwrap();
        assert!(
            output.status.success(),
            "boot-supervise --once завершился ошибкой: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let status = fixture.status().unwrap();
        assert_eq!(status["state"], state, "режим {mode}");
        assert_eq!(status["attempt"], attempt, "режим {mode}");
        assert_eq!(status["backoff_seconds"], backoff, "режим {mode}");
        let diagnosed = fixture.cli_status();
        assert_eq!(diagnosed["stale"], true, "разовый запуск уже завершён");
        assert_eq!(
            diagnosed["supervisor_alive"], false,
            "разовый запуск уже завершён"
        );
    }
    assert_eq!(fixture.attempts(), 4);

    // Параллельный запуск с тем же runtime не проходит File::try_lock.
    fixture.set_mode("ready");
    let running = fixture.spawn_supervisor("keenetic");
    fixture.wait_status(Duration::from_secs(5), |status| status["state"] == "ready");
    let output = fixture.manager().arg("--once").output().unwrap();
    assert!(output.status.success());
    assert_eq!(fixture.attempts(), 5);
    drop(running);

    let represented = Command::new(env!("CARGO_BIN_EXE_r2o-manager"))
        .arg("boot-status")
        .arg("--root")
        .arg(&fixture.root)
        .arg("--runtime")
        .arg(&fixture.runtime)
        .output()
        .unwrap();
    assert!(represented.status.success());
    let value: Value = serde_json::from_slice(&represented.stdout).unwrap();
    assert_eq!(value["state"], "ready");
    assert_eq!(value["format"], 1);

    let event = Command::new(env!("CARGO_BIN_EXE_r2o-manager"))
        .arg("boot-event")
        .arg("--root")
        .arg(&fixture.root)
        .arg("--runtime")
        .arg(&fixture.runtime)
        .arg("--reason")
        .arg("ndm")
        .status()
        .unwrap();
    assert!(event.success());
    assert_eq!(read_wait(&fixture.runtime.join("boot.wake")).trim(), "ndm");
}
