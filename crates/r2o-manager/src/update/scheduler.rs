use super::*;
use std::process::{Child, Command, Stdio};

#[cfg(unix)]
fn local_window(start: u16, end: u16) -> Option<u32> {
    let now = unsafe { libc::time(std::ptr::null_mut()) };
    if now < 0 {
        return None;
    }
    let mut time = std::mem::MaybeUninit::<libc::tm>::uninit();
    if unsafe { libc::localtime_r(&now, time.as_mut_ptr()) }.is_null() {
        return None;
    }
    let time = unsafe { time.assume_init() };
    window(
        time.tm_year + 1900,
        time.tm_mon + 1,
        time.tm_mday,
        time.tm_hour,
        time.tm_min,
        start,
        end,
    )
}

#[cfg(any(unix, test))]
fn window(
    year: i32,
    month: i32,
    day: i32,
    hour: i32,
    minute: i32,
    start: u16,
    end: u16,
) -> Option<u32> {
    let start = i32::from(start);
    let end = i32::from(end);
    let now = hour * 60 + minute;
    (start < end && now >= start && now < end).then(|| (year * 10_000 + month * 100 + day) as u32)
}

#[cfg(not(unix))]
fn local_window(_start: u16, _end: u16) -> Option<u32> {
    None
}

fn claim_day(root: &Path, day: u32) -> Result<bool, UpdateError> {
    let _lock = UpdateLock::named(root, "update-schedule.lock", true)?;
    let marker = root.join("state/update-night.json");
    let previous = read_bounded(&marker, 128)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
    if previous.is_some_and(|p| p["date"] == day) {
        return Ok(false);
    }
    write_json(root, "update-night.json", &json!({"date":day}))?;
    Ok(true)
}

pub fn run_update_schedule(
    root: &Path,
    adapter: &Path,
    default_auto: bool,
) -> Result<(), UpdateError> {
    set_auto_update(root, default_auto)?;
    let log_path = root.join("log/update-scheduler.log");
    if let Err(error) = lifecycle::maintain_committed_release(root, adapter) {
        if let Ok(mut log) = OpenOptions::new().create(true).append(true).open(&log_path) {
            let _ = writeln!(log, "r2o-manager: обслуживание активного выпуска: {error}");
        } else {
            eprintln!("r2o-manager: обслуживание активного выпуска: {error}");
        }
    }
    let mut children: Vec<Child> = Vec::new();
    loop {
        children.retain_mut(|child| child.try_wait().is_ok_and(|status| status.is_none()));
        let state = match read_state(root) {
            Ok(state) => state,
            Err(error) => {
                eprintln!("r2o-manager: расписание обновлений: {error}");
                std::thread::sleep(Duration::from_secs(60));
                continue;
            }
        };
        let (start, end) = auto_window_bounds(&state);
        if let Some(day) = local_window(start, end) {
            match claim_day(root, day) {
                Ok(true) => {
                    if let Ok(path) = crate::active_component_path(root, "r2o-telegram") {
                        let refresh = refresh_lists_command(root, &path);
                        if let Ok(child) = spawn_logged(refresh, &log_path) {
                            children.push(child);
                        }
                    }
                    let auto = state["auto"].as_bool().unwrap_or(default_auto);
                    let mut update = Command::new(root.join("r2o-manager"));
                    update
                        .args([
                            if auto {
                                "update-install-auto"
                            } else {
                                "update-check"
                            },
                            "--root",
                        ])
                        .arg(root);
                    if auto {
                        update.arg("--service").arg(adapter);
                    }
                    if let Ok(child) = spawn_logged(update, &log_path) {
                        children.push(child);
                    }
                }
                Ok(false) => (),
                Err(error) => eprintln!("r2o-manager: расписание обновлений: {error}"),
            }
        }
        std::thread::sleep(Duration::from_secs(60));
    }
}

fn refresh_lists_command(root: &Path, path: &Path) -> Command {
    let warp_installed = root
        .join("modules/warp/current/r2o-warp")
        .symlink_metadata()
        .is_ok_and(|meta| meta.is_file());
    let mut refresh = Command::new(path);
    refresh
        .arg("--refresh-lists")
        .env("R2O_DIR", root)
        .env("R2O_LISTS_EXCLUDE_META", "1")
        .env(
            "R2O_LISTS_REFRESH_WARP",
            if warp_installed { "1" } else { "0" },
        );
    refresh
}

pub(super) fn spawn_logged(mut command: Command, log: &Path) -> io::Result<Child> {
    let file = OpenOptions::new().create(true).append(true).open(log)?;
    command
        .stdin(Stdio::null())
        .stdout(file.try_clone()?)
        .stderr(file);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    command.spawn()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheduler_uses_nightly_window() {
        assert_eq!(window(2026, 11, 22, 2, 59, 180, 300), None);
        assert_eq!(window(2026, 11, 22, 3, 0, 180, 300), Some(20261122));
        assert_eq!(window(2026, 11, 22, 4, 59, 180, 300), Some(20261122));
        assert_eq!(window(2026, 11, 22, 5, 0, 180, 300), None);
    }

    #[test]
    fn scheduler_honors_the_saved_window_in_minutes() {
        assert_eq!(window(2026, 11, 22, 1, 29, 90, 150), None);
        assert_eq!(window(2026, 11, 22, 1, 30, 90, 150), Some(20261122));
        assert_eq!(window(2026, 11, 22, 2, 29, 90, 150), Some(20261122));
        assert_eq!(window(2026, 11, 22, 2, 30, 90, 150), None);
        assert_eq!(window(2026, 11, 22, 23, 0, 60, 60), None);
        let state = json!({"auto_start": 225, "auto_end": 285});
        assert_eq!(auto_window_bounds(&state), (225, 285));
        assert_eq!(auto_window_bounds(&json!({})), DEFAULT_AUTO_WINDOW);
        assert_eq!(
            auto_window_bounds(&json!({"auto_start": 300, "auto_end": 180})),
            DEFAULT_AUTO_WINDOW
        );
    }

    #[test]
    fn scheduler_claims_the_date_only_once() {
        let tmp = super::super::tests::TestDir::new();
        assert!(claim_day(&tmp.0, 20261122).unwrap());
        assert!(!claim_day(&tmp.0, 20261122).unwrap());
        assert!(claim_day(&tmp.0, 20261123).unwrap());
    }

    #[test]
    fn scheduler_reuses_the_lists_process_and_refreshes_only_installed_warp() {
        let tmp = super::super::tests::TestDir::new();
        let telegram = tmp.0.join("r2o-telegram");
        let check = |expected| {
            let command = refresh_lists_command(&tmp.0, &telegram);
            assert_eq!(command.get_args().collect::<Vec<_>>(), ["--refresh-lists"]);
            let env: std::collections::BTreeMap<_, _> = command.get_envs().collect();
            assert_eq!(
                env[std::ffi::OsStr::new("R2O_DIR")],
                Some(tmp.0.as_os_str())
            );
            assert_eq!(
                env[std::ffi::OsStr::new("R2O_LISTS_REFRESH_WARP")],
                Some(std::ffi::OsStr::new(expected))
            );
        };
        check("0");
        let active = tmp.0.join("modules/warp/current");
        fs::create_dir_all(&active).unwrap();
        fs::write(active.join("r2o-warp"), b"fixture").unwrap();
        check("1");
    }
}
