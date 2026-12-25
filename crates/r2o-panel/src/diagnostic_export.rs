use serde_json::{Value, json};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const REPORT_MAX: u64 = 448 * 1024;
const RUNTIME_MAX: u64 = 320 * 1024;
const EXPORT_WAIT: Duration = Duration::from_millis(1800);
const MIN_REQUEST_INTERVAL: Duration = Duration::from_secs(15);
static REFRESH: Mutex<()> = Mutex::new(());

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn read(dir: &Path, filename: &str, max_len: u64) -> Result<Value, &'static str> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(dir.join(filename)).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            "missing"
        } else {
            "open_failed"
        }
    })?;
    let meta = file.metadata().map_err(|_| "stat_failed")?;
    if !meta.is_file() || meta.len() > max_len {
        return Err("wrong_file_type_or_size");
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(max_len + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "read_failed")?;
    if bytes.len() as u64 > max_len {
        return Err("snapshot_too_large");
    }
    serde_json::from_slice::<Value>(&bytes)
        .ok()
        .filter(Value::is_object)
        .ok_or("invalid_snapshot")
}

fn request(dir: &Path, id: u64) -> io::Result<()> {
    #[cfg(unix)]
    let _guard = {
        let file = File::open(dir)?;
        file.try_lock()?;
        file
    };
    if !super::diagnostics_enabled(dir) || super::diagnostics_paused(dir) == "true" {
        return Err(io::Error::other("сбор диагностики остановлен"));
    }
    let current = dir.join("refresh.request");
    let temp = dir.join(format!("refresh.{id}.new"));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp)?;
    let result = writeln!(file, "{id}").and_then(|_| fs::rename(&temp, current));
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

// Контроллер публикует путем переименования. Повторно анализируйте большое кольцо только тогда,
// когда файл действительно изменился, а не при каждом опросе каждые 60 мс.
fn revision(path: &Path) -> Option<(u64, u64, SystemTime)> {
    let meta = fs::symlink_metadata(path).ok().filter(|m| m.is_file())?;
    #[cfg(unix)]
    let inode = std::os::unix::fs::MetadataExt::ino(&meta);
    #[cfg(not(unix))]
    let inode = 0;
    Some((inode, meta.len(), meta.modified().ok()?))
}

fn wait_for_reports(dir: &Path, id: u64, started: Instant) -> Result<(), &'static str> {
    let mut pending = [
        ("runtime.json", RUNTIME_MAX, "runtime_timeout"),
        ("report.json", REPORT_MAX, "primary_timeout"),
        ("report6.json", REPORT_MAX, "ipv6_timeout"),
    ]
    .map(|(name, limit, reason)| {
        let version = revision(&dir.join(name));
        let done = name == "report6.json" && version.is_none();
        (name, limit, reason, version, done)
    });
    request(dir, id).map_err(|_| "request_write_failed")?;
    loop {
        for (name, limit, _, version, done) in &mut pending {
            if *done {
                continue;
            }
            let current = revision(&dir.join(*name));
            if current != *version {
                *version = current;
                *done = read(dir, name, *limit)
                    .is_ok_and(|value| value["request_id"].as_u64() == Some(id));
            }
        }
        let Some((_, _, reason, _, _)) = pending.iter().find(|row| !row.4) else {
            return Ok(());
        };
        let remaining = EXPORT_WAIT.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(reason);
        }
        std::thread::sleep(remaining.min(Duration::from_millis(60)));
    }
}

fn refresh(dir: &Path, paused: bool) -> Value {
    let started = Instant::now();
    let previous = read(dir, "runtime.json", RUNTIME_MAX).ok();
    let previous_age = previous
        .as_ref()
        .and_then(|data| age(&data["finished_at_ms"], unix_ms()));
    let (status, reason, request_id) = if paused {
        ("unavailable", Some("collection_paused"), None)
    } else if let Ok(_guard) = REFRESH.try_lock() {
        let id = unix_ms();
        let result = if fs::symlink_metadata(dir.join("refresh.request"))
            .and_then(|meta| meta.modified())
            .ok()
            .and_then(|time| time.elapsed().ok())
            .is_some_and(|elapsed| elapsed < MIN_REQUEST_INTERVAL)
        {
            ("unavailable", Some("request_rate_limited"), None)
        } else {
            match wait_for_reports(dir, id, started) {
                Ok(()) => ("ok", None, Some(id)),
                Err("request_write_failed") => ("unavailable", Some("request_write_failed"), None),
                Err(reason) => ("timeout", Some(reason), Some(id)),
            }
        };
        result
    } else {
        ("unavailable", Some("another_export_is_refreshing"), None)
    };
    json!({
        "status":status,"reason":reason,"request_id":request_id,
        "wait_ms":started.elapsed().as_millis(),"previous_age_ms":previous_age,
    })
}

fn age(timestamp: &Value, now: u64) -> Option<u64> {
    now.checked_sub(timestamp.as_u64()?)
}

fn annotate(value: &mut Value, now: u64, max_age: u64) {
    let sample_age = age(&value["collected_at_ms"], now);
    value["age_ms"] = json!(sample_age);
    if value["status"].is_null() || value["status"] == "ok" {
        value["status"] = json!(match sample_age {
            Some(age) if age <= max_age => "ok",
            Some(_) => "stale",
            None => "unavailable",
        });
        if sample_age.is_none() {
            value["reason"] = json!("clock_or_timestamp_unavailable");
        }
    }
}

fn process_matches(pid: &Value, ticks: &Value) -> Option<bool> {
    let path = format!("/proc/{}/stat", pid.as_u64().filter(|pid| *pid != 0)?);
    let start_ticks = ticks.as_u64()?;
    let stat = match fs::read_to_string(path) {
        Ok(stat) => stat,
        Err(error) if cfg!(target_os = "linux") && error.kind() == io::ErrorKind::NotFound => {
            return Some(false);
        }
        Err(_) => return None,
    };
    let observed = stat
        .rsplit_once(')')?
        .1
        .split_ascii_whitespace()
        .nth(19)?
        .parse::<u64>()
        .ok()?;
    Some(observed == start_ticks)
}

fn controller(
    result: Result<&Value, &&'static str>,
    filename: &str,
    now: u64,
    verify: bool,
) -> Value {
    match result {
        Ok(report) => {
            let captured = report["captured_at"]
                .as_u64()
                .map(|time| time.saturating_mul(1000));
            let elapsed = captured.and_then(|time| now.checked_sub(time));
            let identity = verify
                .then(|| {
                    process_matches(&report["controller_pid"], &report["controller_start_ticks"])
                })
                .flatten();
            let (status, reason) = match (elapsed, identity) {
                (_, Some(false)) => ("stale", Some("process_changed")),
                (Some(age), _) if age > 75_000 => ("stale", Some("snapshot_too_old")),
                (None, _) => ("unavailable", Some("clock_or_timestamp_unavailable")),
                (_, None) if verify => ("unavailable", Some("process_identity_unavailable")),
                _ => ("ok", None),
            };
            json!({
                "status":status,"reason":reason,"process_identity_confirmed":identity,
                "source":filename,"captured_at_ms":captured,"age_ms":elapsed,"request_id":report["request_id"],
                "family":report["family"],"pid":report["controller_pid"],
                "start_ticks":report["controller_start_ticks"],"collection":report["collection"],
                "counters":report["counters"],
            })
        }
        Err(reason) => json!({"status":"unavailable","reason":reason,"source":filename}),
    }
}

pub(super) fn collect(dir: &Path, download: bool, paused: bool) -> Option<Value> {
    let requested = download.then(|| refresh(dir, paused));
    let now = unix_ms();
    let primary = read(dir, "report.json", REPORT_MAX);
    let secondary = read(dir, "report6.json", REPORT_MAX);
    if primary.is_err() && secondary.is_err() && !download {
        return None;
    }
    let controller_reports = json!({
        "primary":controller(primary.as_ref(),"report.json",now,download),
        "ipv6":controller(secondary.as_ref(),"report6.json",now,download),
    });
    let mut result = primary.unwrap_or_else(|_| json!({"schema":2,"enabled":true}));
    if let Ok(mut side) = secondary {
        if let Some(extra) = side["events"].as_array_mut() {
            if !result["events"].is_array() {
                result["events"] = json!([]);
            }
            if let Some(events) = result["events"].as_array_mut() {
                events.append(extra);
                events.sort_by_key(|event| event["at"].as_u64());
            }
        }
        if let Some(object) = side.as_object_mut() {
            object.remove("events");
        }
        result["ipv6_controller"] = side;
    }
    let mut runtime = read(dir, "runtime.json", RUNTIME_MAX);
    if let Ok(data) = runtime.as_mut() {
        let identity = process_matches(&data["collector_pid"], &data["collector_start_ticks"]);
        if let Some(families) = data["datapath"].as_array_mut() {
            for block in families {
                if let Some(delta) = age(&block["checked_at_ms"], now) {
                    if let Some(age) = block["age_ms"].as_u64() {
                        let total = age.saturating_add(delta);
                        block["age_ms"] = json!(total);
                        if block["status"] == "ok" && total > 15_000 {
                            block["status"] = json!("stale");
                            block["reason"] = json!("snapshot_too_old");
                        }
                    }
                }
            }
        }
        if download {
            data["process_identity_confirmed"] = json!(identity);
            data["status"] = json!(match identity {
                Some(false) => "stale",
                Some(true) => "ok",
                None => "unavailable",
            });
            data["reason"] = json!(match identity {
                Some(false) => Some("collector_changed"),
                Some(true) => None,
                None => Some("process_identity_unavailable"),
            });
            for (name, ttl) in [
                ("resources", 35_000),
                ("platform", 90_000),
                ("installation", 90_000),
            ] {
                if let Some(block) = data.get_mut(name).filter(|block| block.is_object()) {
                    annotate(block, now, ttl);
                    if identity == Some(false) && block["status"] == "ok" {
                        block["status"] = json!("stale");
                        block["reason"] = json!("collector_changed");
                    }
                    if let Some(previous) =
                        block.get_mut("previous").filter(|block| block.is_object())
                    {
                        annotate(previous, now, ttl);
                    }
                }
            }
            if let Some(platform) = data.get("platform").filter(|block| block.is_object())
                && let Some(pipeline) = result
                    .get_mut("observation_pipeline")
                    .filter(|block| block.is_object())
            {
                let previous = pipeline["firewall"]["state"].take();
                pipeline["firewall"] = json!({
                    "status":platform["status"],"reason":platform["reason"],"source":platform["source"],
                    "sample_age_s":platform["age_ms"].as_u64().map(|age| age / 1000),
                    "active_marker":platform["active_marker"],
                    "state": if platform["status"] == "unavailable" { previous } else { platform.clone() },
                });
            }
        } else if identity == Some(true) {
            // Для прямой трансляции требуется только видеокольцо. Не копируйте весь подробный отчет
            // системы в каждый ответ истории.
            if let Some(families) = data["datapath"].as_array_mut() {
                let rows: Vec<_> = families
                    .iter_mut()
                    .filter_map(|row| {
                        let evidence = row.get_mut("state")?.get_mut("flow_evidence")?;
                        let video = evidence.get_mut("video")?.take();
                        let at = evidence["snapshot_at_monotonic_ms"].take();
                        Some(json!({
                            "family":row["family"],"status":row["status"],"age_ms":row["age_ms"],
                            "state":{"flow_evidence":{"snapshot_at_monotonic_ms":at,"video":video}}
                        }))
                    })
                    .collect();
                if !rows.is_empty() {
                    result["runtime"] = json!({"datapath":rows});
                }
            }
        }
    }
    if download {
        result["runtime"] =
            runtime.unwrap_or_else(|reason| json!({"status":"unavailable","reason":reason}));
    }
    result["controller_reports"] = controller_reports;
    result["exported_at_ms"] = json!(now);
    if let Some(requested) = requested {
        result["refresh"] = requested;
    }
    Some(result)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    fn diagnostic_dir(test: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("r2o-panel-{test}-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join("enabled"))
            .unwrap();
        dir
    }

    fn publish(dir: &Path, file: &str, data: Value) {
        let next = dir.join(format!("{file}.new"));
        fs::write(&next, data.to_string()).unwrap();
        fs::rename(next, dir.join(file)).unwrap();
    }

    #[test]
    fn download_requires_matching_controller_and_runtime_replies() {
        let dir = diagnostic_dir("refresh");
        let fixture = dir.clone();
        publish(&dir, "report.json", json!({"captured_at":1}));
        publish(&dir, "report6.json", json!({"captured_at":1}));
        let worker = std::thread::spawn(move || {
            let start = Instant::now();
            let id = loop {
                if let Ok(id) = fs::read_to_string(fixture.join("refresh.request")) {
                    break id.trim().parse::<u64>().unwrap();
                }
                assert!(start.elapsed() < Duration::from_secs(3));
                std::thread::sleep(Duration::from_millis(5));
            };
            publish(&fixture, "runtime.json", json!({"request_id":id}));
            publish(&fixture, "report.json", json!({"request_id":id-1}));
            std::thread::sleep(Duration::from_millis(100));
            publish(
                &fixture,
                "report.json",
                json!({"request_id":id,"captured_at":unix_ms()/1000,"events":[{"at":7}]}),
            );
            std::thread::sleep(Duration::from_millis(100));
            publish(
                &fixture,
                "report6.json",
                json!({"request_id":id,"captured_at":unix_ms()/1000,"events":[{"at":8}]}),
            );
        });
        let result = collect(&dir, true, false).unwrap();
        worker.join().unwrap();
        assert_eq!(result["refresh"]["status"], "ok");
        let id = &result["refresh"]["request_id"];
        assert!(id.is_u64());
        for key in ["ipv6", "primary"] {
            assert_eq!(result["controller_reports"][key]["request_id"], *id);
        }
        assert_eq!(result["events"].as_array().unwrap().len(), 2);
        assert_eq!(refresh(&dir, false)["reason"], "request_rate_limited");
        assert_eq!(refresh(&dir, true)["reason"], "collection_paused");
        assert_eq!(
            wait_for_reports(&dir, 999, Instant::now() - EXPORT_WAIT),
            Err("runtime_timeout")
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn live_report_only_adds_video_evidence_and_checks_age() {
        let dir = diagnostic_dir("video-age");
        let pid = std::process::id();
        let stat = fs::read_to_string("/proc/self/stat").unwrap();
        let ticks = stat
            .rsplit_once(')')
            .unwrap()
            .1
            .split_whitespace()
            .nth(19)
            .unwrap()
            .parse::<u64>()
            .unwrap();
        publish(
            &dir,
            "report.json",
            json!({"captured_at":unix_ms()/1000-99}),
        );
        publish(
            &dir,
            "runtime.json",
            json!({
                "collector_pid":pid,"collector_start_ticks":ticks,"installation":{"private":true},
                "datapath":[{"family":4,"checked_at_ms":unix_ms()-16000,"age_ms":100,"status":"ok",
                             "state":{"flow_evidence":{"snapshot_at_monotonic_ms":800,"video":{"rows":[{"target":"cdn.example"}]},"journal":[{"other":1}]}}}]
            }),
        );
        let report = collect(&dir, false, false).unwrap();
        assert_eq!(report["controller_reports"]["primary"]["status"], "stale");
        assert!(report["runtime"]["installation"].is_null());
        let row = &report["runtime"]["datapath"][0];
        assert_eq!(row["status"], "stale");
        assert!(row["state"]["flow_evidence"]["journal"].is_null());
        assert_eq!(
            row["state"]["flow_evidence"]["video"]["rows"][0]["target"],
            "cdn.example"
        );
        assert!(!dir.join("refresh.request").exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
