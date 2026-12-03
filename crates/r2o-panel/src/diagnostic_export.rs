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
        } else if request(dir, id).is_err() {
            ("unavailable", Some("request_write_failed"), None)
        } else {
            loop {
                if read(dir, "runtime.json", RUNTIME_MAX)
                    .is_ok_and(|value| value["request_id"].as_u64() == Some(id))
                {
                    break ("ok", None, Some(id));
                }
                let remaining = EXPORT_WAIT.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    break (
                        "timeout",
                        Some("collector_did_not_respond_in_time"),
                        Some(id),
                    );
                }
                std::thread::sleep(remaining.min(Duration::from_millis(60)));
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
                "source":filename,"captured_at_ms":captured,"age_ms":elapsed,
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
    if download {
        let mut runtime = read(dir, "runtime.json", RUNTIME_MAX);
        if let Ok(data) = runtime.as_mut() {
            let identity = process_matches(&data["collector_pid"], &data["collector_start_ticks"]);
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
        }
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
