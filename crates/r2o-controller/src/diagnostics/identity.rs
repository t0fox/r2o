//! Сверка выпуска и запущенных образов вне цикла обработки событий.

use super::process_memory;
use r2o_core::memory_diagnostics::{IDENTITY_END, IDENTITY_START};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

const COMPONENTS: &[(&str, &[&str])] = &[
    (
        "r2o-controller",
        &[
            "r2o-controller.pid",
            "r2o-controller4.pid",
            "r2o-controller6.pid",
        ],
    ),
    (
        "r2o-datapath",
        &["r2o-datapath.pid", "r2o-datapath4.pid", "r2o-datapath6.pid"],
    ),
    ("r2o-panel", &["r2o-panel.pid"]),
    ("r2o-telegram", &["r2o-telegram.pid"]),
    ("r2o-manager", &[]),
    ("r2o-fetch", &[]),
    ("r2o-detect", &[]),
];
const ROUTER_FILES: &[&str] = &[
    "S99r2o",
    "openwrt-init",
    "r2o-firewall.sh",
    "r2o-firewall-watchdog.sh",
    "r2o-ppe-deoffload.sh",
    "r2o-telegram-watchdog.sh",
    "r2o-update-scheduler.sh",
];
const ELF_LIMIT: u64 = 128 * 1024 * 1024;
const IDENTITY_LIMIT: usize = 4096;
const CACHE_LIMIT: usize = 32;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct FileIdentity {
    dev: u64,
    inode: u64,
    bytes: u64,
    changed: (i64, i64),
}

impl From<&Metadata> for FileIdentity {
    fn from(file: &Metadata) -> Self {
        Self {
            dev: file.dev(),
            inode: file.ino(),
            bytes: file.len(),
            changed: (file.ctime(), file.ctime_nsec()),
        }
    }
}

struct Binary {
    sha256: String,
    build: Option<Value>,
}

#[derive(Default)]
pub(super) struct Identity {
    files: HashMap<FileIdentity, Binary>,
    hash_images: bool,
}

fn build_fields(window: &[u8]) -> Option<Value> {
    let start = memchr::memmem::find(window, IDENTITY_START)? + IDENTITY_START.len();
    let window = &window[start..][..(window.len() - start).min(IDENTITY_LIMIT)];
    let end = memchr::memmem::find(window, IDENTITY_END)?;
    let text = std::str::from_utf8(&window[..end]).ok()?;
    let mut fields = serde_json::Map::new();
    for line in text.lines() {
        let (key, value) = line.split_once('=')?;
        if !matches!(
            key,
            "release"
                | "version"
                | "git_sha"
                | "target"
                | "rustc"
                | "toolchain"
                | "allocator"
                | "profile"
        ) || value.len() > 256
            || value.chars().any(char::is_control)
            || fields.contains_key(key)
        {
            return None;
        }
        let value = if key == "git_sha" {
            (matches!(value.len(), 40 | 64) && value.bytes().all(|b| b.is_ascii_hexdigit()))
                .then_some(value)
        } else {
            (!value.is_empty()).then_some(value)
        };
        fields.insert(key.into(), json!(value));
    }
    for key in [
        "release",
        "version",
        "git_sha",
        "toolchain",
        "allocator",
        "profile",
        "rustc",
    ] {
        fields.entry(key).or_insert(Value::Null);
    }
    let target = fields.get("target")?.as_str()?;
    let architecture = target.split('-').next().unwrap_or_default().to_owned();
    fields.insert("architecture".into(), json!(architecture));
    Some(Value::Object(fields))
}

fn digest(file: &mut File) -> io::Result<Binary> {
    let mut hash = Sha256::new();
    let mut build = None;
    let mut buffer = vec![0; 65536 + IDENTITY_LIMIT];
    let mut carry = 0;
    let mut limited = file.take(ELF_LIMIT + 1);
    loop {
        let read = limited.read(&mut buffer[carry..])?;
        if read == 0 {
            break;
        }
        hash.update(&buffer[carry..carry + read]);
        if build.is_none() {
            let mut candidate = &buffer[..carry + read];
            while let Some(index) = memchr::memmem::find(candidate, IDENTITY_START) {
                if let Some(fields) = build_fields(&candidate[index..]) {
                    build = Some(fields);
                    break;
                }
                candidate = &candidate[index + IDENTITY_START.len()..];
            }
        }
        let filled = carry + read;
        carry = filled.min(IDENTITY_LIMIT);
        buffer.copy_within(filled - carry..filled, 0);
    }
    if limited.limit() == 0 {
        return Err(io::Error::other("исполняемый файл превышает предел чтения"));
    }
    Ok(Binary {
        sha256: format!("{:x}", hash.finalize()),
        build,
    })
}

fn empty(reason: &'static str) -> Value {
    json!({"status":"unavailable","reason":reason})
}

impl Identity {
    fn inspect(&mut self, path: &Path) -> io::Result<Value> {
        let mut file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)?;
        let initial = file.metadata()?;
        if !initial.is_file() || initial.len() == 0 || initial.len() > ELF_LIMIT {
            return Err(io::Error::other(
                "неподдерживаемый тип или размер исполняемого файла",
            ));
        }
        let key = FileIdentity::from(&initial);
        if !self.files.contains_key(&key) {
            if !self.hash_images {
                return Ok(json!({
                    "status":"ok","device":key.dev,"inode":key.inode,"bytes":key.bytes,
                    "sha256":null,"sha256_status":"pending_export","build":null,
                    "build_status":"pending_export",
                }));
            }
            let binary = digest(&mut file)?;
            if FileIdentity::from(&file.metadata()?) != key {
                return Err(io::Error::other("исполняемый файл изменился при чтении"));
            }
            if self.files.len() >= CACHE_LIMIT {
                self.files.clear();
            }
            self.files.insert(key, binary);
        }
        let binary = &self.files[&key];
        Ok(json!({
            "status":"ok","device":key.dev,"inode":key.inode,"bytes":key.bytes,
            "sha256":binary.sha256,"sha256_status":"ok","build":binary.build,
            "build_status": if binary.build.is_some() {"ok"} else {"missing_embedded_metadata"}
        }))
    }

    fn running(
        &mut self,
        proc: &Path,
        run: &Path,
        component: &str,
        pidfile: &str,
        installed: &Value,
        slots: Option<&Path>,
        manifest: &Value,
        uptime_ticks: Option<u64>,
    ) -> Value {
        let path = run.join(pidfile);
        let mut value = json!({"pidfile":pidfile});
        let pid = match super::read_number(&path).filter(|pid| *pid > 0 && *pid <= i32::MAX as u64)
        {
            Some(pid) => pid,
            None => {
                value["status"] = json!(if path.exists() {
                    "invalid_pidfile"
                } else {
                    "missing_pidfile"
                });
                return value;
            }
        };
        value["pid"] = json!(pid);
        let base = proc.join(pid.to_string());
        let executable = base.join("exe");
        let Some(ticks) = process_memory::start_ticks(&base) else {
            value["status"] = json!(if base.is_dir() {
                "proc_unavailable"
            } else {
                "stale_pidfile"
            });
            return value;
        };
        let Ok(observed) = fs::read_link(&executable) else {
            value["status"] = json!("executable_unavailable");
            return value;
        };
        let name = observed
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        let deleted = name.ends_with(" (deleted)");
        let name = name.strip_suffix(" (deleted)").unwrap_or(name);
        let expected = name == component
            || name
                .strip_prefix(component)
                .is_some_and(|tail| tail.starts_with("-linux-"));
        value["path"] = json!(observed);
        value["deleted"] = json!(deleted);
        value["start_ticks"] = json!(ticks);
        value["uptime_ms"] = json!(
            uptime_ticks
                .and_then(|now| now.checked_sub(ticks))
                .zip(process_memory::cpu_ticks_per_second())
                .map(|(ticks, hz)| ticks.saturating_mul(1000) / hz)
        );
        if !expected {
            value["status"] = json!("stale_pidfile");
            return value;
        }
        let binary = self.inspect(&executable);
        if process_memory::start_ticks(&base) != Some(ticks)
            || fs::read_link(&executable).ok().as_ref() != Some(&observed)
            || super::read_number(&path) != Some(pid)
            || binary.as_ref().is_ok_and(|binary| {
                fs::metadata(&executable).map_or(true, |file| {
                    binary["device"].as_u64() != Some(file.dev())
                        || binary["inode"].as_u64() != Some(file.ino())
                })
            })
        {
            return json!({"pidfile":pidfile,"pid":pid,"status":"process_changed"});
        }
        let binary = binary.unwrap_or_else(|error| {
            json!({"status":"unavailable","reason":"image_read_failed","error":error.to_string()})
        });
        let matches_installed = binary["sha256"]
            .as_str()
            .zip(installed["sha256"].as_str())
            .map(|(running, installed)| running == installed);
        let in_current_slot = slots.map(|slot| observed.starts_with(slot));
        value["status"] = json!(match (deleted, in_current_slot, matches_installed) {
            (true, _, _) => "deleted_executable",
            (_, Some(false), _) => "old_or_foreign_slot",
            (_, _, Some(false)) => "image_mismatch",
            (_, _, Some(true)) => "ok",
            _ => "unverified",
        });
        value["matches_installed"] = json!(matches_installed);
        value["in_active_slot"] = json!(in_current_slot);
        value["manifest"] = json!(manifest_status(manifest, component, name, &binary));
        value["image"] = binary;
        value
    }

    pub(super) fn collect(
        &mut self,
        proc: &Path,
        run: &Path,
        root: &Path,
        hash_images: bool,
    ) -> Value {
        self.hash_images = hash_images;
        let slots = r2o_manager::read_install_slots(root);
        let architecture = r2o_manager::read_install_architecture(root).ok().flatten();
        let release = slots
            .as_ref()
            .ok()
            .and_then(|slots| slots.as_ref())
            .map(|slot| slot.current.as_str());
        let slot = release.map(|release| root.join("releases").join(release));
        let manifest = slot
            .as_ref()
            .and_then(|slot| {
                read_manifest(
                    &slot.join("router/diagnostic-manifest.json"),
                    release?,
                    architecture.as_deref()?,
                )
            })
            .unwrap_or(Value::Null);
        let uptime_ticks = (|| {
            let uptime = fs::read_to_string(proc.join("uptime")).ok()?;
            let seconds = uptime
                .split_ascii_whitespace()
                .next()?
                .parse::<f64>()
                .ok()?;
            let hz = process_memory::cpu_ticks_per_second()?;
            Some((seconds * hz as f64) as u64)
        })();
        let mut releases = HashSet::new();
        let mut digests: HashMap<&str, HashSet<String>> = HashMap::new();
        let mut missing = 0;
        let mut components = Vec::new();
        for &(name, pidfiles) in COMPONENTS {
            let mut installed = r2o_manager::active_component_path(root, name)
                .ok()
                .map_or_else(|| empty("installed_file_missing"), |path| {
                    let mut binary = self.inspect(&path).unwrap_or_else(|error| {
                        json!({"status":"unavailable","reason":"image_read_failed","error":error.to_string()})
                    });
                    binary["manifest"] = json!(manifest_status(&manifest, name,
                        path.file_name().and_then(|name| name.to_str()).unwrap_or_default(), &binary));
                    binary["path"] = json!(path);
                    binary
                });
            if release.is_none() {
                installed = empty("active_release_unavailable");
            }
            missing += usize::from(installed["status"] != "ok");
            let running: Vec<_> = pidfiles
                .iter()
                .filter(|pidfile| run.join(pidfile).exists())
                .map(|pidfile| {
                    let row = self.running(
                        proc,
                        run,
                        name,
                        pidfile,
                        &installed,
                        slot.as_deref(),
                        &manifest,
                        uptime_ticks,
                    );
                    if let Some(release) = row["image"]["build"]["release"].as_str() {
                        releases.insert(release.to_owned());
                    }
                    if let Some(hash) = row["image"]["sha256"].as_str() {
                        digests.entry(name).or_default().insert(hash.to_owned());
                    }
                    row
                })
                .collect();
            components.push(json!({
                "component":name,"installed":installed,"running":running,
                "process_status":if !running.is_empty() {"pidfiles_seen"} else if pidfiles.is_empty() {"on_demand"} else {"pidfiles_missing"},
            }));
        }
        let router_files = slot.as_ref().map(|slot| {
            ROUTER_FILES
                .iter()
                .map(|name| {
                    let path = slot.join("router").join(name);
                    let mut file = self
                        .inspect(&path)
                        .unwrap_or_else(|_| empty("installed_file_unavailable"));
                    let checksum_key = format!("router/{name}");
                    file["manifest"] = json!(manifest_status(&manifest, "", &checksum_key, &file));
                    file["path"] = json!(path);
                    file
                })
                .collect::<Vec<_>>()
        });
        let current_slot = r2o_manager::read_install_slots(root).ok().flatten();
        let changed =
            slots.is_ok() && current_slot.as_ref().map(|slot| slot.current.as_str()) != release;
        let stale_images = components
            .iter()
            .flat_map(|component| component["running"].as_array().into_iter().flatten())
            .filter(|row| {
                matches!(
                    row["status"].as_str(),
                    Some("old_or_foreign_slot" | "image_mismatch" | "deleted_executable")
                )
            })
            .count();
        json!({
            "status": if changed {"installation_changed"} else if slots.is_err() {"invalid_slots"} else if release.is_none() {"no_active_release"}
                      else if missing != 0 {"partial_installation"} else {"ok"},
            "root":root,"release":release,"architecture":architecture,
            "package_version":manifest["version"],"package_git_sha":manifest["git_sha"],
            "manifest_status": if manifest.is_null() {"unavailable"} else {"present"},
            "missing_or_unreadable_images":missing,
            "old_or_mismatched_running_images":stale_images,
            "mixed_running_releases": releases.len() > 1 || digests.values().any(|hashes| hashes.len() > 1),
            "components":components,"router_files":router_files,
        })
    }
}

fn read_manifest(path: &Path, release: &str, architecture: &str) -> Option<Value> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let bytes = super::read_bounded(file, 8192).ok()?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    (value["schema"] == 1 && value["release"] == release && value["architecture"] == architecture)
        .then_some(value)
}

fn manifest_status(manifest: &Value, component: &str, file: &str, image: &Value) -> &'static str {
    let Some(hash) = image["sha256"].as_str() else {
        return if image["sha256_status"] == "pending_export" {
            "pending_export"
        } else {
            "image_unavailable"
        };
    };
    let Some(expected) = manifest["sha256"][file].as_str() else {
        return "manifest_unavailable";
    };
    if hash == expected {
        return "match";
    }
    // Установщик может заменить applet жёсткой ссылкой на ELF контроллера.
    let architecture = manifest["architecture"].as_str().unwrap_or_default();
    let controller = format!("r2o-controller-linux-{architecture}");
    if matches!(
        component,
        "r2o-panel" | "r2o-telegram" | "r2o-manager" | "r2o-fetch" | "r2o-detect"
    ) && manifest["sha256"][controller].as_str() == Some(hash)
    {
        "match_controller_applet"
    } else {
        "mismatch"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn hashes_open_process_image_even_when_installed_file_differs() {
        let fixture = super::super::TestDir::new();
        let root = fixture.path();
        let proc = root.join("proc");
        let run = root.join("run");
        let slot = root.join("releases/current");
        fs::create_dir_all(proc.join("123")).unwrap();
        fs::create_dir_all(&run).unwrap();
        fs::create_dir_all(&slot).unwrap();
        fs::write(run.join("r2o-datapath.pid"), "123\n").unwrap();
        fs::write(
            proc.join("123/stat"),
            format!("123 (r2o-datapath) S {} 42 0 0\n", "0 ".repeat(18)),
        )
        .unwrap();
        let current = slot.join("r2o-datapath");
        fs::write(&current, b"current").unwrap();
        let old = root.join("r2o-datapath (deleted)");
        fs::write(
            &old,
            b"old\0R2O:BUILD:1\0target=mipsel-unknown-linux-musl\n\0R2O:END:1\0",
        )
        .unwrap();
        symlink(&old, proc.join("123/exe")).unwrap();
        let mut examiner = Identity::default();
        assert_eq!(
            examiner.inspect(&current).unwrap()["sha256_status"],
            "pending_export"
        );
        assert!(examiner.files.is_empty());
        examiner.hash_images = true;
        let installed = examiner.inspect(&current).unwrap();
        let running = examiner.running(
            &proc,
            &run,
            "r2o-datapath",
            "r2o-datapath.pid",
            &installed,
            Some(&slot),
            &Value::Null,
            None,
        );
        assert_eq!(running["status"], "deleted_executable");
        assert_eq!(running["matches_installed"], false);
        assert_eq!(running["image"]["build"]["architecture"], "mipsel");
        assert_eq!(examiner.files.len(), 2);
        examiner.inspect(&current).unwrap();
        assert_eq!(examiner.files.len(), 2);
        fs::write(run.join("r2o-datapath.pid"), "124\n").unwrap();
        let stale = examiner.running(
            &proc,
            &run,
            "r2o-datapath",
            "r2o-datapath.pid",
            &installed,
            Some(&slot),
            &Value::Null,
            None,
        );
        assert_eq!(stale["status"], "stale_pidfile");
    }
}
