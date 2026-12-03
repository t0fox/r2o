//! Файл готовности для сторожа Telegram. Время сверяется с `/proc/uptime`.
//! PID, время запуска и идентификатор загрузки позволяют проверить, что запись
//! принадлежит текущему процессу.

use std::fs::OpenOptions;
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

pub const HEALTH_MAGIC: &str = "D2KH1"; // Формат записи, совместимый со старыми сторожами.

pub struct HealthWriter {
    path: PathBuf,
    start_ticks: u64,
    boot_id: String,
    last_memory: std::sync::Mutex<u64>,
}

impl HealthWriter {
    pub fn new(path: PathBuf) -> io::Result<Self> {
        Ok(Self {
            path,
            start_ticks: self_start_ticks()?,
            boot_id: boot_id()?,
            last_memory: std::sync::Mutex::new(0),
        })
    }

    /// Записать heartbeat атомарной заменой, как C `rename`.
    pub fn write(&self, connected: bool, ready: bool, external: bool) -> io::Result<()> {
        let heartbeat_ms = uptime_ms()?;
        let body = format!(
            "{HEALTH_MAGIC} {} {} {} {} {} {} - {} {} {}\n",
            std::process::id(),
            self.start_ticks,
            heartbeat_ms,
            self.boot_id,
            r2o_core::control::RELEASE_ID,
            r2o_core::control::PROTOCOL_VERSION,
            u8::from(connected),
            u8::from(ready),
            u8::from(external),
        );
        let temporary = PathBuf::from(format!(
            "{}.tmp.{}",
            self.path.display(),
            std::process::id()
        ));
        let _ = std::fs::remove_file(&temporary);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        std::io::Write::write_all(&mut file, body.as_bytes())?;
        drop(file);
        match std::fs::rename(&temporary, &self.path) {
            Ok(()) => {
                r2o_core::memory_diagnostics::from_heartbeat(
                    &self.path,
                    self.start_ticks,
                    heartbeat_ms,
                    &mut self
                        .last_memory
                        .lock()
                        .expect("memory heartbeat clock lock"),
                );
                Ok(())
            }
            Err(error) => {
                let _ = std::fs::remove_file(&temporary);
                Err(error)
            }
        }
    }
}

/// Поле 22 `/proc/<pid>/stat` — время старта процесса в тиках.
fn self_start_ticks() -> io::Result<u64> {
    let stat = std::fs::read_to_string("/proc/self/stat")?;
    stat_start_ticks(&stat).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "stat"))
}

fn stat_start_ticks(stat: &str) -> Option<u64> {
    let tail = stat.rsplit_once(')')?.1;
    let ticks = tail.split_whitespace().nth(19)?;
    ticks.parse().ok()
}

fn boot_id() -> io::Result<String> {
    Ok(std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned())
}

fn uptime_ms() -> io::Result<u64> {
    let uptime = std::fs::read_to_string("/proc/uptime")?;
    let seconds: f64 = uptime
        .split_whitespace()
        .next()
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "uptime"))?;
    Ok((seconds * 1000.0).round() as u64)
}

#[cfg(test)]
mod tests {
    use super::{HEALTH_MAGIC, HealthWriter, stat_start_ticks};

    #[test]
    fn parses_start_ticks_after_process_name_with_spaces_and_parentheses() {
        let mut fields = vec!["S".to_owned()];
        for index in 4..=22 {
            fields.push(index.to_string());
        }
        let stat = format!("42 (r2o (tg)) {}", fields.join(" "));
        assert_eq!(stat_start_ticks(&stat), Some(22));
        assert_eq!(stat_start_ticks("42 (tg) S"), None);
    }

    #[test]
    fn writes_heartbeat_line_with_expected_field_count() {
        let path = std::env::temp_dir().join(format!(
            "r2o-tg-health-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let writer = HealthWriter::new(path.clone()).unwrap();
        writer.write(true, true, false).unwrap();
        let line = std::fs::read_to_string(&path).unwrap();
        let fields: Vec<&str> = line.trim_end().split(' ').collect();
        assert_eq!(fields.len(), 11);
        assert_eq!(fields[0], HEALTH_MAGIC);
        assert_eq!(fields[1], std::process::id().to_string());
        assert!(fields[2].parse::<u64>().is_ok());
        assert!(fields[3].parse::<u64>().is_ok());
        assert!(!fields[4].is_empty());
        assert_eq!(fields[7], "-");
        assert_eq!(fields[8], "1");
        assert_eq!(fields[9], "1");
        assert_eq!(fields[10], "0");
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&path).unwrap().permissions(),
        );
        assert_eq!(mode & 0o777, 0o600);
        std::fs::remove_file(&path).unwrap();
    }
}
