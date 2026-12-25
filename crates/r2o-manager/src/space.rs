use std::fs;
use std::io;
use std::path::Path;

const MIB: u64 = 1024 * 1024;
// Два атомарных снимка update.json до 16 КиБ и запас для меньших
// файлов журнала, слотов и их каталогов.
pub(crate) const TRANSACTION_BYTES: u64 = 64 * 1024;
// Метаданные новой транзакции записываются до освобождения резерва отката.
pub(crate) const STAGING_HEADROOM_BYTES: u64 = TRANSACTION_BYTES + 32 * 1024;

#[derive(Clone, Copy)]
pub(crate) struct Volume {
    pub available: u64,
    pub block: u64,
}

impl Volume {
    pub(crate) fn bytes(self, size: u64) -> u64 {
        size.div_ceil(self.block).saturating_mul(self.block)
    }
}

#[cfg(unix)]
pub(crate) fn volume(path: &Path) -> io::Result<Volume> {
    use std::os::fd::AsRawFd;

    let directory = fs::File::open(path)?;
    let mut data = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatvfs(directory.as_raw_fd(), data.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let data = unsafe { data.assume_init() };
    let fragment = if data.f_frsize != 0 {
        data.f_frsize
    } else {
        data.f_bsize
    };
    let block = fragment as u64;
    if block == 0 {
        return Err(io::Error::other(
            "файловая система не сообщила размер блока",
        ));
    }
    let available = u128::from(data.f_bavail) * u128::from(block);
    Ok(Volume {
        available: u64::try_from(available).unwrap_or(u64::MAX),
        block,
    })
}

#[cfg(not(unix))]
pub(crate) fn volume(_path: &Path) -> io::Result<Volume> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "установка поддерживается на Unix",
    ))
}

#[cfg(target_os = "linux")]
pub(crate) fn uncompressed_volume(path: &Path) -> bool {
    use std::os::fd::AsRawFd;
    let Ok(directory) = fs::File::open(path) else {
        return false;
    };
    let mut data = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(directory.as_raw_fd(), data.as_mut_ptr()) } != 0 {
        return false;
    }
    let kind = unsafe { data.assume_init() }.f_type as u64;
    // На overlay, UBI и сжимаемых ФС оставляем решение о записи ядру.
    matches!(kind, 0xef53 | 0x58465342 | 0x4d44 | 0x2011bab0 | 0x01021994)
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn uncompressed_volume(_path: &Path) -> bool {
    false
}

#[derive(Clone, Copy)]
pub(crate) struct Memory {
    pub available: u64,
    total: u64,
}

impl Memory {
    // После загрузки буферы TLS пропали. Сохраняйте 16 MiB для служб, распаковки и метаданных и
    // никогда не резервируйте более трети текущего MemAvailable или 12 MiB даже на более крупных
    // устройствах.
    pub(crate) fn extraction_budget(self) -> u64 {
        self.available
            .saturating_sub(16 * MIB)
            .min(self.available / 3)
            .min(12 * MIB)
    }

    // MemAvailable уже вычитает занятую рабочими службами память.
    // Дополнительный запас бережёт их при всплеске нагрузки, 4 МиБ
    // оставляем под TLS, проверку и потоковую распаковку.
    pub(crate) fn archive_fits(self, remaining: u64) -> bool {
        self.available.saturating_sub(remaining) >= (self.total / 8).max(16 * MIB) + 4 * MIB
            && remaining <= self.available / 4
    }
}

pub(crate) fn memory() -> Option<Memory> {
    parse_memory(&fs::read_to_string("/proc/meminfo").ok()?)
}

fn parse_memory(text: &str) -> Option<Memory> {
    let bytes = |name: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name))?
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()?
            .checked_mul(1024)
    };
    let total = bytes("MemTotal:")?;
    // Старые ядра Keenetic не могут экспортировать MemAvailable. Считайте там только свободные
    // страницы, не предполагая, что кэши подлежат восстановлению.
    let available = bytes("MemAvailable:")
        .or_else(|| bytes("MemFree:"))?
        .min(total);
    (total != 0).then_some(Memory { available, total })
}

pub(crate) fn shortage(
    stage: &str,
    storage: &str,
    required: u64,
    available: Option<u64>,
    reused: u64,
    reason: &str,
) -> io::Error {
    let value =
        |bytes: Option<u64>| bytes.map_or_else(|| "нет данных".into(), |bytes| bytes.to_string());
    io::Error::new(
        io::ErrorKind::StorageFull,
        format!(
            "мало места, этап {stage}: для операции требуется {required} байт {storage}, доступно {} байт; RAM доступно {} байт; переиспользовано {reused} байт; {reason}",
            value(available),
            value(memory().map(|memory| memory.available)),
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_memory_uses_only_free_pages_when_available_is_missing() {
        let free = "MemTotal: 131072 kB\nMemFree: 12500 kB\nCached: 64000 kB\n";
        assert_eq!(parse_memory(free).unwrap().extraction_budget(), 0);
        let fresh = format!("{free}MemAvailable: 24024 kB\n");
        assert_eq!(parse_memory(&fresh).unwrap().available, 24_600_576);
        assert!(parse_memory("MemTotal: 131072 kB").is_none());
    }

    #[test]
    fn temporary_tail_respects_live_memory_and_ceiling() {
        let budget = |available| {
            Memory {
                total: 128 * MIB,
                available,
            }
            .extraction_budget()
        };
        assert_eq!(budget(24_600_576), 7_823_360);
        assert!(budget(24_600_576) >= 2_621_440);
        assert_eq!(budget(16 * MIB), 0);
        assert_eq!(budget(96 * MIB), 12 * MIB);
        assert_eq!(budget(27 * MIB), 9 * MIB);
    }

    #[test]
    fn ram_budget_respects_current_load_on_small_devices() {
        let idle = Memory {
            total: 128 * MIB,
            available: 48 * MIB,
        };
        assert!(idle.archive_fits(12 * MIB));
        assert!(
            !Memory {
                available: 32 * MIB,
                ..idle
            }
            .archive_fits(12 * MIB)
        );
        assert!(
            !Memory {
                available: 19 * MIB,
                ..idle
            }
            .archive_fits(0)
        );
    }

    #[test]
    fn space_is_rounded_in_filesystem_blocks() {
        let flash = Volume {
            available: 100_000,
            block: 4096,
        };
        assert_eq!(flash.bytes(0), 0);
        assert_eq!(flash.bytes(4097), 8192);
    }
}
