//! Необязательная база ASN для сетевой памяти небольших обрывов.
//!
//! На роутере хранится только компактный бинарный индекс, подготовленный
//! вне устройства. Сетевой загрузки нет: `state/ip2asn.bin` или явный путь
//! `R2O_ASN_DB` подключаются локально. Старый локальный TSV при наличии
//! однократно сворачивается в бинарный индекс и удаляется.

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const R2O_ASN_INDEX_FILE: &str = "ip2asn.bin";
pub const R2O_ASN_LEGACY_FILE: &str = "ip2asn-combined.tsv";
pub const R2O_ASN_STATUS_FILE: &str = "asn-status.json";

const MAGIC: &[u8; 8] = b"R2OASN1\0";
const VERSION: u32 = 1;
const HEADER_LEN: usize = 32;
const V4_ENTRY_LEN: usize = 12;
const V6_ENTRY_LEN: usize = 36;
const MAX_V4_RANGES: usize = 2_000_000;
const MAX_V6_RANGES: usize = 1_000_000;
const MAX_INDEX_BYTES: u64 = 48 * 1024 * 1024;
const MAX_TSV_ROWS: u64 = 2_000_000;
const RETRY_SECS: u64 = 3600;
const PENDING_STALE_SECS: u64 = 3600;
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct R2oAsnRange4 {
    start: u32,
    end: u32,
    asn: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct R2oAsnRange6 {
    start: [u8; 16],
    end: [u8; 16],
    asn: u32,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct R2oAsnDatabase {
    v4: Vec<R2oAsnRange4>,
    v6: Vec<R2oAsnRange6>,
}

impl R2oAsnDatabase {
    /// Потоково разобрать TSV `start end asn country owner` с переиспользованием
    /// одной записи CSV. В памяти остаётся только компактный интервальный индекс.
    pub fn from_reader(reader: impl Read) -> Result<Self, String> {
        let mut csv = csv::ReaderBuilder::new()
            .has_headers(false)
            .delimiter(b'\t')
            .quoting(false)
            .buffer_capacity(64 * 1024)
            .from_reader(reader);
        let mut record = csv::ByteRecord::new();
        let mut database = Self::default();
        let mut rows = 0_u64;
        loop {
            let has_row = csv
                .read_byte_record(&mut record)
                .map_err(|error| format!("строка {} базы ASN: {error}", rows + 1))?;
            if !has_row {
                break;
            }
            rows = rows.saturating_add(1);
            if rows > MAX_TSV_ROWS
                || database.v4.len() > MAX_V4_RANGES
                || database.v6.len() > MAX_V6_RANGES
            {
                return Err("база ASN превышает предел числа записей".into());
            }
            if record.len() < 5 || record.get(4) == Some(b"Not routed".as_slice()) {
                continue;
            }
            let Some(asn) = record.get(2).and_then(parse_ascii_u32) else {
                continue;
            };
            if asn == 0 {
                continue;
            }
            let start = record
                .get(0)
                .and_then(|value| std::str::from_utf8(value).ok())
                .and_then(|value| value.parse::<IpAddr>().ok());
            let end = record
                .get(1)
                .and_then(|value| std::str::from_utf8(value).ok())
                .and_then(|value| value.parse::<IpAddr>().ok());
            match (start, end) {
                (Some(IpAddr::V4(start)), Some(IpAddr::V4(end))) => {
                    let start = u32::from(start);
                    let end = u32::from(end);
                    if start <= end {
                        database.v4.push(R2oAsnRange4 { start, end, asn });
                    }
                }
                (Some(IpAddr::V6(start)), Some(IpAddr::V6(end))) => {
                    let start = start.octets();
                    let end = end.octets();
                    if start <= end {
                        database.v6.push(R2oAsnRange6 { start, end, asn });
                    }
                }
                _ => {}
            }
        }
        database.finish_parse()?;
        Ok(database)
    }

    fn finish_parse(&mut self) -> Result<(), String> {
        self.v4
            .retain(|range| range.asn != 0 && range.start <= range.end);
        self.v6
            .retain(|range| range.asn != 0 && range.start <= range.end);
        if self.v4.len() > MAX_V4_RANGES || self.v6.len() > MAX_V6_RANGES {
            return Err("база ASN превышает предел числа записей".into());
        }
        self.v4.sort_unstable_by_key(|range| range.start);
        self.v6.sort_unstable_by_key(|range| range.start);
        if self.v4.is_empty() && self.v6.is_empty() {
            return Err("база ASN не содержит диапазонов адресов".into());
        }
        Ok(())
    }

    pub fn lookup(&self, address: IpAddr) -> Option<u32> {
        match address {
            IpAddr::V4(address) => {
                let address = u32::from(address);
                let index = self.v4.partition_point(|range| range.start <= address);
                let range = self.v4.get(index.checked_sub(1)?)?;
                (address <= range.end && range.asn != 0).then_some(range.asn)
            }
            IpAddr::V6(address) => self.lookup_v6(address.octets()),
        }
    }

    fn lookup_v6(&self, address: [u8; 16]) -> Option<u32> {
        let index = self.v6.partition_point(|range| range.start <= address);
        let range = self.v6.get(index.checked_sub(1)?)?;
        (address <= range.end && range.asn != 0).then_some(range.asn)
    }

    pub fn range_counts(&self) -> (usize, usize) {
        (self.v4.len(), self.v6.len())
    }

    pub fn memory_bytes(&self) -> usize {
        self.v4
            .capacity()
            .saturating_mul(std::mem::size_of::<R2oAsnRange4>())
            + self
                .v6
                .capacity()
                .saturating_mul(std::mem::size_of::<R2oAsnRange6>())
    }

    fn checksum(&self) -> u64 {
        let mut hash = FNV_OFFSET;
        for range in &self.v4 {
            hash = fnv_update(hash, &range.start.to_be_bytes());
            hash = fnv_update(hash, &range.end.to_be_bytes());
            hash = fnv_update(hash, &range.asn.to_be_bytes());
        }
        for range in &self.v6 {
            hash = fnv_update(hash, &range.start);
            hash = fnv_update(hash, &range.end);
            hash = fnv_update(hash, &range.asn.to_be_bytes());
        }
        hash
    }

    fn write_binary(&self, writer: &mut impl Write) -> Result<(), String> {
        if self.v4.len() > MAX_V4_RANGES || self.v6.len() > MAX_V6_RANGES {
            return Err("индекс ASN превышает предел числа записей".into());
        }
        writer
            .write_all(MAGIC)
            .and_then(|()| writer.write_all(&VERSION.to_be_bytes()))
            .and_then(|()| writer.write_all(&(self.v4.len() as u32).to_be_bytes()))
            .and_then(|()| writer.write_all(&(self.v6.len() as u32).to_be_bytes()))
            .and_then(|()| writer.write_all(&self.checksum().to_be_bytes()))
            .and_then(|()| writer.write_all(&0u32.to_be_bytes()))
            .map_err(|error| format!("запись индекса ASN: {error}"))?;
        for range in &self.v4 {
            writer
                .write_all(&range.start.to_be_bytes())
                .and_then(|()| writer.write_all(&range.end.to_be_bytes()))
                .and_then(|()| writer.write_all(&range.asn.to_be_bytes()))
                .map_err(|error| format!("запись индекса ASN: {error}"))?;
        }
        for range in &self.v6 {
            writer
                .write_all(&range.start)
                .and_then(|()| writer.write_all(&range.end))
                .and_then(|()| writer.write_all(&range.asn.to_be_bytes()))
                .map_err(|error| format!("запись индекса ASN: {error}"))?;
        }
        Ok(())
    }

    fn read_binary(reader: &mut impl Read, file_len: u64) -> Result<Self, String> {
        if !(HEADER_LEN as u64..=MAX_INDEX_BYTES).contains(&file_len) {
            return Err("размер индекса ASN вне допустимых пределов".into());
        }
        let mut header = [0_u8; HEADER_LEN];
        reader
            .read_exact(&mut header)
            .map_err(|error| format!("заголовок индекса ASN: {error}"))?;
        if &header[..8] != MAGIC || u32::from_be_bytes(header[8..12].try_into().unwrap()) != VERSION
        {
            return Err("неизвестный формат индекса ASN".into());
        }
        let v4_len = u32::from_be_bytes(header[12..16].try_into().unwrap()) as usize;
        let v6_len = u32::from_be_bytes(header[16..20].try_into().unwrap()) as usize;
        let expected_checksum = u64::from_be_bytes(header[20..28].try_into().unwrap());
        if u32::from_be_bytes(header[28..32].try_into().unwrap()) != 0
            || v4_len > MAX_V4_RANGES
            || v6_len > MAX_V6_RANGES
        {
            return Err("заголовок индекса ASN повреждён".into());
        }
        let expected_len = HEADER_LEN as u64
            + (v4_len as u64)
                .checked_mul(V4_ENTRY_LEN as u64)
                .and_then(|size| {
                    (v6_len as u64)
                        .checked_mul(V6_ENTRY_LEN as u64)
                        .and_then(|v6| size.checked_add(v6))
                })
                .ok_or("размер индекса ASN переполнен")?;
        if file_len != expected_len {
            return Err("длина индекса ASN не совпадает с заголовком".into());
        }
        let mut database = Self {
            v4: Vec::with_capacity(v4_len),
            v6: Vec::with_capacity(v6_len),
        };
        let mut hash = FNV_OFFSET;
        for _ in 0..v4_len {
            let mut entry = [0_u8; V4_ENTRY_LEN];
            reader
                .read_exact(&mut entry)
                .map_err(|error| format!("чтение индекса ASN: {error}"))?;
            hash = fnv_update(hash, &entry);
            let start = u32::from_be_bytes(entry[0..4].try_into().unwrap());
            let end = u32::from_be_bytes(entry[4..8].try_into().unwrap());
            let asn = u32::from_be_bytes(entry[8..12].try_into().unwrap());
            if asn == 0 || start > end || database.v4.last().is_some_and(|prev| start < prev.start)
            {
                return Err("запись IPv4 в индексе ASN повреждена".into());
            }
            database.v4.push(R2oAsnRange4 { start, end, asn });
        }
        for _ in 0..v6_len {
            let mut entry = [0_u8; V6_ENTRY_LEN];
            reader
                .read_exact(&mut entry)
                .map_err(|error| format!("чтение индекса ASN: {error}"))?;
            hash = fnv_update(hash, &entry);
            let start = entry[0..16].try_into().unwrap();
            let end = entry[16..32].try_into().unwrap();
            let asn = u32::from_be_bytes(entry[32..36].try_into().unwrap());
            if asn == 0 || start > end || database.v6.last().is_some_and(|prev| start < prev.start)
            {
                return Err("запись IPv6 в индексе ASN повреждена".into());
            }
            database.v6.push(R2oAsnRange6 { start, end, asn });
        }
        if hash != expected_checksum || (v4_len == 0 && v6_len == 0) {
            return Err("контрольная сумма индекса ASN не совпала".into());
        }
        Ok(database)
    }
}

fn parse_ascii_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || bytes.len() > 10 {
        return None;
    }
    let mut value = 0_u32;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u32::from(byte - b'0'))?;
    }
    Some(value)
}

fn fnv_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

pub fn asn_state_dir() -> PathBuf {
    std::env::var_os("STATE_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("R2O_DIR")
                .filter(|value| !value.is_empty())
                .map(|root| PathBuf::from(root).join("state"))
        })
        .unwrap_or_else(|| PathBuf::from("/opt/r2o/state"))
}

fn asn_explicit_path() -> Option<PathBuf> {
    std::env::var_os("R2O_ASN_DB")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(0)
}

fn file_modified_unix(path: &Path) -> Option<i64> {
    fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
}

fn asn_file_signature(path: &Path) -> Option<(u64, Option<SystemTime>)> {
    let metadata = fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() == 0 {
        return None;
    }
    Some((metadata.len(), metadata.modified().ok()))
}

fn temp_path(path: &Path) -> PathBuf {
    let mut pending = path.as_os_str().to_os_string();
    pending.push(format!(".pending.{}", std::process::id()));
    PathBuf::from(pending)
}

fn cleanup_stale_pending(directory: &Path) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    let now = SystemTime::now();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let owned = name.starts_with("ip2asn.bin.pending.")
            || name.starts_with("asn-status.json.pending.")
            || name.starts_with("ip2asn-combined.tsv.pending.");
        if !owned {
            continue;
        }
        let stale = entry
            .metadata()
            .ok()
            .and_then(|metadata| metadata.modified().ok())
            .and_then(|modified| now.duration_since(modified).ok())
            .is_none_or(|age| age > Duration::from_secs(PENDING_STALE_SECS));
        if stale {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn sync_parent(path: &Path) {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        let _ = File::open(parent).and_then(|file| file.sync_all());
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn write_binary_atomic(path: &Path, database: &R2oAsnDatabase) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("каталог индекса ASN {}: {error}", parent.display()))?;
        cleanup_stale_pending(parent);
    }
    let pending = temp_path(path);
    let result = (|| {
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&pending)
            .map_err(|error| format!("запись индекса ASN {}: {error}", pending.display()))?;
        let mut writer = BufWriter::with_capacity(64 * 1024, file);
        database.write_binary(&mut writer)?;
        writer
            .flush()
            .map_err(|error| format!("запись индекса ASN {}: {error}", pending.display()))?;
        writer
            .into_inner()
            .map_err(|error| format!("запись индекса ASN {}: {error}", pending.display()))?
            .sync_all()
            .map_err(|error| format!("запись индекса ASN {}: {error}", pending.display()))?;
        fs::rename(&pending, path)
            .map_err(|error| format!("замена индекса ASN {}: {error}", path.display()))?;
        sync_parent(path);
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&pending);
    }
    result
}

fn reader_from_file(path: &Path) -> Result<Box<dyn Read>, String> {
    let file = File::open(path)
        .map_err(|error| format!("база ASN {} не открыта: {error}", path.display()))?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let gzip = reader
        .fill_buf()
        .map_err(|error| format!("база ASN {} не прочитана: {error}", path.display()))?
        .starts_with(&[0x1f, 0x8b]);
    if gzip {
        Ok(Box::new(GzDecoder::new(reader)))
    } else {
        Ok(Box::new(reader))
    }
}

fn load_asn_path(path: &Path) -> Result<R2oAsnDatabase, String> {
    let file = File::open(path)
        .map_err(|error| format!("база ASN {} не открыта: {error}", path.display()))?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let head = reader
        .fill_buf()
        .map_err(|error| format!("база ASN {} не прочитана: {error}", path.display()))?;
    if head.starts_with(MAGIC) {
        let metadata = fs::metadata(path)
            .map_err(|error| format!("база ASN {} не открыта: {error}", path.display()))?;
        return R2oAsnDatabase::read_binary(&mut reader, metadata.len())
            .map_err(|error| format!("база ASN {} не разобрана: {error}", path.display()));
    }
    let gzip = head.starts_with(&[0x1f, 0x8b]);
    if gzip {
        R2oAsnDatabase::from_reader(GzDecoder::new(reader))
            .map_err(|error| format!("база ASN {} не разобрана: {error}", path.display()))
    } else {
        R2oAsnDatabase::from_reader(reader)
            .map_err(|error| format!("база ASN {} не разобрана: {error}", path.display()))
    }
}

fn import_asn_reader(reader: impl Read, path: &Path) -> Result<R2oAsnDatabase, String> {
    let database = R2oAsnDatabase::from_reader(reader)?;
    write_binary_atomic(path, &database)?;
    Ok(database)
}

/// Подготовить компактный бинарный индекс вне роутера из TSV или gzip-TSV.
pub fn r2o_asn_import_file(input: &Path, output: &Path) -> Result<(usize, usize), String> {
    let reader = reader_from_file(input)?;
    let database = import_asn_reader(reader, output)?;
    Ok(database.range_counts())
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default)]
pub struct R2oAsnStatus {
    pub state: String,
    pub source: String,
    pub updated: i64,
    pub error: String,
    pub v4: usize,
    pub v6: usize,
    pub bytes: u64,
}

fn write_status(path: &Path, status: &R2oAsnStatus) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec(status).map_err(io::Error::other)?;
    if bytes.len() > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "asn status exceeds limit",
        ));
    }
    let pending = temp_path(path);
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&pending)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&pending, path)?;
        sync_parent(path);
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&pending);
    }
    result
}

fn status_from_database(source: &str, path: &Path, database: &R2oAsnDatabase) -> R2oAsnStatus {
    let (v4, v6) = database.range_counts();
    R2oAsnStatus {
        state: "loaded".into(),
        source: source.into(),
        updated: file_modified_unix(path).unwrap_or_else(unix_now),
        error: String::new(),
        v4,
        v6,
        bytes: fs::metadata(path).map_or(0, |metadata| metadata.len()),
    }
}

fn status_error(source: &str, error: String) -> R2oAsnStatus {
    R2oAsnStatus {
        state: "error".into(),
        source: source.into(),
        updated: unix_now(),
        error,
        ..Default::default()
    }
}

#[derive(Default)]
struct AsnRuntime {
    database: Option<Arc<R2oAsnDatabase>>,
    loaded_path: Option<PathBuf>,
    loaded_signature: Option<(u64, Option<SystemTime>)>,
    loading: bool,
    next_attempt: Option<Instant>,
    cleaned: bool,
}

static ASN_RUNTIME: OnceLock<Mutex<AsnRuntime>> = OnceLock::new();

fn asn_runtime() -> &'static Mutex<AsnRuntime> {
    ASN_RUNTIME.get_or_init(|| Mutex::new(AsnRuntime::default()))
}

pub fn asn_database_snapshot() -> Option<Arc<R2oAsnDatabase>> {
    asn_runtime()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .database
        .clone()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum R2oAsnWork {
    LoadIndex,
    LoadExplicit,
    MigrateLegacy,
    ReportMissingExplicit,
}

/// Проверить локальный индекс ASN без блокирующего ввода-вывода. Тяжёлое
/// чтение и однократная миграция старого TSV выполняются в отдельном потоке.
pub fn r2o_volume_network_asn_refresh() {
    let state_dir = asn_state_dir();
    let explicit_path = asn_explicit_path();
    let index_path = explicit_path
        .clone()
        .unwrap_or_else(|| state_dir.join(R2O_ASN_INDEX_FILE));
    let legacy_path = state_dir.join(R2O_ASN_LEGACY_FILE);
    let status_path = state_dir.join(R2O_ASN_STATUS_FILE);

    let cleanup = {
        let mut runtime = asn_runtime()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if runtime.cleaned {
            false
        } else {
            runtime.cleaned = true;
            true
        }
    };
    if cleanup {
        cleanup_stale_pending(&state_dir);
    }

    let now = Instant::now();
    let (work, explicit) = {
        let mut runtime = asn_runtime()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if runtime.loading {
            return;
        }
        let signature = asn_file_signature(&index_path);
        let loaded = signature.is_some()
            && runtime.loaded_path.as_ref() == Some(&index_path)
            && runtime.loaded_signature == signature;
        let index_exists = signature.is_some();
        let retry_due = runtime.next_attempt.is_none_or(|retry| now >= retry);
        let explicit = explicit_path.is_some();
        let legacy_exists = !explicit && asn_file_signature(&legacy_path).is_some();
        let work = if explicit {
            if index_exists {
                (!loaded).then_some(R2oAsnWork::LoadExplicit)
            } else if retry_due {
                Some(R2oAsnWork::ReportMissingExplicit)
            } else {
                None
            }
        } else if legacy_exists && !index_exists && retry_due {
            Some(R2oAsnWork::MigrateLegacy)
        } else if index_exists && !loaded {
            Some(R2oAsnWork::LoadIndex)
        } else {
            None
        };
        match work {
            Some(R2oAsnWork::ReportMissingExplicit) => {
                runtime.next_attempt = Some(now + Duration::from_secs(RETRY_SECS));
                (Some(R2oAsnWork::ReportMissingExplicit), explicit)
            }
            Some(work) => {
                runtime.loading = true;
                (Some(work), explicit)
            }
            None => (None, explicit),
        }
    };
    let Some(work) = work else {
        return;
    };
    let worker_path = index_path.clone();
    let worker_legacy = legacy_path.clone();
    let worker_status = status_path.clone();
    let worker_explicit = explicit_path.clone();
    let spawn = std::thread::Builder::new()
        .name("r2o-asn-db".into())
        .spawn(move || {
            let source = match work {
                R2oAsnWork::LoadIndex => "file",
                R2oAsnWork::LoadExplicit | R2oAsnWork::ReportMissingExplicit => "explicit",
                R2oAsnWork::MigrateLegacy => "legacy",
            };
            let result: Result<(Arc<R2oAsnDatabase>, &str), String> =
                (|| -> Result<(Arc<R2oAsnDatabase>, &str), String> {
                    if matches!(work, R2oAsnWork::ReportMissingExplicit) {
                        return Err(if explicit {
                            format!(
                                "база ASN {} не открыта: файл отсутствует или пуст",
                                worker_explicit.as_deref().unwrap_or(&worker_path).display()
                            )
                        } else {
                            "база ASN не открыта".into()
                        });
                    }
                    match work {
                        R2oAsnWork::LoadIndex => load_asn_path(&worker_path).map(|database| {
                            if worker_legacy.is_file() {
                                let _ = fs::remove_file(&worker_legacy);
                            }
                            (Arc::new(database), source)
                        }),
                        R2oAsnWork::LoadExplicit => {
                            load_asn_path(worker_explicit.as_deref().unwrap_or(&worker_path))
                                .map(|database| (Arc::new(database), source))
                        }
                        R2oAsnWork::MigrateLegacy => {
                            let database = load_asn_path(&worker_legacy)?;
                            write_binary_atomic(&worker_path, &database)?;
                            let _ = fs::remove_file(&worker_legacy);
                            Ok((Arc::new(database), source))
                        }
                        R2oAsnWork::ReportMissingExplicit => unreachable!(),
                    }
                })();
            let status = match result {
                Ok((database, source)) => {
                    let mut runtime = asn_runtime()
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    runtime.loading = false;
                    runtime.database = Some(Arc::clone(&database));
                    runtime.loaded_path = Some(worker_path.clone());
                    runtime.loaded_signature = asn_file_signature(&worker_path);
                    runtime.next_attempt = None;
                    drop(runtime);
                    status_from_database(source, &worker_path, &database)
                }
                Err(error) => {
                    let retry = matches!(
                        work,
                        R2oAsnWork::MigrateLegacy | R2oAsnWork::ReportMissingExplicit
                    );
                    let mut runtime = asn_runtime()
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    runtime.loading = false;
                    runtime.database = None;
                    if retry {
                        runtime.next_attempt =
                            Some(Instant::now() + Duration::from_secs(RETRY_SECS));
                    } else {
                        runtime.loaded_path = Some(worker_path.clone());
                        runtime.loaded_signature = asn_file_signature(&worker_path);
                    }
                    drop(runtime);
                    eprintln!("r2o-controller: {error}");
                    status_error(source, error)
                }
            };
            let _ = write_status(&worker_status, &status);
        });
    if let Err(error) = spawn {
        let mut runtime = asn_runtime()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        runtime.loading = false;
        if matches!(
            work,
            R2oAsnWork::MigrateLegacy | R2oAsnWork::ReportMissingExplicit
        ) {
            runtime.next_attempt = Some(Instant::now() + Duration::from_secs(RETRY_SECS));
        }
        drop(runtime);
        eprintln!("r2o-controller: не удалось запустить чтение базы ASN: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use std::io::Cursor;

    fn tsv() -> &'static [u8] {
        b"198.51.100.0\t198.51.100.255\t64500\tZZ\tTEST-NET LLC \"QUOTED\"\n203.0.113.0\t203.0.113.255\t0\tNone\tNot routed\n2001:db8::\t2001:db8::ffff\t64501\tZZ\tV6 \"TEST\"\n"
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn tsv_parses_ipv4_ipv6_quotes_and_not_routed() {
        let database = R2oAsnDatabase::from_reader(Cursor::new(tsv())).unwrap();
        assert_eq!(database.range_counts(), (1, 1));
        assert_eq!(
            database.lookup("198.51.100.10".parse::<IpAddr>().unwrap()),
            Some(64500)
        );
        assert_eq!(
            database.lookup("203.0.113.10".parse::<IpAddr>().unwrap()),
            None
        );
        assert_eq!(
            database.lookup("198.51.99.255".parse::<IpAddr>().unwrap()),
            None
        );
        assert_eq!(
            database.lookup("2001:db8::1".parse::<IpAddr>().unwrap()),
            Some(64501)
        );
        assert!(R2oAsnDatabase::from_reader(Cursor::new(b"not a table\n")).is_err());
    }

    #[test]
    fn binary_roundtrip_is_compact_and_detects_damage() {
        let database = R2oAsnDatabase::from_reader(Cursor::new(tsv())).unwrap();
        let mut bytes = Vec::new();
        database.write_binary(&mut bytes).unwrap();
        assert_eq!(bytes.len(), HEADER_LEN + V4_ENTRY_LEN + V6_ENTRY_LEN);
        let decoded =
            R2oAsnDatabase::read_binary(&mut Cursor::new(&bytes), bytes.len() as u64).unwrap();
        assert_eq!(decoded, database);
        assert_eq!(
            std::mem::size_of::<R2oAsnRange6>(),
            V6_ENTRY_LEN,
            "IPv6-диапазон должен оставаться компактным"
        );
        let mut damaged = bytes.clone();
        *damaged.last_mut().unwrap() ^= 1;
        assert!(
            R2oAsnDatabase::read_binary(&mut Cursor::new(&damaged), damaged.len() as u64).is_err()
        );
        assert!(
            R2oAsnDatabase::read_binary(&mut Cursor::new(&bytes), bytes.len() as u64 + 1).is_err()
        );
    }

    #[test]
    fn import_writes_binary_and_removes_stale_pending() {
        let directory = std::env::temp_dir().join(format!(
            "r2o-asn-import-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&directory).unwrap();
        let input = directory.join("input.tsv.gz");
        let output = directory.join("ip2asn.bin");
        let stale = directory.join("ip2asn.bin.pending.999999");
        fs::write(&input, gzip(tsv())).unwrap();
        fs::write(&stale, b"old").unwrap();
        assert_eq!(r2o_asn_import_file(&input, &output).unwrap(), (1, 1));
        assert!(output.is_file());
        let database = load_asn_path(&output).unwrap();
        assert_eq!(
            database.lookup("198.51.100.10".parse().unwrap()),
            Some(64500)
        );
        assert!(stale.exists());
        let _ = fs::remove_dir_all(directory);
    }
}
