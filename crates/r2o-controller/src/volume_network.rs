//! Сетевая память и ранний выбор плана для небольших объёмных обрывов.
//!
//! Каталог R2O хранит планы и границу обрыва для уже измеренных целей. Если
//! новая цель ещё не имеет своей привязки, но её адрес относится к той же
//! сети (`/24` для IPv4, `/48` для IPv6) или к той же автономной системе из
//! необязательной базы `ip2asn-combined.tsv`, ранняя подготовка TCP может
//! проверить знакомый план на этом SYN до ClientHello. Подтверждённые записи
//! хранятся в ограниченной истории и периодически перепроверяются фоном.

use crate::catalog::{Binding, BoxRecord, Catalog, Plan, Signal};
use flate2::read::GzDecoder;
use r2o_core::control;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

pub const R2O_VOLUME_NETWORK_MAX_KB: i32 = 64;
pub const R2O_VOLUME_NETWORK_TARGET_KB: i32 = 16;
pub const R2O_VOLUME_NETWORK_TTL_SECS: i64 = 6 * 3600;
pub const R2O_VOLUME_NETWORK_HISTORY_CAP: usize = 64;
pub const R2O_VOLUME_NETWORK_OBSERVATION_CAP: usize = 64;
pub const R2O_VOLUME_NETWORK_RETRY_BASE_SECS: i64 = 10 * 60;
pub const R2O_VOLUME_NETWORK_OBSERVATION_RETRY_SECS: i64 = 30;
pub const R2O_VOLUME_NETWORK_OBSERVATION_MAX_FAILURES: u8 = 5;
pub const R2O_VOLUME_NETWORK_ASN_URL: &str = "https://iptoasn.com/data/ip2asn-combined.tsv.gz";
const R2O_VOLUME_NETWORK_ASN_MAX_AGE_SECS: u64 = 7 * 86400;
const R2O_VOLUME_NETWORK_ASN_ARCHIVE_LIMIT: u64 = 32 * 1024 * 1024;
const R2O_VOLUME_NETWORK_ASN_TSV_LIMIT: u64 = 64 * 1024 * 1024;
const R2O_VOLUME_NETWORK_OBSERVATION_TOMBSTONE_SECS: i64 = 3600;

const VOLUME_SIGNAL_KINDS: [&str; 3] = ["volume", "rx-volume", "rx-volume-wire"];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oVolumeNetworkPlan {
    pub plan_id: String,
    pub plan_text: String,
    pub shape: u8,
    pub tcp_profile: u8,
    pub volume_kb: i32,
    pub matched_asn: bool,
    /// План уже хранится в сетевой истории и проверен HTTPS-пробой,
    /// поэтому его можно назначить новому адресу без отдельной пробы.
    pub verified: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default)]
pub struct R2oVolumeNetworkRecord {
    pub host: String,
    pub endpoint: String,
    pub family: u8,
    pub shape: u8,
    pub tcp_profile: u8,
    pub probe_path: String,
    pub plan_id: String,
    pub plan_text: String,
    pub volume_kb: i32,
    pub confirmed: i64,
    pub checked: i64,
    pub failures: u8,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default)]
pub struct R2oVolumeNetworkObservation {
    pub host: String,
    pub endpoint: String,
    pub family: u8,
    pub shape: u8,
    pub tcp_profile: u8,
    pub probe_path: String,
    pub volume_kb: i32,
    pub seen: i64,
    /// Время подтверждения обрыва объёмным измерением; 0 — только оценка события.
    pub evidence: i64,
    pub checked: i64,
    pub failures: u8,
    pub searches: u8,
    pub cursor: u16,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default)]
pub struct R2oVolumeNetworkHistory {
    pub records: Vec<R2oVolumeNetworkRecord>,
    pub observations: Vec<R2oVolumeNetworkObservation>,
}

struct VolumeSource {
    host: String,
    endpoint: SocketAddr,
    family: u8,
    shape: u8,
    tcp_profile: u8,
    probe_path: String,
    plan_id: String,
    plan_text: String,
    volume_kb: i32,
    confirmed: i64,
    failures: u8,
    verified: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct R2oAsnRange4 {
    start: u32,
    end: u32,
    asn: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct R2oAsnRange6 {
    start: u128,
    end: u128,
    asn: u32,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct R2oAsnDatabase {
    v4: Vec<R2oAsnRange4>,
    v6: Vec<R2oAsnRange6>,
}

impl R2oAsnDatabase {
    fn from_reader(reader: impl Read) -> Result<Self, String> {
        let mut csv = csv::ReaderBuilder::new()
            .has_headers(false)
            .delimiter(b'\t')
            .quoting(false)
            .from_reader(reader);
        let mut database = Self::default();
        for (row, record) in csv.byte_records().enumerate() {
            let record = record.map_err(|error| format!("строка {} базы ASN: {error}", row + 1))?;
            if record.len() < 5 || record.get(4) == Some(b"Not routed".as_slice()) {
                continue;
            }
            let asn = std::str::from_utf8(record.get(2).unwrap_or_default())
                .ok()
                .and_then(|value| value.parse::<u32>().ok())
                .unwrap_or(0);
            if asn == 0 {
                continue;
            }
            let start = std::str::from_utf8(record.get(0).unwrap_or_default())
                .ok()
                .and_then(|value| value.parse::<IpAddr>().ok());
            let end = std::str::from_utf8(record.get(1).unwrap_or_default())
                .ok()
                .and_then(|value| value.parse::<IpAddr>().ok());
            match (start, end) {
                (Some(IpAddr::V4(start)), Some(IpAddr::V4(end))) => {
                    let (start, end) = (u32::from(start), u32::from(end));
                    if start <= end {
                        database.v4.push(R2oAsnRange4 { start, end, asn });
                    }
                }
                (Some(IpAddr::V6(start)), Some(IpAddr::V6(end))) => {
                    let (start, end) = (u128::from(start), u128::from(end));
                    if start <= end {
                        database.v6.push(R2oAsnRange6 { start, end, asn });
                    }
                }
                _ => {}
            }
        }
        database.v4.sort_unstable_by_key(|range| range.start);
        database.v6.sort_unstable_by_key(|range| range.start);
        if database.v4.is_empty() && database.v6.is_empty() {
            return Err("база ASN не содержит диапазонов адресов".into());
        }
        Ok(database)
    }

    fn lookup(&self, address: IpAddr) -> Option<u32> {
        match address {
            IpAddr::V4(address) => {
                let address = u32::from(address);
                let index = self.v4.partition_point(|range| range.start <= address);
                let range = self.v4.get(index.checked_sub(1)?)?;
                (address <= range.end).then_some(range.asn)
            }
            IpAddr::V6(address) => {
                let address = u128::from(address);
                let index = self.v6.partition_point(|range| range.start <= address);
                let range = self.v6.get(index.checked_sub(1)?)?;
                (address <= range.end).then_some(range.asn)
            }
        }
    }
}

#[derive(Default)]
struct AsnRuntime {
    database: Option<Arc<R2oAsnDatabase>>,
    loaded_path: Option<PathBuf>,
    loaded_signature: Option<(u64, Option<SystemTime>)>,
    loading: bool,
    next_attempt: Option<Instant>,
}

static ASN_RUNTIME: OnceLock<Mutex<AsnRuntime>> = OnceLock::new();

fn asn_runtime() -> &'static Mutex<AsnRuntime> {
    ASN_RUNTIME.get_or_init(|| Mutex::new(AsnRuntime::default()))
}

fn asn_database_path() -> PathBuf {
    if let Some(path) = std::env::var_os("R2O_ASN_DB").filter(|value| !value.is_empty()) {
        return PathBuf::from(path);
    }
    let state = std::env::var_os("STATE_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("R2O_DIR")
                .filter(|value| !value.is_empty())
                .map(|root| PathBuf::from(root).join("state"))
        })
        .unwrap_or_else(|| PathBuf::from("/opt/r2o/state"));
    state.join("ip2asn-combined.tsv")
}

fn asn_database_snapshot() -> Option<Arc<R2oAsnDatabase>> {
    asn_runtime()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .database
        .clone()
}

fn asn_file_signature(path: &Path) -> Option<(u64, Option<SystemTime>)> {
    let metadata = fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() == 0 {
        return None;
    }
    Some((metadata.len(), metadata.modified().ok()))
}

fn asn_file_stale(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return true;
    };
    metadata
        .modified()
        .ok()
        .and_then(|modified| SystemTime::now().duration_since(modified).ok())
        .is_some_and(|age| age > Duration::from_secs(R2O_VOLUME_NETWORK_ASN_MAX_AGE_SECS))
}

fn load_asn_database_file(path: &Path) -> Result<Arc<R2oAsnDatabase>, String> {
    let file = File::open(path)
        .map_err(|error| format!("база ASN {} не открыта: {error}", path.display()))?;
    R2oAsnDatabase::from_reader(BufReader::new(file))
        .map(Arc::new)
        .map_err(|error| format!("база ASN {} не разобрана: {error}", path.display()))
}

fn r2o_decode_asn_archive_to(archive: &[u8], output: &mut impl Write) -> Result<u64, String> {
    let mut decoder = GzDecoder::new(archive).take(R2O_VOLUME_NETWORK_ASN_TSV_LIMIT + 1);
    let mut buffer = [0_u8; 64 * 1024];
    let mut decoded = 0_u64;
    loop {
        let read = decoder
            .read(&mut buffer)
            .map_err(|error| format!("архив базы ASN не распакован: {error}"))?;
        if read == 0 {
            break;
        }
        decoded = decoded.saturating_add(read as u64);
        if decoded > R2O_VOLUME_NETWORK_ASN_TSV_LIMIT {
            return Err("распакованная база ASN превышает предел".into());
        }
        output
            .write_all(&buffer[..read])
            .map_err(|error| format!("запись базы ASN: {error}"))?;
    }
    if decoded == 0 {
        return Err("распакованная база ASN пуста".into());
    }
    Ok(decoded)
}

fn download_asn_database(path: &Path) -> Result<Arc<R2oAsnDatabase>, String> {
    let url = std::env::var("R2O_ASN_DB_URL")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| R2O_VOLUME_NETWORK_ASN_URL.to_owned());
    download_asn_database_from_url(&url, path)
}

fn download_asn_database_from_url(url: &str, path: &Path) -> Result<Arc<R2oAsnDatabase>, String> {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(90)))
        .max_redirects(3)
        .proxy(None)
        .https_only(url.starts_with("https://"))
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut response = agent
        .get(url)
        .call()
        .map_err(|error| format!("загрузка базы ASN {url}: {error}"))?;
    let archive = response
        .body_mut()
        .with_config()
        .limit(R2O_VOLUME_NETWORK_ASN_ARCHIVE_LIMIT)
        .read_to_vec()
        .map_err(|error| format!("чтение архива базы ASN: {error}"))?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("каталог базы ASN {}: {error}", parent.display()))?;
    }
    let mut pending = path.as_os_str().to_os_string();
    pending.push(format!(".pending.{}", std::process::id()));
    let pending = PathBuf::from(pending);
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&pending)
            .map_err(|error| format!("запись базы ASN {}: {error}", pending.display()))?;
        r2o_decode_asn_archive_to(&archive, &mut file)?;
        file.sync_all()
            .map_err(|error| format!("запись базы ASN {}: {error}", pending.display()))?;
        drop(file);
        drop(archive);
        let file = File::open(&pending)
            .map_err(|error| format!("база ASN {} не открыта: {error}", pending.display()))?;
        let database = R2oAsnDatabase::from_reader(BufReader::new(file))
            .map_err(|error| format!("скачанная база ASN не разобрана: {error}"))?;
        fs::rename(&pending, path)
            .map_err(|error| format!("замена базы ASN {}: {error}", path.display()))?;
        Ok(Arc::new(database))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&pending);
    }
    result
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum R2oAsnRefreshWork {
    Load,
    Download,
    ReportMissingExplicit,
}

fn r2o_asn_refresh_work(
    file_present: bool,
    loaded: bool,
    explicit: bool,
    stale: bool,
    retry_due: bool,
) -> Option<R2oAsnRefreshWork> {
    if file_present {
        if !loaded {
            Some(R2oAsnRefreshWork::Load)
        } else if !explicit && stale && retry_due {
            Some(R2oAsnRefreshWork::Download)
        } else {
            None
        }
    } else if explicit {
        retry_due.then_some(R2oAsnRefreshWork::ReportMissingExplicit)
    } else {
        retry_due.then_some(R2oAsnRefreshWork::Download)
    }
}

/// Обновить кэш базы ASN в фоне: загрузить локальный файл или скачать
/// свежий `ip2asn-combined.tsv.gz` из iptoasn.com (PDDL) при отсутствии/устаревании.
/// Файл `R2O_ASN_DB` считается явным и автоматически не перезаписывается.
pub fn r2o_volume_network_asn_refresh() {
    let path = asn_database_path();
    let explicit = std::env::var_os("R2O_ASN_DB")
        .filter(|value| !value.is_empty())
        .is_some();
    let now = Instant::now();
    let (work, missing_explicit) = {
        let mut runtime = asn_runtime()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if runtime.loading {
            return;
        }
        let signature = asn_file_signature(&path);
        let loaded = signature.is_some()
            && runtime.loaded_path.as_ref() == Some(&path)
            && runtime.loaded_signature == signature;
        let work = r2o_asn_refresh_work(
            signature.is_some(),
            loaded,
            explicit,
            asn_file_stale(&path),
            runtime.next_attempt.is_none_or(|retry| now >= retry),
        );
        match work {
            Some(R2oAsnRefreshWork::ReportMissingExplicit) => {
                runtime.next_attempt = Some(now + Duration::from_secs(3600));
                (None, true)
            }
            Some(work) => {
                runtime.loading = true;
                (Some(work), false)
            }
            None => (None, false),
        }
    };
    if missing_explicit {
        eprintln!(
            "r2o-controller: база ASN {} не открыта: файл отсутствует или пуст",
            path.display()
        );
        return;
    }
    let Some(work) = work else {
        return;
    };
    let download = matches!(work, R2oAsnRefreshWork::Download);
    let spawn = std::thread::Builder::new()
        .name("r2o-asn-db".into())
        .spawn(move || {
            let result = match work {
                R2oAsnRefreshWork::Load => load_asn_database_file(&path),
                R2oAsnRefreshWork::Download => download_asn_database(&path),
                R2oAsnRefreshWork::ReportMissingExplicit => return,
            };
            let mut runtime = asn_runtime()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            runtime.loading = false;
            match result {
                Ok(database) => {
                    runtime.database = Some(database);
                    runtime.loaded_path = Some(path.clone());
                    runtime.loaded_signature = asn_file_signature(&path);
                    runtime.next_attempt = None;
                }
                Err(error) => {
                    if let R2oAsnRefreshWork::Load = work {
                        runtime.loaded_path = Some(path.clone());
                        runtime.loaded_signature = asn_file_signature(&path);
                    } else {
                        runtime.next_attempt = Some(Instant::now() + Duration::from_secs(3600));
                    }
                    eprintln!("r2o-controller: {error}");
                }
            }
        });
    if let Err(error) = spawn {
        let mut runtime = asn_runtime()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        runtime.loading = false;
        if download {
            runtime.next_attempt = Some(Instant::now() + Duration::from_secs(3600));
        }
        eprintln!("r2o-controller: не удалось запустить загрузку базы ASN: {error}");
    }
}

fn asn_number(database: Option<&R2oAsnDatabase>, address: IpAddr) -> Option<u32> {
    database?.lookup(address).filter(|asn| *asn != 0)
}

fn same_neighbourhood(first: IpAddr, second: IpAddr) -> bool {
    match (first, second) {
        (IpAddr::V4(first), IpAddr::V4(second)) => first.octets()[..3] == second.octets()[..3],
        (IpAddr::V6(first), IpAddr::V6(second)) => first.octets()[..6] == second.octets()[..6],
        _ => false,
    }
}

fn volume_cut_kb(signals: &[Signal]) -> Option<i32> {
    signals
        .iter()
        .filter(|signal| {
            VOLUME_SIGNAL_KINDS.contains(&signal.kind.as_str())
                && signal.volume > 0
                && signal.volume <= R2O_VOLUME_NETWORK_MAX_KB
        })
        .map(|signal| signal.volume)
        .min_by_key(|volume| volume.abs_diff(R2O_VOLUME_NETWORK_TARGET_KB))
}

fn binding_transport(binding: &Binding) -> u8 {
    if binding.transport == 0 {
        6
    } else {
        binding.transport
    }
}

fn binding_family(binding: &Binding) -> u8 {
    if binding.family == 0 {
        4
    } else {
        binding.family
    }
}

fn tcp_shape(shape: u8) -> Option<u8> {
    if shape == 0 {
        return Some(control::SHAPE_MODERN);
    }
    let base = control::r2o_link_shape_tcp_base(shape);
    if !matches!(
        base,
        control::SHAPE_MODERN | control::SHAPE_LEGACY | control::SHAPE_ECH_TCP
    ) {
        return None;
    }
    Some(shape)
}

fn binding_endpoint(binding: &Binding) -> Option<SocketAddr> {
    if binding.kind == "addr" {
        let address = binding.target.parse::<IpAddr>().ok()?;
        return Some(SocketAddr::new(
            address,
            if binding.port == 0 { 443 } else { binding.port },
        ));
    }
    binding.endpoint.parse::<SocketAddr>().ok()
}

fn has_exact_binding(catalog: &Catalog, host: &str, endpoint: SocketAddr, family: u8) -> bool {
    catalog.boxes.iter().any(|record| {
        record.bindings.iter().any(|binding| {
            binding.enabled
                && binding.level >= 3
                && !binding.plan_id.is_empty()
                && binding_transport(binding) == 6
                && binding_family(binding) == family
                && (binding.port == 0 || binding.port == endpoint.port())
                && ((binding.kind == "name" && binding.target.eq_ignore_ascii_case(host))
                    || (binding.kind == "addr"
                        && binding
                            .target
                            .parse::<IpAddr>()
                            .is_ok_and(|address| address == endpoint.ip())))
        })
    })
}

fn matching_plan<'a>(record: &'a BoxRecord, binding: &Binding) -> Option<&'a Plan> {
    record
        .plans
        .iter()
        .find(|plan| plan.id == binding.plan_id && plan.enabled && plan.proto == "tls")
}

fn catalog_sources(catalog: &Catalog) -> Vec<VolumeSource> {
    let mut sources = Vec::new();
    for record in &catalog.boxes {
        let Some(volume_kb) = volume_cut_kb(&record.fingerprint.signals) else {
            continue;
        };
        for binding in &record.bindings {
            if !binding.enabled
                || binding.level < 3
                || binding_transport(binding) != 6
                || binding.port > 0 && binding.port != 443
                || binding.confirmed <= 0
            {
                continue;
            }
            let Some(endpoint) = binding_endpoint(binding) else {
                continue;
            };
            let Some(shape) = tcp_shape(binding.shape) else {
                continue;
            };
            let Some(plan) = matching_plan(record, binding) else {
                continue;
            };
            let host = if binding.kind == "name" {
                binding.target.to_string()
            } else {
                String::new()
            };
            sources.push(VolumeSource {
                host,
                endpoint,
                family: binding_family(binding),
                shape,
                tcp_profile: binding.tcp_profile,
                probe_path: binding.probe_path.to_string(),
                plan_id: plan.id.to_string(),
                plan_text: plan.text.to_string(),
                volume_kb,
                confirmed: binding.confirmed,
                failures: 0,
                verified: false,
            });
        }
    }
    sources
}

fn history_sources(history: Option<&R2oVolumeNetworkHistory>, now_secs: i64) -> Vec<VolumeSource> {
    let Some(history) = history else {
        return Vec::new();
    };
    history
        .records
        .iter()
        .filter_map(|record| {
            if record.failures >= 3
                || record.confirmed <= 0
                || now_secs <= 0
                || now_secs.saturating_sub(record.confirmed) > R2O_VOLUME_NETWORK_TTL_SECS
                || record.plan_id.is_empty()
                || record.plan_text.is_empty()
            {
                return None;
            }
            let endpoint = record.endpoint.parse::<SocketAddr>().ok()?;
            let family = if endpoint.is_ipv4() { 4 } else { 6 };
            if record.family != 0 && record.family != family {
                return None;
            }
            let shape = tcp_shape(record.shape)?;
            Some(VolumeSource {
                host: record.host.clone(),
                endpoint,
                family,
                shape,
                tcp_profile: record.tcp_profile,
                probe_path: record.probe_path.clone(),
                plan_id: record.plan_id.clone(),
                plan_text: record.plan_text.clone(),
                volume_kb: record.volume_kb,
                confirmed: record.confirmed,
                failures: record.failures,
                verified: true,
            })
        })
        .collect()
}

fn select_plan(
    catalog: &Catalog,
    history: Option<&R2oVolumeNetworkHistory>,
    host: &str,
    endpoint: SocketAddr,
    now_secs: i64,
    asn_database: Option<&R2oAsnDatabase>,
) -> Option<R2oVolumeNetworkPlan> {
    let family = if endpoint.is_ipv4() { 4 } else { 6 };
    if has_exact_binding(catalog, host, endpoint, family) {
        return None;
    }
    let destination_asn = asn_number(asn_database, endpoint.ip());
    let suppressed: HashSet<(SocketAddr, String)> = history
        .map(|history| {
            history
                .records
                .iter()
                .filter(|record| record.failures >= 3)
                .filter_map(|record| {
                    Some((
                        record.endpoint.parse::<SocketAddr>().ok()?,
                        record.plan_id.clone(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    let mut sources = history_sources(history, now_secs);
    sources.extend(catalog_sources(catalog));
    let mut best: Option<((u8, u8, i32, i64, i32), R2oVolumeNetworkPlan)> = None;
    let mut seen = HashSet::new();
    for source in sources {
        let key = (source.endpoint, source.plan_id.clone());
        if suppressed.contains(&key) || !seen.insert(key) {
            continue;
        }
        if source.family != family
            || source.endpoint.port() != endpoint.port()
            || source.confirmed <= 0
            || now_secs <= 0
            || now_secs.saturating_sub(source.confirmed) > R2O_VOLUME_NETWORK_TTL_SECS
        {
            continue;
        }
        let stored_asn = asn_number(asn_database, source.endpoint.ip());
        let matched_asn = matches!(
            (destination_asn, stored_asn),
            (Some(left), Some(right)) if left == right
        );
        let prefix = source.endpoint.is_ipv4() == endpoint.is_ipv4()
            && same_neighbourhood(endpoint.ip(), source.endpoint.ip());
        if !matched_asn && !prefix {
            continue;
        }
        let score = (
            u8::from(source.verified),
            if matched_asn { 2 } else { 1 },
            -(source.volume_kb.abs_diff(R2O_VOLUME_NETWORK_TARGET_KB) as i32),
            source.confirmed,
            -i32::from(source.failures),
        );
        let candidate = R2oVolumeNetworkPlan {
            plan_id: source.plan_id,
            plan_text: source.plan_text,
            shape: source.shape,
            tcp_profile: source.tcp_profile,
            volume_kb: source.volume_kb,
            matched_asn,
            verified: source.verified,
        };
        if best
            .as_ref()
            .is_none_or(|(best_score, _)| score > *best_score)
        {
            best = Some((score, candidate));
        }
    }
    best.map(|(_, plan)| plan)
}

/// Выбрать подтверждённый план небольшого объёмного обрыва для соседней сети.
pub fn r2o_volume_network_plan(
    catalog: &Catalog,
    host: &str,
    endpoint: SocketAddr,
    now_secs: i64,
) -> Option<R2oVolumeNetworkPlan> {
    let database = asn_database_snapshot();
    select_plan(catalog, None, host, endpoint, now_secs, database.as_deref())
}

pub fn r2o_volume_network_plan_with_history(
    catalog: &Catalog,
    history: Option<&R2oVolumeNetworkHistory>,
    host: &str,
    endpoint: SocketAddr,
    now_secs: i64,
) -> Option<R2oVolumeNetworkPlan> {
    let database = asn_database_snapshot();
    select_plan(
        catalog,
        history,
        host,
        endpoint,
        now_secs,
        database.as_deref(),
    )
}

/// Сгенерировать варианты сетевого плана без привязки к имени: приманка
/// ClientHello, MD5-фальшивка и разрез payload_start. План не требует SNI и
/// подходит для произвольного адреса; ID выводится из программы и формы.
pub fn r2o_volume_network_plan_candidates(
    family: u8,
    shape: u8,
    _tcp_profile: u8,
    send_cap: usize,
) -> Vec<(String, String)> {
    let Some(shape) = tcp_shape(shape) else {
        return Vec::new();
    };
    let base = control::r2o_link_shape_tcp_base(shape);
    if !matches!(family, 4 | 6)
        || !matches!(
            base,
            control::SHAPE_MODERN | control::SHAPE_LEGACY | control::SHAPE_ECH_TCP
        )
    {
        return Vec::new();
    }
    let mut out = Vec::new();
    for decoy_index in 0..2 {
        let Some(decoy) = crate::r2o_rx_volume::r2o_rx_volume_name(decoy_index)
            .or_else(|| (decoy_index == 0).then_some("hcaptcha.com"))
        else {
            continue;
        };
        let Ok(hello) = crate::hello::r2o_rx_fake_client_hello(decoy) else {
            continue;
        };
        if send_cap != 0 && (hello.len() > send_cap || send_cap - hello.len() < 132) {
            continue;
        }
        let mut payload = String::with_capacity(hello.len() * 2);
        for byte in &hello {
            use std::fmt::Write as _;
            let _ = write!(payload, "{byte:02x}");
        }
        let tlsmod = if base == control::SHAPE_LEGACY {
            ""
        } else {
            " tlsmod=rnd,dupsid"
        };
        for split in [2usize, 1, 3, 4, 5] {
            let template = format!(
                "r2o-plan 1 12\nid 00000000000000000000000000000000\nproto tcp tls\nwire detect-tcp-v1\nsegment 1400\npayload 1 {payload}\npoison 1 md5\nfake payload=1 poison=1 repeats=8 gap_us=0 place=before{tlsmod}\nsplit payload_start +{split}\norder forward\n"
            );
            let Ok(id_hex) = crate::discovery::stable_plan_id_for_text(family, shape, &template)
            else {
                continue;
            };
            let Some(id_bytes) = r2o_hex_plan_id(&id_hex) else {
                continue;
            };
            let Ok(text) = crate::discovery::plan_text_for_trial(&template, id_bytes) else {
                continue;
            };
            out.push((id_hex, text));
        }
    }
    out
}

fn r2o_hex_plan_id(hex: &str) -> Option<[u8; 16]> {
    if hex.len() != 32 {
        return None;
    }
    let mut id = [0_u8; 16];
    for (index, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(id)
}

impl R2oVolumeNetworkHistory {
    pub fn load(path: &Path) -> Self {
        let Ok(bytes) = fs::read(path) else {
            return Self::default();
        };
        let Ok(mut history) = serde_json::from_slice::<Self>(&bytes) else {
            return Self::default();
        };
        history.records.retain(|record| {
            !record.endpoint.is_empty()
                && !record.plan_id.is_empty()
                && !record.plan_text.is_empty()
                && record.failures <= 3
        });
        history.records.truncate(R2O_VOLUME_NETWORK_HISTORY_CAP);
        history.observations.retain(|observation| {
            !observation.host.is_empty()
                && observation.endpoint.parse::<SocketAddr>().is_ok()
                && observation.shape != 0
                && observation.volume_kb > 0
                && observation.failures <= R2O_VOLUME_NETWORK_OBSERVATION_MAX_FAILURES
        });
        history
            .observations
            .truncate(R2O_VOLUME_NETWORK_OBSERVATION_CAP);
        history
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let temp = path.with_extension("json.pending");
        let bytes = serde_json::to_vec(self).map_err(io::Error::other)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&temp, path)
    }

    /// Записать наблюдение клиентского обрыва около 16 КБ. Оценка события
    /// сохраняется сразу, а `proven` отмечает подтверждение объёмным замером.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_client_stall(
        &mut self,
        host: &str,
        endpoint: SocketAddr,
        shape: u8,
        tcp_profile: u8,
        probe_path: &str,
        volume_kb: i32,
        now_secs: i64,
        proven: bool,
    ) -> bool {
        let Ok(host) = crate::domain::normalize(host) else {
            return false;
        };
        if host.parse::<IpAddr>().is_ok()
            || endpoint.port() != 443
            || now_secs <= 0
            || volume_kb <= 0
        {
            return false;
        }
        let Some(shape) = tcp_shape(shape) else {
            return false;
        };
        let family = if endpoint.is_ipv4() { 4 } else { 6 };
        let endpoint_text = endpoint.to_string();
        let volume_kb = volume_kb.clamp(1, R2O_VOLUME_NETWORK_MAX_KB);
        if self.records.iter().any(|record| {
            record.host.eq_ignore_ascii_case(&host)
                && record.endpoint == endpoint_text
                && record.shape == shape
                && record.failures < 3
                && record.confirmed > 0
                && now_secs.saturating_sub(record.confirmed) <= R2O_VOLUME_NETWORK_TTL_SECS
        }) {
            return false;
        }
        if let Some(index) = self.observations.iter().position(|observation| {
            observation.host.eq_ignore_ascii_case(&host)
                && observation.endpoint == endpoint_text
                && observation.shape == shape
        }) {
            let mut changed = false;
            let previous_checked = self.observations[index].checked;
            let observation = &mut self.observations[index];
            if observation.seen < now_secs {
                observation.seen = now_secs;
                changed = true;
            }
            if observation.family != family {
                observation.family = family;
                changed = true;
            }
            if tcp_profile != 0 && observation.tcp_profile != tcp_profile {
                observation.tcp_profile = tcp_profile;
                changed = true;
            }
            if !probe_path.is_empty()
                && observation.probe_path != probe_path
                && (observation.probe_path.is_empty() || observation.probe_path == "/" || proven)
            {
                observation.probe_path = probe_path.to_owned();
                changed = true;
            }
            if proven {
                if observation.volume_kb != volume_kb {
                    observation.volume_kb = volume_kb;
                    changed = true;
                }
                if observation.evidence < now_secs {
                    observation.evidence = now_secs;
                    changed = true;
                }
                if observation.failures >= R2O_VOLUME_NETWORK_OBSERVATION_MAX_FAILURES
                    && now_secs.saturating_sub(previous_checked)
                        >= R2O_VOLUME_NETWORK_OBSERVATION_TOMBSTONE_SECS
                {
                    observation.failures = 0;
                    observation.checked = 0;
                    observation.cursor = 0;
                    changed = true;
                }
            } else if observation.evidence == 0 && observation.volume_kb != volume_kb {
                observation.volume_kb = volume_kb;
                changed = true;
            }
            return changed;
        }
        while self.observations.len() >= R2O_VOLUME_NETWORK_OBSERVATION_CAP {
            let Some((index, _)) = self
                .observations
                .iter()
                .enumerate()
                .min_by_key(|(_, observation)| (observation.evidence > 0, observation.seen))
            else {
                break;
            };
            self.observations.remove(index);
        }
        self.observations.push(R2oVolumeNetworkObservation {
            host,
            endpoint: endpoint_text,
            family,
            shape,
            tcp_profile,
            probe_path: probe_path.to_owned(),
            volume_kb,
            seen: now_secs,
            evidence: if proven { now_secs } else { 0 },
            checked: 0,
            failures: 0,
            searches: 0,
            cursor: 0,
        });
        true
    }

    #[allow(clippy::too_many_arguments)]
    pub fn observe_volume_evidence(
        &mut self,
        host: &str,
        endpoint: SocketAddr,
        shape: u8,
        tcp_profile: u8,
        probe_path: &str,
        cut_kb: i32,
        now_secs: i64,
    ) -> bool {
        self.observe_client_stall(
            host,
            endpoint,
            shape,
            tcp_profile,
            probe_path,
            cut_kb,
            now_secs,
            true,
        )
    }

    fn observation_due(observation: &R2oVolumeNetworkObservation, now_secs: i64) -> bool {
        if observation.evidence <= 0
            || observation.failures >= R2O_VOLUME_NETWORK_OBSERVATION_MAX_FAILURES
            || now_secs < observation.evidence
            || now_secs.saturating_sub(observation.evidence) > R2O_VOLUME_NETWORK_TTL_SECS
        {
            return false;
        }
        if observation.checked <= 0 {
            return true;
        }
        let wait = R2O_VOLUME_NETWORK_OBSERVATION_RETRY_SECS
            .saturating_mul(1_i64 << u32::from(observation.failures.min(4)))
            .min(R2O_VOLUME_NETWORK_TTL_SECS / 2);
        now_secs.saturating_sub(observation.checked) >= wait
    }

    pub fn pending_observations(&self, now_secs: i64) -> Vec<R2oVolumeNetworkObservation> {
        let mut due: Vec<_> = self
            .observations
            .iter()
            .filter(|observation| Self::observation_due(observation, now_secs))
            .cloned()
            .collect();
        due.sort_by_key(|observation| observation.checked);
        due
    }

    pub fn begin_observation_search(
        &mut self,
        host: &str,
        endpoint: SocketAddr,
        shape: u8,
        now_secs: i64,
    ) -> bool {
        let endpoint = endpoint.to_string();
        let Some(observation) = self.observations.iter_mut().find(|observation| {
            observation.host.eq_ignore_ascii_case(host)
                && observation.endpoint == endpoint
                && observation.shape == shape
        }) else {
            return false;
        };
        observation.checked = now_secs.max(1);
        observation.searches = observation.searches.saturating_add(1);
        observation.cursor = observation.cursor.wrapping_add(1);
        true
    }

    pub fn fail_observation_search(
        &mut self,
        host: &str,
        endpoint: SocketAddr,
        shape: u8,
        now_secs: i64,
    ) -> bool {
        let endpoint = endpoint.to_string();
        let Some(observation) = self.observations.iter_mut().find(|observation| {
            observation.host.eq_ignore_ascii_case(host)
                && observation.endpoint == endpoint
                && observation.shape == shape
        }) else {
            return false;
        };
        observation.checked = now_secs.max(1);
        observation.failures = observation
            .failures
            .saturating_add(1)
            .min(R2O_VOLUME_NETWORK_OBSERVATION_MAX_FAILURES);
        true
    }

    #[allow(clippy::too_many_arguments)]
    pub fn complete_observation_search(
        &mut self,
        host: &str,
        endpoint: SocketAddr,
        shape: u8,
        tcp_profile: u8,
        plan_id: &str,
        plan_text: &str,
        now_secs: i64,
    ) -> bool {
        if plan_id.is_empty() || plan_text.is_empty() || now_secs <= 0 {
            return false;
        }
        let endpoint_text = endpoint.to_string();
        let Some(index) = self.observations.iter().position(|observation| {
            observation.host.eq_ignore_ascii_case(host)
                && observation.endpoint == endpoint_text
                && observation.shape == shape
        }) else {
            return false;
        };
        let observation = self.observations.remove(index);
        let probe_path = if observation.probe_path.is_empty() {
            "/".to_owned()
        } else {
            observation.probe_path
        };
        let host = crate::domain::normalize(host).unwrap_or(observation.host);
        let profile = if tcp_profile != 0 {
            tcp_profile
        } else {
            observation.tcp_profile
        };
        if let Some(record) = self
            .records
            .iter_mut()
            .find(|record| record.endpoint == endpoint_text && record.plan_id == plan_id)
        {
            record.host = host;
            record.family = observation.family;
            record.shape = shape;
            record.tcp_profile = profile;
            record.probe_path = probe_path;
            record.plan_text = plan_text.to_owned();
            record.volume_kb = observation.volume_kb;
            record.confirmed = now_secs;
            record.checked = now_secs;
            record.failures = 0;
        } else {
            self.records.push(R2oVolumeNetworkRecord {
                host,
                endpoint: endpoint_text,
                family: observation.family,
                shape,
                tcp_profile: profile,
                probe_path,
                plan_id: plan_id.to_owned(),
                plan_text: plan_text.to_owned(),
                volume_kb: observation.volume_kb,
                confirmed: now_secs,
                checked: now_secs,
                failures: 0,
            });
        }
        if self.records.len() > R2O_VOLUME_NETWORK_HISTORY_CAP {
            self.records
                .sort_by_key(|record| std::cmp::Reverse(record.confirmed));
            self.records.truncate(R2O_VOLUME_NETWORK_HISTORY_CAP);
        }
        true
    }

    pub fn prune_observations(&mut self, now_secs: i64) -> bool {
        let before = self.observations.len();
        self.observations.retain(|observation| {
            let age = now_secs.saturating_sub(observation.seen.max(observation.evidence));
            if observation.evidence <= 0 {
                age <= R2O_VOLUME_NETWORK_OBSERVATION_TOMBSTONE_SECS
            } else {
                age <= R2O_VOLUME_NETWORK_TTL_SECS
            }
        });
        before != self.observations.len()
    }

    /// Добавить в историю подтверждённые небольшие обрывы из каталога.
    pub fn merge_catalog(&mut self, catalog: &Catalog, _now_secs: i64) -> bool {
        let mut changed = false;
        for source in catalog_sources(catalog) {
            if source.host.is_empty() || source.host.parse::<IpAddr>().is_ok() {
                continue;
            }
            let key_endpoint = source.endpoint.to_string();
            if let Some(existing) = self
                .records
                .iter_mut()
                .find(|record| record.endpoint == key_endpoint && record.plan_id == source.plan_id)
            {
                if existing.plan_text != source.plan_text
                    || existing.shape != source.shape
                    || existing.tcp_profile != source.tcp_profile
                    || existing.probe_path != source.probe_path
                    || existing.volume_kb != source.volume_kb
                    || existing.host != source.host
                {
                    existing.plan_text = source.plan_text;
                    existing.shape = source.shape;
                    existing.tcp_profile = source.tcp_profile;
                    existing.probe_path = source.probe_path;
                    existing.volume_kb = source.volume_kb;
                    existing.host = source.host;
                    changed = true;
                }
                if source.confirmed > existing.confirmed {
                    existing.confirmed = source.confirmed;
                    changed = true;
                }
                continue;
            }
            self.records.push(R2oVolumeNetworkRecord {
                host: source.host,
                endpoint: key_endpoint,
                family: source.family,
                shape: source.shape,
                tcp_profile: source.tcp_profile,
                probe_path: source.probe_path,
                plan_id: source.plan_id,
                plan_text: source.plan_text,
                volume_kb: source.volume_kb,
                confirmed: source.confirmed,
                // Новый источник сразу попадает в очередь фоновой проверки.
                checked: 0,
                failures: 0,
            });
            changed = true;
        }
        if self.records.len() > R2O_VOLUME_NETWORK_HISTORY_CAP {
            self.records
                .sort_by_key(|record| std::cmp::Reverse(record.confirmed));
            self.records.truncate(R2O_VOLUME_NETWORK_HISTORY_CAP);
            changed = true;
        }
        changed
    }

    fn record_due(record: &R2oVolumeNetworkRecord, now_secs: i64) -> bool {
        if record.host.is_empty()
            || record.host.parse::<IpAddr>().is_ok()
            || record.endpoint.parse::<SocketAddr>().is_err()
            || record.failures >= 3
        {
            return false;
        }
        if record.checked <= 0 {
            return true;
        }
        let wait = if record.failures == 0 {
            R2O_VOLUME_NETWORK_TTL_SECS / 2
        } else {
            R2O_VOLUME_NETWORK_RETRY_BASE_SECS
                .saturating_mul(1_i64 << u32::from(record.failures.saturating_sub(1).min(2)))
                .min(R2O_VOLUME_NETWORK_TTL_SECS / 2)
        };
        now_secs.saturating_sub(record.checked) >= wait
    }

    pub fn refresh_due(&self, now_secs: i64) -> Vec<R2oVolumeNetworkRecord> {
        let mut due: Vec<_> = self
            .records
            .iter()
            .filter(|record| Self::record_due(record, now_secs))
            .cloned()
            .collect();
        due.sort_by_key(|record| record.checked);
        due
    }

    pub fn has_fresh_records(&self, now_secs: i64) -> bool {
        !history_sources(Some(self), now_secs).is_empty()
    }

    pub fn finish_check(&mut self, endpoint: &str, plan_id: &str, now_secs: i64, ok: bool) -> bool {
        let Some(index) = self
            .records
            .iter()
            .position(|record| record.endpoint == endpoint && record.plan_id == plan_id)
        else {
            return false;
        };
        if ok {
            let record = &mut self.records[index];
            record.checked = now_secs;
            record.confirmed = now_secs;
            record.failures = 0;
        } else {
            self.records[index].checked = now_secs;
            self.records[index].failures = self.records[index].failures.saturating_add(1).min(3);
            // Не удаляем запись полностью: иначе тот же план из каталога был бы
            // снова добавлен как новый. Три неудачи оставляют надгробие.
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{BoxRecord, Fingerprint, Plan, Signal};
    use std::io::Cursor;

    fn catalog(volume: i32, endpoint: &str, confirmed: i64) -> Catalog {
        let plan = Plan {
            id: "11111111111111111111111111111111".into(),
            proto: "tls".into(),
            text: "r2o-plan 1 14\nid 11111111111111111111111111111111\nproto tcp tls\nwire detect-tcp-v1\ninput tls-sni\nsegment 1400\nsplit sni_middle +0\norder forward\n".into(),
            added: confirmed,
            successes: 4,
            enabled: true,
        };
        let endpoint_address: SocketAddr = endpoint.parse().unwrap();
        let binding = Binding {
            kind: "name".into(),
            target: "measured.example".into(),
            plan_id: plan.id.clone(),
            level: 5,
            confirmed,
            successes: 4,
            enabled: true,
            port: 443,
            endpoint: endpoint.into(),
            transport: 6,
            family: if endpoint_address.is_ipv4() { 4 } else { 6 },
            shape: control::SHAPE_MODERN,
            tcp_profile: 2,
            ..Default::default()
        };
        Catalog {
            boxes: vec![BoxRecord {
                id: "volume".into(),
                created: confirmed,
                updated: confirmed,
                fingerprint: Fingerprint {
                    method: 1,
                    signals: vec![Signal {
                        kind: "rx-volume-wire".into(),
                        volume,
                        seen: 1,
                        ..Default::default()
                    }],
                },
                plans: vec![plan],
                bindings: vec![binding],
            }],
            ..Default::default()
        }
    }

    #[test]
    fn small_cut_plan_is_offered_to_neighbour_address_without_exact_binding() {
        let now = 1_000_000;
        let catalog = catalog(16, "198.51.100.10:443", now);
        let plan = r2o_volume_network_plan(
            &catalog,
            "new.example",
            "198.51.100.20:443".parse().unwrap(),
            now + 30,
        )
        .expect("соседний адрес должен получить план");
        assert_eq!(plan.plan_id, "11111111111111111111111111111111");
        assert_eq!(plan.volume_kb, 16);
        assert_eq!(plan.shape, control::SHAPE_MODERN);
        assert!(!plan.matched_asn);
        assert!(!plan.verified);
        assert!(
            r2o_volume_network_plan(
                &catalog,
                "new.example",
                "198.51.101.20:443".parse().unwrap(),
                now + 30,
            )
            .is_none()
        );
    }

    #[test]
    fn large_and_expired_and_exact_entries_are_not_reused() {
        let now = 1_000_000;
        let endpoint: SocketAddr = "198.51.100.20:443".parse().unwrap();
        let large = catalog(512, "198.51.100.10:443", now);
        assert!(r2o_volume_network_plan(&large, "new.example", endpoint, now).is_none());
        let expired = catalog(
            16,
            "198.51.100.10:443",
            now - R2O_VOLUME_NETWORK_TTL_SECS - 1,
        );
        assert!(r2o_volume_network_plan(&expired, "new.example", endpoint, now).is_none());
        let exact = catalog(16, "198.51.100.20:443", now);
        assert!(r2o_volume_network_plan(&exact, "measured.example", endpoint, now + 1).is_none());
    }

    #[test]
    fn asn_database_matches_addresses_from_different_prefixes() {
        let now = 1_000_000;
        let catalog = catalog(16, "198.51.100.10:443", now);
        let database = R2oAsnDatabase::from_reader(Cursor::new(
            "198.51.100.0\t198.51.100.255\t64500\tZZ\tTEST-NET\n203.0.113.0\t203.0.113.255\t64500\tZZ\tTEST-NET\n",
        ))
        .unwrap();
        let plan = select_plan(
            &catalog,
            None,
            "new.example",
            "203.0.113.20:443".parse().unwrap(),
            now + 30,
            Some(&database),
        )
        .expect("общая ASN должна связать разные подсети");
        assert!(plan.matched_asn);
    }

    #[test]
    fn history_extends_and_expires_network_plan_after_background_check() {
        let now = 1_000_000;
        let catalog = catalog(16, "198.51.100.10:443", now);
        let mut history = R2oVolumeNetworkHistory::default();
        assert!(history.merge_catalog(&catalog, now));
        assert_eq!(history.records.len(), 1);
        assert_eq!(history.refresh_due(now).len(), 1);
        let endpoint: SocketAddr = "198.51.100.20:443".parse().unwrap();
        let verified = r2o_volume_network_plan_with_history(
            &catalog,
            Some(&history),
            "new.example",
            endpoint,
            now + 10,
        )
        .expect("история должна дать план");
        assert!(verified.verified);
        // После фоновой проверки срок источника продлевается.
        assert!(history.finish_check(
            "198.51.100.10:443",
            "11111111111111111111111111111111",
            now + 20,
            true
        ));
        assert!(history.records[0].checked == now + 20);
        assert!(history.refresh_due(now + 5).is_empty());
        assert!(
            history
                .refresh_due(now + 20 + R2O_VOLUME_NETWORK_TTL_SECS / 2)
                .len()
                == 1
        );
        assert!(
            r2o_volume_network_plan_with_history(
                &catalog,
                Some(&history),
                "new.example",
                endpoint,
                now + R2O_VOLUME_NETWORK_TTL_SECS - 1,
            )
            .is_some()
        );
        assert!(
            r2o_volume_network_plan_with_history(
                &catalog,
                Some(&history),
                "new.example",
                endpoint,
                now + 20 + R2O_VOLUME_NETWORK_TTL_SECS + 1,
            )
            .is_none()
        );
    }

    #[test]
    fn repeated_background_failures_tombstone_catalog_source() {
        let now = 1_000_000;
        let catalog = catalog(16, "198.51.100.10:443", now);
        let mut history = R2oVolumeNetworkHistory::default();
        assert!(history.merge_catalog(&catalog, now));
        for attempt in 1..=3 {
            assert!(history.finish_check(
                "198.51.100.10:443",
                "11111111111111111111111111111111",
                now + attempt * 600,
                false
            ));
        }
        assert_eq!(history.records[0].failures, 3);
        assert!(!history.has_fresh_records(now + 2_000));
        assert!(history.refresh_due(now + 10_000).is_empty());
        assert!(!history.merge_catalog(&catalog, now + 20_000));
        assert_eq!(history.records[0].failures, 3);
        assert!(
            r2o_volume_network_plan_with_history(
                &catalog,
                Some(&history),
                "new.example",
                "198.51.100.20:443".parse().unwrap(),
                now + 30,
            )
            .is_none()
        );
    }

    #[test]
    fn observation_roundtrip_creates_ech_network_record_for_neighbour() {
        let now = 1_000_000;
        let endpoint: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let mut history = R2oVolumeNetworkHistory::default();
        assert!(history.observe_client_stall(
            "observed.example",
            endpoint,
            control::SHAPE_ECH_TS,
            2,
            "/asset.css",
            16,
            now,
            false,
        ));
        assert!(history.pending_observations(now).is_empty());
        assert!(history.observe_volume_evidence(
            "observed.example",
            endpoint,
            control::SHAPE_ECH_TS,
            2,
            "/asset.css",
            16,
            now + 5,
        ));
        let pending = history.pending_observations(now + 6);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].evidence, now + 5);
        assert!(history.begin_observation_search(
            "observed.example",
            endpoint,
            control::SHAPE_ECH_TS,
            now + 6,
        ));
        assert_eq!(history.observations[0].cursor, 1);
        let plans = r2o_volume_network_plan_candidates(4, control::SHAPE_ECH_TS, 2, 1492);
        assert!(!plans.is_empty());
        let (plan_id, plan_text) = &plans[0];
        assert!(history.complete_observation_search(
            "observed.example",
            endpoint,
            control::SHAPE_ECH_TS,
            2,
            plan_id,
            plan_text,
            now + 30,
        ));
        assert!(history.observations.is_empty());
        assert_eq!(history.records.len(), 1);
        assert_eq!(history.records[0].shape, control::SHAPE_ECH_TS);
        let catalog = Catalog::default();
        let selected = r2o_volume_network_plan_with_history(
            &catalog,
            Some(&history),
            "neighbour.example",
            "198.51.100.20:443".parse().unwrap(),
            now + 31,
        )
        .expect("ECH-запись должна переноситься на соседний адрес");
        assert_eq!(selected.shape, control::SHAPE_ECH_TS);
        assert!(selected.verified);
    }

    #[test]
    fn observation_failures_back_off_and_expire() {
        let now = 1_000_000;
        let endpoint: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let mut history = R2oVolumeNetworkHistory::default();
        assert!(history.observe_volume_evidence(
            "observed.example",
            endpoint,
            control::SHAPE_MODERN,
            2,
            "/",
            16,
            now,
        ));
        assert_eq!(history.pending_observations(now).len(), 1);
        assert!(history.begin_observation_search(
            "observed.example",
            endpoint,
            control::SHAPE_MODERN,
            now + 1,
        ));
        assert!(history.pending_observations(now + 30).is_empty());
        assert_eq!(history.pending_observations(now + 31).len(), 1);
        assert!(history.fail_observation_search(
            "observed.example",
            endpoint,
            control::SHAPE_MODERN,
            now + 2,
        ));
        assert!(history.pending_observations(now + 61).is_empty());
        assert_eq!(history.pending_observations(now + 62).len(), 1);
        for attempt in 1..R2O_VOLUME_NETWORK_OBSERVATION_MAX_FAILURES {
            assert!(history.begin_observation_search(
                "observed.example",
                endpoint,
                control::SHAPE_MODERN,
                now + 100 + i64::from(attempt),
            ));
            assert!(history.fail_observation_search(
                "observed.example",
                endpoint,
                control::SHAPE_MODERN,
                now + 100 + i64::from(attempt),
            ));
        }
        assert_eq!(
            history.observations[0].failures,
            R2O_VOLUME_NETWORK_OBSERVATION_MAX_FAILURES
        );
        assert!(history.pending_observations(now + 10_000).is_empty());
        assert!(
            !history.prune_observations(now + R2O_VOLUME_NETWORK_OBSERVATION_TOMBSTONE_SECS + 1)
        );
        assert!(history.prune_observations(now + R2O_VOLUME_NETWORK_TTL_SECS + 1));
        assert!(history.observations.is_empty());
    }

    #[test]
    fn observation_tombstone_restarts_only_after_proven_pause() {
        let now = 1_000_000;
        let endpoint: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let mut history = R2oVolumeNetworkHistory::default();
        assert!(history.observe_volume_evidence(
            "observed.example",
            endpoint,
            control::SHAPE_MODERN,
            2,
            "/",
            16,
            now,
        ));
        for attempt in 0..R2O_VOLUME_NETWORK_OBSERVATION_MAX_FAILURES {
            assert!(history.begin_observation_search(
                "observed.example",
                endpoint,
                control::SHAPE_MODERN,
                now + i64::from(attempt) + 1,
            ));
            assert!(history.fail_observation_search(
                "observed.example",
                endpoint,
                control::SHAPE_MODERN,
                now + i64::from(attempt) + 1,
            ));
        }
        let later = now
            + R2O_VOLUME_NETWORK_OBSERVATION_MAX_FAILURES as i64
            + R2O_VOLUME_NETWORK_OBSERVATION_TOMBSTONE_SECS
            + 10;
        assert!(history.observe_client_stall(
            "observed.example",
            endpoint,
            control::SHAPE_MODERN,
            2,
            "/",
            16,
            later,
            false,
        ));
        assert!(history.pending_observations(later).is_empty());
        let after_pause = later + 10;
        assert!(history.observe_volume_evidence(
            "observed.example",
            endpoint,
            control::SHAPE_MODERN,
            2,
            "/asset.css",
            20,
            after_pause,
        ));
        assert_eq!(history.observations[0].failures, 0);
        assert_eq!(history.observations[0].cursor, 0);
        assert_eq!(history.observations[0].probe_path, "/asset.css");
        assert_eq!(history.pending_observations(after_pause).len(), 1);
    }

    #[test]
    fn unproven_observation_expires_without_search() {
        let now = 1_000_000;
        let endpoint: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let mut history = R2oVolumeNetworkHistory::default();
        assert!(history.observe_client_stall(
            "observed.example",
            endpoint,
            control::SHAPE_MODERN,
            2,
            "/",
            16,
            now,
            false,
        ));
        assert!(history.pending_observations(now).is_empty());
        assert!(!history.prune_observations(now + R2O_VOLUME_NETWORK_OBSERVATION_TOMBSTONE_SECS));
        assert!(
            history.prune_observations(now + R2O_VOLUME_NETWORK_OBSERVATION_TOMBSTONE_SECS + 1)
        );
        assert!(history.observations.is_empty());
    }

    #[test]
    fn network_plan_candidates_are_valid_for_all_shapes_including_ech() {
        for shape in [
            control::SHAPE_MODERN,
            control::SHAPE_LEGACY,
            control::SHAPE_ECH_TCP,
            control::SHAPE_ECH_TS,
        ] {
            let plans = r2o_volume_network_plan_candidates(4, shape, 2, 1492);
            assert_eq!(plans.len(), 10, "shape {shape}");
            let mut ids = std::collections::HashSet::new();
            for (id, text) in plans {
                assert!(text.contains("poison 1 md5"));
                assert!(!text.contains("input tls-sni"));
                if shape != control::SHAPE_LEGACY {
                    assert!(text.contains("tlsmod=rnd,dupsid"));
                }
                let compiled = crate::plan_text::compile_plan(&text).unwrap();
                let plan = compiled.plan();
                let compiled_id: String =
                    plan.id.iter().map(|byte| format!("{byte:02x}")).collect();
                assert_eq!(id, compiled_id);
                assert!(ids.insert(id));
                r2o_datapath::engine::validate_runtime_plan(plan).unwrap();
            }
        }
        assert!(r2o_volume_network_plan_candidates(5, control::SHAPE_ECH_TCP, 2, 0).is_empty());
        assert!(r2o_volume_network_plan_candidates(4, control::SHAPE_ECH_TCP, 2, 64).is_empty());
        let v4 = r2o_volume_network_plan_candidates(4, control::SHAPE_MODERN, 2, 1492);
        let v6 = r2o_volume_network_plan_candidates(6, control::SHAPE_MODERN, 2, 1492);
        assert_eq!(v6.len(), 10);
        assert_ne!(v4[0].0, v6[0].0);
    }

    #[test]
    fn history_roundtrips_observations_and_loads_legacy_file() {
        let now = 1_000_000;
        let mut history = R2oVolumeNetworkHistory::default();
        assert!(history.observe_volume_evidence(
            "observed.example",
            "198.51.100.10:443".parse().unwrap(),
            control::SHAPE_ECH_TS,
            2,
            "/asset.css",
            16,
            now,
        ));
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "r2o-volume-network-{}-{unique}.json",
            std::process::id()
        ));
        history.save(&path).unwrap();
        assert_eq!(R2oVolumeNetworkHistory::load(&path), history);
        std::fs::write(&path, b"{\"records\":[]}").unwrap();
        let legacy = R2oVolumeNetworkHistory::load(&path);
        assert!(legacy.records.is_empty());
        assert!(legacy.observations.is_empty());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn asn_archive_decodes_and_parses() {
        use flate2::write::GzEncoder;
        let tsv = b"198.51.100.0\t198.51.100.255\t64500\tZZ\tTEST-NET LLC \"QUOTED\"\n203.0.113.0\t203.0.113.255\t0\tNone\tNot routed\n2001:db8::\t2001:db8::ffff\t64501\tZZ\tV6 \"TEST\"\n";
        let mut encoder = GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(tsv).unwrap();
        let archive = encoder.finish().unwrap();
        let mut decoded = Vec::new();
        r2o_decode_asn_archive_to(&archive, &mut decoded).unwrap();
        assert_eq!(decoded, tsv);
        let database = R2oAsnDatabase::from_reader(Cursor::new(&decoded)).unwrap();
        assert_eq!(
            asn_number(Some(&database), "198.51.100.10".parse().unwrap()),
            Some(64500)
        );
        assert_eq!(
            asn_number(Some(&database), "203.0.113.10".parse().unwrap()),
            None
        );
        assert_eq!(
            asn_number(Some(&database), "198.51.99.255".parse().unwrap()),
            None
        );
        assert_eq!(
            asn_number(Some(&database), "2001:db8::1".parse().unwrap()),
            Some(64501)
        );
        assert!(r2o_decode_asn_archive_to(b"not-gzip", &mut Vec::new()).is_err());
        let empty = GzEncoder::new(Vec::new(), flate2::Compression::default())
            .finish()
            .unwrap();
        assert!(r2o_decode_asn_archive_to(&empty, &mut Vec::new()).is_err());
        assert!(
            R2oAsnDatabase::from_reader(Cursor::new(
                b"203.0.113.0\t203.0.113.255\t0\tNone\tNot routed\n"
            ))
            .is_err()
        );
    }

    #[test]
    fn asn_refresh_decision_loads_downloads_and_protects_explicit_file() {
        use R2oAsnRefreshWork::{Download, Load, ReportMissingExplicit};
        assert_eq!(
            r2o_asn_refresh_work(false, false, false, true, true),
            Some(Download)
        );
        assert_eq!(
            r2o_asn_refresh_work(false, false, true, true, true),
            Some(ReportMissingExplicit)
        );
        assert_eq!(r2o_asn_refresh_work(false, false, true, true, false), None);
        assert_eq!(
            r2o_asn_refresh_work(true, false, false, true, false),
            Some(Load)
        );
        assert_eq!(r2o_asn_refresh_work(true, true, false, false, true), None);
        assert_eq!(r2o_asn_refresh_work(true, true, false, true, false), None);
        assert_eq!(
            r2o_asn_refresh_work(true, true, false, true, true),
            Some(Download)
        );
        assert_eq!(r2o_asn_refresh_work(true, true, true, true, true), None);
        assert_eq!(
            r2o_asn_refresh_work(true, false, true, false, true),
            Some(Load)
        );
    }

    #[test]
    fn asn_download_writes_archive_and_builds_database() {
        use flate2::write::GzEncoder;
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let tsv = b"198.51.100.0\t198.51.100.255\t64500\tZZ\tTEST-NET\n";
        let mut encoder = GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(tsv).unwrap();
        let archive = encoder.finish().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = [0_u8; 1024];
            let _ = socket.read(&mut request);
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                archive.len()
            )
            .unwrap();
            socket.write_all(&archive).unwrap();
        });
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("r2o-asn-{}-{unique}.tsv", std::process::id()));
        let database = download_asn_database_from_url(
            &format!("http://{address}/ip2asn-combined.tsv.gz"),
            &path,
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), tsv);
        assert_eq!(
            asn_number(Some(&database), "198.51.100.10".parse().unwrap()),
            Some(64500)
        );
        let _ = std::fs::remove_file(path);
    }
}
