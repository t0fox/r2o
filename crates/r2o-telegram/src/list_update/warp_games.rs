//! Загрузка каталога маршрутизации игр для WARP через ListUpdater.

use super::{ListFetch, ListUpdater, atomic_write, is_usable_edge_ip, normalize_domain, now_epoch};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;

const TREE_URL: &str =
    "https://api.github.com/repos/YOZH3G/ru-gaming-blocklist/git/trees/main?recursive=1";
const RAW_BASE: &str = "https://raw.githubusercontent.com/YOZH3G/ru-gaming-blocklist/main";
const VERSION: u32 = 1;
const TREE_MAX_BYTES: usize = 160 * 1024;
const BLOB_MAX_BYTES: usize = 320 * 1024;
const CATALOG_MAX_BYTES: usize = 768 * 1024;
const MAX_PROFILES: usize = 96;
const MAX_PROFILE_ENTRIES: usize = 12_288;
const MAX_CATALOG_DOMAINS: usize = 2048;
const MAX_CATALOG_PREFIXES: usize = 16_384;
const REFRESH_TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Debug, Deserialize)]
struct Tree {
    sha: String,
    truncated: bool,
    tree: Vec<TreeEntry>,
}

#[derive(Debug, Deserialize)]
struct TreeEntry {
    path: String,
    mode: String,
    #[serde(rename = "type")]
    kind: String,
    sha: String,
    size: Option<usize>,
}

#[derive(Deserialize)]
struct CatalogSources {
    game_map: BTreeMap<String, Vec<String>>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
struct Profile {
    id: String,
    title: String,
    kind: ProfileKind,
    broad: bool,
    domains: Vec<String>,
    prefixes: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum ProfileKind {
    Game,
    Platform,
}

#[derive(Debug, Deserialize, Serialize)]
struct Catalog {
    version: u32,
    updated_at: u64,
    profiles: Vec<Profile>,
    cache: CatalogCache,
}

#[derive(Debug, Deserialize, Serialize)]
struct CatalogCache {
    tree: String,
    etag: Option<String>,
    blobs: BTreeMap<String, String>,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct WarpGamesSummary {
    updated_at: u64,
    profiles: usize,
    entries: usize,
    changed: bool,
}

impl Catalog {
    fn summary(&self, changed: bool) -> WarpGamesSummary {
        WarpGamesSummary {
            updated_at: self.updated_at,
            profiles: self.profiles.len(),
            entries: self.profiles.iter().map(profile_entries).sum(),
            changed,
        }
    }

    fn is_valid(&self) -> bool {
        self.version == VERSION
            && self.updated_at > 0
            && valid_sha(&self.cache.tree)
            && !self.profiles.is_empty()
            && self.profiles.len() <= MAX_PROFILES
            && self.profiles.len() == self.cache.blobs.len()
            && self.profiles.windows(2).all(|pair| pair[0].id < pair[1].id)
            && self
                .profiles
                .iter()
                .map(|profile| profile.domains.len())
                .sum::<usize>()
                <= MAX_CATALOG_DOMAINS
            && self
                .profiles
                .iter()
                .map(|profile| profile.prefixes.len())
                .sum::<usize>()
                <= MAX_CATALOG_PREFIXES
            && self.profiles.iter().all(|profile| {
                valid_id(&profile.id)
                    && self
                        .cache
                        .blobs
                        .get(&profile.id)
                        .is_some_and(|sha| valid_sha(sha))
                    && !profile.title.is_empty()
                    && profile.title.len() <= 96
                    && !profile.title.chars().any(char::is_control)
                    && (1..=MAX_PROFILE_ENTRIES).contains(&profile_entries(profile))
                    && profile.domains.windows(2).all(|pair| pair[0] < pair[1])
                    && profile.prefixes.windows(2).all(|pair| pair[0] < pair[1])
                    && profile
                        .domains
                        .iter()
                        .all(|domain| game_domain(domain).as_deref() == Some(domain.as_str()))
                    && profile.prefixes.iter().all(|prefix| {
                        game_prefix(prefix).is_some_and(|(valid, _)| valid == *prefix)
                    })
            })
    }
}

/// Обновить опубликованные профили установленного модуля WARP.
pub async fn refresh_warp_games_from_env() -> Result<WarpGamesSummary, String> {
    let updater = ListUpdater::from_env();
    tokio::time::timeout(REFRESH_TIMEOUT, updater.refresh_warp_games())
        .await
        .map_err(|_| "истекло время обновления игровых профилей".to_string())?
}

impl<F: ListFetch> ListUpdater<F> {
    async fn refresh_warp_games(&self) -> Result<WarpGamesSummary, String> {
        let root = &self.paths.r2o_dir;
        if !root.join("modules/warp/current/r2o-warp").is_file() {
            return Err("модуль WARP не установлен".to_string());
        }
        let directory = StateDirectory::open(root).map_err(state_error)?;
        let _lock = directory.lock().map_err(state_error)?;
        self.update_game_catalog(&directory.path).await
    }

    async fn update_game_catalog(&self, directory: &Path) -> Result<WarpGamesSummary, String> {
        let destination = directory.join("games.json");
        let mut previous = read_catalog(&destination);
        let etag = previous
            .as_ref()
            .and_then(|catalog| catalog.cache.etag.as_deref())
            .filter(|tag| valid_etag(tag));

        let response = self.download_object(TREE_URL, TREE_MAX_BYTES, etag).await?;
        if response.status == 304 {
            let conditional = etag.is_some();
            return previous
                .filter(|_| conditional)
                .map(|catalog| catalog.summary(false))
                .ok_or_else(|| "GitHub вернул 304 без локальной версии списка".to_string());
        }
        let tree: Tree = serde_json::from_slice(&response.body)
            .map_err(|error| format!("некорректный индекс игровых профилей: {error}"))?;
        if tree.truncated || !valid_sha(&tree.sha) {
            return Err("получен неполный индекс игровых профилей".to_string());
        }
        let etag = response.etag.filter(|tag| valid_etag(tag));
        if let Some(catalog) = previous
            .as_mut()
            .filter(|catalog| catalog.cache.tree == tree.sha)
        {
            if catalog.cache.etag != etag {
                catalog.cache.etag = etag;
                write_catalog(&destination, catalog)?;
            }
            return Ok(catalog.summary(false));
        }

        let (sources, indexed) = extract_profiles(tree.tree)?;
        let raw = self.download_game_blob(&sources).await?;
        let sources: CatalogSources = serde_json::from_slice(&raw)
            .map_err(|error| format!("некорректный sources.json игровых профилей: {error}"))?;
        if sources.game_map.is_empty() || sources.game_map.len() > MAX_PROFILES {
            return Err("недопустимый размер game_map".to_string());
        }

        let previous_time = previous.as_ref().map(|catalog| catalog.updated_at);
        let previous_len = previous
            .as_ref()
            .map_or(0, |catalog| catalog.profiles.len());
        let mut previous = previous
            .map(|catalog| {
                let mut blobs = catalog.cache.blobs;
                catalog
                    .profiles
                    .into_iter()
                    .filter_map(|profile| {
                        blobs
                            .remove(&profile.id)
                            .map(|sha| (profile.id.clone(), (sha, profile)))
                    })
                    .collect::<BTreeMap<_, _>>()
            })
            .unwrap_or_default();

        let mut profiles = Vec::with_capacity(indexed.len());
        let mut blobs = BTreeMap::new();
        let (mut domains, mut prefixes) = (0, 0);
        let mut changed = previous_len != indexed.len();
        for (id, blob) in indexed {
            let title = title(&id, sources.game_map.get(&id));
            let kind = kind(&id);
            let profile = match previous.remove(&id) {
                Some((sha, mut profile)) if sha == blob.sha => {
                    changed |= profile.title != title || profile.kind != kind;
                    profile.title = title;
                    profile.kind = kind;
                    profile
                }
                old => {
                    let bytes = self.download_game_blob(&blob).await?;
                    let content = std::str::from_utf8(&bytes)
                        .map_err(|_| format!("профиль {id} содержит данные вне UTF-8"))?;
                    let profile = parse_profile(&id, title, kind, content)?;
                    changed |= old.is_none_or(|(_, old)| old != profile);
                    profile
                }
            };
            domains += profile.domains.len();
            prefixes += profile.prefixes.len();
            if domains > MAX_CATALOG_DOMAINS || prefixes > MAX_CATALOG_PREFIXES {
                return Err("превышено число записей игрового каталога".to_string());
            }
            blobs.insert(id, blob.sha);
            profiles.push(profile);
        }

        let updated_at = match (changed, previous_time) {
            (false, Some(previous_time)) => previous_time,
            _ => now_epoch()?,
        };
        let catalog = Catalog {
            version: VERSION,
            updated_at,
            profiles,
            cache: CatalogCache {
                tree: tree.sha,
                etag,
                blobs,
            },
        };
        write_catalog(&destination, &catalog)?;
        Ok(catalog.summary(changed))
    }

    async fn download_game_blob(&self, entry: &TreeEntry) -> Result<Vec<u8>, String> {
        let expected = entry.size.ok_or("нет длины объекта в индексе GitHub")?;
        let url = format!("{RAW_BASE}/{}", entry.path);
        let response = self.download_object(&url, expected, None).await?;
        if response.status != 200
            || response.body.len() != expected
            || blob_sha(&response.body) != entry.sha
        {
            return Err(format!("{} не соответствует индексу GitHub", entry.path));
        }
        Ok(response.body)
    }
}

fn profile_entries(profile: &Profile) -> usize {
    profile.domains.len() + profile.prefixes.len()
}

fn extract_profiles(
    tree: Vec<TreeEntry>,
) -> Result<(TreeEntry, BTreeMap<String, TreeEntry>), String> {
    let mut sources = None;
    let mut profiles = BTreeMap::new();
    for entry in tree {
        if entry.path == "sources.json" {
            check_blob(&entry)?;
            if sources.replace(entry).is_some() {
                return Err("повторный sources.json в индексе GitHub".to_string());
            }
        } else if let Some(id) = entry
            .path
            .strip_prefix("games/")
            .and_then(|path| path.strip_suffix(".txt"))
        {
            if !valid_id(id) {
                return Err("недопустимый идентификатор игрового профиля".to_string());
            }
            check_blob(&entry)?;
            if profiles.insert(id.to_owned(), entry).is_some() {
                return Err("повторный профиль в индексе GitHub".to_string());
            }
        }
    }
    if profiles.is_empty() || profiles.len() > MAX_PROFILES {
        return Err("недопустимое число игровых профилей".to_string());
    }
    let sources = sources.ok_or("в индексе GitHub отсутствует sources.json")?;
    Ok((sources, profiles))
}

fn check_blob(entry: &TreeEntry) -> Result<(), String> {
    if entry.kind != "blob"
        || !matches!(entry.mode.as_str(), "100644" | "100755")
        || !valid_sha(&entry.sha)
        || !entry
            .size
            .is_some_and(|size| (1..=BLOB_MAX_BYTES).contains(&size))
    {
        return Err(format!("некорректный объект GitHub {}", entry.path));
    }
    Ok(())
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && !id.starts_with("local-")
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        && id.as_bytes()[0].is_ascii_alphanumeric()
}

fn valid_sha(sha: &str) -> bool {
    sha.len() == 40
        && sha
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn valid_etag(tag: &str) -> bool {
    let value = tag.strip_prefix("W/").unwrap_or(tag);
    value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .is_some_and(|value| {
            value.len() <= 128
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() && byte != b'"')
        })
}

fn blob_sha(bytes: &[u8]) -> String {
    // SHA-1 идентифицирует Git blob. Подлинность источника проверяется TLS.
    let mut hasher = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    hasher.update(format!("blob {}\0", bytes.len()).as_bytes());
    hasher.update(bytes);
    hex::encode(hasher.finish().as_ref())
}

fn title(id: &str, aliases: Option<&Vec<String>>) -> String {
    if let Some(alias) = aliases
        .and_then(|values| values.first())
        .map(|value| value.trim())
        .filter(|value| {
            !value.is_empty() && value.len() <= 96 && !value.chars().any(char::is_control)
        })
    {
        let mut chars = alias.chars();
        if let Some(first) = chars.next() {
            let title: String = first.to_uppercase().chain(chars).collect();
            if title.len() <= 96 {
                return title;
            }
        }
    }
    id.replace('_', " ")
}

fn kind(id: &str) -> ProfileKind {
    // Upstream game_map не содержит категории. Эти идентификаторы обозначают общие платформы.
    match id {
        "BattleNet"
        | "EA_Origin"
        | "EpicGames_Fortnite"
        | "PhotonEngine"
        | "Roblox"
        | "RiotGames_Valorant"
        | "Steam"
        | "Ubisoft_Rainbow_Six_Siege"
        | "Cloudflare_AWS" => ProfileKind::Platform,
        _ => ProfileKind::Game,
    }
}

fn parse_profile(
    id: &str,
    title: String,
    kind: ProfileKind,
    content: &str,
) -> Result<Profile, String> {
    let mut domains = BTreeSet::new();
    let mut prefixes = BTreeSet::new();
    let mut broad = false;
    for (index, raw) in content.trim_start_matches('\u{feff}').lines().enumerate() {
        let entry = raw.split('#').next().unwrap_or_default().trim();
        if entry.is_empty() {
            continue;
        }
        if let Some((prefix, wide)) = game_prefix(entry) {
            prefixes.insert(prefix);
            broad |= wide;
        } else if let Some(domain) = game_domain(entry) {
            domains.insert(domain);
        } else {
            return Err(format!(
                "недопустимая запись в профиле {id}, строка {}",
                index + 1
            ));
        }
        if domains.len() + prefixes.len() > MAX_PROFILE_ENTRIES {
            return Err(format!("профиль {id} содержит слишком много записей"));
        }
    }
    if domains.is_empty() && prefixes.is_empty() {
        return Err(format!("профиль {id} пуст"));
    }
    Ok(Profile {
        id: id.to_owned(),
        title,
        kind,
        broad: broad || prefixes.len() >= 512,
        domains: domains.into_iter().collect(),
        prefixes: prefixes.into_iter().collect(),
    })
}

fn game_domain(entry: &str) -> Option<String> {
    match entry.strip_prefix("*.") {
        Some(domain) => normalize_domain(domain).map(|domain| format!("*.{domain}")),
        None => normalize_domain(entry),
    }
}

fn game_prefix(entry: &str) -> Option<(String, bool)> {
    let (address, suffix) = entry
        .split_once('/')
        .map_or((entry, None), |(address, prefix)| (address, Some(prefix)));
    let address = address.parse::<IpAddr>().ok()?;
    let width = if address.is_ipv4() { 32 } else { 128 };
    let prefix = match suffix {
        Some(suffix) => suffix.parse::<u8>().ok()?,
        None => width,
    };
    if prefix > width || (address.is_ipv4() && prefix < 8) || (address.is_ipv6() && prefix < 16) {
        return None;
    }
    let (network, last) = match address {
        IpAddr::V4(address) => {
            let mask = u32::MAX << (width - prefix);
            let base = u32::from(address) & mask;
            (
                IpAddr::V4(Ipv4Addr::from(base)),
                IpAddr::V4(Ipv4Addr::from(base | !mask)),
            )
        }
        IpAddr::V6(address) => {
            let mask = u128::MAX << (width - prefix);
            let base = u128::from(address) & mask;
            (
                IpAddr::V6(Ipv6Addr::from(base)),
                IpAddr::V6(Ipv6Addr::from(base | !mask)),
            )
        }
    };
    if !is_usable_edge_ip(&network) || !is_usable_edge_ip(&last) {
        return None;
    }
    let broad = if address.is_ipv4() {
        prefix <= 16
    } else {
        prefix <= 36
    };
    Some((format!("{network}/{prefix}"), broad))
}

fn read_catalog(path: &Path) -> Option<Catalog> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > CATALOG_MAX_BYTES as u64 {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(CATALOG_MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > CATALOG_MAX_BYTES {
        return None;
    }
    let catalog: Catalog = serde_json::from_slice(&bytes).ok()?;
    catalog.is_valid().then_some(catalog)
}

fn write_catalog(path: &Path, catalog: &Catalog) -> Result<(), String> {
    let bytes = serde_json::to_vec(catalog)
        .map_err(|error| format!("запись игрового каталога: {error}"))?;
    if bytes.len() > CATALOG_MAX_BYTES {
        return Err("превышен размер файла игрового каталога".to_string());
    }
    atomic_write(path, &bytes)
}

struct StateDirectory {
    path: PathBuf,
    #[cfg(target_os = "linux")]
    _directory: File,
}

impl StateDirectory {
    fn open(root: &Path) -> io::Result<Self> {
        let state = root.join("state");
        if !state.symlink_metadata()?.is_dir() {
            return Err(io::Error::other("некорректный каталог состояния R2O"));
        }
        // Установщик создаёт каталог до активации модуля.
        let path = state.join("warp");
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd as _;
            use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
            let directory = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(&path)?;
            let metadata = directory.metadata()?;
            // SAFETY: geteuid не принимает указателей.
            if metadata.mode() & 0o077 != 0 || metadata.uid() != unsafe { libc::geteuid() } {
                return Err(io::Error::other(
                    "небезопасные права каталога состояния WARP",
                ));
            }
            // Файл обновления принадлежит открытому каталогу даже при удалении пакета.
            let path = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
            Ok(Self {
                path,
                _directory: directory,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            if !std::fs::symlink_metadata(&path)?.is_dir() {
                return Err(io::Error::other("некорректный каталог состояния WARP"));
            }
            Ok(Self { path })
        }
    }

    fn lock(&self) -> io::Result<File> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = options.open(self.path.join("games.lock"))?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::other(
                "некорректный файл блокировки игрового каталога",
            ));
        }
        file.try_lock().map_err(io::Error::from)?;
        Ok(file)
    }
}

fn state_error(error: io::Error) -> String {
    format!("состояние игровых профилей WARP: {error}")
}

#[cfg(test)]
mod tests;
