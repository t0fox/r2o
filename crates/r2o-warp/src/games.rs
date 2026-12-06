use crate::{invalid, routing, state};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
#[cfg(target_os = "linux")]
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;
use std::path::Path;

pub(crate) const MAX_CONFIG: u64 = 64 * 1024;
const MAX_CATALOG: u64 = 768 * 1024;
const MAX_PROFILES: usize = 96;
const MAX_PREFIXES: usize = 16_384;
const MAX_DOMAINS: usize = 2048;
const MAX_DEVICE_ASSIGNMENTS: usize = 512;
const MAX_CUSTOM_ENTRIES: usize = 4096;
const SETTINGS_FILE: &str = "games-config.json";
const CATALOG_FILE: &str = "games.json";

#[derive(Default, Deserialize)]
struct Catalog {
    updated_at: Option<u64>,
    profiles: Vec<Profile>,
}

#[derive(Deserialize)]
struct Profile {
    id: String,
    title: String,
    kind: Kind,
    broad: bool,
    domains: Vec<String>,
    prefixes: Vec<String>,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Kind {
    Game,
    Platform,
}

#[derive(Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Settings {
    selected: Vec<String>,
    devices: Vec<DevicePolicy>,
    lists: Vec<CustomList>,
}

#[derive(Clone, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct DevicePolicy {
    mac: String,
    mode: Mode,
    #[serde(default)]
    profiles: Vec<String>,
}

#[derive(Clone, Copy, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Mode {
    Direct,
    Profiles,
    All,
}

#[derive(Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct CustomList {
    id: String,
    title: String,
    entries: Vec<String>,
}

#[cfg(target_os = "linux")]
#[derive(Default, Eq, PartialEq)]
pub(crate) struct Targets {
    pub domains: Vec<String>,
    pub prefixes: Vec<String>,
    pub addresses: BTreeSet<IpAddr>,
}

#[cfg(target_os = "linux")]
#[derive(Default, Eq, PartialEq)]
pub(crate) struct Plan {
    pub targets: Vec<Targets>,
    pub selected: Vec<usize>,
    pub devices: Vec<DeviceRules>,
}

#[cfg(target_os = "linux")]
#[derive(Eq, PartialEq)]
pub(crate) struct DeviceRules {
    pub mac: String,
    pub mode: Mode,
    pub profiles: Vec<usize>,
}

impl Settings {
    pub fn parse(bytes: &[u8]) -> io::Result<Self> {
        let mut settings: Self = serde_json::from_slice(bytes)
            .map_err(|_| invalid("некорректная конфигурация игровых профилей"))?;
        if settings.lists.len() > 32 || settings.devices.len() > 128 {
            return Err(invalid("превышено число списков или устройств"));
        }
        let mut custom_ids = BTreeSet::new();
        for list in &mut settings.lists {
            list.title = list.title.trim().to_owned();
            if !valid_id(&list.id)
                || !list.id.starts_with("local-")
                || !valid_title(&list.title)
                || !custom_ids.insert(list.id.clone())
                || list.entries.len() > 512
            {
                return Err(invalid(
                    "неверное имя, идентификатор или размер пользовательского списка",
                ));
            }
            list.entries = list
                .entries
                .iter()
                .map(|entry| normalize_entry(entry))
                .collect::<io::Result<Vec<_>>>()?;
            dedup(&mut list.entries);
        }
        if settings
            .lists
            .iter()
            .map(|list| list.entries.len())
            .sum::<usize>()
            > MAX_CUSTOM_ENTRIES
        {
            return Err(invalid(
                "превышено общее число записей пользовательских списков",
            ));
        }
        normalize_ids(&mut settings.selected)?;
        for device in &mut settings.devices {
            device.mac =
                normalize_mac(&device.mac).ok_or_else(|| invalid("некорректный MAC устройства"))?;
            normalize_ids(&mut device.profiles)?;
            if device.mode != Mode::Profiles {
                device.profiles.clear();
            }
        }
        if settings
            .devices
            .iter()
            .map(|device| device.profiles.len())
            .sum::<usize>()
            > MAX_DEVICE_ASSIGNMENTS
        {
            return Err(invalid("превышено общее число назначений игровых профилей"));
        }
        settings.devices.sort_unstable_by(|a, b| a.mac.cmp(&b.mac));
        if settings
            .devices
            .windows(2)
            .any(|pair| pair[0].mac == pair[1].mac)
        {
            return Err(invalid("MAC устройства указан несколько раз"));
        }
        Ok(settings)
    }

    pub fn save(&self, dir: &Path) -> io::Result<()> {
        state::write(
            &dir.join(SETTINGS_FILE),
            &serde_json::to_vec(self).map_err(io::Error::other)?,
        )
    }

    pub fn load(dir: &Path) -> io::Result<Self> {
        match state::read(&dir.join(SETTINGS_FILE), MAX_CONFIG) {
            Ok(bytes) => Self::parse(&bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error),
        }
    }

    #[cfg(target_os = "linux")]
    pub fn filenames(dir: &Path) -> [std::path::PathBuf; 2] {
        [dir.join(SETTINGS_FILE), dir.join(CATALOG_FILE)]
    }
}

impl Catalog {
    fn load(dir: &Path) -> io::Result<Self> {
        let bytes = match state::read(&dir.join(CATALOG_FILE), MAX_CATALOG) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(error),
        };
        let mut catalog: Self = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        if catalog.profiles.len() > MAX_PROFILES {
            return Err(invalid("превышено число игровых профилей"));
        }
        let (mut domains, mut prefixes) = (0, 0);
        let mut ids = BTreeSet::new();
        for profile in &mut catalog.profiles {
            if !valid_id(&profile.id)
                || profile.id.starts_with("local-")
                || !ids.insert(profile.id.as_str())
                || !valid_title(&profile.title)
            {
                return Err(invalid("неверная запись каталога игровых профилей"));
            }
            profile.domains = profile
                .domains
                .iter()
                .map(|entry| routing::normalize_domain(entry, true))
                .collect::<io::Result<Vec<_>>>()?;
            profile.prefixes = profile
                .prefixes
                .iter()
                .map(|entry| routing::normalize_prefix(entry))
                .collect::<io::Result<Vec<_>>>()?;
            dedup(&mut profile.domains);
            dedup(&mut profile.prefixes);
            domains += profile.domains.len();
            prefixes += profile.prefixes.len();
        }
        if domains > MAX_DOMAINS || prefixes > MAX_PREFIXES {
            return Err(invalid("превышен размер каталога игровых профилей"));
        }
        Ok(catalog)
    }
}

pub(crate) fn list(dir: &Path) -> io::Result<Value> {
    let catalog = Catalog::load(dir)?;
    let profiles = catalog
        .profiles
        .iter()
        .map(|profile| {
            json!({
                "id": profile.id,
                "title": profile.title,
                "kind": profile.kind,
                "broad": profile.broad,
                "entry_count": profile.domains.len() + profile.prefixes.len(),
            })
        })
        .collect::<Vec<_>>();
    Ok(json!({ "updated_at": catalog.updated_at, "profiles": profiles }))
}

#[cfg(target_os = "linux")]
impl Plan {
    pub fn load(dir: &Path) -> io::Result<Self> {
        let settings = Settings::load(dir)?;
        let mut requested: BTreeSet<&str> = settings.selected.iter().map(String::as_str).collect();
        for device in &settings.devices {
            requested.extend(device.profiles.iter().map(String::as_str));
        }
        let mut plan = Plan::default();
        let mut known = BTreeMap::new();
        if requested.iter().any(|id| !id.starts_with("local-")) {
            for profile in Catalog::load(dir)?.profiles {
                if requested.contains(profile.id.as_str()) {
                    known.insert(profile.id, plan.targets.len());
                    plan.targets.push(Targets {
                        domains: profile.domains,
                        prefixes: profile.prefixes,
                        addresses: BTreeSet::new(),
                    });
                }
            }
        }
        for list in &settings.lists {
            if !requested.contains(list.id.as_str()) {
                continue;
            }
            known.insert(list.id.clone(), plan.targets.len());
            let targets = Targets::from_entries(&list.entries);
            plan.targets.push(targets);
        }
        let indices = |ids: &[String]| -> Vec<usize> {
            ids.iter().filter_map(|id| known.get(id).copied()).collect()
        };
        plan.selected = indices(&settings.selected);
        plan.devices = settings
            .devices
            .iter()
            .map(|device| DeviceRules {
                mac: device.mac.clone(),
                mode: device.mode,
                profiles: indices(&device.profiles),
            })
            .collect();
        Ok(plan)
    }
}

#[cfg(target_os = "linux")]
impl Targets {
    fn from_entries(entries: &[String]) -> Self {
        let (prefixes, domains) = entries
            .iter()
            .cloned()
            .partition(|entry| entry.contains('/'));
        Self {
            domains,
            prefixes,
            addresses: BTreeSet::new(),
        }
    }
}

fn normalize_entry(entry: &str) -> io::Result<String> {
    let entry = entry.trim();
    if entry.contains('/') || entry.parse::<IpAddr>().is_ok() {
        routing::normalize_prefix(entry)
    } else {
        routing::normalize_domain(entry, true)
    }
}

pub(crate) fn normalize_mac(mac: &str) -> Option<String> {
    if mac.len() != 17 || mac.split(':').count() != 6 {
        return None;
    }
    let parts = mac
        .split(':')
        .map(|pair| {
            (pair.len() == 2 && pair.bytes().all(|byte| byte.is_ascii_hexdigit()))
                .then(|| u8::from_str_radix(pair, 16).ok())
                .flatten()
        })
        .collect::<Option<Vec<_>>>()?;
    let first = *parts.first()?;
    (first & 1 == 0 && parts.iter().any(|&byte| byte != 0)).then(|| mac.to_ascii_lowercase())
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn valid_title(title: &str) -> bool {
    !title.is_empty() && title.len() <= 128 && !title.chars().any(char::is_control)
}

fn normalize_ids(ids: &mut Vec<String>) -> io::Result<()> {
    if ids.len() > MAX_PROFILES || !ids.iter().all(|id| valid_id(id)) {
        return Err(invalid("некорректный идентификатор игрового профиля"));
    }
    dedup(ids);
    Ok(())
}

fn dedup(entries: &mut Vec<String>) {
    entries.sort_unstable();
    entries.dedup();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_device_and_custom_list_without_widening_scope() {
        let config = Settings::parse(br#"{
            "selected":["local-demo","Demo","Demo"],
            "devices":[{"mac":"02:04:06:08:0A:0C","mode":"direct","profiles":["Demo"]}],
            "lists":[{"id":"local-demo","title":" Test ","entries":["2001:db8::9/64","*.Game.Example.","203.0.113.19","*.game.example"]}]
        }"#).unwrap();
        assert_eq!(config.selected, ["Demo", "local-demo"]);
        assert_eq!(config.devices[0].mac, "02:04:06:08:0a:0c");
        assert!(config.devices[0].profiles.is_empty());
        assert_eq!(
            config.lists[0].entries,
            ["*.game.example", "2001:db8::/64", "203.0.113.19/32"]
        );
        assert!(normalize_mac("01:00:5e:00:00:ff").is_none());
        assert!(normalize_entry("::/0").is_err());
    }
}
