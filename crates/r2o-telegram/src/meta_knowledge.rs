//! Компактная база проверок Meta. Записи источников сами по себе не создают DNS-правил.

use crate::list_update::{ListKind, ListPaths, SOURCES, is_meta_source, verified_meta_source};
use crate::meta_dns::{atomic_write, parse_meta_ranges};
use crate::meta_edge::META_HOSTS;
use r2o_core::meta::product;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{BufWriter, Read, Write};
use std::net::IpAddr;
use std::path::Path;

const MAX_BYTES: usize = 1536 * 1024;
const MAX_HOSTS: usize = 640;
const MAX_EXTERNAL_PER_PRODUCT: usize = 64;
const DAY: u64 = 86400;

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct Knowledge {
    pub hosts: BTreeMap<String, Host>,
    pub sources: BTreeMap<String, Source>,
    pub checked_at: u64,
    pub error: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct Host {
    pub product: String,
    pub sources: Vec<String>,
    pub observed_at: u64,
    pub checked_at: u64,
    pub dns_addresses: usize,
    #[serde(default)]
    pub local_dns: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_aliases: Vec<DnsAliasPath>,
    pub addresses: Vec<Address>,
    pub last_failure: Option<String>,
}

impl Host {
    pub fn allows_family_fallback(&self, name: &str) -> bool {
        META_HOSTS.contains(&name)
            || self.has_observed_or_verified_https()
            || self.sources.iter().any(|source| source == "certificate")
    }

    fn has_observed_or_verified_https(&self) -> bool {
        self.sources
            .iter()
            .any(|source| matches!(source.as_str(), "tls-sni" | "quic-sni"))
            || self
                .addresses
                .iter()
                .any(|address| address.verified_at != 0)
    }

    fn is_rejected_observation(&self) -> bool {
        // Одно наблюдение SNI или DNS не подтверждает, что имя обслуживает HTTPS.
        let Some(failure) = self.last_failure.as_deref() else {
            return false;
        };
        let exact_sni = failure
            .rsplit_once("; проверка с точным SNI: ")
            .map_or(failure, |(_, exact)| exact);
        exact_sni.starts_with("TLS: invalid peer certificate: certificate not valid for name ")
            && !self.sources.is_empty()
            && self
                .sources
                .iter()
                .all(|source| matches!(source.as_str(), "tls-sni" | "quic-sni" | "dns"))
            && self
                .addresses
                .iter()
                .all(|address| !address.pinned && address.verified_at == 0)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct DnsAliasPath {
    pub ipv6: bool,
    pub targets: Vec<String>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Address {
    pub ip: IpAddr,
    pub asn: Option<u32>,
    pub resolver: String,
    pub checked_at: u64,
    pub verified_at: u64,
    pub result: String,
    pub pinned: bool,
}

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct Source {
    pub url: String,
    pub synced_at: u64,
    pub sha256: String,
    pub entries: usize,
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefixes: Vec<(IpAddr, u8)>,
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    version: u8,
    sha256: String,
    data: Knowledge,
}

fn read_bounded(path: &Path, limit: usize) -> Option<String> {
    let mut buf = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(limit as u64 + 1)
        .read_to_string(&mut buf)
        .ok()?;
    (buf.len() <= limit).then_some(buf)
}

fn digest(value: &Knowledge) -> Result<String, serde_json::Error> {
    let mut hash = Sha256::new();
    {
        let mut writer = BufWriter::with_capacity(8192, &mut hash);
        serde_json::to_writer(&mut writer, value)?;
        writer.flush().map_err(serde_json::Error::io)?;
    }
    Ok(hex::encode(hash.finalize()))
}

impl Knowledge {
    pub fn https_services(&self) -> std::collections::BTreeSet<String> {
        META_HOSTS
            .iter()
            .map(|name| (*name).to_owned())
            .chain(
                self.hosts
                    .iter()
                    .filter(|(_, host)| host.has_observed_or_verified_https())
                    .map(|(name, _)| name.clone()),
            )
            .collect()
    }

    pub fn alias_targets(&self) -> std::collections::BTreeSet<String> {
        self.hosts
            .values()
            .flat_map(|host| &host.dns_aliases)
            .flat_map(|path| path.targets.iter().cloned())
            .collect()
    }

    fn alias_only(&self) -> std::collections::BTreeSet<String> {
        let services = self.https_services();
        self.alias_targets()
            .into_iter()
            .filter(|name| !services.contains(name))
            .collect()
    }

    pub fn record_dns_aliases(&mut self, origin: &str, paths: Vec<DnsAliasPath>) {
        if let Some(host) = self.hosts.get_mut(origin) {
            for path in paths {
                host.dns_aliases.retain(|old| old.ipv6 != path.ipv6);
                host.dns_aliases.push(path);
            }
        }
    }

    pub fn retire_obsolete_bootstrap_hosts(&mut self) -> bool {
        let before = self.hosts.len();
        self.hosts.retain(|name, host| {
            // Снимки предыдущих версий могли запомнить алиас как исходный узел.
            // Отсутствие в новом списке само по себе не отменяет другие доказательства.
            META_HOSTS.contains(&name.as_str())
                || host.sources.as_slice() != ["bootstrap"]
                || host
                    .addresses
                    .iter()
                    .any(|entry| entry.pinned || entry.verified_at != 0)
        });
        self.hosts.len() != before
    }

    pub fn publish_summary(&self, state: &Path) -> Result<(), String> {
        write_summary(state, &self.summary())
    }

    pub fn load(state: &Path) -> Self {
        let read = |name| {
            let raw = read_bounded(&state.join(name), MAX_BYTES)?;
            let snapshot: Snapshot = serde_json::from_str(&raw).ok()?;
            (snapshot.version == 1
                && snapshot.data.hosts.len() <= MAX_HOSTS
                && digest(&snapshot.data).ok()? == snapshot.sha256)
                .then_some(snapshot.data)
        };
        read("meta-knowledge.json")
            .or_else(|| read("meta-knowledge.previous.json"))
            .unwrap_or_default()
    }

    pub fn persist(self, state: &Path) -> Result<(), String> {
        let summary = self.summary();
        let path = state.join("meta-knowledge.json");
        let snapshot = Snapshot {
            version: 1,
            sha256: digest(&self).map_err(|error| error.to_string())?,
            data: self,
        };
        let bytes = serde_json::to_vec(&snapshot).map_err(|error| error.to_string())?;
        drop(snapshot);
        if bytes.len() > MAX_BYTES {
            return Err("снимок Meta превышает допустимый размер".into());
        }
        if let Some(previous) = read_bounded(&path, MAX_BYTES) {
            if previous.as_bytes() == bytes {
                return write_summary(state, &summary);
            }
            if let Ok(old) = serde_json::from_str::<Snapshot>(&previous)
                && old.version == 1
                && digest(&old.data).ok().as_deref() == Some(&old.sha256)
            {
                atomic_write(
                    &state.join("meta-knowledge.previous.json"),
                    previous.as_bytes(),
                )?;
            }
        }
        atomic_write(&path, &bytes)?;
        write_summary(state, &summary)
    }

    fn summary(&self) -> serde_json::Value {
        use serde_json::json;
        let alias_only = self.alias_only();
        let families: Vec<_> = r2o_core::meta::PRODUCTS.iter().map(|family| {
            let hosts: Vec<_> = self.hosts.iter().filter(|(name, host)| host.product == *family && !alias_only.contains(*name)).collect();
            let services: Vec<_> = hosts.iter().copied().filter(|(name, host)| {
                host.allows_family_fallback(name) && !host.is_rejected_observation()
            }).collect();
            let dns_aliases: Vec<_> = hosts.iter().flat_map(|(name, host)| {
                host.dns_aliases.iter().filter(|path| !path.targets.is_empty()).map(move |path| json!({
                    "service":name, "family":if path.ipv6 { 6 } else { 4 }, "targets":path.targets,
                }))
            }).take(3).collect();
            let verified = |a: &Address| a.verified_at != 0 && a.verified_at == a.checked_at;
            let ips: Vec<_> = services.iter().flat_map(|(_, host)| &host.addresses).collect();
            let last_failure = services.iter().filter(|(_, host)| host.last_failure.is_some())
                .max_by_key(|(_, host)| host.checked_at)
                .map(|(name, host)| json!({"host":name,"detail":host.last_failure,"at":host.checked_at}));
            let mut samples: Vec<_> = services.iter().flat_map(|(name, host)| {
                host.addresses.iter().map(move |address| (*name, address))
            }).collect();
            samples.sort_unstable_by_key(|(_, address)| std::cmp::Reverse(address.checked_at));
            let samples: Vec<_> = samples.iter().filter(|(_, a)| verified(a)).take(3)
                .chain(samples.iter().filter(|(_, a)| !verified(a)).take(3))
                .map(|(name, address)| json!({"host":name,"address":address})).collect();
            let unique = |v6, passed| ips.iter().filter(|a| a.ip.is_ipv6() == v6 && verified(a) == passed)
                .map(|a| a.ip).collect::<std::collections::BTreeSet<_>>().len();
            let local_dns = services.iter().filter(|(_, host)| !host.local_dns.is_empty()).max_by_key(|(_, host)| host.checked_at)
                .map(|(name, host)| json!({"host":name,"status":host.local_dns}));
            let pinned = hosts.iter().flat_map(|(_, host)| &host.addresses).filter(|address| address.pinned).count();
            json!({
                "product":family,"local_dns":local_dns, "domains":hosts.len(),
                "observed":hosts.iter().filter(|(_, host)| host.observed_at != 0).count(),
                "dns_ok":hosts.iter().filter(|(_, host)| host.dns_addresses != 0).count(),
                "checked":services.iter().filter(|(_, host)| host.checked_at != 0 && (
                    host.last_failure.is_some() || host.addresses.iter().any(|address| address.checked_at == host.checked_at)
                )).count(),
                "verified_domains":services.iter().filter(|(_, host)| host.addresses.iter().any(verified)).count(),
                "ipv4":unique(false, true), "ipv6":unique(true, true),
                "unverified":unique(false, false) + unique(true, false),
                "pinned":pinned,
                "last_failure":last_failure, "sample":samples, "dns_aliases":dns_aliases,
                "checked_at":hosts.iter().map(|(_, host)| host.checked_at).max().unwrap_or_default(),
            })
        }).collect();
        let sources: Vec<_> = self
            .sources
            .iter()
            .map(|(name, source)| {
                json!({
                    "id":name,"url":source.url,"synced_at":source.synced_at,"sha256":source.sha256,
                    "entries":source.entries,"error":source.error,
                })
            })
            .collect();
        let prefixes = self
            .sources
            .values()
            .flat_map(|source| source.prefixes.iter().copied())
            .collect::<std::collections::BTreeSet<_>>();
        let ipv4_prefixes = prefixes.iter().filter(|(ip, _)| ip.is_ipv4()).count();
        json!({"checked_at":self.checked_at,"error":self.error,"families":families,"sources":sources,
            "ipv4_prefixes":ipv4_prefixes,"ipv6_prefixes":prefixes.len() - ipv4_prefixes})
    }

    pub fn add_host(&mut self, raw: &str, source: &str, observed_at: u64) {
        let host = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
        let Some(family) = product(&host) else {
            return;
        };
        if !self.hosts.contains_key(&host) && self.hosts.len() >= MAX_HOSTS {
            let replace = self
                .hosts
                .iter()
                .filter(|(_, entry)| {
                    observed_at != 0
                        && observed_at.saturating_sub(entry.observed_at) > DAY
                        && entry
                            .addresses
                            .iter()
                            .all(|addr| addr.verified_at == 0 && !addr.pinned)
                        && !entry.sources.iter().any(|source| source == "bootstrap")
                })
                .min_by_key(|(_, entry)| (entry.observed_at, entry.checked_at))
                .map(|(name, _)| name.clone());
            let Some(victim) = replace else {
                return;
            };
            self.hosts.remove(&victim);
        }
        let entry = self.hosts.entry(host).or_default();
        if !entry.sources.iter().any(|found| found == source) {
            entry.sources.push(source.to_owned());
        }
        entry.product = family.to_owned();
        entry.observed_at = entry.observed_at.max(observed_at);
    }

    pub fn refresh_sources(&mut self, lists: &ListPaths, runtime: &Path, now: u64) {
        for host in META_HOSTS {
            self.add_host(host, "bootstrap", 0);
        }
        for file in [
            "meta-observed-v4.json",
            "meta-observed-v6.json",
            "meta-observed-dual.json",
        ] {
            if let Some(body) = read_bounded(&runtime.join(file), 96 * 1024)
                && let Ok(rows) = serde_json::from_str::<Vec<(String, String, u64)>>(&body)
            {
                for (host, kind, timestamp) in rows.into_iter().take(256) {
                    if timestamp <= now
                        && now - timestamp <= DAY
                        && matches!(
                            kind.as_str(),
                            "tls-sni" | "quic-sni" | "dns" | "certificate"
                        )
                    {
                        self.add_host(&host, &kind, timestamp);
                    }
                }
            }
        }
        for source in SOURCES.iter().filter(|source| is_meta_source(source)) {
            let error = read_bounded(&lists.dir.join(format!("{}.error", source.name)), 512);
            let Some((synced_at, sha256, body)) = verified_meta_source(&lists.dir, source) else {
                let current = self.sources.entry(source.name.to_owned()).or_default();
                current.url = source.parts.join(", ");
                current.error =
                    error.or_else(|| Some("нет снимка с подтверждённой целостностью".into()));
                continue;
            };
            let prefixes = if source.kind == ListKind::Cidr {
                parse_meta_ranges(&body).unwrap_or_default()
            } else {
                Vec::new()
            };
            let mut count = 0;
            if source.kind == ListKind::Domains {
                for host in body.lines().filter(|host| product(host).is_some()) {
                    let family = product(host).unwrap();
                    let already_known = self.hosts.contains_key(host);
                    if already_known
                        || self
                            .hosts
                            .values()
                            .filter(|entry| entry.product == family)
                            .take(MAX_EXTERNAL_PER_PRODUCT)
                            .count()
                            < MAX_EXTERNAL_PER_PRODUCT
                    {
                        self.add_host(host, source.name, 0);
                    }
                    count += 1;
                }
            } else {
                count = body
                    .lines()
                    .filter(|line| !line.is_empty() && !line.starts_with('#'))
                    .count();
            }
            self.sources.insert(
                source.name.to_owned(),
                Source {
                    url: source.parts.join(", "),
                    synced_at,
                    sha256,
                    entries: count,
                    error,
                    prefixes,
                },
            );
        }
    }

    pub fn due(&self, now: u64, force: bool, allowed: impl Fn(&str) -> bool) -> Vec<String> {
        let alias_only = self.alias_only();
        let mut due: Vec<_> = self
            .hosts
            .iter()
            .filter(|(name, _)| allowed(name) && !alias_only.contains(*name))
            .filter(|(_, host)| {
                force
                    || host.checked_at == 0
                    || (host.observed_at > host.checked_at
                        && now.saturating_sub(host.checked_at) >= 300)
                    || now.saturating_sub(host.checked_at)
                        >= if host.last_failure.is_some() {
                            1800
                        } else {
                            DAY
                        }
            })
            .collect();
        due.sort_unstable_by_key(|(name, host)| {
            (
                host.checked_at != 0,
                host.checked_at,
                host.observed_at == 0,
                !META_HOSTS.contains(&name.as_str()),
            )
        });
        due.truncate(MAX_HOSTS);
        due.into_iter().map(|(host, _)| host.clone()).collect()
    }

    pub fn ranges(&self) -> Vec<(IpAddr, u8)> {
        self.sources
            .iter()
            .filter(|(name, _)| asn_for_source(name).is_some())
            .flat_map(|(_, source)| source.prefixes.iter().copied())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn asn(&self, address: IpAddr) -> Option<u32> {
        self.sources
            .iter()
            .filter_map(|(id, source)| {
                let asn = asn_for_source(id)?;
                let prefix = source
                    .prefixes
                    .iter()
                    .filter(|range| {
                        crate::meta_dns::is_meta_ip(std::slice::from_ref(range), address)
                    })
                    .map(|(_, prefix)| *prefix)
                    .max()?;
                Some((prefix, asn))
            })
            .max_by_key(|(prefix, _)| *prefix)
            .map(|(_, asn)| asn)
    }
}

fn write_summary(state: &Path, summary: &serde_json::Value) -> Result<(), String> {
    let bytes = serde_json::to_vec(summary).map_err(|error| error.to_string())?;
    let path = state.join("meta-status.json");
    if read_bounded(&path, 64 * 1024).is_some_and(|old| old.as_bytes() == bytes) {
        return Ok(());
    }
    atomic_write(&path, &bytes)
}

fn asn_for_source(source: &str) -> Option<u32> {
    match source {
        "meta-ranges" | "meta-as32934-v6" => Some(32934),
        "meta-as63293-v4" | "meta-as63293-v6" => Some(63293),
        "meta-as54115-v4" | "meta-as54115-v6" => Some(54115),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn убирает_устаревший_узел_из_снимка_без_других_доказательств() {
        let alias = "old.edge.instagram.com";
        let observed = "active.edge.instagram.com";
        let pinned = "pinned.edge.instagram.com";
        let mut kb = Knowledge::default();
        for name in [alias, observed, pinned, "www.instagram.com"] {
            kb.add_host(name, "bootstrap", 0);
            let host = kb.hosts.get_mut(name).unwrap();
            host.checked_at = 10;
            host.last_failure = Some("несовпадение имени".into());
        }
        kb.add_host(observed, "tls-sni", 11);
        kb.hosts.get_mut(pinned).unwrap().addresses.push(Address {
            ip: "157.240.9.174".parse().unwrap(),
            asn: None,
            resolver: "сохранённый адрес".into(),
            checked_at: 10,
            verified_at: 0,
            result: "ожидает проверки".into(),
            pinned: true,
        });
        assert!(kb.retire_obsolete_bootstrap_hosts());
        assert!(!kb.hosts.contains_key(alias));
        assert!(kb.hosts.contains_key(observed));
        assert!(kb.hosts.contains_key(pinned));
        assert!(kb.hosts.contains_key("www.instagram.com"));
        assert!(!kb.summary().to_string().contains(alias));
        assert!(!kb.retire_obsolete_bootstrap_hosts());
    }

    #[test]
    fn точный_tls_отказ_наблюдаемого_имени_не_искажает_сводку_сервиса() {
        let observed = "seen.edge.instagram.com";
        let known = "www.instagram.com";
        let mismatch = "TLS: тайм-аут; проверка с точным SNI: TLS: invalid peer certificate: certificate not valid for name \"узел\"";
        let mut kb = Knowledge::default();
        for (host, source, seen, at) in [(observed, "tls-sni", 19, 20), (known, "bootstrap", 0, 10)]
        {
            kb.add_host(host, source, seen);
            let entry = kb.hosts.get_mut(host).unwrap();
            entry.checked_at = at;
            entry.local_dns = "получены адреса Meta".into();
            entry.last_failure = Some(mismatch.into());
            entry.addresses.push(Address {
                ip: "157.240.9.174".parse().unwrap(),
                asn: None,
                resolver: "системный DNS".into(),
                checked_at: at,
                verified_at: 0,
                result: mismatch.into(),
                pinned: false,
            });
        }
        let report = kb.summary();
        let row = report["families"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["product"] == "instagram")
            .unwrap();
        assert_eq!(row["checked"], 1);
        assert_eq!(row["observed"], 1);
        assert_eq!(row["last_failure"]["host"], known);
        assert_eq!(row["sample"].as_array().unwrap().len(), 1);
        assert_eq!(row["local_dns"]["host"], known);
        assert!(
            kb.due(20, true, |_| true)
                .iter()
                .any(|name| name == observed)
        );

        let observed = kb.hosts.get_mut(observed).unwrap();
        observed.addresses[0].verified_at = 15;
        assert!(!observed.is_rejected_observation());
        observed.addresses[0].verified_at = 0;
        observed.last_failure = Some("TLS: тайм-аут".into());
        assert!(!observed.is_rejected_observation());
    }

    #[test]
    fn dns_infrastructure_is_kept_in_knowledge_and_excluded_from_https_summary() {
        let mut kb = Knowledge::default();
        for (host, source) in [
            ("b.ns.whatsapp.net", "dns"),
            ("c.ns.whatsapp.net", "meta-whatsapp"),
        ] {
            kb.add_host(host, source, 10);
            let entry = kb.hosts.get_mut(host).unwrap();
            entry.checked_at = 10;
            entry.dns_addresses = 1;
            entry.last_failure = Some("несовпадение имени в сертификате".into());
        }

        let kb: Knowledge = serde_json::from_slice(&serde_json::to_vec(&kb).unwrap()).unwrap();
        assert_eq!(
            kb.due(10, true, |_| true),
            ["b.ns.whatsapp.net", "c.ns.whatsapp.net"]
        );
        let report = kb.summary();
        let row = report["families"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["product"] == "whatsapp")
            .unwrap();
        assert_eq!(row["domains"], 2);
        assert_eq!(row["dns_ok"], 2);
        assert_eq!(row["checked"], 0);
        assert!(row["last_failure"].is_null());
    }

    #[test]
    fn цепочка_cname_не_превращает_алиас_в_сбой_https() {
        let origin = "service.instagram.com";
        let alias = "middle.edge.instagram.com";
        let target = "final.edge.instagram.com";
        let mut kb = Knowledge::default();
        kb.add_host(origin, "tls-sni", 10);
        kb.add_host(alias, "dns", 10);
        kb.add_host(target, "certificate", 0);
        let alias_host = kb.hosts.get_mut(alias).unwrap();
        alias_host.checked_at = 12;
        alias_host.last_failure = Some("старое несовпадение имени".into());
        let origin_host = kb.hosts.get_mut(origin).unwrap();
        origin_host.checked_at = 11;
        origin_host.last_failure = Some("действительный отказ сертификата сервиса".into());
        kb.record_dns_aliases(
            origin,
            vec![
                DnsAliasPath {
                    ipv6: false,
                    targets: vec![alias.into(), target.into()],
                },
                DnsAliasPath {
                    ipv6: true,
                    targets: vec![target.into()],
                },
            ],
        );
        assert_eq!(kb.due(12, true, |_| true), [origin]);
        let report = kb.summary();
        let row = report["families"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["product"] == "instagram")
            .unwrap();
        assert_eq!(row["checked"], 1);
        assert_eq!(row["last_failure"]["host"], origin);
        assert_eq!(
            row["dns_aliases"][0]["targets"],
            serde_json::json!([alias, target])
        );
        assert_eq!(row["dns_aliases"][1]["family"], 6);
        let reloaded: Knowledge =
            serde_json::from_slice(&serde_json::to_vec(&kb).unwrap()).unwrap();
        assert_eq!(reloaded.due(20, true, |_| true), [origin]);
        kb.add_host(alias, "tls-sni", 20);
        assert!(kb.due(20, true, |_| true).iter().any(|name| name == alias));
        let prior = kb.hosts.get_mut(target).unwrap();
        prior.addresses.push(Address {
            ip: "2001:db8::1".parse().unwrap(),
            asn: None,
            resolver: "сохранённый адрес".into(),
            checked_at: 20,
            verified_at: 20,
            result: "TLS подтверждён".into(),
            pinned: false,
        });
        assert!(kb.due(21, true, |_| true).iter().any(|name| name == target));
    }

    #[test]
    fn daily_selection_covers_the_bounded_database_and_prioritizes_unchecked_hosts() {
        let mut knowledge = Knowledge::default();
        for index in 0..MAX_HOSTS + 20 {
            let host = format!("media-{index}.whatsapp.net");
            knowledge.add_host(&host, "tls-sni", 0);
            if let Some(entry) = knowledge.hosts.get_mut(&host) {
                entry.checked_at = 10;
            }
        }
        let unchecked = "media-7.whatsapp.net";
        knowledge.hosts.get_mut(unchecked).unwrap().checked_at = 0;
        knowledge
            .hosts
            .get_mut("media-1.whatsapp.net")
            .unwrap()
            .checked_at = 1;
        knowledge
            .hosts
            .get_mut("media-0.whatsapp.net")
            .unwrap()
            .observed_at = 30;
        let selected = knowledge.due(DAY + 10, false, |_| true);
        assert_eq!(selected.len(), MAX_HOSTS);
        assert_eq!(selected.first().map(String::as_str), Some(unchecked));
        assert_eq!(selected[1], "media-1.whatsapp.net");
        assert_eq!(knowledge.due(11, true, |_| true).len(), MAX_HOSTS);
        assert_eq!(knowledge.due(11, false, |_| true), [unchecked]);
        assert!(knowledge.due(DAY + 10, true, |_| false).is_empty());
    }

    #[test]
    fn observed_names_are_candidates_and_saved_snapshot_survives_corruption() {
        let path = std::env::temp_dir().join(format!("r2o-meta-kb-{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        let mut kb = Knowledge::default();
        kb.add_host("new-cdn.WhatsApp.net", "tls-sni", 42);
        kb.add_host("a.whatsapp.net.attacker.test", "tls-sni", 43);
        assert_eq!(kb.due(43, false, |_| true), ["new-cdn.whatsapp.net"]);
        assert!(kb.due(43, true, |_| false).is_empty());
        assert!(kb.hosts["new-cdn.whatsapp.net"].addresses.is_empty());
        let legacy_digest = hex::encode(Sha256::digest(serde_json::to_vec(&kb).unwrap()));
        assert_eq!(digest(&kb).unwrap(), legacy_digest);
        kb.persist(&path).unwrap();
        let mut second = Knowledge::load(&path);
        second.checked_at = 1;
        second.persist(&path).unwrap();
        std::fs::write(path.join("meta-knowledge.json"), "{}").unwrap();
        assert_eq!(Knowledge::load(&path).hosts.len(), 1);
        std::fs::remove_dir_all(path).unwrap();
    }
}
