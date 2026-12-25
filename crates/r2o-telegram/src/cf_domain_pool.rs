use arc_swap::ArcSwap;
use lru::LruCache;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::default_domains::{
    MIN_VALID_DOMAINS, fallback_domains, normalize_domain, normalize_domain_pool,
};

const CACHE_SCHEMA_VERSION: u32 = 1;
/// C `D2K-CF-DOMAINS 1` и `TG_CF_CACHE_FILE_MAX`.
const CACHE_HEADER: &str = "D2K-CF-DOMAINS 1\n";
const CACHE_MAX_BYTES: usize = 64 * 254 + 128;
/// Предел как в C `TG_CF_REMOTE_MAX`.
const REMOTE_MAX: usize = 32;
const RATE_LIMIT_CAPACITY: usize = 256;
const RATE_LIMIT_HISTORY: Duration = Duration::from_secs(86400);

#[derive(Clone, Debug)]
pub struct CfDomainSnapshot {
    pub domains: Vec<String>,
    pub fetched_at: u64,
    pub generation: u64,
}

#[derive(Deserialize, Serialize)]
struct CachedDomainPool {
    schema_version: u32,
    fetched_at: u64,
    domains: Vec<String>,
}

pub struct CfDomainPool {
    manual_domains: Vec<String>,
    enabled: bool,
    path: PathBuf,
    current: ArcSwap<CfDomainSnapshot>,
    update_lock: Mutex<()>,
    rate_limits: Mutex<LruCache<String, RateLimitState>>,
}

struct RateLimitState {
    failures: u8,
    until: Instant,
}

impl CfDomainPool {
    pub fn new(manual_domains: Vec<String>, enabled: bool, path: PathBuf) -> Self {
        let manual_domains = normalize_domain_pool(&manual_domains);
        let (remote_domains, fetched_at) = if enabled {
            load_cached(&path).unwrap_or_else(|| (fallback_domains(), 0))
        } else {
            (Vec::new(), 0)
        };
        let domains = merge_domains(&manual_domains, &remote_domains);
        Self {
            manual_domains,
            enabled,
            path,
            current: ArcSwap::from_pointee(CfDomainSnapshot {
                domains,
                fetched_at,
                generation: 0,
            }),
            update_lock: Mutex::new(()),
            rate_limits: Mutex::new(LruCache::sparse(
                NonZeroUsize::new(RATE_LIMIT_CAPACITY).expect("ненулевая ёмкость LRU"),
            )),
        }
    }

    pub fn snapshot(&self) -> Arc<CfDomainSnapshot> {
        self.current.load_full()
    }

    /// Короткоживущий guard для синхронного чтения без клонирования Arc.
    pub(crate) fn with_snapshot<R>(&self, read: impl FnOnce(&CfDomainSnapshot) -> R) -> R {
        let snapshot = self.current.load();
        read(snapshot.as_ref())
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub(crate) fn manual_domains(&self) -> &[String] {
        &self.manual_domains
    }

    pub fn is_rate_limited(&self, domain: &str) -> bool {
        self.rate_limits
            .lock()
            .expect("повреждена блокировка ограничения частоты Cloudflare")
            .peek(domain)
            .is_some_and(|state| Instant::now() < state.until)
    }

    pub fn mark_rate_limited(&self, domain: &str) {
        let now = Instant::now();
        let mut rate_limits = self
            .rate_limits
            .lock()
            .expect("повреждена блокировка ограничения частоты Cloudflare");
        let (key, mut state) = rate_limits.pop_entry(domain).unwrap_or_else(|| {
            (
                domain.to_string(),
                RateLimitState {
                    failures: 0,
                    until: now,
                },
            )
        });
        // Порядок LRU не совпадает с порядком истечения из-за разного backoff:
        // срок истории проверяется именно у обновляемого домена.
        if now.saturating_duration_since(state.until) >= RATE_LIMIT_HISTORY {
            state = RateLimitState {
                failures: 0,
                until: now,
            };
        }
        if rate_limits.len() >= RATE_LIMIT_CAPACITY {
            rate_limits
                .retain(|_, state| now.saturating_duration_since(state.until) < RATE_LIMIT_HISTORY);
        }
        state.failures = state.failures.saturating_add(1);
        let exponent = u32::from(state.failures.saturating_sub(1).min(3));
        let seconds = (45_u64.saturating_mul(1 << exponent)).min(300);
        state.until = now + Duration::from_secs(seconds);
        rate_limits.put(key, state);
    }

    pub fn mark_available(&self, domain: &str) {
        self.rate_limits
            .lock()
            .expect("повреждена блокировка ограничения частоты Cloudflare")
            .pop(domain);
    }

    pub fn replace_remote(&self, domains: Vec<String>, fetched_at: u64) -> Result<(), String> {
        if !self.enabled {
            return Err("автообновление доменов CF выключено".to_string());
        }
        if fetched_at == 0 {
            return Err("дата получения списка CF не задана".to_string());
        }
        let domains = normalize_domain_pool(&domains);
        if !(MIN_VALID_DOMAINS..=REMOTE_MAX).contains(&domains.len()) {
            return Err(format!(
                "список Flowseal содержит {} корректных доменов; требуется от {MIN_VALID_DOMAINS} до {REMOTE_MAX}",
                domains.len()
            ));
        }

        // Обновления сериализуются, чтобы чтение поколения и запись кэша
        // не могли перемешаться между параллельными refresh.
        let _update = self
            .update_lock
            .lock()
            .expect("повреждена блокировка обновления доменов Cloudflare");
        write_cache_atomically(&self.path, fetched_at, &domains)?;

        let previous_generation = self.current.load().generation;
        self.current.store(Arc::new(CfDomainSnapshot {
            domains: merge_domains(&self.manual_domains, &domains),
            fetched_at,
            generation: previous_generation.saturating_add(1),
        }));
        Ok(())
    }

    pub async fn refresh_once(
        &self,
        outbound: &crate::outbound::OutboundConnector,
    ) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        let domains =
            crate::default_domains::fetch_flowseal_domains_with_outbound(outbound).await?;
        let fetched_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.replace_remote(domains, fetched_at)
    }
}

pub async fn refresh_loop(runtime: Arc<crate::runtime::Runtime>) {
    let pool = Arc::clone(runtime.cf_domain_pool());
    loop {
        let next_refresh = match pool.refresh_once(runtime.outbound()).await {
            Ok(()) => {
                let snapshot = pool.snapshot();
                runtime
                    .stats()
                    .set_cf_pool(&snapshot.domains, snapshot.fetched_at);
                info!(
                    "Список доменов CF обновлён: {} адресов, поколение {}",
                    snapshot.domains.len(),
                    snapshot.generation
                );
                Duration::from_secs(60 * 60)
            }
            Err(error) => {
                warn!(
                    "Не удалось обновить список доменов CF; используется последний проверенный набор: {error}"
                );
                Duration::from_secs(5 * 60)
            }
        };
        tokio::time::sleep(next_refresh).await;
    }
}

fn load_cached(path: &Path) -> Option<(Vec<String>, u64)> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.file_type().is_file()
        || metadata.len() == 0
        || metadata.len() > CACHE_MAX_BYTES as u64
    {
        return None;
    }
    let data = crate::list_update::read_cached_text(path, CACHE_MAX_BYTES as u64)?;
    if data.contains('\0') {
        return None;
    }
    if data.starts_with(CACHE_HEADER) {
        return parse_text_cache(&data);
    }
    // Совместимость с прежним JSON-кэшем R2O.
    let cache: CachedDomainPool = serde_json::from_str(&data).ok()?;
    if cache.schema_version != CACHE_SCHEMA_VERSION {
        return None;
    }
    let domains = normalize_domain_pool(&cache.domains);
    (domains.len() >= MIN_VALID_DOMAINS).then_some((domains, cache.fetched_at))
}

fn parse_text_cache(text: &str) -> Option<(Vec<String>, u64)> {
    let body = text.strip_prefix(CACHE_HEADER)?;
    let (timestamp, rest) = body.split_once('\n')?;
    let timestamp = timestamp.strip_prefix("fetched_at=")?;
    if timestamp.is_empty() || !timestamp.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let fetched_at: u64 = timestamp.parse().ok()?;
    if fetched_at == 0 {
        return None;
    }
    // C требует завершающий '\n' после каждой строки домена.
    let mut lines: Vec<&str> = rest.split('\n').collect();
    if lines.last() != Some(&"") {
        return None;
    }
    lines.pop();
    let mut domains = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for line in lines {
        if line.is_empty() || line.len() >= 254 {
            return None;
        }
        let domain = crate::default_domains::normalize_domain(line)?;
        if seen.insert(domain.clone()) {
            if domains.len() == REMOTE_MAX {
                return None;
            }
            domains.push(domain);
        }
    }
    (domains.len() >= MIN_VALID_DOMAINS).then_some((domains, fetched_at))
}

fn encode_text_cache(fetched_at: u64, domains: &[String]) -> Vec<u8> {
    let mut output = CACHE_HEADER.as_bytes().to_vec();
    output.extend_from_slice(format!("fetched_at={fetched_at}\n").as_bytes());
    for domain in domains {
        output.extend_from_slice(domain.as_bytes());
        output.push(b'\n');
    }
    output
}

fn merge_domains(manual: &[String], remote: &[String]) -> Vec<String> {
    let mut seen = std::collections::HashSet::with_capacity(manual.len() + remote.len());
    let mut merged = Vec::with_capacity(manual.len() + remote.len());
    for domain in manual.iter().chain(remote) {
        if let Some(domain) = normalize_domain(domain)
            && seen.insert(domain.clone())
        {
            merged.push(domain);
        }
    }
    merged
}

fn write_cache_atomically(path: &Path, fetched_at: u64, domains: &[String]) -> Result<(), String> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|error| format!("не удалось создать каталог кэша CF: {error}"))?;
        }
        #[cfg(not(unix))]
        fs::create_dir_all(parent)
            .map_err(|error| format!("не удалось создать каталог кэша CF: {error}"))?;
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| "у файла кэша CF отсутствует имя".to_string())?
        .to_string_lossy();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temporary = path.with_file_name(format!(".{file_name}.tmp-{}-{nonce}", std::process::id()));
    let bytes = encode_text_cache(fetched_at, domains);
    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temporary)
            .map_err(|error| format!("не удалось создать временный кэш CF: {error}"))?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| format!("не удалось записать временный кэш CF: {error}"))?;
        fs::rename(&temporary, path)
            .map_err(|error| format!("не удалось атомарно заменить кэш CF: {error}"))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::{CfDomainPool, RATE_LIMIT_CAPACITY, RATE_LIMIT_HISTORY, RateLimitState};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    static NEXT_TEST_PATH: AtomicUsize = AtomicUsize::new(0);

    fn cache_path() -> PathBuf {
        std::env::temp_dir().join(format!(
            "r2o-cf-domain-pool-{}-{}.json",
            std::process::id(),
            NEXT_TEST_PATH.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn снимок_доменов_разделяется_между_чтениями_и_обновляется_целиком() {
        let path = cache_path();
        let pool = CfDomainPool::new(Vec::new(), true, path.clone());
        let first = pool.snapshot();
        let second = pool.snapshot();
        assert!(
            Arc::ptr_eq(&first, &second),
            "чтения без обновления должны делить одно поколение снимка"
        );

        let refreshed = vec![
            "delta.example.co.uk".to_string(),
            "epsilon.example.co.uk".to_string(),
            "zeta.example.co.uk".to_string(),
        ];
        pool.replace_remote(refreshed.clone(), 456).unwrap();
        let third = pool.snapshot();

        assert!(!Arc::ptr_eq(&first, &third));
        assert_eq!(third.domains, refreshed);
        assert_eq!(third.fetched_at, 456);
        assert_eq!(third.generation, first.generation + 1);
        assert_eq!(pool.with_snapshot(|snapshot| snapshot.fetched_at), 456);
        assert_eq!(second.fetched_at, first.fetched_at);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn одновременные_обновления_доменов_не_теряют_поколение() {
        let path = cache_path();
        let pool = Arc::new(CfDomainPool::new(Vec::new(), true, path.clone()));
        let initial_generation = pool.snapshot().generation;
        let updates = [
            vec![
                "alpha.example.co.uk".to_string(),
                "beta.example.co.uk".to_string(),
                "gamma.example.co.uk".to_string(),
            ],
            vec![
                "delta.example.co.uk".to_string(),
                "epsilon.example.co.uk".to_string(),
                "zeta.example.co.uk".to_string(),
            ],
        ];
        let barrier = Arc::new(std::sync::Barrier::new(3));
        let handles: Vec<_> = updates
            .into_iter()
            .map(|domains| {
                let pool = Arc::clone(&pool);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    pool.replace_remote(domains, 123).unwrap();
                })
            })
            .collect();
        barrier.wait();
        for handle in handles {
            handle.join().unwrap();
        }

        assert_eq!(
            pool.snapshot().generation,
            initial_generation + 2,
            "параллельные обновления должны увеличить поколение дважды"
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn проверенный_список_переживает_перезапуск() {
        let path = cache_path();
        let domains = vec![
            "alpha.example.co.uk".to_string(),
            "beta.example.co.uk".to_string(),
            "gamma.example.co.uk".to_string(),
        ];
        {
            let pool = CfDomainPool::new(Vec::new(), true, path.clone());
            pool.replace_remote(domains.clone(), 123).unwrap();
        }

        let restored = CfDomainPool::new(Vec::new(), true, path.clone());
        assert_eq!(restored.snapshot().domains, domains);
        assert_eq!(restored.snapshot().fetched_at, 123);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn обновление_не_меняет_снимок_уже_начатого_соединения() {
        let path = cache_path();
        let pool = CfDomainPool::new(Vec::new(), true, path.clone());
        let previous_domains = vec![
            "alpha.example.co.uk".to_string(),
            "beta.example.co.uk".to_string(),
            "gamma.example.co.uk".to_string(),
        ];
        pool.replace_remote(previous_domains.clone(), 123).unwrap();
        let active_connection_snapshot = pool.snapshot();

        let refreshed_domains = vec![
            "delta.example.co.uk".to_string(),
            "epsilon.example.co.uk".to_string(),
            "zeta.example.co.uk".to_string(),
        ];
        pool.replace_remote(refreshed_domains.clone(), 456).unwrap();

        let current_snapshot = pool.snapshot();
        assert_eq!(active_connection_snapshot.domains, previous_domains);
        assert_eq!(active_connection_snapshot.fetched_at, 123);
        assert_eq!(current_snapshot.domains, refreshed_domains);
        assert_eq!(current_snapshot.fetched_at, 456);
        assert_eq!(
            current_snapshot.generation,
            active_connection_snapshot.generation + 1
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn повреждённый_файл_кэша_не_мешает_встроенному_резерву() {
        let path = cache_path();
        std::fs::write(&path, b"{broken json").unwrap();

        let pool = CfDomainPool::new(Vec::new(), true, path.clone());
        assert_eq!(pool.snapshot().domains.len(), 20);
        assert_eq!(pool.snapshot().fetched_at, 0);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn повреждённое_обновление_не_заменяет_последний_рабочий_список() {
        let path = cache_path();
        let pool = CfDomainPool::new(Vec::new(), true, path.clone());
        let domains = vec![
            "alpha.example.co.uk".to_string(),
            "beta.example.co.uk".to_string(),
            "gamma.example.co.uk".to_string(),
        ];
        pool.replace_remote(domains.clone(), 123).unwrap();

        assert!(
            pool.replace_remote(vec!["not a domain".to_string()], 456)
                .is_err()
        );
        assert_eq!(pool.snapshot().domains, domains);
        assert_eq!(pool.snapshot().fetched_at, 123);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn ошибка_атомарной_записи_не_публикует_новый_список() {
        let obstruction = cache_path();
        std::fs::write(&obstruction, "это файл, а не каталог").unwrap();
        let path = obstruction.join("telegram-cf-domains.json");
        let pool = CfDomainPool::new(Vec::new(), true, path);
        let before = pool.snapshot();
        let update = vec![
            "alpha.example.co.uk".to_string(),
            "beta.example.co.uk".to_string(),
            "gamma.example.co.uk".to_string(),
        ];

        assert!(pool.replace_remote(update, 123).is_err());
        assert_eq!(pool.snapshot().domains, before.domains);
        assert_eq!(pool.snapshot().fetched_at, before.fetched_at);
        let _ = std::fs::remove_file(obstruction);
    }

    #[test]
    fn ограничение_429_привязано_к_домену_и_снимается_после_успеха() {
        let path = cache_path();
        let pool = CfDomainPool::new(Vec::new(), true, path.clone());
        pool.mark_rate_limited("alpha.example.co.uk");

        assert!(pool.is_rate_limited("alpha.example.co.uk"));
        assert!(!pool.is_rate_limited("beta.example.co.uk"));
        pool.mark_available("alpha.example.co.uk");
        assert!(!pool.is_rate_limited("alpha.example.co.uk"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn история_429_ограничена_при_смене_доменов() {
        let pool = CfDomainPool::new(Vec::new(), true, cache_path());
        for index in 0..RATE_LIMIT_CAPACITY {
            pool.mark_rate_limited(&format!("cf-{index}.example.org"));
        }
        pool.mark_rate_limited("fresh.example.org");
        assert_eq!(pool.rate_limits.lock().unwrap().len(), RATE_LIMIT_CAPACITY);
        assert!(pool.is_rate_limited("fresh.example.org"));
    }

    #[test]
    fn история_429_проверяет_срок_обновляемого_дома_независимо_от_lru() {
        let pool = CfDomainPool::new(Vec::new(), true, cache_path());
        let now = Instant::now();
        pool.mark_rate_limited("fresh-front.example.co.uk");
        pool.mark_rate_limited("stale.example.co.uk");
        {
            let mut cache = pool.rate_limits.lock().unwrap();
            let stale = cache
                .peek_mut("stale.example.co.uk")
                .expect("запись должна существовать");
            stale.until = now - RATE_LIMIT_HISTORY - Duration::from_secs(1);
        }
        pool.mark_rate_limited("stale.example.co.uk");
        let cache = pool.rate_limits.lock().unwrap();
        let state = cache.peek("stale.example.co.uk").unwrap();
        assert_eq!(
            state.failures, 1,
            "истёкшая история не должна увеличивать backoff"
        );
        assert!(state.until <= now + Duration::from_secs(46));
    }

    #[test]
    fn история_429_при_заполнении_удаляет_просроченные_записи_не_по_порядку_lru() {
        let pool = CfDomainPool::new(Vec::new(), true, cache_path());
        let now = Instant::now();
        {
            let mut cache = pool.rate_limits.lock().unwrap();
            cache.put(
                "fresh-front.example.co.uk".to_string(),
                RateLimitState {
                    failures: 1,
                    until: now + Duration::from_secs(45),
                },
            );
            for index in 0..RATE_LIMIT_CAPACITY - 1 {
                cache.put(
                    format!("expired-{index}.example.co.uk"),
                    RateLimitState {
                        failures: 1,
                        until: now - RATE_LIMIT_HISTORY - Duration::from_secs(1),
                    },
                );
            }
            assert_eq!(cache.len(), RATE_LIMIT_CAPACITY);
        }
        pool.mark_rate_limited("new.example.co.uk");
        let cache = pool.rate_limits.lock().unwrap();
        assert_eq!(cache.len(), 2);
        assert!(cache.contains("fresh-front.example.co.uk"));
        assert!(cache.contains("new.example.co.uk"));
        assert!(
            !cache
                .iter()
                .any(|(domain, _)| domain.starts_with("expired-"))
        );
    }
}
