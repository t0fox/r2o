//! Компактный отпечаток сети для переноса опыта.
//!
//! Опыт, подтверждённый в домашней сети, не должен автоматически
//! применяться в мобильной или на другой площадке. Ключ строится только
//! из локальных признаков маршрута и не требует внешнего IP или DNS-запроса.
//! Для неизвестной сети возвращается отдельный неделимый маркер
//! [`R2O_NETWORK_ID_UNKNOWN`]: старые записи с нулевым `network_id` остаются
//! wildcard, но новая неизвестная сеть не становится wildcard и не переносит
//! на себя чужое доверие.

use std::net::{IpAddr, SocketAddr};

/// Маркер неизвестной текущей сети. Не равен нулю, чтобы новые наблюдения
/// нельзя было спутать со старыми wildcard-записями `network_id = 0`.
pub const R2O_NETWORK_ID_UNKNOWN: u64 = u64::MAX - 1;

/// Номер сети для endpoint. 0 — неизвестный/недопустимый endpoint для
/// старой совместимости; для корректного IP без определённого маршрута
/// возвращается [`R2O_NETWORK_ID_UNKNOWN`].
pub fn r2o_network_id_for_endpoint(endpoint: &str) -> u64 {
    endpoint
        .parse::<SocketAddr>()
        .map_or(0, |address| r2o_network_id_for_ip(address.ip()))
}

#[cfg(target_os = "linux")]
mod cache {
    use super::{IpAddr, R2O_NETWORK_ID_UNKNOWN};
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    const TTL: Duration = Duration::from_secs(30);
    const UNKNOWN_TTL: Duration = Duration::from_secs(5);
    const CAPACITY: usize = 32;
    #[cfg(not(test))]
    const PENDING_CAPACITY: usize = 32;
    #[cfg(not(test))]
    const WORKER_QUEUE: usize = 16;
    #[cfg(not(test))]
    const WORKER_IDLE: Duration = Duration::from_secs(10);

    #[derive(Clone, Copy)]
    pub(super) struct Entry {
        fetched_at: Instant,
        generation: u64,
        value: u64,
    }

    #[derive(Default)]
    pub(super) struct NetworkIdCache {
        entries: HashMap<IpAddr, Entry>,
        #[cfg(not(test))]
        pending: std::collections::HashSet<IpAddr>,
    }

    impl NetworkIdCache {
        pub(super) fn get(&mut self, ip: IpAddr, now: Instant, generation: u64) -> Option<u64> {
            let entry = self.entries.get(&ip).copied()?;
            let ttl = if entry.value == R2O_NETWORK_ID_UNKNOWN {
                UNKNOWN_TTL
            } else {
                TTL
            };
            if entry.generation != generation
                || now.saturating_duration_since(entry.fetched_at) >= ttl
            {
                self.entries.remove(&ip);
                return None;
            }
            Some(entry.value)
        }

        pub(super) fn store(&mut self, ip: IpAddr, value: u64, now: Instant, generation: u64) {
            #[cfg(not(test))]
            self.pending.remove(&ip);
            if !self.entries.contains_key(&ip) && self.entries.len() >= CAPACITY {
                self.entries.retain(|_, entry| {
                    entry.generation == generation
                        && now.saturating_duration_since(entry.fetched_at) < TTL
                });
                if self.entries.len() >= CAPACITY
                    && let Some(oldest) = self
                        .entries
                        .iter()
                        .min_by_key(|(_, entry)| entry.fetched_at)
                        .map(|(key, _)| *key)
                {
                    self.entries.remove(&oldest);
                }
            }
            self.entries.insert(
                ip,
                Entry {
                    fetched_at: now,
                    generation,
                    value,
                },
            );
        }

        pub(super) fn invalidate(&mut self) {
            self.entries.clear();
            #[cfg(not(test))]
            self.pending.clear();
        }

        #[cfg(test)]
        pub(super) fn len(&self) -> usize {
            self.entries.len()
        }

        #[cfg(test)]
        pub(super) fn contains(&self, ip: IpAddr) -> bool {
            self.entries.contains_key(&ip)
        }
    }

    static CACHE: OnceLock<Mutex<NetworkIdCache>> = OnceLock::new();

    fn cache() -> &'static Mutex<NetworkIdCache> {
        CACHE.get_or_init(|| Mutex::new(NetworkIdCache::default()))
    }

    pub(super) fn lookup(ip: IpAddr) -> u64 {
        #[cfg(test)]
        {
            // Проверяем настоящий ограниченный кеш, чтобы тесты могли
            // воспроизвести переход UNKNOWN → известная сеть без override.
            // Для остальных адресов сохраняется детерминированный ответ.
            let generation = crate::route_scope::r2o_route_scope_generation();
            let now = Instant::now();
            let value = cache()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(ip, now, generation);
            value.unwrap_or_else(|| {
                super::compute_r2o_network_id(ip).unwrap_or(R2O_NETWORK_ID_UNKNOWN)
            })
        }
        #[cfg(not(test))]
        {
            let generation = crate::route_scope::r2o_route_scope_generation();
            let now = Instant::now();
            let mut need_schedule = false;
            {
                let mut state = cache()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(value) = state.get(ip, now, generation) {
                    return value;
                }
                if state.pending.len() < PENDING_CAPACITY && state.pending.insert(ip) {
                    need_schedule = true;
                }
            }
            if need_schedule && !schedule_async_lookup(ip) {
                cache()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .pending
                    .remove(&ip);
            }
            // Основной цикл не читает sysfs и resolv.conf синхронно: первый
            // запрос лишь ставит прогрев в ленивый ограниченный исполнитель.
            R2O_NETWORK_ID_UNKNOWN
        }
    }

    pub(in crate::network_scope) fn invalidate() {
        if let Some(cache) = CACHE.get() {
            cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .invalidate();
        }
    }

    static WAKE: OnceLock<Mutex<Option<std::sync::Arc<std::os::unix::net::UnixDatagram>>>> =
        OnceLock::new();

    pub(super) fn set_wake(wake: Option<std::sync::Arc<std::os::unix::net::UnixDatagram>>) {
        let slot = WAKE.get_or_init(|| Mutex::new(None));
        *slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = wake;
    }

    #[cfg(not(test))]
    fn notify_wake() {
        let Some(wake) = WAKE.get().and_then(|slot| {
            slot.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }) else {
            return;
        };
        let _ = wake.send(&[1]);
    }

    #[cfg(not(test))]
    struct Worker {
        jobs: Option<std::sync::mpsc::SyncSender<IpAddr>>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    #[cfg(not(test))]
    static WORKER: OnceLock<Mutex<Worker>> = OnceLock::new();

    #[cfg(not(test))]
    fn schedule_async_lookup(ip: IpAddr) -> bool {
        let worker = WORKER.get_or_init(|| {
            Mutex::new(Worker {
                jobs: None,
                thread: None,
            })
        });
        let mut worker = worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let alive = worker
            .thread
            .as_ref()
            .is_some_and(|thread| !thread.is_finished());
        if !alive {
            if let Some(thread) = worker.thread.take() {
                let _ = thread.join();
            }
            let (sender, receiver) = std::sync::mpsc::sync_channel::<IpAddr>(WORKER_QUEUE);
            let thread = std::thread::spawn(move || {
                while let Ok(ip) = receiver.recv_timeout(WORKER_IDLE) {
                    compute_and_store(ip);
                }
            });
            worker.jobs = Some(sender);
            worker.thread = Some(thread);
        }
        let Some(jobs) = worker.jobs.as_ref() else {
            return false;
        };
        jobs.try_send(ip).is_ok()
    }

    #[cfg(not(test))]
    fn compute_and_store(ip: IpAddr) {
        for _ in 0..2 {
            let generation = crate::route_scope::r2o_route_scope_generation();
            let value = super::compute_r2o_network_id(ip).unwrap_or(R2O_NETWORK_ID_UNKNOWN);
            let now = Instant::now();
            let mut state = cache()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if crate::route_scope::r2o_route_scope_generation() != generation {
                continue;
            }
            state.store(ip, value, now, generation);
            drop(state);
            // Будим основной цикл, чтобы отложенные наблюдения применились
            // сразу после определения сети, без периодического опроса.
            notify_wake();
            return;
        }
        cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pending
            .remove(&ip);
    }

    #[cfg(test)]
    pub(in crate::network_scope) fn test_cache() -> &'static Mutex<NetworkIdCache> {
        cache()
    }

    #[cfg(debug_assertions)]
    pub(super) fn seed_test(ip: IpAddr, value: u64) {
        let generation = crate::route_scope::r2o_route_scope_generation();
        cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .store(ip, value, Instant::now(), generation);
    }
}

#[cfg(debug_assertions)]
thread_local! {
    static R2O_NETWORK_SCOPE_TEST_OVERRIDE: std::cell::Cell<Option<u64>> =
        const { std::cell::Cell::new(None) };
}

/// Тестовый override сетевого идентификатора для бинарных unit-тестов,
/// которые не должны зависеть от WAN хоста. В release-сборке отсутствует.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn r2o_network_scope_set_test_override(value: Option<u64>) {
    R2O_NETWORK_SCOPE_TEST_OVERRIDE.with(|cell| cell.set(value));
}

#[cfg(debug_assertions)]
fn r2o_network_scope_test_override() -> Option<u64> {
    R2O_NETWORK_SCOPE_TEST_OVERRIDE.with(std::cell::Cell::get)
}

#[cfg(all(unix, target_os = "linux"))]
pub fn r2o_network_scope_set_wake(wake: Option<std::sync::Arc<std::os::unix::net::UnixDatagram>>) {
    cache::set_wake(wake);
}

#[cfg(all(unix, not(target_os = "linux")))]
pub fn r2o_network_scope_set_wake(_wake: Option<std::sync::Arc<std::os::unix::net::UnixDatagram>>) {
}

/// Заполнить настоящий кеш сети для проверки холодного перехода
/// UNKNOWN → известная сеть без тестового override. Доступно только в
/// отладочных сборках, как и остальные тестовые хуки.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[doc(hidden)]
pub fn r2o_network_scope_test_seed_cache(ip: IpAddr, value: u64) {
    cache::seed_test(ip, value);
}

/// Номер сети для IP. Кэш ограничен 32 записями и TTL 30 секунд, сбрасывается
/// при смене поколения сети вместе с кешем маршрутов. Чтение не блокирует
/// основной цикл: промах прогревается ленивым on-demand потоком.
pub fn r2o_network_id_for_ip(ip: IpAddr) -> u64 {
    #[cfg(debug_assertions)]
    if let Some(value) = r2o_network_scope_test_override() {
        return value;
    }
    #[cfg(target_os = "linux")]
    {
        cache::lookup(ip)
    }
    #[cfg(all(not(target_os = "linux"), test))]
    {
        compute_r2o_network_id(ip).unwrap_or(R2O_NETWORK_ID_UNKNOWN)
    }
    #[cfg(all(not(target_os = "linux"), not(test)))]
    {
        let _ = ip;
        R2O_NETWORK_ID_UNKNOWN
    }
}

pub(crate) fn r2o_network_scope_invalidate() {
    #[cfg(target_os = "linux")]
    cache::invalidate();
}

/// Компактный профиль клиента для GroupKey. 0 — неизвестно/wildcard.
/// Сейчас используется измеренный TCP-профиль; сюда же можно добавить
/// JA4-класс, не меняя формат каталога.
pub fn r2o_client_profile(tcp_profile: u8) -> u16 {
    u16::from(tcp_profile)
}

/// Известный сетевой идентификатор: ноль и маркер неопределённости
/// означают, что WAN ещё не измерен и не может считаться отдельной сетью.
pub fn r2o_network_scope_known(network_id: u64) -> bool {
    network_id != 0 && network_id != R2O_NETWORK_ID_UNKNOWN
}

/// Совместимость сохранённой и текущей области WAN. Неизвестная сеть не
/// отбрасывает подтверждённую привязку при холодном старте, но две известные
/// разные WAN не смешиваются.
pub fn r2o_network_scope_matches(saved: u64, current: u64) -> bool {
    saved == current
        || saved == 0
        || current == 0
        || saved == R2O_NETWORK_ID_UNKNOWN
        || current == R2O_NETWORK_ID_UNKNOWN
}

#[cfg(test)]
fn compute_r2o_network_id(_ip: IpAddr) -> Option<u64> {
    // В тестах не зависим от гонки с фоновым прогревом route_scope и
    // сетевой конфигурации хоста: все адреса относятся к одной тестовой сети.
    Some(0x1234_5678_9abc_def1)
}

#[cfg(all(target_os = "linux", not(test)))]
fn compute_r2o_network_id(ip: IpAddr) -> Option<u64> {
    use sha2::{Digest, Sha256};

    // Вызывается только из фонового исполнителя: синхронный выбор маршрута
    // и чтение sysfs/resolv.conf не выполняются в основном цикле.
    let route = crate::route_scope::r2o_route_scope_lookup_sync(ip, 0x2d)?;
    let mtu = std::fs::read_to_string(format!("/sys/class/net/{}/mtu", route.interface))
        .ok()
        .and_then(|value| value.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let dns = std::fs::read_to_string("/etc/resolv.conf")
        .ok()
        .map(|value| {
            value
                .lines()
                .filter_map(|line| line.strip_prefix("nameserver "))
                .map(str::trim)
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default();
    let mut hash = Sha256::new();
    hash.update(route.interface.as_bytes());
    hash.update([0]);
    if let Some(gateway) = route.gateway {
        hash.update(gateway.to_string());
    }
    hash.update([0]);
    hash.update(mtu.to_be_bytes());
    hash.update([0]);
    hash.update(dns.as_bytes());
    let digest = hash.finalize();
    let value = u64::from_be_bytes(digest[..8].try_into().ok()?);
    (value != 0 && value != R2O_NETWORK_ID_UNKNOWN).then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_and_ip_agree_and_invalid_endpoint_is_zero() {
        let endpoint = "192.0.2.1:443";
        let ip = endpoint.parse::<SocketAddr>().unwrap().ip();
        assert_eq!(
            r2o_network_id_for_endpoint(endpoint),
            r2o_network_id_for_ip(ip)
        );
        assert_ne!(r2o_network_id_for_ip(ip), 0);
        assert_ne!(r2o_network_id_for_ip(ip), R2O_NETWORK_ID_UNKNOWN);
        assert_eq!(r2o_network_id_for_endpoint("not an endpoint"), 0);
        assert_eq!(r2o_client_profile(0), 0);
        assert_eq!(r2o_client_profile(2), 2);
        assert_ne!(R2O_NETWORK_ID_UNKNOWN, 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn network_scope_cache_is_bounded_evicted_and_invalidated_by_generation() {
        use std::net::Ipv4Addr;
        use std::time::{Duration, Instant};

        let now = Instant::now();
        let generation = 7;
        let mut state = cache::NetworkIdCache::default();
        for index in 0..40_u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, index + 1));
            let at = now - Duration::from_millis(u64::from(40 - index));
            state.store(ip, u64::from(index) + 1, at, generation);
            assert!(state.len() <= 32, "жёсткий лимит кеша сети 32");
        }
        assert_eq!(state.len(), 32);
        assert!(
            !state.contains(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
            "самая старая запись вытеснена"
        );
        assert!(state.contains(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 40))));
        let fresh = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 40));
        assert_eq!(
            state.get(fresh, now + Duration::from_secs(29), generation),
            Some(40)
        );
        assert_eq!(
            state.get(fresh, now + Duration::from_secs(31), generation),
            None,
            "просроченная запись не выдаётся"
        );
        state.store(fresh, 40, now, generation);
        assert_eq!(
            state.get(fresh, now, generation.wrapping_add(1)),
            None,
            "поколение сети входит в проверку записи"
        );
        let unknown = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 241));
        state.store(unknown, R2O_NETWORK_ID_UNKNOWN, now, generation);
        assert_eq!(
            state.get(unknown, now + Duration::from_secs(4), generation),
            Some(R2O_NETWORK_ID_UNKNOWN),
            "отрицательный ответ ограничен коротким TTL"
        );
        assert_eq!(
            state.get(unknown, now + Duration::from_secs(6), generation),
            None,
            "неизвестная сеть перепроверяется через 5 секунд"
        );
        state.invalidate();
        assert_eq!(state.len(), 0);
        let unique = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 250));
        {
            let cache = cache::test_cache();
            let mut global = cache.lock().unwrap();
            global.store(
                unique,
                99,
                Instant::now(),
                crate::route_scope::r2o_route_scope_generation(),
            );
        }
        let previous = crate::route_scope::r2o_route_scope_generation();
        let next = if previous == 0 { 1 } else { previous + 1 };
        assert!(crate::route_scope::r2o_route_scope_set_generation(next));
        let cache = cache::test_cache();
        let global = cache.lock().unwrap();
        assert!(
            !global.contains(unique),
            "смена поколения сети синхронно очищает кеш сети"
        );
    }
}
