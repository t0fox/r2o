//! Ограниченный кеш выбора локального маршрута для Discovery.
//!
//! Синхронный запрос к rtnetlink может блокировать вызывающий поток до
//! нескольких сотен миллисекунд. Основной цикл контроллера читает только
//! кеш; при промахе постановка идёт в ленивый on-demand исполнитель, а
//! фоновые рабочие потоки при необходимости обновляют запись сами. Записи
//! сбрасываются при смене поколения сети и ограничены по числу и TTL.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::portable_atomic::R2oAtomicU64;

pub const R2O_ROUTE_SCOPE_CACHE_CAP: usize = 256;
pub const R2O_ROUTE_SCOPE_TTL: Duration = Duration::from_secs(30);
const R2O_ROUTE_SCOPE_PENDING_CAP: usize = 32;
const R2O_ROUTE_SCOPE_WORKER_QUEUE: usize = 16;
const R2O_ROUTE_SCOPE_WORKER_IDLE: Duration = Duration::from_secs(10);

/// Выбор локального маршрута для отмеченного сокета и его компактный ключ.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oRouteLookup {
    /// Интерфейс, шлюз и источник; нужны для сетевого идентификатора.
    pub interface: Arc<str>,
    pub gateway: Option<IpAddr>,
    pub source: IpAddr,
    /// `r2o_probe_route_key(mark, interface, gateway, source)`.
    pub path: [u8; 16],
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct RouteCacheMapKey {
    ip: IpAddr,
    mark: u32,
}

struct RouteCacheEntry {
    fetched_at: Instant,
    generation: u64,
    value: Option<Arc<R2oRouteLookup>>,
}

#[derive(Default)]
struct RouteCacheState {
    entries: HashMap<RouteCacheMapKey, RouteCacheEntry>,
    pending: HashSet<RouteCacheMapKey>,
}

static ROUTE_SCOPE_CACHE: OnceLock<Mutex<RouteCacheState>> = OnceLock::new();
static ROUTE_SCOPE_GENERATION: R2oAtomicU64 = R2oAtomicU64::new(0);
#[cfg(target_os = "linux")]
static ROUTE_MONITOR: OnceLock<Mutex<r2o_datapath::r2o_route::R2oRouteMonitor>> = OnceLock::new();
#[cfg(target_os = "linux")]
static ROUTE_SCOPE_WORKER: OnceLock<Mutex<RouteScopeWorker>> = OnceLock::new();

fn route_cache() -> &'static Mutex<RouteCacheState> {
    ROUTE_SCOPE_CACHE.get_or_init(|| Mutex::new(RouteCacheState::default()))
}

#[cfg(any(test, debug_assertions))]
thread_local! {
    static R2O_ROUTE_SCOPE_TEST_GENERATION: std::cell::Cell<Option<u64>> =
        const { std::cell::Cell::new(None) };
}

/// Тестовый override поколения сети для бинарных unit-тестов, которым нужна
/// известная область маршрута без изменения глобального поколения процесса.
/// В release-сборке отсутствует.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn r2o_route_scope_set_test_generation(value: Option<u64>) {
    R2O_ROUTE_SCOPE_TEST_GENERATION.with(|cell| cell.set(value));
}

/// Текущее поколение сети контроллера (0 — ещё неизвестно).
pub fn r2o_route_scope_generation() -> u64 {
    #[cfg(any(test, debug_assertions))]
    if let Some(value) = R2O_ROUTE_SCOPE_TEST_GENERATION.with(std::cell::Cell::get) {
        return value;
    }
    ROUTE_SCOPE_GENERATION.load(Ordering::Acquire)
}

/// Запомнить поколение сети и сбросить устаревшие записи маршрутов.
pub fn r2o_route_scope_set_generation(generation: u64) -> bool {
    if generation == 0 {
        return false;
    }
    let previous = ROUTE_SCOPE_GENERATION.swap(generation, Ordering::AcqRel);
    if previous == generation {
        return false;
    }
    {
        let mut state = route_cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.entries.clear();
        state.pending.clear();
    }
    // Кеш network_scope выводит network_id из тех же маршрутов; сбрасываем
    // его вне блокировки route_cache, чтобы не создавать циклическую
    // блокировку с вычислением network_id.
    crate::network_scope::r2o_network_scope_invalidate();
    true
}

fn cached_lookup(
    state: &RouteCacheState,
    key: RouteCacheMapKey,
    now: Instant,
    generation: u64,
) -> Option<Option<Arc<R2oRouteLookup>>> {
    let entry = state.entries.get(&key)?;
    if entry.generation != generation
        || now.saturating_duration_since(entry.fetched_at) >= R2O_ROUTE_SCOPE_TTL
    {
        return None;
    }
    Some(entry.value.clone())
}

fn store_entry(
    state: &mut RouteCacheState,
    key: RouteCacheMapKey,
    value: Option<Arc<R2oRouteLookup>>,
    now: Instant,
    generation: u64,
) {
    state.pending.remove(&key);
    if !state.entries.contains_key(&key) && state.entries.len() >= R2O_ROUTE_SCOPE_CACHE_CAP {
        state.entries.retain(|_, entry| {
            entry.generation == generation
                && now.saturating_duration_since(entry.fetched_at) < R2O_ROUTE_SCOPE_TTL
        });
        if state.entries.len() >= R2O_ROUTE_SCOPE_CACHE_CAP
            && let Some(oldest) = state
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.fetched_at)
                .map(|(key, _)| *key)
        {
            state.entries.remove(&oldest);
        }
    }
    state.entries.insert(
        key,
        RouteCacheEntry {
            fetched_at: now,
            generation,
            value,
        },
    );
}

/// Неблокирующее чтение кеша. При промахе запрос ставится в ленивый
/// ограниченный исполнитель; вызывающий поток не обращается к rtnetlink.
pub fn r2o_route_scope_lookup(ip: IpAddr, mark: u32) -> Option<R2oRouteLookup> {
    let generation = r2o_route_scope_generation();
    let now = Instant::now();
    let map_key = RouteCacheMapKey { ip, mark };
    let mut need_schedule = false;
    let result = {
        let mut state = route_cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(value) = cached_lookup(&state, map_key, now, generation) {
            value.map(|entry| (*entry).clone())
        } else {
            state.entries.remove(&map_key);
            if state.pending.len() < R2O_ROUTE_SCOPE_PENDING_CAP && state.pending.insert(map_key) {
                need_schedule = true;
            }
            None
        }
    };
    if need_schedule && !schedule_async_lookup(ip, mark) {
        route_cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pending
            .remove(&map_key);
    }
    result
}

/// Чтение только уже известного маршрута без постановки фонового запроса.
/// Нужно для ключей cooldown/dead-address: вычисление ключа не должно менять
/// кеш и порождать фоновую работу.
pub fn r2o_route_scope_lookup_cached(ip: IpAddr, mark: u32) -> Option<R2oRouteLookup> {
    let generation = r2o_route_scope_generation();
    let now = Instant::now();
    let map_key = RouteCacheMapKey { ip, mark };
    let state = route_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    cached_lookup(&state, map_key, now, generation)
        .flatten()
        .map(|entry| (*entry).clone())
}

/// Синхронное чтение для фоновых рабочих потоков: при промахе обновляет
/// запись через rtnetlink и сохраняет её для основного цикла.
pub fn r2o_route_scope_lookup_sync(ip: IpAddr, mark: u32) -> Option<R2oRouteLookup> {
    for _ in 0..2 {
        let generation = r2o_route_scope_generation();
        let now = Instant::now();
        let map_key = RouteCacheMapKey { ip, mark };
        {
            let mut state = route_cache()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(value) = cached_lookup(&state, map_key, now, generation) {
                state.pending.remove(&map_key);
                return value.map(|entry| (*entry).clone());
            }
            state.entries.remove(&map_key);
        }
        let value = compute_route_lookup(ip, mark);
        let now = Instant::now();
        let mut state = route_cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if r2o_route_scope_generation() != generation {
            continue;
        }
        store_entry(
            &mut state,
            map_key,
            value.as_ref().map(|lookup| Arc::new(lookup.clone())),
            now,
            generation,
        );
        return value;
    }
    None
}

#[cfg(target_os = "linux")]
fn compute_route_lookup(ip: IpAddr, mark: u32) -> Option<R2oRouteLookup> {
    let monitor = ROUTE_MONITOR
        .get_or_init(|| Mutex::new(r2o_datapath::r2o_route::R2oRouteMonitor::default()));
    let mut monitor = monitor
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (interface, gateway, source) = monitor.r2o_local_probe_route(ip, mark)?;
    let path = r2o_datapath::r2o_route::r2o_probe_route_key(mark, &interface, gateway, source);
    Some(R2oRouteLookup {
        interface: Arc::from(interface),
        gateway,
        source,
        path,
    })
}

#[cfg(not(target_os = "linux"))]
fn compute_route_lookup(_ip: IpAddr, _mark: u32) -> Option<R2oRouteLookup> {
    None
}

#[cfg(target_os = "linux")]
struct RouteScopeWorker {
    jobs: Option<std::sync::mpsc::SyncSender<(IpAddr, u32)>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(target_os = "linux")]
fn schedule_async_lookup(ip: IpAddr, mark: u32) -> bool {
    let worker = ROUTE_SCOPE_WORKER.get_or_init(|| {
        Mutex::new(RouteScopeWorker {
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
        let (sender, receiver) =
            std::sync::mpsc::sync_channel::<(IpAddr, u32)>(R2O_ROUTE_SCOPE_WORKER_QUEUE);
        let thread = std::thread::spawn(move || {
            while let Ok((ip, mark)) = receiver.recv_timeout(R2O_ROUTE_SCOPE_WORKER_IDLE) {
                let _ = r2o_route_scope_lookup_sync(ip, mark);
            }
        });
        worker.jobs = Some(sender);
        worker.thread = Some(thread);
    }
    let Some(jobs) = worker.jobs.as_ref() else {
        return false;
    };
    jobs.try_send((ip, mark)).is_ok()
}

#[cfg(not(target_os = "linux"))]
fn schedule_async_lookup(_ip: IpAddr, _mark: u32) -> bool {
    false
}

#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn r2o_route_scope_test_insert(
    ip: IpAddr,
    mark: u32,
    value: Option<R2oRouteLookup>,
    fetched_at: Instant,
) {
    let generation = r2o_route_scope_generation();
    let mut state = route_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    store_entry(
        &mut state,
        RouteCacheMapKey { ip, mark },
        value.map(Arc::new),
        fetched_at,
        generation,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn lookup(path: u8) -> R2oRouteLookup {
        R2oRouteLookup {
            interface: Arc::from("wan0"),
            gateway: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            source: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            path: [path; 16],
        }
    }

    #[test]
    fn route_scope_cache_is_bounded_and_invalidated_by_network_generation() {
        let base = Instant::now();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        r2o_route_scope_test_insert(ip, 0x2d, Some(lookup(7)), base);
        assert_eq!(
            r2o_route_scope_lookup(ip, 0x2d).map(|entry| entry.path),
            Some([7; 16])
        );
        assert!(r2o_route_scope_lookup(ip, 0x2e).is_none());
        assert_eq!(
            r2o_route_scope_lookup_sync(ip, 0x2d).map(|entry| entry.path),
            Some([7; 16]),
            "актуальная запись переиспользуется без rtnetlink"
        );
        // Смена поколения сети сбрасывает старые маршруты.
        let previous = r2o_route_scope_generation();
        let next = if previous == 0 { 1 } else { previous + 1 };
        assert!(r2o_route_scope_set_generation(next));
        assert!(r2o_route_scope_lookup(ip, 0x2d).is_none());
        // TTL и ограничение размера не дают кешу расти бесконечно.
        let state_now = Instant::now();
        for index in 0..(R2O_ROUTE_SCOPE_CACHE_CAP + 12) {
            let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, (index % 250) as u8 + 1));
            r2o_route_scope_test_insert(ip, index as u32, Some(lookup(1)), state_now);
        }
        let len = route_cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .len();
        assert!(len <= R2O_ROUTE_SCOPE_CACHE_CAP);
        let old_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 90));
        r2o_route_scope_test_insert(old_ip, 77, Some(lookup(2)), state_now - R2O_ROUTE_SCOPE_TTL);
        assert!(
            r2o_route_scope_lookup(old_ip, 77).is_none(),
            "просроченная запись не выдаётся"
        );
    }
}
