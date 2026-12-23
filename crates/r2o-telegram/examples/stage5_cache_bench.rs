//! Воспроизводимый микробенчмарк Stage 5: DNS-кэш и чтение снимков.
//!
//! Запуск: `cargo run --release -p r2o-telegram --example stage5_cache_bench`.
//! Число итераций чтения задаётся `R2O_STAGE5_BENCH_ITERS` (по умолчанию 20000).
//! Старые варианты воспроизводят прежние `retain`/`min_by_key` и `RwLock<Arc<_>>`.

use arc_swap::ArcSwap;
use lru::LruCache;
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashMap;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

const MAX_ENTRIES: usize = 256;

struct CountingAllocator;

static MEASURING: AtomicBool = AtomicBool::new(false);
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static ALLOCATED_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() && MEASURING.load(Ordering::Relaxed) {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
            ALLOCATED_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

struct AllocationSnapshot {
    allocations: usize,
    bytes: usize,
}

fn measure_allocations<T>(run: impl FnOnce() -> T) -> (T, AllocationSnapshot) {
    ALLOCATIONS.store(0, Ordering::Relaxed);
    ALLOCATED_BYTES.store(0, Ordering::Relaxed);
    MEASURING.store(true, Ordering::Relaxed);
    let result = run();
    MEASURING.store(false, Ordering::Relaxed);
    (
        result,
        AllocationSnapshot {
            allocations: ALLOCATIONS.load(Ordering::Relaxed),
            bytes: ALLOCATED_BYTES.load(Ordering::Relaxed),
        },
    )
}

fn address(index: usize) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(
        188,
        114,
        ((index >> 8) & 0xff) as u8,
        (index & 0xff) as u8,
    ))
}

fn keys(count: usize, prefix: &str) -> Vec<String> {
    (0..count)
        .map(|index| format!("kws{}.{prefix}-{index}.example", index % 5 + 1))
        .collect()
}

fn dns_cache_read_old(count: usize, lookups: usize) -> (Duration, AllocationSnapshot, usize) {
    let keys = keys(count, "read");
    let expires_at = Instant::now() + Duration::from_secs(60);
    let mut cache: HashMap<String, (Vec<IpAddr>, Instant)> = keys
        .iter()
        .enumerate()
        .map(|(index, key)| (key.clone(), (vec![address(index)], expires_at)))
        .collect();
    let (measured_hits, allocations) = measure_allocations(|| {
        let mut hits = 0_usize;
        for index in 0..lookups {
            cache.retain(|_, (_, expires_at)| Instant::now() < *expires_at);
            let key = &keys[index % count];
            if let Some((ips, _)) = cache.get(key.as_str()) {
                hits += black_box(ips.clone().len());
            }
        }
        hits
    });
    // Время отдельно, чтобы не смешивать счётчик аллокаций с измерениями.
    let started = Instant::now();
    let mut timed_hits = 0_usize;
    for index in 0..lookups {
        cache.retain(|_, (_, expires_at)| Instant::now() < *expires_at);
        let key = &keys[index % count];
        if let Some((ips, _)) = cache.get(key.as_str()) {
            timed_hits += black_box(ips.clone().len());
        }
    }
    (
        started.elapsed(),
        allocations,
        measured_hits.max(timed_hits),
    )
}

fn dns_cache_read_new(count: usize, lookups: usize) -> (Duration, AllocationSnapshot, usize) {
    let keys = keys(count, "read");
    let expires_at = Instant::now() + Duration::from_secs(60);
    let mut cache: LruCache<String, (Arc<[IpAddr]>, Instant)> =
        LruCache::sparse(NonZeroUsize::new(MAX_ENTRIES).unwrap());
    for (index, key) in keys.iter().enumerate() {
        cache.put(key.clone(), (Arc::from([address(index)]), expires_at));
    }
    let (measured_hits, allocations) = measure_allocations(|| {
        let mut hits = 0_usize;
        for index in 0..lookups {
            let now = Instant::now();
            let key = keys[index % count].as_str();
            match cache.peek(key) {
                Some((ips, expires_at)) if now < *expires_at => {
                    hits += black_box(ips.len());
                }
                Some(_) => {
                    cache.pop(key);
                }
                None => {}
            }
        }
        hits
    });
    let started = Instant::now();
    let mut timed_hits = 0_usize;
    for index in 0..lookups {
        let now = Instant::now();
        let key = keys[index % count].as_str();
        match cache.peek(key) {
            Some((ips, expires_at)) if now < *expires_at => {
                timed_hits += black_box(ips.len());
            }
            Some(_) => {
                cache.pop(key);
            }
            None => {}
        }
    }
    (
        started.elapsed(),
        allocations,
        measured_hits.max(timed_hits),
    )
}

fn dns_cache_write_old(inserts: usize) -> Duration {
    let inserts_keys = keys(inserts, "write");
    let expires_at = Instant::now() + Duration::from_secs(60);
    let mut cache: HashMap<String, (Vec<IpAddr>, Instant)> = (0..MAX_ENTRIES)
        .map(|index| {
            (
                format!("old-seed-{index}.example"),
                (vec![address(index)], expires_at),
            )
        })
        .collect();
    let started = Instant::now();
    for (index, key) in inserts_keys.iter().enumerate() {
        cache.retain(|_, (_, expires_at)| Instant::now() < *expires_at);
        if cache.len() >= MAX_ENTRIES && !cache.contains_key(key) {
            if let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, (_, expires_at))| *expires_at)
                .map(|(key, _)| key.clone())
            {
                cache.remove(&oldest);
            }
        }
        let _ = cache.insert(
            key.clone(),
            (
                vec![address(index)],
                Instant::now() + Duration::from_secs(60),
            ),
        );
    }
    black_box(cache.len());
    started.elapsed()
}

fn dns_cache_write_new(inserts: usize) -> Duration {
    let inserts_keys = keys(inserts, "write");
    let mut cache: LruCache<String, (Arc<[IpAddr]>, Instant)> =
        LruCache::sparse(NonZeroUsize::new(MAX_ENTRIES).unwrap());
    let expires_at = Instant::now() + Duration::from_secs(60);
    for index in 0..MAX_ENTRIES {
        cache.put(
            format!("old-seed-{index}.example"),
            (Arc::from([address(index)]), expires_at),
        );
    }
    let started = Instant::now();
    for (index, key) in inserts_keys.iter().enumerate() {
        let now = Instant::now();
        while let Some((_, (_, expires_at))) = cache.peek_lru() {
            if now < *expires_at {
                break;
            }
            cache.pop_lru();
        }
        cache.put(
            key.clone(),
            (Arc::from([address(index)]), now + Duration::from_secs(60)),
        );
    }
    black_box(cache.len());
    started.elapsed()
}

struct Snapshot {
    domains: Vec<String>,
    fetched_at: u64,
    generation: u64,
}

impl Snapshot {
    fn new() -> Self {
        Self {
            domains: fallback_domains(),
            fetched_at: 1_797_000_000,
            generation: 7,
        }
    }
}

fn fallback_domains() -> Vec<String> {
    (0..20)
        .map(|index| format!("kws{index}.edge-{index}.example"))
        .collect()
}

fn snapshot_read_rwlock(threads: usize, iterations: usize) -> Duration {
    let snapshot = RwLock::new(Arc::new(Snapshot::new()));
    let started = Instant::now();
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                let mut accumulator = 0_usize;
                for _ in 0..iterations {
                    let current = Arc::clone(&snapshot.read().unwrap());
                    accumulator ^= black_box(
                        current.generation as usize
                            + current.domains.len()
                            + current.fetched_at as usize,
                    );
                }
                black_box(accumulator);
            });
        }
    });
    started.elapsed()
}

fn snapshot_read_arcswap(threads: usize, iterations: usize) -> Duration {
    let snapshot = ArcSwap::from_pointee(Snapshot::new());
    let started = Instant::now();
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                let mut accumulator = 0_usize;
                for _ in 0..iterations {
                    let current = snapshot.load_full();
                    accumulator ^= black_box(
                        current.generation as usize
                            + current.domains.len()
                            + current.fetched_at as usize,
                    );
                }
                black_box(accumulator);
            });
        }
    });
    started.elapsed()
}

fn snapshot_guard_arcswap(threads: usize, iterations: usize) -> Duration {
    let snapshot = ArcSwap::from_pointee(Snapshot::new());
    let started = Instant::now();
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                let mut accumulator = 0_usize;
                for _ in 0..iterations {
                    let current = snapshot.load();
                    accumulator ^= black_box(
                        current.generation as usize
                            + current.domains.len()
                            + current.fetched_at as usize,
                    );
                }
                black_box(accumulator);
            });
        }
    });
    started.elapsed()
}

fn ns_per_op(elapsed: Duration, operations: usize) -> f64 {
    elapsed.as_nanos() as f64 / operations as f64
}

fn main() {
    let lookups = std::env::var("R2O_STAGE5_BENCH_ITERS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(20_000);
    let inserts = (lookups / 10).max(500);
    for count in [4, 16, 64, 256] {
        let (old_time, old_alloc, old_hits) = dns_cache_read_old(count, lookups);
        let (new_time, new_alloc, new_hits) = dns_cache_read_new(count, lookups);
        assert!(old_hits > 0 && new_hits > 0);
        println!(
            "cache_read count={count} lookups={lookups} old_ns={:.1} new_ns={:.1} old_allocs={} new_allocs={} old_bytes={} new_bytes={}",
            ns_per_op(old_time, lookups),
            ns_per_op(new_time, lookups),
            old_alloc.allocations,
            new_alloc.allocations,
            old_alloc.bytes,
            new_alloc.bytes,
        );
    }
    let old_write = dns_cache_write_old(inserts);
    let new_write = dns_cache_write_new(inserts);
    println!(
        "cache_write inserts={inserts} old_ns={:.1} new_ns={:.1}",
        ns_per_op(old_write, inserts),
        ns_per_op(new_write, inserts),
    );
    let snapshot_iterations = lookups * 5;
    for threads in [1, 2, 4] {
        let operations = threads * snapshot_iterations;
        let rwlock = snapshot_read_rwlock(threads, snapshot_iterations);
        let full = snapshot_read_arcswap(threads, snapshot_iterations);
        let guard = snapshot_guard_arcswap(threads, snapshot_iterations);
        println!(
            "snapshot_read threads={threads} per_thread={snapshot_iterations} rwlock_ns={:.1} arcswap_load_full_ns={:.1} arcswap_guard_ns={:.1}",
            ns_per_op(rwlock, operations),
            ns_per_op(full, operations),
            ns_per_op(guard, operations),
        );
    }
    let size = std::mem::size_of::<LruCache<String, (Arc<[IpAddr]>, Instant)>>();
    println!("cache_size lru_sparse_256={size}");
}
