//! Воспроизводимое сравнение `SlabMap` и `HashMap` для таблиц потоков datapath.
//!
//! Запуск: `cargo run --release -p r2o-core --example stage43_slab_bench`.
//! Ключ имеет размер 40 байт (как `TcpFlowKey`/`FlowKey`/`R2oUdpFlowKey`),
//! значения — размеры реальных `FlowState`/`TcpSession` на x86_64 Linux:
//! UDP 40, Voice 112, QUIC 160, TCP 392 байта.
//! Для каждого размера таблицы 1..4096 измеряются вставка, поиск, удаление
//! половины записей с повторным заполнением, пиковая и итоговая память.

use r2o_core::slab_map::SlabMap;
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashMap;
use std::hash::Hash;
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

struct CountingAllocator;

static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

fn record_alloc(size: usize) {
    ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
    let live = LIVE_BYTES.fetch_add(size, Ordering::Relaxed) + size;
    let mut peak = PEAK_BYTES.load(Ordering::Relaxed);
    while live > peak {
        match PEAK_BYTES.compare_exchange_weak(peak, live, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => peak = actual,
        }
    }
}

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            record_alloc(layout.size());
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        LIVE_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

struct Snapshot {
    allocations: usize,
    live_delta: isize,
}

fn reset_counters() {
    ALLOCATIONS.store(0, Ordering::Relaxed);
    PEAK_BYTES.store(LIVE_BYTES.load(Ordering::Relaxed), Ordering::Relaxed);
}

fn snapshot(baseline_live: usize) -> Snapshot {
    let live = LIVE_BYTES.load(Ordering::Relaxed);
    Snapshot {
        allocations: ALLOCATIONS.load(Ordering::Relaxed),
        live_delta: live as isize - baseline_live as isize,
    }
}

fn ns_per_op(elapsed: Duration, operations: usize) -> f64 {
    elapsed.as_nanos() as f64 / operations.max(1) as f64
}

fn make_key(index: u64) -> [u8; 40] {
    let mut key = [0x5a; 40];
    key[..8].copy_from_slice(&index.to_le_bytes());
    key[8..16].copy_from_slice(&(index.wrapping_mul(0x9e37_79b9_7f4a_7c15)).to_le_bytes());
    key
}

macro_rules! bench_value {
    ($label:literal, $vsize:literal) => {
        run_case::<[u8; 40], [u8; $vsize]>($label, make_key, |index| {
            let mut value = [0u8; $vsize];
            let bytes = index.to_le_bytes();
            for (slot, byte) in value.iter_mut().enumerate() {
                *byte = bytes[slot % 8].wrapping_add(slot as u8);
            }
            value
        });
    };
}

fn run_case<K, V>(label: &str, key_of: impl Fn(u64) -> K, value_of: impl Fn(u64) -> V)
where
    K: Copy + Eq + Hash,
    V: Copy,
{
    for &n in &[1usize, 8, 64, 256, 1024, 1536, 2048, 4096] {
        let keys: Vec<K> = (0..n as u64).map(&key_of).collect();
        let mut lookup_indices = Vec::with_capacity(n * 4);
        let mut state = 0x1234_5678_9abc_def0_u64 ^ n as u64;
        for step in 0..n * 4 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let index = if step % 3 == 2 {
                n as u64 + (state >> 33) % n.max(1) as u64
            } else {
                (state >> 33) % n.max(1) as u64
            };
            lookup_indices.push(key_of(index));
        }

        // SlabMap
        let base = LIVE_BYTES.load(Ordering::Relaxed);
        reset_counters();
        let start = Instant::now();
        let mut slab = SlabMap::new();
        for (index, key) in keys.iter().enumerate() {
            slab.insert(*key, value_of(index as u64));
        }
        let slab_insert_elapsed = start.elapsed();
        let slab_insert = snapshot(base);
        reset_counters();
        let start = Instant::now();
        for key in &lookup_indices {
            if let Some(value) = slab.get(key) {
                black_box(value);
            }
        }
        let slab_lookup = start.elapsed();

        let churn_base = LIVE_BYTES.load(Ordering::Relaxed);
        reset_counters();
        let start = Instant::now();
        for key in keys.iter().step_by(2) {
            slab.remove(key);
        }
        for index in 0..n / 2 {
            slab.insert(key_of(n as u64 + index as u64), value_of(index as u64));
        }
        let slab_churn = start.elapsed();
        let slab_peak = PEAK_BYTES
            .load(Ordering::Relaxed)
            .saturating_sub(base)
            .max(churn_base.saturating_sub(base));

        let base_clear = LIVE_BYTES.load(Ordering::Relaxed);
        reset_counters();
        let start = Instant::now();
        slab.clear();
        let slab_compact_ok = slab.try_compact(0);
        let slab_release = start.elapsed();
        let slab_after_release = LIVE_BYTES.load(Ordering::Relaxed) as isize - base_clear as isize;
        drop(slab);

        // HashMap (та же hashbrown-реализация, что и std)
        let base = LIVE_BYTES.load(Ordering::Relaxed);
        reset_counters();
        let start = Instant::now();
        let mut hash = HashMap::new();
        for (index, key) in keys.iter().enumerate() {
            hash.insert(*key, value_of(index as u64));
        }
        let hash_insert_elapsed = start.elapsed();
        let hash_insert = snapshot(base);
        reset_counters();
        let start = Instant::now();
        for key in &lookup_indices {
            if let Some(value) = hash.get(key) {
                black_box(value);
            }
        }
        let hash_lookup = start.elapsed();
        let churn_base = LIVE_BYTES.load(Ordering::Relaxed);
        reset_counters();
        let start = Instant::now();
        for key in keys.iter().step_by(2) {
            hash.remove(key);
        }
        for index in 0..n / 2 {
            hash.insert(key_of(n as u64 + index as u64), value_of(index as u64));
        }
        let hash_churn = start.elapsed();
        let hash_peak = PEAK_BYTES
            .load(Ordering::Relaxed)
            .saturating_sub(base)
            .max(churn_base.saturating_sub(base));
        let base_clear = LIVE_BYTES.load(Ordering::Relaxed);
        reset_counters();
        let start = Instant::now();
        hash.clear();
        hash.shrink_to_fit();
        let hash_release = start.elapsed();
        let hash_after_release = LIVE_BYTES.load(Ordering::Relaxed) as isize - base_clear as isize;
        drop(hash);

        println!(
            "{label} n={n:4} slab[ins={:6.1}ns live={:7}B peak={:7}B alloc={:3} lookup={:5.1}ns churn={:6.1}ns rel={:5.0}ns after={:6}B] hash[ins={:6.1}ns live={:7}B peak={:7}B alloc={:3} lookup={:5.1}ns churn={:6.1}ns rel={:5.0}ns after={:6}B] ok={}",
            ns_per_op(slab_insert_elapsed, n),
            slab_insert.live_delta,
            slab_peak,
            slab_insert.allocations,
            ns_per_op(slab_lookup, lookup_indices.len()),
            ns_per_op(slab_churn, n),
            slab_release.as_nanos() as f64,
            slab_after_release,
            ns_per_op(hash_insert_elapsed, n),
            hash_insert.live_delta,
            hash_peak,
            hash_insert.allocations,
            ns_per_op(hash_lookup, lookup_indices.len()),
            ns_per_op(hash_churn, n),
            hash_release.as_nanos() as f64,
            hash_after_release,
            slab_compact_ok,
        );
    }
}

fn main() {
    bench_value!("udp", 40);
    bench_value!("voice", 112);
    bench_value!("quic", 160);
    bench_value!("tcp", 392);
}
