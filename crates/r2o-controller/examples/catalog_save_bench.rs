use r2o_controller::catalog::{Catalog, DomainObservation, DomainState, GroupKey};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

struct CountingAllocator;

static MEASURING: AtomicBool = AtomicBool::new(false);
static ALLOCATED: AtomicUsize = AtomicUsize::new(0);
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() && MEASURING.load(Ordering::Relaxed) {
            ALLOCATED.fetch_add(layout.size(), Ordering::Relaxed);
            let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(live, Ordering::Relaxed);
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        if MEASURING.load(Ordering::Relaxed) {
            LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        }
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn main() {
    let mut observations = Vec::with_capacity(256);
    for index in 0..256_u32 {
        let mut key = GroupKey {
            transport: 6,
            family: 4,
            shape: 1,
            client_profile: 2,
            network_id: u64::from(index / 32),
            cluster_id: index / 32 + 1,
            ..GroupKey::default()
        };
        key.probe_path = "/".into();
        observations.push(DomainObservation {
            name: format!("h{index}.example.org").into(),
            plan_id: format!("p{}", index / 32).into(),
            key,
            evidence: 1,
            at: 1_700_000_000 + i64::from(index),
            source: 1,
            ..DomainObservation::default()
        });
    }
    let catalog = Catalog {
        domain_state: Some(DomainState {
            observations,
            ..DomainState::default()
        }),
        ..Catalog::default()
    };
    let iterations = std::env::var("R2O_BENCH_ITERS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(50);
    MEASURING.store(true, Ordering::Relaxed);
    let started = Instant::now();
    let mut bytes = 0_usize;
    for _ in 0..iterations {
        bytes += catalog.to_json_at(1_700_000_000).unwrap().len();
    }
    let elapsed = started.elapsed();
    MEASURING.store(false, Ordering::Relaxed);
    println!(
        "catalog_save_bench iters={iterations} bytes={bytes} elapsed_ms={} alloc_bytes={} peak_live_bytes={} vm_hwm_kb={}",
        elapsed.as_millis(),
        ALLOCATED.load(Ordering::Relaxed),
        PEAK.load(Ordering::Relaxed),
        vm_hwm_kb().map_or_else(|| "unknown".to_owned(), |value| value.to_string())
    );
}

fn vm_hwm_kb() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(value) = line.strip_prefix("VmHWM:") {
            return value.split_whitespace().next()?.parse().ok();
        }
    }
    None
}
