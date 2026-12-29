//! Синтетический локальный бенчмарк Discovery с актуальными константами.
//!
//! Запуск из корня репозитория:
//!   rustc --edition 2024 -O scripts/queue_limit_bench.rs -o target/queue_limit_bench
//!   target/queue_limit_bench
//!   target/queue_limit_bench --long
//!
//! Скрипт читает фактические константы из `main.rs`, `route_scope.rs` и
//! `fetch.rs`, затем сравнивает одинаковую детерминированную нагрузку для
//! прежней модели планировщика и текущей адаптивной:
//! - ранняя проба: очередь 8 и индивидуальный бюджет 900 мс, просрочки;
//! - семейный recovery: очередь 8, 2 воркера, 24 кандидата, бюджет 15 с,
//!   fast-бюджет 1 с, реальные приоритеты и aging от 10 с;
//! - отложенная запись IPC: 64 кадра / 256 КиБ и резерв очистки;
//! - остаток Fast Discovery: 128 целей, 256 КиБ, TTL 10 минут;
//! - пробуждения основного цикла: прежний polling 250/25 мс против событий и
//!   ближайшего дедлайна; простой и холодный старт;
//! - измеряемые CPU/RSS процесса, PSS (если доступен), число аллокаций.
//!
//! Это синтетическая модель и локальный микробенчмарк, а не полевой замер
//! на роутере; метрики процесса относятся к самому harness.

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::{HashMap, VecDeque};
use std::hint::black_box;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static ALLOC_CALLS: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);

struct CountingAllocator;

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

#[derive(Clone, Copy, Default)]
struct AllocSnapshot {
    calls: u64,
    bytes: u64,
}

fn alloc_snapshot() -> AllocSnapshot {
    AllocSnapshot {
        calls: ALLOC_CALLS.load(Ordering::Relaxed),
        bytes: ALLOC_BYTES.load(Ordering::Relaxed),
    }
}

#[derive(Clone, Copy, Default)]
struct MemorySnapshot {
    rss_kb: Option<u64>,
    peak_rss_kb: Option<u64>,
    pss_kb: Option<u64>,
}

mod process_metrics {
    use super::MemorySnapshot;

    #[cfg(windows)]
    mod imp {
        use super::MemorySnapshot;
        use core::ffi::c_void;

        #[repr(C)]
        struct FileTime {
            low: u32,
            high: u32,
        }

        #[repr(C)]
        struct ProcessMemoryCountersEx {
            cb: u32,
            page_fault_count: u32,
            peak_working_set_size: usize,
            working_set_size: usize,
            quota_peak_paged_pool_usage: usize,
            quota_paged_pool_usage: usize,
            quota_peak_non_paged_pool_usage: usize,
            quota_non_paged_pool_usage: usize,
            pagefile_usage: usize,
            peak_pagefile_usage: usize,
            private_usage: usize,
        }

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetCurrentProcess() -> *mut c_void;
            fn GetProcessTimes(
                process: *mut c_void,
                creation: *mut FileTime,
                exit: *mut FileTime,
                kernel: *mut FileTime,
                user: *mut FileTime,
            ) -> i32;
            fn K32GetProcessMemoryInfo(
                process: *mut c_void,
                counters: *mut ProcessMemoryCountersEx,
                cb: u32,
            ) -> i32;
        }

        fn file_time_ms(value: FileTime) -> u64 {
            (((value.high as u64) << 32) | value.low as u64) / 10_000
        }

        pub fn cpu_ms() -> Option<u64> {
            let mut creation = FileTime { low: 0, high: 0 };
            let mut exit = FileTime { low: 0, high: 0 };
            let mut kernel = FileTime { low: 0, high: 0 };
            let mut user = FileTime { low: 0, high: 0 };
            let ok = unsafe {
                GetProcessTimes(
                    GetCurrentProcess(),
                    &mut creation,
                    &mut exit,
                    &mut kernel,
                    &mut user,
                )
            };
            (ok != 0).then(|| file_time_ms(kernel) + file_time_ms(user))
        }

        pub fn memory() -> Option<MemorySnapshot> {
            let mut counters = ProcessMemoryCountersEx {
                cb: core::mem::size_of::<ProcessMemoryCountersEx>() as u32,
                page_fault_count: 0,
                peak_working_set_size: 0,
                working_set_size: 0,
                quota_peak_paged_pool_usage: 0,
                quota_paged_pool_usage: 0,
                quota_peak_non_paged_pool_usage: 0,
                quota_non_paged_pool_usage: 0,
                pagefile_usage: 0,
                peak_pagefile_usage: 0,
                private_usage: 0,
            };
            let ok = unsafe {
                K32GetProcessMemoryInfo(
                    GetCurrentProcess(),
                    &mut counters,
                    core::mem::size_of::<ProcessMemoryCountersEx>() as u32,
                )
            };
            if ok == 0 {
                return None;
            }
            Some(MemorySnapshot {
                rss_kb: Some((counters.working_set_size / 1024) as u64),
                peak_rss_kb: Some((counters.peak_working_set_size / 1024) as u64),
                pss_kb: None,
            })
        }
    }

    #[cfg(target_os = "linux")]
    mod imp {
        use super::MemorySnapshot;

        pub fn cpu_ms() -> Option<u64> {
            let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
            let tail = stat.rsplit_once(')')?.1;
            let fields: Vec<&str> = tail.split_whitespace().collect();
            let utime: u64 = fields.get(11)?.parse().ok()?;
            let stime: u64 = fields.get(12)?.parse().ok()?;
            // USER_HZ на целевых Linux-системах и в CI равен 100.
            Some((utime + stime) * 10)
        }

        pub fn memory() -> Option<MemorySnapshot> {
            let status = std::fs::read_to_string("/proc/self/status").ok()?;
            let field = |name: &str| {
                status
                    .lines()
                    .find_map(|line| line.strip_prefix(name))
                    .and_then(|value| value.split_whitespace().next())
                    .and_then(|value| value.parse::<u64>().ok())
                    .map(|kb| kb)
            };
            let pss = std::fs::read_to_string("/proc/self/smaps_rollup")
                .ok()
                .and_then(|text| {
                    text.lines()
                        .find_map(|line| line.strip_prefix("Pss:"))
                        .and_then(|value| value.split_whitespace().next())
                        .and_then(|value| value.parse::<u64>().ok())
                });
            Some(MemorySnapshot {
                rss_kb: field("VmRSS:"),
                peak_rss_kb: field("VmHWM:"),
                pss_kb: pss,
            })
        }
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    mod imp {
        use super::MemorySnapshot;

        pub fn cpu_ms() -> Option<u64> {
            None
        }

        pub fn memory() -> Option<MemorySnapshot> {
            None
        }
    }

    pub use imp::{cpu_ms, memory};
}

fn read_source(path: &str) -> String {
    let candidates = [
        path.to_owned(),
        format!("../{path}"),
        format!("../../{path}"),
    ];
    for candidate in candidates {
        if Path::new(&candidate).is_file() {
            return std::fs::read_to_string(&candidate).expect("read source");
        }
    }
    panic!("source not found: {path}");
}

fn const_rhs(source: &str, name: &str) -> String {
    for line in source.lines() {
        let trimmed = line.trim();
        let rest = trimmed
            .strip_prefix("pub const ")
            .or_else(|| trimmed.strip_prefix("const "));
        let Some(rest) = rest else { continue };
        let Some((lhs, rhs)) = rest.split_once(':') else {
            continue;
        };
        if lhs.trim() != name {
            continue;
        }
        let Some((_, value)) = rhs.split_once('=') else {
            continue;
        };
        return value.trim().trim_end_matches(';').trim().to_owned();
    }
    panic!("constant not found: {name}");
}

fn eval_int(expr: &str) -> Option<u64> {
    let expr = expr.trim().replace('_', "");
    fn parse(expr: &str) -> Option<u64> {
        let expr = expr.trim();
        if expr.is_empty() {
            return None;
        }
        if let Some(inner) = expr.strip_prefix('(').and_then(|value| value.strip_suffix(')')) {
            if inner.matches('(').count() == inner.matches(')').count() {
                return parse(inner);
            }
        }
        let mut depth = 0_i32;
        for (index, ch) in expr.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => depth -= 1,
                '+' if depth == 0 => {
                    return parse(&expr[..index])?.checked_add(parse(&expr[index + 1..])?);
                }
                '-' if depth == 0 => {
                    return parse(&expr[..index])?.checked_sub(parse(&expr[index + 1..])?);
                }
                _ => {}
            }
        }
        let mut depth = 0_i32;
        for (index, ch) in expr.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => depth -= 1,
                '*' if depth == 0 => {
                    return parse(&expr[..index])?.checked_mul(parse(&expr[index + 1..])?);
                }
                '/' if depth == 0 => {
                    return parse(&expr[..index])?.checked_div(parse(&expr[index + 1..])?);
                }
                _ => {}
            }
        }
        expr.parse::<u64>().ok()
    }
    parse(&expr)
}

fn const_usize(source: &str, name: &str) -> usize {
    let rhs = const_rhs(source, name);
    eval_int(&rhs).unwrap_or_else(|| panic!("not usize: {name} = {rhs}")) as usize
}

fn duration_ms(source: &str, name: &str) -> u64 {
    let rhs = const_rhs(source, name);
    let rhs = rhs
        .strip_prefix("std::time::Duration::")
        .or_else(|| rhs.strip_prefix("Duration::"))
        .unwrap_or_else(|| panic!("unsupported duration {name}: {rhs}"));
    if let Some(value) = rhs.strip_prefix("from_millis(").and_then(|value| value.strip_suffix(')')) {
        return eval_int(value).unwrap_or_else(|| panic!("bad millis: {name}"));
    }
    if let Some(value) = rhs.strip_prefix("from_secs(").and_then(|value| value.strip_suffix(')')) {
        return eval_int(value).unwrap_or_else(|| panic!("bad secs: {name}")) * 1000;
    }
    panic!("unsupported duration {name}: {rhs}");
}

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn pick(&mut self, max: usize) -> usize {
        (self.next() as usize) % max
    }
}

fn percentile(sorted: &[u64], p: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = (sorted.len() * p).div_ceil(100);
    sorted[rank.saturating_sub(1).min(sorted.len() - 1)]
}

fn service_ms(rng: &mut Rng) -> u64 {
    match rng.pick(100) {
        0..=69 => 120,
        70..=89 => 350,
        90..=97 => 700,
        _ => 900,
    }
}

#[derive(Default)]
struct EarlyResult {
    overflow: u64,
    accepted: u64,
    expired_dropped: u64,
    expired_runtime: u64,
    within_budget: u64,
    p50_wait_ms: u64,
    p95_wait_ms: u64,
    p95_total_ms: u64,
    peak_outstanding: usize,
}

fn run_early_trial(
    arrivals: &[(u64, u64)],
    queue_cap: usize,
    budget_ms: u64,
    prune_expired: bool,
) -> EarlyResult {
    let mut queue: VecDeque<(u64, u64, u64)> = VecDeque::new();
    let mut busy_until = 0_u64;
    let mut busy = false;
    let mut waits = Vec::new();
    let mut totals = Vec::new();
    let mut overflow = 0_u64;
    let mut expired_dropped = 0_u64;
    let mut expired_runtime = 0_u64;
    let mut within_budget = 0_u64;
    let mut peak = 0_usize;

    fn try_start(
        queue: &mut VecDeque<(u64, u64, u64)>,
        busy: &mut bool,
        busy_until: &mut u64,
        now: u64,
        budget_ms: u64,
        waits: &mut Vec<u64>,
        totals: &mut Vec<u64>,
        expired_runtime: &mut u64,
        within_budget: &mut u64,
    ) {
        loop {
            if *busy && *busy_until > now {
                break;
            }
            *busy = false;
            let Some((deadline, service, arrival)) = queue.pop_front() else {
                break;
            };
            let start = now.max(*busy_until);
            let wait = start.saturating_sub(arrival);
            if deadline <= start {
                *expired_runtime += 1;
                *busy_until = start;
                continue;
            }
            let total = wait.saturating_add(service);
            waits.push(wait);
            totals.push(total);
            if total > budget_ms {
                *expired_runtime += 1;
                let runtime = budget_ms.saturating_sub(wait).max(1);
                *busy_until = start.saturating_add(runtime);
                *busy = runtime > 0 && *busy_until > now;
            } else {
                *within_budget += 1;
                *busy_until = start.saturating_add(service);
                *busy = *busy_until > now;
            }
        }
    }

    for &(at, service) in arrivals {
        if prune_expired {
            let before = queue.len();
            queue.retain(|(deadline, _, _)| *deadline > at);
            expired_dropped += (before - queue.len()) as u64;
        }
        try_start(
            &mut queue,
            &mut busy,
            &mut busy_until,
            at,
            budget_ms,
            &mut waits,
            &mut totals,
            &mut expired_runtime,
            &mut within_budget,
        );
        if queue.len() >= queue_cap {
            overflow += 1;
            continue;
        }
        queue.push_back((at + budget_ms, service, at));
        peak = peak.max(queue.len());
        try_start(
            &mut queue,
            &mut busy,
            &mut busy_until,
            at,
            budget_ms,
            &mut waits,
            &mut totals,
            &mut expired_runtime,
            &mut within_budget,
        );
    }
    let mut now = busy_until.max(arrivals.last().map_or(0, |(at, _)| *at));
    while !queue.is_empty() || busy {
        if busy {
            now = now.max(busy_until);
            busy = false;
        }
        if prune_expired {
            let before = queue.len();
            queue.retain(|(deadline, _, _)| *deadline > now);
            expired_dropped += (before - queue.len()) as u64;
        }
        try_start(
            &mut queue,
            &mut busy,
            &mut busy_until,
            now,
            budget_ms,
            &mut waits,
            &mut totals,
            &mut expired_runtime,
            &mut within_budget,
        );
        if queue.is_empty() && !busy {
            break;
        }
        if !busy && queue.is_empty() {
            break;
        }
    }
    waits.sort_unstable();
    totals.sort_unstable();
    EarlyResult {
        overflow,
        accepted: waits.len() as u64,
        expired_dropped,
        expired_runtime,
        within_budget,
        p50_wait_ms: percentile(&waits, 50),
        p95_wait_ms: percentile(&waits, 95),
        p95_total_ms: percentile(&totals, 95),
        peak_outstanding: peak,
    }
}

fn combine_early(results: Vec<EarlyResult>) -> EarlyResult {
    let mut overflow = 0_u64;
    let mut accepted = 0_u64;
    let mut expired_dropped = 0_u64;
    let mut expired_runtime = 0_u64;
    let mut within_budget = 0_u64;
    let mut peak = 0_usize;
    let mut p50s = Vec::new();
    let mut p95s = Vec::new();
    let mut p95totals = Vec::new();
    for result in results {
        overflow += result.overflow;
        accepted += result.accepted;
        expired_dropped += result.expired_dropped;
        expired_runtime += result.expired_runtime;
        within_budget += result.within_budget;
        peak = peak.max(result.peak_outstanding);
        p50s.push(result.p50_wait_ms);
        p95s.push(result.p95_wait_ms);
        p95totals.push(result.p95_total_ms);
    }
    p50s.sort_unstable();
    p95s.sort_unstable();
    p95totals.sort_unstable();
    EarlyResult {
        overflow,
        accepted,
        expired_dropped,
        expired_runtime,
        within_budget,
        p50_wait_ms: percentile(&p50s, 50),
        p95_wait_ms: percentile(&p95s, 95),
        p95_total_ms: percentile(&p95totals, 95),
        peak_outstanding: peak,
    }
}

fn simulate_early_burst(
    queue_cap: usize,
    burst: usize,
    trials: usize,
    budget_ms: u64,
    prune_expired: bool,
) -> EarlyResult {
    let mut rng = Rng::new(0x9e37_79b9_7f4a_7c15);
    let mut results = Vec::with_capacity(trials);
    for trial in 0..trials {
        let arrival = (trial as u64) * 10_000;
        let arrivals: Vec<(u64, u64)> = (0..burst)
            .map(|offset| (arrival + (offset as u64) * 20, service_ms(&mut rng)))
            .collect();
        results.push(run_early_trial(&arrivals, queue_cap, budget_ms, prune_expired));
    }
    combine_early(results)
}

fn simulate_early_steady(
    queue_cap: usize,
    interval_ms: u64,
    count: usize,
    budget_ms: u64,
    prune_expired: bool,
) -> EarlyResult {
    let mut rng = Rng::new(0xd1b5_4a32_d192_ed03);
    let arrivals: Vec<(u64, u64)> = (0..count)
        .map(|index| {
            (
                index as u64 * interval_ms,
                service_ms(&mut rng),
            )
        })
        .collect();
    run_early_trial(&arrivals, queue_cap, budget_ms, prune_expired)
}

struct PendingResult {
    evicted: u64,
    peak: usize,
    accepted: u64,
}

fn simulate_pending_confirmations(
    limit: usize,
    rate_per_second: usize,
    horizon_s: u64,
    ttl_ms: u64,
) -> PendingResult {
    let interval = 1000 / rate_per_second as u64;
    let mut pending: VecDeque<u64> = VecDeque::new();
    let mut evicted = 0_u64;
    let mut accepted = 0_u64;
    let mut peak = 0_usize;
    let mut now = 0_u64;
    let horizon = horizon_s * 1000;
    while now < horizon {
        while pending.front().is_some_and(|deadline| *deadline <= now) {
            pending.pop_front();
        }
        if pending.len() >= limit {
            pending.pop_front();
            evicted += 1;
        }
        pending.push_back(now + ttl_ms);
        accepted += 1;
        peak = peak.max(pending.len());
        now += interval;
    }
    PendingResult {
        evicted,
        peak,
        accepted,
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Priority {
    Background = 0,
    FullDiscovery = 1,
    Fast = 2,
    ActiveClient = 3,
}

impl Priority {
    fn as_u8(self) -> u8 {
        self as u8
    }
}

fn priority_estimate_ms(priority: Priority, ema: &[Option<u64>; 4], fast_budget_ms: u64) -> u64 {
    ema[priority as usize].unwrap_or(match priority {
        Priority::Fast => (fast_budget_ms / 4).max(1),
        _ => 5_000,
    })
}

fn observe_estimate(ema: &mut [Option<u64>; 4], priority: Priority, sample: u64) {
    let sample = sample.clamp(1, 15_000);
    let slot = &mut ema[priority as usize];
    *slot = Some(match *slot {
        Some(previous) => (previous.saturating_mul(3).saturating_add(sample)) / 4,
        None => sample,
    });
}

#[derive(Clone, Copy)]
struct FamilyTask {
    priority: Priority,
    queue_ms: u64,
    queued_at: u64,
    deadline: u64,
    service_ms: u64,
}

fn pick_family_index(
    pending: &VecDeque<FamilyTask>,
    now: u64,
    background_busy: bool,
    resource_paused: bool,
    aging_span_ms: u64,
) -> Option<usize> {
    let paused = |task: &FamilyTask| {
        resource_paused
            && (task.priority == Priority::Background
                || (task.priority == Priority::FullDiscovery && task.queue_ms == 1))
    };
    if let Some((index, _)) = pending
        .iter()
        .enumerate()
        .filter(|(_, task)| task.deadline <= now && !paused(task))
        .min_by_key(|(index, task)| (task.deadline, *index))
    {
        return Some(index);
    }
    let mut best: Option<(u8, u8, u64, usize)> = None;
    for (index, task) in pending.iter().enumerate() {
        if paused(task) {
            continue;
        }
        if background_busy && task.priority == Priority::Background {
            continue;
        }
        let age = now.saturating_sub(task.queued_at);
        let aging = ((age.saturating_mul(4)) / aging_span_ms.max(1)).min(4) as u8;
        let base = task.priority.as_u8();
        let effective = base.saturating_add(aging);
        if best.is_none_or(|(be, bb, bd, _)| {
            (effective, base, u64::MAX - task.deadline) > (be, bb, u64::MAX - bd)
        }) {
            best = Some((effective, base, task.deadline, index));
        }
    }
    best.map(|(_, _, _, index)| index)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SchedulerMode {
    Before,
    After,
}

struct FamilyResult {
    admitted: u64,
    duplicates_dropped: u64,
    rejected_budget: u64,
    rejected_load: u64,
    expired_queued: u64,
    expired_run: u64,
    deferred_full: u64,
    active_overflow: u64,
    background_overflow: u64,
    full_completed: u64,
    background_completed: u64,
    active_p50_ms: u64,
    active_p95_ms: u64,
    background_p50_ms: u64,
    background_p95_ms: u64,
    full_p50_ms: u64,
    full_p95_ms: u64,
    fast_p95_ms: u64,
    peak_pending: usize,
    wakeups: u64,
}

#[derive(Clone, Copy)]
struct Running {
    finish: u64,
    priority: Priority,
}

#[derive(Clone, Copy)]
struct Arrival {
    at: u64,
    priority: Priority,
    service_ms: u64,
    duplicate: bool,
}

#[allow(clippy::too_many_arguments)]
fn simulate_family(
    mode: SchedulerMode,
    queue_cap: usize,
    workers: usize,
    horizon_ms: u64,
    family_budget_ms: u64,
    fast_budget_ms: u64,
    age_span_ms: u64,
    pressure_windows: bool,
) -> FamilyResult {
    let mut rng = Rng::new(0x243f_6a88_85a3_08d3);
    let mut arrivals: Vec<Arrival> = Vec::new();
    let mut active_index = 0_u32;
    let mut t = 0_u64;
    while t < horizon_ms {
        for offset in 0..5_usize {
            let at = t + offset as u64;
            arrivals.push(Arrival {
                at,
                priority: Priority::ActiveClient,
                service_ms: service_ms(&mut rng).min(family_budget_ms),
                duplicate: active_index % 7 == 6,
            });
            active_index = active_index.wrapping_add(1);
        }
        if t % 3_000 == 0 {
            arrivals.push(Arrival {
                at: t,
                priority: Priority::Background,
                service_ms: service_ms(&mut rng).min(family_budget_ms),
                duplicate: false,
            });
        }
        if t % 6_000 == 0 {
            arrivals.push(Arrival {
                at: t,
                priority: Priority::FullDiscovery,
                service_ms: service_ms(&mut rng).min(family_budget_ms),
                duplicate: false,
            });
        }
        if t % 4_000 == 0 {
            arrivals.push(Arrival {
                at: t,
                priority: Priority::Fast,
                service_ms: 400,
                duplicate: false,
            });
        }
        t += 1_500;
    }
    arrivals.sort_by_key(|arrival| arrival.at);

    let mut pending: VecDeque<FamilyTask> = VecDeque::new();
    let mut running: Vec<Option<Running>> = vec![None; workers];
    let mut active_waits = Vec::new();
    let mut background_waits = Vec::new();
    let mut full_waits = Vec::new();
    let mut fast_waits = Vec::new();
    let mut active_overflow = 0_u64;
    let mut background_overflow = 0_u64;
    let mut duplicates_dropped = 0_u64;
    let mut rejected_budget = 0_u64;
    let mut rejected_load = 0_u64;
    let mut admitted = 0_u64;
    let mut expired_queued = 0_u64;
    let mut expired_run = 0_u64;
    let mut deferred_full = 0_u64;
    let mut full_completed = 0_u64;
    let mut background_completed = 0_u64;
    let mut peak_pending = 0_usize;
    let mut ema: [Option<u64>; 4] = [None; 4];
    let mut event_index = 0_usize;
    let mut now = 0_u64;
    let mut wakeups = if mode == SchedulerMode::Before {
        (horizon_ms / 250).max(1) + 1
    } else {
        (horizon_ms / 1_000).max(1) + 1
    };
    let mut pressure_tick = 0_u64;

    while now < horizon_ms {
        let pressure = pressure_windows && (now / 60_000) * 60_000 + 10_000 <= now
            && now < (now / 60_000) * 60_000 + 15_000;
        // Apply main-loop resource pressure tick (250 мс) like the controller.
        if mode == SchedulerMode::After
            && pressure
            && now % 250 == 0
            && now != pressure_tick
            && pending.iter().any(|task| {
                task.priority == Priority::Background || task.priority == Priority::FullDiscovery
            })
        {
            pressure_tick = now;
            wakeups += 1;
            for task in pending.iter_mut() {
                if task.priority == Priority::Background
                    || task.priority == Priority::FullDiscovery
                {
                    if task.priority == Priority::FullDiscovery {
                        deferred_full += 1;
                    }
                    let paused = 250;
                    task.deadline = task.deadline.saturating_add(paused);
                    task.queued_at = task.queued_at.saturating_add(paused);
                }
            }
        }
        while event_index < arrivals.len() && arrivals[event_index].at <= now {
            let arrival = arrivals[event_index];
            event_index += 1;
            let deadline = arrival.at
                + match arrival.priority {
                    Priority::Fast => fast_budget_ms,
                    _ => family_budget_ms,
                };
            let mut service_ms = arrival.service_ms;
            if mode == SchedulerMode::After {
                let estimate =
                    priority_estimate_ms(arrival.priority, &ema, fast_budget_ms);
                let remaining = deadline.saturating_sub(arrival.at);
                if remaining == 0 || (remaining <= estimate && arrival.priority != Priority::FullDiscovery) {
                    rejected_budget += 1;
                    continue;
                }
                let running_count = running.iter().flatten().count();
                let busy = pending.len().saturating_add(running_count);
                let batches = busy.div_ceil(workers.max(1)) as u64;
                let required = estimate.saturating_add(estimate.saturating_mul(batches));
                if arrival.priority != Priority::FullDiscovery
                    && arrival.priority != Priority::ActiveClient
                    && remaining <= required
                {
                    rejected_load += 1;
                    continue;
                }
                if arrival.duplicate
                    && (pending.iter().any(|task| task.priority == arrival.priority)
                        || running
                            .iter()
                            .flatten()
                            .any(|task| task.priority == arrival.priority))
                {
                    duplicates_dropped += 1;
                    continue;
                }
            }
            if pending.len() >= queue_cap {
                if arrival.priority == Priority::Background {
                    background_overflow += 1;
                    continue;
                }
                let Some(index) = pending
                    .iter()
                    .enumerate()
                    .filter(|(_, task)| task.priority == Priority::Background)
                    .min_by_key(|(index, task)| (task.queued_at, *index))
                    .map(|(index, _)| index)
                else {
                    if arrival.priority == Priority::ActiveClient {
                        active_overflow += 1;
                    } else {
                        background_overflow += 1;
                    }
                    continue;
                };
                pending.remove(index);
                background_overflow += 1;
            }
            if pending.len() + running.iter().flatten().count() >= queue_cap + workers {
                if arrival.priority == Priority::Background {
                    background_overflow += 1;
                } else {
                    active_overflow += 1;
                }
                continue;
            }
            if pressure && mode == SchedulerMode::After {
                // Задача пришла в окно перегрузки: бюджет сохраняется.
                service_ms = service_ms.min(deadline.saturating_sub(arrival.at));
            }
            pending.push_back(FamilyTask {
                priority: arrival.priority,
                queue_ms: u64::from(mode == SchedulerMode::After),
                queued_at: arrival.at,
                deadline,
                service_ms,
            });
            admitted += 1;
            peak_pending = peak_pending.max(pending.len());
        }
        for slot in &mut running {
            if let Some(task) = slot
                && task.finish <= now
            {
                let completed_priority = task.priority;
                *slot = None;
                if completed_priority == Priority::FullDiscovery {
                    full_completed += 1;
                } else if completed_priority == Priority::Background {
                    background_completed += 1;
                }
                if mode == SchedulerMode::After {
                    // Пробуждение по завершению worker-задачи.
                    wakeups += 1;
                }
            }
        }
        loop {
            let background_busy = running
                .iter()
                .flatten()
                .any(|task| task.priority == Priority::Background);
            let Some(index) = pick_family_index(
                &pending,
                now,
                background_busy,
                pressure && mode == SchedulerMode::After,
                age_span_ms,
            ) else {
                break;
            };
            let Some(slot) = running.iter().position(Option::is_none) else {
                break;
            };
            let mut task = pending.remove(index).expect("picked task");
            if task.deadline <= now {
                if mode == SchedulerMode::Before {
                    expired_run += 1;
                } else {
                    expired_queued += 1;
                }
                continue;
            }
            if mode == SchedulerMode::After && task.priority == Priority::FullDiscovery {
                let estimate = priority_estimate_ms(Priority::FullDiscovery, &ema, fast_budget_ms);
                let remaining = task.deadline.saturating_sub(now);
                if remaining <= estimate {
                    let waited = now.saturating_sub(task.queued_at);
                    task.deadline = task.deadline.saturating_add(waited);
                    task.queued_at = now;
                    deferred_full += 1;
                    wakeups += 1;
                    if task.deadline <= now {
                        expired_queued += 1;
                        continue;
                    }
                }
            }
            if mode == SchedulerMode::After && pressure && task.priority == Priority::FullDiscovery {
                // Отложенное возобновление: вернуть задачу в очередь.
                task.deadline = task.deadline.saturating_add(250);
                task.queued_at = now;
                pending.push_front(task);
                deferred_full += 1;
                break;
            }
            let wait = now.saturating_sub(task.queued_at);
            match task.priority {
                Priority::Background => background_waits.push(wait),
                Priority::FullDiscovery => full_waits.push(wait),
                Priority::Fast => fast_waits.push(wait),
                Priority::ActiveClient => active_waits.push(wait),
            }
            if mode == SchedulerMode::After {
                let estimate = priority_estimate_ms(task.priority, &ema, fast_budget_ms);
                let sample = task.service_ms.min(estimate.saturating_mul(4).max(1));
                observe_estimate(&mut ema, task.priority, sample);
            }
            let runtime = if mode == SchedulerMode::After {
                task.service_ms
            } else if task.priority == Priority::Fast {
                task.service_ms.min(fast_budget_ms)
            } else {
                task.service_ms
            };
            running[slot] = Some(Running {
                finish: now + runtime,
                priority: task.priority,
            });
        }
        let next_event = arrivals.get(event_index).map_or(u64::MAX, |arrival| arrival.at);
        let next_finish = running
            .iter()
            .flatten()
            .map(|task| task.finish)
            .min()
            .unwrap_or(u64::MAX);
        let next_pressure_tick = if mode == SchedulerMode::After
            && pressure_windows
            && pending.iter().any(|task| {
                task.priority == Priority::Background || task.priority == Priority::FullDiscovery
            }) {
            (now / 250 + 1) * 250
        } else {
            u64::MAX
        };
        let next = next_event.min(next_finish).min(next_pressure_tick);
        if next == u64::MAX || next >= horizon_ms {
            break;
        }
        now = next.max(now);
    }
    active_waits.sort_unstable();
    background_waits.sort_unstable();
    full_waits.sort_unstable();
    fast_waits.sort_unstable();
    FamilyResult {
        admitted,
        duplicates_dropped,
        rejected_budget,
        rejected_load,
        expired_queued,
        expired_run,
        deferred_full,
        active_overflow,
        background_overflow,
        full_completed,
        background_completed,
        active_p50_ms: percentile(&active_waits, 50),
        active_p95_ms: percentile(&active_waits, 95),
        background_p50_ms: percentile(&background_waits, 50),
        background_p95_ms: percentile(&background_waits, 95),
        full_p50_ms: percentile(&full_waits, 50),
        full_p95_ms: percentile(&full_waits, 95),
        fast_p95_ms: percentile(&fast_waits, 95),
        peak_pending,
        wakeups,
    }
}

struct RouteCacheResult {
    hits: u64,
    misses: u64,
    lookups: u64,
    final_entries: usize,
}

fn simulate_route_cache(cap: usize, keys: usize, ttl_ms: u64, lookups: usize) -> RouteCacheResult {
    let mut rng = Rng::new(0xa076_1d64_78bd_642f);
    let mut cache: HashMap<usize, u64> = HashMap::new();
    let mut hits = 0_u64;
    let mut misses = 0_u64;
    for step in 0..lookups {
        let now = step as u64 * 10;
        let key = rng.pick(keys);
        if cache.len() >= cap && !cache.contains_key(&key) {
            cache.retain(|_, fetched| now.saturating_sub(*fetched) < ttl_ms);
            if cache.len() >= cap
                && let Some(oldest) = cache
                    .iter()
                    .min_by_key(|(_, fetched)| **fetched)
                    .map(|(key, _)| *key)
            {
                cache.remove(&oldest);
            }
        }
        if cache
            .get(&key)
            .is_some_and(|fetched| now.saturating_sub(*fetched) < ttl_ms)
        {
            hits += 1;
        } else {
            misses += 1;
            cache.insert(key, now);
        }
    }
    RouteCacheResult {
        hits,
        misses,
        lookups: lookups as u64,
        final_entries: cache.len(),
    }
}

fn simulate_candidate_merge(cap: usize, batches: usize, batch_size: usize) -> (usize, usize) {
    let total = batches * batch_size;
    (total.min(cap), total.saturating_sub(cap))
}

fn simulate_starvation_bound(aging_span_ms: u64) -> u64 {
    let active = FamilyTask {
        priority: Priority::ActiveClient,
        queue_ms: 1,
        queued_at: 20_000,
        deadline: 60_000,
        service_ms: 1,
    };
    let background = FamilyTask {
        priority: Priority::Background,
        queue_ms: 1,
        queued_at: 0,
        deadline: 60_000,
        service_ms: 1,
    };
    for now in (0..=20_000).step_by(250) {
        let pending = VecDeque::from([background, active]);
        if pick_family_index(&pending, now, false, false, aging_span_ms) == Some(0) {
            return now;
        }
    }
    20_000
}

struct FastDeferredResult {
    entries: usize,
    bytes: usize,
    evicted_entries: u64,
    evicted_bytes: u64,
    stale_after_invalidation: usize,
}

fn simulate_fast_deferred(
    max_entries: usize,
    max_bytes: usize,
    ttl_ms: u64,
    targets: usize,
    candidates_per_target: usize,
    plan_bytes: usize,
    invalidation: bool,
    bounded: bool,
) -> FastDeferredResult {
    struct Entry {
        stored_at: u64,
        bytes: usize,
    }
    let mut entries: VecDeque<Entry> = VecDeque::new();
    let mut bytes_total = 0_usize;
    let mut evicted_entries = 0_u64;
    let mut evicted_bytes = 0_u64;
    let candidate_bytes = 128 + plan_bytes;
    let entry_bytes = candidates_per_target * candidate_bytes;
    let mut now = 0_u64;
    for _ in 0..targets {
        if bounded {
            let ttl = ttl_ms;
            entries.retain(|entry| {
                if now.saturating_sub(entry.stored_at) >= ttl {
                    bytes_total = bytes_total.saturating_sub(entry.bytes);
                    false
                } else {
                    true
                }
            });
        }
        while entries.len() >= max_entries
            || (bounded && bytes_total.saturating_add(entry_bytes) > max_bytes)
        {
            let Some(oldest) = entries.pop_front() else {
                break;
            };
            bytes_total = bytes_total.saturating_sub(oldest.bytes);
            evicted_entries += 1;
            evicted_bytes += oldest.bytes as u64;
        }
        entries.push_back(Entry {
            stored_at: now,
            bytes: entry_bytes,
        });
        bytes_total = bytes_total.saturating_add(entry_bytes);
        now += 5;
    }
    let stale = if invalidation { 0 } else { entries.len() };
    FastDeferredResult {
        entries: entries.len(),
        bytes: bytes_total,
        evicted_entries,
        evicted_bytes,
        stale_after_invalidation: stale,
    }
}

struct IpcResult {
    installs_queued: usize,
    installs_evicted: u64,
    stale_installs_dropped: u64,
    cleanup_lost: u64,
    cleanup_queued: usize,
    queue_frames: usize,
    queue_bytes: usize,
}

#[allow(clippy::too_many_arguments)]
fn simulate_ipc_deferred(
    frames_cap: usize,
    bytes_cap: usize,
    cleanup_reserve_frames: usize,
    cleanup_reserve_bytes: usize,
    installs: usize,
    install_bytes: usize,
    cleanups: usize,
    cleanup_bytes: usize,
    stale_percent: usize,
    reserved_cleanup: bool,
) -> IpcResult {
    #[derive(Clone, Copy)]
    struct Entry {
        bytes: usize,
        cleanup: bool,
        expires_at: Option<u64>,
    }
    let mut queue: VecDeque<Entry> = VecDeque::new();
    let used_bytes = |queue: &VecDeque<Entry>| queue.iter().map(|entry| entry.bytes).sum::<usize>();
    let mut now = 0_u64;
    let mut installs_queued = 0_usize;
    let mut installs_evicted = 0_u64;
    let mut stale_installs_dropped = 0_u64;
    let mut cleanup_lost = 0_u64;
    let mut cleanup_queued = 0_usize;
    let install_limit_frames = if reserved_cleanup {
        frames_cap.saturating_sub(cleanup_reserve_frames)
    } else {
        frames_cap
    };
    let install_limit_bytes = if reserved_cleanup {
        bytes_cap.saturating_sub(cleanup_reserve_bytes)
    } else {
        bytes_cap
    };
    for index in 0..installs {
        now += 1;
        let stale = index * 100 / installs.max(1) < stale_percent;
        let expires = Some(now + if stale { 1 } else { 10_000 });
        if reserved_cleanup {
            queue.retain(|entry| {
                if entry.expires_at.is_some_and(|deadline| deadline <= now) {
                    stale_installs_dropped += 1;
                    false
                } else {
                    true
                }
            });
        }
        if queue.len() < install_limit_frames
            && used_bytes(&queue).saturating_add(install_bytes) <= install_limit_bytes
        {
            queue.push_back(Entry {
                bytes: install_bytes,
                cleanup: false,
                expires_at: expires,
            });
            installs_queued += 1;
        } else if reserved_cleanup && !queue.is_empty() {
            // Вытесняем ещё не начатую установку, чтобы не отбрасывать поток.
            if let Some(index) = queue.iter().position(|entry| !entry.cleanup) {
                queue.remove(index);
                installs_evicted += 1;
                queue.push_back(Entry {
                    bytes: install_bytes,
                    cleanup: false,
                    expires_at: expires,
                });
                installs_queued += 1;
            }
        }
    }
    for _ in 0..cleanups {
        now += 1;
        if reserved_cleanup {
            queue.retain(|entry| {
                if entry.expires_at.is_some_and(|deadline| deadline <= now) {
                    stale_installs_dropped += 1;
                    false
                } else {
                    true
                }
            });
            if used_bytes(&queue).saturating_add(cleanup_bytes) <= bytes_cap {
                if queue.len() < frames_cap {
                    queue.push_back(Entry {
                        bytes: cleanup_bytes,
                        cleanup: true,
                        expires_at: None,
                    });
                    cleanup_queued += 1;
                } else if let Some(last) = queue.back_mut().filter(|entry| entry.cleanup) {
                    last.bytes += cleanup_bytes;
                    cleanup_queued += 1;
                } else if let Some(index) =
                    queue.iter().position(|entry| !entry.cleanup && entry.expires_at.is_some())
                {
                    queue.remove(index);
                    installs_evicted += 1;
                    queue.push_back(Entry {
                        bytes: cleanup_bytes,
                        cleanup: true,
                        expires_at: None,
                    });
                    cleanup_queued += 1;
                } else {
                    cleanup_lost += 1;
                }
            } else {
                cleanup_lost += 1;
            }
        } else if queue.len() < frames_cap
            && used_bytes(&queue).saturating_add(cleanup_bytes) <= bytes_cap
        {
            queue.push_back(Entry {
                bytes: cleanup_bytes,
                cleanup: true,
                expires_at: None,
            });
            cleanup_queued += 1;
        } else {
            cleanup_lost += 1;
        }
    }
    IpcResult {
        installs_queued,
        installs_evicted,
        stale_installs_dropped,
        cleanup_lost,
        cleanup_queued,
        queue_frames: queue.len(),
        queue_bytes: used_bytes(&queue),
    }
}

fn simulate_resume(cap: usize, targets: usize) -> usize {
    let mut entries: VecDeque<usize> = VecDeque::new();
    for target in 0..targets {
        if entries.len() >= cap {
            entries.pop_front();
        }
        entries.push_back(target);
    }
    targets - entries.len()
}

fn channel_microbench(items: usize, capacity: usize) -> (f64, f64) {
    let (tx, rx) = std::sync::mpsc::sync_channel::<u64>(capacity);
    let start = Instant::now();
    for index in 0..items as u64 {
        tx.try_send(index).expect("capacity reserved");
        if index as usize % capacity == capacity - 1 {
            for _ in 0..capacity {
                black_box(rx.try_recv().expect("queued item"));
            }
        }
    }
    let elapsed = start.elapsed();
    let per_op = elapsed.as_secs_f64() * 1e9 / ((items * 2) as f64);
    (per_op, elapsed.as_secs_f64())
}

fn resource_phase(name: &str, run: impl FnOnce()) {
    let cpu_before = process_metrics::cpu_ms();
    let alloc_before = alloc_snapshot();
    let started = Instant::now();
    run();
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let cpu_after = process_metrics::cpu_ms();
    let alloc_after = alloc_snapshot();
    let memory = process_metrics::memory().unwrap_or_default();
    let cpu_ms = cpu_before
        .zip(cpu_after)
        .map_or("na".to_owned(), |(before, after)| after.saturating_sub(before).to_string());
    let rss = memory.rss_kb.map_or("na".to_owned(), |value| value.to_string());
    let peak = memory.peak_rss_kb.map_or("na".to_owned(), |value| value.to_string());
    let pss = memory.pss_kb.map_or("na".to_owned(), |value| value.to_string());
    println!(
        "RESOURCE phase={name} elapsed_ms={elapsed_ms} cpu_ms={cpu_ms} rss_kb={rss} peak_rss_kb={peak} pss_kb={pss} alloc_calls={} alloc_bytes={}",
        alloc_after.calls.saturating_sub(alloc_before.calls),
        alloc_after.bytes.saturating_sub(alloc_before.bytes)
    );
}

fn main() {
    let main_source = read_source("crates/r2o-controller/src/main.rs");
    let route_source = read_source("crates/r2o-controller/src/route_scope.rs");
    let fetch_source = read_source("crates/r2o-controller/src/fetch.rs");
    let discovery_source = read_source("crates/r2o-controller/src/discovery.rs");

    let early_queue = const_usize(&main_source, "R2O_EARLY_TCP_PROBE_QUEUE");
    let early_pending = const_usize(&main_source, "R2O_EARLY_TCP_PENDING_LIMIT");
    let early_fetch_ms = duration_ms(&main_source, "R2O_EARLY_TCP_FETCH_BUDGET");
    let confirm_ttl_ms = duration_ms(&main_source, "R2O_EARLY_TCP_CONFIRM_TTL");
    let family_queue = const_usize(&main_source, "R2O_FAMILY_RECOVERY_QUEUE");
    let family_workers = const_usize(&main_source, "R2O_FAMILY_RECOVERY_WORKERS");
    let family_candidates = const_usize(&main_source, "R2O_FAMILY_RECOVERY_CANDIDATES_CAP");
    let family_budget_ms = duration_ms(&main_source, "R2O_FAMILY_RECOVERY_BUDGET");
    let fast_budget_ms = duration_ms(&main_source, "R2O_FAST_FAMILY_BUDGET");
    let fast_deferred_cap = const_usize(&main_source, "R2O_FAST_FAMILY_CAP");
    let fast_deferred_bytes = const_usize(&main_source, "R2O_FAST_DEFERRED_MAX_BYTES");
    let fast_deferred_ttl_ms = duration_ms(&main_source, "R2O_FAST_FAMILY_TTL");
    let control_frames = const_usize(&main_source, "R2O_CONTROL_DEFERRED_FRAMES");
    let control_bytes = const_usize(&main_source, "R2O_CONTROL_DEFERRED_BYTES");
    let cleanup_frames = const_usize(&main_source, "R2O_CONTROL_DEFERRED_CLEANUP_FRAMES");
    let cleanup_bytes = const_usize(&main_source, "R2O_CONTROL_DEFERRED_CLEANUP_BYTES");
    let verify_step_ms = duration_ms(&fetch_source, "R2O_VERIFY_STEP_TIMEOUT");
    let aging_span_ms = family_budget_ms.saturating_sub(verify_step_ms);
    let event_idle_ms = duration_ms(&main_source, "R2O_EVENT_IDLE_FALLBACK");
    let event_failure_ms = duration_ms(&main_source, "R2O_EVENT_FAILURE_FALLBACK");
    let early_wake_ms = duration_ms(&main_source, "R2O_EARLY_TCP_WAKE_FALLBACK");
    let resume_cap = const_usize(&main_source, "R2O_DISCOVERY_RESUME_CAP");
    let resume_tried = const_usize(&main_source, "R2O_DISCOVERY_RESUME_TRIED_CAP");
    let route_cap = const_usize(&route_source, "R2O_ROUTE_SCOPE_CACHE_CAP");
    let route_ttl_ms = duration_ms(&route_source, "R2O_ROUTE_SCOPE_TTL");
    let route_pending = const_usize(&route_source, "R2O_ROUTE_SCOPE_PENDING_CAP");
    let route_worker_queue = const_usize(&route_source, "R2O_ROUTE_SCOPE_WORKER_QUEUE");
    let own_batch = const_usize(&discovery_source, "OWN_PLAN_BATCH");

    println!("PRODUCTION CONSTANTS");
    println!(
        "early_probe_queue={early_queue} early_pending_limit={early_pending} early_fetch_budget_ms={early_fetch_ms} confirm_ttl_ms={confirm_ttl_ms}"
    );
    println!(
        "family_queue={family_queue} family_workers={family_workers} family_candidates_cap={family_candidates} family_budget_ms={family_budget_ms} fast_budget_ms={fast_budget_ms} verify_step_timeout_ms={verify_step_ms} aging_span_ms={aging_span_ms}"
    );
    println!(
        "fast_deferred_cap={fast_deferred_cap} fast_deferred_bytes={fast_deferred_bytes} fast_deferred_ttl_ms={fast_deferred_ttl_ms}"
    );
    println!(
        "control_deferred_frames={control_frames} control_deferred_bytes={control_bytes} cleanup_reserve_frames={cleanup_frames} cleanup_reserve_bytes={cleanup_bytes}"
    );
    println!(
        "event_idle_fallback_ms={event_idle_ms} event_failure_fallback_ms={event_failure_ms} early_wake_fallback_ms={early_wake_ms}"
    );
    println!(
        "resume_cap={resume_cap} resume_tried_cap={resume_tried} route_cache_cap={route_cap} route_ttl_ms={route_ttl_ms} route_pending_cap={route_pending} route_worker_queue={route_worker_queue}"
    );

    println!("\nEARLY_PROBE_BURST burst=8 trials=2000 budget_ms={early_fetch_ms}");
    for cap in [1_usize, 2, 4, early_queue, 16, 32] {
        let before = simulate_early_burst(cap, 8, 2000, early_fetch_ms, false);
        let after = simulate_early_burst(cap, 8, 2000, early_fetch_ms, true);
        println!(
            "cap={cap} before_overflow={} before_expired={} after_overflow={} after_expired_dropped={} after_expired_runtime={} after_within_budget={} p50_wait_ms={}/{} p95_wait_ms={}/{} p95_total_ms={}/{} peak={}/{}",
            before.overflow,
            before.expired_runtime,
            after.overflow,
            after.expired_dropped,
            after.expired_runtime,
            after.within_budget,
            before.p50_wait_ms,
            after.p50_wait_ms,
            before.p95_wait_ms,
            after.p95_wait_ms,
            before.p95_total_ms,
            after.p95_total_ms,
            before.peak_outstanding,
            after.peak_outstanding
        );
    }

    println!("\nEARLY_PROBE_STEADY interval_ms=250 count=20000 budget_ms={early_fetch_ms}");
    for cap in [1_usize, 2, 4, early_queue, 16, 32] {
        let before = simulate_early_steady(cap, 250, 20_000, early_fetch_ms, false);
        let after = simulate_early_steady(cap, 250, 20_000, early_fetch_ms, true);
        println!(
            "cap={cap} before_overflow={} before_expired={} after_overflow={} after_expired_dropped={} after_expired_runtime={} after_within_budget={} p50_wait_ms={}/{} p95_wait_ms={}/{} p95_total_ms={}/{} peak={}/{}",
            before.overflow,
            before.expired_runtime,
            after.overflow,
            after.expired_dropped,
            after.expired_runtime,
            after.within_budget,
            before.p50_wait_ms,
            after.p50_wait_ms,
            before.p95_wait_ms,
            after.p95_wait_ms,
            before.p95_total_ms,
            after.p95_total_ms,
            before.peak_outstanding,
            after.peak_outstanding
        );
    }

    println!("\nPENDING_CONFIRMATIONS rate=6/s ttl_ms={confirm_ttl_ms} horizon_s=120");
    for limit in [8_usize, 16, 32, early_pending, 128] {
        let r = simulate_pending_confirmations(limit, 6, 120, confirm_ttl_ms);
        println!(
            "limit={limit} accepted={} evicted={} peak={}",
            r.accepted, r.evicted, r.peak
        );
    }

    println!(
        "\nFAMILY_RECOVERY before_vs_after workers={family_workers} horizon_s=120 burst=5 period=1500ms pressure_windows=true"
    );
    for cap in [4_usize, family_queue, 16] {
        let before = simulate_family(
            SchedulerMode::Before,
            cap,
            family_workers,
            120_000,
            family_budget_ms,
            fast_budget_ms,
            aging_span_ms,
            true,
        );
        let after = simulate_family(
            SchedulerMode::After,
            cap,
            family_workers,
            120_000,
            family_budget_ms,
            fast_budget_ms,
            aging_span_ms,
            true,
        );
        for (label, r) in [("before", before), ("after", after)] {
            println!(
                "cap={cap} mode={label} admitted={} duplicates_dropped={} rejected_budget={} rejected_load={} expired_queued={} expired_run={} deferred_full={} active_overflow={} bg_overflow={} full_completed={} bg_completed={} active_p50_ms={} active_p95_ms={} bg_p50_ms={} bg_p95_ms={} full_p50_ms={} full_p95_ms={} fast_p95_ms={} peak_pending={} wakeups={}",
                r.admitted,
                r.duplicates_dropped,
                r.rejected_budget,
                r.rejected_load,
                r.expired_queued,
                r.expired_run,
                r.deferred_full,
                r.active_overflow,
                r.background_overflow,
                r.full_completed,
                r.background_completed,
                r.active_p50_ms,
                r.active_p95_ms,
                r.background_p50_ms,
                r.background_p95_ms,
                r.full_p50_ms,
                r.full_p95_ms,
                r.fast_p95_ms,
                r.peak_pending,
                r.wakeups
            );
        }
    }

    println!("\nIPC_DEFERRED before_vs_after frames={control_frames} bytes={control_bytes} installs=60 cleanups=20 stale_percent=50");
    let ipc_before = simulate_ipc_deferred(
        control_frames,
        control_bytes,
        cleanup_frames,
        cleanup_bytes,
        60,
        4 * 1024,
        20,
        256,
        50,
        false,
    );
    let ipc_after = simulate_ipc_deferred(
        control_frames,
        control_bytes,
        cleanup_frames,
        cleanup_bytes,
        60,
        4 * 1024,
        20,
        256,
        50,
        true,
    );
    println!(
        "before installs_queued={} cleanup_lost={} cleanup_queued={} queue_frames={} queue_bytes={}",
        ipc_before.installs_queued,
        ipc_before.cleanup_lost,
        ipc_before.cleanup_queued,
        ipc_before.queue_frames,
        ipc_before.queue_bytes
    );
    println!(
        "after installs_queued={} installs_evicted={} stale_installs_dropped={} cleanup_lost={} cleanup_queued={} queue_frames={} queue_bytes={}",
        ipc_after.installs_queued,
        ipc_after.installs_evicted,
        ipc_after.stale_installs_dropped,
        ipc_after.cleanup_lost,
        ipc_after.cleanup_queued,
        ipc_after.queue_frames,
        ipc_after.queue_bytes
    );

    println!("\nFAST_DEFERRED before_vs_after targets=2000 entries_per_target=8 plan_bytes=512 invalidation=false/true");
    let fast_before = simulate_fast_deferred(
        fast_deferred_cap,
        usize::MAX,
        fast_deferred_ttl_ms,
        2000,
        8,
        512,
        false,
        false,
    );
    let fast_after = simulate_fast_deferred(
        fast_deferred_cap,
        fast_deferred_bytes,
        fast_deferred_ttl_ms,
        2000,
        8,
        512,
        true,
        true,
    );
    println!(
        "before entries={} bytes={} evicted_entries={} evicted_bytes={} stale_after_catalog_or_wan={}",
        fast_before.entries,
        fast_before.bytes,
        fast_before.evicted_entries,
        fast_before.evicted_bytes,
        fast_before.stale_after_invalidation
    );
    println!(
        "after entries={} bytes={} evicted_entries={} evicted_bytes={} stale_after_catalog_or_wan={}",
        fast_after.entries,
        fast_after.bytes,
        fast_after.evicted_entries,
        fast_after.evicted_bytes,
        fast_after.stale_after_invalidation
    );

    println!(
        "\nCANDIDATE_MERGE source_batch={own_batch} batches=3 worst_case_unique={}",
        own_batch * 3
    );
    for cap in [8_usize, 12, 16, family_candidates, 32] {
        let (retained, dropped) = simulate_candidate_merge(cap, 3, own_batch);
        println!("cap={cap} retained={retained} dropped={dropped}");
    }
    let background_pick_at = simulate_starvation_bound(aging_span_ms);
    println!(
        "\nAGING_STARVATION_BOUND background_pick_at_ms={background_pick_at} aging_span_ms={aging_span_ms} aging_max_steps=4"
    );

    println!("\nROUTE_SCOPE_CACHE keys=200 ttl_ms={route_ttl_ms} lookups=6000 interval_ms=10");
    for cap in [32_usize, 64, 128, route_cap, 512] {
        let r = simulate_route_cache(cap, 200, route_ttl_ms, 6000);
        println!(
            "cap={cap} hits={} misses={} hit_rate={:.2}% final_entries={}",
            r.hits,
            r.misses,
            r.hits as f64 * 100.0 / r.lookups as f64,
            r.final_entries
        );
    }

    println!("\nRESUME_CONTEXTS targets=20");
    for cap in [8_usize, 12, resume_cap, 32] {
        println!("cap={cap} evicted={}", simulate_resume(cap, 20));
    }
    println!(
        "resume_tried_cap={resume_tried} covers {} own-first batches of 8 (OWN_PLAN_BATCH=8)",
        resume_tried / 8
    );

    // Простой и холодный старт: число пробуждений основного цикла до/после.
    let before_idle_wakeups = 3600 * (1000 / 250);
    let after_idle_diag_wakeups = 3600;
    let after_idle_fallback_wakeups = 3600 * 1000 / event_idle_ms.max(1);
    let early_after_burst = simulate_early_burst(early_queue, 8, 8, early_fetch_ms, true);
    let early_before_burst = simulate_early_burst(early_queue, 8, 8, early_fetch_ms, false);
    println!(
        "\nWAKEUPS horizon_s=3600 scenario=idle before={} after_diagnostics_1s={} after_fallback_{event_idle_ms}ms={} early_fallback_ms={early_wake_ms} failure_fallback_ms={event_failure_ms}",
        before_idle_wakeups, after_idle_diag_wakeups, after_idle_fallback_wakeups
    );
    println!(
        "WAKEUPS scenario=cold_start horizon_ms=5000 before_poll_250ms={} before_early_poll_25ms={} after_event_completions={} after_periodic_1s={}",
        (5000_u64 / 250).max(1),
        (5000_u64 / 25).max(1),
        early_after_burst.accepted + early_after_burst.expired_runtime,
        (5000_u64 / 1000).max(1)
    );
    println!(
        "WAKEUPS scenario=early_probe_burst before_poll_events={} after_completions={} before_overflow={} after_overflow={}",
        early_before_burst.accepted * 40 / 40,
        early_after_burst.accepted + early_after_burst.expired_runtime,
        early_before_burst.overflow,
        early_after_burst.overflow
    );

    resource_phase("idle_wakeup_model", || {
        let mut total = 0_u64;
        for _ in 0..100_000 {
            total = total.wrapping_add(black_box(before_idle_wakeups));
            total = total.wrapping_add(black_box(after_idle_fallback_wakeups));
        }
        black_box(total);
    });
    resource_phase("cold_start_family_before_after", || {
        let before = simulate_family(
            SchedulerMode::Before,
            family_queue,
            family_workers,
            5_000,
            family_budget_ms,
            fast_budget_ms,
            aging_span_ms,
            true,
        );
        let after = simulate_family(
            SchedulerMode::After,
            family_queue,
            family_workers,
            5_000,
            family_budget_ms,
            fast_budget_ms,
            aging_span_ms,
            true,
        );
        black_box((before.active_overflow, after.active_overflow));
        black_box((before.expired_run, after.expired_queued));
    });
    resource_phase("load_family_before", || {
        let mut total = 0_usize;
        for _ in 0..3000 {
            let r = simulate_family(
                SchedulerMode::Before,
                family_queue,
                family_workers,
                120_000,
                family_budget_ms,
                fast_budget_ms,
                aging_span_ms,
                true,
            );
            total = total.wrapping_add(r.peak_pending);
        }
        black_box(total);
    });
    resource_phase("load_family_after", || {
        let mut total = 0_usize;
        for _ in 0..3000 {
            let r = simulate_family(
                SchedulerMode::After,
                family_queue,
                family_workers,
                120_000,
                family_budget_ms,
                fast_budget_ms,
                aging_span_ms,
                true,
            );
            total = total.wrapping_add(r.peak_pending);
        }
        black_box(total);
    });

    let long = std::env::args().any(|argument| argument == "--long");
    let channel_items = if long { 100_000_000 } else { 2_000_000 };
    println!("\nCHANNEL_MICROBENCH capacity={early_queue} items={channel_items}");
    let (per_op, elapsed_s) = channel_microbench(channel_items, early_queue);
    println!("ns_per_try_send_or_recv={per_op:.2} elapsed_s={elapsed_s:.4}");
    println!(
        "model_note=baseline synchronous early probe blocked main loop for full probe service p50=120ms p95=700ms; current path submits non-blocking channel item ~{per_op:.2}ns"
    );
    let _ = Duration::from_millis(fast_budget_ms);
}
