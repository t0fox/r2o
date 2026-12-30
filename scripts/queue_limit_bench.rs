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
//! - ранняя проба: событийная FIFO-очередь 8, один воркер, немедленный запуск
//!   следующей задачи при освобождении и индивидуальный бюджет 900 мс;
//! - семейный recovery: очередь 8, 2 воркера, 24 кандидата, бюджет 15 с,
//!   fast-бюджет 1 с, реальные приоритеты, адаптивное старение с учётом
//!   оценки пробы и проверка учёта исходов без двойного подсчёта;
//! - отложенная запись IPC: 64 кадра / 256 КиБ и резерв очистки;
//! - остаток Fast Discovery: 128 целей, 256 КиБ, TTL 10 минут;
//! - пробуждения: событийный подсчёт по фактическим таймерам/событиям,
//!   простой, холодный старт и повторный Discovery;
//! - глобальные p50/p95 по исходным измерениям, а не по процентилям прогонов;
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
struct EarlyStats {
    overflow: u64,
    enqueued: u64,
    completed: u64,
    expired_queued: u64,
    expired_runtime: u64,
    wait_samples: Vec<u64>,
    total_samples: Vec<u64>,
    peak_inflight: usize,
    wakeups: u64,
}

impl EarlyStats {
    fn started(&self) -> u64 {
        self.completed + self.expired_runtime
    }

    fn p50_wait_ms(&self) -> u64 {
        let mut samples = self.wait_samples.clone();
        samples.sort_unstable();
        percentile(&samples, 50)
    }

    fn p95_wait_ms(&self) -> u64 {
        let mut samples = self.wait_samples.clone();
        samples.sort_unstable();
        percentile(&samples, 95)
    }

    fn p50_total_ms(&self) -> u64 {
        let mut samples = self.total_samples.clone();
        samples.sort_unstable();
        percentile(&samples, 50)
    }

    fn p95_total_ms(&self) -> u64 {
        let mut samples = self.total_samples.clone();
        samples.sort_unstable();
        percentile(&samples, 95)
    }
}

fn merge_early_stats(results: Vec<EarlyStats>) -> EarlyStats {
    let mut merged = EarlyStats::default();
    for result in results {
        merged.overflow += result.overflow;
        merged.enqueued += result.enqueued;
        merged.completed += result.completed;
        merged.expired_queued += result.expired_queued;
        merged.expired_runtime += result.expired_runtime;
        merged.wait_samples.extend(result.wait_samples);
        merged.total_samples.extend(result.total_samples);
        merged.peak_inflight = merged.peak_inflight.max(result.peak_inflight);
        merged.wakeups += result.wakeups;
    }
    // Глобальные процентили считаются по объединённым исходным измерениям,
    // а не как медиана/95-й процентиль процентов отдельных прогонов.
    merged
}

/// Событийная FIFO-симуляция production-очереди ранней пробы: один
/// воркер, канал не более `queue_cap` задач (выполняющаяся входит в лимит),
/// следующий кадр стартует ровно в момент освобождения воркера. Каждая
/// задача завершается ровно одним исходом: completed / expired_queued /
/// expired_runtime; переполнение учитывается только при постановке.
fn run_early_trial(
    arrivals: &[(u64, u64)],
    queue_cap: usize,
    budget_ms: u64,
) -> EarlyStats {
    #[derive(Clone, Copy)]
    struct Running {
        finish: u64,
        expired: bool,
    }

    let mut queue: VecDeque<(u64, u64, u64)> = VecDeque::new();
    let mut running: Option<Running> = None;
    let mut next_arrival = 0_usize;
    let mut now;
    let mut stats = EarlyStats::default();
    loop {
        let next_arrival_at = arrivals
            .get(next_arrival)
            .map_or(u64::MAX, |(at, _)| *at);
        let next_finish = running.map_or(u64::MAX, |task| task.finish);
        let next = next_arrival_at.min(next_finish);
        if next == u64::MAX {
            break;
        }
        now = next;
        stats.wakeups += 1;

        if running.is_some_and(|task| task.finish <= now) {
            let done = running.take().expect("running task");
            if done.expired {
                stats.expired_runtime += 1;
            } else {
                stats.completed += 1;
            }
        }
        while next_arrival < arrivals.len() && arrivals[next_arrival].0 <= now {
            let (at, service) = arrivals[next_arrival];
            next_arrival += 1;
            let inflight = queue.len() + usize::from(running.is_some());
            if inflight >= queue_cap {
                stats.overflow += 1;
                continue;
            }
            queue.push_back((at, at + budget_ms, service));
            stats.enqueued += 1;
            stats.peak_inflight = stats.peak_inflight.max(inflight + 1);
        }
        while running.is_none() {
            let Some((arrival, deadline, service)) = queue.pop_front() else {
                break;
            };
            if deadline <= now {
                stats.expired_queued += 1;
                continue;
            }
            let remaining = deadline - now;
            let wait = now.saturating_sub(arrival);
            let (runtime, expired) = if service >= remaining {
                (remaining.max(1), true)
            } else {
                (service, false)
            };
            stats.wait_samples.push(wait);
            stats.total_samples.push(wait + runtime);
            running = Some(Running {
                finish: now + runtime,
                expired,
            });
        }
    }
    assert_eq!(
        stats.enqueued + stats.overflow,
        arrivals.len() as u64,
        "каждый приход учтён ровно один раз"
    );
    assert_eq!(
        stats.enqueued,
        stats.started() + stats.expired_queued,
        "каждая принятая задача завершилась ровно одним исходом"
    );
    stats
}

fn simulate_early_burst(
    queue_cap: usize,
    burst: usize,
    trials: usize,
    budget_ms: u64,
) -> EarlyStats {
    let mut rng = Rng::new(0x9e37_79b9_7f4a_7c15);
    let mut results = Vec::with_capacity(trials);
    for trial in 0..trials {
        let arrival = (trial as u64) * 10_000;
        let arrivals: Vec<(u64, u64)> = (0..burst)
            .map(|offset| (arrival + (offset as u64) * 20, service_ms(&mut rng)))
            .collect();
        results.push(run_early_trial(&arrivals, queue_cap, budget_ms));
    }
    merge_early_stats(results)
}

fn simulate_early_steady(
    queue_cap: usize,
    interval_ms: u64,
    count: usize,
    budget_ms: u64,
) -> EarlyStats {
    let mut rng = Rng::new(0xd1b5_4a32_d192_ed03);
    let arrivals: Vec<(u64, u64)> = (0..count)
        .map(|index| (index as u64 * interval_ms, service_ms(&mut rng)))
        .collect();
    run_early_trial(&arrivals, queue_cap, budget_ms)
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

#[path = "../crates/r2o-controller/src/family_scheduler.rs"]
mod family_scheduler;
use family_scheduler::Priority;

fn priority_baseline_ms(
    priority: Priority,
    fast_budget_ms: u64,
    verify_step_ms: u64,
) -> u64 {
    match priority {
        Priority::Fast => (fast_budget_ms / 4).max(1),
        _ => verify_step_ms.max(1),
    }
}

fn priority_estimate_limit_ms(
    priority: Priority,
    family_budget_ms: u64,
    fast_budget_ms: u64,
    verify_step_ms: u64,
) -> u64 {
    match priority {
        Priority::Fast => (fast_budget_ms.saturating_mul(3) / 4).max(1),
        _ => family_budget_ms
            .saturating_sub(verify_step_ms)
            .max(1),
    }
}

fn priority_estimate_ms(
    priority: Priority,
    ema: &[Option<u64>; 4],
    family_budget_ms: u64,
    fast_budget_ms: u64,
    verify_step_ms: u64,
) -> u64 {
    ema[priority as usize]
        .map(|value| {
            value.min(priority_estimate_limit_ms(
                priority,
                family_budget_ms,
                fast_budget_ms,
                verify_step_ms,
            ))
        })
        .unwrap_or_else(|| priority_baseline_ms(priority, fast_budget_ms, verify_step_ms))
}

fn observe_estimate(
    ema: &mut [Option<u64>; 4],
    priority: Priority,
    sample: u64,
    timed_out: bool,
    family_budget_ms: u64,
    fast_budget_ms: u64,
    verify_step_ms: u64,
) {
    let baseline = priority_baseline_ms(priority, fast_budget_ms, verify_step_ms);
    let limit = priority_estimate_limit_ms(
        priority,
        family_budget_ms,
        fast_budget_ms,
        verify_step_ms,
    );
    let cap = if timed_out { baseline } else { limit };
    let sample = sample.clamp(1, cap.max(1));
    let slot = &mut ema[priority as usize];
    let value = match *slot {
        Some(previous) => {
            let previous = previous.min(limit);
            (previous.saturating_mul(3).saturating_add(sample)) / 4
        }
        None => sample,
    };
    *slot = Some(value.min(limit));
}

#[derive(Clone, Copy)]
struct FamilyTask {
    priority: Priority,
    queued_at: u64,
    deadline: u64,
    service_ms: u64,
}

#[allow(clippy::too_many_arguments)]
fn pick_family_index(
    pending: &VecDeque<FamilyTask>,
    now: u64,
    background_busy: bool,
    resource_paused: bool,
    estimates: &[u64; 4],
    mode: SchedulerMode,
    family_budget_ms: u64,
    verify_step_ms: u64,
) -> Option<usize> {
    let paused = |task: &FamilyTask| {
        resource_paused
            && (task.priority == Priority::Background
                || task.priority == Priority::FullDiscovery)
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
        let aging = match mode {
            SchedulerMode::Before => {
                let span = family_budget_ms
                    .saturating_sub(verify_step_ms)
                    .max(1);
                ((age.saturating_mul(4)) / span).min(4) as u8
            }
            SchedulerMode::After => {
                let estimate = estimates[task.priority as usize];
                let total_budget = task.deadline.saturating_sub(task.queued_at);
                family_scheduler::aging_boost(
                    Duration::from_millis(age),
                    Duration::from_millis(total_budget),
                    Duration::from_millis(estimate),
                )
            }
        };
        let base = task.priority as u8;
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
    expired_runtime: u64,
    deferred_full: u64,
    active_overflow: u64,
    background_overflow: u64,
    evicted: u64,
    full_completed: u64,
    background_completed: u64,
    completed_total: u64,
    unfinished: u64,
    active_p50_ms: u64,
    active_p95_ms: u64,
    background_p50_ms: u64,
    background_p95_ms: u64,
    full_p50_ms: u64,
    full_p95_ms: u64,
    fast_p50_ms: u64,
    fast_p95_ms: u64,
    all_p50_ms: u64,
    all_p95_ms: u64,
    peak_pending: usize,
    wakeups: u64,
    timer_wakeups: u64,
}

impl FamilyResult {
    fn accounting_balanced(&self) -> bool {
        self.admitted
            == self.completed_total
                + self.expired_queued
                + self.expired_runtime
                + self.evicted
                + self.unfinished
    }
}

#[derive(Clone, Copy)]
struct Running {
    finish: u64,
    priority: Priority,
    expired: bool,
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
    verify_step_ms: u64,
    pressure_interval_ms: u64,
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
    let mut all_waits = Vec::new();
    let mut active_overflow = 0_u64;
    let mut background_overflow = 0_u64;
    let mut duplicates_dropped = 0_u64;
    let mut rejected_budget = 0_u64;
    let mut rejected_load = 0_u64;
    let mut admitted = 0_u64;
    let mut expired_queued = 0_u64;
    let mut expired_runtime = 0_u64;
    let mut deferred_full = 0_u64;
    let mut evicted = 0_u64;
    let mut full_completed = 0_u64;
    let mut background_completed = 0_u64;
    let mut completed_total = 0_u64;
    let mut peak_pending = 0_usize;
    let mut ema: [Option<u64>; 4] = [None; 4];
    let mut last_control: [Option<u64>; 4] = [None; 4];
    let mut event_index = 0_usize;
    let mut now = 0_u64;
    let mut wakeups = 0_u64;
    let mut timer_wakeups = 0_u64;
    let mut pressure_tick: Option<u64> = None;

    while now < horizon_ms {
        // Ближайшее событие: приход, освобождение воркера или таймер.
        let next_arrival = arrivals.get(event_index).map_or(u64::MAX, |arrival| arrival.at);
        let next_finish = running
            .iter()
            .flatten()
            .map(|task| task.finish)
            .min()
            .unwrap_or(u64::MAX);
        let pressure_pending = pending.iter().any(|task| {
            task.priority == Priority::Background || task.priority == Priority::FullDiscovery
        }) || running
            .iter()
            .flatten()
            .any(|task| task.priority == Priority::Background);
        let next_timer = if mode == SchedulerMode::After {
            if pressure_windows && pressure_pending {
                let interval = pressure_interval_ms.max(1);
                (now / interval + 1) * interval
            } else {
                u64::MAX
            }
        } else if !pending.is_empty() || running.iter().any(Option::is_some) {
            // Прежний основной цикл просыпался на опрос каждые 250 мс.
            (now / 250 + 1) * 250
        } else {
            u64::MAX
        };
        let next = next_arrival.min(next_finish).min(next_timer);
        if next == u64::MAX || next >= horizon_ms {
            break;
        }
        now = next;
        wakeups += 1;

        let pressure = pressure_windows
            && (now / 60_000) * 60_000 + 10_000 <= now
            && now < (now / 60_000) * 60_000 + 15_000;
        if mode == SchedulerMode::After && next_timer <= now {
            timer_wakeups += 1;
            if pressure {
                if let Some(previous) = pressure_tick {
                    let paused = now.saturating_sub(previous);
                    if paused > 0 {
                        for task in pending.iter_mut() {
                            if task.priority == Priority::Background
                                || task.priority == Priority::FullDiscovery
                            {
                                task.deadline = task.deadline.saturating_add(paused);
                                task.queued_at = task.queued_at.saturating_add(paused);
                            }
                        }
                    }
                }
                pressure_tick = Some(now);
            } else {
                pressure_tick = None;
            }
        } else if mode == SchedulerMode::Before && next_timer <= now {
            timer_wakeups += 1;
        }

        // Сначала завершаем задачи, срок которых наступил: один исход на задачу.
        for slot in &mut running {
            if let Some(task) = slot
                && task.finish <= now
            {
                if task.expired {
                    expired_runtime += 1;
                } else {
                    completed_total += 1;
                    match task.priority {
                        Priority::FullDiscovery => full_completed += 1,
                        Priority::Background => background_completed += 1,
                        _ => {}
                    }
                }
                *slot = None;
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
                let estimate = priority_estimate_ms(
                    arrival.priority,
                    &ema,
                    family_budget_ms,
                    fast_budget_ms,
                    verify_step_ms,
                );
                let remaining = deadline.saturating_sub(arrival.at);
                let running_count = running.iter().flatten().count();
                let resources_free = pending.is_empty() && running_count == 0;
                let mut control_probe = false;
                if remaining == 0
                    || (remaining <= estimate && arrival.priority != Priority::FullDiscovery)
                {
                    let interval = match arrival.priority {
                        Priority::Fast => fast_budget_ms,
                        _ => verify_step_ms,
                    }
                    .max(1);
                    let control_due = last_control[arrival.priority as usize].is_none_or(|last| {
                        arrival.at.saturating_sub(last) >= interval
                    });
                    if remaining > 0 && resources_free && control_due {
                        control_probe = true;
                        last_control[arrival.priority as usize] = Some(arrival.at);
                    } else {
                        rejected_budget += 1;
                        continue;
                    }
                }
                if !control_probe
                    && arrival.priority != Priority::FullDiscovery
                    && arrival.priority != Priority::ActiveClient
                {
                    let background_busy = running.iter().flatten()
                        .any(|task| task.priority == Priority::Background);
                    let runnable = family_scheduler::runnable_pending(
                        pending.iter().filter(|task| task.deadline > arrival.at).map(|task| task.priority),
                        background_busy,
                        pressure,
                    );
                    let required = runnable.required(
                        arrival.priority, Duration::from_millis(estimate), running_count, workers,
                    );
                    if Duration::from_millis(remaining) <= required {
                        rejected_load += 1;
                        continue;
                    }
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
                evicted += 1;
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
                service_ms = service_ms.min(deadline.saturating_sub(arrival.at));
            }
            pending.push_back(FamilyTask {
                priority: arrival.priority,
                queued_at: arrival.at,
                deadline,
                service_ms,
            });
            admitted += 1;
            peak_pending = peak_pending.max(pending.len());
        }

        // Немедленно запускаем следующую задачу на освободившихся воркерах.
        loop {
            let background_busy = running
                .iter()
                .flatten()
                .any(|task| task.priority == Priority::Background);
            let estimates = std::array::from_fn(|index| {
                let priority = match index {
                    0 => Priority::Background,
                    1 => Priority::FullDiscovery,
                    2 => Priority::Fast,
                    _ => Priority::ActiveClient,
                };
                priority_estimate_ms(
                    priority,
                    &ema,
                    family_budget_ms,
                    fast_budget_ms,
                    verify_step_ms,
                )
            });
            let Some(index) = pick_family_index(
                &pending,
                now,
                background_busy,
                pressure && mode == SchedulerMode::After,
                &estimates,
                mode,
                family_budget_ms,
                verify_step_ms,
            ) else {
                break;
            };
            let Some(slot) = running.iter().position(Option::is_none) else {
                break;
            };
            let mut task = pending.remove(index).expect("picked task");
            if task.deadline <= now {
                expired_queued += 1;
                continue;
            }
            if mode == SchedulerMode::After && task.priority == Priority::FullDiscovery {
                let estimate = estimates[Priority::FullDiscovery as usize];
                let remaining = task.deadline.saturating_sub(now);
                if remaining <= estimate {
                    let waited = now.saturating_sub(task.queued_at);
                    task.deadline = task.deadline.saturating_add(waited);
                    task.queued_at = now;
                    deferred_full += 1;
                    if task.deadline <= now {
                        expired_queued += 1;
                        continue;
                    }
                }
            }
            if pressure && mode == SchedulerMode::After {
                // Приостановленная полноценная задача не должна выбираться:
                // pick_family_index уже её пропустил; защита на случай гонки.
                if task.priority == Priority::FullDiscovery
                    || task.priority == Priority::Background
                {
                    pending.push_front(task);
                    break;
                }
            }
            let wait = now.saturating_sub(task.queued_at);
            all_waits.push(wait);
            match task.priority {
                Priority::Background => background_waits.push(wait),
                Priority::FullDiscovery => full_waits.push(wait),
                Priority::Fast => fast_waits.push(wait),
                Priority::ActiveClient => active_waits.push(wait),
            }
            if mode == SchedulerMode::After {
                let estimate = estimates[task.priority as usize];
                let timed_out = task.service_ms >= estimate.saturating_mul(2).max(1);
                let sample = task.service_ms.min(estimate.saturating_mul(4).max(1));
                observe_estimate(
                    &mut ema,
                    task.priority,
                    sample,
                    timed_out,
                    family_budget_ms,
                    fast_budget_ms,
                    verify_step_ms,
                );
            }
            let remaining = task.deadline.saturating_sub(now);
            let (runtime, expired) = if mode == SchedulerMode::After {
                if task.service_ms >= remaining {
                    (remaining.max(1), true)
                } else {
                    (task.service_ms, false)
                }
            } else if task.priority == Priority::Fast {
                let runtime = task.service_ms.min(fast_budget_ms);
                (runtime, runtime >= remaining)
            } else {
                (task.service_ms, task.service_ms >= remaining)
            };
            running[slot] = Some(Running {
                finish: now + runtime,
                priority: task.priority,
                expired,
            });
        }
    }
    let unfinished = pending.len() as u64 + running.iter().flatten().count() as u64;
    active_waits.sort_unstable();
    background_waits.sort_unstable();
    full_waits.sort_unstable();
    fast_waits.sort_unstable();
    all_waits.sort_unstable();
    FamilyResult {
        admitted,
        duplicates_dropped,
        rejected_budget,
        rejected_load,
        expired_queued,
        expired_runtime,
        deferred_full,
        active_overflow,
        background_overflow,
        evicted,
        full_completed,
        background_completed,
        completed_total,
        unfinished,
        active_p50_ms: percentile(&active_waits, 50),
        active_p95_ms: percentile(&active_waits, 95),
        background_p50_ms: percentile(&background_waits, 50),
        background_p95_ms: percentile(&background_waits, 95),
        full_p50_ms: percentile(&full_waits, 50),
        full_p95_ms: percentile(&full_waits, 95),
        fast_p50_ms: percentile(&fast_waits, 50),
        fast_p95_ms: percentile(&fast_waits, 95),
        all_p50_ms: percentile(&all_waits, 50),
        all_p95_ms: percentile(&all_waits, 95),
        peak_pending,
        wakeups,
        timer_wakeups,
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

fn simulate_starvation_bound(
    family_budget_ms: u64,
    fast_budget_ms: u64,
    verify_step_ms: u64,
) -> u64 {
    let background = FamilyTask {
        priority: Priority::Background,
        queued_at: 0,
        deadline: family_budget_ms,
        service_ms: 1,
    };
    let estimates = [
        verify_step_ms,
        verify_step_ms,
        (fast_budget_ms / 4).max(1),
        verify_step_ms,
    ];
    for now in (0..=family_budget_ms).step_by(250) {
        let active = FamilyTask {
            priority: Priority::ActiveClient,
            queued_at: now,
            deadline: now + family_budget_ms,
            service_ms: 1,
        };
        let pending = VecDeque::from([background, active]);
        if pick_family_index(
            &pending,
            now,
            false,
            false,
            &estimates,
            SchedulerMode::After,
            family_budget_ms,
            verify_step_ms,
        ) == Some(0)
        {
            return now;
        }
    }
    family_budget_ms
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
            loop {
                if used_bytes(&queue).saturating_add(cleanup_bytes) <= bytes_cap {
                    if queue.len() < frames_cap {
                        queue.push_back(Entry {
                            bytes: cleanup_bytes,
                            cleanup: true,
                            expires_at: None,
                        });
                        cleanup_queued += 1;
                        break;
                    }
                    if let Some(last) = queue.back_mut().filter(|entry| entry.cleanup) {
                        last.bytes += cleanup_bytes;
                        cleanup_queued += 1;
                        break;
                    }
                }
                let Some(index) = queue.iter().position(|entry| !entry.cleanup) else {
                    cleanup_lost += 1;
                    break;
                };
                queue.remove(index);
                installs_evicted += 1;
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

fn simulate_timer_wakeups(horizon_ms: u64, periods_ms: &[u64]) -> u64 {
    let mut next: Vec<u64> = periods_ms
        .iter()
        .map(|period| (*period).max(1))
        .collect();
    let mut last = None;
    let mut wakeups = 0_u64;
    loop {
        let Some(time) = next.iter().copied().min() else {
            break;
        };
        if time >= horizon_ms {
            break;
        }
        if last != Some(time) {
            wakeups += 1;
            last = Some(time);
        }
        for (slot, period) in next.iter_mut().zip(periods_ms.iter()) {
            if *slot == time {
                *slot = slot.saturating_add((*period).max(1));
            }
        }
    }
    wakeups
}

#[derive(Default)]
struct DiscoveryBatchResult {
    admitted: u64,
    rejected_budget_or_load: u64,
    overflow: u64,
    completed: u64,
    expired_queued: u64,
    expired_runtime: u64,
    latency_samples: Vec<u64>,
    peak_pending: usize,
    wakeups: u64,
}

impl DiscoveryBatchResult {
    fn p50_ms(&self) -> u64 {
        let mut samples = self.latency_samples.clone();
        samples.sort_unstable();
        percentile(&samples, 50)
    }

    fn p95_ms(&self) -> u64 {
        let mut samples = self.latency_samples.clone();
        samples.sort_unstable();
        percentile(&samples, 95)
    }
}

#[derive(Clone, Copy)]
struct DiscoveryRunning {
    finish: u64,
    arrival: u64,
    expired: bool,
}

/// Модель холодного и повторного Discovery на одних и тех же целях:
/// холодный ищет по полному бюджету и нескольким пробам, повторный идёт
/// быстрым путём с одной пробой и бюджетом Fast. Оба варианта используют
/// фактические лимиты очереди, число воркеров и FIFO-запуск при освобождении.
#[allow(clippy::too_many_arguments)]
fn simulate_discovery_batch(
    cold: bool,
    targets: usize,
    interval_ms: u64,
    workers: usize,
    queue_cap: usize,
    family_budget_ms: u64,
    fast_budget_ms: u64,
    verify_step_ms: u64,
) -> DiscoveryBatchResult {
    let mut rng = Rng::new(0x51ed_270b_7a1c_9e43);
    let mut arrivals = Vec::with_capacity(targets);
    for index in 0..targets {
        let base = service_ms(&mut rng);
        let service = if cold {
            base.saturating_mul(3).min(family_budget_ms)
        } else {
            base.min(fast_budget_ms)
        };
        arrivals.push((index as u64 * interval_ms, service));
    }
    let budget_ms = if cold {
        family_budget_ms
    } else {
        fast_budget_ms
    };
    let estimate_ms = if cold {
        verify_step_ms
    } else {
        (fast_budget_ms / 4).max(1)
    };
    let mut pending: VecDeque<(u64, u64, u64)> = VecDeque::new();
    let mut running: Vec<Option<DiscoveryRunning>> = vec![None; workers.max(1)];
    let mut next_arrival = 0_usize;
    let mut now;
    let mut result = DiscoveryBatchResult::default();
    loop {
        let arrival_at = arrivals.get(next_arrival).map_or(u64::MAX, |(at, _)| *at);
        let finish_at = running
            .iter()
            .flatten()
            .map(|task| task.finish)
            .min()
            .unwrap_or(u64::MAX);
        let next = arrival_at.min(finish_at);
        if next == u64::MAX {
            break;
        }
        now = next;
        result.wakeups += 1;
        for slot in &mut running {
            if let Some(task) = slot
                && task.finish <= now
            {
                result.latency_samples.push(now.saturating_sub(task.arrival));
                if task.expired {
                    result.expired_runtime += 1;
                } else {
                    result.completed += 1;
                }
                *slot = None;
            }
        }
        while next_arrival < arrivals.len() && arrivals[next_arrival].0 <= now {
            let (at, service) = arrivals[next_arrival];
            next_arrival += 1;
            let running_count = running.iter().flatten().count();
            // Очередь ограничивает ожидающие задачи (`queue_cap`), а не
            // выполняющиеся: два воркера работают поверх очереди из восьми.
            if pending.len() >= queue_cap
                || pending.len() + running_count >= queue_cap + workers.max(1)
            {
                result.overflow += 1;
                continue;
            }
            let deadline = at + budget_ms;
            let remaining = deadline.saturating_sub(at);
            let busy = pending.len() + running_count;
            let worker_count = workers.max(1);
            let active = running_count.min(worker_count);
            let free = worker_count.saturating_sub(active);
            let queued = pending.len();
            let batches = if queued < free {
                0
            } else {
                1 + (queued - free) / worker_count
            };
            let required = estimate_ms.saturating_add(estimate_ms.saturating_mul(batches as u64));
            if !cold
                && (remaining <= estimate_ms
                    || (busy > 0 && remaining <= required))
            {
                result.rejected_budget_or_load += 1;
                continue;
            }
            pending.push_back((at, deadline, service));
            result.admitted += 1;
            result.peak_pending = result.peak_pending.max(pending.len());
        }
        while let Some(slot) = running.iter().position(Option::is_none) {
            let Some((at, deadline, service)) = pending.pop_front() else {
                break;
            };
            if deadline <= now {
                result.expired_queued += 1;
                continue;
            }
            let remaining = deadline.saturating_sub(now);
            let (runtime, expired) = if service >= remaining {
                (remaining.max(1), true)
            } else {
                (service, false)
            };
            running[slot] = Some(DiscoveryRunning {
                finish: now + runtime,
                arrival: at,
                expired,
            });
        }
    }
    result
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
    let pressure_check_ms = duration_ms(&main_source, "R2O_FAMILY_PRESSURE_CHECK_INTERVAL");
    let aging_span_ms = family_budget_ms.saturating_sub(verify_step_ms);
    let adaptive_span_ms = family_budget_ms.saturating_sub(verify_step_ms.saturating_mul(2));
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
        "family_queue={family_queue} family_workers={family_workers} family_candidates_cap={family_candidates} family_budget_ms={family_budget_ms} fast_budget_ms={fast_budget_ms} verify_step_timeout_ms={verify_step_ms} adaptive_aging_span_ms={adaptive_span_ms} legacy_aging_span_ms={aging_span_ms} pressure_check_interval_ms={pressure_check_ms}"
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

    println!("\nEARLY_PROBE_FIFO_BURST burst=8 trials=2000 budget_ms={early_fetch_ms} production_queue={early_queue}");
    for cap in [1_usize, 2, 4, early_queue, 16, 32] {
        let r = simulate_early_burst(cap, 8, 2000, early_fetch_ms);
        println!(
            "cap={cap} overflow={} enqueued={} completed={} expired_queued={} expired_runtime={} started={} p50_wait_ms={} p95_wait_ms={} p50_total_ms={} p95_total_ms={} peak_inflight={} wakeups={}",
            r.overflow,
            r.enqueued,
            r.completed,
            r.expired_queued,
            r.expired_runtime,
            r.started(),
            r.p50_wait_ms(),
            r.p95_wait_ms(),
            r.p50_total_ms(),
            r.p95_total_ms(),
            r.peak_inflight,
            r.wakeups
        );
    }

    println!("\nEARLY_PROBE_FIFO_STEADY interval_ms=250 count=20000 budget_ms={early_fetch_ms} production_queue={early_queue}");
    for cap in [1_usize, 2, 4, early_queue, 16, 32] {
        let r = simulate_early_steady(cap, 250, 20_000, early_fetch_ms);
        println!(
            "cap={cap} overflow={} enqueued={} completed={} expired_queued={} expired_runtime={} started={} p50_wait_ms={} p95_wait_ms={} p50_total_ms={} p95_total_ms={} peak_inflight={} wakeups={}",
            r.overflow,
            r.enqueued,
            r.completed,
            r.expired_queued,
            r.expired_runtime,
            r.started(),
            r.p50_wait_ms(),
            r.p95_wait_ms(),
            r.p50_total_ms(),
            r.p95_total_ms(),
            r.peak_inflight,
            r.wakeups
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
            verify_step_ms,
            pressure_check_ms,
            true,
        );
        let after = simulate_family(
            SchedulerMode::After,
            cap,
            family_workers,
            120_000,
            family_budget_ms,
            fast_budget_ms,
            verify_step_ms,
            pressure_check_ms,
            true,
        );
        assert!(before.accounting_balanced(), "before: двойной учёт исходов");
        assert!(after.accounting_balanced(), "after: двойной учёт исходов");
        for (label, r) in [("before", before), ("after", after)] {
            println!(
                "cap={cap} mode={label} admitted={} duplicates_dropped={} rejected_budget={} rejected_load={} expired_queued={} expired_runtime={} deferred_full={} active_overflow={} bg_overflow={} evicted={} completed={} unfinished={} full_completed={} bg_completed={} all_p50_ms={} all_p95_ms={} active_p50_ms={} active_p95_ms={} bg_p50_ms={} bg_p95_ms={} full_p50_ms={} full_p95_ms={} fast_p50_ms={} fast_p95_ms={} peak_pending={} wakeups={} timer_wakeups={} accounting_balanced={}",
                r.admitted,
                r.duplicates_dropped,
                r.rejected_budget,
                r.rejected_load,
                r.expired_queued,
                r.expired_runtime,
                r.deferred_full,
                r.active_overflow,
                r.background_overflow,
                r.evicted,
                r.completed_total,
                r.unfinished,
                r.full_completed,
                r.background_completed,
                r.all_p50_ms,
                r.all_p95_ms,
                r.active_p50_ms,
                r.active_p95_ms,
                r.background_p50_ms,
                r.background_p95_ms,
                r.full_p50_ms,
                r.full_p95_ms,
                r.fast_p50_ms,
                r.fast_p95_ms,
                r.peak_pending,
                r.wakeups,
                r.timer_wakeups,
                r.accounting_balanced()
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
    let background_pick_at =
        simulate_starvation_bound(family_budget_ms, fast_budget_ms, verify_step_ms);
    let background_remaining_at_pick = family_budget_ms.saturating_sub(background_pick_at);
    println!(
        "\nAGING_STARVATION_BOUND background_pick_at_ms={background_pick_at} adaptive_span_ms={adaptive_span_ms} legacy_span_ms={aging_span_ms} remaining_at_pick_ms={background_remaining_at_pick} probe_estimate_ms={verify_step_ms} picked_before_rejection={}",
        background_remaining_at_pick > verify_step_ms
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

    // Простой, холодный старт и повторный Discovery: пробуждения считаются
    // событийным циклом по фактическим таймерам/событиям, а CPU/RSS/PSS и
    // аллокации измеряются процессными счётчиками вокруг выполнения модели.
    let before_idle_wakeups = simulate_timer_wakeups(3_600_000, &[250]);
    let heartbeat_ms = const_usize(&main_source, "R2O_CONTROLLER_HEALTH_INTERVAL_MS") as u64;
    let with_health = simulate_timer_wakeups(3_600_000, &[heartbeat_ms, event_idle_ms]);
    let after_idle_diag_wakeups = simulate_timer_wakeups(3_600_000, &[1_000, heartbeat_ms, event_idle_ms]);
    let after_idle_fallback_wakeups = simulate_timer_wakeups(3_600_000, &[event_idle_ms]);
    let cold_burst_arrivals: Vec<(u64, u64)> = (0..8_u64)
        .map(|index| (index * 20, service_ms(&mut Rng::new(0x9e37_79b9_7f4a_7c15 + index))))
        .collect();
    let cold_early = run_early_trial(&cold_burst_arrivals, early_queue, early_fetch_ms);
    let cold_timer_wakeups = simulate_timer_wakeups(5_000, &[1_000, heartbeat_ms, event_idle_ms]);
    println!(
        "\nWAKEUPS horizon_s=3600 scenario=idle before_poll_250ms={} after_diagnostics_1s_coalesced={} with_heartbeat_{heartbeat_ms}ms={with_health} fallback_without_health_{event_idle_ms}ms={} early_fallback_ms={early_wake_ms} failure_fallback_ms={event_failure_ms}",
        before_idle_wakeups, after_idle_diag_wakeups, after_idle_fallback_wakeups
    );
    println!(
        "WAKEUPS scenario=cold_start horizon_ms=5000 before_poll_250ms={} before_early_poll_25ms={} after_early_fifo_events={} after_periodic_timers={}",
        simulate_timer_wakeups(5_000, &[250]),
        simulate_timer_wakeups(5_000, &[25]),
        cold_early.wakeups,
        cold_timer_wakeups,
    );
    println!(
        "WAKEUPS scenario=early_probe_burst burst=8 after_fifo_events={} after_started={} after_completed={} after_expired_queued={} after_expired_runtime={} after_overflow={}",
        cold_early.wakeups,
        cold_early.started(),
        cold_early.completed,
        cold_early.expired_queued,
        cold_early.expired_runtime,
        cold_early.overflow
    );

    let cold_batch = simulate_discovery_batch(
        true,
        64,
        250,
        family_workers,
        family_queue,
        family_budget_ms,
        fast_budget_ms,
        verify_step_ms,
    );
    let repeat_batch = simulate_discovery_batch(
        false,
        64,
        250,
        family_workers,
        family_queue,
        family_budget_ms,
        fast_budget_ms,
        verify_step_ms,
    );
    println!(
        "\nDISCOVERY_BATCH cold_vs_repeat targets=64 interval_ms=250 workers={family_workers} queue={family_queue}"
    );
    for (label, r) in [("cold", &cold_batch), ("repeat", &repeat_batch)] {
        println!(
            "mode={label} admitted={} rejected_budget_or_load={} overflow={} completed={} expired_queued={} expired_runtime={} p50_ms={} p95_ms={} peak_pending={} wakeups={}",
            r.admitted,
            r.rejected_budget_or_load,
            r.overflow,
            r.completed,
            r.expired_queued,
            r.expired_runtime,
            r.p50_ms(),
            r.p95_ms(),
            r.peak_pending,
            r.wakeups
        );
    }

    resource_phase("idle_wakeup_model", || {
        let mut total = 0_u64;
        for _ in 0..100_000 {
            total = total.wrapping_add(black_box(simulate_timer_wakeups(60_000, &[250])));
            total = total.wrapping_add(black_box(simulate_timer_wakeups(
                60_000,
                &[1_000, heartbeat_ms, event_idle_ms],
            )));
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
            verify_step_ms,
            pressure_check_ms,
            true,
        );
        let after = simulate_family(
            SchedulerMode::After,
            family_queue,
            family_workers,
            5_000,
            family_budget_ms,
            fast_budget_ms,
            verify_step_ms,
            pressure_check_ms,
            true,
        );
        assert!(before.accounting_balanced());
        assert!(after.accounting_balanced());
        black_box((before.active_overflow, after.active_overflow));
        black_box((before.expired_runtime, after.expired_queued));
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
                verify_step_ms,
                pressure_check_ms,
                true,
            );
            assert!(r.accounting_balanced());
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
                verify_step_ms,
                pressure_check_ms,
                true,
            );
            assert!(r.accounting_balanced());
            total = total.wrapping_add(r.peak_pending);
        }
        black_box(total);
    });
    resource_phase("discovery_cold", || {
        for _ in 0..20_000 {
            black_box(simulate_discovery_batch(
                true,
                64,
                250,
                family_workers,
                family_queue,
                family_budget_ms,
                fast_budget_ms,
                verify_step_ms,
            ));
        }
    });
    resource_phase("discovery_repeat", || {
        for _ in 0..20_000 {
            black_box(simulate_discovery_batch(
                false,
                64,
                250,
                family_workers,
                family_queue,
                family_budget_ms,
                fast_budget_ms,
                verify_step_ms,
            ));
        }
    });

    let long = std::env::args().any(|argument| argument == "--long");
    let channel_items = if long { 100_000_000 } else { 2_000_000 };
    println!("\nCHANNEL_MICROBENCH capacity={early_queue} items={channel_items}");
    let (per_op, elapsed_s) = channel_microbench(channel_items, early_queue);
    println!("ns_per_try_send_or_recv={per_op:.2} elapsed_s={elapsed_s:.4}");
    println!(
        "model_note=baseline synchronous early probe blocked main loop for full probe service p50=120ms p95=700ms; current path submits non-blocking channel item ~{per_op:.2}ns"
    );
}

#[cfg(test)]
mod regression {
    use super::*;

    #[test]
    fn fresh_fast_does_not_preempt_active_client() {
        let pending = [Priority::Fast, Priority::ActiveClient].map(|priority| FamilyTask {
            priority, queued_at: 0, deadline: 1000, service_ms: 510,
        }).into();
        assert_eq!(
            pick_family_index(&pending, 0, false, false, &[510; 4], SchedulerMode::After, 15_000, 5000),
            Some(1)
        );
    }

    #[test]
    fn only_cleanup_can_evict_unsent_installs() {
        let ordinary = simulate_ipc_deferred(4, 100, 1, 10, 4, 30, 0, 0, 0, true);
        assert_eq!((ordinary.installs_queued, ordinary.installs_evicted), (3, 0));
        let cleanup = simulate_ipc_deferred(4, 100, 1, 10, 4, 30, 1, 50, 0, true);
        assert_eq!((cleanup.installs_evicted, cleanup.cleanup_lost, cleanup.queue_bytes), (2, 0, 80));
    }
}
