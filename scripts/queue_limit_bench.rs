//! Синтетический локальный бенчмарк ёмкостей очередей Discovery.
//!
//! Запуск из корня репозитория:
//!   rustc -O scripts/queue_limit_bench.rs -o target/queue_limit_bench
//!   target/queue_limit_bench
//!
//! Скрипт читает фактические константы из main.rs и route_scope.rs, затем
//! прогоняет детерминированные модели нагрузки и измеряет реальную стоимость
//! операций с ограниченным std::sync::mpsc::sync_channel. Это локальная
//! синтетическая проверка минимальной достаточности лимитов, а не полевой
//! замер на роутере.

use std::collections::{HashMap, VecDeque};
use std::hint::black_box;
use std::path::Path;
use std::sync::mpsc::sync_channel;
use std::time::{Duration, Instant};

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

fn const_usize(source: &str, name: &str) -> usize {
    const_rhs(source, name)
        .parse()
        .unwrap_or_else(|_| panic!("not usize: {name}"))
}

fn duration_ms(source: &str, name: &str) -> u64 {
    let rhs = const_rhs(source, name);
    if let Some(value) = rhs
        .strip_prefix("std::time::Duration::from_millis(")
        .or_else(|| rhs.strip_prefix("Duration::from_millis("))
    {
        return value
            .trim_end_matches(')')
            .parse()
            .unwrap_or_else(|_| panic!("bad millis: {name}"));
    }
    if let Some(value) = rhs
        .strip_prefix("std::time::Duration::from_secs(")
        .or_else(|| rhs.strip_prefix("Duration::from_secs("))
    {
        return value
            .trim_end_matches(')')
            .parse::<u64>()
            .unwrap_or_else(|_| panic!("bad secs: {name}"))
            * 1000;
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
struct EarlyProbeResult {
    overflow: u64,
    accepted: u64,
    p50_wait_ms: u64,
    p95_wait_ms: u64,
    peak_outstanding: usize,
}

fn simulate_early_bursts(queue_cap: usize, burst: usize, trials: usize) -> EarlyProbeResult {
    let mut rng = Rng::new(0x9e37_79b9_7f4a_7c15);
    let mut waits = Vec::with_capacity(trials * burst.min(queue_cap));
    let mut overflow = 0_u64;
    let mut peak = 0_usize;
    for _ in 0..trials {
        let accepted = burst.min(queue_cap);
        peak = peak.max(accepted);
        overflow += (burst - accepted) as u64;
        let mut worker_free = 0_u64;
        for _ in 0..accepted {
            let service = service_ms(&mut rng);
            let start = worker_free;
            waits.push(start);
            worker_free = start + service;
        }
    }
    waits.sort_unstable();
    EarlyProbeResult {
        overflow,
        accepted: waits.len() as u64,
        p50_wait_ms: percentile(&waits, 50),
        p95_wait_ms: percentile(&waits, 95),
        peak_outstanding: peak,
    }
}

fn simulate_early_steady(queue_cap: usize, interval_ms: u64, count: usize) -> EarlyProbeResult {
    let mut rng = Rng::new(0xd1b5_4a32_d192_ed03);
    let mut waits = Vec::with_capacity(count);
    let mut queue: VecDeque<u64> = VecDeque::new();
    let mut worker_free = 0_u64;
    let mut overflow = 0_u64;
    let mut peak = 0_usize;
    let mut next_arrival = 0_u64;
    for _ in 0..count {
        // Пока worker свободен, завершаем задачи из очереди.
        while let Some(finish) = queue.front().copied() {
            if finish <= next_arrival {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() < queue_cap {
            let service = service_ms(&mut rng);
            let start = worker_free.max(next_arrival);
            waits.push(start - next_arrival);
            worker_free = start + service;
            queue.push_back(worker_free);
            peak = peak.max(queue.len());
        } else {
            overflow += 1;
        }
        next_arrival += interval_ms;
    }
    waits.sort_unstable();
    EarlyProbeResult {
        overflow,
        accepted: waits.len() as u64,
        p50_wait_ms: percentile(&waits, 50),
        p95_wait_ms: percentile(&waits, 95),
        peak_outstanding: peak,
    }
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
) -> PendingResult {
    let ttl_ms = 10_000_u64;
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

#[derive(Clone, Copy)]
struct FamilyTask {
    priority: Priority,
    queued_at: u64,
    deadline: u64,
    service_ms: u64,
}

fn pick_family_index(
    pending: &VecDeque<FamilyTask>,
    now: u64,
    background_busy: bool,
    aging_step_ms: u64,
) -> Option<usize> {
    if let Some((index, _)) = pending
        .iter()
        .enumerate()
        .filter(|(_, task)| task.deadline <= now)
        .min_by_key(|(index, task)| (task.deadline, *index))
    {
        return Some(index);
    }
    let mut best: Option<(u8, u8, u64, usize)> = None;
    for (index, task) in pending.iter().enumerate() {
        if background_busy && task.priority == Priority::Background {
            continue;
        }
        let age_ms = now.saturating_sub(task.queued_at);
        let aging = (age_ms / aging_step_ms).min(4) as u8;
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

struct FamilyResult {
    active_overflow: u64,
    background_overflow: u64,
    active_p50_ms: u64,
    active_p95_ms: u64,
    background_max_wait_ms: u64,
    background_completed: u64,
    expired: u64,
    peak_pending: usize,
}

#[derive(Clone, Copy)]
struct Running {
    finish: u64,
    priority: Priority,
}

fn simulate_family(
    queue_cap: usize,
    workers: usize,
    horizon_ms: u64,
    active_burst: usize,
    active_period_ms: u64,
    active_service_ms: u64,
    background_period_ms: u64,
    background_service_ms: u64,
    full_period_ms: u64,
    fast_period_ms: u64,
) -> FamilyResult {
    let mut pending: VecDeque<FamilyTask> = VecDeque::new();
    let mut running: Vec<Option<Running>> = vec![None; workers];
    let mut active_waits = Vec::new();
    let mut background_waits = Vec::new();
    let mut active_overflow = 0_u64;
    let mut background_overflow = 0_u64;
    let mut expired = 0_u64;
    let mut peak_pending = 0_usize;
    let mut events: Vec<(u64, usize, Priority, u64)> = Vec::new();
    let mut t = 0_u64;
    while t < horizon_ms {
        events.push((t, active_burst, Priority::ActiveClient, active_service_ms));
        if t % background_period_ms == 0 {
            events.push((t, 1, Priority::Background, background_service_ms));
        }
        if t % full_period_ms == 0 {
            events.push((t, 1, Priority::FullDiscovery, 1_200));
        }
        if t % fast_period_ms == 0 {
            events.push((t, 1, Priority::Fast, 400));
        }
        t += active_period_ms;
    }
    events.sort_by_key(|event| event.0);
    let mut event_index = 0_usize;
    let mut now = 0_u64;
    loop {
        while event_index < events.len() && events[event_index].0 <= now {
            let (at, count, priority, service) = events[event_index];
            event_index += 1;
            for _ in 0..count {
                // Аналогично queue_task_with_boundary: при заполненной очереди
                // вытесняется самый старый фон, иначе новая задача отклоняется.
                if pending.len() >= queue_cap {
                    if priority == Priority::Background {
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
                        if priority == Priority::ActiveClient {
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
                    if priority == Priority::Background {
                        background_overflow += 1;
                    } else {
                        active_overflow += 1;
                    }
                    continue;
                }
                let deadline = match priority {
                    Priority::Background => at + 15_000,
                    Priority::ActiveClient => at + 15_000,
                    Priority::FullDiscovery => at + 15_000,
                    Priority::Fast => at + 1_000,
                };
                pending.push_back(FamilyTask {
                    priority,
                    queued_at: at,
                    deadline,
                    service_ms: service,
                });
                peak_pending = peak_pending.max(pending.len());
            }
        }
        // Завершение задач.
        for slot in &mut running {
            if let Some(task) = slot
                && task.finish <= now
            {
                *slot = None;
            }
        }
        // Назначение новых задач на свободные слоты.
        loop {
            let background_busy = running
                .iter()
                .flatten()
                .any(|task| task.priority == Priority::Background);
            let Some(index) = pick_family_index(&pending, now, background_busy, 5_000) else {
                break;
            };
            let Some(slot) = running.iter().position(Option::is_none) else {
                break;
            };
            let task = pending.remove(index).expect("picked task");
            if task.deadline <= now {
                expired += 1;
                continue;
            }
            let wait = now.saturating_sub(task.queued_at);
            if task.priority == Priority::Background {
                background_waits.push(wait);
            } else if task.priority == Priority::ActiveClient {
                active_waits.push(wait);
            }
            running[slot] = Some(Running {
                finish: now + task.service_ms,
                priority: task.priority,
            });
        }
        let next_event = events.get(event_index).map_or(u64::MAX, |event| event.0);
        let next_finish = running
            .iter()
            .flatten()
            .map(|task| task.finish)
            .min()
            .unwrap_or(u64::MAX);
        let next = next_event.min(next_finish);
        if next == u64::MAX || next >= horizon_ms {
            break;
        }
        now = next.max(now);
    }
    active_waits.sort_unstable();
    background_waits.sort_unstable();
    FamilyResult {
        active_overflow,
        background_overflow,
        active_p50_ms: percentile(&active_waits, 50),
        active_p95_ms: percentile(&active_waits, 95),
        background_max_wait_ms: background_waits.iter().copied().max().unwrap_or(0),
        background_completed: background_waits.len() as u64,
        expired,
        peak_pending,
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
        let now = step as u64 * 10; // 100 запросов/с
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

fn simulate_starvation_bound() -> (u64, u64, u64) {
    let active = FamilyTask {
        priority: Priority::ActiveClient,
        queued_at: 20_000,
        deadline: 60_000,
        service_ms: 1,
    };
    let background = FamilyTask {
        priority: Priority::Background,
        queued_at: 0,
        deadline: 60_000,
        service_ms: 1,
    };
    let mut picked_at = None;
    let mut first_background_at = None;
    for now in (0..=20_000).step_by(1_000) {
        let mut pending = VecDeque::new();
        pending.push_back(background);
        pending.push_back(active);
        let index = pick_family_index(&pending, now, false, 5_000);
        if index == Some(0) && picked_at.is_none() {
            picked_at = Some(now);
        }
        if index == Some(0) && first_background_at.is_none() {
            first_background_at = Some(now);
        }
    }
    (
        picked_at.unwrap_or(20_000),
        first_background_at.unwrap_or(20_000),
        20_000,
    )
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
    let (tx, rx) = sync_channel::<u64>(capacity);
    let start = Instant::now();
    for index in 0..items as u64 {
        tx.try_send(index).expect("capacity reserved");
        if index as usize % capacity == capacity - 1 {
            for _ in 0..capacity {
                black_box(rx.try_recv().expect("queued item"));
            }
        }
    }
    tx.try_send(0).expect("one slot");
    black_box(rx.try_recv().expect("final item"));
    let elapsed = start.elapsed();
    let per_op = elapsed.as_secs_f64() * 1e9 / ((items * 2) as f64);
    (per_op, elapsed.as_secs_f64())
}

fn main() {
    let main_source = read_source("crates/r2o-controller/src/main.rs");
    let route_source = read_source("crates/r2o-controller/src/route_scope.rs");

    let early_queue = const_usize(&main_source, "R2O_EARLY_TCP_PROBE_QUEUE");
    let early_pending = const_usize(&main_source, "R2O_EARLY_TCP_PENDING_LIMIT");
    let early_fetch_ms = duration_ms(&main_source, "R2O_EARLY_TCP_FETCH_BUDGET");
    let confirm_ttl_ms = duration_ms(&main_source, "R2O_EARLY_TCP_CONFIRM_TTL");
    let family_queue = const_usize(&main_source, "R2O_FAMILY_RECOVERY_QUEUE");
    let family_workers = const_usize(&main_source, "R2O_FAMILY_RECOVERY_WORKERS");
    let family_candidates = const_usize(&main_source, "R2O_FAMILY_RECOVERY_CANDIDATES_CAP");
    let family_budget_ms = duration_ms(&main_source, "R2O_FAMILY_RECOVERY_BUDGET");
    let fast_budget_ms = duration_ms(&main_source, "R2O_FAST_FAMILY_BUDGET");
    let resume_cap = const_usize(&main_source, "R2O_DISCOVERY_RESUME_CAP");
    let resume_tried = const_usize(&main_source, "R2O_DISCOVERY_RESUME_TRIED_CAP");
    let route_cap = const_usize(&route_source, "R2O_ROUTE_SCOPE_CACHE_CAP");
    let route_ttl_ms = duration_ms(&route_source, "R2O_ROUTE_SCOPE_TTL");
    let route_pending = const_usize(&route_source, "R2O_ROUTE_SCOPE_PENDING_CAP");
    let own_batch = {
        let discovery_source = read_source("crates/r2o-controller/src/discovery.rs");
        const_usize(&discovery_source, "OWN_PLAN_BATCH")
    };
    let route_worker_queue = const_usize(&route_source, "R2O_ROUTE_SCOPE_WORKER_QUEUE");

    println!("PRODUCTION CONSTANTS");
    println!(
        "early_probe_queue={early_queue} early_pending_limit={early_pending} early_fetch_budget_ms={early_fetch_ms} confirm_ttl_ms={confirm_ttl_ms}"
    );
    println!(
        "family_queue={family_queue} family_workers={family_workers} family_candidates_cap={family_candidates} family_budget_ms={family_budget_ms} fast_budget_ms={fast_budget_ms}"
    );
    println!(
        "resume_cap={resume_cap} resume_tried_cap={resume_tried} route_cache_cap={route_cap} route_ttl_ms={route_ttl_ms} route_pending_cap={route_pending} route_worker_queue={route_worker_queue}"
    );

    println!("\nEARLY_PROBE_BURST burst=8 trials=2000");
    for cap in [1_usize, 2, 4, early_queue, 16, 32] {
        let r = simulate_early_bursts(cap, 8, 2000);
        println!(
            "cap={cap} accepted={} overflow={} p50_wait_ms={} p95_wait_ms={} peak={}",
            r.accepted, r.overflow, r.p50_wait_ms, r.p95_wait_ms, r.peak_outstanding
        );
    }

    println!("\nEARLY_PROBE_STEADY interval_ms=250 count=20000 (4 probes/s)");
    for cap in [1_usize, 2, 4, early_queue, 16, 32] {
        let r = simulate_early_steady(cap, 250, 20_000);
        println!(
            "cap={cap} accepted={} overflow={} p50_wait_ms={} p95_wait_ms={} peak={}",
            r.accepted, r.overflow, r.p50_wait_ms, r.p95_wait_ms, r.peak_outstanding
        );
    }

    println!("\nPENDING_CONFIRMATIONS rate=6/s ttl_ms={confirm_ttl_ms} horizon_s=120");
    for limit in [8_usize, 16, 32, early_pending, 128] {
        let r = simulate_pending_confirmations(limit, 6, 120);
        println!(
            "limit={limit} accepted={} evicted={} peak={}",
            r.accepted, r.evicted, r.peak
        );
    }

    println!(
        "\nFAMILY_RECOVERY workers={family_workers} horizon_s=120 burst=5 service=150ms period=1500ms bg_period=3000ms bg_service=700ms full_period=6000ms fast_period=4000ms"
    );
    for cap in [2_usize, 4, family_queue, 16] {
        let r = simulate_family(
            cap,
            family_workers,
            120_000,
            5,
            1500,
            150,
            3000,
            700,
            6000,
            4000,
        );
        println!(
            "cap={cap} active_overflow={} bg_overflow_or_evict={} active_p50_ms={} active_p95_ms={} bg_completed={} bg_max_wait_ms={} expired={} peak_pending={}",
            r.active_overflow,
            r.background_overflow,
            r.active_p50_ms,
            r.active_p95_ms,
            r.background_completed,
            r.background_max_wait_ms,
            r.expired,
            r.peak_pending
        );
    }

    println!(
        "\nCANDIDATE_MERGE source_batch={own_batch} batches=3 worst_case_unique={}",
        own_batch * 3
    );
    for cap in [8_usize, 12, 16, family_candidates, 32] {
        let (retained, dropped) = simulate_candidate_merge(cap, 3, own_batch);
        println!("cap={cap} retained={retained} dropped={dropped}");
    }
    let (background_pick_at, _, bound) = simulate_starvation_bound();
    println!(
        "\nAGING_STARVATION_BOUND background_pick_at_ms={background_pick_at} bound_ms={bound} aging_step_ms=5000 aging_max_steps=4"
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
