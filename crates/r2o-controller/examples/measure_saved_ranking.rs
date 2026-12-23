use r2o_controller::catalog::{Binding, BoxRecord, Catalog, Plan};
use r2o_controller::discovery::outcomes::{
    Completion, Evidence, Observation, Outcomes, ProbeScope, ResultKind, plan_key, program_key,
};
use r2o_controller::discovery::plan_model::PlanParameters;
use r2o_controller::discovery::{DiscoveryTarget, OwnFirstBatches};
use std::hint::black_box;
use std::time::{Duration, Instant};

const NOW: u64 = 1_800_000_000;
const DAY: u64 = 86_400;
const SCOPE: ProbeScope = ProbeScope {
    path: [1; 16],
    port: 443,
    family: 4,
    shape: 1,
    profile: 1,
};

#[derive(Clone, Copy)]
struct Sample {
    successes: usize,
    days_old: u64,
    probes: usize,
    observed_ms: u64,
    task_ms: u32,
    completes: bool,
}

const fn sample(
    successes: usize,
    days_old: u64,
    probes: usize,
    observed_ms: u64,
    task_ms: u32,
    completes: bool,
) -> Sample {
    Sample {
        successes,
        days_old,
        probes,
        observed_ms,
        task_ms,
        completes,
    }
}

fn samples(profile: &str) -> [Sample; 8] {
    match profile {
        "empty" => [sample(0, 0, 1, 70, 90, true); 8],
        "uniform" => [sample(4, 0, 2, 70, 90, true); 8],
        "sparse" => [
            sample(1, 0, 2, 80, 90, true),
            sample(1, 0, 1, 1, 240, false),
            sample(1, 0, 2, 100, 120, true),
            sample(1, 1, 1, 40, 130, true),
            sample(1, 2, 3, 120, 150, true),
            sample(1, 3, 1, 20, 175, false),
            sample(1, 4, 2, 70, 110, true),
            sample(1, 5, 1, 15, 140, true),
        ],
        "mixed" => [
            sample(8, 5, 1, 310, 400, false),
            sample(4, 0, 1, 310, 320, true),
            sample(3, 1, 2, 65, 80, true),
            sample(2, 0, 4, 55, 115, true),
            sample(1, 0, 1, 2, 390, false),
            sample(2, 2, 2, 90, 150, true),
            sample(5, 3, 3, 95, 190, true),
            sample(1, 0, 1, 8, 250, true),
        ],
        "aged" => [
            sample(8, 6, 1, 3, 200, false),
            sample(4, 4, 1, 6, 240, false),
            sample(2, 0, 1, 80, 105, true),
            sample(5, 3, 4, 160, 300, false),
            sample(1, 0, 1, 5, 185, false),
            sample(2, 1, 2, 150, 170, true),
            sample(4, 8, 1, 8, 200, false),
            sample(2, 2, 1, 125, 155, true),
        ],
        _ => panic!("неизвестный профиль {profile}"),
    }
}

fn catalog(boxes: usize) -> Catalog {
    let boxes = (0..boxes)
        .map(|group| {
            let plans: Vec<_> = (0..8)
                .map(|i| Plan {
                    id: format!("{i}").into(),
                    proto: "tls".into(),
                    text: format!("proto tcp tls\nsplit hello_middle +{i}\norder forward\n").into(),
                    enabled: true,
                    successes: 12 - i,
                    ..Plan::default()
                })
                .collect();
            let bindings = plans
                .iter()
                .map(|plan| Binding {
                    kind: "name".into(),
                    target: "example.test".into(),
                    plan_id: plan.id.clone(),
                    enabled: true,
                    family: if group == 0 { 4 } else { 6 },
                    shape: SCOPE.shape,
                    tcp_profile: SCOPE.profile,
                    transport: 6,
                    level: 3,
                    successes: plan.successes,
                    ..Binding::default()
                })
                .collect();
            BoxRecord {
                id: format!("b{group}").into(),
                plans,
                bindings,
                ..BoxRecord::default()
            }
        })
        .collect();
    Catalog {
        boxes,
        ..Catalog::default()
    }
}

#[cfg(target_os = "linux")]
fn resources() -> (u64, u32) {
    let rss = std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut time) },
        0
    );
    (
        time.tv_sec as u64 * 1_000_000_000 + time.tv_nsec as u64,
        rss,
    )
}

#[cfg(not(target_os = "linux"))]
fn resources() -> (u64, u32) {
    panic!("для замеров CPU и памяти требуется Linux")
}

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [selector, profile, volume, groups, iterations] = args.as_slice() else {
        panic!("ожидаются селектор, профиль, объём истории, число групп и число повторов");
    };
    let recipes = selector == "recipes";
    assert!(recipes || selector == "plans");
    let volume: usize = volume.parse().unwrap();
    let groups: usize = groups.parse().unwrap();
    let iterations: u64 = iterations.parse().unwrap();
    assert!(volume <= 64 && groups > 0 && iterations > 0);
    let samples = samples(profile);
    let catalog = catalog(groups);
    let target = DiscoveryTarget {
        host: "example.test".into(),
        endpoint: "192.0.2.1:443".into(),
        family: SCOPE.family,
        shape: SCOPE.shape,
        tcp_profile: SCOPE.profile,
    };
    let descriptors: [PlanParameters; 8] = std::array::from_fn(|i| {
        serde_json::from_str(&format!(
            r#"{{"pace":{},"offset":0,"anchor":"middle","order":"mixed"}}"#,
            i + 1
        ))
        .unwrap()
    });
    let mut history = Outcomes::default();
    for (i, evidence) in samples.iter().enumerate() {
        let plan = &catalog.boxes[0].plans[i];
        for hit in 0..evidence.successes {
            Completion::new(Observation {
                scope: Some(SCOPE),
                plan: plan_key(&plan.id),
                program: program_key(&plan.text),
                target: 1,
                evidence: Evidence::new(ResultKind::Application, true, true),
                probes: evidence.probes,
                elapsed: Duration::from_millis(evidence.observed_ms),
            })
            .with_recipe(Some(descriptors[i]))
            .commit(
                &mut history,
                NOW - evidence.days_old * DAY - i as u64 - (evidence.successes - hit - 1) as u64,
            );
        }
    }
    let populated = history.diagnostics().records;
    for i in populated..volume {
        Completion::new(Observation {
            scope: Some(ProbeScope {
                port: 8443,
                ..SCOPE
            }),
            plan: i as u64 + 100,
            program: i as u64 + 200,
            target: 1,
            evidence: Evidence::new(ResultKind::Application, true, true),
            probes: 1,
            elapsed: Duration::from_millis(50),
        })
        .commit(&mut history, NOW);
    }
    assert_eq!(history.diagnostics().records, volume);

    let select_plans = |history: &Outcomes| {
        let ranking = history.ranking(SCOPE, 1, NOW);
        OwnFirstBatches::with_experience(&catalog, &target, false, None, &[], &[], Some(&ranking))
            .next_batch()
    };
    let (cpu_started, _) = resources();
    let started = Instant::now();
    for _ in 0..iterations {
        if recipes {
            black_box(history.preferred_recipe(Some(black_box(SCOPE)), 1, NOW)).ok();
        } else {
            black_box(select_plans(black_box(&history)));
        }
    }
    let wall = started.elapsed();
    let (cpu_ended, rss) = resources();
    let mut order = Vec::new();
    if recipes {
        history
            .preferred_recipe_with(Some(SCOPE), 1, NOW, |recipe| {
                order.push(
                    descriptors
                        .iter()
                        .position(|saved| *saved == recipe)
                        .unwrap(),
                );
                None::<()>
            })
            .ok();
    } else {
        order.extend(
            select_plans(&history)
                .iter()
                .map(|entry| entry.plan.id.parse::<usize>().unwrap()),
        );
    }
    let mut task_ms = 0;
    let mut attempts = 0;
    let mut complete = false;
    for &index in &order {
        attempts += 1;
        task_ms += samples[index].task_ms;
        if samples[index].completes {
            complete = true;
            break;
        }
    }
    let best = samples
        .iter()
        .filter(|entry| entry.completes)
        .map(|entry| entry.task_ms)
        .min();
    let best_first = order
        .first()
        .is_some_and(|&i| samples[i].completes && Some(samples[i].task_ms) == best);
    let diagnostics = history.diagnostics();
    let rows = if recipes {
        usize::from(diagnostics.recipe.last_rows)
    } else {
        diagnostics.records
    };
    println!(
        "{selector},{profile},{volume},{groups},{iterations},{:.2},{:.2},{rss},{},{rows},{attempts},{task_ms},{},{},{}",
        wall.as_nanos() as f64 / iterations as f64,
        (cpu_ended - cpu_started) as f64 / iterations as f64,
        diagnostics.recipe.state_bytes,
        u8::from(complete),
        u8::from(best_first),
        order.first().map_or("-".into(), |id| id.to_string()),
    );
}
