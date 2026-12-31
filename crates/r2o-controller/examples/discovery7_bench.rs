use r2o_controller::classify::{
    ClassifyCheckpoint, ClassifyOptions, ProbeBackend, ProbeError, ProbeOutcome, ProbeRequest,
    Trigger, run_with_backend_progress,
};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct FixedBackend {
    outcome: ProbeOutcome,
    probes: usize,
}

impl ProbeBackend for FixedBackend {
    fn probe(&mut self, _request: ProbeRequest<'_>) -> Result<bool, ProbeError> {
        self.probes += 1;
        Ok(self.outcome == ProbeOutcome::Accepted)
    }

    fn probe_outcome(&mut self, _request: ProbeRequest<'_>) -> Result<ProbeOutcome, ProbeError> {
        self.probes += 1;
        Ok(self.outcome)
    }
}

fn tls_trigger(sni: &str, mutate_random: u8) -> Option<Trigger> {
    let mut hello = r2o_controller::hello::modern_client_hello(sni).ok()?;
    if mutate_random != 0 && hello.len() >= 43 {
        for byte in &mut hello[11..43] {
            *byte ^= mutate_random;
        }
    }
    Trigger::tls_client_hello(sni, &hello).ok()
}

fn percentile(sorted: &[Duration], numerator: usize, denominator: usize) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let index = ((sorted.len() - 1) * numerator) / denominator;
    sorted[index]
}

fn dns_message() -> (Vec<u8>, Vec<u8>, &'static str) {
    let origin = "service.example";
    let first = "first.edge.example";
    let second = "second.edge.example";
    let query = r2o_core::dns::build_a_query(19, origin).unwrap();
    let name_wire = |name: &str| -> Vec<u8> {
        let mut wire = Vec::new();
        for label in name.split('.') {
            wire.push(label.len() as u8);
            wire.extend_from_slice(label.as_bytes());
        }
        wire.push(0);
        wire
    };
    let mut wire = query.clone();
    wire[2] = 0x81;
    wire[3] = 0x80;
    wire[6..8].copy_from_slice(&3_u16.to_be_bytes());
    let records: [(&str, u16, Vec<u8>, u32); 3] = [
        (origin, 5, name_wire(first), 30),
        (first, 5, name_wire(second), 20),
        (second, 1, vec![192, 0, 2, 55], 120),
    ];
    for (owner, kind, value, ttl) in records {
        wire.extend(name_wire(owner));
        wire.extend_from_slice(&kind.to_be_bytes());
        wire.extend_from_slice(&[0, 1]);
        wire.extend_from_slice(&ttl.to_be_bytes());
        wire.extend_from_slice(&(value.len() as u16).to_be_bytes());
        wire.extend_from_slice(&value);
    }
    (wire, query, origin)
}

fn main() {
    let rounds: usize = std::env::var("R2O_DISCOVERY7_ROUNDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(2000);
    let dns_iters: usize = std::env::var("R2O_DISCOVERY7_DNS_ITERS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(20_000);
    let first = tls_trigger("profile.example", 0).expect("tls trigger");
    let second = tls_trigger("profile.example", 0x5a).expect("tls trigger");

    let mut times = Vec::with_capacity(rounds);
    let mut total_probes = 0_usize;
    for _ in 0..rounds {
        let checkpoint = Arc::new(Mutex::new(ClassifyCheckpoint::default()));
        let options = ClassifyOptions {
            repeats: 1,
            confirm_clear: false,
            full_detect_semantics: true,
            probe_limit: 1,
            run_checkpoint: Some(Arc::clone(&checkpoint)),
            ..ClassifyOptions::default()
        };
        let mut backend = FixedBackend {
            outcome: ProbeOutcome::Accepted,
            probes: 0,
        };
        let _ = run_with_backend_progress(
            "192.0.2.20:443",
            &first,
            options.clone(),
            &mut backend,
            &mut |_, _, _, _| {},
        );
        let mut _resumed = FixedBackend {
            outcome: ProbeOutcome::Accepted,
            probes: 0,
        };
        let start = Instant::now();
        let result = run_with_backend_progress(
            "192.0.2.20:443",
            &second,
            ClassifyOptions {
                run_checkpoint: Some(checkpoint),
                ..options
            },
            &mut _resumed,
            &mut |_, _, _, _| {},
        );
        times.push(start.elapsed());
        total_probes += result.probes;
    }
    times.sort();
    let total: Duration = times.iter().copied().sum();
    let avg = total / u32::try_from(rounds.max(1)).unwrap_or(u32::MAX);
    println!(
        "classify_resume rounds={} probes={} avg_ns={} p50_ns={} p95_ns={}",
        rounds,
        total_probes,
        avg.as_nanos(),
        percentile(&times, 1, 2).as_nanos(),
        percentile(&times, 95, 100).as_nanos(),
    );

    let (wire, query, origin) = dns_message();
    let mut checksum = 0_usize;
    let start = Instant::now();
    for _ in 0..dns_iters {
        let parsed = r2o_core::dns::parse_address_reply_with_ttl(&wire, &query, origin).unwrap();
        checksum = checksum.wrapping_add(parsed.len());
    }
    let elapsed = start.elapsed();
    println!(
        "dns_parse iters={} checksum={} avg_ns={}",
        dns_iters,
        checksum,
        elapsed.as_nanos() / dns_iters.max(1) as u128,
    );
}
