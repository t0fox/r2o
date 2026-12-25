use r2o_controller::classify::{
    ClassifyOptions, TcpProbeBackend, Trigger, run_base_with_backend_progress,
};
use std::time::{Duration, Instant};

/// Запустите вручную с помощью --ignored --nocapture. Прослушиватель принимает рукопожатия TCP, но
/// никогда не отправляет данные приложения. Здесь нет поиска маршрута или привилегированного
/// SO_MARK.
#[test]
#[ignore = "uses IPv4/IPv6 loopback and real 2.5 s timeouts"]
fn video_direct_control_on_silent_loopback() {
    std::thread::scope(|s| {
        for addr in ["127.0.0.1:0", "[::1]:0"] {
            s.spawn(move || {
                let listener = std::net::TcpListener::bind(addr).unwrap();
                let endpoint = listener.local_addr().unwrap().to_string();
                let client = Trigger::tls13("rr3---sn-test.video.example").unwrap();
                let mut last = None;
                for n in 1..=3 {
                    let start = Instant::now();
                    let options = ClassifyOptions {
                        mark: Some(0),
                        repeats: 3,
                        timeout: Duration::from_millis(2500),
                        seed_whole: last,
                        allow_loopback: true,
                        ..Default::default()
                    };
                    let result = run_base_with_backend_progress(
                        &endpoint,
                        &client,
                        options,
                        &mut TcpProbeBackend,
                        &mut |_, _, _, _| {},
                    );
                    println!(
                        "{addr} n={n} shots={} ms={} blocked={}",
                        result.probes,
                        start.elapsed().as_millis(),
                        result.blocked
                    );
                    assert!(result.blocked);
                    assert_eq!(result.probes, if n == 1 { 3 } else { 1 });
                    last = result.seed_whole;
                }
            });
        }
    });
}
