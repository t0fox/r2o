#![cfg(unix)]

use r2o_controller::catalog::{
    Binding, BoxRecord, Catalog, DomainObservation, DomainState, GroupKey, Plan,
};
use r2o_core::control::{
    COMMAND_DEL_NAME, COMMAND_INSTALL_CATALOG_BINDING, COMMAND_SET_BYPASS, COMMAND_SET_NAME,
    SHAPE_MODERN, SHAPE_MODERN_TS, TCP_PROFILE_NO_TS,
};
use r2o_datapath::control::{ControlServer, NamePlans};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MODERN_PLAN_ID: &str = "11111111111111111111111111111111";
const WEAK_PLAN_ID: &str = "22222222222222222222222222222222";
const CDN_PLAN_ID: &str = "33333333333333333333333333333333";
const OTHER_PLAN_ID: &str = "44444444444444444444444444444444";

#[derive(Default)]
struct DatapathLog {
    plans: NamePlans,
    frames: Vec<(u16, Vec<u8>)>,
    failed_acks: Vec<(u16, u8)>,
    errors: Vec<String>,
}

impl DatapathLog {
    fn saw_name(&self, host: &str) -> bool {
        let host = host.as_bytes();
        let body_has_host = |body: &[u8]| {
            body.first()
                .is_some_and(|length| usize::from(*length) == host.len())
                && body.get(1..1 + host.len()) == Some(host)
        };
        self.frames.iter().any(|(kind, body)| {
            (*kind == COMMAND_SET_NAME || *kind == r2o_core::control::COMMAND_SET_NAME_SCOPED)
                && body_has_host(body)
                || (*kind == COMMAND_INSTALL_CATALOG_BINDING
                    && r2o_core::control::decode_catalog_binding_install(body).is_some_and(
                        |(_, inner_kind, payload)| {
                            (inner_kind == COMMAND_SET_NAME
                                || inner_kind == r2o_core::control::COMMAND_SET_NAME_SCOPED)
                                && body_has_host(payload)
                        },
                    ))
        })
    }

    fn saw_bypass(&self, host: &str) -> bool {
        let host = host.as_bytes();
        self.frames.iter().any(|(kind, body)| {
            (*kind == COMMAND_SET_BYPASS || *kind == r2o_core::control::COMMAND_SET_BYPASS_SCOPED)
                && body
                    .first()
                    .is_some_and(|length| usize::from(*length) == host.len())
                && body.get(1..1 + host.len()) == Some(host)
        })
    }

    fn selected_id(&self, host: &str) -> Option<[u8; 16]> {
        self.selected_id_at(host, endpoint_for_host(host))
    }

    fn selected_id_at(&self, host: &str, endpoint: &str) -> Option<[u8; 16]> {
        self.selected_id_at_profile(host, endpoint, false)
    }

    fn selected_id_at_profile(
        &self,
        host: &str,
        endpoint: &str,
        timestamps: bool,
    ) -> Option<[u8; 16]> {
        self.plans
            .select(&tcp_client_hello_at_profile(host, endpoint, timestamps))
            .map(|plan| plan.id)
    }
}

fn endpoint_for_host(host: &str) -> &'static str {
    match host {
        "blocked.example.com" => "198.51.100.10:443",
        "cdn.example.com" => "198.51.100.20:443",
        "weak.example.com" => "198.51.100.11:443",
        "other.example.com" => "198.51.100.30:443",
        "http-403.example.com" => "198.51.100.40:443",
        "http-404.example.com" => "198.51.100.41:443",
        "http-503.example.com" => "198.51.100.42:443",
        _ => panic!("нет тестового endpoint для {host}"),
    }
}

struct DatapathHarness {
    socket: PathBuf,
    stop: Arc<AtomicBool>,
    log: Arc<Mutex<DatapathLog>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl DatapathHarness {
    fn start(directory: &Path) -> Self {
        let socket = directory.join("control.sock");
        let server = ControlServer::open(&socket, u16::MAX as u32).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let log = Arc::new(Mutex::new(DatapathLog::default()));
        let thread_stop = Arc::clone(&stop);
        let thread_log = Arc::clone(&log);
        let thread = thread::spawn(move || {
            let mut server = server;
            while !thread_stop.load(Ordering::Relaxed) {
                match server.poll() {
                    Ok(frames) => {
                        for frame in frames {
                            let ack = {
                                let mut state = thread_log.lock().unwrap();
                                state.frames.push((frame.kind, frame.body.to_vec()));
                                let ack = state.plans.handle(&frame);
                                if !ack.ok {
                                    state.failed_acks.push((frame.kind, ack.reason));
                                }
                                ack
                            };
                            if let Err(error) = server.send_ack(ack) {
                                thread_log
                                    .lock()
                                    .unwrap()
                                    .errors
                                    .push(format!("send_ack: {error}"));
                                break;
                            }
                        }
                    }
                    Err(error) => {
                        thread_log
                            .lock()
                            .unwrap()
                            .errors
                            .push(format!("poll: {error}"));
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(1));
            }
        });
        Self {
            socket,
            stop,
            log,
            thread: Some(thread),
        }
    }

    fn log(&self) -> Arc<Mutex<DatapathLog>> {
        Arc::clone(&self.log)
    }

    fn finish(mut self) -> Arc<Mutex<DatapathLog>> {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
        let log = Arc::clone(&self.log);
        let mut state = log.lock().unwrap();
        assert!(state.errors.is_empty(), "{:?}", state.errors);
        let failed = std::mem::take(&mut state.failed_acks);
        drop(state);
        assert!(failed.is_empty(), "failed control acks: {failed:?}");
        log
    }
}

fn controller_binary() -> PathBuf {
    let built = PathBuf::from(env!("CARGO_BIN_EXE_r2o-controller"));
    if built.is_file() {
        return built;
    }
    // Локальный QEMU-прогон кладёт собранный контроллер рядом с тестовым корнем.
    let fallback = PathBuf::from("/r2o-controller");
    assert!(
        fallback.is_file(),
        "r2o-controller binary is missing: {} and {}",
        built.display(),
        fallback.display()
    );
    fallback
}

fn run_controller(arguments: &[&str], log: &Arc<Mutex<DatapathLog>>, frames: usize) -> Output {
    let output = Command::new(controller_binary())
        .args(arguments)
        .output()
        .unwrap();
    wait_for_frames(log, frames);
    output
}

fn wait_for_frames(log: &Arc<Mutex<DatapathLog>>, expected: usize) {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if log.lock().unwrap().frames.len() >= expected {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "controller did not deliver {expected} control frames"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

fn wait_for(log: &Arc<Mutex<DatapathLog>>, condition: impl Fn(&DatapathLog) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if condition(&log.lock().unwrap()) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "controller did not reach the expected runtime state"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

fn spawn_serve(
    socket: &Path,
    catalog: &Path,
    log: &Arc<Mutex<DatapathLog>>,
    condition: impl Fn(&DatapathLog) -> bool,
) -> Child {
    let mut child = Command::new(controller_binary())
        .args([
            "--serve",
            socket.to_str().unwrap(),
            catalog.to_str().unwrap(),
            "--no-diagnostics",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition(&log.lock().unwrap()) {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("r2o-controller --serve exited early: {status}");
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let state = log.lock().unwrap();
            let kinds = state
                .frames
                .iter()
                .map(|(kind, _)| format!("{kind:#06x}"))
                .collect::<Vec<_>>();
            panic!(
                "r2o-controller --serve did not apply the catalog: kinds={kinds:?} failed={:?} blocked={:?} cdn={:?} weak={:?}",
                state.failed_acks,
                state.selected_id("blocked.example.com"),
                state.selected_id("cdn.example.com"),
                state.selected_id("weak.example.com"),
            );
        }
        thread::sleep(Duration::from_millis(5));
    }
    child
}

fn stop_child(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .max(1) as i64
}

fn plan(id: &str) -> Plan {
    Plan {
        id: id.into(),
        proto: "tls".into(),
        text: format!("r2o-plan 1 11\nid {id}\nproto tcp tls\nsplit sni_middle +0\n").into(),
        added: now_secs() - 120,
        successes: 2,
        enabled: true,
    }
}

fn binding(
    host: &str,
    plan_id: &str,
    endpoint: &str,
    level: i32,
    verified_by: u8,
    input: u8,
) -> Binding {
    Binding {
        kind: "name".into(),
        target: host.into(),
        plan_id: plan_id.into(),
        level,
        confirmed: now_secs() - 60,
        successes: if level >= 3 { 2 } else { 1 },
        enabled: true,
        endpoint: endpoint.into(),
        transport: 6,
        family: 4,
        shape: SHAPE_MODERN,
        tcp_profile: 0,
        verified_by,
        input,
        probe_path: "/".into(),
        ..Binding::default()
    }
}

fn direct_clear(host: &str) -> DomainObservation {
    DomainObservation {
        name: host.into(),
        endpoint: endpoint_for_host(host).into(),
        key: GroupKey {
            transport: 6,
            family: 4,
            shape: SHAPE_MODERN,
            probe_path: "/".into(),
            client_profile: u16::from(TCP_PROFILE_NO_TS),
            ..GroupKey::default()
        },
        evidence: 2,
        at: now_secs() - 30,
        ..DomainObservation::default()
    }
}

fn write_catalog(path: &Path, catalog: &Catalog) {
    catalog.save_atomic(path, now_secs()).unwrap();
}

fn base_catalog(direct_hosts: &[&str]) -> Catalog {
    let mut domain = DomainState::default();
    for host in direct_hosts {
        domain.learn(direct_clear(host)).unwrap();
    }
    Catalog {
        boxes: vec![
            BoxRecord {
                id: "box-blocked".into(),
                created: now_secs() - 100,
                updated: now_secs() - 60,
                plans: vec![plan(MODERN_PLAN_ID)],
                bindings: vec![binding(
                    "blocked.example.com",
                    MODERN_PLAN_ID,
                    "198.51.100.10:443",
                    3,
                    1,
                    1,
                )],
                ..BoxRecord::default()
            },
            BoxRecord {
                id: "box-cdn".into(),
                created: now_secs() - 100,
                updated: now_secs() - 60,
                plans: vec![plan(CDN_PLAN_ID)],
                bindings: vec![binding(
                    "cdn.example.com",
                    CDN_PLAN_ID,
                    "198.51.100.20:443",
                    3,
                    1,
                    1,
                )],
                ..BoxRecord::default()
            },
            BoxRecord {
                id: "box-weak".into(),
                created: now_secs() - 100,
                updated: now_secs() - 60,
                plans: vec![plan(WEAK_PLAN_ID)],
                bindings: vec![binding(
                    "weak.example.com",
                    WEAK_PLAN_ID,
                    "198.51.100.11:443",
                    2,
                    5,
                    2,
                )],
                ..BoxRecord::default()
            },
        ],
        domain_state: Some(domain),
        ..Catalog::default()
    }
}

fn tcp_client_hello_at_profile(host: &str, endpoint: &str, timestamps: bool) -> Vec<u8> {
    let endpoint: std::net::SocketAddr = endpoint.parse().unwrap();
    let std::net::IpAddr::V4(destination) = endpoint.ip() else {
        panic!("тестовый пакет поддерживает IPv4 endpoint");
    };
    let host = host.as_bytes();
    let mut server_name = Vec::with_capacity(host.len() + 5);
    server_name.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
    server_name.push(0);
    server_name.extend_from_slice(&(host.len() as u16).to_be_bytes());
    server_name.extend_from_slice(host);

    let mut extensions = Vec::new();
    extensions.extend_from_slice(&[0, 0]);
    extensions.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&server_name);
    extensions.extend_from_slice(&[0, 43, 0, 3, 2, 3, 4]);

    let mut hello = vec![0x03, 0x03];
    hello.extend_from_slice(&[0x42; 32]);
    hello.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 0x01, 0x00]);
    hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hello.extend_from_slice(&extensions);

    let mut handshake = vec![1_u8];
    handshake.extend_from_slice(&[
        ((hello.len() >> 16) & 0xff) as u8,
        ((hello.len() >> 8) & 0xff) as u8,
        (hello.len() & 0xff) as u8,
    ]);
    handshake.extend_from_slice(&hello);

    let mut payload = vec![0x16, 0x03, 0x01];
    payload.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    payload.extend_from_slice(&handshake);

    let options: &[u8] = if timestamps {
        &[1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2]
    } else {
        &[]
    };
    let payload_offset = 40 + options.len();
    let mut packet = vec![0_u8; payload_offset + payload.len()];
    packet[0] = 0x45;
    let total = packet.len() as u16;
    packet[2..4].copy_from_slice(&total.to_be_bytes());
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
    packet[16..20].copy_from_slice(&destination.octets());
    packet[20..22].copy_from_slice(&50_000_u16.to_be_bytes());
    packet[22..24].copy_from_slice(&endpoint.port().to_be_bytes());
    packet[32] = (((20 + options.len()) / 4) as u8) << 4;
    packet[33] = 0x18;
    packet[40..payload_offset].copy_from_slice(options);
    packet[payload_offset..].copy_from_slice(&payload);
    packet
}

fn temporary_directory(label: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!(
        "r2o-protection-rx-{label}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&directory).unwrap();
    directory
}

fn decode_plan_id(id: &str) -> [u8; 16] {
    let mut out = [0; 16];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&id[index * 2..index * 2 + 2], 16).unwrap();
    }
    out
}

fn plan_wire_records(id: &str) -> Vec<u8> {
    r2o_controller::plan_text::compile_text(&format!(
        "r2o-plan 1 11\nid {id}\nproto tcp tls\nsplit sni_middle +0\n"
    ))
    .unwrap()
}

fn handle_frame(plans: &mut NamePlans, bytes: Vec<u8>) {
    let mut frame = r2o_core::control::read_frame(&mut Cursor::new(bytes)).unwrap();
    if matches!(
        frame.kind,
        r2o_core::control::COMMAND_SET_BYPASS
            | r2o_core::control::COMMAND_DEL_BYPASS
            | r2o_core::control::COMMAND_SET_BYPASS_SCOPED
            | r2o_core::control::COMMAND_DEL_BYPASS_SCOPED
    ) {
        let mut body = frame.body.to_vec();
        body.extend_from_slice(&[0; 16]);
        frame = r2o_core::control::Frame {
            kind: frame.kind,
            body: body.into(),
        };
    }
    let ack = plans.handle(&frame);
    assert!(
        ack.ok,
        "control frame {:#06x} rejected: {}",
        frame.kind, ack.reason
    );
}

fn selected_plan_id(
    plans: &NamePlans,
    host: &str,
    endpoint: &str,
    timestamps: bool,
) -> Option<[u8; 16]> {
    plans
        .select(&tcp_client_hello_at_profile(host, endpoint, timestamps))
        .map(|plan| plan.id)
}

#[test]
fn datapath_scoped_name_bypass_keeps_endpoint_port_profile_wan_and_tcp_order() {
    use r2o_core::control::{
        encode_delete_bypass_scoped, encode_delete_name_scoped, encode_set_bypass_scoped,
        encode_set_name, encode_set_name_scoped, encode_set_network_scope, tcp_order_plan_key,
    };

    let host = "scope.example.com";
    let plan_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let plan_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let endpoint_a: std::net::SocketAddr = "198.51.100.10:443".parse().unwrap();
    let endpoint_b: std::net::SocketAddr = "198.51.100.11:443".parse().unwrap();
    let other_port = "198.51.100.10:8443";
    let network_a = 0x1111_2222_3333_4444_u64;
    let network_b = 0x5555_6666_7777_8888_u64;

    let mut plans = NamePlans::default();
    handle_frame(
        &mut plans,
        encode_set_network_scope(endpoint_a, SHAPE_MODERN_TS, network_a).unwrap(),
    );
    handle_frame(
        &mut plans,
        encode_set_network_scope(endpoint_b, SHAPE_MODERN_TS, network_a).unwrap(),
    );

    let id_a = decode_plan_id(plan_a);
    let id_b = decode_plan_id(plan_b);
    let mut fresh = NamePlans::default();
    handle_frame(
        &mut fresh,
        encode_set_name(host, SHAPE_MODERN_TS, 4, &plan_wire_records(plan_a)).unwrap(),
    );
    let direct =
        encode_set_bypass_scoped(host, 6, SHAPE_MODERN_TS, 4, endpoint_a, 2, network_a).unwrap();
    handle_frame(&mut fresh, direct.clone());
    assert_eq!(
        selected_plan_id(&fresh, host, "198.51.100.10:443", true),
        None
    );
    assert_eq!(
        selected_plan_id(&fresh, host, "198.51.100.11:443", true),
        Some(id_a)
    );
    handle_frame(
        &mut fresh,
        encode_set_network_scope(endpoint_a, SHAPE_MODERN_TS, network_b).unwrap(),
    );
    handle_frame(&mut fresh, direct);
    assert_eq!(
        selected_plan_id(&fresh, host, "198.51.100.10:443", true),
        Some(id_a)
    );
    handle_frame(
        &mut plans,
        encode_set_name_scoped(
            host,
            SHAPE_MODERN_TS,
            4,
            endpoint_a,
            2,
            network_a,
            &plan_wire_records(plan_a),
        )
        .unwrap(),
    );
    handle_frame(
        &mut plans,
        encode_set_name_scoped(
            host,
            SHAPE_MODERN_TS,
            4,
            endpoint_b,
            2,
            network_a,
            &plan_wire_records(plan_b),
        )
        .unwrap(),
    );

    // Точный endpoint/порт/профиль/WAN: тот же hostname не получает чужой план.
    let a = "198.51.100.10:443";
    let b = "198.51.100.11:443";
    assert_eq!(selected_plan_id(&plans, host, a, true), Some(id_a));
    assert_eq!(selected_plan_id(&plans, host, b, true), Some(id_b));
    assert_eq!(
        selected_plan_id(&plans, host, other_port, true),
        None,
        "другой порт того же IP не получает план"
    );
    assert_eq!(
        selected_plan_id(&plans, host, a, false),
        None,
        "план профиля с TCP timestamps не применяется к потоку без timestamps"
    );

    // Смена WAN инвалидирует только точную область этого адреса.
    handle_frame(
        &mut plans,
        encode_set_network_scope(endpoint_a, SHAPE_MODERN_TS, network_b).unwrap(),
    );
    assert_eq!(
        selected_plan_id(&plans, host, a, true),
        None,
        "план другой WAN не применяется"
    );
    assert_eq!(
        selected_plan_id(&plans, host, b, true),
        Some(id_b),
        "соседний IP в прежней WAN сохраняет план"
    );
    handle_frame(
        &mut plans,
        encode_set_network_scope(endpoint_a, SHAPE_MODERN_TS, network_a).unwrap(),
    );
    assert_eq!(selected_plan_id(&plans, host, a, true), Some(id_a));

    // Точный SET_BYPASS рабочего endpoint не блокирует соседний endpoint и
    // не мешает scoped tcpord на нём.
    handle_frame(
        &mut plans,
        encode_set_bypass_scoped(host, 6, SHAPE_MODERN_TS, 4, endpoint_a, 2, network_a).unwrap(),
    );
    assert_eq!(
        selected_plan_id(&plans, host, a, true),
        None,
        "подтверждённый прямой проход блокирует только свой endpoint"
    );
    handle_frame(
        &mut plans,
        r2o_core::control::encode_set_volume_network_prefixes(&[(
            "198.51.100.0".parse().unwrap(),
            24,
        )])
        .unwrap(),
    );
    assert!(plans.has_early_tcp_candidate(
        Some(host.as_bytes()),
        r2o_core::addr::Address::new(endpoint_b.ip()),
        4,
        50000,
        443
    ));
    assert!(!plans.has_early_tcp_candidate(
        Some(host.as_bytes()),
        r2o_core::addr::Address::new(endpoint_a.ip()),
        4,
        50000,
        443
    ));
    assert_eq!(
        selected_plan_id(&plans, host, b, true),
        Some(id_b),
        "SET_BYPASS соседнего endpoint не блокирует план этого endpoint"
    );
    handle_frame(
        &mut plans,
        encode_delete_name_scoped(host, 6, SHAPE_MODERN_TS, 4, endpoint_b, 2, network_a).unwrap(),
    );
    assert_eq!(
        selected_plan_id(&plans, host, b, true),
        None,
        "scoped DEL_NAME удаляет только свою область"
    );
    // Ставим scoped tcpord на соседний endpoint при действующем bypass соседа.
    let tcpord_text = r2o_controller::tcp_order::MultiCutOrder::new(0, &[(1, 0)], &[2, 1])
        .unwrap()
        .recipe_text(endpoint_b, host, 1400)
        .unwrap();
    let tcpord_records = r2o_controller::plan_text::compile_text(&tcpord_text).unwrap();
    let tcpord_key = tcp_order_plan_key(endpoint_b, host.as_bytes()).unwrap();
    let wrong = encode_set_name_scoped(
        &tcpord_key,
        SHAPE_MODERN_TS,
        4,
        endpoint_a,
        2,
        network_a,
        &tcpord_records,
    )
    .unwrap();
    let frame = r2o_core::control::read_frame(&mut Cursor::new(wrong)).unwrap();
    assert!(!plans.handle(&frame).ok);
    handle_frame(
        &mut plans,
        encode_set_name(&tcpord_key, SHAPE_MODERN_TS, 4, &tcpord_records).unwrap(),
    );
    let selected = plans
        .select(&tcp_client_hello_at_profile(host, b, true))
        .expect("scoped tcpord должен выбираться при bypass соседнего endpoint");
    assert_eq!(
        selected
            .plan()
            .scoped_tls_target()
            .map(|(endpoint, host)| (endpoint, host.to_owned())),
        Some((endpoint_b, host.to_owned()))
    );
    assert_eq!(
        selected_plan_id(&plans, host, a, true),
        None,
        "рабочий endpoint остаётся под SET_BYPASS"
    );

    // Снятие точного bypass возвращает план только своему endpoint.
    handle_frame(
        &mut plans,
        encode_delete_bypass_scoped(host, 6, SHAPE_MODERN_TS, 4, endpoint_a, 2, network_a).unwrap(),
    );
    assert_eq!(selected_plan_id(&plans, host, a, true), Some(id_a));
    assert!(
        plans
            .select(&tcp_client_hello_at_profile(host, b, true))
            .is_some(),
        "снятие bypass соседа не затрагивает scoped tcpord"
    );
}

#[test]
fn real_controller_apply_catalog_keeps_working_cdn_bypass_and_weak_candidates() {
    let directory = temporary_directory("apply");
    let catalog_path = directory.join("catalog.json");
    let catalog = base_catalog(&["cdn.example.com"]);
    write_catalog(&catalog_path, &catalog);

    let harness = DatapathHarness::start(&directory);
    let log = harness.log();
    let output = run_controller(
        &[
            "--apply-catalog",
            harness.socket.to_str().unwrap(),
            catalog_path.to_str().unwrap(),
        ],
        &log,
        3,
    );
    assert!(
        output.status.success(),
        "r2o-controller apply-catalog failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("каталог обработан"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let state = harness.finish();
    let state = state.lock().unwrap();
    // Реально заблокированный сервис получает подтверждённый план.
    assert!(state.saw_name("blocked.example.com"));
    assert_eq!(
        state.selected_id("blocked.example.com"),
        Some(decode_plan_id(MODERN_PLAN_ID))
    );
    // Рабочий CDN защищён SET_BYPASS: план с другого endpoint не снимает защиту.
    assert!(state.saw_name("cdn.example.com"));
    assert!(state.saw_bypass("cdn.example.com"));
    assert_eq!(
        state.selected_id("cdn.example.com"),
        None,
        "прямой SET_BYPASS сильнее сохранённого плана другого адреса"
    );
    // Слабая TLS-only привязка уровня 2 не устанавливается даже после reload.
    assert!(!state.saw_name("weak.example.com"));
    assert_eq!(state.selected_id("weak.example.com"), None);
    assert_eq!(
        state.plans.r2o_plan_count(),
        2,
        "установлены только две подтверждённые привязки"
    );
    drop(state);

    let reloaded = Catalog::load(&catalog_path).unwrap();
    let bindings = reloaded
        .boxes
        .iter()
        .flat_map(|record| &record.bindings)
        .collect::<Vec<_>>();
    assert_eq!(bindings.len(), 3);
    assert!(bindings.iter().any(|binding| {
        binding.target == "weak.example.com" && binding.level == 2 && !binding.is_admitted()
    }));
    assert!(
        bindings
            .iter()
            .any(|binding| { binding.target == "blocked.example.com" && binding.is_admitted() })
    );
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn real_controller_scoped_hostname_survives_restart_with_working_neighbor_and_tcpord() {
    let directory = temporary_directory("scoped-restart");
    let catalog_path = directory.join("catalog.json");
    let host = "multi.example.com";
    let name_plan_id = "66666666666666666666666666666666";
    let tcpord_plan_id = "77777777777777777777777777777777";
    let endpoint_working = "198.51.100.50:443";
    let endpoint_name = "198.51.100.51:443";
    let endpoint_order = "198.51.100.52:443";
    let other_ip = "198.51.100.53:443";
    let tcpord_text = r2o_controller::tcp_order::MultiCutOrder::new(0, &[(1, 0)], &[2, 1])
        .unwrap()
        .recipe_text(endpoint_order.parse().unwrap(), host, 1400)
        .unwrap()
        .replace(
            "id 00000000000000000000000000000000",
            &format!("id {tcpord_plan_id}"),
        );
    let mut tcp_profile_binding = binding(host, name_plan_id, endpoint_name, 3, 1, 1);
    tcp_profile_binding.shape = SHAPE_MODERN;
    tcp_profile_binding.tcp_profile = 0;
    let tcpord_binding = Binding {
        kind: "tcpord".into(),
        target: host.into(),
        plan_id: tcpord_plan_id.into(),
        level: 3,
        confirmed: now_secs() - 60,
        successes: 2,
        enabled: true,
        port: 443,
        endpoint: endpoint_order.into(),
        transport: 6,
        family: 4,
        shape: SHAPE_MODERN_TS,
        tcp_profile: 2,
        verified_by: 1,
        input: 1,
        ..Binding::default()
    };
    let mut domain = DomainState::default();
    domain
        .learn(DomainObservation {
            name: host.into(),
            endpoint: endpoint_working.into(),
            key: GroupKey {
                transport: 6,
                family: 4,
                shape: SHAPE_MODERN,
                probe_path: "/".into(),
                client_profile: 2,
                ..GroupKey::default()
            },
            evidence: 2,
            at: now_secs() - 30,
            ..DomainObservation::default()
        })
        .unwrap();
    let catalog = Catalog {
        boxes: vec![
            BoxRecord {
                id: "box-scoped-name".into(),
                created: now_secs() - 100,
                updated: now_secs() - 60,
                plans: vec![plan(name_plan_id)],
                bindings: vec![tcp_profile_binding],
                ..BoxRecord::default()
            },
            BoxRecord {
                id: "box-scoped-order".into(),
                created: now_secs() - 100,
                updated: now_secs() - 60,
                plans: vec![Plan {
                    id: tcpord_plan_id.into(),
                    proto: "tls".into(),
                    text: tcpord_text.into(),
                    added: now_secs() - 120,
                    successes: 2,
                    enabled: true,
                }],
                bindings: vec![tcpord_binding],
                ..BoxRecord::default()
            },
        ],
        domain_state: Some(domain),
        ..Catalog::default()
    };
    write_catalog(&catalog_path, &catalog);

    for restart in 0..2 {
        let subdir = directory.join(format!("run-{restart}"));
        fs::create_dir(&subdir).unwrap();
        let active_path = subdir.join("catalog.json");
        write_catalog(&active_path, &catalog);
        fs::write(subdir.join(".r2o-direct-clear-regression-88c94d7"), b"1").unwrap();
        let harness = DatapathHarness::start(&subdir);
        let log = harness.log();
        let child = spawn_serve(&harness.socket, &active_path, &log, |state| {
            state.selected_id_at_profile(host, endpoint_order, true)
                == Some(decode_plan_id(tcpord_plan_id))
                && state.selected_id_at_profile(host, endpoint_name, false)
                    == Some(decode_plan_id(name_plan_id))
                && state.saw_bypass(host)
        });
        stop_child(child);
        let state = harness.finish();
        let state = state.lock().unwrap();
        assert_eq!(
            state.selected_id_at_profile(host, endpoint_working, true),
            None,
            "рабочий IP остаётся под точным SET_BYPASS (restart {restart})"
        );
        assert_eq!(
            state.selected_id_at_profile(host, endpoint_name, false),
            Some(decode_plan_id(name_plan_id)),
            "именной план применяется только к своему endpoint"
        );
        assert_eq!(
            state.selected_id_at_profile(host, endpoint_order, true),
            Some(decode_plan_id(tcpord_plan_id)),
            "scoped tcpord выбирается при рабочем соседнем endpoint"
        );
        assert_eq!(
            state.selected_id_at_profile(host, other_ip, false),
            None,
            "другой IP того же hostname не получает план"
        );
        assert_eq!(
            state.selected_id_at_profile(host, "198.51.100.52:8443", true),
            None,
            "другой порт не получает tcpord"
        );
        assert_eq!(
            state.selected_id_at_profile(host, endpoint_order, false),
            None,
            "другой TCP-профиль не получает tcpord"
        );
        drop(state);
        fs::remove_dir_all(&subdir).unwrap();
    }
    let reloaded = Catalog::load(&catalog_path).unwrap();
    assert!(
        reloaded
            .boxes
            .iter()
            .flat_map(|record| &record.bindings)
            .any(|binding| binding.kind == "tcpord"
                && binding.endpoint == endpoint_order
                && binding.tcp_profile == 2
                && binding.is_admitted())
    );
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn real_controller_catalog_order_keeps_working_cdn_and_blocked_host_plans() {
    for working_first in [false, true] {
        let label = if working_first {
            "order-working-first"
        } else {
            "order-blocked-first"
        };
        let directory = temporary_directory(label);
        let catalog_path = directory.join("catalog.json");
        let mut catalog = base_catalog(&["cdn.example.com"]);
        if working_first {
            // В base_catalog «рабочий» CDN идёт после заблокированного хоста.
            catalog.boxes.swap(0, 1);
        }
        write_catalog(&catalog_path, &catalog);
        let harness = DatapathHarness::start(&directory);
        let log = harness.log();
        let output = run_controller(
            &[
                "--apply-catalog",
                harness.socket.to_str().unwrap(),
                catalog_path.to_str().unwrap(),
            ],
            &log,
            3,
        );
        assert!(
            output.status.success(),
            "{label}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let state = harness.finish();
        let state = state.lock().unwrap();
        assert!(
            state.saw_name("blocked.example.com"),
            "{label}: заблокированный хост получает план"
        );
        assert_eq!(
            state.selected_id_at("blocked.example.com", "198.51.100.10:443"),
            Some(decode_plan_id(MODERN_PLAN_ID)),
            "{label}"
        );
        assert!(
            state.saw_bypass("cdn.example.com"),
            "{label}: рабочий CDN сохраняет SET_BYPASS"
        );
        assert_eq!(
            state.selected_id_at("cdn.example.com", "198.51.100.20:443"),
            None,
            "{label}: рабочий CDN не получает автоматический план"
        );
        assert!(!state.saw_name("weak.example.com"), "{label}");
        assert_eq!(state.plans.r2o_plan_count(), 2, "{label}");
        drop(state);
        fs::remove_dir_all(directory).unwrap();
    }
}

#[test]
fn real_controller_http_403_404_503_hosts_keep_bypass_and_do_not_install_weak_plans() {
    let directory = temporary_directory("http-errors");
    let catalog_path = directory.join("catalog.json");
    let hosts = [
        "http-403.example.com",
        "http-404.example.com",
        "http-503.example.com",
    ];
    let mut catalog = Catalog {
        boxes: Vec::new(),
        domain_state: Some(DomainState::default()),
        ..Catalog::default()
    };
    for (index, host) in hosts.iter().enumerate() {
        let id = format!("{:032x}", 0x5000_u128 + index as u128);
        catalog.boxes.push(BoxRecord {
            id: format!("box-{index}").into(),
            created: now_secs() - 100,
            updated: now_secs() - 60,
            plans: vec![plan(&id)],
            bindings: vec![binding(
                host,
                &id,
                &format!("198.51.100.{}:443", 40 + index),
                2,
                5,
                2,
            )],
            ..BoxRecord::default()
        });
        catalog
            .domain_state
            .as_mut()
            .unwrap()
            .learn(direct_clear(host))
            .unwrap();
    }
    write_catalog(&catalog_path, &catalog);

    let harness = DatapathHarness::start(&directory);
    let log = harness.log();
    let output = run_controller(
        &[
            "--apply-catalog",
            harness.socket.to_str().unwrap(),
            catalog_path.to_str().unwrap(),
        ],
        &log,
        hosts.len(),
    );
    assert!(
        output.status.success(),
        "r2o-controller apply-catalog failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let state = harness.finish();
    let state = state.lock().unwrap();
    for host in hosts {
        assert!(!state.saw_name(host), "слабый план не установлен: {host}");
        assert!(state.saw_bypass(host), "прямой ответ защищён: {host}");
        assert_eq!(state.selected_id(host), None, "{host}");
    }
    assert_eq!(state.plans.r2o_plan_count(), 0);
    drop(state);

    let reloaded = Catalog::load(&catalog_path).unwrap();
    assert_eq!(
        reloaded
            .boxes
            .iter()
            .flat_map(|record| &record.bindings)
            .filter(|binding| binding.level == 2 && !binding.is_admitted())
            .count(),
        hosts.len(),
        "слабые кандидаты остаются в каталоге для recheck"
    );
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn real_controller_serve_restart_reload_handles_ip_change_and_bypass_conflict() {
    let directory = temporary_directory("restart");
    let catalog_path = directory.join("catalog.json");
    let catalog = base_catalog(&["cdn.example.com"]);
    write_catalog(&catalog_path, &catalog);
    // Каталог уже пережил одноразовую очистку ошибочных DIRECT_CLEAR старой
    // редакции; его актуальные наблюдения должны сохраняться при restart.
    fs::write(directory.join(".r2o-direct-clear-regression-88c94d7"), b"1").unwrap();

    let first = DatapathHarness::start(&directory);
    let first_log = first.log();
    let first_child = spawn_serve(&first.socket, &catalog_path, &first_log, |log| {
        log.saw_name("blocked.example.com")
            && log.saw_bypass("cdn.example.com")
            && log.selected_id("blocked.example.com") == Some(decode_plan_id(MODERN_PLAN_ID))
    });
    stop_child(first_child);
    let first_state = first.finish();
    let first_state = first_state.lock().unwrap();
    assert_eq!(first_state.selected_id("cdn.example.com"), None);
    assert!(!first_state.saw_name("weak.example.com"));
    drop(first_state);

    // Смена IP и новая свежая проверка: старый DIRECT_CLEAR не переносится
    // на новый endpoint, а перепроверенный слабый кандидат так и остаётся слабым.
    let second_dir = directory.join("after-ip-change");
    fs::create_dir(&second_dir).unwrap();
    let second_catalog_path = second_dir.join("catalog.json");
    let mut changed = Catalog::load(&catalog_path).unwrap();
    changed.domain_state = Some(DomainState::default());
    for record in &mut changed.boxes {
        for binding in &mut record.bindings {
            if binding.target == "cdn.example.com" {
                binding.endpoint = "198.51.100.99:443".into();
                binding.confirmed = now_secs() - 5;
            }
        }
    }
    write_catalog(&second_catalog_path, &changed);
    fs::write(
        second_dir.join(".r2o-direct-clear-regression-88c94d7"),
        b"1",
    )
    .unwrap();

    let second = DatapathHarness::start(&second_dir);
    let second_log = second.log();
    let second_child = spawn_serve(&second.socket, &second_catalog_path, &second_log, |log| {
        log.saw_name("cdn.example.com")
            && log.selected_id_at("cdn.example.com", "198.51.100.99:443")
                == Some(decode_plan_id(CDN_PLAN_ID))
    });
    stop_child(second_child);
    let second_state = second.finish();
    let second_state = second_state.lock().unwrap();
    assert_eq!(
        second_state.selected_id_at("cdn.example.com", "198.51.100.99:443"),
        Some(decode_plan_id(CDN_PLAN_ID)),
        "после смены IP и свежей проверки план применяется к новому адресу"
    );
    assert!(!second_state.saw_bypass("cdn.example.com"));
    assert!(!second_state.saw_name("weak.example.com"));
    assert_eq!(second_state.selected_id("weak.example.com"), None);
    assert_eq!(
        second_state.selected_id("blocked.example.com"),
        Some(decode_plan_id(MODERN_PLAN_ID))
    );
    drop(second_state);
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn real_controller_recheck_removes_runtime_plan_and_reload_preserves_experience() {
    let directory = temporary_directory("recheck");
    let catalog_path = directory.join("catalog.json");
    let mut catalog = base_catalog(&[]);
    catalog.boxes.push(BoxRecord {
        id: "box-other".into(),
        created: now_secs() - 100,
        updated: now_secs() - 60,
        plans: vec![plan(OTHER_PLAN_ID)],
        bindings: vec![binding(
            "other.example.com",
            OTHER_PLAN_ID,
            "198.51.100.30:443",
            3,
            1,
            1,
        )],
        ..BoxRecord::default()
    });
    write_catalog(&catalog_path, &catalog);

    let harness = DatapathHarness::start(&directory);
    let log = harness.log();
    let apply = run_controller(
        &[
            "--apply-catalog",
            harness.socket.to_str().unwrap(),
            catalog_path.to_str().unwrap(),
        ],
        &log,
        3,
    );
    assert!(
        apply.status.success(),
        "{}",
        String::from_utf8_lossy(&apply.stderr)
    );
    wait_for(&log, |state| {
        state.selected_id("blocked.example.com") == Some(decode_plan_id(MODERN_PLAN_ID))
            && state.selected_id("other.example.com") == Some(decode_plan_id(OTHER_PLAN_ID))
    });

    let before_recheck = log.lock().unwrap().frames.len();
    let recheck = run_controller(
        &[
            "--recheck-name",
            harness.socket.to_str().unwrap(),
            "blocked.example.com",
            "4",
            "1",
            catalog_path.to_str().unwrap(),
        ],
        &log,
        before_recheck + 1,
    );
    assert!(
        recheck.status.success(),
        "r2o-controller recheck-name failed: {}",
        String::from_utf8_lossy(&recheck.stderr)
    );
    wait_for(&log, |state| {
        state.frames.iter().any(|(kind, _)| {
            *kind == COMMAND_DEL_NAME || *kind == r2o_core::control::COMMAND_DEL_NAME_SCOPED
        }) && state.selected_id("blocked.example.com").is_none()
    });
    let persisted = Catalog::load(&catalog_path).unwrap();
    let blocked = persisted
        .boxes
        .iter()
        .flat_map(|record| &record.bindings)
        .find(|binding| binding.target == "blocked.example.com")
        .unwrap();
    assert!(blocked.recheck_since.is_some());
    assert!(!blocked.is_admitted());
    assert!(
        persisted
            .boxes
            .iter()
            .flat_map(|r| &r.bindings)
            .any(|b| { b.target == "weak.example.com" && b.level == 2 })
    );
    assert!(
        persisted
            .boxes
            .iter()
            .flat_map(|r| &r.bindings)
            .any(|b| { b.target == "other.example.com" && b.is_admitted() })
    );

    // Повторная загрузка перепроверенной привязки не возвращает её в runtime,
    // но сохраняет подтверждённый опыт других целей и слабых кандидатов.
    let before_reload = log.lock().unwrap().frames.len();
    let reload = run_controller(
        &[
            "--apply-catalog",
            harness.socket.to_str().unwrap(),
            catalog_path.to_str().unwrap(),
        ],
        &log,
        before_reload + 2,
    );
    assert!(
        reload.status.success(),
        "{}",
        String::from_utf8_lossy(&reload.stderr)
    );
    wait_for(&log, |state| {
        state.frames.len() >= before_reload + 2
            && state.selected_id("other.example.com") == Some(decode_plan_id(OTHER_PLAN_ID))
    });
    let state = harness.finish();
    let state = state.lock().unwrap();
    assert_eq!(state.selected_id("blocked.example.com"), None);
    assert_eq!(state.selected_id("weak.example.com"), None);
    assert_eq!(
        state.selected_id("other.example.com"),
        Some(decode_plan_id(OTHER_PLAN_ID))
    );
    fs::remove_dir_all(directory).unwrap();
}
