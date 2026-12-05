use super::*;
use std::net::TcpStream;
use std::time::{Duration, Instant};

#[test]
#[ignore = "root and NFQUEUE fixture: scripts/test-tcp-order-nfq.sh"]
fn tcp_order_nfq_lifecycle() {
    let mode = std::env::var("R2O_ORDER_TEST_PHASE").unwrap();
    let dir = PathBuf::from(std::env::var_os("R2O_ORDER_TEST_DIR").unwrap());
    let socket = dir.join("dp.sock");
    let path = dir.join("catalog.json");
    if mode == "install" {
        apply_catalog(socket, path).unwrap();
        return;
    }
    let new_target = matches!(
        mode.as_str(),
        "prepare-new" | "recipe" | "without-recipe" | "lan-request"
    );
    let (host, endpoint, hello_file, ranges_file) = if new_target {
        (
            "followup.example.net",
            "198.51.100.3:18443",
            "hello-new",
            "ranges-new",
        )
    } else {
        ("order.example.com", "198.51.100.2:18443", "hello", "ranges")
    };
    let target = r2o_controller::discovery::DiscoveryTarget {
        host: host.into(),
        endpoint: endpoint.into(),
        family: 4,
        shape: SHAPE_MODERN,
        tcp_profile: control::TCP_PROFILE_TS,
    };
    if matches!(mode.as_str(), "prepare" | "prepare-new") {
        for _ in 0..16 {
            let mut tls = r2o_controller::r2o_tls::r2o_tls_client_connection(
                &target.host,
                false,
                Some(640),
                rustls::RootCertStore::empty(),
            )
            .unwrap();
            let mut hello = Vec::new();
            tls.write_tls(&mut hello).unwrap();
            let sni = r2o_core::tls::complete_sni(&hello).unwrap();
            if sni.end < hello.len() {
                std::fs::write(dir.join(hello_file), hello).unwrap();
                std::fs::write(
                    dir.join(ranges_file),
                    format!("{} {}\n", sni.start + 1, sni.end),
                )
                .unwrap();
                return;
            }
        }
        panic!("fixture could not prepare a measurable ClientHello");
    }
    let hello = std::fs::read(dir.join(hello_file)).unwrap();
    let sni = r2o_core::tls::complete_sni(&hello).unwrap();
    if matches!(mode.as_str(), "reuse" | "lan-request") {
        if mode == "reuse" {
            let catalog = Catalog::load(&path).unwrap();
            let saved = catalog
                .boxes
                .iter()
                .find(|record| record.bindings.iter().any(|b| b.kind == "tcpord"))
                .unwrap();
            assert_eq!(saved.bindings[0].port, 18443);
            assert!(saved.plans[0].text.contains("order 1,3,2"));
            if let Some(legacy) = std::env::var_os("R2O_ORDER_TEST_LEGACY") {
                let output = std::process::Command::new(legacy)
                    .args(["--mark-recheck", "absent.example", "4", "1"])
                    .arg(&path)
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                assert_eq!(Catalog::load(&path).unwrap(), catalog);
                println!("TCP order: previous controller read and rewrote the catalog");
            }
            apply_catalog(socket, path).unwrap();
        }
        let began = Instant::now();
        let destination: std::net::SocketAddr = target.endpoint.parse().unwrap();
        let stream = TcpStream::connect_timeout(&destination, Duration::from_secs(3)).unwrap();
        if mode == "lan-request" {
            assert_eq!(stream.local_addr().unwrap().ip().to_string(), "203.0.113.2");
        }
        let options = r2o_controller::fetch::FetchOptions {
            name: target.host,
            ip: Some(destination.ip()),
            port: destination.port(),
            path: "/".into(),
            deadline: Duration::from_secs(4),
            tls12: false,
            wire_len: Some(hello.len()),
            mark: None,
        };
        let result = r2o_controller::fetch::fetch_tcp_order(
            &options,
            stream,
            hello.len(),
            sni.start,
            r2o_controller::fetch::R2oFetchEncoding::Identity,
        );
        assert!(
            result
                .as_ref()
                .is_ok_and(|fetch| { r2o_named_https_verified(fetch) && fetch.body_bytes == 9 }),
            "{result:?}"
        );
        println!(
            "TCP order: {mode}, complete named HTTPS in {} ms",
            began.elapsed().as_millis()
        );
        return;
    }
    let cut = sni.start + 1;
    let measured = format!(
        "r2o-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\nwire detect-tcp-v1\nsegment 1400\nsplit payload_start +{cut}\norder forward\n"
    );
    let experiment =
        r2o_controller::tcp_order::Experiment::from_measured(&target, &hello, &measured, 1500)
            .unwrap();
    let (commands, receiver) = mpsc::sync_channel(4);
    let mark = Some(291);
    let (mut persistence, outcomes) =
        discovery_outcomes::Persistence::load(&path, None, Instant::now());
    if new_target {
        let catalog = Catalog::load(&path).unwrap();
        assert!(
            catalog
                .boxes
                .iter()
                .all(|record| { record.bindings.iter().all(|b| b.target != target.host) })
        );
        let empty_history = mode == "without-recipe"
            && std::env::var("R2O_ORDER_TEST_EMPTY_HISTORY").as_deref() == Ok("1");
        assert_eq!(outcomes.diagnostics().records, usize::from(!empty_history));
    }
    let mut probes = 0;
    let started = Instant::now();
    let routes = R2oDiscoveryRouteChecks::default();
    let lookup_route = || r2o_local_probe_scope(&target, mark);
    let begin = || routes.sample(lookup_route);
    let outcomes = std::sync::Mutex::new(outcomes);
    let ready_events = std::env::var("R2O_ORDER_TEST_READY_EVENTS")
        .ok()
        .map(|value| value.parse::<usize>().unwrap())
        .unwrap_or(0);
    assert!(ready_events <= 16);
    let result = std::thread::scope(|scope| {
        let catalog_path = &path;
        let service = scope.spawn(move || {
            let mut client = ControlClient::connect(socket).unwrap();
            let mut catalog = Arc::new(Catalog::default());
            let mut last_trial = None;
            while let Ok(command) = receiver.recv() {
                if ready_events != 0
                    && let HttpSearchCommand::CollectApplied { trial_id, .. } = &command
                    && last_trial != Some(*trial_id)
                {
                    last_trial = Some(*trial_id);
                    // Ready IPC frames for unrelated trials, without additional network traffic.
                    let mut other_trial = *trial_id;
                    other_trial[0] ^= 1;
                    let key = r2o_ask_flow_key(
                        "192.0.2.25".parse().unwrap(),
                        41200,
                        "198.51.100.30:443".parse().unwrap(),
                    );
                    for sequence in 1..=ready_events {
                        let event = control::AppliedEvent {
                            key,
                            plan_id: [0xfe; 16],
                            trial_id: other_trial,
                            execution_id: sequence as u64,
                            binding: control::BindingContext {
                                generation: 1,
                                kind: 1,
                                family: 4,
                                shape: SHAPE_MODERN,
                                temporary: true,
                                epoch: [1; 16],
                            },
                        };
                        let frame =
                            encode_frame(control::EVENT_APPLIED, &event.event_body().unwrap())
                                .unwrap();
                        client.input.0.extend_from_slice(&frame);
                    }
                }
                client
                    .service_http_search_command(command, &mut catalog, catalog_path, None)
                    .unwrap();
            }
            client
        });
        let record =
            |text: &str,
             fetch: &Result<r2o_controller::fetch::FetchResult, String>,
             applied: bool,
             evidence: R2oCandidateTrialEvidence,
             probes: usize,
             started: Instant,
             route: Option<discovery_outcomes::ProbeScope>,
             recipe: Option<r2o_controller::discovery::plan_model::PlanParameters>| {
                let result = r2o_discovery_attempt_result(fetch, applied, evidence, true);
                let scope = routes.confirm(route, lookup_route);
                let id = r2o_catalog_plan_id(text).unwrap();
                discovery_outcomes::Completion::for_candidate(
                    discovery_outcomes::Observation {
                        scope,
                        plan: 0,
                        program: 0,
                        target: 0,
                        evidence: Evidence::new(result, applied, evidence.transport_established),
                        probes,
                        elapsed: started.elapsed(),
                    },
                    &id,
                    text,
                    &target,
                    control::r2o_link_shape_tcp_context(target.shape, target.tcp_profile()),
                )
                .with_recipe(recipe)
                .commit(&mut outcomes.lock().unwrap(), r2o_outcome_wall_time());
            };
        let mut saved_selection = recipe_use::Selection::default();
        let saved_recipe = new_target
            .then(|| {
                r2o_preferred_discovery_recipe(
                    &outcomes,
                    &target,
                    &hello,
                    1500,
                    &[],
                    &mut saved_selection,
                    begin,
                )
            })
            .flatten();
        if new_target {
            println!(
                "FOLLOWUP_RECIPE_SELECTION mode={mode} {}",
                serde_json::to_string(&saved_selection).unwrap()
            );
        }
        if mode == "recipe" {
            let (recipe, text, route) = saved_recipe.expect("persisted compatible recipe");
            let R2oCandidateTrial {
                result: fetch,
                applied,
                probes: attempts,
                evidence,
            } = r2o_run_discovery_candidate_trial_with_progress(
                &target,
                &text,
                "/",
                mark,
                mark,
                &commands,
                Some(&hello),
                Some(true),
                false,
                None,
                &std::sync::Mutex::new(r2o_controller::r2o_resource::R2oResourceMemory::default()),
                2,
                None,
                r2o_controller::fetch::r2o_verification_encoding("/"),
                false,
                R2oCandidateTrialPolicy::until(
                    &AtomicBool::new(false),
                    started + Duration::from_secs(28),
                )
                .single(),
                false,
                None,
                &mut |_, _, _, _| {},
            );
            assert_eq!(
                r2o_discovery_attempt_result(&fetch, applied, evidence, true),
                discovery_outcomes::ResultKind::Application,
                "{fetch:?}"
            );
            probes = attempts;
            record(
                &text,
                &fetch,
                applied,
                evidence,
                probes,
                started,
                Some(route),
                Some(recipe),
            );
            drop(commands);
            return Some((text, fetch.unwrap(), service.join().unwrap()));
        }
        if mode == "without-recipe" {
            assert!(saved_recipe.is_none());
            assert_eq!(outcomes.lock().unwrap().diagnostics().recipe.lookups, 0);
        }
        let prior_forward = matches!(
            mode.as_str(),
            "skipped-forward" | "reverse-alone" | "forward-rejected" | "forward-other-route"
        )
        .then(|| experiment.control(false).unwrap());
        let mut tried = prior_forward
            .iter()
            .map(|text| r2o_controller::r2o_fallback::tried_key(text))
            .collect();
        let recipe_rejection = prior_forward
            .as_deref()
            .and_then(|text| match mode.as_str() {
                "forward-rejected" => Some((text, lookup_route().unwrap())),
                "forward-other-route" => {
                    let mut scope = lookup_route().unwrap();
                    scope.path[0] ^= 1;
                    Some((text, scope))
                }
                _ => None,
            });
        let result = r2o_run_tcp_order_experiment(
            &target,
            &experiment,
            "/",
            mark,
            &commands,
            true,
            &AtomicBool::new(false),
            &AtomicUsize::new(0),
            started + Duration::from_secs(28),
            &begin,
            &record,
            &mut tried,
            recipe_rejection,
            3,
            &mut probes,
        );
        drop(commands);
        let client = service.join().unwrap();
        if prior_forward.is_some() {
            let expected_probes = if mode == "forward-rejected" { 2 } else { 1 };
            assert_eq!(
                probes, expected_probes,
                "без доказательства forward допустим только reverse"
            );
            match mode.as_str() {
                "reverse-alone" | "forward-rejected" => {
                    let (text, fetch, _) = result.expect("ожидался полный HTTPS");
                    let order = if mode == "reverse-alone" {
                        "2,1"
                    } else {
                        "1,3,2"
                    };
                    assert!(text.contains(&format!("order {order}")));
                    assert_eq!(fetch.body_bytes, 9);
                }
                _ => assert!(result.is_none()),
            }
            println!("TCP order: {mode}, {probes} probes");
            return None;
        }
        let (text, fetch, _recipe) = result.expect("exact executed plan and full HTTPS proof");
        Some((text, fetch, client))
    });
    let Some((text, fetch, mut client)) = result else {
        return;
    };
    if new_target {
        assert_eq!(probes, if mode == "recipe" { 2 } else { 3 });
        let diagnostics = outcomes.lock().unwrap().diagnostics();
        let selected = u32::from(mode == "recipe");
        assert_eq!(diagnostics.recipe.selected, selected);
        println!(
            "TCP order: {mode}, {probes} probes, complete named HTTPS in {} ms",
            started.elapsed().as_millis()
        );
    }
    if mode == "direct" {
        assert_eq!(probes, 1);
        assert!(text.contains("order 1,2"));
        return;
    }
    if !new_target {
        assert_eq!(probes, 3);
    }
    assert!(text.contains("order 1,3,2"));
    let mut catalog = Arc::new(if new_target {
        Catalog::load(&path).unwrap()
    } else {
        Catalog::default()
    });
    let outcome = DiscoveryOutcome {
        target: target.clone(),
        plan_text: Some(text),
        detail: String::new(),
        queue_expired: false,
        address_failure: false,
        address_recheck_acknowledged: false,
        address_recheck_probes: 0,
        direct_clear: false,
        volume_recovery: false,
        budget_mark: 0,
        group_block_proven: false,
        transferred_own_plan: false,
        bound_plan_id: None,
        ech_origin: None,
        volume_fingerprint: None,
        volume_box_id: None,
        retry_after: None,
    };
    let mut handshake_only = fetch.clone();
    handshake_only.application_verified = false;
    handshake_only.complete = false;
    handshake_only.handshake_verified = true;
    assert!(!r2o_named_https_verified(&handshake_only));
    assert_eq!(fetch.body_bytes, 9);
    let outcome = r2o_confirm_discovery_outcome_checked(
        outcome,
        Ok(fetch),
        true,
        &std::sync::Mutex::new(R2oDiscoverySearches::default()),
    );
    let mut confirmed = false;
    client
        .apply_confirmed_discovery_outcome(
            outcome,
            &mut catalog,
            &path,
            r2o_controller::discovery::R2O_INPUT_CLIENT,
            Some(true),
            Some("/"),
            &mut confirmed,
            None,
            Some(R2oConfirmedProof::VerifiedBy(R2O_VERBY_PROBE)),
        )
        .unwrap();
    assert!(confirmed);
    assert_eq!(&Catalog::load(&path).unwrap(), catalog.as_ref());
    assert!(catalog.boxes.iter().any(|record| {
        record.bindings.iter().any(|binding| {
            binding.kind == "tcpord"
                && binding.target == target.host
                && binding.port == 18443
                && binding.family == target.family
                && binding.transport == 6
                && binding.tcp_profile == target.tcp_profile()
                && binding.verified_by == R2O_VERBY_PROBE
                && record.plans.iter().any(|p| {
                    p.id == binding.plan_id
                        && p.text.contains(&format!("scope {endpoint} {host}\n"))
                })
        })
    }));
    assert!(outcomes.lock().unwrap().has_recipes());
    persistence
        .save(&outcomes, Instant::now(), r2o_outcome_wall_time(), true)
        .unwrap();
    println!(
        "TCP order: exact binding saved for {host} in {} ms",
        started.elapsed().as_millis()
    );
}

#[test]
#[ignore = "отдельная топология Linux с NFQUEUE"]
fn generated_tcp_queue_nfq() {
    use r2o_controller::discovery::generated_recipe::GeneratedRecipe;
    use r2o_controller::r2o_fallback::FallbackQueue;

    let mode = std::env::var("R2O_ORDER_TEST_PHASE").unwrap();
    if mode == "prepare" || mode == "prepare-new" {
        tcp_order_nfq_lifecycle();
        return;
    }
    let dir = PathBuf::from(std::env::var_os("R2O_ORDER_TEST_DIR").unwrap());
    let catalog = dir.join("catalog.json");
    let socket = dir.join("dp.sock");
    let adjacent = mode != "learn";
    let (host, endpoint, hello_file) = if adjacent {
        ("followup.example.net", "198.51.100.3:18443", "hello-new")
    } else {
        ("order.example.com", "198.51.100.2:18443", "hello")
    };
    let target = r2o_controller::discovery::DiscoveryTarget {
        host: host.into(),
        endpoint: endpoint.into(),
        family: 4,
        shape: SHAPE_MODERN,
        tcp_profile: control::TCP_PROFILE_TS,
    };
    let hello = std::fs::read(dir.join(hello_file)).unwrap();
    let mark = Some(291);
    let kind = std::env::var("R2O_GENERATED_TEST_KIND");
    let composite = kind.as_deref() == Ok("composite");
    let measured = kind.as_deref() == Ok("measured-overlap");
    let send_cap = if composite { 4096 } else { 1500 };
    let (mut persistence, outcomes) =
        discovery_outcomes::Persistence::load(&catalog, None, Instant::now());
    let outcomes = std::sync::Mutex::new(outcomes);
    let routes = R2oDiscoveryRouteChecks::default();
    let lookup = || r2o_local_probe_scope(&target, mark);
    let started = Instant::now();
    let cancelled = AtomicBool::new(false);
    let memory = std::sync::Mutex::new(r2o_controller::r2o_resource::R2oResourceMemory::default());
    let (commands, receiver) = mpsc::sync_channel(4);
    let succeeded = std::thread::scope(|scope| {
        let catalog_path = &catalog;
        let service = scope.spawn(move || {
            let mut client = ControlClient::connect(socket).unwrap();
            let mut local = Arc::new(Catalog::default());
            while let Ok(command) = receiver.recv() {
                client
                    .service_http_search_command(command, &mut local, catalog_path, None)
                    .unwrap();
            }
        });
        let excluded = if composite {
            // В этой фазе стенда ранние варианты уже исключены предыдущими пробами.
            (4..17)
                .filter_map(|arm| r2o_controller::r2o_fallback::plan(arm, target.shape, send_cap))
                .map(|text| r2o_controller::r2o_fallback::tried_key(&text))
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let mut cold = FallbackQueue::new_owned_search_with_tried(&excluded);
        let mut attempts = 0;
        let mut actual_probes = 0;
        let mut selected = false;
        let mut completion = None;
        for _ in 0..4 {
            let route = routes.sample(lookup);
            assert!(route.is_some());
            let preferred = if measured && mode == "generated" && attempts == 0 {
                super::r2o_preferred_discovery_recipe(
                    &outcomes,
                    &target,
                    &hello,
                    send_cap,
                    &[],
                    &mut recipe_use::Selection::default(),
                    || route,
                )
                .map(|(recipe, text, _)| (recipe, text))
            } else if mode == "generated" && attempts == 0 {
                outcomes
                    .lock()
                    .unwrap()
                    .preferred_generated_with(
                        route,
                        discovery_outcomes::target_key(&target),
                        r2o_outcome_wall_time(),
                        |recipe| cold.prefer(recipe.generated()?, target.shape, send_cap),
                    )
                    .ok()
            } else {
                None
            };
            let (recipe, text) = if let Some((recipe, text)) = preferred {
                selected = true;
                (Some(recipe), text)
            } else if measured && attempts != 0 {
                // Второй кандидат стенда совпадает с формой недавнего измеренного плана.
                let text = GeneratedRecipe::MeasuredOverlap(178)
                    .materialize_overlap(&target, &hello, send_cap)
                    .unwrap();
                let recipe = GeneratedRecipe::measured_overlap(&target, &hello, &text)
                    .map(r2o_controller::discovery::plan_model::PlanParameters::from_generated);
                (recipe, text)
            } else {
                let (index, text) = cold.next_candidate(target.shape, send_cap).unwrap();
                let family = PlanFamily::classify(&text);
                let recipe = GeneratedRecipe::tcp_queue(index, family)
                    .map(r2o_controller::discovery::plan_model::PlanParameters::from_generated);
                (recipe, text)
            };
            attempts += 1;
            let attempt_started = Instant::now();
            let R2oCandidateTrial {
                result,
                applied,
                probes,
                evidence,
            } = r2o_run_discovery_candidate_trial_with_progress(
                &target,
                &text,
                "/",
                mark,
                mark,
                &commands,
                Some(&hello),
                Some(true),
                false,
                None,
                &memory,
                2,
                None,
                r2o_controller::fetch::R2oFetchEncoding::Identity,
                false,
                R2oCandidateTrialPolicy::until(&cancelled, started + Duration::from_secs(20))
                    .single(),
                false,
                None,
                &mut |_, _, _, _| {},
            );
            actual_probes += probes;
            let result_kind = r2o_discovery_attempt_result(&result, applied, evidence, true);
            let scope = routes.confirm(route, lookup);
            let id = r2o_catalog_plan_id(&text).unwrap();
            println!(
                "trial={attempts} family={} result={result_kind:?} applied={applied} probes={probes}",
                PlanFamily::classify(&text).name()
            );
            discovery_outcomes::Completion::for_candidate(
                discovery_outcomes::Observation {
                    scope,
                    plan: 0,
                    program: 0,
                    target: 0,
                    evidence: Evidence::new(result_kind, applied, evidence.transport_established),
                    probes,
                    elapsed: attempt_started.elapsed(),
                },
                &id,
                &text,
                &target,
                control::r2o_link_shape_tcp_context(target.shape, target.tcp_profile()),
            )
            .with_recipe(recipe)
            .commit(&mut outcomes.lock().unwrap(), r2o_outcome_wall_time());
            if result_kind == discovery_outcomes::ResultKind::Application {
                assert_eq!(result.unwrap().body_bytes, 9);
                completion = Some((attempts, actual_probes, selected));
                break;
            }
        }
        drop(commands);
        service.join().unwrap();
        completion
    });
    let (attempts, probes, selected) = succeeded.expect("собственный подтверждённый ответ HTTPS");
    assert_eq!(mode == "generated", selected);
    println!(
        "GENERATED_HTTPS mode={mode} candidates={attempts} probes={probes} milliseconds={}",
        started.elapsed().as_millis()
    );
    persistence
        .save(&outcomes, Instant::now(), r2o_outcome_wall_time(), true)
        .unwrap();
}

#[test]
#[ignore = "изолированный TLS-стенд: scripts/test-early-tls-recipe-nfq.sh"]
fn early_recipe_lan_scope_nfq() {
    let destination: std::net::SocketAddr = std::env::var("R2O_EARLY_RECIPE_DESTINATION")
        .unwrap()
        .parse()
        .unwrap();
    let host = std::env::var("R2O_EARLY_RECIPE_CLIENT_HOST")
        .unwrap_or_else(|_| "order.example.com".into());
    let mut tls = r2o_controller::r2o_tls::r2o_tls_client_connection(
        &host,
        false,
        Some(640),
        rustls::RootCertStore::empty(),
    )
    .unwrap();
    let mut hello = Vec::new();
    tls.write_tls(&mut hello).unwrap();
    let sni = r2o_core::tls::complete_sni(&hello).unwrap();
    let stream = TcpStream::connect_timeout(&destination, Duration::from_secs(3)).unwrap();
    assert_eq!(stream.local_addr().unwrap().ip().to_string(), "203.0.113.2");
    let options = r2o_controller::fetch::FetchOptions {
        name: host,
        ip: Some(destination.ip()),
        port: destination.port(),
        path: "/".into(),
        deadline: Duration::from_secs(4),
        tls12: false,
        wire_len: Some(hello.len()),
        mark: None,
    };
    let fetched = r2o_controller::fetch::fetch_tcp_order(
        &options,
        stream,
        hello.len(),
        sni.start,
        r2o_controller::fetch::R2oFetchEncoding::Identity,
    );
    let verified = fetched.as_ref().is_ok_and(r2o_named_https_verified);
    assert_eq!(
        verified,
        std::env::var("R2O_EARLY_RECIPE_EXPECTED").as_deref() == Ok("yes"),
        "{fetched:?}"
    );
    println!("R2O_EARLY_LAN endpoint={destination} verified={verified}");
}

fn run_early_recipe_lan_request(endpoint: &str, expected: &str) {
    let lan = std::env::var("R2O_EARLY_RECIPE_LAN_NS").unwrap();
    let output = std::process::Command::new("ip")
        .args(["netns", "exec", &lan])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "tcp_order_live::early_recipe_lan_scope_nfq",
            "--nocapture",
        ])
        .env("R2O_EARLY_RECIPE_DESTINATION", endpoint)
        .env("R2O_EARLY_RECIPE_EXPECTED", expected)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "изолированный TLS-стенд: scripts/test-early-tls-recipe-nfq.sh"]
fn early_recipe_worker_nfq() {
    use r2o_controller::discovery::{DiscoveryTarget, generated_recipe::GeneratedRecipe};
    use r2o_controller::r2o_resource_limit::R2oMeasurementGate;

    let dir = PathBuf::from(std::env::var_os("R2O_EARLY_RECIPE_LAB").unwrap());
    let socket = dir.join("dp.sock");
    let path = dir.join("catalog.json");
    if std::env::var("R2O_EARLY_RECIPE_PHASE").as_deref() == Ok("restore") {
        apply_catalog(socket, path).unwrap();
        return;
    }
    let target = DiscoveryTarget {
        host: "order.example.com".into(),
        endpoint: "198.51.100.2:443".into(),
        family: 4,
        shape: SHAPE_MODERN,
        tcp_profile: control::TCP_PROFILE_TS,
    };
    let mut tls = r2o_controller::r2o_tls::r2o_tls_client_connection(
        &target.host,
        false,
        Some(640),
        rustls::RootCertStore::empty(),
    )
    .unwrap();
    let mut hello = Vec::new();
    tls.write_tls(&mut hello).unwrap();
    if std::env::var("R2O_EARLY_RECIPE_PHASE").as_deref() == Ok("refuse") {
        let endpoint: std::net::SocketAddr = target.endpoint.parse().unwrap();
        let key = control::initial_tcp_plan_key(endpoint, target.host.as_bytes()).unwrap();
        let shape = r2o_plan_wire_shape(target.shape, Some(true));
        let plan_id = [0x82; 16];
        let id_text: String = plan_id.iter().map(|byte| format!("{byte:02x}")).collect();
        let payload: String = hello.iter().map(|byte| format!("{byte:02x}")).collect();
        let plan = compile_plan(&format!(
            "r2o-plan 1 8\nid {id_text}\nproto tcp tls\nwire tcp-template-v1\ninput tls-sni\nsegment 1400\npayload 1 {payload}\npoison 1 tcpts\nfake payload=1 poison=1 repeats=1 gap_us=0 place=before tlsmod=rnd,dupsid\nsplit payload_start +2\norder forward\n",
        )).unwrap();
        let set = encode_set_name(&key, shape, target.family, plan.records()).unwrap();
        let mut client = ControlClient::connect(socket).unwrap();
        client.send_command(&set, COMMAND_SET_NAME).unwrap();
        run_early_recipe_lan_request(&target.endpoint, "no");
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "нет отказа выбранной начальной привязки");
            if let ControlRead::Frame(frame) = client.input.read(&mut client.socket, left).unwrap()
                && frame.kind == control::EVENT_REFUSED
            {
                let event = control::decode_refused(&frame).unwrap();
                if event.code == r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_FLOW_UNFIT {
                    assert_eq!(event.plan_id, plan_id);
                    assert_eq!(event.execution_id, Some(0));
                    let binding = event.binding.unwrap();
                    assert!(binding.is_known());
                    assert_eq!(binding.shape, shape);
                    let delete = encode_delete_name_bound(&key, 6, binding).unwrap();
                    client
                        .send_command(&delete, control::COMMAND_DEL_NAME_BOUND)
                        .unwrap();
                    println!(
                        "R2O_EARLY_REFUSAL generation={} removed=true",
                        binding.generation
                    );
                    return;
                }
            }
        }
    }
    let mark = Some(291);
    let scope = r2o_local_probe_scope(&target, mark).unwrap();
    let history_mode = std::env::var("R2O_EARLY_RECIPE_HISTORY_MODE").unwrap_or_default();
    let initial_history = history_mode == "initial";
    let mut catalog = Arc::new(Catalog::default());
    let stock = r2o_syn_probe_candidate_text(0).unwrap();
    let mut source = target.clone();
    let mut stock_id = None;
    if matches!(history_mode.as_str(), "initial" | "priority") {
        source.host = "other.example.com".into();
        source.endpoint = "198.51.100.3:443".into();
        let binding = Binding {
            target: source.host.as_str().into(),
            family: source.family,
            shape: source.shape,
            tcp_profile: source.tcp_profile(),
            transport: 6,
            verified_by: R2O_VERBY_PROBE,
            confirmed: i64::try_from(r2o_outcome_wall_time()).unwrap(),
            ..Binding::default()
        };
        let endpoint = source.endpoint.parse().unwrap();
        let catalog = Arc::make_mut(&mut catalog);
        let id = catalog
            .note_verified_initial(binding.clone(), endpoint, &stock, None)
            .unwrap();
        stock_id = Some(id.clone());
        // Начальное доказательство остаётся привязано к другому адресу. Свой план
        // в этом сценарии имеет тот же протокол, но срабатывал на другой цели.
        let ordinary_id = if initial_history {
            let other = r2o_controller::r2o_fallback::plan(8, target.shape, 1500).unwrap();
            catalog
                .note_verified_initial(binding, endpoint, &other, None)
                .unwrap()
        } else {
            id
        };
        let record = &mut catalog.boxes[0];
        record
            .plans
            .iter_mut()
            .find(|plan| plan.id == ordinary_id)
            .unwrap()
            .successes = 4;
        record.bindings.push(Binding {
            kind: "name".into(),
            target: source.host.as_str().into(),
            plan_id: ordinary_id.as_str().into(),
            level: 3,
            successes: 2,
            enabled: true,
            transport: 6,
            family: source.family,
            shape: source.shape,
            tcp_profile: source.tcp_profile(),
            verified_by: R2O_VERBY_PROBE,
            ..Binding::default()
        });
        assert!(
            !r2o_controller::discovery::OwnFirstBatches::new(
                &catalog,
                &target,
                false,
                None,
                &[],
                &[],
            )
            .next_batch()
            .is_empty()
        );
    }
    let text = if initial_history {
        stock
    } else {
        r2o_controller::r2o_fallback::plan(0, target.shape, 1500).unwrap()
    };
    let id = stock_id
        .filter(|_| initial_history)
        .unwrap_or_else(|| r2o_catalog_plan_id(&text).unwrap());
    let descriptor = (!initial_history).then(|| {
        r2o_controller::discovery::plan_model::PlanParameters::from_generated(
            GeneratedRecipe::tcp_queue(0, PlanFamily::classify(&text)).unwrap(),
        )
    });
    let mut outcomes = discovery_outcomes::Outcomes::default();
    discovery_outcomes::Completion::for_candidate(
        discovery_outcomes::Observation {
            scope: Some(scope),
            plan: 0,
            program: 0,
            target: 0,
            evidence: Evidence::new(ResultKind::Application, true, true),
            probes: 2,
            elapsed: Duration::from_millis(100),
        },
        &id,
        &text,
        &source,
        r2o_plan_wire_shape(target.shape, Some(true)),
    )
    .with_recipe(descriptor)
    .commit(&mut outcomes, r2o_outcome_wall_time());
    assert_eq!(outcomes.has_generated_recipes(), !initial_history);
    let (commands, receiver) = mpsc::sync_channel(16);
    let outcomes = Arc::new(std::sync::Mutex::new(outcomes));
    let gate = R2oMeasurementGate::new(1);
    let mut worker = DiscoveryWorker::new_with_confirmation(
        Some(45),
        mark,
        Arc::new(AtomicUsize::new(1500)),
        Arc::new(AtomicUsize::new(0)),
        gate.clone(),
        DiscoveryCommandSender {
            queue: commands,
            wake: None,
        },
        Arc::default(),
        Arc::default(),
        Arc::new(std::sync::Mutex::new(Arc::clone(&catalog))),
        Arc::clone(&outcomes),
    );
    let service = std::thread::spawn({
        let socket = socket.clone();
        let path = path.clone();
        move || {
            let mut client = ControlClient::connect(socket).unwrap();
            let mut local = Arc::new(Catalog::default());
            while let Ok(command) = receiver.recv() {
                client
                    .service_http_search_command(command, &mut local, &path, None)
                    .unwrap();
            }
        }
    });
    let started = Instant::now();
    assert!(
        worker.queue_client_snapshot_with_tcp_timestamp_and_planned_and_trigger(
            target.clone(),
            hello,
            Some(true),
            false,
            Some(3),
        )
    );
    let outcome = loop {
        if let Some(outcome) = worker.try_outcome() {
            break outcome;
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "поиск не завершился"
        );
        gate.r2o_scheduler_tick();
        std::thread::sleep(Duration::from_millis(5));
    };
    println!(
        "R2O_EARLY_DIAGNOSTIC {}",
        worker.r2o_diagnostic_event(&target)
    );
    println!(
        "R2O_EARLY_PROOF ms={} detail={}",
        started.elapsed().as_millis(),
        outcome.detail
    );
    assert!(outcome.plan_text.is_some(), "{}", outcome.detail);
    if let Ok(expected) = std::env::var("R2O_EARLY_RECIPE_EXPECT_SOURCE") {
        assert!(outcome.detail.contains(&expected), "{}", outcome.detail);
        assert!(outcomes.lock().unwrap().has_generated_recipes());
    }
    drop(worker);
    service.join().unwrap();
    if std::env::var("R2O_EARLY_RECIPE_PROOF_ONLY").as_deref() == Ok("1") {
        return;
    }

    let mut client = ControlClient::connect(socket).unwrap();
    let endpoint: std::net::SocketAddr = target.endpoint.parse().unwrap();
    let key = control::initial_tcp_plan_key(endpoint, target.host.as_bytes()).unwrap();
    let shape = r2o_plan_wire_shape(target.shape, Some(true));
    let old_text = r2o_controller::r2o_fallback::plan(0, target.shape, 1352).unwrap();
    let now = i64::try_from(r2o_outcome_wall_time()).unwrap();
    let old_id = Arc::make_mut(&mut catalog)
        .note_verified_initial(
            Binding {
                target: target.host.as_str().into(),
                family: target.family,
                shape: target.shape,
                tcp_profile: target.tcp_profile(),
                transport: 6,
                verified_by: R2O_VERBY_PROBE,
                confirmed: now - 1,
                ..Binding::default()
            },
            endpoint,
            &old_text,
            None,
        )
        .unwrap();
    let old_plan = catalog
        .boxes
        .iter()
        .flat_map(|record| &record.plans)
        .find(|plan| plan.id == old_id)
        .unwrap();
    let old_plan = compile_plan(&old_plan.text).unwrap();
    let old_set = encode_set_name(&key, shape, target.family, old_plan.records()).unwrap();
    client.send_command(&old_set, COMMAND_SET_NAME).unwrap();
    run_early_recipe_lan_request(&target.endpoint, "yes");
    let deadline = Instant::now() + Duration::from_secs(5);
    let old_context = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "старая привязка не отметила исполнение");
        if let ControlRead::Frame(frame) = client.input.read(&mut client.socket, left).unwrap()
            && frame.kind == control::EVENT_APPLIED
        {
            let event = control::decode_applied(&frame).unwrap();
            if event.plan_id == old_plan.plan().id && event.binding.is_known() {
                break event.binding;
            }
        }
    };
    catalog.save_atomic(&path, now).unwrap();
    let install_started = Instant::now();
    let mut confirmed = false;
    let mut compiled = client
        .apply_discovery_outcome_with_input_and_persistence(
            outcome,
            &mut catalog,
            &path,
            r2o_controller::discovery::R2O_INPUT_CLIENT,
            Some(true),
            Some("/"),
            &mut confirmed,
            None,
        )
        .unwrap()
        .unwrap();
    assert!(confirmed);
    let confirmation = compiled.confirmation.take().unwrap();
    let new_id = confirmation.wire_id;
    assert_eq!(confirmation.target.endpoint, target.endpoint);
    assert_eq!(confirmation.scope, CatalogConfirmationScope::Initial);
    let mut bindings = catalog.boxes.iter().flat_map(|record| &record.bindings);
    let binding = bindings.next().unwrap();
    assert_ne!(binding.plan_id, old_id);
    assert!(bindings.next().is_none());
    assert_eq!(binding.kind, "initial");
    assert_eq!(
        binding.measured_endpoint.as_deref(),
        target.endpoint.parse().ok().as_ref()
    );
    let mut installed = Vec::new();
    let mut cursor = CatalogSyncCursor::from_compiled(compiled, &mut 0, &mut installed).unwrap();
    cursor.attach_confirmation(confirmation, 1).unwrap();
    assert!(cursor.send_step(&mut client, &mut installed).unwrap());
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "нет ACK установленной привязки");
        if let ControlRead::Frame(frame) = client.input.read(&mut client.socket, left).unwrap()
            && frame.kind == control::EVENT_ACK
        {
            let ack = decode_ack(&frame).unwrap();
            if let Some(confirmation) = cursor.observe_binding_ack(ack) {
                assert_eq!(confirmation.outcome(ack, 1, true), Ok(()));
                break;
            }
        }
    }
    println!(
        "R2O_EARLY_INSTALLED ms={}",
        install_started.elapsed().as_millis()
    );
    assert!(!client.r2o_remove_failed_initial_binding(
        &target,
        &new_id,
        old_context,
        &mut catalog,
        now
    ));
    let binding = catalog
        .boxes
        .iter()
        .flat_map(|record| &record.bindings)
        .next()
        .unwrap();
    assert!(binding.recheck.since().is_none());
    println!(
        "R2O_EARLY_STALE_REFUSAL generation={} rejected=true",
        old_context.generation
    );
}
