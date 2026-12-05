use r2o_controller::catalog::{
    Binding, BoxRecord, Catalog, DomainGroup, DomainObservation, DomainState, Fingerprint,
    GroupKey, NetworkWhitelist, Plan, Signal,
};
use serde_json::Value;
use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn discord_discovery_обновляет_точную_udp_привязку_в_общей_коробке() {
    use r2o_controller::voice_discovery::{
        consolidate_discord_discovery_boxes, r2o_save_confirmed_voice_endpoint_binding,
        r2o_voice_discovery_only_plan_text,
    };

    let first = "192.0.2.1:19303".parse().unwrap();
    let nearby = "192.0.2.1:19304".parse().unwrap();
    let text = |marker| {
        let mut prefix = [marker; 20];
        prefix[..8].copy_from_slice(&[0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]);
        r2o_voice_discovery_only_plan_text(&prefix)
    };
    let mut legacy = Catalog::default();
    for (marker, endpoint) in [(1, first), (2, first), (3, nearby)] {
        let mut single = Catalog::default();
        let id = r2o_save_confirmed_voice_endpoint_binding(
            &mut single,
            endpoint,
            &text(marker),
            i64::from(marker),
            4,
        )
        .unwrap();
        single.boxes[0].id = format!("auto-{id}");
        legacy.boxes.extend(single.boxes);
    }
    let stored = Catalog::parse(legacy.to_json_at(3).unwrap().as_bytes()).unwrap();
    let mut migrated = stored;
    assert_eq!(consolidate_discord_discovery_boxes(&mut migrated), 4);
    let record = &migrated.boxes[0];
    assert_eq!(migrated.boxes.len(), 1);
    assert_eq!(record.bindings.len(), 2);
    assert_eq!(record.plans.len(), 2);
    assert!(
        record
            .bindings
            .iter()
            .any(|binding| binding.port == 19303 && binding.confirmed == 2)
    );
    assert!(
        record
            .bindings
            .iter()
            .any(|binding| binding.port == 19304 && binding.confirmed == 3)
    );
    r2o_save_confirmed_voice_endpoint_binding(&mut migrated, first, &text(4), 4, 4).unwrap();
    assert_eq!(consolidate_discord_discovery_boxes(&mut migrated), 0);
    assert_eq!(migrated.boxes[0].plans.len(), 2);
    assert_eq!(migrated.boxes[0].bindings.len(), 2);

    let record = &mut migrated.boxes[0];
    let mut duplicate = record
        .bindings
        .iter()
        .find(|binding| binding.port == first.port())
        .unwrap()
        .clone();
    duplicate.confirmed -= 1;
    duplicate.successes = 3;
    record.bindings.push(duplicate);
    assert_eq!(consolidate_discord_discovery_boxes(&mut migrated), 1);
    let latest = migrated.boxes[0]
        .bindings
        .iter()
        .find(|binding| binding.port == first.port())
        .unwrap();
    assert_eq!((latest.confirmed, latest.successes), (4, 3));
    assert_eq!(consolidate_discord_discovery_boxes(&mut migrated), 0);
}

#[test]
fn проверенный_прямой_маршрут_сохраняет_точную_область_без_правила() {
    let base = Catalog::default();
    let mut left = base.clone();
    let mut right = base.clone();
    let first = "192.0.2.10:443".parse().unwrap();
    let second = "192.0.2.11:443".parse().unwrap();
    let mut recovery = base.clone();
    let repaired = Binding {
        target: "video.example".into(),
        transport: 6,
        family: 4,
        shape: r2o_core::control::SHAPE_ECH_TCP,
        tcp_profile: r2o_core::control::TCP_PROFILE_TS,
        verified_by: 1,
        confirmed: 150,
        ..Binding::default()
    };
    recovery.note_verified_direct(repaired, first);
    let restored = Catalog::parse(recovery.to_json_at(150).unwrap().as_bytes()).unwrap();
    assert_eq!(
        restored.boxes[0].bindings[0].tcp_profile,
        r2o_core::control::TCP_PROFILE_TS
    );
    assert_eq!(
        restored.boxes[0].bindings[0].measured_endpoint.as_deref(),
        Some(&first)
    );

    let binding = Binding {
        target: "video.example".into(),
        transport: 17,
        family: 4,
        shape: r2o_core::control::SHAPE_QUIC,
        confirmed: 150,
        ..Binding::default()
    };
    left.note_verified_direct(binding.clone(), first);
    right.note_verified_direct(binding, second);

    let saved = Catalog::merge_concurrent_changes(&base, &left, &right).unwrap();
    let loaded = Catalog::parse(saved.to_json_at(150).unwrap().as_bytes()).unwrap();
    assert_eq!(loaded.boxes[0].bindings.len(), 2);
    assert!(loaded.boxes[0].plans.is_empty());
    assert!(loaded.domain_state.is_none());
    for endpoint in [first, second] {
        assert!(loaded.has_recent_direct_binding(
            "video.example",
            endpoint,
            17,
            r2o_core::control::SHAPE_QUIC,
            151,
        ));
        assert!(!loaded.has_recent_direct_binding(
            "video.example",
            endpoint,
            6,
            r2o_core::control::SHAPE_MODERN,
            151,
        ));
    }
    assert!(
        loaded.boxes[0]
            .bindings
            .iter()
            .all(|binding| !binding.enabled)
    );
}

#[test]
fn начальный_план_сохраняет_измеренный_адрес_и_tcp_профиль() {
    use r2o_core::control::{SHAPE_MODERN, TCP_PROFILE_NO_TS, TCP_PROFILE_TS};

    let base = Catalog::default();
    let mut left = base.clone();
    let mut right = base.clone();
    let first = "192.0.2.10:443".parse().unwrap();
    let second = "192.0.2.11:443".parse().unwrap();
    let plan = r2o_controller::r2o_fallback::plan(
        usize::from(r2o_controller::r2o_fallback::COLD_TLS_BURST_ARM),
        SHAPE_MODERN,
        0,
    )
    .unwrap();
    let mut binding = Binding {
        target: "video.example".into(),
        transport: 6,
        family: 4,
        shape: SHAPE_MODERN,
        tcp_profile: TCP_PROFILE_TS,
        confirmed: 150,
        ..Binding::default()
    };
    let mut diagnosed = base.clone();
    let observed = Fingerprint {
        method: r2o_controller::catalog::FINGERPRINT_METHOD,
        signals: vec![Signal {
            kind: "silent".into(),
            seen: 1,
            ..Signal::default()
        }],
    };
    diagnosed
        .note_verified_initial(binding.clone(), first, &plan, Some(&observed))
        .unwrap();
    diagnosed
        .note_verified_initial(binding.clone(), second, &plan, None)
        .unwrap();
    let diagnosed = Catalog::parse(diagnosed.to_json_at(150).unwrap().as_bytes()).unwrap();
    assert_eq!(diagnosed.boxes.len(), 2);
    assert_eq!(diagnosed.boxes[0].fingerprint, observed);
    assert!(diagnosed.boxes[1].fingerprint.signals.is_empty());

    left.note_verified_initial(binding.clone(), first, &plan, None)
        .unwrap();
    binding.tcp_profile = TCP_PROFILE_NO_TS;
    right
        .note_verified_initial(binding.clone(), first, &plan, None)
        .unwrap();
    right
        .note_verified_initial(binding, second, &plan, None)
        .unwrap();

    let saved = Catalog::merge_concurrent_changes(&base, &left, &right).unwrap();
    let loaded = Catalog::parse(saved.to_json_at(150).unwrap().as_bytes()).unwrap();
    assert_eq!(loaded.boxes[0].bindings.len(), 3);
    assert_eq!(loaded.boxes[0].plans.len(), 1);
    let plan = &loaded.boxes[0].plans[0];
    assert_eq!(plan.successes, 0);
    assert!(loaded.boxes[0].bindings.iter().all(|binding| {
        binding.kind == "initial"
            && binding.plan_id == plan.id
            && binding.level == 3
            && !binding.enabled
    }));
    assert!(loaded.has_recent_initial_binding(
        "video.example",
        first,
        SHAPE_MODERN,
        TCP_PROFILE_TS,
        plan.id.as_str(),
        151
    ));
    assert!(loaded.has_recent_initial_binding(
        "video.example",
        first,
        SHAPE_MODERN,
        TCP_PROFILE_NO_TS,
        plan.id.as_str(),
        151
    ));
    assert!(loaded.has_recent_initial_binding(
        "video.example",
        second,
        SHAPE_MODERN,
        TCP_PROFILE_NO_TS,
        plan.id.as_str(),
        151
    ));
    assert!(!loaded.has_recent_initial_binding(
        "video.example",
        second,
        SHAPE_MODERN,
        TCP_PROFILE_TS,
        plan.id.as_str(),
        151
    ));
    assert!(!loaded.has_recent_initial_binding(
        "video.example",
        first,
        SHAPE_MODERN,
        TCP_PROFILE_TS,
        "f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0",
        151
    ));
    assert!(loaded.domain_state.is_none());
}

#[test]
fn каталог_сохраняет_короткие_и_длинные_имена_целей() {
    let names = [
        "",
        "abcdefghij.t",
        "abcdefghijk.t",
        "abcdefghijklmnopqrstuv.t",
        "abcdefghijklmnopqrstuvw.t",
        "пример.испытание",
    ];
    let bindings: Vec<_> = names
        .iter()
        .map(|name| serde_json::json!({"kind": "name", "target": name, "family": 4}))
        .collect();
    let input = serde_json::json!({"schema": 1, "boxes": [{"bindings": bindings}]});
    let catalog = Catalog::parse(input.to_string().as_bytes()).unwrap();
    let encoded = catalog.clone().to_json_at(100).unwrap();
    let output: Value = serde_json::from_str(&encoded).unwrap();
    for (index, name) in names.into_iter().enumerate() {
        assert_eq!(catalog.boxes[0].bindings[index].target.as_str(), name);
        assert_eq!(output["boxes"][0]["bindings"][index]["target"], name);
    }
    assert_eq!(Catalog::parse(encoded.as_bytes()).unwrap(), catalog);
}

#[test]
#[cfg(unix)]
fn plan_alias_migration_keeps_binding_context_and_retries_atomic_save() {
    let first = "11111111111111111111111111111111";
    let second = "22222222222222222222222222222222";
    let different = "33333333333333333333333333333333";
    let conflicting = "44444444444444444444444444444444";
    let competing = "55555555555555555555555555555555";
    let duplicate = "66666666666666666666666666666666";
    let reclaiming = "77777777777777777777777777777777";
    let plan = |id: &str, pace, successes| Plan {
        id: id.into(),
        proto: "tls".into(),
        text: format!("r2o-plan 1 11\nid {id}\nproto tcp tls\nsplit sni_middle +0\npace {pace}\n"),
        successes,
        enabled: true,
        ..Plan::default()
    };
    let binding = |id: &str, target: &str, port, profile| Binding {
        kind: "name".into(),
        target: target.into(),
        plan_id: id.into(),
        port,
        tcp_profile: profile,
        transport: 6,
        family: 4,
        enabled: true,
        ..Binding::default()
    };
    let base = Catalog {
        boxes: vec![BoxRecord {
            id: "local".into(),
            plans: vec![
                plan(first, 20, 2),
                plan(second, 20, 3),
                plan(different, 21, 1),
                plan(conflicting, 20, 1),
                plan(competing, 20, 1),
                plan(duplicate, 20, 1),
                plan(reclaiming, 20, 1),
            ],
            bindings: vec![
                binding(first, "one.test", 443, 1),
                binding(second, "two.test", 8443, 2),
                binding(different, "three.test", 443, 1),
                binding(conflicting, "one.test", 443, 2),
                binding(competing, "two.test", 8443, 1),
                binding(duplicate, "duplicate.test", 443, 1),
                binding(duplicate, "duplicate.test", 443, 2),
                binding(reclaiming, "duplicate.test", 443, 2),
            ]
            .into(),
            ..BoxRecord::default()
        }],
        ..Catalog::default()
    };
    let directory = std::env::temp_dir().join(format!(
        "r2o-plan-alias-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    fs::create_dir(&directory).unwrap();
    let path = directory.join("catalog.json");
    base.save_atomic(&path, 100).unwrap();
    let original = fs::read(&path).unwrap();
    let mut migrated = Catalog::load(&path).unwrap();
    assert_eq!(migrated.fold_equivalent_plans(), 2);
    assert_eq!(migrated.fold_equivalent_plans(), 0);
    let record = &migrated.boxes[0];
    assert_eq!(record.plans.len(), 5);
    assert_eq!(record.plans[0], plan(first, 20, 6));
    assert_eq!(record.plans[1..], base.boxes[0].plans[2..6]);
    let mut expected = base.boxes[0].bindings.clone();
    expected[1].plan_id = first.into();
    expected.last_mut().unwrap().plan_id = first.into();
    assert_eq!(record.bindings, expected);

    assert!(migrated.save_atomic(&path, i64::MAX).is_err());
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
    migrated.save_atomic(&path, 101).unwrap();
    assert_eq!(Catalog::load(&path).unwrap(), migrated);
    let written: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(written["boxes"][0]["plans"].as_array().unwrap().len(), 5);
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn concurrent_merge_keeps_first_duplicate_and_stable_order() {
    let binding = |target: &str, successes| Binding {
        kind: "name".into(),
        target: target.into(),
        plan_id: "test-plan".into(),
        family: 4,
        successes,
        ..Binding::default()
    };
    let catalog = |bindings| Catalog {
        boxes: vec![BoxRecord {
            id: "site".into(),
            bindings,
            ..BoxRecord::default()
        }],
        ..Catalog::default()
    };
    let base = catalog(vec![binding("delete.test", 1), binding("keep.test", 1)].into());
    let local = catalog(
        vec![
            binding("keep.test", 2),
            binding("keep.test", 99),
            binding("local.test", 1),
        ]
        .into(),
    );
    let latest = catalog(
        vec![
            binding("delete.test", 3),
            binding("keep.test", 1),
            binding("latest.test", 1),
        ]
        .into(),
    );
    let merged = Catalog::merge_concurrent_changes(&base, &local, &latest).unwrap();
    assert!(
        merged.boxes[0].bindings.iter().eq([
            binding("keep.test", 2),
            binding("local.test", 1),
            binding("latest.test", 1),
        ]
        .iter())
    );
}

#[test]
fn catalog_survives_a_save_by_the_pre_raw_controller() {
    // Actual 24f2c1ac `--mark-recheck absent.invalid 4 1` output from a
    // catalog with a RAW entry and ordinary address bindings. Set
    // R2O_TEST_LEGACY_CONTROLLER to replay the round trip with that binary.
    let legacy = include_bytes!("fixtures/raw_catalog_24f2c1ac.json");
    let mut input: Value = serde_json::from_slice(legacy).unwrap();
    let raw = &mut input["boxes"][0]["bindings"][0];
    assert_eq!(raw["kind"], "raw");
    assert!(!raw.as_object().unwrap().contains_key("raw_profile"));
    raw["raw_profile"] =
        "002802461fefa87bf93c26d96df00f304272b20d0fbd2692e15fc0f345cd0105964cdd".into();
    let current = Catalog::parse(&serde_json::to_vec(&input).unwrap()).unwrap();
    assert_eq!(current.boxes[0].bindings.len(), 1);

    let dir = std::env::temp_dir().join(format!(
        "r2o-catalog-legacy-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("catalog.json");
    current.save_atomic(&path, 1_800_000_000).unwrap();
    assert_eq!(Catalog::load(&path).unwrap(), current);

    if let Some(old) = std::env::var_os("R2O_TEST_LEGACY_CONTROLLER") {
        let output = Command::new(old)
            .args(["--mark-recheck", "absent.invalid", "4", "1"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    } else {
        fs::write(&path, legacy).unwrap();
    }
    let old: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert!(
        !old["boxes"][0]["bindings"][0]
            .as_object()
            .unwrap()
            .contains_key("raw_profile")
    );
    let recovered = Catalog::load(&path).unwrap();
    assert!(recovered.boxes[0].bindings.is_empty());
    assert_eq!(recovered.boxes[1..], current.boxes[1..]);
    recovered.save_atomic(&path, 1_800_000_001).unwrap();
    assert_eq!(Catalog::load(&path).unwrap(), recovered);
    fs::remove_dir_all(dir).unwrap();

    // Recovery must not loosen validation of supplied RAW metadata.
    input["boxes"][0]["bindings"][0]["raw_profile"] = "malformed".into();
    assert!(Catalog::parse(&serde_json::to_vec(&input).unwrap()).is_err());
}

#[test]
fn catalog_json_output_matches_c_fields() {
    let key = GroupKey {
        transport: 6,
        family: 4,
        shape: 1,
        probe_path: "probe".into(),
        ech_origin: "ech".into(),
    };
    let catalog = Catalog {
        boxes: vec![BoxRecord {
            id: "box-1".into(),
            created: 1_788_000_000,
            updated: 1_788_700_000,
            fingerprint: Fingerprint {
                method: 2,
                signals: vec![
                    Signal {
                        kind: "rx-volume".into(),
                        ttl: 126,
                        ttl_delta: -3,
                        tos: 136,
                        ipid: 54321,
                        volume: 16,
                        seen: 2,
                        packets: 45,
                        rst_peer_mismatch: false,
                    },
                    Signal {
                        kind: "rx-volume-wire".into(),
                        ttl: 64,
                        ttl_delta: 1,
                        tos: 0,
                        ipid: 7,
                        volume: 8,
                        seen: 1,
                        packets: 0,
                        rst_peer_mismatch: false,
                    },
                ],
            },
            plans: vec![Plan {
                id: "plan-1".into(),
                proto: "tls".into(),
                text: "r2o-plan 1 1\nproto tcp tls\n".into(),
                added: 1_788_000_001,
                successes: 7,
                enabled: true,
            }],
            bindings: vec![Binding {
                kind: "name".into(),
                target: "example.org".into(),
                plan_id: "plan-1".into(),
                level: 1,
                confirmed: 1_788_000_002,
                successes: 2,
                enabled: true,
                transport: 6,
                family: 6,
                shape: 11,
                tcp_profile: 2,
                verified_by: 1,
                input: 1,
                probe_path: "probe".into(),
                ech_origin: "ech".into(),
                recheck: Some(1_788_000_003).into(),
                budget: 5,
                ..Binding::default()
            }]
            .into(),
            ..BoxRecord::default()
        }],
        domain_state: Some(DomainState {
            groups: Vec::new(),
            observations: vec![DomainObservation {
                name: "www.example.org".into(),
                plan_id: "plan-1".into(),
                key: key.clone(),
                evidence: 1,
                at: 1_788_000_004,
            }],
            frozen: true,
            disabled: true,
            disabled_at: Some(1_788_000_005),
        }),
        network_whitelist: Some(NetworkWhitelist {
            name: "white.example".into(),
            searched: true,
            tx_only: true,
            confirmed_at: Some(1_788_000_006),
        }),
    };
    let text = catalog.to_json_at(1_788_765_236).unwrap();
    let value: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["schema"], 1);
    assert!(value["updated"].as_str().unwrap().ends_with('Z'));
    let r#box = &value["boxes"][0];
    assert_eq!(r#box["id"], "box-1");
    assert!(r#box["created"].as_str().unwrap().ends_with('Z'));
    assert!(r#box["updated"].as_str().unwrap().ends_with('Z'));
    assert_eq!(r#box["fingerprint"]["method"], 2);
    let signals = r#box["fingerprint"]["signals"].as_array().unwrap();
    assert_eq!(signals[0]["kind"], "rx-volume");
    assert_eq!(signals[0]["ttl"], 126);
    assert_eq!(signals[0]["ttl_delta"], -3);
    assert_eq!(signals[0]["tos"], 136);
    assert_eq!(signals[0]["ipid"], 54321);
    assert_eq!(signals[0]["volume"], 16);
    assert_eq!(signals[0]["seen"], 2);
    assert_eq!(signals[0]["packets"], 45);
    assert!(signals[1].get("packets").is_none());
    assert_eq!(r#box["plans"][0]["id"], "plan-1");
    assert_eq!(r#box["plans"][0]["proto"], "tls");
    assert_eq!(r#box["plans"][0]["successes"], 7);
    assert_eq!(r#box["plans"][0]["enabled"], true);
    assert!(r#box["plans"][0]["added"].as_str().unwrap().ends_with('Z'));
    assert_eq!(r#box["bindings"][0]["transport"], 6);
    assert_eq!(r#box["bindings"][0]["family"], 6);
    assert_eq!(r#box["bindings"][0]["shape"], 11);
    assert_eq!(r#box["bindings"][0]["tcp_profile"], 2);
    assert_eq!(value["network_whitelist"]["name"], "white.example");
    assert_eq!(value["network_whitelist"]["searched"], true);
    assert_eq!(value["network_whitelist"]["tx_only"], true);
    assert!(
        value["network_whitelist"]["confirmed_utc"]
            .as_str()
            .unwrap()
            .ends_with('Z')
    );
    assert!(value["domain_groups"].is_array());
    assert_eq!(value["domain_observations"][0]["name"], "www.example.org");
    assert_eq!(value["domain_observations"][0]["transport"], 6);
    assert_eq!(value["domain_groups_frozen"], true);
    assert_eq!(value["domain_groups_disabled"], true);
    assert!(
        value["domain_groups_disabled_at"]
            .as_str()
            .unwrap()
            .ends_with('Z')
    );

    let group = serde_json::to_value(DomainGroup {
        suffix: "example.org".into(),
        plan_id: "plan-1".into(),
        key: key.clone(),
        evidence_count: 3,
        at: 123,
    })
    .unwrap();
    assert_eq!(group["suffix"], "example.org");
    assert_eq!(group["plan_id"], "plan-1");
    assert_eq!(group["transport"], 6);
    assert_eq!(group["family"], 4);
    assert_eq!(group["shape"], 1);
    assert_eq!(group["probe_path"], "probe");
    assert_eq!(group["ech_origin"], "ech");
    assert_eq!(group["evidence_count"], 3);
    assert!(group.get("at").is_none());

    let observation = serde_json::to_value(DomainObservation {
        name: "www.example.org".into(),
        plan_id: "plan-1".into(),
        key,
        evidence: 1,
        at: 1_788_000_004,
    })
    .unwrap();
    assert_eq!(observation["name"], "www.example.org");
    assert_eq!(observation["plan_id"], "plan-1");
    assert_eq!(observation["transport"], 6);
    assert_eq!(observation["family"], 4);
    assert_eq!(observation["shape"], 1);
    assert_eq!(observation["probe_path"], "probe");
    assert_eq!(observation["ech_origin"], "ech");
    assert_eq!(observation["evidence"], 1);
    assert!(observation["at"].as_str().unwrap().ends_with('Z'));
}

fn catalog_with_observation_group(plan_enabled: bool, plan_proto: &str, plan_id: &str) -> Catalog {
    let observations: Vec<String> = ["a", "b", "c"]
        .iter()
        .map(|label| {
            format!(
                "{{\"name\":\"{label}.example.org\",\"plan_id\":\"p1\",\"transport\":6,\"family\":4,\"shape\":1,\"probe_path\":\"\",\"ech_origin\":\"\",\"evidence\":1,\"at\":\"2026-09-06T04:08:06Z\"}}"
            )
        })
        .collect();
    let text = format!(
        "{{\"boxes\":[{{\"plans\":[{{\"id\":\"{plan_id}\",\"proto\":\"{plan_proto}\",\"text\":\"r2o-plan 1 1\\nproto tcp tls\\n\",\"enabled\":{plan_enabled}}}]}}],\"domain_observations\":[{}]}}",
        observations.join(",")
    );
    Catalog::parse(text.as_bytes()).unwrap()
}

#[test]
fn prune_unavailable_domain_groups_matches_c() {
    // Enabled tls-план с тем же id: группа остаётся.
    let kept = catalog_with_observation_group(true, "tls", "p1");
    assert_eq!(kept.domain_state.unwrap().groups.len(), 1);

    // Disabled/чужой proto/чужой id: C `prune_unavailable_domain_groups` удаляет.
    for (enabled, proto, id) in [
        (false, "tls", "p1"),
        (true, "quic", "p1"),
        (true, "tls", "p2"),
    ] {
        let pruned = catalog_with_observation_group(enabled, proto, id);
        assert!(
            pruned.domain_state.unwrap().groups.is_empty(),
            "group survived for enabled={enabled} proto={proto} id={id}"
        );
    }
}

#[test]
fn json_core_limits_match_c() {
    // Ровно 64 уровня ok, 65 — отказ.
    let at_limit = format!(
        "{{\"boxes\":[],\"unknown\":{}}}",
        "[".repeat(63) + "0" + &"]".repeat(63)
    );
    assert!(
        Catalog::parse(at_limit.as_bytes()).is_ok(),
        "depth 64 must be accepted"
    );
    let over = format!(
        "{{\"boxes\":[],\"unknown\":{}}}",
        "[".repeat(64) + "0" + &"]".repeat(64)
    );
    assert!(Catalog::parse(over.as_bytes()).is_err());

    let quoted = format!(r#"{{"boxes":[],"unknown":"\\\"{}"}}"#, "[".repeat(128));
    assert!(Catalog::parse(quoted.as_bytes()).is_ok());

    // Обрезка, мусорный escape, неверная UTF-8 — ошибки парсера.
    for bad in [
        br#"{"boxes":["#.as_slice(),
        br#"{"boxes":[}"#,
        b"{\"boxes\":[\"\xff\"]}",
        br#"{"boxes":[],"x":"\q"}"#,
    ] {
        assert!(
            Catalog::parse(bad).is_err(),
            "accepted {}",
            String::from_utf8_lossy(bad)
        );
    }

    // C `jparse_string_fixed`: строки длиннее cap-1 отвергаются.
    assert!(
        Catalog::parse(br#"{"boxes":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}"#).is_ok()
    );
    assert!(
        Catalog::parse(br#"{"boxes":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}"#)
            .is_err()
    );
    let mut signal_kind = String::from("{\"boxes\":[{\"fingerprint\":{\"signals\":[{\"kind\":\"");
    signal_kind.push_str(&"a".repeat(24));
    signal_kind.push_str("\"}]}}]}");
    assert!(Catalog::parse(signal_kind.as_bytes()).is_err());
    let mut binding_target =
        String::from("{\"boxes\":[{\"bindings\":[{\"kind\":\"name\",\"target\":\"");
    binding_target.push_str(&"a".repeat(256));
    binding_target.push_str("\"}]}]}");
    assert!(Catalog::parse(binding_target.as_bytes()).is_err());

    // C `jparse_i32`: границы ровно i32.
    assert!(Catalog::parse(br#"{"boxes":[{"plans":[{"successes":2147483647}]}]}"#).is_ok());
    assert!(Catalog::parse(br#"{"boxes":[{"plans":[{"successes":2147483648}]}]}"#).is_err());
    assert!(Catalog::parse(br#"{"boxes":[{"plans":[{"successes":-2147483649}]}]}"#).is_err());

    // C `jparse_rfc3339`: невалидный календарь отвергается.
    assert!(Catalog::parse(br#"{"boxes":[{"plans":[{"added":"2026-09-06T04:08:03Z"}]}]}"#).is_ok());
    assert!(
        Catalog::parse(br#"{"boxes":[{"plans":[{"added":"2026-13-40T00:00:00Z"}]}]}"#).is_err()
    );
}

#[test]
fn catalog_json_input_handlers_match_c_fields_null_and_errors() {
    let full = br#"{
      "schema":1,
      "boxes":[{
        "id":"box-1",
        "created":"2026-09-06T04:08:02Z",
        "updated":"2026-09-07T07:13:56Z",
        "fingerprint":{"method":2,"signals":[{"kind":"rx-volume","ttl":126,"ttl_delta":-3,"tos":136,"ipid":54321,"volume":16,"seen":2,"packets":45}]},
        "plans":[{"id":"plan-1","proto":"tls","text":"r2o-plan 1 1\nproto tcp tls\n","added":"2026-09-06T04:08:03Z","successes":7,"enabled":true}],
        "bindings":[{"kind":"name","target":"example.org","plan_id":"plan-1","level":1,"confirmed":"2026-09-06T04:08:04Z","successes":2,"enabled":true,"transport":6,"family":6,"shape":11,"tcp_profile":2,"verified_by":1,"input":1,"probe_path":"probe","ech_origin":"ech","recheck_since":"2026-09-06T04:08:05Z","budget":5}]
      }],
      "domain_observations":[{"name":"www.example.org","plan_id":"plan-1","transport":6,"family":4,"shape":1,"probe_path":"probe","ech_origin":"ech","evidence":1,"at":"2026-09-06T04:08:06Z"}],
      "network_whitelist":{"name":"white.example","searched":true,"tx_only":true,"confirmed_utc":"2026-09-06T04:08:07Z"}
    }"#;
    let catalog = Catalog::parse(full).unwrap();
    let signal = &catalog.boxes[0].fingerprint.signals[0];
    assert_eq!(signal.kind, "rx-volume");
    assert_eq!(
        (
            signal.ttl,
            signal.ttl_delta,
            signal.tos,
            signal.ipid,
            signal.volume,
            signal.seen,
            signal.packets
        ),
        (126, -3, 136, 54321, 16, 2, 45)
    );
    assert_eq!(catalog.boxes[0].fingerprint.method, 2);
    assert_eq!(catalog.boxes[0].plans[0].successes, 7);
    assert!(catalog.boxes[0].plans[0].enabled);
    assert!(catalog.boxes[0].plans[0].added > 0);
    let binding = &catalog.boxes[0].bindings[0];
    assert_eq!(binding.transport, 6);
    assert_eq!(binding.family, 6);
    assert_eq!(binding.shape, 11);
    assert_eq!(binding.tcp_profile, 2);
    assert_eq!(binding.budget, 5);
    assert!(binding.recheck.since().is_some_and(|value| value > 0));
    assert!(binding.recheck.monotonic().is_none());
    for (timestamp, unix_time, written) in [
        (Value::Null, None, false),
        ("1970-01-01T00:00:00Z".into(), Some(0), false),
        ("1969-12-31T23:59:59Z".into(), Some(-1), true),
    ] {
        let mut input: Value = serde_json::from_slice(full).unwrap();
        input["boxes"][0]["bindings"][0]["recheck_since"] = timestamp.clone();
        let catalog = Catalog::parse(&serde_json::to_vec(&input).unwrap()).unwrap();
        assert_eq!(catalog.boxes[0].bindings[0].recheck.since(), unix_time);
        let output: Value = serde_json::from_str(&catalog.to_json_at(1).unwrap()).unwrap();
        assert_eq!(
            output["boxes"][0]["bindings"][0].get("recheck_since"),
            written.then_some(&timestamp)
        );
    }
    let observation = &catalog.domain_state.as_ref().unwrap().observations[0];
    assert_eq!(observation.key.transport, 6);
    assert_eq!(observation.key.family, 4);
    assert_eq!(observation.evidence, 1);
    let whitelist = catalog.network_whitelist.as_ref().unwrap();
    assert_eq!(whitelist.name, "white.example");
    assert!(whitelist.searched && whitelist.tx_only);
    assert!(whitelist.confirmed_at.is_some_and(|value| value > 0));

    // C `jeat_null_if_present`/null-массивы: null → пусто.
    let nulls = Catalog::parse(
        br#"{"boxes":[{"plans":null,"bindings":null,"fingerprint":{"signals":null}}]}"#,
    )
    .unwrap();
    assert!(nulls.boxes[0].plans.is_empty());
    assert!(nulls.boxes[0].bindings.is_empty());
    assert!(nulls.boxes[0].fingerprint.signals.is_empty());

    // Неизвестные ключи (в т.ч. вложенные) пропускаются, как jskip_value.
    assert!(Catalog::parse(br#"{"boxes":[{"x":{"y":[1,2,{"z":"q"}]}}],"unknown":1}"#).is_ok());

    // Типы и границы полей: C jparse_u8/i32/u16/bool/rfc3339.
    for invalid in [
        br#"{"boxes":[{"fingerprint":{"signals":[{"ttl":256}]}}]}"#.as_slice(),
        br#"{"boxes":[{"fingerprint":{"signals":[{"ttl":-1}]}}]}"#,
        br#"{"boxes":[{"fingerprint":{"signals":[{"ipid":65536}]}}]}"#,
        br#"{"boxes":[{"fingerprint":{"method":2.5}}]}"#,
        br#"{"boxes":[{"plans":[{"added":"not-a-date"}]}]}"#,
        br#"{"boxes":[{"plans":[{"enabled":"true"}]}]}"#,
        br#"{"boxes":[{"fingerprint":{"signals":[{},{},{},{},{},{},{},{},{}]}}]}"#,
    ] {
        assert!(
            Catalog::parse(invalid).is_err(),
            "accepted {}",
            String::from_utf8_lossy(invalid)
        );
    }
}

#[test]
fn catalog_load_rejects_missing_and_oversized_files_like_c() {
    let dir = std::env::temp_dir().join(format!("r2o-catalog-load-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let missing = dir.join("missing.json");
    assert!(Catalog::load(&missing).is_err());

    let valid = dir.join("valid.json");
    fs::write(&valid, br#"{"schema":1,"boxes":[]}"#).unwrap();
    assert!(Catalog::load(&valid).unwrap().boxes.is_empty());

    let trailing = dir.join("trailing.json");
    fs::write(&trailing, br#"{"schema":1,"boxes":[]} trailing"#).unwrap();
    assert!(Catalog::load(&trailing).is_err());

    // 64 МиБ + 1: разреженный файл, метаданных достаточно для отказа.
    let huge = dir.join("huge.json");
    let file = fs::File::create(&huge).unwrap();
    file.set_len(64 * 1024 * 1024 + 1).unwrap();
    let error = Catalog::load(&huge).unwrap_err().to_string();
    assert!(error.contains("64 MiB"), "{error}");

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn catalog_memory_bytes_matches_c_formula() {
    let mut catalog = Catalog::default();
    assert_eq!(catalog.memory_bytes(), 0);

    catalog.boxes.push(BoxRecord {
        plans: vec![Plan {
            text: "abc".into(),
            ..Default::default()
        }],
        bindings: vec![Binding::default()].into(),
        ..Default::default()
    });
    let expected = std::mem::size_of::<BoxRecord>() as u64
        + std::mem::size_of::<Plan>() as u64
        + std::mem::size_of::<Binding>() as u64
        + 4;
    assert_eq!(catalog.memory_bytes(), expected);

    catalog.domain_state = Some(DomainState::default());
    assert_eq!(
        catalog.memory_bytes(),
        expected + std::mem::size_of::<DomainState>() as u64
    );
}

#[test]
fn accepts_old_catalogs_and_null_arrays_without_inventing_measurements() {
    let input = br#"{"boxes":[{"id":"box-1","created":"2026-09-06T04:08:02Z","updated":"2026-09-07T07:13:56Z","fingerprint":{"method":1,"signals":[]},"plans":null,"bindings":[{"kind":"name","target":"example.org","plan_id":"plan-1","confirmed":"2026-09-06T04:09:29.08957744Z"}]}]}"#;
    let catalog = Catalog::parse(input).unwrap();
    assert_eq!(catalog.boxes.len(), 1);
    assert!(catalog.boxes[0].plans.is_empty());
    assert_eq!(catalog.boxes[0].bindings[0].transport, 0);
    assert_eq!(catalog.boxes[0].bindings[0].family, 4);
    assert_eq!(catalog.boxes[0].bindings[0].shape, 0);
    assert_eq!(catalog.boxes[0].bindings[0].tcp_profile, 0);
    assert_eq!(catalog.boxes[0].bindings[0].verified_by, 0);
    assert_eq!(catalog.boxes[0].bindings[0].confirmed, 1_788_667_769);
}

#[test]
fn null_top_level_boxes_means_an_empty_catalog() {
    let catalog = Catalog::parse(br#"{"schema":1,"boxes":null,"unknown":true}"#).unwrap();
    assert!(catalog.boxes.is_empty());
}

#[test]
fn rejects_float_integer_overlong_string_and_ninth_signal() {
    let float = minimal_with_plan("\"successes\":3.14,");
    assert!(Catalog::parse(float.as_bytes()).is_err());

    let long_id = "x".repeat(40);
    let long = format!(r#"{{"boxes":[{{"id":"{long_id}","fingerprint":{{"signals":[]}}}}]}}"#);
    assert!(Catalog::parse(long.as_bytes()).is_err());

    let nine = (0..9)
        .map(|_| r#"{"kind":"rst","seen":1}"#)
        .collect::<Vec<_>>()
        .join(",");
    let too_many =
        format!(r#"{{"boxes":[{{"id":"box-1","fingerprint":{{"signals":[{nine}]}}}}]}}"#);
    assert!(Catalog::parse(too_many.as_bytes()).is_err());
}

#[test]
fn skips_unknown_fields_and_round_trips_known_measurement_context() {
    let input = br#"{
      "schema":1,
      "unknown":{"deep":[1,true,null]},
      "boxes":[{
        "id":"box-1","created":"2026-09-06T04:08:02Z","updated":"2026-09-07T07:13:56Z",
        "fingerprint":{"method":2,"signals":[{"kind":"rx-volume","ttl":126,"ttl_delta":-3,"tos":136,"ipid":54321,"volume":16,"seen":2,"packets":45,"future":1}]},
        "plans":[{"id":"plan-1","proto":"tls","text":"payload \u2603","added":"2026-09-06T04:09:29Z","successes":4,"enabled":true}],
        "bindings":[{"kind":"name","target":"example.org","plan_id":"plan-1","level":3,"confirmed":"2026-09-06T04:09:29Z","successes":2,"enabled":true,"transport":6,"family":4,"shape":8,"tcp_profile":2,"verified_by":1,"input":2,"probe_path":"/main.css","ech_origin":"edge.example","recheck_since":"2026-09-07T07:13:56Z","budget":3}]
      }]
    }"#;
    let catalog = Catalog::parse(input).unwrap();
    let serialized = catalog.to_json_at(1_788_765_236).unwrap();
    let value: Value = serde_json::from_str(&serialized).unwrap();
    assert_eq!(value["schema"], 1);
    assert_eq!(value["updated"], "2026-09-07T07:13:56Z");
    assert_eq!(
        value["boxes"][0]["fingerprint"]["signals"][0]["ttl_delta"],
        -3
    );
    assert_eq!(value["boxes"][0]["bindings"][0]["transport"], 6);
    assert_eq!(value["boxes"][0]["bindings"][0]["tcp_profile"], 2);
    assert_eq!(value["boxes"][0]["bindings"][0]["input"], 2);
    assert_eq!(value["boxes"][0]["bindings"][0]["probe_path"], "/main.css");
    assert_eq!(value["boxes"][0]["bindings"][0]["budget"], 3);
}

#[test]
fn вид_привязки_сохраняется_до_границы_схемы() {
    let mut value = serde_json::json!({
        "boxes": [{
            "bindings": [{"kind": "абвx"}, {"kind": "tcpord"}, {"kind": ""}, {}]
        }]
    });
    let catalog = Catalog::parse(&serde_json::to_vec(&value).unwrap()).unwrap();
    let serialized = catalog.to_json_at(1_788_765_236).unwrap();
    let output: Value = serde_json::from_str(&serialized).unwrap();
    let bindings = output["boxes"][0]["bindings"].as_array().unwrap();
    let kinds: Vec<_> = bindings.iter().map(|binding| &binding["kind"]).collect();
    assert_eq!(kinds, ["абвx", "tcpord", "", ""]);

    for kind in ["абвxy", "x\0y"] {
        value["boxes"][0]["bindings"][0]["kind"] = kind.into();
        assert!(Catalog::parse(&serde_json::to_vec(&value).unwrap()).is_err());
    }
}

#[test]
fn binding_tcp_profile_round_trips_and_rejects_unknown_values() {
    let input = br#"{"boxes":[{"id":"box-1","fingerprint":{"signals":[]},"bindings":[{"kind":"name","target":"example.org","plan_id":"plan-1","family":6,"shape":11,"tcp_profile":2,"confirmed":"2026-09-06T04:09:29Z"}]}]}"#;
    let catalog = Catalog::parse(input).unwrap();
    assert_eq!(catalog.boxes[0].bindings[0].tcp_profile, 2);
    let written = catalog.to_json_at(1_788_765_236).unwrap();
    assert!(written.contains("\"tcp_profile\": 2"));

    let bad_profile = br#"{"boxes":[{"id":"box-1","fingerprint":{"signals":[]},"bindings":[{"kind":"name","target":"example.org","plan_id":"plan-1","family":4,"shape":1,"tcp_profile":3,"confirmed":"2026-09-06T04:09:29Z"}]}]}"#;
    assert!(Catalog::parse(bad_profile).is_err());

    let bad_family = br#"{"boxes":[{"id":"box-1","fingerprint":{"signals":[]},"bindings":[{"kind":"name","target":"example.org","plan_id":"plan-1","family":5,"shape":1,"tcp_profile":1,"confirmed":"2026-09-06T04:09:29Z"}]}]}"#;
    assert!(Catalog::parse(bad_family).is_err());
}

#[test]
fn rejects_trailing_garbage_and_excessive_nesting() {
    assert!(Catalog::parse(br#"{"boxes":[]} trailing"#).is_err());
    let nested = format!(
        "{{\"boxes\":[],\"unknown\":{}}}",
        "[".repeat(70) + "0" + &"]".repeat(70)
    );
    assert!(Catalog::parse(nested.as_bytes()).is_err());
}

#[test]
fn atomic_save_replaces_the_file_and_leaves_no_temporary_file() {
    let catalog = Catalog::parse(br#"{"boxes":null}"#).unwrap();
    let dir = temp_dir();
    let path = dir.join("catalog.json");
    fs::write(&path, b"old").unwrap();
    catalog.save_atomic(&path, 1_788_765_236).unwrap();
    let written = fs::read_to_string(&path).unwrap();
    let pretty = catalog.to_json_at(1_788_765_236).unwrap();
    assert!(written.len() < pretty.len());
    assert_eq!(
        serde_json::from_str::<Value>(&written).unwrap(),
        serde_json::from_str::<Value>(&pretty).unwrap()
    );
    let round_trip = Catalog::parse(written.as_bytes()).unwrap();
    assert!(round_trip.boxes.is_empty());
    let invalid = Catalog {
        boxes: vec![BoxRecord {
            id: "x".repeat(40),
            ..BoxRecord::default()
        }],
        ..Catalog::default()
    };
    assert!(invalid.save_atomic(&path, 1_788_765_237).is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), written);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn fingerprint_matching_uses_partial_evidence_and_all_same_kind_signals() {
    let catalog = Catalog::parse(
        br#"{"boxes":[{"id":"box-1","fingerprint":{"method":2,"signals":[
          {"kind":"rst","ttl":90,"tos":1,"ipid":1},
          {"kind":"rst","ttl":126,"tos":136,"ipid":54321},
          {"kind":"volume","volume":20}
        ]}}]}"#,
    )
    .unwrap();
    let observed = r2o_controller::catalog::Fingerprint {
        method: 2,
        signals: vec![
            r2o_controller::catalog::Signal {
                kind: "rst".into(),
                ttl: 127,
                tos: 136,
                ipid: 54321,
                ..Default::default()
            },
            r2o_controller::catalog::Signal {
                kind: "new-observation".into(),
                ..Default::default()
            },
        ],
    };
    assert_eq!(catalog.match_fingerprint(&observed), Some(0));
}

#[test]
fn fingerprint_match_requires_one_agreement_and_rejects_known_conflicts() {
    let catalog = Catalog::parse(
        br#"{"boxes":[{"id":"box-1","fingerprint":{"method":2,"signals":[
          {"kind":"rst","ttl":126,"tos":136,"ipid":54321}
        ]}},{"id":"box-2","fingerprint":{"method":1,"signals":[
          {"kind":"rst","ttl":126,"tos":136,"ipid":54321}
        ]}}]}"#,
    )
    .unwrap();
    let no_overlap = r2o_controller::catalog::Fingerprint {
        method: 2,
        signals: vec![r2o_controller::catalog::Signal {
            kind: "volume".into(),
            volume: 20,
            ..Default::default()
        }],
    };
    assert_eq!(catalog.match_fingerprint(&no_overlap), None);
    let conflict = r2o_controller::catalog::Fingerprint {
        method: 2,
        signals: vec![r2o_controller::catalog::Signal {
            kind: "rst".into(),
            ttl: 70,
            tos: 1,
            ipid: 2,
            ..Default::default()
        }],
    };
    assert_eq!(catalog.match_fingerprint(&conflict), None);
}

#[test]
fn catalog_match_returns_the_first_compatible_box_index_like_c() {
    let catalog = Catalog::parse(
        br#"{"boxes":[
          {"id":"box-1","fingerprint":{"method":2,"signals":[
            {"kind":"rst","ttl":126,"tos":136,"ipid":54321}
          ]}},
          {"id":"box-2","fingerprint":{"method":2,"signals":[
            {"kind":"rst","ttl":127,"tos":136,"ipid":54321}
          ]}}
        ]}"#,
    )
    .unwrap();
    let observed = Fingerprint {
        method: 2,
        signals: vec![Signal {
            kind: "rst".into(),
            ttl: 126,
            tos: 136,
            ipid: 54321,
            ..Default::default()
        }],
    };
    // Первый совместимый box, порядок каталога.
    assert_eq!(catalog.match_fingerprint(&observed), Some(0));
    assert_eq!(Catalog::default().match_fingerprint(&observed), None);
}

#[test]
fn derived_domain_groups_are_ignored_and_learning_observations_are_saved() {
    let forged = Catalog::parse(
        br#"{"boxes":[],"domain_groups":[{"suffix":"example.org","plan_id":"forged"}]}"#,
    )
    .unwrap();
    assert!(forged.domain_state.is_none());

    let learned = Catalog::parse(
        br#"{"boxes":[],"domain_observations":[{"name":"one.example.org","plan_id":"plan-1","transport":6,"family":4,"shape":1,"evidence":1,"at":"2026-09-07T07:13:56Z"}],"domain_groups_frozen":true,"domain_groups_disabled":false}"#,
    )
    .unwrap();
    let serialized = learned.to_json_at(1_788_765_236).unwrap();
    let value: Value = serde_json::from_str(&serialized).unwrap();
    assert_eq!(value["domain_groups"], serde_json::json!([]));
    assert_eq!(value["domain_observations"][0]["name"], "one.example.org");
    assert_eq!(value["domain_groups_frozen"], true);
}

#[test]
fn rejects_unknown_schema_versions_and_embedded_nuls() {
    assert!(Catalog::parse(br#"{"schema":2,"boxes":[]}"#).is_err());
    assert!(Catalog::parse(br#"{"boxes":[{"id":"box\u00001"}]}"#).is_err());
}

#[test]
fn imports_donor_catalog_and_converts_every_saved_plan_to_r2o() {
    let dir = temp_dir();
    let donor = dir.join("donor-catalog.json");
    let destination = dir.join("state/catalog.json");
    let source = include_bytes!("fixtures/donor/catalog-real.json");
    fs::write(&donor, source).unwrap();

    assert!(Catalog::import_donor_file(&donor, &destination, 1_792_440_000).unwrap());
    let migrated = Catalog::load(&destination).unwrap();
    assert_eq!(migrated.boxes.len(), 5);
    assert_eq!(
        migrated
            .boxes
            .iter()
            .flat_map(|record| &record.bindings)
            .filter(|binding| binding.enabled)
            .count(),
        318
    );
    let plans = migrated
        .boxes
        .iter()
        .flat_map(|record| &record.plans)
        .collect::<Vec<_>>();
    assert_eq!(plans.len(), 18);
    for plan in plans {
        assert!(plan.text.starts_with("r2o-plan "));
        r2o_controller::plan_text::compile_text(&plan.text)
            .unwrap_or_else(|error| panic!("план {} не прошёл проверку: {error}", plan.id));
    }
    let serialized = fs::read_to_string(&destination).unwrap();
    assert!(!serialized.contains("d2k-plan"));
    assert_eq!(fs::read(&donor).unwrap(), source);

    let before = fs::read(&destination).unwrap();
    assert!(!Catalog::import_donor_file(&donor, &destination, 1_792_440_001).unwrap());
    assert_eq!(fs::read(&destination).unwrap(), before);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn invalid_donor_plan_does_not_create_a_catalog() {
    let dir = temp_dir();
    let donor = dir.join("donor-catalog.json");
    let destination = dir.join("state/catalog.json");
    fs::write(
        &donor,
        br#"{"schema":1,"boxes":[{"id":"box-1","created":"2026-01-01T00:00:00Z","updated":"2026-01-01T00:00:00Z","fingerprint":{"signals":[]},"plans":[{"id":"plan-1","proto":"tls","text":"d2k-plan 1 1\nunknown-directive 1\n","added":"2026-01-01T00:00:00Z"}]}]}"#,
    )
    .unwrap();

    assert!(Catalog::import_donor_file(&donor, &destination, 1_792_440_000).is_err());
    assert!(!destination.exists());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn donor_catalog_import_cli_reports_and_publishes_the_migration() {
    let dir = temp_dir();
    let donor = dir.join("donor-catalog.json");
    let destination = dir.join("state/catalog.json");
    fs::write(&donor, include_bytes!("fixtures/donor/catalog-real.json")).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_r2o-controller"))
        .args([
            "--import-donor-catalog",
            donor.to_str().unwrap(),
            destination.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "импорт не выполнен: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("каталог донора перенесён"));
    let imported = Catalog::load(&destination).unwrap();
    assert_eq!(imported.boxes.len(), 5);
    assert_eq!(
        imported
            .boxes
            .iter()
            .flat_map(|record| &record.plans)
            .count(),
        18
    );
    assert_eq!(
        fs::read(&donor).unwrap().as_slice(),
        include_bytes!("fixtures/donor/catalog-real.json").as_slice()
    );
    fs::remove_dir_all(dir).unwrap();
}

fn minimal_with_plan(extra: &str) -> String {
    format!(
        r#"{{"boxes":[{{"id":"box-1","fingerprint":{{"signals":[]}},"plans":[{{"id":"plan-1","proto":"tls","text":"x","added":"2026-01-01T00:00:00Z",{extra}"enabled":true}}]}}]}}"#
    )
}

fn temp_dir() -> std::path::PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path =
        std::env::temp_dir().join(format!("r2o-catalog-test-{}-{nonce}", std::process::id()));
    fs::create_dir(&path).unwrap();
    path
}

#[test]
fn fingerprint_slack_boundaries_match_c() {
    use r2o_controller::catalog::{Fingerprint, Signal};

    fn signal(kind: &str, ttl: u8, volume: i32) -> Signal {
        Signal {
            kind: kind.into(),
            ttl,
            tos: 1,
            ipid: 7,
            volume,
            ..Default::default()
        }
    }
    fn print(signal: Signal) -> Fingerprint {
        Fingerprint {
            method: 2,
            signals: vec![signal],
        }
    }

    // C same_evidence: допуск объёма не больше 4.
    assert!(print(signal("volume", 64, 20)).is_compatible_with(&print(signal("volume", 64, 24))));
    assert!(!print(signal("volume", 64, 20)).is_compatible_with(&print(signal("volume", 64, 25))));
    // ttl delta <= 2.
    assert!(print(signal("rst", 90, 0)).is_compatible_with(&print(signal("rst", 92, 0))));
    assert!(!print(signal("rst", 90, 0)).is_compatible_with(&print(signal("rst", 93, 0))));
    // tos/ipid сравниваются точно.
    let mut changed = signal("rst", 90, 0);
    changed.tos = 2;
    assert!(!print(signal("rst", 90, 0)).is_compatible_with(&print(changed)));
    let mut changed = signal("rst", 90, 0);
    changed.ipid = 8;
    assert!(!print(signal("rst", 90, 0)).is_compatible_with(&print(changed)));
}

#[test]
fn fp_add_differential_matches_c_sched() {
    fn signal(
        kind: &str,
        ttl: u8,
        tos: u8,
        ipid: u16,
        volume: i32,
        seen: i32,
        packets: i32,
    ) -> Signal {
        Signal {
            kind: kind.into(),
            ttl,
            ttl_delta: 0,
            tos,
            ipid,
            volume,
            seen,
            packets,
            rst_peer_mismatch: false,
        }
    }

    fn scenario(name: &str, steps: &[Signal]) -> Value {
        let mut fingerprint = Fingerprint {
            method: 2,
            signals: Vec::new(),
        };
        for step in steps {
            fingerprint.merge_observed(&Fingerprint {
                method: 2,
                signals: vec![step.clone()],
            });
        }
        serde_json::json!({
            "scenario": name,
            "signals": serde_json::to_value(&fingerprint.signals).unwrap(),
        })
    }

    let scenarios = vec![
        scenario(
            "volume_in_slack",
            &[
                signal("volume", 0, 0, 0, 20, 1, 0),
                signal("volume", 0, 0, 0, 19, 1, 5),
            ],
        ),
        scenario(
            "volume_out_of_slack",
            &[
                signal("volume", 0, 0, 0, 20, 1, 0),
                signal("volume", 0, 0, 0, 24, 1, 0),
            ],
        ),
        scenario(
            "volume_other_kind",
            &[
                signal("volume", 0, 0, 0, 20, 1, 0),
                signal("rx-volume", 0, 0, 0, 20, 1, 0),
            ],
        ),
        scenario(
            "rst_ttl_in_slack",
            &[
                signal("rst", 127, 0x88, 54321, 0, 1, 0),
                signal("rst", 129, 0x88, 54321, 0, 1, 0),
            ],
        ),
        scenario(
            "rst_ttl_out_of_slack",
            &[
                signal("rst", 127, 0x88, 54321, 0, 1, 0),
                signal("rst", 130, 0x88, 54321, 0, 1, 0),
            ],
        ),
        scenario(
            "rst_tos_differs",
            &[
                signal("rst", 127, 0x88, 54321, 0, 1, 0),
                signal("rst", 127, 0x89, 54321, 0, 1, 0),
            ],
        ),
        scenario(
            "rst_seen_and_packets",
            &[
                signal("rst", 127, 0x88, 54321, 0, 1, 7),
                signal("rst", 127, 0x88, 54321, 0, 2, 9),
            ],
        ),
        scenario(
            "eight_signal_cap",
            &(0..9)
                .map(|index| signal(&format!("k{index}"), 0, 0, 0, 0, 1, 0))
                .collect::<Vec<_>>(),
        ),
        scenario(
            "silent_ttl_in_slack",
            &[
                signal("silent", 0, 0, 0, 0, 1, 0),
                signal("silent", 2, 0, 0, 0, 1, 0),
            ],
        ),
    ];
    if let Ok(path) = std::env::var("R2O_FP_ADD_DIFF_OUTPUT") {
        let lines = scenarios
            .iter()
            .map(|scenario| serde_json::to_string(scenario).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(path, format!("{lines}\n")).unwrap();
    }
    assert_eq!(scenarios[0]["signals"][0]["seen"], 2);
    assert_eq!(scenarios[0]["signals"][0]["packets"], 5);
    assert_eq!(scenarios[1]["signals"].as_array().unwrap().len(), 1);
    assert_eq!(scenarios[6]["signals"][0]["packets"], 7);
    assert_eq!(scenarios[7]["signals"].as_array().unwrap().len(), 8);
}
