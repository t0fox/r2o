use super::tests::{SCOPE, observation};
use super::*;
use crate::catalog::{BoxRecord, Catalog};
use std::{fs, sync::Mutex};

fn recipe(pace: u16) -> PlanParameters {
    serde_json::from_str(&format!(
        r#"{{"pace":{pace},"offset":0,"anchor":"middle","order":"mixed"}}"#
    ))
    .unwrap()
}

fn record(h: &mut Outcomes, plan: u64, r: Option<PlanParameters>, kind: ResultKind, wall: u64) {
    let mut c = Completion::new(Observation {
        plan,
        ..observation(kind)
    })
    .with_recipe(r);
    c.commit(h, wall);
    c.commit(h, wall);
}

#[test]
fn recipe_selection_reads_each_index_once_and_applies_late_vetoes() {
    let mut h = Outcomes::default();
    let a = recipe(1);
    let b = recipe(2);
    for plan in 1..=64 {
        record(&mut h, plan, None, ResultKind::Application, 100);
    }
    record(&mut h, 1, Some(a), ResultKind::Application, 110);
    record(&mut h, 2, Some(b), ResultKind::Application, 109);
    // Отрицательное появление в другой строке накладывает вето на идентичный дескриптор.
    record(&mut h, 65, Some(a), ResultKind::Rejected, 111);
    assert_eq!(h.preferred_recipe(Some(SCOPE), 1, 112), Ok(b));
    assert_eq!(h.diagnostics().recipe.last_rows, 3);
    assert_eq!(h.preferred_recipe(Some(SCOPE), 2, 112), Ok(a));
    assert_eq!(
        h.preferred_recipe(None, 1, 112),
        Err(RecipeRejection::UnknownRoute)
    );
    assert_eq!(h.diagnostics().recipe.last_rows, 0);
    assert_eq!(h.diagnostics().recipe.rejections.unknown_route, 1);
    for other in [
        ProbeScope { family: 6, ..SCOPE },
        ProbeScope {
            profile: 2,
            ..SCOPE
        },
        ProbeScope {
            path: [4; 16],
            ..SCOPE
        },
        ProbeScope {
            port: 8443,
            ..SCOPE
        },
        ProbeScope { shape: 2, ..SCOPE },
    ] {
        assert_eq!(
            h.preferred_recipe(Some(other), 1, 112),
            Err(RecipeRejection::IncompatibleScope)
        );
    }
    assert_eq!(h.preferred_recipe(Some(SCOPE), 2, 110 + MAX_AGE), Ok(a));
    assert_eq!(
        h.preferred_recipe(Some(SCOPE), 2, 111 + MAX_AGE),
        Err(RecipeRejection::NoFreshSuccess)
    );
    assert_eq!(
        h.preferred_recipe(Some(SCOPE), 2, 50),
        Err(RecipeRejection::NoFreshSuccess)
    );
    for i in 1..=256 {
        record(
            &mut h,
            200 + i,
            Some(recipe(i as u16)),
            ResultKind::Application,
            200 + i,
        );
    }
    assert_eq!(h.entries.len(), CAPACITY);
    assert_eq!(h.entries.capacity(), CAPACITY);
    assert_eq!(h.diagnostics().recipe.records, 8);
    assert!(h.diagnostics().recipe.evicted > 0);
    assert_eq!(h.preferred_recipe(Some(SCOPE), 1, 456), Ok(recipe(256)));
    assert_eq!(h.diagnostics().recipe.last_rows, 8);
}
#[test]
fn applicable_selection_skips_incompatible_late_vetoed_and_repeated_rows() {
    let mut h = Outcomes::default();
    let a = recipe(1);
    let b = recipe(2);
    record(&mut h, 1, Some(a), ResultKind::Application, 100);
    record(&mut h, 1, Some(a), ResultKind::Application, 101);
    record(&mut h, 2, Some(b), ResultKind::Application, 102);
    assert_eq!(h.preferred_recipe(Some(SCOPE), 1, 110), Ok(a));
    assert_eq!(
        h.preferred_recipe_with(Some(SCOPE), 1, 110, |r| (r == b).then_some(9)),
        Ok((b, 9))
    );
    assert_eq!(h.diagnostics().recipe.last_candidates, 2);
    assert_eq!(h.diagnostics().recipe.selected, 1);

    record(&mut h, 1, Some(a), ResultKind::Rejected, 111);
    assert_eq!(h.preferred_recipe(Some(SCOPE), 1, 112), Ok(b));
    assert_eq!(h.preferred_recipe(Some(SCOPE), 2, 112), Ok(a));

    let mut none = Outcomes::default();
    record(&mut none, 1, Some(a), ResultKind::Application, 100);
    assert_eq!(
        none.preferred_recipe_with(Some(SCOPE), 1, 101, |_| None::<()>),
        Err(RecipeRejection::Inapplicable)
    );
    assert_eq!(none.diagnostics().recipe.last_candidates, 1);
    assert_eq!(none.diagnostics().recipe.last_applicable, 0);
    assert_eq!(none.diagnostics().recipe.rejections.inapplicable, 1);
}

#[test]
fn recipe_index_filters_scope_before_ranking_and_prefers_lower_measured_cost() {
    let mut history = Outcomes::default();
    let older = recipe(1);
    let newer = recipe(2);
    let wall = 2 * 24 * 60 * 60;
    let record = |history: &mut Outcomes, plan, recipe, scope, probes, at| {
        for _ in 0..2 {
            Completion::new(Observation {
                scope: Some(scope),
                plan,
                probes,
                ..observation(ResultKind::Application)
            })
            .with_recipe(Some(recipe))
            .commit(history, at);
        }
    };
    record(&mut history, 1, older, SCOPE, 1, wall - 10);
    record(&mut history, 2, newer, SCOPE, 4, wall);
    for plan in 3..=8 {
        record(
            &mut history,
            plan,
            recipe(plan as u16),
            ProbeScope {
                path: [plan as u8; 16],
                port: 8443,
                ..SCOPE
            },
            1,
            wall,
        );
    }
    assert_eq!(history.diagnostics().recipe.records, 8);
    let mut target = crate::discovery::DiscoveryTarget {
        endpoint: format!("192.0.2.1:{}", SCOPE.port).into(),
        host: "example.test".into(),
        family: SCOPE.family,
        shape: SCOPE.shape,
        tcp_profile: SCOPE.profile,
    };
    assert!(history.has_recipe_for(&target, false));
    assert!(!history.has_recipe_for(&target, true));
    target.endpoint = "192.0.2.1:9443".into();
    assert!(!history.has_recipe_for(&target, false));
    assert_eq!(history.preferred_recipe(Some(SCOPE), 1, wall), Ok(older));
    assert_eq!(history.diagnostics().recipe.last_rows, 2);
    assert_eq!(
        history.preferred_recipe(Some(SCOPE), 1, wall + 24 * 60 * 60 - 5),
        Ok(older),
    );
    assert_eq!(
        history.preferred_recipe(Some(SCOPE), 1, wall + MAX_AGE - 5),
        Ok(newer),
    );
    let mut wrong_route = SCOPE;
    wrong_route.path[15] ^= 1;
    assert_eq!(
        history.preferred_recipe(Some(wrong_route), 1, wall),
        Err(RecipeRejection::IncompatibleScope),
    );
    assert_eq!(history.diagnostics().recipe.last_rows, 0);
}

#[test]
fn recipe_ranking_uses_repeated_cost_and_discounted_confidence() {
    let wall = 8 * DAY;
    let mut history = Outcomes::default();
    let confirm = |history: &mut Outcomes, pace, at, elapsed_ms, probes| {
        Completion::new(Observation {
            plan: u64::from(pace),
            elapsed: Duration::from_millis(elapsed_ms),
            probes,
            ..observation(ResultKind::Application)
        })
        .with_recipe(Some(recipe(pace)))
        .commit(history, at);
    };

    // День давности и дополнительная проба обходятся дешевле долгого замера.
    for _ in 0..2 {
        confirm(&mut history, 1, wall - DAY, 40, 3);
    }
    for _ in 0..3 {
        confirm(&mut history, 2, wall, 250, 1);
    }
    confirm(&mut history, 3, wall, 1, 1);
    assert_eq!(
        history.preferred_recipe(Some(SCOPE), 1, wall),
        Ok(recipe(1))
    );
    // Первое быстрое измерение получает половину веса после повторения.
    confirm(&mut history, 3, wall + 1, 401, 1);
    assert_eq!(
        history.preferred_recipe(Some(SCOPE), 1, wall + 1),
        Ok(recipe(1))
    );
    for at in wall + 2..=wall + 5 {
        confirm(&mut history, 3, at, 35, 1);
    }
    assert_eq!(
        history.preferred_recipe(Some(SCOPE), 1, wall + 5),
        Ok(recipe(3))
    );
    assert_eq!(
        history.preferred_recipe(Some(SCOPE), 1, wall + 6 * DAY),
        Ok(recipe(3))
    );
    assert_eq!(
        history.preferred_recipe(Some(SCOPE), 1, wall + MAX_AGE + 6),
        Err(RecipeRejection::NoFreshSuccess),
    );
}

#[test]
fn full_snapshot_with_maximum_width_fields_fits_both_limits() {
    let mut h = Outcomes::default();
    let scope = ProbeScope {
        path: [255; 16],
        port: u16::MAX,
        family: 6,
        shape: 11,
        profile: 2,
    };
    let r: PlanParameters =
        serde_json::from_str(r#"{"pace":60000,"anchor":"middle","order":"reverse","offset":-252}"#)
            .unwrap();
    for i in 0..CAPACITY {
        Completion::new(Observation {
            plan: u64::MAX - i as u64,
            program: u64::MAX,
            scope: Some(scope),
            ..observation(ResultKind::Application)
        })
        .with_recipe((i < 8).then_some(r))
        .commit(&mut h, u64::MAX);
        let e = &mut h.entries[i];
        if i < 8 {
            e.recipe = Slot::veto(r);
        }
        e.average_ms = u16::MAX;
        e.average_probes = u8::MAX;
        e.cost_fraction = u8::MAX;
        e.successes = u16::MAX;
        e.plan_model = u16::MAX;
        e.rejected_at = u64::MAX;
        e.rejected_target = u64::MAX;
        if i < 16 {
            e.client_strike = Some(
                serde_json::from_str(
                    r#"{"target":18446744073709551615,"at":18446744073709551615}"#,
                )
                .unwrap(),
            );
        }
    }
    let dir = std::env::temp_dir().join(format!("r2o-outcome-budget-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("catalog.outcomes.json");
    Snapshot::new(&h.entries).persist(&path).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    assert!(bytes.len() <= MAX_FILE_BYTES as usize);
    let (restored, _) = decode_snapshot(&bytes).unwrap();
    assert_eq!(restored.len(), CAPACITY);
    assert_eq!(restored[0].plan_model, u16::MAX);
    assert!(restored.iter().all(|entry| entry.cost_fraction == 0
        && entry.average_ms == u16::MAX
        && entry.average_probes == u8::MAX));
    assert_eq!(
        serde_json::to_vec(&Snapshot::new(&restored)).unwrap(),
        bytes
    );
    for (i, entry) in h.entries.iter_mut().enumerate() {
        entry.success_at = 1_800_000_000;
        entry.rejected_at = 1_800_000_000;
        entry.cost_fraction = (i + 1) as u8;
    }
    Snapshot::new(&h.entries).persist(&path).unwrap();
    let ordinary = std::fs::read(&path).unwrap();
    assert!(ordinary.len() <= MAX_FILE_BYTES as usize);
    let (restored, _) = decode_snapshot(&ordinary).unwrap();
    assert!(
        restored
            .iter()
            .enumerate()
            .all(|(i, entry)| entry.cost_fraction == (i + 1) as u8)
    );
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_dir(&dir).unwrap();
    eprintln!(
        "entry={} descriptor={} index={} diagnostics={} full_snapshot={}",
        std::mem::size_of::<Entry>(),
        std::mem::size_of::<PlanParameters>(),
        std::mem::size_of_val(&h.parameter_rows),
        std::mem::size_of::<RecipeDiagnostics>(),
        bytes.len()
    );
}

#[test]
fn unrelated_successes_and_lower_evidence_cannot_create_a_recipe() {
    let mut h = Outcomes::default();
    let r = recipe(42);
    for k in [
        ResultKind::Handshake,
        ResultKind::TransportRejected,
        ResultKind::Unknown,
        ResultKind::LocalError,
        ResultKind::Cancelled,
    ] {
        record(&mut h, 1, Some(r), k, 10);
    }
    let app = observation(ResultKind::Application);
    for o in [
        Observation {
            evidence: Evidence {
                applied: false,
                ..app.evidence
            },
            ..app
        },
        Observation {
            evidence: Evidence {
                transport_established: false,
                ..app.evidence
            },
            ..app
        },
        Observation { probes: 0, ..app },
        Observation { scope: None, ..app },
        Observation {
            scope: Some(ProbeScope {
                profile: 0,
                ..SCOPE
            }),
            ..app
        },
    ] {
        Completion::new(o).with_recipe(Some(r)).commit(&mut h, 11);
    }
    assert!(!h.has_recipes());
    record(&mut h, 1, None, ResultKind::Application, 20);
    record(&mut h, 1, Some(r), ResultKind::Rejected, 21);
    assert_eq!(
        h.preferred_recipe(Some(SCOPE), 2, 22),
        Err(RecipeRejection::NoFreshSuccess)
    );
    record(&mut h, 2, Some(r), ResultKind::Application, 23);
    assert_eq!(
        h.preferred_recipe(Some(SCOPE), 1, 24),
        Err(RecipeRejection::NegativeEvidence)
    );
    assert_eq!(h.preferred_recipe(Some(SCOPE), 2, 24), Ok(r));
    // Полный прикладной успех того же плана и области без ClientHello
    // сохраняет уже подтверждённый дескриптор, но не создаёт новый.
    record(&mut h, 2, None, ResultKind::Application, 25);
    assert_eq!(h.preferred_recipe(Some(SCOPE), 2, 25), Ok(r));
}

#[test]
fn recipe_restart_corruption_and_explicit_catalog_rollback() {
    let dir = std::env::temp_dir().join(format!("r2o-recipe-persistence-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("catalog.json");
    let catalog = Catalog {
        boxes: vec![BoxRecord {
            id: "retained-box".into(),
            ..BoxRecord::default()
        }],
        ..Catalog::default()
    };
    catalog.save_atomic(&path, 10).unwrap();
    let catalog_bytes = fs::read(&path).unwrap();
    let now = Instant::now();
    let (mut disk, mut h) = Persistence::load(&path, None, now);
    let r = recipe(42);
    record(&mut h, 1, Some(r), ResultKind::Application, 10);
    record(&mut h, 2, None, ResultKind::Application, 11);
    let h = Mutex::new(h);
    disk.save(&h, now, 11, true).unwrap();
    let bytes = fs::read(&disk.path).unwrap();
    let mut rows: Vec<serde_json::Value> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(rows[0]["recipe_hint"], format!("{:016x}", r.id()));
    assert!(rows[1].get("recipe_hint").is_none());
    assert_eq!(
        Persistence::load(&path, None, now)
            .1
            .preferred_recipe(Some(SCOPE), 1, 12),
        Ok(r)
    );

    // Существующие снимки появились раньше портативного идентификатора. Отсутствующая
    // необязательная подсказка — это обычная история.
    let hint = rows[0]
        .as_object_mut()
        .unwrap()
        .remove("recipe_hint")
        .unwrap();
    rows[0]["recipe"] = serde_json::json!({"anchor":"middle","pace":42,"order":"mixed","offset":0});
    let load = |rows: &[serde_json::Value]| {
        fs::write(&disk.path, serde_json::to_vec(rows).unwrap()).unwrap();
        Persistence::load(&path, None, now).1
    };
    assert_eq!(load(&rows).preferred_recipe(Some(SCOPE), 1, 12), Ok(r));
    rows[0].as_object_mut().unwrap().remove("recipe");
    assert_eq!(load(&rows).diagnostics().records, 2);
    assert!(!load(&rows).has_recipes());
    rows[0]["recipe_hint"] = hint.clone();
    for bad in [
        serde_json::json!({"offset":0,"order":"mixed","anchor":"middle"}),
        serde_json::json!("ff0203000000002a"),
        serde_json::json!({"veto":"invalid"}),
    ] {
        rows[1]["recipe_hint"] = bad;
        let mut bad = load(&rows);
        assert_eq!(bad.diagnostics().records, 2);
        assert_eq!(bad.diagnostics().recipe.invalid_descriptors, 1);
        assert_eq!(
            bad.preferred_recipe(Some(SCOPE), 1, 12),
            Err(RecipeRejection::Empty)
        );
    }
    rows[1]["recipe_hint"] = hint.clone();
    rows[1]["scope"]["port"] = 0.into();
    assert_eq!(load(&rows).diagnostics().recipe.invalid_descriptors, 1);
    let duplicates = [rows[0].clone(), rows[0].clone()];
    assert_eq!(
        load(&duplicates).diagnostics().recipe.duplicate_snapshots,
        1
    );
    let mut excess = vec![rows[0].clone(); 9];
    for (i, row) in excess.iter_mut().enumerate() {
        row["plan"] = (i as u64).into();
    }
    let too_many = load(&excess);
    assert_eq!(too_many.diagnostics().records, 9);
    assert_eq!(too_many.diagnostics().recipe.excess_snapshots, 1);
    assert!(!too_many.has_recipes());
    for malformed in [
        b"[{".to_vec(),
        vec![b' '; MAX_FILE_BYTES as usize + 1],
        serde_json::to_vec(&vec![rows[0].clone(); 65]).unwrap(),
    ] {
        fs::write(&disk.path, malformed).unwrap();
        let bad = Persistence::load(&path, None, now).1;
        assert_eq!(bad.diagnostics().records, 0);
        assert_eq!(bad.diagnostics().recipe.invalid_snapshots, 1);
    }
    fs::write(&disk.path, &bytes).unwrap();
    assert!(
        write_atomic(&disk.path, 8, 8, true, |w| {
            w.write_all(b"longer-than-eight")
                .map_err(|e| CatalogError::new(e.to_string()))
        })
        .is_err()
    );
    assert_eq!(fs::read(&disk.path).unwrap(), bytes);

    // Неудачная очистка оставляет грязное состояние пригодным для повторной попытки.
    record(&mut h.lock().unwrap(), 3, None, ResultKind::Application, 12);
    let saved_path = disk.path.clone();
    disk.path = dir.join("absent/failed");
    assert!(disk.save(&h, now, 12, true).is_err());
    assert_eq!(h.lock().unwrap().diagnostics().save_errors, 1);
    disk.path = saved_path;
    disk.save(&h, now, 12, true).unwrap();
    assert_eq!(
        Persistence::load(&path, None, now).1.diagnostics().records,
        3
    );
    fs::write(&disk.path, bytes).unwrap();
    let (mut disk, mut before) = Persistence::load(&path, None, now);
    assert_eq!(before.diagnostics().records, 2);
    assert_eq!(before.preferred_recipe(Some(SCOPE), 1, 12), Ok(r));
    let before = Mutex::new(before);
    disk.save(&before, now + SAVE_INTERVAL, MAX_AGE + 20, false)
        .unwrap();
    assert!(!before.lock().unwrap().has_recipes());
    assert_eq!(fs::read(&disk.path).unwrap(), b"[]");
    assert_eq!(fs::read(&path).unwrap(), catalog_bytes);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn generated_recipe_survives_restart_and_reuses_the_existing_queue() {
    use crate::discovery::generated_recipe::GeneratedRecipe;
    use crate::r2o_fallback::FallbackQueue;

    let mut cold = FallbackQueue::new_owned_search();
    let (mut attempts, (arm, text)) = (0..53)
        .find_map(|i| {
            let (arm, text) = cold.next_candidate(SCOPE.shape, 1500)?;
            (i > 5 && PlanFamily::classify(&text) == PlanFamily::Fake)
                .then_some((i + 1, (arm, text)))
        })
        .unwrap();
    assert!(attempts > 6);
    let generated = GeneratedRecipe::tcp_queue(arm, PlanFamily::Fake).unwrap();
    let recipe_generated = PlanParameters::from_generated(generated);
    let now = Instant::now();
    let directory =
        std::env::temp_dir().join(format!("r2o-generated-recipe-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let catalog = directory.join("catalog.json");
    let (mut persistence, mut outcomes) = Persistence::load(&catalog, None, now);
    record(
        &mut outcomes,
        1,
        Some(recipe(12)),
        ResultKind::Application,
        100,
    );
    let observe_generated = |outcomes: &mut Outcomes, result: ResultKind, family| {
        Completion::new(Observation {
            plan: 2,
            program: plan_key(&text),
            ..observation(result)
        })
        .with_family(family)
        .with_plan_model(crate::discovery::plan_model::PlanModel::tag_from_text(
            &text,
        ))
        .with_recipe(Some(recipe_generated))
        .commit(outcomes, 100);
    };
    observe_generated(&mut outcomes, ResultKind::Unknown, PlanFamily::Fake);
    observe_generated(&mut outcomes, ResultKind::Application, PlanFamily::Seqovl);
    assert!(
        outcomes
            .preferred_generated_with(Some(SCOPE), 11, 100, Some)
            .is_err()
    );
    observe_generated(&mut outcomes, ResultKind::Application, PlanFamily::Fake);
    let outcomes = std::sync::Mutex::new(outcomes);
    persistence.save(&outcomes, now, 100, true).unwrap();
    let file = std::fs::read_to_string(directory.join("catalog.outcomes.json")).unwrap();
    assert!(file.contains("\"gr\""));
    assert_eq!(file.matches("\"recipe_hint\"").count(), 1);
    let (_, mut restored) = Persistence::load(&catalog, None, now);
    assert_eq!(
        restored.preferred_recipe(Some(SCOPE), 11, 101),
        Ok(recipe(12))
    );

    let mut next = FallbackQueue::new_owned_search();
    assert!(
        restored
            .preferred_generated_with(
                Some(ProbeScope {
                    port: 8443,
                    ..SCOPE
                }),
                11,
                101,
                |recipe| next.prefer(recipe.generated()?, SCOPE.shape, 1280),
            )
            .is_err()
    );
    let (selected, rebuilt) = restored
        .preferred_generated_with(Some(SCOPE), 11, 101, |recipe| {
            next.prefer(recipe.generated()?, SCOPE.shape, 1280)
        })
        .unwrap();
    assert_eq!(selected, recipe_generated);
    assert_eq!(
        rebuilt,
        crate::r2o_fallback::plan(usize::from(arm), SCOPE.shape, 1280).unwrap()
    );
    assert!(next.prefer(generated, SCOPE.shape, 1280).is_none());
    println!("cold_candidates={} repeated_candidates=1", attempts);
    while let Some((_, candidate)) = next.next_candidate(SCOPE.shape, 1280) {
        assert_ne!(candidate, rebuilt);
        attempts += 1;
        assert!(attempts < 106);
    }

    let mut damaged: serde_json::Value = serde_json::from_str(&file).unwrap();
    damaged[0]["gr"] = serde_json::json!("invalid");
    std::fs::write(&persistence.path, serde_json::to_vec(&damaged).unwrap()).unwrap();
    let (mut persistence, mut restored) = Persistence::load(&catalog, None, now);
    assert_eq!(restored.diagnostics().records, 2);
    assert_eq!(restored.diagnostics().recipe.invalid_descriptors, 1);
    assert!(!restored.has_generated_recipes());
    assert_eq!(
        restored.preferred_recipe(Some(SCOPE), 11, 101),
        Ok(recipe(12))
    );
    persistence
        .save(&Mutex::new(restored), now + SAVE_INTERVAL, 101, false)
        .unwrap();
    let cleaned = std::fs::read_to_string(&persistence.path).unwrap();
    assert!(!cleaned.contains("\"gr\""));

    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn deep_fallback_finds_outcomes_ranked_descriptor_beyond_first_sixteen() {
    use crate::discovery::generated_recipe::GeneratedRecipe;
    use crate::r2o_fallback::{FallbackQueue, plan};

    let shape = SCOPE.shape;
    let send_cap = 1492;
    let fast_texts: Vec<String> = (0..16)
        .filter_map(|index| plan(index, shape, send_cap))
        .collect();
    let measured = plan(12, shape, send_cap).unwrap();
    let (deep_index, deep_text) = (16..53)
        .rev()
        .find_map(|index| {
            let text = plan(index, shape, send_cap)?;
            let family = PlanFamily::classify(&text);
            (matches!(
                family,
                PlanFamily::Fake | PlanFamily::Seqovl | PlanFamily::Composite
            ) && !fast_texts.contains(&text)
                && text != measured)
                .then_some((index as u8, text))
        })
        .expect("deep queue has a unique variant beyond the fast path");
    let family = PlanFamily::classify(&deep_text);
    assert!(matches!(
        family,
        PlanFamily::Fake | PlanFamily::Seqovl | PlanFamily::Composite
    ));
    let generated = GeneratedRecipe::tcp_queue(deep_index, family).unwrap();
    let recipe_generated = PlanParameters::from_generated(generated);
    let mut outcomes = Outcomes::default();
    let mut completion = Completion::new(Observation {
        plan: 900,
        program: plan_key(&deep_text),
        target: 11,
        probes: 2,
        elapsed: std::time::Duration::from_millis(80),
        ..observation(ResultKind::Application)
    })
    .with_family(family)
    .with_plan_model(crate::discovery::plan_model::PlanModel::tag_from_text(
        &deep_text,
    ))
    .with_recipe(Some(recipe_generated));
    completion.commit(&mut outcomes, 100);
    completion.commit(&mut outcomes, 100);
    let indices = outcomes.preferred_generated_queue_indices(SCOPE, 11, 101);
    assert_eq!(indices.first(), Some(&deep_index));
    assert_eq!(
        outcomes
            .preferred_generated_with(Some(SCOPE), 11, 101, Some)
            .unwrap()
            .0,
        recipe_generated
    );

    // Первая проба быстрого пути не меняется.
    assert_eq!(
        FallbackQueue::new(&measured).next(shape, send_cap).unwrap(),
        plan(0, shape, send_cap).unwrap()
    );
    // При том же малом бюджете история поднимает подтверждённый дескриптор
    // сразу после быстрых плеч, а без неё он находится позже.
    let mut plain_queue = FallbackQueue::new(&measured);
    let mut plain_position = None;
    let mut plain_probes = 0;
    while let Some(candidate) = plain_queue.next(shape, send_cap) {
        plain_probes += 1;
        if candidate == deep_text {
            plain_position = Some(plain_probes);
            break;
        }
    }
    assert!(plain_position.is_some_and(|position| position > 13));
    let mut queue = FallbackQueue::new_with_preferences(&measured, &[], &indices, false);
    let mut probes = 0;
    let mut found_position = None;
    while let Some(candidate) = queue.next(shape, send_cap) {
        probes += 1;
        if candidate == deep_text {
            found_position = Some(probes);
            break;
        }
    }
    assert!(found_position.is_some_and(|position| position <= 13));
    assert!(probes < plain_position.unwrap());
    assert_eq!(
        outcomes.preferred_generated_queue_indices(
            ProbeScope {
                path: [4; 16],
                ..SCOPE
            },
            11,
            101,
        ),
        Vec::<u8>::new()
    );
    assert!(
        outcomes
            .preferred_generated_queue_indices(SCOPE, 11, 101 + MAX_AGE)
            .is_empty()
    );
}

#[test]
fn grease_recipe_is_persisted_without_entering_the_ordinary_queue() {
    use crate::discovery::generated_recipe::GeneratedRecipe;

    let grease = ProbeScope {
        shape: GREASE_HISTORY_SHAPE,
        ..SCOPE
    };
    let text = crate::r2o_fallback::plan(7, SCOPE.shape, 1500).unwrap();
    let family = PlanFamily::classify(&text);
    let recipe = PlanParameters::from_generated(GeneratedRecipe::tcp_queue(7, family).unwrap());
    let mut outcomes = Outcomes::default();
    let observe = |outcomes: &mut Outcomes, scope, result| {
        Completion::new(Observation {
            scope: Some(scope),
            ..observation(result)
        })
        .with_family(family)
        .with_plan_model(crate::discovery::plan_model::PlanModel::tag_from_text(
            &text,
        ))
        .with_recipe(Some(recipe))
        .with_tls_mode(Some(match scope.shape {
            GREASE_HISTORY_SHAPE => TlsEvidenceMode::Grease,
            r2o_core::control::SHAPE_ECH_TCP => TlsEvidenceMode::Ech,
            _ => TlsEvidenceMode::Plain,
        }))
        .commit(outcomes, 100);
    };
    observe(&mut outcomes, grease, ResultKind::Handshake);
    assert!(outcomes.entries.is_empty());
    observe(&mut outcomes, grease, ResultKind::Application);
    assert_eq!(outcomes.parameter_entries().count(), 1);
    assert!(!outcomes.has_generated_recipes());
    for scope in [SCOPE, grease] {
        assert!(
            outcomes
                .preferred_generated_with(Some(scope), 11, 101, Some)
                .is_err()
        );
    }

    observe(&mut outcomes, SCOPE, ResultKind::Application);
    observe(
        &mut outcomes,
        ProbeScope {
            shape: r2o_core::control::SHAPE_ECH_TCP,
            ..SCOPE
        },
        ResultKind::Handshake,
    );
    let diagnostics = outcomes.diagnostics().tls_evidence;
    assert_eq!(
        (diagnostics.plain.application, diagnostics.plain.handshake),
        (1, 0)
    );
    assert_eq!(
        (diagnostics.grease.application, diagnostics.grease.handshake),
        (1, 1)
    );
    assert_eq!(
        (diagnostics.ech.application, diagnostics.ech.handshake),
        (0, 1)
    );
    let snapshot = Snapshot::new(&outcomes.entries);
    let wire = serde_json::to_vec(&snapshot).unwrap();
    let (entries, invalid) = decode_snapshot(&wire).unwrap();
    assert!(!invalid);
    assert_eq!(entries.len(), 2);
    assert!(
        entries
            .iter()
            .all(|entry| entry.recipe.get() == Some(recipe))
    );
    let mut old: serde_json::Value = serde_json::from_slice(&wire).unwrap();
    old[0].as_object_mut().unwrap().remove("gg").unwrap();
    let (entries, invalid) = decode_snapshot(&serde_json::to_vec(&old).unwrap()).unwrap();
    assert!(!invalid);
    assert!(
        entries
            .iter()
            .any(|entry| entry.scope == SCOPE && entry.recipe.get() == Some(recipe))
    );
    assert!(
        entries
            .iter()
            .any(|entry| entry.scope == grease && entry.recipe.get().is_none())
    );
}

#[test]
fn stale_recipe_does_not_borrow_an_unlabeled_success_after_recent_rejection() {
    let mut outcomes = Outcomes::default();
    let descriptor = recipe(42);
    let later = MAX_AGE + 12;
    record(
        &mut outcomes,
        1,
        Some(descriptor),
        ResultKind::Application,
        10,
    );
    record(
        &mut outcomes,
        1,
        Some(descriptor),
        ResultKind::Rejected,
        later - 3,
    );
    assert_eq!(
        outcomes.preferred_recipe(Some(SCOPE), 1, later),
        Err(RecipeRejection::NoFreshSuccess)
    );
    record(&mut outcomes, 1, None, ResultKind::Application, later);
    assert!(!outcomes.has_recipes());
    assert_eq!(outcomes.history_snapshots(later)[0].successes, 1);
    record(
        &mut outcomes,
        1,
        Some(descriptor),
        ResultKind::Application,
        later + 1,
    );
    assert_eq!(
        outcomes.preferred_recipe(Some(SCOPE), 1, later + 1),
        Ok(descriptor)
    );
}

#[test]
fn measured_composite_round_trips_alongside_the_existing_queue() {
    use crate::discovery::{generated_recipe::GeneratedRecipe, plan_model::PlanModel};
    let descriptor = PlanParameters::from_generated(GeneratedRecipe::MeasuredOverlap(178));
    let text = crate::r2o_fallback::r2o_pad64_seed_with_len(1, 1500, 178).unwrap();
    let mut outcomes = Outcomes::default();
    let mut note = |result| {
        Completion::new(observation(result))
            .with_family(PlanFamily::Composite)
            .with_plan_model(PlanModel::tag_from_text(&text))
            .with_recipe(Some(descriptor))
            .commit(&mut outcomes, 100);
    };
    note(ResultKind::TransportAck);
    assert!(!outcomes.has_recipes());
    Completion::new(observation(ResultKind::Application))
        .with_family(PlanFamily::Composite)
        .with_plan_model(PlanModel::tag_from_text(&text))
        .with_recipe(Some(descriptor))
        .commit(&mut outcomes, 100);
    let queued = PlanParameters::from_generated(
        GeneratedRecipe::tcp_queue(0, PlanFamily::MeasuredSplit).unwrap(),
    );
    let queued_text = crate::r2o_fallback::plan(0, 1, 1500).unwrap();
    Completion::new(Observation {
        plan: 12,
        ..observation(ResultKind::Application)
    })
    .with_family(PlanFamily::MeasuredSplit)
    .with_plan_model(PlanModel::tag_from_text(&queued_text))
    .with_recipe(Some(queued))
    .commit(&mut outcomes, 100);

    let wire = serde_json::to_vec(&Snapshot::new(&outcomes.entries)).unwrap();
    let mut json: serde_json::Value = serde_json::from_slice(&wire).unwrap();
    assert!(json[0]["mo"].is_string() && json[0]["gr"].is_string());
    let (entries, invalid) = decode_snapshot(&wire).unwrap();
    assert!(!invalid);
    let mut restored = Outcomes {
        entries,
        ..Outcomes::default()
    };
    restored.rebuild_recipe_index();
    assert_eq!(
        restored.preferred_recipe(Some(SCOPE), 2, 101),
        Ok(descriptor)
    );
    assert_eq!(
        restored.preferred_generated_with(Some(SCOPE), 2, 101, Some),
        Ok((queued, queued))
    );
    assert!(
        restored
            .preferred_recipe(
                Some(ProbeScope {
                    port: 8443,
                    ..SCOPE
                }),
                2,
                101
            )
            .is_err()
    );
    json[0]["mo"] = "invalid".into();
    let (entries, invalid) = decode_snapshot(&serde_json::to_vec(&json).unwrap()).unwrap();
    assert!(invalid);
    assert_eq!(
        entries
            .iter()
            .filter_map(|entry| entry.recipe.get())
            .collect::<Vec<_>>(),
        vec![queued]
    );
}

#[test]
fn recipe_eviction_and_expiry_preserve_other_fresh_history_after_reload() {
    let directory =
        std::env::temp_dir().join(format!("r2o-recipe-eviction-{}", std::process::id()));
    fs::create_dir(&directory).unwrap();
    let catalog = directory.join("catalog.json");
    let now = Instant::now();
    let (mut persistence, mut outcomes) = Persistence::load(&catalog, None, now);
    for index in 0..=recipes::LIMIT as u64 {
        record(
            &mut outcomes,
            index + 1,
            Some(recipe(index as u16 + 1)),
            ResultKind::Application,
            10 + index,
        );
    }
    assert_eq!(outcomes.diagnostics().recipe.evicted, 1);
    assert_eq!(outcomes.diagnostics().records, recipes::LIMIT + 1);
    persistence
        .save(&Mutex::new(outcomes), now, 18, true)
        .unwrap();
    let (mut persistence, restored) = Persistence::load(&catalog, None, now);
    let rows = restored
        .history_snapshots(18)
        .into_iter()
        .filter(|row| row.recipe.is_some())
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), recipes::LIMIT);
    assert!(!rows.iter().any(|row| row.recipe == Some(recipe(1))));
    let after_ttl = MAX_AGE + 12;
    persistence
        .save(&Mutex::new(restored), now + SAVE_INTERVAL, after_ttl, false)
        .unwrap();
    let (_, restored) = Persistence::load(&catalog, None, now);
    assert_eq!(restored.parameter_entries().count(), recipes::LIMIT - 1);
    assert_eq!(restored.diagnostics().records, recipes::LIMIT - 1);
    fs::remove_dir_all(directory).unwrap();
}
