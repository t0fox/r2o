//! Дескрипторы вариантов, которые уже порождает штатный поиск.

use crate::discovery::outcomes::PlanFamily;
use crate::quic_replay::R2oQuicCandidateKind;

// При смене смысла варианта очереди нужен новый номер формата.
const VERSION: u8 = 2;

/// Номер варианта привязан к генератору. Дескриптор не содержит байты плана.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GeneratedRecipe {
    TcpQueue { index: u8, family: PlanFamily },
    Quic(R2oQuicCandidateKind),
    MeasuredOverlap(u16),
    TlsRecord(u16),
}

impl GeneratedRecipe {
    pub fn family(self) -> PlanFamily {
        match self {
            Self::TcpQueue { family, .. } => family,
            Self::Quic(_) => PlanFamily::Quic,
            Self::MeasuredOverlap(_) => PlanFamily::Composite,
            Self::TlsRecord(_) => PlanFamily::TlsRecord,
        }
    }

    pub fn tcp_queue(index: u8, family: PlanFamily) -> Option<Self> {
        (index < 53
            && matches!(
                family,
                PlanFamily::Other
                    | PlanFamily::MeasuredSplit
                    | PlanFamily::Pad64
                    | PlanFamily::Fake
                    | PlanFamily::Seqovl
                    | PlanFamily::Composite
            ))
        .then_some(Self::TcpQueue { index, family })
    }

    pub fn id(self) -> u64 {
        let (source, family, option) = match self {
            Self::TcpQueue { index, family } => (1, family as u8, u16::from(index)),
            Self::Quic(kind) => (2, PlanFamily::Quic as u8, quic_code(kind)),
            Self::MeasuredOverlap(length) => (3, PlanFamily::Composite as u8, length),
            Self::TlsRecord(tail) => (4, PlanFamily::TlsRecord as u8, tail),
        };
        (u64::from(VERSION) << 56) | (source << 48) | (u64::from(family) << 40) | u64::from(option)
    }

    pub fn from_id(id: u64) -> Option<Self> {
        if (id >> 56) as u8 != VERSION {
            return None;
        }
        let family = PlanFamily::from_code(u16::from((id >> 40) as u8))?;
        let recipe = match (id >> 48) as u8 {
            1 => Self::tcp_queue(id as u8, family)?,
            2 if family == PlanFamily::Quic => Self::Quic(quic_kind(id as u16)?),
            3 if family == PlanFamily::Composite && (1..=1400).contains(&(id as u16)) => {
                Self::MeasuredOverlap(id as u16)
            }
            4 if family == PlanFamily::TlsRecord && (1..=4096).contains(&(id as u16)) => {
                Self::TlsRecord(id as u16)
            }
            _ => return None,
        };
        (recipe.id() == id).then_some(recipe)
    }

    pub fn materialize_tls_record(
        self,
        target: &super::DiscoveryTarget,
        hello: Option<&[u8]>,
    ) -> Option<String> {
        let Self::TlsRecord(tail) = self else {
            return None;
        };
        let endpoint = target.endpoint.parse::<std::net::SocketAddr>().ok()?;
        let profile = target.tcp_profile();
        let shape = r2k_core::control::r2k_link_shape_tcp_context(target.shape, profile);
        if !crate::tcp_order::valid_shape(shape)
            || !r2k_core::plan::TcpOrder::valid_scope(endpoint, &target.host)
            || (if endpoint.is_ipv4() { 4 } else { 6 }) != target.family
            || r2k_core::control::r2k_link_shape_tcp_profile(shape) != profile
        {
            return None;
        }
        // Поздний обрыв может сохранить только метаданные клиентской формы.
        // В обоих случаях исполнитель проверяет полную запись на самой пробе.
        if let Some(hello) = hello {
            crate::tcp_order::measured_sni(target, hello)?;
            r2k_core::tls::ClientHelloRecordSplit::near_end(hello, tail)?;
        }
        Some(format!(
            "r2o-plan 1 {}\nid 00000000000000000000000000000000\nproto tcp tls\nscope {endpoint} {}\ntls-record-split {tail}\n",
            r2k_core::plan::TLS_RECORD_SPLIT_EXEC,
            target.host
        ))
    }

    /// Разрешает только конкретный вариант того же генератора для текущих ограничений.
    pub fn materialize_tls(self, shape: u8, send_cap: usize) -> Option<String> {
        let Self::TcpQueue { index, family } = self else {
            return None;
        };
        let candidate = crate::r2o_fallback::plan(usize::from(index), shape, send_cap)?;
        (PlanFamily::classify(&candidate) == family).then_some(candidate)
    }

    /// Восстанавливает номер штатного варианта из точного текста сохранённого плана.
    pub fn saved_seqovl(
        target: &super::DiscoveryTarget,
        hello: &[u8],
        text: &str,
        send_cap: usize,
    ) -> Option<Self> {
        crate::tcp_order::measured_sni(target, hello)?;
        let hex = text.lines().nth(3)?.strip_prefix("payload 2 ")?;
        let arm = crate::r2o_fallback::fixed_seqovl_arm(hex.len() / 2)?;
        let shape = r2k_core::control::r2k_link_shape_tcp_base(target.shape);
        let expected = crate::r2o_fallback::plan(usize::from(arm), shape, send_cap)?;
        super::matches_canonical_plan_text(text, &expected).then_some(Self::TcpQueue {
            index: arm,
            family: PlanFamily::Seqovl,
        })
    }

    /// Воспроизводит точную форму штатного плана заполнения с наложением.
    /// Длина остаётся измеренной, предел сегмента берётся из текущего маршрута.
    pub fn measured_overlap(
        target: &super::DiscoveryTarget,
        hello: &[u8],
        text: &str,
    ) -> Option<Self> {
        crate::tcp_order::measured_sni(target, hello)?;
        let segment: usize = text
            .lines()
            .find_map(|line| line.strip_prefix("segment "))?
            .parse()
            .ok()?;
        let length: u16 = text
            .lines()
            .find_map(|line| line.strip_prefix("payload-pad64 2 "))?
            .strip_suffix(" 15")?
            .parse()
            .ok()?;
        if segment > 1400 || length == 0 || usize::from(length) > segment {
            return None;
        }
        let recipe = Self::MeasuredOverlap(length);
        let shape = r2k_core::control::r2k_link_shape_tcp_base(target.shape);
        let expected =
            crate::r2o_fallback::r2o_pad64_seed_with_len(shape, segment + 72, usize::from(length))?;
        super::matches_canonical_plan_text(text, &expected).then_some(recipe)
    }

    pub fn materialize_overlap(
        self,
        target: &super::DiscoveryTarget,
        hello: &[u8],
        send_cap: usize,
    ) -> Option<String> {
        let Self::MeasuredOverlap(length) = self else {
            return None;
        };
        crate::tcp_order::measured_sni(target, hello)?;
        let shape = r2k_core::control::r2k_link_shape_tcp_base(target.shape);
        let segment = if send_cap == 0 {
            1400
        } else {
            send_cap.checked_sub(72)?.min(1400)
        };
        if length == 0 || usize::from(length) > segment {
            return None;
        }
        crate::r2o_fallback::r2o_pad64_seed_with_len(shape, send_cap, usize::from(length))
    }
}

fn quic_code(kind: R2oQuicCandidateKind) -> u16 {
    use R2oQuicCandidateKind::*;
    match kind {
        TtlStrategy => 1,
        Clearance => 2,
        SplitCrypto => 3,
        UdpLength => 4,
        FragmentControl => 5,
        AdaptiveSplit => 6,
        FragmentShape(shape) => 0x0100 | u16::from(shape),
        OriginalSingle(blob) => 0x0200 | u16::from(blob),
        OriginalRepeats { blob, copies } => 0x0300 | (u16::from(blob) << 4) | u16::from(copies),
        OriginalTtl(ttl) => 0x0400 | u16::from(ttl),
    }
}

fn quic_kind(code: u16) -> Option<R2oQuicCandidateKind> {
    use R2oQuicCandidateKind::*;
    let option = code as u8;
    Some(match code {
        1 => TtlStrategy,
        2 => Clearance,
        3 => SplitCrypto,
        4 => UdpLength,
        5 => FragmentControl,
        6 => AdaptiveSplit,
        0x0101..=0x0104 => FragmentShape(option),
        0x0200..=0x0204 => OriginalSingle(option),
        0x0306 | 0x030b | 0x0336 | 0x033b => OriginalRepeats {
            blob: option >> 4,
            copies: option & 15,
        },
        0x0403 | 0x0405 | 0x0408 | 0x040c => OriginalTtl(option),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan_text::compile_plan;
    use crate::quic_replay::{
        r2o_quic_adaptive_split_candidate, r2o_quic_discovery_candidates,
        r2o_quic_original_fallback_candidates,
    };

    #[test]
    fn tls_record_recipe_keeps_exact_endpoint_and_rejects_other_client_hello() {
        let target = crate::discovery::DiscoveryTarget {
            host: "first.example.org".into(),
            endpoint: "[2001:db8::1]:8443".into(),
            family: 6,
            shape: r2k_core::control::SHAPE_MODERN_TS,
            tcp_profile: 2,
        };
        let hello = crate::hello::modern_client_hello(&target.host).unwrap();
        let recipe = GeneratedRecipe::TlsRecord(1);
        assert_eq!(GeneratedRecipe::from_id(recipe.id()), Some(recipe));
        let text = recipe
            .materialize_tls_record(&target, Some(&hello))
            .unwrap();
        assert_eq!(
            recipe.materialize_tls_record(&target, None).as_deref(),
            Some(text.as_str())
        );
        assert_eq!(PlanFamily::classify(&text), PlanFamily::TlsRecord);
        let plan = compile_plan(&text).unwrap();
        let (_, endpoint_name) = plan.plan().scoped_tls_target().unwrap();
        assert_eq!(endpoint_name, target.host);
        assert_eq!(
            plan.plan()
                .tls_record_split
                .as_ref()
                .unwrap()
                .endpoint
                .to_string(),
            target.endpoint
        );
        assert!(plan.into_wire(true).is_err());
        assert!(compile_plan(&text.replace("r2o-plan 1 17", "r2o-plan 1 16")).is_err());
        assert!(compile_plan(&(text + "order reverse\n")).is_err());
        let other = crate::hello::modern_client_hello("other.example.org").unwrap();
        assert!(
            recipe
                .materialize_tls_record(&target, Some(&other))
                .is_none()
        );
        assert!(
            recipe
                .materialize_tls_record(&target, Some(&hello[..hello.len() - 1]))
                .is_none()
        );
    }

    #[test]
    fn tls_record_binding_retains_measured_profile_from_late_rx() {
        let target = crate::discovery::DiscoveryTarget {
            host: "origin.test".into(),
            endpoint: "192.0.2.1:443".into(),
            family: 4,
            shape: r2k_core::control::SHAPE_LEGACY,
            tcp_profile: r2k_core::control::TCP_PROFILE_TS,
        };
        let text = GeneratedRecipe::TlsRecord(1)
            .materialize_tls_record(&target, None)
            .unwrap();
        let mut catalog = crate::catalog::Catalog::default();
        let id = crate::discovery::add_measured_binding_with_fingerprint_in_box_without_group(
            &mut catalog,
            &target,
            &text,
            1,
            1,
            None,
            None,
        )
        .unwrap();
        let json = catalog.to_json_at(1).unwrap();
        let catalog = crate::catalog::Catalog::parse(json.as_bytes()).unwrap();
        let record = &catalog.boxes[0];
        let saved = record.plans.iter().find(|plan| plan.id == id).unwrap();
        let saved = compile_plan(&saved.text).unwrap();
        let mut binding = record.bindings[0].clone();
        assert_eq!(binding.shape, r2k_core::control::SHAPE_LEGACY_TS);
        assert!(crate::tcp_order::catalog_key(&binding, saved.plan()).is_some());
        binding.port = 8443;
        assert!(crate::tcp_order::catalog_key(&binding, saved.plan()).is_none());
    }

    #[test]
    fn saved_seqovl_recovers_only_exact_queue_programs() {
        let target = crate::discovery::DiscoveryTarget {
            host: "first.example.org".into(),
            endpoint: "192.0.2.1:443".into(),
            family: 4,
            shape: 1,
            tcp_profile: 2,
        };
        let hello = crate::hello::modern_client_hello(&target.host).unwrap();
        for arm in [4, 23, 25, 27, 29, 31, 33, 35] {
            let recipe = GeneratedRecipe::tcp_queue(arm, PlanFamily::Seqovl).unwrap();
            let text = recipe.materialize_tls(1, 1500).unwrap();
            let saved = crate::discovery::plan_text_for_trial(&text, [42; 16]).unwrap();
            assert_eq!(
                GeneratedRecipe::saved_seqovl(&target, &hello, &saved, 1500),
                Some(recipe)
            );
            let changed = saved.replace("split payload_start +1", "split payload_start +2");
            assert!(GeneratedRecipe::saved_seqovl(&target, &hello, &changed, 1500).is_none());
            assert!(GeneratedRecipe::saved_seqovl(&target, &hello, &saved, 72).is_none());
        }
        let saved = "r2o-plan 1 1\nid 7f5b6f0df4eb0ad25cf7fca0359bd06d\nproto tcp tls\n\
                     payload 2 0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f\nsplit payload_start +1\n\
                     seqovl payload=2 poison=0\norder forward\n";
        assert_eq!(
            GeneratedRecipe::saved_seqovl(&target, &hello, saved, 1500),
            GeneratedRecipe::tcp_queue(29, PlanFamily::Seqovl)
        );
        let other = crate::hello::modern_client_hello("second.example.org").unwrap();
        assert!(GeneratedRecipe::saved_seqovl(&target, &other, saved, 1500).is_none());
    }

    #[test]
    fn measured_overlap_requires_the_exact_program_and_current_client_hello() {
        let target = crate::discovery::DiscoveryTarget {
            host: "first.example.org".into(),
            endpoint: "192.0.2.1:443".into(),
            family: 4,
            shape: 1,
            tcp_profile: 2,
        };
        let hello = crate::hello::modern_client_hello(&target.host).unwrap();
        for length in [114, 178] {
            let descriptor = GeneratedRecipe::MeasuredOverlap(length);
            let text = descriptor
                .materialize_overlap(&target, &hello, 1500)
                .unwrap();
            let installed = crate::discovery::plan_text_for_trial(&text, [42; 16]).unwrap();
            assert_eq!(
                GeneratedRecipe::measured_overlap(&target, &hello, &installed),
                Some(descriptor)
            );
            assert_eq!(GeneratedRecipe::from_id(descriptor.id()), Some(descriptor));
            assert!(GeneratedRecipe::from_id(descriptor.id() | (1 << 20)).is_none());
            assert!(
                descriptor
                    .materialize_overlap(&target, &hello, 72 + usize::from(length) - 1)
                    .is_none()
            );
            assert!(
                GeneratedRecipe::measured_overlap(&target, &hello, &(text + "pace 12000\n"))
                    .is_none()
            );
            let next = crate::discovery::DiscoveryTarget {
                host: "second.example.org".into(),
                ..target.clone()
            };
            let next_hello = crate::hello::modern_client_hello(&next.host).unwrap();
            assert!(
                descriptor
                    .materialize_overlap(&next, &hello, 1280)
                    .is_none()
            );
            let remade = descriptor
                .materialize_overlap(&next, &next_hello, 1280)
                .unwrap();
            let expected =
                crate::r2o_fallback::r2o_pad64_seed_with_len(1, 1280, usize::from(length)).unwrap();
            assert_eq!(
                compile_plan(&remade).unwrap().records(),
                compile_plan(&expected).unwrap().records()
            );
        }
    }

    #[test]
    fn generated_tcp_recipe_rebuilds_current_candidate() {
        for index in 0..53 {
            if let Some(candidate) = crate::r2o_fallback::plan(index, 1, 1500) {
                let family = PlanFamily::classify(&candidate);
                let Some(recipe) = GeneratedRecipe::tcp_queue(index as u8, family) else {
                    continue;
                };
                assert_eq!(GeneratedRecipe::from_id(recipe.id()), Some(recipe));
                assert!(GeneratedRecipe::from_id(recipe.id() | (1 << 30)).is_none());
                assert_eq!(recipe.materialize_tls(1, 1500).unwrap(), candidate);
                assert!(recipe.materialize_tls(1, 72).is_none());
                let fresh = recipe.materialize_tls(1, 1280).unwrap();
                let expected = crate::r2o_fallback::plan(index, 1, 1280).unwrap();
                assert_eq!(
                    compile_plan(&fresh).unwrap().records(),
                    compile_plan(&expected).unwrap().records()
                );
            }
        }
    }

    #[test]
    fn quic_recipes_identify_only_existing_candidate_variants() {
        let candidates = r2o_quic_discovery_candidates(None, true)
            .into_iter()
            .chain(r2o_quic_original_fallback_candidates(false, false, false))
            .chain([r2o_quic_adaptive_split_candidate()]);
        for candidate in candidates {
            let recipe = GeneratedRecipe::Quic(candidate.kind);
            assert_eq!(GeneratedRecipe::from_id(recipe.id()), Some(recipe));
            assert!(recipe.materialize_tls(1, 1500).is_none());
        }
        let invalid = GeneratedRecipe::Quic(R2oQuicCandidateKind::FragmentShape(0));
        assert!(GeneratedRecipe::from_id(invalid.id()).is_none());
    }
}
