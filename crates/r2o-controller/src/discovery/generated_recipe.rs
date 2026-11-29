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
}

impl GeneratedRecipe {
    pub fn family(self) -> PlanFamily {
        match self {
            Self::TcpQueue { family, .. } => family,
            Self::Quic(_) => PlanFamily::Quic,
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
            _ => return None,
        };
        (recipe.id() == id).then_some(recipe)
    }

    /// Разрешает только конкретный вариант того же генератора для текущих ограничений.
    pub fn materialize_tls(self, shape: u8, send_cap: usize) -> Option<String> {
        let Self::TcpQueue { index, family } = self else {
            return None;
        };
        let candidate = crate::r2o_fallback::plan(usize::from(index), shape, send_cap)?;
        (PlanFamily::classify(&candidate) == family).then_some(candidate)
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
