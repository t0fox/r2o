//! A bounded index into the existing outcome rows. Only compaction moves rows.
use super::{Entry, Outcomes, ProbeScope, fresh};
use crate::tcp_order::Recipe;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::cmp::Reverse;
use std::time::Instant;

pub(super) const LIMIT: usize = 8;

#[derive(Clone, Copy, Debug, Default)]
pub(super) enum Slot {
    #[default]
    Empty,
    PendingInvalid,
    Valid(Recipe),
    Veto(Recipe),
}

impl Slot {
    pub(super) fn empty(&self) -> bool {
        matches!(self, Self::Empty)
    }
    pub(super) fn absent_from_legacy(&self) -> bool {
        self.empty()
            || self
                .get()
                .is_some_and(|recipe| recipe.generated().is_some())
    }

    pub(super) fn get(self) -> Option<Recipe> {
        match self {
            Self::Valid(r) | Self::Veto(r) => Some(r),
            Self::Empty | Self::PendingInvalid => None,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Veto {
    veto: Recipe,
}

impl Serialize for Slot {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match *self {
            Self::Veto(veto) => Veto { veto }.serialize(s),
            _ => self.get().serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for Slot {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = <&serde_json::value::RawValue>::deserialize(d)?;
        Ok(match serde_json::from_str::<Option<Recipe>>(raw.get()) {
            Ok(Some(r)) => Self::Valid(r),
            Ok(None) => Self::Empty,
            Err(_) => match serde_json::from_str::<Veto>(raw.get()) {
                Ok(v) => Self::Veto(v.veto),
                Err(_) => Self::PendingInvalid,
            },
        })
    }
}

pub(super) fn compatible_descriptor(s: ProbeScope, recipe: Recipe) -> bool {
    if s.shape == super::GREASE_HISTORY_SHAPE {
        return compatible(ProbeScope {
            shape: r2k_core::control::SHAPE_MODERN,
            ..s
        }) && matches!(
            recipe.generated(),
            Some(crate::discovery::generated_recipe::GeneratedRecipe::TcpQueue { .. })
        );
    }
    compatible(s)
        && !matches!(
            recipe.generated(),
            Some(crate::discovery::generated_recipe::GeneratedRecipe::Quic(_))
        )
}

pub(super) fn compatible(s: ProbeScope) -> bool {
    s.port != 0
        && matches!(s.family, 4 | 6)
        && crate::tcp_order::compatible_profile(s.shape, s.profile)
}

fn queue_recipe(recipe: Recipe) -> bool {
    use crate::discovery::generated_recipe::GeneratedRecipe;
    matches!(
        recipe.generated(),
        Some(GeneratedRecipe::TcpQueue { .. } | GeneratedRecipe::Quic(_))
    )
}

#[derive(Clone, Copy, Default, Debug, Serialize)]
pub struct RecipeDiagnostics {
    pub records: u8,
    pub state_bytes: usize,
    pub invalid_snapshots: u32,
    pub invalid_descriptors: u32,
    pub excess_snapshots: u32,
    pub duplicate_snapshots: u32,
    pub evicted: u32,
    pub lookups: u32,
    pub selected: u32,
    pub last_rows: u8,
    pub last_candidates: u8,
    pub last_applicable: u8,
    pub last_ns: u64,
    pub last_rejection: Option<RecipeRejection>,
    pub rejections: RejectionCounts,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct RejectionCounts {
    pub empty: u32,
    pub unknown_route: u32,
    pub incompatible_scope: u32,
    pub no_fresh_success: u32,
    pub negative_evidence: u32,
    pub inapplicable: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecipeRejection {
    Empty,
    UnknownRoute,
    IncompatibleScope,
    NoFreshSuccess,
    NegativeEvidence,
    Inapplicable,
}

#[derive(Default)]
pub(super) struct Index {
    rows: [u8; LIMIT],
    len: u8,
}

impl Index {
    pub(super) fn rows(&self) -> &[u8] {
        &self.rows[..usize::from(self.len)]
    }
    pub(super) fn update(&mut self, entries: &mut [Entry], row: usize) -> bool {
        let row = row as u8;
        if let Some(slot) = self.rows().iter().position(|r| *r == row) {
            if entries[usize::from(row)].recipe.empty() {
                self.len -= 1;
                self.rows[slot] = self.rows[usize::from(self.len)];
            }
        } else if !entries[usize::from(row)].recipe.empty() {
            if usize::from(self.len) < LIMIT {
                self.rows[usize::from(self.len)] = row;
                self.len += 1;
            } else {
                let priority = |r: u8| {
                    let e = &entries[usize::from(r)];
                    (e.recent(), e.plan, e.program, e.scope)
                };
                let (slot, &old) = self
                    .rows()
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, r)| priority(**r))
                    .unwrap();
                let evict = if priority(old) < priority(row) {
                    self.rows[slot] = row;
                    old
                } else {
                    row
                };
                entries[usize::from(evict)].recipe = Slot::Empty;
                return true;
            }
        }
        false
    }
}

impl Outcomes {
    pub fn has_recipes(&self) -> bool {
        self.recipes.len != 0
    }

    pub fn has_measured_recipes(&self) -> bool {
        self.recipes.rows().iter().any(|&index| {
            self.entries[usize::from(index)]
                .recipe
                .get()
                .is_some_and(|recipe| !queue_recipe(recipe))
        })
    }

    pub fn has_generated_recipes(&self) -> bool {
        self.recipes.rows().iter().any(|&index| {
            let entry = &self.entries[usize::from(index)];
            entry.scope.shape != super::GREASE_HISTORY_SHAPE
                && entry.recipe.get().is_some_and(queue_recipe)
        })
    }

    /// Чтение измеренного рецепта без увеличения счётчика назначенных проб.
    pub fn preferred_recipe(
        &mut self,
        scope: Option<ProbeScope>,
        target: u64,
        now: u64,
    ) -> Result<Recipe, RecipeRejection> {
        self.preferred_recipe_inner(scope, target, now, Some, false, false)
            .map(|(recipe, _)| recipe)
    }

    /// Выбрать свежий измеренный рецепт, для которого `apply` подготовил план.
    /// Повторные строки проверяются один раз, запрет учитывается по цели.
    pub fn preferred_recipe_with<T>(
        &mut self,
        scope: Option<ProbeScope>,
        target: u64,
        now: u64,
        apply: impl FnMut(Recipe) -> Option<T>,
    ) -> Result<(Recipe, T), RecipeRejection> {
        self.preferred_recipe_inner(scope, target, now, apply, true, false)
    }

    pub fn preferred_generated_with<T>(
        &mut self,
        scope: Option<ProbeScope>,
        target: u64,
        now: u64,
        apply: impl FnMut(Recipe) -> Option<T>,
    ) -> Result<(Recipe, T), RecipeRejection> {
        self.preferred_recipe_inner(scope, target, now, apply, true, true)
    }

    fn preferred_recipe_inner<T>(
        &mut self,
        scope: Option<ProbeScope>,
        target: u64,
        now: u64,
        mut apply: impl FnMut(Recipe) -> Option<T>,
        count_selected: bool,
        generated: bool,
    ) -> Result<(Recipe, T), RecipeRejection> {
        let started = Instant::now();
        let d = &mut self.diagnostics.recipe;
        d.lookups = d.lookups.saturating_add(1);
        d.last_rows = 0;
        d.last_candidates = 0;
        d.last_applicable = 0;
        let result = (|| {
            if self.recipes.len == 0 {
                return Err(RecipeRejection::Empty);
            }
            let scope = scope.ok_or(RecipeRejection::UnknownRoute)?;
            if scope.shape == super::GREASE_HISTORY_SHAPE {
                return Err(RecipeRejection::IncompatibleScope);
            }
            type Rank = (u16, u64, Reverse<u8>, Reverse<u16>, u64);
            let mut blocked = [None; LIMIT];
            let mut eligible: [Option<(Rank, Recipe)>; LIMIT] = [None; LIMIT];
            let mut blocked_count = 0;
            let mut eligible_count = 0;
            let mut matched_scope = false;
            for &row in self.recipes.rows() {
                d.last_rows += 1;
                let e = &self.entries[usize::from(row)];
                if e.scope != scope {
                    continue;
                }
                let Some(r) = e.recipe.get().filter(|&r| queue_recipe(r) == generated) else {
                    continue;
                };
                matched_scope = true;
                if e.rejected_here(target, now) && !blocked[..blocked_count].contains(&Some(r)) {
                    blocked[blocked_count] = Some(r);
                    blocked_count += 1;
                }
                if matches!(e.recipe, Slot::Valid(_))
                    && e.successes != 0
                    && fresh(e.success_at, now)
                {
                    let rank = (
                        e.successes.min(3),
                        e.success_at,
                        Reverse(e.average_probes),
                        Reverse(e.average_ms),
                        r.id(),
                    );
                    if let Some(index) = eligible[..eligible_count]
                        .iter()
                        .position(|slot| slot.is_some_and(|(_, existing)| existing.id() == r.id()))
                    {
                        if eligible[index].is_some_and(|(existing, _)| rank > existing) {
                            eligible[index] = Some((rank, r));
                        }
                    } else if eligible_count < LIMIT {
                        eligible[eligible_count] = Some((rank, r));
                        eligible_count += 1;
                    }
                }
            }
            d.last_candidates = eligible_count as u8;
            if !matched_scope {
                return Err(RecipeRejection::IncompatibleScope);
            }
            if eligible_count == 0 {
                return Err(RecipeRejection::NoFreshSuccess);
            }
            let mut blocked_only = true;
            loop {
                let mut best = None;
                for index in 0..eligible_count {
                    let Some((rank, recipe)) = eligible[index] else {
                        continue;
                    };
                    if blocked[..blocked_count].contains(&Some(recipe)) {
                        continue;
                    }
                    blocked_only = false;
                    if best.is_none_or(|(_, best_rank, _)| rank > best_rank) {
                        best = Some((index, rank, recipe));
                    }
                }
                let Some((index, _, recipe)) = best else {
                    return Err(if blocked_only {
                        RecipeRejection::NegativeEvidence
                    } else {
                        RecipeRejection::Inapplicable
                    });
                };
                eligible[index] = None;
                if let Some(value) = apply(recipe) {
                    d.last_applicable = 1;
                    if count_selected {
                        d.selected = d.selected.saturating_add(1);
                    }
                    return Ok((recipe, value));
                }
            }
        })();
        d.last_rejection = result.as_ref().err().copied();
        if let Err(reason) = result {
            let counts = &mut d.rejections;
            let counter = match reason {
                RecipeRejection::Empty => &mut counts.empty,
                RecipeRejection::UnknownRoute => &mut counts.unknown_route,
                RecipeRejection::IncompatibleScope => &mut counts.incompatible_scope,
                RecipeRejection::NoFreshSuccess => &mut counts.no_fresh_success,
                RecipeRejection::NegativeEvidence => &mut counts.negative_evidence,
                RecipeRejection::Inapplicable => &mut counts.inapplicable,
            };
            *counter = counter.saturating_add(1);
        }
        d.last_ns = started.elapsed().as_nanos().min(u64::MAX.into()) as u64;
        result
    }
    pub(super) fn recipe_diagnostics(&self) -> RecipeDiagnostics {
        RecipeDiagnostics {
            records: self.recipes.len,
            state_bytes: std::mem::size_of::<Index>()
                + self.entries.capacity() * std::mem::size_of::<Entry>(),
            ..self.diagnostics.recipe
        }
    }
    pub(super) fn rebuild_recipe_index(&mut self) {
        self.recipes = Index::default();
        for (i, e) in self.entries.iter().enumerate() {
            if e.recipe.get().is_some() {
                self.recipes.rows[usize::from(self.recipes.len)] = i as u8;
                self.recipes.len += 1;
            }
        }
    }
}
