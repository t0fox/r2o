//! A bounded index into the existing outcome rows. Only compaction moves rows.
use super::{Entry, Outcomes, ProbeScope, evidence_rank, fresh};
use crate::discovery::DiscoveryTarget;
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
    rows: [IndexedRow; LIMIT],
    len: u8,
}

// Младшие шесть бит указывают на строку, следующие два хранят класс.
// За ними идут параметры цели и два байта ключа маршрута.
const ROW_MASK: u64 = 63;
const ENDPOINT_MASK: u64 = 0x0000_ffff_ffff_ffc0;
const _: () = assert!(super::CAPACITY <= ROW_MASK as usize + 1);
const MEASURED: u8 = 0;
const GENERATED: u8 = 1;
const GREASE: u8 = 2;

#[derive(Clone, Copy, Default)]
struct IndexedRow(u64);

impl IndexedRow {
    fn index(self) -> usize {
        (self.0 & ROW_MASK) as usize
    }

    fn class(self) -> u8 {
        (self.0 as u8) >> 6
    }

    fn key(scope: ProbeScope, class: u8) -> u64 {
        let [port_hi, port_lo] = scope.port.to_be_bytes();
        u64::from_be_bytes([
            scope.path[0],
            scope.path[1],
            scope.family,
            scope.shape,
            scope.profile,
            port_hi,
            port_lo,
            class << 6,
        ])
    }
}

impl Index {
    fn indexed(&self) -> &[IndexedRow] {
        &self.rows[..usize::from(self.len)]
    }

    pub(super) fn rows(&self) -> impl Iterator<Item = usize> + '_ {
        self.indexed().iter().map(|row| row.index())
    }

    pub(super) fn update(&mut self, entries: &mut [Entry], row: usize) -> bool {
        let existing = self.rows().position(|index| index == row);
        let Some(recipe) = entries[row].recipe.get() else {
            if let Some(slot) = existing {
                self.len -= 1;
                self.rows[slot] = self.rows[usize::from(self.len)];
            }
            return false;
        };
        let scope = entries[row].scope;
        let class = if scope.shape == super::GREASE_HISTORY_SHAPE {
            GREASE
        } else if queue_recipe(recipe) {
            GENERATED
        } else {
            MEASURED
        };
        let indexed = IndexedRow(IndexedRow::key(scope, class) | row as u64);
        if let Some(slot) = existing {
            self.rows[slot] = indexed;
            return false;
        }
        if usize::from(self.len) < LIMIT {
            self.rows[usize::from(self.len)] = indexed;
            self.len += 1;
            return false;
        }

        let priority = |r: usize| {
            let e = &entries[r];
            (e.recent(), e.plan, e.program, e.scope)
        };
        let (slot, old) = self
            .rows()
            .enumerate()
            .min_by_key(|&(_, r)| priority(r))
            .unwrap();
        let evicted = if priority(old) < priority(row) {
            self.rows[slot] = indexed;
            old
        } else {
            row
        };
        entries[evicted].recipe = Slot::Empty;
        true
    }
}

impl Outcomes {
    pub fn has_recipes(&self) -> bool {
        self.recipes.len != 0
    }

    pub fn has_measured_recipes(&self) -> bool {
        self.recipes.indexed().iter().any(|r| r.class() == MEASURED)
    }

    pub fn has_generated_recipes(&self) -> bool {
        self.recipes
            .indexed()
            .iter()
            .any(|r| r.class() == GENERATED)
    }

    /// Проверка параметров цели перед обращением к таблице маршрутов.
    pub fn has_recipe_for(&self, target: &DiscoveryTarget, generated: bool) -> bool {
        let any = if generated {
            self.has_generated_recipes()
        } else {
            self.has_measured_recipes()
        };
        if !any {
            return false;
        }
        let Ok(endpoint) = target.endpoint.parse::<std::net::SocketAddr>() else {
            return false;
        };
        let scope = ProbeScope {
            path: [0; 16],
            port: endpoint.port(),
            family: target.family,
            shape: target.shape,
            profile: target.tcp_profile(),
        };
        let key = IndexedRow::key(scope, u8::from(generated));
        self.recipes
            .indexed()
            .iter()
            .any(|r| r.0 & ENDPOINT_MASK == key)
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
            type Rank = (u32, u64, u64);
            let mut blocked = [0; LIMIT];
            let mut eligible: [Option<(Rank, Recipe)>; LIMIT] = [None; LIMIT];
            let mut blocked_count = 0;
            let mut eligible_count = 0;
            let key = IndexedRow::key(scope, u8::from(generated));
            for &row in self.recipes.indexed() {
                if row.0 & !ROW_MASK != key {
                    continue;
                }
                let e = &self.entries[row.index()];
                if e.scope != scope {
                    continue;
                }
                d.last_rows += 1;
                let r = e.recipe.get().expect("индекс содержит строку с рецептом");
                if e.rejected_here(target, now) {
                    blocked[blocked_count] = r.id();
                    blocked_count += 1;
                }
                if matches!(e.recipe, Slot::Valid(_))
                    && e.successes != 0
                    && fresh(e.success_at, now)
                {
                    // Для рецептов учитываем и младший бит времени в миллисекундах.
                    let cost = (evidence_rank(e, now) << 1) | u32::from(!e.average_ms & 1);
                    let rank = (cost, e.success_at, r.id());
                    if let Some(index) = eligible[..eligible_count]
                        .iter()
                        .position(|slot| slot.is_some_and(|(existing, _)| existing.2 == rank.2))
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
            if d.last_rows == 0 {
                return Err(RecipeRejection::IncompatibleScope);
            }
            if eligible_count == 0 {
                return Err(RecipeRejection::NoFreshSuccess);
            }
            let eligible = &mut eligible[..eligible_count];
            if blocked_count != 0 {
                for candidate in eligible.iter_mut() {
                    if candidate.is_some_and(|(_, r)| blocked[..blocked_count].contains(&r.id())) {
                        *candidate = None;
                    }
                }
            }
            let (best, _) = eligible
                .iter()
                .enumerate()
                .filter_map(|(index, candidate)| candidate.map(|(rank, _)| (index, rank)))
                .max_by_key(|&(_, rank)| rank)
                .ok_or(RecipeRejection::NegativeEvidence)?;
            eligible.swap(0, best);
            for index in 0..eligible.len() {
                let Some((_, recipe)) = eligible[index] else {
                    break;
                };
                if let Some(value) = apply(recipe) {
                    d.last_applicable = 1;
                    if count_selected {
                        d.selected = d.selected.saturating_add(1);
                    }
                    return Ok((recipe, value));
                }
                if index == 0 {
                    eligible[1..]
                        .sort_unstable_by_key(|candidate| Reverse(candidate.map(|(rank, _)| rank)));
                }
            }
            Err(RecipeRejection::Inapplicable)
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
        for i in 0..self.entries.len() {
            if self.entries[i].recipe.get().is_some() {
                self.recipes.update(&mut self.entries, i);
            }
        }
    }
}
