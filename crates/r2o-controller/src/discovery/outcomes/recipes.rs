//! Параметры исполнения для подготовки нового кандидата из истории планов.
use super::{Entry, Outcomes, ProbeScope, evidence_rank};
use crate::discovery::DiscoveryTarget;
use crate::discovery::plan_model::PlanParameters;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::cmp::Reverse;
use std::time::Instant;

pub(super) const LIMIT: usize = 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Slot(u64);

const VETO_BIT: u64 = 1 << 63;

impl Slot {
    pub(super) const EMPTY: Self = Self(0);
    pub(super) const INVALID: Self = Self(1);

    pub(super) fn valid(recipe: PlanParameters) -> Self {
        debug_assert_eq!(recipe.id() & VETO_BIT, 0);
        Self(recipe.id())
    }

    pub(super) fn veto(recipe: PlanParameters) -> Self {
        Self(Self::valid(recipe).0 | VETO_BIT)
    }

    pub(super) fn is_veto(self) -> bool {
        self.0 & VETO_BIT != 0
    }

    pub(super) fn empty(&self) -> bool {
        *self == Self::EMPTY
    }
    pub(super) fn absent_from_legacy(&self) -> bool {
        self.empty()
            || self
                .get()
                .is_some_and(|recipe| recipe.generated().is_some())
    }

    pub(super) fn get(self) -> Option<PlanParameters> {
        (self != Self::EMPTY && self != Self::INVALID)
            .then(|| PlanParameters::from_checked_id(self.0 & !VETO_BIT))
    }

    pub(super) fn confirmed(self) -> Option<PlanParameters> {
        self.get().filter(|_| !self.is_veto())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Veto {
    veto: PlanParameters,
}

impl Serialize for Slot {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.is_veto() {
            return Veto {
                veto: self.get().unwrap(),
            }
            .serialize(s);
        }
        self.get().serialize(s)
    }
}

impl<'de> Deserialize<'de> for Slot {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = <&serde_json::value::RawValue>::deserialize(d)?;
        Ok(
            match serde_json::from_str::<Option<PlanParameters>>(raw.get()) {
                Ok(Some(r)) => Self::valid(r),
                Ok(None) => Self::EMPTY,
                Err(_) => match serde_json::from_str::<Veto>(raw.get()) {
                    Ok(v) => Self::veto(v.veto),
                    Err(_) => Self::INVALID,
                },
            },
        )
    }
}

pub(super) fn compatible_descriptor(s: ProbeScope, recipe: PlanParameters) -> bool {
    if s.shape == super::GREASE_HISTORY_SHAPE {
        return compatible(ProbeScope {
            shape: r2o_core::control::SHAPE_MODERN,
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

fn queue_recipe(recipe: PlanParameters) -> bool {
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

const _: () = assert!(super::CAPACITY <= u64::BITS as usize);
const MEASURED: usize = 0;
const GENERATED: usize = 1;
const GREASE: usize = 2;

fn row_indices(mut bits: u64) -> impl Iterator<Item = usize> {
    std::iter::from_fn(move || {
        let next = bits.trailing_zeros();
        if next == u64::BITS {
            return None;
        }
        bits &= bits - 1;
        Some(next as usize)
    })
}

impl Outcomes {
    fn parameterized_rows(&self) -> u64 {
        self.parameter_rows[MEASURED] | self.parameter_rows[GENERATED] | self.parameter_rows[GREASE]
    }

    pub(super) fn update_plan_parameters(&mut self, row: usize) -> bool {
        let bit = 1_u64 << row;
        for rows in &mut self.parameter_rows {
            *rows &= !bit;
        }
        self.multicut_rows &= !bit;
        let parameters = self.entries[row].recipe.get();
        let multicut = !self.multicuts[row].is_empty();
        if parameters.is_none() && !multicut {
            return false;
        }
        if let Some(parameters) = parameters {
            let class = if self.entries[row].scope.shape == super::GREASE_HISTORY_SHAPE {
                GREASE
            } else if queue_recipe(parameters) {
                GENERATED
            } else {
                MEASURED
            };
            self.parameter_rows[class] |= bit;
        }
        if multicut {
            self.multicut_rows |= bit;
        }
        // Один общий бюджет на восемь подсказок: одиночный и
        // многоразрезный рецепт одной строки занимают одну позицию.
        let rows = self.parameterized_rows() | self.multicut_rows;
        if rows.count_ones() as usize <= LIMIT {
            return false;
        }
        let evicted = row_indices(rows)
            .min_by_key(|&index| {
                let entry = &self.entries[index];
                (entry.recent(), entry.plan, entry.program, entry.scope)
            })
            .unwrap();
        for rows in &mut self.parameter_rows {
            *rows &= !(1_u64 << evicted);
        }
        self.multicut_rows &= !(1_u64 << evicted);
        self.entries[evicted].recipe = Slot::EMPTY;
        self.multicuts[evicted] = super::MultiCutOrder::EMPTY;
        true
    }

    #[cfg(test)]
    pub(super) fn parameter_entries(&self) -> impl Iterator<Item = &Entry> {
        row_indices(self.parameterized_rows()).map(|index| &self.entries[index])
    }

    pub fn has_recipes(&self) -> bool {
        self.parameterized_rows() != 0
    }

    pub fn has_measured_recipes(&self) -> bool {
        self.parameter_rows[MEASURED] != 0
    }

    pub fn has_generated_recipes(&self) -> bool {
        self.parameter_rows[GENERATED] != 0
    }

    /// Проверка параметров цели перед обращением к таблице маршрутов.
    pub fn has_recipe_for(&self, target: &DiscoveryTarget, generated: bool) -> bool {
        let rows = self.parameter_rows[usize::from(generated)];
        if rows == 0 {
            return false;
        }
        let Ok(endpoint) = target.endpoint.parse::<std::net::SocketAddr>() else {
            return false;
        };
        let profile = target.tcp_profile();
        row_indices(rows).any(|index| {
            let scope = self.entries[index].scope;
            (scope.port, scope.family, scope.shape, scope.profile)
                == (endpoint.port(), target.family, target.shape, profile)
        })
    }

    pub fn has_multicut_recipes(&self) -> bool {
        self.multicut_rows != 0
    }

    /// Проверка параметров цели перед обращением к таблице многоразрезных
    /// подсказок. Ограничения те же, что у одиночного рецепта.
    pub fn has_multicut_recipe_for(&self, target: &DiscoveryTarget) -> bool {
        if self.multicut_rows == 0 {
            return false;
        }
        let Ok(endpoint) = target.endpoint.parse::<std::net::SocketAddr>() else {
            return false;
        };
        let profile = target.tcp_profile();
        row_indices(self.multicut_rows).any(|index| {
            let scope = self.entries[index].scope;
            (scope.port, scope.family, scope.shape, scope.profile)
                == (endpoint.port(), target.family, target.shape, profile)
        })
    }

    /// Чтение измеренного рецепта без увеличения счётчика назначенных проб.
    pub fn preferred_recipe(
        &mut self,
        scope: Option<ProbeScope>,
        target: u64,
        now: u64,
    ) -> Result<PlanParameters, RecipeRejection> {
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
        apply: impl FnMut(PlanParameters) -> Option<T>,
    ) -> Result<(PlanParameters, T), RecipeRejection> {
        self.preferred_recipe_inner(scope, target, now, apply, true, false)
    }

    pub fn preferred_generated_with<T>(
        &mut self,
        scope: Option<ProbeScope>,
        target: u64,
        now: u64,
        apply: impl FnMut(PlanParameters) -> Option<T>,
    ) -> Result<(PlanParameters, T), RecipeRejection> {
        self.preferred_recipe_inner(scope, target, now, apply, true, true)
    }

    /// Компактный упорядоченный список индексов очереди для глубокого запаса.
    /// Использует то же ранжирование Outcomes, что и выбор готового рецепта, но
    /// не собирает тексты планов и не расходует счётчик выбранных проб.
    pub fn preferred_generated_queue_indices(
        &self,
        scope: ProbeScope,
        target: u64,
        now: u64,
    ) -> Vec<u8> {
        let mut indices = [0_u8; LIMIT];
        let count = self.preferred_generated_queue_indices_into(scope, target, now, &mut indices);
        indices[..count].to_vec()
    }

    /// Без выделения памяти записывает до `out.len()` лучших индексов
    /// очереди в порядке ранжирования Outcomes.
    pub fn preferred_generated_queue_indices_into(
        &self,
        scope: ProbeScope,
        target: u64,
        now: u64,
        out: &mut [u8],
    ) -> usize {
        use crate::discovery::generated_recipe::GeneratedRecipe;
        if scope.shape == super::GREASE_HISTORY_SHAPE || !compatible(scope) || out.is_empty() {
            return 0;
        }
        let capacity = LIMIT.min(out.len());
        let mut ranked: [Option<((u32, u64, u64), u8)>; LIMIT] = [None; LIMIT];
        let mut count = 0_usize;
        for index in row_indices(self.parameter_rows[GENERATED]) {
            let entry = &self.entries[index];
            if entry.scope != scope
                || entry.recipe.is_veto()
                || entry.rejected_here(target, now)
                || !entry.fresh_success(now)
            {
                continue;
            }
            let Some(recipe) = entry.recipe.get() else {
                continue;
            };
            let Some(GeneratedRecipe::TcpQueue {
                index: queue_index, ..
            }) = recipe.generated()
            else {
                continue;
            };
            let rank = (
                evidence_rank(entry, &self.comparisons[index], target, now),
                entry.success_at,
                recipe.id(),
            );
            if let Some(slot) = ranked[..count]
                .iter_mut()
                .find(|slot| slot.is_some_and(|(_, queued)| queued == queue_index))
            {
                if let Some((existing, _)) = slot
                    && rank > *existing
                {
                    *existing = rank;
                }
                continue;
            }
            if count < capacity {
                ranked[count] = Some((rank, queue_index));
                count += 1;
                continue;
            }
            // Массив уже заполнен: новый уникальный индекс попадает в топ,
            // только если он лучше наихудшего из сохранённых.
            let Some((worst, slot)) = ranked[..count]
                .iter()
                .enumerate()
                .filter_map(|(slot, entry)| entry.map(|(rank, _)| (rank, slot)))
                .min_by_key(|(rank, _)| *rank)
            else {
                continue;
            };
            if rank > worst {
                ranked[slot] = Some((rank, queue_index));
            }
        }
        ranked[..count].sort_unstable_by_key(|slot| Reverse(slot.map(|(rank, _)| rank)));
        let mut written = 0_usize;
        for slot in &ranked[..count] {
            if let Some((_, queue_index)) = slot {
                out[written] = *queue_index;
                written += 1;
            }
        }
        written
    }

    /// Свежая многоразрезная подсказка для текущей области проверки.
    pub fn preferred_multicut_recipe(
        &mut self,
        scope: Option<ProbeScope>,
        target: u64,
        now: u64,
    ) -> Result<super::MultiCutOrder, RecipeRejection> {
        self.preferred_multicut_inner(scope, target, now, Some, false)
            .map(|(recipe, _)| recipe)
    }

    /// Выбрать свежий многоразрезный рецепт, для которого `apply` подготовил
    /// план на текущем ClientHello. Запрет и отказ по цели учитываются так же,
    /// как у одиночного рецепта.
    pub fn preferred_multicut_recipe_with<T>(
        &mut self,
        scope: Option<ProbeScope>,
        target: u64,
        now: u64,
        apply: impl FnMut(super::MultiCutOrder) -> Option<T>,
    ) -> Result<(super::MultiCutOrder, T), RecipeRejection> {
        self.preferred_multicut_inner(scope, target, now, apply, true)
    }

    fn preferred_multicut_inner<T>(
        &mut self,
        scope: Option<ProbeScope>,
        target: u64,
        now: u64,
        mut apply: impl FnMut(super::MultiCutOrder) -> Option<T>,
        count_selected: bool,
    ) -> Result<(super::MultiCutOrder, T), RecipeRejection> {
        let started = Instant::now();
        let rows = self.multicut_rows;
        let d = &mut self.diagnostics.recipe;
        d.lookups = d.lookups.saturating_add(1);
        d.last_rows = 0;
        d.last_candidates = 0;
        d.last_applicable = 0;
        let result = (|| {
            if rows == 0 {
                return Err(RecipeRejection::Empty);
            }
            let scope = scope.ok_or(RecipeRejection::UnknownRoute)?;
            if scope.shape == super::GREASE_HISTORY_SHAPE {
                return Err(RecipeRejection::IncompatibleScope);
            }
            type Rank = (u32, u64, u64);
            let mut blocked = [0; LIMIT];
            let mut eligible: [Option<(Rank, super::MultiCutOrder)>; LIMIT] = [None; LIMIT];
            let mut blocked_count = 0;
            let mut eligible_count = 0;
            for index in row_indices(rows) {
                let e = &self.entries[index];
                if e.scope != scope {
                    continue;
                }
                d.last_rows += 1;
                let recipe = self.multicuts[index];
                if recipe.is_empty() {
                    continue;
                }
                let key = recipe.key();
                if e.rejected_here(target, now) {
                    blocked[blocked_count] = key;
                    blocked_count += 1;
                }
                if !recipe.vetoed() && e.fresh_success(now) {
                    let rank = (
                        evidence_rank(e, &self.comparisons[index], target, now),
                        e.success_at,
                        key,
                    );
                    if let Some(index) = eligible[..eligible_count]
                        .iter()
                        .position(|slot| slot.is_some_and(|(existing, _)| existing.2 == key))
                    {
                        if eligible[index].is_some_and(|(existing, _)| rank > existing) {
                            eligible[index] = Some((rank, recipe));
                        }
                    } else if eligible_count < LIMIT {
                        eligible[eligible_count] = Some((rank, recipe));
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
                    if candidate
                        .is_some_and(|(_, recipe)| blocked[..blocked_count].contains(&recipe.key()))
                    {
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

    fn preferred_recipe_inner<T>(
        &mut self,
        scope: Option<ProbeScope>,
        target: u64,
        now: u64,
        mut apply: impl FnMut(PlanParameters) -> Option<T>,
        count_selected: bool,
        generated: bool,
    ) -> Result<(PlanParameters, T), RecipeRejection> {
        let started = Instant::now();
        let empty = !self.has_recipes();
        let rows = self.parameter_rows[usize::from(generated)];
        let d = &mut self.diagnostics.recipe;
        d.lookups = d.lookups.saturating_add(1);
        d.last_rows = 0;
        d.last_candidates = 0;
        d.last_applicable = 0;
        let result = (|| {
            if empty {
                return Err(RecipeRejection::Empty);
            }
            let scope = scope.ok_or(RecipeRejection::UnknownRoute)?;
            if scope.shape == super::GREASE_HISTORY_SHAPE {
                return Err(RecipeRejection::IncompatibleScope);
            }
            type Rank = (u32, u64, u64);
            let mut blocked = [0; LIMIT];
            let mut eligible: [Option<(Rank, PlanParameters)>; LIMIT] = [None; LIMIT];
            let mut blocked_count = 0;
            let mut eligible_count = 0;
            for index in row_indices(rows) {
                let e = &self.entries[index];
                if e.scope != scope {
                    continue;
                }
                d.last_rows += 1;
                let r = e.recipe.get().expect("индекс содержит строку с рецептом");
                if e.rejected_here(target, now) {
                    blocked[blocked_count] = r.id();
                    blocked_count += 1;
                }
                if !e.recipe.is_veto() && e.fresh_success(now) {
                    let rank = (
                        evidence_rank(e, &self.comparisons[index], target, now),
                        e.success_at,
                        r.id(),
                    );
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
    pub fn recipe_diagnostics(&self) -> RecipeDiagnostics {
        RecipeDiagnostics {
            records: self.parameterized_rows().count_ones() as u8,
            state_bytes: std::mem::size_of_val(&self.parameter_rows)
                + self.entries.capacity() * std::mem::size_of::<Entry>(),
            ..self.diagnostics.recipe
        }
    }
    pub(super) fn rebuild_recipe_index(&mut self) {
        self.parameter_rows = [0; 3];
        self.multicut_rows = 0;
        for i in 0..self.entries.len() {
            if self.entries[i].recipe.get().is_some() || !self.multicuts[i].is_empty() {
                self.update_plan_parameters(i);
            }
        }
    }
}
