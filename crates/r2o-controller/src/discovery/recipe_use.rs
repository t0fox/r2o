//! Учёт использования рецептов в пределах задачи и сессии контроллера.

use super::outcomes::{RecipeDiagnostics, RecipeRejection, ResultKind};
use crate::discovery::plan_model::PlanParameters;
use serde::{Serialize, Serializer, ser::SerializeMap};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Skip {
    PrimaryVerified,
    PrimaryIneligible,
    UnsupportedMode,
    MissingClientHello,
    MissingTcpProfile,
    Budget,
    Cancelled,
    NoCompatibleEndpoint,
    Empty,
    UnknownRoute,
    IncompatibleScope,
    NoFreshSuccess,
    NegativeEvidence,
    Inapplicable,
}

impl From<RecipeRejection> for Skip {
    fn from(reason: RecipeRejection) -> Self {
        match reason {
            RecipeRejection::Empty => Self::Empty,
            RecipeRejection::UnknownRoute => Self::UnknownRoute,
            RecipeRejection::IncompatibleScope => Self::IncompatibleScope,
            RecipeRejection::NoFreshSuccess => Self::NoFreshSuccess,
            RecipeRejection::NegativeEvidence => Self::NegativeEvidence,
            RecipeRejection::Inapplicable => Self::Inapplicable,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Path {
    Measured,
    Generated,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Task {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub measured: Option<Selection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generated: Option<Selection>,
}

const _: () = assert!(std::mem::size_of::<Task>() <= 96);

impl Task {
    pub fn is_empty(&self) -> bool {
        self.measured.is_none() && self.generated.is_none()
    }

    pub fn note(&mut self, path: Path, selection: Selection, totals: &mut Totals) {
        if self.slot(path).is_some() {
            return;
        }
        if self.is_empty() {
            increment(&mut totals.tasks_at_gate);
        }
        let previous = self.measured.iter().chain(&self.generated);
        if selection.lookup && !previous.clone().any(|stage| stage.lookup) {
            increment(&mut totals.tasks_with_lookup);
        }
        if selection.trial.is_some() && !previous.clone().any(|stage| stage.trial.is_some()) {
            increment(&mut totals.tasks_with_selection);
        }
        totals.compatible_rows = totals
            .compatible_rows
            .saturating_add(u32::from(selection.compatible_rows));
        totals.candidates = totals
            .candidates
            .saturating_add(u32::from(selection.candidates));
        if selection.trial.is_some() {
            increment(&mut totals.selected);
        }
        if let Some(reason) = selection.skip {
            increment(&mut totals.skipped.0[reason as usize]);
        }
        *self.slot(path) = Some(selection);
    }

    pub fn finish(&mut self, path: Path, result: TrialResult, totals: &mut Totals) {
        let Some(trial) = self
            .slot(path)
            .as_mut()
            .and_then(|stage| stage.trial.as_mut())
        else {
            return;
        };
        if trial.result.is_some() {
            return;
        }
        trial.result = Some(result);
        increment(&mut totals.finished);
        if result.probes > 0 {
            increment(&mut totals.attempted);
        }
        if result.applied {
            increment(&mut totals.applied);
        }
        if result.transport_established {
            increment(&mut totals.transport_established);
        }
        if result.returned_plan {
            increment(&mut totals.returned_plan);
        }
        increment(match result.outcome {
            ResultKind::Application => &mut totals.application,
            ResultKind::Handshake => &mut totals.handshake,
            ResultKind::Rejected => &mut totals.rejected,
            ResultKind::LocalError => &mut totals.local_error,
            ResultKind::Cancelled => &mut totals.cancelled,
            _ => &mut totals.inconclusive,
        });
    }

    fn slot(&mut self, path: Path) -> &mut Option<Selection> {
        match path {
            Path::Measured => &mut self.measured,
            Path::Generated => &mut self.generated,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Selection {
    lookup: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    skip: Option<Skip>,
    #[serde(skip_serializing_if = "is_zero")]
    route_us: u32,
    #[serde(skip_serializing_if = "is_zero")]
    selector_ns: u32,
    #[serde(skip_serializing_if = "is_zero")]
    compatible_rows: u8,
    #[serde(skip_serializing_if = "is_zero")]
    candidates: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    trial: Option<Trial>,
}

impl Selection {
    pub fn skipped(reason: Skip, route: Duration) -> Self {
        Self {
            skip: Some(reason),
            route_us: micros(route),
            ..Self::default()
        }
    }

    pub fn lookup(
        result: Result<PlanParameters, RecipeRejection>,
        diagnostics: RecipeDiagnostics,
        route: Duration,
    ) -> Self {
        Self {
            lookup: true,
            skip: result.err().map(Skip::from),
            route_us: micros(route),
            selector_ns: u32::try_from(diagnostics.last_ns).unwrap_or(u32::MAX),
            compatible_rows: diagnostics.last_rows,
            candidates: diagnostics.last_candidates,
            trial: result.ok().map(|recipe| Trial {
                id: recipe.id(),
                result: None,
            }),
        }
    }

    pub fn from_initial_program(recipe: PlanParameters, route: Duration) -> Self {
        Self {
            lookup: true,
            route_us: micros(route),
            compatible_rows: 1,
            candidates: 1,
            trial: Some(Trial {
                id: recipe.id(),
                result: None,
            }),
            ..Self::default()
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize)]
struct Trial {
    #[serde(serialize_with = "recipe_id")]
    id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<TrialResult>,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct TrialResult {
    pub outcome: ResultKind,
    pub probes: u16,
    pub elapsed_us: u32,
    pub applied: bool,
    pub transport_established: bool,
    pub returned_plan: bool,
}

pub fn micros(elapsed: Duration) -> u32 {
    u32::try_from(elapsed.as_micros()).unwrap_or(u32::MAX)
}

fn recipe_id<S: Serializer>(id: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(&format_args!("{id:016x}"))
}

fn is_zero<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

fn increment(value: &mut u32) {
    *value = value.saturating_add(1);
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Totals {
    pub tasks_at_gate: u32,
    pub tasks_with_lookup: u32,
    pub tasks_with_selection: u32,
    pub compatible_rows: u32,
    pub candidates: u32,
    pub selected: u32,
    pub finished: u32,
    pub attempted: u32,
    pub applied: u32,
    pub transport_established: u32,
    pub application: u32,
    pub handshake: u32,
    pub rejected: u32,
    pub local_error: u32,
    pub cancelled: u32,
    pub inconclusive: u32,
    pub returned_plan: u32,
    skipped: Skips,
}

const _: () = assert!(std::mem::size_of::<Totals>() <= 128);

impl Totals {
    pub fn is_empty(self) -> bool {
        self.tasks_at_gate == 0
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Skips([u32; Skip::Inapplicable as usize + 1]);

impl Serialize for Skips {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use Skip::*;
        let mut map = serializer.serialize_map(None)?;
        for reason in [
            PrimaryVerified,
            PrimaryIneligible,
            UnsupportedMode,
            MissingClientHello,
            MissingTcpProfile,
            Budget,
            Cancelled,
            NoCompatibleEndpoint,
            Empty,
            UnknownRoute,
            IncompatibleScope,
            NoFreshSuccess,
            NegativeEvidence,
            Inapplicable,
        ] {
            let count = self.0[reason as usize];
            if count != 0 {
                map.serialize_entry(&reason, &count)?;
            }
        }
        map.end()
    }
}
