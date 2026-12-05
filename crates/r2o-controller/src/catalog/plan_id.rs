use super::{CatalogError, MAX_PLAN_ID_BYTES, validate_string};
use rustc_hash::FxHashSet;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::borrow::Borrow;
use std::cell::RefCell;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

/// Идентификатор программы, общий для плана, привязок и снимков каталога.
#[derive(Debug)]
pub struct CatalogPlanId(PlanIdStorage);

#[derive(Debug)]
enum PlanIdStorage {
    Shared(Arc<str>),
    Owned(Box<str>),
}

impl Clone for CatalogPlanId {
    #[inline]
    fn clone(&self) -> Self {
        Self(match &self.0 {
            PlanIdStorage::Shared(value) => PlanIdStorage::Shared(Arc::clone(value)),
            PlanIdStorage::Owned(value) => PlanIdStorage::Owned(Box::from(value.as_ref())),
        })
    }
}

impl CatalogPlanId {
    #[inline]
    pub fn as_str(&self) -> &str {
        match &self.0 {
            PlanIdStorage::Shared(value) => value,
            PlanIdStorage::Owned(value) => value,
        }
    }

    pub(super) fn deserialize_binding<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        deserializer.deserialize_str(PlanIdVisitor { plan: false })
    }

    pub(super) fn validate(&self, field: &str) -> Result<(), CatalogError> {
        match &self.0 {
            PlanIdStorage::Shared(_) => Ok(()),
            PlanIdStorage::Owned(value) => validate_string(value, MAX_PLAN_ID_BYTES, field),
        }
    }

    #[cfg(test)]
    pub(crate) fn shares_storage_with(&self, other: &Self) -> bool {
        matches!((&self.0, &other.0), (PlanIdStorage::Shared(left), PlanIdStorage::Shared(right)) if Arc::ptr_eq(left, right))
    }
}

impl Default for CatalogPlanId {
    fn default() -> Self {
        Self(PlanIdStorage::Owned(Box::default()))
    }
}

impl std::ops::Deref for CatalogPlanId {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for CatalogPlanId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for CatalogPlanId {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl<T: AsRef<str> + ?Sized> PartialEq<T> for CatalogPlanId {
    fn eq(&self, other: &T) -> bool {
        let left = self.as_str();
        let right = other.as_ref();
        std::ptr::eq(left, right) || left == right
    }
}

impl Eq for CatalogPlanId {}

impl Hash for CatalogPlanId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl PartialOrd for CatalogPlanId {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for CatalogPlanId {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl fmt::Display for CatalogPlanId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl From<&str> for CatalogPlanId {
    fn from(value: &str) -> Self {
        if value.len() <= MAX_PLAN_ID_BYTES && !value.as_bytes().contains(&0) {
            Self(PlanIdStorage::Shared(Arc::from(value)))
        } else {
            Self(PlanIdStorage::Owned(value.into()))
        }
    }
}

impl From<String> for CatalogPlanId {
    fn from(value: String) -> Self {
        if value.len() <= MAX_PLAN_ID_BYTES && !value.as_bytes().contains(&0) {
            Self(PlanIdStorage::Shared(Arc::from(value)))
        } else {
            Self(PlanIdStorage::Owned(value.into_boxed_str()))
        }
    }
}

impl Serialize for CatalogPlanId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CatalogPlanId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(PlanIdVisitor { plan: true })
    }
}

struct PlanIdVisitor {
    plan: bool,
}

impl serde::de::Visitor<'_> for PlanIdVisitor {
    type Value = CatalogPlanId;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("идентификатор плана")
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
        if self.plan {
            let id = CatalogPlanId::from(value);
            if let PlanIdStorage::Shared(shared) = &id.0 {
                LOADING_PLAN_IDS.with_borrow_mut(|ids| {
                    if let Some(ids) = ids {
                        ids.remember(shared);
                    }
                });
            }
            return Ok(id);
        }
        let shared = LOADING_PLAN_IDS.with_borrow_mut(|ids| ids.as_mut()?.lookup(value));
        Ok(CatalogPlanId(shared.map_or_else(
            || PlanIdStorage::Owned(value.into()),
            PlanIdStorage::Shared,
        )))
    }
}

thread_local! {
    static LOADING_PLAN_IDS: RefCell<Option<LoadingPlanIds>> = const { RefCell::new(None) };
}

#[derive(Default)]
struct LoadingPlanIds {
    first: Option<Arc<str>>,
    indexed: Option<Box<[Option<Arc<str>>; 256]>>,
    collisions: FxHashSet<Arc<str>>,
    registered: usize,
    misses: u8,
}

impl LoadingPlanIds {
    fn remember(&mut self, id: &Arc<str>) {
        self.misses = 0;
        if self.registered >= 256 {
            return;
        }
        if self.indexed.is_none() {
            match self.first.take() {
                None => {
                    self.first = Some(Arc::clone(id));
                    self.registered = 1;
                    return;
                }
                Some(first) if &first == id => {
                    self.first = Some(first);
                    return;
                }
                Some(first) => {
                    let mut indexed = Box::new(std::array::from_fn(|_| None));
                    let slot = Self::bucket(&first);
                    indexed[slot] = Some(first);
                    self.indexed = Some(indexed);
                }
            }
        }
        let Some(indexed) = &mut self.indexed else {
            return;
        };
        let slot = &mut indexed[Self::bucket(id)];
        if let Some(existing) = slot {
            if existing != id && self.collisions.insert(Arc::clone(id)) {
                self.registered += 1;
            }
        } else {
            *slot = Some(Arc::clone(id));
            self.registered += 1;
        }
    }

    fn lookup(&mut self, value: &str) -> Option<Arc<str>> {
        // Следующая запись плана возобновляет поиск после исчерпания бюджета промахов.
        if self.misses == 128 || value.len() > MAX_PLAN_ID_BYTES {
            return None;
        }
        let found = if let Some(indexed) = &self.indexed {
            indexed[Self::bucket(value)]
                .as_ref()
                .filter(|id| id.as_ref() == value)
                .or_else(|| self.collisions.get(value))
        } else {
            self.first.as_ref().filter(|id| id.as_ref() == value)
        };
        if let Some(id) = found {
            return Some(Arc::clone(id));
        }
        self.misses += 1;
        None
    }

    fn bucket(value: &str) -> usize {
        // Хвост распределяет шестнадцатеричные ID по таблице.
        // Перед переиспользованием всегда сверяем строку целиком.
        let tail = value
            .as_bytes()
            .last_chunk::<4>()
            .map_or(0, |bytes| u32::from_le_bytes(*bytes));
        ((tail ^ (tail >> 16)).wrapping_mul(0x9e37_79b9) >> 24) as usize
    }
}

pub(super) struct RestorePlanIds(Option<LoadingPlanIds>);

impl RestorePlanIds {
    pub(super) fn begin() -> Self {
        Self(LOADING_PLAN_IDS.replace(Some(LoadingPlanIds::default())))
    }
}

impl Drop for RestorePlanIds {
    fn drop(&mut self) {
        LOADING_PLAN_IDS.replace(self.0.take());
    }
}
