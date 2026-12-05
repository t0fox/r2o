use crate::catalog::Binding;
use serde::de::{SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::iter::FlatMap;
use std::ops::{Index, IndexMut};
use std::slice;
use std::sync::Arc;

const BLOCK_LEN: usize = 128;
type Block = Arc<Vec<Binding>>;

/// Привязки в порядке каталога. Снимки используют общие блоки до записи.
#[derive(Clone, Debug, Default)]
pub struct CatalogBindings(Vec<Block>);

impl CatalogBindings {
    pub(crate) fn with_capacity(len: usize) -> Self {
        Self(Vec::with_capacity(len.div_ceil(BLOCK_LEN)))
    }

    pub fn len(&self) -> usize {
        self.0
            .last()
            .map_or(0, |tail| (self.0.len() - 1) * BLOCK_LEN + tail.len())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[inline]
    pub fn iter(&self) -> BindingIter<'_> {
        self.into_iter()
    }

    pub(crate) fn chunks(&self) -> impl Iterator<Item = &[Binding]> {
        self.0.iter().map(|block| block.as_slice())
    }

    pub(crate) fn try_for_each<E>(
        &self,
        mut visit: impl FnMut(&Binding) -> Result<(), E>,
    ) -> Result<(), E> {
        for chunk in self.chunks() {
            chunk.iter().try_for_each(&mut visit)?;
        }
        Ok(())
    }

    pub fn iter_mut(&mut self) -> BindingIterMut<'_> {
        self.into_iter()
    }

    pub fn get(&self, index: usize) -> Option<&Binding> {
        self.0.get(index / BLOCK_LEN)?.get(index % BLOCK_LEN)
    }

    pub fn last_mut(&mut self) -> Option<&mut Binding> {
        Arc::make_mut(self.0.last_mut()?).last_mut()
    }

    pub fn push(&mut self, binding: Binding) {
        if let Some(tail) = self.0.last_mut()
            && tail.len() < BLOCK_LEN
        {
            Arc::make_mut(tail).push(binding);
        } else {
            let mut tail = Vec::with_capacity(if self.0.is_empty() { 1 } else { BLOCK_LEN });
            tail.push(binding);
            self.0.push(Arc::new(tail));
        }
    }

    pub fn remove(&mut self, index: usize) -> Binding {
        let block = index / BLOCK_LEN;
        let binding = Arc::make_mut(&mut self.0[block]).remove(index % BLOCK_LEN);
        self.close_gaps(block);
        binding
    }

    /// Найти подходящие привязки и записать изменения только в их блоки.
    pub fn update_where(
        &mut self,
        mut matches: impl FnMut(&Binding) -> bool,
        mut update: impl FnMut(&mut Binding),
    ) -> usize {
        let mut changed = 0;
        for block in &mut self.0 {
            let Some(first) = block.iter().position(&mut matches) else {
                continue;
            };
            let block = Arc::make_mut(block);
            update(&mut block[first]);
            changed += 1;
            for binding in &mut block[first + 1..] {
                if matches(binding) {
                    update(binding);
                    changed += 1;
                }
            }
        }
        changed
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&Binding) -> bool) {
        let mut removed = Vec::new();
        for (index, block) in self.0.iter().enumerate() {
            let mut mask = 0u128;
            for (position, binding) in block.iter().enumerate() {
                if !keep(binding) {
                    mask |= 1u128 << position;
                }
            }
            if mask != 0 {
                removed.push((index, mask));
            }
        }
        let Some(&(first_gap, _)) = removed.first() else {
            return;
        };
        for (index, mut mask) in removed {
            Arc::make_mut(&mut self.0[index]).retain(|_| {
                let keep = mask & 1 == 0;
                mask >>= 1;
                keep
            });
        }
        self.close_gaps(first_gap);
    }

    fn close_gaps(&mut self, first_gap: usize) {
        // Заполняем блоки слева направо, чтобы индекс по-прежнему делился на размер блока.
        let mut destination = first_gap;
        for source in first_gap + 1..self.0.len() {
            while destination < source && !self.0[source].is_empty() {
                let (head, tail) = self.0.split_at_mut(source);
                let target = &mut head[destination];
                let original = &mut tail[0];
                let count = (BLOCK_LEN - target.len()).min(original.len());
                if count != 0 {
                    Arc::make_mut(target).extend(Arc::make_mut(original).drain(..count));
                }
                if target.len() == BLOCK_LEN {
                    destination += 1;
                }
            }
        }
        while self.0.last().is_some_and(|block| block.is_empty()) {
            self.0.pop();
        }
    }
}

impl PartialEq for CatalogBindings {
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len()
            && self
                .0
                .iter()
                .zip(&other.0)
                .all(|(left, right)| Arc::ptr_eq(left, right) || **left == **right)
    }
}

impl Index<usize> for CatalogBindings {
    type Output = Binding;

    fn index(&self, index: usize) -> &Binding {
        &self.0[index / BLOCK_LEN][index % BLOCK_LEN]
    }
}

impl IndexMut<usize> for CatalogBindings {
    fn index_mut(&mut self, index: usize) -> &mut Binding {
        &mut Arc::make_mut(&mut self.0[index / BLOCK_LEN])[index % BLOCK_LEN]
    }
}

pub struct BindingIter<'a> {
    blocks: slice::Iter<'a, Block>,
    current: slice::Iter<'a, Binding>,
}

impl<'a> Iterator for BindingIter<'a> {
    type Item = &'a Binding;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if let Some(binding) = self.current.next() {
            return Some(binding);
        }
        self.current = self.blocks.next()?.iter();
        self.current.next()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let tail = self
            .blocks
            .as_slice()
            .last()
            .map_or(0, |tail| (self.blocks.len() - 1) * BLOCK_LEN + tail.len());
        let len = self.current.len() + tail;
        (len, Some(len))
    }

    fn fold<B, F>(self, initial: B, mut fold: F) -> B
    where
        F: FnMut(B, Self::Item) -> B,
    {
        let initial = self.current.fold(initial, &mut fold);
        self.blocks
            .fold(initial, |value, block| block.iter().fold(value, &mut fold))
    }

    fn find<P>(&mut self, mut matches: P) -> Option<Self::Item>
    where
        P: FnMut(&Self::Item) -> bool,
    {
        if let Some(binding) = self.current.find(&mut matches) {
            return Some(binding);
        }
        for block in self.blocks.by_ref() {
            self.current = block.iter();
            if let Some(binding) = self.current.find(&mut matches) {
                return Some(binding);
            }
        }
        None
    }

    fn position<P>(&mut self, mut matches: P) -> Option<usize>
    where
        P: FnMut(Self::Item) -> bool,
    {
        let mut offset = self.current.len();
        if let Some(position) = self.current.position(&mut matches) {
            return Some(position);
        }
        for block in self.blocks.by_ref() {
            self.current = block.iter();
            if let Some(position) = self.current.position(&mut matches) {
                return Some(offset + position);
            }
            offset += block.len();
        }
        None
    }
}

impl ExactSizeIterator for BindingIter<'_> {}

pub type BindingIterMut<'a> =
    FlatMap<slice::IterMut<'a, Block>, &'a mut [Binding], fn(&mut Block) -> &mut [Binding]>;

impl<'a> IntoIterator for &'a CatalogBindings {
    type Item = &'a Binding;
    type IntoIter = BindingIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        BindingIter {
            blocks: self.0.iter(),
            current: [].iter(),
        }
    }
}

impl<'a> IntoIterator for &'a mut CatalogBindings {
    type Item = &'a mut Binding;
    type IntoIter = BindingIterMut<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.0
            .iter_mut()
            .flat_map(|block| Arc::make_mut(block).as_mut_slice())
    }
}

impl From<Vec<Binding>> for CatalogBindings {
    fn from(bindings: Vec<Binding>) -> Self {
        if bindings.len() <= BLOCK_LEN {
            if bindings.is_empty() {
                Self::default()
            } else {
                Self(vec![Arc::new(bindings)])
            }
        } else {
            bindings.into_iter().collect()
        }
    }
}

impl FromIterator<Binding> for CatalogBindings {
    fn from_iter<I: IntoIterator<Item = Binding>>(iter: I) -> Self {
        let iter = iter.into_iter();
        let mut bindings = Self::with_capacity(iter.size_hint().0);
        bindings.extend(iter);
        bindings
    }
}

impl Extend<Binding> for CatalogBindings {
    fn extend<I: IntoIterator<Item = Binding>>(&mut self, iter: I) {
        let mut iter = iter.into_iter();
        let Some(first) = iter.next() else {
            return;
        };
        let mut items = std::iter::once(first).chain(iter);
        if let Some(tail) = self.0.last_mut()
            && tail.len() < BLOCK_LEN
        {
            let remaining = BLOCK_LEN - tail.len();
            Arc::make_mut(tail).extend(items.by_ref().take(remaining));
        }
        while let Some(first) = items.next() {
            let capacity = if self.0.is_empty() {
                (1 + items.size_hint().0.min(BLOCK_LEN - 1)).max(4)
            } else {
                BLOCK_LEN
            };
            let mut block = Vec::with_capacity(capacity);
            block.push(first);
            block.extend(items.by_ref().take(BLOCK_LEN - 1));
            self.0.push(Arc::new(block));
        }
    }
}

impl Serialize for CatalogBindings {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}

impl<'de> Deserialize<'de> for CatalogBindings {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BindingsVisitor;

        impl<'de> Visitor<'de> for BindingsVisitor {
            type Value = CatalogBindings;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("массив привязок")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut source: A) -> Result<Self::Value, A::Error> {
                let mut bindings = CatalogBindings::default();
                let mut block = Vec::new();
                while let Some(binding) = source.next_element()? {
                    if block.len() == BLOCK_LEN {
                        bindings.0.push(Arc::new(block));
                        block = Vec::with_capacity(BLOCK_LEN);
                    }
                    block.push(binding);
                }
                if !block.is_empty() {
                    bindings.0.push(Arc::new(block));
                }
                Ok(bindings)
            }
        }

        deserializer.deserialize_seq(BindingsVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_arch = "mips")]
    use crate::catalog::Catalog;

    fn sample() -> CatalogBindings {
        (0..(BLOCK_LEN * 3 + 5))
            .map(|index| Binding {
                successes: index as i32,
                family: 4,
                ..Binding::default()
            })
            .collect()
    }

    #[test]
    #[cfg(target_arch = "mips")]
    fn каталог_разделяет_id_известных_планов_между_блоками() {
        let plans = ["first-same", "other-same"];
        let rows: Vec<_> = (0..BLOCK_LEN + 3)
            .map(|index| {
                serde_json::json!({
                    "kind": if index == BLOCK_LEN - 1 { "raw" } else { "name" },
                    "target": format!("example-{index}.test"),
                    "plan_id": if index == 2 { "orphan" } else { plans[index % plans.len()] },
                })
            })
            .collect();
        let mut input = format!(
            "{{\"boxes\":[{{\"plans\":[{{\"id\":\"{}\"}},{{\"id\":\"{}\"}}],\"bindings\":{}}}]}}",
            plans[0],
            plans[1],
            serde_json::Value::Array(rows)
        );
        input.push_str(&" ".repeat(48 * 1024));
        let loaded = Catalog::parse(input.as_bytes()).unwrap();
        let record = &loaded.boxes[0];
        let known = &record.plans[0].id;
        let collision = &record.plans[1].id;
        assert_eq!(record.bindings.len(), BLOCK_LEN + 2);
        assert_eq!(
            record.bindings[BLOCK_LEN - 1].target,
            format!("example-{BLOCK_LEN}.test")
        );
        assert!(record.bindings[0].plan_id.shares_storage_with(known));
        assert!(record.bindings[1].plan_id.shares_storage_with(collision));
        assert!(
            record.bindings[BLOCK_LEN - 1]
                .plan_id
                .shares_storage_with(known)
        );
        assert!(
            record.bindings[BLOCK_LEN]
                .plan_id
                .shares_storage_with(collision)
        );
        assert_eq!(record.bindings[2].plan_id, "orphan");
        assert!(!record.bindings[2].plan_id.shares_storage_with(known));

        let mut changed = record.bindings.clone();
        changed[0].plan_id = "other".into();
        assert!(record.bindings[0].plan_id.shares_storage_with(known));
        assert_eq!(changed[0].plan_id, "other");
    }

    #[test]
    fn снимок_делит_блоки_до_изменения_привязки() {
        let saved = sample();
        let mut current = saved.clone();
        current[BLOCK_LEN + 1].successes += 1;
        assert_eq!(saved[BLOCK_LEN + 1].successes, (BLOCK_LEN + 1) as i32);
        assert!(Arc::ptr_eq(&saved.0[0], &current.0[0]));
        assert!(!Arc::ptr_eq(&saved.0[1], &current.0[1]));
        assert!(Arc::ptr_eq(&saved.0[2], &current.0[2]));
        assert!(Arc::ptr_eq(&saved.0[3], &current.0[3]));
        assert_eq!(
            current.update_where(
                |binding| binding.successes == (2 * BLOCK_LEN + 1) as i32,
                |binding| binding.successes += 1,
            ),
            1
        );
        assert!(Arc::ptr_eq(&saved.0[0], &current.0[0]));
        assert!(Arc::ptr_eq(&saved.0[3], &current.0[3]));
        assert!(!Arc::ptr_eq(&saved.0[2], &current.0[2]));
    }

    #[test]
    fn удаления_на_границах_блоков_сохраняют_порядок_массива() {
        let mut bindings = sample();
        let saved = bindings.clone();
        let mut expected: Vec<_> = bindings.iter().cloned().collect();
        for index in [BLOCK_LEN - 1, BLOCK_LEN * 2, BLOCK_LEN] {
            assert_eq!(bindings.remove(index), expected.remove(index));
        }
        let keep = |binding: &Binding| match binding.successes as usize / BLOCK_LEN {
            0 | 2 => binding.successes % 4 == 0,
            1 => false,
            _ => true,
        };
        bindings.retain(keep);
        expected.retain(keep);
        assert_eq!(bindings.len(), expected.len());
        assert!(bindings.iter().eq(&expected));
        for (index, item) in expected.iter().enumerate() {
            assert_eq!(bindings.get(index), Some(item));
        }
        let json = serde_json::to_string(&bindings).unwrap();
        assert_eq!(json, serde_json::to_string(&expected).unwrap());
        assert_eq!(
            serde_json::from_str::<CatalogBindings>(&json).unwrap(),
            bindings
        );
        assert_eq!(saved.len(), BLOCK_LEN * 3 + 5);
        bindings.retain(|_| false);
        assert!(bindings.is_empty());
        bindings.push(Binding::default());
        assert_eq!(bindings.len(), 1);
    }

    #[test]
    fn поиск_продолжается_с_текущей_позиции_итератора() {
        let bindings = sample();
        let mut iter = bindings.iter();
        assert_eq!(iter.next().unwrap().successes, 0);
        assert_eq!(
            iter.position(|binding| binding.successes == BLOCK_LEN as i32),
            Some(BLOCK_LEN - 1),
        );
        assert_eq!(
            iter.find(|binding| binding.successes == (2 * BLOCK_LEN) as i32)
                .unwrap()
                .successes,
            (2 * BLOCK_LEN) as i32,
        );
        assert_eq!(iter.next().unwrap().successes, (2 * BLOCK_LEN + 1) as i32);
    }
}
