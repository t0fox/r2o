//! Компактная таблица «HashMap + слоты» для крупных значений.
//!
//! Ключи хранятся в обычной HashMap вместе с компактным индексом слота и
//! поколением. Сами значения лежат в плотном массиве слотов, поэтому рост
//! индекса не перемещает крупные структуры. При удалении слот возвращается в
//! список свободных, а его поколение увеличивается: старые ссылки на слот
//! перестают совпадать и не могут случайно указывать на новое значение.
//! Рост слотов и сжатие таблицы используют проверяемое выделение памяти.

use std::borrow::Borrow;
use std::collections::{HashMap, TryReserveError};
use std::hash::Hash;
use std::mem;

const INITIAL_SLOT_GROWTH: usize = 16;

/// Поколение и индекс слота для проверки устаревших ссылок.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SlabToken {
    slot: u32,
    generation: u32,
}

#[derive(Clone, Copy)]
struct IndexEntry {
    slot: u32,
    generation: u32,
}

enum Slot<V> {
    Occupied { generation: u32, value: V },
    Vacant { next: usize },
}

fn next_generation(counter: &mut u32) -> u32 {
    loop {
        *counter = counter.wrapping_add(1);
        if *counter != 0 {
            return *counter;
        }
    }
}

/// Вспомогательная ошибка нехватки памяти для вычислений размеров.
fn oom() -> TryReserveError {
    // TryReserveError нельзя создать напрямую, поэтому запрашиваем заведомо
    // невозможный объём и получаем штатную ошибку.
    let mut impossible: Vec<u8> = Vec::new();
    impossible.try_reserve_exact(usize::MAX).unwrap_err()
}

/// Таблица с компактным индексом в HashMap и значениями в слотах.
pub struct SlabMap<K, V> {
    index: HashMap<K, IndexEntry>,
    slots: Vec<Slot<V>>,
    free: Option<usize>,
    len: u32,
    generation_counter: u32,
}

impl<K, V> Default for SlabMap<K, V> {
    fn default() -> Self {
        Self {
            index: HashMap::new(),
            slots: Vec::new(),
            free: None,
            len: 0,
            generation_counter: 0,
        }
    }
}

impl<K, V> SlabMap<K, V>
where
    K: Eq + Hash,
{
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.len as usize
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Ёмкость таблицы по наибольшему из индекса и массива слотов.
    pub fn capacity(&self) -> usize {
        self.index.capacity().max(self.slots.capacity())
    }

    pub fn index_capacity(&self) -> usize {
        self.index.capacity()
    }

    pub fn slot_capacity(&self) -> usize {
        self.slots.capacity()
    }

    /// Оценка занятой таблицей памяти, включая оба массива.
    pub fn allocated_bytes(&self) -> usize {
        let index_capacity = self.index.capacity();
        let index_bytes = if index_capacity == 0 {
            0
        } else {
            // Hashbrown выделяет степень двойки корзин и байт управления на корзину.
            let buckets = index_capacity.next_power_of_two();
            buckets.saturating_mul(mem::size_of::<(K, IndexEntry)>().saturating_add(1))
        };
        index_bytes.saturating_add(
            self.slots
                .capacity()
                .saturating_mul(mem::size_of::<Slot<V>>()),
        )
    }

    fn try_grow_slots(&mut self, additional: usize) -> Result<(), TryReserveError> {
        if self.slots.capacity() - self.slots.len() >= additional {
            return Ok(());
        }
        let len = self.slots.len();
        let wanted = len.checked_add(additional).ok_or_else(oom)?;
        if wanted > u32::MAX as usize {
            return Err(oom());
        }
        // Плавный рост 1.25 снижает пиковую копию и остаточный запас слотов
        // по сравнению с шагом 1.33, не учащая перераспределения как при 2x.
        let target = wanted
            .max(INITIAL_SLOT_GROWTH)
            .max(len.saturating_add(len / 4).saturating_add(4))
            .min(u32::MAX as usize);
        self.slots.try_reserve_exact(target.saturating_sub(len))?;
        Ok(())
    }

    /// Зарезервировать место для новых записей с проверкой нехватки памяти.
    pub fn try_reserve(&mut self, additional: usize) -> Result<(), TryReserveError> {
        if additional == 0 {
            return Ok(());
        }
        let len = self.len as usize;
        let needed = len.checked_add(additional).ok_or_else(oom)?;
        if needed > u32::MAX as usize {
            return Err(oom());
        }
        let index_additional = needed.saturating_sub(self.index.len());
        if index_additional != 0 {
            self.index.try_reserve(index_additional)?;
        }
        // Свободные слоты переиспользуются; новый слот нужен только при их нехватке.
        let free_slots = self.slots.len().saturating_sub(len);
        let need_new_slots = additional.saturating_sub(free_slots);
        if need_new_slots != 0 {
            self.try_grow_slots(need_new_slots)?;
        }
        Ok(())
    }

    fn allocate_slot(&mut self, value: V) -> (u32, u32) {
        let generation = next_generation(&mut self.generation_counter);
        if let Some(index) = self.free.take() {
            let vacant = mem::replace(&mut self.slots[index], Slot::Vacant { next: usize::MAX });
            match vacant {
                Slot::Vacant { next } => {
                    self.free = if next == usize::MAX { None } else { Some(next) };
                    self.slots[index] = Slot::Occupied { generation, value };
                    (index as u32, generation)
                }
                Slot::Occupied {
                    generation: old_generation,
                    value: old,
                } => {
                    self.slots[index] = Slot::Occupied {
                        generation: old_generation,
                        value: old,
                    };
                    self.free = Some(index);
                    panic!("список свободных слотов повреждён");
                }
            }
        } else {
            let index = self.slots.len();
            if index > u32::MAX as usize {
                panic!("переполнение слотов таблицы");
            }
            self.slots.push(Slot::Occupied { generation, value });
            (index as u32, generation)
        }
    }

    fn slot_value(&self, entry: IndexEntry) -> Option<&V> {
        match self.slots.get(entry.slot as usize)? {
            Slot::Occupied { generation, value } if *generation == entry.generation => Some(value),
            _ => None,
        }
    }

    fn slot_value_mut(&mut self, entry: IndexEntry) -> Option<&mut V> {
        match self.slots.get_mut(entry.slot as usize)? {
            Slot::Occupied { generation, value } if *generation == entry.generation => Some(value),
            _ => None,
        }
    }

    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let entry = *self.index.get(key)?;
        self.slot_value(entry)
    }

    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let entry = *self.index.get(key)?;
        self.slot_value_mut(entry)
    }

    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.index
            .get(key)
            .is_some_and(|entry| self.slot_value(*entry).is_some())
    }

    /// Ссылка на слот с поколением; используется для проверки защиты от
    /// повторного использования устаревшего индекса.
    pub fn token_for<Q>(&self, key: &Q) -> Option<SlabToken>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let entry = *self.index.get(key)?;
        self.slot_value(entry)?;
        Some(SlabToken {
            slot: entry.slot,
            generation: entry.generation,
        })
    }

    /// Прочитать значение по сохранённому токену, если слот не переиспользован.
    pub fn get_by_token(&self, token: SlabToken) -> Option<&V> {
        let entry = IndexEntry {
            slot: token.slot,
            generation: token.generation,
        };
        self.slot_value(entry)
    }

    /// Вставить значение, вернув прежнее, если ключ уже был.
    pub fn try_insert(&mut self, key: K, value: V) -> Result<Option<V>, TryReserveError> {
        if let Some(entry) = self.index.get(&key).copied() {
            if let Some(existing) = self.slot_value_mut(entry) {
                return Ok(Some(mem::replace(existing, value)));
            }
            // Устаревшая запись индекса не должна мешать новой вставке.
            self.index.remove(&key);
            self.len = self.len.saturating_sub(1);
        }
        self.try_reserve(1)?;
        let (slot, generation) = self.allocate_slot(value);
        self.index.insert(key, IndexEntry { slot, generation });
        self.len = self.len.saturating_add(1);
        Ok(None)
    }

    /// Вставить значение без возврата ошибки (ёмкость должны были зарезервировать).
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        self.try_insert(key, value)
            .expect("не удалось выделить слот таблицы")
    }

    /// Получить значение по ключу или создать его, как `or_insert_with` HashMap.
    pub fn get_or_insert_with<F>(&mut self, key: K, make: F) -> &mut V
    where
        F: FnOnce() -> V,
    {
        let entry = self
            .index
            .get(&key)
            .copied()
            .filter(|entry| self.slot_value(*entry).is_some());
        let entry = match entry {
            Some(entry) => entry,
            None => {
                if self.index.contains_key(&key) {
                    self.index.remove(&key);
                    self.len = self.len.saturating_sub(1);
                }
                self.try_reserve(1)
                    .expect("не удалось зарезервировать слот таблицы");
                let value = make();
                let (slot, generation) = self.allocate_slot(value);
                let new_entry = IndexEntry { slot, generation };
                self.index.insert(key, new_entry);
                self.len = self.len.saturating_add(1);
                new_entry
            }
        };
        self.slot_value_mut(entry).expect("занятый слот доступен")
    }

    fn release_slot(&mut self, entry: IndexEntry) -> Option<V> {
        let slot = self.slots.get_mut(entry.slot as usize)?;
        let matches = matches!(
            slot,
            Slot::Occupied { generation, .. } if *generation == entry.generation
        );
        if !matches {
            return None;
        }
        let old = mem::replace(
            slot,
            Slot::Vacant {
                next: self.free.unwrap_or(usize::MAX),
            },
        );
        self.free = Some(entry.slot as usize);
        self.len = self.len.saturating_sub(1);
        match old {
            Slot::Occupied { value, .. } => Some(value),
            Slot::Vacant { .. } => None,
        }
    }

    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let entry = self.index.remove(key)?;
        self.release_slot(entry)
    }

    pub fn clear(&mut self) {
        self.index.clear();
        self.free = None;
        for index in 0..self.slots.len() {
            self.slots[index] = Slot::Vacant {
                next: self.free.unwrap_or(usize::MAX),
            };
            self.free = Some(index);
        }
        self.len = 0;
    }

    pub fn retain<F>(&mut self, mut keep: F)
    where
        F: FnMut(&K, &mut V) -> bool,
    {
        let Self {
            index,
            slots,
            free,
            len,
            generation_counter: _,
        } = self;
        index.retain(|key, entry| {
            let Some(slot) = slots.get_mut(entry.slot as usize) else {
                return false;
            };
            let Slot::Occupied { generation, value } = slot else {
                return false;
            };
            if *generation != entry.generation {
                return false;
            }
            if keep(key, value) {
                return true;
            }
            *slot = Slot::Vacant {
                next: free.unwrap_or(usize::MAX),
            };
            *free = Some(entry.slot as usize);
            *len = len.saturating_sub(1);
            false
        });
    }

    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.index.keys()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.index
            .iter()
            .filter_map(|(key, entry)| self.slot_value(*entry).map(|value| (key, value)))
    }

    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.iter().map(|(_, value)| value)
    }

    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.slots.iter_mut().filter_map(|slot| match slot {
            Slot::Occupied { value, .. } => Some(value),
            Slot::Vacant { .. } => None,
        })
    }

    /// Сжать таблицу до ёмкости не меньше `min_capacity` и длины.
    ///
    /// Возвращает false, если не удалось выделить память под новые массивы;
    /// исходная таблица в этом случае остаётся нетронутой. При переносе
    /// значения получают новые поколения, поэтому старые токены становятся
    /// недействительными.
    pub fn try_compact(&mut self, min_capacity: usize) -> bool {
        self.try_compact_with_targets(min_capacity, min_capacity)
    }

    /// Сжать индекс и массив слотов до разных целей: HashMap округляет ёмкость
    /// до 7/8 степени двойки, а слотам такой запас не нужен.
    pub fn try_compact_with_targets(&mut self, index_target: usize, slot_target: usize) -> bool {
        let len_usize = self.len as usize;
        let index_target = index_target.max(len_usize);
        let slot_target = slot_target.max(len_usize);
        if len_usize == 0 && index_target == 0 && slot_target == 0 {
            self.index = HashMap::new();
            self.slots = Vec::new();
            self.free = None;
            // Счётчик поколений не сбрасывается: иначе после сжатия пустой
            // таблицы старые токены совпали бы с первыми новыми слотами.
            return true;
        }
        if index_target > u32::MAX as usize || slot_target > u32::MAX as usize {
            return false;
        }
        if self.slots.capacity() <= slot_target
            && self.index.capacity() <= index_target
            && self.free.is_none()
            && self.slots.len() == len_usize
        {
            return true;
        }
        let mut new_slots = Vec::new();
        if new_slots.try_reserve_exact(slot_target).is_err() {
            return false;
        }
        let mut new_index = HashMap::new();
        if new_index.try_reserve(index_target).is_err() {
            return false;
        }
        let Self {
            index,
            slots,
            free,
            len,
            generation_counter,
        } = self;
        for (key, entry) in index.drain() {
            let Some(slot) = slots.get_mut(entry.slot as usize) else {
                continue;
            };
            let matches = matches!(
                slot,
                Slot::Occupied { generation, .. } if *generation == entry.generation
            );
            if !matches {
                continue;
            }
            let generation = next_generation(generation_counter);
            let old = mem::replace(slot, Slot::Vacant { next: usize::MAX });
            let Slot::Occupied { value, .. } = old else {
                continue;
            };
            let new_slot = new_slots.len() as u32;
            new_slots.push(Slot::Occupied { generation, value });
            new_index.insert(
                key,
                IndexEntry {
                    slot: new_slot,
                    generation,
                },
            );
        }
        let new_len = new_index.len() as u32;
        *index = new_index;
        *slots = new_slots;
        *free = None;
        *len = new_len;
        true
    }

    pub fn compact_to(&mut self, min_capacity: usize) -> bool {
        self.try_compact(min_capacity)
    }
}

impl<K, V, Q> std::ops::Index<&Q> for SlabMap<K, V>
where
    K: Eq + Hash + Borrow<Q>,
    Q: Hash + Eq + ?Sized,
{
    type Output = V;

    fn index(&self, key: &Q) -> &V {
        self.get(key).expect("ключ отсутствует в SlabMap")
    }
}

impl<K, V, Q> std::ops::IndexMut<&Q> for SlabMap<K, V>
where
    K: Eq + Hash + Borrow<Q>,
    Q: Hash + Eq + ?Sized,
{
    fn index_mut(&mut self, key: &Q) -> &mut V {
        self.get_mut(key).expect("ключ отсутствует в SlabMap")
    }
}

#[cfg(test)]
mod tests {
    use super::SlabMap;

    #[test]
    fn переиспользование_слота_отклоняет_старый_токен() {
        let mut map = SlabMap::new();
        map.insert(1_u32, "one");
        let token = map.token_for(&1).expect("токен");
        assert_eq!(map.get_by_token(token), Some(&"one"));
        assert_eq!(map.remove(&1), Some("one"));
        assert_eq!(map.get_by_token(token), None);
        map.insert(2_u32, "two");
        assert_eq!(map.get_by_token(token), None);
        assert_eq!(map.get(&2), Some(&"two"));
    }

    #[test]
    fn сжатие_сохраняет_значения_и_обновляет_поколения() {
        let mut map = SlabMap::new();
        for key in 0..64_u32 {
            map.insert(key, key * 2);
        }
        for key in 0..60_u32 {
            assert_eq!(map.remove(&key), Some(key * 2));
        }
        let old_token = map.token_for(&63).expect("токен");
        assert!(map.try_compact(8));
        assert_eq!(map.len(), 4);
        assert!(map.slot_capacity() <= 8);
        assert_eq!(map.get(&63), Some(&126));
        assert_eq!(map.get_by_token(old_token), None);
        assert_eq!(map.iter().count(), 4);
    }

    #[test]
    fn очистка_не_позволяет_устаревшему_токену_совпасть_с_новым_слотом() {
        let mut map = SlabMap::new();
        map.insert(1_u32, "one");
        let token = map.token_for(&1).expect("токен");
        map.clear();
        map.insert(2_u32, "two");
        assert_eq!(map.get(&2), Some(&"two"));
        assert_eq!(map.get_by_token(token), None);
    }

    #[test]
    fn очистка_сжатие_и_повторное_заполнение_не_возвращают_устаревшие_токены() {
        let mut map = SlabMap::new();
        map.insert(1_u32, "one");
        let token_before_clear = map.token_for(&1).expect("токен");
        map.clear();
        assert!(map.try_compact(0));
        map.insert(2_u32, "two");
        assert_eq!(
            map.get_by_token(token_before_clear),
            None,
            "первый слот после сжатия пустой таблицы не должен совпасть со старым токеном"
        );

        let mut map = SlabMap::new();
        for key in 0..64_u32 {
            map.insert(key, key * 3);
        }
        for key in (0..64_u32).step_by(2) {
            map.remove(&key);
        }
        let stale: Vec<_> = map.keys().filter_map(|key| map.token_for(key)).collect();
        assert!(map.try_compact(8));
        for token in &stale {
            assert_eq!(map.get_by_token(*token), None);
        }
        let after_compact: Vec<_> = map.keys().filter_map(|key| map.token_for(key)).collect();
        assert!(map.try_compact(16));
        for token in &after_compact {
            assert_eq!(map.get_by_token(*token), None);
        }

        // Повторные сжатия с перемещением и добавлением значений не должны
        // делать валидным какой-либо ранее выданный токен для другого слота.
        let mut live = Vec::new();
        for round in 0..32_u32 {
            let key = 1000 + round;
            map.insert(key, key * 5);
            live.extend(map.keys().filter_map(|key| map.token_for(key)));
            assert!(map.try_compact(8));
            for token in &live {
                assert_eq!(map.get_by_token(*token), None);
            }
            live.clear();
            map.clear();
            assert!(map.try_compact(0));
        }
    }

    #[test]
    fn пустая_таблица_ленива_а_индекс_экономит_память_крупных_значений() {
        use std::collections::HashMap;
        use std::mem::size_of;

        type Value = [u8; 256];
        let mut slab = super::SlabMap::<u64, Value>::new();
        let mut map = HashMap::<u64, Value>::new();
        assert_eq!(slab.capacity(), 0);
        assert_eq!(slab.allocated_bytes(), 0);
        assert_eq!(map.capacity(), 0);

        for key in 0..512_u64 {
            slab.insert(key, [key as u8; 256]);
            map.insert(key, [key as u8; 256]);
        }
        let hash_bytes = map
            .capacity()
            .next_power_of_two()
            .saturating_mul(size_of::<(u64, Value)>() + 1);
        assert!(
            slab.allocated_bytes() < hash_bytes,
            "SlabMap {} байт против HashMap {} байт",
            slab.allocated_bytes(),
            hash_bytes
        );

        slab.retain(|_, _| false);
        assert!(slab.try_compact(0));
        assert_eq!(slab.allocated_bytes(), 0);
    }
}

#[cfg(test)]
mod layout_tests {
    #[test]
    fn компактная_раскладка_структур() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(std::mem::size_of::<super::SlabMap<u64, u64>>(), 96);
            assert_eq!(std::mem::align_of::<super::SlabMap<u64, u64>>(), 8);
            assert_eq!(std::mem::size_of::<super::SlabToken>(), 8);
            assert_eq!(std::mem::align_of::<super::SlabToken>(), 4);
        }
        #[cfg(target_pointer_width = "32")]
        {
            assert_eq!(std::mem::size_of::<super::SlabMap<u64, u64>>(), 56);
            assert_eq!(std::mem::align_of::<super::SlabMap<u64, u64>>(), 4);
            assert_eq!(std::mem::size_of::<super::SlabToken>(), 8);
            assert_eq!(std::mem::align_of::<super::SlabToken>(), 4);
        }
    }
}
