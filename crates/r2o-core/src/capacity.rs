//! Адаптивное освобождение избыточной ёмкости коллекций после пиков.
//!
//! Решение принимается по текущему заполнению, удерживается периодом низкой
//! нагрузки и ограничивается паузой между сжатиями. Это исключает постоянные
//! циклы роста и сжатия, а общий бюджет обслуживания ограничивает работу за
//! один цикл. Сам перенос/сжатие выполняет вызывающая сторона вне горячего
//! пути обработки пакетов.

use crate::slab_map::SlabMap;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, Hash};
use std::time::{Duration, Instant};

/// Политика сжатия коллекции.
#[derive(Clone, Copy, Debug)]
pub struct CapacityPolicy {
    /// Сколько коллекция должна оставаться мало заполненной до сжатия.
    pub hold: Duration,
    /// Минимальная пауза между двумя сжатиями.
    pub cooldown: Duration,
    /// Минимальная сохраняемая ёмкость.
    pub min_reserve: usize,
    /// Низкое заполнение: `len * low_divisor <= capacity`.
    pub low_divisor: usize,
    /// Запас по заполнению после сжатия: цель не меньше `len * target_factor`.
    pub target_factor: usize,
}

impl CapacityPolicy {
    pub const STREAMING: Self = Self {
        hold: Duration::from_secs(15),
        cooldown: Duration::from_secs(30),
        min_reserve: 16,
        low_divisor: 4,
        target_factor: 2,
    };

    pub const CACHE: Self = Self {
        hold: Duration::from_secs(30),
        cooldown: Duration::from_secs(60),
        min_reserve: 8,
        low_divisor: 4,
        target_factor: 2,
    };
}

impl Default for CapacityPolicy {
    fn default() -> Self {
        Self::STREAMING
    }
}

/// Состояние гистерезиса для одной коллекции.
#[derive(Clone, Copy, Debug, Default)]
pub struct CapacityRelease {
    low_since: Option<Instant>,
    last_release: Option<Instant>,
    last_capacity: usize,
}

impl CapacityRelease {
    /// Проверить заполнение и вернуть новую цель ёмкости, если пора сжимать.
    pub fn observe(
        &mut self,
        now: Instant,
        len: usize,
        capacity: usize,
        policy: CapacityPolicy,
    ) -> Option<usize> {
        let target = target_capacity(len, policy);
        self.observe_with_target(now, len, capacity, policy, target)
    }

    fn observe_ready(
        &mut self,
        now: Instant,
        len: usize,
        capacity: usize,
        growth: usize,
        policy: CapacityPolicy,
        excess: bool,
    ) -> bool {
        if growth > self.last_capacity {
            // Рост означает новую нагрузку: отсчёт устойчивого простоя начинается заново.
            self.low_since = None;
        }
        self.last_capacity = growth;
        if capacity == 0 || capacity <= policy.min_reserve {
            self.low_since = None;
            return false;
        }
        let low = len.saturating_mul(policy.low_divisor) <= capacity;
        if !low || !excess {
            self.low_since = None;
            return false;
        }
        let since = match self.low_since {
            Some(since) => since,
            None => {
                self.low_since = Some(now);
                now
            }
        };
        if now.saturating_duration_since(since) < policy.hold {
            return false;
        }
        if self
            .last_release
            .is_some_and(|last| now.saturating_duration_since(last) < policy.cooldown)
        {
            return false;
        }
        self.last_release = Some(now);
        // Следующее сжатие потребует нового периода низкой нагрузки.
        self.low_since = Some(now);
        true
    }

    /// То же с явной целью, зависящей от вида коллекции.
    pub fn observe_with_target(
        &mut self,
        now: Instant,
        len: usize,
        capacity: usize,
        policy: CapacityPolicy,
        target: usize,
    ) -> Option<usize> {
        if !self.observe_ready(now, len, capacity, capacity, policy, target < capacity) {
            return None;
        }
        Some(target)
    }

    /// Проверка двух частей одной коллекции с отдельными целями:
    /// превышение считается по каждой части, а не по их максимуму.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_with_separate_targets(
        &mut self,
        now: Instant,
        len: usize,
        first_capacity: usize,
        second_capacity: usize,
        policy: CapacityPolicy,
        first_target: usize,
        second_target: usize,
    ) -> Option<(usize, usize)> {
        let capacity = first_capacity.max(second_capacity);
        let growth = first_capacity.saturating_add(second_capacity);
        let excess = first_capacity > first_target || second_capacity > second_target;
        if !self.observe_ready(now, len, capacity, growth, policy, excess) {
            return None;
        }
        Some((first_target, second_target))
    }

    pub fn reset(&mut self) {
        self.low_since = None;
        self.last_release = None;
        self.last_capacity = 0;
    }
}

/// Цель для HashMap/HashSet с учётом округления корзин hashbrown.
pub fn target_capacity(len: usize, policy: CapacityPolicy) -> usize {
    target_capacity_hash(len, policy)
}

pub fn target_capacity_hash(len: usize, policy: CapacityPolicy) -> usize {
    let wanted = target_capacity_flat(len, policy);
    if wanted == 0 {
        return 0;
    }
    // HashMap округляет ёмкость до 7/8 от степени двойки для числа корзин.
    // Возвращаем уже согласованную с аллокатором цель, чтобы следующее
    // обслуживание не пыталось сжать коллекцию до недостижимого значения.
    let buckets = wanted
        .checked_mul(8)
        .and_then(|value| value.checked_add(6))
        .map(|value| value / 7)
        .unwrap_or(usize::MAX / 2)
        .max(4)
        .checked_next_power_of_two()
        .unwrap_or(usize::MAX / 2);
    buckets - buckets / 8
}

/// Цель для непрерывных массивов (Vec/VecDeque/слоты SlabMap): без округления
/// до корзин HashMap, потому что иначе после сжатия остаётся лишний резерв.
pub fn target_capacity_flat(len: usize, policy: CapacityPolicy) -> usize {
    len.saturating_mul(policy.target_factor)
        .max(policy.min_reserve)
}

pub fn target_capacity_vec(len: usize, policy: CapacityPolicy) -> usize {
    target_capacity_flat(len, policy)
}

pub fn target_capacity_slab_slots(len: usize, policy: CapacityPolicy) -> usize {
    target_capacity_flat(len, policy)
}

/// Адаптивно сжать HashMap, если коллекция давно мала и есть бюджет.
pub fn maintain_hash_map<K, V, S>(
    map: &mut HashMap<K, V, S>,
    release: &mut CapacityRelease,
    now: Instant,
    policy: CapacityPolicy,
    budget: &mut MaintenanceBudget,
) -> bool
where
    K: Eq + Hash,
    S: BuildHasher,
{
    if budget.remaining() == 0 {
        return false;
    }
    let Some(target) = release.observe(now, map.len(), map.capacity(), policy) else {
        return false;
    };
    if !budget.take() {
        return false;
    }
    map.shrink_to(target);
    true
}

/// Адаптивно сжать HashSet, если множество давно мало и есть бюджет.
pub fn maintain_hash_set<K, S>(
    set: &mut HashSet<K, S>,
    release: &mut CapacityRelease,
    now: Instant,
    policy: CapacityPolicy,
    budget: &mut MaintenanceBudget,
) -> bool
where
    K: Eq + Hash,
    S: BuildHasher,
{
    if budget.remaining() == 0 {
        return false;
    }
    let Some(target) = release.observe(now, set.len(), set.capacity(), policy) else {
        return false;
    };
    if !budget.take() {
        return false;
    }
    set.shrink_to(target);
    true
}

/// Адаптивно сжать Vec, сохранив минимальный резерв.
pub fn maintain_vec<T>(
    vec: &mut Vec<T>,
    release: &mut CapacityRelease,
    now: Instant,
    policy: CapacityPolicy,
    budget: &mut MaintenanceBudget,
) -> bool {
    if budget.remaining() == 0 {
        return false;
    }
    let target = target_capacity_vec(vec.len(), policy);
    let Some(target) = release.observe_with_target(now, vec.len(), vec.capacity(), policy, target)
    else {
        return false;
    };
    if !budget.take() {
        return false;
    }
    vec.shrink_to(target);
    true
}

/// Адаптивно сжать VecDeque, сохранив минимальный резерв.
pub fn maintain_vec_deque<T>(
    queue: &mut VecDeque<T>,
    release: &mut CapacityRelease,
    now: Instant,
    policy: CapacityPolicy,
    budget: &mut MaintenanceBudget,
) -> bool {
    if budget.remaining() == 0 {
        return false;
    }
    let target = target_capacity_vec(queue.len(), policy);
    let Some(target) =
        release.observe_with_target(now, queue.len(), queue.capacity(), policy, target)
    else {
        return false;
    };
    if !budget.take() {
        return false;
    }
    queue.shrink_to(target);
    true
}

/// Адаптивно сжать таблицу слотов с проверяемым выделением памяти.
pub fn maintain_slab_map<K, V>(
    map: &mut SlabMap<K, V>,
    release: &mut CapacityRelease,
    now: Instant,
    policy: CapacityPolicy,
    budget: &mut MaintenanceBudget,
) -> bool
where
    K: Eq + Hash,
{
    if budget.remaining() == 0 {
        return false;
    }
    let len = map.len();
    let slot_target = target_capacity_slab_slots(len, policy);
    let index_target = target_capacity_hash(len, policy);
    let Some(_) = release.observe_with_separate_targets(
        now,
        len,
        map.index_capacity(),
        map.slot_capacity(),
        policy,
        index_target,
        slot_target,
    ) else {
        return false;
    };
    if !budget.take() {
        return false;
    }
    map.try_compact_with_targets(index_target, slot_target)
}

/// Ограниченный бюджет операций обслуживания на один цикл.
#[derive(Clone, Copy, Debug)]
pub struct MaintenanceBudget {
    remaining: u8,
}

impl MaintenanceBudget {
    pub const fn new(limit: u8) -> Self {
        Self { remaining: limit }
    }

    pub fn take(&mut self) -> bool {
        if self.remaining == 0 {
            false
        } else {
            self.remaining -= 1;
            true
        }
    }

    pub fn remaining(self) -> u8 {
        self.remaining
    }
}

#[cfg(test)]
mod tests {
    use super::{CapacityPolicy, CapacityRelease, MaintenanceBudget};
    use std::time::{Duration, Instant};

    fn policy() -> CapacityPolicy {
        CapacityPolicy {
            hold: Duration::from_secs(10),
            cooldown: Duration::from_secs(20),
            min_reserve: 16,
            low_divisor: 4,
            target_factor: 2,
        }
    }

    #[test]
    fn сжатие_ждёт_устойчиво_низкую_нагрузку_и_соблюдает_резерв() {
        let start = Instant::now();
        let mut release = CapacityRelease::default();
        let policy = policy();
        assert_eq!(release.observe(start, 0, 64, policy), None);
        assert_eq!(
            release.observe(start + Duration::from_secs(9), 0, 64, policy),
            None
        );
        assert_eq!(
            release.observe(start + Duration::from_secs(10), 0, 64, policy),
            Some(28)
        );
        // Ёмкость уже у минимального резерва — повторных сжатий нет.
        assert_eq!(
            release.observe(start + Duration::from_secs(10), 0, 16, policy),
            None
        );
        // Согласованная с корзинами цель тоже не запускает новый цикл.
        assert_eq!(
            release.observe(start + Duration::from_secs(20), 0, 28, policy),
            None
        );
    }

    #[test]
    fn рост_заполнения_и_рост_ёмкости_сбрасывают_ожидание() {
        let start = Instant::now();
        let mut release = CapacityRelease::default();
        let policy = policy();
        assert_eq!(release.observe(start, 0, 64, policy), None);
        assert_eq!(
            release.observe(start + Duration::from_secs(5), 40, 64, policy),
            None
        );
        assert_eq!(
            release.observe(start + Duration::from_secs(20), 0, 64, policy),
            None
        );
        assert_eq!(
            release.observe(start + Duration::from_secs(30), 0, 64, policy),
            Some(28)
        );
        // После роста ёмкости отсчёт начинается заново.
        assert_eq!(
            release.observe(start + Duration::from_secs(40), 0, 256, policy),
            None
        );
        assert_eq!(
            release.observe(start + Duration::from_secs(49), 0, 256, policy),
            None
        );
        assert_eq!(
            release.observe(start + Duration::from_secs(50), 0, 256, policy),
            Some(28)
        );
    }

    #[test]
    fn пауза_после_сжатия_и_запас_два_раза_исключают_дребезг() {
        let start = Instant::now();
        let mut release = CapacityRelease::default();
        let policy = policy();
        // Заполнение 16 при ёмкости 64 — уже низкая нагрузка, цель 56.
        assert_eq!(release.observe(start, 16, 64, policy), None);
        assert_eq!(
            release.observe(start + Duration::from_secs(10), 16, 64, policy),
            Some(56)
        );
        // После сжатия до 56 заполнение 16 уже не считается низким (16*4 > 56).
        assert_eq!(
            release.observe(start + Duration::from_secs(10), 16, 56, policy),
            None
        );
        // Даже при новом простое пауза соблюдается.
        assert_eq!(
            release.observe(start + Duration::from_secs(15), 0, 56, policy),
            None
        );
        assert_eq!(
            release.observe(start + Duration::from_secs(29), 0, 56, policy),
            None
        );
        assert_eq!(
            release.observe(start + Duration::from_secs(30), 0, 56, policy),
            Some(28)
        );
        // Согласованная цель больше не вызывает повторного сжатия.
        assert_eq!(
            release.observe(start + Duration::from_secs(120), 0, 28, policy),
            None
        );
    }

    #[test]
    fn бюджет_ограничивает_число_операций_за_цикл() {
        let mut budget = MaintenanceBudget::new(2);
        assert!(budget.take());
        assert!(budget.take());
        assert!(!budget.take());
        assert_eq!(budget.remaining(), 0);
    }

    #[test]
    fn согласованная_цель_не_запускает_повторное_сжатие() {
        use super::{
            maintain_hash_map, maintain_slab_map, maintain_vec, maintain_vec_deque, target_capacity,
        };
        use crate::slab_map::SlabMap;
        use std::collections::{HashMap, VecDeque};

        let start = Instant::now();
        let policy = policy();
        let target = target_capacity(0, policy);

        let mut map = HashMap::new();
        for key in 0..512_u32 {
            map.insert(key, key);
        }
        map.clear();
        let mut release = CapacityRelease::default();
        let mut budget = MaintenanceBudget::new(1);
        assert!(!maintain_hash_map(
            &mut map,
            &mut release,
            start,
            policy,
            &mut budget
        ));
        assert!(maintain_hash_map(
            &mut map,
            &mut release,
            start + Duration::from_secs(10),
            policy,
            &mut budget
        ));
        assert_eq!(map.capacity(), target);
        let mut budget = MaintenanceBudget::new(1);
        let before = map.capacity();
        assert!(!maintain_hash_map(
            &mut map,
            &mut release,
            start + Duration::from_secs(120),
            policy,
            &mut budget
        ));
        assert_eq!(map.capacity(), before);

        let flat_target = super::target_capacity_flat(0, policy);
        assert_eq!(target, 28);
        assert_eq!(flat_target, 16);

        let mut slab = SlabMap::new();
        for key in 0..512_u32 {
            slab.insert(key, key);
        }
        slab.clear();
        let mut release = CapacityRelease::default();
        let mut budget = MaintenanceBudget::new(1);
        assert!(!maintain_slab_map(
            &mut slab,
            &mut release,
            start,
            policy,
            &mut budget
        ));
        assert!(maintain_slab_map(
            &mut slab,
            &mut release,
            start + Duration::from_secs(10),
            policy,
            &mut budget
        ));
        assert_eq!(slab.index_capacity(), target);
        assert_eq!(slab.slot_capacity(), flat_target);
        assert_eq!(slab.capacity(), target);
        let mut budget = MaintenanceBudget::new(1);
        let before = slab.allocated_bytes();
        assert!(!maintain_slab_map(
            &mut slab,
            &mut release,
            start + Duration::from_secs(120),
            policy,
            &mut budget
        ));
        assert_eq!(slab.allocated_bytes(), before);

        let mut vec: Vec<u32> = (0..512).collect();
        vec.clear();
        let mut release = CapacityRelease::default();
        let mut budget = MaintenanceBudget::new(1);
        assert!(!maintain_vec(
            &mut vec,
            &mut release,
            start,
            policy,
            &mut budget
        ));
        assert!(maintain_vec(
            &mut vec,
            &mut release,
            start + Duration::from_secs(10),
            policy,
            &mut budget
        ));
        assert_eq!(vec.capacity(), flat_target);
        let before = vec.capacity();
        let mut budget = MaintenanceBudget::new(1);
        assert!(!maintain_vec(
            &mut vec,
            &mut release,
            start + Duration::from_secs(120),
            policy,
            &mut budget
        ));
        assert_eq!(vec.capacity(), before);

        let mut deque: VecDeque<u32> = (0..512).collect();
        deque.clear();
        let mut release = CapacityRelease::default();
        let mut budget = MaintenanceBudget::new(1);
        assert!(!maintain_vec_deque(
            &mut deque,
            &mut release,
            start,
            policy,
            &mut budget
        ));
        assert!(maintain_vec_deque(
            &mut deque,
            &mut release,
            start + Duration::from_secs(10),
            policy,
            &mut budget
        ));
        assert_eq!(deque.capacity(), flat_target);
        let before = deque.capacity();
        let mut budget = MaintenanceBudget::new(1);
        assert!(!maintain_vec_deque(
            &mut deque,
            &mut release,
            start + Duration::from_secs(120),
            policy,
            &mut budget
        ));
        assert_eq!(deque.capacity(), before);
    }

    #[test]
    fn slab_map_сжимает_слоты_когда_индекс_уже_достиг_цели() {
        use super::{maintain_slab_map, target_capacity_hash, target_capacity_slab_slots};
        use crate::slab_map::SlabMap;

        let start = Instant::now();
        let policy = policy();
        let mut map = SlabMap::new();
        for key in 0..17_u32 {
            map.insert(key, key);
        }
        map.clear();
        let index_target = target_capacity_hash(0, policy);
        let slot_target = target_capacity_slab_slots(0, policy);
        assert_eq!(index_target, 28);
        assert_eq!(slot_target, 16);
        assert_eq!(map.index_capacity(), index_target);
        assert_eq!(map.capacity(), index_target);
        assert!(
            map.slot_capacity() > slot_target,
            "слоты должны превышать свою цель при индексе на цели"
        );

        let mut release = CapacityRelease::default();
        let mut budget = MaintenanceBudget::new(1);
        assert!(!maintain_slab_map(
            &mut map,
            &mut release,
            start,
            policy,
            &mut budget
        ));
        assert_eq!(budget.remaining(), 1);
        assert!(maintain_slab_map(
            &mut map,
            &mut release,
            start + Duration::from_secs(10),
            policy,
            &mut budget
        ));
        assert_eq!(budget.remaining(), 0);
        assert_eq!(map.index_capacity(), index_target);
        assert_eq!(map.slot_capacity(), slot_target);

        let before_bytes = map.allocated_bytes();
        let mut budget = MaintenanceBudget::new(1);
        assert!(!maintain_slab_map(
            &mut map,
            &mut release,
            start + Duration::from_secs(120),
            policy,
            &mut budget
        ));
        assert_eq!(map.allocated_bytes(), before_bytes);
        assert_eq!(budget.remaining(), 1);
    }
}
