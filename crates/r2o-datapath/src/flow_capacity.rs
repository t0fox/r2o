use std::collections::{HashMap, VecDeque};
use std::hash::Hash;

const FLOW_TABLE_SEED: usize = 64;

pub(crate) fn initial_flow_reservation(limit: usize) -> usize {
    limit.min(FLOW_TABLE_SEED)
}

/// Выделить место для ещё одного потока после проверки логического лимита.
pub(crate) fn try_grow_flow_table<K: Eq + Hash, V>(
    flows: &mut HashMap<K, V>,
    limit: usize,
) -> bool {
    let len = flows.len();
    let capacity = flows.capacity();
    if len < capacity {
        return true;
    }
    // У маленького резерва после простоя достаточно места для редких пакетов.
    // При повторном всплеске переходим к обычному пределу по умолчанию.
    let target = if capacity != 0 && capacity < FLOW_TABLE_SEED {
        limit.min(R2oFlowCapacity::default().limit())
    } else {
        capacity.saturating_mul(16).max(FLOW_TABLE_SEED).min(limit)
    };
    let additional = target.saturating_sub(len).max(1);
    flows.try_reserve(additional).is_ok() || (additional > 1 && flows.try_reserve(1).is_ok())
}

/// Сократить память после спада нагрузки, оставив место для небольшого всплеска.
pub(crate) fn release_sparse_flow_table<K: Eq + Hash, V>(flows: &mut HashMap<K, V>) {
    let len = flows.len();
    let capacity = flows.capacity();
    if capacity <= FLOW_TABLE_SEED * 2 || len > capacity / 8 {
        return;
    }
    if len == 0 {
        let mut idle = HashMap::with_hasher(flows.hasher().clone());
        let _ = idle.try_reserve(1);
        *flows = idle;
        return;
    }
    let mut smaller = HashMap::with_hasher(flows.hasher().clone());
    if smaller.try_reserve((len * 2).max(FLOW_TABLE_SEED)).is_ok() {
        smaller.extend(flows.drain());
        *flows = smaller;
    }
}

/// Число записей, которое разрешено запросить для таблиц потоков r2o.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct R2oFlowCapacity {
    slots: usize,
    limit: usize,
}

impl R2oFlowCapacity {
    pub const DEFAULT_REQUESTED: usize = 2048;

    /// Округлить запрошенную ёмкость до степени двойки, как в таблицах донора.
    pub fn from_requested(requested: usize) -> Option<Self> {
        if requested == 0 {
            return None;
        }
        let slots = requested.max(16).checked_next_power_of_two()?;
        Some(Self {
            slots,
            limit: slots - slots / 4,
        })
    }

    /// Число физических слотов после округления.
    pub const fn slots(self) -> usize {
        self.slots
    }

    /// Порог новых записей при заполнении таблицы на три четверти.
    pub const fn limit(self) -> usize {
        self.limit
    }
}

impl Default for R2oFlowCapacity {
    fn default() -> Self {
        Self::from_requested(Self::DEFAULT_REQUESTED).expect("ёмкость по умолчанию допустима")
    }
}

pub(crate) fn push_flow_event<T>(queue: &mut VecDeque<T>, event: T, limit: usize) -> bool {
    let len = queue.len();
    if len >= limit {
        return false;
    }
    if len == queue.capacity() {
        let next = len.saturating_mul(2).max(4).min(limit);
        if queue.try_reserve_exact(next - len).is_err() {
            return false;
        }
    }
    queue.push_back(event);
    true
}

#[cfg(test)]
mod tests {
    use super::{R2oFlowCapacity, push_flow_event, release_sparse_flow_table, try_grow_flow_table};
    use std::collections::{HashMap, VecDeque};

    #[test]
    fn r2o_ёмкость_повторяет_округление_таблицы_донора() {
        let cases = [(1, 16, 12), (16, 16, 12), (64, 64, 48), (65, 128, 96)];
        for (requested, slots, limit) in cases {
            let capacity = R2oFlowCapacity::from_requested(requested).unwrap();
            assert_eq!(capacity.slots(), slots);
            assert_eq!(capacity.limit(), limit);
        }
        assert!(R2oFlowCapacity::from_requested(0).is_none());
        assert!(R2oFlowCapacity::from_requested(usize::MAX).is_none());
    }

    #[test]
    fn event_queue_grows_within_the_limit_and_keeps_order() {
        let mut queue = VecDeque::new();
        assert_eq!(queue.capacity(), 0);
        for event in 0..5 {
            assert!(push_flow_event(&mut queue, event, 5));
        }
        assert!(!push_flow_event(&mut queue, 5, 5));
        assert_eq!(queue.capacity(), 5);
        assert_eq!(queue.pop_front(), Some(0));
        assert!(push_flow_event(&mut queue, 5, 5));
        assert!(queue.into_iter().eq(1..=5));
    }

    #[test]
    fn sparse_flow_table_keeps_live_state_and_releases_an_expired_burst() {
        let mut flows = HashMap::new();
        let limit = R2oFlowCapacity::default().limit();
        for id in 0..limit {
            assert!(try_grow_flow_table(&mut flows, limit));
            flows.insert(id, Box::new(id * 2));
        }
        let full = flows.capacity();
        let kept = &*flows[&7] as *const usize;
        flows.retain(|id, _| *id < 40);
        release_sparse_flow_table(&mut flows);
        assert!(flows.capacity() < full);
        assert_eq!(&*flows[&7] as *const usize, kept);
        assert!((0..40).all(|id| *flows[&id] == id * 2));

        for id in 40..limit {
            assert!(try_grow_flow_table(&mut flows, limit));
            flows.insert(id, Box::new(id * 2));
        }
        flows.clear();
        release_sparse_flow_table(&mut flows);
        assert!(flows.capacity() < full);
        assert!(try_grow_flow_table(&mut flows, limit));
        assert!(flows.capacity() < full);
    }

    #[test]
    fn a_small_repeat_burst_does_not_reserve_an_entire_extended_table() {
        let configured = R2oFlowCapacity::from_requested(1 << 20).unwrap().limit();
        let mut flows = HashMap::with_capacity(1);
        while flows.len() < flows.capacity() {
            flows.insert(flows.len(), ());
        }
        assert!(try_grow_flow_table(&mut flows, configured));
        assert!(flows.capacity() >= R2oFlowCapacity::default().limit());
        assert!(flows.capacity() < configured);
    }
}
