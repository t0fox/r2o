//! Общие правила очереди контроллера и автономного стенда.
use std::time::Duration;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Priority {
    Background = 0,
    FullDiscovery = 1,
    Fast = 2,
    ActiveClient = 3,
}

/// Ступени старения согласованы с оценкой стоимости пробы и бюджетом задачи:
/// максимальный приоритет достигается к моменту, когда до дедлайна остаётся
/// две оценки пробы. Одной хватает на саму пробу, вторая покрывает ожидание
/// освобождения воркера, поэтому фон успевает получить слот до строгого
/// отклонения `remaining <= estimate`, даже когда оба воркера заняты активными
/// запросами. Без этого 15-секундный бюджет и проба 5 с несовместимы:
/// старение на 10-й секунде совпадало с отклонением по остатку.
pub(crate) fn aging_boost(age: Duration, total_budget: Duration, estimate: Duration) -> u8 {
    // Свежая задача никогда не получает возрастную надбавку мгновенно.
    // Если на две оценки пробы бюджет не рассчитан, окно старения сжимается
    // до половины допустимого времени ожидания. Берём максимум двух окон:
    // переход через границу `budget == 2 * estimate` не должен схлопывать
    // окно почти в ноль и давать скачок приоритета (499 → 500 мс).
    if age.is_zero() || estimate.is_zero() {
        return 0;
    }
    let usable = total_budget.saturating_sub(estimate);
    if usable.is_zero() {
        return 0;
    }
    let full_span = total_budget.saturating_sub(estimate.saturating_mul(2));
    let compressed_span = usable / 2;
    let span = full_span.max(compressed_span);
    let span_ms = span.as_millis().max(1);
    let age_ms = age.as_millis();
    ((age_ms.saturating_mul(4) / span_ms).min(4)) as u8
}

pub(crate) fn admission_required(
    estimate: Duration,
    queued: usize,
    running: usize,
    workers: usize,
) -> Duration {
    let workers = workers.max(1);
    let running = running.min(workers);
    let free = workers.saturating_sub(running);
    // Задачи впереди занимают сначала реально свободные слоты, затем идут
    // волнами по числу воркеров. Один занятый воркер из двух не задерживает
    // новую задачу: при queued < free ожидание равно нулю.
    let batches = if queued < free {
        0
    } else {
        1 + (queued - free) / workers
    };
    estimate.saturating_add(estimate.saturating_mul(batches as u32))
}

pub(crate) struct QueueLoad {
    pub(crate) runnable: usize,
    background_ahead: usize,
}

impl QueueLoad {
    pub(crate) fn required(
        &self,
        priority: Priority,
        estimate: Duration,
        running: usize,
        workers: usize,
    ) -> Duration {
        let shared = admission_required(estimate, self.runnable, running, workers);
        if priority == Priority::Background {
            // Следующая фоновая проба ждёт завершения всей фоновой очереди.
            shared.max(estimate.saturating_mul(1 + self.background_ahead as u32))
        } else {
            shared
        }
    }
}

// Для остальных приоритетов весь фон может занять только один слот.
pub(crate) fn runnable_pending(
    tasks: impl Iterator<Item = Priority>,
    background_busy: bool,
    paused: bool,
) -> QueueLoad {
    let mut load = QueueLoad {
        runnable: 0,
        background_ahead: usize::from(background_busy),
    };
    for priority in tasks {
        match priority {
            Priority::FullDiscovery | Priority::Background if paused => {}
            Priority::Background => {
                load.runnable += usize::from(load.background_ahead == 0);
                load.background_ahead += 1;
            }
            _ => load.runnable += 1,
        }
    }
    load
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fast_only_waits_for_runnable_slots() {
        let cost = Duration::from_millis(510);
        let tasks = [Priority::Background, Priority::Background];
        let count = runnable_pending(tasks.into_iter(), false, false);
        assert_eq!(count.runnable, 1);
        assert_eq!(count.required(Priority::Fast, cost, 0, 2), cost);
        assert_eq!(count.required(Priority::Background, cost, 0, 2), cost * 3);
        assert_eq!(admission_required(cost, 0, 1, 2), cost);
        assert_eq!(admission_required(cost, 1, 1, 2), cost * 2);
        assert_eq!(runnable_pending(tasks.into_iter(), false, true).runnable, 0);
        assert_eq!(runnable_pending(tasks.into_iter(), true, false).runnable, 0);
        assert_eq!(aging_boost(Duration::ZERO, Duration::from_secs(1), cost), 0);
    }
}
