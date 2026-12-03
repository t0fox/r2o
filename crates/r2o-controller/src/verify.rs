//! C `verify.c`: thread-local профиль проверки TCP timestamps.

use std::cell::{Cell, RefCell};

thread_local! {
    /// C `g_verify_tcp_timestamps`: -1 — не измерено, 0 — нет, 1 — есть.
    static VERIFY_TCP_TIMESTAMPS: Cell<i8> = const { Cell::new(-1) };
    /// Поточная форма клиента для QUIC-зонда.
    static VERIFY_QUIC_FORM: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    /// C `g_verify_budget`: бюджет зондов текущего потока.
    static VERIFY_BUDGET: Cell<u32> = const { Cell::new(0) };
}

/// C `verify_now_ms`: монотонное время процесса в миллисекундах.
pub fn verify_now_ms() -> i64 {
    use std::sync::OnceLock;

    static START: OnceLock<std::time::Instant> = OnceLock::new();
    let start = START.get_or_init(std::time::Instant::now);
    start.elapsed().as_millis().min(i64::MAX as u128) as i64
}

/// C `r2o_verify_tcp_timestamps_get`: текущее значение потока.
pub fn r2o_verify_tcp_timestamps_get() -> i8 {
    VERIFY_TCP_TIMESTAMPS.with(Cell::get)
}

/// C `r2o_verify_tcp_timestamps_set`: записать значение потока.
pub fn r2o_verify_tcp_timestamps_set(value: i8) {
    // C `enabled in -1..1 ? enabled : -1`.
    let value = if (-1..=1).contains(&value) { value } else { -1 };
    VERIFY_TCP_TIMESTAMPS.with(|cell| cell.set(value));
}

/// C `r2o_verify_quic_form_set`: n>0 — копия формы, иначе сброс.
pub fn r2o_verify_quic_form_set(form: &[u8]) {
    VERIFY_QUIC_FORM.with(|cell| {
        let mut stored = cell.borrow_mut();
        stored.clear();
        if !form.is_empty() {
            stored.extend_from_slice(form);
        }
    });
}

/// Прочитать поточную QUIC-форму (для проверки C-семантики set/reset).
pub fn r2o_verify_quic_form_get() -> Vec<u8> {
    VERIFY_QUIC_FORM.with(|cell| cell.borrow().clone())
}

/// C `r2o_verify_budget_set`: установить бюджет зондов потока.
pub fn r2o_verify_budget_set(budget_packets: u32) {
    VERIFY_BUDGET.with(|cell| cell.set(budget_packets));
}

/// C `r2o_verify_budget_get`: бюджет зондов текущего потока.
pub fn r2o_verify_budget_get() -> u32 {
    VERIFY_BUDGET.with(Cell::get)
}

#[cfg(test)]
mod tests {
    use super::{
        r2o_verify_budget_get, r2o_verify_budget_set, r2o_verify_quic_form_get,
        r2o_verify_quic_form_set, r2o_verify_tcp_timestamps_get, r2o_verify_tcp_timestamps_set,
        verify_now_ms,
    };

    #[test]
    fn verify_now_ms_is_monotonic_and_non_negative() {
        let first = verify_now_ms();
        assert!(first >= 0);
        std::thread::sleep(std::time::Duration::from_millis(2));
        let second = verify_now_ms();
        assert!(second >= first);
        assert!(second > first, "монотонные часы должны идти вперёд");
    }

    #[test]
    fn verify_budget_setter_reflects_thread_local_value() {
        r2o_verify_budget_set(0);
        assert_eq!(r2o_verify_budget_get(), 0);
        r2o_verify_budget_set(1280);
        assert_eq!(r2o_verify_budget_get(), 1280);
        r2o_verify_budget_set(u32::MAX);
        assert_eq!(r2o_verify_budget_get(), u32::MAX);
    }

    #[test]
    fn quic_form_setter_copies_or_resets_like_c() {
        r2o_verify_quic_form_set(b"form-bytes");
        assert_eq!(r2o_verify_quic_form_get(), b"form-bytes");
        r2o_verify_quic_form_set(&[]);
        assert!(r2o_verify_quic_form_get().is_empty());
    }

    #[test]
    fn tcp_timestamps_getter_reflects_thread_local_setter() {
        r2o_verify_tcp_timestamps_set(1);
        assert_eq!(r2o_verify_tcp_timestamps_get(), 1);
        r2o_verify_tcp_timestamps_set(0);
        assert_eq!(r2o_verify_tcp_timestamps_get(), 0);
        r2o_verify_tcp_timestamps_set(-1);
        assert_eq!(r2o_verify_tcp_timestamps_get(), -1);
        for invalid in [2, -2, 127, -128] {
            r2o_verify_tcp_timestamps_set(invalid);
            assert_eq!(r2o_verify_tcp_timestamps_get(), -1, "value {invalid}");
        }
    }
}
