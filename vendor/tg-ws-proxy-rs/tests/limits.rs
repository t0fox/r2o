use tg_ws_proxy_rs::limits::{auto_max_connections, soft_nofile_limit};

/// Пол `auto_max_connections` никогда не опускается ниже.
const MIN_MAX_CONNECTIONS: usize = 4;

#[test]
fn auto_max_connections_leaves_room_for_the_pool_and_runtime() {
    // 1024 — (1 прослушиватель + пул 4×4×2 + 32 среды выполнения) = 959 → 479 подключений.
    assert_eq!(auto_max_connections(1024, 4, 4), 479);
}

#[test]
fn auto_max_connections_grows_with_the_fd_limit() {
    assert!(auto_max_connections(65536, 4, 4) > auto_max_connections(1024, 4, 4));
}

#[test]
fn a_bigger_pool_reserves_fewer_client_slots() {
    // Собственные дескрипторы пула выделяются из того же бюджета.
    assert!(auto_max_connections(1024, 16, 4) < auto_max_connections(1024, 4, 4));
}

#[test]
fn auto_max_connections_caps_an_unlimited_budget() {
    assert_eq!(auto_max_connections(usize::MAX, 4, 4), 512);
}

#[test]
fn auto_max_connections_stays_serviceable_on_a_tiny_budget() {
    // Пул, который сам по себе превышает лимит FD, не должен давать нулевой результат.
    // (или недополнение) — прокси все равно должен принимать часть клиентов.
    assert_eq!(auto_max_connections(64, 64, 12), MIN_MAX_CONNECTIONS);
    assert_eq!(auto_max_connections(0, 0, 0), MIN_MAX_CONNECTIONS);
}

#[test]
fn auto_max_connections_survives_an_overflowing_pool_config() {
    // `--pool-size` и счетчик постоянного тока управляются пользователем; их продукт должен
    // не переливаться в фиктивную (огромную) соединительную крышку.
    assert_eq!(
        auto_max_connections(1024, usize::MAX, usize::MAX),
        MIN_MAX_CONNECTIONS
    );
}

#[test]
fn soft_nofile_limit_reports_a_usable_budget() {
    // Точное значение зависит от хоста (анализируется из /proc в Linux, фиксированное значение).
    // запасной вариант в другом месте); важно то, что это дает обслуживаемый предел.
    let limit = soft_nofile_limit();

    assert!(limit > 0);
    assert!(auto_max_connections(limit, 4, 4) >= MIN_MAX_CONNECTIONS);
}
