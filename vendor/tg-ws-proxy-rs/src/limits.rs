//! Ограничения на соединения, полученные из бюджета файлового дескриптора процесса.
//!
//! Каждое активное соединение требует двух файловых дескрипторов — принятого клиентского сокета и
//! исходящего соединения с Telegram (резервный WebSocket или TCP) — а предварительно подогретый пул
//! вмещает больше. Принятие бюджета после этого не удается с `EMFILE` глубоко внутри цикла
//! принятия, поэтому вместо этого ограничение вычисляется заранее из программного `ulimit -n`
//! процесса.

/// Консервативный запасной вариант для платформ, где мягкий предел не может быть прочитан.
const DEFAULT_NOFILE_LIMIT: usize = 1024;
/// Cap используется, когда процесс вообще не имеет ограничения на размер файлового дескриптора.
const UNLIMITED_MAX_CONNECTIONS: usize = 512;
/// Дескрипторы файлов, зарезервированные для среды выполнения Tokio, stdio и запаса безопасности.
const RUNTIME_RESERVED_FDS: usize = 32;
/// Дескрипторы файлов, используемые для каждого активного соединения: один входящий, один
/// исходящий.
const FDS_PER_CONNECTION: usize = 2;
/// Дескрипторы файлов зарезервированы для каждого слота сегмента пула: бездействующее соединение
/// плюс одно пополнение во время полета. Численно то же, что и [`FDS_PER_CONNECTION`], но другое
/// количество — не сворачивайте их.
const FDS_PER_POOL_SLOT: usize = 2;
/// Наименьшее ограничение, которое стоит использовать, каким бы ограниченным ни был бюджет.
const MIN_MAX_CONNECTIONS: usize = 4;

/// Прочтите программный лимит открытых файлов для каждого процесса из `/proc/self/limits` (Linux).
/// Возвращается к значению 1 024 на других платформах или когда файл не может быть проанализирован.
pub fn soft_nofile_limit() -> usize {
    #[cfg(target_os = "linux")]
    {
        if let Ok(content) = std::fs::read_to_string("/proc/self/limits") {
            for line in content.lines() {
                // Пример строки: Максимальное количество открытых файлов: 1024, 4096 файлов.
                if line.starts_with("Max open files")
                    && let Some(soft) = line.split_whitespace().nth(3)
                {
                    if soft == "unlimited" {
                        return usize::MAX;
                    }
                    if let Ok(n) = soft.parse::<usize>() {
                        return n;
                    }
                }
            }
        }
    }

    DEFAULT_NOFILE_LIMIT
}

/// Подсчитайте открытые FD в Linux, включая те, которые принадлежат DNS или устройству для
/// внедрения, которые не видны счетчику сеансов прослушивателя.
#[cfg(target_os = "linux")]
pub(crate) fn warn_fd_pressure(limit: usize) {
    if limit == usize::MAX {
        return;
    }
    if let Ok(entries) = std::fs::read_dir("/proc/self/fd") {
        let open = entries.count().saturating_sub(1); // исключая сам каталог
        if open >= limit.saturating_sub(limit / 10) {
            tracing::warn!(open, limit, "Process is approaching its open file limit");
        }
    }
}

/// Рассчитайте безопасное значение по умолчанию для максимального количества одновременных
/// подключений с учетом ограничения FD системы и конфигурации пула.
///
/// Бюджет FD: 1 (прослушиватель) + pool_size × dc_buckets × 2 (бездействующий + одно пополнение на
/// сегмент) + 32 (время выполнения Tokio, stdio, запас безопасности) + max_connections × 2 (один
/// клиентский сокет + один исходящий сокет на каждое соединение)
///
/// Перестановка для max_connections: max_connections = (fd_limit - зарезервировано) / 2
pub fn auto_max_connections(fd_limit: usize, pool_size: usize, dc_buckets: usize) -> usize {
    if fd_limit == usize::MAX {
        // Неограниченные FD: ограничение на большую, но разумную сумму.
        return UNLIMITED_MAX_CONNECTIONS;
    }

    let pool_fds = pool_size
        .saturating_mul(dc_buckets)
        .saturating_mul(FDS_PER_POOL_SLOT);
    let reserved = 1usize
        .saturating_add(pool_fds)
        .saturating_add(RUNTIME_RESERVED_FDS);

    (fd_limit.saturating_sub(reserved) / FDS_PER_CONNECTION).max(MIN_MAX_CONNECTIONS)
}
