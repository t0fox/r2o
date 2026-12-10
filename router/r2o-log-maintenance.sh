#!/bin/sh
# Сохраняем хвост журнала в том же inode для процессов с открытым дескриптором.
set -u

ROOT=${R2O_DIR:-/opt/r2o}
CONF=${R2O_CONFIG:-$ROOT/config}
# shellcheck disable=SC1090  # конфигурация owner-managed, путь задаётся выше
[ ! -r "$CONF" ] || . "$CONF"
RUNTIME_DIR=${R2O_RUNTIME_DIR:-/tmp/r2o}
LOG=$ROOT/log

valid_bytes() {
    case "$1" in ''|*[!0-9]*) return 1 ;; esac
    [ "${#1}" -le 8 ] && [ "$1" -ge 1024 ] && [ "$1" -le 67108864 ]
}

LOGMAX=${LOGMAX:-65536}
LOGKEEP=${LOGKEEP:-32768}
if ! valid_bytes "$LOGMAX" || ! valid_bytes "$LOGKEEP" || [ "$LOGKEEP" -ge "$LOGMAX" ]; then
    echo 'r2o: invalid LOGMAX/LOGKEEP; using 64 KiB / 32 KiB' >&2
    LOGMAX=65536
    LOGKEEP=32768
fi
while [ "${LOGMAX#0}" != "$LOGMAX" ]; do LOGMAX=${LOGMAX#0}; done
while [ "${LOGKEEP#0}" != "$LOGKEEP" ]; do LOGKEEP=${LOGKEEP#0}; done

LOG_EVERY=${LOG_EVERY:-60}
case "$LOG_EVERY" in ''|*[!0-9]*) LOG_EVERY=60 ;; esac
if [ "${#LOG_EVERY}" -gt 4 ] || [ "$LOG_EVERY" -lt 1 ] || [ "$LOG_EVERY" -gt 3600 ]; then
    LOG_EVERY=60
fi

prepare_runtime() {
    [ ! -L "$RUNTIME_DIR" ] || return 1
    (umask 077; mkdir -p "$RUNTIME_DIR") && chmod 0700 "$RUNTIME_DIR"
}

file_size() {
    size=$(stat -c %s "$1" 2>/dev/null) || size=$(stat -f %z "$1" 2>/dev/null) || size=
    case "$size" in
        ''|*[!0-9]*) tail -c "$((LOGMAX + 1))" "$1" 2>/dev/null | wc -c ;;
        *) printf '%s\n' "$size" ;;
    esac
}

rotate_one() {
    [ -f "$1" ] && [ ! -L "$1" ] || return 0
    size=$(file_size "$1") || return 0
    [ "$size" -gt "$LOGMAX" ] 2>/dev/null || return 0
    stage=$(mktemp "$RUNTIME_DIR/log-tail.$$.XXXXXX") || return 0
    if tail -c "$LOGKEEP" "$1" > "$stage" 2>/dev/null &&
       [ "$(file_size "$stage")" -eq "$LOGKEEP" ] 2>/dev/null; then
        cat "$stage" > "$1"
    fi
    rm -f "$stage"
    stage=
}

tick() {
    prepare_runtime || return 1
    # Удаляем хвосты, оставшиеся после аварийной остановки ротации.
    for tail_file in "$RUNTIME_DIR"/log-tail.*.*; do
        if [ ! -f "$tail_file" ] || [ -L "$tail_file" ]; then continue; fi
        tail_pid=${tail_file##*/log-tail.}
        tail_pid=${tail_pid%%.*}
        case "$tail_pid" in ''|0|*[!0-9]*) continue ;; esac
        kill -0 "$tail_pid" 2>/dev/null || rm -f "$tail_file"
    done
    for name in r2o-datapath.log r2o-controller.log \
                r2o-datapath4.log r2o-datapath6.log \
                r2o-controller4.log r2o-controller6.log \
                panel.log telegram.log lists-update.log update-scheduler.log \
                instagram-dns.log instagram-dns-scheduler.log; do
        rotate_one "$LOG/$name"
    done
}

stop_worker() {
    if [ -n "$sleep_pid" ]; then
        kill "$sleep_pid" 2>/dev/null || true
        wait "$sleep_pid" 2>/dev/null || true
    fi
    [ -z "$stage" ] || rm -f "$stage"
    exit 0
}

recover_keenetic_controller() {
    case "${R2O_PLATFORM:-}" in
        keenetic) ;;
        '') [ -d /opt/etc/ndm ] || [ -x /bin/ndmc ] || return 0 ;;
        *) return 0 ;;
    esac
    [ ! -e "$RUNTIME_DIR/supervisor-disabled" ] || return 0
    [ -s "$ROOT/run/r2o-datapath.pid" ] || [ -s "$ROOT/run/r2o-datapath4.pid" ] || return 0
    "${R2O_INIT:-/opt/etc/init.d/S99r2o}" recover-controller >/dev/null 2>&1 ||
        logger -t r2o 'не удалось восстановить контроллер Keenetic' 2>/dev/null || true
}

case "${1:-}" in
    tick) tick ;;
    run)
        stage=
        sleep_pid=
        trap stop_worker HUP INT TERM
        while :; do
            tick
            sleep "$LOG_EVERY" &
            sleep_pid=$!
            wait "$sleep_pid"
            sleep_pid=
            recover_keenetic_controller
        done
        ;;
    *) echo "usage: $0 {tick|run}" >&2; exit 2 ;;
esac
