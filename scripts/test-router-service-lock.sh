#!/bin/sh
# shellcheck disable=SC2034 # wait_ticks читается service_lock, извлечённой из S99r2o
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
TEMP=$(mktemp -d)
trap 'rm -rf "$TEMP"' EXIT HUP INT TERM
fail() { echo "ОШИБКА: $*" >&2; exit 1; }

eval "$(sed -n '/^service_boot_id() {/,/^}/p' "$ROOT/router/S99r2o")"
eval "$(sed -n '/^service_process_ticks() {/,/^}/p' "$ROOT/router/S99r2o")"
eval "$(sed -n '/^service_process_state() {/,/^}/p' "$ROOT/router/S99r2o")"
eval "$(sed -n '/^service_lock_stale() {/,/^}/p' "$ROOT/router/S99r2o")"
eval "$(sed -n '/^service_reap_stale() {/,/^}/p' "$ROOT/router/S99r2o")"
eval "$(sed -n '/^service_lock() {/,/^}/p' "$ROOT/router/S99r2o")"
eval "$(sed -n '/^service_unlock() {/,/^}/p' "$ROOT/router/S99r2o")"

RUN=$TEMP/run
PROC=$TEMP/proc
mkdir -p "$RUN" "$PROC/sys/kernel/random" "$PROC/$$"
printf 'boot-current\n' > "$PROC/sys/kernel/random/boot_id"
printf '%s\n' "$$ (test) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 777 0" > "$PROC/$$/stat"
wait_ticks=600
wait_tick() { return 0; }

# Живой владелец не снимается даже при старом mtime.
lock=$RUN/live.lock
mkdir "$lock"
printf '%s\n' "$$" > "$lock/pid"
touch -t 200001010000 "$lock"
if service_lock "$lock"; then fail "заблокирован живой владелец"; fi
[ "$(cat "$lock/pid")" = "$$" ] || fail "PID живого владельца изменён"
rm -rf "$lock"

# Устаревший lock с мёртвым PID перехватывается.
lock=$RUN/dead.lock
mkdir "$lock"
sh -c 'exit 0' &
dead=$!
wait "$dead" || true
printf '%s\n' "$dead" > "$lock/pid"
touch -t 200001010000 "$lock"
wait_ticks=1
service_lock "$lock" || fail "lock мёртвого владельца не перехвачен"
[ "$(cat "$lock/pid")" = "$$" ] || fail "записан неверный PID"
[ "$(cat "$lock/boot_id")" = boot-current ] || fail "boot_id владельца не записан"
[ "$(cat "$lock/start_ticks")" = 777 ] || fail "start_ticks владельца не записан"
service_unlock
[ ! -e "$lock" ] || fail "свой lock не освобождён"

# Живой PID после перезагрузки (другой boot_id) перехватывается сразу.
sleep 120 &
live=$!
mkdir -p "$PROC/$live"
printf '%s\n' "$live (test) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 999 0" > "$PROC/$live/stat"
lock=$RUN/reboot.lock
mkdir "$lock"
printf '%s\n' "$live" > "$lock/pid"
printf 'boot-previous\n' > "$lock/boot_id"
printf '999\n' > "$lock/start_ticks"
mkdir "$lock.reap"
printf 'boot-previous\n' > "$lock.reap/boot_id"
touch -t 209901010000 "$lock.reap"
service_lock "$lock" || fail "lock прежней загрузки не перехвачен"
[ "$(cat "$lock/pid")" = "$$" ] || fail "lock прежней загрузки не перехвачен по boot_id"
[ "$(cat "$lock/boot_id")" = boot-current ] || fail "не записан текущий boot_id"
[ ! -e "$lock.reap" ] || fail "устаревший lock.reap не удалён"
service_unlock
[ ! -e "$lock" ] || fail "lock прежней загрузки не освобождён"

# Живой PID с тем же boot_id, но другими start_ticks (переиспользование PID),
# считается устаревшим.
lock=$RUN/reused.lock
mkdir "$lock"
printf '%s\n' "$live" > "$lock/pid"
printf 'boot-current\n' > "$lock/boot_id"
printf '123\n' > "$lock/start_ticks"
service_lock "$lock" || fail "lock переиспользованного PID не перехвачен"
[ "$(cat "$lock/pid")" = "$$" ] || fail "lock переиспользованного PID не перехвачен"
[ "$(cat "$lock/start_ticks")" = 777 ] || fail "start_ticks владельца не записан"
service_unlock

# Живой PID текущей загрузки с совпавшими start_ticks остаётся владельцем.
lock=$RUN/current.lock
mkdir "$lock"
printf '%s\n' "$live" > "$lock/pid"
printf 'boot-current\n' > "$lock/boot_id"
printf '999\n' > "$lock/start_ticks"
wait_ticks=600
if service_lock "$lock"; then fail "заблокирован живой владелец текущей загрузки"; fi
[ "$(cat "$lock/pid")" = "$live" ] || fail "PID живого владельца изменён"
kill "$live" 2>/dev/null || true
wait "$live" 2>/dev/null || true
rm -rf "$lock"

# Пустой и повреждённый PID: свежий lock не трогаем, старый восстанавливаем.
for content in missing corrupt; do
    lock=$RUN/fresh-$content.lock
    mkdir "$lock"
    [ "$content" = missing ] || printf 'bad\n' > "$lock/pid"
    wait_ticks=600
    if service_lock "$lock"; then fail "свежий lock ($content) перехвачен"; fi
    [ -d "$lock" ] || fail "свежий lock ($content) удалён"
    touch -t 200001010000 "$lock"
    wait_ticks=1
    service_lock "$lock" || fail "старый lock ($content) не восстановлен"
    service_unlock
    [ ! -e "$lock" ] || fail "lock ($content) не освобождён"
done

# Освобождение не удаляет чужой lock.
lock=$RUN/foreign.lock
mkdir "$lock"
printf '1\n' > "$lock/pid"
service_unlock
[ -d "$lock" ] && [ "$(cat "$lock/pid")" = "1" ] || fail "service_unlock удалил чужой lock"
rm -rf "$lock"

# Освобождение не удаляет lock с тем же PID, но из другой загрузки.
lock=$RUN/foreign-boot.lock
mkdir "$lock"
printf '%s\n' "$$" > "$lock/pid"
printf 'boot-previous\n' > "$lock/boot_id"
service_unlock
[ -d "$lock" ] || fail "service_unlock удалил lock прежней загрузки"
rm -rf "$lock"

echo "service_lock проверяет владельца, boot_id и start_ticks при захвате и освобождении"
