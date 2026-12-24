#!/bin/sh
# shellcheck disable=SC2034 # wait_ticks читается service_lock, извлечённой из S99r2o
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
TEMP=$(mktemp -d)
trap 'rm -rf "$TEMP"' EXIT HUP INT TERM
fail() { echo "ОШИБКА: $*" >&2; exit 1; }

eval "$(sed -n '/^service_lock_stale() {/,/^}/p' "$ROOT/router/S99r2o")"
eval "$(sed -n '/^service_lock() {/,/^}/p' "$ROOT/router/S99r2o")"
eval "$(sed -n '/^service_unlock() {/,/^}/p' "$ROOT/router/S99r2o")"

RUN=$TEMP/run
mkdir -p "$RUN"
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
service_unlock
[ ! -e "$lock" ] || fail "свой lock не освобождён"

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

echo "service_lock проверяет владельца при захвате и освобождении"
