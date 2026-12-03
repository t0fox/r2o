#!/bin/sh
# Запускать внутри одноразового гостя на отдельном тестовом томе R2O.
set -eu

root=$1
adapter=$2
release=$3
target=$4
log=$5
manager=${R2O_LAB_MANAGER:-$root/r2o-manager}
case "$target" in ''|*[!0-9]*) exit 2 ;; esac
[ "$target" -gt 0 ] && [ -x "$adapter" ] && [ -x "$manager" ] || exit 2
[ -f "$root/release-slots" ] && [ ! -e "$root/state/update-pending.json" ] || exit 2
mkdir -p "$log"
log=$(CDPATH='' cd "$log" && pwd)
[ "$(stat -c '%d' "$log")" != "$(stat -c '%d' "$root")" ] || {
    echo "Журнал замера нужен на отдельной файловой системе" >&2
    exit 2
}

fill=
sampler=
cleanup() {
    if [ -n "$sampler" ]; then
        kill "$sampler" 2>/dev/null || true
        wait "$sampler" 2>/dev/null || true
    fi
    if [ -n "$fill" ]; then
        rm -f "$fill"
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

free() {
    stat -f -c '%a %S' "$root" | awk '{ printf "%.0f\n", $1 * $2 }'
}
now() { cut -d ' ' -f 1 /proc/uptime; }
state_fingerprint() {
    for path in "$root/config" "$root/state/catalog.json"; do
        [ ! -f "$path" ] || sha256sum "$path"
    done
}
before=$(free)
block=$(stat -f -c '%S' "$root")
[ "$before" -ge "$target" ] || { echo "Том уже меньше выбранного бюджета" >&2; exit 2; }
fill=$(mktemp "$root/.update-lab-fill.XXXXXX")
count=$(((before - target) / block))
if [ "$count" -gt 0 ]; then
    dd if=/dev/zero of="$fill" bs="$block" count="$count" 2>"$log/fill.log"
fi
sync
available=$(free)
printf 'target_bytes=%s available_bytes=%s block_bytes=%s\n' "$target" "$available" "$block" >"$log/result"
if [ "$available" -gt $((target + block)) ] || [ "$available" -lt $((target - 2 * block)) ]; then
    echo "Не удалось выставить требуемое место, см. result" >&2
    exit 2
fi
state_fingerprint >"$log/state.before"
cp "$root/release-slots" "$log/slots.before"
start=$(now)
"$manager" update-install --root "$root" --service "$adapter" --release "$release" >"$log/manager.log" 2>&1 &
pid=$!
(
    while kill -0 "$pid" 2>/dev/null; do
        printf 'sample uptime=%s free_bytes=%s\n' "$(now)" "$(free)"
        grep -E '^(VmRSS|VmHWM):' "/proc/$pid/status" || true
        awk '/^write_bytes:/ { print }' "/proc/$pid/io" || true
        cat "/proc/$pid/stat" "$root/state/update.json" 2>/dev/null || true
        sleep 1
    done
) >"$log/samples" &
sampler=$!
status=0
wait "$pid" || status=$?
printf 'started=%s ended=%s status=%s free_after_bytes=%s\n' "$start" "$(now)" "$status" "$(free)" >>"$log/result"
cp "$root/release-slots" "$log/slots.after"
state_fingerprint >"$log/state.after"
cmp "$log/state.before" "$log/state.after"
if [ "$status" -eq 0 ]; then
    [ "$(sed -n '2p' "$log/slots.after")" = "$release" ]
else
    cmp "$log/slots.before" "$log/slots.after"
fi
[ ! -e "$root/state/update-pending.json" ]
