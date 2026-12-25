#!/bin/sh
# При расхождении firewall readiness будит datapath событием, а не ждёт
# следующего планового согласования.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
TEMP=$(mktemp -d "${TMPDIR:-/tmp}/r2o-update-health.XXXXXX")
sleep_pid=
cleanup() {
    result=$?
    trap - EXIT HUP INT TERM
    [ -z "$sleep_pid" ] || kill "$sleep_pid" 2>/dev/null || true
    rm -rf "$TEMP"
    exit "$result"
}
trap cleanup EXIT HUP INT TERM

RUN=$TEMP/root/run
RUNTIME=$TEMP/runtime
PROC=$TEMP/proc
EVENTS=$TEMP/firewall.events
mkdir -p "$RUN" "$TEMP/root/state" "$TEMP/root/log" "$RUNTIME" \
    "$PROC" "$TEMP/root/releases/test/builds" "$TEMP/root/releases/test/router"
cp "$ROOT/router/S99r2o" "$TEMP/S99r2o"
cat > "$TEMP/firewall" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$FIREWALL_EVENTS"
case "${1:-}" in
    backend) echo iptables ;;
    ipv6-enabled) echo 0 ;;
    status) exit 1 ;;
    event) exit 0 ;;
esac
EOF
cp "$TEMP/firewall" "$TEMP/r2o-firewall.sh"
chmod 0755 "$TEMP/firewall" "$TEMP/r2o-firewall.sh"
: > "$EVENTS"

cat > "$TEMP/config" <<EOF
MODE=apply
IPV6_ENABLED=0
QUEUE_NUM=2000
QUEUE_NUM6=2001
MARK=45
PROBE_MARK=46
MEASURE_MARK=47
PANEL_LISTEN=
AUTOUPDATE=0
TG_ENABLED=0
STATE_DIR=$TEMP/root/state
EOF

printf '2000 123 0 2 4096 0 0 0\n' > "$TEMP/nfqueue"
printf '{}\n' > "$RUNTIME/live4.json"
printf '%s\n' "$$" > "$RUN/r2o-datapath4.pid"
sleep 60 &
sleep_pid=$!
printf '%s\n' "$sleep_pid" > "$RUN/r2o-controller4.pid"
mkdir -p "$PROC/$$" "$PROC/$sleep_pid"
ln -s "$TEMP/root/releases/test/builds/r2o-datapath-linux-testhost" "$PROC/$$/exe"
ln -s "$TEMP/root/releases/test/builds/r2o-controller-linux-testhost" "$PROC/$sleep_pid/exe"

python_cmd=python3
command -v python3 >/dev/null 2>&1 || python_cmd=python
"$python_cmd" - "$RUN/r2o-datapath4.sock" <<'PY'
import os
import socket
import sys

path = sys.argv[1]
try:
    os.unlink(path)
except FileNotFoundError:
    pass
socket.socket(socket.AF_UNIX).bind(path)
PY

if FIREWALL_EVENTS="$EVENTS" \
    R2O_DIR="$TEMP/root" \
    R2O_CONFIG="$TEMP/config" \
    R2O_PROC="$PROC" \
    R2O_RUNTIME_DIR="$RUNTIME" \
    R2O_FIREWALL="$TEMP/firewall" \
    R2O_MANAGER="$TEMP/missing-manager" \
    R2O_LOG_MAINTENANCE="$TEMP/missing-log" \
    R2O_PPE_ADAPTER="$TEMP/missing-ppe" \
    R2O_NFQUEUE_STATUS="$TEMP/nfqueue" \
    R2O_INIT="$TEMP/S99r2o" \
    sh "$TEMP/S99r2o" update-health >/dev/null 2>&1; then
    echo 'update-health подтвердил готовность при ошибке firewall' >&2
    exit 1
fi
grep -Fxq 'status' "$EVENTS" || {
    echo 'update-health не проверил состояние firewall' >&2
    exit 1
}
grep -Fxq 'event' "$EVENTS" || {
    echo 'update-health не разбудил согласование datapath' >&2
    exit 1
}

# Сбой необязательных Telegram и планировщика не должен откатывать исправную
# установку: проверка сообщает о них предупреждениями и завершается успешно.
sed 's/status) exit 1 ;;/status) exit 0 ;;/' "$TEMP/firewall" > "$TEMP/firewall.ok"
cp "$TEMP/firewall.ok" "$TEMP/firewall"
: > "$EVENTS"
printf 'TG_ENABLED=1\n' >> "$TEMP/config"
if ! FIREWALL_EVENTS="$EVENTS" \
    R2O_DIR="$TEMP/root" \
    R2O_CONFIG="$TEMP/config" \
    R2O_PROC="$PROC" \
    R2O_RUNTIME_DIR="$RUNTIME" \
    R2O_FIREWALL="$TEMP/firewall" \
    R2O_MANAGER="$TEMP/missing-manager" \
    R2O_LOG_MAINTENANCE="$TEMP/missing-log" \
    R2O_PPE_ADAPTER="$TEMP/missing-ppe" \
    R2O_NFQUEUE_STATUS="$TEMP/nfqueue" \
    R2O_INIT="$TEMP/S99r2o" \
    sh "$TEMP/S99r2o" update-health >"$TEMP/health.out" 2>"$TEMP/health.err"; then
    echo 'update-health откатил установку из-за необязательного Telegram или планировщика' >&2
    cat "$TEMP/health.err" >&2
    exit 1
fi
grep -Fq 'Telegram-прокси не подтвердил готовность' "$TEMP/health.err" || {
    echo 'update-health не предупредил о недоступном Telegram' >&2
    exit 1
}
grep -Fq 'планировщик обновлений не работает' "$TEMP/health.err" || {
    echo 'update-health не предупредил о недоступном планировщике' >&2
    exit 1
}

echo 'update-health будит datapath при расхождении firewall и не откатывает установку из-за необязательных служб'
