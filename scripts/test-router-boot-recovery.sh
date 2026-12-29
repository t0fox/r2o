#!/bin/sh
# shellcheck disable=SC2034 # переменные читают S99r2o и скрипты-заглушки
# Проверяет контракт S99r2o boot-recover, независимый запуск панели,
# восстановление только неисправных компонентов и жизненный цикл супервизора.
set -eu

SOURCE=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/r2o-boot-recovery.XXXXXX")
fail() { echo "boot-recovery: $*" >&2; exit 1; }

export R2O_DIR=$WORK/root
export R2O_RUNTIME_DIR=$WORK/runtime
export R2O_PLATFORM=keenetic
export R2O_CONFIG=$R2O_DIR/config
export R2O_INIT=$WORK/S99r2o
export R2O_MANAGER=$WORK/r2o-manager
export R2O_FIREWALL=$WORK/r2o-firewall.sh
export R2O_PPE_ADAPTER=$WORK/missing-ppe
export R2O_LOG_MAINTENANCE=$WORK/missing-log
export R2O_FIREWALL_WATCHDOG=$WORK/missing-firewall-watchdog
export R2O_TG_FIREWALL=$WORK/missing-tg-firewall
export R2O_NFQUEUE_STATUS=$WORK/nfqueue
export R2O_TEST_LAUNCHES=$WORK/launches
export R2O_TEST_FW_STATE=$WORK/firewall-state
export R2O_TEST_FW_LOG=$WORK/firewall.log
export R2O_TEST_SUPERVISOR_ARGS=$WORK/supervisor.args

RUN=$R2O_DIR/run
STATE=$R2O_DIR/state
BUILDS=$R2O_DIR/releases/test/builds

cleanup() {
    result=$?
    trap - EXIT HUP INT TERM
    for pidfile in "$RUN"/r2o-datapath.pid "$RUN"/r2o-datapath4.pid \
        "$RUN"/r2o-controller.pid "$RUN"/r2o-controller4.pid \
        "$RUN"/r2o-panel.pid "$RUN"/boot-supervisor.pid; do
        [ -s "$pidfile" ] || continue
        pid=$(cat "$pidfile" 2>/dev/null || true)
        kill -KILL "$pid" 2>/dev/null || true
    done
    if [ "$result" -ne 0 ]; then
        for log in "$WORK"/*.log "$WORK"/*.err; do
            [ ! -f "$log" ] || { echo "--- $log" >&2; cat "$log" >&2; }
        done
    fi
    rm -rf "$WORK"
    exit "$result"
}
trap cleanup EXIT HUP INT TERM

mkdir -p "$RUN" "$STATE" "$R2O_DIR/log" "$R2O_RUNTIME_DIR" "$WORK/bin" "$BUILDS"
printf '{"schema":1,"boxes":[]}\n' > "$STATE/catalog.json"
printf '2000 42 0 2 65535 0 0 0 1\n' > "$R2O_NFQUEUE_STATUS"
python_bin=$(command -v python3 2>/dev/null || command -v python 2>/dev/null || true)
if [ -n "$python_bin" ]; then
    printf '#!/bin/sh\nexec "%s" "$@"\n' "$python_bin" > "$WORK/bin/python3"
    chmod 0755 "$WORK/bin/python3"
fi
sed "s|^PATH=/opt/sbin:/opt/bin:/opt/usr/sbin:/opt/usr/bin:/usr/sbin:/usr/bin:/sbin:/bin\$|PATH=$WORK/bin:/opt/sbin:/opt/bin:/opt/usr/sbin:/opt/usr/bin:/usr/sbin:/usr/bin:/sbin:/bin|" \
    "$SOURCE/router/S99r2o" > "$R2O_INIT"
chmod 0755 "$R2O_INIT"

component_bin=${R2O_TEST_COMPONENT_BIN:-/bin/sleep}
[ -x "$component_bin" ] || component_bin=$(command -v sleep) || fail "нет sleep для заглушек"
for component in r2o-datapath r2o-controller r2o-panel; do
    cp "$component_bin" "$BUILDS/$component-linux-test"
    chmod 0755 "$BUILDS/$component-linux-test"
done

write_config() {
    cat > "$R2O_CONFIG" <<EOF
MODE=$1
IPV6_ENABLED=0
QUEUE_NUM=2000
QUEUE_NUM6=2001
MARK=45
PROBE_MARK=46
MEASURE_MARK=47
PANEL_LISTEN=${2:-}
TG_ENABLED=0
AUTOUPDATE=0
R2O_PPE_DEOFFLOAD=0
STATE_DIR=$STATE
EOF
}

cat > "$R2O_FIREWALL" <<'EOF'
#!/bin/sh
set -eu
state=${R2O_TEST_FW_STATE:?}
case "${1:-}" in
    backend) echo iptables ;;
    ipv6-enabled) echo 0 ;;
    status) grep -qx up "$state" 2>/dev/null ;;
    up)
        if grep -qx busy "$state" 2>/dev/null; then exit 1; fi
        printf 'up\n' > "$state" ;;
    down|rst-down) printf 'down\n' > "$state" ;;
    event|flowoffload-ensure|flowoffload-restore) printf '%s\n' "$1" >> "$R2O_TEST_FW_LOG" ;;
    *) exit 2 ;;
esac
EOF
chmod 0755 "$R2O_FIREWALL"

cat > "$R2O_MANAGER" <<'EOF'
#!/bin/sh
set -eu
case "${1:-}" in
    --help)
        printf 'usage: r2o-manager boot-supervise --root DIR\n'
        exit 0 ;;
    boot-supervise)
        shift
        printf 'boot-supervise %s\n' "$*" > "$R2O_TEST_SUPERVISOR_ARGS"
        while :; do sleep 1; done ;;
esac
[ "${1:-}" = exec ] || exit 2
shift
component=
root=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --root) root=$2; shift 2 ;;
        --component) component=$2; shift 2 ;;
        --) shift; break ;;
        *) exit 2 ;;
    esac
done
case "$component:${1:-}" in
    r2o-manager:link-active-applets) exit 0 ;;
    r2o-telegram:--remove-meta-dns) exit 0 ;;
esac
printf '%s|%s\n' "$component" "$*" >> "$R2O_TEST_LAUNCHES"
case "$component" in
    r2o-datapath)
        python3 - "$@" <<'PY'
import socket
import sys

for index, argument in enumerate(sys.argv[:-1]):
    if argument in ("--control", "--control4", "--control6"):
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(sys.argv[index + 1])
PY
        exec "$root/releases/test/builds/r2o-datapath-linux-test" 120 ;;
    r2o-controller|r2o-panel)
        exec "$root/releases/test/builds/$component-linux-test" 120 ;;
    *) exit 2 ;;
esac
EOF
chmod 0755 "$R2O_MANAGER"

cat > "$WORK/bin/start-stop-daemon" <<'EOF'
#!/bin/sh
set -eu
pidfile=
program=
while [ "$#" -gt 0 ]; do
    case "$1" in
        -p) pidfile=$2; shift 2 ;;
        -x) program=$2; shift 2 ;;
        --) shift; break ;;
        *) shift ;;
    esac
done
[ -n "$pidfile" ] && [ -n "$program" ] && [ "$#" -gt 0 ] || exit 2
"$program" "$@" &
printf '%s\n' "$!" > "$pidfile"
EOF
chmod 0755 "$WORK/bin/start-stop-daemon"
PATH=$WORK/bin:$PATH
export PATH

run_boot_recover() {
    sh "$R2O_INIT" boot-recover >"$WORK/boot.out" 2>"$WORK/boot.err"
}

expect_boot_failure() {
    expected_rc=$1
    expected_line=$2
    if run_boot_recover; then
        fail "boot-recover неожиданно завершился успехом: $(cat "$WORK/boot.out")"
    else
        rc=$?
    fi
    [ "$rc" -eq "$expected_rc" ] || fail "код boot-recover $rc, ожидался $expected_rc: $(cat "$WORK/boot.out") $(cat "$WORK/boot.err")"
    grep -Fxq "$expected_line" "$WORK/boot.out" ||
        fail "boot-recover не сообщил '$expected_line': $(cat "$WORK/boot.out") $(cat "$WORK/boot.err")"
}

write_config apply
printf 'busy\n' > "$R2O_TEST_FW_STATE"
: > "$R2O_TEST_LAUNCHES"

# 1. Занятый firewall: datapath поднимается, но controller не стартует.
expect_boot_failure 1 'state=retry stage=firewall reason=up'
[ -s "$RUN/r2o-datapath.pid" ] || fail "datapath не запущен при занятом firewall"
dp1=$(cat "$RUN/r2o-datapath.pid")
kill -0 "$dp1" 2>/dev/null || fail "процесс datapath не жив"
if grep -q '^r2o-controller|' "$R2O_TEST_LAUNCHES"; then
    fail "controller запущен до готовности firewall"
fi

# 2. Firewall освободился: datapath сохраняется, controller запускается.
printf 'down\n' > "$R2O_TEST_FW_STATE"
run_boot_recover || fail "boot-recover не завершился после готовности firewall: $(cat "$WORK/boot.out") $(cat "$WORK/boot.err")"
grep -Fxq 'state=ready stage=complete reason=ok' "$WORK/boot.out" || fail "неожиданный статус: $(cat "$WORK/boot.out")"
[ "$(cat "$RUN/r2o-datapath.pid")" = "$dp1" ] || fail "повторная попытка заменила здоровый datapath"
kill -0 "$dp1" 2>/dev/null || fail "datapath умер после повторной попытки"
[ -s "$RUN/r2o-controller.pid" ] || fail "controller не запущен после готовности firewall"
ct1=$(cat "$RUN/r2o-controller.pid")
kill -0 "$ct1" 2>/dev/null || fail "controller не жив"
[ "$(grep -c '^r2o-datapath|' "$R2O_TEST_LAUNCHES")" -eq 1 ] || fail "datapath запускался повторно"
[ "$(grep -c '^r2o-controller|' "$R2O_TEST_LAUNCHES")" -eq 1 ] || fail "controller запускался повторно"

# 3. Расхождение firewall при живых процессах: только firewall up.
printf 'down\n' > "$R2O_TEST_FW_STATE"
run_boot_recover || fail "boot-recover не восстановил firewall: $(cat "$WORK/boot.out") $(cat "$WORK/boot.err")"
[ "$(cat "$RUN/r2o-datapath.pid")" = "$dp1" ] || fail "восстановление firewall заменило datapath"
[ "$(cat "$RUN/r2o-controller.pid")" = "$ct1" ] || fail "восстановление firewall заменило controller"
grep -qx up "$R2O_TEST_FW_STATE" || fail "firewall не поднят"
[ "$(grep -c '^r2o-datapath|' "$R2O_TEST_LAUNCHES")" -eq 1 ] || fail "firewall перезапустил datapath"

# 4. Падение controller: datapath не заменяется.
kill -KILL "$ct1"
sleep 0.2
run_boot_recover || fail "boot-recover не восстановил controller: $(cat "$WORK/boot.out") $(cat "$WORK/boot.err")"
[ "$(cat "$RUN/r2o-datapath.pid")" = "$dp1" ] || fail "восстановление controller заменило datapath"
kill -0 "$dp1" 2>/dev/null || fail "datapath умер при восстановлении controller"
ct2=$(cat "$RUN/r2o-controller.pid")
[ "$ct2" != "$ct1" ] || fail "controller не перезапущен"
kill -0 "$ct2" 2>/dev/null || fail "новый controller не жив"
[ "$(grep -c '^r2o-datapath|' "$R2O_TEST_LAUNCHES")" -eq 1 ] || fail "падение controller перезапустило datapath"
[ "$(grep -c '^r2o-controller|' "$R2O_TEST_LAUNCHES")" -eq 2 ] || fail "controller не запущен заново"

# 5. Падение datapath: перезапускаются datapath и зависимый controller.
kill -KILL "$dp1"
sleep 0.2
run_boot_recover || fail "boot-recover не восстановил datapath: $(cat "$WORK/boot.out") $(cat "$WORK/boot.err")"
dp2=$(cat "$RUN/r2o-datapath.pid")
ct3=$(cat "$RUN/r2o-controller.pid")
[ "$dp2" != "$dp1" ] || fail "datapath не перезапущен"
[ "$ct3" != "$ct2" ] || fail "controller не перезапущен вместе с datapath"
kill -0 "$dp2" 2>/dev/null || fail "новый datapath не жив"
kill -0 "$ct3" 2>/dev/null || fail "новый controller не жив"
[ "$(grep -c '^r2o-datapath|' "$R2O_TEST_LAUNCHES")" -eq 2 ] || fail "datapath запускался не дважды"
[ "$(grep -c '^r2o-controller|' "$R2O_TEST_LAUNCHES")" -eq 3 ] || fail "controller запускался не трижды"
grep -qx up "$R2O_TEST_FW_STATE" || fail "исправный firewall снят при перезапуске datapath"

# 6. Ручная остановка, MODE=off и ошибка конфигурации.
: > "$R2O_RUNTIME_DIR/supervisor-disabled"
expect_boot_failure 3 'state=idle stage=supervisor reason=manual_stop'
rm -f "$R2O_RUNTIME_DIR/supervisor-disabled"
write_config off
expect_boot_failure 3 'state=idle stage=config reason=mode_off'
write_config bogus
expect_boot_failure 78 'state=failed stage=config reason=invalid'

# 7. start запускает панель и супервизор независимо от отказа движка.
write_config apply 127.0.0.1:0
printf 'busy\n' > "$R2O_TEST_FW_STATE"
: > "$R2O_TEST_LAUNCHES"
rm -f "$R2O_RUNTIME_DIR/boot.wake" "$WORK/supervisor.args"
if sh "$R2O_INIT" start >"$WORK/start.out" 2>&1; then
    fail "start завершился успехом при занятом firewall"
fi
[ -s "$RUN/r2o-panel.pid" ] || fail "панель не запущена независимо от движка"
panel=$(cat "$RUN/r2o-panel.pid")
kill -0 "$panel" 2>/dev/null || fail "процесс панели не жив"
[ -s "$R2O_RUNTIME_DIR/boot.wake" ] || fail "start не разбудил супервизор"
[ -s "$RUN/boot-supervisor.pid" ] || fail "standalone супервизор не запущен"
supervisor=$(cat "$RUN/boot-supervisor.pid")
kill -0 "$supervisor" 2>/dev/null || fail "процесс супервизора не жив"
for expected in "boot-supervise" "--root $R2O_DIR" "--runtime $R2O_RUNTIME_DIR" "--service $R2O_INIT" "--config $R2O_CONFIG" "--platform keenetic"; do
    case "$(cat "$WORK/supervisor.args")" in
        *"$expected"*) ;;
        *) fail "супервизор не получил '$expected': $(cat "$WORK/supervisor.args")" ;;
    esac
done

# 8. engine-stop оставляет супервизор запущенным в idle, а stop — завершает его.
sh "$R2O_INIT" engine-stop >"$WORK/engine-stop.out" 2>&1 ||
    fail "engine-stop завершился ошибкой: $(cat "$WORK/engine-stop.out")"
[ -f "$R2O_RUNTIME_DIR/supervisor-disabled" ] || fail "engine-stop не выставил supervisor-disabled"
kill -0 "$supervisor" 2>/dev/null || fail "engine-stop завершил супервизор"
if kill -0 "$dp2" 2>/dev/null; then fail "engine-stop оставил datapath"; fi
sh "$R2O_INIT" stop >"$WORK/stop.out" 2>&1 ||
    fail "stop завершился ошибкой: $(cat "$WORK/stop.out")"
if kill -0 "$supervisor" 2>/dev/null; then fail "stop не завершил standalone супервизор"; fi
[ ! -e "$RUN/boot-supervisor.pid" ] || fail "stop оставил pid-файл супервизора"
if kill -0 "$panel" 2>/dev/null; then fail "stop не остановил панель"; fi
[ -f "$R2O_RUNTIME_DIR/supervisor-disabled" ] || fail "stop не подавил автозапуск"

echo 'boot-recovery: firewall/nfqueue/controller stages, preserved healthy processes, independent panel, manual stop and supervisor lifecycle: PASS'
