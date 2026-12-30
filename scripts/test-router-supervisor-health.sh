#!/bin/sh
# Проверяет восстановление супервизора после обновления, отзывчивость
# основных циклов по heartbeat, контроль NFQUEUE, лимит перезапусков и
# сохранение причины последнего сбоя.
set -eu

SOURCE=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/r2o-supervisor-health.XXXXXX")
fail() { echo "supervisor-health: $*" >&2; exit 1; }

export R2O_DIR="$WORK/root"
export R2O_RUNTIME_DIR="$WORK/runtime"
export R2O_PLATFORM=keenetic
export R2O_CONFIG="$R2O_DIR/config"
export R2O_INIT="$WORK/S99r2o"
export R2O_MANAGER="$WORK/r2o-manager"
export R2O_FIREWALL="$WORK/r2o-firewall.sh"
export R2O_PPE_ADAPTER="$WORK/missing-ppe"
export R2O_LOG_MAINTENANCE="$WORK/missing-log"
export R2O_FIREWALL_WATCHDOG="$WORK/missing-fw-watchdog"
export R2O_TG_FIREWALL="$WORK/missing-tg"
export R2O_NFQUEUE_STATUS="$WORK/nfqueue"
export R2O_PROC="$WORK/proc"
export R2O_TEST_LAUNCHES="$WORK/launches"
export R2O_TEST_SUPERVISOR_ARGS="$WORK/supervisor.args"
export R2O_TEST_FW_STATE="$WORK/fw-state"
export R2O_TEST_DP_PACKETS="$WORK/dp_packets"
export R2O_TEST_OOM_FLAG="$WORK/dmesg.oom"
export R2O_TEST_SOCKET_FIXTURE="$SOURCE/scripts/fixtures/mock-datapath-sockets.py"

RUN=$R2O_DIR/run
STATE=$R2O_DIR/state
RUNTIME=$R2O_RUNTIME_DIR
PROC=$R2O_PROC
BUILDS=$R2O_DIR/releases/test/builds

cleanup() {
    result=$?
    trap - EXIT HUP INT TERM
    if [ -d "$RUN" ]; then
        for pidfile in "$RUN"/*.pid; do
            [ -s "$pidfile" ] || continue
            pid=$(cat "$pidfile" 2>/dev/null || true)
            [ -z "$pid" ] || kill -KILL "$pid" 2>/dev/null || true
        done
    fi
    if [ -d "$WORK" ] && [ "$result" -ne 0 ]; then
        for log in "$WORK"/*.log "$WORK"/*.err; do
            [ ! -f "$log" ] || { echo "--- $log" >&2; cat "$log" >&2; }
        done
    fi
    rm -rf "$WORK"
    exit "$result"
}
trap cleanup EXIT HUP INT TERM

mkdir -p "$WORK/bin" "$WORK/system" "$R2O_DIR/log" "$BUILDS"
printf '{"schema":1,"boxes":[]}\n' > "$WORK/catalog.json"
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

cat > "$R2O_FIREWALL" <<'EOF'
#!/bin/sh
set -eu
state=${R2O_TEST_FW_STATE:?}
case "${1:-}" in
    backend) echo iptables ;;
    ipv6-enabled) echo "${R2O_TEST_IPV6:-0}" ;;
    status) grep -qx up "$state" 2>/dev/null ;;
    up) printf 'up\n' > "$state" ;;
    down|rst-down) printf 'down\n' > "$state" ;;
    event|flowoffload-ensure|flowoffload-restore) : ;;
    *) exit 2 ;;
esac
EOF
chmod 0755 "$R2O_FIREWALL"

cat > "$WORK/bin/dmesg" <<'EOF'
#!/bin/sh
if [ -e "${R2O_TEST_OOM_FLAG:-/nonexistent}" ]; then
    cat "$R2O_TEST_OOM_FLAG"
fi
EOF
chmod 0755 "$WORK/bin/dmesg"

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

write_config() {
    cat > "$R2O_CONFIG" <<EOF
MODE=apply
IPV6_ENABLED=0
QUEUE_NUM=2000
QUEUE_NUM6=2001
MARK=45
PROBE_MARK=46
MEASURE_MARK=47
PANEL_LISTEN=
TG_ENABLED=0
AUTOUPDATE=0
R2O_PPE_DEOFFLOAD=0
STATE_DIR=$STATE
EOF
}

fresh_work() {
    if [ -d "$RUN" ]; then
        for pidfile in "$RUN"/*.pid; do
            [ -s "$pidfile" ] || continue
            pid=$(cat "$pidfile" 2>/dev/null || true)
            [ -z "$pid" ] || kill -KILL "$pid" 2>/dev/null || true
        done
    fi
    rm -rf "$RUN" "$STATE" "$RUNTIME" "$PROC" "$R2O_TEST_LAUNCHES" \
        "$R2O_TEST_SUPERVISOR_ARGS" "$R2O_TEST_FW_STATE" "$R2O_TEST_DP_PACKETS" \
        "$R2O_TEST_OOM_FLAG" "$RUNTIME/boot-status.json"
    mkdir -p "$RUN" "$STATE" "$RUNTIME" "$PROC/sys/kernel/random" "$PROC/net/netfilter"
    write_config
    printf '%s\n' '{"schema":1,"boxes":[]}' > "$STATE/catalog.json"
    printf 'test-boot\n' > "$PROC/sys/kernel/random/boot_id"
    printf '100.00 100.00\n' > "$PROC/uptime"
    printf '2000 42 0 2 65535 0 0 1\n' > "$R2O_NFQUEUE_STATUS"
    printf '0\n' > "$R2O_TEST_DP_PACKETS"
    printf '{}\n' > "$RUNTIME/live4.json"
    printf '{}\n' > "$RUNTIME/live6.json"
    printf 'down\n' > "$R2O_TEST_FW_STATE"
}

cat > "$R2O_MANAGER" <<'EOF'
#!/bin/sh
set -eu
case "${1:-}" in
    --help)
        printf 'usage: r2o-manager boot-supervise --root DIR\n'
        exit 0
        ;;
    boot-supervise)
        shift
        printf 'boot-supervise %s\n' "$*" > "$R2O_TEST_SUPERVISOR_ARGS"
        mkdir -p "$R2O_PROC/$$"
        printf '%s (r2o-manager) S 1\n' "$$" > "$R2O_PROC/$$/stat"
        printf '/bin/sh\000%s\000boot-supervise\000--root\000%s\000' \
            "$0" "$R2O_DIR" > "$R2O_PROC/$$/cmdline"
        while :; do sleep 1; done
        ;;
    update-recover|update-finish) exit 0 ;;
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
printf '%s\n' "$component" >> "$R2O_TEST_LAUNCHES"
health=
prev=
for argument in "$@"; do
    case "$prev" in
        --health-file) health=$argument ;;
    esac
    prev=$argument
done
if [ "$component" = r2o-datapath ]; then
    python3 "$R2O_TEST_SOCKET_FIXTURE" "$@"
fi
if [ -n "$health" ]; then
    now_ms=$(awk 'NR == 1 { printf "%.0f", $1 * 1000 }' "$R2O_PROC/uptime")
    packets=$(cat "$R2O_TEST_DP_PACKETS" 2>/dev/null || echo 0)
    mkdir -p "$R2O_PROC/$$"
    printf '%s (r2o-test) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 20 0 1 0' "$$" > "$R2O_PROC/$$/stat"
    printf ' 0 777 0\n' >> "$R2O_PROC/$$/stat"
    printf '%s\000%s\000--health-file\000%s\000' \
        "$root/releases/test/builds/$component-linux-test" \
        "$component" "$health" > "$R2O_PROC/$$/cmdline"
    ln -s "$root/releases/test/builds/$component-linux-test" "$R2O_PROC/$$/exe"
    if [ "$component" = r2o-datapath ]; then
        printf 'R2OH1 %s 777 %s test-boot rel 48 - 1 1 1 %s %s 0\n' \
            "$$" "$now_ms" "$packets" "$packets" > "$health"
    else
        printf 'R2OH1 %s 777 %s test-boot rel 48 - 1 1 1\n' \
            "$$" "$now_ms" > "$health"
    fi
fi
child=
trap 'printf "%s (r2o-test) Z 1\n" "$$" > "$R2O_PROC/$$/stat"; [ -z "${child:-}" ] || kill "$child" 2>/dev/null; exit 0' TERM INT
while :; do
    sleep 60 &
    child=$!
    wait "$child"
done
EOF
chmod 0755 "$R2O_MANAGER"

uptime_ms() {
    awk 'NR == 1 { printf "%.0f", $1 * 1000 }' "$PROC/uptime"
}

write_component_health() {
    wch_component=$1
    wch_pidfile=$2
    wch_file=$3
    wch_now=$4
    wch_packets=${5:-0}
    wch_ready=${6:-1}
    wch_pid=$(cat "$wch_pidfile" 2>/dev/null || true)
    case "$wch_pid" in ''|*[!0-9]*) fail "нет pid для heartbeat $wch_component" ;; esac
    if [ "$wch_component" = r2o-datapath ]; then
        printf 'R2OH1 %s 777 %s test-boot rel 48 - 1 %s 1 %s %s 0\n' \
            "$wch_pid" "$wch_now" "$wch_ready" "$wch_packets" "$wch_packets" > "$wch_file"
    else
        printf 'R2OH1 %s 777 %s test-boot rel 48 - 1 %s 1\n' \
            "$wch_pid" "$wch_now" "$wch_ready" > "$wch_file"
    fi
}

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
    [ "$rc" -eq "$expected_rc" ] ||
        fail "код boot-recover $rc, ожидался $expected_rc: $(cat "$WORK/boot.out") $(cat "$WORK/boot.err")"
    grep -Fxq "$expected_line" "$WORK/boot.out" ||
        fail "boot-recover не сообщил '$expected_line': $(cat "$WORK/boot.out") $(cat "$WORK/boot.err")"
}

failure_reason() {
    sed -n 's/.*"reason":"\([^"]*\)".*/\1/p' "$STATE/last-failure.json" 2>/dev/null || true
}

launch_count() {
    grep -c "^$1\$" "$R2O_TEST_LAUNCHES" 2>/dev/null || true
}

live_pid() {
    [ -s "$1" ] || return 1
    lpid=$(cat "$1")
    kill -0 "$lpid" 2>/dev/null || return 1
    printf '%s\n' "$lpid"
}

kill_component() {
    kc_pid=$(cat "$1" 2>/dev/null || true)
    [ -n "$kc_pid" ] || return 0
    kill -KILL "$kc_pid" 2>/dev/null || true
    mkdir -p "$PROC/$kc_pid"
    printf '%s (dead) Z 1\n' "$kc_pid" > "$PROC/$kc_pid/stat"
}

# 1. update-finish не запускает супервизор при незавершённом обновлении и
# гарантированно поднимает его после удаления update-pending.json.
fresh_work
: > "$STATE/update-pending.json"
if sh "$R2O_INIT" update-finish >"$WORK/uf-pending.out" 2>&1; then
    fail "update-finish запустил супервизор при update-pending.json"
fi
[ ! -s "$RUN/boot-supervisor.pid" ] || fail "update-finish оставил pid супервизора при pending"
rm -f "$STATE/update-pending.json"
sh "$R2O_INIT" update-finish >"$WORK/uf-ok.out" 2>&1 ||
    fail "update-finish не запустил супервизор: $(cat "$WORK/uf-ok.out")"
[ -s "$RUN/boot-supervisor.pid" ] || fail "update-finish не записал pid супервизора"
supervisor=$(live_pid "$RUN/boot-supervisor.pid") ||
    fail "процесс супервизора после update-finish не жив"
grep -Fq 'boot-supervise' "$R2O_TEST_SUPERVISOR_ARGS" ||
    fail "update-finish не передал boot-supervise: $(cat "$R2O_TEST_SUPERVISOR_ARGS")"
cat > "$RUNTIME/boot-status.json" <<EOF
{"format":1,"state":"ready","stage":"complete","reason":"ok","attempt":0,"backoff_seconds":null,"attempts_total":1,"optional":[],"boot_id":"test-boot","pid":$supervisor,"release":"r2o-test","updated_utc":1}
EOF
sh "$R2O_INIT" status >"$WORK/status-live.out" 2>&1 ||
    fail "status при живом супервизоре завершился ошибкой"
grep -Fq 'автозапуск: ready' "$WORK/status-live.out" ||
    fail "status не показал живой супервизор: $(cat "$WORK/status-live.out")"
grep -Fq 'супервизор работает' "$WORK/status-live.out" ||
    fail "status не подтвердил живой супервизор: $(cat "$WORK/status-live.out")"

# Устаревший boot-status.json с мёртвым PID не должен выглядеть здоровым.
kill -KILL "$supervisor" 2>/dev/null || true
attempt=0
while kill -0 "$supervisor" 2>/dev/null && [ "$attempt" -lt 30 ]; do
    sleep 0.1
    attempt=$((attempt + 1))
done
cat > "$RUNTIME/boot-status.json" <<'EOF'
{"format":1,"state":"ready","stage":"complete","reason":"ok","attempt":0,"backoff_seconds":null,"attempts_total":1,"optional":[],"boot_id":"test-boot","pid":999999,"release":"r2o-test","updated_utc":1}
EOF
sh "$R2O_INIT" status >"$WORK/status-stale.out" 2>&1 ||
    fail "status завершился ошибкой: $(cat "$WORK/status-stale.out")"
grep -Fq 'автозапуск: устарел' "$WORK/status-stale.out" ||
    fail "status не отметил устаревший супервизор: $(cat "$WORK/status-stale.out")"
grep -Fq 'супервизор не работает' "$WORK/status-stale.out" ||
    fail "status не сообщил о неработающем супервизоре: $(cat "$WORK/status-stale.out")"
if grep -Fq 'автозапуск: ready' "$WORK/status-stale.out"; then
    fail "устаревший супервизор показан как ready: $(cat "$WORK/status-stale.out")"
fi

# 2. Зависший основной цикл controller определяется по устаревшему heartbeat,
# перезапускается только controller, причина ipc_hang сохраняется.
fresh_work
run_boot_recover || fail "начальный boot-recover не поднял движок: $(cat "$WORK/boot.out") $(cat "$WORK/boot.err")"
[ ! -e "$RUN/engine.lock" ] || fail "engine.lock остался после boot-recover: $(ls -la "$RUN/engine.lock" 2>&1) pid=$(cat "$RUN/engine.lock/pid" 2>/dev/null)"
dp_before=$(live_pid "$RUN/r2o-datapath.pid") || fail "datapath не запущен"
ct_before=$(live_pid "$RUN/r2o-controller.pid") || fail "controller не запущен"
[ "$(launch_count r2o-datapath)" -eq 1 ] || fail "ожидался один запуск datapath"
[ "$(launch_count r2o-controller)" -eq 1 ] || fail "ожидался один запуск controller"

sh "$R2O_INIT" update-health >"$WORK/health.ok.out" 2>&1 ||
    fail "update-health не подтвердил свежий heartbeat: $(cat "$WORK/health.ok.out")"

write_component_health r2o-controller "$RUN/r2o-controller.pid" \
    "$RUNTIME/r2o-controller.health" 10000 0 1
if sh "$R2O_INIT" update-health >"$WORK/health.bad.out" 2>&1; then
    fail "update-health принял устаревший heartbeat controller"
fi
grep -Fq 'controller не отвечает' "$WORK/health.bad.out" ||
    fail "update-health не сообщил о зависшем controller: $(cat "$WORK/health.bad.out")"
sh "$R2O_INIT" status >"$WORK/status-hung.out" 2>&1 ||
    fail "status при зависшем controller завершился ошибкой"
grep -Fq 'r2o-controller: не отвечает' "$WORK/status-hung.out" ||
    fail "status не обнаружил зависший controller: $(cat "$WORK/status-hung.out")"
if grep -Fq 'r2o-controller: работает' "$WORK/status-hung.out"; then
    fail "status показал зависший controller работающим: $(cat "$WORK/status-hung.out")"
fi

run_boot_recover || fail "boot-recover не восстановил controller: $(cat "$WORK/boot.out") $(cat "$WORK/boot.err")"
grep -Fxq 'state=ready stage=complete reason=ok' "$WORK/boot.out" ||
    fail "неожиданный статус после восстановления controller: $(cat "$WORK/boot.out")"
dp_after=$(live_pid "$RUN/r2o-datapath.pid") || fail "datapath не жив после восстановления controller"
ct_after=$(live_pid "$RUN/r2o-controller.pid") || fail "controller не жив после восстановления"
[ "$dp_after" = "$dp_before" ] || fail "восстановление controller заменило здоровый datapath"
[ "$ct_after" != "$ct_before" ] || fail "зависший controller не перезапущен"
[ "$(launch_count r2o-datapath)" -eq 1 ] || fail "datapath запускался повторно"
[ "$(launch_count r2o-controller)" -eq 2 ] || fail "controller запускался не дважды"
[ "$(failure_reason)" = ipc_hang ] ||
    fail "причина зависания IPC не сохранена: $(cat "$STATE/last-failure.json")"
sh "$R2O_INIT" status >"$WORK/status-failure.out" 2>&1 || true
grep -Fq 'последний сбой: r2o-controller, причина ipc_hang' "$WORK/status-failure.out" ||
    fail "status не показал последний сбой IPC: $(cat "$WORK/status-failure.out")"

# Старый manager не вызывает update-finish. После снятия блокировки
# планировщик нового выпуска вызывает update-save-recovery ровно один раз.
fresh_work
printf '{}\n' > "$STATE/update-pending.json"
sh "$R2O_INIT" update-start >"$WORK/legacy.out" 2>&1 || fail "update-start: $(cat "$WORK/legacy.out")"
[ ! -s "$RUN/boot-supervisor.pid" ] || fail "супервизор запущен до commit"
printf "%s\n" "{}" > "$RUNTIME/live4.json"
for n in 1 2 3; do
    sh "$R2O_INIT" update-health >/dev/null || fail "legacy update-health, проверка $n"
done
rm -f "$STATE/update-pending.json"
sh "$R2O_INIT" update-save-recovery || fail "продолжение после commit"
sup=$(live_pid "$RUN/boot-supervisor.pid") || fail "старый manager оставил выпуск без супервизора"
sh "$R2O_INIT" update-finish || fail "повторное завершение"
[ "$sup" = "$(live_pid "$RUN/boot-supervisor.pid")" ] || fail "дублирование супервизора"

# 3. Потери без застоя и первый пакет после простоя безопасны.
fresh_work
run_boot_recover || fail "запуск для NFQUEUE"
dp_before=$(live_pid "$RUN/r2o-datapath.pid")
ct_before=$(live_pid "$RUN/r2o-controller.pid")
sample_health() {
    printf '%s.00 0.00\n' "$1" > "$PROC/uptime"
    write_component_health r2o-datapath "$RUN/r2o-datapath.pid" "$RUNTIME/r2o-datapath.health" "$1""000" "$2"
    write_component_health r2o-controller "$RUN/r2o-controller.pid" "$RUNTIME/r2o-controller.health" "$1""000"
}
sample_health 102 25000
printf '2000 42 0 2 65535 1 0 25001\n' > "$R2O_NFQUEUE_STATUS"
run_boot_recover || fail "потеря пакета"
[ "$dp_before" = "$(live_pid "$RUN/r2o-datapath.pid")" ] || fail "рестарт из-за потери"
sample_health 162 25000
printf '2000 42 1 2 65535 1 0 25002\n' > "$R2O_NFQUEUE_STATUS"
run_boot_recover || fail "первый пакет после простоя"
[ "$dp_before" = "$(live_pid "$RUN/r2o-datapath.pid")" ] &&
    [ "$ct_before" = "$(live_pid "$RUN/r2o-controller.pid")" ] || fail "простой зачтён за зависание"
sample_health 168 25001
printf '2000 42 1 2 65535 1 1 25003\n' > "$R2O_NFQUEUE_STATUS"
run_boot_recover || fail "продолжающийся обмен"
[ "$dp_before" = "$(live_pid "$RUN/r2o-datapath.pid")" ] || fail "рестарт при прогрессе"
sample_health 174 25001
run_boot_recover || fail "восстановление после застоя"
[ "$dp_before" != "$(live_pid "$RUN/r2o-datapath.pid")" ] || fail "очередь не восстановлена"
[ "$(failure_reason)" = nfqueue_stalled ] || fail "нет причины nfqueue_stalled"

# Рост потерь на уже неподвижной непустой очереди подтверждает переполнение.
dp_before=$(live_pid "$RUN/r2o-datapath.pid")
sample_health 180 0
printf '2000 42 1 2 65535 2 1 25003\n' > "$R2O_NFQUEUE_STATUS"
run_boot_recover || fail "восстановление при переполнении"
[ "$dp_before" != "$(live_pid "$RUN/r2o-datapath.pid")" ] || fail "пропущено переполнение"
[ "$(failure_reason)" = queue_overflow ] || fail "нет причины queue_overflow"

# Живая IPv4 не скрывает зависание IPv6. Новый порт очереди сбрасывает историю.
fresh_work
export R2O_TEST_IPV6=1
sed -i 's/^IPV6_ENABLED=0/IPV6_ENABLED=1/' "$R2O_CONFIG"
printf '2001 43 0 2 65535 0 0 0\n' >> "$R2O_NFQUEUE_STATUS"
run_boot_recover || fail "запуск IPv6"
dp_before=$(live_pid "$RUN/r2o-datapath.pid")
for step in 102 108 114; do
    port=43
    [ "$step" = 102 ] || port=44
    sample_health "$step" "$step"
    write_component_health r2o-datapath "$RUN/r2o-datapath.pid" "$RUNTIME/r2o-datapath.health.4" "$step""000" "$step"
    write_component_health r2o-datapath "$RUN/r2o-datapath.pid" "$RUNTIME/r2o-datapath.health.6" "$step""000" 0
    printf '2000 42 0 2 65535 0 0 %s\n2001 %s 250 2 65535 0 0 251\n' "$step" "$port" > "$R2O_NFQUEUE_STATUS"
    run_boot_recover || fail "IPv6, шаг $step"
    if [ "$step" = 114 ]; then
        [ "$dp_before" != "$(live_pid "$RUN/r2o-datapath.pid")" ] || fail "пропущен застой IPv6"
        grep -q 'IPv6' "$STATE/last-failure.json" || fail "не указано семейство"
    else
        [ "$dp_before" = "$(live_pid "$RUN/r2o-datapath.pid")" ] || fail "рестарт нового поколения"
    fi
done
unset R2O_TEST_IPV6

# 4. Лимит перезапусков останавливает серию падений, а причина panic
# сохраняется, пока восстановление ограничено.
fresh_work
export R2O_RESTART_MAX=2 R2O_RESTART_WINDOW_SEC=900
run_boot_recover || fail "начальный boot-recover для лимита не прошёл: $(cat "$WORK/boot.out")"
for step in 1 2; do
    kill_component "$RUN/r2o-controller.pid"
    sleep 0.1
    run_boot_recover || fail "перезапуск controller $step не прошёл: $(cat "$WORK/boot.out") $(cat "$WORK/boot.err")"
done
[ "$(launch_count r2o-controller)" -eq 3 ] ||
    fail "ожидались 3 запуска controller до лимита, получено $(launch_count r2o-controller): $(cat "$R2O_TEST_LAUNCHES" 2>/dev/null)"
kill_component "$RUN/r2o-controller.pid"
sleep 0.1
printf 'utc=1\nreason=panic\ndetail=test panic\n' > "$RUNTIME/r2o-controller.failure"
expect_boot_failure 1 'state=retry stage=controller reason=restart_limited'
[ "$(launch_count r2o-controller)" -eq 3 ] || fail "controller перезапущен сверх лимита"
[ "$(failure_reason)" = panic ] ||
    fail "причина panic не сохранена: $(cat "$STATE/last-failure.json")"
expect_boot_failure 1 'state=retry stage=controller reason=restart_limited'
[ "$(failure_reason)" = panic ] ||
    fail "причина panic затёрта при ограничении перезапусков: $(cat "$STATE/last-failure.json")"
unset R2O_RESTART_MAX R2O_RESTART_WINDOW_SEC

# 5. OOM определяется по журналу ядра и сохраняется как причина сбоя.
fresh_work
run_boot_recover || fail "начальный boot-recover для OOM не прошёл: $(cat "$WORK/boot.out")"
ct=$(live_pid "$RUN/r2o-controller.pid")
printf '[ 99.000] Out of memory: Killed process %s (r2o-controller)\n[ 100.222] Out of memory: Killed process 4242 (r2o-telegram)\n' "$ct" > "$R2O_TEST_OOM_FLAG"
kill_component "$RUN/r2o-controller.pid"
sleep 0.1
run_boot_recover || fail "перезапуск после выхода"
[ "$(failure_reason)" = process_exit ] || fail "чужой или старый OOM присвоен controller"
ct=$(live_pid "$RUN/r2o-controller.pid")
printf '[ 100.500] Out of memory: Killed process %s (r2o-controller)\n' "$ct" > "$R2O_TEST_OOM_FLAG"
kill_component "$RUN/r2o-controller.pid"
sleep 0.1
run_boot_recover || fail "boot-recover не восстановил controller после OOM: $(cat "$WORK/boot.out") $(cat "$WORK/boot.err")"
[ "$(failure_reason)" = oom ] ||
    fail "OOM не сохранён как причина: $(cat "$STATE/last-failure.json")"
rm -f "$R2O_TEST_OOM_FLAG"

echo 'supervisor-health: update-finish, heartbeat/IPC hang, NFQUEUE overflow/stall, restart limit, panic and OOM: PASS'
