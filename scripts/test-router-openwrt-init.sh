#!/bin/bash
set -euo pipefail

ROOT=$(cd -P "$(dirname "$0")/.." && pwd)
TEMP_ROOT=$(dirname "$ROOT")/r2o-tooling/tests
mkdir -p "$TEMP_ROOT"
TEMP=$(mktemp -d "$TEMP_ROOT/r2o-openwrt-init.XXXXXX")
case "$TEMP" in "$TEMP_ROOT"/r2o-openwrt-init.*) ;; *) exit 2 ;; esac
trap 'rm -rf -- "$TEMP"' EXIT HUP INT TERM

TEST_INIT=$TEMP/openwrt-init
SERVICE=$TEMP/S99r2o
MANAGER=$TEMP/r2o-manager
CONFIG=$TEMP/config
CALLS=$TEMP/calls
export CALLS
sed \
    -e "s#/opt/etc/init.d/S99r2o#$SERVICE#g" \
    -e "s#/opt/r2o/r2o-manager#$MANAGER#g" \
    -e "s#/opt/r2o/config#$CONFIG#g" \
    "$ROOT/router/openwrt-init" > "$TEST_INIT"

EXTRA_COMMANDS=
extra_command() {
    EXTRA_COMMANDS="${EXTRA_COMMANDS:+$EXTRA_COMMANDS }$1"
}
procd_open_instance() { printf 'open:%s\n' "$1" >> "$CALLS"; }
procd_set_param() { printf 'param:%s\n' "$*" >> "$CALLS"; }
procd_close_instance() { printf 'close\n' >> "$CALLS"; }
procd_kill() { printf 'kill:%s/%s\n' "$1" "${2:-}" >> "$CALLS"; }
procd_add_reload_trigger() { printf 'reload:%s\n' "$*" >> "$CALLS"; }
procd_add_raw_trigger() { printf 'raw:%s\n' "$*" >> "$CALLS"; }
fail() { printf 'openwrt-init: %s\n' "$*" >&2; exit 1; }

# shellcheck source=../router/openwrt-init
. "$TEST_INIT"
RUNTIME=$TEMP
SUPERVISOR_DISABLED=$TEMP/supervisor-disabled
# shellcheck source=../router/r2o-openwrt-usb-rps.sh
. "$ROOT/router/r2o-openwrt-usb-rps.sh"
USB_RPS_SYS=$TEMP/sys
USB_RPS_PLATFORM=$(R2O_PLATFORM=openwrt usb_rps_platform "$TEMP/absent")
[ "$USB_RPS_PLATFORM" = openwrt ] || fail "не распознана платформа OpenWrt"
USB_RPS_STATE=$RUNTIME/rps-state
USB_RPS_OPT_OUT=$TEMP/usb-rps.disabled
case " $EXTRA_COMMANDS " in
    *" boot_wait "*) ;;
    *) fail "rc.common does not register boot_wait as an allowed action" ;;
esac

R2O_RECOVERY_INTERVAL=0 start_service
grep -q '^param:env R2O_RECOVERY_INTERVAL=60$' "$CALLS" || fail "invalid recovery interval was not reset to 60 seconds"
: > "$CALLS"
R2O_RECOVERY_INTERVAL=5 start_service
grep -q '^param:command /bin/sh /etc/rc.common /etc/init.d/r2o boot_wait$' "$CALLS" ||
    fail "procd boot worker does not dispatch boot_wait"
grep -q '^param:respawn 3600 5 0$' "$CALLS" || fail "procd does not respawn a crashed recovery worker"
grep -q '^param:env R2O_RECOVERY_INTERVAL=5$' "$CALLS" || fail "procd worker does not inherit its recovery interval"

: > "$CALLS"

# Новый выпуск: после готовности /opt boot_wait заменяется единым Rust-супервизором.
(
    sleep_count=0
    sleep() {
        [ ! -e "/proc/$$/fd/1000" ] || fail "boot worker inherited the procd lock"
        [ -z "${LD_PRELOAD+x}" ] || fail "boot worker inherited LD_PRELOAD"
        sleep_count=$((sleep_count + 1))
        [ "$sleep_count" -eq 1 ] || return 1
        printf '#!/bin/sh\nprintf "service-%%s\\n" "$1" >> "$CALLS"\n' > "$SERVICE"
        chmod 0755 "$SERVICE"
        cat > "$MANAGER" <<'EOF'
#!/bin/sh
if [ "${1:-}" = --help ]; then
    printf 'usage: r2o-manager boot-supervise --root DIR\n'
    exit 0
fi
printf 'manager:%s\n' "$*" >> "$CALLS"
exit 0
EOF
        chmod 0755 "$MANAGER"
        : > "$CONFIG"
        return 0
    }
    exec 1000>"$TEMP/procd.lock"
    export LD_PRELOAD=must-be-cleared
    R2O_RECOVERY_INTERVAL=5 boot_wait || fail "boot_wait did not exec the Rust supervisor"
)
grep -q '^manager:boot-supervise --root /opt/r2o .*--platform openwrt --interval 5$' "$CALLS" ||
    fail "boot_wait не передал управление r2o-manager boot-supervise"
if grep -q '^service-start$' "$CALLS"; then
    fail "новый boot_wait запустил устаревший shell-цикл"
fi
: > "$CALLS"

# Откат на старый выпуск без boot-supervise: сохраняется прежняя петля supervise.
: > "$CALLS"
rm -f "$SERVICE" "$MANAGER" "$CONFIG"
(
    sleep_count=0
    sleep() {
        sleep_count=$((sleep_count + 1))
        if [ "$sleep_count" -eq 1 ]; then
            printf '#!/bin/sh\nprintf "service-%%s\\n" "$1" >> "$CALLS"\n' > "$SERVICE"
            chmod 0755 "$SERVICE"
            printf '#!/bin/sh\nexit 0\n' > "$MANAGER"
            chmod 0755 "$MANAGER"
            : > "$CONFIG"
            return 0
        fi
        [ "$sleep_count" -eq 2 ]
    }
    export LD_PRELOAD=must-be-cleared
    exec 1000>"$TEMP/procd.lock"
    if R2O_RECOVERY_INTERVAL=5 boot_wait; then
        fail "recovery loop exited unexpectedly"
    else
        boot_rc=$?
        [ "$boot_rc" -eq 1 ] || fail "sleep shim did not stop the recovery loop as expected"
    fi
)
unset LD_PRELOAD
grep -qx 'service-start' "$CALLS" || fail "fallback boot_wait did not start R2O after files appeared"
grep -qx 'service-supervise' "$CALLS" || fail "fallback boot_wait did not enter the supervise loop"
: > "$CALLS"
stop_service
grep -qx 'kill:r2o/boot' "$CALLS" || fail "stop_service did not cancel the boot worker first"
grep -qx 'service-stop' "$CALLS" || fail "stop_service did not stop R2O"

rps_device() {
    local name=$1 driver=$2 idx=$3 bus=$4 iflink=${5:-$3}
    local net=$USB_RPS_SYS/class/net/$name physical=$USB_RPS_SYS/devices/$name
    mkdir -p "$net/queues/rx-0" "$physical" "$USB_RPS_SYS/bus/$bus/drivers/$driver"
    ln -s "$physical" "$net/device"
    ln -s "$USB_RPS_SYS/bus/$bus" "$physical/subsystem"
    ln -s "$USB_RPS_SYS/bus/$bus/drivers/$driver" "$physical/driver"
    printf '%s\n' "$idx" > "$net/ifindex"
    printf '%s\n' "$iflink" > "$net/iflink"
    printf '00000000\n' > "$net/queues/rx-0/rps_cpus"
}

rps_check() {
    local file=$USB_RPS_SYS/class/net/$1/queues/${3:-rx-0}/rps_cpus
    [ "$(usb_rps_read_mask "$file")" = "$2" ] || fail "неверная маска $file: $(cat "$file"), ожидалось $2"
}

mkdir -p "$USB_RPS_SYS/devices/system/cpu"
printf '0,2-3\n' > "$USB_RPS_SYS/devices/system/cpu/online"
mkdir -p "$USB_RPS_SYS/class/net/lo"
printf '1\n' > "$USB_RPS_SYS/class/net/lo/ifindex"
rps_device cell_mbim cdc_mbim 10 usb
rps_device cell_qmi qmi_wwan 11 usb
rps_device ethernet cdc_ether 12 usb
rps_device fictitious cdc_mbim 13 platform
rps_device vlan cdc_mbim 14 usb 10
mkdir -p "$USB_RPS_SYS/class/net/cell_qmi/queues/rx-1"
printf '00000002\n' > "$USB_RPS_SYS/class/net/cell_qmi/queues/rx-1/rps_cpus"

: > "$CALLS"
service_triggers
grep -qx 'reload:firewall' "$CALLS" || fail "потерян существующий триггер firewall"
grep -qx 'raw:interface.\* 2500 /etc/init.d/r2o usb_rps_refresh' "$CALLS" || fail "пропущен триггер переподключения"
usb_rps_refresh
grep -qx 'service-usb-rps-refresh' "$CALLS" || fail "событие не передано активному адаптеру"
usb_rps_run refresh
rps_check cell_mbim 0
usb_rps_run start
rps_check cell_mbim d
rps_check cell_qmi d
rps_check cell_qmi 2 rx-1
rps_check ethernet 0
rps_check fictitious 0
rps_check vlan 0

# Старый ifindex не даёт права менять ненулевую маску нового устройства.
printf '20\n' > "$USB_RPS_SYS/class/net/cell_mbim/ifindex"
printf '20\n' > "$USB_RPS_SYS/class/net/cell_mbim/iflink"
printf '5\n' > "$USB_RPS_SYS/class/net/cell_mbim/queues/rx-0/rps_cpus"
usb_rps_run refresh
rps_check cell_mbim 5
[ ! -e "$USB_RPS_STATE/queue-10-rx-0" ] || fail "сохранена привязка старого ifindex"
printf '0\n' > "$USB_RPS_SYS/class/net/cell_mbim/queues/rx-0/rps_cpus"
usb_rps_run refresh
rps_check cell_mbim d

# Биты 31 и 63 форматируются и на 32-битном awk, а нулевые старшие группы не меняют владение.
printf '0-1,33,63,64\n' > "$USB_RPS_SYS/devices/system/cpu/online"
usb_rps_run refresh
rps_check cell_mbim '1,80000002,00000003'
printf '00000000,00000001,80000002,3\n' > "$USB_RPS_SYS/class/net/cell_mbim/queues/rx-0/rps_cpus"
rps_check cell_mbim '1,80000002,00000003'

# Явно изменённую маску R2O оставляет при отключении своей настройки.
printf '4\n' > "$USB_RPS_SYS/class/net/cell_qmi/queues/rx-0/rps_cpus"
: > "$USB_RPS_OPT_OUT"
usb_rps_run refresh
rps_check cell_mbim 0
rps_check cell_qmi 4
rps_check cell_qmi 2 rx-1
rm -f "$USB_RPS_OPT_OUT"

printf '2\n' > "$USB_RPS_SYS/devices/system/cpu/online"
usb_rps_run refresh
rps_check cell_mbim 0
: > "$USB_RPS_SYS/devices/system/cpu/online"
usb_rps_run refresh
rps_check cell_mbim 0
printf '0-1\n' > "$USB_RPS_SYS/devices/system/cpu/online"
usb_rps_run refresh
rps_check cell_mbim 3

# Временная ошибка чтения sysfs не снимает запись о владении.
rm "$USB_RPS_SYS/class/net/cell_mbim/ifindex"
usb_rps_run refresh
[ -f "$USB_RPS_STATE/queue-20-rx-0" ] || fail "неполный sysfs удалил живую запись"
printf '20\n' > "$USB_RPS_SYS/class/net/cell_mbim/ifindex"

# Если процесс прерван между записью и фиксацией, остановка всё равно восстановит маску.
mv "$USB_RPS_STATE/queue-20-rx-0" "$USB_RPS_STATE/pending"
mv "$USB_RPS_SYS/class/net/cell_mbim" "$USB_RPS_SYS/class/net/primary_wan"
: > "$SUPERVISOR_DISABLED"
usb_rps_run stop
rps_check primary_wan 0
rps_check cell_qmi 4
usb_rps_run refresh
usb_rps_run start
rps_check primary_wan 0

printf '%s\n' 'R2O OpenWrt boot bridge: delayed /opt, crash recovery, lock/preload isolation, and stop: PASS'
