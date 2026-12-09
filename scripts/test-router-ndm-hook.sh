#!/bin/sh
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
REPO=$ROOT
TEMP=$(mktemp -d)
trap 'rm -rf "$TEMP"' EXIT HUP INT TERM
SERVICE=$TEMP/S99r2o
EVENTS=$TEMP/events
cat > "$SERVICE" <<EOF
#!/bin/sh
printf '%s\n' "\$*" >> "$EVENTS"
EOF
chmod 0755 "$SERVICE"

table=nat R2O_INIT="$SERVICE" sh "$ROOT/router/001-r2o.sh"
table=mangle R2O_INIT="$SERVICE" sh "$ROOT/router/001-r2o.sh"
table=filter R2O_INIT="$SERVICE" sh "$ROOT/router/001-r2o.sh"
table=raw R2O_INIT="$SERVICE" sh "$ROOT/router/001-r2o.sh"
expected=$TEMP/expected
printf 'ndm-heal\nndm-heal\n' > "$expected"
cmp "$expected" "$EVENTS"
echo "NDM hook запускает восстановление R2O только после nat/mangle"

# Активный слот после обновления с прежним системным netfilter.d.
RPS_SLOT=$TEMP/release/router
ROOT=$TEMP/r2o
RUNTIME=$TEMP/runtime
SUPERVISOR_DISABLED=$RUNTIME/supervisor-disabled
USB_RPS_NDM=$TEMP/ndm
USB_RPS_HOOK=$RPS_SLOT/r2o-ndm-usb-rps.sh
SYS=$TEMP/sys
mkdir -p "$RPS_SLOT" "$ROOT" "$USB_RPS_NDM/netfilter.d" "$SYS/devices/system/cpu" \
    "$SYS/class/net/lo" "$SYS/class/net/wwan0/queues/rx-0" "$SYS/devices/modem" "$SYS/bus/usb/drivers/qmi_wwan"
cp "$REPO/router/001-r2o.sh" "$USB_RPS_NDM/netfilter.d/001-r2o.sh"
cp "$REPO/router/S99r2o" "$REPO/router/r2o-ndm-usb-rps.sh" "$REPO/router/integration.sh" "$RPS_SLOT/"
sed "s#^USB_RPS_SYS=/sys\$#USB_RPS_SYS=$SYS#" \
    "$REPO/router/r2o-openwrt-usb-rps.sh" > "$RPS_SLOT/r2o-openwrt-usb-rps.sh"
chmod 0755 "$RPS_SLOT/S99r2o"
printf 'aarch64\n' > "$RPS_SLOT/../release-architecture"
R2O_DIR=$ROOT
R2O_RUNTIME_DIR=$RUNTIME
R2O_INIT=$RPS_SLOT/S99r2o
R2O_ENTWARE_OPKG=$TEMP/opkg
R2O_OPENWRT_RELEASE=$TEMP/openwrt_release
R2O_NDM_PLATFORM_DIR=$USB_RPS_NDM
export R2O_DIR R2O_RUNTIME_DIR R2O_INIT R2O_ENTWARE_OPKG R2O_OPENWRT_RELEASE R2O_NDM_PLATFORM_DIR

# shellcheck source=../router/integration.sh
. "$RPS_SLOT/integration.sh"
# shellcheck source=../router/r2o-openwrt-usb-rps.sh
. "$RPS_SLOT/r2o-openwrt-usb-rps.sh"
if usb_rps_platform "$USB_RPS_NDM"; then
    echo 'Обычный Linux ошибочно принят за Keenetic' >&2
    exit 1
fi
printf '#!/bin/sh\nexit 0\n' > "$R2O_ENTWARE_OPKG"
chmod 0755 "$R2O_ENTWARE_OPKG"
USB_RPS_PLATFORM=$(usb_rps_platform "$USB_RPS_NDM")
[ "$USB_RPS_PLATFORM" = keenetic ]
[ "$(R2O_PLATFORM=keenetic usb_rps_platform "$TEMP/absent")" = keenetic ]
printf "DISTRIB_ARCH='aarch64_generic'\n" > "$R2O_OPENWRT_RELEASE"
[ "$(usb_rps_platform "$TEMP/absent")" = openwrt ]

printf '0-1\n' > "$SYS/devices/system/cpu/online"
printf '1\n' > "$SYS/class/net/lo/ifindex"
printf '10\n' > "$SYS/class/net/wwan0/ifindex"
printf '10\n' > "$SYS/class/net/wwan0/iflink"
ln -s "$SYS/devices/modem" "$SYS/class/net/wwan0/device"
ln -s "$SYS/bus/usb" "$SYS/devices/modem/subsystem"
ln -s "$SYS/bus/usb/drivers/qmi_wwan" "$SYS/devices/modem/driver"
MASK=$SYS/class/net/wwan0/queues/rx-0/rps_cpus
printf '00000000\n' > "$MASK"
usb_rps_run start
[ "$(usb_rps_read_mask "$MASK")" = 3 ]
WAN=$USB_RPS_NDM/wan.d/030-r2o-usb-rps.sh
IFLAYER=$USB_RPS_NDM/iflayerchanged.d/030-r2o-usb-rps.sh
[ -x "$WAN" ] && [ -x "$IFLAYER" ]
cmp "$USB_RPS_HOOK" "$WAN"
cmp "$USB_RPS_HOOK" "$IFLAYER"

# Переподключение без переписи iptables, сначала нулевая маска нового ifindex.
printf '11\n' > "$SYS/class/net/wwan0/ifindex"
printf '11\n' > "$SYS/class/net/wwan0/iflink"
printf '0\n' > "$MASK"
layer=link level=detached sh "$IFLAYER" hook
sh "$WAN" stop
[ "$(usb_rps_read_mask "$MASK")" = 0 ]
layer=link level=running sh "$IFLAYER" hook
[ "$(usb_rps_read_mask "$MASK")" = 3 ]
printf '0\n' > "$MASK"
sh "$WAN" start
[ "$(usb_rps_read_mask "$MASK")" = 3 ]

# Живой владелец занимает блокировку, завершённый владелец её не удерживает.
mkdir "$USB_RPS_STATE/lock.d"
: > "$USB_RPS_STATE/lock.d/pid-$$-live"
printf '0\n' > "$MASK"
sh "$WAN" start
[ "$(usb_rps_read_mask "$MASK")" = 0 ]
rm "$USB_RPS_STATE/lock.d/pid-$$-live"
dead_pid=$(sh -c 'printf "%s\n" "$$"')
: > "$USB_RPS_STATE/lock.d/pid-$dead_pid-dead"
sh "$WAN" start
[ "$(usb_rps_read_mask "$MASK")" = 3 ]
[ ! -e "$USB_RPS_STATE/lock.d" ]

mkdir "$USB_RPS_STATE/lock.d"
: > "$USB_RPS_STATE/lock.d/pid-$$-live"
rm "$USB_RPS_STATE/active"
sleep() {
    [ "$1" -eq 1 ] || return 1
    rm "$USB_RPS_STATE/lock.d/pid-$$-live"
    rmdir "$USB_RPS_STATE/lock.d"
}
usb_rps_run start
unset -f sleep
[ -f "$USB_RPS_STATE/active" ]

# Старый обработчик netfilter запускает refresh даже при неудаче firewall.
printf '0\n' > "$MASK"
table=nat sh "$USB_RPS_NDM/netfilter.d/001-r2o.sh" >/dev/null 2>&1 || true
[ "$(usb_rps_read_mask "$MASK")" = 3 ]

# Отключение сохраняет заменённый владельцем hook, восстановление работает без слота.
printf '# Пользовательский обработчик\n' > "$IFLAYER"
integration_save_recovery "$RPS_SLOT"
cmp "$ROOT/.integration/r2o-openwrt-usb-rps.sh" "$RPS_SLOT/r2o-openwrt-usb-rps.sh"
cmp "$ROOT/.integration/r2o-ndm-usb-rps.sh" "$USB_RPS_HOOK"
USB_RPS_HOOK=$ROOT/.integration/r2o-ndm-usb-rps.sh
: > "$USB_RPS_OPT_OUT"
R2O_INIT=$ROOT/.integration/S99r2o sh "$WAN" start
[ "$(usb_rps_read_mask "$MASK")" = 0 ]
[ ! -e "$WAN" ]
grep -qx '# Пользовательский обработчик' "$IFLAYER"
rm "$USB_RPS_OPT_OUT"
usb_rps_run start
[ "$(usb_rps_read_mask "$MASK")" = 3 ]
printf '2\n' > "$MASK"
: > "$SUPERVISOR_DISABLED"
usb_rps_run stop
[ "$(usb_rps_read_mask "$MASK")" = 2 ]
[ ! -e "$WAN" ]
grep -qx '# Пользовательский обработчик' "$IFLAYER"
echo 'Keenetic USB RPS: WAN и interface events, прежний NDM hook, блокировка, сохранение настроек и восстановление: PASS'
