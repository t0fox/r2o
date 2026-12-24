#!/bin/sh
# Удаление убирает временные файлы R2O, включая скрытые, и не трогает чужие.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
TEMP=$(mktemp -d "${TMPDIR:-/tmp}/r2o-uninstall-temporaries.XXXXXX")
trap 'rm -rf "$TEMP"' EXIT HUP INT TERM

OPT=$TEMP/opt
INSTALL_ROOT=$OPT/r2o
INIT_DIR=$TEMP/init.d
OPENWRT_INIT_DIR=$TEMP/openwrt-init.d
OPENWRT_RC_DIR=$TEMP/openwrt-rc.d
NDM_DIR=$TEMP/ndm/netfilter.d
NDM_ROOT=$TEMP/ndm
HOSTS_DIR=$TEMP/hosts
RUNTIME_DIR=$TEMP/r2o-runtime
mkdir -p "$OPT" "$INIT_DIR" "$OPENWRT_INIT_DIR" "$OPENWRT_RC_DIR" \
    "$NDM_DIR" "$NDM_ROOT" "$HOSTS_DIR" "$RUNTIME_DIR"
mkdir -p "$INSTALL_ROOT/releases/test/router" "$INSTALL_ROOT/run" "$INSTALL_ROOT/state"
printf 'R2O-RELEASE-SLOTS-1\ntest\n' > "$INSTALL_ROOT/release-slots"
for script in S99r2o integration.sh r2o-remove-legacy-rt.sh; do
    printf '#!/bin/sh\nexit 0\n' > "$INSTALL_ROOT/releases/test/router/$script"
    chmod 0755 "$INSTALL_ROOT/releases/test/router/$script"
done

plant_owned_temporaries() {
    mkdir -p "$RUNTIME_DIR" "$OPT/.r2o-install.owned"
    printf 'temporary\n' > "$INIT_DIR/.r2o-integration.owned"
    printf 'temporary\n' > "$OPENWRT_INIT_DIR/.r2o-integration.owned"
    printf 'temporary\n' > "$NDM_DIR/.r2o-integration.owned"
    printf 'temporary\n' > "$NDM_ROOT/.r2o-usb-rps.owned"
    printf 'temporary\n' > "$HOSTS_DIR/.r2o-meta.owned"
    mkdir -p "$OPT/.r2o-install.owned"
    printf 'temporary\n' > "$OPT/.r2o-install.owned/archive"
    printf 'temporary\n' > "$RUNTIME_DIR/.lock.owned"
    printf 'foreign\n' > "$INIT_DIR/.foreign"
    printf 'foreign\n' > "$NDM_DIR/.foreign"
    printf 'foreign\n' > "$HOSTS_DIR/.foreign"
    printf 'foreign\n' > "$OPT/.foreign"
}

check_owned_removed() {
    [ ! -e "$INIT_DIR/.r2o-integration.owned" ] || { echo 'остался временный файл init.d' >&2; exit 1; }
    [ ! -e "$OPENWRT_INIT_DIR/.r2o-integration.owned" ] || { echo 'остался временный файл OpenWrt init.d' >&2; exit 1; }
    [ ! -e "$NDM_DIR/.r2o-integration.owned" ] || { echo 'остался временный файл netfilter.d' >&2; exit 1; }
    [ ! -e "$NDM_ROOT/.r2o-usb-rps.owned" ] || { echo 'остался временный файл USB RPS' >&2; exit 1; }
    [ ! -e "$HOSTS_DIR/.r2o-meta.owned" ] || { echo 'остался временный файл Meta DNS' >&2; exit 1; }
    [ ! -e "$OPT/.r2o-install.owned" ] || { echo 'остался staging установщика' >&2; exit 1; }
    [ ! -e "$RUNTIME_DIR/.lock.owned" ] || { echo 'остался runtime R2O' >&2; exit 1; }
    if [ ! -f "$INIT_DIR/.foreign" ] || [ ! -f "$NDM_DIR/.foreign" ] ||
        [ ! -f "$HOSTS_DIR/.foreign" ] || [ ! -f "$OPT/.foreign" ]; then
        echo 'удаление затронуло чужие скрытые файлы' >&2
        exit 1
    fi
}

run_uninstall() {
    R2O_DIR="$INSTALL_ROOT" \
    R2O_INIT_DIR="$INIT_DIR" \
    R2O_OPENWRT_INIT_DIR="$OPENWRT_INIT_DIR" \
    R2O_OPENWRT_RC_DIR="$OPENWRT_RC_DIR" \
    R2O_NDM_DIR="$NDM_DIR" \
    R2O_HOSTS_DIR="$HOSTS_DIR" \
    R2O_RUNTIME_DIR="$RUNTIME_DIR" \
    R2O_PLATFORM=local \
        sh "$ROOT/scripts/uninstall.sh" --yes
}

plant_owned_temporaries
run_uninstall
[ ! -e "$INSTALL_ROOT" ] || { echo 'удаление оставило каталог установки' >&2; exit 1; }
check_owned_removed

# Повтор после исчезнувшего каталога установки тоже убирает временные файлы.
plant_owned_temporaries
mkdir -p "$OPT/.r2o-install.active" "$OPT/.r2o-install.stale"
R2O_ACTIVE_INSTALL_STAGING="$OPT/.r2o-install.active" run_uninstall
[ -d "$OPT/.r2o-install.active" ] || { echo 'удаление снесло staging активного установщика' >&2; exit 1; }
[ ! -e "$OPT/.r2o-install.stale" ] || { echo 'удаление оставило устаревший staging' >&2; exit 1; }
rm -rf "$OPT/.r2o-install.active"
check_owned_removed

echo 'Проверена очистка скрытых временных файлов R2O при удалении'
