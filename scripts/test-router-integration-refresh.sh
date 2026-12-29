#!/bin/sh
# Обновление существующей установки должно обновлять принадлежащие R2O
# системные файлы интеграции (включая openwrt-init) из активного выпуска,
# не перезаписывая изменённые владельцем файлы.
set -eu

SOURCE=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
TEMP=$(mktemp -d "${TMPDIR:-/tmp}/r2o-integration-refresh.XXXXXX")
trap 'rm -rf "$TEMP"' EXIT HUP INT TERM
fail() { echo "integration-refresh: $*" >&2; exit 1; }

ROOT=$TEMP/root
INIT_DIR=$TEMP/init.d
NDM_DIR=$TEMP/ndm
OPENWRT_INIT_DIR=$TEMP/openwrt-init.d
RUNTIME=$TEMP/runtime
mkdir -p "$ROOT/releases/r2o-old/router" "$ROOT/releases/r2o-new/router" \
    "$ROOT/state" "$ROOT/run" "$ROOT/log" "$ROOT/.integration" \
    "$INIT_DIR" "$NDM_DIR" "$OPENWRT_INIT_DIR" "$RUNTIME"
chmod 0700 "$ROOT/.integration"

printf 'R2O-RELEASE-SLOTS-1\nr2o-new\nr2o-old\n' > "$ROOT/release-slots"
printf 'r2o-old\n' > "$ROOT/releases/r2o-old/release-id"
printf 'r2o-new\n' > "$ROOT/releases/r2o-new/release-id"
for name in S99r2o S99r2o.shim r2o-firewall-fw3-include.sh openwrt-init integration.sh; do
    cp "$SOURCE/router/$name" "$ROOT/releases/r2o-new/router/$name"
done
chmod 0755 "$ROOT/releases/r2o-new/router/S99r2o" "$ROOT/releases/r2o-new/router/openwrt-init" \
    "$ROOT/releases/r2o-new/router/S99r2o.shim" "$ROOT/releases/r2o-new/router/r2o-firewall-fw3-include.sh"
# Прежний выпуск содержал опубликованный openwrt-init (фикстура release v2).
cp "$SOURCE/scripts/fixtures/openwrt-init-release-v2.txt" "$ROOT/releases/r2o-old/router/openwrt-init"
chmod 0755 "$ROOT/releases/r2o-old/router/openwrt-init"

# Текущая установка: принадлежащие R2O файлы прежнего выпуска.
cp "$ROOT/releases/r2o-new/router/S99r2o.shim" "$INIT_DIR/S99r2o"
cp "$ROOT/releases/r2o-new/router/r2o-firewall-fw3-include.sh" "$INIT_DIR/r2o-firewall-fw3-include.sh"
cp "$SOURCE/router/001-r2o.sh" "$NDM_DIR/001-r2o.sh"
cp "$ROOT/releases/r2o-old/router/openwrt-init" "$OPENWRT_INIT_DIR/r2o"
chmod 0755 "$INIT_DIR/S99r2o" "$INIT_DIR/r2o-firewall-fw3-include.sh" \
    "$NDM_DIR/001-r2o.sh" "$OPENWRT_INIT_DIR/r2o"

cat > "$ROOT/config" <<EOF
MODE=off
IPV6_ENABLED=0
TG_ENABLED=0
PANEL_LISTEN=
AUTOUPDATE=0
STATE_DIR=$ROOT/state
EOF
: > "$TEMP/openwrt_release"

export R2O_DIR="$ROOT" R2O_CONFIG="$ROOT/config" R2O_RUNTIME_DIR="$RUNTIME" \
    R2O_INIT_DIR="$INIT_DIR" R2O_NDM_DIR="$NDM_DIR" \
    R2O_OPENWRT_INIT_DIR="$OPENWRT_INIT_DIR" R2O_OPENWRT_RC_DIR="$TEMP/rc.d" \
    R2O_OPENWRT_RELEASE="$TEMP/openwrt_release" R2O_PLATFORM=openwrt \
    R2O_INIT="$INIT_DIR/S99r2o"

ACTIVE=$ROOT/releases/r2o-new/router/S99r2o
if sh "$ACTIVE" update-start >"$TEMP/update-start.out" 2>&1; then
    fail "update-start проигнорировал MODE=off"
fi
grep -Fq 'MODE=off' "$TEMP/update-start.out" || {
    cat "$TEMP/update-start.out" >&2
    fail "update-start не дошёл до запуска служб"
}
cmp "$SOURCE/router/openwrt-init" "$OPENWRT_INIT_DIR/r2o" ||
    fail "update-start не обновил openwrt-init существующей установки"
cmp "$SOURCE/router/S99r2o.shim" "$INIT_DIR/S99r2o" ||
    fail "update-start повредил shim"
cmp "$SOURCE/router/001-r2o.sh" "$NDM_DIR/001-r2o.sh" ||
    fail "update-start повредил NDM hook"
cmp "$SOURCE/router/r2o-firewall-fw3-include.sh" "$INIT_DIR/r2o-firewall-fw3-include.sh" ||
    fail "update-start повредил fw3 include"
[ -s "$ROOT/.integration/openwrt-init.sha256" ] ||
    fail "хэш обновлённого openwrt-init не записан"

# Изменённый владельцем файл сохраняется, остальные принадлежащие R2O файлы
# продолжают обновляться.
printf '\n# owner customization\n' >> "$OPENWRT_INIT_DIR/r2o"
cp "$OPENWRT_INIT_DIR/r2o" "$TEMP/owner-openwrt-init"
: > "$ROOT/.integration/openwrt-init.sha256"
if sh "$ACTIVE" update-start >"$TEMP/update-owner.out" 2>&1; then
    fail "update-start проигнорировал MODE=off при изменённом файле"
fi
cmp "$TEMP/owner-openwrt-init" "$OPENWRT_INIT_DIR/r2o" ||
    fail "update-start перезаписал изменённый владельцем openwrt-init"
grep -Fq 'изменён владельцем' "$TEMP/update-owner.out" || {
    cat "$TEMP/update-owner.out" >&2
    fail "update-start не сообщил о сохранении файла владельца"
}

# Без каталога .integration обновление файлов всё равно применяется.
rm -rf "$ROOT/.integration"
cp "$ROOT/releases/r2o-old/router/openwrt-init" "$OPENWRT_INIT_DIR/r2o"
if sh "$ACTIVE" update-start >"$TEMP/update-no-state.out" 2>&1; then
    fail "update-start проигнорировал MODE=off без .integration"
fi
cmp "$SOURCE/router/openwrt-init" "$OPENWRT_INIT_DIR/r2o" ||
    fail "update-start не обновил openwrt-init без .integration"
grep -Fq 'MODE=off' "$TEMP/update-no-state.out" || {
    cat "$TEMP/update-no-state.out" >&2
    fail "update-start не дошёл до запуска служб без .integration"
}

echo 'integration-refresh: owned openwrt-init/shim/fw3/NDM files refresh on update-start, owner changes survive: PASS'
