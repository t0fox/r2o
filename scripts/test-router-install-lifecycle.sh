#!/bin/sh
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
MANAGER_BIN=${R2O_MANAGER_BIN:-$ROOT/target/release/r2o-manager}
[ -x "$MANAGER_BIN" ] || { echo "не найден менеджер для проверки установки: $MANAGER_BIN" >&2; exit 1; }
TEMP=$(mktemp -d)
trap 'rm -rf "$TEMP"' EXIT HUP INT TERM
BUNDLE=$TEMP/bundle
INSTALL_ROOT=$TEMP/opt/r2o
INIT_DIR=$TEMP/opt/etc/init.d
OPENWRT_INIT_DIR=$TEMP/openwrt-init.d
OPENWRT_RC_DIR=$TEMP/openwrt-rc.d
NDM_DIR=$TEMP/opt/etc/ndm/netfilter.d
OPENWRT_RELEASE=$TEMP/openwrt_release
RUNTIME_DIR=$TEMP/r2o-runtime
OFF_CONFIG=$TEMP/off.conf
EVENTS=$TEMP/uninstall-events
FIREWALL=$TEMP/firewall
TG_FIREWALL=$TEMP/tg-firewall
TEST_BIN=$TEMP/bin
mkdir -p "$BUNDLE/builds" "$BUNDLE/router" "$INIT_DIR" "$OPENWRT_INIT_DIR" "$OPENWRT_RC_DIR" "$NDM_DIR" "$RUNTIME_DIR" "$TEST_BIN"
printf 'MODE=off\nTG_ENABLED=0\n' > "$OFF_CONFIG"
printf 'DISTRIB_ID="OpenWrt"\n' > "$OPENWRT_RELEASE"
cat > "$TEST_BIN/stat" <<'EOF'
#!/bin/sh
# Профиль штатного OpenWrt без апплета stat.
exit 127
EOF
chmod 0755 "$TEST_BIN/stat"
cat > "$TEST_BIN/ip" <<'EOF'
#!/bin/sh
[ "$*" = '-4 -o addr show scope global' ] || exit 2
cat <<'ADDRS'
9: ppp0 inet 198.51.100.11/24 scope global ppp0
10: br1 inet 10.1.30.1/24 scope global br1
11: br0 inet 192.168.1.1/24 scope global br0
ADDRS
EOF
cat > "$FIREWALL" <<EOF
#!/bin/sh
if [ "\$1" = ipv6-enabled ]; then . "\$R2O_CONFIG"; printf '%s\\n' "\${IPV6_ENABLED:-1}"; exit 0; fi
printf 'firewall:%s\\n' "\$1" >> "$EVENTS"
EOF
cat > "$TG_FIREWALL" <<EOF
#!/bin/sh
printf 'telegram-firewall:%s\\n' "\$1" >> "$EVENTS"
EOF
cat > "$OPENWRT_INIT_DIR/r2o" <<EOF
#!/bin/sh
# OpenWrt host-side waiter
printf 'openwrt:%s\\n' "\$1" >> "$EVENTS"
EOF
chmod 0755 "$FIREWALL" "$TG_FIREWALL" "$OPENWRT_INIT_DIR/r2o" "$TEST_BIN/ip"
ln -s "$OPENWRT_INIT_DIR/r2o" "$OPENWRT_RC_DIR/S99r2o"
ln -s "$TEMP/foreign" "$OPENWRT_RC_DIR/K10r2o"

for component in r2o-datapath r2o-controller r2o-panel r2o-telegram r2o-manager r2o-fetch; do
    destination=$BUNDLE/builds/$component-linux-testhost
    if [ "$component" = r2o-manager ]; then
        cp "$MANAGER_BIN" "$destination"
    elif [ "$component" = r2o-datapath ]; then
        cat > "$destination" <<'EOF'
#!/bin/sh
case "$*" in
    '--platform backend') printf '%s\n' iptables ;;
    '--platform ipv6-enabled') printf '%s\n' 0 ;;
esac
EOF
    elif [ "$component" = r2o-controller ]; then
        cat > "$destination" <<EOF
#!/bin/sh
case "\${0##*/}" in
    r2o-manager|r2o-manager-linux-*) exec "$MANAGER_BIN" "\$@" ;;
esac
exit 0
EOF
    else
        printf '#!/bin/sh\nexit 0\n' > "$destination"
    fi
    chmod 0755 "$destination"
done
cp -R "$ROOT/router/." "$BUNDLE/router/"
cp "$OPENWRT_INIT_DIR/r2o" "$BUNDLE/router/openwrt-init"
chmod 0755 "$BUNDLE/router/S99r2o" "$BUNDLE/router/S99r2o.shim"
chmod 0755 "$BUNDLE/router/openwrt-init"

install_release() {
    if ! PATH="$TEST_BIN:$PATH" \
        R2O_DIR="$INSTALL_ROOT" \
        R2O_INIT_DIR="$INIT_DIR" \
        R2O_NDM_DIR="$NDM_DIR" \
        R2O_CONFIG="$OFF_CONFIG" \
        R2O_PLATFORM=local \
            sh "$ROOT/router/install.sh" "$BUNDLE" "$1" testhost >"$TEMP/$1.log" 2>&1; then
        cat "$TEMP/$1.log" >&2
        return 1
    fi
}

printf '# foreign NDM hook\n' > "$NDM_DIR/001-r2o.sh"
if R2O_DIR="$INSTALL_ROOT" \
    R2O_INIT_DIR="$INIT_DIR" \
    R2O_NDM_DIR="$NDM_DIR" \
    R2O_CONFIG="$OFF_CONFIG" \
    R2O_PLATFORM=local \
        sh "$ROOT/router/install.sh" "$BUNDLE" r2o-install-conflict testhost \
        >"$TEMP/conflict.log" 2>&1; then
    echo "установка перезаписала чужой NDM hook" >&2
    exit 1
fi
grep -qx '# foreign NDM hook' "$NDM_DIR/001-r2o.sh" || {
    echo "проверка конфликта повредила чужой NDM hook" >&2
    exit 1
}
[ ! -e "$INSTALL_ROOT/release-slots" ] || {
    echo "конфликт NDM обнаружен после изменения активного выпуска" >&2
    exit 1
}
rm "$NDM_DIR/001-r2o.sh"
printf '# foreign firewall include launcher\n' > "$INIT_DIR/r2o-firewall-fw3-include.sh"
if R2O_DIR="$INSTALL_ROOT" \
    R2O_INIT_DIR="$INIT_DIR" \
    R2O_NDM_DIR="$NDM_DIR" \
    R2O_CONFIG="$OFF_CONFIG" \
    R2O_PLATFORM=local \
        sh "$ROOT/router/install.sh" "$BUNDLE" r2o-include-conflict testhost \
        >"$TEMP/include-conflict.log" 2>&1; then
    echo "установка перезаписала чужой fw3 include launcher" >&2
    exit 1
fi
grep -qx '# foreign firewall include launcher' "$INIT_DIR/r2o-firewall-fw3-include.sh" || {
    echo "проверка конфликта изменила чужой fw3 include launcher" >&2
    exit 1
}
[ ! -e "$INSTALL_ROOT/release-slots" ] || {
    echo "конфликт fw3 include обнаружен после изменения активного выпуска" >&2
    exit 1
}
rm "$INIT_DIR/r2o-firewall-fw3-include.sh"

install_release r2o-install-test1
[ "$(sed -n '2p' "$INSTALL_ROOT/release-slots")" = r2o-install-test1 ] || {
    echo "чистая установка не активировала выпуск" >&2
    exit 1
}
[ -x "$INIT_DIR/S99r2o" ] || { echo "не установлен shim автозапуска" >&2; exit 1; }
cmp "$BUNDLE/router/r2o-firewall-fw3-include.sh" "$INIT_DIR/r2o-firewall-fw3-include.sh" || {
    echo "не установлен fw3 include launcher" >&2
    exit 1
}
cmp "$BUNDLE/router/001-r2o.sh" "$NDM_DIR/001-r2o.sh" || {
    echo "не установлен NDM hook из выпуска" >&2
    exit 1
}
grep -qx 'PROBE_MARK=46' "$INSTALL_ROOT/config" || {
    echo "конфигурация не приняла штатный PROBE_MARK" >&2
    exit 1
}
grep -qx 'ONLY_MARK=' "$INSTALL_ROOT/config" || {
    echo "конфигурация не приняла штатный ONLY_MARK" >&2
    exit 1
}
grep -qx 'PANEL_LISTEN=192.168.1.1:8090' "$INSTALL_ROOT/config" || {
    echo "первая установка не выбрала частный адрес br0 для панели" >&2
    exit 1
}
sed 's/^PANEL_LISTEN=.*/PANEL_LISTEN=0.0.0.0:8090/' \
    "$INSTALL_ROOT/config" > "$TEMP/config.manual"
mv "$TEMP/config.manual" "$INSTALL_ROOT/config"
cp "$INSTALL_ROOT/config" "$TEMP/config.before-upgrade"
mkdir -p "$INSTALL_ROOT/state"
printf '{"boxes":[]}\n' > "$INSTALL_ROOT/state/catalog.json"
printf '{"entries":[]}\n' > "$INSTALL_ROOT/state/catalog.outcomes.json"
cp "$INSTALL_ROOT/state/catalog.json" "$TEMP/catalog.before-upgrade"
cp "$INSTALL_ROOT/state/catalog.outcomes.json" "$TEMP/recipes.before-upgrade"

install_release r2o-install-test2
[ "$(sed -n '2p' "$INSTALL_ROOT/release-slots")" = r2o-install-test2 ] || {
    echo "обновление не активировало новый выпуск" >&2
    exit 1
}
[ "$(sed -n '3p' "$INSTALL_ROOT/release-slots")" = r2o-install-test1 ] || {
    echo "обновление не сохранило предыдущий выпуск" >&2
    exit 1
}
cmp "$TEMP/config.before-upgrade" "$INSTALL_ROOT/config"
cmp "$TEMP/catalog.before-upgrade" "$INSTALL_ROOT/state/catalog.json"
cmp "$TEMP/recipes.before-upgrade" "$INSTALL_ROOT/state/catalog.outcomes.json"
grep -qx 'PANEL_LISTEN=0.0.0.0:8090' "$INSTALL_ROOT/config" || {
    echo "обновление перезаписало явно настроенный PANEL_LISTEN" >&2
    exit 1
}
# shellcheck disable=SC3013 # BusyBox на OpenWrt сравнивает устройство и inode через test -ef.
[ "$INSTALL_ROOT/r2o-manager" -ef "$INSTALL_ROOT/releases/r2o-install-test2/builds/r2o-controller-linux-testhost" ] || {
    echo "менеджер не использует общий исполняемый файл контроллера" >&2
    exit 1
}

"$INSTALL_ROOT/r2o-manager" rollback --root "$INSTALL_ROOT" >/dev/null
[ "$(sed -n '2p' "$INSTALL_ROOT/release-slots")" = r2o-install-test1 ] || {
    echo "откат не восстановил предыдущий выпуск" >&2
    exit 1
}

R2O_DIR="$INSTALL_ROOT" \
R2O_CONFIG="$OFF_CONFIG" \
R2O_INIT="$INIT_DIR/S99r2o" \
R2O_RUNTIME_DIR="$RUNTIME_DIR" \
R2O_FIREWALL="$FIREWALL" \
R2O_TG_FIREWALL="$TG_FIREWALL" \
    "$INIT_DIR/S99r2o" settings-restart
grep -qx 'firewall:down' "$EVENTS" || {
    echo "settings-restart не остановил datapath в режиме off" >&2
    exit 1
}
grep -qx 'telegram-firewall:stop' "$EVENTS" || {
    echo "settings-restart не перезагрузил конфигурацию Telegram" >&2
    exit 1
}

R2O_DIR="$INSTALL_ROOT" \
R2O_INIT_DIR="$INIT_DIR" \
R2O_CONFIG="$OFF_CONFIG" \
R2O_OPENWRT_INIT_DIR="$OPENWRT_INIT_DIR" \
R2O_OPENWRT_RC_DIR="$OPENWRT_RC_DIR" \
R2O_NDM_DIR="$NDM_DIR" \
R2O_OPENWRT_RELEASE="$OPENWRT_RELEASE" \
R2O_RUNTIME_DIR="$RUNTIME_DIR" \
R2O_FIREWALL="$FIREWALL" \
R2O_TG_FIREWALL="$TG_FIREWALL" \
    sh "$ROOT/router/uninstall.sh" --yes
[ ! -e "$INSTALL_ROOT" ] || { echo "удаление оставило каталог выпуска" >&2; exit 1; }
[ ! -e "$INIT_DIR/S99r2o" ] || { echo "удаление оставило shim автозапуска" >&2; exit 1; }
[ ! -e "$INIT_DIR/r2o-firewall-fw3-include.sh" ] || { echo "удаление оставило fw3 include launcher" >&2; exit 1; }
[ ! -e "$OPENWRT_INIT_DIR/r2o" ] || { echo "удаление оставило службу OpenWrt" >&2; exit 1; }
[ ! -e "$NDM_DIR/001-r2o.sh" ] || { echo "удаление оставило NDM hook R2O" >&2; exit 1; }
[ ! -e "$RUNTIME_DIR" ] || { echo "удаление оставило runtime-каталог" >&2; exit 1; }
grep -qx 'firewall:down' "$EVENTS" || { echo "удаление не сняло firewall R2O" >&2; exit 1; }
grep -qx 'telegram-firewall:stop' "$EVENTS" || { echo "удаление не сняло Telegram firewall" >&2; exit 1; }
grep -qx 'openwrt:detach' "$EVENTS" || { echo "удаление не остановило procd" >&2; exit 1; }
[ ! -L "$OPENWRT_RC_DIR/S99r2o" ] && [ -L "$OPENWRT_RC_DIR/K10r2o" ] || {
    echo "удаление не сохранило границу своих ссылок OpenWrt" >&2; exit 1;
}

install_release r2o-install-test3
printf '\n# owner customization\n' >> "$NDM_DIR/001-r2o.sh"
printf '\n# owner customization\n' >> "$INIT_DIR/r2o-firewall-fw3-include.sh"
R2O_DIR="$INSTALL_ROOT" \
R2O_INIT_DIR="$INIT_DIR" \
R2O_CONFIG="$OFF_CONFIG" \
R2O_NDM_DIR="$NDM_DIR" \
R2O_OPENWRT_INIT_DIR="$OPENWRT_INIT_DIR" \
R2O_OPENWRT_RELEASE="$OPENWRT_RELEASE" \
R2O_RUNTIME_DIR="$RUNTIME_DIR" \
R2O_FIREWALL="$FIREWALL" \
R2O_TG_FIREWALL="$TG_FIREWALL" \
    sh "$ROOT/router/uninstall.sh" --yes
grep -q '^# owner customization$' "$NDM_DIR/001-r2o.sh" || {
    echo "удаление затёрло изменённый NDM hook" >&2
    exit 1
}
grep -q '^# owner customization$' "$INIT_DIR/r2o-firewall-fw3-include.sh" || {
    echo "удаление затёрло изменённый fw3 include launcher" >&2
    exit 1
}
echo "Проверены чистая установка, обновление, откат и удаление с сохранением изменённого NDM hook"

rm "$NDM_DIR/001-r2o.sh" "$INIT_DIR/r2o-firewall-fw3-include.sh"
# Фиксируем байты опубликованного init для проверки миграции без старого слота.
cp "${R2O_OLD_OPENWRT_INIT:-$ROOT/scripts/fixtures/openwrt-init-release-v2.txt}" "$OPENWRT_INIT_DIR/r2o"
chmod 0755 "$OPENWRT_INIT_DIR/r2o"
export R2O_DIR="$INSTALL_ROOT" R2O_INIT_DIR="$INIT_DIR" R2O_NDM_DIR="$NDM_DIR" R2O_CONFIG="$OFF_CONFIG"
export R2O_PLATFORM=openwrt R2O_OPENWRT_INIT_DIR="$OPENWRT_INIT_DIR" R2O_OPENWRT_RC_DIR="$OPENWRT_RC_DIR"
export R2O_OPENWRT_RELEASE="$OPENWRT_RELEASE" R2O_RUNTIME_DIR="$RUNTIME_DIR"
export R2O_FIREWALL="$FIREWALL" R2O_TG_FIREWALL="$TG_FIREWALL"
export PATH="$TEST_BIN:$PATH"
if sh "$ROOT/router/install.sh" "$BUNDLE" r2o-install-migrate testhost; then
    echo 'установщик перезаписал стороннюю ссылку rc.d' >&2
    exit 1
fi
[ -L "$OPENWRT_RC_DIR/K10r2o" ] && [ ! -e "$INSTALL_ROOT" ]
rm "$OPENWRT_RC_DIR/K10r2o"
sh "$ROOT/router/install.sh" "$BUNDLE" r2o-install-migrate testhost
cmp "$BUNDLE/router/openwrt-init" "$OPENWRT_INIT_DIR/r2o"
grep -qx 'openwrt:enable' "$EVENTS"

# Восстановление после замены одного файла и до отметки об успехе.
PENDING=$INSTALL_ROOT/.integration/pending
mkdir -m 0700 "$PENDING"
printf '2147483647\n' > "$PENDING/pid"
printf '%s\n' "$OPENWRT_INIT_DIR/r2o" > "$PENDING/openwrt-init.path"
cp -p "$OPENWRT_INIT_DIR/r2o" "$PENDING/openwrt-init.old"
cp "$ROOT/router/openwrt-init" "$PENDING/openwrt-init.new"
cp "$PENDING/openwrt-init.new" "$OPENWRT_INIT_DIR/r2o"
sh "$ROOT/router/install.sh" "$BUNDLE" r2o-install-migrate testhost
[ ! -e "$PENDING" ]
cmp "$BUNDLE/router/openwrt-init" "$OPENWRT_INIT_DIR/r2o"

# Сбой записи не оставляет смесь файлов и не удаляет предыдущие данные.
cat > "$TEST_BIN/mv" <<'EOF'
#!/bin/sh
if [ "$1" = -fT ] && [ "${3:-}" = "${R2O_TEST_FULL:-}" ]; then
    echo 'No space left on device' >&2
    exit 1
fi
exec /bin/mv "$@"
EOF
chmod 0755 "$TEST_BIN/mv"
cp "$INSTALL_ROOT/config" "$TEMP/config.before-failure"
if R2O_TEST_FULL="$OPENWRT_INIT_DIR/r2o" sh "$ROOT/router/install.sh" "$BUNDLE" r2o-install-migrate testhost; then
    echo 'установщик скрыл ошибку записи' >&2
    exit 1
fi
cmp "$TEMP/config.before-failure" "$INSTALL_ROOT/config"
cmp "$BUNDLE/router/openwrt-init" "$OPENWRT_INIT_DIR/r2o"
[ ! -e "$PENDING" ]
rm "$TEST_BIN/mv"

# Проверка частичного удаления и повтора при недоступном активном выпуске.
cat > "$TEMP/failing-firewall" <<'EOF'
#!/bin/sh
[ "$1" != down ]
EOF
chmod 0755 "$TEMP/failing-firewall"
if R2O_FIREWALL="$TEMP/failing-firewall" sh "$ROOT/scripts/uninstall.sh" --yes; then
    echo 'удаление сообщило об успехе после отказа firewall' >&2
    exit 1
fi
[ -f "$INSTALL_ROOT/release-slots" ] && [ -f "$OPENWRT_INIT_DIR/r2o" ]
mv "$INSTALL_ROOT/releases/r2o-install-migrate" "$TEMP/unavailable-release"
sh "$ROOT/scripts/uninstall.sh" --yes
[ ! -e "$INSTALL_ROOT" ] && [ ! -e "$OPENWRT_INIT_DIR/r2o" ]
sh "$ROOT/scripts/uninstall.sh" --yes
sh "$ROOT/router/install.sh" "$BUNDLE" r2o-install-after-cleanup testhost
cmp "$BUNDLE/router/openwrt-init" "$OPENWRT_INIT_DIR/r2o"

# Штатный OpenWrt может иметь групповую запись в /etc/init.d и /etc/rc.d.
chmod 0775 "$INIT_DIR" "$NDM_DIR" "$OPENWRT_INIT_DIR" "$OPENWRT_RC_DIR"
sh "$ROOT/router/install.sh" "$BUNDLE" r2o-install-openwrt-modes testhost || {
    echo 'установщик OpenWrt отказался работать с групповой записью системных каталогов' >&2
    exit 1
}
for directory in "$INIT_DIR" "$NDM_DIR" "$OPENWRT_INIT_DIR" "$OPENWRT_RC_DIR"; do
    case "$(LC_ALL=C ls -ldn "$directory")" in
        drwxr-xr-x*) ;;
        *)
            echo "каталог интеграции сохранил небезопасные права: $directory" >&2
            exit 1
            ;;
    esac
done
cmp "$BUNDLE/router/openwrt-init" "$OPENWRT_INIT_DIR/r2o"

# Обычный каталог проходит проверку без stat, доступный другим для записи остаётся защищённым.
chmod 0775 "$INSTALL_ROOT"
if sh "$ROOT/router/install.sh" "$BUNDLE" r2o-install-after-cleanup testhost ||
    sh "$ROOT/scripts/uninstall.sh" --yes; then
    echo 'принят каталог установки с доступом на запись для группы' >&2
    exit 1
fi
chmod 0755 "$INSTALL_ROOT"

# Отказ записи аварийных данных не должен прерывать update-start до запуска служб.
mkdir -p "$INSTALL_ROOT/log"
mv "$INSTALL_ROOT/.integration" "$TEMP/recovery-backup"
printf 'занятый путь\n' > "$INSTALL_ROOT/.integration"
if "$INIT_DIR/S99r2o" update-start > "$TEMP/update-start.log" 2>&1; then
    echo 'update-start проигнорировал MODE=off' >&2
    exit 1
fi
grep -Fq 'MODE=off — R2O остаётся остановленным' "$TEMP/update-start.log" || {
    echo 'update-start завершился до запуска служб' >&2
    cat "$TEMP/update-start.log" >&2
    exit 1
}
if "$INIT_DIR/S99r2o" update-save-recovery > "$TEMP/update-save-recovery.log" 2>&1; then
    echo 'запись аварийных данных скрыла отказ' >&2
    exit 1
fi
grep -Fq 'не удалось сохранить данные аварийного удаления' "$TEMP/update-save-recovery.log"
grep -Fxq 'занятый путь' "$INSTALL_ROOT/.integration"
rm "$INSTALL_ROOT/.integration"
mv "$TEMP/recovery-backup" "$INSTALL_ROOT/.integration"
rm "$INSTALL_ROOT/.integration/S99r2o"
"$INIT_DIR/S99r2o" update-save-recovery
cmp "$BUNDLE/router/S99r2o" "$INSTALL_ROOT/.integration/S99r2o"
echo 'Проверено разделение запуска служб и записи аварийных данных'

cat > "$TEST_BIN/rm" <<'EOF'
#!/bin/sh
if [ "$1" = -f ] && [ "${2:-}" = "${R2O_TEST_REFUSE_REMOVE:-}" ]; then
    exit 1
fi
exec /bin/rm "$@"
EOF
chmod 0755 "$TEST_BIN/rm"
if R2O_TEST_REFUSE_REMOVE="$NDM_DIR/001-r2o.sh" sh "$ROOT/scripts/uninstall.sh" --yes; then
    echo 'удаление скрыло отказ удаления NDM hook' >&2
    exit 1
fi
[ ! -e "$OPENWRT_INIT_DIR/r2o" ] && [ -f "$NDM_DIR/001-r2o.sh" ]
[ -f "$INSTALL_ROOT/.integration/stopped" ] && [ -f "$INSTALL_ROOT/release-slots" ]
rm "$TEST_BIN/rm"
sh "$ROOT/scripts/uninstall.sh" --yes
[ ! -e "$INSTALL_ROOT" ] && [ ! -e "$NDM_DIR/001-r2o.sh" ]
echo 'Проверены оставшийся официальный init, повтор установки, сбой firewall и удаление без активного каталога'

# Отказ готовности после установки файлов интеграции должен откатить их
# собственным trap адаптера, не оставляя shim, hook и pending-транзакцию.
FAIL_ROOT=$TEMP/fail-opt/r2o
FAIL_INIT=$TEMP/fail-init-tree/opt/etc/init.d
FAIL_NDM=$TEMP/fail-ndm
FAIL_BUNDLE=$TEMP/fail-bundle
APPLY_CONFIG=$TEMP/apply.conf
mkdir -p "$TEMP/fail-opt" "$FAIL_NDM"
printf 'MODE=apply\nTG_ENABLED=0\n' > "$APPLY_CONFIG"
cp -R "$BUNDLE" "$FAIL_BUNDLE"
cat > "$FAIL_BUNDLE/router/S99r2o.shim" <<'EOF'
#!/bin/sh
case "${1:-}" in
    start) echo 'readiness fixture failed' >&2; exit 23 ;;
    update-health) exit 1 ;;
esac
exit 0
EOF
chmod 0755 "$FAIL_BUNDLE/router/S99r2o.shim"
if PATH="$TEST_BIN:$PATH" \
    R2O_DIR="$FAIL_ROOT" \
    R2O_INIT_DIR="$FAIL_INIT" \
    R2O_NDM_DIR="$FAIL_NDM" \
    R2O_CONFIG="$APPLY_CONFIG" \
    R2O_PLATFORM=local \
        sh "$ROOT/router/install.sh" "$FAIL_BUNDLE" r2o-fail-readiness testhost \
        >"$TEMP/fail-readiness.log" 2>&1; then
    echo 'установка скрыла отказ готовности' >&2
    exit 1
fi
grep -Fq 'readiness fixture failed' "$TEMP/fail-readiness.log" || {
    echo 'ошибка запуска не показана при отказе готовности' >&2
    cat "$TEMP/fail-readiness.log" >&2
    exit 1
}
[ ! -e "$FAIL_INIT/S99r2o" ] || { echo 'отказ готовности оставил shim' >&2; exit 1; }
[ ! -e "$FAIL_INIT/r2o-firewall-fw3-include.sh" ] ||
    { echo 'отказ готовности оставил fw3 include' >&2; exit 1; }
[ ! -e "$FAIL_NDM/001-r2o.sh" ] || { echo 'отказ готовности оставил NDM hook' >&2; exit 1; }
[ ! -e "$FAIL_ROOT/.integration" ] || { echo 'отказ готовности оставил pending-транзакцию' >&2; exit 1; }
[ ! -e "$TEMP/fail-init-tree" ] || { echo 'отказ установки оставил созданные каталоги интеграции' >&2; exit 1; }
echo 'Проверен откат файлов интеграции при отказе готовности'

# Удаление должно убирать и пустые каталоги, которые установщик создал сам.
CLEAN_PARENT=$TEMP/clean-parent
CLEAN_ROOT=$CLEAN_PARENT/opt/r2o
CLEAN_INIT=$CLEAN_PARENT/opt/etc/init.d
CLEAN_NDM=$TEMP/clean-ndm
CLEAN_RUNTIME=$TEMP/clean-runtime/r2o
mkdir -p "$CLEAN_PARENT" "$CLEAN_NDM"
R2O_DIR="$CLEAN_ROOT" R2O_INIT_DIR="$CLEAN_INIT" R2O_NDM_DIR="$CLEAN_NDM" \
R2O_OPENWRT_INIT_DIR="$TEMP/clean-openwrt-init.d" \
R2O_CONFIG="$OFF_CONFIG" R2O_PLATFORM=local R2O_RUNTIME_DIR="$CLEAN_RUNTIME" \
PATH="$TEST_BIN:$PATH" \
    sh "$ROOT/router/install.sh" "$BUNDLE" r2o-clean-install testhost ||
    { echo 'установка во вложенные создаваемые каталоги не удалась' >&2; exit 1; }
[ -x "$CLEAN_INIT/S99r2o" ] || { echo 'shim не установлен во вложенный каталог' >&2; exit 1; }
R2O_DIR="$CLEAN_ROOT" R2O_INIT_DIR="$CLEAN_INIT" R2O_NDM_DIR="$CLEAN_NDM" \
R2O_OPENWRT_INIT_DIR="$TEMP/clean-openwrt-init.d" \
R2O_CONFIG="$OFF_CONFIG" R2O_PLATFORM=local R2O_RUNTIME_DIR="$CLEAN_RUNTIME" \
PATH="$TEST_BIN:$PATH" \
    sh "$ROOT/router/uninstall.sh" --yes ||
    { echo 'удаление из вложенных каталогов не удалось' >&2; exit 1; }
[ ! -e "$CLEAN_ROOT" ] && [ ! -e "$CLEAN_INIT" ] &&
    [ ! -e "$CLEAN_PARENT/opt" ] && [ ! -e "$CLEAN_NDM/001-r2o.sh" ] ||
    { echo 'удаление оставило созданные установщиком каталоги' >&2; exit 1; }
echo 'Проверена очистка созданных установщиком каталогов при удалении'

mkdir "$TEMP/foreign-root"
printf 'данные владельца\n' > "$TEMP/foreign-root/config"
ln -s "$TEMP/foreign-root" "$INSTALL_ROOT"
if sh "$ROOT/router/install.sh" "$BUNDLE" r2o-install-symlink testhost ||
    sh "$ROOT/scripts/uninstall.sh" --yes; then
    echo 'принята символическая ссылка вместо каталога установки' >&2
    exit 1
fi
grep -Fxq 'данные владельца' "$TEMP/foreign-root/config"
rm "$INSTALL_ROOT"

# Предыдущие выпуски ещё не содержали помощника и аварийный комплект.
install_release r2o-without-uninstall-library
rm "$INSTALL_ROOT/releases/r2o-without-uninstall-library/router/integration.sh"
mv "$INSTALL_ROOT/.integration" "$TEMP/no-legacy-rescue"
sh "$ROOT/scripts/uninstall.sh" --yes
[ ! -e "$INSTALL_ROOT" ] && [ ! -e "$INIT_DIR/S99r2o" ]
install_release r2o-after-legacy-removal
sh "$ROOT/scripts/uninstall.sh" --yes
[ ! -e "$INSTALL_ROOT" ] && [ ! -e "$INIT_DIR/S99r2o" ]
echo 'Проверены удаление старого выпуска без помощника и повторная установка'

if [ -n "${R2O_OLD_INTEGRATION:-}" ]; then
    for location in active rescue; do
        release=r2o-install-old-$location
        sh "$ROOT/router/install.sh" "$BUNDLE" "$release" testhost
        active_router=$INSTALL_ROOT/releases/$release/router
        if [ "$location" = active ]; then
            cp "$R2O_OLD_INTEGRATION" "$active_router/integration.sh"
        else
            cp "$R2O_OLD_INTEGRATION" "$INSTALL_ROOT/.integration/integration.sh"
            mv "${active_router%/*}" "$TEMP/unavailable-$location"
        fi
        sh "$ROOT/scripts/uninstall.sh" --yes
        [ ! -e "$INSTALL_ROOT" ] && [ ! -e "$OPENWRT_INIT_DIR/r2o" ]
    done
    echo 'Проверено удаление предыдущего официального выпуска без stat'
fi
