#!/bin/sh
set -eu

BUNDLE=${1:?использование: install.sh КАТАЛОГ ИД_ВЫПУСКА АРХИТЕКТУРА}
RELEASE_ID=${2:?использование: install.sh КАТАЛОГ ИД_ВЫПУСКА АРХИТЕКТУРА}
ARCH=${3:?использование: install.sh КАТАЛОГ ИД_ВЫПУСКА АРХИТЕКТУРА}
case "$RELEASE_ID" in .|..|*[!A-Za-z0-9._-]*) exit 2 ;; esac
case "$ARCH" in .|..|*[!A-Za-z0-9._-]*) exit 2 ;; esac
ROOT=${R2O_DIR:-/opt/r2o}
INIT_DIR=${R2O_INIT_DIR:-/opt/etc/init.d}
NDM_DIR=${R2O_NDM_DIR:-/opt/etc/ndm/netfilter.d}
OPENWRT_INIT_DIR=${R2O_OPENWRT_INIT_DIR:-/etc/init.d}
NDM_HOOK=$NDM_DIR/001-r2o.sh
INIT_SHIM=$INIT_DIR/S99r2o
FW3_INCLUDE=$INIT_DIR/r2o-firewall-fw3-include.sh
OPENWRT_SERVICE=$OPENWRT_INIT_DIR/r2o
MANAGER=$BUNDLE/builds/r2o-manager-linux-$ARCH

[ ! -L "$BUNDLE/router" ] && [ ! -L "$BUNDLE/router/integration.sh" ] &&
    [ -f "$BUNDLE/router/integration.sh" ] || { echo 'в выпуске нет проверки файлов интеграции' >&2; exit 2; }
# shellcheck source=router/integration.sh
. "$BUNDLE/router/integration.sh"

check_owned_file() (
    destination=$1
    source=$2
    relative_file=$3
    if [ -e "$destination" ] || [ -L "$destination" ]; then
        if ! integration_regular "$destination"; then
            echo "файл интеграции занят небезопасным объектом: $destination" >&2
            exit 2
        fi
        if ! integration_matches "$destination" "$relative_file" "$source"; then
            echo "чужой файл интеграции сохранён: $destination" >&2
            exit 2
        fi
    fi
)

prepare_ndm_hook_directory() (
    integration_directory "$NDM_DIR" && return 0
    case "$NDM_DIR" in */opt/etc/ndm/netfilter.d) ;; *) return 1 ;; esac
    [ ! -L "$NDM_DIR" ] && [ -d "$NDM_DIR" ] || return 1
    ndm_parent=${NDM_DIR%/*}
    etc_parent=${ndm_parent%/*}
    integration_directory "$ndm_parent" && integration_directory "$etc_parent" &&
        integration_directory "${etc_parent%/*}" || return 1
    ndm_metadata=$(LC_ALL=C ls -ldn -- "$NDM_DIR") || return 1
    read -r ndm_mode _ndm_links ndm_uid _ <<EOF
$ndm_metadata
EOF
    case "$ndm_mode" in drwxr-xr-x|drwxrwxr-x) ;; *) return 1 ;; esac
    installer_uid=$(id -u) || return 1
    if [ "$ndm_uid" != "$installer_uid" ]; then
        [ "$installer_uid" = 0 ] || return 1
        # Родительские каталоги защищены, поэтому прежний владелец не может подменить путь.
        chown 0:0 "$NDM_DIR" || return 1
    fi
    # NDM запускает эти скрипты от root. Защищаем каталог перед установкой хука.
    chmod g-w "$NDM_DIR" && integration_directory "$NDM_DIR" || return 1
    echo "r2o: восстановлены владелец и права каталога хуков NDM: $NDM_DIR"
)

# shellcheck disable=SC2015 # fail unless both validations succeed
[ -d "$BUNDLE" ] && [ ! -L "$BUNDLE" ] || { echo "каталог выпуска должен быть обычным каталогом" >&2; exit 2; }
# shellcheck disable=SC2015 # fail unless both validations succeed
[ -x "$MANAGER" ] && [ ! -L "$MANAGER" ] || { echo "в выпуске нет исполняемого менеджера для $ARCH" >&2; exit 2; }
# shellcheck disable=SC2015 # fail unless both required files exist
[ -f "$BUNDLE/router/S99r2o.shim" ] && [ -f "$BUNDLE/router/r2o-firewall-fw3-include.sh" ] \
    && [ -f "$BUNDLE/router/r2o-policy-mark.sh" ] && [ -f "$BUNDLE/router/config.default" ] || {
    echo "в выпуске отсутствуют файлы адаптера роутера" >&2
    exit 2
}
[ -f "$BUNDLE/router/select-panel-ip.sh" ] && [ ! -L "$BUNDLE/router/select-panel-ip.sh" ] || {
    echo "в выпуске отсутствует выбор безопасного LAN-адреса панели" >&2
    exit 2
}
if [ -L "$BUNDLE/router/001-r2o.sh" ] || [ ! -f "$BUNDLE/router/001-r2o.sh" ] \
    || [ -L "$BUNDLE/router/r2o-ppe-deoffload.sh" ] || [ ! -f "$BUNDLE/router/r2o-ppe-deoffload.sh" ]; then
    echo "в выпуске отсутствует адаптер NDM или PPE" >&2
    exit 2
fi
LEGACY_RT_REMOVAL=$BUNDLE/router/r2o-remove-legacy-rt.sh
if [ -L "$LEGACY_RT_REMOVAL" ] || [ ! -f "$LEGACY_RT_REMOVAL" ] || [ ! -x "$LEGACY_RT_REMOVAL" ]; then
    echo 'в выпуске отсутствует средство миграции прежнего RuTracker' >&2
    exit 2
fi

PLATFORM=${R2O_PLATFORM:-}
if [ -z "$PLATFORM" ] && [ -f "${R2O_OPENWRT_RELEASE:-/etc/openwrt_release}" ] &&
    ! { [ -d /opt/etc/ndm ] && [ -x /opt/bin/opkg ]; }; then
    PLATFORM=openwrt
fi

if [ -e "$ROOT" ] || [ -L "$ROOT" ]; then
    if ! integration_directory "$ROOT"; then
        echo "каталог установки должен быть обычным каталогом: $ROOT" >&2
        exit 2
    fi
fi
if [ -d "$INIT_DIR" ] && [ ! -L "$INIT_DIR" ]; then
    integration_prepare_directory "$INIT_DIR" >/dev/null 2>&1 || true
fi
if [ "$PLATFORM" = openwrt ]; then
    for integration_parent in "$OPENWRT_INIT_DIR" "${R2O_OPENWRT_RC_DIR:-/etc/rc.d}"; do
        if [ -d "$integration_parent" ] && [ ! -L "$integration_parent" ]; then
            integration_prepare_directory "$integration_parent" >/dev/null 2>&1 || true
        fi
    done
fi
integration_restore || { echo 'не удалось восстановить предыдущую запись файлов интеграции' >&2; exit 2; }
if [ -e "$INIT_DIR" ] || [ -L "$INIT_DIR" ]; then
    if [ -L "$INIT_DIR" ] || [ ! -d "$INIT_DIR" ]; then
        echo "каталог автозапуска должен быть обычным каталогом: $INIT_DIR" >&2
        exit 2
    fi
fi
check_owned_file "$INIT_SHIM" "$BUNDLE/router/S99r2o.shim" S99r2o.shim
check_owned_file "$FW3_INCLUDE" "$BUNDLE/router/r2o-firewall-fw3-include.sh" r2o-firewall-fw3-include.sh
if [ -e "$ROOT/releases" ] || [ -L "$ROOT/releases" ]; then
    if [ -L "$ROOT/releases" ] || [ ! -d "$ROOT/releases" ]; then
        echo "каталог выпусков должен быть обычным каталогом: $ROOT/releases" >&2
        exit 2
    fi
fi

INSTALL_NDM_HOOK=0
if [ -e "$NDM_DIR" ] || [ -L "$NDM_DIR" ]; then
    if [ -L "$NDM_DIR" ] || [ ! -d "$NDM_DIR" ]; then
        echo "каталог NDM должен быть обычным каталогом" >&2
        exit 2
    fi
    check_owned_file "$NDM_HOOK" "$BUNDLE/router/001-r2o.sh" 001-r2o.sh
    INSTALL_NDM_HOOK=1
fi

if [ "$PLATFORM" = keenetic ] && [ "$INSTALL_NDM_HOOK" = 1 ]; then
    prepare_ndm_hook_directory || {
        echo "небезопасный каталог хуков NDM: $NDM_DIR; требуется каталог root без записи для группы и остальных" >&2
        exit 2
    }
elif [ "$INSTALL_NDM_HOOK" = 1 ]; then
    integration_prepare_directory "$NDM_DIR" || {
        echo "небезопасный каталог интеграции: $NDM_DIR" >&2
        exit 2
    }
fi
if [ "$PLATFORM" = openwrt ]; then
    if [ -L "$OPENWRT_INIT_DIR" ] || [ ! -d "$OPENWRT_INIT_DIR" ]; then
        echo "каталог служб OpenWrt должен быть обычным каталогом: $OPENWRT_INIT_DIR" >&2
        exit 2
    fi
    integration_prepare_directory "$OPENWRT_INIT_DIR" || {
        echo "небезопасный каталог служб OpenWrt: $OPENWRT_INIT_DIR; требуется каталог root без записи для группы и остальных" >&2
        exit 2
    }
    integration_rc=${R2O_OPENWRT_RC_DIR:-/etc/rc.d}
    if integration_exists "$integration_rc"; then
        integration_prepare_directory "$integration_rc" || {
            echo "небезопасный каталог автозапуска OpenWrt: $integration_rc; требуется каталог root без записи для группы и остальных" >&2
            exit 2
        }
    fi
    check_owned_file "$OPENWRT_SERVICE" "$BUNDLE/router/openwrt-init" openwrt-init
    integration_check_rc_links "$OPENWRT_SERVICE" || exit 2
fi

INSTALL_LOCAL=1
CURRENT=
SLOTS=$ROOT/release-slots
if [ -e "$SLOTS" ] || [ -L "$SLOTS" ]; then
    if [ -L "$SLOTS" ] || [ ! -f "$SLOTS" ] \
        || [ "$(sed -n '1p' "$SLOTS")" != R2O-RELEASE-SLOTS-1 ]; then
        echo "файл активного выпуска небезопасен или повреждён: $SLOTS" >&2
        exit 2
    fi
    CURRENT=$(sed -n '2p' "$SLOTS")
    case "$CURRENT" in ''|.|..|*[!A-Za-z0-9._-]*) echo "идентификатор активного выпуска повреждён" >&2; exit 2 ;; esac
    if [ "$CURRENT" = "$RELEASE_ID" ]; then
        ACTIVE_BUNDLE=$ROOT/releases/$RELEASE_ID
        if [ -L "$ACTIVE_BUNDLE" ] || [ ! -d "$ACTIVE_BUNDLE" ] \
            || [ -L "$ACTIVE_BUNDLE/release-architecture" ] \
            || [ ! -f "$ACTIVE_BUNDLE/release-architecture" ] \
            || [ "$(cat "$ACTIVE_BUNDLE/release-architecture")" != "$ARCH" ]; then
            echo "активный выпуск $RELEASE_ID не соответствует ABI $ARCH" >&2
            exit 2
        fi
        INSTALL_LOCAL=0
    fi
fi

# Миграция нужна и после оборванной установки, когда служба ещё не запускается.
R2O_DIR=$ROOT R2O_CONFIG=${R2O_CONFIG:-$ROOT/config} "$LEGACY_RT_REMOVAL"

# Запоминаем созданные установщиком каталоги: при сбое их нужно убрать,
# а после успешной установки список понадобится uninstall.sh.
ROOT_CREATED=0
if ! integration_exists "$ROOT"; then
    ROOT_CREATED=1
fi
INIT_DIR_CREATED=0
INIT_CREATED_TOP=
if ! integration_exists "$INIT_DIR"; then
    INIT_DIR_CREATED=1
    INIT_CREATED_TOP=$INIT_DIR
    integration_probe=${INIT_DIR%/*}
    while [ -n "$integration_probe" ] && [ "$integration_probe" != "/" ] &&
        [ ! -e "$integration_probe" ] && [ ! -L "$integration_probe" ]; do
        INIT_CREATED_TOP=$integration_probe
        integration_probe=${integration_probe%/*}
    done
fi

INTEGRATION_CREATED=0
INTEGRATION_STAGE=
INTEGRATION_PENDING=$ROOT/.integration/pending
INTEGRATION_ACTIVE=0
INSTALL_STARTED=0
install_integration_exit() {
    result=$?
    trap - EXIT HUP INT TERM
    if [ "$result" -ne 0 ] && [ "$INTEGRATION_ACTIVE" = 1 ]; then
        if [ "$INSTALL_STARTED" = 1 ] && integration_regular "$INIT_SHIM" &&
            cmp -s "$INIT_SHIM" "$INTEGRATION_PENDING/S99r2o.shim.new"; then
            "$INIT_SHIM" stop || echo 'r2o: пробный выпуск не подтвердил остановку' >&2
        fi
        if ! integration_restore; then
            echo 'r2o: резервные файлы интеграции сохранены для повторного восстановления' >&2
        elif [ "$INSTALL_LOCAL" = 1 ] && [ -n "$CURRENT" ] &&
            [ "$(sed -n '2p' "$SLOTS" 2>/dev/null)" = "$RELEASE_ID" ] &&
            [ "$(sed -n '3p' "$SLOTS" 2>/dev/null)" = "$CURRENT" ]; then
            if "$MANAGER" rollback --root "$ROOT"; then
                "$INIT_SHIM" start || echo 'r2o: прежний выпуск не подтвердил запуск' >&2
                "$MANAGER" compact-rollback --root "$ROOT" ||
                    echo 'r2o: не удалось убрать неудачный выпуск' >&2
            else
                echo 'r2o: не удалось вернуть прежний выпуск' >&2
            fi
        fi
    fi
    if [ -n "$INTEGRATION_STAGE" ] && [ -d "$INTEGRATION_STAGE" ]; then
        rm -rf "$INTEGRATION_STAGE"
    fi
    if [ "$result" -ne 0 ] && [ "$INTEGRATION_CREATED" = 1 ]; then
        rmdir "$ROOT/.integration" 2>/dev/null || true
    fi
    if [ "$result" -ne 0 ] && [ "$ROOT_CREATED" = 1 ]; then
        rmdir "$ROOT" 2>/dev/null || true
    fi
    if [ "$result" -ne 0 ] && [ "$INIT_DIR_CREATED" = 1 ]; then
        integration_parent=$INIT_DIR
        while :; do
            rmdir "$integration_parent" 2>/dev/null || break
            [ "$integration_parent" != "$INIT_CREATED_TOP" ] || break
            integration_parent=${integration_parent%/*}
            [ -n "$integration_parent" ] || break
        done
    fi
    exit "$result"
}
trap install_integration_exit EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# Создаём с безопасным umask даже при нетипичных настройках оболочки.
(umask 022; mkdir -p "$ROOT" "$INIT_DIR")
integration_directory "$ROOT" || { echo "небезопасный каталог установки: $ROOT" >&2; exit 2; }
integration_prepare_directory "$INIT_DIR" || {
    echo "небезопасный каталог интеграции: $INIT_DIR" >&2
    exit 2
}
if ! integration_exists "$ROOT/.integration"; then
    (umask 077; mkdir "$ROOT/.integration")
    INTEGRATION_CREATED=1
fi
integration_directory "$ROOT/.integration" || { echo 'небезопасный каталог файлов интеграции' >&2; exit 2; }
INTEGRATION_STAGE=$(mktemp -d "$ROOT/.integration/.stage.XXXXXX")

INTEGRATION_FILES='S99r2o.shim r2o-firewall-fw3-include.sh'
[ "$INSTALL_NDM_HOOK" != 1 ] || INTEGRATION_FILES="$INTEGRATION_FILES 001-r2o.sh"
[ "$PLATFORM" != openwrt ] || INTEGRATION_FILES="$INTEGRATION_FILES openwrt-init"
for name in $INTEGRATION_FILES; do
    destination=$(integration_destination "$name")
    source=$BUNDLE/router/$name
    integration_prepare_directory "${destination%/*}" ||
        { echo "небезопасный каталог интеграции: ${destination%/*}" >&2; exit 2; }
    integration_regular "$source" ||
        { echo "небезопасный файл в распакованном выпуске: $source" >&2; exit 2; }
    check_owned_file "$destination" "$source" "$name"
    if integration_exists "$destination"; then
        cp -p "$destination" "$INTEGRATION_STAGE/$name.old"
    fi
    printf '%s\n' "$destination" > "$INTEGRATION_STAGE/$name.path"
    cp "$source" "$INTEGRATION_STAGE/$name.new"
    chmod 0755 "$INTEGRATION_STAGE/$name.new"
done
if [ "$PLATFORM" = openwrt ]; then
    integration_check_rc_links "$OPENWRT_SERVICE" "$INTEGRATION_STAGE" || exit 2
fi
printf '%s\n' "$$" > "$INTEGRATION_STAGE/pid"
integration_process_start "$$" > "$INTEGRATION_STAGE/start"
cat /proc/sys/kernel/random/boot_id > "$INTEGRATION_STAGE/boot"
sync -f "$INTEGRATION_STAGE"
mv -T "$INTEGRATION_STAGE" "$INTEGRATION_PENDING"
INTEGRATION_ACTIVE=1
sync -f "$ROOT/.integration"

if [ "$INSTALL_LOCAL" = 1 ]; then
    integration_activate_bundle "$MANAGER" install-local --root "$ROOT" --bundle "$BUNDLE" \
        --release-id "$RELEASE_ID" --architecture "$ARCH"
else
    echo "r2o: выпуск $RELEASE_ID уже активен; восстанавливаю конфигурацию и интеграцию служб"
fi

DONOR_CONFIG=${R2O_DONOR_CONFIG:-}
if [ -n "$DONOR_CONFIG" ] && [ -f "$DONOR_CONFIG" ]; then
    CONFIG_INIT_RESULT=$("$MANAGER" config-init --root "$ROOT" --defaults "$BUNDLE/router/config.default" \
        --donor-config "$DONOR_CONFIG"
    )
else
    CONFIG_INIT_RESULT=$("$MANAGER" config-init --root "$ROOT" --defaults "$BUNDLE/router/config.default")
fi
printf '%s\n' "$CONFIG_INIT_RESULT"

# On first install, convert only the loopback template to a
# private router address. Explicit owner-managed PANEL_LISTEN values survive.
PANEL_LISTEN_CURRENT=$(sed -n 's/^PANEL_LISTEN=//p' "$ROOT/config" | tail -n 1)
if [ "$PANEL_LISTEN_CURRENT" = "127.0.0.1:8090" ]; then
    PANEL_LAN_IP=$(ip -4 -o addr show scope global 2>/dev/null |
        sh "$BUNDLE/router/select-panel-ip.sh") || {
        echo "r2o: не удалось определить LAN-адрес панели" >&2
        exit 1
    }
    [ -n "$PANEL_LAN_IP" ] || {
        echo "r2o: не найден частный LAN IPv4-адрес; панель не будет выставлена в интернет" >&2
        exit 1
    }
    PANEL_CONFIG_TMP=$(mktemp "$ROOT/.config.panel.XXXXXX")
    if ! sed "s|^PANEL_LISTEN=.*|PANEL_LISTEN=$PANEL_LAN_IP:8090|" \
        "$ROOT/config" > "$PANEL_CONFIG_TMP"; then
        rm -f "$PANEL_CONFIG_TMP"
        echo "r2o: не удалось подготовить LAN-адрес панели" >&2
        exit 1
    fi
    chmod 0600 "$PANEL_CONFIG_TMP"
    mv -f "$PANEL_CONFIG_TMP" "$ROOT/config"
    echo "r2o: панель доступна в LAN: http://$PANEL_LAN_IP:8090/"
fi

STATE_DIR=$(printf '%s\n' "$CONFIG_INIT_RESULT" | sed -n 's/.*"state_dir":"\([^"]*\)".*/\1/p')
DONOR_STATE_DIR=$(printf '%s\n' "$CONFIG_INIT_RESULT" | sed -n 's/.*"donor_state_dir":"\([^"]*\)".*/\1/p')
DONOR_STATE_DIR=${DONOR_STATE_DIR:-}
DONOR_CATALOG=${R2O_DONOR_CATALOG:-}
if [ -z "$DONOR_CATALOG" ] && [ -n "$DONOR_STATE_DIR" ]; then
    DONOR_CATALOG=$DONOR_STATE_DIR/catalog.json
fi
if [ -n "${R2O_TARGET_CATALOG:-}" ]; then
    TARGET_CATALOG=$R2O_TARGET_CATALOG
elif [ -n "$STATE_DIR" ]; then
    TARGET_CATALOG=$STATE_DIR/catalog.json
else
    TARGET_CATALOG=
fi
if [ -n "$TARGET_CATALOG" ] && [ -n "$DONOR_CATALOG" ] && [ -f "$DONOR_CATALOG" ] && [ ! -e "$TARGET_CATALOG" ]; then
    if ! "$MANAGER" exec --root "$ROOT" --component r2o-controller -- \
        --import-donor-catalog "$DONOR_CATALOG" "$TARGET_CATALOG"; then
        echo "r2o: каталог донора не перенесён; исходный файл сохранён" >&2
    fi
fi
for name in $INTEGRATION_FILES; do
    destination=$(integration_destination "$name")
    check_owned_file "$destination" "$BUNDLE/router/$name" "$name"
    if [ -f "$INTEGRATION_PENDING/$name.old" ]; then
        cmp -s "$INTEGRATION_PENDING/$name.old" "$destination" ||
            { echo "файл интеграции изменился во время установки: $destination" >&2; exit 2; }
    elif integration_exists "$destination"; then
        echo "файл интеграции появился во время установки: $destination" >&2
        exit 2
    fi
    integration_replace "$INTEGRATION_PENDING/$name.new" "$destination"
done

if [ "$PLATFORM" = openwrt ]; then
    "$OPENWRT_SERVICE" enable
fi

# При MODE=off служба обязана остаться
# остановленной. Установка при этом успешна, поэтому код возврата не
# пробрасываем; для рабочих режимов ошибка запуска остаётся фатальной.
INSTALL_CONFIG=${R2O_CONFIG:-$ROOT/config}
INSTALL_MODE=$(sed -n 's/^MODE=//p' "$INSTALL_CONFIG" | tail -n 1)
if integration_exists "$ROOT/.integration/stopped"; then
    integration_regular "$ROOT/.integration/stopped" ||
        { echo 'небезопасная запись остановки' >&2; exit 2; }
    rm -f "$ROOT/.integration/stopped"
fi
INSTALL_STARTED=1
if [ "$INSTALL_MODE" = off ]; then
    "$INIT_SHIM" start || true
else
    "$INIT_SHIM" start
    integration_wait_install_health "$INIT_SHIM"
fi
for name in $INTEGRATION_FILES; do
    integration_record "$INTEGRATION_PENDING/$name.new" "$name"
done
integration_save_recovery "$BUNDLE/router" "$ROOT/releases/$RELEASE_ID/builds" "$ARCH"
touch "$INTEGRATION_PENDING/committed"
sync -f "$INTEGRATION_PENDING"
integration_restore
INTEGRATION_ACTIVE=0
if [ "$INIT_DIR_CREATED" = 1 ]; then
    integration_dir=$INIT_DIR
    (
        umask 022
        while :; do
            printf '%s\n' "$integration_dir"
            [ "$integration_dir" != "$INIT_CREATED_TOP" ] || break
            integration_dir=${integration_dir%/*}
            case "$integration_dir" in /*) ;; *) break ;; esac
        done
    ) >> "$ROOT/.integration-created-dirs" ||
        echo 'r2o: не удалось сохранить список созданных каталогов интеграции' >&2
fi
if [ "$INSTALL_MODE" != off ]; then
    # enable ставит автозапуск на следующую загрузку. Для текущей загрузки нужен экземпляр procd.
    if [ "$PLATFORM" = openwrt ] && ! "$OPENWRT_SERVICE" running boot >/dev/null 2>&1; then
        "$OPENWRT_SERVICE" start || echo 'r2o: не удалось запустить супервизор OpenWrt' >&2
    fi
    INSTALL_PREVIOUS=$(sed -n '3p' "$SLOTS")
    if [ -n "$INSTALL_PREVIOUS" ] && [ "$INSTALL_PREVIOUS" != - ] \
        && "$INIT_SHIM" update-health >/dev/null 2>&1; then
        "$MANAGER" compact-rollback --root "$ROOT" || echo 'r2o: резервный слот сохранён в исходном виде' >&2
    fi
fi
