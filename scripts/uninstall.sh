#!/bin/sh
# В обычном случае используется деинсталлятор активного выпуска.
set -eu

if [ -x /opt/bin/opkg ]; then
    # Штатная консоль KeeneticOS не всегда добавляет команды Entware в PATH.
    export PATH="${PATH:-/usr/sbin:/usr/bin:/sbin:/bin}:/opt/bin:/opt/sbin:/opt/usr/bin:/opt/usr/sbin"
fi
ROOT=${R2O_DIR:-/opt/r2o}

case "$ROOT" in
    /*) ;;
    *) echo "r2o uninstall: каталог установки должен быть абсолютным" >&2; exit 1 ;;
esac
case "$ROOT" in
    /|*/..|*/../*|*/./*|*/.) echo "r2o uninstall: небезопасный каталог установки" >&2; exit 1 ;;
esac
[ "$(basename "$ROOT")" = r2o ] || { echo "r2o uninstall: каталог установки должен называться r2o" >&2; exit 1; }
if [ ! -e "$ROOT" ] && [ ! -L "$ROOT" ]; then
    echo "Каталог установки R2O уже отсутствует: $ROOT"
    exit 0
fi

# BEGIN EMBEDDED OWNERSHIP CHECKS
# Синхронизируется командой python3 scripts/bootstrap-pins.py --write.
INTEGRATION_OWNERSHIP_HELPERS=$(cat <<'R2O_OWNERSHIP'
integration_owned_path() (
    [ ! -L "$1" ] || return 1
    case "$2" in
        d) [ -d "$1" ] || return 1 ;;
        -) [ -f "$1" ] || return 1 ;;
        *) return 1 ;;
    esac
    # Штатный OpenWrt не включает stat. У ls -ldn нужны только права, число ссылок и UID.
    integration_metadata=$(LC_ALL=C ls -ldn -- "$1") || return 1
    read -r integration_mode integration_links integration_uid _ <<EOF
$integration_metadata
EOF
    [ "$integration_uid" = "$(id -u)" ] || return 1
    case "$integration_mode" in "$2"????-??-?*) ;; *) return 1 ;; esac
    [ "$2" = d ] || [ "$integration_links" = 1 ]
)

integration_regular() { integration_owned_path "$1" -; }
integration_directory() { integration_owned_path "$1" d; }

integration_same_file() (
    if integration_identity=$(stat -Lc '%d:%i' "$1" 2>/dev/null) &&
        integration_other_identity=$(stat -Lc '%d:%i' "$2" 2>/dev/null); then
        [ -n "$integration_identity" ] && [ "$integration_identity" = "$integration_other_identity" ]
    else
        # BusyBox OpenWrt сравнивает устройство и inode через test -ef.
        # shellcheck disable=SC3013
        [ "$1" -ef "$2" ] 2>/dev/null
    fi
)
R2O_OWNERSHIP
)
eval "$INTEGRATION_OWNERSHIP_HELPERS"
# END EMBEDDED OWNERSHIP CHECKS

# BEGIN LEGACY ADAPTER
integration_run_adapter() (
    integration_adapter=$1
    shift
    integration_library=${integration_adapter%/*}/integration.sh
    if ! stat -c '%u:%a' "$integration_adapter" >/dev/null 2>&1 &&
        integration_regular "$integration_library" &&
        integration_hash=$(sha256sum "$integration_library"); then
        # Старые официальные выпуски требуют stat. Подменяем только проверки в частной копии.
        case "${integration_hash%% *}" in
            da600dea6667d5aafc16d77c3869026cbed864c446160b58173df131d0a3a03f|\
            a09fb7aced625965484e5d27069dee0a071fa680799bb9066651a4b5fec3eca0|\
            b42376413b552d2f1ea210a184b8cb958643e36f20b0f4a672038da0d5830288)
                integration_name=${integration_adapter##*/}
                if [ "$integration_name" = install.sh ]; then
                    adapter_hash=$(sha256sum "$integration_adapter") || return 1
                    if [ "${adapter_hash%% *}" != 6956305cc60e55e9379837e67cfb30f226d143606bc6ebdd70a851d9260271c2 ]; then
                        exec sh "$integration_adapter" "$@"
                    fi
                fi
                integration_compat=$(mktemp -d "${TMPDIR:-/tmp}/r2o-adapter.XXXXXX") || return 1
                trap 'rm -rf "$integration_compat"' EXIT
                { cat "$integration_library" && printf '\n%s\n' "$INTEGRATION_OWNERSHIP_HELPERS"; } \
                    > "$integration_compat/integration.sh" || return 1
                if [ "$integration_name" = install.sh ]; then
                    # Оставляем проверенный пакет на месте, перенаправляем только загрузку помощника.
                    sed 's|^\. "\$BUNDLE/router/integration\.sh"$|. "$R2O_LEGACY_INTEGRATION"|' \
                        "$integration_adapter" > "$integration_compat/install.sh" &&
                        grep -Fxq '. "$R2O_LEGACY_INTEGRATION"' "$integration_compat/install.sh" || return 1
                else
                    cp "$integration_adapter" "$integration_compat/uninstall.sh" || return 1
                fi
                R2O_LEGACY_INTEGRATION=$integration_compat/integration.sh \
                    sh "$integration_compat/$integration_name" "$@"
                return $? ;;
        esac
    fi
    exec sh "$integration_adapter" "$@"
)
# END LEGACY ADAPTER

integration_directory "$ROOT" || { echo 'r2o uninstall: небезопасный каталог установки' >&2; exit 1; }
UNINSTALLER=
if integration_regular "$ROOT/release-slots" &&
    [ "$(sed -n '1p' "$ROOT/release-slots")" = R2O-RELEASE-SLOTS-1 ]; then
    ACTIVE=$(sed -n '2p' "$ROOT/release-slots")
    case "$ACTIVE" in
        ''|.|..|*[!A-Za-z0-9._-]*) echo 'r2o uninstall: идентификатор активного выпуска повреждён' >&2; exit 1 ;;
    esac
    if integration_directory "$ROOT/releases" && integration_directory "$ROOT/releases/$ACTIVE" &&
        integration_directory "$ROOT/releases/$ACTIVE/router" &&
        integration_regular "$ROOT/releases/$ACTIVE/router/uninstall.sh" &&
        integration_regular "$ROOT/releases/$ACTIVE/router/integration.sh"; then
        UNINSTALLER=$ROOT/releases/$ACTIVE/router/uninstall.sh
    fi
fi

if [ -z "$UNINSTALLER" ] &&
    integration_directory "$ROOT/.integration" &&
    integration_regular "$ROOT/.integration/uninstall.sh" && integration_regular "$ROOT/.integration/integration.sh"; then
    UNINSTALLER=$ROOT/.integration/uninstall.sh
fi
[ -n "$UNINSTALLER" ] || {
    echo 'r2o uninstall: деинсталлятор недоступен; данные установки сохранены' >&2
    exit 1
}
[ ! -L "$UNINSTALLER" ] && [ -f "$UNINSTALLER" ] || {
    echo "r2o uninstall: деинсталлятор активного выпуска отсутствует или является ссылкой" >&2
    exit 1
}

if [ ! -t 0 ] && ( : </dev/tty ) 2>/dev/null; then
    integration_run_adapter "$UNINSTALLER" --root "$ROOT" "$@" </dev/tty
else
    integration_run_adapter "$UNINSTALLER" --root "$ROOT" "$@"
fi
