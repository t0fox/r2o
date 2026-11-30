#!/bin/sh
# В обычном случае используется деинсталлятор активного выпуска.
set -eu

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

safe_dir() {
    [ -d "$1" ] && [ ! -L "$1" ] || return 1
    case "$(stat -c '%u:%a' "$1" 2>/dev/null)" in
        "$(id -u)":[0-7][0145][0145]) return 0 ;;
        *) return 1 ;;
    esac
}

safe_file() {
    [ -f "$1" ] && [ ! -L "$1" ] || return 1
    case "$(stat -c '%u:%h:%a' "$1" 2>/dev/null)" in
        "$(id -u)":1:[0-7][0145][0145]) return 0 ;;
        *) return 1 ;;
    esac
}

safe_dir "$ROOT" || { echo 'r2o uninstall: небезопасный каталог установки' >&2; exit 1; }
UNINSTALLER=
if safe_file "$ROOT/release-slots" &&
    [ "$(sed -n '1p' "$ROOT/release-slots")" = R2O-RELEASE-SLOTS-1 ]; then
    ACTIVE=$(sed -n '2p' "$ROOT/release-slots")
    case "$ACTIVE" in
        ''|.|..|*[!A-Za-z0-9._-]*) echo 'r2o uninstall: идентификатор активного выпуска повреждён' >&2; exit 1 ;;
    esac
    if safe_dir "$ROOT/releases" && safe_dir "$ROOT/releases/$ACTIVE" &&
        safe_dir "$ROOT/releases/$ACTIVE/router" &&
        safe_file "$ROOT/releases/$ACTIVE/router/uninstall.sh"; then
        UNINSTALLER=$ROOT/releases/$ACTIVE/router/uninstall.sh
    fi
fi

if { [ -z "$UNINSTALLER" ] || ! safe_file "${UNINSTALLER%/*}/integration.sh"; } &&
    safe_dir "$ROOT/.integration" &&
    safe_file "$ROOT/.integration/uninstall.sh" && safe_file "$ROOT/.integration/integration.sh"; then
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
    exec sh "$UNINSTALLER" --root "$ROOT" "$@" </dev/tty
fi
exec sh "$UNINSTALLER" --root "$ROOT" "$@"
