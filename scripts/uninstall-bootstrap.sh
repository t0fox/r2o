#!/bin/sh
set -eu

UNINSTALL_SHA256='@UNINSTALL_SHA256@'
uninstaller=$(mktemp "${TMPDIR:-/tmp}/r2o-uninstall.XXXXXX")
trap 'rm -f "$uninstaller"' EXIT
trap 'exit 1' HUP INT TERM

# Старые сторожа ищут своё имя во всей командной строке. Передаём
# удалятор как файл, чтобы его текст не попадал в /proc/PID/cmdline.
if ! curl -qfsS --max-time 20 --max-filesize 131072 -o "$uninstaller" \
    "https://t0fox.github.io/r2o/uninstall-script?v=$UNINSTALL_SHA256" ||
    ! printf '%s  %s\n' "$UNINSTALL_SHA256" "$uninstaller" | sha256sum -c - >/dev/null 2>&1; then
    echo 'r2o: не удалось загрузить и проверить удалятор' >&2
    exit 1
fi

sh "$uninstaller" "$@"
