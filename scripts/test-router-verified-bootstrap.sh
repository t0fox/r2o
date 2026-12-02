#!/bin/sh
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work/scripts" "$work/bin" "$work/router"
cp "$ROOT/scripts/bootstrap.sh" "$ROOT/scripts/bootstrap-pins.py" \
    "$ROOT/scripts/uninstall.sh" "$ROOT/scripts/uninstall-bootstrap.sh" "$work/scripts/"
cp "$ROOT/router/integration.sh" "$ROOT/router/uninstall.sh" "$work/router/"
cat > "$work/scripts/install.sh" <<'SH'
#!/bin/sh
# BEGIN EMBEDDED OWNERSHIP CHECKS
# END EMBEDDED OWNERSHIP CHECKS
# BEGIN LEGACY ADAPTER
# END LEGACY ADAPTER
printf '%s\n' "$*" >> "$R2O_BOOTSTRAP_TEST/ran"
SH
printf '%s\n' '#!/bin/sh' 'echo не_должно_запуститься >&2' 'exit 95' > "$work/bad"
ref=0123456789abcdef0123456789abcdef01234567
python3 "$work/scripts/bootstrap-pins.py" --write
python3 "$work/scripts/bootstrap-pins.py" --pages "$ref" "$work/get"
python3 "$work/scripts/bootstrap-pins.py" --uninstall-pages "$work/uninstall"
cat > "$work/bin/curl" <<'SH'
#!/bin/sh
set -eu
while [ "$#" -gt 1 ]; do
    case "$1" in
        -o) output=$2; shift 2 ;;
        *) shift ;;
    esac
done
case "$1" in
    --version)
        [ "${R2O_TEST_NO_CURL:-0}" = 0 ] || [ -e "$R2O_BOOTSTRAP_TEST/curl-installed" ]
        exit
        ;;
    https://t0fox.github.io/r2o/get)
        [ "${R2O_TEST_NO_CURL:-0}" = 0 ] || [ -e "$R2O_BOOTSTRAP_TEST/curl-installed" ] || exit 127
        [ "${R2O_TEST_NO_CA:-0}" = 0 ] || [ -e "$R2O_BOOTSTRAP_TEST/ca-installed" ] || exit 77
        case "${R2O_TEST_DNS:-ok}" in
            always) echo 'curl: (6) Could not resolve host: t0fox.github.io' >&2; exit 6 ;;
            once)
                if [ ! -e "$R2O_BOOTSTRAP_TEST/dns-failed" ]; then
                    touch "$R2O_BOOTSTRAP_TEST/dns-failed"
                    exit 6
                fi
                ;;
        esac
        cat "$R2O_BOOTSTRAP_TEST/get"
        exit
        ;;
    https://t0fox.github.io/r2o/uninstall)
        [ "${R2O_TEST_UNINSTALL_RESPONSE:-ok}" = empty ] && exit 0
        cat "$R2O_BOOTSTRAP_TEST/uninstall"
        [ "${R2O_TEST_UNINSTALL_RESPONSE:-ok}" != incomplete ] || exit 18
        exit 0
        ;;
    https://t0fox.github.io/r2o/uninstall-script?v=*)
        case "${R2O_TEST_UNINSTALL_RESPONSE:-ok}" in
            missing) exit 22 ;;
            corrupt) printf '%s\n' 'touch "$R2O_BOOTSTRAP_TEST/unverified-ran"' > "${output:?}" ;;
            *) cp "$R2O_BOOTSTRAP_TEST/scripts/uninstall.sh" "${output:?}" ;;
        esac
        exit 0
        ;;
    https://raw.githubusercontent.com/*)
        [ "${R2O_TEST_OFFLINE:-0}" = 0 ] || exit 28
        url=$1 ;;
    https://bad.test/*)
        cp "$R2O_BOOTSTRAP_TEST/bad" "${output:?}"
        exit
        ;;
    https://bad-installer.test/*)
        case "$1" in
            */install.sh) cp "$R2O_BOOTSTRAP_TEST/bad" "${output:?}"; exit ;;
        esac
        url=${1#https://bad-installer.test/} ;;
    https://timeout.test/*) exit 28 ;;
    https://mirror.test/raw/https://*)
        url=${1#https://mirror.test/raw/} ;;
    https://ghfast.top/https://*)
        url=${1#https://ghfast.top/} ;;
    https://encoded.test/get?url=*)
        url=$(printf '%s' "${1#*?url=}" | sed 's/%3A/:/g; s!%2F!/!g') ;;
    *) exit 22 ;;
esac
case "$url" in
    */0123456789abcdef0123456789abcdef01234567/scripts/bootstrap.sh) cp "$R2O_BOOTSTRAP_TEST/scripts/bootstrap.sh" "${output:?}" ;;
    */0123456789abcdef0123456789abcdef01234567/scripts/install.sh) cp "$R2O_BOOTSTRAP_TEST/scripts/install.sh" "${output:?}" ;;
    *) exit 22 ;;
esac
SH
cat > "$work/bin/apk" <<'SH'
#!/bin/sh
printf 'apk %s\n' "$*" >> "$R2O_BOOTSTRAP_TEST/packages"
[ "${R2O_TEST_OPENWRT:-0}" = 1 ] &&
    touch "$R2O_BOOTSTRAP_TEST/curl-installed" "$R2O_BOOTSTRAP_TEST/ca-installed"
SH
cat > "$work/bin/opkg" <<'SH'
#!/bin/sh
printf 'opkg %s\n' "$*" >> "$R2O_BOOTSTRAP_TEST/packages"
[ "$1" != install ] || touch "$R2O_BOOTSTRAP_TEST/curl-installed" "$R2O_BOOTSTRAP_TEST/ca-installed"
SH
chmod 755 "$work/bin/"*
export PATH="$work/bin:$PATH" R2O_BOOTSTRAP_TEST="$work"
sh "$work/get" direct
R2O_TEST_OFFLINE=1 R2O_GITHUB_MIRRORS='https://timeout.test/ https://bad.test/ https://mirror.test/raw/{url}' sh "$work/get" raw
R2O_TEST_OFFLINE=1 R2O_GITHUB_MIRRORS='https://bad.test/ https://encoded.test/get?url={encoded_url}' sh "$work/get" encoded
R2O_TEST_OFFLINE=1 sh "$work/get" automatic
if R2O_TEST_OFFLINE=1 R2O_GITHUB_MIRRORS='https://bad.test/' sh "$work/get" invalid; then
    echo 'запуск с неверной суммой оказался успешным' >&2
    exit 1
fi
if R2O_TEST_OFFLINE=1 R2O_GITHUB_MIRRORS='https://bad-installer.test/' sh "$work/get" invalid; then
    echo 'установщик с неверной суммой оказался запущен' >&2
    exit 1
fi
entry=$(awk '
    /^### Установка по SSH$/ { section=1 }
    section && /^\x60\x60\x60sh$/ { code=1; next }
    code && /^\x60\x60\x60$/ { exit }
    code { print }
' "$ROOT/README.md")
[ -n "$entry" ]
[ "$(printf '%s\n' "$entry" | wc -l)" -eq 1 ]
R2O_TEST_OPENWRT=1 R2O_TEST_NO_CURL=1 sh -c "$entry"
rm "$work/curl-installed"
R2O_TEST_NO_CURL=1 sh -c "$entry"
rm "$work/ca-installed"
R2O_TEST_OPENWRT=1 R2O_TEST_NO_CA=1 sh -c "$entry"
packages_before=$(wc -l < "$work/packages")
R2O_TEST_DNS=once sh -c "$entry"
[ -e "$work/dns-failed" ]
[ "$(wc -l < "$work/packages")" -eq "$packages_before" ]
dns_status=0
R2O_TEST_DNS=always sh -c "$entry" > "$work/dns.log" 2>&1 || dns_status=$?
[ "$dns_status" -eq 6 ]
grep -Fq 'Could not resolve host: t0fox.github.io' "$work/dns.log"
[ "$(wc -l < "$work/ran")" -eq 8 ]
[ "$(sed -n '1,4p' "$work/ran")" = "$(printf 'direct\nraw\nencoded\nautomatic\n')" ]
grep -q '^apk -U add curl ca-bundle$' "$work/packages"
grep -q '^opkg install curl ca-bundle$' "$work/packages"
printf '%s\n' 'проверены команда README, обе платформы, две закреплённые суммы и резервные источники'

entry=$(awk '/^\(export .*t0fox\.github\.io\/r2o\/uninstall/{print; exit}' "$ROOT/README.md")
[ -n "$entry" ]
export R2O_DIR="$work/r2o" R2O_RUNTIME_DIR="$work/runtime/r2o"
export R2O_INIT_DIR="$work/init" R2O_OPENWRT_INIT_DIR="$work/openwrt-init" R2O_NDM_DIR="$work/ndm"
export TMPDIR="$work/downloads"
mkdir -p "$R2O_DIR/releases/test/router" "$TMPDIR"
printf 'R2O-RELEASE-SLOTS-1\ntest\n-\n' > "$R2O_DIR/release-slots"
cat > "$R2O_DIR/releases/test/router/S99r2o" <<'SH'
#!/bin/sh
set -eu
# Старый адаптер мог принять родительский sh -c за сторожа.
parent=$(awk '/^PPid:/ { print $2 }' "/proc/$$/status")
if tr '\000' ' ' < "/proc/$parent/cmdline" | grep -q 'r2o-telegram-watchdog.sh'; then
    exit 143
fi
printf '%s\n' "$1" >> "$R2O_BOOTSTRAP_TEST/uninstall-stop.log"
SH
chmod 755 "$R2O_DIR/releases/test/router/S99r2o"
for response in empty incomplete missing corrupt; do
    if R2O_TEST_UNINSTALL_RESPONSE="$response" sh -c "$entry" </dev/null > "$work/uninstall.log" 2>&1 ||
        grep -Fq '[y/N]' "$work/uninstall.log"; then
        echo 'удаление запустилось после неуспешной загрузки' >&2
        exit 1
    fi
    [ -d "$R2O_DIR" ]
    [ ! -e "$work/unverified-ran" ]
done

python3 - "$entry" <<'PY'
import os
from pathlib import Path
import pty
import subprocess
import sys

root = Path(os.environ["R2O_DIR"])
for answer, expected in ((b"\n", 1), (b"y\n", 0)):
    master, terminal = pty.openpty()
    try:
        os.write(master, answer)
        process = subprocess.run(["sh", "-c", sys.argv[1]], stdin=terminal,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
    finally:
        os.close(terminal)
        os.close(master)
    if b"[y/N]" not in process.stdout or process.returncode != expected or root.exists() != bool(expected):
        sys.stderr.buffer.write(process.stdout)
        raise SystemExit("команда из README не обработала подтверждение удаления")
PY
[ "$(cat "$work/uninstall-stop.log")" = stop ]
[ -z "$(ls -A "$TMPDIR")" ]
printf '%s\n' 'проверены запрос подтверждения, отмена, удаление и отказ при ошибке загрузки'
