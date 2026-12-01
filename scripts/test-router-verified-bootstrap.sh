#!/bin/sh
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work/scripts" "$work/bin" "$work/router"
cp "$ROOT/scripts/bootstrap.sh" "$ROOT/scripts/bootstrap-pins.py" "$ROOT/scripts/uninstall.sh" "$work/scripts/"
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
    --version) exit 0 ;;
    https://t0fox.github.io/r2o/get)
        cat "$R2O_BOOTSTRAP_TEST/get"
        exit
        ;;
    https://t0fox.github.io/r2o/uninstall)
        [ "${R2O_TEST_UNINSTALL_RESPONSE:-ok}" = empty ] && exit 0
        cp "$R2O_BOOTSTRAP_TEST/scripts/uninstall.sh" "${output:?}"
        [ "${R2O_TEST_UNINSTALL_RESPONSE:-ok}" = ok ] || exit 18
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
[ "${R2O_TEST_OPENWRT:-0}" = 1 ]
SH
cat > "$work/bin/opkg" <<'SH'
#!/bin/sh
printf 'opkg %s\n' "$*" >> "$R2O_BOOTSTRAP_TEST/packages"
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
entry=$(awk '/^\(apk .*t0fox\.github\.io\/r2o\/get/{print; exit}' "$ROOT/README.md")
[ -n "$entry" ]
R2O_TEST_OPENWRT=1 sh -c "$entry"
sh -c "$entry"
[ "$(wc -l < "$work/ran")" -eq 6 ]
[ "$(sed -n '1,4p' "$work/ran")" = "$(printf 'direct\nraw\nencoded\nautomatic\n')" ]
grep -q '^apk -U add curl ca-bundle$' "$work/packages"
grep -q '^opkg install curl ca-bundle$' "$work/packages"
printf '%s\n' 'проверены команда README, обе платформы, две закреплённые суммы и резервные источники'

entry=$(awk '/^\(export .*t0fox\.github\.io\/r2o\/uninstall/{print; exit}' "$ROOT/README.md")
[ -n "$entry" ]
export R2O_DIR="$work/r2o" R2O_RUNTIME_DIR="$work/runtime/r2o"
export R2O_INIT_DIR="$work/init" R2O_OPENWRT_INIT_DIR="$work/openwrt-init" R2O_NDM_DIR="$work/ndm"
mkdir -p "$R2O_DIR/.integration"
printf 'R2O-RELEASE-SLOTS-1\ntest\n-\n' > "$R2O_DIR/release-slots"
printf '%s\n' R2O-INTEGRATION-STOPPED-1 > "$R2O_DIR/.integration/stopped"
for response in empty incomplete; do
    if R2O_TEST_UNINSTALL_RESPONSE="$response" sh -c "$entry" </dev/null > "$work/uninstall.log" 2>&1 ||
        grep -Fq '[y/N]' "$work/uninstall.log"; then
        echo 'удаление запустилось после неуспешной загрузки' >&2
        exit 1
    fi
    [ -d "$R2O_DIR" ]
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
printf '%s\n' 'проверены запрос подтверждения, отмена, удаление и отказ при ошибке загрузки'
