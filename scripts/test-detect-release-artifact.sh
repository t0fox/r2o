#!/bin/sh
# Проверить наличие и запуск r2o-detect и r2o-controller в архиве выпуска.
#
# Бинарники собираются для текущей системы. Имя mipsel используется
# для проверки структуры архива. Проверки ABI запускаются отдельно.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
CARGO=${CARGO:-cargo}
TMPDIR=${TMPDIR:-/tmp}

TEMP=$(mktemp -d "$TMPDIR/r2o-detect-artifact.XXXXXX")
trap 'rm -rf -- "$TEMP"' EXIT HUP INT TERM
BUILDS="$TEMP/builds"
OUT="$TEMP/out"
UNPACK="$TEMP/unpack"
mkdir -p "$BUILDS" "$OUT" "$UNPACK"

"$CARGO" build --manifest-path "$ROOT/Cargo.toml" --locked --offline \
    --release -q -p r2o-controller --bin r2o-controller --bin r2o-detect

for component in r2o-datapath r2o-panel r2o-telegram r2o-manager r2o-fetch; do
    printf '%s fixture\n' "$component" >"$BUILDS/$component-linux-mipsel"
done
install -m 0755 "$ROOT/target/release/r2o-controller" \
    "$BUILDS/r2o-controller-linux-mipsel"
install -m 0755 "$ROOT/target/release/r2o-detect" \
    "$BUILDS/r2o-detect-linux-mipsel"

RELEASE_ID=r2o-detect-artifact VERSION=0.1.0 NOTES='detect artifact test' \
    sh "$ROOT/scripts/package-release.sh" "$BUILDS" "$OUT" mipsel

tar -xzf "$OUT/r2o-mipsel.tar.gz" -C "$UNPACK"
DETECT="$UNPACK/builds/r2o-detect-linux-mipsel"
CONTROLLER="$UNPACK/builds/r2o-controller-linux-mipsel"
test -x "$DETECT" || { echo "r2o-detect отсутствует или не исполняется в release-артефакте" >&2; exit 1; }
test -x "$CONTROLLER" || { echo "r2o-controller отсутствует в release-артефакте" >&2; exit 1; }

"$CONTROLLER" --self-check
raw=$("$DETECT" classify 127.0.0.1:443 --raw 00ff --dump-trigger)
[ "$raw" = 00ff ]
tls=$("$DETECT" classify 127.0.0.1:443 --sni example.com --dump-trigger)
printf '%s\n' "$tls" | grep -Eq '^1603[0-9a-f]+$'
printf '%s\n' 'Проверены r2o-detect и r2o-controller из архива выпуска.'
