#!/bin/sh
set -eu

BUILDS=${1:?использование: package-release.sh КАТАЛОГ_СБОРКИ КАТАЛОГ_ВЫПУСКА [АРХИТЕКТУРЫ]}
OUT=${2:?использование: package-release.sh КАТАЛОГ_СБОРКИ КАТАЛОГ_ВЫПУСКА [АРХИТЕКТУРЫ]}
: "${RELEASE_ID:?не задан идентификатор выпуска RELEASE_ID}"
: "${VERSION:?не задана версия выпуска VERSION}"
NOTES=${NOTES:-}
RELEASE_SEQUENCE=${RELEASE_SEQUENCE:-$(date +%s)}
export RELEASE_SEQUENCE
ARCHES=${3:-mipsel}
SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)
RELEASE_SHA=${RELEASE_SHA:-$(git -C "$ROOT" rev-parse HEAD)}
export RELEASE_SHA

case "$RELEASE_ID" in
    r2o-[A-Za-z0-9._-]*) ;;
    *) echo "небезопасный идентификатор выпуска RELEASE_ID" >&2; exit 1 ;;
esac
case "$RELEASE_ID" in *[!A-Za-z0-9._-]*) echo "небезопасный идентификатор выпуска RELEASE_ID" >&2; exit 1 ;; esac
ARCHES_SAFE=$(printf '%s' "$ARCHES" | tr -d ' ')
case "$ARCHES_SAFE" in *[!A-Za-z0-9_-]*) echo "небезопасный список архитектур выпуска" >&2; exit 1 ;; esac

# shellcheck disable=SC2086
# Список выше ограничен поддерживаемыми именами и намеренно разбивается по пробелам.
set -- $ARCHES
[ "$#" -gt 0 ] || { echo "список архитектур выпуска пуст" >&2; exit 1; }
ARCH_COUNT=$#
SEEN_ARCHES=" "

mkdir -p "$OUT"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT HUP INT TERM
ASSETS="$WORK/assets.tsv"
: > "$ASSETS"

if [ -f "$OUT/cargo-licenses.txt" ]; then
    gzip -n9c "$OUT/cargo-licenses.txt" > "$WORK/cargo-licenses.txt.gz"
fi

pack_archive() {
    asset=$1
    stage=$2
    archive="$OUT/r2o-$asset.tar.gz"
    expanded=$(find "$stage" -type f -printf '%s\n' | awk '{ n += $1 } END { printf "%.0f", n }')
    [ "$expanded" -le 268435456 ] || {
        echo "распакованный выпуск превышает ограничение в 256 МиБ: $asset" >&2
        exit 1
    }
    # Маркер applets предшествует бинарникам. Оба варианта содержат
    # только обычные файлы и каталоги.
    set -- --sort=name --owner=0 --group=0 --numeric-owner -C "$stage"
    if command -v libdeflate-gzip >/dev/null 2>&1; then
        # libdeflate сжимает целый tar на машине сборки.
        tar "$@" -cf "$WORK/payload.tar" router builds LICENSE THIRD_PARTY_NOTICES.md SOURCE.txt
        libdeflate-gzip -10 -c "$WORK/payload.tar" > "$archive"
        rm -- "$WORK/payload.tar"
    else
        tar "$@" --use-compress-program='gzip -n9' -cf "$archive" \
            router builds LICENSE THIRD_PARTY_NOTICES.md SOURCE.txt
    fi
    digest=$(sha256sum "$archive" | cut -d ' ' -f 1)
    archive_size=$(wc -c < "$archive" | tr -d ' ')
    [ "$archive_size" -le 268435456 ] || {
        echo "архив выпуска превышает ограничение менеджера в 256 МиБ: $asset" >&2
        exit 1
    }
    printf '%s\t%s\t%s\t%s\n' "$asset" "$digest" "$archive_size" "$expanded" >> "$ASSETS"
    printf 'собран выпуск %s (%s)\n' "$RELEASE_ID" "$asset"
}

for ARCH do
    case "$ARCH" in
        mipsel|mipsel-openwrt-musl|aarch64-openwrt-musl|armv5-musleabi|armv7-openwrt-musl|armv7-musleabi|mips-openwrt-musl|mips64el-musl|x86_64-musl|i686-musl|powerpc64-musl|riscv64-musl) ;;
        *) echo "неподдерживаемая архитектура выпуска: $ARCH" >&2; exit 1 ;;
    esac
    case "$SEEN_ARCHES" in *" $ARCH "*) echo "архитектура выпуска повторена: $ARCH" >&2; exit 1 ;; esac
    SEEN_ARCHES="$SEEN_ARCHES$ARCH "

    SOURCE_BUILDS=$BUILDS
    if [ "$ARCH_COUNT" -gt 1 ]; then
        SOURCE_BUILDS="$BUILDS/$ARCH"
    fi
    STAGE="$WORK/$ARCH"
    mkdir -p "$STAGE/builds" "$STAGE/router/files"
    for component in r2o-datapath r2o-controller r2o-panel r2o-telegram r2o-manager r2o-fetch r2o-detect; do
        source="$SOURCE_BUILDS/$component-linux-$ARCH"
        if ! test -f "$source" || ! test -s "$source"; then
            echo "не найден исполняемый файл выпуска: $source" >&2
            exit 1
        fi
        if test -L "$source"; then
            echo "исполняемый файл выпуска не должен быть символической ссылкой: $source" >&2
            exit 1
        fi
        install -m 0755 "$source" "$STAGE/builds/"
    done
    for file in S99r2o S99r2o.shim update-schema r2o-firewall.sh r2o-firewall-fw3-include.sh r2o-tg-firewall.sh r2o-remove-legacy-rt.sh r2o-update-scheduler.sh r2o-log-maintenance.sh r2o-telegram-watchdog.sh r2o-firewall-watchdog.sh r2o-ppe-deoffload.sh r2o-openwrt-usb-rps.sh r2o-ndm-usb-rps.sh 001-r2o.sh select-panel-ip.sh openwrt-init config.default install.sh uninstall.sh integration.sh; do
        source="$ROOT/router/$file"
        if ! test -f "$source" || test -L "$source"; then
            echo "файл адаптера роутера отсутствует или небезопасен: $source" >&2
            exit 1
        fi
        mode=0644
        case "$file" in S99r2o|S99r2o.shim|r2o-firewall.sh|r2o-firewall-fw3-include.sh|r2o-tg-firewall.sh|r2o-remove-legacy-rt.sh|r2o-update-scheduler.sh|r2o-log-maintenance.sh|r2o-telegram-watchdog.sh|r2o-firewall-watchdog.sh|r2o-ppe-deoffload.sh|r2o-ndm-usb-rps.sh|001-r2o.sh|select-panel-ip.sh|openwrt-init|install.sh|uninstall.sh) mode=0755 ;; esac
        install -m "$mode" "$source" "$STAGE/router/$file"
    done
    install -m 0644 "$ROOT/router/files/meta-ranges.txt" "$STAGE/router/files/meta-ranges.txt"
    install -m 0644 "$ROOT/router/controller-applets" "$STAGE/router/controller-applets"
    mkdir -p "$STAGE/router/licenses"
    for donor in dfw geneva-c marked musl-copyright nlink public-suffix-list r2o-prior-mit \
        rust-iptables rust-std-apache rust-std-mit tailscale traffic-components-mit zig-license; do
        install -m 0644 "$ROOT/docs/licenses/$donor.txt" "$STAGE/router/licenses/$donor.txt"
    done
    install -m 0644 "$ROOT/crates/r2o-telegram/LICENSE" "$STAGE/router/licenses/telegram-mit.txt"
    for license in "$ROOT"/crates/r2o-panel/assets/fonts/OFL-*.txt; do
        install -m 0644 "$license" "$STAGE/router/licenses/"
    done
    install -m 0644 "$ROOT/LICENSE" "$ROOT/THIRD_PARTY_NOTICES.md" "$STAGE/"
    if [ -f "$WORK/cargo-licenses.txt.gz" ]; then
        install -m 0644 "$WORK/cargo-licenses.txt.gz" "$STAGE/router/licenses/"
    fi
    cat > "$STAGE/SOURCE.txt" <<EOF
R2O — AGPL-3.0-only
Исходный коммит: $RELEASE_SHA
Соответствующие исходники с зависимостями и скриптами сборки:
https://github.com/t0fox/r2o/releases/download/$RELEASE_ID/r2o-source.tar.xz
Исходное дерево: https://github.com/t0fox/r2o/tree/$RELEASE_SHA
Сведения о стороннем коде: THIRD_PARTY_NOTICES.md и router/licenses/.
EOF
    printf '%s\n' "$RELEASE_SEQUENCE" > "$STAGE/router/update-sequence"
    printf '%s\n' "${R2O_R2_PUBLIC_URL:-}" > "$STAGE/router/update-r2"
    chmod 0644 "$STAGE/router/update-sequence" "$STAGE/router/update-r2"

    python3 - "$STAGE" "$RELEASE_ID" "$VERSION" "$ARCH" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import sys

stage, release, version, architecture = sys.argv[1:]
stage = Path(stage)
files = {}
for path in sorted((stage / "builds").iterdir()) + sorted((stage / "router").iterdir()):
    if not path.is_file():
        continue
    with path.open("rb") as binary:
        digest = hashlib.sha256()
        for chunk in iter(lambda: binary.read(128 * 1024), b""):
            digest.update(chunk)
    key = path.name if path.parent.name == "builds" else f"router/{path.name}"
    files[key] = digest.hexdigest()
(stage / "router/diagnostic-manifest.json").write_text(json.dumps({
    "schema": 1,
    "release": release,
    "version": version,
    "git_sha": os.environ["RELEASE_SHA"],
    "architecture": architecture,
    "sha256": files,
}, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
PY

    pack_archive "$ARCH" "$STAGE"

    # Обычный архив нужен старым менеджерам и ФС без жёстких ссылок.
    # В компактном архиве эти пути создаются из ELF контроллера при установке.
    set -- r2o-panel r2o-telegram r2o-fetch r2o-detect r2o-manager
    for applet do
        rm -- "$STAGE/builds/$applet-linux-$ARCH"
    done
    python3 - "$STAGE/router/diagnostic-manifest.json" "$ARCH" "$@" <<'PY'
import json
from pathlib import Path
import sys

path = Path(sys.argv[1])
arch = sys.argv[2]
manifest = json.loads(path.read_text(encoding="utf-8"))
hashes = manifest["sha256"]
for applet in sys.argv[3:]:
    hashes[f"{applet}-linux-{arch}"] = hashes[f"r2o-controller-linux-{arch}"]
path.write_text(json.dumps(manifest, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
PY
    pack_archive "$ARCH-compact-v2" "$STAGE"
done

python3 - "$RELEASE_ID" "$VERSION" "$NOTES" "$ASSETS" "$OUT/latest.json" <<'PY'
import json
import os
import sys
import time

release_id, version, notes, assets_path, manifest_path = sys.argv[1:]
if not release_id or len(release_id.encode("utf-8")) > 128:
    raise SystemExit("идентификатор выпуска должен занимать от 1 до 128 байт")
if not version or len(version.encode("utf-8")) > 128 or "\0" in version:
    raise SystemExit("версия должна занимать от 1 до 128 байт без нулевого байта")
if len(notes.encode("utf-8")) > 4096 or "\0" in notes:
    raise SystemExit("заметки выпуска должны занимать не более 4096 байт без нулевого байта")

assets = {}
with open(assets_path, encoding="utf-8") as records:
    for record in records:
        architecture, digest, size, expanded = record.rstrip("\n").split("\t")
        if architecture in assets:
            raise SystemExit(f"архитектура выпуска повторена: {architecture}")
        assets[architecture] = {"sha256": digest, "bytes": int(size), "expanded": int(expanded)}

with open(manifest_path, "w", encoding="utf-8", newline="\n") as manifest:
    json.dump(
        {
            "release_id": release_id,
            "version": version,
            "notes": notes,
            "assets": assets,
            "metadata": {
                "format": 2,
                "state_format": 1,
                "config_format": 1,
                "commit": os.environ["RELEASE_SHA"],
                "title": os.environ.get("RELEASE_TITLE") or version,
                "sequence": int(os.environ["RELEASE_SEQUENCE"]),
                "created_utc": int(time.time()),
                "r2_url": os.environ.get("R2O_R2_PUBLIC_URL") or None,
            },
        },
        manifest,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    manifest.write("\n")
PY
