#!/bin/sh
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
TEMP=$(mktemp -d)
trap 'rm -rf "$TEMP"' EXIT HUP INT TERM
mkdir -p "$TEMP/builds" "$TEMP/out"
printf 'Cargo notices fixture\n' > "$TEMP/out/cargo-licenses.txt"
for component in r2o-datapath r2o-controller r2o-panel r2o-telegram r2o-manager r2o-fetch r2o-detect; do
    printf '%s\n' "$component fixture" > "$TEMP/builds/$component-linux-mipsel"
done
RELEASE_ID=r2o-test VERSION=0.1.0 NOTES='fixture release' \
    sh "$ROOT/scripts/package-release.sh" "$TEMP/builds" "$TEMP/out"
tar -tzf "$TEMP/out/r2o-mipsel.tar.gz" | sort > "$TEMP/entries"
printf '%s\n' \
    builds/ \
    builds/r2o-manager-linux-mipsel \
    builds/r2o-controller-linux-mipsel \
    builds/r2o-datapath-linux-mipsel \
    builds/r2o-panel-linux-mipsel \
    builds/r2o-telegram-linux-mipsel \
    builds/r2o-fetch-linux-mipsel \
    builds/r2o-detect-linux-mipsel \
    router/ \
    router/files/ \
    router/files/meta-ranges.txt \
    router/S99r2o \
    router/S99r2o.shim \
    router/config.default \
    router/install.sh \
    router/openwrt-init \
    router/r2o-firewall.sh \
    router/r2o-firewall-fw3-include.sh \
    router/r2o-tg-firewall.sh \
    router/r2o-remove-legacy-rt.sh \
    router/r2o-update-scheduler.sh \
    router/r2o-log-maintenance.sh \
    router/r2o-telegram-watchdog.sh \
    router/r2o-firewall-watchdog.sh \
    router/r2o-ppe-deoffload.sh \
    router/r2o-openwrt-usb-rps.sh \
    router/r2o-ndm-usb-rps.sh \
    router/001-r2o.sh \
    router/select-panel-ip.sh | sort > "$TEMP/expected"
printf '%s\n' router/uninstall.sh router/integration.sh router/update-schema router/update-sequence router/update-r2 \
    router/controller-applets router/diagnostic-manifest.json >> "$TEMP/expected"
printf '%s\n' router/licenses/ router/licenses/dfw.txt router/licenses/nlink.txt \
    router/licenses/geneva-c.txt router/licenses/public-suffix-list.txt \
    router/licenses/musl-copyright.txt router/licenses/zig-license.txt \
    router/licenses/rust-std-apache.txt router/licenses/rust-std-mit.txt \
    router/licenses/rust-iptables.txt router/licenses/tailscale.txt \
    router/licenses/marked.txt router/licenses/r2o-prior-mit.txt \
    router/licenses/traffic-components-mit.txt router/licenses/telegram-mit.txt \
    router/licenses/OFL-manrope.txt router/licenses/OFL-plexmono.txt \
    router/licenses/OFL-unbounded.txt router/licenses/cargo-licenses.txt.gz \
    LICENSE THIRD_PARTY_NOTICES.md SOURCE.txt >> "$TEMP/expected"
sort -o "$TEMP/expected" "$TEMP/expected"
cmp "$TEMP/expected" "$TEMP/entries"
[ "$(tar -xOzf "$TEMP/out/r2o-mipsel.tar.gz" router/controller-applets)" = R2O-CONTROLLER-APPLETS-5 ]
tar -xOzf "$TEMP/out/r2o-mipsel.tar.gz" router/files/meta-ranges.txt |
    cmp - "$ROOT/router/files/meta-ranges.txt"
for donor in dfw geneva-c marked musl-copyright nlink public-suffix-list r2o-prior-mit \
    rust-iptables rust-std-apache rust-std-mit tailscale traffic-components-mit zig-license; do
    tar -xOzf "$TEMP/out/r2o-mipsel.tar.gz" "router/licenses/$donor.txt" |
        cmp - "$ROOT/docs/licenses/$donor.txt"
done
for file in LICENSE THIRD_PARTY_NOTICES.md; do
    tar -xOzf "$TEMP/out/r2o-mipsel.tar.gz" "$file" | cmp - "$ROOT/$file"
done
tar -xOzf "$TEMP/out/r2o-mipsel.tar.gz" router/licenses/telegram-mit.txt |
    cmp - "$ROOT/crates/r2o-telegram/LICENSE"
python3 - "$TEMP/out/latest.json" "$TEMP/out/r2o-mipsel.tar.gz" "$TEMP/out/r2o-mipsel-compact-v2.tar.gz" <<'PY'
import hashlib
import gzip
import json
import sys
import tarfile
import os

with open(sys.argv[1], encoding="utf-8") as manifest_file:
    manifest = json.load(manifest_file)
with open(sys.argv[2], "rb") as archive_file:
    digest = hashlib.sha256(archive_file.read()).hexdigest()
assert manifest["release_id"] == "r2o-test"
asset = manifest["assets"]["mipsel"]
assert asset["sha256"] == digest
assert asset["bytes"] == os.stat(sys.argv[2]).st_size
with tarfile.open(sys.argv[2]) as package:
    members = package.getmembers()
    names = [item.name for item in members]
    assert all(item.isfile() or item.isdir() for item in members)
    assert all(item.uid == 0 and item.gid == 0 for item in members)
    assert names.index("router/controller-applets") < names.index("builds/r2o-controller-linux-mipsel")
    assert names.index("builds/r2o-controller-linux-mipsel") < names.index("builds/r2o-manager-linux-mipsel")
    source_notice = package.extractfile("SOURCE.txt").read().decode()
    assert manifest["metadata"]["commit"] in source_notice
    assert "/r2o-test/r2o-source.tar.xz" in source_notice
    assert gzip.decompress(package.extractfile("router/licenses/cargo-licenses.txt.gz").read()) == b"Cargo notices fixture\n"
    assert asset["expanded"] == sum(item.size for item in members if item.isfile())
    diagnostic_path = "router/diagnostic-manifest.json"
    diagnostic = json.load(package.extractfile(diagnostic_path))
    assert diagnostic["schema"] == 1
    assert diagnostic["release"] == manifest["release_id"]
    assert diagnostic["version"] == manifest["version"]
    assert diagnostic["git_sha"] == manifest["metadata"]["commit"]
    assert diagnostic["architecture"] == "mipsel"
    expected_hashes = {
        item.name.removeprefix("builds/"): hashlib.sha256(package.extractfile(item).read()).hexdigest()
        for item in members
        if item.isfile() and item.name.count("/") == 1 and item.name != diagnostic_path
    }
    assert diagnostic["sha256"] == expected_hashes
    for name in ("router/r2o-remove-legacy-rt.sh",):
        item = package.getmember(name)
        assert item.isfile() and item.mode == 0o755, name
with open(sys.argv[3], "rb") as archive_file:
    digest = hashlib.file_digest(archive_file, "sha256").hexdigest()
compact_asset = manifest["assets"]["mipsel-compact-v2"]
assert compact_asset["sha256"] == digest
assert compact_asset["bytes"] == os.stat(sys.argv[3]).st_size
applets = {f"r2o-{part}-linux-mipsel" for part in ("panel", "telegram", "fetch", "detect", "manager")}
with tarfile.open(sys.argv[3]) as package:
    members = package.getmembers()
    assert {item.name for item in members} == set(names) - {f"builds/{part}" for part in applets}
    assert all(item.isfile() or item.isdir() for item in members)
    assert compact_asset["expanded"] == sum(item.size for item in members if item.isfile())
    assert compact_asset["expanded"] < asset["expanded"]
    compact = json.load(package.extractfile(diagnostic_path))
    for applet in applets:
        expected_hashes[applet] = expected_hashes["r2o-controller-linux-mipsel"]
    assert compact["sha256"] == expected_hashes
assert manifest["metadata"]["format"] == 2
assert manifest["metadata"]["state_format"] == 1
PY

set -- mipsel mipsel-openwrt-musl aarch64-openwrt-musl armv5-musleabi armv7-openwrt-musl \
    armv7-musleabi mips-openwrt-musl mips64el-musl x86_64-musl i686-musl powerpc64-musl riscv64-musl
for architecture do
    mkdir -p "$TEMP/multi-builds/$architecture"
    for component in r2o-datapath r2o-controller r2o-panel r2o-telegram r2o-manager r2o-fetch r2o-detect; do
        printf '%s %s\n' "$component" "$architecture" \
            > "$TEMP/multi-builds/$architecture/$component-linux-$architecture"
    done
done
RELEASE_ID=r2o-test-multi VERSION=0.1.0 NOTES='fixture release' \
    sh "$ROOT/scripts/package-release.sh" "$TEMP/multi-builds" "$TEMP/multi-out" "$*"
python3 - "$TEMP/multi-out/latest.json" "$TEMP/multi-out" "$@" <<'PY'
import hashlib
import json
import pathlib
import sys

with open(sys.argv[1], encoding="utf-8") as manifest_file:
    manifest = json.load(manifest_file)
assert manifest["release_id"] == "r2o-test-multi"
keys = set(sys.argv[3:]) | {f"{abi}-compact-v2" for abi in sys.argv[3:]}
assert set(manifest["assets"]) == keys
for architecture in keys:
    archive = pathlib.Path(sys.argv[2]) / f"r2o-{architecture}.tar.gz"
    with archive.open("rb") as archive_file:
        digest = hashlib.sha256(archive_file.read()).hexdigest()
    assert manifest["assets"][architecture]["sha256"] == digest
PY
rm "$TEMP/builds/r2o-datapath-linux-mipsel"
ln -s r2o-controller-linux-mipsel "$TEMP/builds/r2o-datapath-linux-mipsel"
if RELEASE_ID=r2o-test VERSION=0.1.0 NOTES='fixture release' \
    sh "$ROOT/scripts/package-release.sh" "$TEMP/builds" "$TEMP/out" >/dev/null 2>&1; then
    echo "сборщик выпуска принял символическую ссылку вместо бинарного файла" >&2
    exit 1
fi
