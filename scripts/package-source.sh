#!/bin/sh
set -eu

OUT=$(CDPATH='' cd -- "${1:?не задан каталог выпуска}" && pwd)
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
: "${RELEASE_SHA:?не задан SHA выпуска}"
[ "$RELEASE_SHA" = "$(git -C "$ROOT" rev-parse HEAD)" ]

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT HUP INT TERM
git -c core.autocrlf=false -C "$ROOT" archive --format=tar --prefix=r2o-source/ "$RELEASE_SHA" > "$WORK/tree.tar"
tar -xf "$WORK/tree.tar" -C "$WORK"
cd "$WORK/r2o-source"
printf '%s\n' "$RELEASE_SHA" > SOURCE_COMMIT

mkdir -p .cargo upstream-sources/gsap-3.15.0
cargo vendor --locked --versioned-dirs .cargo/vendor > .cargo/config.toml
cargo metadata --locked --offline --format-version 1 > "$WORK/metadata.json"
python3 -B scripts/cargo-release-notices.py cargo-licenses.txt < "$WORK/metadata.json"
python3 -B scripts/cargo-release-notices.py cargo-warp-licenses.txt --warp < "$WORK/metadata.json"
cp cargo-licenses.txt cargo-warp-licenses.txt "$OUT/"

# Предпочтительные формы редактирования сторонних JS, встроенных в панель.
curl -fsSL --retry 3 https://registry.npmjs.org/gsap/-/gsap-3.15.0.tgz \
    -o "$WORK/gsap-3.15.0.tgz"
curl -fsSL --retry 3 https://codeload.github.com/markedjs/marked/tar.gz/refs/tags/v18.3.0 \
    -o upstream-sources/marked-18.3.0.tar.gz
sha256sum -c <<CHECKSUMS
d2e33ad202d4811e9084883f7ff9a27967ac4095caef51ca4c9d20697a253b1c  $WORK/gsap-3.15.0.tgz
23a7f2579bb10e292ed30ce0e87a423d5ca3e26c8320276b503cfc0c70eeb53a  upstream-sources/marked-18.3.0.tar.gz
CHECKSUMS
tar -xzf "$WORK/gsap-3.15.0.tgz" --strip-components=2 -C upstream-sources/gsap-3.15.0 \
    package/src/index.js package/src/gsap-core.js package/src/CSSPlugin.js

tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$(git -C "$ROOT" show -s --format=%ct "$RELEASE_SHA")" \
    -cJf "$OUT/r2o-source.tar.xz" -C "$WORK" r2o-source
(cd "$OUT" && sha256sum r2o-source.tar.xz > r2o-source.sha256)
