#!/bin/sh
set -eu

NIGHTLY=${1:?не задан Rust nightly}
TARGET=${2:?не задан Rust target}
TARGET_DIR=${CARGO_TARGET_DIR:?не задан каталог сборки}
shift 2

if [ "$TARGET" = mipsel-unknown-linux-musl ]; then
    export CARGO_PROFILE_PANEL_COMPACT_OPT_LEVEL="${CARGO_PROFILE_PANEL_COMPACT_OPT_LEVEL:-z}"
fi

# В аварийном отчёте остаются адреса кадров. Панель не возит с собой
# разбор DWARF для символизации адресов при панике.
CARGO_PROFILE_PANEL_COMPACT_STRIP="${CARGO_PROFILE_RELEASE_STRIP:-symbols}" \
    cargo +"$NIGHTLY" -Z build-std=std,panic_abort \
        -Z build-std-features=optimize_for_size,panic-unwind,backtrace-trace-only \
        build --locked --package r2o-panel --target "$TARGET" --profile panel-compact "$@"

mkdir -p "$TARGET_DIR/$TARGET/release"
install -m 0755 "$TARGET_DIR/$TARGET/panel-compact/r2o-panel" "$TARGET_DIR/$TARGET/release/r2o-panel"
