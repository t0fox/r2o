#!/bin/sh
set -eu

NIGHTLY=${1:?не задан Rust nightly}
TARGET=${2:?не задан Rust target}
TARGET_DIR=${CARGO_TARGET_DIR:?не задан каталог сборки}
shift 2

target_env=$(printf '%s' "$TARGET" | tr '[:lower:]-' '[:upper:]_')
eval "panel_flags=\${CARGO_TARGET_${target_env}_RUSTFLAGS:-}"
if [ "$TARGET" = mipsel-unknown-linux-musl ]; then
    export CARGO_PROFILE_PANEL_COMPACT_OPT_LEVEL="${CARGO_PROFILE_PANEL_COMPACT_OPT_LEVEL:-z}"
    # В путях panic оставляем модуль, файл и строку без повторяющихся
    # абсолютных каталогов rustup и Cargo на машине сборки.
    rust_src=$(rustc +"$NIGHTLY" --print sysroot)/lib/rustlib/src/rust/library
    # Дополнительная оптимизация MIR уменьшает код MIPS; проверено
    # на nightly-2026-10-17 с контролем размера ELF.
    panel_flags="$panel_flags -Zmir-opt-level=3 --remap-path-prefix=$rust_src=rust"
    for registry in "${CARGO_HOME:-$HOME/.cargo}"/registry/src/index.crates.io-*; do
        [ -d "$registry" ] || continue
        panel_flags="$panel_flags --remap-path-prefix=$registry=deps"
    done
fi
# Для компактных сборок панели убираем из аварийных сообщений встроенные
# пути, номера строк и вывод производного Debug: это уменьшает ELF
# производственных ABI, не меняя штатные ответы API, CLI и журналы панели.
export "CARGO_TARGET_${target_env}_RUSTFLAGS=${panel_flags:+$panel_flags }-Zlocation-detail=none -Zfmt-debug=none"

# В аварийном отчёте остаются адреса кадров. Панель не возит с собой
# разбор DWARF для символизации адресов при панике.
CARGO_PROFILE_PANEL_COMPACT_STRIP="${CARGO_PROFILE_RELEASE_STRIP:-symbols}" \
    cargo +"$NIGHTLY" -Z build-std=std,panic_abort \
        -Z build-std-features=optimize_for_size,panic-unwind,backtrace-trace-only \
        build --locked --package r2o-panel --target "$TARGET" --profile panel-compact "$@"

mkdir -p "$TARGET_DIR/$TARGET/release"
install -m 0755 "$TARGET_DIR/$TARGET/panel-compact/r2o-panel" "$TARGET_DIR/$TARGET/release/r2o-panel"
