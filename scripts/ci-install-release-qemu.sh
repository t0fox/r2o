#!/bin/sh
set -eu

dest=${1:?не задан каталог QEMU}
mkdir -p "$dest/bin"
pkg=qemu-user-static-11.1.3-1-x86_64.pkg.tar.zst
sha=2cc771423fa4c38d4f557dddf29d15c082a156f71e4f7af498318dbb7bd6b775
verified=0
for mirror in https://archive.archlinux.org/packages/q/qemu-user-static \
    https://mirrors.edge.kernel.org/archlinux/extra/os/x86_64; do
    if curl --fail --proto '=https' --location --connect-timeout 10 --max-time 120 \
        --retry 1 --retry-all-errors "$mirror/$pkg" -o "$dest/$pkg" &&
        printf '%s  %s\n' "$sha" "$dest/$pkg" | sha256sum -c; then
        verified=1
        break
    fi
done
if [ "$verified" -ne 1 ]; then
    printf 'Не удалось скачать QEMU с ожидаемой контрольной суммой.\n' >&2
    exit 1
fi
tar --zstd -xf "$dest/$pkg" -C "$dest"
for cpu in aarch64 arm mips mipsel mips64el ppc64 riscv64 i386 x86_64; do
    ln -sf "../usr/bin/qemu-$cpu-static" "$dest/bin/qemu-$cpu"
done
