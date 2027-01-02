#!/bin/sh
set -eu

dest=${1:?не задан каталог QEMU}
mkdir -p "$dest/bin"
pkg=qemu-user-static-11.1.4-1-x86_64.pkg.tar.zst
sha=ca3960899834df9a04dce1771ed49de4683568b84f85e4ad6813b0c1561ce030

verify_package() {
    printf '%s  %s\n' "$sha" "$dest/$pkg" | sha256sum -c
}

download_package() {
    # Закреплённая версия уже ушла с обычных зеркал в архив.
    for mirror in https://archive.archlinux.org/packages/q/qemu-user-static \
        https://geo.mirror.pkgbuild.com/extra/os/x86_64 \
        https://mirrors.edge.kernel.org/archlinux/extra/os/x86_64; do
        if curl --fail --proto '=https' --location --connect-timeout 30 --max-time 120 \
            --retry 4 --retry-max-time 180 "$mirror/$pkg" -o "$dest/$pkg" &&
            verify_package; then
            return 0
        fi
    done
    printf 'Не удалось скачать QEMU с ожидаемой контрольной суммой.\n' >&2
    return 1
}

# Кеш GitHub Actions не заменяет проверку архива перед распаковкой.
if [ ! -f "$dest/$pkg" ] || ! verify_package; then
    download_package
fi
[ "${2:-}" != --download-only ] || exit 0
tar --zstd -xf "$dest/$pkg" -C "$dest"
for cpu in aarch64 arm mips mipsel mips64el ppc64 riscv64 i386 x86_64; do
    ln -sf "../usr/bin/qemu-$cpu-static" "$dest/bin/qemu-$cpu"
done
