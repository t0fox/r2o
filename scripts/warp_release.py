#!/usr/bin/env python3
"""Отдельные подписываемые пакеты WARP для совместимых ABI R2O."""

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tarfile


ABIS = frozenset({
    "mipsel", "mipsel-openwrt-musl", "aarch64-openwrt-musl", "armv7-openwrt-musl",
    "armv7-musleabi", "x86_64-musl",
})
MARKER = "R2O-WARP-PACKAGE-1"
MANIFEST = "warp-release.json"
ARCHIVE_LIMIT = 12 * 1024 * 1024
EXPANDED_LIMIT = 24 * 1024 * 1024
MEMBERS = {
    "r2o-warp": 22 * 1024 * 1024,
    "LICENSE": 64 * 1024,
    "THIRD_PARTY_NOTICES.md": 128 * 1024,
    "cargo-warp-licenses.txt": 1024 * 1024,
    "SOURCE.txt": 2048,
    "warp.html": 64 * 1024,
    "warp.css": 64 * 1024,
    "warp.js": 128 * 1024,
    "warp-flags.webp": 128 * 1024,
}
PANEL_FILES = ("warp.html", "warp.css", "warp.js", "warp-flags.webp")
PANEL_PATH = Path("crates/r2o-warp/panel")


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def source_notice(release, repository):
    return (
        f"R2O WARP · {release['release_id']}\n"
        f"Commit: {release['metadata']['commit']}\n"
        "Complete corresponding source code and build scripts:\n"
        f"https://github.com/{repository}/releases/download/"
        f"{release['release_id']}/r2o-source.tar.xz\n"
    ).encode()


def pack(builds, output, repo):
    root = Path(__file__).resolve().parent.parent
    release = json.loads((output / "latest.json").read_bytes())
    common = {
        "LICENSE": (root / "LICENSE").read_bytes(),
        "THIRD_PARTY_NOTICES.md": (root / "THIRD_PARTY_NOTICES.md").read_bytes(),
        "cargo-warp-licenses.txt": (output / "cargo-warp-licenses.txt").read_bytes(),
        "SOURCE.txt": source_notice(release, repo),
        **{name: (root / PANEL_PATH / name).read_bytes() for name in PANEL_FILES},
    }
    assets = {}
    for abi in sorted(ABIS):
        source = builds / abi / f"r2o-warp-linux-{abi}"
        archive = output / f"warp-{abi}.tar.gz"
        files = common | {"r2o-warp": source.read_bytes()}
        expanded = sum(map(len, files.values()))
        if expanded > EXPANDED_LIMIT or any(
            not 0 < len(contents) <= MEMBERS[name] for name, contents in files.items()
        ):
            raise ValueError(f"{abi}: недопустимый размер файла WARP")
        with archive.open("wb") as target, gzip.GzipFile(
            filename="", fileobj=target, mode="wb", compresslevel=9, mtime=0,
        ) as zipped, tarfile.open(fileobj=zipped, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for name, contents in sorted(files.items()):
                entry = tarfile.TarInfo(name)
                entry.mode = 0o755 if name == "r2o-warp" else 0o644
                entry.size = len(contents)
                tar.addfile(entry, io.BytesIO(contents))
        size = archive.stat().st_size
        if size > ARCHIVE_LIMIT:
            raise ValueError(f"{abi}: архив WARP превысил ограничение по размеру")
        assets[abi] = {"sha256": digest(archive), "bytes": size, "expanded": expanded}
    payload = {
        "release_id": release["release_id"],
        "version": release["version"],
        "notes": MARKER,
        "assets": assets,
        "metadata": release["metadata"] | {"title": MARKER},
    }
    (output / MANIFEST).write_text(
        json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n",
        encoding="utf-8", newline="\n",
    )


def verify(output, repo):
    release = json.loads((output / "latest.json").read_bytes())
    warp = json.loads((output / MANIFEST).read_bytes())
    if (warp["release_id"] != release["release_id"] or warp["version"] != release["version"]
            or warp["notes"] != MARKER or warp["metadata"] != release["metadata"] | {"title": MARKER}
            or set(warp["assets"]) != ABIS):
        raise ValueError("манифест WARP не соответствует общему выпуску")
    expected = {f"warp-{abi}.tar.gz" for abi in ABIS}
    if {path.name for path in output.glob("warp-*.tar.gz")} != expected:
        raise ValueError("набор архивов WARP не совпадает с манифестом")
    with tarfile.open(output / "r2o-source.tar.xz", "r:xz") as source:
        notices = {
            name: source.extractfile(f"r2o-source/{name}").read() for name in (
                "LICENSE", "THIRD_PARTY_NOTICES.md", "cargo-warp-licenses.txt",
            )
        }
        panel = {
            name: source.extractfile(f"r2o-source/{PANEL_PATH.as_posix()}/{name}").read()
            for name in PANEL_FILES
        }
    for abi, asset in warp["assets"].items():
        archive = output / f"warp-{abi}.tar.gz"
        if not (0 < asset["bytes"] <= ARCHIVE_LIMIT and 0 < asset["expanded"] <= EXPANDED_LIMIT
                and archive.stat().st_size == asset["bytes"] and digest(archive) == asset["sha256"]):
            raise ValueError(f"{abi}: данные WARP не совпадают с манифестом")
        with tarfile.open(archive, "r:gz") as binary:
            entries = binary.getmembers()
            if (len(entries) != len(MEMBERS) or {entry.name for entry in entries} != MEMBERS.keys()
                    or sum(entry.size for entry in entries) != asset["expanded"]
                    or any(not entry.isfile() or not 0 < entry.size <= MEMBERS[entry.name] for entry in entries)):
                raise ValueError(f"{abi}: архив WARP содержит недопустимые файлы")
            if binary.extractfile("SOURCE.txt").read() != source_notice(release, repo):
                raise ValueError(f"{abi}: архив WARP содержит неверную ссылку на исходники")
            if any(binary.extractfile(name).read() != contents for name, contents in notices.items()):
                raise ValueError(f"{abi}: лицензии архивов WARP и исходников различаются")
            if any(binary.extractfile(name).read() != contents for name, contents in panel.items()):
                raise ValueError(f"{abi}: панель WARP отличается от исходников")
    print(f"Проверены размеры, SHA-256 и соответствие исходникам {len(expected)} архивов WARP")


if __name__ == "__main__":
    try:
        command, *args = sys.argv[1:]
        repository = os.environ.get("GITHUB_REPOSITORY", "t0fox/r2o")
        if command == "pack":
            builds, output = map(Path, args)
            pack(builds, output, repository)
        elif command == "verify":
            output, = map(Path, args)
            verify(output, repository)
        else:
            raise ValueError(f"неизвестная команда: {command}")
    except (OSError, KeyError, ValueError, tarfile.TarError) as error:
        sys.exit(f"Пакет WARP: {error}")
