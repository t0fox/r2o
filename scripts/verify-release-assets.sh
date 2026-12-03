#!/bin/sh
set -eu
DIR=${1:?не задан каталог выпуска}
RELEASE_ID=${2:?не задан идентификатор выпуска}
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
openssl pkeyutl -verify -pubin -inkey "$ROOT/crates/r2o-manager/release-public.pem" \
    -rawin -in "$DIR/latest.json" -sigfile "$DIR/latest.json.sig"
openssl pkeyutl -verify -pubin -inkey "$ROOT/crates/r2o-manager/release-public.pem" \
    -rawin -in "$DIR/r2o-source.sha256" -sigfile "$DIR/r2o-source.sha256.sig"

if [ -e "$DIR/catalog.json" ] || [ -e "$DIR/catalog.json.sig" ]; then
    openssl pkeyutl -verify -pubin -inkey "$ROOT/crates/r2o-manager/release-public.pem" \
        -rawin -in "$DIR/catalog.json" -sigfile "$DIR/catalog.json.sig"
fi

python3 - "$DIR" "$RELEASE_ID" <<'PY'
import hashlib
import gzip
import json
from pathlib import Path
import sys
import tarfile

root = Path(sys.argv[1])
manifest = json.loads((root / "latest.json").read_bytes())
if manifest["release_id"] != sys.argv[2] or manifest["version"] != sys.argv[2]:
    raise SystemExit("идентификатор или версия выпуска не совпадают")
catalog_path = root / "catalog.json"
if catalog_path.exists() and json.loads(catalog_path.read_bytes())["releases"][0] != manifest:
    raise SystemExit("первый выпуск каталога не совпадает с подписанным манифестом")
source_path = root / "r2o-source.tar.xz"
with source_path.open("rb") as source:
    digest = hashlib.file_digest(source, "sha256").hexdigest()
if (root / "r2o-source.sha256").read_text().split() not in (
    [digest, source_path.name], [digest, f"*{source_path.name}"]
):
    raise SystemExit("контрольная сумма архива исходников не совпадает")
commit = manifest["metadata"]["commit"]
with tarfile.open(source_path, "r:xz") as source:
    if source.extractfile("r2o-source/SOURCE_COMMIT").read().decode().strip() != commit:
        raise SystemExit("архив исходников относится к другому коммиту")
    for path in ("LICENSE", "THIRD_PARTY_NOTICES.md", "Cargo.lock", "cargo-licenses.txt",
                 ".cargo/config.toml", "scripts/package-release.sh", "router/install.sh"):
        if source.getmember(f"r2o-source/{path}").size == 0:
            raise SystemExit(f"в архиве исходников пустой файл: {path}")
    license_text = source.extractfile("r2o-source/LICENSE").read()
    cargo_notices = source.extractfile("r2o-source/cargo-licenses.txt").read()
archives = {f"r2o-{abi}.tar.gz": digest for abi, digest in manifest["assets"].items()}
if not archives or set(archives) != {path.name for path in root.glob("r2o-*.tar.gz")}:
    raise SystemExit("набор архивов не совпадает с latest.json")
for name, expected in archives.items():
    with (root / name).open("rb") as archive:
        actual = hashlib.file_digest(archive, "sha256").hexdigest()
    if actual != expected["sha256"] or (root / name).stat().st_size != expected["bytes"]:
        raise SystemExit(f"SHA-256 не совпадает: {name}")
    with tarfile.open(root / name, "r:gz") as binary:
        if binary.extractfile("LICENSE").read() != license_text:
            raise SystemExit(f"в {name} текст лицензии не совпадает с исходниками")
        if gzip.decompress(binary.extractfile("router/licenses/cargo-licenses.txt.gz").read()) != cargo_notices:
            raise SystemExit(f"в {name} уведомления Cargo не совпадают с исходниками")
        source_notice = binary.extractfile("SOURCE.txt").read().decode()
        if commit not in source_notice or f"/{sys.argv[2]}/{source_path.name}" not in source_notice:
            raise SystemExit(f"в {name} неверная ссылка на исходники")
print(f"Проверены подписи, исходники и SHA-256 {len(archives)} архивов")
PY
