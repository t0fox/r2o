#!/usr/bin/env python3
"""Подготовка входного сценария и проверка закреплённых SHA-256."""

import hashlib
from pathlib import Path
import re
import sys

root = Path(__file__).resolve().parent.parent
installer = root / "scripts/install.sh"
bootstrap = root / "scripts/bootstrap.sh"
uninstaller = root / "scripts/uninstall.sh"
integration = root / "router/integration.sh"
uninstall_source = root / "router/uninstall.sh"


def git_bytes(path):
    return path.read_bytes().replace(b"\r\n", b"\n")


def pin(script, content):
    value = hashlib.sha256(content).hexdigest().encode()
    result, count = re.subn(
        rb"(?m)^(INSTALL_SHA256=')[^'\r\n]+", lambda match: match[1] + value, script
    )
    if count != 1:
        raise SystemExit("не найдена единственная строка с закреплённой суммой")
    return result


def block_bounds(source, name):
    begin = b"# BEGIN " + name + b"\n"
    end = b"# END " + name + b"\n"
    if source.count(begin) != 1 or source.count(end) != 1:
        raise SystemExit(f"не найдена единственная секция {name.decode()}")
    start = source.index(begin) + len(begin)
    return start, source.index(end, start)


def section(source, name):
    start, end = block_bounds(source, name)
    return source[start:end]


def embed(source, name, content):
    start, end = block_bounds(source, name)
    return source[:start] + content + source[end:]


args = sys.argv[1:]
integration_code = git_bytes(integration)
embedded_ownership = (
    "# Синхронизируется командой python3 scripts/bootstrap-pins.py --write.\n".encode()
    + b"INTEGRATION_LEGACY_HELPERS=$(cat <<'R2O_LEGACY_HELPERS'\n"
    + section(integration_code, b"OWNERSHIP CHECKS")
    + section(integration_code, b"INSTALL HELPERS")
    + b'R2O_LEGACY_HELPERS\n)\neval "$INTEGRATION_LEGACY_HELPERS"\n'
)
public_uninstaller = embed(
    git_bytes(uninstall_source),
    b"UNINSTALL INTEGRATION",
    "# Сгенерирован из router/uninstall.sh и router/integration.sh.\n".encode()
    + integration_code.split(b"\n", 1)[1],
)
for path, updated in (
    (installer, embed(git_bytes(installer), b"EMBEDDED OWNERSHIP CHECKS", embedded_ownership)),
    (uninstaller, public_uninstaller),
):
    if git_bytes(path) != updated:
        if args != ["--write"]:
            raise SystemExit("обновите проверки интеграции: python3 scripts/bootstrap-pins.py --write")
        path.write_bytes(updated)

boot = git_bytes(bootstrap)
expected = pin(boot, git_bytes(installer))
if args == ["--write"]:
    bootstrap.write_bytes(expected)
else:
    if boot != expected:
        raise SystemExit("обновите SHA-256: python3 scripts/bootstrap-pins.py --write")
    if args and len(args) == 3 and args[0] == "--pages" and re.fullmatch(r"[0-9a-f]{40}", args[1]):
        get = pin(boot, boot).replace(b"/scripts/install.sh", b"/scripts/bootstrap.sh", 1)
        get = get.replace(b"set -eu\n", b"set -eu\nexport R2O_BOOTSTRAP_REF=" + args[1].encode() + b"\n", 1)
        Path(args[2]).write_bytes(get)
    elif len(args) == 2 and args[0] == "--uninstall-pages":
        launcher = git_bytes(root / "scripts/uninstall-bootstrap.sh")
        placeholder = b"@UNINSTALL_SHA256@"
        if launcher.count(placeholder) != 1:
            raise SystemExit("не найдена единственная метка закреплённой суммы удалятора")
        digest = hashlib.sha256(public_uninstaller).hexdigest().encode()
        Path(args[1]).write_bytes(launcher.replace(placeholder, digest))
    elif args:
        raise SystemExit(
            "использование: bootstrap-pins.py [--write | --pages COMMIT OUTPUT | --uninstall-pages OUTPUT]"
        )
print("SHA-256 установщика совпадает")
