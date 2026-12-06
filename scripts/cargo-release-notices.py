#!/usr/bin/env python3
"""Include the upstream notices of Cargo dependencies in the binary archives."""

import json
from pathlib import Path
import re
import sys


def main():
    metadata = json.load(sys.stdin)
    workspace = set(metadata["workspace_members"])
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    warp = next(
        (package["id"] for package in metadata["packages"]
         if package["id"] in workspace and package["name"] == "r2o-warp"),
        None,
    )
    if sys.argv[2:] == ["--warp"]:
        if warp is None:
            raise SystemExit("в рабочем пространстве отсутствует r2o-warp")
        linked = {warp}
    else:
        linked = workspace - {warp}
    pending = list(linked)
    while pending:
        for dep in nodes[pending.pop()]["deps"]:
            if dep["pkg"] not in linked and any(
                kind["kind"] is None for kind in dep["dep_kinds"]
            ):
                linked.add(dep["pkg"])
                pending.append(dep["pkg"])

    texts = {}
    with Path(sys.argv[1]).open("wb") as out:
        out.write(b"Copyright and license notices for R2O's Cargo dependencies\n\n")
        for package in sorted(
            metadata["packages"], key=lambda item: (item["name"], item["version"])
        ):
            if package["id"] not in linked - workspace:
                continue
            name = f'{package["name"]} {package["version"]}'
            root = Path(package["manifest_path"]).parent
            files = {
                path for path in root.iterdir()
                if path.is_file() and re.match(
                    r"(?i)^(?:licen[cs]es?|copying|copyright|notice|unlicense)(?:[._-]|$)",
                    path.name,
                )
            }
            if package["license_file"]:
                files.add(root / package["license_file"])
            out.write(f"{name}: {package['license'] or package['license_file']}\n".encode())
            for path in sorted(files):
                texts.setdefault(path.read_bytes(), []).append(
                    f"{name}, {path.relative_to(root)}"
                )
        for content, sources in texts.items():
            out.write(f"\n--- {', '.join(sources)} ---\n".encode())
            out.write(content.rstrip() + b"\n")


if __name__ == "__main__":
    main()
