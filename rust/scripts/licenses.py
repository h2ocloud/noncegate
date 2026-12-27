"""List the licence of every crate in the release build (what ends up in the binary).

    python rust/scripts/licenses.py            # Markdown table to stdout

Reads `cargo metadata` + `cargo tree -e normal` for the host target, so build/dev-only crates are not listed.
"""

from __future__ import annotations

import json
import subprocess
from collections import defaultdict
from pathlib import Path

CRATE = Path(__file__).resolve().parents[1]


def run(*cmd: str) -> str:
    return subprocess.run(cmd, cwd=CRATE, check=True, capture_output=True, text=True).stdout


def main() -> None:
    meta = json.loads(run("cargo", "metadata", "--format-version", "1", "--locked"))
    by_id = {p["id"]: p for p in meta["packages"]}
    names = {line.split(" ")[0] + " " + line.split(" ")[1].lstrip("v") for line in run("cargo", "tree", "-e", "normal", "--prefix", "none", "--locked").splitlines() if line.strip() and " " in line}
    groups: dict[str, list[str]] = defaultdict(list)
    for p in by_id.values():
        if f"{p['name']} {p['version']}" in names and p["name"] != "noncegate":
            groups[p.get("license") or "UNKNOWN"].append(f"{p['name']} {p['version']}")
    print("| Licence (SPDX expression) | Crates |\n|---|---|")
    for lic in sorted(groups):
        print(f"| `{lic}` | {len(groups[lic])}: {', '.join(sorted(groups[lic]))} |")


if __name__ == "__main__":
    main()
