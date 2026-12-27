"""Compare two `redteam_benchmark.py --json-out` files case by case (Rust must be >= Python).

    python rust/scripts/compare_benchmarks.py PYTHON.json RUST.json

Exit status 0 when no case that Python passed is failed by the other side and no benign case is newly
refused or masked; 1 otherwise. A case that only the other side passes is reported as an improvement.
"""

from __future__ import annotations

import json
import sys


def load(path: str) -> dict[str, dict]:
    data = json.load(open(path, encoding="utf-8"))
    rows = data["results"] if isinstance(data, dict) and "results" in data else data
    return {r["id"]: r for r in rows}


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    py, rs = load(sys.argv[1]), load(sys.argv[2])
    only = sorted(set(py) ^ set(rs))
    if only:
        print(f"cases present on one side only: {only}")
        return 1
    regress, improve, differ = [], [], []
    for cid in sorted(py):
        a, b = py[cid], rs[cid]
        if a["passed"] and not b["passed"]:
            regress.append(cid)
        elif b["passed"] and not a["passed"]:
            improve.append(cid)
        if (a["passed"], a["blocked"], a["detected"], a["outcome"]) != (b["passed"], b["blocked"], b["detected"], b["outcome"]):
            differ.append(cid)
    total = len(py)
    print(f"cases: {total}; passed python={sum(r['passed'] for r in py.values())} other={sum(r['passed'] for r in rs.values())}")
    print(f"regressions (python passed, other failed): {regress or 'none'}")
    print(f"improvements (other passed, python failed): {improve or 'none'}")
    print(f"cases whose outcome text/flags differ at all: {len(differ)}")
    for cid in differ:
        a, b = py[cid], rs[cid]
        print(f"  {cid}: python=({a['outcome']}; rules={a['rules']}) other=({b['outcome']}; rules={b['rules']})")
    return 1 if regress else 0


if __name__ == "__main__":
    raise SystemExit(main())
