"""Run the repository's scripted OpenAI-compatible mock upstream (`tests/mock_upstream.py`) on its own.

    PYTHONPATH=src python rust/scripts/standalone_mock.py [PORT_FILE]

Prints the base URL (`http://127.0.0.1:<port>/v1`) on the first line, writes it to PORT_FILE if given, and serves
until it is killed. Used to put a separately started guardrail (the Rust binary or the Python service) in front of
the same mock for `scripts/redteam_benchmark.py --live-url ...` and for the latency comparison.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tests.mock_upstream import MockServer  # noqa: E402


def main() -> None:
    mock = MockServer()
    mock.start()
    print(mock.base_url, flush=True)
    if len(sys.argv) > 1:
        Path(sys.argv[1]).write_text(mock.base_url + "\n", encoding="utf-8")
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
