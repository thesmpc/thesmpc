"""The common part of the live probes: a set of real processes, and one line for each claim."""

from __future__ import annotations

import os
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

PUBLIC = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(PUBLIC / "tests" / "blackbox"), str(PUBLIC / "python")]
os.environ.setdefault("SMPC_BIN", "/target/release")


class Report:
    """Prints the result of each claim with its evidence."""

    def __init__(self) -> None:
        self.failed = 0

    def check(self, claim: str, good: bool, evidence: object) -> None:
        self.failed += not good
        print(f"{'PASS' if good else 'FAIL'} {claim}: {evidence}", flush=True)

    def end(self) -> int:
        return 1 if self.failed else 0


@contextmanager
def directory() -> Iterator[Path]:
    with tempfile.TemporaryDirectory(prefix="thesmpc-probe-") as path:
        yield Path(path)
