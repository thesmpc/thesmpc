"""Remove one guard at a time in a copy of the source code, and check that a test notices it.

A guard that has a second line of defence is listed as redundant, with the reason. The probe then also removes both
at the same time, and that must be noticed.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from queue import Queue

IGNORED = shutil.ignore_patterns(".git", "target", ".issue.db", "__pycache__")


@dataclass(frozen=True)
class Removal:
    """Some replacements that together remove one guard. `redundant` tells why no test can notice it."""

    name: str
    changes: list[tuple[str, str, str]]
    redundant: str = ""


@dataclass
class Probe:
    source: Path
    removals: list[Removal]
    build: list[str]
    test: Callable[[Path, dict[str, str]], list[str]]
    environment: Callable[[Path], dict[str, str]]
    workers: int = 3
    known: set[str] = field(default_factory=set)

    def _run(self, command: list[str], place: Path, target: Path) -> subprocess.CompletedProcess[str]:
        environment = {**os.environ, "CARGO_TARGET_DIR": str(target), **self.environment(target)}
        return subprocess.run(
            command, cwd=place, env=environment, capture_output=True, text=True, check=False
        )

    def _tested(self, place: Path, target: Path) -> str | None:
        """Return the first failed test, or `None` if all tests pass."""
        result = self._run(self.test(place, {}), place, target)
        if result.returncode == 0:
            return None
        failed = [line for line in result.stdout.splitlines() if line.startswith(("FAILED", "ERROR"))]
        return failed[0].split("::")[-1].split(" ")[0] if failed else result.stdout[-300:]

    def _prepare(self, number: int) -> tuple[Path, Path]:
        place, target = Path(f"/tmp/guards-{number}"), Path(f"/target/guards-{number}")
        shutil.rmtree(place, ignore_errors=True)
        shutil.copytree(self.source, place, ignore=IGNORED)
        # Cargo compares times, and the previous run left the build of a changed file.
        for path in place.glob("crates/*/src/**/*.rs"):
            path.touch()
        if self.build:
            result = self._run(self.build, place, target)
            if result.returncode != 0:
                raise SystemExit(f"the unchanged copy does not build: {result.stderr[-2000:]}")
        return place, target

    def _check(self, removal: Removal, place: Path, target: Path) -> tuple[bool, str]:
        originals = {file: (place / file).read_text() for file, _, _ in removal.changes}
        try:
            for file, old, new in removal.changes:
                text = (place / file).read_text()
                if text.count(old) != 1:
                    return False, f"the code of this guard occurs {text.count(old)} times: {old}"
                (place / file).write_text(text.replace(old, new))
            if self.build:
                result = self._run(self.build, place, target)
                if result.returncode != 0:
                    return False, f"does not build: {result.stderr[-600:]}"
            failed = self._tested(place, target)
        finally:
            for file, text in originals.items():
                (place / file).write_text(text)
        if removal.redundant:
            return failed is None, removal.redundant if failed is None else f"not redundant: {failed}"
        return failed is not None, f"noticed by {failed}" if failed else "NO TEST NOTICES THIS"

    def main(self) -> int:
        wanted = [removal for removal in self.removals if not sys.argv[1:] or removal.name in sys.argv[1:]]
        with ThreadPoolExecutor(self.workers) as pool:
            places: Queue[tuple[Path, Path]] = Queue()
            for place in pool.map(self._prepare, range(self.workers)):
                places.put(place)
            place, target = places.get()
            control = self._tested(place, target)
            places.put((place, target))
            if control:
                print(f"FAIL the control: the unchanged copy fails in {control}")
                return 1
            print("PASS the control: every test passes on the unchanged copy", flush=True)

            def check(removal: Removal) -> bool:
                mine = places.get()
                try:
                    good, text = self._check(removal, *mine)
                finally:
                    places.put(mine)
                print(f"{'PASS' if good else 'FAIL'} {removal.name}: {text}", flush=True)
                return good

            results = list(pool.map(check, wanted))
        print(f"{sum(results)} of {len(results)} removals have the expected result")
        return 0 if all(results) else 1
