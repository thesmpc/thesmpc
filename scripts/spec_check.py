#!/usr/bin/env python3
"""Check SPEC.md for duplicate IDs, dangling references and broken tables, and find the test of every requirement.

A requirement needs its ID in a test, a probe or a script, or else a row in docs/traceability.md. The summary counts
these rows separately, because they are no tests. A comment in the product source is only an intention, so it is
checked for missing IDs but never counts.
Usage: spec_check.py [--trace]
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REQ = r"REQ-[A-Z]+-\d{3}"
EVIDENCE = ("crates", "tests", "python", "audit", "scripts")
TRACE = "docs/traceability.md"


def expand(text: str) -> set[str]:
    """Return every ID in the text, including the short forms `REQ-X-001 to 004, 007`."""
    found: set[str] = set()
    for area, rest in re.findall(r"REQ-([A-Z]+)-(\d{3}(?:(?:, | to )\d{3}(?!\d))*)", text):
        for first, last in re.findall(r"(\d{3})(?: to (\d{3}))?", rest):
            found |= {f"REQ-{area}-{number:03d}" for number in range(int(first), int(last or first) + 1)}
    return found


def is_evidence(file: Path) -> bool:
    """Tell a test from the product source, which stands under `crates` and `python` too."""
    parts = file.relative_to(ROOT).parts
    return parts[0] not in {"crates", "python"} or "tests" in parts or file.stem.endswith("_tests")


def named_ids() -> tuple[set[str], set[str]]:
    """Return the IDs that a test or a script names, and the IDs that any file names."""
    evidence: set[str] = set()
    named: set[str] = set()
    for place in EVIDENCE:
        for file in sorted((ROOT / place).rglob("*")):
            text_file = file.suffix in {".rs", ".py", ".sh", ".md"} and "target" not in file.parts
            if text_file and file != Path(__file__).resolve():
                found = expand(file.read_text(encoding="utf-8"))
                named |= found
                if is_evidence(file):
                    evidence |= found
    return evidence, named


def trace_rows() -> dict[str, set[str]]:
    """Return the IDs in the tables of each section of docs/traceability.md."""
    rows: dict[str, set[str]] = {}
    section = ""
    for line in (ROOT / TRACE).read_text(encoding="utf-8").splitlines():
        if line.startswith("## "):
            section = line[3:]
        elif line.startswith("| REQ-"):
            rows.setdefault(section, set()).update(expand(line.split("|")[1]))
    return rows


def main() -> int:
    text = (ROOT / "SPEC.md").read_text(encoding="utf-8")
    ids = re.findall(rf"(?m)^({REQ}): ", text)
    problems = [f"duplicate ID {name}" for name in sorted({name for name in ids if ids.count(name) > 1})]
    problems += [f"reference to missing ID {name}" for name in sorted(expand(text) - set(ids))]
    previous = (0, 0)
    for number, line in enumerate(text.splitlines(), 1):
        if line.startswith("|"):
            columns = len(re.findall(r"(?<!\\)\|", line))
            if previous[0] == number - 1 and previous[1] != columns:
                problems.append(f"line {number}: the table row has a different number of columns")
            previous = (number, columns)
    evidence, named = named_ids()
    rows = trace_rows()
    listed = set().union(*rows.values())
    problems += [f"a file names missing ID {name}" for name in sorted((named | listed) - set(ids))]
    missing = [name for name in ids if name not in evidence | listed]
    if "--trace" in sys.argv:
        problems += [f"no evidence for {name}" for name in missing]
    for problem in problems:
        print(problem)
    print(f"{len(ids)} requirements, {len(evidence & set(ids))} named by a test or script here")
    for section, found in rows.items():
        print(f"  {len(found - evidence)} more: {section}")
    print(f"  {len(missing)} without a test or a reason. {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
