#!/usr/bin/env python3
"""Check the C4 diagrams in docs/architecture against their DOT sources and against docs/architecture.md.

The SVG and the PNG file of a diagram contain the SHA-256 of the DOT file that they came from. This check fails if one
of them came from another source, if the page does not show a diagram, or if the text of the page does not name a box.
"""

import hashlib
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGE = ROOT / "docs" / "architecture.md"
LABEL = "source-sha256"


def png_source(data: bytes) -> str:
    """Return the hash from the text entry of a PNG file."""
    at = 8
    while at < len(data):
        (length,), kind = struct.unpack_from(">I", data, at), data[at + 4 : at + 8]
        if kind == b"tEXt" and data[at + 8 :].startswith(LABEL.encode() + b"\0"):
            return data[at + 8 + len(LABEL) + 1 : at + 8 + length].decode("latin-1")
        at += 12 + length
    return ""


def boxes(dot: str) -> set[str]:
    """Return the name of each box and frame, without the number of a repeated one."""
    body = dot[dot.index("];") :]
    names = {name for name in re.findall(r"<B>([^<]+)</B>", body) if name != "Key"}
    parts = {part for name in names for part in name.split(":")}
    return {re.sub(r"(,.*| \d+( to n)?$)", "", part).strip().lower() for part in parts}


def problems(source: Path, page: str) -> list[str]:
    dot = source.read_text(encoding="utf-8")
    digest = hashlib.sha256(dot.encode()).hexdigest()
    svg = re.search(
        rf"<metadata>{LABEL}:(\w+)</metadata>", source.with_suffix(".svg").read_text(encoding="utf-8")
    )
    found = []
    if not svg or svg[1] != digest:
        found.append(f"{source.stem}.svg does not come from {source.name}")
    if png_source(source.with_suffix(".png").read_bytes()) != digest:
        found.append(f"{source.stem}.png does not come from {source.name}")
    if f"(architecture/{source.stem}.png)" not in page:
        found.append(f"{PAGE.name} does not show {source.stem}.png")
    text = " ".join(re.sub(r"!\[[^]]*\]", "", page).lower().split())
    found += [
        f"{PAGE.name} does not name the box `{name}` of {source.name}"
        for name in boxes(dot)
        if name not in text
    ]
    return found


def main() -> int:
    sources = sorted(PAGE.with_suffix("").glob("*.dot"))
    page = PAGE.read_text(encoding="utf-8")
    found = [problem for source in sources for problem in problems(source, page)]
    print(*found, f"{len(sources)} diagrams, {len(found)} problems", sep="\n")
    return 1 if found or not sources else 0


if __name__ == "__main__":
    sys.exit(main())
