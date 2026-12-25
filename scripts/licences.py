#!/usr/bin/env python3
"""Print the licence texts of all software that is a part of the given programs.

Usage: licences.py CRATE...
"""

import json
import re
import subprocess
import sys
from pathlib import Path

PERMITTED = {
    "0BSD", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "CC0-1.0", "ISC", "MIT", "MIT-0", "Unicode-3.0", "Unlicense",
    "Zlib",
}  # fmt: skip
NAMES = re.compile(r"^(licen[cs]e|copying|copyright|notice)", re.IGNORECASE)
# These parts come from the compiler image and have no crate.
RUNTIME = """The Rust standard library, MIT OR Apache-2.0, https://github.com/rust-lang/rust
musl, MIT, Copyright (c) 2005-2020 Rich Felker, et al., https://musl.libc.org
SQLite, public domain, https://sqlite.org/copyright.html
"""


def cargo(*arguments: str) -> str:
    return subprocess.run(["cargo", *arguments], capture_output=True, text=True, check=True).stdout


def check(name: str, expression: str) -> None:
    """Every part of an `AND` needs a permitted choice."""
    for part in re.split(r"\s+AND\s+", expression.replace("/", " OR ")):
        choices = set(re.split(r"\s+OR\s+", part.strip("() ")))
        if not choices & PERMITTED:
            raise SystemExit(f"{name}: the licence {expression!r} is not in the list of permitted ones")


def main() -> int:
    roots = [option for crate in sys.argv[1:] for option in ("-p", crate)]
    tree = cargo("tree", "--locked", "--offline", *roots, "-e", "normal", "--prefix", "none", "-f", "{p}")
    used = set(re.findall(r"(?m)^(\S+) v(\S+)", tree))
    packages = json.loads(cargo("metadata", "--locked", "--offline", "--format-version", "1"))["packages"]
    print("The programs contain the following software.\n")
    print(RUNTIME)
    for package in sorted(packages, key=lambda package: (package["name"], package["version"])):
        name = f"{package['name']} {package['version']}"
        if (package["name"], package["version"]) not in used or package["name"].startswith("smpc-"):
            continue
        check(name, package["license"] or "")
        print(f"{'=' * 80}\n{name}\n{package['license']}\n{package['repository'] or ''}\n")
        directory = Path(package["manifest_path"]).parent
        found = sorted(path for path in directory.rglob("*") if path.is_file() and NAMES.match(path.name))
        files = [path for path in found if path.suffix not in {".rs", ".py", ".go", ".html"}]
        if not files:
            if "Apache-2.0" not in package["license"]:
                raise SystemExit(f"{name}: the package has no licence text")
            print(
                "The package has no licence file. It is used here under Apache-2.0. See the file LICENSE.\n"
            )
        for file in files:
            print(f"{'-' * 80}\n{file.relative_to(directory)}\n")
            print(file.read_text(encoding="utf-8", errors="replace").strip() + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
