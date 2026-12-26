#!/usr/bin/env python3
"""Pack release files so that equal content gives equal bytes. It runs inside the container of scripts/release.sh.

Usage: package.py programs DIRECTORY ARCHIVE     the programs with the documentation of this repository
       package.py sdk DIRECTORY                  the wheel and the source distribution of the Python client
"""

import gzip
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EPOCH = int(os.environ["SOURCE_DATE_EPOCH"])
PROGRAMS = ("smpc-signer", "smpc-verify", "smpc-approve", "smpc-coordinate", "smpc-coordinator")


def pack(files: dict[str, Path], archive: Path) -> None:
    """Write a tar archive with sorted names, one owner, and the time of the commit."""
    data = io.BytesIO()
    top = archive.name.removesuffix(".tar.gz")
    with tarfile.open(fileobj=data, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, path in sorted(files.items()):
            entry = tarfile.TarInfo(f"{top}/{name}")
            content = path.read_bytes()
            entry.size, entry.mtime = len(content), EPOCH
            entry.mode = 0o755 if name in PROGRAMS or path.stat().st_mode & 0o100 else 0o644
            tar.addfile(entry, io.BytesIO(content))
    archive.write_bytes(gzip.compress(data.getvalue(), 9, mtime=0))


def tree(directory: Path, base: Path) -> dict[str, Path]:
    return {str(path.relative_to(base)): path for path in directory.rglob("*") if path.is_file()}


def check_links(files: dict[str, Path]) -> None:
    """Stop if a page of the archive links to a file that the archive does not contain."""
    for name, path in files.items():
        if path.suffix != ".md":
            continue
        for link in re.findall(r"\]\(([^)#]+)", path.read_text()):
            target = os.path.normpath(Path(name).parent / link)
            if "://" not in link and target not in files:
                raise SystemExit(f"{name} links to {link}, which is not in the archive")


def programs(directory: Path, archive: Path) -> None:
    files = tree(directory, directory) | tree(ROOT / "docs", ROOT) | tree(ROOT / "deploy", ROOT)
    front = ("LICENSE", "README.md", "AGENTS.md", "SPEC.md", "SECURITY.md", "CONTRIBUTING.md", "CHANGELOG.md")
    files |= {name: ROOT / name for name in (*front, "audit/REPORT.md", "python/README.md")}
    check_links(files)
    pack(files, archive)


def sdk(directory: Path) -> None:
    # The wheel contains the permissions of its files, also of those that the build creates.
    os.umask(0o022)
    with tempfile.TemporaryDirectory() as temporary:
        source = Path(temporary) / "python"
        shutil.copytree(ROOT / "python", source)
        shutil.copy(ROOT / "LICENSE", source)
        for path in source.rglob("*"):
            path.chmod(0o755 if path.is_dir() else 0o644)
        command = [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            "-q",
            "--no-deps",
            "--no-build-isolation",
            "--no-index",
        ]
        subprocess.run([*command, "-w", str(directory), str(source)], check=True)
        # The build writes its own times into the source distribution, so its files go into a new archive.
        build = "import sys; from setuptools import build_meta; build_meta.build_sdist(sys.argv[1])"
        subprocess.run(
            [sys.executable, "-c", build, temporary], cwd=source, check=True, stdout=subprocess.DEVNULL
        )
        (built,) = Path(temporary).glob("*.tar.gz")
        with tarfile.open(built) as archive:
            archive.extractall(temporary, filter="data")
        content = Path(temporary) / built.name.removesuffix(".tar.gz")
        pack(tree(content, content), directory / built.name)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["programs", directory, archive]:
            programs(Path(directory), Path(archive))
        case ["sdk", directory]:
            sdk(Path(directory))
        case _:
            raise SystemExit(__doc__)
