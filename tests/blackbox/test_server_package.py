"""The package `thesmpc-server` contains the programs of a release archive. REQ-OPS-025, 026"""

from __future__ import annotations

import hashlib
import os
import platform
import re
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Callable
from pathlib import Path

from harness import BIN

ROOT = Path(__file__).parents[2]
PROGRAMS = ("smpc-approve", "smpc-coordinate", "smpc-coordinator", "smpc-signer", "smpc-verify")
VERSION = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
HERE = platform.machine()
OTHER = {"x86_64": "aarch64", "aarch64": "x86_64"}


def run(script: str, *arguments: str | Path) -> subprocess.CompletedProcess[str]:
    environment = {**os.environ, "SOURCE_DATE_EPOCH": "1700000000"}
    command = [sys.executable, ROOT / "scripts" / script, *arguments]
    return subprocess.run(command, env=environment, capture_output=True, text=True, check=False)


def release(directory: Path, change: Callable[[Path], None] = lambda _: None, processor: str = HERE) -> Path:
    """Make a release archive as scripts/release.sh does. `change` acts before the list of hashes exists."""
    built = directory / "built"
    built.mkdir(parents=True)
    for name in PROGRAMS:
        shutil.copy(BIN / name, built)
    (built / "THIRD-PARTY.txt").write_text("The licences of the included software.\n")
    change(built)
    sums = "".join(
        f"{hashlib.sha512(path.read_bytes()).hexdigest()}  {path.name}\n" for path in sorted(built.iterdir())
    )
    (built / "SHA512SUMS").write_text(sums)
    archive = directory / f"thesmpc-{VERSION}-{processor}-linux.tar.gz"
    result = run("package.py", "programs", built, archive)
    assert result.returncode == 0, result.stderr
    return archive


def test_pip_installs_the_programs_of_the_archive_unchanged(tmp_path: Path) -> None:
    archive = release(tmp_path / "release")
    wheels = []
    for name in ("first", "second"):
        (tmp_path / name).mkdir()
        result = run("server_package.py", archive, tmp_path / name)
        assert result.returncode == 0, result.stderr
        wheels.append(tmp_path / name / result.stdout.strip())
    assert wheels[0].read_bytes() == wheels[1].read_bytes()

    environment = tmp_path / "environment"
    subprocess.run([sys.executable, "-m", "venv", environment], check=True)
    pip = [str(environment / "bin/python"), "-m", "pip", "-q", "--disable-pip-version-check"]
    subprocess.run([*pip, "install", "--no-index", str(wheels[0])], check=True)
    for name in PROGRAMS:
        assert (environment / "bin" / name).read_bytes() == (BIN / name).read_bytes(), name
        shown = subprocess.run(
            [environment / "bin" / name, "--version"], capture_output=True, text=True, check=True
        )
        assert shown.stdout.split() == [name, VERSION]
    (information,) = environment.glob("lib/python*/site-packages/thesmpc_server-*.dist-info")
    assert (information / "licenses/LICENSE").read_bytes() == (ROOT / "LICENSE").read_bytes()
    assert (
        information / "licenses/THIRD-PARTY.txt"
    ).read_text() == "The licences of the included software.\n"
    subprocess.run([*pip, "uninstall", "-y", "thesmpc-server"], check=True)
    assert not [name for name in PROGRAMS if (environment / "bin" / name).exists()]


def damage(archive: Path) -> None:
    """Change one byte of a program inside the archive, and keep the list of hashes."""
    import gzip

    content = bytearray(gzip.decompress(archive.read_bytes()))
    place = content.index((BIN / "smpc-signer").read_bytes()) + 5000
    content[place] ^= 1
    archive.write_bytes(gzip.compress(bytes(content)))


def test_the_package_never_contains_another_program(tmp_path: Path) -> None:
    def dynamic(built: Path) -> None:
        shutil.copy(Path(sys.executable).resolve(), built / "smpc-verify")

    def script(built: Path) -> None:
        (built / "smpc-verify").write_text("#!/bin/sh\n")

    def missing(built: Path) -> None:
        (built / "smpc-verify").unlink()

    damaged = release(tmp_path / "damaged")
    damage(damaged)
    renamed = tmp_path / f"thesmpc-latest-{HERE}-linux.tar.gz"
    shutil.copy(release(tmp_path / "good"), renamed)
    cases = {
        "smpc-signer does not have the hash of SHA512SUMS": damaged,
        f"smpc-approve is not a program for {OTHER[HERE]}": release(
            tmp_path / "other", processor=OTHER[HERE]
        ),
        "smpc-verify is not static": release(tmp_path / "dynamic", dynamic),
        "smpc-verify is not a program for a 64-bit Linux system": release(tmp_path / "script", script),
        "SHA512SUMS of the archive does not list smpc-verify": release(tmp_path / "missing", missing),
        "is not the name of a release archive": renamed,
    }
    output = tmp_path / "output"
    output.mkdir()
    for message, archive in cases.items():
        result = run("server_package.py", archive, output)
        assert (result.returncode, message in result.stderr) == (1, True), (message, result.stderr)
        assert not list(output.iterdir()), message


def test_the_option_server_installs_the_same_version() -> None:
    """A post-release of the client changes only its metadata, so it still needs the programs of its version."""
    project = tomllib.loads((ROOT / "python/pyproject.toml").read_text())["project"]
    assert re.fullmatch(rf"{re.escape(VERSION)}(\.post\d+)?", project["version"])
    assert project["optional-dependencies"]["server"] == [f"thesmpc-server=={VERSION}.*"]
