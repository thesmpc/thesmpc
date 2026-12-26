"""The checks of scripts/release.sh around the build. A stand-in for Docker writes the files that a build would write.

.github/workflows/checks.yml runs the real build on Linux.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[2]
DOCKER = """#!/bin/sh
echo "$*" >>"$LOG"
for last; do :; done
work=$OUT/work
case "$*" in
  "volume create") echo crates ;;
  *release_build.sh*) mkdir "$work/${last#/work/}" && echo hash >"$work/${last#/work/}/SHA512SUMS" ;;
  *"package.py programs"*) echo archive >"$work/${last#/work/}" ;;
  *server_package.py*) echo server >"$work/server.whl" ;;
  *"package.py sdk"*) echo client >"$work/client.whl" ;;
esac
"""


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    """Create a repository with one commit, which contains the script under test."""
    root = tmp_path / "repository"
    (root / "scripts").mkdir(parents=True)
    (root / "docker").mkdir()
    for name in ("Cargo.toml", ".gitignore", "scripts/release.sh"):
        shutil.copy(ROOT / name, root / name)
    git = ["git", "-c", "user.name=test", "-c", "user.email=test@example.com", "-C", str(root)]
    for command in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "test"]):
        subprocess.run([*git, *command], check=True)
    return root


def release(repository: Path, tmp_path: Path) -> tuple[subprocess.CompletedProcess[str], Path, list[str]]:
    """Run the script with only the programs of a small Linux system, which has no `shasum`."""
    programs, out, log = tmp_path / "bin", tmp_path / "out", tmp_path / "log"
    shutil.rmtree(programs, ignore_errors=True)
    shutil.rmtree(out, ignore_errors=True)
    log.unlink(missing_ok=True)
    programs.mkdir()
    (programs / "docker").write_text(DOCKER)
    (programs / "docker").chmod(0o755)
    names = "sh cat date diff dirname git id ls mkdir mv rm sed sha512sum tar"
    for name in names.split():
        found = shutil.which(name)
        assert found, name
        (programs / name).symlink_to(found)
    environment = {**os.environ, "PATH": str(programs), "OUT": str(out), "LOG": str(log)}
    result = subprocess.run(
        [programs / "sh", repository / "scripts/release.sh", out, "aarch64"],
        env=environment, capture_output=True, text=True, check=False, timeout=60,
    )  # fmt: skip
    return result, out, log.read_text().splitlines() if log.exists() else []


def test_files_that_git_does_not_track_do_not_stop_a_release(repository: Path, tmp_path: Path) -> None:
    """REQ-OPS-031: `pip install ./python` leaves such files, and a small Linux system has no `shasum`."""
    (repository / "python/build").mkdir(parents=True)
    (repository / "python/build/left").write_text("from pip")
    (repository / "another file").write_text("from a person")
    result, out, _ = release(repository, tmp_path)
    assert result.returncode == 0, result.stderr
    names = sorted(path.name for path in out.iterdir())
    assert len(names) == 4, names
    check = subprocess.run(["sha512sum", "-c", "SHA512SUMS"], cwd=out, capture_output=True, check=False)
    assert check.returncode == 0
    assert len((out / "SHA512SUMS").read_text().splitlines()) == 3
    assert "It does not have our signature." in result.stdout


def test_a_change_that_is_not_in_the_commit_stops_a_release(repository: Path, tmp_path: Path) -> None:
    """REQ-OPS-032, with the same tree without the change as the control."""
    original = (repository / "Cargo.toml").read_text()
    (repository / "Cargo.toml").write_text(original + "# changed\n")
    result, _, calls = release(repository, tmp_path)
    assert result.returncode == 2
    assert "changes that are not in a commit" in result.stderr
    assert not calls, "the script started a build"
    (repository / "Cargo.toml").write_text(original)
    assert release(repository, tmp_path)[0].returncode == 0
