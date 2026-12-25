"""The release key on paper: scripts/release_key.sh and scripts/sign_release.sh in a terminal. REQ-OPS-010"""

from __future__ import annotations

import os
import pty
import re
import select
import subprocess
import time
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"


def run(directory: Path, script: str, *arguments: str, typed: str | None = None) -> tuple[int, str]:
    """Run a script in a terminal. Without `typed`, answer with the key that the script shows."""
    environment = {**os.environ, "RELEASE_KEY_PUB": str(directory / "release-key.pub")}
    child, terminal = pty.fork()
    if child == 0:
        os.execvpe(str(SCRIPTS / script), [script, *arguments], environment)  # noqa: S606
    output, end, answered = "", time.monotonic() + 30, False
    while time.monotonic() < end:
        if not select.select([terminal], [], [], 0.1)[0]:
            if output.endswith(": ") and not answered:
                os.write(terminal, (shown(output) if typed is None else typed).encode() + b"\n")
                answered = True
            continue
        # At the end Linux reports an error, and macOS returns nothing.
        try:
            data = os.read(terminal, 4096)
        except OSError:
            break
        if not data:
            break
        output += data.decode()
    return os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]), output


def shown(output: str) -> str:
    found = re.search(r"((?:[0-9a-f]{4} ){16}[0-9a-f]{4})", output)
    assert found, output
    return found[1]


@pytest.fixture
def release(tmp_path: Path) -> Path:
    files = tmp_path / "files"
    files.mkdir()
    (files / "a.tar.gz").write_bytes(b"first")
    (files / "b.whl").write_bytes(b"second")
    sums = subprocess.run(["sha512sum", "a.tar.gz", "b.whl"], cwd=files, capture_output=True, check=True)
    (files / "SHA512SUMS").write_bytes(sums.stdout)
    return files


def test_a_release_is_signed_with_the_key_from_the_paper(tmp_path: Path, release: Path) -> None:
    public, signature = tmp_path / "release-key.pub", release / "SHA512SUMS.sig"
    code, output = run(tmp_path, "release_key.sh", typed="0" * 68)
    assert (code, "a letter of the key is wrong" in output, public.exists()) == (1, True, False)
    code, output = run(tmp_path, "release_key.sh")
    key = shown(output)
    assert (code, output.count(key)) == (0, 1), "the typed key is not shown"
    stored = b"".join(path.read_bytes() for path in tmp_path.rglob("*") if path.is_file())
    assert key.replace(" ", "")[:64].encode() not in stored
    code, output = run(tmp_path, "release_key.sh")
    assert (code, "exists" in output) == (1, True)

    wrong = ("0" if key[0] != "0" else "1") + key[1:]
    _, other = run(tmp_path / "files", "release_key.sh")
    for typed, message in ((wrong, "a letter of the key is wrong"), (shown(other), "this is not the key of")):
        (release / "release-key.pub").unlink(missing_ok=True)
        code, output = run(tmp_path, "sign_release.sh", str(release), typed=typed)
        assert (code, message in output, signature.exists()) == (1, True, False), output

    code, output = run(tmp_path, "sign_release.sh", str(release), typed=key.upper())
    assert code == 0, output
    verify = [
        "openssl",
        "pkeyutl",
        "-verify",
        "-pubin",
        "-inkey",
        str(public),
        "-rawin",
        "-sigfile",
        str(signature),
    ]
    good = subprocess.run([*verify, "-in", str(release / "SHA512SUMS")], capture_output=True, check=False)
    changed = tmp_path / "changed"
    changed.write_bytes((release / "SHA512SUMS").read_bytes() + b"\n")
    bad = subprocess.run([*verify, "-in", str(changed)], capture_output=True, check=False)
    assert (good.returncode, bad.returncode) == (0, 1)


def test_wrong_release_files_are_not_signed(tmp_path: Path, release: Path) -> None:
    _, output = run(tmp_path, "release_key.sh")
    extra = release / "c.tar.gz"
    extra.write_bytes(b"not in the list")
    code, output = run(tmp_path, "sign_release.sh", str(release), typed="")
    assert (code, "does not list exactly" in output) == (1, True), output
    extra.unlink()
    (release / "a.tar.gz").write_bytes(b"changed")
    code, output = run(tmp_path, "sign_release.sh", str(release), typed="")
    assert (code, "did NOT match" in output) == (1, True), output
    assert not (release / "SHA512SUMS.sig").exists()
