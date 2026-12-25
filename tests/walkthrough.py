#!/usr/bin/env python3
"""Run a quickstart exactly as it is printed, with the real programs. REQ-OPS-023

Every `sh` block of the page runs in one shell with a terminal, and this script types the answers of the person.
A line that starts with `!` must fail.
Usage: walkthrough.py PAGE DIRECTORY_OF_THE_PROGRAMS
"""

import os
import pty
import re
import select
import shlex
import sys
import tempfile
import time
from pathlib import Path

PASSPHRASE = b"correct horse battery staple"
LIMIT = 120
ROOT = Path(__file__).resolve().parent.parent


def script(page: str) -> str:
    """Join the blocks. A shell ignores the status of `! command`, so such a line becomes a real check."""
    parts = ["set -eu -o pipefail"]
    for number, block in enumerate(re.findall(r"(?ms)^```sh\n(.*?)^```$", page), 1):
        commands = re.sub(r"(?m)^! (.*)$", r"if \1; then echo 'THIS MUST FAIL'; exit 1; fi", block)
        parts.append(f"echo '--- block {number}'\n{commands}")
    return "\n".join([*parts, "echo '--- the end'"])


def answer(line: bytes, directory: Path) -> bytes | None:
    """Return what a person types at this prompt."""
    if re.search(rb"Backup key: $", line):
        text = (directory / "trial" / "backup-3-c.txt").read_text()
        found = re.search(r"Backup key: ([0-9a-f]{64})", text)
        assert found
        return found[1].encode()
    if re.search(rb"(?i)(passphrase[^\n]*|Again): $", line):
        return PASSPHRASE
    if re.search(rb"\byes\b[^\n]*[:?] $", line):
        return b"yes"
    return None


def run(program: str, directory: Path, environment: dict[str, str]) -> tuple[int, str]:
    path = directory / "blocks.sh"
    path.write_text(program)
    child, terminal = pty.fork()
    if child == 0:
        os.chdir(directory)
        os.execvpe("bash", ["bash", str(path)], environment)  # noqa: S606
    output, line, end = b"", b"", time.monotonic() + LIMIT
    done, status = 0, 0
    while time.monotonic() < end:
        if not select.select([terminal], [], [], 0.2)[0]:
            # After a failed command the services of the page still hold the terminal, so its end says nothing.
            done, status = os.waitpid(child, os.WNOHANG)
            if done:
                break
            reply = answer(line, directory)
            if reply is not None:
                os.write(terminal, reply + b"\n")
                line = b""
            continue
        try:
            data = os.read(terminal, 65536)
        except OSError:
            break
        output += data
        line = (line + data).rsplit(b"\n", 1)[-1]
    else:
        os.kill(child, 9)
        output += b"\nTHE TIME IS OVER\n"
    if not done:
        status = os.waitpid(child, 0)[1]
    return os.waitstatus_to_exitcode(status), output.decode(errors="replace")


def main() -> int:
    page, programs = Path(sys.argv[1]), sys.argv[2]
    environment = {
        **os.environ,
        "PATH": f"{programs}:{os.environ['PATH']}",
        "PYTHONPATH": os.environ.get("SMPC_PYTHON", str(ROOT / "python")),
        "TERM": "dumb",
    }
    with tempfile.TemporaryDirectory() as directory:
        code, output = run(script(page.read_text()), Path(directory), environment)
    print(output)
    wanted = (
        "created release-signing at epoch 1",
        "signed by the signer nodes",
        "epoch 2 needs backups of signer-1 signer-2 signer-3",
        "ERR_BACKUP_REQUIRED",
        "the former shares are deleted",
        "Restored 1 key groups: release-signing",
        '"session_type":"purge"',
        "--- the end",
    )
    missing = [text for text in wanted if text not in output]
    if code or missing:
        print(f"FAIL: exit status {code}, missing output: {shlex.join(missing)}", file=sys.stderr)
        return 1
    print(f"{page} works as printed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
