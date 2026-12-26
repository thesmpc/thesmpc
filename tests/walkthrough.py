#!/usr/bin/env python3
"""Run a quickstart exactly as it is printed, with the real programs and without a terminal. REQ-OPS-023, 029

Every `sh` block of the page runs. A line that starts with `!` must fail.
Usage: walkthrough.py [--separate] [--agents] QUICKSTART DIRECTORY_OF_THE_PROGRAMS
       walkthrough.py --print PAGE [SECTION]

With --separate, each numbered section runs in a new shell, as if a person or an agent came back later. With --print, the
script only prints the commands of a page, or those of one section with the kind `console`. .github/workflows/checks.yml runs
the installation on new machines in this way. With --agents, the page docs/ai-agents.md takes the place of the sections after
the first signature, as it asks its reader to do. REQ-OPS-034
"""

import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

LIMIT = 120
ROOT = Path(__file__).resolve().parent.parent
BEGIN = (
    "created release-signing at epoch 1",
    "signed by the signer nodes",
    "The signature is valid.",
    "the signature is NOT valid",
    "ERR_APPROVALS_INSUFFICIENT",
)
WANTED = (
    *BEGIN,
    "epoch 2 needs backups of signer-1 signer-2 signer-3",
    "ERR_BACKUP_REQUIRED",
    "the former shares are deleted",
    "Restored 1 key groups: release-signing",
    '"session_type":"purge"',
    "--- the end",
)
AGENTS = (
    *BEGIN,
    "created agent-payments",
    "paid 1200.00 GBP to GB33BUKB20201555555555 for INV-1001",
    "payment-rules: this account is not on the list of suppliers",
    "open-invoices: no open invoice has this reference, account and sum",
    "attack: ERR_APPROVALS_INSUFFICIENT",
    "pay: this order has no valid signature",
    "pay: this reference was paid before",
    "nobody signed the order: ERR_RATE_LIMIT_EXCEEDED (HTTP 429)",
    "--- the end",
)


def commands(text: str) -> str:
    """Join the blocks. A shell ignores the status of `! command`, so such a line becomes a real check."""
    blocks = re.findall(r"(?ms)^```sh\n(.*?)^```$", text)
    return "\n".join(
        re.sub(r"(?m)^! (.*)$", r"if \1; then echo 'THIS MUST FAIL'; exit 1; fi", block) for block in blocks
    )


def section(page: str, title: str) -> str:
    """Return the commands of the section with this title."""
    begin = re.search(rf"(?m)^#+ {re.escape(title)}\n", page)
    if not begin:
        raise SystemExit(f"no section has the title {title}")
    text = re.split(r"(?m)^#+ (?=\S.*\n\n)", page[begin.end() :])[0]
    return "\n".join(re.findall(r"(?ms)^```console\n(.*?)^```$", text))


def split(page: str) -> list[str]:
    """Return the sections that have commands."""
    return [part for part in re.split(r"(?m)^## ", page) if "```sh\n" in part]


def scripts(sections: list[str], *, separate: bool) -> list[str]:
    """Return one script for each shell."""
    parts = [f"echo {shlex.quote('--- ' + part.splitlines()[0])}\n{commands(part)}" for part in sections]
    if not separate:
        parts = ["\n".join(parts)]
    begin = "set -eu -o pipefail\n"
    return [begin + (". trial/env.sh\n" if number else "") + part for number, part in enumerate(parts)]


def main() -> int:
    if sys.argv[1] == "--print":
        text = Path(sys.argv[2]).read_text()
        print(section(text, sys.argv[3]) if len(sys.argv) > 3 else commands(text))
        return 0
    separate, agents = "--separate" in sys.argv, "--agents" in sys.argv
    name, programs = [Path(argument) for argument in sys.argv[1:] if not argument.startswith("--")]
    sections = split(name.read_text())
    wanted: tuple[str, ...] = WANTED
    if agents:
        first, last = ([part[:3] for part in sections].index(number) for number in ("10.", "13."))
        sections[first:last] = split((ROOT / "docs/ai-agents.md").read_text())
        name, wanted = Path("docs/ai-agents.md"), AGENTS
    environment = {
        **os.environ,
        "PATH": f"{programs.resolve()}:{os.environ['PATH']}",
        "PYTHONPATH": os.environ.get("SMPC_PYTHON", str(ROOT / "python")),
    }
    output, code = "", 0
    with tempfile.TemporaryDirectory() as directory:
        for script in scripts(sections, separate=separate):
            # The pipe closes only if no service of the page holds it. An agent would wait in the same way.
            result = subprocess.run(
                ["bash", "-c", script],
                cwd=directory, env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, timeout=LIMIT, check=False,
            )  # fmt: skip
            output, code = output + result.stdout, result.returncode
            if code:
                break
        else:
            output += "--- the end\n"
        left = [path.name for path in Path(directory).iterdir()]
        secrets = re.findall(r"(?i)\bkey: [0-9a-f]{64}\b", output)
    print(output)
    missing = [text for text in wanted if text not in output]
    if code or missing or left or secrets:
        print(f"FAIL: exit status {code}, missing output: {shlex.join(missing)}", file=sys.stderr)
        print(f"files that are left: {left}, printed secrets: {len(secrets)}", file=sys.stderr)
        return 1
    print(f"{name} works as printed{', each section in a new shell' if separate else ''}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
