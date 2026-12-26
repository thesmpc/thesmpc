"""The documentation names only commands, options, files, codes, and settings that exist."""

from __future__ import annotations

import os
import re
import resource
import subprocess
from functools import cache
from pathlib import Path

import pytest
from harness import BIN

ROOT = Path(__file__).parents[2]
FRONT = (
    "README.md",
    "AGENTS.md",
    "deploy/compose/README.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CHANGELOG.md",
    "python/README.md",
    "python/server/README.md",
)
PAGES = [*(ROOT / name for name in FRONT), *sorted((ROOT / "docs").glob("*.md"))]
TOOLS = ("smpc-signer", "smpc-coordinator", "smpc-verify", "smpc-approve", "smpc-coordinate")


def text(name: str) -> str:
    """Return a page as one line, because its line breaks have no meaning."""
    return " ".join((ROOT / name).read_text().split())


@cache
def options(program: str, command: str) -> set[str] | None:
    """Return the options of a command, or `None` if it does not exist."""
    result = subprocess.run([BIN / program, command, "--help"], capture_output=True, text=True, check=False)
    return (
        set(re.findall(r"--[a-z][a-z-]*", result.stdout)) | {"--config"} if result.returncode == 0 else None
    )


def test_the_necessary_statements() -> None:
    """REQ-OPS-011 to 013, 024, 027, REQ-LANG-026"""
    limits, operations = text("docs/limits.md"), text("docs/operations.md")
    assert "The authors audited THESMPC themselves." in limits
    for page in PAGES:
        # Until a report exists, only the word "outside" or "independent" beside an audit would be such a claim.
        assert not re.search(r"(?i)(outside|external|independent)(ly)? audit", page.read_text()), page
    assert "THESMPC contains no FIPS 140-3 validated module" in limits
    for name in ("python/server/README.md", "python/README.md", "docs/quickstart.md"):
        assert "`pip` does not check our release signature" in text(name), name
    steps = [
        operations.index(step)
        for step in ("1. **Refresh.**", "2. **Back up every signer node.**", "3. **Purge.**")
    ]
    assert steps == sorted(steps)
    # Section 1.1 of the specification.
    for limit in (
        "Stop the service, use up approval tokens, delay a purge, leave out its own audit records",
        "report a failure after it obtained a signature",
        "If `n` is less than `2t` minus 1, also stop signing",
        "up to `n` minus `t` plus 1 signatures",
        "loses its storage and all of its backups cannot be replaced",
        "The identity keys and the ML-DSA keys of a key group never change",
        "Disable memory snapshots, live migration and hibernation",
    ):
        assert limit in limits, limit
    unchecked = limits[limits.index("## Values that a client cannot check") :]
    for value in (
        "participant_ids",
        "session_id",
        "/v1/health",
        "/v1/audit/verify",
        "backups_missing",
        "error message",
    ):
        assert value in unchecked, value
    assert "The Python module `ssl` cannot restrict the group before Python 3.15" in limits
    assert "the pinned server enforces the group" in limits


@pytest.mark.parametrize("page", PAGES, ids=lambda page: str(page.relative_to(ROOT)))
def test_each_page_names_only_real_things(page: Path) -> None:
    content = page.read_text()
    for target in re.findall(r"\]\((?!https?:)([^)#]+)", content):
        assert (page.parent / target).exists(), target
    for path in set(re.findall(r"\b(?:scripts|deploy)/[\w./-]+\w", content)):
        assert (ROOT / path).exists(), path
    joined = content.replace("\\\n", " ")
    calls = re.findall(rf"\b({'|'.join(TOOLS)})((?: --config \S+)?) ([a-z][a-z-]+)([^\n`|]*)", joined)
    for program, _, command, rest in calls:
        if options(program, command) is None:
            # Only a sentence can have another word after the name of a program.
            assert not re.search(rf"(?m)^[ $]*{program}.* {command}\b", joined), (program, command)
            continue
        used = set(re.findall(r"--[a-z][a-z-]*", rest))
        assert used <= (options(program, command) or set()), (program, command, used)
    spec = (ROOT / "SPEC.md").read_text()
    for code in re.findall(r"ERR_[A-Z_]+", content):
        assert f"| `{code}` |" in spec, code


def test_the_systemd_check_follows_the_page() -> None:
    page = (ROOT / "docs/operations.md").read_text()
    section = page[page.index("## Install a signer node") : page.index("## Prepare for a failure")]
    script = (ROOT / "tests/systemd/signer.sh").read_text().splitlines()
    first, _, helper, *_ = re.findall(r"(?ms)^```console\n(.*?)^```$", section)
    lines = [*first.splitlines(), *helper.splitlines()]
    assert len(lines) == 8
    for line in lines:
        assert line in script, line


def test_the_quickstart_warns_before_its_first_command() -> None:
    """REQ-OPS-028"""
    page = (ROOT / "docs/quickstart.md").read_text()
    warning = page.index("**This installation is a trial. Never use it for a real key.**")
    assert warning < page.index("```")


def test_the_production_guide_installs_as_the_other_guides_do() -> None:
    """REQ-OPS-030. scripts/production.py runs this page."""
    production = (ROOT / "docs/production.md").read_text().splitlines()
    for name, heading in (
        ("operations.md", "## Install a signer node"),
        ("coordinator.md", "## Install the coordinator"),
    ):
        page = (ROOT / "docs" / name).read_text()
        block = re.findall(r"(?ms)^```console\n(.*?)^```$", page[page.index(heading) :])[0]
        lines = [line for line in block.splitlines() if "signer-1.json" not in line]
        assert len(lines) == 7, lines
        for line in lines:
            assert line in production, line


def test_the_example_configuration_is_valid() -> None:
    """The node reads the example file, and stops only at the placeholder of the fingerprint."""
    example = ROOT / "deploy" / "signer.toml"
    result = subprocess.run(
        [BIN / "smpc-signer", "--config", example, "check-policy"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1
    assert "hexadecimal" in result.stderr, result.stderr


@pytest.mark.parametrize(
    ("limit", "sudo", "works"),
    [(65536, 1, False), (65536, None, False), (65536, 0, True), (1 << 30, 1, True)],
)
def test_env_sh_says_what_to_do_about_the_memory_limit(
    tmp_path: Path, limit: int, sudo: int | None, works: bool
) -> None:
    """A normal user has no right to raise the limit, and `sudo` refuses, is missing, works, or is not necessary."""
    page = (ROOT / "docs/quickstart.md").read_text()
    lines = re.search(r"(?ms)^cat >> env\.sh <<'END'\n(.*?)^END$", page)
    assert lines
    (tmp_path / "env.sh").write_text(lines[1])
    if sudo is not None:
        (tmp_path / "sudo").write_text(f'#!/bin/sh\necho "asked for: $*"\nexit {sudo}\n')
        (tmp_path / "sudo").chmod(0o755)
    # The user of the test cannot open the folders above this one, so the path of `sudo` is relative.
    tmp_path.chmod(0o755)
    result = subprocess.run(
        ["bash", "-c", ". ./env.sh && type pin"],
        cwd=tmp_path, env={"PATH": f".:{os.environ['PATH']}"}, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, check=False, user=65534, extra_groups=[],
        preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_MEMLOCK, (limit, limit)),
    )  # fmt: skip
    assert (result.returncode == 0) == works, result.stderr
    assert ("docker run --ulimit memlock=-1" in result.stderr) != works
    assert ("--memlock=unlimited" in result.stdout) == (sudo is not None and limit == 65536)
