#!/usr/bin/env python3
"""Run the commands of docs/production.md on eight separate systems with systemd.

REQ-OPS-030. Usage: python3 scripts/production.py DIRECTORY_OF_A_RELEASE

It runs on the host and needs Docker. The directory comes from scripts/release.sh. Each system is a container with Debian 13
and a software TPM, and their network has no connection to the internet. Afterwards the script restarts all systems, stops the
coordinator and signs without it, and restores a signer node, with the commands of docs/operations.md. It also runs the
example of docs/clients.md, which uses no client library.

A test that uses only the names of the page cannot find a command that depends on them. So one signer host and one approver
machine have other host names, and this approver machine gets its passphrase from another program than the TPM.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import textwrap
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SIGNERS = ("signer-1", "signer-2", "signer-3")
APPROVERS = ("approver-1", "approver-2")
MACHINES = (*SIGNERS, "coordinator", "administrator", "application", *APPROVERS)
HOST_NAMES = {"signer-2": "hsm-room-b", "approver-2": "pay-check-eu-1"}
NO_TPM = "approver-2"
PLACES = {
    "each signer host": SIGNERS,
    "the coordinator host": ("coordinator",),
    "the administrator machine": ("administrator",),
    "the application machine": ("application",),
    "each approver machine": APPROVERS,
    "every machine": MACHINES,
}
PLACE = "|".join(PLACES)
# On these two the page needs no root.
PERSONS = ("administrator", "application")
IMAGE = "thesmpc-production:local"
STEP = re.compile(
    rf"(?ms)^\*\*On (?P<on>{PLACE}):\*\*\n\n```sh\n(?P<block>.*?)^```$|"
    rf"^- \*\*Copy `(?P<file>[^`]+)` from (?P<source>{PLACE}) to (?P<targets>.*?)\.\*\*$"
)
PREFIX = f"thesmpc-production-{os.getpid()}"


@dataclass
class Step:
    """A block of commands, or a file that goes from one machine to others."""

    machines: tuple[str, ...]
    block: str = ""
    file: str = ""
    targets: tuple[str, ...] = ()


def docker(*arguments: str, stdin: bytes | None = None, check: bool = True) -> bytes:
    result = subprocess.run(["docker", *arguments], input=stdin, capture_output=True, check=False)
    if check and result.returncode:
        sys.exit(f"docker {arguments[0]}: {result.stdout.decode()[-3000:]}{result.stderr.decode()[-3000:]}")
    return result.stdout


def run(machine: str, script: str, *, stdin: bytes | None = None, root: bool = False) -> str:
    """Run commands in a new login shell of a machine, as a person would do it."""
    user = "person" if machine in PERSONS and not root else "root"
    settings = ("PIP_NO_INDEX=1", "PIP_FIND_LINKS=/wheels")
    options = [option for setting in settings for option in ("-e", setting)]
    command = ["docker", "exec", "-i", "-u", user, *options, f"{PREFIX}-{machine}"]
    command += ["bash", "-l", "-c", f"set -eu -o pipefail\n{script}"]
    result = subprocess.run(
        command,
        input=stdin or b"",
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
        timeout=120,
    )
    output = result.stdout.decode(errors="replace")
    if result.returncode:
        logs = docker(
            "exec", f"{PREFIX}-{machine}", "journalctl", "-n", "30", "--no-pager", check=False
        ).decode()
        sys.exit(f"FAIL on {machine}: exit status {result.returncode}\n{script}\n{output}\n{logs}")
    return output


def edited(machine: str, script: str) -> str:
    """Change a block in the way that the page asks for, if the machine is not the one of the example."""
    changes = []
    if machine in HOST_NAMES and "> env.sh" in script:
        changes.append(("name=$(hostname -s)", f"name={machine}"))
    if machine == NO_TPM and "> env.sh" in script:
        # The program stands for the command of a secret store. A passphrase from the TPM must not exist here.
        changes.append(
            ("{ systemd-creds decrypt --name=passphrase passphrase.cred -; }", "{ /root/read-secret; }")
        )
        last = script.rstrip("\n").splitlines()[-1]
        changes.append(
            (last, "openssl rand -hex 32 > /root/secret; echo 'cat /root/secret' > /root/read-secret")
        )
        script += "chmod 700 /root/read-secret; chmod 600 /root/secret\n"
    for old, new in changes:
        require(script.count(old) == 1, f"the page changed: {old}")
        script = script.replace(old, new)
    return script


def everywhere(machines: tuple[str, ...], script: str) -> dict[str, str]:
    def one(machine: str) -> str:
        return run(machine, edited(machine, script))

    with ThreadPoolExecutor(len(machines)) as pool:
        return dict(zip(machines, pool.map(one, machines), strict=True))


def copy(file: str, sources: tuple[str, ...], targets: tuple[str, ...]) -> None:
    for source in sources:
        home = "/home/person" if source in PERSONS else "/root"
        content = docker("exec", f"{PREFIX}-{source}", "sh", "-c", f"cd {home}/thesmpc && tar -c {file}")
        for target in targets:
            run(target, "tar -x --no-same-owner -C ~/thesmpc", stdin=content)


def steps(text: str) -> list[Step]:
    found = []
    for match in STEP.finditer(text):
        if match["on"]:
            found.append(Step(PLACES[match["on"]], block=match["block"]))
        else:
            words = " ".join(match["targets"].split())
            targets = tuple(machine for place in re.findall(PLACE, words) for machine in PLACES[place])
            require(re.sub(rf"{PLACE}|,|\band\b|\s", "", words) == "", words)
            found.append(Step(PLACES[match["source"]], file=match["file"], targets=targets))
    # A block or a copy that this script does not understand must not stay out of the test in silence.
    require(sum(bool(step.block) for step in found) == text.count("```sh\n"), "a block has no machine")
    require(sum(bool(step.file) for step in found) == text.count("**Copy "), "a copy is not clear")
    return found


def perform(todo: list[Step]) -> str:
    output = ""
    for step in todo:
        if step.file:
            print(f"copy {step.file} from {', '.join(step.machines)} to {', '.join(step.targets)}")
            copy(step.file, step.machines, step.targets)
            continue
        begin = time.monotonic()
        answers = everywhere(step.machines, step.block)
        print(f"=== {', '.join(step.machines)}: {time.monotonic() - begin:.1f} s")
        for machine, answer in answers.items():
            print(f"--- {machine}\n{answer}", end="", flush=True)
            output += f"--- {machine}\n{answer}"
    return output


def require(condition: bool, reason: str) -> None:  # noqa: FBT001
    if not condition:
        sys.exit(f"FAIL: {reason}")


def section(text: str, title: str) -> str:
    begin = text.index(f"\n## {title}\n") + 1
    return text[begin : text.index("\n## ", begin) + 1]


def expect(output: str, *wanted: str) -> None:
    for text in wanted:
        if text not in output:
            sys.exit(f"FAIL: the output does not contain: {text}")


def start(release: Path) -> None:
    docker("build", "-q", "-t", IMAGE, str(ROOT / "tests/production"))
    docker("network", "create", "--internal", PREFIX)
    # systemd needs these rights. The limit of locked memory is the usual one of a login shell.
    rights = [
        "--cgroupns",
        "private",
        "--cap-add",
        "SYS_ADMIN",
        "--cap-add",
        "SYS_RESOURCE",
        "--stop-signal",
        "SIGRTMIN+3",
        "--security-opt",
        "writable-cgroups=true",
        "--security-opt",
        "apparmor=unconfined",
        "--security-opt",
        "seccomp=unconfined",
        "--tmpfs",
        "/run",
        "--tmpfs",
        "/run/lock",
        "--tmpfs",
        "/tmp",  # noqa: S108
        "--ulimit",
        "memlock=8388608",
    ]
    for machine in MACHINES:
        host = f"{HOST_NAMES.get(machine, machine)}.example.com"
        alias = f"{machine}.example.com"
        places = (
            f"--name {PREFIX}-{machine} --hostname {host} --network {PREFIX} --network-alias {alias}".split()
        )
        docker("run", "-d", *places, *rights, "-v", f"{release}:/release:ro", IMAGE)
    ready()


def ready() -> None:
    """Wait until systemd started everything on each machine, and check that the software TPM runs."""
    state = "systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'"
    wait = f"for i in $(seq 150); do {state} && break; sleep 0.2; done; {state}; systemctl is-active -q tpm"
    with ThreadPoolExecutor(len(MACHINES)) as pool:
        list(pool.map(lambda machine: run(machine, wait, root=True), MACHINES))


def main() -> None:
    release = Path(sys.argv[1]).resolve()
    names = ("production.md", "operations.md", "clients.md")
    page, operations, clients = ((ROOT / "docs" / name).read_text() for name in names)
    quickstart = (ROOT / "docs/quickstart.md").read_text()
    begin = time.monotonic()
    start(release)
    guide = steps(page)
    # The page gives these files to the reader: the release files, and two programs of the quickstart.
    perform(guide[:1])
    everywhere(MACHINES, "cp /release/SHA512SUMS /release/thesmpc-*-linux.tar.gz ~/thesmpc/")
    everywhere(PERSONS, "cp /release/thesmpc-*.whl ~/thesmpc/")
    for name in PERSONS:
        program = re.search(rf"(?ms)^cat > ({name}\.py) <<'END'\n(.*?)^END$", quickstart)
        if not program:
            sys.exit(f"FAIL: the quickstart has no {name}.py")
        run(name, f"cat > ~/thesmpc/{program[1]}", stdin=program[2].encode())
    output = perform(guide[1:])
    expect(
        output, "created release-signing at epoch 1", "signed by the signer nodes", "The signature is valid."
    )
    require(output.count("ACTIVE (backed up)") == len(SIGNERS), "a signer node has no backup")
    for machine, host in HOST_NAMES.items():
        require(run(machine, "hostname -s").strip() == host, f"{machine} has the name of the example")
    run(NO_TPM, "! test -e ~/thesmpc/passphrase.cred")
    require(
        len(set(re.findall(r"release-signing.*?([0-9a-f]{128})", output))) == 1, "the policy hashes differ"
    )
    approve = next(step for step in guide if "smpc-approve sign" in step.block)
    sign = [step for step in guide if step.machines == ("application",)][-1:]
    tokens = next(step for step in guide if step.file == "approver-*.token")

    print(f"=== a restart of all systems, after {time.monotonic() - begin:.0f} s")
    docker("restart", "-t", "30", *(f"{PREFIX}-{machine}" for machine in MACHINES))
    ready()
    run("administrator", ". ~/thesmpc/env.sh; python3 administrator.py wait 3")
    expect(perform([approve, tokens, *sign]), "The signature is valid.")
    expect(perform([approve, tokens, *steps(clients)]), "The signature is valid.")
    # The control: the same request with a certificate that belongs to no server must not reach the coordinator.
    expect(perform([approve, tokens]), "Digest:")
    other = "openssl x509 -in application.pem -out coordinator.pem; rm -f answer.sig"
    run("application", f". ~/thesmpc/env.sh; {other}; ! ( {steps(clients)[1].block} )")

    print(f"=== a signature without the coordinator, after {time.monotonic() - begin:.0f} s")
    run("coordinator", "systemctl stop smpc-coordinator")
    emergency = steps(section(operations, "Prepare for a failure of the coordinator"))
    perform([approve])
    refused = run("application", ". ~/thesmpc/env.sh; ! " + sign[0].block.splitlines()[1])
    print(refused, end="")
    expect(
        perform(emergency), "All signer nodes use the approval policy of the file.", "The signature is valid."
    )
    run("coordinator", "systemctl start smpc-coordinator")

    print(f"=== a signer node that lost its storage, after {time.monotonic() - begin:.0f} s")
    restore = re.findall(
        r"(?ms)^ {3}```console\n(.*?)^ {3}```$", section(operations, "Restore a signer node")
    )
    require(len(restore) == 3, "the steps of the restore changed")
    for block in restore:
        print(run("signer-3", f". ~/thesmpc/env.sh\n{textwrap.dedent(block)}"), end="")
    status = run(
        "administrator",
        ". ~/thesmpc/env.sh; python3 administrator.py wait 3; python3 administrator.py status",
    )
    print(status, end="")
    require(status.count("ACTIVE (backed up)") == len(SIGNERS), "the restored node has no share")
    print(f"docs/production.md works as printed on {len(MACHINES)} systems. {time.monotonic() - begin:.0f} s")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    try:
        main()
    finally:
        for machine in MACHINES:
            docker("rm", "-f", "-v", f"{PREFIX}-{machine}", check=False)
        docker("network", "rm", PREFIX, check=False)
