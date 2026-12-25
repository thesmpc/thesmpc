"""Reads the memory of a running and of a stopping signer node.

A signer node protects its memory, so this needs a container with the capability SYS_PTRACE:
    SMPC_CAP=SYS_PTRACE scripts/dev.sh scripts/ci.sh memory
"""

from __future__ import annotations

import json
import re
import signal
import subprocess
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import load_der_private_key
from harness import Cluster, Node
from reference import (
    BASE,
    HYBRID,
    L,
    compress,
    interpolation,
    mul,
    scalar_bytes,
    sha512,
    verify_signature,
)
from test_backup import MAGIC

DIGEST = sha512(b"a message")
SYS_PTRACE = 19


def capable() -> bool:
    found = re.search(r"CapEff:\s+(\w+)", Path("/proc/self/status").read_text())
    return bool(found and int(found[1], 16) >> SYS_PTRACE & 1)


pytestmark = pytest.mark.skipif(not capable(), reason="this container cannot read a protected process")


def places(node: Node, secrets: dict[str, bytes]) -> dict[str, int]:
    """Count the copies of each secret in the writable memory of the process, as bytes and as text."""
    assert node.process
    proc = Path(f"/proc/{node.process.process.pid}")
    counts = dict.fromkeys(secrets, 0)
    with (proc / "mem").open("rb", buffering=0) as memory:
        for line in (proc / "maps").read_text().splitlines():
            span, access, *_ = line.split()
            if not access.startswith("rw"):
                continue
            start, end = (int(part, 16) for part in span.split("-"))
            memory.seek(start)
            data = memory.read(end - start)
            for name, value in secrets.items():
                counts[name] += data.count(value) + data.count(value.hex().encode())
    return counts


def known_secrets(node: Node, backup: tuple[Path, str]) -> dict[str, bytes]:
    data = backup[0].read_bytes()[len(MAGIC) :]
    content = json.loads(AESGCM(bytes.fromhex(backup[1])).decrypt(data[:12], data[12:], MAGIC))
    (group,) = content["groups"]
    identity = bytes.fromhex(content["identity"])
    tls = load_der_private_key(bytes.fromhex(content["tls_key"]), None)
    assert isinstance(tls, Ed25519PrivateKey)
    return {
        "master key": bytes.fromhex(node.credential.read_text()),
        "identity Ed25519 seed": identity[:32],
        "identity ML-DSA seed": identity[32:],
        "TLS key": tls.private_bytes_raw(),
        "PQ key": bytes.fromhex(group["pq_key"]),
        **{f"share {held['epoch']}": bytes.fromhex(held["share"]) for held in group["generations"]},
    }


@pytest.mark.parametrize("how", [signal.SIGTERM, signal.SIGINT])
def test_no_secret_is_in_memory_at_the_exit(cluster: Cluster, how: signal.Signals) -> None:
    """REQ-SEC-010, REQ-DKG-023, REQ-LANG-025, REQ-ARCH-004"""
    coordinator = cluster.prepare(HYBRID, 2, 2)
    generation = coordinator.create()
    shares = [known_secrets(node, node.backup())["share 1"] for node in cluster.nodes]
    new = coordinator.refresh(generation)
    node = cluster.nodes[0]
    secrets = known_secrets(node, node.backup())
    # Both shares together give the group private key, which no node ever holds.
    parts = [interpolation(i, [1, 2]) * int.from_bytes(share, "little") for i, share in enumerate(shares, 1)]
    secrets["group private key"] = scalar_bytes(sum(parts) % L)
    assert compress(mul(sum(parts) % L, BASE)) == coordinator.group_key()[:32]
    assert len(secrets) == 8
    for _ in range(3):
        signature = coordinator.sign(new, [1, 2], DIGEST, [cluster.token(DIGEST)])
        verify_signature(HYBRID, coordinator.group_key(), "key-1", DIGEST, signature)
    # One nonce pair stays open, as in a stop during a session.
    coordinator.sign_round1(new, [1, 2])
    running = places(node, secrets)
    print("running:", running)
    # The control: the search finds the keys that a running node needs. It loads a share only for one signature.
    assert min(running["master key"], running["identity Ed25519 seed"], running["TLS key"]) > 0
    absent = ("share 1", "share 2", "PQ key", "group private key")
    assert [running[name] for name in absent] == [0, 0, 0, 0]
    assert node.process
    # Hold the process at its last system call, when all of its own code has ended.
    held = ["-e", "trace=exit_group", "-e", "inject=exit_group:delay_enter=4000000"]
    command = ["strace", "-f", "-q", "-o", "/dev/null", *held, "-p", str(node.process.process.pid)]
    with subprocess.Popen(command, stderr=subprocess.DEVNULL) as tracer:
        status = Path(f"/proc/{node.process.process.pid}/status")
        while f"TracerPid:\t{tracer.pid}" not in status.read_text():
            time.sleep(0.01)
        node.process.process.send_signal(how)
        node.process.wait_log("all secrets are overwritten")
        time.sleep(0.5)
        assert node.process.process.poll() is None
        stopping = places(node, secrets)
        print("stopping:", stopping)
        assert node.process.wait_exit() == 0
        tracer.wait(10)
    assert not any(stopping.values()), stopping
