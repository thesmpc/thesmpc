"""Stops at every step of a signature, the order of disk writes, and the crash points themselves."""

from __future__ import annotations

import os
import re
import shutil
import signal
import sqlite3
import ssl
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from harness import BIN, Cluster, Node, Process, fill, rejects
from reference import FROST, JSON, sha512, verify_signature

DIGEST = sha512(b"a message")
SOURCE = Path(__file__).resolve().parents[2] / "crates"
SIGN2 = "/internal/sign/round2"


def stored_sessions(node: Node) -> dict[str, str]:
    """Read the session records. The product has no command for them, so this looks at the file, read only."""
    with sqlite3.connect(f"file:{node.data / 'signer.db'}?mode=ro", uri=True) as db:
        return {
            bytes(session).hex(): state
            for session, state in db.execute("SELECT session_id, state FROM sign_sessions")
        }


STEPS = ["round1-before", "round1-after", "consume-before", "consume-after", "signed"]


@pytest.mark.parametrize("step", STEPS)
def test_a_stop_at_any_signing_step(cluster: Cluster, step: str) -> None:
    """REQ-TEST-008, REQ-SIGN-006, 015, 018, 033"""
    cluster.binary = "smpc-signer-test"
    coordinator = cluster.prepare(FROST, 2, 2)
    generation = coordinator.create()
    node = cluster.nodes[0]
    node.stop()
    node.start({"SMPC_TEST_CRASH": f"crash-point/{step}:3"})
    seen: list[str] = []
    for _ in range(2):
        session, commits = coordinator.sign_round1(generation, [1, 2])
        body = coordinator.round2_request(session, generation, commits, DIGEST, [cluster.token(DIGEST)])
        answers = [n.call(SIGN2, body) for n in cluster.nodes]
        verify_signature(
            FROST,
            coordinator.group_key(),
            "key-1",
            DIGEST,
            coordinator.combine(session, commits, DIGEST, answers),
        )
        seen += [commits[0]["hiding"], commits[0]["binding"]]

    token = cluster.token(DIGEST)
    session = "ab" * 32
    request = {"session_id": session, **coordinator.fixed(), "generation": generation}
    commits, body = [], {}
    with pytest.raises((ConnectionError, ssl.SSLError)):
        commits = [n.call("/internal/sign/round1", request) for n in cluster.nodes]
        body = coordinator.round2_request(session, generation, commits, DIGEST, [token])
        node.call(SIGN2, body)
    assert node.process
    assert node.process.wait_exit() == -signal.SIGABRT
    node.start()
    # The nonce pair is gone. Neither the old session nor a new Round 1 under its name gives a share.
    assert "COMMITTED" not in stored_sessions(node).values()
    if commits:
        seen += [commits[0]["hiding"], commits[0]["binding"]]
        rejects("ERR_NONCE_STATE_INVALID", 409, node.call, SIGN2, body)
    if step != "round1-before":
        rejects("ERR_NONCE_STATE_INVALID", 409, node.call, "/internal/sign/round1", request)

    # The token is used exactly if the transaction reached the disk.
    session, commits = coordinator.sign_round1(generation, [1, 2])
    body = coordinator.round2_request(session, generation, commits, DIGEST, [token])
    if step in {"consume-after", "signed"}:
        rejects("ERR_AUTH_TOKEN_REPLAYED", 409, node.call, SIGN2, body)
        body["approval_tokens"] = [cluster.token(DIGEST)]
    answers = [n.call(SIGN2, body) for n in cluster.nodes]
    signature = coordinator.combine(session, commits, DIGEST, answers)
    verify_signature(FROST, coordinator.group_key(), "key-1", DIGEST, signature)
    seen += [commits[0]["hiding"], commits[0]["binding"]]
    assert len(set(seen)) == len(seen)


def test_an_old_disk_image_gives_no_second_share(cluster: Cluster) -> None:
    """REQ-TEST-018, REQ-SIGN-033"""
    coordinator = cluster.prepare(FROST, 2, 2)
    generation = coordinator.create()
    node = cluster.nodes[0]
    session, commits = coordinator.sign_round1(generation, [1, 2])
    assert stored_sessions(node)[session] == "COMMITTED"
    assert node.process
    node.process.process.send_signal(signal.SIGSTOP)
    image = node.directory / "image"
    shutil.copytree(node.data, image)
    node.process.process.send_signal(signal.SIGCONT)
    body = coordinator.round2_request(session, generation, commits, DIGEST, [cluster.token(DIGEST)])
    assert node.call(SIGN2, body)["signature_share"]
    node.stop()
    shutil.rmtree(node.data)
    shutil.copytree(image, node.data)
    node.start()
    # The old image does not know that the token was used, so only the lost nonce pair protects here.
    other = {
        **body,
        "message_digest": sha512(b"other").hex(),
        "approval_tokens": [cluster.token(sha512(b"other"))],
    }
    for request in (body, other):
        rejects("ERR_NONCE_STATE_INVALID", 409, node.call, SIGN2, request)
    signature = coordinator.sign(generation, [1, 2], DIGEST, [cluster.token(DIGEST)])
    verify_signature(FROST, coordinator.group_key(), "key-1", DIGEST, signature)


def test_a_disk_sync_precedes_each_answer(cluster: Cluster) -> None:
    """REQ-TEST-041, REQ-SEC-007, REQ-SIGN-008, 017"""
    coordinator = cluster.prepare(FROST, 2, 2)
    generation = coordinator.create()
    node = cluster.nodes[0]
    node.stop()
    trace = node.directory / "trace"
    calls = "trace=fsync,fdatasync,write,writev,sendto,sendmsg,pwrite64,recvfrom"
    command = ["strace", "-f", "-e", calls, "-o", str(trace)]
    node.process = Process([*command, str(BIN / node.binary), "--config", str(node.config), "run"], node.env)
    node.process.wait_ready()

    def order_of(action: Callable[[], JSON]) -> tuple[str, JSON]:
        """Return D for each disk write, S for each finished sync, and N for each network write, in order."""
        start = len(trace.read_text().splitlines())
        answer = action()
        lines = trace.read_text().splitlines()[start:]
        sockets = set(re.findall(r"recvfrom\((\d+),", "\n".join(lines)))
        order = ""
        for line in lines:
            if re.search(r"(fsync|fdatasync)(\(\d+| resumed>).*= 0$", line):
                order += "S"
            elif "pwrite64(" in line:
                order += "D"
            elif (found := re.search(r"(?:write|writev|sendto|sendmsg)\((\d+),", line)) and found[
                1
            ] in sockets:
                order += "N"
        return order, answer

    session = "cd" * 32
    request = {"session_id": session, **coordinator.fixed(), "generation": generation}
    order, own = order_of(lambda: node.call("/internal/sign/round1", request))
    # After the TLS handshake: disk writes, then a sync, and only then the answer and the end of the connection.
    assert re.search(r"^N+[DS]*DS+N+$", order), order
    commits = [own, cluster.nodes[1].call("/internal/sign/round1", request)]
    body = coordinator.round2_request(session, generation, commits, DIGEST, [cluster.token(DIGEST)])
    order, answer = order_of(lambda: node.call(SIGN2, body))
    assert re.search(r"^N+[DS]*DS+N+$", order), order
    assert answer["signature_share"]
    # The control: a request that stores nothing has no disk write and no sync.
    order, _ = order_of(lambda: node.http("GET", f"/internal/audit/head?nonce={'0' * 64}"))
    assert re.search(r"^N+$", order), order
    child = Path(f"/proc/{node.process.process.pid}/task/{node.process.process.pid}/children").read_text()
    os.kill(int(child.split()[0]), signal.SIGTERM)
    assert node.process.wait_exit() == 0


def test_release_binaries_have_no_test_code() -> None:
    """REQ-TEST-042, REQ-LANG-019"""
    names = set(
        re.findall(
            r'"(crash-point/[a-z0-9-]+)"', "".join(p.read_text() for p in SOURCE.glob("*/src/**/*.rs"))
        )
    )
    assert len(names) == 11
    test_program = (BIN / "smpc-signer-test").read_bytes()
    assert all(name.encode() in test_program for name in names)
    release = (BIN / "smpc-signer").read_bytes()
    assert b"ERR_NONCE_STATE_INVALID" in release
    for text in (b"crash-point", b"SMPC_TEST_", b"test crash at"):
        assert text in test_program
        assert text not in release


def test_a_full_disk_stops_the_node_and_shows_in_its_health(cluster: Cluster, small: Path) -> None:
    """REQ-OPS-018, REQ-SIGN-018"""
    coordinator = cluster.prepare(FROST, 2, 2, start=False)
    node = cluster.nodes[0]
    shutil.copytree(node.data, small / "data")
    (small / "data").chmod(0o700)
    node.data = small / "data"
    node.write_config()
    for one in cluster.nodes:
        one.start()
    try:
        generation = coordinator.create()
        blocker = fill(small)
        rejects("ERR_STORAGE_SYNC_FAILED", 500, coordinator.sign_round1, generation, [1])
        assert node.http("GET", "/internal/health")["storage_ok"] is False
        assert cluster.nodes[1].http("GET", "/internal/health")["storage_ok"] is True
        blocker.unlink()
        assert node.http("GET", "/internal/health")["storage_ok"] is True
        signature = coordinator.sign(generation, [1, 2], DIGEST, [cluster.token(DIGEST)])
        verify_signature(FROST, coordinator.group_key(), "key-1", DIGEST, signature)
    finally:
        cluster.close()


def test_old_records_go_after_one_day(cluster: Cluster) -> None:
    """REQ-AUTH-008, REQ-SIGN-031: a record leaves the storage only when nothing can use it any more.

    The test moves the times of the records, because a day is too long to wait. The rows of the other node stay.
    """
    coordinator = cluster.prepare(FROST, 2, 2)
    generation = coordinator.create()
    node = cluster.nodes[0]
    sent = [cluster.token(DIGEST, jti=name) for name in ("old", "young")]
    for approval in sent:
        coordinator.sign(generation, [1, 2], DIGEST, [approval])
    old, young = stored_sessions(node)
    node.stop()
    now = int(time.time())
    with sqlite3.connect(node.data / "signer.db") as db:
        for name, session, age in (("old", old, 86400 + 5), ("young", young, 86400 - 600)):
            db.execute("UPDATE tokens SET exp = ? WHERE jti = ?", (now - age, name))
            db.execute(
                "UPDATE sign_sessions SET expires = ? WHERE session_id = ?",
                (now - age, bytes.fromhex(session)),
            )

    def names() -> set[str]:
        with sqlite3.connect(f"file:{node.data / 'signer.db'}?mode=ro", uri=True) as db:
            return {name for (name,) in db.execute("SELECT jti FROM tokens")}

    assert names() == {"old", "young"}
    node.start()
    end = time.monotonic() + 10
    while len(stored_sessions(node)) == 2 or len(names()) == 2:
        assert time.monotonic() < end, "the old records are still there"
        time.sleep(0.1)
    assert (names(), set(stored_sessions(node))) == ({"young"}, {young})
    # The audit records stay, and the node still signs.
    assert node.run("audit", "export").stdout.count("\n") == 2
    signature = coordinator.sign(generation, [1, 2], DIGEST, [cluster.token(DIGEST)])
    verify_signature(FROST, coordinator.group_key(), "key-1", DIGEST, signature)
