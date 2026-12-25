"""Sessions with slow or dishonest signer nodes, crashes of the service, and its records."""

from __future__ import annotations

import fcntl
import hashlib
import itertools
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from dataclasses import replace
from functools import partial
from pathlib import Path
from types import MethodType

import pytest
import rfc8785
from conftest import World
from harness import BIN, ApiError, Process, RemoteSigner, claims, fill, rejects, token
from reference import (
    FROST,
    HYBRID,
    JSON,
    PQ,
    Approver,
    Envelope,
    Signer,
    scalar_bytes,
    sha512,
    verify_envelope,
    verify_record,
    verify_signature,
)
from service import COORDINATOR, Client, Service, intercept, keep_address, program
from test_api import check

DIGEST = sha512(b"a message")
SIGN1, SIGN2 = "/internal/sign/round1", "/internal/sign/round2"


def wait_until(condition: Callable[[], bool], seconds: float = 20) -> None:
    end = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < end, "the state did not change in time"
        time.sleep(0.05)


class Gate:
    """Holds one step of a Python participant until the test opens it."""

    def __init__(self, world: World, number: int, path: str) -> None:
        self.member = world.cluster.remotes[number - 1]
        self.reached, self.opened = threading.Event(), threading.Event()
        self.restore = intercept(self.member, path, self._hold)
        self.path = path

    def _hold(self, body: JSON) -> JSON:
        self.reached.set()
        assert self.opened.wait(40)
        return self.member.signer.call(self.path, body)

    def wait(self) -> None:
        assert self.reached.wait(20)

    def open(self) -> None:
        self.opened.set()
        self.restore()


def key_of(client: Client) -> JSON:
    return client.get("/v1/keys/key-1")


@pytest.mark.parametrize(
    ("suite", "field"),
    [(FROST, "signature_share"), (HYBRID, "signature_share"), (HYBRID, "pq_signature"), (PQ, "pq_signature")],
)
def test_a_cheater_is_named(world: World, suite: str, field: str) -> None:
    """REQ-TEST-005, 006, REQ-AUD-004 to 007, REQ-SIGN-024, 026, 037"""
    service, client = world.remote(suite, 2, 2)
    key = client.init()
    signer = world.cluster.remotes[1].signer

    def lie(self: Signer, request: JSON) -> JSON:
        answer = Signer.sign2(self, request)
        value = bytearray.fromhex(answer[field])
        value[0] ^= 1
        return {**answer, field: value.hex()}

    signer.sign2 = MethodType(lie, signer)  # type: ignore[method-assign]
    used = world.cluster.token(DIGEST)
    error = rejects("ERR_CHEATER_DETECTED", 502, client.sign, DIGEST, [used])
    assert (error["offending_participant"], error["disputed_participants"]) == (2, [])
    assert error["token_consumed"] is True
    record = service.records()[-1]
    assert (record["outcome"], record["offending_participants"]) == ("CHEATER_DETECTED", [2])
    assert (record["session_id"], record["participant_ids"]) == (error["session_id"], [1, 2])
    line = next(json.loads(line) for line in service.log if "CHEATER_DETECTED" in line)
    assert (line["event"], line["offending_participant"]) == ("CHEATER_DETECTED", 2)
    del signer.sign2
    rejects("ERR_AUTH_TOKEN_REPLAYED", 409, client.sign, DIGEST, [used])
    check(world.cluster.group, key, client.sign(DIGEST, [world.cluster.token(DIGEST)]))


def bad_round2(kind: str) -> Callable[[Signer, JSON], JSON]:
    """Answer everything honestly except the last step of a signature."""

    def answer(self: Signer, request: JSON) -> JSON:
        if kind == "refuse":
            raise ApiError(401, {"error_code": "ERR_AUTH_TOKEN_INVALID"})
        good = Signer.sign2(self, request)
        return {**good, "signature_share": scalar_bytes(1).hex()}

    return answer


@pytest.mark.parametrize("kind", ["refuse", "lie"])
def test_fewer_than_t_bad_nodes_do_not_stop_signing(world: World, kind: str) -> None:
    """REQ-SIGN-047, 048, Section 1.1: with `n` = `2t` - 1 the honest nodes are enough."""
    service, client = world.remote(FROST, 3, 5)
    client.init()
    # No 3 neighbours in the ring of 5 nodes are honest, so a fixed rotation would never find 2, 4, and 5.
    for number in (1, 3):
        signer = world.cluster.remotes[number - 1].signer
        signer.sign2 = MethodType(bad_round2(kind), signer)  # type: ignore[method-assign]
    results = []
    for _ in range(12):
        try:
            results.append(tuple(client.sign(DIGEST, [world.cluster.token(DIGEST)])["participant_ids"]))
        except ApiError as error:
            results.append(error.code)
    print(results)
    # Each bad node can spoil one session. After that it is only asked if the others are not enough.
    assert sum(isinstance(result, str) for result in results) <= 2
    assert results[-9:] == [(2, 4, 5)] * 9
    named = {json.loads(line)["message"].split()[0] for line in service.log if '"signer_failed"' in line}
    assert named == {"signer-1", "signer-3"}
    # The other direction: a node that works again is still there when it is needed.
    for number in (1, 3):
        del world.cluster.remotes[number - 1].signer.sign2
    for number in (2, 4):
        intercept(world.cluster.remotes[number - 1], SIGN1, refuse)
    assert client.sign(DIGEST, [world.cluster.token(DIGEST)])["participant_ids"] == [1, 3, 5]


def refuse(_: JSON) -> JSON:
    raise ApiError(400, {"error_code": "ERR_INTERNAL"})


def test_a_node_that_stalls_the_last_step_is_asked_last(world: World) -> None:
    """REQ-SIGN-047: the session ends before the call of the slow node does, and the node is still named."""
    service, client = world.remote(FROST, 2, 3)
    client.init()
    released = threading.Event()

    def slow(self: Signer, request: JSON) -> JSON:
        time.sleep(12)
        return Signer.sign1(self, request)

    def stall(self: Signer, request: JSON) -> JSON:
        released.wait(40)
        return Signer.sign2(self, request)

    signer = world.cluster.remotes[0].signer
    signer.sign1 = MethodType(slow, signer)  # type: ignore[method-assign]
    signer.sign2 = MethodType(stall, signer)  # type: ignore[method-assign]
    error = rejects("ERR_SESSION_TIMEOUT", 504, client.sign, DIGEST, [world.cluster.token(DIGEST)])
    released.set()
    assert error["token_consumed"] is True
    assert [line for line in service.log if '"signer_failed"' in line and "signer-1 in" in line]
    for _ in range(3):
        assert client.sign(DIGEST, [world.cluster.token(DIGEST)])["participant_ids"] == [2, 3]


def test_one_token_gives_one_signature_to_parallel_requests(world: World) -> None:
    """REQ-AUTH-014, 015: both requests pass the first look, and these signer nodes do not check any token."""
    service, client = world.remote(FROST, 2, 4)
    key = client.init()
    # The two sessions start at different nodes, and signer-2 is in both of them. It answers them together.
    member, both = world.cluster.remotes[1], threading.Barrier(2)

    def meet(body: JSON) -> JSON:
        both.wait(20)
        return member.signer.call(SIGN1, body)

    restore = intercept(member, SIGN1, meet)
    shared = world.cluster.token(DIGEST)
    with ThreadPoolExecutor() as pool:
        running = [pool.submit(client.sign, DIGEST, [shared]) for _ in range(2)]
        errors = [one.exception(30) for one in running]
    restore()
    good, bad = sorted(running, key=lambda one: one.exception() is not None)
    assert errors.count(None) == 1
    check(world.cluster.group, key, good.result())
    error = bad.exception()
    assert isinstance(error, ApiError)
    assert (error.code, error.body["token_consumed"]) == ("ERR_AUTH_TOKEN_REPLAYED", False)
    assert [record["outcome"] for record in service.records()].count("COMPLETED") == 2


@pytest.mark.parametrize("suite", [FROST, HYBRID])
def test_failed_sessions_leave_no_nonce_pair(world: World, suite: str) -> None:
    """REQ-SIGN-050: more failures than a signer node has places, by forged tokens and by used ones."""
    _, client = world.real(suite, 2, 2)
    key, group = client.init(), world.cluster.group
    forger, used = Approver("alice"), world.cluster.token(DIGEST)
    check(group, key, client.sign(DIGEST, [used]))

    def fail(number: int) -> None:
        digest = sha512(b"%d" % number)
        rejects("ERR_AUTH_TOKEN_INVALID", 403, client.sign, digest, [token(group, forger, digest)])

    with ThreadPoolExecutor(4) as pool:
        list(pool.map(fail, range(120)))
    check(group, key, client.sign(DIGEST, [world.cluster.token(DIGEST)]))


def test_an_invalid_commitment_costs_no_token(world: World) -> None:
    """REQ-SIGN-048: the node is replaced before a token is used."""
    _, client = world.remote(FROST, 2, 3)
    client.init()
    member = world.cluster.remotes[0]
    zero = "00" * 32

    def commit(field: str, body: JSON) -> JSON:
        return {**member.signer.call(SIGN1, body), field: zero}

    for field in ("hiding", "binding"):
        restore = intercept(member, SIGN1, partial(commit, field))
        for _ in range(3):
            assert client.sign(DIGEST, [world.cluster.token(DIGEST)])["participant_ids"] == [2, 3]
        restore()


def test_a_complaint_names_both_sides(world: World) -> None:
    """REQ-DKG-024, 035: the coordinator cannot know who lies, so it reports a dispute."""
    service, client = world.real(FROST, 2, 3, foreign=True)
    signer = world.cluster.remotes[0].signer

    def bad_share(self: Signer, receiver: int) -> bytes:
        good = Signer.share_for(self, receiver)
        return bytes([good[0] ^ 1]) + good[1:] if receiver == 1 else good

    signer.share_for = MethodType(bad_share, signer)  # type: ignore[method-assign]
    error = rejects("ERR_DKG_ABORTED", 502, client.init)
    assert (error["offending_participant"], error["disputed_participants"]) == (None, [1, 3])
    record = service.records()[-1]
    assert (record["outcome"], record["offending_participants"]) == ("DISPUTED", [1, 3])
    assert (record["session_type"], record["key_epoch"]) == ("init", None)
    # The honest nodes keep the unfinished key group until its session expires. REQ-ARCH-013
    del signer.share_for
    rejects("ERR_KEY_NOT_FOUND", 404, key_of, client)
    rejects("ERR_KEY_EXISTS", 409, client.init)


def test_a_session_ends_without_its_client(world: World) -> None:
    """REQ-SIGN-045, 038, 039: the client reads the signature later with its token."""
    service, client = world.remote(FROST, 2, 2)
    key = client.init()
    gate = Gate(world, 2, SIGN2)
    content = claims(world.cluster.group, world.cluster.approver, DIGEST)
    body = {
        "suite_id": FROST, "message_digest": DIGEST.hex(),
        "approval_tokens": [world.cluster.approver.sign(content)],
    }  # fmt: skip
    script = (
        "import sys, json; from harness import request; from pathlib import Path; from types import SimpleNamespace as N\n"
        "a = json.load(sys.stdin); request(a['address'], N(path=a['path']), a['pin'], 'POST', a['url'], a['body'])"
    )
    paths = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    child = subprocess.Popen(["python", "-c", script], stdin=subprocess.PIPE, text=True, env=paths)
    assert child.stdin
    call = {"address": service.address, "path": str(client.certificate.path), "pin": service.pin}
    child.stdin.write(json.dumps({**call, "url": "/v1/keys/key-1/sign", "body": body}))
    child.stdin.close()
    gate.wait()
    child.kill()
    child.wait(10)
    stored = f"/v1/keys/key-1/signatures?iss=alice&jti={content['jti']}"
    rejects("ERR_SIGNATURE_NOT_FOUND", 404, client.get, stored)
    gate.open()
    wait_until(lambda: len(service.records()) == 2)
    check(world.cluster.group, key, client.get(stored))


def test_no_signature_during_a_refresh(world: World) -> None:
    """REQ-REFR-009, 020: signing stops for the time of a refresh, and a second refresh waits for no one."""
    service, client = world.remote(FROST, 2, 2)
    client.init()
    gate = Gate(world, 1, "/internal/refresh/round2")
    with ThreadPoolExecutor() as pool:
        first = pool.submit(client.refresh)
        gate.wait()
        rejects("ERR_REFRESH_ACTIVE", 409, client.sign, DIGEST, [world.cluster.token(DIGEST)])
        rejects("ERR_REFRESH_ACTIVE", 409, client.refresh)
        rejects("ERR_REFRESH_ACTIVE", 409, client.refresh, "purge")
        assert client.get("/v1/keys/key-1")["key_epoch"] == 1
        gate.open()
        new = first.result(30)
    verify_record(world.cluster.group, {k: v for k, v in new.items() if k != "backups_missing"})
    check(world.cluster.group, new, client.sign(DIGEST, [world.cluster.token(DIGEST)]))
    # The other direction: a refresh waits for the signature that started first.
    gate = Gate(world, 1, SIGN2)
    with ThreadPoolExecutor() as pool:
        signed = pool.submit(client.sign, DIGEST, [world.cluster.token(DIGEST)])
        gate.wait()
        refreshed = pool.submit(client.refresh)
        time.sleep(0.3)
        assert not refreshed.done()
        gate.open()
        check(world.cluster.group, new, signed.result(30))
        assert refreshed.result(30)["key_epoch"] == 3
    assert [r["outcome"] for r in service.records()] == ["COMPLETED"] * 5


def test_open_sessions_have_a_limit(world: World) -> None:
    """REQ-SIGN-046, REQ-TEST-022"""
    service, client = world.remote(FROST, 2, 2, max_sessions=2)
    other = service.client("other")
    service.restart()
    key = client.init()
    waiting: list[Future[JSON]] = []
    gate = Gate(world, 2, SIGN2)
    with ThreadPoolExecutor() as pool:
        # The sessions wait at the gate, so exactly the third request of each client finds no place.
        for one in (client, other):
            running = [pool.submit(one.sign, DIGEST, [world.cluster.token(DIGEST)]) for _ in range(3)]
            refused = next(as_completed(running, 20))
            error = refused.exception()
            assert isinstance(error, ApiError)
            assert (error.code, error.body["token_consumed"]) == ("ERR_SESSION_LIMIT", False)
            running.remove(refused)
            waiting += running
        assert client.get("/v1/health")["signers_reachable"] == 2
        assert not any(signed.done() for signed in waiting)
        gate.open()
        for signed in waiting:
            check(world.cluster.group, key, signed.result(30))
    for one in (client, other):
        check(world.cluster.group, key, one.sign(DIGEST, [world.cluster.token(DIGEST)]))


@pytest.mark.parametrize(("seconds", "code"), [(2, "ABORTED"), (60, None)])
def test_a_slow_key_session_ends(world: World, seconds: int, code: str | None) -> None:
    """REQ-DKG-036: the same delay of 3 seconds ends a session with a short limit and no other one."""
    service, client = world.remote(FROST, 2, 2, key_session_seconds=seconds)
    member = world.cluster.remotes[1]

    def slowly(path: str) -> Callable[[], None]:
        def step(body: JSON) -> JSON:
            time.sleep(3)
            return member.signer.call(path, body)

        return intercept(member, path, step)

    def run(action: Callable[[], JSON], error: str) -> None:
        start = time.monotonic()
        if code:
            rejects(error, 502, action)
            assert 2 <= time.monotonic() - start < 2.9
            assert service.records()[-1]["outcome"] == error
        else:
            assert action()["key_epoch"]
            assert time.monotonic() - start >= 3

    restore = slowly("/internal/init/round2")
    run(client.init, "ERR_DKG_ABORTED")
    restore()
    if code:
        time.sleep(1.2)
        client.init()
    restore = slowly("/internal/refresh/round2")
    run(client.refresh, "ERR_REFRESH_ABORTED")
    restore()
    if code:
        time.sleep(1.2)
    check(world.cluster.group, key_of(client), client.sign(DIGEST, [world.cluster.token(DIGEST)]))


def test_a_slow_signing_session_ends(world: World) -> None:
    """REQ-SIGN-003: each answer is in time, but both together need more than 30 seconds."""
    service, client = world.remote(FROST, 2, 2)
    key = client.init()
    member = world.cluster.remotes[1]
    slow = sha512(b"slow")

    def round1(body: JSON) -> JSON:
        time.sleep(15)
        return member.signer.call(SIGN1, body)

    def round2(body: JSON) -> JSON:
        time.sleep(18 if body["message_digest"] == slow.hex() else 1)
        return member.signer.call(SIGN2, body)

    intercept(member, SIGN1, round1)
    intercept(member, SIGN2, round2)
    start = time.monotonic()
    with ThreadPoolExecutor() as pool:
        good = pool.submit(client.sign, DIGEST, [world.cluster.token(DIGEST)])
        error = rejects("ERR_SESSION_TIMEOUT", 504, client.sign, slow, [world.cluster.token(slow)])
        assert 30 <= time.monotonic() - start < 31.5
        check(world.cluster.group, key, good.result(1))
    assert error["token_consumed"] is True
    assert service.records()[-1]["outcome"] == "ERR_SESSION_TIMEOUT"


def test_what_each_signer_node_receives(world: World) -> None:
    """REQ-DKG-031, REQ-SIGN-011, REQ-SIGN-001: the requests of the service, as a signer node sees them."""
    _, client = world.remote(HYBRID, 2, 3)
    seen: dict[str, list[JSON]] = {}

    def watch(path: str) -> None:
        for member in world.cluster.remotes:

            def step(body: JSON, member: RemoteSigner = member) -> JSON:
                seen.setdefault(path, []).append(body)
                return member.signer.call(path, body)

            intercept(member, path, step)

    commit = "/internal/init/commit"
    for path in (commit, SIGN1, SIGN2):
        watch(path)
    key = client.init()
    assert len(seen[commit]) == 3
    group = world.cluster.group
    for body in seen[commit]:
        assert body == seen[commit][0]
        envelopes = [
            verify_envelope(wire, public)
            for wire, public in zip(body["confirmations"], group.roster, strict=True)
        ]
        assert [(one.kind, one.sender) for one in envelopes] == [("confirmation", i) for i in (1, 2, 3)]
    tokens = [world.cluster.token(DIGEST)]
    signed = [client.sign(DIGEST, [token]) for token in (*tokens, world.cluster.token(DIGEST))]
    assert len({one["session_id"] for one in signed}) == 2
    assert all(len(one["session_id"]) == 64 for one in signed)
    first = [body for body in seen[SIGN2] if body["session_id"] == signed[0]["session_id"]]
    assert len(first) == 2
    fixed = {"session_id": signed[0]["session_id"], "key_id": "key-1", "suite_id": HYBRID}
    for body in first:
        assert body.keys() == {*fixed, "generation", "commits", "message_digest", "approval_tokens"}
        assert {name: body[name] for name in fixed} == fixed
        assert (body["generation"], body["message_digest"]) == (key["generation"], DIGEST.hex())
        assert body["approval_tokens"] == tokens
        ids = [pair["participant_id"] for pair in body["commits"]]
        assert ids == sorted(ids) == signed[0]["participant_ids"]


def test_one_different_confirmation_stops_the_creation(world: World) -> None:
    """REQ-DKG-024: a member confirms another group key. No real node activates its share, and nothing is stored."""
    service, client = world.real(FROST, 2, 3, foreign=True)
    member = world.cluster.remotes[0]
    path = "/internal/init/finalize"

    def lie(body: JSON) -> JSON:
        confirmation = Envelope.decode(member.signer.call(path, body)["confirmation"])
        # The body starts with the epoch, and then comes the hash of the group key.
        false = bytearray(confirmation.body)
        false[8] ^= 1
        changed = replace(confirmation, body=bytes(false)).sign(member.signer.identity)
        return {"confirmation": changed, "complaint": None}

    intercept(member, path, lie)
    rejects("ERR_DKG_ABORTED", 502, client.init)
    assert service.records()[-1]["outcome"] == "ERR_DKG_ABORTED"
    for node in world.cluster.nodes:
        assert [state for _, state, _ in node.states("key-1").values()] == ["PENDING"]
    rejects("ERR_KEY_NOT_FOUND", 404, key_of, client)


def test_the_database_syncs_before_an_answer(world: World) -> None:
    """REQ-ARCH-016, REQ-ARCH-001, REQ-AUTH-014: one SQLite file with WAL, in a process of its own.

    The used token is on the disk before any signer node gets it, and the result is there before the client gets it.
    """
    service, client = world.real(FROST, 2, 2, foreign=True)
    key = client.init()
    assert [path.name for path in service.data.glob("*.db")] == ["coordinator.db"]
    with sqlite3.connect(f"file:{service.data / 'coordinator.db'}?mode=ro", uri=True) as db:
        assert db.execute("PRAGMA journal_mode").fetchone() == ("wal",)
    # Linux keeps only the first 15 characters of a name.
    processes = [service.process, *(node.process for node in world.cluster.nodes)]
    programs = [Path(f"/proc/{one.process.pid}/comm").read_text().strip() for one in processes if one]
    assert programs == ["smpc-coordinato", "smpc-signer"]
    assert service.process
    trace = service.directory / "trace"
    command = ["strace", "-f", "-q", "-e", "trace=fsync,fdatasync", "-o", str(trace)]
    service.stop()
    service.process = Process([*command, str(COORDINATOR), "--config", str(service.config), "run"], {})
    service.process.wait_ready()
    member = world.cluster.remotes[0]
    syncs: list[int] = []

    def count(body: JSON | None = None) -> JSON:
        syncs.append(trace.read_text().count("= 0"))
        return member.signer.call(SIGN2, body) if body else {}

    intercept(member, SIGN2, count)
    count()
    signed = client.sign(DIGEST, [world.cluster.token(DIGEST)])
    count()
    check(world.cluster.group, key, signed)
    assert syncs[0] < syncs[1] < syncs[2]
    # A signal to strace would leave the service running, so stop its child.
    tracer = service.process.process.pid
    os.kill(int(Path(f"/proc/{tracer}/task/{tracer}/children").read_text()), signal.SIGTERM)
    assert service.process.wait_exit() == 0


def test_one_token_makes_one_signature(world: World) -> None:
    """REQ-AUTH-014, 015: many requests with one token at the same time"""
    service, client = world.real(FROST, 2, 2)
    client.init()
    used = world.cluster.token(DIGEST)

    def attempt(_: int) -> str:
        try:
            client.sign(DIGEST, [used])
        except ApiError as error:
            return str(error.code)
        return "OK"

    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(attempt, range(16)))
    assert sorted(set(results)) == ["ERR_AUTH_TOKEN_REPLAYED", "OK"]
    assert results.count("OK") == 1
    assert sum(record["outcome"] == "COMPLETED" for record in service.records()) == 2


def test_a_stop_waits_for_the_open_session(world: World) -> None:
    """REQ-OPS-016"""
    service, client = world.remote(FROST, 2, 2)
    key = client.init()
    gate = Gate(world, 1, SIGN2)
    with ThreadPoolExecutor() as pool:
        signed = pool.submit(client.sign, DIGEST, [world.cluster.token(DIGEST)])
        gate.wait()
        assert service.process
        service.process.process.send_signal(signal.SIGTERM)
        time.sleep(0.3)
        assert service.process.process.poll() is None
        gate.open()
        check(world.cluster.group, key, signed.result(30))
    assert service.process.wait_exit() == 0


def test_a_crash_leaves_an_audit_record_and_a_usable_key(world: World) -> None:
    """REQ-AUD-001, REQ-ARCH-012, REQ-REFR-014, 015: kill the service in every kind of session."""
    service, client = world.remote(FROST, 2, 2)
    group = world.cluster.group

    def kill_at(path: str, action: Callable[[], JSON]) -> None:
        gate = Gate(world, 2, path)
        with ThreadPoolExecutor() as pool:
            running = pool.submit(action)
            gate.wait()
            service.stop(signal.SIGKILL)
            gate.open()
            assert isinstance(running.exception(30), Exception)
        service.start()

    # Before the commit step no signer node has an active key, so the name is free again.
    kill_at("/internal/init/round2", client.init)
    rejects("ERR_KEY_NOT_FOUND", 404, key_of, client)
    # In the commit step the service finds the confirmations on its disk, and it completes the key group.
    kill_at("/internal/init/commit", client.init)
    wait_until(lambda: any("session_repaired" in line for line in service.log))
    key = key_of(client)
    verify_record(group, key)
    used = world.cluster.token(DIGEST)
    kill_at(SIGN2, lambda: client.sign(DIGEST, [used]))
    rejects("ERR_AUTH_TOKEN_REPLAYED", 409, client.sign, DIGEST, [used])
    check(group, key, client.sign(DIGEST, [world.cluster.token(DIGEST)]))
    kill_at("/internal/refresh/commit", client.refresh)
    wait_until(lambda: key_of(client)["key_epoch"] == 2)
    new = key_of(client)
    verify_record(group, new)
    assert new["group_key"] == key["group_key"]
    check(group, new, client.sign(DIGEST, [world.cluster.token(DIGEST)]))
    records = service.records()
    assert [(r["session_type"], r["outcome"]) for r in records] == [
        ("init", "INTERRUPTED"), ("init", "INTERRUPTED"), ("sign", "INTERRUPTED"), ("sign", "COMPLETED"),
        ("refresh", "INTERRUPTED"), ("sign", "COMPLETED"),
    ]  # fmt: skip
    assert client.get("/v1/audit/verify")["chain_valid"] is True


@pytest.mark.parametrize("step", ["commit-before", "commit-after"])
def test_a_node_that_missed_the_commit_catches_up(world: World, step: str) -> None:
    """REQ-DKG-037, REQ-REFR-015, REQ-TEST-035: no key record before every node activated the key."""
    world.cluster.binary = "smpc-signer-test"
    service, client = world.real(FROST, 2, 3)
    node = world.cluster.nodes[2]
    node.stop()
    node.start({"SMPC_TEST_CRASH": f"crash-point/{step}"})
    rejects("ERR_SIGNERS_UNAVAILABLE", 503, client.init)
    rejects("ERR_KEY_NOT_ACTIVE", 409, key_of, client)
    rejects("ERR_KEY_NOT_ACTIVE", 409, client.sign, DIGEST, [world.cluster.token(DIGEST)])
    rejects("ERR_KEY_EXISTS", 409, client.init)
    node.start()
    wait_until(lambda: any("session_repaired" in line for line in service.log))
    key = key_of(client)
    verify_record(world.cluster.group, key)
    check(world.cluster.group, key, client.sign(DIGEST, [world.cluster.token(DIGEST)]))


def test_signing_continues_through_refresh_and_purge(world: World) -> None:
    """REQ-REFR-009, 020: a client sees a signature or `ERR_REFRESH_ACTIVE`, and nothing else."""
    _, client = world.real(FROST, 2, 3)
    cluster, key = world.cluster, client.init()
    stop = threading.Event()

    def sign() -> list[str]:
        results = []
        while not stop.is_set():
            token = cluster.token(DIGEST)
            try:
                signed = client.sign(DIGEST, [token])
            except ApiError as error:
                results.append(str(error.code))
            else:
                signature = bytes.fromhex(signed["signature_payload"])
                verify_signature(FROST, bytes.fromhex(key["group_key"]), "key-1", DIGEST, signature)
                results.append("OK")
        return results

    def backup() -> None:
        for node in cluster.nodes:
            node.backup()

    backup()
    with ThreadPoolExecutor() as pool:
        running = [pool.submit(sign) for _ in range(4)]
        for _ in range(8):
            client.refresh()
            backup()
            client.refresh("purge")
        stop.set()
        results = [result for signer in running for result in signer.result(30)]
    assert set(results) <= {"OK", "ERR_REFRESH_ACTIVE"}, {name: results.count(name) for name in set(results)}
    assert results.count("OK") > 8
    assert key_of(client)["key_epoch"] == 9


@pytest.mark.parametrize(("suite", "t", "n"), [(FROST, 3, 5), (PQ, 3, 5), (HYBRID, 3, 5), (HYBRID, 15, 15)])
def test_larger_groups(world: World, suite: str, t: int, n: int) -> None:
    """REQ-TEST-021, REQ-ARCH-005: create, sign with changing quorums, and refresh"""
    _, client = world.real(suite, t, n)
    cluster, key = world.cluster, client.init()
    verify_record(cluster.group, key)
    quorums = set()
    for _ in range(n if n < 15 else 2):
        signed = client.sign(DIGEST, [cluster.token(DIGEST)])
        check(cluster.group, key, signed)
        quorums.add(tuple(signed["participant_ids"]))
    assert len(quorums) == (n if t < n else 1)
    if suite == PQ:
        return
    with ThreadPoolExecutor() as pool:
        list(pool.map(lambda node: node.backup(), cluster.nodes))
    new = client.refresh()
    assert len(new.pop("backups_missing")) == n
    verify_record(cluster.group, new)
    assert new["group_key"] == key["group_key"]
    check(cluster.group, new, client.sign(DIGEST, [cluster.token(DIGEST)]))


def test_an_expired_token_leaves_the_database(world: World) -> None:
    """REQ-SIGN-038, REQ-AUTH-014: the signature and the token go when the token expires, and not before."""
    service, client = world.real(FROST, 2, 2)
    client.init()
    now = int(time.time())
    content = claims(world.cluster.group, world.cluster.approver, DIGEST, exp=now + 4)
    used = world.cluster.approver.sign(content)
    signed = client.sign(DIGEST, [used])
    kept = client.sign(DIGEST, [world.cluster.token(DIGEST, jti="kept")])
    stored = f"/v1/keys/key-1/signatures?iss=alice&jti={content['jti']}"
    service.restart()
    assert client.get(stored) == signed
    rejects("ERR_AUTH_TOKEN_REPLAYED", 409, client.sign, DIGEST, [used])
    service.stop()
    wait_until(lambda: time.time() > now + 4)
    service.start()

    def rows(table: str) -> int:
        with sqlite3.connect(service.data / "coordinator.db") as db:
            return int(db.execute(f"SELECT count(*) FROM {table}").fetchone()[0])  # noqa: S608

    wait_until(lambda: (rows("tokens"), rows("signatures")) == (1, 1))
    rejects("ERR_SIGNATURE_NOT_FOUND", 404, client.get, stored)
    rejects("ERR_AUTH_TOKEN_INVALID", 403, client.sign, DIGEST, [used])
    assert client.get("/v1/keys/key-1/signatures?iss=alice&jti=kept") == kept
    assert len(service.records()) == 3


def test_a_dead_node_does_not_slow_the_others(world: World) -> None:
    """REQ-SIGN-002, 036, 037: the service asks the nodes that answer."""
    service, client = world.real(FROST, 2, 3)
    key = client.init()
    nodes = world.cluster.nodes
    nodes[0].stop()
    for _ in range(3):
        signed = client.sign(DIGEST, [world.cluster.token(DIGEST)])
        check(world.cluster.group, key, signed)
        assert signed["participant_ids"] == [2, 3]
    wait_until(lambda: client.get("/v1/health")["signers_reachable"] == 2)
    nodes[1].stop()
    unused = world.cluster.token(DIGEST)
    error = rejects("ERR_SIGNERS_UNAVAILABLE", 503, client.sign, DIGEST, [unused])
    assert error["token_consumed"] is False
    nodes[0].start()
    check(world.cluster.group, key, client.sign(DIGEST, [unused]))
    wait_until(lambda: any("signer_reachable" in line for line in service.log))


def test_a_new_service_imports_a_key_group(world: World) -> None:
    """REQ-ARCH-030, 031: the database is lost, and the signer nodes prove the record again."""
    service, client = world.real(HYBRID, 2, 3)
    cluster, key = world.cluster, client.init()
    used = cluster.token(DIGEST)
    client.sign(DIGEST, [used])
    service.stop()
    fresh = Service(cluster, "second-service")
    world.services.append(fresh)
    admin = fresh.client("admin")
    for node in cluster.nodes:
        address = node.address
        node.stop()
        node.pins.append([fresh.pin])
        node.write_config()
        node.config.write_text(node.config.read_text().replace("127.0.0.1:0", address))
        node.start()
    fresh.start()
    policy = fresh.directory / "policy.toml"
    policy.write_text(cluster.policy.text())
    cluster.nodes[2].stop()
    failed = fresh.run("import-key", "--policy", policy, code=1)
    assert "ERR_SIGNERS_UNAVAILABLE" in failed.stderr
    rejects("ERR_KEY_NOT_FOUND", 404, key_of, admin)
    cluster.nodes[2].start()
    # The service runs during the import, and a second import changes nothing.
    for _ in range(2):
        assert "Imported key-1 at epoch 1" in fresh.run("import-key", "--policy", policy).stdout
    found = key_of(admin)
    verify_record(cluster.group, found)
    assert (found["group_key"], found["generation"]) == (key["group_key"], key["generation"])
    check(cluster.group, key, admin.sign(DIGEST, [cluster.token(DIGEST)]))
    # The new database does not know the old token. Of 3 nodes, every quorum of 2 contains one that does.
    rejects("ERR_AUTH_TOKEN_REPLAYED", 409, admin.sign, DIGEST, [used])
    # Another policy is another key group.
    other = policy.read_text().replace("t = 2", "t = 3")
    policy.write_text(other)
    assert "another key group" in fresh.run("import-key", "--policy", policy, code=1).stderr


def test_the_audit_chain(world: World) -> None:
    """REQ-AUD-001 to 003, 008, 011, REQ-TEST-009, 013, 044: Python calculates the chain with an RFC 8785 library."""
    service, client = world.real(FROST, 2, 2)
    cluster = world.cluster
    empty = client.get("/v1/audit/verify")
    assert empty == {"record_count": 0, "head_sha512": "00" * 64, "chain_valid": True}
    client.init()
    content = claims(cluster.group, cluster.approver, DIGEST, jti='\u2028 "é\\\x01\U0001f600')
    signed = client.sign(DIGEST, [cluster.approver.sign(content)])
    lines = service.run("audit", "export").stdout.split("\n")[:-1]
    previous = "00" * 64
    for index, line in enumerate(lines, 1):
        record = json.loads(line)
        assert rfc8785.dumps(record) == line.encode()
        assert (record["record_index"], record["prev_sha512"]) == (index, previous)
        assert record.keys() == {
            "record_index", "prev_sha512", "session_id", "session_type", "key_id", "suite_id", "key_epoch",
            "participant_ids", "message_digest", "approvals", "outcome", "offending_participants", "timestamp",
        }  # fmt: skip
        previous = hashlib.sha512(line.encode()).hexdigest()
    created, made = map(json.loads, lines)
    assert (created["session_type"], created["message_digest"], created["approvals"]) == ("init", None, None)
    assert (made["session_id"], made["message_digest"]) == (signed["session_id"], DIGEST.hex())
    assert made["approvals"] == [{"iss": "alice", "jti": content["jti"]}]
    good = {"record_count": 2, "head_sha512": previous, "chain_valid": True}
    assert client.get("/v1/audit/verify") == good

    database = service.data / "coordinator.db"
    with sqlite3.connect(database) as db:
        for statement in ("UPDATE audit SET record = '{}'", "DELETE FROM audit"):
            with pytest.raises(sqlite3.IntegrityError):
                db.execute(statement)
        db.execute("DROP TRIGGER audit_update")
        text = db.execute("SELECT record FROM audit WHERE record_index = 2").fetchone()[0]
        for index, changed in ((2, text.replace("COMPLETED", "FAILED")), (2, "{}"), (2, "")):
            db.execute("UPDATE audit SET record = ? WHERE record_index = ?", (changed, index))
            db.commit()
            assert client.get("/v1/audit/verify")["chain_valid"] is False
        db.execute("UPDATE audit SET record = ? WHERE record_index = 2", (text,))
        db.commit()
    assert client.get("/v1/audit/verify") == good


def test_the_service_never_holds_a_secret(world: World) -> None:
    """REQ-ARCH-002, REQ-DKG-014, REQ-SEC-009: no share or key of any participant is in its files, log, or memory."""
    service, client = world.remote(HYBRID, 2, 2)
    client.init()
    client.sign(DIGEST, [world.cluster.token(DIGEST)])
    client.refresh()
    assert service.process
    pid = service.process.process.pid
    found: list[tuple[str, bytes]] = [("log", "\n".join(service.log).encode())]
    found += [(str(path), path.read_bytes()) for path in service.data.rglob("*") if path.is_file()]
    with Path(f"/proc/{pid}/mem").open("rb", buffering=0) as memory:
        for line in Path(f"/proc/{pid}/maps").read_text().splitlines():
            span, access, *_ = line.split()
            if access.startswith("rw"):
                start, end = (int(part, 16) for part in span.split("-"))
                memory.seek(start)
                try:
                    found.append((line, memory.read(end - start)))
                except OSError:
                    continue
    public = bytes.fromhex(key_of(client)["group_key"])[:32]
    secrets_held = []
    for member in world.cluster.remotes:
        secrets_held += [scalar_bytes(share.secret) for share in member.signer.held.values()]
        assert member.signer.pq
        secrets_held.append(member.signer.pq.private_bytes_raw())
    assert len(secrets_held) == 6
    forms = [form for value in secrets_held for form in (value, value.hex().encode())]
    assert not [place for (place, data), form in itertools.product(found, forms) if form in data]
    # The control: the same search finds the public key in the database and in memory.
    places = [place for place, data in found if public.hex().encode() in data or public in data]
    assert any("coordinator.db" in place for place in places)
    assert len(places) >= 2


def test_setup_and_a_certificate_rotation(world: World) -> None:
    """REQ-ARCH-030, REQ-SEC-016, 019, 028"""
    service, client = world.real(FROST, 2, 2)
    key = client.init()
    assert "tls.pem" in service.run("setup", "--bundle", service.directory / "again.json", code=1).stderr
    assert (service.data / "tls.pem").stat().st_mode & 0o777 == 0o600
    service.run("rotate-cert", "--bundle", service.directory / "next.json")
    new_pin = service.bundle("next.json")
    for node in world.cluster.nodes:
        address = node.address
        node.stop()
        node.pins[-1] = [service.pin, new_pin]
        node.write_config()
        node.config.write_text(node.config.read_text().replace("127.0.0.1:0", address))
        node.start()
    check(world.cluster.group, key, client.sign(DIGEST, [world.cluster.token(DIGEST)]))
    service.run("rotate-cert", "--activate")
    service.restart()
    service.pin = new_pin
    check(world.cluster.group, key, client.sign(DIGEST, [world.cluster.token(DIGEST)]))
    # One database has one service, and a newer format stops the program.
    running = service.run("run", code=1)
    assert "another coordinator process" in running.stderr
    service.stop()
    with sqlite3.connect(service.data / "coordinator.db") as db:
        db.execute("PRAGMA user_version = 2")
    assert "storage format 2" in service.run("run", code=1).stderr


def test_only_hybrid_key_exchange(world: World) -> None:
    """REQ-SEC-001 to 003, 013: OpenSSL offers one group at a time."""
    service, client = world.real(FROST, 2, 2)
    pem = str(client.certificate.path)
    command = ["openssl", "s_client", "-connect", service.address, "-cert", pem, "-key", pem, "-brief"]
    for options, works in (
        (["-groups", "X25519MLKEM768"], True), (["-groups", "X25519"], False), (["-groups", "P-256"], False),
        (["-tls1_2"], False),
    ):  # fmt: skip
        result = subprocess.run([*command, *options], input="", capture_output=True, text=True, check=False)
        assert ("CONNECTION ESTABLISHED" in result.stderr) == works, result.stderr
    assert program(BIN / "smpc-verify", "--version").stdout.startswith("smpc-verify ")


@pytest.fixture
def small() -> Iterator[Path]:
    """Lend a small file system that a test can fill to one test at a time."""
    place = Path("/small")
    with (place / "lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield place
        for name in ("data", "fill"):
            shutil.rmtree(place / name, ignore_errors=True)
            if (place / name).exists():
                (place / name).unlink()


def test_a_full_disk_of_a_node_costs_no_signature(world: World, small: Path) -> None:
    """REQ-OPS-018, 019: two of three nodes sign, and the health answer counts only them."""
    service, client = world.real(FROST, 2, 3)
    key = client.init()
    node = world.cluster.nodes[0]
    keep_address(node)
    node.stop()
    shutil.move(node.data, small / "data")
    node.config.write_text(node.config.read_text().replace(str(node.data), str(small / "data")))
    node.start()
    wait_until(lambda: client.get("/v1/health")["signers_reachable"] == 3)
    blocker = fill(small)
    wait_until(lambda: client.get("/v1/health")["signers_reachable"] == 2)
    for _ in range(3):
        signed = client.sign(DIGEST, [world.cluster.token(DIGEST)])
        check(world.cluster.group, key, signed)
        assert signed["participant_ids"] == [2, 3]
    blocker.unlink()
    wait_until(lambda: client.get("/v1/health")["signers_reachable"] == 3)
    assert any("signer_unreachable" in line for line in service.log)


def test_a_full_disk_of_the_service_costs_no_token(world: World, small: Path) -> None:
    """REQ-OPS-020, REQ-AUTH-014: the service consumes nothing that it cannot record, and it recovers alone."""
    service, client = world.real(FROST, 2, 2)
    key = client.init()
    service.stop()
    shutil.move(service.data, small / "data")
    service.data = small / "data"
    service.start()
    unused = world.cluster.token(DIGEST)
    blocker = fill(small)
    error = rejects("ERR_STORAGE_SYNC_FAILED", 500, client.sign, DIGEST, [unused])
    assert error["token_consumed"] is False
    wait_until(lambda: client.get("/v1/health")["storage_ok"] is False)
    blocker.unlink()
    wait_until(lambda: client.get("/v1/health")["storage_ok"] is True)
    check(world.cluster.group, key, client.sign(DIGEST, [unused]))
    assert [r["outcome"] for r in service.records()][-1] == "COMPLETED"
