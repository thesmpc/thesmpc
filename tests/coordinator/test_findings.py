"""One test or more for each finding of the outside review of version 1.3.0, A-01 to A-06.

Each test failed before the repair and names its finding. `audit/evaluations/probe_coordinator_load.py` measures A-01
with hundreds of connections to each endpoint.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import sqlite3
import ssl
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import closing
from pathlib import Path

import pytest
import rfc8785
from conftest import World
from harness import ApiError, rejects, token
from reference import FROST, HYBRID, JSON, PQ, Approver
from service import Service, intercept
from test_api import check
from test_sessions import DIGEST, SIGN2, key_of, wait_until

NONCE = "ab" * 32
DAY = 86400


def add_audit_records(service: Service, count: int) -> None:
    """Add valid copies of the newest record, as if the service had run for a long time. It must be stopped."""
    with closing(sqlite3.connect(service.data / "coordinator.db")) as db, db:
        index, text, head = db.execute(
            "SELECT record_index, record, hash FROM audit ORDER BY record_index DESC LIMIT 1"
        ).fetchone()
        record = json.loads(text)

        def values() -> Iterator[tuple[int, str, bytes]]:
            previous = head
            for number in range(index + 1, index + 1 + count):
                line = rfc8785.dumps({**record, "record_index": number, "prev_sha512": previous.hex()})
                previous = hashlib.sha512(line).digest()
                yield number, line.decode(), previous

        db.executemany("INSERT INTO audit(record_index, record, hash) VALUES (?, ?, ?)", values())


def database_files(service: Service) -> int:
    """Count the open handles of the main database file. SQLite keeps a second one for its next use."""
    assert service.process
    handles = Path(f"/proc/{service.process.process.pid}/fd").iterdir()
    return sum(str(handle.readlink()).endswith("/coordinator.db") for handle in handles)


# A-01: the requests of one client that need no session


def test_a01_audit_checks_run_one_after_the_other(world: World) -> None:
    """REQ-AUD-012: many checks of a long log need one thread, and another client does not wait for all of them."""
    service, client = world.remote(FROST, 2, 2)
    auditor = service.client("auditor", ["audit"])
    key = client.init()
    service.stop()
    add_audit_records(service, 20_000)
    service.start()
    path = "/v1/audit/verify"
    good = client.get(path)
    assert (good["record_count"], good["chain_valid"]) == (20_001, True)
    with ThreadPoolExecutor(20) as pool:
        running = [pool.submit(auditor.get, path) for _ in range(12)]
        wait_until(lambda: any(one.done() for one in running))
        before = sum(one.done() for one in running)
        assert client.get(path)["chain_valid"] is True
        assert sum(one.done() for one in running) - before <= 4
        check(world.cluster.group, key, client.sign(DIGEST, [world.cluster.token(DIGEST)]))
        assert {one.result(60)["chain_valid"] for one in running} == {True}
    # One handle for the service and one for the checks. Checks at the same time would need more.
    assert database_files(service) == 2


def test_a01_waiting_requests_for_the_status_have_a_limit(world: World) -> None:
    """REQ-SEC-035: 16 requests of a client wait for a slow signer node, and the next one ends with an error."""
    service, client = world.remote(FROST, 2, 2)
    reader = service.client("reader", ["read"])
    service.restart()
    key = client.init()
    member = world.cluster.remotes[1]
    honest, held, opened = member.answer, list[str](), threading.Event()

    def answer(path: str, body: JSON) -> JSON:
        if path.startswith("/internal/keys/"):
            held.append(path)
            assert opened.wait(40)
        return honest(path, body)

    member.answer = answer  # type: ignore[method-assign, assignment]
    path = f"/v1/keys/key-1?nonce={NONCE}"
    with ThreadPoolExecutor(20) as pool:
        running = [pool.submit(reader.get, path) for _ in range(17)]
        wait_until(lambda: len(held) == 16)
        check(world.cluster.group, key, client.sign(DIGEST, [world.cluster.token(DIGEST)]))
        assert key_of(reader) == key
        refused = next(as_completed(running, 15))
        error = refused.exception()
        assert isinstance(error, ApiError)
        assert (error.code, error.status) == ("ERR_SESSION_LIMIT", 429)
        assert len(held) == 16
        opened.set()
        running.remove(refused)
        assert {len(one.result(30)["signer_status"]) for one in running} == {2}
    assert len(reader.get(path)["signer_status"]) == 2


def test_a01_requests_for_a_key_record_need_few_threads(world: World) -> None:
    """REQ-SEC-035: each request that reads the database takes a thread, so one client can use only some of them."""
    service, client = world.remote(HYBRID, 2, 5)
    client.init()
    hostname, port = service.address.rsplit(":", 1)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    context.load_cert_chain(client.certificate.path)
    question = b"GET /v1/keys/key-1 HTTP/1.1\r\nHost: x\r\n\r\n"

    async def ask(start: asyncio.Event, ready: asyncio.Semaphore) -> set[bytes]:
        async with ready:
            reader, writer = await asyncio.open_connection(hostname, int(port), ssl=context)
        await start.wait()
        lines = set()
        for _ in range(5):
            writer.write(question)
            head = await reader.readuntil(b"\r\n\r\n")
            size = next(line for line in head.lower().split(b"\r\n") if line.startswith(b"content-length"))
            await reader.readexactly(int(size.split(b":")[1]))
            lines.add(head.split(b"\r\n")[0])
        writer.close()
        return lines

    async def ask_all() -> list[set[bytes]]:
        start, ready = asyncio.Event(), asyncio.Semaphore(20)
        tasks = [asyncio.create_task(ask(start, ready)) for _ in range(300)]
        await asyncio.sleep(2)
        start.set()
        return await asyncio.gather(*tasks)

    assert asyncio.run(ask_all()) == [{b"HTTP/1.1 200 OK"}] * 300
    # An idle thread stays for 10 seconds, so this is the largest number at one time. Without a limit it is above 300.
    assert service.process
    threads = len(list(Path(f"/proc/{service.process.process.pid}/task").iterdir()))
    assert threads < 100


# A-02: the end of a token


def test_a02_a_used_token_stays_for_one_day_after_its_end(world: World) -> None:
    """REQ-AUTH-014: a clock that moves back by some hours does not make a used token valid again."""
    service, client = world.remote(FROST, 2, 2)
    client.init()
    used = world.cluster.token(DIGEST)
    client.sign(DIGEST, [used])
    for age, left in ((DAY - 60, 1), (DAY + 60, 0)):
        service.stop()
        service.change(f"UPDATE tokens SET exp = unixepoch() - {age}")  # noqa: S608
        service.change("UPDATE signatures SET expires = 1")
        service.start()
        wait_until(lambda: service.rows("signatures") == 0)
        wait_until(lambda left=left: service.rows("tokens") == left)  # type: ignore[misc]
        if left:
            # The clock of the service is right again, and the token has not ended.
            rejects("ERR_AUTH_TOKEN_REPLAYED", 409, client.sign, DIGEST, [used])


# A-03: forged tokens


def test_a03_a_token_with_wrong_times_does_not_reach_the_database(world: World) -> None:
    """REQ-AUTH-036: the coordinator checks the times that it can check without the key of the approver."""
    service, client = world.remote(FROST, 2, 2)
    service.settings["max_token_lifetime_seconds"] = 1000
    service.restart()
    key = client.init()
    group, now = world.cluster.group, int(time.time())
    records = len(service.records())
    for times in (
        {"iat": now, "exp": now + 1001}, {"iat": now - 5000, "exp": now + 100}, {"iat": now + 300, "exp": now + 400},
        {"iat": now + 30, "exp": now + 30}, {"iat": now + 40, "exp": now + 30}, {"iat": 0, "exp": 2**62},
    ):  # fmt: skip
        forged = token(group, Approver("alice"), DIGEST, **times)
        error = rejects("ERR_AUTH_TOKEN_INVALID", 403, client.sign, DIGEST, [forged])
        assert (error["session_id"], error["token_consumed"]) == (None, False), times
    assert (service.rows("tokens"), len(service.records())) == (0, records)
    for times in ({"iat": now, "exp": now + 1000}, {"iat": now + 30, "exp": now + 100}):
        check(group, key, client.sign(DIGEST, [world.cluster.token(DIGEST, **times)]))


def test_a03_the_token_lifetime_has_a_range(world: World) -> None:
    """REQ-AUTH-036"""
    service, _ = world.remote(FROST, 2, 2)
    service.stop()
    for seconds, code in ((0, 1), (3650 * DAY + 1, 1), (1, 0), (3650 * DAY, 0)):
        service.settings["max_token_lifetime_seconds"] = seconds
        service.write_config()
        result = service.run("audit", "export", code=code)
        assert ("max_token_lifetime_seconds" in result.stderr) is bool(code)


def test_a03_a_forged_token_does_not_block_the_real_one(world: World) -> None:
    """REQ-AUTH-035: every signer node refused the forged token, so the coordinator forgets it."""
    service, client = world.real(FROST, 2, 2)
    key, group = client.init(), world.cluster.group
    forged = token(group, Approver("alice"), DIGEST, jti="next")
    error = rejects("ERR_AUTH_TOKEN_INVALID", 403, client.sign, DIGEST, [forged])
    assert error["session_id"]
    assert error["token_consumed"] is False
    assert service.rows("tokens") == 0
    record = service.records()[-1]
    assert (record["session_id"], record["outcome"]) == (error["session_id"], "ERR_AUTH_TOKEN_INVALID")
    real = world.cluster.token(DIGEST, jti="next")
    check(group, key, client.sign(DIGEST, [real]))
    rejects("ERR_AUTH_TOKEN_REPLAYED", 409, client.sign, DIGEST, [real])


def refusal(code: str) -> Callable[[JSON], JSON]:
    def answer(_: JSON) -> JSON:
        body = {"error_code": code, "session_id": None, "offending_participant": None}
        raise ApiError(403, {**body, "disputed_participants": [], "token_consumed": False})

    return answer


@pytest.mark.parametrize("suite", [FROST, PQ, HYBRID])
@pytest.mark.parametrize(
    ("codes", "consumed"),
    [
        (["ERR_AUTH_TOKEN_INVALID", "ERR_AUTH_TOKEN_INVALID"], False),
        (["ERR_RATE_LIMIT_EXCEEDED", "ERR_APPROVALS_INSUFFICIENT"], False),
        (["ERR_AUTH_TOKEN_INVALID", None], True),
        ([None, "ERR_AUTH_TOKEN_CLASSICAL_DISALLOWED"], True),
        (["ERR_AUTH_TOKEN_INVALID", "ERR_NONCE_STATE_INVALID"], True),
        (["ERR_AUTH_TOKEN_REPLAYED", "ERR_AUTH_TOKEN_INVALID"], True),
        (["ERR_INTERNAL", "ERR_INTERNAL"], True),
    ],
)
def test_a03_tokens_stay_used_after_every_other_failure(
    world: World, suite: str, codes: list[str | None], consumed: bool
) -> None:
    """REQ-AUTH-035: one signer node that signed, or that gave another answer, is enough to keep the tokens."""
    service, client = world.remote(suite, 2, 2)
    key = client.init()
    restore = [
        intercept(member, SIGN2, refusal(code))
        for member, code in zip(world.cluster.remotes, codes, strict=True)
        if code
    ]
    used = world.cluster.token(DIGEST)
    with pytest.raises(ApiError) as caught:
        client.sign(DIGEST, [used])
    assert caught.value.body["token_consumed"] is consumed
    assert service.rows("tokens") == int(consumed)
    for undo in restore:
        undo()
    if consumed:
        rejects("ERR_AUTH_TOKEN_REPLAYED", 409, client.sign, DIGEST, [used])
    else:
        check(world.cluster.group, key, client.sign(DIGEST, [used]))


def test_a03_tokens_stay_used_if_the_last_step_fails(world: World) -> None:
    """REQ-AUTH-035: the answer says what the database contains."""
    service, client = world.remote(FROST, 2, 2)
    client.init()
    for member in world.cluster.remotes:
        intercept(member, SIGN2, refusal("ERR_AUTH_TOKEN_INVALID"))
    service.change("CREATE TRIGGER fault BEFORE DELETE ON tokens BEGIN SELECT RAISE(ABORT, 'fault'); END")
    used = world.cluster.token(DIGEST)
    error = rejects("ERR_STORAGE_SYNC_FAILED", 500, client.sign, DIGEST, [used])
    assert error["token_consumed"] is True
    rejects("ERR_AUTH_TOKEN_REPLAYED", 409, client.sign, DIGEST, [used])


# A-04: the same token twice in one request


def test_a04_a_repeated_token_starts_no_session(world: World) -> None:
    """REQ-AUTH-037: neither the same token twice nor two tokens with one name start a session."""
    cluster = world.cluster
    approvers = [Approver("alice"), Approver("bob")]
    service, client = world.real(FROST, 2, 2, approvers=approvers, required=2)
    key, group = client.init(), cluster.group
    alice, bob = (token(group, approver, DIGEST, jti="one") for approver in approvers)
    other = token(group, approvers[0], DIGEST, jti="one", exp=int(time.time()) + 200)
    for repeated in ([alice, alice], [alice, bob, alice], [alice, other]):
        error = rejects("ERR_AUTH_TOKEN_REPLAYED", 409, client.sign, DIGEST, repeated)
        assert (error["session_id"], error["token_consumed"]) == (None, False)
    assert (service.rows("tokens"), len(service.records())) == (0, 1)
    # Two approvers can choose the same `jti`.
    check(group, key, client.sign(DIGEST, [alice, bob]))


# A-05: a creation that stops between two steps


def test_a05_a_failed_start_keeps_no_name(world: World) -> None:
    """REQ-ARCH-033: a fault between the steps of a creation does not need a restart of the coordinator."""
    service, client = world.remote(FROST, 2, 2)
    for event in ("INSERT ON open_sessions", "DELETE ON key_groups"):
        service.change(f"CREATE TRIGGER fault BEFORE {event} BEGIN SELECT RAISE(ABORT, 'fault'); END")
        undo = intercept(world.cluster.remotes[1], "/internal/init/round1", refusal("ERR_INTERNAL"))
        with pytest.raises(ApiError):
            client.init()
        undo()
        service.change("DROP TRIGGER fault")
        # Only the second fault leaves a row, and the next creation can use it.
        assert service.rows("key_groups") == (event == "DELETE ON key_groups")
    key = client.init()
    check(world.cluster.group, key, client.sign(DIGEST, [world.cluster.token(DIGEST)]))
    rejects("ERR_KEY_EXISTS", 409, client.init)


# A-06: the epoch in an audit record


@pytest.mark.parametrize(
    ("step", "crash", "code", "status"),
    [
        # No signer node has a backup of epoch 2.
        ("purge", "", "ERR_BACKUP_REQUIRED", 409),
        # The new refresh starts from epoch 1, which has backups, and fails too.
        ("refresh", "crash-point/finalize-before", "ERR_SIGNERS_UNAVAILABLE", 503),
    ],
)
def test_a06_a_record_names_the_epoch_after_the_repair(
    world: World, step: str, crash: str, code: str, status: int
) -> None:
    """REQ-AUD-013: a purge or a refresh first completes the refresh that a crash of a signer node interrupted."""
    world.cluster.binary = "smpc-signer-test"
    service, client = world.real(FROST, 2, 2)
    client.init()
    nodes = world.cluster.nodes
    for node in nodes:
        node.backup()
    nodes[1].stop()
    nodes[1].start({"SMPC_TEST_CRASH": "crash-point/commit-before"})
    rejects("ERR_SIGNERS_UNAVAILABLE", 503, client.refresh)
    nodes[1].start({"SMPC_TEST_CRASH": crash} if crash else {})
    rejects(code, status, client.refresh, step)
    assert key_of(client)["key_epoch"] == 2
    record = service.records()[-1]
    assert (record["session_type"], record["outcome"]) == (step, code)
    assert record["key_epoch"] == 2


# The other points of the same review


def test_the_service_writes_no_core_file(world: World) -> None:
    """REQ-SEC-036: a core file would contain the private key of the TLS certificate."""
    service, _ = world.remote(FROST, 2, 2)
    assert service.process
    limits = Path(f"/proc/{service.process.process.pid}/limits").read_text()
    line = next(line for line in limits.splitlines() if line.startswith("Max core file size"))
    assert line.split()[4:6] == ["0", "0"]
