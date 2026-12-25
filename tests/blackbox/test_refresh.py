"""Refresh, activation, settle, and purge with real signer processes, including a stop at every step."""

from __future__ import annotations

import itertools
import os
import signal
import sqlite3
import ssl
import time
from dataclasses import replace

import pytest
from harness import ApiError, Cluster, Complaint, Coordinator, Driver, Node, generation_of, rejects
from reference import (
    FROST,
    HYBRID,
    JSON,
    PQ,
    Envelope,
    Identity,
    Round1,
    Signer,
    sha512,
    verify_signature,
)

DIGEST = sha512(b"a message")


def backup_all(cluster: Cluster) -> None:
    for node in cluster.nodes:
        node.backup()


def sign_with_every_quorum(cluster: Cluster, generation: str | None = None) -> None:
    """Sign with every `t`-subset. Without a generation, each subset uses the newest one that all its nodes hold."""
    group, coordinator = cluster.group, cluster.coordinator
    states = [node.states("key-1") for node in cluster.nodes]
    for signers in itertools.combinations(range(1, group.n + 1), group.t):
        usable = [{g for g, (_, state, _) in states[i - 1].items() if state != "PENDING"} for i in signers]
        common = set.intersection(*usable)
        assert common, (signers, states)
        chosen = generation or max(common, key=lambda g: states[signers[0] - 1][g][0])
        signature = coordinator.sign(chosen, list(signers), DIGEST, [cluster.token(DIGEST)])
        verify_signature(group.suite, coordinator.group_key(), "key-1", DIGEST, signature)


@pytest.mark.parametrize("suite", [FROST, HYBRID])
def test_a_refresh_replaces_every_share(cluster: Cluster, suite: str) -> None:
    """REQ-TEST-012, REQ-ARCH-003, REQ-REFR-001, 006 to 008, 012, 013, 016, 017, 019, REQ-SIGN-034"""
    coordinator = cluster.prepare(suite, 2, 3)
    old = coordinator.create()
    backup_all(cluster)
    before = cluster.nodes[0].status("key-1")["generations"][0]
    new = coordinator.refresh(old)
    after = next(g for g in cluster.nodes[0].status("key-1")["generations"] if g["generation"] == new)
    assert after["group_key"] == before["group_key"]
    for i in ("1", "2", "3"):
        first, second = before["verifying_shares"][i], after["verifying_shares"][i]
        assert first[:64] != second[:64]
        assert first[64:] == second[64:]
    for node in cluster.nodes:
        assert node.states("key-1") == {old: (1, "RETIRED", True), new: (2, "ACTIVE", False)}
    for generation in (old, new):
        sign_with_every_quorum(cluster, generation)

    # Shares of two generations do not combine. The nodes accept the requests, but the result is not valid.
    for generations, valid in (
        ((old, old), True),
        ((old, new), False),
        ((new, old), False),
        ((new, new), True),
    ):
        session, commits = os.urandom(32).hex(), []
        for node, generation in zip(cluster.nodes, generations, strict=False):
            body = {"session_id": session, **coordinator.fixed(), "generation": generation}
            commits.append(node.call("/internal/sign/round1", body))
        answers = []
        for node, generation in zip(cluster.nodes, generations, strict=False):
            tokens = [cluster.token(DIGEST)]
            body = coordinator.round2_request(session, generation, commits, DIGEST, tokens)
            answers.append(node.call("/internal/sign/round2", body))
        signature = coordinator.combine(session, commits, DIGEST, answers)
        try:
            verify_signature(suite, coordinator.group_key(), "key-1", DIGEST, signature)
        except Exception:  # noqa: BLE001
            assert not valid
        else:
            assert valid


def test_a_refresh_needs_a_backup_of_its_base(cluster: Cluster) -> None:
    """REQ-REFR-022 to 025, REQ-BKP-004"""
    coordinator = cluster.prepare(FROST, 2, 2)
    first = coordinator.create()
    node = cluster.nodes[0]
    request = coordinator.round1_request(os.urandom(32), first)
    rejects("ERR_BACKUP_REQUIRED", 409, node.call, "/internal/refresh/round1", request)
    assert node.http("GET", "/internal/health")["backup_required"]
    backup_all(cluster)
    assert not node.http("GET", "/internal/health")["backup_required"]
    unknown = coordinator.round1_request(os.urandom(32), "11" * 64)
    rejects("ERR_EPOCH_MISMATCH", 409, node.call, "/internal/refresh/round1", unknown)
    second = coordinator.refresh(first)
    rejects("ERR_BACKUP_REQUIRED", 409, coordinator.new_generation, second)
    # The first generation can be the base again. The second one is in no backup, so it does not stay.
    third = coordinator.refresh(first)
    assert node.states("key-1") == {first: (1, "RETIRED", True), third: (2, "ACTIVE", False)}
    sign_with_every_quorum(cluster)


def test_the_pq_suite_has_no_refresh(cluster: Cluster) -> None:
    """REQ-REFR-010"""
    coordinator = cluster.prepare(PQ, 2, 2)
    generation = coordinator.create()
    backup_all(cluster)
    rejects("ERR_REFRESH_UNSUPPORTED", 400, coordinator.new_generation, generation)
    assert Driver(cluster).fail("refresh")["error_code"] == "ERR_REFRESH_UNSUPPORTED"


def test_signing_stops_only_during_a_refresh(cluster: Cluster) -> None:
    """REQ-REFR-009, 020, 021, REQ-DKG-046"""
    cluster.binary = "smpc-signer-test"
    coordinator = cluster.prepare(FROST, 2, 2, start=False)
    for node in cluster.nodes:
        node.env = {"SMPC_TEST_KEY_SECONDS": "2"}
        node.start()
    base = coordinator.create()
    backup_all(cluster)
    session, commits = coordinator.sign_round1(base, [1, 2])
    body = coordinator.round2_request(session, base, commits, DIGEST, [cluster.token(DIGEST)])
    refresh = coordinator.round1_request(os.urandom(32), base)
    first = [node.call("/internal/refresh/round1", refresh)["envelope"] for node in cluster.nodes]
    rejects("ERR_REFRESH_ACTIVE", 409, coordinator.sign_round1, base, [1])
    rejects("ERR_REFRESH_ACTIVE", 409, cluster.nodes[0].call, "/internal/sign/round2", body)
    time.sleep(2.1)
    # The session timed out. The open signing session works again, and the refresh cannot continue.
    answers = [node.call("/internal/sign/round2", body) for node in cluster.nodes]
    signature = coordinator.combine(session, commits, DIGEST, answers)
    verify_signature(FROST, coordinator.group_key(), "key-1", DIGEST, signature)
    late = {"session_id": refresh["session_id"], **coordinator.fixed(), "envelopes": first}
    rejects("ERR_REFRESH_ABORTED", 502, cluster.nodes[0].call, "/internal/refresh/round2", late)
    # A refresh that ends after finalize leaves a share that a later one replaces.
    generation_of(coordinator.new_generation(base))
    pending = coordinator.new_generation(base)
    sign_with_every_quorum(cluster, base)
    states = [state for _, state, _ in cluster.nodes[0].states("key-1").values()]
    assert sorted(states) == ["ACTIVE", "PENDING"]
    coordinator.commit(pending)
    sign_with_every_quorum(cluster, generation_of(pending))


class ExtraCommitment(Signer):
    """Commits to a nonzero constant term, which would change the group key."""

    def round1_body(self, *, refresh: bool) -> Round1:
        body = super().round1_body(refresh=refresh)
        return replace(body, commitments=body.commitments[:32] + body.commitments) if refresh else body


class NoCommitment(Signer):
    def round1_body(self, *, refresh: bool) -> Round1:
        body = super().round1_body(refresh=refresh)
        return replace(body, commitments=b"") if refresh else body


class NonzeroConstant(Signer):
    """Hides a nonzero constant term. Only the check of each share can find it."""

    def polynomial(self, *, refresh: bool) -> list[int]:
        polynomial = super().polynomial(refresh=refresh)
        return [5, *polynomial[1:]] if refresh else polynomial

    def finalize(self, request: JSON) -> JSON:
        """Claim nothing in a refresh, because the own check would fail too."""
        return {"confirmation": {}, "complaint": None} if self.held else super().finalize(request)


@pytest.mark.parametrize("kind", [Signer, ExtraCommitment, NoCommitment, NonzeroConstant])
def test_a_refresh_with_a_foreign_signer(cluster: Cluster, kind: type[Signer]) -> None:
    """REQ-REFR-002 to 005, 011: the honest foreign signer refreshes, and each dishonest one is named."""
    cluster.binary = "smpc-signer-test"
    cluster.prepare(FROST, 2, 2, start=False)
    identity = Identity()
    cluster.group.roster.append(identity.public())
    for node in cluster.nodes:
        cluster.policy.install(node)
        node.start({"SMPC_TEST_KEY_SECONDS": "2"})
    foreign = kind(cluster.group, 3, identity)
    coordinator = Coordinator(cluster.group, [*cluster.nodes, foreign])
    base = coordinator.create()
    backup_all(cluster)
    if kind is Signer:
        new = coordinator.refresh(base)
    elif kind is NonzeroConstant:
        with pytest.raises(Complaint) as caught:
            coordinator.new_generation(base)
        assert caught.value.envelope.body[:2] == b"\0\3"
        new = base
    else:
        error = rejects("ERR_REFRESH_ABORTED", 502, coordinator.new_generation, base)
        assert error["offending_participant"] == 3
        new = base
        # Node 2 did not see the bad package yet. It accepts signing requests again after the time limit.
        rejects("ERR_REFRESH_ACTIVE", 409, coordinator.sign_round1, base, [2])
        time.sleep(2.1)
    for signers in ([1, 2], [1, 3]):
        signature = coordinator.sign(new, signers, DIGEST, [cluster.token(DIGEST)])
        verify_signature(FROST, coordinator.group_key(), "key-1", DIGEST, signature)


STEPS = ["round1", "round2", "finalize-before", "finalize-after", "commit-before", "commit-after"]


@pytest.mark.parametrize("step", STEPS)
def test_a_stop_at_any_refresh_step(cluster: Cluster, step: str) -> None:
    """REQ-TEST-017, REQ-REFR-008, 013 to 015, 026, 027, 029

    Each node stops once at this step. Every quorum signs directly after the restart, and one `settle` brings
    all nodes to one active generation.
    """
    cluster.binary = "smpc-signer-test"
    coordinator = cluster.prepare(FROST, 2, 3)
    driver = Driver(cluster)
    coordinator.create()
    backup_all(cluster)
    for node in cluster.nodes:
        base = next(g for g, (_, state, saved) in node.states("key-1").items() if state == "ACTIVE" and saved)
        if "-" in step:
            node.stop()
            node.start({"SMPC_TEST_CRASH": f"crash-point/{step}"})

        def stop_after(name: str, receiver: int, body: JSON, node: Node = node) -> JSON:
            # The node answers its own step, and it dies before the next one.
            following = {"round1": "round2", "round2": "finalize"}.get(step)
            if name == following and receiver == 1 and node.process and node.process.process.poll() is None:
                node.stop(signal.SIGKILL)
            return body

        with pytest.raises((ApiError, OSError)):
            coordinator.commit(coordinator.new_generation(base, stop_after))
        assert node.process
        assert node.process.wait_exit() != 0
        node.start()
        # The other nodes can still have the session open, so they restart too. That is a harder case.
        for other in cluster.nodes:
            if other is not node:
                other.stop(signal.SIGKILL)
                other.start()
        sign_with_every_quorum(cluster)
        driver.run("settle")
        active = {
            g for n in cluster.nodes for g, (_, state, _) in n.states("key-1").items() if state == "ACTIVE"
        }
        assert len(active) == 1
        sign_with_every_quorum(cluster, active.pop())
        backup_all(cluster)
        driver.run("refresh")
        backup_all(cluster)
        assert driver.run("purge") == []
        sign_with_every_quorum(cluster)


def test_a_coordinator_that_stops_can_continue(cluster: Cluster) -> None:
    """REQ-REFR-014, 015, 027, REQ-ARCH-031"""
    cluster.prepare(HYBRID, 2, 3)
    driver = Driver(cluster)
    # The first stop is between the confirmations and the commit of the creation.
    driver.run("create", {"SMPC_TEST_STOP": "save"}, code=3)
    assert [state for _, state, _ in cluster.nodes[0].states("key-1").values()] == ["PENDING"]
    (driver.store / "key-1.json").unlink()
    created = driver.run("import")
    driver.run("verify", record=created)
    backup_all(cluster)
    driver.run("refresh", {"SMPC_TEST_STOP": "save"}, code=3)
    imported = driver.run("import")
    assert (imported["group_key"], imported["key_epoch"]) == (created["group_key"], 2)
    # Only one node gets the commit. The others follow with `settle`.
    backup_all(cluster)
    assert driver.run("purge") == []
    base = imported["generation"]
    confirmations = cluster.coordinator.new_generation(base)
    cluster.coordinator.commit(confirmations, only=[2])
    states = [node.states("key-1")[base][1] for node in cluster.nodes]
    assert states == ["ACTIVE", "RETIRED", "ACTIVE"]
    sign_with_every_quorum(cluster)
    driver.run("settle")
    for node in cluster.nodes:
        assert node.states("key-1")[generation_of(confirmations)][1] == "ACTIVE"


def share_record(node: Node, generation: str) -> bytes:
    """Read the encrypted share of one generation from the storage file, without changing it."""
    with sqlite3.connect(f"file:{node.data / 'signer.db'}?mode=ro", uri=True) as db:
        row = db.execute("SELECT share FROM generations WHERE id = ?", [bytes.fromhex(generation)]).fetchone()
    assert len(row[0]) >= 48
    return bytes(row[0])


def on_disk(node: Node, record: bytes) -> bool:
    return any(record in path.read_bytes() for path in node.data.iterdir())


def test_a_purge_waits_for_every_backup(cluster: Cluster) -> None:
    """REQ-TEST-039, 044, REQ-REFR-018, 026, 028, REQ-SEC-007, 029"""
    coordinator = cluster.prepare(FROST, 2, 3)
    driver = Driver(cluster)
    old = coordinator.create()
    backup_all(cluster)
    new = coordinator.refresh(old)
    assert driver.run("purge") == ["signer-1", "signer-2", "signer-3"]
    cluster.nodes[0].backup()
    cluster.nodes[2].backup()
    assert driver.run("purge") == ["signer-2"]
    early = coordinator.purge_request(new)
    records = [share_record(node, old) for node in cluster.nodes]
    for node, record in zip(cluster.nodes, records, strict=True):
        rejects("ERR_BACKUP_REQUIRED", 409, node.call, "/internal/refresh/purge", early)
        assert node.states("key-1")[old] == (1, "RETIRED", True)
        assert on_disk(node, record)
    cluster.nodes[1].backup()
    good = coordinator.purge_request(new)
    receipts, activations = good["receipts"], good["activations"]
    fake = replace(Envelope.decode(receipts[1])).sign(Identity())
    node = cluster.nodes[0]
    for change, code, status in (
        ({"receipts": receipts[:2]}, "ERR_BACKUP_REQUIRED", 409),
        ({"receipts": [receipts[0], receipts[0], receipts[2]]}, "ERR_BACKUP_REQUIRED", 409),
        ({"receipts": [receipts[0], fake, receipts[2]]}, "ERR_INVALID_PARAMS", 400),
        ({"activations": activations[:2]}, "ERR_INVALID_PARAMS", 400),
        ({"activations": [activations[0], activations[0], activations[2]]}, "ERR_INVALID_PARAMS", 400),
        ({"activations": receipts}, "ERR_INVALID_PARAMS", 400),
    ):
        rejects(code, status, node.call, "/internal/refresh/purge", {**good, **change})
    assert set(node.states("key-1")) == {old, new}
    for node, record in zip(cluster.nodes, records, strict=True):
        assert node.call("/internal/refresh/purge", good)["removed"] == 1
        assert node.call("/internal/refresh/purge", good)["removed"] == 0
        assert set(node.states("key-1")) == {new}
        assert not on_disk(node, record)
    rejects("ERR_EPOCH_MISMATCH", 409, coordinator.sign_round1, old, [1, 2])
    sign_with_every_quorum(cluster, new)


@pytest.mark.parametrize("step", ["purge-before", "purge-after"])
def test_a_stop_during_a_purge(cluster: Cluster, step: str) -> None:
    """REQ-REFR-026, 029, REQ-SEC-029"""
    cluster.binary = "smpc-signer-test"
    coordinator = cluster.prepare(FROST, 2, 2)
    old = coordinator.create()
    backup_all(cluster)
    new = coordinator.refresh(old)
    backup_all(cluster)
    node = cluster.nodes[0]
    record = share_record(node, old)
    node.stop()
    node.start({"SMPC_TEST_CRASH": f"crash-point/{step}"})
    good = coordinator.purge_request(new)
    with pytest.raises((ConnectionError, ssl.SSLError)):
        node.call("/internal/refresh/purge", good)
    node.start()
    assert set(node.states("key-1")) == ({new} if step == "purge-after" else {old, new})
    sign_with_every_quorum(cluster)
    node.call("/internal/refresh/purge", good)
    assert not on_disk(node, record)
    assert set(node.states("key-1")) == {new}
    sign_with_every_quorum(cluster)
