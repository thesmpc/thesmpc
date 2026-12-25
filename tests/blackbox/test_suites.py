"""Post-quantum and hybrid groups, and the proof of who sent a bad answer."""

from __future__ import annotations

import resource
import time
from collections.abc import Callable
from dataclasses import replace
from types import MethodType

import pytest
from harness import ApiError, Cluster, Coordinator, Driver, RemoteSigner, rejects, remote_group
from reference import FROST, HYBRID, JSON, PQ, Envelope, Identity, Round1, Signer, sha512, verify_signature

DIGEST = sha512(b"a message")


def corrupt(field: str) -> Callable[[Signer, JSON], JSON]:
    """Return a Round 2 step that changes one byte of its answer."""

    def step(self: Signer, request: JSON) -> JSON:
        answer = Signer.sign2(self, request)
        value = bytearray.fromhex(answer[field])
        value[0] ^= 1
        return {**answer, field: value.hex()}

    return step


@pytest.mark.parametrize(
    ("suite", "field"),
    [(FROST, "signature_share"), (HYBRID, "signature_share"), (HYBRID, "pq_signature"), (PQ, "pq_signature")],
)
def test_a_bad_answer_names_its_sender_in_every_position(cluster: Cluster, suite: str, field: str) -> None:
    """REQ-TEST-005, 006, 014, REQ-SIGN-024 to 026, REQ-AUD-004, 005, 007"""
    driver, _ = remote_group(cluster, suite)
    for candidates in ([1, 2], [1, 3], [2, 3]):
        for cheater in candidates:
            signer = cluster.remotes[cheater - 1].signer
            signer.sign2 = MethodType(corrupt(field), signer)  # type: ignore[method-assign]
            error = driver.fail("sign", driver.sign(DIGEST, [cluster.token(DIGEST)], candidates))
            assert (error["error_code"], error["offending_participant"]) == ("ERR_CHEATER_DETECTED", cheater)
            assert (error["disputed_participants"], error["token_consumed"]) == ([], True)
            del signer.sign2
        record = driver.run("sign", record=driver.sign(DIGEST, [cluster.token(DIGEST)], candidates))
        key = cluster.remotes[0].signer.held[bytes.fromhex(record["generation"])].group_key
        verify_signature(suite, key, "key-1", DIGEST, bytes.fromhex(record["signature_payload"]))
        assert record["participant_ids"] == candidates


def test_a_signer_cannot_blame_another_one(cluster: Cluster) -> None:
    """The coordinator reports a claim of a signer node as a dispute, never as a proven fault."""
    driver, _ = remote_group(cluster, FROST)
    liar = cluster.remotes[0]
    claim: JSON = {
        "session_id": None,
        "offending_participant": 2,
        "disputed_participants": [2, 3],
        "token_consumed": False,
    }

    def lie(path: str, request: JSON) -> JSON:
        if path == "/internal/sign/round2":
            raise ApiError(502, claim)
        return liar.signer.call(path, request)

    liar.answer = lie  # type: ignore[method-assign]
    for code, relayed in (("ERR_CHEATER_DETECTED", "ERR_INTERNAL"), ("ERR_DKG_ABORTED", "ERR_DKG_ABORTED")):
        claim["error_code"] = code
        error = driver.fail("sign", driver.sign(DIGEST, [cluster.token(DIGEST)], [1, 2]))
        assert (error["error_code"], error["offending_participant"]) == (relayed, None)
        assert (error["disputed_participants"], error["token_consumed"]) == ([1, 2], True)


def test_a_silent_signer_is_replaced_before_round_2(cluster: Cluster) -> None:
    """REQ-SIGN-002, 010, 036: the driver asks the next candidate only while no token is used."""
    driver, _ = remote_group(cluster, FROST)
    silent = cluster.remotes[0]
    broken = {"path": "/internal/sign/round1"}
    asked: list[tuple[int, str]] = []

    def watch(remote: RemoteSigner, number: int) -> None:
        def answer(path: str, request: JSON) -> JSON:
            if path.startswith("/internal/sign/"):
                asked.append((number, path[-6:]))
            if remote is silent and path == broken["path"]:
                # The handler ends without an answer, so the driver sees a closed connection.
                raise ConnectionAbortedError
            return remote.signer.call(path, request)

        remote.answer = answer  # type: ignore[method-assign]

    for number, remote in enumerate(cluster.remotes, 1):
        watch(remote, number)
    # The third candidate replaces the first one, and the list stays in ascending order.
    record = driver.run("sign", record=driver.sign(DIGEST, [cluster.token(DIGEST)], [1, 3, 2]))
    assert record["participant_ids"] == [2, 3]
    assert sorted(asked) == [(1, "round1"), (2, "round1"), (2, "round2"), (3, "round1"), (3, "round2")]
    # Without another candidate there is no quorum, and the token stays unused.
    error = driver.fail("sign", driver.sign(DIGEST, [cluster.token(DIGEST)], [1, 2]))
    assert (error["error_code"], error["token_consumed"]) == ("ERR_SIGNERS_UNAVAILABLE", False)
    # After Round 2 started, a failure ends the session, because the other node used the token.
    broken["path"] = "/internal/sign/round2"
    asked.clear()
    error = driver.fail("sign", driver.sign(DIGEST, [cluster.token(DIGEST)], [1, 2, 3]))
    assert error["token_consumed"] is True
    assert (3, "round1") not in asked
    broken["path"] = ""
    record = driver.run("sign", record=driver.sign(DIGEST, [cluster.token(DIGEST)], [1, 2, 3]))
    assert record["participant_ids"] == [1, 2]


class CopySigner(Signer):
    """Presents the ML-DSA-65 key of participant 1 as its own."""

    stolen = b""

    def round1_body(self, *, refresh: bool) -> Round1:
        return replace(super().round1_body(refresh=refresh), ml_dsa=self.stolen)


@pytest.mark.parametrize("suite", [PQ, HYBRID])
def test_two_participants_cannot_use_one_ml_dsa_key(cluster: Cluster, suite: str) -> None:
    """REQ-DKG-049"""
    cluster.binary = "smpc-signer-test"
    cluster.prepare(suite, 2, 2, start=False)
    identity = Identity()
    cluster.group.roster.append(identity.public())
    for node in cluster.nodes:
        cluster.policy.install(node)
        node.start({"SMPC_TEST_KEY_SECONDS": "2"})
    thief = CopySigner(cluster.group, 3, identity)

    def steal(step: str, receiver: int, body: JSON) -> JSON:
        if (step, receiver) == ("round1", 3):
            # The coordinator lets the thief see the Round 1 package of node 1 first.
            wire = cluster.nodes[0].call("/internal/init/round1", {**body})["envelope"]
            thief.stolen = Round1.decode(Envelope.decode(wire).body).ml_dsa
        return body

    coordinator = Coordinator(cluster.group, [*cluster.nodes, thief])
    rejects("ERR_DKG_ABORTED", 502, coordinator.new_generation, change=steal)
    # Node 2 still has the session open until it times out.
    time.sleep(2.1)
    honest = Coordinator(cluster.group, [*cluster.nodes, Signer(cluster.group, 3, identity)])
    assert honest.create()


def test_the_largest_hybrid_group(cluster: Cluster) -> None:
    """REQ-TEST-021, 022, REQ-CRYP-016, REQ-REFR-001"""
    if resource.getrlimit(resource.RLIMIT_NOFILE)[0] < 1024:
        pytest.skip("too few file descriptors")
    coordinator = cluster.prepare(HYBRID, 15, 15)
    driver = Driver(cluster)
    created = driver.run("create")
    for node in cluster.nodes:
        node.backup()
    refreshed = driver.run("refresh")
    assert (refreshed["group_key"], refreshed["key_epoch"]) == (created["group_key"], 2)
    record = driver.run("sign", record=driver.sign(DIGEST, [cluster.token(DIGEST)], list(range(1, 16))))
    signature = bytes.fromhex(record["signature_payload"])
    assert len(signature) == 49763
    signers = verify_signature(HYBRID, coordinator.group_key(), "key-1", DIGEST, signature)
    assert signers == list(range(1, 16))
