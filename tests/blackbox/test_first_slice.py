"""Key creation and signing with real signer processes, and a coordinator that breaks the rules."""

from __future__ import annotations

import itertools
import os
from dataclasses import replace
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from harness import Cluster, Complaint, Coordinator, Driver, Member, generation_of, rejects
from reference import (
    FROST,
    HYBRID,
    JSON,
    PQ,
    SUITES,
    Envelope,
    Identity,
    Kem,
    Round1,
    Signer,
    sha512,
    verify_envelope,
    verify_record,
    verify_signature,
)

DIGEST = sha512(b"a message")


@pytest.mark.parametrize(("suite", "t", "n"), [(FROST, 2, 3), (PQ, 2, 3), (HYBRID, 2, 3), (HYBRID, 3, 5)])
def test_every_quorum_signs(cluster: Cluster, suite: str, t: int, n: int) -> None:
    """REQ-TEST-003, REQ-DKG-001, 018, REQ-SIGN-019, 021 to 023, 028, REQ-CRYP-006, 007, 017"""
    coordinator = cluster.prepare(suite, t, n)
    generation = coordinator.create()
    for signers in itertools.combinations(range(1, n + 1), t):
        signature = coordinator.sign(generation, list(signers), DIGEST, [cluster.token(DIGEST)])
        found = verify_signature(suite, coordinator.group_key(), "key-1", DIGEST, signature)
        assert found == ([] if suite == FROST else list(signers))


@pytest.mark.parametrize("suite", SUITES)
def test_a_foreign_signer_takes_part(cluster: Cluster, suite: str) -> None:
    """REQ-DKG-004 to 007, 010 to 013, 017, 020, 021, 025, 026, 028, REQ-CRYP-012, 017

    The reference implementation shares no code with the product. It creates, signs, and activates with it.
    """
    coordinator, foreign = with_foreign_signer(cluster, suite)
    generation = coordinator.create()
    for signers in ([1, 3], [2, 3], [1, 2]):
        signature = coordinator.sign(generation, signers, DIGEST, [cluster.token(DIGEST)])
        verify_signature(suite, coordinator.group_key(), "key-1", DIGEST, signature)
    held = cluster.nodes[0].status("key-1")["generations"][0]
    assert held["group_key"] == foreign.held[bytes.fromhex(generation)].group_key.hex()
    assert held["verifying_shares"]["3"] == foreign.held[bytes.fromhex(generation)].shares[3].hex()


def with_foreign_signer(
    cluster: Cluster, suite: str, kind: type[Signer] = Signer, t: int = 2
) -> tuple[Coordinator, Signer]:
    """Build a group of two real nodes and one Python participant with the ID 3."""
    cluster.prepare(suite, 2, 2, start=False)
    identity = Identity()
    cluster.group.roster.append(identity.public())
    cluster.group.t = t
    for node in cluster.nodes:
        cluster.policy.install(node)
        node.start()
    foreign = kind(cluster.group, 3, identity)
    members: list[Member] = [*cluster.nodes, foreign]
    return Coordinator(cluster.group, members), foreign


def test_a_changed_policy_is_rejected(cluster: Cluster) -> None:
    """REQ-TEST-033, 044, REQ-ARCH-014, 024, 025, REQ-CRYP-001 to 003"""
    coordinator = cluster.prepare(FROST, 2, 3)
    good = coordinator.round1_request(os.urandom(32))
    stranger = replace(cluster.group, roster=[*cluster.group.roster[:2], Identity().public()])
    lower = replace(cluster.group, t=3)
    for node in cluster.nodes:
        for change in (
            {"t": 3},
            {"n": 4},
            {"policy_hash": stranger.policy_hash().hex()},
            {"policy_hash": lower.policy_hash().hex()},
            {"suite_id": HYBRID},
            {"key_id": "key-2"},
        ):
            rejects("ERR_POLICY_MISMATCH", 409, node.call, "/internal/init/round1", {**good, **change})
        for unknown in ("RSA", "", FROST.lower(), FROST + " "):
            rejects(
                "ERR_UNKNOWN_SUITE", 400, node.call, "/internal/init/round1", {**good, "suite_id": unknown}
            )
        without = {name: value for name, value in good.items() if name != "suite_id"}
        rejects("ERR_INVALID_PARAMS", 400, node.call, "/internal/init/round1", without)
        # No request can carry an approval count, so the coordinator has no way to change it.
        for change in ({"key_id": "../x"}, {"key_id": "K"}, {"key_id": "a" * 65}, {"required_approvals": 1}):
            rejects("ERR_INVALID_PARAMS", 400, node.call, "/internal/init/round1", {**good, **change})
        assert node.call("/internal/init/round1", good)


def forged_kem_key(wire: JSON, identity: Identity | None) -> JSON:
    """Replace the KEM key in a Round 1 envelope. Without an identity the old signatures stay."""
    envelope = Envelope.decode(wire)
    public = Kem().public()
    body = replace(Round1.decode(envelope.body), x25519=public[0], ml_kem=public[1]).encode()
    forged = replace(envelope, body=body)
    return forged.sign(identity) if identity else {**wire, "signed": forged.signed().hex()}


def half_signed(wire: JSON, scheme: str) -> JSON:
    """Keep one of the two signatures and break the other one."""
    return {**wire, scheme: Identity().ed25519.sign(b"x").hex() if scheme == "ed25519" else "00" * 3309}


@pytest.mark.parametrize(
    "case", ["old signature", "other identity", "ed25519", "ml_dsa_65", "own", "missing", "twice"]
)
def test_a_changed_round_1_set_aborts_at_every_node(cluster: Cluster, case: str) -> None:
    """REQ-TEST-015, 044, REQ-DKG-027, 043, REQ-SEC-011, 012"""
    coordinator = cluster.prepare(FROST, 2, 3)
    session = os.urandom(32)
    head = {"session_id": session.hex(), **coordinator.fixed()}
    request = coordinator.round1_request(session)
    first = [node.call("/internal/init/round1", request)["envelope"] for node in cluster.nodes]
    for own, node in enumerate(cluster.nodes):
        peer = (own + 1) % 3
        changed = list(first)
        if case == "old signature":
            changed[peer] = forged_kem_key(first[peer], None)
        elif case == "other identity":
            changed[peer] = forged_kem_key(first[peer], Identity())
        elif case == "own":
            changed[own] = forged_kem_key(first[own], Identity())
        elif case == "missing":
            del changed[peer]
        elif case == "twice":
            changed[peer] = first[own]
        else:
            changed[peer] = half_signed(first[peer], case)
        rejects("ERR_DKG_ABORTED", 502, node.call, "/internal/init/round2", {**head, "envelopes": changed})
        # The session is over, so the correct set comes too late.
        rejects("ERR_DKG_ABORTED", 502, node.call, "/internal/init/round2", {**head, "envelopes": first})
    # The same steps without the change create a key group.
    assert coordinator.create()


def test_repeated_steps_and_sessions(cluster: Cluster) -> None:
    """REQ-DKG-041, 042, 044"""
    coordinator = cluster.prepare(FROST, 2, 3)
    session = os.urandom(32)
    request = coordinator.round1_request(session)
    head = {"session_id": session.hex(), **coordinator.fixed()}
    first = [node.call("/internal/init/round1", request)["envelope"] for node in cluster.nodes]
    assert [node.call("/internal/init/round1", request)["envelope"] for node in cluster.nodes] == first
    round2 = {**head, "envelopes": first}
    answer = cluster.nodes[0].call("/internal/init/round2", round2)
    assert cluster.nodes[0].call("/internal/init/round2", round2) == answer
    other = coordinator.round1_request(os.urandom(32))
    for node in cluster.nodes:
        rejects("ERR_SESSION_LIMIT", 429, node.call, "/internal/init/round1", other)
    swapped = {**head, "envelopes": [first[0], first[2], first[1]]}
    rejects("ERR_DKG_ABORTED", 502, cluster.nodes[0].call, "/internal/init/round2", swapped)
    rejects("ERR_DKG_ABORTED", 502, cluster.nodes[0].call, "/internal/init/round1", request)
    assert cluster.nodes[0].call("/internal/init/round1", other)


def test_two_valid_round_1_envelopes_never_activate(cluster: Cluster) -> None:
    """REQ-TEST-016, 037, REQ-DKG-032, 038, 039

    Participant 3 signs two different Round 1 envelopes and sends a correct share for each. Every step up to
    the confirmation succeeds at both real nodes, but their transcripts differ.
    """
    coordinator, one = with_foreign_signer(cluster, FROST)
    two = Signer(cluster.group, 3, one.identity)
    session = os.urandom(32)
    head = {"session_id": session.hex(), **coordinator.fixed()}
    request = coordinator.round1_request(session)
    honest = [node.call("/internal/init/round1", request)["envelope"] for node in cluster.nodes]
    sets = [{**head, "envelopes": [*honest, liar.round1(request)["envelope"]]} for liar in (one, two)]
    shares = [
        node.call("/internal/init/round2", body)["envelopes"]
        for node, body in zip(cluster.nodes, sets, strict=True)
    ]
    shares += [liar.round2(body)["envelopes"] for liar, body in zip((one, two), sets, strict=True)]

    def mail(receiver: int, *senders: int) -> JSON:
        found = [e for sender in senders for e in shares[sender] if Envelope.decode(e).receiver == receiver]
        return {**head, "envelopes": found}

    confirmations = [
        cluster.nodes[0].call("/internal/init/finalize", mail(1, 1, 2))["confirmation"],
        cluster.nodes[1].call("/internal/init/finalize", mail(2, 0, 3))["confirmation"],
    ]
    bodies = [Envelope.decode(wire).body for wire in confirmations]
    assert bodies[0] != bodies[1]
    for body in bodies:
        third = replace(Envelope.decode(confirmations[0]), sender=3, body=body).sign(one.identity)
        for number in (1, 2):
            rejects("ERR_DKG_ABORTED", 502, coordinator.commit, [*confirmations, third], only=[number])
    for node in cluster.nodes:
        assert [state for _, state, _ in node.states("key-1").values()] == ["PENDING"]


def test_a_false_key_record_is_rejected(cluster: Cluster) -> None:
    """REQ-TEST-034, 035, REQ-DKG-047: two independent checks accept the true record and no changed one."""
    coordinator = cluster.prepare(HYBRID, 2, 3)
    driver = Driver(cluster)
    confirmations = coordinator.new_generation()
    generation = generation_of(confirmations)
    two = coordinator.commit(confirmations, only=[1, 2])
    withheld = coordinator.record(generation, two)
    for accepted in (
        withheld,
        {**withheld, "activations": [*two, two[0]]},
        {**withheld, "activations": confirmations},
    ):
        driver.run("verify", record=accepted, code=1)
        with pytest.raises((AssertionError, InvalidSignature)):
            verify_record(cluster.group, accepted)
    record = coordinator.record(generation, [*two, *coordinator.commit(confirmations, only=[3])])
    driver.run("verify", record=record)
    verify_record(cluster.group, record)

    def flipped(text: str, at: int) -> str:
        return text[:at] + ("0" if text[at] != "0" else "1") + text[at + 1 :]

    shares = record["verifying_shares"]
    key = record["group_key"]
    # The FROST key, `t`, the last ML-DSA-65 key, and a verifying share, one at a time.
    changes: list[JSON] = [{"group_key": flipped(key, at)} for at in (0, 67, len(key) - 1)]
    changes += [{"verifying_shares": {**shares, "2": flipped(shares["2"], at)}} for at in (0, 64)]
    changes += [
        {"verifying_shares": {**shares, "1": shares["2"], "2": shares["1"]}},
        {"generation": flipped(generation, 0)},
        {"policy_hash": flipped(record["policy_hash"], 0)},
        {"key_epoch": 2},
        {"t": 3},
        {"suite_id": FROST},
        {"key_id": "key-2"},
        {"confirmations": list(reversed(record["confirmations"]))},
    ]
    for change in changes:
        driver.run("verify", record={**record, **change}, code=1)
        with pytest.raises((AssertionError, InvalidSignature, ValueError)):
            verify_record(cluster.group, {**record, **change})


def test_a_withheld_or_forged_commit_activates_nothing(cluster: Cluster) -> None:
    """REQ-DKG-022, 030, 032 to 034, REQ-ARCH-013, REQ-REFR-026"""
    coordinator = cluster.prepare(FROST, 2, 3)
    confirmations = coordinator.new_generation()
    generation = generation_of(confirmations)
    node = cluster.nodes[0]
    assert node.states("key-1")[generation] == (1, "PENDING", False)
    rejects("ERR_KEY_NOT_ACTIVE", 409, coordinator.sign_round1, generation, [1, 2])
    own = Envelope.decode(confirmations[0])
    forged = [replace(own, sender=i, body=own.body[:-1] + b"x").sign(Identity()) for i in (1, 2, 3)]
    for bad in (
        confirmations[:2],
        [confirmations[0]] * 3,
        [*confirmations[:2], forged[2]],
        list(reversed(confirmations)),
        forged,
    ):
        rejects("ERR_DKG_ABORTED", 502, coordinator.commit, bad, only=[1])
    assert node.states("key-1")[generation] == (1, "PENDING", False)
    activation = coordinator.commit(confirmations, only=[1])
    assert coordinator.commit(confirmations, only=[1]) == activation
    statement = verify_envelope(activation[0], node.public())
    assert (statement.kind, statement.body) == ("activation", own.body)
    assert node.states("key-1")[generation] == (1, "ACTIVE", False)
    request = coordinator.round1_request(os.urandom(32))
    rejects("ERR_KEY_EXISTS", 409, node.call, "/internal/init/round1", request)


class BadShareSigner(Signer):
    """Sends node 1 a share that does not match the commitments."""

    def share_for(self, receiver: int) -> bytes:
        good = super().share_for(receiver)
        return bytes([good[0] ^ 1]) + good[1:] if receiver == 1 else good


class BadProofSigner(Signer):
    """Sends a proof of knowledge for another value."""

    def round1_body(self, *, refresh: bool) -> Round1:
        body = super().round1_body(refresh=refresh)
        return replace(body, proof=body.proof[:63] + bytes([body.proof[63] ^ 1])) if body.proof else body


class HighDegreeSigner(Signer):
    """Commits to a polynomial of a higher degree, which would raise the threshold."""

    def polynomial(self, *, refresh: bool) -> list[int]:
        return [*super().polynomial(refresh=refresh), 7]


def test_a_bad_share_produces_a_signed_complaint(cluster: Cluster) -> None:
    """REQ-DKG-015, 016"""
    coordinator, _ = with_foreign_signer(cluster, FROST, BadShareSigner)
    with pytest.raises(Complaint) as caught:
        coordinator.new_generation()
    complaint = verify_envelope(caught.value.wire, cluster.nodes[0].public())
    assert (complaint.kind, complaint.sender, complaint.body[:2]) == ("complaint", 1, b"\0\3")
    assert cluster.nodes[0].http("GET", "/internal/health")["storage_ok"]
    rejects("ERR_KEY_NOT_FOUND", 404, cluster.nodes[0].status, "key-1")


@pytest.mark.parametrize("kind", [BadProofSigner, HighDegreeSigner])
def test_bad_public_values_name_their_sender(cluster: Cluster, kind: type[Signer]) -> None:
    """REQ-DKG-008, 009"""
    coordinator, _ = with_foreign_signer(cluster, FROST, kind)
    error = rejects("ERR_DKG_ABORTED", 502, coordinator.new_generation)
    assert error["offending_participant"] == 3


class Steps:
    """Runs single steps of a creation with two real nodes and participant 3, whose envelopes a test can change."""

    def __init__(self, cluster: Cluster) -> None:
        self.coordinator, self.foreign = with_foreign_signer(cluster, FROST)
        self.nodes = cluster.nodes
        self.head: JSON = {}

    def round1(self) -> list[JSON]:
        request = self.coordinator.round1_request(os.urandom(32))
        self.head = {"session_id": request["session_id"], **self.coordinator.fixed()}
        return [
            member.call("/internal/init/round1", request)["envelope"] for member in self.coordinator.members
        ]

    def round2(self) -> list[list[JSON]]:
        """Return the sealed shares for node 1 and for node 2."""
        body = {**self.head, "envelopes": self.round1()}
        body.update(self.head)
        answers = [member.call("/internal/init/round2", body) for member in self.coordinator.members]
        mail = [envelope for answer in answers for envelope in answer["envelopes"]]
        return [[e for e in mail if Envelope.decode(e).receiver == number] for number in (1, 2)]

    def changed(self, wire: JSON, **change: Any) -> JSON:
        """Participant 3 signs the changed envelope itself, so only the content is wrong."""
        return replace(Envelope.decode(wire), **change).sign(self.foreign.identity)

    def rejected(self, step: str, mail: list[list[JSON]], offender: int | None = None) -> None:
        for node, envelopes in zip(self.nodes, mail, strict=True):
            body = {**self.head, "envelopes": envelopes}
            error = rejects("ERR_DKG_ABORTED", 502, node.call, f"/internal/init/{step}", body)
            assert error["offending_participant"] == offender


WRONG_FIELDS: list[JSON] = [
    {"session": bytes(32)},
    {"base": b"\1" * 64},
    {"kind": "confirmation"},
    {"key_id": "key-2"},
    {"suite": HYBRID},
    {"policy_hash": bytes(64)},
    {"sender": 2},
]


def test_each_field_of_a_round_1_envelope_is_checked(cluster: Cluster) -> None:
    """REQ-DKG-009, 027, REQ-SEC-012"""
    steps = Steps(cluster)
    for change in [*WRONG_FIELDS, {"receiver": 1}]:
        first = steps.round1()
        steps.rejected("round2", [[*first[:2], steps.changed(first[2], **change)]] * 2)
    # The body must have exactly the parts of the suite and of the step.
    extra = Identity().public()[1]
    parts: list[JSON] = [
        {"ml_dsa": extra},
        {"proof": b""},
        {"commitments": b""},
        {"x25519": b"", "ml_kem": b""},
    ]
    for part in parts:
        first = steps.round1()
        body = replace(Round1.decode(Envelope.decode(first[2]).body), **part).encode()
        steps.rejected("round2", [[*first[:2], steps.changed(first[2], body=body)]] * 2, offender=3)
    # Exactly one envelope of each participant, in order.
    for order in ([0, 1], [0, 1, 1], [0, 2, 1], [0, 1, 2, 2], [1, 2]):
        first = steps.round1()
        steps.rejected("round2", [[first[at] for at in order]] * 2)
    # The control: the same steps without a defect create the key group.
    steps.coordinator.create()


def test_each_field_of_a_share_envelope_is_checked(cluster: Cluster) -> None:
    """REQ-DKG-027, REQ-SEC-012"""
    steps = Steps(cluster)
    for change in [*WRONG_FIELDS, {"receiver": 3}, {"receiver": 0}, {"kind": "round1"}]:
        mail = steps.round2()
        steps.rejected("finalize", [[good, steps.changed(bad, **change)] for good, bad in mail])
    for order in ([0], [1, 0], [0, 1, 1], []):
        mail = steps.round2()
        steps.rejected("finalize", [[envelopes[at] for at in order] for envelopes in mail])
    steps.coordinator.create()


def test_open_key_sessions_have_a_limit(cluster: Cluster) -> None:
    """REQ-DKG-045, REQ-TEST-022: 16 key groups at the same time, and the next one after one of them ended"""
    groups = []
    for number in range(17):
        coordinator = cluster.prepare(PQ, 2, 2, key_id=f"key-{number}", start=False)
        groups.append((coordinator, os.urandom(32)))
    for node in cluster.nodes:
        node.start()

    def begin(number: int) -> JSON:
        coordinator, session = groups[number]
        return cluster.nodes[0].call("/internal/init/round1", coordinator.round1_request(session))

    for number in range(16):
        begin(number)
    rejects("ERR_SESSION_LIMIT", 429, begin, 16)
    coordinator, session = groups[0]
    coordinator.commit(coordinator.new_generation(session=session))
    begin(16)


def test_the_pq_suite_has_no_shares(cluster: Cluster) -> None:
    """REQ-DKG-048"""
    coordinator = cluster.prepare(PQ, 2, 2)
    session = os.urandom(32)
    head = {"session_id": session.hex(), **coordinator.fixed()}
    request = coordinator.round1_request(session)
    first = [node.call("/internal/init/round1", request)["envelope"] for node in cluster.nodes]
    for node in cluster.nodes:
        assert node.call("/internal/init/round2", {**head, "envelopes": first}) == {"envelopes": []}
