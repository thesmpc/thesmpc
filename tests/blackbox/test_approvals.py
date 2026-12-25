"""Approval tokens, limits, and session states, tested at the signer node without a coordinator."""

from __future__ import annotations

import hashlib
import itertools
import json
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest
import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from harness import ApiError, Cluster, Coordinator, Member, Node, Policy, claims, rejects, token
from reference import (
    FROST,
    HYBRID,
    JSON,
    PQ,
    Approver,
    Identity,
    Nonces,
    Signer,
    b64,
    frost_aggregate,
    frost_share,
    sha512,
    u64,
    verify_envelope,
    verify_signature,
)

DIGEST = sha512(b"a message")
SIGN1, SIGN2 = "/internal/sign/round1", "/internal/sign/round2"
ABORT = "/internal/sign/abort"
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


class Session:
    """One open signing session of participants 1 and 2. A test changes the request for participant 1."""

    def __init__(self, coordinator: Coordinator, generation: str, digest: bytes = DIGEST) -> None:
        self.coordinator, self.generation, self.digest = coordinator, generation, digest
        self.session, self.commits = coordinator.sign_round1(generation, [1, 2])

    def body(self, tokens: list[str], **changes: object) -> JSON:
        body = self.coordinator.round2_request(
            self.session, self.generation, self.commits, self.digest, tokens
        )
        return {**body, **changes}

    def finish(self, tokens: list[str]) -> None:
        """Send the correct request to both nodes and verify the signature."""
        answers = [m.call(SIGN2, self.body(tokens)) for m in self.coordinator.members[:2]]
        signature = self.coordinator.combine(self.session, self.commits, self.digest, answers)
        group = self.coordinator.group
        verify_signature(group.suite, self.coordinator.group_key(), group.key_id, self.digest, signature)


def spare_bits(text: str) -> str:
    """Change only the unused bits of the last base64url character."""
    assert len(text) % 4
    return text[:-1] + ALPHABET[ALPHABET.index(text[-1]) ^ 1]


def raw(approver: Approver, header: str, payload: str) -> str:
    signed = f"{b64(header.encode())}.{b64(payload.encode())}"
    return f"{signed}.{b64(approver.key.sign(signed.encode()))}"


@pytest.mark.parametrize("suite", [FROST, PQ, HYBRID])
def test_every_defect_of_a_token_is_rejected(cluster: Cluster, suite: str) -> None:
    """REQ-TEST-009, 044, REQ-AUTH-001 to 007, 009, 011 to 013, 026 to 030, REQ-SIGN-042

    All requests use one session. A rejection changes nothing, so the correct request still works at the end.
    """
    classical = Approver("bob", Ed25519PrivateKey.generate())
    coordinator = cluster.prepare(suite, 2, 2, approvers=[cluster.approver, classical])
    generation = coordinator.create()
    session = Session(coordinator, generation)
    group, alice = cluster.group, cluster.approver
    now = int(time.time())
    good = claims(group, alice, DIGEST)
    text = json.dumps(good)
    head, payload, signature = alice.sign(good).split(".")
    bad_claims: list[JSON] = [{name: None} for name in good]
    bad_claims += [
        {"digest": DIGEST.hex()[:-1] + ("0" if DIGEST.hex()[-1] != "0" else "1")},
        {"digest": DIGEST.hex().upper()},
        {"digest": ""},
        {"aud": "other"},
        {"key_id": "key-2"},
        {"suite_id": PQ if suite != PQ else HYBRID},
        {"iss": "mallory"},
        {"jti": ""},
        {"jti": "a" * 129},
        {"jti": 7},
        {"exp": now},
        {"exp": now - 1},
        # These two were created before they expired, so only the check of `exp` can refuse them.
        {"iat": now - 100, "exp": now},
        {"iat": now - 100, "exp": now - 1},
        {"exp": now + 86400 + 30},
        {"exp": 2**64},
        {"exp": str(now + 60)},
        {"exp": now + 60.5},
        {"iat": now + 60 + 30},
        {"iat": -1},
    ]
    bad = [token(group, alice, DIGEST, **change) for change in bad_claims]
    bad += [
        replace(classical, iss="alice").sign(good),
        Approver("alice").sign(good),
        alice.sign(good, {"alg": "none"}),
        alice.sign(good, {"alg": "HS256"}),
        alice.sign(good, {"alg": "Ed25519"}),
        alice.sign(good, {"alg": "ml-dsa-65"}),
        alice.sign(good, {"typ": "JWT"}),
        alice.sign(good, {"alg": "ML-DSA-65", "crit": ["x"]}),
        alice.sign(good, {"alg": "ML-DSA-65", "crit": None}),
        raw(alice, '{"alg":"ML-DSA-65","alg":"ML-DSA-65"}', text),
        raw(alice, '{"alg":"ML-DSA-65"}', text[:-1] + f', "digest": "{DIGEST.hex()}"}}'),
        raw(alice, '{"alg":"ML-DSA-65"}', f"[{text}]"),
        raw(alice, '["ML-DSA-65"]', text),
        raw(alice, '{"alg":"ML-DSA-65"}', text + " x"),
        "",
        "..",
        f"{head}.{payload}",
        f"{head}.{payload}.",
        f"{head}.{payload}.{signature}.",
        f"{head}.{payload}.{signature}=",
        f"{head}.{payload}.{signature[:-1]}",
        f"{head}.{payload}.{signature[:9]}!{signature[10:]}",
        f"{head}.{payload}.{signature} ",
        json.dumps({"payload": payload, "protected": head, "signature": signature}),
    ]
    bad += [f"{head}.{payload}.{spare_bits(signature)}"] if len(signature) % 4 else []
    padded = b64((text + " " * (3 - len(text) % 3 + 1)).encode())
    assert len(padded) % 4, "the payload must have spare bits"
    signed = f"{head}.{spare_bits(padded)}"
    bad.append(f"{signed}.{b64(alice.key.sign(signed.encode()))}")
    for node in cluster.nodes:
        for number, wrong in enumerate(bad):
            with pytest.raises(ApiError) as caught:
                node.call(SIGN2, session.body([wrong]))
            assert (caught.value.code, caught.value.status) == ("ERR_AUTH_TOKEN_INVALID", 403), number
    if suite != FROST:
        code = "ERR_AUTH_TOKEN_CLASSICAL_DISALLOWED"
        rejects(code, 403, cluster.nodes[0].call, SIGN2, session.body([token(group, classical, DIGEST)]))
    # The values at each limit are valid, and an unknown claim and an unknown header field have no effect.
    header = {"alg": "ML-DSA-65", "typ": "JWT", "kid": "x"}
    limits = claims(
        group, alice, DIGEST, exp=int(time.time()) + 86400, iat=int(time.time()) + 60, jti="a" * 128
    )
    session.finish([alice.sign({**limits, "note": {"any": [1.5, None]}}, header)])


@pytest.mark.parametrize("alg", ["Ed25519", "EdDSA"])
def test_a_classical_token_authorizes_a_classical_key(cluster: Cluster, alg: str) -> None:
    """REQ-AUTH-002"""
    bob = Approver("bob", Ed25519PrivateKey.generate())
    coordinator = cluster.prepare(FROST, 2, 2, approvers=[bob])
    session = Session(coordinator, coordinator.create())
    good = claims(cluster.group, bob, DIGEST)
    rejects(
        "ERR_AUTH_TOKEN_INVALID",
        403,
        cluster.nodes[0].call,
        SIGN2,
        session.body([bob.sign(good, {"alg": "ES256"})]),
    )
    session.finish([bob.sign(good, {"alg": alg})])


def test_distinct_approvers_are_counted(cluster: Cluster) -> None:
    """REQ-TEST-022, 025, 026, 027, REQ-AUTH-020 to 022, REQ-SIGN-044"""
    people = [Approver(f"approver-{i}") for i in range(9)]
    coordinator = cluster.prepare(HYBRID, 2, 2, approvers=people, required=2)
    generation = coordinator.create()
    session = Session(coordinator, generation)
    good = [token(cluster.group, person, DIGEST) for person in people]
    another = token(cluster.group, people[0], DIGEST)
    node = cluster.nodes[0]
    for tokens in ([], good[:1], [good[0], another]):
        rejects("ERR_APPROVALS_INSUFFICIENT", 403, node.call, SIGN2, session.body(tokens))
    # One bad token spoils the request, even if enough good ones are present.
    bad = token(cluster.group, people[2], sha512(b"other"))
    rejects("ERR_AUTH_TOKEN_INVALID", 403, node.call, SIGN2, session.body([*good[:2], bad]))
    rejects("ERR_AUTH_TOKEN_REPLAYED", 409, node.call, SIGN2, session.body([*good[:2], good[0]]))
    rejects("ERR_INVALID_PARAMS", 400, node.call, SIGN2, session.body(good))
    session.finish(good[:8])
    Session(coordinator, generation).finish([another, good[8]])


def test_a_used_token_never_works_again(cluster: Cluster) -> None:
    """REQ-TEST-007, 010, 044, REQ-AUTH-008, 009, REQ-SIGN-015, 016, 033, 042"""
    coordinator = cluster.prepare(FROST, 2, 2)
    generation = coordinator.create()
    first, jti = Session(coordinator, generation), secrets.token_hex(8)
    used = cluster.token(DIGEST, jti=jti)
    first.finish([used])
    node = cluster.nodes[0]
    # A repeated Round 2 fails on its session, before the token is read.
    for tokens in ([used], [cluster.token(DIGEST)]):
        answer = rejects("ERR_NONCE_STATE_INVALID", 409, node.call, SIGN2, first.body(tokens))
        assert "signature_share" not in answer
    # A new session fails on the token, also with a new signature over the same `jti`, and after a restart.
    second = Session(coordinator, generation)
    for tokens in ([used], [cluster.token(DIGEST, jti=jti, exp=int(time.time()) + 900)]):
        rejects("ERR_AUTH_TOKEN_REPLAYED", 409, node.call, SIGN2, second.body(tokens))
    for one in cluster.nodes:
        one.stop()
        one.start()
    rejects("ERR_NONCE_STATE_INVALID", 409, node.call, SIGN2, second.body([cluster.token(DIGEST)]))
    third = Session(coordinator, generation)
    rejects("ERR_AUTH_TOKEN_REPLAYED", 409, node.call, SIGN2, third.body([used]))
    third.finish([cluster.token(DIGEST)])


def test_the_pq_suite_rejects_a_repeated_session(cluster: Cluster) -> None:
    """REQ-SIGN-021, 041"""
    coordinator = cluster.prepare(PQ, 2, 2)
    generation = coordinator.create()
    session = Session(coordinator, generation)
    rejects("ERR_INVALID_PARAMS", 400, cluster.nodes[0].call, SIGN1, session_request(coordinator, generation))
    session.finish([cluster.token(DIGEST)])
    rejects(
        "ERR_NONCE_STATE_INVALID", 409, cluster.nodes[0].call, SIGN2, session.body([cluster.token(DIGEST)])
    )
    commits = [Nonces.new(1).commit(1)]
    session.session = secrets.token_hex(32)
    rejects(
        "ERR_INVALID_PARAMS",
        400,
        cluster.nodes[0].call,
        SIGN2,
        session.body([cluster.token(DIGEST)], commits=commits),
    )
    session.finish([cluster.token(DIGEST)])


def session_request(coordinator: Coordinator, generation: str, session: str | None = None) -> JSON:
    return {"session_id": session or secrets.token_hex(32), **coordinator.fixed(), "generation": generation}


def test_concurrent_requests_give_one_share(cluster: Cluster) -> None:
    """REQ-TEST-019, 036, REQ-SIGN-017, 032, 040"""
    coordinator = cluster.prepare(HYBRID, 2, 2)
    generation = coordinator.create()
    node = cluster.nodes[0]

    def outcome(body: JSON) -> str:
        try:
            return "share" if node.call(SIGN2, body)["signature_share"] else "none"
        except ApiError as error:
            return str(error.code)

    with ThreadPoolExecutor(12) as pool:
        for _ in range(5):
            # Different digests, each with its own valid token, for one nonce pair.
            session = Session(coordinator, generation)
            digests = [secrets.token_bytes(64) for _ in range(12)]
            bodies = [session.body([cluster.token(d)], message_digest=d.hex()) for d in digests]
            assert sorted(pool.map(outcome, bodies)) == ["ERR_NONCE_STATE_INVALID"] * 11 + ["share"]
            # One token for different sessions.
            one = cluster.token(DIGEST)
            bodies = [Session(coordinator, generation).body([one]) for _ in range(12)]
            assert sorted(pool.map(outcome, bodies)) == ["ERR_AUTH_TOKEN_REPLAYED"] * 11 + ["share"]


def test_every_defect_of_a_round_2_request_is_rejected(cluster: Cluster) -> None:
    """REQ-TEST-022, 044, REQ-SIGN-012 to 014, 030, 031, 034, 043"""
    coordinator = cluster.prepare(FROST, 2, 3)
    generation = coordinator.create()
    node, longest = cluster.nodes[0], b"d" * 1024
    session = Session(coordinator, generation, longest)
    one, two = session.commits
    good = cluster.token(longest)
    stranger, own_id = Nonces.new(1).commit(4), Nonces.new(1).commit(1)
    zero = {**two, "participant_id": 0}
    lists = [
        [],
        [one],
        [two, one],
        [one, one],
        [one, stranger],
        [one, zero],
        [two, {**two, "participant_id": 3}],
    ]
    lists += [[own_id, two], [one, two, {**two, "participant_id": 3}]]
    lists += [[one, {**two, name: value}] for name in ("hiding", "binding") for value in BAD_POINTS]
    for commits in lists:
        rejects("ERR_INVALID_PARAMS", 400, node.call, SIGN2, session.body([good], commits=commits))
    for change in (
        {"message_digest": ""},
        {"message_digest": "00" * 1025},
        {"message_digest": "0"},
        {"extra": 1},
    ):
        rejects("ERR_INVALID_PARAMS", 400, node.call, SIGN2, session.body([good], **change))
    rejects("ERR_EPOCH_MISMATCH", 409, node.call, SIGN2, session.body([good], generation="00" * 64))
    rejects("ERR_NONCE_STATE_INVALID", 409, node.call, SIGN2, session.body([good], session_id="00" * 32))
    rejects("ERR_POLICY_MISMATCH", 409, node.call, SIGN2, session.body([good], suite_id=HYBRID))
    # REQ-SIGN-031: a repeated Round 1 fails and leaves the nonce pair as it was.
    again = session_request(coordinator, generation, session.session)
    rejects("ERR_NONCE_STATE_INVALID", 409, node.call, SIGN1, again)
    session.finish([good])


#: Not on the curve, not canonical, the identity element, an element of order 8, and a point with a small part.
BAD_POINTS = [
    "02" + "00" * 31,
    "ff" * 32,
    "01" + "00" * 31,
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "00" * 32,
]


def test_the_nonce_pool_has_a_limit(cluster: Cluster) -> None:
    """REQ-TEST-022, REQ-SIGN-004, 009, 035: 100 sessions have 200 different commitments."""
    coordinator = cluster.prepare(FROST, 2, 2)
    generation = coordinator.create()
    session = Session(coordinator, generation)
    node = cluster.nodes[0]
    with ThreadPoolExecutor(8) as pool:
        pairs = list(
            pool.map(lambda _: node.call(SIGN1, session_request(coordinator, generation)), range(99))
        )
    pairs.append(session.commits[0])
    assert len({pair[name] for pair in pairs for name in ("hiding", "binding")}) == 200
    rejects("ERR_NONCE_POOL_EXHAUSTED", 503, node.call, SIGN1, session_request(coordinator, generation))
    session.finish([cluster.token(DIGEST)])
    node.call(SIGN1, session_request(coordinator, generation))
    rejects("ERR_NONCE_POOL_EXHAUSTED", 503, node.call, SIGN1, session_request(coordinator, generation))


def test_each_key_group_has_its_own_nonce_pool(cluster: Cluster) -> None:
    """REQ-SIGN-009, 035, 049: sessions of one key group cannot stop another one, and an abort frees a place."""
    other = cluster.prepare(FROST, 2, 2, key_id="key-2", start=False)
    coordinator = cluster.prepare(FROST, 2, 2)
    generation, second = coordinator.create(), other.create()
    node = cluster.nodes[0]
    requests = [session_request(other, second) for _ in range(100)]
    with ThreadPoolExecutor(8) as pool:
        commits = list(pool.map(lambda request: node.call(SIGN1, request), requests))
    rejects("ERR_NONCE_POOL_EXHAUSTED", 503, node.call, SIGN1, session_request(other, second))
    Session(coordinator, generation).finish([cluster.token(DIGEST)])

    first = {name: requests[0][name] for name in ("session_id", "key_id", "suite_id")}
    # An abort for another key group or session deletes nothing.
    node.call(ABORT, {**first, "key_id": "key-1"})
    node.call(ABORT, {**first, "session_id": "00" * 32})
    rejects("ERR_POLICY_MISMATCH", 409, node.call, ABORT, {**first, "key_id": "key-3"})
    rejects("ERR_NONCE_POOL_EXHAUSTED", 503, node.call, SIGN1, session_request(other, second))
    for _ in range(2):
        assert node.call(ABORT, first) == {"session_id": first["session_id"]}
    node.call(SIGN1, session_request(other, second))
    rejects("ERR_NONCE_POOL_EXHAUSTED", 503, node.call, SIGN1, session_request(other, second))

    # The aborted session never signs, and the next one still does.
    for request, own, code in (
        (requests[0], commits[0], "ERR_NONCE_STATE_INVALID"),
        (requests[1], commits[1], None),
    ):
        both = [own, cluster.nodes[1].call(SIGN1, request)]
        approval = token(other.group, cluster.approver, DIGEST)
        body = other.round2_request(request["session_id"], second, both, DIGEST, [approval])
        if code:
            rejects(code, 409, node.call, SIGN2, body)
        else:
            assert node.call(SIGN2, body)["signature_share"]


def test_an_expired_session_cannot_sign(cluster: Cluster) -> None:
    """REQ-SIGN-007, 016, 027"""
    cluster.binary = "smpc-signer-test"
    coordinator = cluster.prepare(FROST, 2, 2, start=False)
    for node in cluster.nodes:
        node.env = {"SMPC_TEST_SIGN_SECONDS": "2"}
        node.start()
    generation = coordinator.create()
    late, fast = Session(coordinator, generation), Session(coordinator, generation)
    fast.finish([cluster.token(DIGEST)])
    time.sleep(2.1)
    rejects("ERR_NONCE_STATE_INVALID", 409, cluster.nodes[0].call, SIGN2, late.body([cluster.token(DIGEST)]))
    Session(coordinator, generation).finish([cluster.token(DIGEST)])


def test_the_local_rate_limit(cluster: Cluster) -> None:
    """REQ-TEST-022, REQ-AUTH-010, 016, 017"""
    coordinator = cluster.prepare(FROST, 2, 2, extra="rate_limit = { count = 2, window_seconds = 3 }")
    generation = coordinator.create()
    # A rejected request does not count.
    session = Session(coordinator, generation)
    for _ in range(3):
        rejects("ERR_AUTH_TOKEN_INVALID", 403, cluster.nodes[0].call, SIGN2, session.body(["x"]))
    session.finish([cluster.token(DIGEST)])
    Session(coordinator, generation).finish([cluster.token(DIGEST)])
    start = time.monotonic()
    third, used = Session(coordinator, generation), cluster.token(DIGEST)
    rejects("ERR_RATE_LIMIT_EXCEEDED", 429, cluster.nodes[0].call, SIGN2, third.body([used]))
    cluster.nodes[0].stop()
    cluster.nodes[0].start()
    fourth = Session(coordinator, generation)
    rejects("ERR_RATE_LIMIT_EXCEEDED", 429, cluster.nodes[0].call, SIGN2, fourth.body([used]))
    assert time.monotonic() - start < 2, "the test was too slow to show the limit"
    time.sleep(3.1)
    fourth.finish([used])


def test_invalid_approval_policies_are_rejected(cluster: Cluster) -> None:
    """REQ-AUTH-023 to 025"""
    cluster.prepare(FROST, 2, 2, start=False)
    node, group = cluster.nodes[0], cluster.group
    people = [Approver(f"approver-{i}") for i in range(9)]
    twin = replace(people[0], iss="twin")
    for approvers, required, valid in (
        (people, 8, True),
        (people, 9, False),
        (people[:2], 3, False),
        (people[:2], 0, False),
        ([], 0, False),
        ([], 1, False),
        ([people[0], twin], 1, False),
        ([people[0], replace(people[1], iss="approver-0")], 1, False),
        ([replace(people[0], iss="")], 1, False),
        ([replace(people[0], iss="a" * 129)], 1, False),
        ([replace(people[0], iss="a" * 128)], 1, True),
    ):
        Policy(group, approvers, required).install(node)
        assert (node.run("check-policy", check=False).returncode == 0) == valid, (len(approvers), required)


def read_audit(node: Node) -> list[JSON]:
    """Export the audit chain and check it with an independent RFC 8785 implementation."""
    records = [json.loads(line) for line in node.run("audit", "export").stdout.split("\n")[:-1]]
    previous = bytes(64)
    for index, record in enumerate(records, 1):
        assert (record["record_index"], record["prev_sha512"]) == (index, previous.hex())
        previous = hashlib.sha512(rfc8785.dumps(record)).digest()
    nonce = secrets.token_bytes(32)
    head = verify_envelope(
        node.http("GET", f"/internal/audit/head?nonce={nonce.hex()}")["head"], node.public()
    )
    assert head.body == nonce + u64(len(records)) + previous
    return records


def test_the_audit_chain_records_every_consumed_token(cluster: Cluster) -> None:
    """REQ-AUD-002, 003, 008 to 011, REQ-SIGN-032, REQ-ARCH-032"""
    strange = 'é"\\/\u2028\x7f\x01\n😀'
    approver = Approver(strange)
    coordinator = cluster.prepare(HYBRID, 2, 2, approvers=[approver])
    generation = coordinator.create()
    node = cluster.nodes[0]
    assert read_audit(node) == []
    sent = []
    for number in range(3):
        session = Session(coordinator, generation, bytes([number]))
        rejects("ERR_AUTH_TOKEN_INVALID", 403, node.call, SIGN2, session.body(["x"]))
        jti = strange + str(number)
        session.finish([token(cluster.group, approver, session.digest, jti=jti)])
        sent.append((session.session, session.digest.hex(), [{"iss": strange, "jti": jti}]))
    records = read_audit(node)
    assert [(r["session_id"], r["message_digest"], r["approvals"]) for r in records] == sent
    fixed = {
        "key_id": "key-1",
        "suite_id": HYBRID,
        "key_epoch": 1,
        "generation": generation,
        "participant_id": 1,
    }
    names = {"session_id", "message_digest", "approvals", "record_index", "prev_sha512", "timestamp"} | set(
        fixed
    )
    for record in records:
        assert set(record) == names
        assert {name: record[name] for name in fixed} == fixed


def test_fewer_than_t_shares_never_sign(cluster: Cluster) -> None:
    """REQ-TEST-004: every pair of a 3-of-5 group, for nodes that refuse and for members that cheat."""
    cluster.prepare(FROST, 2, 2, start=False)
    group = cluster.group
    identities = [Identity() for _ in range(3)]
    group.roster += [identity.public() for identity in identities]
    group.t = 3
    for node in cluster.nodes:
        cluster.policy.install(node)
        node.start()
    cheaters = [Signer(group, i, identity) for i, identity in enumerate(identities, 3)]
    members: list[Member] = [*cluster.nodes, *cheaters]
    coordinator = Coordinator(group, members)
    generation = coordinator.create()
    key = coordinator.group_key()

    for pair in itertools.combinations(range(1, 6), 2):
        session, commits = coordinator.sign_round1(generation, list(pair))
        body = coordinator.round2_request(session, generation, commits, DIGEST, [cluster.token(DIGEST)])
        for number in pair:
            if number <= 2:
                rejects("ERR_INVALID_PARAMS", 400, cluster.nodes[number - 1].call, SIGN2, body)

    def forge(signers: tuple[int, ...]) -> bytes:
        nonces = {i: Nonces.new(1) for i in signers}
        commits = [nonces[i].commit(i) for i in signers]
        secret = {c.me: c.held[bytes.fromhex(generation)].secret for c in cheaters}
        shares = [frost_share(i, secret[i], nonces[i], key, commits, DIGEST) for i in signers]
        return frost_aggregate(key, commits, shares, DIGEST)

    for pair in itertools.combinations(range(3, 6), 2):
        with pytest.raises(InvalidSignature):
            verify_signature(FROST, key, "key-1", DIGEST, forge(pair))
    verify_signature(FROST, key, "key-1", DIGEST, forge((3, 4, 5)))
