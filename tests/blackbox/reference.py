"""An independent implementation of the THESMPC protocol, for tests only.

It follows the text of SPEC.md Section 12.1 and RFC 9591, and shares no code with the product. It can play a
signer node that follows the rules, or one that does not. It is slow, and it protects no secret. REQ-TEST-043
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from dataclasses import dataclass, field, replace
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

FROST = "FROST-ED25519-SHA512-v1"
PQ = "PQ-QUORUM-MLDSA65-v1"
HYBRID = "HYBRID-FROST-ED25519-MLDSA65-v1"
SUITES = (FROST, PQ, HYBRID)
NO_BASE = bytes(64)
JSON = dict[str, Any]


def has_frost(suite: str) -> bool:
    return suite in {FROST, HYBRID}


def has_pq(suite: str) -> bool:
    return suite in {PQ, HYBRID}


def sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def u16(value: int) -> bytes:
    return value.to_bytes(2, "big")


def u64(value: int) -> bytes:
    return value.to_bytes(8, "big")


def lp(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


# The Ed25519 group, RFC 8032 Section 5.1. A point is (X, Y, Z, T) with x = X/Z, y = Y/Z, x*y = T/Z.

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, P) % P
Point = tuple[int, int, int, int]
IDENTITY: Point = (0, 1, 1, 0)


def add(left: Point, right: Point) -> Point:
    a = (left[1] - left[0]) * (right[1] - right[0]) % P
    b = (left[1] + left[0]) * (right[1] + right[0]) % P
    c = 2 * left[3] * right[3] * D % P
    d = 2 * left[2] * right[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % P, g * h % P, f * g % P, e * h % P


def mul(scalar: int, point: Point) -> Point:
    result = IDENTITY
    scalar %= L
    while scalar:
        if scalar & 1:
            result = add(result, point)
        point = add(point, point)
        scalar >>= 1
    return result


def compress(point: Point) -> bytes:
    inverse = pow(point[2], -1, P)
    x, y = point[0] * inverse % P, point[1] * inverse % P
    return (y | (x & 1) << 255).to_bytes(32, "little")


def decompress(data: bytes) -> Point:
    y = int.from_bytes(data, "little")
    sign, y = y >> 255, y & (1 << 255) - 1
    square = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    x = pow(square, (P + 3) // 8, P)
    if (x * x - square) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    if (x * x - square) % P or y >= P:
        msg = "not a point"
        raise ValueError(msg)
    if x & 1 != sign:
        x = P - x
    return x, y, 1, x * y % P


BASE = decompress((4 * pow(5, -1, P) % P).to_bytes(32, "little"))


def scalar_bytes(scalar: int) -> bytes:
    return (scalar % L).to_bytes(32, "little")


def random_scalar() -> int:
    return secrets.randbelow(L - 1) + 1


# FROST(Ed25519, SHA-512), RFC 9591 Sections 4, 5, and 6.1.


def hash_to_scalar(*parts: bytes) -> int:
    return int.from_bytes(sha512(b"".join(parts)), "little") % L


def binding_factors(group: bytes, commits: list[JSON], message: bytes) -> dict[int, int]:
    context = FROST.encode()
    encoded = b"".join(
        scalar_bytes(c["participant_id"]) + bytes.fromhex(c["hiding"]) + bytes.fromhex(c["binding"])
        for c in commits
    )
    prefix = group + sha512(context + b"msg" + message) + sha512(context + b"com" + encoded)
    ids = [c["participant_id"] for c in commits]
    return {i: hash_to_scalar(context, b"rho", prefix, scalar_bytes(i)) for i in ids}


def group_commitment(commits: list[JSON], factors: dict[int, int]) -> bytes:
    total = IDENTITY
    for commit in commits:
        bound = mul(factors[commit["participant_id"]], decompress(bytes.fromhex(commit["binding"])))
        total = add(total, add(decompress(bytes.fromhex(commit["hiding"])), bound))
    return compress(total)


def interpolation(own: int, ids: list[int]) -> int:
    top = bottom = 1
    for other in ids:
        if other != own:
            top, bottom = top * other % L, bottom * (other - own) % L
    return top * pow(bottom, -1, L) % L


@dataclass
class Nonces:
    hiding: int
    binding: int

    @classmethod
    def new(cls, share: int) -> Nonces:
        context = FROST.encode() + b"nonce"
        return cls(*(hash_to_scalar(context, os.urandom(32), scalar_bytes(share)) for _ in range(2)))

    def commit(self, participant: int) -> JSON:
        hiding, binding = compress(mul(self.hiding, BASE)), compress(mul(self.binding, BASE))
        return {"participant_id": participant, "hiding": hiding.hex(), "binding": binding.hex()}


def frost_share(
    own: int, share: int, nonces: Nonces, group: bytes, commits: list[JSON], message: bytes
) -> bytes:
    factors = binding_factors(group, commits, message)
    challenge = hash_to_scalar(group_commitment(commits, factors), group, message)
    weight = interpolation(own, [c["participant_id"] for c in commits])
    return scalar_bytes(nonces.hiding + nonces.binding * factors[own] + weight * share * challenge)


def frost_aggregate(group: bytes, commits: list[JSON], shares: list[bytes], message: bytes) -> bytes:
    factors = binding_factors(group, commits, message)
    total = sum(int.from_bytes(share, "little") for share in shares)
    return group_commitment(commits, factors) + scalar_bytes(total)


# Identity keys and envelopes, SPEC.md Section 12.1.


@dataclass
class Identity:
    ed25519: Ed25519PrivateKey = field(default_factory=Ed25519PrivateKey.generate)
    ml_dsa_65: MLDSA65PrivateKey = field(default_factory=MLDSA65PrivateKey.generate)

    def public(self) -> tuple[bytes, bytes]:
        return self.ed25519.public_key().public_bytes_raw(), self.ml_dsa_65.public_key().public_bytes_raw()


@dataclass(frozen=True)
class Envelope:
    kind: str
    session: bytes
    key_id: str
    suite: str
    policy_hash: bytes
    sender: int
    receiver: int
    base: bytes
    body: bytes

    def signed(self) -> bytes:
        return (
            b"THESMPC-v1.1-envelope"
            + lp(self.kind.encode())
            + self.session
            + lp(self.key_id.encode())
            + lp(self.suite.encode())
            + self.policy_hash
            + u16(self.sender)
            + u16(self.receiver)
            + self.base
            + lp(self.body)
        )

    def sign(self, identity: Identity) -> JSON:
        data = self.signed()
        return {
            "signed": data.hex(),
            "ed25519": identity.ed25519.sign(data).hex(),
            "ml_dsa_65": identity.ml_dsa_65.sign(data).hex(),
        }

    @classmethod
    def decode(cls, wire: JSON) -> Envelope:
        reader = Reader(bytes.fromhex(wire["signed"]))
        assert reader.take(21) == b"THESMPC-v1.1-envelope"
        kind, session, key_id, suite = reader.text(), reader.take(32), reader.text(), reader.text()
        policy, sender, receiver, base = reader.take(64), reader.u16(), reader.u16(), reader.take(64)
        envelope = cls(kind, session, key_id, suite, policy, sender, receiver, base, reader.lp())
        reader.end()
        assert envelope.signed().hex() == wire["signed"]
        return envelope


class Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data

    def take(self, length: int) -> bytes:
        assert len(self.data) >= length
        head, self.data = self.data[:length], self.data[length:]
        return head

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def u64(self) -> int:
        return int.from_bytes(self.take(8), "big")

    def lp(self) -> bytes:
        return self.take(int.from_bytes(self.take(4), "big"))

    def text(self) -> str:
        return self.lp().decode()

    def end(self) -> None:
        assert not self.data


def verify_envelope(wire: JSON, public: tuple[bytes, bytes]) -> Envelope:
    """Check both signatures and return the decoded envelope."""
    data = bytes.fromhex(wire["signed"])
    Ed25519PublicKey.from_public_bytes(public[0]).verify(bytes.fromhex(wire["ed25519"]), data)
    MLDSA65PublicKey.from_public_bytes(public[1]).verify(bytes.fromhex(wire["ml_dsa_65"]), data)
    return Envelope.decode(wire)


@dataclass
class Group:
    """The fixed fields of a key group. Participant `i` has the identity `roster[i - 1]`."""

    key_id: str
    suite: str
    t: int
    roster: list[tuple[bytes, bytes]]

    @property
    def n(self) -> int:
        return len(self.roster)

    def policy_hash(self) -> bytes:
        members = b"".join(u16(i) + key[0] + key[1] for i, key in enumerate(self.roster, 1))
        head = b"THESMPC-v1.1-policy" + lp(self.key_id.encode()) + lp(self.suite.encode())
        return sha512(head + u16(self.t) + u16(self.n) + members)


def approvals_hash(
    required: int,
    lifetime: int,
    rate: tuple[int, int],
    audience: str,
    approvers: list[tuple[str, str, bytes]],
) -> bytes:
    data = b"THESMPC-v1.1-approvals" + u16(required) + u64(lifetime)
    data += rate[0].to_bytes(4, "big") + rate[1].to_bytes(4, "big") + lp(audience.encode())
    for iss, alg, key in sorted(approvers):
        data += lp(iss.encode()) + lp(alg.encode()) + lp(key)
    return sha512(data)


def transcript_hash(round1: list[JSON]) -> bytes:
    return sha512(b"THESMPC-v1.1-transcript" + b"".join(lp(bytes.fromhex(wire["signed"])) for wire in round1))


def package_hash(t: int, n: int, shares: dict[int, bytes]) -> bytes:
    return sha512(
        b"THESMPC-v1.1-package" + u16(t) + u16(n) + b"".join(u16(i) + shares[i] for i in sorted(shares))
    )


def verify_record(group: Group, record: JSON) -> None:
    """Check a key record as a client does, with only the pinned roster as the trust anchor."""
    assert (record["key_id"], record["suite_id"]) == (group.key_id, group.suite)
    assert (record["t"], record["n"]) == (group.t, group.n)
    assert record["policy_hash"] == group.policy_hash().hex()
    shares = {int(i): bytes.fromhex(share) for i, share in record["verifying_shares"].items()}
    assert sorted(shares) == list(range(1, group.n + 1))
    group_key, generation = bytes.fromhex(record["group_key"]), bytes.fromhex(record["generation"])
    body = State(
        record["key_epoch"], sha512(group_key), package_hash(group.t, group.n, shares), generation
    ).encode()
    sessions = set()
    for kind, field_name in (("confirmation", "confirmations"), ("activation", "activations")):
        assert len(record[field_name]) == group.n
        for sender, wire in enumerate(record[field_name], 1):
            found = verify_envelope(wire, group.roster[sender - 1])
            sessions.add((found.session, found.base))
            expected = (kind, group.key_id, group.suite, group.policy_hash(), sender, 0, body)
            fields = (
                found.kind,
                found.key_id,
                found.suite,
                found.policy_hash,
                found.sender,
                found.receiver,
                found.body,
            )
            assert fields == expected
    assert len(sessions) == 1


def signing_payload(suite: str, key_id: str, digest: bytes, session: bytes) -> bytes:
    if suite == FROST:
        return digest
    data = b"THESMPC-v1.1-sign" + lp(suite.encode()) + lp(key_id.encode()) + lp(digest)
    return data + lp(session) if suite == HYBRID else data


def verify_signature(suite: str, group_key: bytes, key_id: str, digest: bytes, signature: bytes) -> list[int]:
    """Verify a `signature_payload` and return the participants of the quorum bundle."""
    key, data = Reader(group_key), Reader(signature)
    session = data.take(32) if suite == HYBRID else b""
    payload = signing_payload(suite, key_id, digest, session)
    if has_frost(suite):
        Ed25519PublicKey.from_public_bytes(key.take(32)).verify(data.take(64), payload)
    signers = []
    if has_pq(suite):
        t, n = key.u16(), key.u16()
        members = {}
        for expected in range(1, n + 1):
            assert key.u16() == expected
            members[expected] = key.take(1952)
        assert data.u16() == t
        for _ in range(t):
            signers.append(data.u16())
            MLDSA65PublicKey.from_public_bytes(members[signers[-1]]).verify(data.take(3309), payload)
        assert signers == sorted(set(signers))
    key.end()
    data.end()
    return signers


@dataclass
class State:
    """The body of a confirmation and of an activation statement."""

    epoch: int
    group_key: bytes
    package: bytes
    transcript: bytes

    def encode(self) -> bytes:
        return u64(self.epoch) + self.group_key + self.package + self.transcript


@dataclass
class Kem:
    x25519: X25519PrivateKey = field(default_factory=X25519PrivateKey.generate)
    ml_kem: MLKEM768PrivateKey = field(default_factory=MLKEM768PrivateKey.generate)

    def public(self) -> tuple[bytes, bytes]:
        return self.x25519.public_key().public_bytes_raw(), self.ml_kem.public_key().public_bytes_raw()


def share_key(pq_secret: bytes, classical: bytes, info: bytes) -> AESGCM:
    return AESGCM(HKDF(hashes.SHA512(), 32, None, info).derive(pq_secret + classical))


def share_info(
    session: bytes, sender: int, receiver: int, ephemeral: bytes, x25519: bytes, ciphertext: bytes
) -> bytes:
    return b"THESMPC-v1.1-share" + session + u16(sender) + u16(receiver) + ephemeral + x25519 + ciphertext


def seal_share(session: bytes, sender: int, receiver: int, to: tuple[bytes, bytes], share: bytes) -> bytes:
    ephemeral = X25519PrivateKey.generate()
    public = ephemeral.public_key().public_bytes_raw()
    pq_secret, ciphertext = MLKEM768PublicKey.from_public_bytes(to[1]).encapsulate()
    info = share_info(session, sender, receiver, public, to[0], ciphertext)
    classical = ephemeral.exchange(X25519PublicKey.from_public_bytes(to[0]))
    nonce = os.urandom(12)
    return public + ciphertext + nonce + share_key(pq_secret, classical, info).encrypt(nonce, share, info)


def open_share(session: bytes, sender: int, receiver: int, kem: Kem, sealed: bytes) -> bytes:
    public, ciphertext, nonce, record = sealed[:32], sealed[32:1120], sealed[1120:1132], sealed[1132:]
    info = share_info(session, sender, receiver, public, kem.public()[0], ciphertext)
    classical = kem.x25519.exchange(X25519PublicKey.from_public_bytes(public))
    return share_key(kem.ml_kem.decapsulate(ciphertext), classical, info).decrypt(nonce, record, info)


def dkg_challenge(participant: int, commitment: bytes, point: bytes) -> int:
    return hash_to_scalar(FROST.encode(), b"dkg", scalar_bytes(participant), commitment, point)


@dataclass
class Round1:
    commitments: bytes = b""
    proof: bytes = b""
    x25519: bytes = b""
    ml_kem: bytes = b""
    ml_dsa: bytes = b""

    def encode(self) -> bytes:
        return b"".join(
            lp(part) for part in (self.commitments, self.proof, self.x25519, self.ml_kem, self.ml_dsa)
        )

    @classmethod
    def decode(cls, body: bytes) -> Round1:
        reader = Reader(body)
        value = cls(reader.lp(), reader.lp(), reader.lp(), reader.lp(), reader.lp())
        reader.end()
        return value


@dataclass
class Session:
    session: bytes
    base: bytes
    polynomial: list[int]
    kem: Kem
    pq: MLDSA65PrivateKey
    own: JSON
    first: list[JSON] = field(default_factory=list)


@dataclass
class Share:
    secret: int
    epoch: int
    group_key: bytes
    shares: dict[int, bytes]


STATES = ("PENDING", "ACTIVE", "RETIRED")


class Signer:
    """A participant with the same requests and answers as a signer node.

    A test can replace any method to misbehave. All values stay in memory.
    """

    def __init__(self, group: Group, participant: int, identity: Identity) -> None:
        self.group, self.me, self.identity = group, participant, identity
        self.open: Session | None = None
        self.held: dict[bytes, Share] = {}
        self.pq: MLDSA65PrivateKey | None = None
        self.nonces: dict[str, Nonces] = {}
        self.records: dict[bytes, tuple[list[JSON], list[JSON]]] = {}
        self.approvals = bytes(64)

    def envelope(self, kind: str, body: bytes, receiver: int = 0) -> Envelope:
        assert self.open
        group = self.group
        return Envelope(
            kind,
            self.open.session,
            group.key_id,
            group.suite,
            group.policy_hash(),
            self.me,
            receiver,
            self.open.base,
            body,
        )

    def polynomial(self, *, refresh: bool) -> list[int]:
        return [0 if refresh else random_scalar(), *(random_scalar() for _ in range(self.group.t - 1))]

    def round1_body(self, *, refresh: bool) -> Round1:
        assert self.open
        body = Round1()
        if has_frost(self.group.suite):
            points = [compress(mul(value, BASE)) for value in self.open.polynomial]
            body.commitments = b"".join(points[1:] if refresh else points)
            body.x25519, body.ml_kem = self.open.kem.public()
            if not refresh:
                nonce = random_scalar()
                point = compress(mul(nonce, BASE))
                challenge = dkg_challenge(self.me, points[0], point)
                body.proof = point + scalar_bytes(nonce + self.open.polynomial[0] * challenge)
        if has_pq(self.group.suite) and not refresh:
            body.ml_dsa = self.open.pq.public_key().public_bytes_raw()
        return body

    def round1(self, request: JSON) -> JSON:
        base = bytes.fromhex(request.get("base_generation", NO_BASE.hex()))
        refresh = base != NO_BASE
        session = bytes.fromhex(request["session_id"])
        self.open = Session(
            session, base, self.polynomial(refresh=refresh), Kem(), MLDSA65PrivateKey.generate(), {}
        )
        self.open.own = self.envelope("round1", self.round1_body(refresh=refresh).encode()).sign(
            self.identity
        )
        return {"envelope": self.open.own}

    def share_for(self, receiver: int) -> bytes:
        assert self.open
        return scalar_bytes(sum(value * receiver**power for power, value in enumerate(self.open.polynomial)))

    def round2(self, request: JSON) -> JSON:
        assert self.open
        self.open.first = request["envelopes"]
        assert self.open.first[self.me - 1] == self.open.own
        envelopes = []
        for sender, wire in enumerate(self.open.first, 1):
            envelope = verify_envelope(wire, self.group.roster[sender - 1])
            assert (envelope.sender, envelope.session) == (sender, self.open.session)
            body = Round1.decode(envelope.body)
            if body.proof:
                point, answer = body.proof[:32], int.from_bytes(body.proof[32:], "little")
                challenge = dkg_challenge(sender, body.commitments[:32], point)
                expected = add(decompress(point), mul(challenge, decompress(body.commitments[:32])))
                assert compress(mul(answer, BASE)) == compress(expected)
            if sender != self.me and has_frost(self.group.suite):
                to = (body.x25519, body.ml_kem)
                sealed = seal_share(self.open.session, self.me, sender, to, self.share_for(sender))
                envelopes.append(self.envelope("share", sealed, sender).sign(self.identity))
        return {"envelopes": envelopes}

    def finalize(self, request: JSON) -> JSON:
        assert self.open
        group, open_ = self.group, self.open
        bodies = {i: Round1.decode(Envelope.decode(wire).body) for i, wire in enumerate(open_.first, 1)}
        base = self.held.get(open_.base)
        points: dict[int, bytes] = {}
        group_point, secret = b"", 0
        if has_frost(group.suite):
            secret = int.from_bytes(self.share_for(self.me), "little") + (base.secret if base else 0)
            for wire in request["envelopes"]:
                envelope = verify_envelope(wire, group.roster[Envelope.decode(wire).sender - 1])
                share = open_share(open_.session, envelope.sender, self.me, open_.kem, envelope.body)
                assert compress(mul(int.from_bytes(share, "little"), BASE)) == compress(
                    self.evaluate(bodies[envelope.sender], self.me)
                )
                secret += int.from_bytes(share, "little")
            for i in range(1, group.n + 1):
                total = decompress(base.shares[i][:32]) if base else IDENTITY
                for body in bodies.values():
                    total = add(total, self.evaluate(body, i))
                points[i] = compress(total)
            assert compress(mul(secret, BASE)) == points[self.me]
            first = IDENTITY
            for body in bodies.values():
                first = add(first, self.evaluate(body, 0))
            group_point = base.group_key[:32] if base else compress(first)
        keys = {i: base.shares[i][32:] if base else body.ml_dsa for i, body in bodies.items()}
        shares = {i: points.get(i, b"") + keys[i] for i in bodies}
        group_key = group_point
        if has_pq(group.suite):
            group_key += u16(group.t) + u16(group.n) + b"".join(u16(i) + key for i, key in keys.items())
        generation = transcript_hash(open_.first)
        epoch = base.epoch + 1 if base else 1
        self.held[generation] = Share(secret % L, epoch, group_key, shares)
        self.pq = self.pq if base else open_.pq
        state = State(epoch, sha512(group_key), package_hash(group.t, group.n, shares), generation)
        confirmation = self.envelope("confirmation", state.encode()).sign(self.identity)
        self.records[generation] = ([confirmation], [])
        return {"confirmation": confirmation, "complaint": None}

    def evaluate(self, body: Round1, at: int) -> Point:
        """Evaluate the committed polynomial. A refresh package omits the zero constant term."""
        points = [decompress(body.commitments[i : i + 32]) for i in range(0, len(body.commitments), 32)]
        total = IDENTITY
        for power, point in enumerate(points, 0 if body.proof else 1):
            total = add(total, mul(at**power, point))
        return total

    def commit(self, request: JSON) -> JSON:
        """Check that all confirmations are equal, then sign the activation statement."""
        bodies = set()
        for sender, wire in enumerate(request["confirmations"], 1):
            envelope = verify_envelope(wire, self.group.roster[sender - 1])
            assert (envelope.kind, envelope.sender) == ("confirmation", sender)
            bodies.add((envelope.session, envelope.base, envelope.body))
        assert len(bodies) == 1
        own = Envelope.decode(request["confirmations"][self.me - 1])
        activation = replace(own, kind="activation").sign(self.identity)
        self.records[own.body[-64:]] = (request["confirmations"], [activation])
        return {"envelope": activation}

    def sign1(self, request: JSON) -> JSON:
        nonces = Nonces.new(self.held[bytes.fromhex(request["generation"])].secret)
        self.nonces[request["session_id"]] = nonces
        return nonces.commit(self.me)

    def sign2(self, request: JSON) -> JSON:
        suite, held = self.group.suite, self.held[bytes.fromhex(request["generation"])]
        digest, session = bytes.fromhex(request["message_digest"]), bytes.fromhex(request["session_id"])
        payload = signing_payload(suite, self.group.key_id, digest, session)
        share = signature = None
        if has_frost(suite):
            nonces = self.nonces.pop(request["session_id"])
            share = frost_share(
                self.me, held.secret, nonces, held.group_key[:32], request["commits"], payload
            ).hex()
        if has_pq(suite):
            assert self.pq
            signature = self.pq.sign(payload).hex()
        return {"participant_id": self.me, "signature_share": share, "pq_signature": signature}

    def status(self, nonce: bytes) -> JSON:
        """Report the state of each generation as a real node does, and every generation as backed up."""
        group, entries, listed = self.group, b"", []
        active = [held.epoch for generation, held in self.held.items() if self.records[generation][1]]
        for generation, held in sorted(self.held.items(), key=lambda item: item[1].epoch):
            confirmations, activations = self.records[generation]
            state = "PENDING" if not activations else "ACTIVE" if held.epoch == max(active) else "RETIRED"
            entries += generation + u64(held.epoch) + bytes([STATES.index(state) + 1, 1])
            listed.append(
                {
                    "generation": generation.hex(),
                    "key_epoch": held.epoch,
                    "state": state,
                    "backed_up": True,
                    "group_key": held.group_key.hex(),
                    "verifying_shares": {str(i): share.hex() for i, share in held.shares.items()},
                    "confirmations": confirmations,
                    "activations": activations,
                }
            )
        body = nonce + self.approvals + u16(len(listed)) + entries
        fixed = (bytes(32), group.key_id, group.suite, group.policy_hash(), self.me, 0, NO_BASE)
        wire = Envelope("status", *fixed, body).sign(self.identity)
        return {"status": wire, "generations": listed, "receipt": None}

    def call(self, path: str, request: JSON) -> JSON:
        """Answer a request of the internal API."""
        if path.startswith("/internal/keys/"):
            return self.status(bytes.fromhex(path.split("nonce=")[1]))
        step = path.removeprefix("/internal/")
        if step == "sign/abort":
            self.nonces.pop(request["session_id"], None)
            return {"session_id": request["session_id"]}
        if step.startswith("sign/"):
            return self.sign1(request) if step == "sign/round1" else self.sign2(request)
        handler = {
            "round1": self.round1,
            "round2": self.round2,
            "finalize": self.finalize,
            "commit": self.commit,
        }
        return handler[step.split("/")[1]](request)


# Approval tokens, SPEC.md Section 8.1.


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@dataclass
class Approver:
    iss: str
    key: Ed25519PrivateKey | MLDSA65PrivateKey = field(default_factory=MLDSA65PrivateKey.generate)

    @property
    def alg(self) -> str:
        return "Ed25519" if isinstance(self.key, Ed25519PrivateKey) else "ML-DSA-65"

    def public(self) -> bytes:
        return self.key.public_key().public_bytes_raw()

    def sign(self, claims: JSON, header: JSON | None = None) -> str:
        head = b64(json.dumps(header or {"alg": self.alg}).encode())
        signed = f"{head}.{b64(json.dumps(claims).encode())}"
        return f"{signed}.{b64(self.key.sign(signed.encode()))}"
