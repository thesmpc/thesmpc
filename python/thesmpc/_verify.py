"""The checks of key records, signatures, and signer statuses. SPEC.md Section 12.1 defines the encodings."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from thesmpc._errors import ConfigurationError, VerificationError

if TYPE_CHECKING:
    from collections.abc import Mapping

FROST = "FROST-ED25519-SHA512-v1"
PQ = "PQ-QUORUM-MLDSA65-v1"
HYBRID = "HYBRID-FROST-ED25519-MLDSA65-v1"

ED25519_KEY, ED25519_SIGNATURE = 32, 64
ML_DSA_KEY, ML_DSA_SIGNATURE = 1952, 3309
HASH, NONCE = 64, 32
#: The size of one generation in a status: its ID, its epoch, its state, and its backup flag.
HELD = HASH + 8 + 1 + 1
SUITES = frozenset({FROST, PQ, HYBRID})
MIN_THRESHOLD, MAX_PARTICIPANTS = 2, 15
#: The limits of a policy file. SPEC.md REQ-AUTH-020, 022 to 026, and Section 12
MAX_TOKENS, MAX_NAME = 8, 128
APPROVER_KEYS = {"Ed25519": ED25519_KEY, "ML-DSA-65": ML_DSA_KEY}
POLICY_FIELDS = frozenset({"key_id", "suite_id", "t", "service_name", "required_approvals", "signer"})
OPTIONAL_FIELDS = frozenset({"max_token_lifetime_seconds", "rate_limit", "approver"})
SIGNER_FIELDS = frozenset({"name", "ed25519", "ml_dsa_65"})
APPROVER_FIELDS = frozenset({"iss", "alg", "public_key"})
RATE_FIELDS = frozenset({"count", "window_seconds"})
STATES = {1: "PENDING", 2: "ACTIVE", 3: "RETIRED"}

RECORD_FIELDS = (
    "key_id", "suite_id", "t", "n", "key_epoch", "generation", "group_key", "verifying_shares", "policy_hash",
    "confirmations", "activations",
)  # fmt: skip


def sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _number(value: int, size: int = 2) -> bytes:
    return value.to_bytes(size, "big")


def _lp(data: bytes) -> bytes:
    return _number(len(data), 4) + data


def _hex(value: object, size: int | None = None) -> bytes:
    """Decode the one permitted form of a byte field."""
    if not isinstance(value, str) or not re.fullmatch(r"(?:[0-9a-f]{2})*", value):
        raise VerificationError("a byte field is not lowercase hexadecimal text")
    data = bytes.fromhex(value)
    if size is not None and len(data) != size:
        raise VerificationError("a byte field has a wrong length")
    return data


@dataclass(frozen=True)
class Member:
    """One signer node with its pinned identity keys."""

    name: str
    ed25519: bytes = field(repr=False)
    ml_dsa_65: bytes = field(repr=False)


@dataclass(frozen=True)
class Policy:
    """The policy file of one key group. It is the only source of trust for this client."""

    key_id: str
    suite_id: str
    t: int
    members: tuple[Member, ...]
    approvals_hash: bytes = field(repr=False)
    text: str = field(repr=False)

    @property
    def n(self) -> int:
        return len(self.members)

    @classmethod
    def load(cls, path: str | Path) -> Policy:
        try:
            return cls.parse(Path(path).read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError) as error:
            raise ConfigurationError(f"{path}: {error}") from error

    @classmethod
    def parse(cls, text: str) -> Policy:
        """Read the text of a policy file with the limits that a signer node applies too.

        REQ-TOOL-016
        """
        try:
            file = _table(tomllib.loads(text), POLICY_FIELDS, OPTIONAL_FIELDS)
            members = tuple(
                Member(
                    _text(signer["name"], "a signer name", None),
                    _hex(signer["ed25519"], ED25519_KEY),
                    _hex(signer["ml_dsa_65"], ML_DSA_KEY),
                )
                for signer in (_table(signer, SIGNER_FIELDS) for signer in _list(file["signer"]))
            )
            n = _integer(len(members), "the number of signer nodes", MIN_THRESHOLD, MAX_PARTICIPANTS)
            t = _integer(file["t"], "t", MIN_THRESHOLD, n)
            policy = cls(file["key_id"], file["suite_id"], t, members, _approvals_hash(file), text)
            policy._check()
        except (VerificationError, TypeError, ValueError, RecursionError) as error:
            raise ConfigurationError(f"invalid policy: {error}") from error
        return policy

    def _check(self) -> None:
        if self.suite_id not in SUITES or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", self.key_id):
            raise ValueError("unknown suite_id or invalid key_id")
        for values in zip(*((m.name, m.ed25519, m.ml_dsa_65) for m in self.members), strict=True):
            if len(set(values)) != self.n:
                raise ValueError("two signer nodes have the same name or key")

    def hash(self) -> bytes:
        """Calculate the hash that every signer node puts into its statements."""
        head = b"THESMPC-v1.1-policy" + _lp(self.key_id.encode()) + _lp(self.suite_id.encode())
        roster = b"".join(_number(i) + m.ed25519 + m.ml_dsa_65 for i, m in enumerate(self.members, 1))
        return sha512(head + _number(self.t) + _number(self.n) + roster)


def _table(value: object, fields: frozenset[str], optional: frozenset[str] = frozenset()) -> dict[str, Any]:
    """Accept a table only with its known fields. A misspelled limit must not become a missing one."""
    if not isinstance(value, dict):
        raise TypeError("a part of the policy is not a table")
    if wrong := (fields - set(value)) | (set(value) - fields - optional):
        raise ValueError(f"missing or unknown fields: {', '.join(sorted(wrong))}")
    return value


def _list(value: object) -> list[Any]:
    if not isinstance(value, list):
        raise TypeError("a part of the policy is not a list")
    return value


def _integer(value: object, name: str, least: int, most: int) -> int:
    # `True` is an integer for Python, but not for TOML.
    if type(value) is not int or not least <= value <= most:
        raise ValueError(f"{name} is not a whole number from {least} to {most}")
    return value


def _text(value: object, name: str, most: int | None = MAX_NAME) -> str:
    if not isinstance(value, str) or not value or (most is not None and len(value.encode()) > most):
        raise ValueError(f"{name} is not a text of a permitted length")
    return value


def _approvals_hash(file: dict[str, Any]) -> bytes:
    """Check the approval rules of a policy file and calculate their hash."""
    approvers: dict[str, tuple[str, bytes]] = {}
    for approver in _list(file.get("approver", [])):
        _table(approver, APPROVER_FIELDS)
        iss = _text(approver["iss"], "iss")
        # `EdDSA` is another name of the same algorithm, and the hash contains only one. REQ-AUTH-002
        algorithm = {"EdDSA": "Ed25519"}.get(approver["alg"], approver["alg"])
        if algorithm not in APPROVER_KEYS:
            raise ValueError(f"the approver {iss} has an unknown alg")
        public = _hex(approver["public_key"], APPROVER_KEYS[algorithm])
        if iss in approvers or public in {key for _, key in approvers.values()}:
            raise ValueError("two approvers have the same name or key")
        approvers[iss] = (algorithm, public)
    required = _integer(file["required_approvals"], "required_approvals", 1, MAX_TOKENS)
    # REQ-AUTH-034: only tokens of ML-DSA-65 approvers count for a post-quantum suite.
    counting = [name for name, _ in approvers.values() if file["suite_id"] == FROST or name == "ML-DSA-65"]
    if required > len(counting):
        raise ValueError("the policy has fewer approvers that count than required_approvals")
    lifetime = _integer(file.get("max_token_lifetime_seconds", 86400), "the lifetime", 1, (1 << 63) - 1)
    limits = (0, 0)
    if "rate_limit" in file:
        limit = _table(file["rate_limit"], RATE_FIELDS)
        most = (1 << 32) - 1
        limits = (
            _integer(limit["count"], "count", 1, most),
            _integer(limit["window_seconds"], "the window", 1, most),
        )
    data = b"THESMPC-v1.1-approvals" + _number(required) + _number(lifetime, 8)
    data += (
        _number(limits[0], 4)
        + _number(limits[1], 4)
        + _lp(_text(file["service_name"], "service_name").encode())
    )
    for iss, (algorithm, public) in sorted(approvers.items(), key=lambda item: item[0].encode()):
        data += _lp(iss.encode()) + _lp(algorithm.encode()) + _lp(public)
    return sha512(data)


def _pq_part(suite_id: str, group_key: bytes) -> tuple[int, dict[int, bytes]]:
    """Read `t` and the ML-DSA-65 key of each participant from a group key. Each byte has one meaning.

    REQ-CRYP-020
    """
    part = group_key[ED25519_KEY:] if suite_id == HYBRID else group_key
    t, n, size = int.from_bytes(part[:2]), int.from_bytes(part[2:4]), 2 + ML_DSA_KEY
    if not MIN_THRESHOLD <= t <= n <= MAX_PARTICIPANTS or len(part) != 4 + n * size:
        raise VerificationError("the group key has a wrong size")
    entries = [part[at : at + size] for at in range(4, len(part), size)]
    if [int.from_bytes(entry[:2]) for entry in entries] != list(range(1, n + 1)):
        raise VerificationError("the group key does not list all participants in order")
    keys = {number: entry[2:] for number, entry in enumerate(entries, 1)}
    if len(set(keys.values())) != n:
        raise VerificationError("two participants of the group key have the same ML-DSA-65 key")
    return t, keys


@dataclass(frozen=True)
class Key:
    """A verified key group. `record` is the proof. Store it as JSON and check it again with `verify_key`."""

    key_id: str
    suite_id: str
    group_key: bytes = field(repr=False)
    key_epoch: int
    generation: str
    record: Mapping[str, Any] = field(repr=False, compare=False)


class Verifier(Protocol):
    """Checks one value against pinned keys. Each function raises `VerificationError` for a bad one."""

    def record(self, policy: Policy, record: Mapping[str, Any]) -> None:
        """Check that all signer nodes of the policy agreed on a key record."""

    def signature(self, key: Key, digest: bytes, payload: bytes) -> list[int]:
        """Check a signature. The result lists its participants, or is empty if the suite hides them."""

    def status(self, policy: Policy, nonce: bytes, envelopes: list[Any]) -> dict[str, str]:
        """Check that every signer node answered the nonce and uses the approval rules of the policy."""


def verify_key(policy: Policy, record: Mapping[str, Any], verifier: Verifier | None = None) -> Key:
    """Check a key record from any source, for example from a file."""
    try:
        record = {name: record[name] for name in RECORD_FIELDS}
    except (KeyError, TypeError) as error:
        raise VerificationError("the key record is not complete") from error
    if (record["key_id"], record["suite_id"]) != (policy.key_id, policy.suite_id):
        raise VerificationError("the key record belongs to another key group")
    (verifier or default_verifier()).record(policy, record)
    group_key = _hex(record["group_key"])
    return Key(policy.key_id, policy.suite_id, group_key, record["key_epoch"], record["generation"], record)


def default_verifier() -> Verifier:
    """Use `cryptography` if it has ML-DSA, or else the program `smpc-verify`."""
    try:
        return LibraryVerifier()
    except ConfigurationError:
        program = shutil.which("smpc-verify")
    if program is None:
        raise ConfigurationError(
            "nothing can verify signatures here: install `cryptography` 48 or newer, or the program `smpc-verify`"
        )
    return ToolVerifier(program)


class LibraryVerifier:
    """Verifies with the Python package `cryptography`."""

    def __init__(self) -> None:
        try:
            from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm  # noqa: PLC0415
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: PLC0415
            from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey  # noqa: PLC0415
        except ImportError as error:
            raise ConfigurationError("`cryptography` 48 or newer is not installed") from error
        try:
            MLDSA65PublicKey.from_public_bytes(bytes(ML_DSA_KEY))
        except UnsupportedAlgorithm as error:
            raise ConfigurationError("this build of `cryptography` has no ML-DSA-65") from error
        self._ed25519, self._ml_dsa, self._invalid = Ed25519PublicKey, MLDSA65PublicKey, InvalidSignature

    def _verify(self, algorithm: str, public: bytes, signature: bytes, data: bytes) -> None:
        kind = self._ed25519 if algorithm == "Ed25519" else self._ml_dsa
        try:
            kind.from_public_bytes(public).verify(signature, data)
        except (self._invalid, ValueError) as error:
            raise VerificationError(f"an {algorithm} signature is not valid") from error

    def _envelope(self, member: Member, wire: Any, expected: bytes) -> None:
        """Check both signatures of a statement whose content is known."""
        if not isinstance(wire, dict) or _hex(wire.get("signed")) != expected:
            raise VerificationError(f"{member.name} signed another statement")
        self._verify("Ed25519", member.ed25519, _hex(wire.get("ed25519"), ED25519_SIGNATURE), expected)
        self._verify("ML-DSA-65", member.ml_dsa_65, _hex(wire.get("ml_dsa_65"), ML_DSA_SIGNATURE), expected)

    def record(self, policy: Policy, record: Mapping[str, Any]) -> None:
        shares, epoch = record["verifying_shares"], record["key_epoch"]
        if (record["t"], record["n"], record["policy_hash"]) != (policy.t, policy.n, policy.hash().hex()):
            raise VerificationError("the key record has another policy")
        if not isinstance(shares, dict) or set(shares) != {str(i) for i in range(1, policy.n + 1)}:
            raise VerificationError("the key record does not have one verifying share for each signer node")
        if type(epoch) is not int or not 0 < epoch < 1 << 64:
            raise VerificationError("the key record has no valid epoch")
        self._parts(
            policy, _hex(record["group_key"]), {i: _hex(shares[str(i)]) for i in range(1, policy.n + 1)}
        )
        package = b"THESMPC-v1.1-package" + _number(policy.t) + _number(policy.n)
        package += b"".join(_number(i) + _hex(shares[str(i)]) for i in range(1, policy.n + 1))
        body = _number(epoch, 8) + sha512(_hex(record["group_key"])) + sha512(package)
        body += _hex(record["generation"], HASH)
        found: set[tuple[bytes, bytes]] = set()
        for kind, name in (("confirmation", "confirmations"), ("activation", "activations")):
            wires = record[name]
            if not isinstance(wires, list) or len(wires) != policy.n:
                raise VerificationError(f"the key record does not have {policy.n} {name}")
            for sender, (member, wire) in enumerate(zip(policy.members, wires, strict=True), 1):
                # Only the session and the base generation are unknown. They must be equal in every statement.
                signed = _hex(wire.get("signed")) if isinstance(wire, dict) else b""
                start = len(b"THESMPC-v1.1-envelope") + len(_lp(kind.encode()))
                end = len(signed) - len(_lp(body))
                session, base = signed[start : start + NONCE], signed[max(end - HASH, 0) : max(end, 0)]
                self._envelope(
                    member, wire, _statement(kind, policy, sender, body, session=session, base=base)
                )
                found.add((session, base))
        if len(found) != 1:
            raise VerificationError("the statements belong to different sessions")

    def _parts(self, policy: Policy, group_key: bytes, shares: Mapping[int, bytes]) -> None:
        """Check that the group key and the verifying shares have the parts of the suite and the same keys."""
        point = 0 if policy.suite_id == PQ else ED25519_KEY
        size = point + (0 if policy.suite_id == FROST else ML_DSA_KEY)
        if any(len(share) != size for share in shares.values()):
            raise VerificationError("a verifying share has a wrong length")
        if policy.suite_id == FROST:
            if len(group_key) != ED25519_KEY:
                raise VerificationError("the group key has a wrong length")
        elif _pq_part(policy.suite_id, group_key) != (
            policy.t,
            {i: share[point:] for i, share in shares.items()},
        ):
            raise VerificationError("the group key and the verifying shares do not agree")

    def signature(self, key: Key, digest: bytes, payload: bytes) -> list[int]:
        group_key = key.group_key
        data = digest
        participants: list[int] = []
        if key.suite_id != FROST:
            data = b"THESMPC-v1.1-sign" + _lp(key.suite_id.encode()) + _lp(key.key_id.encode()) + _lp(digest)
        if key.suite_id == HYBRID:
            data += _lp(payload[:NONCE])
            payload = payload[NONCE:]
        if key.suite_id != PQ:
            self._verify("Ed25519", group_key[:ED25519_KEY], payload[:ED25519_SIGNATURE], data)
            group_key, payload = group_key[ED25519_KEY:], payload[ED25519_SIGNATURE:]
        if key.suite_id != FROST:
            t, keys = _pq_part(key.suite_id, key.group_key)
            size = 2 + ML_DSA_SIGNATURE
            if payload[:2] != _number(t) or len(payload) != 2 + t * size:
                raise VerificationError("the signature does not have one entry for each of t participants")
            for at in range(2, len(payload), size):
                participant = int.from_bytes(payload[at : at + 2])
                if participant not in keys or participant <= max(participants, default=0):
                    raise VerificationError("the participants of the signature are not in ascending order")
                self._verify("ML-DSA-65", keys[participant], payload[at + 2 : at + size], data)
                participants.append(participant)
            group_key = payload = b""
        if group_key or payload:
            raise VerificationError("the signature or the group key has extra bytes")
        return participants

    def status(self, policy: Policy, nonce: bytes, envelopes: list[Any]) -> dict[str, str]:
        statuses, wrong = {}, []
        for sender, member in enumerate(policy.members, 1):
            head = _statement("status", policy, sender, b"", session=bytes(NONCE), base=bytes(HASH))[:-4]
            for wire in envelopes:
                signed = _hex(wire.get("signed")) if isinstance(wire, dict) else b""
                if not signed.startswith(head):
                    continue
                body = signed[len(head) + 4 :]
                self._envelope(member, wire, head + _lp(body))
                held, rest = body[NONCE + HASH : NONCE + HASH + 2], body[NONCE + HASH + 2 :]
                if body[:NONCE] != nonce or len(rest) != int.from_bytes(held) * HELD:
                    raise VerificationError(f"{member.name} answered another request")
                if body[NONCE : NONCE + HASH] == policy.approvals_hash:
                    parts = [rest[at + HASH : at + HELD] for at in range(0, len(rest), HELD)]
                    statuses[member.name] = ", ".join(
                        f"epoch {int.from_bytes(part[:8])} {STATES.get(part[8], '?')} "
                        f"({'backed up' if part[9] else 'no backup'})"
                        for part in parts
                    )
            if member.name not in statuses:
                wrong.append(member.name)
        if wrong:
            raise VerificationError(
                f"no status with the approval rules of the policy from: {', '.join(wrong)}"
            )
        return statuses


def _statement(kind: str, policy: Policy, sender: int, body: bytes, *, session: bytes, base: bytes) -> bytes:
    """Encode the signed bytes of an envelope for all receivers."""
    head = b"THESMPC-v1.1-envelope" + _lp(kind.encode()) + session
    head += _lp(policy.key_id.encode()) + _lp(policy.suite_id.encode()) + policy.hash()
    return head + _number(sender) + _number(0) + base + _lp(body)


class ToolVerifier:
    """Verifies with the program `smpc-verify`. An error of the program counts as a failed check."""

    def __init__(self, program: str | Path) -> None:
        self._program = str(program)

    def _run(self, files: dict[str, str], *arguments: str, stdin: str = "") -> str:
        with tempfile.TemporaryDirectory() as directory:
            for name, text in files.items():
                (Path(directory) / name).write_text(text, encoding="utf-8")
            try:
                result = subprocess.run(
                    [self._program, *arguments],
                    input=stdin, capture_output=True, text=True, check=False, timeout=60, cwd=directory,
                )  # fmt: skip
            except (OSError, subprocess.TimeoutExpired) as error:
                raise VerificationError(f"{self._program} did not run: {error}") from error
        if result.returncode != 0:
            raise VerificationError((result.stderr.strip() + "\n" + result.stdout.strip()).strip())
        return result.stdout

    def record(self, policy: Policy, record: Mapping[str, Any]) -> None:
        files = {"policy.toml": policy.text, "record.json": json.dumps(dict(record))}
        output = self._run(files, "group-key", "--policy", "policy.toml", "--record", "record.json")
        if output.strip() != record["group_key"]:
            raise VerificationError("the key record has another group key")

    def signature(self, key: Key, digest: bytes, payload: bytes) -> list[int]:
        output = self._run(
            {}, "signature", "--suite", key.suite_id, "--key-id", key.key_id, "--group-key", key.group_key.hex(),
            "--digest", digest.hex(), "--signature", "-", stdin=payload.hex(),
        )  # fmt: skip
        found = re.search(r"^Participants: ([\d, ]+)$", output, re.MULTILINE)
        return [int(participant) for participant in found[1].split(",")] if found else []

    def status(self, policy: Policy, nonce: bytes, envelopes: list[Any]) -> dict[str, str]:
        files = {"policy.toml": policy.text, "response.json": json.dumps({"signer_status": envelopes})}
        options = ("--policy", "policy.toml", "--nonce", nonce.hex(), "--response", "response.json")
        lines = self._run(files, "status", *options).splitlines()
        # The last line is the result for the whole group.
        found = [line.partition(": ") for line in lines[:-1]]
        return {name: text for name, _, text in found}
