"""One test or more for each finding of the outside review of version 1.1.1, F-01 to F-11.

Each test failed before the repair and names its finding. The unit tests for F-02, F-07 and F-11 of the Rust code are
in `crates/smpc-crypto/tests/cross.rs`.
"""

from __future__ import annotations

import copy
import json
import os
import secrets
import shutil
import sqlite3
import subprocess
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
import thesmpc
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from harness import (
    BIN,
    ApiError,
    Cluster,
    Coordinator,
    Driver,
    Node,
    Policy,
    RemoteSigner,
    generation_of,
    rejects,
    remote_group,
)
from reference import (
    FROST,
    HYBRID,
    JSON,
    NO_BASE,
    PQ,
    Approver,
    Envelope,
    Identity,
    Round1,
    Signer,
    State,
    lp,
    package_hash,
    sha512,
    u16,
)
from test_backup import MAGIC, SIGN2, lose_disk, restore
from test_first_slice import with_foreign_signer
from test_sdk import VERIFIERS, Start, refused, start
from test_tools import remote_customer

__all__ = ["start"]

DIGEST = sha512(b"a message")
ML_DSA_KEY = 1952
#: How far the clock of an approver can be ahead. SPEC.md REQ-AUTH-028
SKEW = 60


# F-01: a bad ML-DSA-65 key in Round 1


class BadKeySigner(Signer):
    """Sends something else than an ML-DSA-65 public key."""

    bad = b""

    def round1_body(self, *, refresh: bool) -> Round1:
        return replace(super().round1_body(refresh=refresh), ml_dsa=self.bad)


@pytest.mark.parametrize("suite", [PQ, HYBRID])
def test_f01_a_bad_ml_dsa_key_names_its_sender(cluster: Cluster, suite: str) -> None:
    """F-01, REQ-CRYP-019, REQ-DKG-050: the creation ends in Round 2, and the `key_id` stays usable."""
    coordinator, foreign = with_foreign_signer(cluster, suite, BadKeySigner)
    assert isinstance(foreign, BadKeySigner)
    good = foreign.identity.public()[1]
    # The last one is a second encoding of a good key, which the library accepts but the protocol does not.
    info = foreign.identity.ml_dsa_65.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    for bad in (b"evil", good[:-1], good + b"\0", info):
        foreign.bad = bad
        session = os.urandom(32)
        head = {"session_id": session.hex(), **coordinator.fixed()}
        request = coordinator.round1_request(session)
        first = [m.call("/internal/init/round1", request)["envelope"] for m in coordinator.members]
        for node in cluster.nodes:
            body = {**head, "envelopes": first}
            error = rejects("ERR_DKG_ABORTED", 502, node.call, "/internal/init/round2", body)
            assert error["offending_participant"] == 3
            rejects("ERR_KEY_NOT_FOUND", 404, node.status, "key-1")
    # The control: the same participant with a real key.
    honest = Signer(cluster.group, 3, foreign.identity)
    generation = Coordinator(cluster.group, [*cluster.nodes, honest]).create()
    assert cluster.nodes[0].states("key-1")[generation][1] == "ACTIVE"


def test_f01_the_owner_of_a_copied_key_names_the_copy(cluster: Cluster) -> None:
    """F-01, REQ-DKG-049: the session ends in Round 2, and the node whose key was copied knows who did it."""
    coordinator, foreign = with_foreign_signer(cluster, PQ, BadKeySigner)
    assert isinstance(foreign, BadKeySigner)
    session = os.urandom(32)
    head = {"session_id": session.hex(), **coordinator.fixed()}
    request = coordinator.round1_request(session)
    first = [node.call("/internal/init/round1", request)["envelope"] for node in cluster.nodes]
    foreign.bad = Round1.decode(Envelope.decode(first[0]).body).ml_dsa
    first.append(foreign.call("/internal/init/round1", request)["envelope"])
    for node, offender in zip(cluster.nodes, (3, None), strict=True):
        body = {**head, "envelopes": first}
        error = rejects("ERR_DKG_ABORTED", 502, node.call, "/internal/init/round2", body)
        assert error["offending_participant"] == offender


# F-02: a used token after a restore


def test_f02_a_used_token_stays_used_after_a_restore(cluster: Cluster) -> None:
    """F-02, REQ-BKP-007: the clock of the approver was ahead, and the backup does not contain the used tokens."""
    coordinator = cluster.prepare(PQ, 2, 2)
    generation = coordinator.create()
    node = cluster.nodes[0]
    backup = node.backup()

    def sign(token: str) -> JSON:
        body = coordinator.round2_request(secrets.token_hex(32), generation, [], DIGEST, [token])
        return node.call(SIGN2, body)

    now = int(time.time())
    used = [cluster.token(DIGEST, iat=now + ahead) for ahead in (1, 30, SKEW - 2)]
    for token in used:
        assert sign(token)["pq_signature"]
        rejects("ERR_AUTH_TOKEN_REPLAYED", 409, sign, token)
    lose_disk(node)
    restore(node, *backup)
    for token in used:
        rejects("ERR_AUTH_TOKEN_INVALID", 403, sign, token)
    # The control: no node can have accepted this token before the restore.
    time.sleep(1.1)
    assert sign(cluster.token(DIGEST, iat=int(time.time()) + SKEW))["pq_signature"]


# F-03: one signer node that lies in its unsigned data


def statuses(remote: RemoteSigner, change: Callable[[JSON], JSON | None]) -> list[str]:
    """Let a participant change its key status. The result lists the paths that it was asked for."""
    asked: list[str] = []

    def answer(path: str, request: JSON) -> JSON:
        asked.append(path.partition("?")[0])
        value = remote.signer.call(path, request)
        if path.startswith("/internal/keys/"):
            # The participant returns its own lists, and a change must not reach its storage.
            value = copy.deepcopy(value)
            return change(value) or value
        return value

    remote.answer = answer  # type: ignore[method-assign]
    return asked


def lies(cluster: Cluster, liar: int) -> dict[str, Callable[[JSON], None]]:
    """Return changes to the statements that a participant sends beside its signed status."""
    signer = cluster.remotes[liar - 1].signer
    newest = max(signer.held.items(), key=lambda item: item[1].epoch)[0]
    own = next(one for one in map(Envelope.decode, signer.records[newest][0]) if one.sender == liar)
    identity = signer.identity
    bogus = replace(own, body=own.body[:-64] + bytes(64)).sign(identity)
    session = replace(own, session=bytes(32)).sign(identity)
    receiver = replace(own, receiver=1).sign(identity)
    # The right content in the name of node 2, but signed by the liar. It must not take the place of the real one.
    forged = replace(own, sender=2).sign(identity)

    def every(change: Callable[[JSON], None]) -> Callable[[JSON], None]:
        def run(status: JSON) -> None:
            for record in status["generations"]:
                change(record)

        return run

    def add(kind: str, wire: Any, at: int = 10_000) -> Callable[[JSON], None]:
        return every(lambda record: record[kind].insert(at, wire))

    activation = replace(own, kind="activation", session=bytes(32)).sign(identity)
    # The first one has the right lengths, so only its content is wrong. The second one is no envelope at all.
    malformed = {"signed": "00", "ed25519": "00" * 64, "ml_dsa_65": "00"}
    return {
        "malformed first": add("confirmations", malformed, 0),
        "malformed last": add("confirmations", malformed),
        "malformed activation": add("activations", malformed),
        "unreadable": add("confirmations", {"signed": "00", "ed25519": "00", "ml_dsa_65": "00"}),
        "forged sender": add("confirmations", forged, 0),
        "other generation": add("confirmations", bogus),
        "other session": add("confirmations", session),
        "other receiver": add("confirmations", receiver),
        "other activation": add("activations", activation),
        "other group key": every(lambda record: record.update(group_key="00" * 32)),
        "newest epoch": every(lambda record: record.update(key_epoch=2**63)),
        "many records": lambda status: status["generations"].extend(status["generations"] * 300),
        "no records": lambda status: status["generations"].clear(),
    }


LIES = (
    "malformed first", "malformed last", "malformed activation", "unreadable", "forged sender", "other generation",
    "other session", "other receiver", "other activation", "other group key", "newest epoch", "many records",
    "no records",
)  # fmt: skip
#: `import` needs all nodes. Nobody can read the first answer. The second one keeps back an activation statement that no
#: other node has. No program can repair this, and docs/limits.md says so.
WITHHELD = {"unreadable": "ERR_SIGNERS_UNAVAILABLE", "no records": "ERR_KEY_NOT_ACTIVE"}


@pytest.mark.parametrize("liar", [1, 3])
@pytest.mark.parametrize("lie", LIES)
def test_f03_one_signer_cannot_stop_the_tool(cluster: Cluster, lie: str, liar: int) -> None:
    """F-03, REQ-REFR-030: two of three signer nodes are honest, so signing continues."""
    home = remote_customer(cluster, 3)
    statuses(cluster.remotes[liar - 1], lies(cluster, liar)[lie])
    begin = time.monotonic()
    answer = home.sign(cluster.token(DIGEST), "--without", f"signer-{liar}")
    assert liar not in answer["participant_ids"]
    assert len(home.sign(cluster.token(DIGEST))["participant_ids"]) == 2
    assert time.monotonic() - begin < 15


@pytest.mark.parametrize("liar", [1, 3])
def test_f03_one_signer_cannot_hide_the_statements_of_the_others(cluster: Cluster, liar: int) -> None:
    """F-03, REQ-REFR-030: import, settle, refresh and purge skip what a participant invents."""
    driver, created = remote_group(cluster, FROST)
    remote = cluster.remotes[liar - 1]
    for name, change in lies(cluster, liar).items():
        statuses(remote, change)
        if name in WITHHELD:
            assert driver.fail("import")["error_code"] == WITHHELD[name]
        else:
            assert driver.run("import")["generation"] == created["generation"], name
    # A refresh that stopped before its commit step becomes active, although one participant adds a bad statement.
    driver.run("refresh", {"SMPC_TEST_STOP": "save"}, code=3)
    for name in ("malformed first", "other session"):
        statuses(remote, lies(cluster, liar)[name])
    new = driver.run("import")
    assert (new["key_epoch"], new["group_key"]) == (2, created["group_key"])


def test_f03_a_left_out_signer_gets_no_request(cluster: Cluster) -> None:
    """F-03, REQ-TOOL-014: a node that hangs cannot delay the tool, and a wrong name stops it before any request."""
    home = remote_customer(cluster, 3)
    asked = [statuses(remote, lambda _: None) for remote in cluster.remotes]

    def hang(status: JSON) -> None:
        time.sleep(30)
        status.clear()

    asked[0] = statuses(cluster.remotes[0], hang)
    begin = time.monotonic()
    answer = home.sign(cluster.token(DIGEST), "--without", "signer-1")
    assert (answer["participant_ids"], asked[0]) == ([2, 3], [])
    assert time.monotonic() - begin < 10
    asked[1].clear()
    _, error = home.sign(cluster.token(DIGEST), "--without", "signer-9", code=1)
    assert "the policy has no signer node signer-9" in error
    assert asked[0] == asked[1] == []


def test_f03_a_repair_trusts_only_the_agreement(cluster: Cluster) -> None:
    """F-03, REQ-REFR-015, 030: the epoch in one status does not decide which step the honest nodes run."""
    cluster.prepare(FROST, 2, 2, start=False)
    identities = [Identity() for _ in range(3)]
    cluster.group.roster = [identity.public() for identity in identities]
    for number, identity in enumerate(identities, 1):
        signer = Signer(cluster.group, number, identity)
        cluster.remotes.append(RemoteSigner(cluster.directory, f"signer-{number}", signer))
    cluster.nodes = []
    driver = Driver(cluster)
    driver.run("create", {"SMPC_TEST_STOP": "save"}, code=3)
    asked = [statuses(remote, lambda _: None) for remote in cluster.remotes]
    (held,) = cluster.remotes[2].signer.held.values()
    held.epoch = 2
    driver._run("settle", None, 0, None)  # noqa: SLF001
    for paths in asked[:2]:
        assert "/internal/init/commit" in paths
        assert "/internal/refresh/commit" not in paths


# F-04: the session of a hybrid signature


@pytest.mark.parametrize("verifier", VERIFIERS)
def test_f04_the_session_of_a_hybrid_signature_is_proved(
    start: Start, cluster: Cluster, verifier: str
) -> None:
    """F-04, REQ-TOOL-015: the answer names the session that both signatures contain, or it is refused."""
    api, client, policy = start(HYBRID, verifier)
    key = client.create_key(policy)

    def session(value: Any) -> Callable[[str, JSON], JSON]:
        return lambda _, answer: {
            **answer,
            "session_id": answer["signature_payload"][:64] if value == "own" else value,
        }

    api.change = session("own")
    good = client.sign(key, DIGEST, [cluster.token(DIGEST)])
    assert good.session_id == good.payload[:32].hex()
    for wrong in ("bb" * 32, "", None, 7, good.session_id.upper(), good.session_id[:-2]):
        api.change = session(wrong)
        refused(client.sign, key, DIGEST, [cluster.token(DIGEST)])


@pytest.mark.parametrize("suite", [FROST, PQ])
def test_f04_the_fields_of_a_signature_have_one_form(start: Start, cluster: Cluster, suite: str) -> None:
    """F-04, REQ-TOOL-015: in the other suites nobody can prove the session, but its format is checked."""
    api, client, policy = start(suite)
    key = client.create_key(policy)

    def signed(**change: Any) -> thesmpc.Signature:
        def edit(_: str, answer: JSON) -> JSON:
            if change.get("signature_payload") == "upper":
                return {**answer, "signature_payload": answer["signature_payload"].upper()}
            if change.get("signature_payload") == "spaces":
                return {
                    **answer,
                    "signature_payload": answer["signature_payload"][:2]
                    + " "
                    + answer["signature_payload"][2:],
                }
            return {**answer, **change}

        api.change = edit
        return client.sign(key, DIGEST, [cluster.token(DIGEST)])

    assert signed().session_id == "ab" * 32
    wrong: list[JSON] = [
        {"signature_payload": "upper"}, {"signature_payload": "spaces"}, {"signature_payload": None},
        {"session_id": "x"}, {"session_id": "ab" * 31}, {"generation": "x"}, {"generation": None},
        {"key_epoch": "1"}, {"key_epoch": 1.5}, {"key_epoch": True}, {"key_epoch": 0},
        {"participant_ids": ["1", "3"]}, {"participant_ids": 5}, {"participant_ids": [1.0, 3.0]},
        {"participant_ids": [3, 1]}, {"participant_ids": [1, 1]}, {"participant_ids": [0, 1]}, {"participant_ids": [1, 16]},
    ]  # fmt: skip
    for change in wrong:
        with pytest.raises(thesmpc.VerificationError):
            signed(**change)


# F-05: a connection after the time limit of a session


def slow(remote: RemoteSigner, path: str, seconds: float, times: int = 1) -> list[str]:
    """Let a participant answer the first requests for a path too late. The result lists the paths."""
    asked: list[str] = []

    def answer(where: str, request: JSON) -> JSON:
        asked.append(where)
        if where == path and asked.count(path) <= times:
            time.sleep(seconds)
        return remote.signer.call(where, request)

    remote.answer = answer  # type: ignore[method-assign,assignment]
    return asked


def test_f05_a_slow_signer_is_reachable_again(cluster: Cluster) -> None:
    """F-05, REQ-DKG-052: the next session of the same coordinator object asks the node again."""
    cluster.prepare(FROST, 2, 2, start=False)
    identities = [Identity() for _ in range(2)]
    cluster.group.roster = [identity.public() for identity in identities]
    for number, identity in enumerate(identities, 1):
        signer = Signer(cluster.group, number, identity)
        cluster.remotes.append(RemoteSigner(cluster.directory, f"signer-{number}", signer))
    cluster.nodes = []
    slow(cluster.remotes[1], "/internal/init/round1", 4)
    record = Driver(cluster).run("create-again", {"SMPC_TEST_KEY_LIMIT": "2"})
    assert record["key_epoch"] == 1


def test_f05_a_slow_signer_gets_the_abort(cluster: Cluster) -> None:
    """F-05, REQ-SIGN-050: the node that was busy at the time limit gets the abort request too."""
    driver, _ = remote_group(cluster, FROST)
    asked = [slow(remote, "", 0) for remote in cluster.remotes]
    asked[1] = slow(cluster.remotes[1], SIGN2, 6)
    request = driver.sign(DIGEST, [cluster.token(DIGEST)], [1, 2])
    result = driver._run("sign", {"SMPC_TEST_SIGN_LIMIT": "2"}, 1, request)  # noqa: SLF001
    assert json.loads(result.stderr)["error_code"] == "ERR_SESSION_TIMEOUT"
    for paths in asked[:2]:
        assert paths[-1] == "/internal/sign/abort"
    assert "/internal/sign/abort" not in asked[2]


# F-06: the policy file in Python and in Rust


def test_f06_both_names_of_ed25519_give_one_hash(start: Start, cluster: Cluster) -> None:
    """F-06, REQ-AUTH-002, 031: a policy with `EdDSA` is the same policy."""
    cluster.approver = Approver("alice", Ed25519PrivateKey.generate())
    _, client, policy = start(FROST)
    client.create_key(policy)
    text = cluster.policy.text()
    other = text.replace('alg = "Ed25519"', 'alg = "EdDSA"')
    assert text != other
    for node in cluster.nodes:
        (node.policies / "key-1.toml").write_text(other)
        node.stop()
        node.start()
    for one in (text, other):
        assert thesmpc.Policy.parse(one).approvals_hash == policy.approvals_hash
        assert set(client.signer_status(thesmpc.Policy.parse(one))) == {"signer-1", "signer-2", "signer-3"}


def policy_changes(cluster: Cluster) -> list[tuple[str, bool]]:
    """Return policy texts, and whether a program may accept them."""
    good = cluster.policy.text()
    alice, bob = cluster.policy.approvers
    body, approvers = good[: good.index("[[approver]]")], good[good.index("[[approver]]") :]
    required = "required_approvals = 2"
    rate = f"{required}\nrate_limit = {{ count = 1, window_seconds = 60 }}"
    lifetime = f"{required}\nmax_token_lifetime_seconds = "
    name = 'service_name = "smpc-test"'
    replaced = {
        rate: True, rate.replace("60", "0"): False, rate.replace("= 1,", "= 0,"): False,
        rate.replace("60", "4294967296"): False, rate.replace("60 }", "60, x = 1 }"): False,
        rate.replace("60", "true"): False, f"{required}\nrate_limit = 5": False,
        f"{lifetime}1": True, f"{lifetime}0": False, f"{lifetime}-1": False, f'{lifetime}"5"': False,
        "required_approvals = 1": True, "required_approvals = 0": False, "required_approvals = 3": False,
        "required_approvals = 9": False, "required_approvals = -1": False, 'required_approvals = "2"': False,
        "required_approvals = true": False, "": False, f"{required}\nunknown = 1": False,
    }  # fmt: skip
    changes = [(good, True)] + [(good.replace(required, new), valid) for new, valid in replaced.items()]
    changes += [
        (good.replace(name, f'service_name = "{"x" * 128}"'), True),
        (good.replace(name, f'service_name = "{"x" * 129}"'), False),
        (good.replace(name, 'service_name = ""'), False),
        (good.replace(name, ""), False),
        (good.replace(name, "service_name = 5"), False),
        (good.replace('alg = "ML-DSA-65"', 'alg = "EdDSA"', 1), False),
        (good.replace('alg = "ML-DSA-65"', 'alg = "RS256"', 1), False),
        (good.replace('alg = "ML-DSA-65"', 'alg = "ml-dsa-65"', 1), False),
        (good.replace('iss = "bob"', 'iss = "alice"'), False),
        (good.replace('iss = "bob"', 'iss = ""'), False),
        (good.replace('iss = "bob"', f'iss = "{"b" * 128}"'), True),
        (good.replace('iss = "bob"', f'iss = "{"b" * 129}"'), False),
        (good.replace(bob.public().hex(), alice.public().hex()), False),
        (good.replace(bob.public().hex(), bob.public().hex()[:-2]), False),
        (good.replace(bob.public().hex(), bob.public().hex().upper()), False),
        (good.replace('iss = "bob"', 'iss = "bob"\nextra = 1'), False),
        (good.replace('name = "signer-1"', 'name = "signer-1"\nextra = 1'), False),
        (good.replace("t = 2", "t = true"), False),
        (good.replace('name = "signer-1"', "name = 5"), False),
        (body, False),
        # The order of the approvers has no meaning.
        (body + "[[approver]]" + approvers.split("[[approver]]")[2] + "\n[[approver]]" + approvers.split("[[approver]]")[1], True),
    ]  # fmt: skip
    return changes


@pytest.mark.parametrize("suite", [FROST, HYBRID])
def test_f06_python_and_rust_accept_the_same_policies(cluster: Cluster, tmp_path: Path, suite: str) -> None:
    """F-06, REQ-TOOL-016: the client refuses each approval setting that a signer node refuses."""
    cluster.prepare(suite, 2, 2, approvers=[cluster.approver, Approver("bob")], required=2, start=False)
    file, missing = tmp_path / "policy.toml", tmp_path / "no-record"
    for text, valid in policy_changes(cluster):
        file.write_text(text)
        command = [str(BIN / "smpc-verify"), "group-key", "--policy", str(file), "--record", str(missing)]
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        # The program reads the policy first, so an error about the record means that the policy is valid.
        assert (str(missing) in result.stderr) == valid, (text[:400], result.stderr)
        if valid:
            thesmpc.Policy.parse(text)
        else:
            with pytest.raises(thesmpc.ConfigurationError):
                thesmpc.Policy.parse(text)


# F-07: a group key that somebody supplies


@pytest.mark.parametrize("suite", [PQ, HYBRID])
def test_f07_a_damaged_group_key_verifies_nothing(start: Start, cluster: Cluster, suite: str) -> None:
    """F-07, REQ-CRYP-020: the signature is good, and only the list of keys is wrong."""
    _, client, policy = start(suite)
    key = client.create_key(policy)
    # A damaged last entry must be noticed too if the last participant did not sign.
    payloads = {
        tuple(quorum): cluster.coordinator.sign(key.generation, quorum, DIGEST, [cluster.token(DIGEST)])
        for quorum in ([1, 3], [1, 2])
    }
    head = 32 if suite == HYBRID else 0
    point, rest = key.group_key[:head], key.group_key[head:]
    size, entries = 2 + ML_DSA_KEY, rest[4:]
    one, two, three = (entries[at * size : (at + 1) * size] for at in range(3))
    sizes = rest[:4]
    wrong = {
        "truncated": point + sizes + one + two + three[:2],
        "one byte short": point + sizes + entries[:-1],
        "one byte more": point + sizes + entries + b"\0",
        "one more entry": point + sizes + entries + u16(4) + three[2:],
        "repeated number": point + u16(2) + u16(3) + one + u16(1) + three[2:] + three,
        "repeated number at the end": point + sizes + entries + one,
        "repeated key": point + sizes + one + u16(2) + three[2:] + three,
        "wrong order": point + sizes + two + one + three,
        "fewer members": point + u16(2) + u16(2) + entries,
        "threshold of one": point + u16(1) + sizes[2:] + entries,
        "empty": b"",
    }
    for verifier in (make() for make in VERIFIERS.values()):
        for quorum, payload in payloads.items():
            assert verifier.signature(key, DIGEST, payload) == list(quorum)
            for name, bad in wrong.items():
                with pytest.raises(thesmpc.VerificationError):
                    pytest.fail(f"{name}: {verifier.signature(replace(key, group_key=bad), DIGEST, payload)}")


@pytest.mark.parametrize("suite", [PQ, HYBRID])
def test_f07_one_key_is_not_a_quorum(suite: str) -> None:
    """F-07, REQ-CRYP-020: two entries with one key would count the signature of one participant twice."""
    identity, frost = Identity(), Ed25519PrivateKey.generate()
    public, other = identity.public()[1], Identity().public()[1]
    session = os.urandom(32) if suite == HYBRID else b""
    data = b"THESMPC-v1.1-sign" + lp(suite.encode()) + lp(b"key-1") + lp(DIGEST)
    data += lp(session) if suite == HYBRID else b""
    signature = identity.ml_dsa_65.sign(data)
    point = frost.public_key().public_bytes_raw() if suite == HYBRID else b""
    payload = session + (frost.sign(data) if suite == HYBRID else b"")
    payload += u16(2) + u16(1) + signature + u16(2) + signature
    group_key = point + u16(2) + u16(3) + u16(1) + public + u16(2) + public + u16(3) + other
    key = thesmpc.Key("key-1", suite, group_key, 1, "00" * 64, {})
    for verifier in (make() for make in VERIFIERS.values()):
        refused(verifier.signature, key, DIGEST, payload)


@pytest.mark.parametrize("suite", [FROST, PQ, HYBRID])
def test_f07_the_parts_of_a_key_record_must_agree(cluster: Cluster, suite: str) -> None:
    """F-07, REQ-TOOL-011: even statements of all signer nodes prove no public data that contradicts itself."""
    _, record = remote_group(cluster, suite, 2)
    policy = thesmpc.Policy.parse(Policy(cluster.group, [cluster.approver]).text())
    shares = {int(number): bytes.fromhex(share) for number, share in record["verifying_shares"].items()}
    group_key, generation = bytes.fromhex(record["group_key"]), bytes.fromhex(record["generation"])

    def signed(group_key: bytes, shares: dict[int, bytes]) -> JSON:
        body = State(1, sha512(group_key), package_hash(2, 2, shares), generation).encode()
        made: JSON = {}
        for name in ("confirmations", "activations"):
            made[name] = [
                replace(Envelope.decode(wire), body=body).sign(remote.signer.identity)
                for wire, remote in zip(record[name], cluster.remotes, strict=True)
            ]
        listed = {str(number): share.hex() for number, share in shares.items()}
        return {**record, **made, "group_key": group_key.hex(), "verifying_shares": listed}

    wrong = [
        (group_key + b"\0", shares), (group_key[:-1], shares), (b"", shares),
        (group_key, {**shares, 2: shares[2] + b"\0"}), (group_key, {**shares, 2: shares[2][:-1]}),
        (group_key, {1: b"", 2: b""}),
    ]  # fmt: skip
    if suite != FROST:
        # Both shares have the ML-DSA-65 key of participant 1, and then the keys stand in the wrong order.
        first, second = shares[1][-ML_DSA_KEY:], shares[2][-ML_DSA_KEY:]
        head = group_key[: -2 * (2 + ML_DSA_KEY)]
        same = head + u16(1) + first + u16(2) + first
        swapped = head + u16(1) + second + u16(2) + first
        wrong += [(same, {**shares, 2: shares[2][:-ML_DSA_KEY] + first}), (swapped, shares), (same, shares)]
    for verifier in (make() for make in VERIFIERS.values()):
        thesmpc.verify_key(policy, signed(group_key, shares), verifier)
        for bad_key, bad_shares in wrong:
            refused(thesmpc.verify_key, policy, signed(bad_key, bad_shares), verifier)


# F-08: who a complaint names


def test_f08_a_complaint_belongs_to_its_session_and_sender(cluster: Cluster) -> None:
    """F-08, REQ-DKG-051: a statement that does not fit names the node that sent it, and nobody else."""
    driver, _ = remote_group(cluster, FROST)
    liar = cluster.remotes[2]
    mail: list[JSON] = []

    def answer_with(make: Callable[[], JSON | None]) -> None:
        def finalize(path: str, request: JSON) -> JSON:
            if path != "/internal/refresh/finalize":
                return liar.signer.call(path, request)
            mail[:] = request["envelopes"]
            return {"confirmation": None, "complaint": make()}

        liar.answer = finalize  # type: ignore[method-assign]

    def evidence(accused: int) -> bytes:
        return next(
            sha512(Envelope.decode(wire).signed()) for wire in mail if Envelope.decode(wire).sender == accused
        )

    def complaint(accused: int, proof: bytes | None = None, by: int = 3, **change: Any) -> JSON:
        body = u16(accused) + (evidence(accused) if proof is None else proof)
        envelope = replace(liar.signer.envelope("complaint", body), sender=by, **change)
        return envelope.sign(cluster.remotes[by - 1].signer.identity)

    # A complaint that fits is a dispute between two participants.
    for accused in (1, 2):
        answer_with(lambda accused=accused: complaint(accused))  # type: ignore[misc]
        error = driver.fail("refresh")
        assert (error["error_code"], error["offending_participant"]) == ("ERR_REFRESH_ABORTED", None)
        assert error["disputed_participants"] == [3, accused]
    other = bytes(64)
    wrong: list[Callable[[], JSON | None]] = [
        lambda: complaint(2, by=1),
        lambda: complaint(1, session=bytes(32)),
        lambda: complaint(1, base=NO_BASE),
        lambda: complaint(1, receiver=1),
        lambda: complaint(1, kind="confirmation"),
        lambda: complaint(1, other),
        lambda: complaint(0, other),
        lambda: complaint(3, other),
        lambda: complaint(4, other),
        lambda: complaint(65535, other),
        lambda: {"signed": "00", "ed25519": "00" * 64, "ml_dsa_65": "00"},
        lambda: None,
    ]
    for number, make in enumerate(wrong):
        answer_with(make)
        error = driver.fail("refresh")
        found = (error["error_code"], error["offending_participant"], error["disputed_participants"])
        assert found == ("ERR_REFRESH_ABORTED", 3, []), number


@pytest.mark.parametrize("step", ["round1", "round2", "finalize", "commit"])
def test_f08_a_statement_that_does_not_fit_names_its_sender(cluster: Cluster, step: str) -> None:
    """F-08, REQ-DKG-051: the coordinator checks each statement before it blames nobody or somebody else."""
    driver, _ = remote_group(cluster, FROST)
    liar = cluster.remotes[1]
    field = {"finalize": "confirmation"}.get(step, "envelope")

    def spoil(wire: JSON) -> JSON:
        return replace(Envelope.decode(wire), session=bytes(32)).sign(liar.signer.identity)

    def answer(path: str, request: JSON) -> JSON:
        value = liar.signer.call(path, request)
        if path != f"/internal/refresh/{step}":
            return value
        if step == "round2":
            return {"envelopes": [value["envelopes"][0], spoil(value["envelopes"][1])]}
        return {**value, field: spoil(value[field])}

    liar.answer = answer  # type: ignore[method-assign]
    error = driver.fail("refresh")
    found = (error["error_code"], error["offending_participant"], error["disputed_participants"])
    assert found == ("ERR_REFRESH_ABORTED", 2, [])


# F-09: a second creation while the first one can still complete


def test_f09_a_second_creation_waits_for_the_first_one(new_cluster: Callable[..., Cluster]) -> None:
    """F-09, REQ-ARCH-013: without this rule two creations at the same time can use up the `key_id` for ever.

    The first creation is finished everywhere and activated at one node. If the other nodes replaced its share now,
    then they could never activate it, and the first node would refuse every other creation.
    """
    cluster = new_cluster("smpc-signer-test")
    coordinator = cluster.prepare(FROST, 2, 2, start=False)
    for node in cluster.nodes:
        node.start({"SMPC_TEST_KEY_SECONDS": "3"})
    first = coordinator.new_generation()
    request = coordinator.round1_request(os.urandom(32))
    for node in cluster.nodes:
        rejects("ERR_KEY_EXISTS", 409, node.call, "/internal/init/round1", request)
    coordinator.commit(first)
    for node in cluster.nodes:
        assert node.states("key-1") == {generation_of(first): (1, "ACTIVE", False)}


def test_f09_a_failed_creation_can_be_repeated(new_cluster: Callable[..., Cluster]) -> None:
    """F-09, REQ-ARCH-013: after the time of the first session, the second creation replaces its share."""
    cluster = new_cluster("smpc-signer-test")
    coordinator = cluster.prepare(FROST, 2, 2, start=False)
    for node in cluster.nodes:
        node.start({"SMPC_TEST_KEY_SECONDS": "2"})
    first = generation_of(coordinator.new_generation())
    time.sleep(2.1)
    second = coordinator.create()
    assert first != second
    for node in cluster.nodes:
        assert node.states("key-1") == {second: (1, "ACTIVE", False)}


# F-10: the certificate and its private key


def certificates(node: Node) -> dict[str, bytes]:
    """Read the stored certificates and private keys of a node with code that shares nothing with the product."""
    vault = AESGCM(bytes.fromhex(node.credential.read_text()))
    with sqlite3.connect(node.data / "signer.db") as db:
        found: dict[str, bytes] = dict(db.execute("SELECT name, value FROM meta WHERE name LIKE '%tls%'"))
    for name in ("tls-key", "next-tls-key"):
        if name in found:
            found[name] = vault.decrypt(found[name][:12], found[name][12:], bound(name))
    return found


def bound(kind: str) -> bytes:
    return b"THESMPC-v1.1-storage" + lp(kind.encode()) + lp(b"") + bytes(64)


def matches(certificate: bytes, key: bytes) -> bool:
    private = serialization.load_der_private_key(key, None)
    return private.public_key() == x509.load_der_x509_certificate(certificate).public_key()


def open_backup(path: Path, key: str) -> JSON:
    data = path.read_bytes()[len(MAGIC) :]
    content: JSON = json.loads(AESGCM(bytes.fromhex(key)).decrypt(data[:12], data[12:], MAGIC))
    return content


def test_f10_a_backup_reads_one_state(cluster: Cluster) -> None:
    """F-10, REQ-BKP-014: a certificate rotation that ends during the backup is in the file completely."""
    cluster.prepare(FROST, 2, 2).create()
    node = cluster.nodes[0]
    node.run("rotate-cert", "--bundle", str(node.directory / "next.json"))
    new = certificates(node)
    vault = AESGCM(bytes.fromhex(node.credential.read_text()))
    nonce = os.urandom(12)
    sealed = nonce + vault.encrypt(nonce, new["next-tls-key"], bound("tls-key"))
    with ThreadPoolExecutor(1) as pool:
        db = sqlite3.connect(node.data / "signer.db", isolation_level=None)
        db.execute("BEGIN IMMEDIATE")
        running = pool.submit(node.backup)
        time.sleep(1.5)
        db.execute("UPDATE meta SET value = ? WHERE name = 'tls-key'", (sealed,))
        db.execute("UPDATE meta SET value = ? WHERE name = 'tls-certificate'", (new["next-tls-certificate"],))
        db.execute("COMMIT")
        db.close()
        content = open_backup(*running.result())
    assert content["tls_certificate"] == new["next-tls-certificate"].hex()
    assert content["tls_key"] == new["next-tls-key"].hex()


def test_f10_a_restore_checks_the_certificate(cluster: Cluster) -> None:
    """F-10, REQ-BKP-015: a file whose certificate and private key do not match leaves nothing behind."""
    cluster.prepare(FROST, 2, 2).create()
    node, other = cluster.nodes
    path, key = node.backup()
    good, content, foreign = path.read_bytes(), open_backup(path, key), open_backup(*other.backup())
    lose_disk(node)
    for change in (
        {"tls_key": foreign["tls_key"]},
        {"tls_certificate": foreign["tls_certificate"]},
        {"tls_key": "00" * 48},
        {"tls_certificate": "00"},
    ):
        nonce = os.urandom(12)
        plain = json.dumps({**content, **change}).encode()
        path.write_bytes(MAGIC + nonce + AESGCM(bytes.fromhex(key)).encrypt(nonce, plain, MAGIC))
        result = node.run("restore", "--input", str(path), stdin=key + "\n", check=False)
        assert (result.returncode, list(node.data.iterdir())) == (1, []), change
    path.write_bytes(good)
    restore(node, path, key)
    assert node.status("key-1")


def test_f10_a_failed_rotation_changes_nothing(cluster: Cluster) -> None:
    """F-10, REQ-SEC-034: the new certificate, its key and the bundle file exist together or not at all."""
    cluster.prepare(FROST, 2, 2)
    node = cluster.nodes[0]
    node.stop()
    bundle = node.directory / "next.json"
    before = certificates(node)
    for name in ("next-tls-certificate", "next-tls-key"):
        with sqlite3.connect(node.data / "signer.db") as db:
            condition = f"WHEN NEW.name = '{name}' BEGIN SELECT RAISE(ABORT, 'no space'); END"
            db.execute(f"CREATE TRIGGER fault BEFORE INSERT ON meta {condition}")
        assert node.run("rotate-cert", "--bundle", str(bundle), check=False).returncode == 1
        assert (certificates(node), bundle.exists()) == (before, False), name
        with sqlite3.connect(node.data / "signer.db") as db:
            db.execute("DROP TRIGGER fault")
    node.run("rotate-cert", "--bundle", str(bundle))
    ready = certificates(node)
    assert matches(ready["next-tls-certificate"], ready["next-tls-key"])
    assert json.loads(bundle.read_text())["tls_sha512"] == sha512(ready["next-tls-certificate"]).hex()
    # The operator repeats the command by mistake. The bundle that was sent out must stay valid.
    assert node.run("rotate-cert", "--bundle", str(bundle), check=False).returncode == 1
    assert certificates(node) == ready
    node.run("rotate-cert", "--activate")
    assert certificates(node)["tls-certificate"] == ready["next-tls-certificate"]


# F-11: smaller defects


def test_f11_a_token_has_a_sensible_time(cluster: Cluster) -> None:
    """F-11 item 1, REQ-AUTH-033"""
    coordinator = cluster.prepare(PQ, 2, 2)
    generation = coordinator.create()
    now = int(time.time())

    def sign(iat: int, exp: int) -> JSON:
        token = cluster.token(DIGEST, iat=iat, exp=exp)
        body = coordinator.round2_request(secrets.token_hex(32), generation, [], DIGEST, [token])
        return cluster.nodes[0].call(SIGN2, body)

    # The last one has a permitted lifetime, but too much of it is left.
    wrong = (
        (now + 50, now + 20),
        (now + 30, now + 30),
        (now - 86400 * 365, now + 60),
        (now + 50, now + 86440),
    )
    for iat, exp in wrong:
        rejects("ERR_AUTH_TOKEN_INVALID", 403, sign, iat, exp)
    for iat, exp in ((now + 20, now + 50), (now - 86400 + 60, now + 60)):
        assert sign(iat, exp)["pq_signature"]


def test_f11_a_failed_refresh_has_its_own_code(cluster: Cluster) -> None:
    """F-11 item 2: the last step of a refresh finds no public data that proves the new key."""
    driver, _ = remote_group(cluster, FROST)
    for remote in cluster.remotes:

        def hide(status: JSON) -> None:
            for record in status["generations"]:
                if record["key_epoch"] == 2:
                    record["group_key"] = "00" * 32

        statuses(remote, hide)
    assert driver.fail("refresh")["error_code"] == "ERR_REFRESH_ABORTED"


def test_f11_a_repair_sends_each_commit_once(cluster: Cluster) -> None:
    """F-11 item 3, REQ-REFR-015: two generations of one epoch, and one of them waits for its activation"""
    driver, _ = remote_group(cluster, FROST)
    driver.run("refresh")
    driver.run("refresh", {"SMPC_TEST_STOP": "save"}, code=3)
    asked = []
    for remote in cluster.remotes:
        for held in remote.signer.held.values():
            held.epoch = min(held.epoch, 2)
        asked.append(statuses(remote, lambda _: None))
    driver._run("settle", None, 0, None)  # noqa: SLF001
    for paths in asked:
        assert paths.count("/internal/refresh/commit") == 1


def test_f11_the_client_accepts_every_error_answer(start: Start) -> None:
    """F-11 item 4: a hostile coordinator can only cause the documented exceptions."""
    api, client, policy = start(FROST)
    fields: JSON = {"error_code": "ERR_INTERNAL", "offending_participant": None, "session_id": None}
    seen: list[thesmpc.ApiError] = []
    for disputed in (42, "12", {"a": 1}, [None], [[1]], ["1"], [1.5], [True], [1, 2], None):

        def reject(_: str, __: JSON, disputed: Any = disputed) -> JSON:
            raise ApiError(502, {**fields, "disputed_participants": disputed})

        api.change = reject
        with pytest.raises(thesmpc.ApiError) as caught:
            client.key(policy)
        seen.append(caught.value)
    assert [error.disputed_participants for error in seen] == [()] * 8 + [(1, 2), ()]
    for field, value in (("offending_participant", [1]), ("session_id", {}), ("error_code", [])):

        def odd(_: str, __: JSON, field: str = field, value: Any = value) -> JSON:
            raise ApiError(502, {**fields, field: value})

        api.change = odd
        with pytest.raises(thesmpc.ApiError) as caught:
            client.key(policy)
        assert (caught.value.offending_participant, caught.value.session_id) == (None, None)


def test_f11_deep_json_is_not_an_answer(start: Start, monkeypatch: pytest.MonkeyPatch) -> None:
    """F-11 item 4, found in the search for the same class: the parser of Python can raise a `RecursionError`."""
    api, client, policy = start(FROST)
    client.create_key(policy)
    dumps = json.dumps
    monkeypatch.setattr(json, "dumps", lambda value: "[" * 200_000 if value == "deep" else dumps(value))
    api.change = lambda *_: "deep"  # type: ignore[assignment]
    with pytest.raises(thesmpc.ConnectionFailedError):
        client.key(policy)


@pytest.mark.parametrize("suite", [PQ, HYBRID])
def test_f11_a_policy_that_can_never_sign_is_refused(cluster: Cluster, tmp_path: Path, suite: str) -> None:
    """F-11 item 5, REQ-AUTH-034: only ML-DSA-65 approvers count for these suites."""
    classical = Approver("carol", Ed25519PrivateKey.generate())
    quantum = [Approver("alice"), Approver("bob")]
    file = tmp_path / "policies"
    cluster.prepare(suite, 2, 2, start=False)
    node = cluster.nodes[0]
    shutil.rmtree(node.policies)
    file.mkdir()
    for approvers, required, valid in (
        ([classical], 1, False),
        ([classical, quantum[0]], 2, False),
        ([classical, quantum[0]], 1, True),
        ([classical, *quantum], 2, True),
        ([classical, *quantum], 3, False),
    ):
        text = Policy(cluster.group, approvers, required).text()
        node.policies.mkdir(exist_ok=True)
        (node.policies / "key-1.toml").write_text(text)
        assert (node.run("check-policy", check=False).returncode == 0) == valid
        if valid:
            thesmpc.Policy.parse(text)
        else:
            with pytest.raises(thesmpc.ConfigurationError):
                thesmpc.Policy.parse(text)
    # The same approvers are enough for the classical suite.
    group = replace(cluster.group, suite=FROST)
    (node.policies / "key-1.toml").write_text(Policy(group, [classical], 1).text())
    node.run("check-policy")
