"""The client SDK against a coordinator that the test controls. The signer nodes behind it are real."""

from __future__ import annotations

import copy
import hashlib
import json
import re
import secrets
import ssl
import sys
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
import thesmpc
from harness import BIN, ApiError, Certificate, Cluster, JsonServer, Policy, remote_group
from reference import FROST, HYBRID, JSON, PQ, Approver, Envelope
from test_tools import create

SUITES = (FROST, PQ, HYBRID)
DIGEST = hashlib.sha512(b"a message").digest()
VERIFIERS: dict[str, Callable[[], thesmpc.Verifier]] = {
    "library": thesmpc.LibraryVerifier,
    "tool": lambda: thesmpc.ToolVerifier(BIN / "smpc-verify"),
}
Change = Callable[[str, JSON], JSON]


class PublicApi(JsonServer):
    """Runs the honest protocol with the signer nodes, and lets a test change each answer."""

    def __init__(self, cluster: Cluster) -> None:
        super().__init__(cluster.directory, "coordinator")
        self.cluster, self.requests = cluster, list[str]()
        self.change: Change = lambda _, answer: answer
        self.record: JSON = {}

    def answer(self, path: str, request: JSON) -> JSON:
        self.requests.append(path)
        return self.change(path, copy.deepcopy(self.honest(path, request)))

    def honest(self, path: str, request: JSON) -> JSON:
        cluster = self.cluster
        path, _, query = path.partition("?")
        if path == "/v1/keys/init":
            self.record = create(cluster.coordinator)
            return self.record
        if path == "/v1/keys/key-1" and not query:
            return self.record
        if path == "/v1/keys/key-1":
            statuses = [node.http("GET", f"/internal{path[3:]}?{query}")["status"] for node in cluster.nodes]
            return {**self.record, "signer_status": statuses}
        if path == "/v1/keys/key-1/sign":
            digest, tokens = bytes.fromhex(request["message_digest"]), request["approval_tokens"]
            payload = cluster.coordinator.sign(self.record["generation"], [1, 3], digest, tokens)
            facts = {name: self.record[name] for name in ("suite_id", "key_epoch", "generation")}
            # The payload of the hybrid suite starts with the session. The other suites do not prove it.
            session = payload[:32].hex() if cluster.group.suite == HYBRID else "ab" * 32
            return {
                **facts,
                "session_id": session,
                "signature_payload": payload.hex(),
                "participant_ids": [1, 3],
            }
        raise ApiError(404, {"error_code": "ERR_KEY_NOT_FOUND"})


@pytest.fixture
def start(cluster: Cluster) -> Callable[..., tuple[PublicApi, thesmpc.Client, thesmpc.Policy]]:
    def run(suite: str, verifier: str = "library") -> tuple[PublicApi, thesmpc.Client, thesmpc.Policy]:
        cluster.prepare(suite, 2, 3)
        api = PublicApi(cluster)
        pins = [api.bundle["tls_sha512"]]
        certificate = Certificate(cluster.directory, "sdk").path
        client = thesmpc.Client(
            api.address, fingerprints=pins, certificate=certificate, verifier=VERIFIERS[verifier]()
        )
        return api, client, thesmpc.Policy.parse(cluster.policy.text())

    return run


Start = Callable[..., tuple[PublicApi, thesmpc.Client, thesmpc.Policy]]


def flip(value: str, at: int = 0) -> str:
    """Change one bit of a byte field."""
    data = bytearray.fromhex(value)
    data[at] ^= 1
    return data.hex()


def refused(action: Callable[..., Any], *arguments: Any) -> str:
    with pytest.raises(thesmpc.VerificationError) as caught:
        action(*arguments)
    return str(caught.value)


@pytest.mark.parametrize("verifier", VERIFIERS)
@pytest.mark.parametrize("suite", SUITES)
def test_the_sdk_returns_only_proved_values(
    start: Start, cluster: Cluster, suite: str, verifier: str
) -> None:
    """REQ-TOOL-011: the honest answers pass, and each changed answer raises an error."""
    api, client, policy = start(suite, verifier)
    assert policy.hash() == cluster.group.policy_hash()
    key = client.create_key(policy)
    assert key.group_key.hex() == api.record["group_key"]
    assert client.key(policy) == key
    signature = client.sign(key, DIGEST, [cluster.token(DIGEST)])
    assert (signature.participant_ids, len(signature.payload) > 63) == ((1, 3), True)
    assert set(client.signer_status(policy)) == {"signer-1", "signer-2", "signer-3"}

    def with_answer(change: Change, action: Callable[..., Any], *arguments: Any) -> str:
        api.change = change
        message = refused(action, *arguments)
        api.change = lambda _, answer: answer
        return message

    other = copy.deepcopy(api.record)
    records: list[JSON] = [{name: flip(other[name])} for name in ("group_key", "generation", "policy_hash")]
    records += [
        {"key_epoch": 2},
        {"t": 3},
        {"n": 2},
        {"key_id": "key-2"},
        {"suite_id": "x"},
        {"key_epoch": "1"},
    ]
    shares, statements = other["verifying_shares"], other["confirmations"]
    records += [
        {"verifying_shares": {**shares, "2": flip(shares["2"])}},
        {"verifying_shares": {name: shares[name] for name in ("1", "2")}},
        {"verifying_shares": {**shares, "1": shares["2"], "2": shares["1"]}},
        {"confirmations": other["activations"]}, {"activations": statements},
        {"confirmations": None}, {"activations": [None] * 3},
    ]  # fmt: skip
    for name in ("confirmations", "activations"):
        good = other[name]
        records += [{name: good[:2]}, {name: [*good[:2], good[1]]}, {name: [good[1], good[0], good[2]]}]
        for part in ("signed", "ed25519", "ml_dsa_65"):
            records.append({name: [good[0], {**good[1], part: flip(good[1][part], -1)}, good[2]]})
        records.append({name: [good[0], {**good[1], "ed25519": good[0]["ed25519"]}, good[2]]})
    for bad in records:
        with_answer(lambda _, answer, bad=bad: {**answer, **bad}, client.key, policy)  # type: ignore[misc]
    with_answer(lambda _, answer: {"key_id": answer["key_id"]}, client.key, policy)

    payload = signature.payload.hex()
    size = len(signature.payload)
    for at in (0, 31, 63, size // 2, size - 1):
        with_answer(
            lambda _, answer, at=at: {**answer, "signature_payload": flip(payload, at)},  # type: ignore[misc]
            client.sign, key, DIGEST, [cluster.token(DIGEST)],
        )  # fmt: skip
    for changed in (payload[:-2], payload + "00", "", "zz"):
        with_answer(
            lambda _, answer, changed=changed: {**answer, "signature_payload": changed},  # type: ignore[misc]
            client.sign, key, DIGEST, [cluster.token(DIGEST)],
        )  # fmt: skip
    # A valid signature over another digest is not the answer.
    with_answer(
        lambda _, answer: {**answer, "signature_payload": payload},
        client.sign, key, DIGEST[:-1], [cluster.token(DIGEST[:-1])],
    )  # fmt: skip
    if suite != FROST:
        with_answer(
            lambda _, answer: {**answer, "participant_ids": [1, 2]},
            client.sign, key, DIGEST, [cluster.token(DIGEST)],
        )  # fmt: skip

    old: list[Any] = client._send("GET", f"/v1/keys/key-1?nonce={secrets.token_hex(32)}")["signer_status"]  # noqa: SLF001
    changes: list[Callable[[list[JSON]], Any]] = [
        lambda _: old, lambda new: [*new[:2], old[2]], lambda new: new[:2], lambda _: [], lambda _: None,
        lambda new: [*new[:2], new[1]], lambda new: [*new[:2], {**new[2], "ed25519": flip(new[2]["ed25519"])}],
        lambda new: [*new[:2], {**new[2], "ml_dsa_65": flip(new[2]["ml_dsa_65"])}],
        lambda new: [*new[:2], {**new[2], "signed": flip(new[2]["signed"], -1)}],
    ]  # fmt: skip
    for edit in changes:
        with_answer(
            lambda _, answer, edit=edit: {**answer, "signer_status": edit(answer["signer_status"])},  # type: ignore[misc]
            client.signer_status, policy,
        )  # fmt: skip
    # The same calls work again, so the errors came from the changes.
    assert client.key(policy) == key
    assert client.sign(key, DIGEST, [cluster.token(DIGEST)]).participant_ids == (1, 3)
    assert client.signer_status(policy)["signer-1"].startswith("epoch 1 ACTIVE")


def test_both_verifiers_agree(start: Start, cluster: Cluster) -> None:
    """REQ-TOOL-011, 009: another approval policy at one signer node is visible, and the texts are equal."""
    api, client, policy = start(HYBRID)
    key = client.create_key(policy)
    cluster.nodes[0].backup()
    nonce = secrets.token_bytes(32)
    envelopes = api.honest(f"/v1/keys/key-1?nonce={nonce.hex()}", {})["signer_status"]
    library, tool = (make() for make in VERIFIERS.values())
    found = library.status(policy, nonce, envelopes)
    assert found == tool.status(policy, nonce, envelopes)
    assert found["signer-1"] == "epoch 1 ACTIVE (backed up)"
    assert found["signer-2"] == "epoch 1 ACTIVE (no backup)"
    signature = client.sign(key, DIGEST, [cluster.token(DIGEST)])
    assert (
        library.signature(key, DIGEST, signature.payload)
        == tool.signature(key, DIGEST, signature.payload)
        == [1, 3]
    )
    # A stored record proves the key again, and a policy with other signer nodes does not accept it.
    stored = json.loads(json.dumps(dict(key.record)))
    assert thesmpc.verify_key(policy, stored) == key
    node = cluster.nodes[1]
    (node.policies / "key-1.toml").write_text(Policy(cluster.group, [Approver("mallory")]).text())
    node.stop()
    node.start()
    assert "signer-2" in refused(client.signer_status, policy)
    text = cluster.policy.text()
    keys = re.findall(r'ed25519 = "(\w+)"', text)
    swapped = text.replace(keys[0], "x").replace(keys[1], keys[0]).replace('x"', keys[1] + '"')
    for verifier in (library, tool):
        with pytest.raises(thesmpc.VerificationError):
            thesmpc.verify_key(thesmpc.Policy.parse(swapped), stored, verifier)


@pytest.mark.parametrize("suite", [PQ, HYBRID])
def test_one_participant_counts_once(start: Start, cluster: Cluster, suite: str) -> None:
    """REQ-TOOL-011, REQ-SIGN-024: valid entries of one participant are not a quorum."""
    _, client, policy = start(suite)
    key = client.create_key(policy)
    payload = client.sign(key, DIGEST, [cluster.token(DIGEST)]).payload
    size = 2 + 3309
    head, first, last = payload[: -2 * size], payload[-2 * size : -size], payload[-size:]
    for verifier in (make() for make in VERIFIERS.values()):
        assert verifier.signature(key, DIGEST, head + first + last) == [1, 3]
        for entries in (first + first, last + last, last + first, first, first + last + last):
            refused(verifier.signature, key, DIGEST, head + entries)
        renamed = (2).to_bytes(2) + last[2:]
        refused(verifier.signature, key, DIGEST, head + first + renamed)


def test_statements_of_two_sessions_prove_nothing(cluster: Cluster) -> None:
    """REQ-TOOL-011, REQ-DKG-037: each statement has valid signatures, but they do not belong together."""
    _, record = remote_group(cluster, FROST, 2)
    policy = thesmpc.Policy.parse(Policy(cluster.group, [cluster.approver]).text())
    statement, identity = Envelope.decode(record["activations"][1]), cluster.remotes[1].signer.identity
    for verifier in (make() for make in VERIFIERS.values()):
        thesmpc.verify_key(policy, record, verifier)
        for change in (
            {"session": bytes(32)},
            {"base": bytes([1]) * 64},
            {"receiver": 1},
            {"kind": "status"},
        ):
            changed = replace(statement, **change).sign(identity)
            forged = {**record, "activations": [record["activations"][0], changed]}
            refused(thesmpc.verify_key, policy, forged, verifier)
        same = {**record, "activations": [record["activations"][0], statement.sign(identity)]}
        thesmpc.verify_key(policy, same, verifier)


def test_a_generation_that_is_not_active_proves_nothing(cluster: Cluster) -> None:
    """REQ-TOOL-008, 011: all nodes confirmed the new generation, but their activation is of the former one."""
    driver, former = remote_group(cluster, FROST, 2)
    new = driver.run("refresh")
    policy = thesmpc.Policy.parse(Policy(cluster.group, [cluster.approver]).text())
    for verifier in (make() for make in VERIFIERS.values()):
        thesmpc.verify_key(policy, former, verifier)
        thesmpc.verify_key(policy, new, verifier)
        for one, other in ((new, former), (former, new)):
            refused(thesmpc.verify_key, policy, {**one, "activations": other["activations"]}, verifier)
            refused(thesmpc.verify_key, policy, {**one, "confirmations": other["confirmations"]}, verifier)


def test_the_sdk_compares_the_answer_of_the_tool(cluster: Cluster, tmp_path: Path) -> None:
    """REQ-TOOL-011: a program that proves another key is not enough."""
    _, record = remote_group(cluster, FROST, 2)
    policy = thesmpc.Policy.parse(Policy(cluster.group, [cluster.approver]).text())
    program = tmp_path / "verify"
    for key, good in ((record["group_key"], True), ("00" * 32, False), ("", False)):
        program.write_text(f"#!/bin/sh\necho {key}\n")
        program.chmod(0o755)
        if good:
            thesmpc.verify_key(policy, record, thesmpc.ToolVerifier(program))
        else:
            refused(thesmpc.verify_key, policy, record, thesmpc.ToolVerifier(program))


def test_the_sdk_checks_the_server_before_a_request(start: Start, cluster: Cluster) -> None:
    """REQ-TOOL-013, REQ-SEC-016"""
    api, client, policy = start(FROST)
    client.create_key(policy)
    sent = len(api.requests)
    certificate = Certificate(cluster.directory, "other")
    pin = api.bundle["tls_sha512"]
    wrong = thesmpc.Client(api.address, fingerprints=[certificate.fingerprint], certificate=certificate.path)
    assert "pinned certificate" in refused(wrong.key, policy)
    assert len(api.requests) == sent
    # During a rotation the client has two fingerprints.
    both = thesmpc.Client(
        api.address, fingerprints=[certificate.fingerprint, pin], certificate=certificate.path
    )
    assert both.key(policy).key_epoch == 1
    assert len(api.requests) == sent + 1
    # A server without TLS 1.3 gets no request either.
    api.server.socket.context.maximum_version = ssl.TLSVersion.TLSv1_2  # type: ignore[attr-defined]
    with pytest.raises(thesmpc.ConnectionFailedError):
        client.key(policy)
    assert len(api.requests) == sent + 1


def test_the_sdk_needs_a_way_to_verify(
    start: Start, cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-TOOL-012: without the library it uses the tool, and without both it raises an error."""
    api, _, policy = start(HYBRID)
    options: Any = {
        "fingerprints": [api.bundle["tls_sha512"]],
        "certificate": Certificate(cluster.directory, "client").path,
    }
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.asymmetric.mldsa", None)
    monkeypatch.setenv("PATH", str(BIN))
    client = thesmpc.Client(api.address, **options)
    assert isinstance(client._verifier, thesmpc.ToolVerifier)  # noqa: SLF001
    assert client.create_key(policy).key_epoch == 1
    sent = len(api.requests)
    monkeypatch.setenv("PATH", "/nowhere")
    with pytest.raises(thesmpc.ConfigurationError, match="nothing can verify"):
        thesmpc.Client(api.address, **options)
    # A tool that disappears later gives an error too, and no unverified key.
    broken = thesmpc.Client(api.address, **options, verifier=thesmpc.ToolVerifier("/nowhere/smpc-verify"))
    refused(broken.key, policy)
    assert len(api.requests) == sent + 1


def test_the_sdk_rejects_an_old_openssl(
    start: Start, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """REQ-LANG-017, 018"""
    api, _, _ = start(FROST)
    options: Any = {
        "fingerprints": [api.bundle["tls_sha512"]],
        "certificate": Certificate(tmp_path, "c").path,
    }
    for version, works in (((3, 0, 22, 0, 0), False), ((3, 4, 9, 0, 0), False), ((3, 5, 0, 0, 0), True)):
        monkeypatch.setattr(ssl, "OPENSSL_VERSION_INFO", version)
        if works:
            thesmpc.Client(api.address, **options)
        else:
            with pytest.raises(thesmpc.ConfigurationError, match=r"OpenSSL 3\.5"):
                thesmpc.Client(api.address, **options)
    assert api.requests == []


def test_the_sdk_reports_errors(start: Start, cluster: Cluster, tmp_path: Path) -> None:
    """Section 12: the error fields, and answers that are not JSON"""
    api, client, policy = start(FROST)
    key = client.create_key(policy)

    def reject(_: str, __: JSON) -> JSON:
        body = {"error_code": "ERR_CHEATER_DETECTED", "session_id": "cd" * 32, "offending_participant": 2}
        raise ApiError(502, {**body, "disputed_participants": [], "token_consumed": True})

    api.change = reject
    with pytest.raises(thesmpc.ApiError) as caught:
        client.sign(key, DIGEST, [cluster.token(DIGEST)])
    error = caught.value
    assert (error.status, error.code, error.session_id) == (502, "ERR_CHEATER_DETECTED", "cd" * 32)
    assert (error.offending_participant, error.disputed_participants, error.token_consumed) == (2, (), True)

    def drop(_: str, __: JSON) -> JSON:
        raise ConnectionAbortedError

    api.change = drop
    with pytest.raises(thesmpc.ConnectionFailedError):
        client.key(policy)
    api.change = lambda *_: [1]  # type: ignore[assignment]
    with pytest.raises(thesmpc.ConnectionFailedError, match="not a JSON object"):
        client.key(policy)
    good = cluster.policy.text()
    member = good.index("[[signer]]")
    for bad in (
        "x", "", good.replace("t = 2", "t = 1"), good.replace("t = 2", "t = 4"), good.replace("t = 2", 't = "2"'),
        good.replace(FROST, "RSA"), good.replace('"key-1"', '"Key"'), good[:member],
        good.replace("signer-2", "signer-1"), good.replace('ed25519 = "', 'ed25519 = "00', 1),
    ):  # fmt: skip
        with pytest.raises(thesmpc.ConfigurationError):
            thesmpc.Policy.parse(bad)
    options: Any = {"certificate": Certificate(tmp_path, "client").path}
    for address, pins in (
        (api.address, []),
        (api.address, ["ab"]),
        (api.address, ["zz" * 64]),
        ("", ["ab" * 64]),
    ):
        with pytest.raises(thesmpc.ConfigurationError):
            thesmpc.Client(address, fingerprints=pins, **options)
    bundle = tmp_path / "bundle.json"
    bundle.write_text(json.dumps({"kind": "coordinator", "name": "x", "tls_sha512": "ab" * 64}))
    assert thesmpc.bundle_fingerprint(bundle) == "ab" * 64
    bundle.write_text(json.dumps({"kind": "signer", "tls_sha512": "ab" * 64}))
    with pytest.raises(thesmpc.ConfigurationError):
        thesmpc.bundle_fingerprint(bundle)


def test_the_sdk_contains_no_private_key_operation() -> None:
    """REQ-LANG-014"""
    source = "\n".join(path.read_text() for path in Path(thesmpc.__file__).parent.glob("*.py"))
    assert "from_public_bytes" in source
    words = (
        r"PrivateKey|generate\(|private_bytes|from_seed|\.sign\(|decapsulate|exchange\(|polynomial|nonce_pair"
    )
    assert not re.search(words, source)
