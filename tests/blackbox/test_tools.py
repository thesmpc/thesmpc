"""The three open tools: verify, approve, and sign without a coordinator service. REQ-TEST-030, 031, 034"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import signal
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from types import MethodType
from typing import Any

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from harness import (
    AUDIENCE,
    BIN,
    ApiError,
    Cluster,
    Coordinator,
    Node,
    Policy,
    RemoteSigner,
    generation_of,
    remote_group,
)
from reference import FROST, HYBRID, JSON, PQ, Approver, Group, Identity, Signer, b64, lp, verify_signature

SUITES = (FROST, PQ, HYBRID)
PASSPHRASE = "correct horse battery staple"  # noqa: S105
DOCUMENT = b"Pay 100 to Bob.\n"
DIGEST = hashlib.sha512(DOCUMENT).digest()


def tool(
    name: str, *arguments: str | Path, stdin: str = "", code: int = 0, prefix: list[str] | None = None
) -> subprocess.CompletedProcess[str]:
    command = [*(prefix or []), str(BIN / name), *map(str, arguments)]
    result = subprocess.run(command, input=stdin, capture_output=True, text=True, check=False, timeout=60)
    assert result.returncode == code, (arguments[0], result.stdout[:300], result.stderr)
    return result


def keygen(directory: Path, iss: str, alg: str) -> tuple[Path, Path]:
    key, bundle = directory / f"{iss}.key", directory / f"{iss}.json"
    options = ("--iss", iss, "--alg", alg, "--key", key, "--bundle", bundle)
    tool("smpc-approve", "keygen", *options, stdin=PASSPHRASE + "\n")
    return key, bundle


def open_key(path: Path, passphrase: str = PASSPHRASE) -> Approver:
    """Decrypt an approver key file with code that shares nothing with the product."""
    file = json.loads(path.read_text())
    salt, sealed = bytes.fromhex(file["salt"]), bytes.fromhex(file["sealed_seed"])
    derived = Argon2id(salt=salt, length=32, iterations=3, lanes=4, memory_cost=64 * 1024).derive(
        passphrase.encode()
    )
    bound = b"THESMPC-v1.1-approver-key" + lp(file["iss"].encode()) + lp(file["alg"].encode())
    seed = AESGCM(derived).decrypt(sealed[:12], sealed[12:], bound)
    kind = (
        MLDSA65PrivateKey.from_seed_bytes
        if file["alg"] == "ML-DSA-65"
        else Ed25519PrivateKey.from_private_bytes
    )
    return Approver(file["iss"], kind(seed))


@dataclass
class Customer:
    """The files of a customer who uses only the open programs."""

    cluster: Cluster
    policy: Path
    config: Path
    key: Path
    record: Path

    def approve(self, *arguments: str | Path, stdin: str = f"yes\n{PASSPHRASE}\n", code: int = 0) -> str:
        group = self.cluster.group
        options = ("--key", self.key, "--service-name", AUDIENCE, "--key-id", group.key_id)
        message = arguments or ("--digest", DIGEST.hex())
        result = tool(
            "smpc-approve", "sign", *options, "--suite", group.suite, *message, stdin=stdin, code=code
        )
        return result.stdout.strip()

    def sign(self, token: str, *more: str, code: int = 0, prefix: list[str] | None = None) -> Any:
        path = self.policy.parent / f"token-{secrets.token_hex(4)}"
        path.write_text(token + "\n")
        options = ("--config", self.config, "--policy", self.policy, "--record", self.record)
        result = tool(
            "smpc-coordinate", "sign", *options, "--digest", DIGEST.hex(), "--token", path, *more,
            code=code, prefix=prefix,
        )  # fmt: skip
        return json.loads(result.stdout) if code == 0 else (result.stdout, result.stderr)

    def write_config(self) -> None:
        text = f'certificate = "{self.config.parent / "client.pem"}"\n'
        members: list[Node | RemoteSigner] = [*self.cluster.nodes, *self.cluster.remotes]
        for node in members:
            pin = node.bundle["tls_sha512"]
            text += (
                f'[[signer]]\nname = "{node.name}"\naddress = "{node.address}"\nfingerprints = ["{pin}"]\n'
            )
        self.config.write_text(text)


def create(coordinator: Coordinator) -> JSON:
    """Create a key group and return its complete key record."""
    confirmations = coordinator.new_generation()
    return coordinator.record(generation_of(confirmations), coordinator.commit(confirmations))


def files_of(cluster: Cluster, key: Path) -> Customer:
    home = cluster.directory
    return Customer(cluster, home / "key-1.toml", home / "coordinate.toml", key, home / "record.json")


def customer(cluster: Cluster, suite: str, t: int, n: int, alg: str = "ML-DSA-65") -> Customer:
    """Set up a key group from bundle files only, and create the key."""
    home = cluster.directory
    key, bundle = keygen(home, "alice", alg)
    cluster.approver = open_key(key)
    cluster.prepare(suite, t, n, start=False)
    made = files_of(cluster, key)
    bundles = [
        argument for node in cluster.nodes for argument in ("--signer", node.directory / "bundle.json")
    ]
    options = ("--key-id", "key-1", "--suite", suite, "--t", str(t), "--service-name", AUDIENCE)
    output = tool("smpc-verify", "policy", *options, *bundles, "--approver", bundle, "--output", made.policy)
    # The policy file of the tool gives the hash that Python calculates from the bundles.
    assert f"Policy hash: {cluster.group.policy_hash().hex()}" in output.stdout
    tool(
        "smpc-coordinate", "setup", "--name", "break-glass",
        "--certificate", home / "client.pem", "--bundle", home / "client.json",
    )  # fmt: skip
    pin = json.loads((home / "client.json").read_text())["tls_sha512"]
    for node in cluster.nodes:
        (node.policies / "key-1.toml").write_text(made.policy.read_text())
        node.pins.append([pin])
        node.write_config()
        node.start()
    made.record.write_text(json.dumps(create(cluster.coordinator)))
    made.write_config()
    return made


def verify_options(home: Customer, signature: str) -> list[str | Path]:
    trust: list[str | Path] = ["--policy", home.policy, "--record", home.record]
    return [*trust, "--digest", DIGEST.hex(), "--signature", signature]


@pytest.mark.parametrize("suite", SUITES)
def test_sign_without_a_coordinator_service(cluster: Cluster, suite: str) -> None:
    """REQ-TEST-030, REQ-TOOL-001, 002, 005, 006, 007: no coordinator exists in this test."""
    home = customer(cluster, suite, 2, 3)
    cluster.nodes[0].stop()
    trace = cluster.directory / "trace"
    strace = ["strace", "-f", "-e", "trace=socket,bind,listen,connect", "-o", str(trace)]
    answer = home.sign(home.approve(), prefix=strace)
    calls = trace.read_text()
    assert len(re.findall(r"\bconnect\(", calls)) >= 2
    assert not re.search(r"\b(listen|bind)\(", calls), calls
    assert answer["participant_ids"] == [2, 3]
    key = bytes.fromhex(json.loads(home.record.read_text())["group_key"])
    signature = answer["signature_payload"]
    verify_signature(suite, key, "key-1", DIGEST, bytes.fromhex(signature))

    output = tool("smpc-verify", "signature", *verify_options(home, signature)).stdout
    assert "The signature is valid." in output
    assert ("Participants: 2, 3" in output) == (suite != FROST)
    # The same check with a group key that the caller already trusts, a file, and standard input.
    document = cluster.directory / "document"
    document.write_bytes(DOCUMENT)
    trust = ("--group-key", key.hex(), "--suite", suite, "--key-id", "key-1")
    tool("smpc-verify", "signature", *trust, "--file", document, "--signature", "-", stdin=signature + "\n")
    document.write_bytes(DOCUMENT + b" ")
    tool("smpc-verify", "signature", *trust, "--file", document, "--signature", signature, code=1)


def fields(suite: str, t: int) -> dict[str, int]:
    """Map each field of a signature to the offset of one of its bytes."""
    found, end = {}, 0
    sizes = [("session", 32)] if suite == HYBRID else []
    sizes += [("R", 32), ("z", 32)] if suite != PQ else []
    if suite != FROST:
        sizes += [("count", 2)]
        for number in range(t):
            sizes += [(f"id {number}", 2), (f"signature {number}", 3309)]
    for name, size in sizes:
        found[name] = end + size - 1
        end += size
    return found


@pytest.mark.parametrize("suite", SUITES)
def test_each_changed_signature_is_rejected(cluster: Cluster, suite: str) -> None:
    """REQ-TEST-031, REQ-TOOL-002"""
    home = customer(cluster, suite, 2, 2)
    signature = bytes.fromhex(home.sign(home.approve())["signature_payload"])
    record = json.loads(home.record.read_text())
    good = {
        "--group-key": record["group_key"],
        "--suite": suite,
        "--key-id": "key-1",
        "--digest": DIGEST.hex(),
    }

    def check(value: bytes, code: int, **changes: str) -> None:
        options = {**good, **{f"--{name.replace('_', '-')}": text for name, text in changes.items()}}
        arguments = [part for option in options.items() for part in option]
        # The bundle is too long for a comfortable command line, so it comes from standard input.
        result = tool(
            "smpc-verify", "signature", *arguments, "--signature", "-", stdin=value.hex(), code=code
        )
        assert ("The signature is valid." in result.stdout) == (code == 0)

    check(signature, 0)
    places = fields(suite, 2)
    assert max(places.values()) == len(signature) - 1
    for place in places.values():
        for offset in (place, place - 1):
            check(signature[:offset] + bytes([signature[offset] ^ 1]) + signature[offset + 1 :], 1)
    for wrong in (b"", signature[:-1], signature + b"\0", signature * 2):
        check(wrong, 1)
    check(signature, 1, digest=(DIGEST[:-1] + bytes([DIGEST[-1] ^ 1])).hex())
    key = bytes.fromhex(record["group_key"])
    check(signature, 1, group_key=(key[:-1] + bytes([key[-1] ^ 1])).hex())
    if suite != FROST:
        # The plain Ed25519 suite signs the digest itself, so its signature carries no key ID.
        check(signature, 1, key_id="key-2")
    for other in SUITES:
        if other != suite:
            check(signature, 1, suite=other)
    if suite != FROST:
        # Two signatures of one participant are not a quorum, and the order of the participants is fixed.
        start = places["count"] + 1
        first, second = signature[start : start + 3311], signature[start + 3311 :]
        check(signature[:start] + first + first, 1)
        check(signature[:start] + second + first, 1)
        check(signature[: start - 2] + b"\0\1" + first, 1)
    check(signature, 0)


@pytest.mark.parametrize("suite", SUITES)
def test_only_a_proved_key_record_is_accepted(cluster: Cluster, suite: str) -> None:
    """REQ-TEST-034, REQ-TOOL-008"""
    home = customer(cluster, suite, 2, 2)
    good = json.loads(home.record.read_text())
    second = cluster.prepare(suite, 2, 2, key_id="key-2")
    for node in cluster.nodes:
        node.process.process.send_signal(signal.SIGHUP)  # type: ignore[union-attr]
        node.process.wait_log("policies")  # type: ignore[union-attr]
    other = create(second)
    path = cluster.directory / "candidate.json"

    def check(record: JSON, code: int, policy: Path = home.policy) -> None:
        path.write_text(json.dumps(record))
        output = tool("smpc-verify", "group-key", "--policy", policy, "--record", path, code=code).stdout
        assert output.strip() == (record["group_key"] if code == 0 else "")

    check(good, 0)
    swapped = {"1": good["verifying_shares"]["2"], "2": good["verifying_shares"]["1"]}
    wrong: list[JSON] = [
        {"group_key": other["group_key"]},
        {"group_key": other["group_key"], "verifying_shares": other["verifying_shares"]},
        {**other, "key_id": "key-1"},
        {**other, "key_id": "key-1", "policy_hash": good["policy_hash"]},
        {"verifying_shares": swapped},
        {"key_epoch": good["key_epoch"] + 1},
        {"generation": other["generation"]},
        {"policy_hash": other["policy_hash"]},
        {"t": 1},
        {"n": 3},
        {"confirmations": good["confirmations"][:1]},
        {"activations": good["activations"][:1]},
        {"activations": []},
        {"activations": good["confirmations"]},
        {"confirmations": good["activations"]},
        {"activations": [good["activations"][0]] * 2},
        {"activations": good["activations"][::-1]},
        {"activations": other["activations"]},
    ]
    for change in wrong:
        check({**good, **change}, 1)
    # The caller's own policy decides: another threshold or another order of the roster is another group.
    group = cluster.group
    for changed in (
        Group("key-1", suite, 2, group.roster[::-1]),
        Group("key-1", suite, 2, [group.roster[0], Identity().public()]),
    ):
        policy = cluster.directory / "other.toml"
        policy.write_text(Policy(changed, [cluster.approver]).text())
        check(good, 1, policy)
    check(good, 0)


def test_a_signer_with_another_approval_policy_is_visible(cluster: Cluster) -> None:
    """REQ-TOOL-009, REQ-AUTH-031"""
    home = customer(cluster, FROST, 2, 2)

    def check(code: int, nonce: str | None = None) -> str:
        home.write_config()
        sent = secrets.token_hex(32)
        options = ("--config", home.config, "--policy", home.policy, "--nonce", sent)
        response = cluster.directory / "status.json"
        response.write_text(tool("smpc-coordinate", "status", *options).stdout)
        result = tool(
            "smpc-verify", "status", "--policy", home.policy, "--nonce", nonce or sent,
            "--response", response, code=code,
        )  # fmt: skip
        return result.stdout

    assert "signer-1: epoch 1 ACTIVE (no backup)" in check(0)
    cluster.nodes[0].backup()
    assert "signer-1: epoch 1 ACTIVE (backed up)" in check(0)
    # An answer to another nonce can be old.
    assert check(1, secrets.token_hex(32)).count("NO VALID STATUS") == 2
    node = cluster.nodes[1]
    policy = node.policies / "key-1.toml"
    good = policy.read_text()
    node.stop()
    for changed in (
        Policy(cluster.group, [cluster.approver, Approver("mallory")]).text(),
        Policy(cluster.group, [cluster.approver], extra="max_token_lifetime_seconds = 86399").text(),
    ):
        policy.write_text(changed)
        node.start()
        output = check(1)
        assert "signer-2: ANOTHER APPROVAL POLICY" in output
        assert "signer-1: epoch 1 ACTIVE" in output
        node.stop()
    assert "signer-2: NO VALID STATUS" in check(1)
    policy.write_text(good)
    node.start()
    check(0)


@pytest.mark.parametrize("alg", ["ML-DSA-65", "Ed25519"])
def test_an_approver_sees_what_the_token_approves(cluster: Cluster, alg: str) -> None:
    """REQ-TOOL-003, 004, 010, REQ-SEC-021, REQ-ARCH-030"""
    key, bundle = keygen(cluster.directory, "alice", alg)
    approver = open_key(key)
    public = json.loads(bundle.read_text())
    assert public == {"kind": "approver", "iss": "alice", "alg": alg, "public_key": approver.public().hex()}
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    with pytest.raises(InvalidTag):
        open_key(key, "wrong")

    document = cluster.directory / "document"
    document.write_bytes(DOCUMENT)
    options = ("--key", key, "--service-name", AUDIENCE, "--key-id", "key-1", "--suite", FROST)

    def run(message: tuple[str | Path, ...], stdin: str, code: int) -> subprocess.CompletedProcess[str]:
        return tool("smpc-approve", "sign", *options, *message, stdin=stdin, code=code)

    for message in (("--digest", DIGEST.hex()), ("--file", document)):
        result = run(message, f"yes\n{PASSPHRASE}\n", 0)
        for shown in ("key-1", FROST, DIGEST.hex(), AUDIENCE, "alice"):
            assert shown in result.stderr, shown
        header, payload, signature = result.stdout.strip().split(".")
        claims = json.loads(b64decode(payload))
        assert claims["digest"] == DIGEST.hex()
        assert (claims["iss"], claims["aud"], claims["key_id"]) == ("alice", AUDIENCE, "key-1")
        assert (claims["suite_id"], claims["exp"] - claims["iat"]) == (FROST, 900)
        assert len(claims["jti"]) == 32
        check_with_openssl(cluster.directory, approver, f"{header}.{payload}".encode(), b64decode(signature))
    # Without the word yes, or with a wrong passphrase, there is no token.
    for stdin in (f"no\n{PASSPHRASE}\n", f"\n{PASSPHRASE}\n", f"{PASSPHRASE}\n", "", "yes\nwrong\n", "yes\n"):
        assert not run(("--digest", DIGEST.hex()), stdin, 1).stdout
    for digest in ("", "AB", "abc", "00" * 1025):
        assert not run(("--digest", digest), f"yes\n{PASSPHRASE}\n", 1).stdout
    run(("--digest", "00" * 1024), f"yes\n{PASSPHRASE}\n", 0)
    # An existing key file is never replaced.
    before = key.read_bytes()
    again = ("--iss", "alice", "--alg", alg, "--key", key, "--bundle", cluster.directory / "new.json")
    tool("smpc-approve", "keygen", *again, stdin=PASSPHRASE + "\n", code=1)
    assert key.read_bytes() == before
    # The name and the algorithm are bound to the encrypted seed.
    file = json.loads(before)
    key.chmod(0o600)
    key.write_text(json.dumps({**file, "iss": "bob"}))
    assert not run(("--digest", DIGEST.hex()), f"yes\n{PASSPHRASE}\n", 1).stdout


def b64decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def openssl(*arguments: str | Path, code: int = 0) -> bytes:
    result = subprocess.run(["openssl", *map(str, arguments)], capture_output=True, check=False)
    assert result.returncode == code, result.stderr
    return result.stdout


def check_with_openssl(directory: Path, approver: Approver, message: bytes, signature: bytes) -> None:
    """Verify with the OpenSSL program, and show that it rejects a changed message."""
    key, data, signed = (directory / name for name in ("public.pem", "message", "signature"))
    public: Ed25519PublicKey | MLDSA65PublicKey = approver.key.public_key()
    kind = serialization.PublicFormat.SubjectPublicKeyInfo
    key.write_bytes(public.public_bytes(serialization.Encoding.PEM, kind))
    signed.write_bytes(signature)
    for content, code in ((message, 0), (message + b"x", 1)):
        data.write_bytes(content)
        openssl(
            "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", key, "-in", data, "-sigfile", signed,
            code=code,
        )  # fmt: skip


@pytest.mark.parametrize(("alg", "size", "suite"), [("ML-DSA-65", 1952, HYBRID), ("Ed25519", 32, FROST)])
def test_a_token_from_openssl_is_accepted(cluster: Cluster, alg: str, size: int, suite: str) -> None:
    """REQ-AUTH-002: an approver needs no THESMPC program."""
    directory = cluster.directory
    pem, data, signed = directory / "openssl.pem", directory / "signed", directory / "signature"
    openssl("genpkey", "-algorithm", alg, "-out", pem)
    public = openssl("pkey", "-in", pem, "-pubout", "-outform", "DER")[-size:]

    class OpenSsl(Approver):
        """An approver whose key never leaves the files of OpenSSL."""

        @property
        def alg(self) -> str:
            return alg

        def public(self) -> bytes:
            return public

        def sign(self, claims: JSON, header: JSON | None = None) -> str:
            text = f"{b64(json.dumps(header or {'alg': alg}).encode())}.{b64(json.dumps(claims).encode())}"
            data.write_text(text)
            openssl("pkeyutl", "-sign", "-rawin", "-inkey", pem, "-in", data, "-out", signed)
            return f"{text}.{b64(signed.read_bytes())}"

    cluster.approver = OpenSsl("hsm")
    coordinator = cluster.prepare(suite, 2, 2)
    generation = coordinator.create()
    signature = coordinator.sign(generation, [1, 2], DIGEST, [cluster.token(DIGEST)])
    verify_signature(suite, coordinator.group_key(), "key-1", DIGEST, signature)


def test_sign_between_two_generations(cluster: Cluster) -> None:
    """A stop in the commit step leaves two generations. The tool selects one that both nodes can use."""
    home = customer(cluster, HYBRID, 2, 2)
    coordinator = cluster.coordinator
    base = json.loads(home.record.read_text())["generation"]
    for node in cluster.nodes:
        node.backup()
    confirmations = coordinator.new_generation(base)
    assert home.sign(home.approve())["generation"] == base
    coordinator.commit(confirmations, only=[1])
    answer = home.sign(home.approve())
    assert (answer["generation"], answer["key_epoch"]) == (base, 1)
    coordinator.commit(confirmations, only=[2])
    answer = home.sign(home.approve())
    assert answer["generation"] != base
    assert answer["key_epoch"] == 2
    key = bytes.fromhex(json.loads(home.record.read_text())["group_key"])
    verify_signature(HYBRID, key, "key-1", DIGEST, bytes.fromhex(answer["signature_payload"]))


def remote_customer(cluster: Cluster, count: int) -> Customer:
    """Set up the tool for a 2-of-`count` group of Python participants."""
    _, record = remote_group(cluster, FROST, count)
    home = files_of(cluster, cluster.directory / "alice.key")
    tool(
        "smpc-coordinate", "setup", "--name", "break-glass",
        "--certificate", cluster.directory / "client.pem", "--bundle", cluster.directory / "client.json",
    )  # fmt: skip
    home.policy.write_text(cluster.policy.text())
    home.record.write_text(json.dumps(record))
    home.write_config()
    return home


def test_the_tool_prints_no_unverified_signature(cluster: Cluster) -> None:
    """REQ-TOOL-007: a dishonest signer node cannot make the tool print a bad signature."""
    home = remote_customer(cluster, 2)
    signer = cluster.remotes[1].signer

    def lie(self: Signer, request: JSON) -> JSON:
        answer = Signer.sign2(self, request)
        return {**answer, "signature_share": "01" + answer["signature_share"][2:]}

    signer.sign2 = MethodType(lie, signer)  # type: ignore[method-assign]
    output, error = home.sign(cluster.token(DIGEST), code=1)
    assert not output
    assert "ERR_CHEATER_DETECTED" in error
    del signer.sign2
    assert home.sign(cluster.token(DIGEST))["participant_ids"] == [1, 2]


def test_an_operator_can_leave_out_a_failed_node(cluster: Cluster) -> None:
    """REQ-TOOL-001: the tool has no memory of earlier sessions, so it names the node and the operator decides."""
    home = remote_customer(cluster, 3)
    signer = cluster.remotes[0].signer

    def refuse(_: Signer, _request: JSON) -> JSON:
        raise ApiError(500, {"error_code": "ERR_INTERNAL"})

    signer.sign2 = MethodType(refuse, signer)  # type: ignore[method-assign]
    for _ in range(2):
        output, error = home.sign(cluster.token(DIGEST), code=1)
        assert not output
        assert "signer-1 failed in this session. The option --without signer-1 leaves it out." in error
        assert "signer-2 failed" not in error
        assert "the tokens count as used" in error
    answer = home.sign(cluster.token(DIGEST), "--without", "signer-1")
    assert answer["participant_ids"] == [2, 3]
    _, error = home.sign(cluster.token(DIGEST), "--without", "signer-9", code=1)
    assert "the policy has no signer node signer-9" in error
    _, error = home.sign(cluster.token(DIGEST), "--without", "signer-1", "--without", "signer-2", code=1)
    assert "--without leaves 1 signer nodes, and a signature needs 2" in error


def test_errors_that_a_person_can_meet(cluster: Cluster) -> None:
    """Each problem of a file, a token, or a node has its own message, and nothing is printed as a result."""
    home = customer(cluster, FROST, 2, 2)
    good_record, good_config = home.record.read_text(), home.config.read_text()

    def fails(expected: str, token: str | None = None) -> None:
        output, error = home.sign(token or home.approve(), code=1)
        assert not output
        assert expected in error, error

    used = home.approve()
    home.sign(used)
    fails("ERR_AUTH_TOKEN_REPLAYED", used)
    fails("ERR_AUTH_TOKEN_INVALID", "x.y.z")
    record = json.loads(good_record)
    home.record.write_text(json.dumps({**record, "activations": record["confirmations"]}))
    fails("the envelope belongs to another key group or step")
    home.record.write_text(good_record)
    # A wrong pin and a stopped node look the same to the tool: no valid answer.
    home.config.write_text(good_config.replace(cluster.nodes[0].bundle["tls_sha512"], "00" * 64))
    fails("No valid answer from signer-1.")
    home.config.write_text(good_config)
    cluster.nodes[1].stop()
    fails("too few reachable signer nodes")
    cluster.nodes[1].start()
    home.write_config()
    home.sign(home.approve())


def test_the_programs_name_the_suites_and_their_input(tmp_path: Path) -> None:
    """REQ-TOOL-017, 018: a person without the documentation can find both."""
    approve = ["sign", "--key", "x", "--service-name", "x", "--key-id", "x", "--digest", "00", "--suite"]
    check = [
        "signature",
        "--group-key",
        "00",
        "--key-id",
        "x",
        "--digest",
        "00",
        "--signature",
        "00",
        "--suite",
    ]
    policy = [
        "policy",
        "--key-id",
        "x",
        "--t",
        "2",
        "--service-name",
        "x",
        "--signer",
        "x",
        "--approver",
        "x",
    ]
    commands = (
        ("smpc-approve", *approve),
        ("smpc-verify", *check),
        ("smpc-verify", *policy, "--output", str(tmp_path / "policy"), "--suite"),
    )
    for program, *arguments in commands:
        wrong = tool(program, *arguments, "ED25519", code=2)
        assert all(name in wrong.stderr for name in SUITES), wrong.stderr
        # The control: the tool accepts each name and stops later, because the other values are not real.
        for name in SUITES:
            assert "possible values" not in tool(program, *arguments, name, code=1).stderr
    for program, command in (
        ("smpc-approve", "keygen"),
        ("smpc-approve", "sign"),
        ("smpc-signer", "restore"),
    ):
        assert "standard input" in tool(program, command, "--help").stdout, command
    assert "standard input" in tool("smpc-signer", "--help").stdout
