"""The public API with real signer nodes: every operation, every permission, and every limit."""

from __future__ import annotations

import json
import secrets
import ssl
import time
import urllib.parse
from pathlib import Path
from typing import Any

import pytest
from conftest import World
from harness import BIN, ApiError, Certificate, Policy, claims, rejects, token
from reference import (
    FROST,
    HYBRID,
    JSON,
    PQ,
    Approver,
    Envelope,
    Group,
    sha512,
    verify_record,
    verify_signature,
)
from service import ALL, Client, program

DIGEST = sha512(b"a message")
SUITES = (FROST, PQ, HYBRID)


def check(group: Group, key: JSON, signed: JSON, digest: bytes = DIGEST) -> None:
    """Verify a signature with code that shares nothing with the product."""
    signature = bytes.fromhex(signed["signature_payload"])
    signers = verify_signature(group.suite, bytes.fromhex(key["group_key"]), group.key_id, digest, signature)
    assert signers in ([], signed["participant_ids"])
    assert signed["participant_ids"] == sorted(set(signed["participant_ids"]))
    assert len(signed["participant_ids"]) == group.t
    assert (signed["key_epoch"], signed["generation"]) == (key["key_epoch"], key["generation"])


def test_the_suite_runs_alone() -> None:
    """REQ-ARCH-017, REQ-TEST-024: no process of this suite reaches another machine, because there is no route to one.

    A CI job always has a network, so this test runs only on a development machine.
    """
    assert len(Path("/proc/net/route").read_text().splitlines()) == 1


@pytest.mark.parametrize("suite", SUITES)
def test_a_key_group_from_creation_to_restart(world: World, suite: str) -> None:
    """REQ-DKG-037, 047, REQ-SIGN-001, 002, 025, 038, 039, REQ-AUTH-015, REQ-TEST-024, REQ-OPS-001"""
    service, client = world.real(suite, 2, 3)
    # All programs of one build name the same version and commit.
    health, node = client.get("/v1/health"), world.cluster.nodes[0].http("GET", "/internal/health")
    assert [health[name] for name in ("version", "git_commit")] == [
        node[name] for name in ("version", "git_commit")
    ]
    group = world.cluster.group
    key = client.init()
    verify_record(group, key)
    assert client.get("/v1/keys/key-1") == key
    policy, record = service.directory / "policy.toml", service.directory / "record.json"
    policy.write_text(world.cluster.policy.text())
    record.write_text(json.dumps(key))
    output = program(BIN / "smpc-verify", "group-key", "--policy", policy, "--record", record).stdout
    assert output.strip() == key["group_key"]

    content = claims(group, world.cluster.approver, DIGEST, jti="a b/ü&=+%")
    approval = world.cluster.approver.sign(content)
    signed = client.sign(DIGEST, [approval])
    check(group, key, signed)
    rejects("ERR_AUTH_TOKEN_REPLAYED", 409, client.sign, DIGEST, [approval])
    names = urllib.parse.urlencode({"iss": "alice", "jti": content["jti"]}, quote_via=urllib.parse.quote)
    stored = f"/v1/keys/key-1/signatures?{names}"
    assert client.get(stored) == signed

    health = client.get("/v1/health")
    assert set(health) == {"version", "git_commit", "storage_ok", "signers_reachable"}
    assert health["storage_ok"] is True
    assert health["signers_reachable"] == 3
    service.restart()
    assert client.get("/v1/keys/key-1") == key
    assert client.get(stored) == signed
    rejects("ERR_AUTH_TOKEN_REPLAYED", 409, client.sign, DIGEST, [approval])
    check(group, key, client.sign(DIGEST, [world.cluster.token(DIGEST)]))
    audit = client.get("/v1/audit/verify")
    assert (audit["record_count"], audit["chain_valid"]) == (3, True)


def endpoints(client: Client, key_id: str) -> dict[str, tuple[str, Any]]:
    """Map each endpoint to its operation and a call that is correct except for the permission."""
    path, suite = f"/v1/keys/{key_id}", client.service.cluster.group.suite
    group = client.service.cluster.group
    body = {"suite_id": suite}
    return {
        "init": ("init", lambda: client.init(key_id)),
        "sign": (
            "sign",
            lambda: client.sign(DIGEST, [token(group, client.service.cluster.approver, DIGEST)], key_id),
        ),
        "refresh": ("refresh", lambda: client.post(f"{path}/refresh", body)),
        "purge": ("refresh", lambda: client.post(f"{path}/purge", body)),
        "key": ("read", lambda: client.get(path)),
        "status": ("read", lambda: client.get(f"{path}?nonce={secrets.token_hex(32)}")),
        "signature": ("read", lambda: client.get(f"{path}/signatures?iss=alice&jti=1")),
        "audit": ("audit", lambda: client.get("/v1/audit/verify")),
    }


def outcome(action: Any) -> str:
    try:
        action()
    except ApiError as error:
        body, code = error.body, str(error.code)
    else:
        return "OK"
    fields = {"error_code", "session_id", "offending_participant", "disputed_participants", "token_consumed"}
    assert body.keys() == fields
    return code


def test_each_endpoint_needs_its_permission(world: World) -> None:
    """REQ-TEST-023, REQ-AUTH-018, 019"""
    service, admin = world.real(FROST, 2, 2)
    lacking = {name: service.client(f"no-{name}", [x for x in ALL if x != name]) for name in ALL}
    single = {name: service.client(f"only-{name}", [name]) for name in ALL}
    other_key = service.client("other-key", key_ids=["key-2", "key-3"])
    nothing = service.client("nothing", [])
    service.restart()
    allowed = {
        "init": "OK", "sign": "OK", "refresh": "ERR_BACKUP_REQUIRED", "purge": "ERR_BACKUP_REQUIRED",
        "key": "OK", "status": "OK", "signature": "ERR_SIGNATURE_NOT_FOUND", "audit": "OK",
    }  # fmt: skip
    for name, expected in allowed.items():
        operation = endpoints(admin, "key-1")[name][0]
        # Without the permission, or with another key group, nothing happens. Then the correct client succeeds.
        assert outcome(endpoints(lacking[operation], "key-1")[name][1]) == "ERR_CLIENT_FORBIDDEN", name
        assert outcome(endpoints(nothing, "key-1")[name][1]) == "ERR_CLIENT_FORBIDDEN", name
        if name != "audit":
            assert outcome(endpoints(other_key, "key-1")[name][1]) == "ERR_CLIENT_FORBIDDEN", name
        assert outcome(endpoints(single[operation], "key-1")[name][1]) == expected, name
    # A client learns nothing about a key group outside its list, not even that it is absent.
    assert outcome(lambda: other_key.get("/v1/keys/key-9")) == "ERR_CLIENT_FORBIDDEN"
    assert outcome(lambda: other_key.get("/v1/keys/key-2")) == "ERR_KEY_NOT_FOUND"
    assert nothing.get("/v1/health")["signers_reachable"] == 2
    # A certificate that is not in the list cannot even send a request.
    stranger = Client(service, Certificate(service.directory, "stranger"))
    with pytest.raises((ConnectionError, ssl.SSLError)):
        stranger.get("/v1/health")


def test_head_answers_like_get_without_a_body(world: World) -> None:
    """REQ-OPS-021: also for a monitoring client without any operation, and it gives no permission."""
    service, client = world.real(FROST, 2, 2)
    monitor = service.client("monitor", operations=[])
    service.restart()
    client.init()
    paths = {
        "/v1/health": ("200", "200"),
        "/v1/keys/key-1": ("200", "403"),
        "/v1/audit/verify": ("200", "403"),
        "/v1/keys/key-1/sign": ("400", "400"),
    }
    for path, statuses in paths.items():
        for one, status in zip((client, monitor), statuses, strict=True):
            lines, body = one.raw("GET", path)
            assert lines[0].split()[1] == status
            assert f"content-length: {len(body)}" in lines
            assert json.loads(body)
            assert one.raw("HEAD", path) == (lines, b"")


def test_create_requests_have_limits(world: World) -> None:
    """REQ-ARCH-005 to 008, 010 to 012, 014, REQ-CRYP-003, 005, REQ-TEST-022"""
    service, client = world.real(FROST, 2, 3)
    names = ["signer-1", "signer-2", "signer-3"]
    invalid: list[JSON] = [
        {"t": 1}, {"t": 0}, {"t": 4}, {"t": -1}, {"t": "2"}, {"t": 2.5}, {"n": 2}, {"n": 4}, {"n": 16},
        {"signer_ids": names[:2]}, {"signer_ids": [*names[:2], "signer-2"]}, {"signer_ids": [*names[:2], "x"]},
        {"signer_ids": []}, {"suite_id": None}, {"suite_id": 1}, {"extra": 1}, {"key_id": ""},
        {"key_id": "Key"}, {"key_id": "a" * 65}, {"key_id": "-a"}, {"key_id": "a/b"},
        {"n": 16, "signer_ids": [f"signer-{i}" for i in range(16)]},
    ]  # fmt: skip
    for change in invalid:
        rejects("ERR_INVALID_PARAMS", 400, client.init, **change)
    rejects("ERR_UNKNOWN_SUITE", 400, client.init, suite_id="RSA")
    rejects("ERR_INVALID_PARAMS", 400, client.post, "/v1/keys/init", b"[1]")
    rejects("ERR_INVALID_PARAMS", 400, client.post, "/v1/keys/init", b'{"t":2,"t":2}')
    # Another threshold or order than in the policy of the signer nodes. REQ-ARCH-024 to 026
    rejects("ERR_POLICY_MISMATCH", 409, client.init, t=3)
    rejects("ERR_POLICY_MISMATCH", 409, client.init, signer_ids=names[::-1])
    # Every failed request left the name free.
    rejects("ERR_KEY_NOT_FOUND", 404, client.get, "/v1/keys/key-1")
    key = client.init()
    verify_record(world.cluster.group, key)
    rejects("ERR_KEY_EXISTS", 409, client.init)
    for method, path in (
        ("GET", "/v1/keys/init/x"),
        ("GET", "/"),
        ("GET", "/v1/none"),
        ("PUT", "/v1/health"),
    ):
        rejects("ERR_INVALID_PARAMS", 400, client.send, method, path)
    rejects("ERR_INVALID_PARAMS", 400, client.get, "/v1/keys/key-1?nonce=ab")
    # The body limit of the public API, from both sides.
    body = json.dumps({"suite_id": FROST, "message_digest": DIGEST.hex(), "approval_tokens": ["x"]}).encode()
    path = "/v1/keys/key-1/sign"
    rejects("ERR_PAYLOAD_TOO_LARGE", 413, client.post, path, body + b" " * (131073 - len(body)))
    rejects("ERR_AUTH_TOKEN_INVALID", 403, client.post, path, body + b" " * (131072 - len(body)))
    assert [record["outcome"] for record in service.records()] == ["ERR_POLICY_MISMATCH"] * 2 + ["COMPLETED"]


def test_sign_requests_have_limits(world: World) -> None:
    """REQ-SIGN-029, 043, 044, REQ-AUTH-032, REQ-TEST-022: a rejected request uses up no token."""
    cluster = world.cluster
    approvers = [Approver(f"approver-{number}") for number in range(8)]
    service, client = world.real(FROST, 2, 2, approvers=approvers, required=8)
    key, group = client.init(), cluster.group

    def tokens(digest: bytes = DIGEST, **changes: Any) -> list[str]:
        return [token(group, approver, digest, **changes) for approver in approvers]

    good = tokens()
    extra = token(group, approvers[0], DIGEST)
    for change in (
        {"message_digest": ""}, {"message_digest": "AB"}, {"message_digest": "0"}, {"message_digest": None},
        {"suite_id": PQ}, {"extra": 1}, {"approval_tokens": "x"}, {"approval_tokens": [*good, extra]},
    ):  # fmt: skip
        rejects("ERR_INVALID_PARAMS", 400, client.sign, DIGEST, good, **change)
    rejects("ERR_UNKNOWN_SUITE", 400, client.sign, DIGEST, good, suite_id="x")
    rejects("ERR_APPROVALS_INSUFFICIENT", 403, client.sign, DIGEST, [])
    now = int(time.time())
    for change in (
        {"key_id": "key-2"}, {"suite_id": PQ}, {"digest": "00"}, {"exp": now - 1}, {"exp": 2**63}, {"jti": None},
        {"jti": ""}, {"iss": "x" * 129},
    ):  # fmt: skip
        bad = token(group, approvers[0], DIGEST, **change)
        error = rejects("ERR_AUTH_TOKEN_INVALID", 403, client.sign, DIGEST, [bad, *good[1:]])
        assert (error["session_id"], error["token_consumed"]) == (None, False), change
    # The signer nodes saw none of these requests, and no token was used.
    assert [node.status("key-1")["generations"][0]["key_epoch"] for node in cluster.nodes] == [1, 1]
    assert len(service.records()) == 1
    check(group, key, client.sign(DIGEST, good))
    for size in (1, 1024):
        digest = b"\x07" * size
        check(group, key, client.sign(digest, tokens(digest)), digest)
    large = b"\x07" * 1025
    # The service itself refuses it. A refusal of the signer nodes would come after the use of the tokens.
    error = rejects("ERR_INVALID_PARAMS", 400, client.sign, large, tokens(large))
    assert (error["session_id"], error["token_consumed"]) == (None, False)


def test_one_consumed_token_blocks_no_other_key_group(world: World) -> None:
    """REQ-AUTH-014, 015: the coordinator cannot verify a token, so a forged one must not block a real one."""
    cluster = world.cluster
    service, client = world.real(FROST, 2, 2)
    first, group = client.init(), cluster.group
    cluster.prepare(FROST, 2, 2, key_id="key-2")
    for node in cluster.nodes:
        node.stop()
        node.start()
    client.init()
    # Someone who knows the next token ID signs a token for another key group with an own key.
    mallory = Approver("alice")
    forged = token(cluster.group, mallory, DIGEST, jti="next")
    error = rejects("ERR_AUTH_TOKEN_INVALID", 403, client.sign, DIGEST, [forged])
    assert error["token_consumed"] is True
    cluster.group = group
    check(group, first, client.sign(DIGEST, [token(group, cluster.approver, DIGEST, jti="next")]))
    assert [record["outcome"] for record in service.records()] == [
        "COMPLETED", "COMPLETED", "ERR_AUTH_TOKEN_INVALID", "COMPLETED",
    ]  # fmt: skip


def test_a_failed_node_is_last_only_for_its_key_group(world: World) -> None:
    """REQ-SIGN-047, 051: a client can cause failures in its own key group, and they change nothing for another one."""
    cluster = world.cluster
    _, client = world.real(FROST, 2, 3)
    first, group = client.init(), cluster.group
    cluster.prepare(FROST, 2, 3, key_id="key-2")
    # The operator of signer-1 listed another approver, so signer-1 refuses what signer-2 and signer-3 accept.
    Policy(cluster.group, [Approver("bob")]).install(cluster.nodes[0])
    for node in cluster.nodes:
        node.stop()
        node.start()
    client.init()
    outcomes = []
    for _ in range(6):
        try:
            outcomes.append(client.sign(DIGEST, [cluster.token(DIGEST)])["participant_ids"])
        except ApiError as error:
            outcomes.append(error.code)
    failed = outcomes.index("ERR_AUTH_TOKEN_INVALID")
    assert failed < 3
    assert outcomes[failed + 1 :] == [[2, 3]] * (5 - failed)
    cluster.group = group
    quorums = []
    for _ in range(6):
        signed = client.sign(DIGEST, [cluster.token(DIGEST)])
        check(group, first, signed)
        quorums.append(tuple(signed["participant_ids"]))
    assert set(quorums) == {(1, 2), (1, 3), (2, 3)}


def test_a_used_token_stays_used_for_another_quorum(world: World) -> None:
    """REQ-TEST-020, REQ-AUTH-015"""
    service, client = world.real(FROST, 2, 5)
    key = client.init()
    used = world.cluster.token(DIGEST)
    quorum = client.sign(DIGEST, [used])["participant_ids"]
    for number in quorum:
        world.cluster.nodes[number - 1].stop()
    error = rejects("ERR_AUTH_TOKEN_REPLAYED", 409, client.sign, DIGEST, [used])
    assert (error["session_id"], error["token_consumed"]) == (None, False)
    # No remaining node saw the token, so only the coordinator could know it.
    for number in set(range(1, 6)) - set(quorum):
        assert world.cluster.nodes[number - 1].run("audit", "export").stdout == ""
    signed = client.sign(DIGEST, [world.cluster.token(DIGEST)])
    check(world.cluster.group, key, signed)
    assert not set(signed["participant_ids"]) & set(quorum)
    assert len(service.records()) == 3


@pytest.mark.parametrize("suite", [FROST, HYBRID])
def test_refresh_in_three_steps(world: World, suite: str) -> None:
    """REQ-REFR-001, 028, REQ-TEST-039, REQ-OPS-012: refresh, back up every signer node, purge."""
    service, client = world.real(suite, 2, 3)
    cluster, key = world.cluster, client.init()
    nodes = cluster.nodes
    rejects("ERR_BACKUP_REQUIRED", 409, client.refresh)
    for node in nodes:
        node.backup()
    new = client.refresh()
    assert new.pop("backups_missing") == ["signer-1", "signer-2", "signer-3"]
    verify_record(cluster.group, new)
    assert (new["group_key"], new["key_epoch"]) == (key["group_key"], 2)
    assert new["generation"] != key["generation"]
    assert client.get("/v1/keys/key-1") == new
    for node in nodes[:2]:
        node.backup()
    rejects("ERR_BACKUP_REQUIRED", 409, client.refresh, "purge")
    assert all(len(node.states("key-1")) == 2 for node in nodes)
    nodes[2].backup()
    assert client.refresh("purge") == {"key_id": "key-1", "generation": new["generation"]}
    assert all(list(node.states("key-1")) == [new["generation"]] for node in nodes)
    check(cluster.group, new, client.sign(DIGEST, [cluster.token(DIGEST)]))
    records = service.records()
    assert [(r["session_type"], r["outcome"], r["key_epoch"]) for r in records] == [
        ("init", "COMPLETED", 1), ("refresh", "ERR_BACKUP_REQUIRED", 1), ("refresh", "COMPLETED", 2),
        ("purge", "ERR_BACKUP_REQUIRED", 2), ("purge", "COMPLETED", 2), ("sign", "COMPLETED", 2),
    ]  # fmt: skip


def test_a_pq_group_has_no_refresh(world: World) -> None:
    """REQ-REFR-010"""
    _, client = world.real(PQ, 2, 2)
    key = client.init()
    rejects("ERR_REFRESH_UNSUPPORTED", 400, client.refresh)
    assert client.get("/v1/keys/key-1") == key


def test_a_client_reads_the_signed_status(world: World) -> None:
    """REQ-AUTH-031, REQ-TOOL-009: the statements come from the signer nodes, not from the coordinator."""
    service, client = world.real(FROST, 2, 3)
    cluster = world.cluster
    client.init()
    nonce = secrets.token_hex(32)
    answer = client.get(f"/v1/keys/key-1?nonce={nonce}")
    assert [Envelope.decode(wire).sender for wire in answer["signer_status"]] == [1, 2, 3]
    policy, response = service.directory / "policy.toml", service.directory / "answer.json"
    policy.write_text(cluster.policy.text())
    response.write_text(json.dumps(answer))
    options = ("status", "--policy", policy, "--nonce", nonce, "--response", response)
    program(BIN / "smpc-verify", *options)
    node = cluster.nodes[1]
    (node.policies / "key-1.toml").write_text(Policy(cluster.group, [Approver("mallory")]).text())
    node.stop()
    node.start()
    answer = client.get(f"/v1/keys/key-1?nonce={nonce}")
    response.write_text(json.dumps(answer))
    assert "signer-2: ANOTHER APPROVAL POLICY" in program(BIN / "smpc-verify", *options, code=1).stdout


def test_the_customer_signs_after_the_service_stopped(world: World) -> None:
    """REQ-TEST-030: `smpc-coordinate` needs the policy file, the key record, and the signer nodes only."""
    service, client = world.real(HYBRID, 2, 3)
    cluster, home = world.cluster, service.directory
    program(
        BIN / "smpc-coordinate", "setup", "--name", "break-glass",
        "--certificate", home / "client.pem", "--bundle", home / "client.json",
    )  # fmt: skip
    for node in cluster.nodes:
        address = node.address
        node.stop()
        node.pins.append([service.bundle("client.json")])
        node.write_config()
        node.config.write_text(node.config.read_text().replace("127.0.0.1:0", address))
        node.start()
    key = client.init()
    assert service.stop() == 0
    files = {
        "policy.toml": cluster.policy.text(),
        "record.json": json.dumps(key),
        "token": cluster.token(DIGEST),
    }
    config = 'certificate = "client.pem"\n'
    for node in cluster.nodes:
        pin = node.bundle["tls_sha512"]
        config += f'[[signer]]\nname = "{node.name}"\naddress = "{node.address}"\nfingerprints = ["{pin}"]\n'
    for name, text in {**files, "coordinate.toml": config}.items():
        (home / name).write_text(text)
    output = program(
        BIN / "smpc-coordinate", "sign", "--config", home / "coordinate.toml", "--policy", home / "policy.toml",
        "--record", home / "record.json", "--digest", DIGEST.hex(), "--token", home / "token",
    ).stdout  # fmt: skip
    check(cluster.group, key, json.loads(output))
