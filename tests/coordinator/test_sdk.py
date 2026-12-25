"""The client SDK against the real service and real signer nodes."""

from __future__ import annotations

import pytest
import thesmpc
from conftest import World
from harness import claims
from reference import FROST, HYBRID, PQ, sha512, verify_signature

DIGEST = sha512(b"a message")


def sdk(world: World, suite: str) -> tuple[thesmpc.Client, thesmpc.Policy]:
    service, admin = world.real(suite, 2, 3)
    bundle = service.directory / "bundle.json"
    client = thesmpc.Client(
        service.address,
        fingerprints=[thesmpc.bundle_fingerprint(bundle)],
        certificate=admin.certificate.path,
        verifier=thesmpc.LibraryVerifier(),
    )
    return client, thesmpc.Policy.parse(world.cluster.policy.text())


@pytest.mark.parametrize("suite", [FROST, PQ, HYBRID])
def test_a_client_uses_only_the_sdk(world: World, suite: str) -> None:
    """REQ-TOOL-011, REQ-SIGN-039, REQ-AUTH-031, REQ-TEST-013"""
    client, policy = sdk(world, suite)
    group, approver = world.cluster.group, world.cluster.approver
    assert client.health()["signers_reachable"] == 3
    key = client.create_key(policy)
    assert client.key(policy) == key
    content = claims(group, approver, DIGEST)
    signature = client.sign(key, DIGEST, [approver.sign(content)])
    verify_signature(suite, key.group_key, "key-1", DIGEST, signature.payload)
    again = client.stored_signature(key, DIGEST, content["iss"], content["jti"])
    assert again == signature
    with pytest.raises(thesmpc.ApiError) as caught:
        client.sign(key, DIGEST, [approver.sign(content)])
    assert caught.value.code == "ERR_AUTH_TOKEN_REPLAYED"
    assert len(set(client.signer_status(policy).values())) == 1

    sessions = 3
    if suite != PQ:
        for node in world.cluster.nodes:
            node.backup()
        refreshed = client.refresh(policy)
        assert refreshed.key.group_key == key.group_key
        assert refreshed.key.generation != key.generation
        assert sorted(refreshed.backups_missing) == ["signer-1", "signer-2", "signer-3"]
        with pytest.raises(thesmpc.ApiError) as caught:
            client.purge(policy)
        assert caught.value.code == "ERR_BACKUP_REQUIRED"
        for node in world.cluster.nodes:
            node.backup()
        client.purge(policy)
        assert all(len(node.states("key-1")) == 1 for node in world.cluster.nodes)
        key = refreshed.key
        sessions += 3
    signature = client.sign(key, DIGEST, [world.cluster.token(DIGEST)])
    verify_signature(suite, key.group_key, "key-1", DIGEST, signature.payload)
    report = client.audit()
    assert report["chain_valid"] is True
    assert report["record_count"] == len(world.services[0].records()) >= sessions
