"""Backup, loss of a disk, restore, and the operator commands."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from harness import ApiError, Cluster, Driver, Node, Policy, claims, rejects
from reference import FROST, HYBRID, Approver, lp, sha512, verify_signature

DIGEST = sha512(b"a message")
MAGIC = b"THESMPC-v1.1-backup\n"
SIGN2 = "/internal/sign/round2"


def lose_disk(node: Node) -> None:
    node.stop()
    shutil.rmtree(node.data)
    node.data.mkdir()


def restore(node: Node, path: Path, key: str) -> None:
    """Restore on an empty disk with a new master key, and start the node."""
    node.credential.write_text("5a" * 32)
    node.run("restore", "--input", str(path), stdin=key + "\n")
    node.start()


def fresh_time() -> int:
    """Return a time that a restored node accepts. It must be more than 60 seconds after the restore. REQ-BKP-007"""
    time.sleep(1.1)
    return int(time.time()) + 60


def fresh_token(cluster: Cluster) -> str:
    return cluster.token(DIGEST, iat=fresh_time())


def sign(cluster: Cluster, generation: str, signers: list[int], tokens: list[str]) -> None:
    signature = cluster.coordinator.sign(generation, signers, DIGEST, tokens)
    verify_signature(cluster.group.suite, cluster.coordinator.group_key(), "key-1", DIGEST, signature)


@pytest.mark.parametrize("suite", [FROST, HYBRID])
def test_a_disk_loss_right_after_a_refresh(cluster: Cluster, suite: str) -> None:
    """REQ-TEST-028, 038, REQ-OPS-006, REQ-BKP-001, 002, 005, 010, 013, REQ-REFR-029"""
    coordinator = cluster.prepare(suite, 2, 2)
    driver = Driver(cluster)
    old = coordinator.create()
    first = [node.backup() for node in cluster.nodes]
    new = coordinator.refresh(old)
    # Node 1 loses its disk before anybody made a backup of the new shares. Both nodes are necessary here.
    node = cluster.nodes[0]
    lose_disk(node)
    restore(node, *first[0])
    assert node.states("key-1") == {old: (1, "ACTIVE", True)}
    assert cluster.nodes[1].states("key-1") == {old: (1, "RETIRED", True), new: (2, "ACTIVE", False)}
    sign(cluster, old, [1, 2], [fresh_token(cluster)])
    # The next refresh starts from the generation that every backup contains.
    third = driver.run("refresh")["generation"]
    output = [one.run("backup", "--output", str(one.directory / "second")).stdout for one in cluster.nodes]
    assert all("destroy the earlier backup files" in text for text in output)
    assert all("After the purge, make a new backup and destroy this file too" in text for text in output)
    assert driver.run("purge") == []
    # The file of the next backup contains no former share, so it needs no such instruction.
    output = [one.run("backup", "--output", str(one.directory / "third")).stdout for one in cluster.nodes]
    assert all("destroy the earlier backup files" in text for text in output)
    assert not any("former" in text for text in output)
    for one in cluster.nodes:
        assert one.states("key-1") == {third: (one.states("key-1")[third][0], "ACTIVE", True)}
    sign(cluster, third, [1, 2], [fresh_token(cluster)])


def test_a_restore_brings_back_no_approver(cluster: Cluster) -> None:
    """REQ-TEST-029, 040, REQ-BKP-007 to 009, REQ-ARCH-024"""
    bob = Approver("bob")
    coordinator = cluster.prepare(FROST, 2, 2, approvers=[cluster.approver, bob])
    generation = coordinator.create()
    node = cluster.nodes[0]
    old_token = cluster.token(DIGEST)
    path, key = node.backup()
    lose_disk(node)
    (node.policies / "key-1.toml").unlink()
    restore(node, path, key)
    # Without a current policy the node does nothing for this key group.
    request = {"session_id": "00" * 32, **coordinator.fixed(), "generation": generation}
    rejects("ERR_POLICY_MISMATCH", 409, node.call, "/internal/sign/round1", request)
    rejects("ERR_POLICY_MISMATCH", 409, node.status, "key-1")
    node.stop()
    # Bob lost the permission after the backup. The current policy does not name Bob.
    Policy(cluster.group, [cluster.approver]).install(node)
    node.start()
    session, commits = coordinator.sign_round1(generation, [1, 2])
    fresh = fresh_token(cluster)
    from_bob = bob.sign(claims(cluster.group, bob, DIGEST, iat=fresh_time()))
    for wrong in (from_bob, old_token):
        body = coordinator.round2_request(session, generation, commits, DIGEST, [wrong])
        rejects("ERR_AUTH_TOKEN_INVALID", 403, node.call, SIGN2, body)
    # The other node was not restored, so there the old token still works. The cause is the restore.
    body = coordinator.round2_request(session, generation, commits, DIGEST, [old_token])
    assert cluster.nodes[1].call(SIGN2, body)["signature_share"]
    sign(cluster, generation, [1, 2], [fresh])


def test_a_damaged_backup_restores_nothing(cluster: Cluster) -> None:
    """REQ-BKP-012"""
    cluster.prepare(FROST, 2, 2).create()
    node = cluster.nodes[0]
    path, key = node.backup()
    good = path.read_bytes()
    lose_disk(node)
    places = [0, len(MAGIC) - 1, len(MAGIC), len(MAGIC) + 12, len(good) // 2, len(good) - 17, len(good) - 1]
    damaged = [good[:at] + bytes([good[at] ^ 1]) + good[at + 1 :] for at in places]
    damaged += [b"", good[:-1], good + b"\0", good[: len(MAGIC)], good[: len(MAGIC) + 20]]
    for data in damaged:
        path.write_bytes(data)
        assert node.run("restore", "--input", str(path), stdin=key + "\n", check=False).returncode == 1
        assert list(node.data.iterdir()) == []
    path.write_bytes(good)
    for wrong in ("00" * 32, key[:-1], key + "00", "", key[:-1] + ("0" if key[-1] != "0" else "1")):
        assert node.run("restore", "--input", str(path), stdin=wrong + "\n", check=False).returncode == 1
        assert list(node.data.iterdir()) == []
    restore(node, path, key)
    assert node.status("key-1")


def test_the_content_of_a_backup(cluster: Cluster) -> None:
    """REQ-BKP-001 to 003, 008, REQ-SEC-009: Python decrypts the file and finds no policy and no nonce."""
    coordinator = cluster.prepare(HYBRID, 2, 2)
    generation = coordinator.create()
    node = cluster.nodes[0]
    first = node.backup()
    cluster.nodes[1].backup()
    new = coordinator.refresh(generation)
    session, commits = coordinator.sign_round1(new, [1, 2])
    path, key = node.backup()
    assert path.stat().st_mode & 0o777 == 0o600
    assert key != first[1]
    data = path.read_bytes()
    assert data.startswith(MAGIC)
    nonce, record = data[len(MAGIC) :][:12], data[len(MAGIC) + 12 :]
    plain = AESGCM(bytes.fromhex(key)).decrypt(nonce, record, MAGIC)
    content = json.loads(plain)
    assert set(content) == {"created", "identity", "tls_certificate", "tls_key", "groups"}
    (group,) = content["groups"]
    fields = {"key_id", "suite_id", "t", "n", "participant", "policy_hash", "pq_key", "generations"}
    assert set(group) == fields
    assert [(g["id"], g["epoch"]) for g in group["generations"]] == [(generation, 1), (new, 2)]
    assert all(len(g["share"]) == 64 for g in group["generations"])
    absent = [session, commits[0]["hiding"], cluster.approver.public().hex(), cluster.certificate.fingerprint]
    absent += ["alice", "smpc-test", "coordinator-0"]
    for text in absent:
        assert text.encode() not in plain, text
    # The storage files and the log show no secret.
    assert node.process
    rejects(
        "ERR_AUTH_TOKEN_INVALID",
        403,
        node.call,
        SIGN2,
        coordinator.round2_request(session, new, commits, DIGEST, ["x"]),
    )
    node.process.wait_log("token_rejected")
    log = "\n".join(node.process.log)
    for secret in (*(g["share"] for g in group["generations"]), group["pq_key"], content["identity"]):
        assert secret not in log
    disk = b"".join(p.read_bytes() for p in node.data.iterdir())
    for held in group["generations"]:
        assert bytes.fromhex(held["share"]) not in disk
        assert held["share"].encode() not in disk
    assert bytes.fromhex(group["pq_key"]) not in disk
    assert bytes.fromhex(generation) in disk


def test_a_backup_beside_a_busy_node(cluster: Cluster) -> None:
    """REQ-BKP-011"""
    coordinator = cluster.prepare(FROST, 2, 2)
    generation = coordinator.create()
    done = threading.Event()

    def signatures() -> int:
        count = 0
        while not done.is_set():
            sign(cluster, generation, [1, 2], [cluster.token(DIGEST)])
            count += 1
        return count

    with ThreadPoolExecutor(2) as pool:
        running = [pool.submit(signatures) for _ in range(2)]
        for _ in range(5):
            path, key = cluster.nodes[0].backup()
        done.set()
        assert all(future.result() > 0 for future in running)
    lose_disk(cluster.nodes[0])
    restore(cluster.nodes[0], path, key)
    sign(cluster, generation, [1, 2], [fresh_token(cluster)])


def test_the_status_command(cluster: Cluster) -> None:
    """REQ-OPS-014, REQ-BKP-004"""
    coordinator = cluster.prepare(HYBRID, 2, 2)
    node = cluster.nodes[0]
    assert "no key groups" in node.run("status").stdout
    first = coordinator.create()
    assert "BACKUP REQUIRED" in node.run("status").stdout
    node.backup()
    cluster.nodes[1].backup()
    assert "BACKUP REQUIRED" not in node.run("status").stdout
    second = coordinator.refresh(first)
    pending = coordinator.new_generation(first)
    assert pending
    lines = node.run("status").stdout.splitlines()
    assert lines[1] == f"key-1: {HYBRID}, 2 of 2, participant 1"
    shown = {line.split()[3]: line for line in lines[2:]}
    assert len(shown) == 3
    old, active = shown[first[:16]], shown[second[:16]]
    assert "epoch 1  RETIRED" in old
    assert "in the newest backup" in old
    assert "epoch 2  ACTIVE" in active
    assert "BACKUP REQUIRED" in active
    assert sum("PENDING" in line for line in lines) == 1


def test_each_stored_secret_has_one_place(cluster: Cluster) -> None:
    """REQ-SEC-005, 014, REQ-CRYP-011: Python decrypts the storage, and a moved ciphertext is useless."""
    coordinator = cluster.prepare(HYBRID, 2, 2)
    generation = coordinator.create()
    backups = [node.backup() for node in cluster.nodes]
    new = coordinator.refresh(generation)
    node = cluster.nodes[0]
    path, key = backups[0]
    data = path.read_bytes()[len(MAGIC) :]
    (group,) = json.loads(AESGCM(bytes.fromhex(key)).decrypt(data[:12], data[12:], MAGIC))["groups"]

    def bound(kind: str, held: str) -> bytes:
        return b"THESMPC-v1.1-storage" + lp(kind.encode()) + lp(b"key-1") + bytes.fromhex(held)

    def change(statement: str, *values: object) -> None:
        with sqlite3.connect(node.data / "signer.db") as db:
            assert db.execute(statement, values).rowcount == 1

    node.stop()
    with sqlite3.connect(node.data / "signer.db") as db:
        rows = dict(db.execute("SELECT id, share FROM generations").fetchall())
        (pq,) = db.execute("SELECT pq_key FROM key_groups").fetchone()
    vault = AESGCM(bytes.fromhex(node.credential.read_text()))
    old_share, new_share = rows[bytes.fromhex(generation)], rows[bytes.fromhex(new)]
    share = vault.decrypt(old_share[:12], old_share[12:], bound("share", generation))
    assert share.hex() == group["generations"][0]["share"]
    assert vault.decrypt(pq[:12], pq[12:], bound("pq-key", "00" * 64)).hex() == group["pq_key"]
    for kind, held in (("share", new), ("pq-key", generation), ("share", "00" * 64)):
        with pytest.raises(InvalidTag):
            vault.decrypt(old_share[:12], old_share[12:], bound(kind, held))

    def sign() -> bytes:
        return coordinator.sign(new, [1, 2], DIGEST, [cluster.token(DIGEST)])

    update = "UPDATE generations SET share = ? WHERE id = ?"
    for wrong in (old_share, new_share[:-1] + bytes([new_share[-1] ^ 1]), new_share[:20]):
        change(update, wrong, bytes.fromhex(new))
        node.start()
        with pytest.raises(ApiError):
            sign()
        node.stop()
    change(update, new_share, bytes.fromhex(new))
    node.start()
    verify_signature(HYBRID, coordinator.group_key(), "key-1", DIGEST, sign())


def test_a_node_takes_part_only_with_its_own_envelope(cluster: Cluster) -> None:
    """REQ-DKG-043: the former envelope has a valid signature of this node, but its secrets are gone."""
    coordinator = cluster.prepare(FROST, 2, 2)
    node = cluster.nodes[0]
    for own in (False, True):
        request = coordinator.round1_request(os.urandom(32))
        head = {"session_id": request["session_id"], **coordinator.fixed()}
        backup = node.backup()
        former, peer = (one.call("/internal/init/round1", request)["envelope"] for one in cluster.nodes)
        lose_disk(node)
        restore(node, *backup)
        new = node.call("/internal/init/round1", request)["envelope"]
        assert new != former
        for one in cluster.nodes:
            body = {**head, "envelopes": [new if own else former, peer]}
            if own or one is not node:
                assert len(one.call("/internal/init/round2", body)["envelopes"]) == 1
            else:
                rejects("ERR_DKG_ABORTED", 502, one.call, "/internal/init/round2", body)
        # Ends the open session of the other node.
        rejects(
            "ERR_DKG_ABORTED",
            502,
            cluster.nodes[1].call,
            "/internal/init/finalize",
            {**head, "envelopes": []},
        )
