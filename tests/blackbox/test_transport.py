"""TLS, request limits, startup checks, and stop of a real signer process."""

from __future__ import annotations

import json
import os
import re
import resource
import signal
import socket
import ssl
import subprocess
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import pytest
from harness import BIN, Certificate, Cluster, Node, Policy, Process, rejects, request
from reference import FROST, HYBRID, Identity, sha512, u64, verify_envelope, verify_signature

DIGEST = sha512(b"a message")


@pytest.fixture
def node(cluster: Cluster) -> Node:
    cluster.prepare(FROST, 2, 2)
    return cluster.nodes[0]


def handshake(address: str, certificate: Path | None, *options: str) -> str:
    """Connect with the OpenSSL command line and return its output."""
    command = ["openssl", "s_client", "-connect", address, "-ign_eof", *options]
    if certificate:
        command += ["-cert", str(certificate), "-key", str(certificate)]
    query = "GET /internal/health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    result = subprocess.run(command, input=query, capture_output=True, text=True, check=False, timeout=20)
    return result.stdout + result.stderr


def test_only_pinned_post_quantum_tls_works(node: Node, tmp_path: Path) -> None:
    """REQ-TEST-011, REQ-SEC-001 to 004, 024"""
    assert node.process
    address, good = node.process.address, node.coordinators[0].path
    accepted = handshake(address, good, "-tls1_3", "-groups", "X25519MLKEM768")
    assert '"storage_ok":true' in accepted
    assert "X25519MLKEM768" in accepted
    assert "New Session Ticket" not in handshake(address, good, "-tls1_3", "-msg")
    for certificate, options in (
        (good, ["-tls1_3", "-groups", "X25519"]),
        (good, ["-tls1_3", "-groups", "P-256:X25519"]),
        (good, ["-tls1_2"]),
        (None, ["-tls1_3"]),
        (Certificate(tmp_path, "coordinator").path, ["-tls1_3"]),
    ):
        assert "storage_ok" not in handshake(address, certificate, *options), options


def test_a_second_pin_permits_rotation(cluster: Cluster, tmp_path: Path) -> None:
    """REQ-SEC-019, 025, REQ-OPS-015"""
    cluster.prepare(FROST, 2, 2)
    node = cluster.nodes[0]
    node.stop()
    new, second = Certificate(tmp_path, "coordinator"), Certificate(tmp_path, "tool")
    node.coordinators += [new, second]
    node.pins = [[cluster.certificate.fingerprint, new.fingerprint], [second.fingerprint]]
    node.write_config()
    old_pin, bundle = node.bundle["tls_sha512"], node.directory / "next.json"
    node.run("rotate-cert", "--bundle", str(bundle))
    new_pin = json.loads(bundle.read_text())["tls_sha512"]
    node.start()
    assert node.process
    for certificate in node.coordinators:
        assert request(node.process.address, certificate, old_pin, "GET", "/internal/health")["storage_ok"]
    node.stop()
    node.run("rotate-cert", "--activate")
    node.pins = [[new.fingerprint]]
    node.write_config()
    node.start()
    assert node.process
    assert request(node.process.address, new, new_pin, "GET", "/internal/health")["storage_ok"]
    for certificate in (cluster.certificate, second):
        with pytest.raises((ssl.SSLError, ConnectionError)):
            request(node.process.address, certificate, new_pin, "GET", "/internal/health")


def test_a_stalled_client_blocks_nobody(node: Node) -> None:
    """REQ-SEC-027"""
    assert node.process
    host, port = node.process.address.split(":")
    silent = [socket.create_connection((host, int(port))) for _ in range(50)]
    assert node.http("GET", "/internal/health")["storage_ok"]
    start = time.monotonic()
    silent[0].settimeout(15)
    assert silent[0].recv(1) == b""
    assert 8 < time.monotonic() - start < 13
    for connection in silent:
        connection.close()


def test_a_flood_of_strangers_displaces_only_itself(node: Node) -> None:
    """REQ-SEC-030, 031"""
    assert node.process
    host, port = node.process.address.split(":")
    start = time.monotonic()

    def connect(source: str) -> socket.socket:
        return socket.create_connection((host, int(port)), source_address=(source, 0))

    def closed(connection: socket.socket) -> bool:
        connection.setblocking(False)
        try:
            return connection.recv(1) == b""
        except BlockingIOError:
            return False
        except ConnectionError:
            return True

    others = [connect("127.0.0.2") for _ in range(20)]
    flood = [connect("127.0.0.1") for _ in range(492)]
    time.sleep(0.5)
    assert not any(map(closed, others + flood))
    flood += [connect("127.0.0.1") for _ in range(700)]
    time.sleep(0.5)
    assert node.http("GET", "/internal/health")["storage_ok"]
    assert time.monotonic() - start < 8, "the time limit of a handshake closes the connections too"
    assert not any(map(closed, others))
    # The oldest ones are closed. The health request was one more connection, and it is complete.
    assert [closed(one) for one in flood] == [True] * 701 + [False] * 491
    lines = [json.loads(line) for line in node.log if "tls_rejected" in line]
    assert 1 <= len(lines) <= time.monotonic() - start + 1
    for connection in others + flood:
        connection.close()


def test_one_peer_cannot_take_the_connections_of_another(new_cluster: Callable[..., Cluster]) -> None:
    """REQ-SEC-032, 033: the service starts with the usual soft limit of 1024 open files."""
    cluster = new_cluster()
    cluster.prepare(FROST, 2, 2, start=False)
    node = cluster.nodes[0]
    other = Certificate(cluster.directory, "coordinator-1")
    node.coordinators, node.pins = (
        [cluster.certificate, other],
        [[cluster.certificate.fingerprint], [other.fingerprint]],
    )
    node.write_config()
    command = f"ulimit -Sn 1024; exec {BIN / node.binary} --config {node.config} run"
    node.process = Process(["sh", "-c", command], node.env)
    node.process.wait_ready()
    _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    host, port = node.process.address.split(":")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    context.load_cert_chain(cluster.certificate.path)

    def connect(_: int) -> ssl.SSLSocket:
        return context.wrap_socket(socket.create_connection((host, int(port)), 10))

    def healthy(coordinator: int) -> float:
        start = time.monotonic()
        assert node.http("GET", "/internal/health", coordinator=coordinator)["storage_ok"]
        return time.monotonic() - start

    start = time.monotonic()
    with ThreadPoolExecutor(16) as pool:
        held = list(pool.map(connect, range(1023)))
    assert healthy(0) < 1, "one place is free"
    held.append(connect(0))
    with ThreadPoolExecutor(1) as pool:
        waiting = pool.submit(healthy, 0)
        time.sleep(1)
        assert healthy(1) < 1, "the other peer has its own places"
        assert not waiting.done()
        assert time.monotonic() - start < 9, "the time limit of an idle connection frees the places too"
        held.pop().close()
        assert 1 <= waiting.result(10) < 3
    for connection in held:
        connection.close()


def test_the_body_limit_works_in_both_directions(node: Node) -> None:
    """REQ-CRYP-016"""
    largest = b'"' + b"a" * (524288 - 2) + b'"'
    assert len(largest) == 524288
    rejects("ERR_INVALID_PARAMS", 400, node.http, "POST", "/internal/init/round1", largest)
    for body in (largest + b" ", largest * 40):
        rejects("ERR_PAYLOAD_TOO_LARGE", 413, node.http, "POST", "/internal/init/round1", body)
    assert node.http("GET", "/internal/health")["storage_ok"]


def test_malformed_requests_get_one_error(node: Node) -> None:
    """No request stops the process, and no answer contains an internal detail."""
    for body in (b"", b"{", b"[]", b"null", b'{"key_id":1}', b"\xff\xfe", b'{"a":1,"a":2}', b"[" * 100000):
        for path in (
            "init/round1",
            "init/finalize",
            "refresh/commit",
            "refresh/purge",
            "sign/round1",
            "sign/round2",
        ):
            error = rejects("ERR_INVALID_PARAMS", 400, node.http, "POST", f"/internal/{path}", body)
            assert set(error) == {
                "error_code", "session_id", "offending_participant", "disputed_participants", "token_consumed",
            }  # fmt: skip
    for method, path in (
        ("GET", "/"),
        ("GET", "/internal/keys/key-1"),
        ("PUT", "/internal/health"),
        ("POST", "/x"),
    ):
        rejects("ERR_INVALID_PARAMS", 400, node.http, method, path, b"{}")
    rejects("ERR_INVALID_PARAMS", 400, node.http, "GET", "/internal/keys/key-1?nonce=00")
    rejects("ERR_POLICY_MISMATCH", 409, node.http, "GET", f"/internal/keys/none?nonce={'0' * 64}")
    assert node.http("GET", "/internal/health")["storage_ok"]


def test_health_and_audit_head(node: Node) -> None:
    """REQ-AUD-008, REQ-AUD-010: the head of an empty chain is signed with the nonce of the caller."""
    health = node.http("GET", "/internal/health")
    assert (health["name"], health["backup_required"]) == ("signer-1", False)
    nonce = os.urandom(32)
    head = verify_envelope(
        node.http("GET", f"/internal/audit/head?nonce={nonce.hex()}")["head"], node.public()
    )
    assert (head.kind, head.body) == ("audit-head", nonce + u64(0) + bytes(64))


def failure(node: Node, *arguments: str) -> str:
    result = node.run(*(arguments or ("run",)), check=False)
    assert result.returncode != 0
    return result.stderr


def test_the_node_does_not_start_with_an_unsafe_setting(cluster: Cluster) -> None:
    """REQ-SEC-006, 018, 020, 023, 026, 028, REQ-ARCH-029, REQ-BKP-006"""
    cluster.prepare(FROST, 2, 2, start=False)
    node = cluster.nodes[0]
    stored = sha512((node.data / "signer.db").read_bytes())
    assert "already exists" in failure(node, "setup", "--bundle", str(node.directory / "again.json"))
    assert "already exists" in failure(node, "restore", "--input", str(node.config))
    assert sha512((node.data / "signer.db").read_bytes()) == stored

    # strace makes one system call fail.
    for call, message in (("mlockall", "cannot lock the memory"), ("prlimit64", "cannot disable core dumps")):
        command = [
            "strace",
            "-f",
            "-o",
            "/dev/null",
            "-e",
            f"trace={call}",
            "-e",
            f"inject={call}:error=EPERM",
        ]
        command += [str(BIN / node.binary), "--config", str(node.config), "run"]
        result = subprocess.run(command, capture_output=True, text=True, check=False, timeout=20)
        assert (result.returncode, message in result.stderr) == (1, True), result.stderr

    limited = f"ulimit -l {255 * 1024}; exec {BIN / node.binary} --config {node.config} run"
    result = subprocess.run(["sh", "-c", limited], capture_output=True, text=True, check=False, timeout=20)
    assert (result.returncode, "memory lock limit" in result.stderr) == (1, True), result.stderr

    node.credential.chmod(0o604)
    assert "other users can access" in failure(node)
    node.credential.chmod(0o640)
    secret = node.credential.read_text()
    node.credential.write_text("00" * 32)
    assert "master key is wrong" in failure(node)
    node.credential.write_text("short")
    assert "64 hexadecimal characters" in failure(node)
    node.credential.write_text(secret)

    copy = node.directory / "key-on-the-same-disk"
    copy.write_text(secret)
    copy.chmod(0o600)
    good = node.config.read_text()
    node.config.write_text(good.replace(str(node.credential), str(copy)))
    assert "same device" in failure(node)
    node.config.write_text(good)

    policy = node.policies / "key-1.toml"
    text = policy.read_text()
    for old, new in (
        ("required_approvals = 1", "required_approvals = 2"),
        ("required_approvals = 1", "required_approvals = 0"),
        ("t = 2", "t = 1"),
        ("t = 2", "t = 3"),
        ("[[approver]]", "unknown = 1\n[[approver]]"),
    ):
        policy.write_text(text.replace(old, new))
        assert "key-1.toml" in failure(node), new
    policy.write_text(text)

    database = node.data / "signer.db"
    subprocess.run(
        [
            "python3",
            "-c",
            f"import sqlite3; c=sqlite3.connect({str(database)!r}); c.execute('PRAGMA user_version=2')",
        ],
        check=True,
    )
    before = sha512(database.read_bytes())
    assert "storage format 2" in failure(node)
    assert "storage format 2" in failure(node, "status")
    assert sha512(database.read_bytes()) == before


def test_a_passphrase_opens_the_storage(cluster: Cluster) -> None:
    """REQ-SEC-006, 022"""
    node = Node(cluster.directory, "signer-1", [cluster.certificate])
    text = re.sub(r"master_key = .*", "master_key = { passphrase = true }", node.config.read_text())
    node.config.write_text(text)
    node.run("setup", "--bundle", str(node.directory / "bundle.json"), stdin="correct horse\n")
    assert "wrong" in node.run("backup", "--output", "/tmp/x", stdin="wrong horse\n", check=False).stderr  # noqa: S108
    assert "empty" in node.run("backup", "--output", "/tmp/x", stdin="\n", check=False).stderr  # noqa: S108
    node.run("backup", "--output", str(node.directory / "backup"), stdin="correct horse\n")


def test_the_process_is_hardened_and_stops_cleanly(cluster: Cluster) -> None:
    """REQ-SEC-008, 017"""
    cluster.prepare(FROST, 2, 2)
    # The control: this test can open the memory of a child process without the protection.
    with subprocess.Popen(["sleep", "60"]) as plain:
        Path(f"/proc/{plain.pid}/mem").open("rb").close()
        plain.kill()
    for node, how in zip(cluster.nodes, (signal.SIGTERM, signal.SIGINT), strict=True):
        assert node.process
        proc = Path(f"/proc/{node.process.process.pid}")
        limits, status = (proc / "limits").read_text(), (proc / "status").read_text()
        assert re.search(r"Max core file size\s+0\s+0", limits)
        locked = re.search(r"VmLck:\s+(\d+) kB", status)
        assert locked
        assert int(locked[1]) > 1000
        with pytest.raises(PermissionError):
            (proc / "mem").open("rb").close()
        assert node.stop(how) == 0
        assert any("all secrets are overwritten" in line for line in node.log)


def test_two_processes_cannot_share_one_storage(node: Node) -> None:
    assert "another signer process" in failure(node)


def test_policies_reload_only_as_a_valid_set(cluster: Cluster) -> None:
    """REQ-ARCH-027, 028"""
    coordinator = cluster.prepare(FROST, 2, 2)
    node = cluster.nodes[0]
    assert node.process
    second = node.policies / "key-2.toml"
    second.write_text("key_id = 1")
    node.process.process.send_signal(signal.SIGHUP)
    node.process.wait_log("policies_kept")
    assert node.call("/internal/init/round1", coordinator.round1_request(os.urandom(32)))
    second.write_text((node.policies / "key-1.toml").read_text().replace("key-1", "key-2"))
    node.process.process.send_signal(signal.SIGHUP)
    node.process.wait_log("2 policies")
    rejects("ERR_KEY_NOT_FOUND", 404, node.status, "key-2")


def test_each_fixed_value_of_a_policy_is_checked(cluster: Cluster) -> None:
    """REQ-ARCH-021 to 023, 026: a node reads one file for each key group and serves only the group it created."""
    coordinator = cluster.prepare(HYBRID, 2, 2)
    generation = coordinator.create()
    node = cluster.nodes[0]
    path = node.policies / "key-1.toml"
    good = path.read_text()
    assert "matches the stored key group" in node.run("check-policy").stdout

    # Each necessary field, and each field of a signer node and of an approver.
    names = ["key_id", "suite_id", "t", "service_name", "required_approvals"]
    for name in [*names, "name", "ed25519", "ml_dsa_65", "iss", "alg", "public_key"]:
        changed, count = re.subn(rf"(?m)^{name} = .*\n", "", good, count=1)
        assert count == 1, name
        path.write_text(changed)
        assert node.run("check-policy", check=False).returncode == 1, name
    limits = "max_token_lifetime_seconds = 60\nrate_limit = { count = 1, window_seconds = 60 }\n"
    path.write_text(limits + good)
    node.run("check-policy")

    group = cluster.group
    swapped = replace(group, roster=group.roster[::-1])
    stranger = replace(group, roster=[group.roster[0], Identity().public()])
    larger = replace(group, roster=[*group.roster, Identity().public()])
    for wrong in (swapped, stranger, larger, replace(larger, t=3)):
        path.write_text(Policy(wrong, [cluster.approver]).text())
        assert "DOES NOT MATCH" in node.run("check-policy", check=False).stdout
        node.stop()
        node.start()
        nonce = f"nonce={'0' * 64}"
        rejects("ERR_POLICY_MISMATCH", 409, node.http, "GET", f"/internal/keys/key-1?{nonce}")
        request = {"session_id": "00" * 32, **coordinator.fixed(), "generation": generation}
        rejects("ERR_POLICY_MISMATCH", 409, node.call, "/internal/sign/round1", request)
    path.write_text(good)
    node.stop()
    node.start()
    signature = coordinator.sign(generation, [1, 2], DIGEST, [cluster.token(DIGEST)])
    verify_signature(HYBRID, coordinator.group_key(), "key-1", DIGEST, signature)


def test_logs_are_json_lines_with_codes(node: Node) -> None:
    """REQ-OPS-002"""
    session = "ab" * 32
    body = {"session_id": session, "key_id": "key-1", "suite_id": FROST, "generation": "00" * 64}
    rejects("ERR_KEY_NOT_FOUND", 404, node.http, "POST", "/internal/sign/round1", body)
    assert node.process
    node.process.wait_log("ERR_KEY_NOT_FOUND")
    line = json.loads(next(line for line in node.log if "ERR_KEY_NOT_FOUND" in line))
    assert (line["session_id"], line["key_id"], line["error_code"]) == (session, "key-1", "ERR_KEY_NOT_FOUND")
