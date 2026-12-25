"""Runs the real coordinator service beside the signer nodes of the test harness."""

from __future__ import annotations

import json
import signal
import socket
import sqlite3
import ssl
import subprocess
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from typing import Any

from harness import BIN, ApiError, Certificate, Cluster, Node, Process, RemoteSigner, request
from reference import JSON, Identity, Signer

COORDINATOR = BIN / "smpc-coordinator"
ALL = ["init", "sign", "refresh", "read", "audit"]


def program(*arguments: str | Path, stdin: str = "", code: int = 0) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        list(map(str, arguments)), input=stdin, capture_output=True, text=True, check=False, timeout=90
    )
    assert result.returncode == code, (arguments, result.stdout[-500:], result.stderr[-2000:])
    return result


class Client:
    """One client certificate with its requests."""

    def __init__(self, service: Service, certificate: Certificate) -> None:
        self.service, self.certificate = service, certificate

    def send(self, method: str, path: str, body: Any = None) -> JSON:
        address, pin = self.service.address, self.service.pin
        return request(address, self.certificate, pin, method, path, body)

    def get(self, path: str) -> JSON:
        return self.send("GET", path)

    def post(self, path: str, body: Any) -> JSON:
        return self.send("POST", path, body)

    def raw(self, method: str, path: str) -> tuple[list[str], bytes]:
        """Send a request without a body, and return every byte of the answer: its first lines and its body."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        context.load_cert_chain(self.certificate.path)
        host, port = self.service.address.rsplit(":", 1)
        with (
            socket.create_connection((host, int(port)), timeout=10) as plain,
            context.wrap_socket(plain) as connection,
        ):
            connection.sendall(f"{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
            head, _, body = b"".join(iter(lambda: connection.recv(65536), b"")).partition(b"\r\n\r\n")
        return [line for line in head.decode().split("\r\n") if not line.startswith("date:")], body

    def init(self, key_id: str | None = None, **changes: Any) -> JSON:
        group = self.service.cluster.group
        body = {
            "key_id": group.key_id if key_id is None else key_id,
            "suite_id": group.suite,
            "t": group.t,
            "n": group.n,
            "signer_ids": [f"signer-{number}" for number in range(1, group.n + 1)],
        }
        return self.post("/v1/keys/init", {**body, **changes})

    def sign(self, digest: bytes, tokens: list[str], key_id: str | None = None, **changes: Any) -> JSON:
        group = self.service.cluster.group
        body = {"suite_id": group.suite, "message_digest": digest.hex(), "approval_tokens": tokens}
        return self.post(f"/v1/keys/{key_id or group.key_id}/sign", {**body, **changes})

    def refresh(self, step: str = "refresh") -> JSON:
        group = self.service.cluster.group
        return self.post(f"/v1/keys/{group.key_id}/{step}", {"suite_id": group.suite})


class Service:
    """The coordinator process with its directory and its clients."""

    def __init__(self, cluster: Cluster, /, name: str = "coordinator-service", **settings: int) -> None:
        self.cluster, self.name, self.settings = cluster, name, settings
        self.directory = cluster.directory / name
        self.data = self.directory / "data"
        self.data.mkdir(parents=True)
        self.config = self.directory / "coordinator.toml"
        self.clients: list[tuple[str, str, list[str], list[str]]] = []
        self.process: Process | None = None
        self.write_config()
        self.run("setup", "--bundle", self.directory / "bundle.json")
        self.pin = self.bundle("bundle.json")

    def bundle(self, name: str) -> str:
        pin: str = json.loads((self.directory / name).read_text())["tls_sha512"]
        return pin

    def write_config(self) -> None:
        text = f'name = "{self.name}"\nlisten = "127.0.0.1:0"\ndata_dir = "{self.data}"\n'
        text += "".join(f"{name} = {value}\n" for name, value in self.settings.items())
        members: list[Node | RemoteSigner] = [*self.cluster.nodes, *self.cluster.remotes]
        for node in members:
            path = self.directory / f"{node.name}.json"
            path.write_text(json.dumps(node.bundle))
            text += f'[[signer]]\naddress = "{node.address}"\nbundle = "{path.name}"\n'
        for name, pin, operations, key_ids in self.clients:
            text += f'[[client]]\nname = "{name}"\nfingerprints = ["{pin}"]\n'
            text += f"operations = {json.dumps(operations)}\nkey_ids = {json.dumps(key_ids)}\n"
        self.config.write_text(text)

    def client(
        self, name: str, operations: list[str] | None = None, key_ids: list[str] | None = None
    ) -> Client:
        """Add a client to the configuration. It takes effect at the next start."""
        certificate = Certificate(self.directory, name)
        operations = ALL if operations is None else operations
        self.clients.append((name, certificate.fingerprint, operations, key_ids or ["*"]))
        return Client(self, certificate)

    def run(self, *arguments: str | Path, code: int = 0) -> subprocess.CompletedProcess[str]:
        return program(COORDINATOR, "--config", self.config, *arguments, code=code)

    @property
    def address(self) -> str:
        assert self.process
        return self.process.address

    @property
    def log(self) -> list[str]:
        assert self.process
        return self.process.log

    def start(self) -> None:
        self.write_config()
        self.process = Process([str(COORDINATOR), "--config", str(self.config), "run"], {})
        self.process.wait_ready()

    def stop(self, how: signal.Signals = signal.SIGTERM) -> int:
        assert self.process
        return self.process.stop(how)

    def restart(self, how: signal.Signals = signal.SIGTERM) -> None:
        self.stop(how)
        self.start()

    def records(self) -> list[JSON]:
        return [json.loads(line) for line in self.run("audit", "export").stdout.split("\n")[:-1]]

    def rows(self, table: str) -> int:
        with closing(sqlite3.connect(self.data / "coordinator.db")) as db:
            return int(db.execute(f"SELECT count(*) FROM {table}").fetchone()[0])  # noqa: S608

    def change(self, statement: str) -> None:
        """Change the database beside the service. A trigger can let one step of the service fail."""
        with closing(sqlite3.connect(self.data / "coordinator.db", timeout=20)) as db, db:
            db.execute(statement)


class Participant(RemoteSigner):
    """A Python participant that also answers the health check of the service."""

    def answer(self, path: str, request: JSON) -> JSON:
        if path == "/internal/health":
            health = {"name": self.name, "version": "test", "git_commit": "test"}
            return {**health, "storage_ok": True, "backup_required": False}
        return super().answer(path, request)


def keep_address(node: Node) -> None:
    """Let a node use its current port again after a restart, as a real host does."""
    node.config.write_text(node.config.read_text().replace('"127.0.0.1:0"', f'"{node.address}"'))


def participant(cluster: Cluster, number: int, identity: Identity) -> Participant:
    member = Participant(cluster.directory, f"signer-{number}", Signer(cluster.group, number, identity))
    ed25519, ml_dsa = identity.public()
    member.bundle.update(kind="signer", name=member.name, ed25519=ed25519.hex(), ml_dsa_65=ml_dsa.hex())
    return member


def real(
    cluster: Cluster,
    suite: str,
    t: int,
    n: int,
    *,
    foreign: bool = False,
    **options: Any,
) -> tuple[Service, Client]:
    """Start real signer nodes and the service, with one client that can do everything.

    With `foreign`, the last member is a Python participant.
    """
    cluster.prepare(suite, t, n - foreign, start=False, **options)
    if foreign:
        identity = Identity()
        cluster.group.roster.append(identity.public())
        cluster.remotes.append(participant(cluster, n, identity))
        for node in cluster.nodes:
            cluster.policy.install(node)
    service = Service(cluster)
    for node in cluster.nodes:
        node.pins.append([service.pin])
        node.write_config()
        node.start()
        keep_address(node)
    client = service.client("admin")
    service.start()
    return service, client


def remote(cluster: Cluster, suite: str, t: int, n: int, **settings: int) -> tuple[Service, Client]:
    """Start Python participants, which a test can make slow or dishonest, and the service."""
    cluster.prepare(suite, 2, 2, start=False)
    identities = [Identity() for _ in range(n)]
    cluster.group.t = t
    cluster.group.roster = [identity.public() for identity in identities]
    cluster.remotes += [participant(cluster, number, own) for number, own in enumerate(identities, 1)]
    cluster.nodes = []
    service = Service(cluster, "coordinator-service", **settings)
    client = service.client("admin")
    service.start()
    return service, client


def intercept(member: RemoteSigner, path: str, action: Callable[[JSON], JSON]) -> Callable[[], None]:
    """Replace one step of a Python participant. The result puts the honest step back."""
    honest = member.answer

    def answer(asked: str, body: JSON) -> JSON:
        return action(body) if asked == path else honest(asked, body)

    member.answer = answer  # type: ignore[method-assign, assignment]

    def restore() -> None:
        member.answer = honest  # type: ignore[method-assign]

    return restore


__all__ = ["ApiError", "Client", "Service", "intercept", "keep_address", "program", "real", "remote"]
