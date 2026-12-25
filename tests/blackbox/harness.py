"""Start real signer processes, and talk to them as a coordinator that can break every rule."""

from __future__ import annotations

import datetime as dt
import hashlib
import http.client
import http.server
import json
import os
import re
import secrets
import signal
import ssl
import subprocess
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID
from reference import (
    FROST,
    JSON,
    NO_BASE,
    Approver,
    Envelope,
    Group,
    Identity,
    Signer,
    frost_aggregate,
    has_frost,
    signing_payload,
    u16,
)

BIN = Path(os.environ.get("SMPC_BIN", "/target/release"))
#: The master key files must be on another device than the storage. The test container mounts a memory disk here.
CREDENTIALS = Path(os.environ.get("SMPC_TEST_CREDENTIALS", "/cred"))
AUDIENCE = "smpc-test"


class ApiError(Exception):
    """An error response of a signer node or of the coordinator."""

    def __init__(self, status: int, body: JSON) -> None:
        super().__init__(f"{status} {body}")
        self.status, self.body, self.code = status, body, body["error_code"]


class Certificate:
    """A self-signed client or server certificate."""

    def __init__(self, directory: Path, name: str) -> None:
        key = Ed25519PrivateKey.generate()
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        now = dt.datetime.now(dt.UTC)
        builder = x509.CertificateBuilder(subject, subject, key.public_key(), x509.random_serial_number())
        certificate = (
            builder.not_valid_before(now).not_valid_after(now + dt.timedelta(days=1)).sign(key, None)
        )
        encoding, private = serialization.Encoding, serialization.PrivateFormat.PKCS8
        self.path = directory / f"{name}-{secrets.token_hex(4)}.pem"
        self.path.write_bytes(
            certificate.public_bytes(encoding.PEM)
            + key.private_bytes(encoding.PEM, private, serialization.NoEncryption())
        )
        self.fingerprint = hashlib.sha512(certificate.public_bytes(encoding.DER)).hexdigest()


def request(
    address: str,
    certificate: Certificate,
    pin: str,
    method: str,
    path: str,
    body: Any = None,
) -> JSON:
    """Send one request over a new pinned TLS connection and return the JSON answer."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    context.load_cert_chain(certificate.path)
    connection = http.client.HTTPSConnection(address, context=context, timeout=60)
    try:
        connection.connect()
        assert isinstance(connection.sock, ssl.SSLSocket)
        peer = connection.sock.getpeercert(binary_form=True)
        assert peer
        assert hashlib.sha512(peer).hexdigest() == pin
        data = body if isinstance(body, bytes) else None if body is None else json.dumps(body).encode()
        connection.request(method, path, data, {"Content-Type": "application/json"})
        answer = connection.getresponse()
        value: JSON = json.loads(answer.read())
    finally:
        connection.close()
    if answer.status != 200:
        raise ApiError(answer.status, value)
    return value


def fill(place: Path) -> Path:
    """Use up the free space of a small file system, and return the file to delete afterwards."""
    assert place.stat().st_dev != Path("/").stat().st_dev, "only a separate file system may be filled"
    path = place / "fill"
    with path.open("wb", buffering=0) as file:
        for size in (1 << 16, 1 << 12, 1):
            try:
                while True:
                    file.write(bytes(size))
            except OSError:
                continue
    return path


class Process:
    """One product process with its log. Only this object stops it, by its own PID."""

    def __init__(self, command: list[str], env: dict[str, str], stdin: str | None = None) -> None:
        self.process = subprocess.Popen(
            command,
            env={**os.environ, **env},
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.log: list[str] = []
        self.address = ""
        self._ready = threading.Event()
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()
        assert self.process.stdin
        if stdin is not None:
            self.process.stdin.write(stdin + "\n")
        self.process.stdin.close()

    def _read(self) -> None:
        assert self.process.stderr
        for line in self.process.stderr:
            self.log.append(line.rstrip())
            if found := re.search(r"serves (\S+),", line):
                self.address = found[1]
                self._ready.set()
        self._ready.set()

    def wait_ready(self) -> None:
        assert self._ready.wait(30), self.log
        assert self.address, self.log

    def wait_exit(self) -> int:
        code = self.process.wait(30)
        self._reader.join(10)
        return code

    def stop(self, how: signal.Signals = signal.SIGTERM) -> int:
        if self.process.poll() is None:
            self.process.send_signal(how)
        return self.wait_exit()

    def wait_log(self, text: str) -> None:
        end = time.monotonic() + 10
        while not any(text in line for line in self.log):
            assert time.monotonic() < end, (text, self.log)
            time.sleep(0.02)


class Node:
    """One signer node: its directories, its keys, and its process."""

    def __init__(
        self, directory: Path, name: str, coordinators: list[Certificate], binary: str = "smpc-signer"
    ) -> None:
        self.directory, self.name, self.binary = directory / name, name, binary
        self.coordinators, self.pins = coordinators, [[c.fingerprint] for c in coordinators]
        self.data, self.policies = self.directory / "data", self.directory / "policies"
        self.data.mkdir(parents=True)
        self.policies.mkdir()
        self.credential = CREDENTIALS / f"{name}-{secrets.token_hex(8)}"
        self.credential.write_text(secrets.token_hex(32))
        self.credential.chmod(0o600)
        self.config = self.directory / "signer.toml"
        self.process: Process | None = None
        self.env: dict[str, str] = {}
        self.write_config()
        self.bundle: JSON = {}

    def write_config(self, extra: str = "") -> None:
        text = f"""name = "{self.name}"
listen = "127.0.0.1:0"
data_dir = "{self.data}"
policy_dir = "{self.policies}"
master_key = {{ file = "{self.credential}" }}
{extra}"""
        for number, pins in enumerate(self.pins):
            text += f'\n[[coordinator]]\nname = "coordinator-{number}"\nfingerprints = {json.dumps(pins)}\n'
        self.config.write_text(text)

    def run(self, *arguments: str, stdin: str = "", check: bool = True) -> subprocess.CompletedProcess[str]:
        """Run one command of the signer program to its end."""
        command = [str(BIN / self.binary), "--config", str(self.config), *arguments]
        result = subprocess.run(
            command,
            input=stdin,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
            env={**os.environ, **self.env},
        )
        assert not check or result.returncode == 0, result.stderr
        return result

    def setup(self) -> JSON:
        path = self.directory / "bundle.json"
        self.run("setup", "--bundle", str(path))
        bundle: JSON = json.loads(path.read_text())
        self.bundle = bundle
        return bundle

    def public(self) -> tuple[bytes, bytes]:
        return bytes.fromhex(self.bundle["ed25519"]), bytes.fromhex(self.bundle["ml_dsa_65"])

    def start(self, env: dict[str, str] | None = None) -> None:
        command = [str(BIN / self.binary), "--config", str(self.config), "run"]
        self.process = Process(command, {**self.env, **(env or {})})
        self.process.wait_ready()

    def stop(self, how: signal.Signals = signal.SIGTERM) -> int:
        assert self.process
        return self.process.stop(how)

    @property
    def address(self) -> str:
        """The current address, or one that nobody serves while the node is down."""
        return self.process.address if self.process and self.process.process.poll() is None else "127.0.0.1:1"

    @property
    def log(self) -> list[str]:
        assert self.process
        return self.process.log

    def http(self, method: str, path: str, body: Any = None, coordinator: int = 0) -> JSON:
        assert self.process
        return request(
            self.process.address,
            self.coordinators[coordinator],
            self.bundle["tls_sha512"],
            method,
            path,
            body,
        )

    def call(self, path: str, body: JSON) -> JSON:
        return self.http("POST", path, body)

    def status(self, key_id: str) -> JSON:
        """Return the verified status body together with the answer."""
        nonce = secrets.token_hex(32)
        answer = self.http("GET", f"/internal/keys/{key_id}?nonce={nonce}")
        assert Envelope.decode(answer["status"]).body[:32].hex() == nonce
        return answer

    def states(self, key_id: str) -> dict[str, tuple[int, str, bool]]:
        """Map each held generation to its epoch, state, and backup flag."""
        return {
            g["generation"]: (g["key_epoch"], g["state"], g["backed_up"])
            for g in self.status(key_id)["generations"]
        }

    def backup(self) -> tuple[Path, str]:
        path = self.directory / f"backup-{secrets.token_hex(4)}"
        output = self.run("backup", "--output", str(path)).stdout
        found = re.search(r"Backup key: ([0-9a-f]{64})", output)
        assert found, output
        return path, found[1]


Member = Node | Signer
Change = Callable[[str, int, JSON], JSON]


def unchanged(_step: str, _receiver: int, body: JSON) -> JSON:
    return body


def quoted(text: str) -> str:
    """Return a TOML string. TOML has no surrogate pairs, and it does not permit a raw DEL character."""
    return json.dumps(text, ensure_ascii=False).replace("\x7f", "\\u007f")


class Policy:
    """The policy file of one key group."""

    def __init__(self, group: Group, approvers: list[Approver], required: int = 1, extra: str = "") -> None:
        self.group, self.approvers, self.required, self.extra = group, approvers, required, extra

    def text(self) -> str:
        group = self.group
        lines = [
            f'key_id = "{group.key_id}"\nsuite_id = "{group.suite}"\nt = {group.t}',
            f'service_name = "{AUDIENCE}"\nrequired_approvals = {self.required}\n{self.extra}',
        ]
        for number, (ed25519, ml_dsa) in enumerate(group.roster, 1):
            lines.append(
                f'[[signer]]\nname = "signer-{number}"\ned25519 = "{ed25519.hex()}"\nml_dsa_65 = "{ml_dsa.hex()}"'
            )
        lines += [
            f'[[approver]]\niss = {quoted(a.iss)}\nalg = "{a.alg}"\npublic_key = "{a.public().hex()}"'
            for a in self.approvers
        ]
        return "\n".join(lines) + "\n"

    def install(self, node: Node) -> None:
        (node.policies / f"{self.group.key_id}.toml").write_text(self.text())


class Coordinator:
    """Runs the protocol steps for one key group. `change` can replace each request before it is sent."""

    def __init__(self, group: Group, members: list[Member]) -> None:
        self.group, self.members = group, members

    def fixed(self) -> JSON:
        return {"key_id": self.group.key_id, "suite_id": self.group.suite}

    def round1_request(self, session: bytes, base: str | None = None) -> JSON:
        body = {
            "session_id": session.hex(),
            **self.fixed(),
            "t": self.group.t,
            "n": self.group.n,
            "policy_hash": self.group.policy_hash().hex(),
        }
        return body if base is None else {**body, "base_generation": base}

    def new_generation(
        self, base: str | None = None, change: Change = unchanged, session: bytes | None = None
    ) -> list[JSON]:
        """Run steps 1 to 3 and return the confirmations."""
        session = session or os.urandom(32)
        kind = "init" if base is None else "refresh"
        numbered = list(enumerate(self.members, 1))

        def step(name: str, body: Callable[[int], JSON]) -> list[JSON]:
            return [m.call(f"/internal/{kind}/{name}", change(name, i, body(i))) for i, m in numbered]

        head = {"session_id": session.hex(), **self.fixed()}
        first = [a["envelope"] for a in step("round1", lambda _: self.round1_request(session, base))]
        second = step("round2", lambda _: {**head, "envelopes": first})
        mail = [envelope for answer in second for envelope in answer["envelopes"]]
        third = step(
            "finalize", lambda i: {**head, "envelopes": [e for e in mail if Envelope.decode(e).receiver == i]}
        )
        for answer in third:
            if answer["complaint"]:
                raise Complaint(answer["complaint"])
        return [answer["confirmation"] for answer in third]

    def record(self, generation: str, activations: list[JSON] | None = None) -> JSON:
        """Build the key record of a generation from the first real node, as a coordinator returns it."""
        node = next(m for m in self.members if isinstance(m, Node))
        status = node.status(self.group.key_id)
        held = next(g for g in status["generations"] if g["generation"] == generation)
        return {
            **self.fixed(),
            "t": self.group.t,
            "n": self.group.n,
            "policy_hash": self.group.policy_hash().hex(),
            **{
                name: held[name]
                for name in ("key_epoch", "generation", "group_key", "verifying_shares", "confirmations")
            },
            "activations": held["activations"] if activations is None else activations,
        }

    def commit(self, confirmations: list[JSON], only: list[int] | None = None) -> list[JSON]:
        """Send all confirmations to the given members and return their activation statements."""
        kind = "init" if Envelope.decode(confirmations[0]).base == NO_BASE else "refresh"
        body = {**self.fixed(), "confirmations": confirmations}
        wanted = [m for i, m in enumerate(self.members, 1) if only is None or i in only]
        return [m.call(f"/internal/{kind}/commit", body)["envelope"] for m in wanted]

    def create(self) -> str:
        """Create the key group and return its generation."""
        confirmations = self.new_generation()
        self.commit(confirmations)
        return generation_of(confirmations)

    def refresh(self, base: str) -> str:
        confirmations = self.new_generation(base)
        self.commit(confirmations)
        return generation_of(confirmations)

    def purge_request(self, generation: str) -> JSON:
        nodes = [m for m in self.members if isinstance(m, Node)]
        activations: list[JSON] = []
        for node in nodes:
            held = next(
                g for g in node.status(self.group.key_id)["generations"] if g["generation"] == generation
            )
            activations.append(
                next(a for a in held["activations"] if Envelope.decode(a).sender == len(activations) + 1)
            )
        receipts = [node.status(self.group.key_id)["receipt"] for node in nodes]
        return {**self.fixed(), "activations": activations, "receipts": receipts}

    def sign_round1(
        self, generation: str, signers: list[int], session: str | None = None
    ) -> tuple[str, list[JSON]]:
        session = session or secrets.token_hex(32)
        body = {"session_id": session, **self.fixed(), "generation": generation}
        if not has_frost(self.group.suite):
            return session, []
        return session, [self.members[i - 1].call("/internal/sign/round1", body) for i in signers]

    def round2_request(
        self, session: str, generation: str, commits: list[JSON], digest: bytes, tokens: list[str]
    ) -> JSON:
        return {
            "session_id": session,
            **self.fixed(),
            "generation": generation,
            "commits": commits,
            "message_digest": digest.hex(),
            "approval_tokens": tokens,
        }

    def sign(self, generation: str, signers: list[int], digest: bytes, tokens: list[str]) -> bytes:
        """Run one signing session and combine the answers. The caller verifies the result."""
        session, commits = self.sign_round1(generation, signers)
        body = self.round2_request(session, generation, commits, digest, tokens)
        answers = [self.members[i - 1].call("/internal/sign/round2", body) for i in signers]
        return self.combine(session, commits, digest, answers)

    def combine(self, session: str, commits: list[JSON], digest: bytes, answers: list[JSON]) -> bytes:
        suite = self.group.suite
        out = b""
        if has_frost(suite):
            payload = signing_payload(suite, self.group.key_id, digest, bytes.fromhex(session))
            shares = [bytes.fromhex(a["signature_share"]) for a in answers]
            out = frost_aggregate(self.group_key()[:32], commits, shares, payload)
        if suite != FROST:
            bundle = u16(len(answers)) + b"".join(
                u16(a["participant_id"]) + bytes.fromhex(a["pq_signature"]) for a in answers
            )
            out = (bytes.fromhex(session) if has_frost(suite) else b"") + out + bundle
        return out

    def group_key(self) -> bytes:
        node = next(
            m for m in self.members if isinstance(m, Node) and m.process and m.process.process.poll() is None
        )
        return bytes.fromhex(node.status(self.group.key_id)["generations"][0]["group_key"])


class Complaint(Exception):
    """A signer node accused another one."""

    def __init__(self, wire: JSON) -> None:
        super().__init__("complaint")
        self.wire, self.envelope = wire, Envelope.decode(wire)


def generation_of(confirmations: list[JSON]) -> str:
    return Envelope.decode(confirmations[0]).body[-64:].hex()


def claims(group: Group, approver: Approver, digest: bytes, /, **changes: Any) -> JSON:
    now = int(time.time())
    values: JSON = {
        "iss": approver.iss,
        "aud": AUDIENCE,
        "jti": secrets.token_hex(16),
        "iat": now,
        "exp": now + 300,
        "key_id": group.key_id,
        "suite_id": group.suite,
        "digest": digest.hex(),
    }
    values.update(changes)
    return {name: value for name, value in values.items() if value is not None}


def token(group: Group, approver: Approver, digest: bytes, /, **changes: Any) -> str:
    return approver.sign(claims(group, approver, digest, **changes))


class Cluster:
    """A set of running signer nodes with one policy, and a coordinator for them."""

    def __init__(self, directory: Path, binary: str = "smpc-signer") -> None:
        self.directory, self.binary = directory, binary
        self.certificate = Certificate(directory, "coordinator")
        self.nodes: list[Node] = []
        self.remotes: list[RemoteSigner] = []
        self.approver = Approver("alice")
        self.policy: Policy
        self.group: Group
        self.coordinator: Coordinator

    def prepare(
        self,
        suite: str,
        t: int,
        n: int,
        *,
        key_id: str = "key-1",
        approvers: list[Approver] | None = None,
        required: int = 1,
        extra: str = "",
        start: bool = True,
    ) -> Coordinator:
        """Create `n` nodes, exchange their bundles, and start them."""
        if not self.nodes:
            self.nodes = [
                Node(self.directory, f"signer-{i}", [self.certificate], self.binary) for i in range(1, n + 1)
            ]
            for node in self.nodes:
                node.setup()
        self.group = Group(key_id, suite, t, [node.public() for node in self.nodes])
        self.policy = Policy(self.group, approvers or [self.approver], required, extra)
        for node in self.nodes:
            self.policy.install(node)
            if start and node.process is None:
                node.start()
        self.coordinator = Coordinator(self.group, list(self.nodes))
        return self.coordinator

    def token(self, digest: bytes, **changes: Any) -> str:
        return token(self.group, self.approver, digest, **changes)

    def close(self) -> None:
        for node in self.nodes:
            if node.process and node.process.process.poll() is None:
                node.stop(signal.SIGKILL)
            node.credential.unlink(missing_ok=True)


class JsonServer:
    """Answers JSON requests over TLS with `answer`, which a subclass defines."""

    def __init__(self, directory: Path, name: str) -> None:
        self.name = name
        certificate = Certificate(directory, name)
        self.bundle = {"tls_sha512": certificate.fingerprint}
        remote = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def answer(self) -> None:
                data = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                try:
                    status, body = 200, remote.answer(self.path, json.loads(data) if data else {})
                except ApiError as error:
                    status, body = error.status, error.body
                text = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(text)))
                self.end_headers()
                self.wfile.write(text)

            do_GET = do_POST = answer  # noqa: N815

            def log_message(self, *arguments: Any) -> None:
                """Write nothing."""

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate.path)
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.address = f"127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def answer(self, path: str, request: JSON) -> JSON:
        raise NotImplementedError


class RemoteSigner(JsonServer):
    """Serves a Python participant, so that the shared drivers can call it like a signer node."""

    def __init__(self, directory: Path, name: str, signer: Signer) -> None:
        self.signer = signer
        super().__init__(directory, name)

    def answer(self, path: str, request: JSON) -> JSON:
        return self.signer.call(path, request)


class Driver:
    """The shared Rust session drivers as an honest coordinator."""

    def __init__(self, cluster: Cluster) -> None:
        self.cluster = cluster
        self.store = cluster.directory / "driver"
        self.store.mkdir(exist_ok=True)

    def run(
        self, command: str, env: dict[str, str] | None = None, code: int = 0, record: JSON | None = None
    ) -> Any:
        """Run one command and return its JSON output. The nodes can have new addresses after a restart."""
        output = self._run(command, env, code, record).stdout
        return json.loads(output) if output.strip() else None

    def _run(
        self, command: str, env: dict[str, str] | None, code: int, record: JSON | None
    ) -> subprocess.CompletedProcess[str]:
        cluster = self.cluster
        members: list[Node | RemoteSigner] = [*cluster.nodes, *cluster.remotes]
        nodes = [
            {"name": node.name, "address": node.address, "fingerprint": node.bundle["tls_sha512"]}
            for node in members
        ]
        fleet = self.store / "fleet.json"
        fleet.write_text(
            json.dumps(
                {"certificate": str(cluster.certificate.path), "store": str(self.store), "nodes": nodes}
            )
        )
        policy = self.store / "policy.toml"
        policy.write_text(cluster.policy.text())
        result = subprocess.run(
            [str(BIN / "smpc-drive"), str(fleet), str(policy), command],
            input=json.dumps(record),
            capture_output=True,
            text=True,
            check=False,
            timeout=90,
            env={**os.environ, **(env or {})},
        )
        assert result.returncode == code, result.stdout + result.stderr
        return result

    def fail(self, command: str, record: JSON | None = None) -> JSON:
        """Run a command that must fail, and return its API error."""
        error: JSON = json.loads(self._run(command, None, 1, record).stderr)
        return error

    def sign(self, digest: bytes, tokens: list[str], candidates: list[int]) -> JSON:
        return {"digest": digest.hex(), "tokens": tokens, "candidates": candidates}


def remote_group(cluster: Cluster, suite: str, count: int = 3) -> tuple[Driver, JSON]:
    """Build a 2-of-`count` group of Python participants that the shared Rust drivers call over TLS."""
    cluster.prepare(suite, 2, 2, start=False)
    identities = [Identity() for _ in range(count)]
    cluster.group.roster = [identity.public() for identity in identities]
    for number, identity in enumerate(identities, 1):
        signer = Signer(cluster.group, number, identity)
        cluster.remotes.append(RemoteSigner(cluster.directory, f"signer-{number}", signer))
    cluster.nodes = []
    driver = Driver(cluster)
    record: JSON = driver.run("create")
    return driver, record


def rejects(code: str, status: int, action: Callable[..., Any], *arguments: Any, **options: Any) -> JSON:
    """Run an action that must fail with one exact error code."""
    try:
        action(*arguments, **options)
    except ApiError as error:
        assert (error.code, error.status) == (code, status), error  # noqa: PT017
        return error.body
    msg = f"the request was accepted, but {code} was expected"
    raise AssertionError(msg)
