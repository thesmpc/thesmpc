"""The requests to the public API of a coordinator."""

from __future__ import annotations

import hashlib
import http.client
import json
import secrets
import ssl
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from thesmpc._errors import ApiError, ConfigurationError, ConnectionFailedError, VerificationError
from thesmpc._verify import (
    HASH,
    HYBRID,
    MAX_PARTICIPANTS,
    NONCE,
    Key,
    Policy,
    Verifier,
    _hex,
    default_verifier,
    verify_key,
)

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

MAX_ANSWER = 16 << 20
OPENSSL = (3, 5)


@dataclass(frozen=True)
class Signature:
    """A signature whose `payload` is valid for the digest under the group key.

    The other fields are what the coordinator says. In the PQ and hybrid suites the payload proves
    `participant_ids` too.
    """

    payload: bytes = field(repr=False)
    participant_ids: tuple[int, ...]
    session_id: str
    key_epoch: int
    generation: str


@dataclass(frozen=True)
class Refreshed:
    """The verified key after a refresh, and the signer nodes that need a new backup before a purge."""

    key: Key
    backups_missing: tuple[str, ...]


def bundle_fingerprint(path: str | Path) -> str:
    """Read the certificate fingerprint of a coordinator from its bundle file."""
    try:
        bundle = json.loads(Path(path).read_text(encoding="utf-8"))
        if bundle["kind"] != "coordinator":
            raise ConfigurationError(f"{path}: this is not the bundle of a coordinator")
        return str(bundle["tls_sha512"])
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise ConfigurationError(f"{path}: {error!r}") from error


class Client:
    """Sends each request over a new connection to one pinned coordinator.

    `fingerprints` are the SHA-512 hashes of its certificate. Two values permit a certificate rotation.
    `certificate` is a PEM file with the certificate and the private key of this client.
    """

    def __init__(
        self,
        address: str,
        *,
        fingerprints: Iterable[str],
        certificate: str | Path,
        verifier: Verifier | None = None,
        timeout: float = 75.0,
    ) -> None:
        # REQ-LANG-018. The version of Python does not decide this.
        if ssl.OPENSSL_VERSION_INFO[:2] < OPENSSL:
            raise ConfigurationError(
                f"post-quantum TLS needs OpenSSL 3.5 or newer, not {ssl.OPENSSL_VERSION}"
            )
        try:
            place = urllib.parse.urlsplit(f"//{address}")
            self._host, self._port = place.hostname or "", place.port or 443
            self._pins = frozenset(bytes.fromhex(pin) for pin in fingerprints)
        except ValueError as error:
            raise ConfigurationError(f"invalid address or fingerprint: {error}") from error
        if (
            not self._host
            or not self._pins
            or any(len(pin) != hashlib.sha512().digest_size for pin in self._pins)
        ):
            raise ConfigurationError(
                "an address and the SHA-512 fingerprint of the coordinator are necessary"
            )
        self._verifier = verifier or default_verifier()
        self._timeout = timeout
        self._tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self._tls.minimum_version = ssl.TLSVersion.TLSv1_3
        # The fingerprint identifies the coordinator. No certificate authority has a part in this.
        self._tls.check_hostname = False
        self._tls.verify_mode = ssl.CERT_NONE
        # Python has this function from version 3.15. REQ-LANG-026
        if set_groups := getattr(self._tls, "set_groups", None):
            set_groups("X25519MLKEM768")
        try:
            self._tls.load_cert_chain(certificate)
        except (OSError, ssl.SSLError) as error:
            raise ConfigurationError(f"{certificate}: {error}") from error

    def create_key(self, policy: Policy) -> Key:
        """Create the key group of a policy file that every signer node has already."""
        names = [member.name for member in policy.members]
        size = {"t": policy.t, "n": policy.n, "signer_ids": names}
        body = {"key_id": policy.key_id, "suite_id": policy.suite_id, **size}
        return verify_key(policy, self._send("POST", "/v1/keys/init", body), self._verifier)

    def key(self, policy: Policy) -> Key:
        return verify_key(policy, self._send("GET", f"/v1/keys/{policy.key_id}"), self._verifier)

    def sign(self, key: Key, digest: bytes, approval_tokens: Sequence[str]) -> Signature:
        """Sign a digest of 1 to 1024 bytes. After a `ConnectionFailedError`, read `stored_signature`."""
        body = {
            "suite_id": key.suite_id,
            "message_digest": digest.hex(),
            "approval_tokens": list(approval_tokens),
        }
        return self._signature(key, digest, self._send("POST", f"/v1/keys/{key.key_id}/sign", body))

    def stored_signature(self, key: Key, digest: bytes, iss: str, jti: str) -> Signature:
        """Read the signature that a token authorized, until the token expires."""
        query = urllib.parse.urlencode({"iss": iss, "jti": jti}, quote_via=urllib.parse.quote)
        return self._signature(key, digest, self._send("GET", f"/v1/keys/{key.key_id}/signatures?{query}"))

    def refresh(self, policy: Policy) -> Refreshed:
        """Replace all key shares. The group key stays. Back up every signer node next, and then purge."""
        answer = self._send("POST", f"/v1/keys/{policy.key_id}/refresh", {"suite_id": policy.suite_id})
        missing = answer.get("backups_missing")
        if not isinstance(missing, list):
            raise VerificationError("the answer to a refresh is not complete")
        return Refreshed(verify_key(policy, answer, self._verifier), tuple(map(str, missing)))

    def purge(self, policy: Policy) -> None:
        """Delete the former shares. Every signer node needs a backup of the new ones first."""
        self._send("POST", f"/v1/keys/{policy.key_id}/purge", {"suite_id": policy.suite_id})

    def signer_status(self, policy: Policy) -> dict[str, str]:
        """Read the signed statement of every signer node about its shares, its backup, and its approval rules."""
        nonce = secrets.token_bytes(32)
        answer = self._send("GET", f"/v1/keys/{policy.key_id}?nonce={nonce.hex()}")
        envelopes = answer.get("signer_status")
        if not isinstance(envelopes, list):
            raise VerificationError("the answer has no signer status")
        return self._verifier.status(policy, nonce, envelopes)

    def audit(self) -> dict[str, Any]:
        """Let the coordinator check its audit chain. A client cannot verify this answer."""
        return self._send("GET", "/v1/audit/verify")

    def health(self) -> dict[str, Any]:
        """Read the version of the coordinator. A client cannot verify this answer."""
        return self._send("GET", "/v1/health")

    def _signature(self, key: Key, digest: bytes, answer: dict[str, Any]) -> Signature:
        """Verify the signature, and check the form of each field beside it.

        REQ-TOOL-011, REQ-TOOL-015
        """
        payload = _hex(answer.get("signature_payload"))
        session, epoch, generation = (answer.get(name) for name in ("session_id", "key_epoch", "generation"))
        _hex(session, NONCE)
        _hex(generation, HASH)
        if type(epoch) is not int or not 0 < epoch < 1 << 64:
            raise VerificationError("the answer has no valid epoch")
        participants = answer.get("participant_ids")
        if (
            not isinstance(participants, list)
            or any(type(one) is not int or not 0 < one <= MAX_PARTICIPANTS for one in participants)
            or participants != sorted(set(participants))
        ):
            raise VerificationError("the answer has no valid list of participants")
        proved = self._verifier.signature(key, digest, payload)
        if proved and proved != participants:
            raise VerificationError("the answer names other participants than the signature")
        # Both signatures of the hybrid suite cover this session, and the payload starts with it.
        if key.suite_id == HYBRID and session != payload[:NONCE].hex():
            raise VerificationError("the answer names another session than the signature")
        return Signature(payload, tuple(participants), str(session), epoch, str(generation))

    def _send(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        connection = http.client.HTTPSConnection(
            self._host, self._port, context=self._tls, timeout=self._timeout
        )
        # A second connection inside one request would have no fingerprint check.
        connection.auto_open = 0
        try:
            connection.connect()
            self._check_pin(connection.sock)
            data = None if body is None else json.dumps(body).encode()
            connection.request(method, path, data, {"Content-Type": "application/json"})
            response = connection.getresponse()
            text, status = response.read(MAX_ANSWER + 1), response.status
        except (OSError, http.client.HTTPException) as error:
            raise ConnectionFailedError(f"{self._host}:{self._port}: {error!r}") from error
        finally:
            connection.close()
        try:
            answer = json.loads(text)
        except (ValueError, RecursionError):
            answer = None
        if len(text) > MAX_ANSWER or not isinstance(answer, dict):
            raise ConnectionFailedError(f"the answer with HTTP status {status} is not a JSON object")
        if status != http.HTTPStatus.OK:
            # Nobody signed an error, so a field with a wrong type counts as absent.
            session, offender, disputed = (
                answer.get(name) for name in ("session_id", "offending_participant", "disputed_participants")
            )
            if not isinstance(disputed, list) or any(type(one) is not int for one in disputed):
                disputed = []
            raise ApiError(
                status,
                str(answer.get("error_code")),
                session_id=session if isinstance(session, str) else None,
                offending_participant=offender if type(offender) is int else None,
                disputed_participants=tuple(disputed),
                token_consumed=answer.get("token_consumed") is True,
            )
        return answer

    def _check_pin(self, sock: object) -> None:
        certificate = sock.getpeercert(binary_form=True) if isinstance(sock, ssl.SSLSocket) else None
        if certificate is None or hashlib.sha512(certificate).digest() not in self._pins:
            raise VerificationError("the server does not have the pinned certificate of the coordinator")
