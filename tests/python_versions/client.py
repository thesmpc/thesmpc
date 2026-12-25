"""Use the client SDK with the Python of this container. REQ-LANG-013, 017, 018

Usage: client.py DIRECTORY works|too-old
"""

from __future__ import annotations

import json
import ssl
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

import thesmpc  # noqa: E402

shared, expected = Path(sys.argv[1]), sys.argv[2]
values = json.loads((shared / "values.json").read_text())
name = f"Python {sys.version.split()[0]} with {ssl.OPENSSL_VERSION}"


def connect() -> thesmpc.Client:
    pins, certificate = [values["pin"]], shared / "client.pem"
    verifier = thesmpc.ToolVerifier(shared / "smpc-verify")
    return thesmpc.Client(values["address"], fingerprints=pins, certificate=certificate, verifier=verifier)


def handshake(groups: str) -> bool:
    """Tell if the client accepts a local server that offers only these key exchange groups. REQ-LANG-026"""
    tls: Any = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(shared / "client.pem")
    tls.set_groups(groups)
    to_client, to_server = ssl.MemoryBIO(), ssl.MemoryBIO()
    sides = (
        client._tls.wrap_bio(to_client, to_server),  # noqa: SLF001
        tls.wrap_bio(to_server, to_client, server_side=True),
    )
    done = 0
    for side in sides * 3:
        try:
            side.do_handshake()
            done += 1
        except ssl.SSLWantReadError:
            continue
        except ssl.SSLError:
            return False
    return done > 1


if expected == "too-old":
    try:
        connect()
    except thesmpc.ConfigurationError as error:
        print(f"{name}: rejected, {error}")
        raise SystemExit(0) from None
    raise SystemExit(f"{name}: the client accepted an old OpenSSL")

client = connect()
policy = thesmpc.Policy.load(shared / "policy.toml")
key = client.create_key(policy)
signature = client.sign(key, bytes.fromhex(values["digest"]), [values["tokens"].pop()])
if signature.participant_ids != (1, 3) or client.key(policy) != key or len(client.signer_status(policy)) != 3:
    raise SystemExit(f"{name}: wrong answer")
restricted = "the pinned server alone enforces the TLS group"
if hasattr(ssl.SSLContext, "set_groups"):
    if not handshake("X25519MLKEM768") or handshake("X25519"):
        raise SystemExit(f"{name}: the client does not restrict the TLS group")
    restricted = "the client rejects a server without X25519MLKEM768"
print(f"{name}: created a key, signed, and verified both; {restricted}")
