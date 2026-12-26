# thesmpc

The Python client of [THESMPC](https://thesmpc.com/), which signs a message only
when enough independent machines and enough approvers agree. The client sends its
requests to a THESMPC coordinator and holds no key material. It trusts only the
policy file of a key group and the pinned certificate of the coordinator, and it
verifies every key and signature before it returns them.

## Requirements

- Python 3.13 or newer with an `ssl` module that links OpenSSL 3.5 or newer.
  Check it with `python -c "import ssl; print(ssl.OPENSSL_VERSION)"`. On an
  older Python, `pip` only says that it finds no matching version.
- For verification either `cryptography` 48 or newer
  (`pip install "thesmpc[verify]"`), or the program `smpc-verify` on the
  `PATH`. Without both, the client raises `ConfigurationError`.

The signer node, the coordinator and the tools for Linux are in the package
`thesmpc-server`. If PyPI lists it in the version of your client,
`pip install "thesmpc[server]"` installs both. `smpc-verify` is one of the tools.
`pip` does not check our release signature, so follow the
[production guide](https://thesmpc.com/docs/production/) on real servers.

## Use

```python
import hashlib
from pathlib import Path

import thesmpc

client = thesmpc.Client(
    "coordinator.example.com:8443",
    fingerprints=[thesmpc.bundle_fingerprint("coordinator.json")],
    certificate="client.pem",
)
policy = thesmpc.Policy.load("release-signing.toml")

key = client.key(policy)
digest = hashlib.sha512(Path("release.tar").read_bytes()).digest()
tokens = [Path(name).read_text().strip() for name in ("approver-1.token", "approver-2.token")]
signature = client.sign(key, digest, tokens)
print(signature.payload.hex())
```

An administrator creates the key group once with `client.create_key(policy)`,
and with another certificate.

`smpc-coordinate setup` creates the client certificate and its bundle. The
operator of the coordinator adds the fingerprint of that bundle to a
`[[client]]` entry. `smpc-approve sign` creates an approval token.

If the connection breaks while `sign` waits, the coordinator still completes
the session. Read its result with `client.stored_signature(...)` and the `iss`
and `jti` of one token.

## What the client verifies

| Value | Check |
| :--- | :--- |
| `Key` | All `n` signer nodes of the policy file signed it twice, with Ed25519 and ML-DSA-65 |
| `Signature.payload` | Valid for the digest under the group key |
| `signer_status` | Signed by each signer node for a new nonce, with the approval rules of the policy file |

The coordinator alone reports these values, so a client cannot verify them:
`Signature.participant_ids` of the FROST suite, `session_id`,
`backups_missing`, `health`, `audit`, and the named participants of an
`ApiError`.

## Post-quantum transport

The client accepts only TLS 1.3. Python 3.15 and newer also restrict the key
exchange to `X25519MLKEM768`. Older versions have no function for this. There
the pinned coordinator enforces it, because it accepts no other group.
