"""The application of the demo. It asks the coordinator for a key and for signatures, and checks each answer.

Usage: application.py create | sign FILE | sign-with-a-false-approval FILE | sign-with-one-node FILE
"""

import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

import thesmpc

client = thesmpc.Client(
    "coordinator:8443",
    fingerprints=[thesmpc.bundle_fingerprint("bundles/coordinator.json")],
    certificate="client.pem",
)
policy = thesmpc.Policy.load("key-1.toml")


def approve(approver: str, digest: bytes) -> str:
    """Sign an approval for exactly this digest. In a real system the approver has its own machine."""
    command = ["smpc-approve", "sign", "--key", f"{approver}.key", "--service-name", "demo"]
    command += ["--key-id", policy.key_id, "--suite", policy.suite_id, "--digest", digest.hex()]
    answers = "yes\npassphrase\n"
    result = subprocess.run(command, input=answers, text=True, check=True, capture_output=True)
    return result.stdout.strip()


def create() -> None:
    end = time.monotonic() + 20
    while True:
        try:
            key = client.create_key(policy)
            break
        except (OSError, thesmpc.ThesmpcError):
            # The services start at the same time as this client.
            if time.monotonic() > end:
                raise
            time.sleep(0.2)
    Path("key.json").write_text(json.dumps(dict(key.record)))
    print("The three signer nodes created", key.key_id)


def sign(file: str, approver: str = "payment-check") -> None:
    digest = hashlib.sha512(Path(file).read_bytes()).digest()
    signature = client.sign(client.key(policy), digest, [approve(approver, digest)])
    Path(f"{file}.sig").write_text(signature.payload.hex())
    print("Signed by the signer nodes", *signature.participant_ids)


def refused(expected: str, file: str, approver: str = "payment-check") -> None:
    try:
        sign(file, approver)
    except thesmpc.ApiError as error:
        if error.code != expected:
            raise
        print("Refused:", error)
        return
    sys.exit("FAIL: this signature must not exist")


match sys.argv[1:]:
    case ["create"]:
        create()
    case ["sign", name]:
        sign(name)
    case ["sign-with-a-false-approval", name]:
        refused("ERR_AUTH_TOKEN_INVALID", name, "stranger")
    case ["sign-with-one-node", name]:
        refused("ERR_SIGNERS_UNAVAILABLE", name)
    case _:
        sys.exit(__doc__)
