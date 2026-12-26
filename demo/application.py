"""The application of the demo. It asks the coordinator for signatures and checks each answer.

Usage: application.py sign | sign-with-one-approval | sign-with-a-false-approval | sign-with-one-node FILE
"""

import hashlib
import subprocess
import sys
from pathlib import Path

import thesmpc

client = thesmpc.Client(
    "coordinator:8443",
    fingerprints=[thesmpc.bundle_fingerprint("bundles/coordinator.json")],
    certificate="application.pem",
)
policy = thesmpc.Policy.load("key-1.toml")
APPROVERS = ("payment-check", "limit-check")


def approve(approver: str, digest: bytes) -> str:
    """Sign an approval for exactly this digest. In a real system the approver has its own machine."""
    command = ["smpc-approve", "sign", "--key", f"{approver}.key", "--service-name", "demo"]
    command += ["--key-id", policy.key_id, "--suite", policy.suite_id, "--digest", digest.hex()]
    answers = "yes\npassphrase\n"
    result = subprocess.run(command, input=answers, text=True, check=True, capture_output=True)
    return result.stdout.strip()


def sign(file: str, approvers: tuple[str, ...] = APPROVERS) -> None:
    digest = hashlib.sha512(Path(file).read_bytes()).digest()
    signature = client.sign(client.key(policy), digest, [approve(name, digest) for name in approvers])
    Path(f"{file}.sig").write_text(signature.payload.hex())
    print("Signed by the signer nodes", *signature.participant_ids)


def refused(expected: str, file: str, approvers: tuple[str, ...] = APPROVERS) -> None:
    try:
        sign(file, approvers)
    except thesmpc.ApiError as error:
        if error.code != expected:
            raise
        print("Refused:", error)
        return
    sys.exit("FAIL: this signature must not exist")


match sys.argv[1:]:
    case ["sign", name]:
        sign(name)
    case ["sign-with-one-approval", name]:
        refused("ERR_APPROVALS_INSUFFICIENT", name, APPROVERS[:1])
    case ["sign-with-a-false-approval", name]:
        refused("ERR_AUTH_TOKEN_INVALID", name, (APPROVERS[0], "stranger"))
    case ["sign-with-one-node", name]:
        refused("ERR_SIGNERS_UNAVAILABLE", name)
    case _:
        sys.exit(__doc__)
