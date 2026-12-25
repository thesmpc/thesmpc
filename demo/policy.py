"""Create an approver and the policy file of the demo."""

import shutil
import subprocess
from pathlib import Path

SUITE = "HYBRID-FROST-ED25519-MLDSA65-v1"
APPROVERS = ("payment-check", "stranger")
for name in APPROVERS:
    subprocess.run(
        ["smpc-approve", "keygen", "--iss", name, "--key", f"{name}.key", "--bundle", f"{name}.json"],
        input="passphrase\n", text=True, check=True, capture_output=True,
    )  # fmt: skip
signers = [option for i in (1, 2, 3) for option in ("--signer", f"bundles/signer-{i}.json")]
# The policy names only the first approver.
subprocess.run(
    ["smpc-verify", "policy", "--key-id", "key-1", "--suite", SUITE, "--t", "2", "--service-name", "demo", *signers,
     "--approver", f"{APPROVERS[0]}.json", "--required-approvals", "1", "--output", "key-1.toml"],
    check=True, capture_output=True,
)  # fmt: skip
for i in (1, 2, 3):
    shutil.copy("key-1.toml", f"signer-{i}/policies/")
    Path(f"signer-{i}/policies/key-1.toml").chmod(0o644)
