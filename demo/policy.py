"""Create the approvers and the policy file of the demo."""

import shutil
import subprocess
from pathlib import Path

SUITE = "HYBRID-FROST-ED25519-MLDSA65-v1"
APPROVERS = ("payment-check", "limit-check")
for name in (*APPROVERS, "stranger"):
    subprocess.run(
        ["smpc-approve", "keygen", "--iss", name, "--key", f"{name}.key", "--bundle", f"{name}.json"],
        input="passphrase\n", text=True, check=True, capture_output=True,
    )  # fmt: skip
signers = [option for i in (1, 2, 3) for option in ("--signer", f"bundles/signer-{i}.json")]
# The policy does not name the stranger.
approvers = [option for name in APPROVERS for option in ("--approver", f"{name}.json")]
subprocess.run(
    ["smpc-verify", "policy", "--key-id", "key-1", "--suite", SUITE, "--t", "2", "--service-name", "demo", *signers,
     *approvers, "--required-approvals", "2", "--output", "key-1.toml"],
    check=True, capture_output=True,
)  # fmt: skip
for i in (1, 2, 3):
    shutil.copy("key-1.toml", f"signer-{i}/policies/")
    Path(f"signer-{i}/policies/key-1.toml").chmod(0o644)
