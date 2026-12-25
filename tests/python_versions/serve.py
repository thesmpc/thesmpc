"""Run a key group and a public API for `client.py`, which runs in another container with another Python.

Usage: serve.py DIRECTORY. It stops when its standard input ends.
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tests/blackbox"), str(ROOT / "python")]

from harness import BIN, Certificate, Cluster  # noqa: E402
from reference import HYBRID  # noqa: E402
from test_sdk import DIGEST, PublicApi  # noqa: E402


def main() -> None:
    shared = Path(sys.argv[1])
    with tempfile.TemporaryDirectory() as directory:
        cluster = Cluster(Path(directory))
        try:
            cluster.prepare(HYBRID, 2, 3)
            api = PublicApi(cluster)
            shutil.copy(Certificate(cluster.directory, "client").path, shared / "client.pem")
            shutil.copy(BIN / "smpc-verify", shared / "smpc-verify")
            (shared / "policy.toml").write_text(cluster.policy.text())
            values = {"address": api.address, "pin": api.bundle["tls_sha512"], "digest": DIGEST.hex()}
            tokens = [cluster.token(DIGEST) for _ in range(4)]
            (shared / "values.json").write_text(json.dumps({**values, "tokens": tokens}))
            print("ready", flush=True)
            sys.stdin.read()
        finally:
            cluster.close()


main()
