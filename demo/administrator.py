"""The administrator of the demo. It creates the key, and it may not ask for signatures."""

import json
import time
from pathlib import Path

import thesmpc

client = thesmpc.Client(
    "coordinator:8443",
    fingerprints=[thesmpc.bundle_fingerprint("bundles/coordinator.json")],
    certificate="administrator.pem",
)
end = time.monotonic() + 20
while True:
    try:
        key = client.create_key(thesmpc.Policy.load("key-1.toml"))
        break
    except (OSError, thesmpc.ThesmpcError):
        # The services start at the same time as this client.
        if time.monotonic() > end:
            raise
        time.sleep(0.2)
Path("key.json").write_text(json.dumps(dict(key.record)))
print("The three signer nodes created", key.key_id)
