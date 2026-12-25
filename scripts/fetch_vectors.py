#!/usr/bin/env python3
"""Download the official NIST ACVP vectors, keep only our parameter sets, and record the origin of each file.

Run it only to update the vectors. The build and the tests use the committed files.
"""

import hashlib
import json
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

BASE = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/{ref}/gen-val/json-files/{name}/internalProjection.json"
REF = "3adf0837732eab0f801b387692b2db2166687208"
OUT = Path(__file__).resolve().parent.parent / "tests" / "vectors"
KEEP = 15
SETS: dict[str, Callable[[dict[str, Any]], bool]] = {
    "ML-DSA-keyGen-FIPS204": lambda g: g["parameterSet"] == "ML-DSA-65",
    "ML-DSA-sigGen-FIPS204": lambda g: (
        g["parameterSet"] == "ML-DSA-65"
        and g.get("signatureInterface") == "external"
        and g.get("preHash") == "pure"
    ),
    "ML-DSA-sigVer-FIPS204": lambda g: (
        g["parameterSet"] == "ML-DSA-65"
        and g.get("signatureInterface") == "external"
        and g.get("preHash") == "pure"
    ),
    "ML-KEM-keyGen-FIPS203": lambda g: g["parameterSet"] == "ML-KEM-768",
    "ML-KEM-encapDecap-FIPS203": lambda g: g["parameterSet"] == "ML-KEM-768",
}


def main() -> None:
    origin = []
    for name, wanted in SETS.items():
        url = BASE.format(ref=REF, name=name)
        with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310
            raw = response.read()
        data = json.loads(raw)
        groups = [group for group in data["testGroups"] if wanted(group)]
        for group in groups:
            # THESMPC uses the empty context, so those cases come first.
            group["tests"] = sorted(group["tests"], key=lambda test: test.get("context", "") != "")[:KEEP]
        kept = {
            "algorithm": data["algorithm"],
            "mode": data["mode"],
            "revision": data["revision"],
            "testGroups": groups,
        }
        target = OUT / f"acvp-{name}.json"
        target.write_text(json.dumps(kept, separators=(",", ":"), sort_keys=True) + "\n", encoding="utf-8")
        origin.append(
            {
                "file": target.name,
                "url": url,
                "sha512_of_source": hashlib.sha512(raw).hexdigest(),
                "groups": len(groups),
                "tests": sum(len(group["tests"]) for group in groups),
            }
        )
    origin.append(
        {
            "file": "rfc9591-e1.json",
            "url": "https://www.rfc-editor.org/rfc/rfc9591.txt",
            "note": "Section E.1, copied from the text",
        }
    )
    (OUT / "ORIGIN.json").write_text(json.dumps(origin, indent=1) + "\n", encoding="utf-8")
    for entry in origin:
        print(entry["file"], entry.get("groups", ""), "groups", entry.get("tests", ""), "tests")


if __name__ == "__main__":
    main()
