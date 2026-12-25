#!/usr/bin/env python3
"""Claim: a signer node does not grow without a limit: memory, open files, and the storage beside the audit records.

The probe runs signatures and complete refreshes (refresh, backup, purge) in a loop. MINUTES sets the duration.
"""

from __future__ import annotations

import os
import re
import time
from pathlib import Path

from report import Report, directory
from harness import Cluster, Node
from reference import HYBRID, sha512, verify_signature

MINUTES = float(os.environ.get("MINUTES", "3"))
KIB = 1024
WARM_UP = 25000
CEILING = 17 * KIB


def measure(node: Node) -> dict[str, int]:
    assert node.process
    process = Path(f"/proc/{node.process.process.pid}")
    memory = re.search(r"VmRSS:\s+(\d+)", (process / "status").read_text())
    assert memory
    size = {path.name: path.stat().st_size // KIB for path in node.data.iterdir()}
    return {
        "memory": int(memory[1]),
        "files": len(list((process / "fd").iterdir())),
        "threads": len(list((process / "task").iterdir())),
        "wal": size.get("signer.db-wal", 0),
        "storage": size["signer.db"],
    }


def parts(samples: list[tuple[int, dict[str, int]]], count: int) -> list[int]:
    """Return the highest memory value of each part of the run."""
    size = len(samples) // count
    return [
        max(sample["memory"] for _, sample in samples[at * size : (at + 1) * size]) for at in range(count)
    ]


def main() -> int:
    report = Report()
    with directory() as place:
        cluster = Cluster(place)
        try:
            coordinator = cluster.prepare(HYBRID, 2, 3)
            generation = coordinator.create()
            node = cluster.nodes[0]
            signed = refreshes = 0
            samples: list[tuple[int, dict[str, int]]] = []
            end = time.monotonic() + MINUTES * 60
            while time.monotonic() < end:
                for one in cluster.nodes:
                    path, _ = one.backup()
                    path.unlink()
                generation = coordinator.refresh(generation)
                for one in cluster.nodes:
                    path, _ = one.backup()
                    path.unlink()
                for one in cluster.nodes:
                    one.call("/internal/refresh/purge", coordinator.purge_request(generation))
                refreshes += 1
                for _ in range(40):
                    digest = sha512(b"%d" % signed)
                    pair = [1, 2 + signed % 2]
                    signature = coordinator.sign(generation, pair, digest, [cluster.token(digest)])
                    signed += 1
                verify_signature(HYBRID, coordinator.group_key(), "key-1", digest, signature)
                samples.append((signed, measure(node)))
            # The first third is the warm-up.
            (first, early), (last, late) = samples[len(samples) // 3], samples[-1]
            report.check(
                "the probe ran long enough", refreshes >= 10, f"{refreshes} refreshes, {signed} signatures"
            )
            # The memory grows until the page cache of SQLite is full, after about 8000 signatures. Then it stays at
            # 15804 KiB (25 minutes, 86000 signatures). A short run can only show that it stays below that level.
            peaks = parts(samples, 10)
            settled = signed >= WARM_UP
            steady = max(peaks[7:]) - max(peaks[4:7]) < KIB if settled else max(peaks) < CEILING
            method = "no growth" if settled else f"below {CEILING} KiB"
            report.check("the memory stays the same", steady, f"{method}: at most {peaks} KiB in each tenth")
            report.check(
                "the open files stay the same",
                late["files"] <= early["files"] + 4,
                f"{early['files']}, then {late['files']}",
            )
            report.check(
                "the threads stay the same",
                late["threads"] <= early["threads"] + 4,
                f"{early['threads']}, then {late['threads']}",
            )
            wal = max(sample["wal"] for _, sample in samples)
            report.check("the WAL file stays small", wal < 8 * KIB, f"at most {wal} KiB")
            each = (late["storage"] - early["storage"]) * KIB / max(last - first, 1)
            report.check(
                "a signature needs little storage",
                each < 4 * KIB,
                f"{each:.0f} bytes, {late['storage']} KiB in total",
            )
            generations = len(node.states("key-1"))
            report.check("a purge leaves one generation", generations == 1, generations)
        finally:
            cluster.close()
    return report.end()


if __name__ == "__main__":
    raise SystemExit(main())
