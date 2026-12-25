#!/usr/bin/env python3
"""Claim: a client that may use one key group, and has no valid token, cannot stop signatures of another key group.

The hostile client may only sign with key-2. It sends requests with forged tokens as fast as it can.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from report import Report, directory

# The fixtures of the coordinator suite come before the ones of the signer suite with the same name.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "coordinator"))
from conftest import World
from harness import ApiError, claims
from reference import FROST, Approver, sha512
from test_api import check

SECONDS = float(os.environ.get("SECONDS_OF_ATTACK", "20"))
WORKERS = int(os.environ.get("WORKERS", "8"))


def main() -> int:
    report = Report()
    with directory() as place:
        world = World(place)
        try:
            service, client = world.real(FROST, 2, 3)
            cluster = world.cluster
            first = cluster.group
            key = client.init()
            hostile = service.client("hostile", ["sign"], ["key-2"])
            cluster.prepare(FROST, 2, 3, key_id="key-2")
            second = cluster.group
            for node in cluster.nodes:
                node.process.process.send_signal(1)
            service.restart()
            time.sleep(1)
            client.init()
            cluster.group = first
            forger, answers, stop = Approver("alice"), Counter(), threading.Event()

            def attack(worker: int) -> None:
                number = 0
                while not stop.is_set():
                    number += 1
                    digest = sha512(b"%d/%d" % (worker, number))
                    try:
                        body = {
                            "suite_id": FROST,
                            "message_digest": digest.hex(),
                            "approval_tokens": [forger.sign(claims(second, forger, digest))],
                        }
                        hostile.post("/v1/keys/key-2/sign", body)
                        answers["signed"] += 1
                    except ApiError as error:
                        answers[error.code] += 1

            def honest(seconds: float) -> Counter[str]:
                results: Counter[str] = Counter()
                end, number = time.monotonic() + seconds, 0
                while time.monotonic() < end:
                    number += 1
                    digest = sha512(b"honest %f %d" % (end, number))
                    try:
                        check(first, key, client.sign(digest, [cluster.token(digest)]), digest)
                        results["signed"] += 1
                    except ApiError as error:
                        results[error.code] += 1
                    time.sleep(0.05)
                return results

            before = honest(3)
            report.check(
                "the control: every signature without the attack", set(before) == {"signed"}, dict(before)
            )
            with ThreadPoolExecutor(WORKERS) as pool:
                for worker in range(WORKERS):
                    pool.submit(attack, worker)
                during = honest(SECONDS)
                stop.set()
            report.check(
                "the hostile client reached the signer nodes",
                answers["ERR_AUTH_TOKEN_INVALID"] > 100 and not answers["signed"],
                dict(answers),
            )
            report.check("every signature during the attack", set(during) == {"signed"}, dict(during))
            after = honest(2)
            report.check("every signature after the attack", set(after) == {"signed"}, dict(after))
        finally:
            for one in world.services:
                if one.process and one.process.process.poll() is None:
                    one.stop()
            world.cluster.close()
    return report.end()


if __name__ == "__main__":
    raise SystemExit(main())
