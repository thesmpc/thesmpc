#!/usr/bin/env python3
"""Claim: parallel clients get exactly one signature per token, also while key refreshes run, and nothing grows.

Each worker signs its own messages, and sends some tokens twice at the same time. A refresh and a purge run between
them. MINUTES sets the duration and WORKERS the number of clients.
"""

from __future__ import annotations

import os
import re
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
from harness import ApiError
from reference import HYBRID, JSON, sha512, verify_signature

MINUTES = float(os.environ.get("MINUTES", "3"))
WORKERS = int(os.environ.get("WORKERS", "12"))
#: Refusals that the documentation announces during a refresh. They use no token.
EXPECTED = {"ERR_REFRESH_ACTIVE"}


def main() -> int:
    report = Report()
    results: Counter[str] = Counter()
    sessions: list[str] = []
    problems: list[object] = []
    times: list[float] = []
    lock = threading.Lock()
    with directory() as place:
        world = World(place)
        try:
            service, client = world.real(HYBRID, 2, 3)
            key = client.init()
            group_key = bytes.fromhex(key["group_key"])
            end = time.monotonic() + MINUTES * 60
            process = Path(f"/proc/{service.process.process.pid}")

            def attempt(digest: bytes, token: str) -> tuple[str, JSON]:
                start = time.monotonic()
                try:
                    return "signed", client.sign(digest, [token])
                except ApiError as error:
                    return error.code, error.body
                finally:
                    with lock:
                        times.append(time.monotonic() - start)

            def work(worker: int) -> None:
                number = 0
                with ThreadPoolExecutor(2) as pair:
                    while time.monotonic() < end:
                        number += 1
                        digest = sha512(b"%d/%d" % (worker, number))
                        token = world.cluster.token(digest)
                        twice = number % 5 == 0
                        answers = list(pair.map(lambda _: attempt(digest, token), range(1 + twice)))  # noqa: B023
                        good = [body for code, body in answers if code == "signed"]
                        with lock:
                            results.update(code for code, _ in answers)
                            sessions.extend(body["session_id"] for body in good)
                            if len(good) > 1:
                                problems.append(("one token, two signatures", good))
                            for code, body in answers:
                                if code not in {"signed", "ERR_AUTH_TOKEN_REPLAYED", *EXPECTED}:
                                    problems.append((code, body))
                                if code in EXPECTED and body["token_consumed"]:
                                    problems.append(("a refusal used the token", body))
                            if not good and any(code == "ERR_AUTH_TOKEN_REPLAYED" for code, _ in answers):
                                problems.append(("a token is gone without a signature", answers))
                        for body in good:
                            verify_signature(
                                HYBRID, group_key, "key-1", digest, bytes.fromhex(body["signature_payload"])
                            )

            def memory() -> int:
                found = re.search(r"VmRSS:\s+(\d+)", (process / "status").read_text())
                return int(found[1]) if found else 0

            refreshes, samples = 0, []
            with ThreadPoolExecutor(WORKERS) as pool:
                running = [pool.submit(work, worker) for worker in range(WORKERS)]
                while time.monotonic() < end:
                    for node in world.cluster.nodes:
                        node.backup()[0].unlink()
                    client.refresh()
                    for node in world.cluster.nodes:
                        node.backup()[0].unlink()
                    client.refresh("purge")
                    refreshes += 1
                    samples.append((memory(), len(list((process / "fd").iterdir()))))
                    time.sleep(1)
                for one in running:
                    one.result()
            times.sort()
            evidence = f"{dict(results)}, {refreshes} refreshes, {len(times) / (MINUTES * 60):.0f} requests per second"
            report.check("the probe did real work", results["signed"] > 100 and refreshes > 3, evidence)
            report.check(
                "each token gives at most one signature, and no other error",
                not problems,
                problems[:3] or "none",
            )
            report.check(
                "the tokens that were sent twice met the guard",
                results["ERR_AUTH_TOKEN_REPLAYED"] > 0,
                results["ERR_AUTH_TOKEN_REPLAYED"],
            )
            report.check("no session has two signatures", len(set(sessions)) == len(sessions), len(sessions))
            middle, slow = times[len(times) // 2], times[len(times) * 99 // 100]
            report.check(
                "no request waits for its time limit",
                times[-1] < 20,
                f"p50 {middle * 1000:.0f} ms, p99 {slow * 1000:.0f} ms, most {times[-1] * 1000:.0f} ms",
            )
            size = len(samples) // 3
            peaks = [max(one[0] for one in samples[at * size : (at + 1) * size]) for at in range(3)]
            report.check(
                "the memory stays the same", peaks[2] - peaks[1] < 4096, f"at most {peaks} KiB in each third"
            )
            files = [count for _, count in samples]
            report.check(
                "the open files stay the same",
                max(files[-size:]) <= max(files[:size]) + 8,
                f"{files[0]}, then {files[-1]}",
            )
            chain = client.get("/v1/audit/verify")
            report.check(
                "the audit chain has a record of each signature",
                chain["chain_valid"] and chain["record_count"] >= len(sessions),
                chain["record_count"],
            )
        finally:
            for one in world.services:
                if one.process and one.process.process.poll() is None:
                    one.stop()
            world.cluster.close()
    return report.end()


if __name__ == "__main__":
    raise SystemExit(main())
