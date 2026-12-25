#!/usr/bin/env python3
"""Claim: one client cannot take the places of another client, with idle connections or with slow sessions.

The hostile client may only sign with key-2. That key group needs all three signer nodes, and one of them answers its
health checks but no signing request in time. The honest client uses key-1, which needs any two of the three nodes.
"""

from __future__ import annotations

import os
import resource
import signal
import socket
import ssl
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

CONNECTIONS = int(os.environ.get("CONNECTIONS", "1300"))
REQUESTS = int(os.environ.get("PARALLEL_REQUESTS", "400"))
SECONDS = float(os.environ.get("SECONDS_OF_ATTACK", "20"))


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
            cluster.prepare(FROST, 3, 3, key_id="key-2")
            for node in cluster.nodes:
                node.process.process.send_signal(signal.SIGHUP)
            # The service starts with the limits of systemd for open files.
            _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            resource.setrlimit(resource.RLIMIT_NOFILE, (1024, hard))
            service.restart()
            resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
            time.sleep(1)
            client.init()
            second, stop = cluster.group, threading.Event()

            def honest(seconds: float) -> tuple[Counter[str], list[float], list[float]]:
                """Return the answers, and the times of the signatures without and with the third node."""
                results: Counter[str] = Counter()
                end, number = time.monotonic() + seconds, 0
                times: tuple[list[float], list[float]] = ([], [])
                while time.monotonic() < end:
                    number += 1
                    digest = sha512(b"honest %f %d" % (end, number))
                    start, third = time.monotonic(), 0
                    try:
                        cluster.group = first
                        signed = client.sign(digest, [cluster.token(digest)])
                        check(first, key, signed, digest)
                        third = int(3 in signed["participant_ids"])
                        results["signed"] += 1
                    except ApiError as error:
                        results[error.code] += 1
                    except OSError as error:
                        results[type(error).__name__] += 1
                    times[third].append(time.monotonic() - start)
                    time.sleep(0.05)
                return results, *times

            def good(name: str, seconds: float, replaced: int = 0) -> None:
                """No request fails, and only the third node can make one wait.

                A session that gives up on that node replaces it after 5 seconds. The node is then the last one for
                this key group, so this happens at most `replaced` times.
                """
                results, others, third = honest(seconds)
                slow = [f"{value:.3f}" for value in others if value >= 1]
                fast = max((value for value in others if value < 1), default=0)
                evidence = (
                    f"{dict(results)}: {len(others)} without node 3, the slowest in {fast:.3f} s, "
                    f"replaced it in {slow} s; {len(third)} with node 3, the slowest in {max(third, default=0):.3f} s"
                )
                passed = set(results) == {"signed"} and len(others) > len(slow) and len(slow) <= replaced
                report.check(name, passed and max(third, default=0) < 20, evidence)

            good("the control: every signature without an attack", 3)
            host, port = service.address.rsplit(":", 1)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
            context.load_cert_chain(hostile.certificate.path)
            held: list[ssl.SSLSocket] = []
            refused: Counter[str] = Counter()

            def hold(_: int) -> None:
                """Keep one idle connection open, and replace it when the service closes it."""
                while not stop.is_set():
                    try:
                        raw = socket.create_connection((host, int(port)), 15)
                        with context.wrap_socket(raw) as connection:
                            held.append(connection)
                            connection.settimeout(1)
                            while not stop.is_set():
                                try:
                                    if not connection.recv(1):
                                        break
                                except TimeoutError:
                                    continue
                    except OSError as error:
                        refused[type(error).__name__] += 1
                        time.sleep(0.2)

            with ThreadPoolExecutor(CONNECTIONS) as pool:
                for number in range(CONNECTIONS):
                    pool.submit(hold, number)
                time.sleep(5)
                good("every signature beside idle connections of another client", SECONDS)
                stop.set()
            opened = f"{len(held)} connections in total, {dict(refused)}"
            report.check("the hostile client opened its connections", len(held) >= 1024, opened)
            good("every signature after the idle connections", 3)

            forger, answers = Approver("alice"), Counter()
            stop.clear()

            def ask(worker: int) -> None:
                number = 0
                while not stop.is_set():
                    number += 1
                    digest = sha512(b"%d/%d" % (worker, number))
                    try:
                        forged = forger.sign(claims(second, forger, digest))
                        body = {
                            "suite_id": FROST,
                            "message_digest": digest.hex(),
                            "approval_tokens": [forged],
                        }
                        hostile.post("/v1/keys/key-2/sign", body)
                    except ApiError as error:
                        answers[error.code] += 1
                    except OSError as error:
                        answers[type(error).__name__] += 1

            def slow() -> None:
                """Node 3 runs for a moment in each second and a half, which is enough for its health checks."""
                process = cluster.nodes[2].process.process
                while not stop.is_set():
                    process.send_signal(signal.SIGSTOP)
                    stop.wait(1.4)
                    process.send_signal(signal.SIGCONT)
                    stop.wait(0.1)

            assert second.key_id == "key-2"
            with ThreadPoolExecutor(REQUESTS + 1) as pool:
                pool.submit(slow)
                # The slow node also belongs to key-1, so it alone already delays the signatures that it takes part in.
                good("the control: every signature with the slow node alone", SECONDS / 2, 1)
                for worker in range(REQUESTS):
                    pool.submit(ask, worker)
                time.sleep(2)
                good("every signature beside slow sessions of another client", 2 * SECONDS, 1)
                stop.set()
            report.check(
                "the hostile client had many sessions", sum(answers.values()) > REQUESTS, dict(answers)
            )
            good("every signature after the slow sessions", 3)
        finally:
            for one in world.services:
                if one.process and one.process.process.poll() is None:
                    one.stop()
            world.cluster.close()
    return report.end()


if __name__ == "__main__":
    raise SystemExit(main())
