#!/usr/bin/env python3
"""Claim: one client cannot stop the signatures of another client, whatever endpoint of the coordinator it repeats.

The hostile client keeps many connections open and sends its request again after each answer. It is a process of its own.
The honest client signs with another key group. Both key groups have 15 signer nodes, so key records are large, and the
audit log has some thousand records. Set SMPC_BIN to the programs of another version to compare it.
"""

from __future__ import annotations

import asyncio
import json
import os
import signal
import ssl
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from report import Report, directory

# The fixtures of the coordinator suite come before the ones of the signer suite with the same name.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "coordinator"))
from conftest import World
from harness import ApiError, claims
from reference import FROST, HYBRID, sha512
from test_api import check

CONNECTIONS = int(os.environ.get("CONNECTIONS", "800"))
RECORDS = int(os.environ.get("RECORDS", "3000"))
NODES = int(os.environ.get("NODES", "15"))
SECONDS = float(os.environ.get("SECONDS_OF_ATTACK", "10"))
#: The slowest signature of the honest client during an attack, in seconds
SLOWEST = float(os.environ.get("SLOWEST", "3"))


async def attack(host: str, port: int, certificate: str, request: bytes) -> None:
    """Repeat one request on many connections until SIGTERM, and print how often each answer came."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    context.load_cert_chain(certificate)
    answers: Counter[str] = Counter()
    stop, limit = asyncio.Event(), asyncio.Semaphore(100)
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stop.set)

    async def repeat() -> None:
        while True:
            try:
                async with limit:
                    reader, writer = await asyncio.open_connection(host, port, ssl=context)
                answers["connections"] += 1
                while True:
                    writer.write(request)
                    head = await reader.readuntil(b"\r\n\r\n")
                    fields = head.decode().lower().split("\r\n")
                    size = next(int(f.split(":")[1]) for f in fields if f.startswith("content-length"))
                    await reader.readexactly(size)
                    answers[fields[0].split()[1]] += 1
            except (OSError, asyncio.IncompleteReadError) as error:
                answers[type(error).__name__] += 1
                await asyncio.sleep(0.2)

    tasks = [asyncio.create_task(repeat()) for _ in range(CONNECTIONS)]
    await stop.wait()
    for task in tasks:
        task.cancel()
    print(json.dumps(answers), flush=True)


def main() -> int:
    report = Report()
    with directory() as place:
        world = World(place)
        try:
            service, client = world.real(FROST, 2, NODES)
            cluster = world.cluster
            first, key = cluster.group, client.init()
            hostile = service.client("hostile", ["sign", "read"], ["key-2"])
            auditor = service.client("auditor", ["audit"], ["key-2"])
            cluster.prepare(HYBRID, NODES // 2 + 1, NODES, key_id="key-2")
            for node in cluster.nodes:
                node.process.process.send_signal(signal.SIGHUP)
            service.restart()
            time.sleep(1)
            client.init()
            second, cluster.group = cluster.group, first

            def sign(name: str) -> float:
                digest = sha512(name.encode())
                start = time.monotonic()
                check(first, key, client.sign(digest, [cluster.token(digest)]), digest)
                return time.monotonic() - start

            with ThreadPoolExecutor(8) as pool:
                list(pool.map(lambda number: sign(f"record {number}"), range(RECORDS)))

            def honest(name: str, seconds: float) -> tuple[Counter[str], list[float]]:
                results: Counter[str] = Counter()
                times: list[float] = []
                end = time.monotonic() + seconds
                while time.monotonic() < end:
                    start = time.monotonic()
                    try:
                        sign(f"{name} {len(times)}")
                        results["signed"] += 1
                    except ApiError as error:
                        results[error.code] += 1
                    except OSError as error:
                        results[type(error).__name__] += 1
                    times.append(time.monotonic() - start)
                    time.sleep(0.02)
                return results, times

            def good(claim: str, name: str, seconds: float, note: object = "") -> None:
                results, times = honest(name, seconds)
                middle = sorted(times)[len(times) // 2]
                evidence = f"{dict(results)}, median {middle:.3f} s, slowest {max(times):.3f} s {note}"
                report.check(claim, set(results) == {"signed"} and max(times) < SLOWEST, evidence)

            now = int(time.time())
            late = cluster.approver.sign(claims(second, cluster.approver, sha512(b"x"), exp=now - 1))
            body = json.dumps(
                {
                    "suite_id": HYBRID,
                    "message_digest": sha512(b"x").hex(),
                    "approval_tokens": [late],
                }
            ).encode()
            requests = {
                "health": (hostile, "GET", "/v1/health", b""),
                "audit verification": (auditor, "GET", "/v1/audit/verify", b""),
                "signed status": (hostile, "GET", f"/v1/keys/key-2?nonce={'ab' * 32}", b""),
                "key record": (hostile, "GET", "/v1/keys/key-2", b""),
                "stored signature": (hostile, "GET", "/v1/keys/key-2/signatures?iss=alice&jti=x", b""),
                "refused signing request": (hostile, "POST", "/v1/keys/key-2/sign", body),
            }
            wanted = sys.argv[1:] or list(requests)
            good("the control: every signature without a hostile client", "before", 3)
            host, port = service.address.rsplit(":", 1)
            for name in wanted:
                who, method, path, data = requests[name]
                head = f"{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {len(data)}\r\n\r\n"
                command = [sys.executable, __file__, "--attack", host, port, str(who.certificate.path)]
                process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
                assert process.stdin
                process.stdin.write(head.encode() + data)
                process.stdin.close()
                process.stdin = None
                time.sleep(4)
                good(f"every signature beside {CONNECTIONS} connections: {name}", name, SECONDS)
                process.terminate()
                answers = json.loads(process.communicate(timeout=60)[0])
                expected = (
                    "403"
                    if name == "refused signing request"
                    else "404"
                    if name == "stored signature"
                    else "200"
                )
                report.check(
                    f"the hostile client got its answers: {name}", answers.get(expected, 0) > 0, answers
                )
                time.sleep(2)
                good(f"every signature afterwards: {name}", f"after {name}", 2)
        finally:
            for one in world.services:
                if one.process and one.process.process.poll() is None:
                    one.stop()
            world.cluster.close()
    return report.end()


if __name__ == "__main__":
    if sys.argv[1:2] == ["--attack"]:
        asyncio.run(attack(sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.stdin.buffer.read()))
        raise SystemExit(0)
    raise SystemExit(main())
