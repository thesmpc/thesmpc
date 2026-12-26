#!/usr/bin/env python3
"""Claim: the coordinator returns a signature within 500 ms on average (REQ-OPS-005).

A relay in front of each signer node adds the delay of a network. ROUND_TRIPS lists the round trip times in
milliseconds, and the limit applies up to LIMIT_AT. The client runs beside the coordinator, so its own network is not
a part of the result.
"""

from __future__ import annotations

import asyncio
import multiprocessing
import os
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from report import Report, directory

# The fixtures of the coordinator suite come before the ones of the signer suite with the same name.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "coordinator"))
from conftest import World
from reference import FROST, HYBRID, PQ, sha512
from service import keep_address
from test_api import check

ROUND_TRIPS = [int(value) for value in os.environ.get("ROUND_TRIPS", "0,60").split(",")]
LIMIT_AT = int(os.environ.get("LIMIT_AT", "60"))
LIMIT = 500
SECONDS = float(os.environ.get("SECONDS_EACH", "4"))
WORKERS = int(os.environ.get("WORKERS", "12"))


def relay(target: str, round_trip: float, port: multiprocessing.Queue[int]) -> None:
    """Pass each connection on, with half of the round trip in each direction and a full one for its start."""
    host, number = target.rsplit(":", 1)

    async def carry(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, ready: float) -> None:
        loop, queue = asyncio.get_running_loop(), asyncio.Queue[tuple[float, bytes]]()

        async def deliver() -> None:
            while True:
                due, data = await queue.get()
                await asyncio.sleep(due - loop.time())
                if not data:
                    break
                writer.write(data)
                await writer.drain()
            writer.close()

        sending = asyncio.create_task(deliver())
        data = b"start"
        while data:
            try:
                data = await reader.read(65536)
            except OSError:
                data = b""
            queue.put_nowait((max(loop.time(), ready) + round_trip / 2, data))
        await sending

    async def accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ready = asyncio.get_running_loop().time() + round_trip
        far_reader, far_writer = await asyncio.open_connection(host, int(number))
        await asyncio.gather(
            carry(reader, far_writer, ready), carry(far_reader, writer, 0), return_exceptions=True
        )

    async def serve() -> None:
        server = await asyncio.start_server(accept, "127.0.0.1", 0, backlog=1024)
        port.put(server.sockets[0].getsockname()[1])
        await server.serve_forever()

    asyncio.run(serve())


def main() -> int:
    report = Report()
    for suite in (HYBRID, FROST, PQ):
        with directory() as place:
            world = World(place)
            relays: list[multiprocessing.Process] = []
            try:
                service, client = world.real(suite, 2, 3)
                cluster = world.cluster
                key = client.init()
                for node in cluster.nodes:
                    keep_address(node)
                direct = service.config.read_text()

                def work(name: str, end: float) -> list[float]:
                    times = []
                    while time.monotonic() < end:
                        digest = sha512(f"{name} {len(times)}".encode())
                        token = cluster.token(digest)  # noqa: B023
                        start = time.monotonic()
                        signed = client.sign(digest, [token])  # noqa: B023
                        times.append(time.monotonic() - start)
                        check(cluster.group, key, signed, digest)  # noqa: B023
                    return times

                for round_trip in ROUND_TRIPS:
                    text = direct
                    for node in cluster.nodes:
                        port: multiprocessing.Queue[int] = multiprocessing.Queue()
                        one = multiprocessing.Process(
                            target=relay, args=(node.address, round_trip / 1000, port), daemon=True
                        )
                        one.start()
                        relays.append(one)
                        text = text.replace(f'"{node.address}"', f'"127.0.0.1:{port.get(timeout=10)}"')
                    service.stop()
                    service.config.write_text(text)
                    service.write_config = lambda: None  # type: ignore[method-assign]
                    service.start()
                    time.sleep(0.5)
                    for workers in (1, WORKERS):
                        end = time.monotonic() + SECONDS
                        with ThreadPoolExecutor(workers) as pool:
                            names = [f"{suite} {round_trip} {workers} {number}" for number in range(workers)]
                            lists = list(pool.map(work, names, [end] * workers))
                        times = sorted(value * 1000 for one in lists for value in one)
                        mean, slow = statistics.fmean(times), times[len(times) * 99 // 100]
                        report.check(
                            f"{suite}, {round_trip} ms round trip, {workers} clients",
                            mean <= LIMIT or round_trip > LIMIT_AT,
                            f"{mean:.0f} ms on average, p99 {slow:.0f} ms, {len(times)} signatures",
                        )
            finally:
                for one in relays:
                    one.kill()
                for one in world.services:
                    if one.process and one.process.process.poll() is None:
                        one.stop()
                world.cluster.close()
    return report.end()


if __name__ == "__main__":
    raise SystemExit(main())
