#!/usr/bin/env python3
"""Claim: a stranger who opens many connections does not lock out the pinned coordinator.

The stranger has no pinned certificate. It opens connections, sends nothing, and replaces each one that ends.
FLOOD sets the number of connections, SECONDS_OF_FLOOD the duration, and FLOOD_FROM the address of the stranger. The
coordinator has the address 127.0.0.1. A stranger with the same address (FLOOD_FROM=127.0.0.1), for example behind the
same NAT, can still displace a connection of the coordinator that is in its handshake.
"""

from __future__ import annotations

import os
import selectors
import socket
import threading
import time

from report import Report, directory
from harness import Cluster
from reference import FROST, sha512, verify_signature

COUNT = int(os.environ.get("FLOOD", "3000"))
SOURCE = os.environ.get("FLOOD_FROM", "127.0.0.2")
DURATION = float(os.environ.get("SECONDS_OF_FLOOD", "25"))
#: Without a flood a request takes some milliseconds. A session has 30 seconds.
LIMIT = 2.0


class Flood(threading.Thread):
    def __init__(self, address: str) -> None:
        super().__init__(daemon=True)
        host, port = address.rsplit(":", 1)
        self.address, self.stop, self.opened = (host, int(port)), threading.Event(), 0
        self.full = threading.Event()

    def run(self) -> None:
        with selectors.DefaultSelector() as selector:
            while not self.stop.is_set():
                while len(selector.get_map()) < COUNT and not self.stop.is_set():
                    one = socket.socket()
                    one.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    one.bind((SOURCE, 0))
                    one.setblocking(False)
                    one.connect_ex(self.address)
                    selector.register(one, selectors.EVENT_READ)
                    self.opened += 1
                self.full.set()
                for key, _ in selector.select(0.01):
                    selector.unregister(key.fileobj)
                    key.fileobj.close()  # type: ignore[union-attr]
            for key in list(selector.get_map().values()):
                key.fileobj.close()  # type: ignore[union-attr]


def main() -> int:
    report = Report()
    with directory() as place:
        cluster = Cluster(place)
        try:
            coordinator = cluster.prepare(FROST, 2, 2)
            generation = coordinator.create()
            node = cluster.nodes[0]

            def sign(text: bytes) -> float:
                digest = sha512(text)
                start = time.monotonic()
                signature = coordinator.sign(generation, [1, 2], digest, [cluster.token(digest)])
                spent = time.monotonic() - start
                verify_signature(FROST, coordinator.group_key(), "key-1", digest, signature)
                return spent

            spent = sign(b"control")
            report.check("the control: a signature without a flood", spent < LIMIT, f"{spent:.3f} s")
            flood = Flood(node.address)
            flood.start()
            flood.full.wait(60)
            time.sleep(1)
            times, end = [], time.monotonic() + DURATION
            while time.monotonic() < end:
                try:
                    times.append(sign(b"flood %d" % len(times)))
                except OSError as error:
                    report.check("a signature during the flood", good=False, evidence=repr(error))
                    break
            flood.stop.set()
            flood.join()
            worst = max(times, default=float("inf"))
            evidence = f"{len(times)} signatures, the slowest in {worst:.3f} s, {flood.opened} connections from {SOURCE}"
            report.check("signatures during the flood are not slow", worst < LIMIT, evidence)
            time.sleep(1)
            spent = sign(b"after")
            report.check("a signature after the flood", spent < LIMIT, f"{spent:.3f} s")
        finally:
            cluster.close()
    return report.end()


if __name__ == "__main__":
    raise SystemExit(main())
