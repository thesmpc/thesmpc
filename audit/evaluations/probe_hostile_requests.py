#!/usr/bin/env python3
"""Claim: no request of a pinned but hostile coordinator stops a signer node, and each one gets a defined answer.

The probe takes a real session of every kind, changes the valid requests at random, and sends them. A release build ends
at the first panic, so one bad request would be enough. REQUESTS and SEED set the size and the start of the random run.
"""

from __future__ import annotations

import copy
import json
import os
import random
import time
from collections import Counter
from typing import Any

from report import Report, directory
from harness import ApiError, Cluster, generation_of
from reference import FROST, HYBRID, JSON, PQ, sha512, verify_signature

REQUESTS = int(os.environ.get("REQUESTS", "4000"))
SEED = int(os.environ.get("SEED", "1"))
DIGEST = sha512(b"a message")


def places(value: Any, path: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    """List the path of every value inside a JSON value."""
    found = [path] if path else []
    items = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
    for name, child in items:
        found += places(child, (*path, name))
    return found


def other(value: Any, rng: random.Random) -> Any:
    """Return a value that is near the given one, or of another kind."""
    odd = [
        None,
        True,
        -1,
        0,
        1,
        65535,
        65536,
        2**64,
        1.5,
        "",
        "00",
        "zz",
        "\u0000",
        "é" * 300,
        [],
        {},
        [[]] * 50,
    ]
    if isinstance(value, str) and value and rng.random() < 0.7:
        at = rng.randrange(len(value))
        return rng.choice((
            value[:at] + rng.choice("0123456789abcdefXYZ.-_=") + value[at + 1 :],
            value[:at], value + value[:2], value[:at] + "00" + value[at + 2 :], value.upper(), "0" * len(value), "f" * len(value),
        ))  # fmt: skip
    if isinstance(value, int) and rng.random() < 0.7:
        return rng.choice((value + 1, value - 1, value * 256, -value))
    if isinstance(value, list) and value and rng.random() < 0.8:
        return rng.choice((value[:-1], value + value[-1:], value[::-1], value * 40, [value[0]] * len(value)))
    return rng.choice(odd)


def change(body: JSON, rng: random.Random) -> bytes:
    body = copy.deepcopy(body)
    for _ in range(rng.choice((1, 1, 1, 2, 4))):
        found = places(body)
        if not found:
            break
        *path, last = rng.choice(found)
        parent: Any = body
        try:
            for step in path:
                parent = parent[step]
            if rng.random() < 0.15:
                del parent[last]
            else:
                parent[last] = other(parent[last], rng)
        except (KeyError, IndexError, TypeError):
            continue
    data = bytearray(json.dumps(body).encode())
    if rng.random() < 0.1:
        for _ in range(3):
            data[rng.randrange(len(data))] = rng.randrange(256)
    return bytes(data)


def main() -> int:
    report, rng = Report(), random.Random(SEED)  # noqa: S311
    with directory() as place:
        cluster = Cluster(place)
        answers: Counter[str] = Counter()
        try:
            for suite in (HYBRID, FROST, PQ):
                key_id = f"key-{suite[:2].lower()}"
                coordinator = cluster.prepare(suite, 2, 2, key_id=key_id)
                for node in cluster.nodes:
                    if node.process:
                        node.stop()
                    node.start()
                valid: list[tuple[str, JSON]] = []

                def record(step: str, _: int, body: JSON, valid: list[tuple[str, JSON]] = valid) -> JSON:
                    valid.append((step, copy.deepcopy(body)))
                    return body

                confirmations = coordinator.new_generation(change=record)
                generation = generation_of(confirmations)
                kinds = [(f"/internal/init/{step}", body) for step, body in valid]
                commit = {**coordinator.fixed(), "confirmations": confirmations}
                kinds.append(("/internal/init/commit", commit))
                coordinator.commit(confirmations)
                if suite != PQ:
                    for node in cluster.nodes:
                        node.backup()
                    valid.clear()
                    refreshed = coordinator.new_generation(generation, change=record)
                    kinds += [(f"/internal/refresh/{step}", body) for step, body in valid]
                    kinds.append(
                        ("/internal/refresh/commit", {**coordinator.fixed(), "confirmations": refreshed})
                    )
                    coordinator.commit(refreshed)
                    generation = generation_of(refreshed)
                    for node in cluster.nodes:
                        node.backup()
                    kinds.append(("/internal/refresh/purge", coordinator.purge_request(generation)))
                session, commits = coordinator.sign_round1(generation, [1, 2])
                first = {"session_id": session, **coordinator.fixed(), "generation": generation}
                kinds.append(("/internal/sign/round1", first))
                aborted = {"session_id": session, **coordinator.fixed()}
                kinds.append(("/internal/sign/abort", aborted))
                tokens = [cluster.token(DIGEST)]
                kinds += [
                    (
                        "/internal/sign/round2",
                        coordinator.round2_request(session, generation, commits, DIGEST, tokens),
                    )
                ] * 3
                node, pid = cluster.nodes[0], cluster.nodes[0].process.process.pid  # type: ignore[union-attr]
                broken = []
                for _ in range(REQUESTS // 3):
                    path, body = rng.choice(kinds)
                    data = change(body, rng)
                    try:
                        node.http("POST", path, data)
                        answers["accepted"] += 1
                    except ApiError as error:
                        answers[error.code] += 1
                        if error.code == "ERR_INTERNAL":
                            broken.append((path, data[:200]))
                    except (OSError, ValueError) as error:
                        broken.append((path, repr(error), data[:200]))
                        break
                process = node.process
                alive = process is not None and process.process.poll() is None and process.process.pid == pid
                report.check(
                    f"{suite}: the same process still runs",
                    alive,
                    node.log[-1:] if not alive else f"PID {pid}",
                )
                report.check(
                    f"{suite}: no internal error and no lost answer", not broken, broken[:3] or "none"
                )
                digest = sha512(b"after " + suite.encode())
                # The random requests can have used or replaced the open sessions, but not the key.
                held = node.states(key_id)
                active = next(name for name, (_, state, _) in held.items() if state == "ACTIVE")
                # A random request can have opened a refresh session, which stops signatures until its time limit.
                end = time.monotonic() + 70
                while True:
                    try:
                        signature = coordinator.sign(active, [1, 2], digest, [cluster.token(digest)])
                        break
                    except ApiError as error:
                        if error.code != "ERR_REFRESH_ACTIVE" or time.monotonic() > end:
                            raise
                        time.sleep(1)
                verify_signature(suite, coordinator.group_key(), key_id, digest, signature)
                report.check(f"{suite}: the key still signs", active == generation, active)
            kinds_of_answer = ", ".join(f"{name} {count}" for name, count in answers.most_common())
            report.check("the changes reach many different checks", len(answers) >= 8, kinds_of_answer)
        finally:
            cluster.close()
    return report.end()


if __name__ == "__main__":
    raise SystemExit(main())
