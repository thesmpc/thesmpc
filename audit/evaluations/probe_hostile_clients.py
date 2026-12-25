#!/usr/bin/env python3
"""Claim: no request of a pinned but hostile client stops the coordinator, uses a token, or gets an undefined answer.

The probe changes valid requests at random and sends them. A release build ends at the first panic, so one bad request
would be enough. REQUESTS and SEED set the size and the start of the random run.
"""

from __future__ import annotations

import os
import random
import sys
from collections import Counter
from pathlib import Path

from report import Report, directory
from probe_hostile_requests import change

# The fixtures of the coordinator suite come before the ones of the signer suite with the same name.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "coordinator"))
from conftest import World
from harness import ApiError, claims
from reference import FROST, HYBRID, PQ, sha512
from test_api import check

REQUESTS = int(os.environ.get("REQUESTS", "6000"))
SEED = int(os.environ.get("SEED", "1"))
DIGEST = sha512(b"a message")


def main() -> int:
    report, rng = Report(), random.Random(SEED)  # noqa: S311
    answers: Counter[str] = Counter()
    for suite in (HYBRID, FROST, PQ):
        with directory() as place:
            world = World(place)
            try:
                service, client = world.real(suite, 2, 3)
                key = client.init()
                cluster = world.cluster
                # This token is good, and only a request for its own digest may use it.
                good = cluster.approver.sign(claims(cluster.group, cluster.approver, DIGEST))
                other = sha512(b"another message")
                names = [f"signer-{number}" for number in range(1, 4)]
                create = {"key_id": "key-9", "suite_id": suite, "t": 2, "n": 3, "signer_ids": names}
                sign = {"suite_id": suite, "message_digest": other.hex(), "approval_tokens": [good]}
                kinds = [("/v1/keys/init", create)] + [("/v1/keys/key-1/sign", sign)] * 3
                process = service.process
                pid, broken = process.process.pid, []
                for _ in range(REQUESTS // 3):
                    path, body = rng.choice(kinds)
                    data = change(body, rng)
                    try:
                        client.post(path, data)
                        broken.append((path, "accepted", data[:300]))
                    except ApiError as error:
                        answers[error.code] += 1
                        if error.code == "ERR_INTERNAL" or error.body["token_consumed"]:
                            broken.append((path, error.body, data[:300]))
                    except (OSError, ValueError) as error:
                        broken.append((path, repr(error), data[:300]))
                        break
                alive = process.process.poll() is None and process.process.pid == pid
                report.check(
                    f"{suite}: the same process still runs",
                    alive,
                    f"PID {pid}" if alive else service.log[-1:],
                )
                report.check(f"{suite}: every answer is a defined refusal", not broken, broken[:3] or "none")
                signed = client.sign(DIGEST, [good])
                check(cluster.group, key, signed)
                report.check(
                    f"{suite}: the token of the hostile requests still works once",
                    True,
                    signed["participant_ids"],
                )
                chain = client.get("/v1/audit/verify")
                report.check(
                    f"{suite}: the audit chain is valid", chain["chain_valid"], chain["record_count"]
                )
            finally:
                for one in world.services:
                    if one.process and one.process.process.poll() is None:
                        one.stop()
                world.cluster.close()
    kinds_of_answer = ", ".join(f"{name} {count}" for name, count in answers.most_common())
    report.check("the changes reach different checks", len(answers) >= 5, kinds_of_answer)
    return report.end()


if __name__ == "__main__":
    raise SystemExit(main())
