#!/usr/bin/env python3
"""Claim: a signer node with a full disk releases nothing, says so, and works again when there is space."""

from __future__ import annotations

import shutil
from pathlib import Path

from report import Report, directory
from harness import ApiError, Cluster, fill
from reference import HYBRID, sha512, verify_signature


SMALL = Path("/small")


def attempt(cluster: Cluster, generation: str, text: bytes) -> str:
    """Run one signing session. Return "signed", or the error with the step that failed."""
    coordinator, digest = cluster.coordinator, sha512(text)
    try:
        session, commits = coordinator.sign_round1(generation, [1, 2])
    except ApiError as error:
        return f"round 1: {error.code}"
    body = coordinator.round2_request(session, generation, commits, digest, [cluster.token(digest)])
    try:
        answers = [node.call("/internal/sign/round2", body) for node in cluster.nodes]
    except ApiError as error:
        # The nonce pair is gone, whatever failed. The same session never signs again.
        body = coordinator.round2_request(
            session, generation, commits, sha512(b"other"), [cluster.token(sha512(b"other"))]
        )
        try:
            cluster.nodes[0].call("/internal/sign/round2", body)
        except ApiError as second:
            return f"round 2: {error.code}, then {second.code}"
        return "THE SAME SESSION SIGNED ANOTHER DIGEST"
    signature = coordinator.combine(session, commits, digest, answers)
    verify_signature(HYBRID, coordinator.group_key(), "key-1", digest, signature)
    return "signed"


def main() -> int:
    report = Report()
    with directory() as place:
        cluster = Cluster(place)
        try:
            coordinator = cluster.prepare(HYBRID, 2, 2, start=False)
            node = cluster.nodes[0]
            shutil.copytree(node.data, SMALL / "data")
            (SMALL / "data").chmod(0o700)
            node.data = SMALL / "data"
            node.write_config()
            for one in cluster.nodes:
                one.start()
            generation = coordinator.create()
            report.check(
                "the control: the node signs", attempt(cluster, generation, b"0") == "signed", "signed"
            )

            blocker = fill(SMALL)
            results = [attempt(cluster, generation, b"full %d" % number) for number in range(300)]
            errors = sorted({result for result in results if result != "signed"})
            last = results[-20:]
            report.check(
                "a full disk stops signing",
                "signed" not in last,
                f"{results.count('signed')} of 300 signed first, then {errors}",
            )
            report.check(
                "the error names the storage",
                all("ERR_STORAGE_SYNC_FAILED" in error for error in errors),
                errors,
            )
            report.check(
                "the log names the storage", any("storage_error" in line for line in node.log), node.log[-1]
            )
            health = node.http("GET", "/internal/health")
            report.check("the health answer shows the fault", not health["storage_ok"], health)
            process = node.process
            report.check(
                "the process still runs", process is not None and process.process.poll() is None, "running"
            )

            blocker.unlink()
            result = attempt(cluster, generation, b"space")
            report.check("the node signs again without a restart", result == "signed", result)
            health = node.http("GET", "/internal/health")
            report.check("the health answer is good again", health["storage_ok"], health)
            node.stop()
            node.start()
            result = attempt(cluster, generation, b"restart")
            report.check("the node signs after a restart", result == "signed", result)
            signed = node.run("audit", "export").stdout.count("\n")
            wanted = results.count("signed") + 3
            report.check(
                "each released share has an audit record",
                signed >= wanted,
                f"{signed} records, {wanted} signatures",
            )
        finally:
            cluster.close()
            shutil.rmtree(SMALL / "data", ignore_errors=True)
            (SMALL / "fill").unlink(missing_ok=True)
    return report.end()


if __name__ == "__main__":
    raise SystemExit(main())
