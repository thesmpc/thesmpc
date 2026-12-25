#!/usr/bin/env python3
"""Claim: a test notices the removal of each check of the Python client. Usage: probe_sdk_guards.py [NAME...]"""

from __future__ import annotations

from pathlib import Path

from engine import Probe, Removal

VERIFY = "python/thesmpc/_verify.py"
CLIENT = "python/thesmpc/_client.py"

REMOVALS = [
    Removal("record-values", [(VERIFY, 'if (record["t"], record["n"], record["policy_hash"]) != (policy.t, policy.n, policy.hash().hex()):', "if False:")]),
    Removal("statement-text", [(VERIFY, 'if not isinstance(wire, dict) or _hex(wire.get("signed")) != expected:', "if False:")]),
    Removal("statement-ed25519", [(VERIFY, 'self._verify("Ed25519", member.ed25519, _hex(wire.get("ed25519"), ED25519_SIGNATURE), expected)', "pass")]),
    Removal("statement-ml-dsa", [(VERIFY, 'self._verify("ML-DSA-65", member.ml_dsa_65, _hex(wire.get("ml_dsa_65"), ML_DSA_SIGNATURE), expected)', "pass")]),
    Removal("one-matching-status", [(VERIFY, "if len(found) != 1:", "if False:")]),
    Removal("frost-signature", [(VERIFY, 'self._verify("Ed25519", group_key[:ED25519_KEY], payload[:ED25519_SIGNATURE], data)', "pass")]),
    Removal("ml-dsa-signature", [(VERIFY, 'self._verify("ML-DSA-65", keys[participant], payload[at + 2 : at + size], data)', "pass")]),
    Removal("quorum-size", [(VERIFY, "if payload[:2] != _number(t) or len(payload) != 2 + t * size:", "if False:")]),
    Removal("quorum-order", [(VERIFY, "if participant not in keys or participant <= max(participants, default=0):", "if False:")]),
    Removal("rest-of-signature", [(VERIFY, "if group_key or payload:", "if False:")]),
    Removal("status-nonce", [(VERIFY, "if body[:NONCE] != nonce or len(rest) != int.from_bytes(held) * HELD:", "if False:")]),
    Removal("status-approvals", [(VERIFY, "if body[NONCE : NONCE + HASH] == policy.approvals_hash:", "if True:")]),
    Removal("tool-answer", [(VERIFY, 'if output.strip() != record["group_key"]:', "if False:")]),
    Removal("tool-exit", [(VERIFY, "if result.returncode != 0:", "if False:")]),
    Removal("record-names", [(VERIFY, 'if (record["key_id"], record["suite_id"]) != (policy.key_id, policy.suite_id):', "if False:")]),
    Removal("record-count", [(VERIFY, "if not isinstance(wires, list) or len(wires) != policy.n:", "if False:")]),
    Removal("distinct-signers", [(VERIFY, "if len(set(values)) != self.n:", "if False:")]),
    Removal("named-participants", [(CLIENT, "if proved and proved != participants:", "if False:")]),
    Removal("session-form", [(CLIENT, "        _hex(session, NONCE)\n", "")]),
    Removal("generation-form", [(CLIENT, "        _hex(generation, HASH)\n", "")]),
    Removal("epoch-form", [(CLIENT, "if type(epoch) is not int or not 0 < epoch < 1 << 64:", "if False:")]),
    Removal("participants-form", [(CLIENT, "            or participants != sorted(set(participants))\n", "")]),
    Removal("hybrid-session", [(CLIENT, "if key.suite_id == HYBRID and session != payload[:NONCE].hex():", "if False:")]),
    Removal("error-session", [(CLIENT, "session_id=session if isinstance(session, str) else None,", "session_id=session,")]),
    Removal("error-disputed", [(CLIENT, "if not isinstance(disputed, list) or any(type(one) is not int for one in disputed):", "if not disputed:")]),
    Removal("deep-json", [(CLIENT, "except (ValueError, RecursionError):", "except ValueError:")]),
    Removal("policy-fields", [(VERIFY, "(fields - set(value)) | (set(value) - fields - optional)", "fields - set(value)")]),
    Removal("policy-integers", [(VERIFY, "if type(value) is not int or not least <= value <= most:", "if not least <= value <= most:")]),
    Removal("policy-text", [(VERIFY, "(most is not None and len(value.encode()) > most)", "False")]),
    Removal("policy-approvers", [(VERIFY, "if iss in approvers or public in {key for _, key in approvers.values()}:", "if False:")]),
    Removal("policy-ml-dsa-approvers", [(VERIFY, "if required > len(counting):", "if required > len(approvers):")]),
    Removal("group-key-size", [(VERIFY, " or len(part) != 4 + n * size:", ":")]),
    Removal("group-key-distinct", [(VERIFY, "if len(set(keys.values())) != n:", "if False:")]),
    Removal("record-parts", [(VERIFY, 'raise VerificationError("the group key and the verifying shares do not agree")', "pass")]),
    Removal("server-pin", [(CLIENT, "if certificate is None or hashlib.sha512(certificate).digest() not in self._pins:", "if False:")]),
    Removal("openssl-version", [(CLIENT, "if ssl.OPENSSL_VERSION_INFO[:2] < OPENSSL:", "if False:")]),
    Removal("tls-version", [(CLIENT, "self._tls.minimum_version = ssl.TLSVersion.TLSv1_3", "pass")]),
]  # fmt: skip


def test(place: Path, _: dict[str, str]) -> list[str]:
    command = "python -m pytest -q -x -p no:cacheprovider --tb=no -r fE test_sdk.py test_findings.py -k 'test_sdk or f04 or f06 or f07 or f11'"
    return ["sh", "-c", f"cd {place}/tests/blackbox && {command}"]


if __name__ == "__main__":
    raise SystemExit(
        Probe(
            source=Path(__file__).resolve().parents[2],
            removals=REMOVALS,
            build=[],
            test=test,
            environment=lambda _: {"SMPC_BIN": "/target/release"},
            workers=5,
        ).main()
    )
