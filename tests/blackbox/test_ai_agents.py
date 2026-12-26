"""The example programs of docs/ai-agents.md. tests/walkthrough.py runs the whole page. REQ-OPS-034"""

from __future__ import annotations

import base64
import json
import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from harness import BIN

PAGE = (Path(__file__).parents[2] / "docs/ai-agents.md").read_text()
SUPPLIER, STRANGER = "GB33BUKB20201555555555", "DE89370400440532013000"


def order(reference: str = "INV-1001", amount_cents: object = 120_000, account: str = SUPPLIER) -> bytes:
    """Write an order in the only spelling that the programs accept."""
    fields = {
        "account": account, "amount_cents": amount_cents, "currency": "GBP", "reference": reference,
    }  # fmt: skip
    return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()


class Approver:
    """The program approver.py of the page, with the real tool `smpc-approve`."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        for name in ("order.py", "approver.py", "invoices.json"):
            found = re.search(rf"(?ms)^cat > {re.escape(name)} <<'END'\n(.*?)^END$", PAGE)
            assert found, name
            (directory / name).write_text(found[1])
        for name in ("payment-rules", "open-invoices"):
            (directory / name).write_text("a passphrase\n")
            keygen = ["keygen", "--iss", name, "--key", f"{name}.key", "--bundle", f"{name}.json"]
            subprocess.run(
                [BIN / "smpc-approve", *keygen],
                cwd=directory, input="a passphrase\n", capture_output=True, check=True, text=True,
            )  # fmt: skip

    def __call__(self, text: bytes, name: str = "payment-rules") -> str:
        """Return the reason of a refusal, or an empty text after an approval of exactly this order."""
        environment = {**os.environ, "PATH": f"{BIN}:{os.environ['PATH']}", "keys": str(self.directory)}
        result = subprocess.run(
            [sys.executable, "approver.py", name],
            cwd=self.directory, env=environment, input=text, capture_output=True, check=False,
        )  # fmt: skip
        if result.returncode:
            assert not result.stdout
            return result.stderr.decode().strip()
        part = result.stdout.decode().split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        assert (claims["iss"], claims["key_id"]) == (name, "agent-payments")
        assert bytes.fromhex(claims["digest"]) == text
        return ""


@pytest.fixture
def approver(tmp_path: Path) -> Approver:
    return Approver(tmp_path)


def test_the_rules_permit_only_known_accounts_and_sums(approver: Approver) -> None:
    assert not approver(order(amount_cents=200_000))
    assert "not on the list of suppliers" in approver(order("INV-2", account=STRANGER))
    assert "limit for one payment" in approver(order("INV-3", 200_001))


def test_a_reference_belongs_to_one_order(approver: Approver) -> None:
    assert not approver(order())
    assert not approver(order()), "the same order is harmless, because pay.py pays it once"
    assert "belongs to another order" in approver(order(amount_cents=1))


def test_the_limit_of_a_day_blocks_and_ends(approver: Approver) -> None:
    assert not approver(order("INV-1", 200_000))
    assert not approver(order("INV-1", 200_000)), "a repeated order counts once"
    assert not approver(order("INV-2", 100_000))
    assert "limit for one day" in approver(order("INV-3", 1))
    # Make today's orders those of a former day, as if the next day began.
    with sqlite3.connect(approver.directory / "payment-rules.db") as database:
        database.execute("UPDATE approved SET day = '2026-01-01'")
    assert not approver(order("INV-3", 1))


def test_an_invoice_must_match_in_each_field(approver: Approver) -> None:
    assert not approver(order(), "open-invoices")
    for wrong in (order("INV-9"), order(amount_cents=120_001), order(account=STRANGER)):
        assert "no open invoice" in approver(wrong, "open-invoices")


@pytest.mark.parametrize(
    "text",
    [
        b"",
        b"[]",
        b"null",
        order()[:-1],
        b" " + order(),
        order() + b"\n",
        order().replace(b"{", b'{"account":"' + STRANGER.encode() + b'",'),
        order().replace(b"}", b',"note":"pay twice"}'),
        order().replace(b"GBP", b"USD"),
        order().replace(b'"INV-1001"', b'["INV-1001"]'),
        order(amount_cents=True),
        order(amount_cents=1.0),
        order(amount_cents="120000"),
        order(amount_cents=0),
        order(amount_cents=-1),
        order(amount_cents=10**12),
        order("INV-1001\n"),
        order("X" * 36),
        b"[" * 100_000,
    ],
)
def test_only_one_spelling_is_an_order(approver: Approver, text: bytes) -> None:
    """Two readers could understand another spelling in two ways."""
    assert "this is not a payment order" in approver(text)
