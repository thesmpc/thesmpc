"""Checks of the project itself: its manifests, its dependencies, its sources, and its programs."""

from __future__ import annotations

import errno
import re
import socket
import struct
import subprocess
import tomllib
from pathlib import Path
from typing import Any

import pytest
from harness import BIN

ROOT = Path(__file__).parents[2]
CRATES = ("smpc-crypto", "smpc-proto", "smpc-signer", "smpc-tools", "smpc-coordinator", "smpc-testkit")
PRODUCTS = ("smpc-signer", "smpc-tools", "smpc-coordinator")
PROGRAMS = ("smpc-signer", "smpc-coordinator", "smpc-verify", "smpc-approve", "smpc-coordinate")


def toml(path: str) -> dict[str, Any]:
    return tomllib.loads((ROOT / path).read_text())


def sources(crate: str) -> dict[str, str]:
    """Return the product sources of a crate, without its test modules."""
    files = sorted((ROOT / "crates" / crate / "src").rglob("*.rs"))
    return {str(file): file.read_text() for file in files if not file.stem.endswith("_tests")}


def dependencies(crate: str) -> dict[str, tuple[int, ...]]:
    """Return every crate that is a part of the programs of `crate`, with its version."""
    command = ["cargo", "tree", "--locked", "-p", crate, "-e", "normal", "--prefix", "none"]
    output = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=True).stdout
    found = re.findall(r"(?m)^(\S+) v(\d+)\.(\d+)\.(\d+)", output)
    return {name: (int(major), int(minor), int(patch)) for name, major, minor, patch in found}


def test_the_workspace_rules() -> None:
    """REQ-LANG-001 to 004, 021, 023"""
    workspace = toml("Cargo.toml")
    package = workspace["workspace"]["package"]
    assert (package["edition"], package["rust-version"], package["license"]) == (
        "2024",
        "1.89.0",
        "Apache-2.0",
    )
    assert workspace["workspace"]["lints"]["rust"]["unsafe_code"] == "forbid"
    assert {path.name for path in (ROOT / "crates").iterdir()} == set(CRATES)
    for crate in CRATES:
        manifest = toml(f"crates/{crate}/Cargo.toml")
        assert manifest["lints"] == {"workspace": True}
        for field in ("edition", "rust-version", "license"):
            assert manifest["package"][field] == {"workspace": True}, (crate, field)
        directory = ROOT / "crates" / crate / "src"
        roots = [path for path in (directory / "lib.rs", directory / "main.rs") if path.exists()]
        roots += directory.glob("bin/*.rs")
        assert roots
        for root in roots:
            assert "#![forbid(unsafe_code)]" in root.read_text().splitlines(), root
    licence = (ROOT / "LICENSE").read_text()
    assert "Apache License" in licence
    assert "Version 2.0, January 2004" in licence
    assert toml("python/pyproject.toml")["project"]["license"] == "Apache-2.0"


@pytest.mark.parametrize("crate", PRODUCTS)
def test_the_programs_use_only_the_selected_libraries(crate: str) -> None:
    """REQ-LANG-006 to 010, 016: the other ML-KEM and ML-DSA libraries are only in the tests."""
    found = dependencies(crate)
    assert found["frost-ed25519"] >= (3, 0, 0)
    assert found["aws-lc-rs"] >= (1, 20, 0)
    assert found["rustls"] >= (0, 23, 46)
    assert not {"ml-kem", "ml-dsa", "fips204", "ring", "openssl", "native-tls", "smpc-testkit"} & set(found)
    assert ("rusqlite" in found) == (crate != "smpc-tools")
    assert "bundled" in toml("Cargo.toml")["workspace"]["dependencies"]["rusqlite"]["features"]


def test_random_bytes_have_one_source() -> None:
    """REQ-CRYP-014: the OS generator, or a key generation inside AWS-LC."""
    text = "\n".join(text for crate in CRATES[:5] for text in sources(crate).values())
    assert "OsRng" in text
    others = (
        r"thread_rng|ThreadRng|StdRng|SmallRng|ChaCha\w*Rng|from_seed_u64|seed_from_u64|fastrand|rand::rng"
    )
    assert re.findall(others, text) == []
    # Only the wrapper crate names a generator. Every other crate calls its two functions.
    for crate in CRATES[1:5]:
        assert not [path for path, content in sources(crate).items() if "Rng" in content]


def test_a_signer_node_opens_no_connection() -> None:
    """REQ-ARCH-015: signer nodes cannot call each other, because they never call anyone."""
    calls = r"TcpStream|UdpSocket|smpc_proto::client|client::|Fleet|driver::"
    assert not [path for path, content in sources("smpc-signer").items() if re.search(calls, content)]
    # The control: the same search finds the calls of a tool.
    assert [path for path, content in sources("smpc-tools").items() if re.search(calls, content)]


@pytest.mark.parametrize("name", PROGRAMS)
def test_each_program_is_static(name: str) -> None:
    """REQ-LANG-011: a static program has no interpreter and names no shared library."""
    data = (BIN / name).read_bytes()
    assert data[:6] == b"\x7fELF\x02\x01"
    (offset,) = struct.unpack_from("<Q", data, 32)
    size, count = struct.unpack_from("<HH", data, 54)
    interpreter, dynamic, needed = 3, 2, 1
    for number in range(count):
        kind, _flags, start = struct.unpack_from("<IIQ", data, offset + number * size)
        (length,) = struct.unpack_from("<Q", data, offset + number * size + 32)
        assert kind != interpreter
        if kind == dynamic:
            tags = [struct.unpack_from("<Q", data, start + place)[0] for place in range(0, length, 16)]
            assert needed not in tags


def test_the_suite_runs_alone() -> None:
    """REQ-ARCH-017, REQ-LANG-021: this container has no network, so no test can use another service.

    192.0.2.1 is an address for documentation. No packet leaves this machine, even with a network.
    """
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe,
        pytest.raises(OSError, match="unreachable") as caught,
    ):
        probe.connect(("192.0.2.1", 9))
    assert caught.value.errno == errno.ENETUNREACH
    manifests = [ROOT / "Cargo.toml", ROOT / "Cargo.lock", *(ROOT / "crates").glob("*/Cargo.toml")]
    assert not [path for path in manifests if "git+" in path.read_text()]


def test_the_repository_has_no_private_key() -> None:
    """REQ-LANG-024: the tests create their keys, and the vector files contain only published examples."""
    marker = b"PRIVATE" + b" KEY-----"
    skipped = {".git", "target", "__pycache__", ".venv"}
    files = [path for path in ROOT.rglob("*") if path.is_file() and not skipped & set(path.parts)]
    assert len(files) > 50
    assert not [path for path in files if marker in path.read_bytes()]
    assert not [path for path in files if path.name.startswith(".env") or path.suffix in {".pem", ".key"}]
