#!/usr/bin/env python3
"""Pack the programs of a release archive as a wheel, for `pip install "thesmpc[server]"`.

Usage: server_package.py ARCHIVE DIRECTORY

ARCHIVE is the file thesmpc-VERSION-PROCESSOR-linux.tar.gz from scripts/release.sh. This script compiles nothing and
changes no program. Equal archives give equal bytes with the same version of Python and zlib.
"""

import base64
import hashlib
import io
import re
import struct
import sys
import tarfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROGRAMS = ("smpc-approve", "smpc-coordinate", "smpc-coordinator", "smpc-signer", "smpc-verify")
LICENCES = ("LICENSE", "THIRD-PARTY.txt")
# The number of each processor in a program file. The architecture has the same name in an archive and in a wheel.
MACHINES = {"x86_64": 62, "aarch64": 183}
# A static program needs neither glibc nor musl, so one wheel is for the systems of both. The names are sorted.
SYSTEMS = ("manylinux2014", "manylinux_2_17", "musllinux_1_1")
INTERPRETER = 3
METADATA = """\
Metadata-Version: 2.4
Name: thesmpc-server
Version: {version}
Summary: The signer node, the coordinator and the tools of THESMPC, threshold and post-quantum signing, for Linux.
Author: RODMENA LIMITED
License-Expression: Apache-2.0
License-File: LICENSE
License-File: THIRD-PARTY.txt
Keywords: threshold signature,FROST,Ed25519,ML-DSA,post-quantum,multi-party computation,MPC,code signing
Classifier: Intended Audience :: Developers
Classifier: Intended Audience :: System Administrators
Classifier: Operating System :: POSIX :: Linux
Classifier: Programming Language :: Rust
Classifier: Topic :: Security :: Cryptography
Project-URL: Homepage, https://thesmpc.com/
Project-URL: Documentation, https://thesmpc.com/docs/quickstart/
Project-URL: Source, https://thesmpc.com/source/
Project-URL: Changelog, https://thesmpc.com/docs/changelog/
Description-Content-Type: text/markdown

"""


def stop(message: str) -> SystemExit:
    return SystemExit(f"server_package.py: {message}")


def read(archive: Path) -> tuple[dict[str, bytes], int]:
    """Return the files of the archive and their time. Nothing is written to the disk."""
    top = archive.name.removesuffix(".tar.gz") + "/"
    files, times = {}, set()
    with tarfile.open(archive, "r:gz") as tar:
        for entry in tar:
            content = tar.extractfile(entry) if entry.isreg() else None
            if content is None or not entry.name.startswith(top) or entry.name.removeprefix(top) in files:
                raise stop(f"the archive has an unexpected entry {entry.name}")
            files[entry.name.removeprefix(top)] = content.read()
            times.add(entry.mtime)
    if len(times) != 1:
        raise stop("the files of the archive do not have one common time")
    return files, int(times.pop())


def check_hashes(files: dict[str, bytes]) -> None:
    """Compare each program with the list that the release build wrote. REQ-OPS-025."""
    lines = files.get("SHA512SUMS", b"").decode().splitlines()
    listed = {name: digest for digest, name in (line.split(maxsplit=1) for line in lines)}
    if missing := {*PROGRAMS, "THIRD-PARTY.txt"} - set(listed):
        raise stop(f"SHA512SUMS of the archive does not list {', '.join(sorted(missing))}")
    if missing := {*listed, *LICENCES} - set(files):
        raise stop(f"the archive does not contain {', '.join(sorted(missing))}")
    for name, digest in listed.items():
        if hashlib.sha512(files[name]).hexdigest() != digest:
            raise stop(f"{name} does not have the hash of SHA512SUMS")


def check_program(name: str, content: bytes, processor: str) -> None:
    """Stop at a wrong processor, because such a wheel installs without an error and its programs do not start."""
    if content[:6] != b"\x7fELF\x02\x01":
        raise stop(f"{name} is not a program for a 64-bit Linux system")
    (machine,) = struct.unpack_from("<H", content, 18)
    if machine != MACHINES[processor]:
        raise stop(f"{name} is not a program for {processor}")
    (table,) = struct.unpack_from("<Q", content, 32)
    size, count = struct.unpack_from("<HH", content, 54)
    if INTERPRETER in {struct.unpack_from("<I", content, table + size * index)[0] for index in range(count)}:
        raise stop(f"{name} is not static")


def pack(files: dict[str, bytes], time: int, version: str, processor: str) -> tuple[str, bytes]:
    """Return the name and the bytes of the wheel."""
    base = f"thesmpc_server-{version}"
    systems = [f"{system}_{processor}" for system in SYSTEMS]
    tags = "".join(f"Tag: py3-none-{system}\n" for system in systems)
    page = (ROOT / "python/server/README.md").read_text(encoding="utf-8")
    # Installers read the directory .dist-info first, and the format recommends it at the end of the file.
    contents = {f"{base}.data/scripts/{name}": files[name] for name in PROGRAMS}
    contents |= {f"{base}.dist-info/licenses/{name}": files[name] for name in LICENCES}
    contents[f"{base}.dist-info/METADATA"] = (METADATA.format(version=version) + page).encode()
    contents[f"{base}.dist-info/WHEEL"] = (
        f"Wheel-Version: 1.0\nGenerator: thesmpc-server-package (1)\nRoot-Is-Purelib: false\n{tags}"
    ).encode()
    record = ""
    for name, content in contents.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).decode().rstrip("=")
        record += f"{name},sha256={digest},{len(content)}\n"
    contents[f"{base}.dist-info/RECORD"] = f"{record}{base}.dist-info/RECORD,,\n".encode()
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as wheel:
        for name, content in contents.items():
            entry = zipfile.ZipInfo(name, datetime.fromtimestamp(time, UTC).timetuple()[:6])
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.create_system = 3
            entry.external_attr = (0o100755 if "/scripts/" in name else 0o100644) << 16
            wheel.writestr(entry, content, compresslevel=9)
    return f"{base}-py3-none-{'.'.join(systems)}.whl", data.getvalue()


def main() -> int:
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    archive, directory = Path(sys.argv[1]), Path(sys.argv[2])
    found = re.fullmatch(rf"thesmpc-(\d+\.\d+\.\d+)-({'|'.join(MACHINES)})-linux\.tar\.gz", archive.name)
    if not found:
        raise stop(f"{archive.name} is not the name of a release archive")
    version, processor = found.groups()
    files, time = read(archive)
    check_hashes(files)
    for name in PROGRAMS:
        check_program(name, files[name], processor)
    name, content = pack(files, time, version, processor)
    (directory / name).write_bytes(content)
    print(name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
