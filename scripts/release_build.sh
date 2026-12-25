#!/bin/sh
# One release build inside the container of scripts/release.sh. Usage: release_build.sh OUTPUT_DIRECTORY
set -eu
out=$1
mkdir "$out"
export CARGO_NET_OFFLINE=true
# The signer is built alone, so no code of the test crate can enter it.
cargo build -q --release --locked -p smpc-signer
cargo build -q --release --locked -p smpc-tools
cargo build -q --release --locked -p smpc-coordinator
for name in smpc-signer smpc-coordinator smpc-verify smpc-approve smpc-coordinate; do
  cp "$CARGO_TARGET_DIR/release/$name" "$out/"
  # A static program has no interpreter.
  if readelf -l "$out/$name" | grep -q INTERP; then
    echo "$name is not static" >&2
    exit 1
  fi
done
for name in smpc-signer smpc-coordinator; do
  grep -q "$SMPC_GIT_COMMIT" "$out/$name" || { echo "$name does not contain its commit" >&2; exit 1; }
done
if grep -q "crash-point/" "$out/smpc-signer"; then
  echo "smpc-signer contains test code" >&2
  exit 1
fi
{
  echo "commit $SMPC_GIT_COMMIT"
  rustc --version --verbose
  apk list -I 2>/dev/null | grep -E '^(binutils|clang[0-9]*|cmake|g\+\+|gcc|linux-headers|musl|musl-dev)-[0-9]' | sort
} >"$out/BUILD.txt"
python3 scripts/licences.py smpc-signer smpc-tools smpc-coordinator >"$out/THIRD-PARTY.txt"
cd "$out"
sha512sum -- * >SHA512SUMS
