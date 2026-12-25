#!/usr/bin/env bash
# Sign the release files. Run it in your own terminal, with the paper that has the release key:
#   scripts/sign_release.sh DIRECTORY...
# Each directory comes from scripts/release.sh. The script checks its files against SHA512SUMS, asks for the key once,
# and writes the signature of SHA512SUMS to SHA512SUMS.sig.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
. "$root/scripts/release_key_lib.sh"
public=${RELEASE_KEY_PUB:-$root/docs/release-key.pub}
[ $# -ge 1 ] || { echo "usage: scripts/sign_release.sh DIRECTORY..." >&2; exit 2; }
[ -e "$public" ] || { echo "$public does not exist. Run scripts/release_key.sh once." >&2; exit 1; }
# Linux has sha512sum, and macOS has shasum.
sums() { if command -v sha512sum >/dev/null; then sha512sum "$@"; else shasum -a 512 "$@"; fi; }
for directory; do
  (
    cd "$directory"
    sums -c SHA512SUMS >/dev/null
    listed=$(sed 's/^[0-9a-f]* [ *]//' SHA512SUMS | sort)
    found=$(find . -type f ! -name 'SHA512SUMS*' | sed 's#^\./##' | sort)
    [ "$listed" = "$found" ] || { echo "$directory: SHA512SUMS does not list exactly the files here" >&2; exit 1; }
  )
done
seed=$(read_key "Release key: ")
openssl pkey -inform DER -in <(private_key "$seed") -pubout | cmp -s - "$public" ||
  { echo "this is not the key of $public" >&2; exit 1; }
for directory; do
  list=$directory/SHA512SUMS
  openssl pkeyutl -sign -keyform DER -inkey <(private_key "$seed") -rawin -in "$list" -out "$list.sig"
  openssl pkeyutl -verify -pubin -inkey "$public" -rawin -in "$list" -sigfile "$list.sig" >/dev/null
  echo "signed $list"
done
