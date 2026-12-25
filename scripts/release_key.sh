#!/usr/bin/env bash
# Create the release key. Run it once, in your own terminal, on a computer that you trust:
#   scripts/release_key.sh
# It shows the private key one time, for a copy on paper, and stores only the public key in docs/release-key.pub.
# The key is an Ed25519 seed of 32 bytes. The last group is a check value that finds a wrong letter.
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/release_key_lib.sh
public=${RELEASE_KEY_PUB:-docs/release-key.pub}
[ ! -e "$public" ] || { echo "$public exists. A new key makes the old signatures useless, so remove it first." >&2; exit 1; }
[ -t 1 ] || { echo "the private key is shown only in a terminal" >&2; exit 1; }
seed=$(openssl rand -hex 32)
echo "Write this key on paper. It is not stored anywhere, and nobody can show it again:"
echo
echo "    $(echo "$seed" | fold -w 4 | paste -sd ' ' -) $(check_of "$seed")"
echo
typed=$(read_key "Type it back from the paper: ")
[ "$typed" = "$seed" ] || { echo "this is another key. Nothing was stored. Start again." >&2; exit 1; }
openssl pkey -inform DER -in <(private_key "$seed") -pubout -out "$public"
echo "The public key is in $public. Commit it. Now clear this terminal and its history of lines."
