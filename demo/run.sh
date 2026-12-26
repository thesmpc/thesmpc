#!/bin/sh
# Show THESMPC on this computer: three signer nodes and a coordinator in Docker, one key, and three attacks.
#   demo/run.sh
# It needs Docker with Compose. The first run compiles the programs, which takes some minutes. It uses test keys, works in
# a temporary directory, and removes its containers, networks and keys at the end. It keeps the image thesmpc-demo for the
# next run. All three signer nodes run on this one computer, so the demo shows how the product works and protects nothing.
set -eu
cd "$(dirname "$0")/.."
[ -z "$(docker ps -aq --filter label=com.docker.compose.project=thesmpc-evaluation)" ] || {
  echo "The containers of deploy/compose exist already. Remove them first: docker compose -p thesmpc-evaluation down -v" >&2
  exit 2
}
say() { printf '\n== %s\n' "$1"; }

say "Compile the programs. This takes some minutes the first time"
docker build -t thesmpc-demo -f demo/Dockerfile .

work=$(cd "$(mktemp -d "${TMPDIR:-/tmp}/thesmpc-demo.XXXXXX")" && pwd -P)
# A signer node refuses a master key that is on the same device as its storage.
if [ -d /dev/shm ]; then KEYS=$(mktemp -d /dev/shm/thesmpc-demo.XXXXXX); else KEYS=$work/keys; mkdir "$KEYS"; fi
export KEYS PORT="${PORT:-0}"
cp -R deploy/compose "$work/run"
stop() {
  (cd "$work/run" && docker compose down -v -t 5 && docker image rm thesmpc-evaluation) >/dev/null 2>&1 || true
  # The keys belong to the user of the containers.
  docker run --rm -v "$KEYS":/keys alpine:3.24 sh -c 'rm -rf /keys/*' || true
  rm -rf "$KEYS" "$work"
}
trap stop EXIT
trap 'exit 1' INT TERM
# Run a command beside the services, in the given network.
tool() {
  network=$1
  shift
  docker run --rm --init -i --network "$network" -v "$work/run":/work thesmpc-demo "$@"
}
client() {
  program=$1
  shift
  tool thesmpc-evaluation_clients python "/demo/$program" "$@"
}
# Check the signature of the payment for the given file, without a network.
verify() {
  tool none smpc-verify signature --policy key-1.toml --record key.json --file "$1" --signature - \
    <"$work/run/payment.txt.sig"
}
quiet() { "$@" >"$work/log" 2>&1 || { cat "$work/log" >&2; exit 1; }; }

say "Create the keys of three signer nodes, a coordinator, an administrator, an application and two approvers"
quiet tool none sh -c "cp /usr/local/bin/smpc-signer /usr/local/bin/smpc-coordinator . &&
  smpc-coordinate setup --name administrator --certificate administrator.pem --bundle administrator.json &&
  smpc-coordinate setup --name application --certificate application.pem --bundle application.json &&
  chmod 644 administrator.json application.json"
quiet "$work/run/setup.sh" "$work/run/administrator.json" "$work/run/application.json"
tool none python /demo/policy.py

say "Start them, each signer node in its own network"
(cd "$work/run" && quiet docker compose up -d)
tool thesmpc-evaluation_signer-1 python /demo/network.py

say "Create a key. Each signer node gets one share, and no machine ever has the whole key"
client administrator.py

say "Sign a payment. Two approvers must agree. They are systems with their own keys, and each signer node checks both"
printf 'Pay 1000 GBP to Alice\n' >"$work/run/payment.txt"
client application.py sign payment.txt
verify payment.txt

say "Attack 1: change the payment after the signature"
printf 'Pay 1000 GBP to Mallory\n' >"$work/run/changed.txt"
if verify changed.txt >"$work/log" 2>&1 || ! grep "the signature is NOT valid" "$work/log"; then
  cat "$work/log" >&2
  echo "FAIL: the changed payment was not refused for its signature" >&2
  exit 1
fi

say "Attack 2: ask for a signature with only one approval, and then with a second one from a stranger"
client application.py sign-with-one-approval changed.txt
client application.py sign-with-a-false-approval changed.txt

say "Lose signer node 3. The other two still sign"
(cd "$work/run" && quiet docker compose stop signer-3)
printf 'Pay 20 GBP to Bob\n' >"$work/run/second.txt"
client application.py sign second.txt

say "Attack 3: only one signer node is left, as if a thief had it. It cannot sign alone"
(cd "$work/run" && quiet docker compose stop signer-2)
printf 'Pay 9999 GBP to Mallory\n' >"$work/run/third.txt"
client application.py sign-with-one-node third.txt

say "The demo worked. Now it removes its containers, networks and keys"
