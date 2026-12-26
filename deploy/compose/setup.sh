#!/bin/sh
# Create the keys and the configuration of the evaluation.
#   setup.sh ADMINISTRATOR_BUNDLE APPLICATION_BUNDLE
# KEYS is the directory of the master keys. It must be on another device than the Docker volumes. The default is
# /dev/shm/thesmpc, which is in memory, or the directory `keys` beside this script on a computer without /dev/shm.
# If this script fails, it removes everything that it created.
set -eu
[ $# = 2 ] || { echo "usage: setup.sh ADMINISTRATOR_BUNDLE APPLICATION_BUNDLE" >&2; exit 2; }
absolute() { echo "$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"; }
administrator=$(absolute "$1")
application=$(absolute "$2")
cd "$(dirname "$0")"
if [ -z "${KEYS:-}" ]; then if [ -d /dev/shm ]; then KEYS=/dev/shm/thesmpc; else KEYS=$(pwd)/keys; fi; fi
export KEYS
pin() { sed -n 's/.*"tls_sha512": *"\([0-9a-f]*\)".*/\1/p' "$1"; }
for bundle in "$administrator" "$application"; do
  [ -n "$(pin "$bundle")" ] || { echo "$bundle is not the bundle of a client" >&2; exit 2; }
done
# The cleanup below must never remove an older evaluation with its key shares.
label=label=com.docker.compose.project=thesmpc-evaluation
[ -z "$(docker ps -aq --filter "$label")$(docker volume ls -q --filter "$label")" ] || {
  echo "An evaluation exists already. This command removes it with its key shares:" >&2
  echo "docker compose -p thesmpc-evaluation down -v" >&2
  exit 2
}
for path in coordinator bundles signer-1 signer-2 signer-3 .env "$KEYS/signer-1" "$KEYS/signer-2" "$KEYS/signer-3"; do
  [ ! -e "$path" ] || { echo "$path exists already. It belongs to an older evaluation, so remove it first" >&2; exit 2; }
done
undo() {
  echo "The setup failed. It removes what it created." >&2
  docker compose down -v -t 1 >/dev/null 2>&1 || true
  # The keys belong to the user of the containers.
  [ ! -d "$KEYS" ] || docker run --rm -v "$KEYS":/keys alpine:3.24 rm -rf /keys/signer-1 /keys/signer-2 /keys/signer-3 || true
  rm -rf coordinator bundles signer-1 signer-2 signer-3 .env
}
trap undo EXIT
trap 'exit 1' INT TERM
# Create the keys of a service, and copy its public bundle out of the volume.
create() {
  docker compose run --rm -T "$1" setup --bundle /data/bundle.json
  docker compose create "$1"
  docker compose cp "$1:/data/bundle.json" "bundles/$1.json"
  # The containers run with another user, and a bundle is public.
  chmod 644 "bundles/$1.json"
}

# Docker Compose reads this file at each later command too.
echo "KEYS=$KEYS" >.env
docker compose build -q
mkdir coordinator bundles
cat >coordinator/coordinator.toml <<END
name = "coordinator-1"
listen = "0.0.0.0:8443"
data_dir = "/data"

[[client]]
name = "administrator"
fingerprints = ["$(pin "$administrator")"]
operations = ["init", "refresh", "read", "audit"]
key_ids = ["*"]

[[client]]
name = "application"
fingerprints = ["$(pin "$application")"]
operations = ["sign", "read"]
key_ids = ["*"]
END
create coordinator
for i in 1 2 3; do
  mkdir -p "signer-$i/policies" "$KEYS/signer-$i"
  (umask 077 && openssl rand -hex 32 >"$KEYS/signer-$i/master-key")
  docker run --rm -v "$KEYS/signer-$i":/key alpine:3.24 \
    sh -c 'chown -R 65532:65532 /key && chmod 500 /key && chmod 400 /key/master-key'
  cat >"signer-$i/signer.toml" <<END
name = "signer-$i"
listen = "0.0.0.0:7443"
data_dir = "/data"
policy_dir = "policies"
master_key = { file = "/key/master-key" }

[[coordinator]]
name = "coordinator-1"
fingerprints = ["$(pin bundles/coordinator.json)"]
END
  create "signer-$i"
  install -m 644 "bundles/signer-$i.json" coordinator/
  printf '\n[[signer]]\naddress = "signer-%s:7443"\nbundle = "signer-%s.json"\n' "$i" "$i" \
    >>coordinator/coordinator.toml
done
trap - EXIT
echo "The public bundles are in $(pwd)/bundles."
echo "Write a policy file with them, copy it into each signer-*/policies, and run: docker compose up -d"
