#!/bin/sh
# Create the keys and the configuration of the evaluation. Usage: setup.sh CLIENT_BUNDLE
# KEYS is the directory of the master keys. It must be in memory, or at least on another device than the volumes.
set -eu
client=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
cd "$(dirname "$0")"
export KEYS="${KEYS:-/dev/shm/thesmpc}"
pin() { sed -n 's/.*"tls_sha512": *"\([0-9a-f]*\)".*/\1/p' "$1"; }
# Create the keys of a service, and copy its public bundle out of the volume.
create() {
  docker compose run --rm -T "$1" setup --bundle /data/bundle.json
  docker compose create "$1"
  docker compose cp "$1:/data/bundle.json" "bundles/$1.json"
  # The containers run with another user, and a bundle is public.
  chmod 644 "bundles/$1.json"
}

docker compose build -q
mkdir coordinator bundles
cat >coordinator/coordinator.toml <<END
name = "coordinator-1"
listen = "0.0.0.0:8443"
data_dir = "/data"

[[client]]
name = "client-1"
fingerprints = ["$(pin "$client")"]
operations = ["init", "sign", "refresh", "read", "audit"]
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
echo "The public bundles are in $(pwd)/bundles."
echo "Write a policy file with them, copy it into each signer-*/policies, and run: docker compose up -d"
