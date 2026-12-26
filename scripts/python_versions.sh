#!/bin/sh
# Run the client SDK with several versions of Python. This script runs on the host, because it starts one
# container for each version. They share the network of the server container, which has no other network.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
volume=$(docker volume create)
name=thesmpc-versions-$$
trap 'docker rm -f "$name" >/dev/null 2>&1; docker volume rm "$volume" >/dev/null' EXIT
failed=0
docker run -d --init --name "$name" --network none --ulimit memlock=-1 --tmpfs /cred:mode=0700 \
  -v "$root":/src:ro -v thesmpc-dev-target:/target:ro -v "$volume":/shared -e PYTHONDONTWRITEBYTECODE=1 -e SMPC_BIN=/target/release \
  thesmpc-dev:local sleep 600 >/dev/null
docker exec "$name" sh -c 'for program in signer coordinator verify approve; do test -x "/target/release/smpc-$program" || exit 1; done' || {
  echo "The programs are missing. Build and test them first: scripts/dev.sh scripts/ci.sh blackbox" >&2
  exit 1
}
for entry in 3.13-slim:works 3.14-slim:works 3.15-slim:works 3.13-bookworm:too-old; do
  version=${entry%%:*} expected=${entry##*:}
  docker exec "$name" sh -c 'rm -rf /shared/* && (sleep 60 | python tests/python_versions/serve.py /shared >/shared/log 2>&1 &) &&
    for i in $(seq 100); do grep -q ready /shared/log 2>/dev/null && exit 0; sleep 0.1; done; cat /shared/log; exit 1'
  docker run --rm --network "container:$name" -v "$root":/src:ro -v "$volume":/shared:ro -e PYTHONDONTWRITEBYTECODE=1 \
    "python:$version" python /src/tests/python_versions/client.py /shared "$expected" || failed=1
done
exit "$failed"
