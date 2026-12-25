#!/bin/sh
# Run a command in the Linux build and test container. The container has no network unless SMPC_NET is set.
# SMPC_CAP adds one capability. The memory test needs SYS_PTRACE to read a protected process.
# The audit probes fill the small file system.
# Example: scripts/dev.sh cargo test
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
image=thesmpc-dev:local
docker image inspect "$image" >/dev/null 2>&1 || docker build -q -t "$image" -f "$root/docker/dev.Dockerfile" "$root/docker"
exec docker run --rm --init --network "${SMPC_NET:-none}" ${SMPC_CAP:+--cap-add "$SMPC_CAP"} --ulimit memlock=-1 --tmpfs /cred:mode=0700 --tmpfs /small:size=6m,mode=0700 \
  -v "$root":/src -v thesmpc-dev-target:/target -v thesmpc-cargo:/usr/local/cargo/registry \
  -e CARGO_TARGET_DIR=/target -e CARGO_NET_OFFLINE="$([ -n "${SMPC_NET:-}" ] && echo false || echo true)" \
  "$image" "$@"
