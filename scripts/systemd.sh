#!/bin/sh
# Install the units of the directory `deploy` on a Debian system with a real systemd, as docs/operations.md and docs/coordinator.md say.
# This script runs on the host. It needs the release programs in the volume of scripts/dev.sh. The container gets
# the rights that systemd needs, but no network. Its memory lock limit is the usual one of a login shell.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
name=thesmpc-systemd-$$
docker build -q -t thesmpc-systemd:local - >/dev/null <<'END'
FROM debian:trixie-slim
RUN apt-get -qq update && apt-get -qq install -y --no-install-recommends systemd systemd-sysv openssl >/dev/null
CMD ["/sbin/init"]
END
trap 'docker rm -f "$name" >/dev/null 2>&1' EXIT
docker run -d --name "$name" --network none --cgroupns private --cap-add SYS_ADMIN --security-opt writable-cgroups=true \
  --security-opt apparmor=unconfined --security-opt seccomp=unconfined --tmpfs /run --tmpfs /run/lock --tmpfs /tmp --cap-add SYS_RESOURCE --ulimit memlock=8388608 \
  -v "$root":/src:ro -v thesmpc-dev-target:/target:ro thesmpc-systemd:local >/dev/null
docker exec "$name" sh -c 'for i in $(seq 100); do systemctl is-system-running 2>/dev/null | grep -qE "running|degraded" && exit; sleep 0.2; done; systemctl list-jobs; exit 1'
docker exec "$name" sh -eu /src/tests/systemd/signer.sh
docker exec "$name" sh -eu /src/tests/systemd/coordinator.sh
