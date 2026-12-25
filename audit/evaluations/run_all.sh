#!/bin/sh
# Run every audit probe of this repository inside the development container:
#   scripts/dev.sh audit/evaluations/run_all.sh          the live probes (about 16 minutes)
#   scripts/dev.sh audit/evaluations/run_all.sh guards   also remove each guard and look for a failed test (some hours)
# The probes start their own services, fill only the small file system of the container, and stop only what they
# started. They cannot reach another installation. A probe prints PASS or FAIL for each claim with its evidence.
set -u
cd "$(dirname "$0")/../.."
logs=$(mktemp -d)
cargo build --release --locked -q -p smpc-signer &&
  cargo build --release --locked -q -p smpc-tools -p smpc-testkit -p smpc-coordinator || exit 2

probe() {
  python "audit/evaluations/probe_$1.py" >"$logs/$1" 2>&1
  code=$?
  echo "== $1: exit $code, $(grep -c '^PASS' "$logs/$1") passed, $(grep -c '^FAIL' "$logs/$1") failed"
  cat "$logs/$1"
  [ "$code" -eq 0 ] || touch "$logs/failed"
}

# The flood and the long run measure time and memory, so they do not run beside the other ones.
probe connection_flood
probe full_disk & probe hostile_requests & probe long_run & probe hostile_clients & probe client_isolation &
wait
probe shared_limits
probe coordinator_load
probe parallel_clients
probe speed
if [ "${1:-}" = guards ]; then
  probe sdk_guards
  probe signer_guards
  probe coordinator_guards
fi
[ ! -e "$logs/failed" ] || { echo "some probes failed" >&2; exit 1; }
echo "all probes passed"
