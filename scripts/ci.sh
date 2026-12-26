#!/bin/sh
# Every check of this repository. It runs inside the development container:
#   scripts/dev.sh scripts/ci.sh            all checks that need no network
#   SMPC_NET=bridge scripts/dev.sh scripts/ci.sh audit
#   SMPC_CAP=SYS_PTRACE scripts/dev.sh scripts/ci.sh memory
# Without a name it runs the groups lint, test, msrv, spec, python, and blackbox. All groups run at the same time.
set -u
cd "$(dirname "$0")/.."
logs=$(mktemp -d)

run() {
  name=$1
  shift
  start=$(date +%s)
  if "$@" >"$logs/$name.log" 2>&1; then
    echo "pass  $name  $(($(date +%s) - start)) s"
  else
    echo "FAIL  $name  $(($(date +%s) - start)) s"
    tail -n 60 "$logs/$name.log"
    touch "$logs/$name.failed"
  fi
}

lint() {
  run format cargo fmt --all --check
  run clippy cargo clippy --workspace --all-targets --locked -- -D warnings
  guard
}
# The longest model run gets its own process. In one process the threads would wait for the allocator of musl.
long=three_nodes_four_sessions
tests() {
  run test-build cargo test --workspace --locked --no-run
  run tests cargo test --workspace --locked --no-fail-fast -- --skip "$long" &
  run test-model sh -c "cargo test --workspace --locked --test generations -- --exact $long | tee /dev/stderr | grep -q '1 passed'" &
  wait
}
# REQ-LANG-027: the build must fail without the flag that excludes the affected code of RUSTSEC-2026-0620.
guard() {
  run guard sh -c '! RUSTFLAGS="" CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target}/guard" cargo check --locked -p smpc-crypto 2>"$1" && grep RUSTSEC-2026-0620 "$1"' sh "$logs/guard.err"
}
msrv() { run msrv env CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target}/msrv" cargo +1.89.0 check --workspace --locked; }
audit() { run audit cargo audit --deny warnings; }
spec() {
  run spec python3 scripts/spec_check.py --trace
  run diagrams python3 scripts/diagram_check.py
  # git grep exits with 1 only if it searched and found nothing. Any other result fails the check.
  run names sh -c 'git -c safe.directory="*" grep -nIiE "generated with|co-authored-by" -- ":!scripts/ci.sh"; test $? -eq 1'
}
# REQ-LANG-015, together with pytest in the group `blackbox`.
python() {
  run ruff-format ruff format --check .
  run ruff ruff check .
  run mypy env MYPYPATH=python:tests/blackbox mypy --strict --no-incremental python/thesmpc tests/blackbox tests/python_versions tests/walkthrough.py scripts demo
  # Both suites have a file conftest.py, so each one gets its own run.
  run mypy-coordinator env MYPYPATH=tests/coordinator:tests/blackbox:python mypy --strict --no-incremental tests/coordinator
}
# Real processes, built with the release profile. The signer is built alone, so no test code can enter it.
blackbox() {
  bin=${CARGO_TARGET_DIR:-target}/release
  run release-build sh -c 'cargo build --release --locked -p smpc-signer && cargo build --release --locked -p smpc-tools -p smpc-testkit -p smpc-coordinator'
  run blackbox env SMPC_BIN="$bin" sh -c 'cd tests/blackbox && python -m pytest -q -p no:cacheprovider -n 6 --tb=short'
  run coordinator env SMPC_BIN="$bin" sh -c 'cd tests/coordinator && python -m pytest -q -p no:cacheprovider -n 6 --tb=short'
  # `env` starts the program, because `python` is a function of this script.
  run walkthrough env python tests/walkthrough.py docs/quickstart.md "$bin"
  run walkthrough-separate env python tests/walkthrough.py --separate docs/quickstart.md "$bin"
  run walkthrough-agents env python tests/walkthrough.py --separate --agents docs/quickstart.md "$bin"
}
# The skipped tests of the group `blackbox`. A skip here is a failure.
memory() {
  bin=${CARGO_TARGET_DIR:-target}/release
  run memory-build cargo build --release --locked -p smpc-signer
  run memory env SMPC_BIN="$bin" sh -c 'cd tests/blackbox && python -m pytest -q -p no:cacheprovider --tb=short test_memory.py | tee /dev/stderr | grep -q "^2 passed"'
}

for group in ${*:-lint test msrv spec python blackbox}; do
  case $group in
    lint | msrv | audit | spec | python | blackbox | memory) $group & ;;
    test) tests & ;;
    *) echo "unknown group: $group" >&2; exit 2 ;;
  esac
done
wait
! ls "$logs"/*.failed >/dev/null 2>&1 || { echo "some checks failed" >&2; exit 1; }
