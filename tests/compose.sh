#!/bin/sh
# Run deploy/compose/README.md as it is printed, and sign with the key group that it creates. Then let the setup fail in the
# middle, and check that nothing is left. REQ-OPS-033
#   tests/compose.sh DIRECTORY_OF_THE_PROGRAMS
# It runs on the host and needs Docker. PYTHON is a Python with the package `thesmpc[verify]`, python3 by default.
set -eu
programs=$(cd "$1" && pwd)
python=${PYTHON:-python3}
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(cd "$(mktemp -d "${TMPDIR:-/tmp}/thesmpc-compose.XXXXXX")" && pwd -P)
fail() { echo "FAIL: $1" >&2; exit 1; }
left() {
  label=label=com.docker.compose.project=thesmpc-evaluation
  docker ps -aq --filter "$label"
  docker volume ls -q --filter "$label"
  docker network ls -q --filter "$label"
}
[ -z "$(left)" ] || fail "an evaluation exists already, and this test would remove it"
finish() {
  docker compose -p thesmpc-evaluation down -v -t 2 >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap finish EXIT
trap 'exit 1' INT TERM

cp -R "$root/deploy/compose/." "$work"
for name in smpc-signer smpc-coordinator smpc-verify smpc-approve smpc-coordinate; do cp "$programs/$name" "$work"; done
cd "$work"
before=$(ls -A)
$python "$root/tests/walkthrough.py" --print README.md >"$work.sh"
sed '/^docker compose down -v$/,$d' "$work.sh" >"$work.begin"
sed -n '/^docker compose down -v$/,$p' "$work.sh" >"$work.end"
grep -q "docker compose up -d" "$work.begin" || fail "the page changed"

echo "== a setup that fails in the middle"
mkdir "$work.fake"
printf '#!/bin/sh\nexit 7\n' >"$work.fake/install"
chmod +x "$work.fake/install"
sed '/^\.\/setup\.sh/,$d' "$work.begin" >"$work.clients"
sh -eu "$work.clients"
if PATH="$work.fake:$PATH" ./setup.sh administrator.json application.json >"$work.log" 2>&1; then fail "the setup did not fail"; fi
grep -q "It removes what it created" "$work.log" || { cat "$work.log" >&2; fail "the setup failed too early"; }
[ -z "$(left)" ] || fail "containers, networks or volumes are left"
keys=/dev/shm/thesmpc
[ -d /dev/shm ] || keys=$work/keys
[ -z "$(ls -A "$keys")" ] || fail "master keys are left"
for name in .env bundles coordinator signer-1; do [ ! -e "$name" ] || fail "$name is left"; done
rm administrator.* application.* approver-*

echo "== the page as it is printed"
sh -eu "$work.begin"
$python - "$root/docs/quickstart.md" <<'END'
"""Take the two programs out of the quickstart, and change the path that the README names."""
import re
import sys
from pathlib import Path

page = Path(sys.argv[1]).read_text()
for name in ("administrator.py", "application.py"):
    program = re.search(rf"(?ms)^cat > {name} <<'END'\n(.*?)^END$", page)[1]
    Path(name).write_text(program.replace('"coordinator.json"', '"bundles/coordinator.json"'))
END
$python administrator.py wait 3
$python administrator.py create
if $python application.py wait-is-not-allowed x 2>/dev/null; then fail "the control of the application"; fi
echo "release 1.0" >release.txt
for name in approver-1 approver-2; do
  { echo yes; cat "$name.passphrase.key"; } |
    docker run --rm -i -v "$PWD":/work -w /work alpine:3.24 ./smpc-approve sign --key "$name.key" --service-name evaluation \
      --key-id release-signing --suite HYBRID-FROST-ED25519-MLDSA65-v1 --file release.txt >"$name.token"
done
$python application.py release.txt release.sig approver-1.token approver-2.token
docker run --rm -i -v "$PWD":/work -w /work alpine:3.24 ./smpc-verify signature --policy release-signing.toml \
  --record key.json --file release.txt --signature - <release.sig
if ./setup.sh administrator.json application.json 2>"$work.log"; then fail "a second setup replaced the first one"; fi
grep -q "An evaluation exists already" "$work.log" || fail "the reason of the refusal"
[ "$(docker volume ls -q --filter label=com.docker.compose.project=thesmpc-evaluation | wc -l)" -eq 4 ] || fail "a volume is lost"
rm -f administrator.py application.py release.txt release.sig key.json ./*.token
rm -rf __pycache__
sh -eu "$work.end"
[ -z "$(left)" ] || fail "containers, networks or volumes are left"
rm -rf keys
[ "$(ls -A)" = "$before" ] || fail "files are left: $(ls -A)"
rm -rf "$work.sh" "$work.begin" "$work.end" "$work.clients" "$work.log" "$work.fake"
echo "deploy/compose/README.md works as printed."
