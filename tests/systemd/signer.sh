#!/bin/sh
# Runs inside the container of scripts/systemd.sh.
set -eu
fail() { echo "FAIL: $1" >&2; journalctl -u smpc-signer -u smpc-signer-key -n 40 --no-pager >&2; exit 1; }

mkdir /tmp/release
cp -R /src/deploy /target/release/smpc-signer /tmp/release/
cd /tmp/release

# The steps of docs/operations.md, "Install a signer node". A test compares the text of these lines with the page.
install -m 755 smpc-signer /usr/local/bin/
useradd --system --home-dir /var/lib/smpc-signer --shell /usr/sbin/nologin smpc-signer
install -d -m 750 -o root -g smpc-signer /etc/smpc-signer /etc/smpc-signer/policies
install -d -m 700 -o smpc-signer -g smpc-signer /var/lib/smpc-signer
install -m 640 -o root -g smpc-signer deploy/signer.toml /etc/smpc-signer/
install -m 644 deploy/smpc-signer.service deploy/smpc-signer-key.service /etc/systemd/system/
systemctl daemon-reload
systemd-analyze verify /etc/systemd/system/smpc-signer.service || fail "the units are not valid"
# Only the key of the host is available here, and no TPM.
openssl rand -hex 32 | systemd-creds encrypt --with-key=host --name=master-key - /etc/smpc-signer/master-key.cred
systemctl enable --now smpc-signer-key.service 2>/dev/null || fail "the key service"

as_signer() { prlimit --memlock=unlimited runuser -u smpc-signer -- smpc-signer "$@"; }
runuser -u smpc-signer -- smpc-signer setup --bundle /tmp/none.json 2>/dev/null && fail "the control: the limit of a login shell is enough"

fingerprint=$(openssl rand -hex 64)
sed -i "s/REPLACE: .*\"/$fingerprint\"/" /etc/smpc-signer/signer.toml
as_signer setup --bundle /var/lib/smpc-signer/signer-1.json || fail "setup"
systemctl enable --now smpc-signer 2>/dev/null || fail "the first start"
sleep 1
systemctl is-active --quiet smpc-signer || fail "the service does not run"

pid=$(systemctl show -p MainPID --value smpc-signer)
as_node() { runuser -u smpc-signer -- "$@" 2>/dev/null; }
as_node cat /proc/self/environ >/dev/null || fail "the control: a process can read its own environment"
as_node cat "/proc/$pid/environ" >/dev/null && fail "another process of the same user can read the node"
grep -q "^Uid:.$(id -u smpc-signer)" "/proc/$pid/status" || fail "the user of the process"
grep -q "^CapEff:.0000000000000000$" "/proc/$pid/status" || fail "the process has capabilities"
grep -q "^Seccomp:.2$" "/proc/$pid/status" || fail "the system call filter"
[ "$(awk '/^VmLck/ {print $2}' "/proc/$pid/status")" -gt 1000 ] || fail "the memory is not locked"

# Commands beside the running service, a reload, and a restart after a crash.
as_signer backup --output /var/lib/smpc-signer/backup | grep -q "Backup key: " || fail "backup"
as_signer status | grep -q "signer-1, storage format" || fail "status"
systemctl reload smpc-signer
sleep 0.5
journalctl -u smpc-signer --no-pager | grep -q policies_loaded || fail "reload"
kill -KILL "$pid"
sleep 3
systemctl is-active --quiet smpc-signer || fail "no restart after a crash"
systemctl stop smpc-signer
journalctl -u smpc-signer --no-pager | grep -q "all secrets are overwritten" || fail "stop"

# Without its key the node does not start.
systemctl stop smpc-signer-key
rm -f /run/smpc-signer/master-key
mv /etc/smpc-signer/master-key.cred /etc/smpc-signer/away
if systemctl start smpc-signer 2>/dev/null && sleep 1 && systemctl is-active --quiet smpc-signer; then
  fail "the node runs without its master key"
fi

# The unit of docs/operations.md for a secret store. This program stands in the place of the store.
mkdir /etc/systemd/system/smpc-signer-key.service.d
sed -n '/smpc-signer-key.service.d\/store.conf/,/^```$/p' /src/docs/operations.md | sed -e '1,/^```ini$/d' -e '/^```$/d' \
  >/etc/systemd/system/smpc-signer-key.service.d/store.conf
grep -q read-master-key /etc/systemd/system/smpc-signer-key.service.d/store.conf || fail "the page has no unit for a store"
printf '#!/bin/sh\nexec systemd-creds decrypt --name=master-key /etc/smpc-signer/away -\n' >/usr/local/sbin/read-master-key
systemctl daemon-reload
systemctl reset-failed smpc-signer smpc-signer-key
systemctl start smpc-signer 2>/dev/null && systemctl is-active --quiet smpc-signer && fail "a program that nobody may start gave a key"
chmod 700 /usr/local/sbin/read-master-key
systemctl reset-failed smpc-signer smpc-signer-key
systemctl start smpc-signer || fail "the start with a key from a store"
sleep 1
systemctl is-active --quiet smpc-signer || fail "the node does not run with a key from a store"
[ "$(stat -c '%U:%G %a' /run/smpc-signer/master-key)" = "root:smpc-signer 640" ] || fail "the access to the key from a store"
systemd-analyze security --no-pager smpc-signer.service | tail -1
echo "The units work with $(systemctl --version | head -1)."
