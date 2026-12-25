#!/bin/sh
# Runs inside the container of scripts/systemd.sh.
set -eu
cd /src
fail() { echo "FAIL: $1" >&2; journalctl -u smpc-coordinator -n 40 --no-pager >&2; exit 1; }

install -m 755 /target/release/smpc-coordinator /usr/local/bin/
useradd --system --home-dir /var/lib/smpc-coordinator --shell /usr/sbin/nologin smpc-coordinator
install -d -m 750 -o root -g smpc-coordinator /etc/thesmpc
install -d -m 700 -o smpc-coordinator -g smpc-coordinator /var/lib/smpc-coordinator
install -m 640 -o root -g smpc-coordinator deploy/coordinator.toml /etc/thesmpc/
install -m 644 deploy/smpc-coordinator.service /etc/systemd/system/
systemctl daemon-reload

# The sample file needs a client fingerprint and a signer bundle. This key pair belongs to no node.
sed -i "s/REPLACE: .*\"/$(openssl rand -hex 64)\"/" /etc/thesmpc/coordinator.toml
install -m 640 -o root -g smpc-coordinator tests/systemd/signer-1.json /etc/thesmpc/
runuser -u smpc-coordinator -- smpc-coordinator setup --bundle /var/lib/smpc-coordinator/coordinator-1.json || fail "setup"
systemctl enable --now smpc-coordinator 2>/dev/null || fail "the first start"
sleep 1
systemctl is-active --quiet smpc-coordinator || fail "the service does not run"
pid=$(systemctl show -p MainPID --value smpc-coordinator)
grep -q "^Uid:.$(id -u smpc-coordinator)" "/proc/$pid/status" || fail "the user of the process"
grep -q "^CapEff:.0000000000000000$" "/proc/$pid/status" || fail "the process has capabilities"
grep -q "^Seccomp:.2$" "/proc/$pid/status" || fail "the system call filter"
bash -c 'exec 3<>/dev/tcp/127.0.0.1/8443' || fail "the port does not answer"
kill -KILL "$pid"
sleep 3
systemctl is-active --quiet smpc-coordinator || fail "no restart after a crash"
runuser -u smpc-coordinator -- smpc-coordinator audit export || fail "audit export beside the service"
systemctl stop smpc-coordinator
journalctl -u smpc-coordinator --no-pager | grep -q '"event":"stopped"' || fail "stop"
systemd-analyze security --no-pager smpc-coordinator.service | tail -1
echo "The unit works with $(systemctl --version | head -1)."
