# Production guide

This page sets up a key group on separate machines, command by command. At the end you have a 2-of-3 key group with two
approvers, a verified signature, a backup of every signer node, and a tested way to sign without the coordinator.

Do the [quickstart](quickstart.md) once before, because it explains the words that this page uses. The guides for
[signer nodes](operations.md) and the [coordinator](coordinator.md) describe the daily work afterwards.

`scripts/production.py` runs the commands of this page on eight separate Debian 13 systems with systemd. They are containers
on one computer with a software TPM. That test does not cover your firewall, a real TPM chip, or operation over many days.

## Machines

| Machine | Name in this page | Work | Who has root |
| :--- | :--- | :--- | :--- |
| Signer hosts | `signer-1`, `signer-2`, `signer-3` | Each one holds one key share | Three different administrators. Nobody has root on two of them |
| Coordinator host | `coordinator` | Carries the messages between the signer nodes | Any administrator. It holds no key |
| Administrator machine | `administrator` | Creates and refreshes keys, and signs in an emergency. It can be switched off at other times | The people who may change the installation |
| Application machine | `application` | Asks for signatures | The owner of the application |
| Approver machines | `approver-1`, `approver-2` | Each one checks a file by its own rules and approves it | Two different owners |

The commands use the domain `example.com`. Replace it with your own.

The signer hosts, the coordinator host and the approver machines need Linux with systemd 250 or newer, and the commands there
run as `root`. The signer hosts and the approver machines also need a TPM 2.0. A machine without one needs another place for its
secret: a signer host for its [master key](operations.md#the-master-key), and an approver machine for its
[passphrase](#5-create-the-approvers). The administrator machine and the application machine need Python 3.13 or newer with
OpenSSL 3.5 or newer, and a normal user account is enough there.

Set the firewalls first. No machine except the coordinator host needs a port that is open to your users:

| Port | On | Accepts connections from |
| :--- | :--- | :--- |
| 7443 | Each signer host | The coordinator host and the administrator machine |
| 8443 | The coordinator host | The application machine and the administrator machine |

Synchronize the clocks of all machines, and disable memory snapshots, live migration and hibernation on the signer hosts.

## 1. Get the programs

Every machine works in the directory `~/thesmpc`.

**On every machine:**

```sh
mkdir -p ~/thesmpc/release
```

Put the archive for the processor of the machine and `SHA512SUMS` into this directory on every machine. The administrator
machine and the application machine also need the Python client. You get these files in one of two ways:

- from the [download page](https://thesmpc.com/download/). Check the signature of `SHA512SUMS` there, as the
  [quickstart](quickstart.md#from-a-release) shows.
- from your own build with `scripts/release.sh`. Let a second person build the same commit, and compare the hashes of the
  programs. This build has no signature.

**On every machine:**

```sh
cd ~/thesmpc
sha512sum --check --ignore-missing SHA512SUMS &&
tar -xzf thesmpc-*-$(uname -m)-linux.tar.gz -C release --strip-components=1
```

## 2. Install the signer nodes

The commands take the name of the signer node from the name of the host. If your hosts have other names, write the name of
the node into `env.sh` yourself.

**On each signer host:**

```sh
cd ~/thesmpc
cat > env.sh <<'END'
cd ~/thesmpc
name=$(hostname -s)
as_signer() { prlimit --memlock=unlimited runuser -u smpc-signer -- smpc-signer "$@"; }
# Print the fingerprint of the certificate in a bundle.
pin() { sed -n 's/.*"tls_sha512": *"\([0-9a-f]*\)".*/\1/p' "$1"; }
END
cd release
install -m 755 smpc-signer /usr/local/bin/
useradd --system --home-dir /var/lib/smpc-signer --shell /usr/sbin/nologin smpc-signer
install -d -m 750 -o root -g smpc-signer /etc/smpc-signer /etc/smpc-signer/policies
install -d -m 700 -o smpc-signer -g smpc-signer /var/lib/smpc-signer
install -m 640 -o root -g smpc-signer deploy/signer.toml /etc/smpc-signer/
install -m 644 deploy/smpc-signer.service deploy/smpc-signer-key.service /etc/systemd/system/
systemctl daemon-reload
```

Each later block on a signer host begins with `. ~/thesmpc/env.sh`, so it also works in a new shell.

The master key encrypts the storage of the node. This command makes one, encrypts it with the TPM, and shows it to nobody:

**On each signer host:**

```sh
openssl rand -hex 32 | systemd-creds encrypt --with-key=tpm2 --name=master-key - /etc/smpc-signer/master-key.cred
systemctl enable --now smpc-signer-key.service
```

Now create the keys of the node. Its bundle contains only public values.

**On each signer host:**

```sh
. ~/thesmpc/env.sh
cat > /etc/smpc-signer/signer.toml <<END
name = "$name"
listen = "0.0.0.0:7443"
data_dir = "/var/lib/smpc-signer"
policy_dir = "/etc/smpc-signer/policies"
master_key = { file = "/run/smpc-signer/master-key" }
END
as_signer setup --bundle "/var/lib/smpc-signer/$name.json"
cp "/var/lib/smpc-signer/$name.json" .
```

## 3. Install the coordinator

**On the coordinator host:**

```sh
cd ~/thesmpc/release
install -m 755 smpc-coordinator /usr/local/bin/
useradd --system --home-dir /var/lib/smpc-coordinator --shell /usr/sbin/nologin smpc-coordinator
install -d -m 750 -o root -g smpc-coordinator /etc/thesmpc
install -d -m 700 -o smpc-coordinator -g smpc-coordinator /var/lib/smpc-coordinator
install -m 640 -o root -g smpc-coordinator deploy/coordinator.toml /etc/thesmpc/
install -m 644 deploy/smpc-coordinator.service /etc/systemd/system/
systemctl daemon-reload
cat > /etc/thesmpc/coordinator.toml <<END
name = "coordinator-1"
listen = "0.0.0.0:8443"
data_dir = "/var/lib/smpc-coordinator"
END
runuser -u smpc-coordinator -- smpc-coordinator setup --bundle /var/lib/smpc-coordinator/coordinator.json
cp /var/lib/smpc-coordinator/coordinator.json ~/thesmpc/
```

## 4. Prepare the administrator and the application

The administrator machine gets two certificates. With the first one it uses the coordinator. With the second one it reaches
the signer nodes directly when the coordinator fails.

**On the administrator machine:**

```sh
cd ~/thesmpc
cat > env.sh <<'END'
cd ~/thesmpc
export PATH="$HOME/thesmpc/release:$PATH"
. venv/bin/activate
pin() { python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["tls_sha512"])' "$1"; }
END
python3 -m venv venv
. ./env.sh
pip install "$(ls "$PWD"/thesmpc-*-py3-none-any.whl)[verify]"
smpc-coordinate setup --name administrator --certificate administrator.pem --bundle administrator.json
smpc-coordinate setup --name emergency --certificate emergency.pem --bundle emergency.json
```

**On the application machine:**

```sh
cd ~/thesmpc
cat > env.sh <<'END'
cd ~/thesmpc
export PATH="$HOME/thesmpc/release:$PATH"
. venv/bin/activate
END
python3 -m venv venv
. ./env.sh
pip install "$(ls "$PWD"/thesmpc-*-py3-none-any.whl)[verify]"
smpc-coordinate setup --name application --certificate application.pem --bundle application.json
```

A file that ends with `.pem` contains a private key. It never leaves its machine.

## 5. Create the approvers

An approver is a system with its own key. The passphrase of its key file is encrypted with the TPM of the machine, so a copy
of the disk is not enough to approve something.

**On each approver machine:**

```sh
cd ~/thesmpc
cat > env.sh <<'END'
cd ~/thesmpc
name=$(hostname -s)
# Print the passphrase of the approver key.
passphrase() { systemd-creds decrypt --name=passphrase passphrase.cred -; }
END
openssl rand -hex 32 | systemd-creds encrypt --with-key=tpm2 --name=passphrase - passphrase.cred
```

Look at `env.sh` before you go on:

- The later steps use the names `approver-1` and `approver-2`. If your hosts have other names, write one of these two names into
  `env.sh` on each machine, for example `name=approver-1`.
- Without a TPM, leave out the last command above. Create the passphrase in your own secret store, and let the function
  `passphrase` call a command that prints it. We tested this with a program that returns a passphrase. We did not test Vault, a
  cloud KMS or any other product. The machine can read the passphrase at any time, so limit that access to this machine, and let
  the store record it.

**On each approver machine:**

```sh
. ~/thesmpc/env.sh
passphrase | release/smpc-approve keygen --iss "$name" --key approver.key --bundle "$name.json"
```

## 6. Exchange the public files

Send these files with any tool, for example `scp`. They are public, but an attacker who replaces one on the way could join
your key group.

- **Copy `signer-*.json` from each signer host to the coordinator host and the administrator machine.**
- **Copy `coordinator.json` from the coordinator host to each signer host, the administrator machine and the application
  machine.**
- **Copy `administrator.json` from the administrator machine to the coordinator host.**
- **Copy `emergency.json` from the administrator machine to each signer host.**
- **Copy `application.json` from the application machine to the coordinator host.**
- **Copy `approver-*.json` from each approver machine to the administrator machine.**

**On every machine:**

```sh
cd ~/thesmpc
sha512sum *.json
```

Compare each hash with the owner of the file over a second channel, for example a phone call. Do not go on if one differs.

## 7. Connect the machines

Each signer node accepts only the coordinator and the emergency certificate.

**On each signer host:**

```sh
. ~/thesmpc/env.sh
cat >> /etc/smpc-signer/signer.toml <<END

[[coordinator]]
name = "coordinator-1"
fingerprints = ["$(pin coordinator.json)"]

[[coordinator]]
name = "emergency"
fingerprints = ["$(pin emergency.json)"]
END
systemctl enable --now smpc-signer
```

The coordinator permits the administrator to create and refresh keys, and the application only to ask for signatures.

**On the coordinator host:**

```sh
cd ~/thesmpc
pin() { sed -n 's/.*"tls_sha512": *"\([0-9a-f]*\)".*/\1/p' "$1"; }
install -m 640 -o root -g smpc-coordinator signer-1.json signer-2.json signer-3.json /etc/thesmpc/
for i in 1 2 3; do
  cat >> /etc/thesmpc/coordinator.toml <<END

[[signer]]
address = "signer-$i.example.com:7443"
bundle = "signer-$i.json"
END
done
cat >> /etc/thesmpc/coordinator.toml <<END

[[client]]
name = "administrator"
fingerprints = ["$(pin administrator.json)"]
operations = ["init", "refresh", "read", "audit"]
key_ids = ["release-signing"]

[[client]]
name = "application"
fingerprints = ["$(pin application.json)"]
operations = ["sign", "read"]
key_ids = ["release-signing"]
END
systemctl enable --now smpc-coordinator
```

## 8. Write and install the policy

Choose the suite now, because it can never change. The quickstart has a [table](quickstart.md#words-and-choices) for this
choice.

**On the administrator machine:**

```sh
. ~/thesmpc/env.sh
smpc-verify policy --key-id release-signing --suite HYBRID-FROST-ED25519-MLDSA65-v1 --t 2 \
  --service-name example-production --signer signer-1.json --signer signer-2.json --signer signer-3.json \
  --approver approver-1.json --approver approver-2.json --required-approvals 2 \
  --output release-signing.toml
```

- **Copy `release-signing.toml` from the administrator machine to each signer host and the application machine.**

The administrator of each signer host reads the file before the installation. It must name the signer nodes and approvers whose
hashes they compared. `check-policy` must print the same policy hash on all three hosts.

**On each signer host:**

```sh
. ~/thesmpc/env.sh
install -m 640 -o root -g smpc-signer release-signing.toml /etc/smpc-signer/policies/
as_signer check-policy
systemctl reload smpc-signer
```

## 9. Create the key group

Copy the two programs `administrator.py` and `application.py` from the
[quickstart](quickstart.md#7-start-everything) to the administrator machine and the application machine. Change the address of
the coordinator in both.

**On the administrator machine:**

```sh
. ~/thesmpc/env.sh
sed -i 's/127.0.0.1:8443/coordinator.example.com:8443/' administrator.py
python3 administrator.py wait 3
python3 administrator.py create
```

`key.json` is the key record. It is public, and it proves which key belongs to your policy file. Keep it with your other
public keys.

- **Copy `key.json` from the administrator machine to the application machine.**

## 10. Back up every signer node

Do this before the first signature. A signer node that loses its disk without a backup cannot be replaced.

**On each signer host:**

```sh
. ~/thesmpc/env.sh
(umask 077 && as_signer backup --output /var/lib/smpc-signer/backup-1 > backup-1.key)
mv /var/lib/smpc-signer/backup-1 .
```

`backup-1` is encrypted, and `backup-1.key` contains its key. Move the two files to two different places, and delete both
from the host.

**On the administrator machine:**

```sh
. ~/thesmpc/env.sh
python3 administrator.py status
```

Each signer node must show `ACTIVE (backed up)`.

## 11. Approve and sign

**On the application machine:**

```sh
. ~/thesmpc/env.sh
sed -i 's/127.0.0.1:8443/coordinator.example.com:8443/' application.py
echo "release 1.0" > release.txt
```

- **Copy `release.txt` from the application machine to each approver machine and the administrator machine.**

Each approver checks the file by its own rules. It could build the release again and compare the result, or check the amount
of a payment. Put this check before the command, because the command approves the file that it gets.

**On each approver machine:**

```sh
. ~/thesmpc/env.sh
{ echo yes; passphrase; } |
  release/smpc-approve sign --key approver.key --service-name example-production --key-id release-signing \
  --suite HYBRID-FROST-ED25519-MLDSA65-v1 --file release.txt > "$name.token"
```

- **Copy `approver-*.token` from each approver machine to the application machine.**

**On the application machine:**

```sh
. ~/thesmpc/env.sh
python3 application.py release.txt release.sig approver-1.token approver-2.token
smpc-verify signature --policy release-signing.toml --record key.json --file release.txt --signature - < release.sig
```

A recipient needs only `release-signing.toml`, `key.json` and the program `smpc-verify` to check the signature. With the suite
`FROST-ED25519-SHA512-v1`, any Ed25519 library can check it.

## Checklist before the first real key

- [ ] No person, account or SSH key has root on two of the three signer hosts.
- [ ] The two approvers have different owners, and each one makes a real check.
- [ ] Everyone compared the hashes of the bundles over a second channel.
- [ ] `administrator.py status` shows `ACTIVE (backed up)` for all signer nodes. It checks their signed statements.
- [ ] Each backup file and its key are in two different places, and neither is on the signer host.
- [ ] You [restored one signer node](operations.md#restore-a-signer-node) from its backup.
- [ ] You [signed once without the coordinator](operations.md#prepare-for-a-failure-of-the-coordinator).
- [ ] You restarted every machine once, and `administrator.py wait 3` succeeded afterwards.
- [ ] Your monitoring watches the [health answer](coordinator.md#logs-and-monitoring) and the log events of the nodes.
- [ ] You export the audit records to another machine.
- [ ] The people who decide have read the [limits](limits.md). We audited THESMPC ourselves, and no other company has.
