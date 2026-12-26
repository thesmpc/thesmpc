# Operations

This page is for the people who run signer nodes. Try the [quickstart](quickstart.md) first. The
[production guide](production.md) has all commands for a new installation in their order. This page explains the choices
behind them and describes the work afterwards. The coordinator has its own [guide](coordinator.md).

## Plan the installation

A key group has `n` signer nodes, and any `t` of them sign together. `t` is at least 2, and `n` is at most 15.

- Place fewer than `t` signer nodes in one trust domain. A cloud account, a hypervisor
  or one administrator is one trust domain, because one break-in or one person reaches everything in it.
- `2t` greater than `n` is the safer choice, for example 2-of-3 or 3-of-5. [Limits](limits.md) explains why.
- Require 2 or more approvals if one stolen approver key must not be enough.
- If nobody may sign without you, run at least `t` signer nodes in your own organization, each one in its own trust
  domain. In a 2-of-3 group those are 2.
- Give each signer node its own master key and its own way to unlock it.
- Disable memory snapshots, live migration and hibernation on every signer host. A copy of the memory can reveal the
  key share.
- Place the signer nodes near the coordinator. A signature needs about 5 network round trips to the slower one of the
  chosen signer nodes. With a round trip of 60 ms, it takes just under 300 ms on average.
- Synchronize the clocks. A token is valid by the clock of each signer node, with a tolerance of 60 seconds for its
  issue time.

A signer node accepts connections from the coordinator and never opens one. Let its firewall accept only the address of
the coordinator, and of the machine where you would run `smpc-coordinate`. Its firewall can block all outgoing
connections of the user `smpc-signer`. The coordinator needs a connection to every signer node, and clients need one
to the coordinator.

## Install a signer node

These steps need systemd 250 or newer. The files are in the directory `deploy` of the release.

```console
install -m 755 smpc-signer /usr/local/bin/
useradd --system --home-dir /var/lib/smpc-signer --shell /usr/sbin/nologin smpc-signer
install -d -m 750 -o root -g smpc-signer /etc/smpc-signer /etc/smpc-signer/policies
install -d -m 700 -o smpc-signer -g smpc-signer /var/lib/smpc-signer
install -m 640 -o root -g smpc-signer deploy/signer.toml /etc/smpc-signer/
install -m 644 deploy/smpc-signer.service deploy/smpc-signer-key.service /etc/systemd/system/
systemctl daemon-reload
```

### The master key

The master key encrypts the storage. Whoever has the disk and the master key has the share, so the key must not be
readable from the disk alone. `smpc-signer-key.service` decrypts it into `/run`, which is in memory.

| Way | What we tested |
| :--- | :--- |
| A TPM 2.0 | The commands below on Debian 13 with a software TPM. We did not test a real TPM chip |
| Your own secret store | The unit below with a program that returns a key. We did not test Vault, a cloud KMS or any other product |
| A file of the host | The commands on Debian 13. This way does not protect a stolen disk |
| A passphrase | The prompt and the input of the program. The supplied unit does not support it |

With a TPM, bind the key to this machine:

```console
openssl rand -hex 32 | systemd-creds encrypt --with-key=tpm2 --name=master-key - /etc/smpc-signer/master-key.cred
systemctl enable --now smpc-signer-key.service
```

`systemd-creds` also binds the key to the Secure Boot state of the machine (PCR 7). After a change of the Secure Boot keys
the TPM refuses to decrypt it. Restore the node from its backup in that case.

If your secret store has a command that prints the key, let the unit call it. Write a program `/usr/local/sbin/read-master-key`
that prints the 64 hexadecimal characters, and the file `/etc/systemd/system/smpc-signer-key.service.d/store.conf`:

```ini
[Unit]
ConditionPathExists=
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=
ExecStart=/bin/sh -c '/usr/local/sbin/read-master-key > /run/smpc-signer/master-key'
ExecStart=/usr/bin/chmod 0640 /run/smpc-signer/master-key
```

Then run `systemctl daemon-reload`. The host can read its key from the store at any time, so limit that access to this host,
and let the store record it.

`--with-key=host` needs no TPM, but it encrypts the master key with a file on the same disk. It does not protect a stolen
disk.

With `master_key = { passphrase = true }` the node asks for the passphrase at each start. It needs a terminal, which the
supplied unit does not have, so start the node by hand in this case.

The signer node compares the devices of the two files and refuses to start if they are equal. It cannot see that two
file systems share one physical disk, so check that yourself.

You do not need a copy of the master key. If it is lost, restore the node from its newest backup with a new one.
Without a backup the node is lost.

### Set up the node

Every `smpc-signer` command must run as the user of the service, and with a higher memory lock limit than a login shell
has. This page uses a small shell function for both. Define it in the root shell first:

```console
as_signer() { prlimit --memlock=unlimited runuser -u smpc-signer -- smpc-signer "$@"; }
```

Set the name and the address in `/etc/smpc-signer/signer.toml`. Remove the example `[[coordinator]]` entry for now,
then create the keys.

```console
as_signer setup --bundle /var/lib/smpc-signer/signer-1.json
```

Send the bundle to the operators of the coordinator and of the other signer nodes. A bundle is public. If an attacker
replaces it on the way, the node of the attacker joins your key group, so compare its hash over a second channel, for
example a phone call.

Add the coordinator to `signer.toml`, with `tls_sha512` from its bundle as the fingerprint. Then start the node:

```console
systemctl enable --now smpc-signer
```

## Connect a signer node through a tunnel

If the signer host accepts no connection from the internet, for example behind an office router, it can open a WireGuard
tunnel to the host of the coordinator. Your router then needs no open port. The package is `wireguard-tools`.

```console
(umask 077 && wg genkey > /etc/wireguard/signer.key)
wg pubkey < /etc/wireguard/signer.key
```

Send the public key that the second command prints to the operator of the coordinator. You get back the public key and the
endpoint of the coordinator, and the two addresses in the tunnel. Write them to `/etc/wireguard/smpc.conf`:

```ini
[Interface]
Address = 10.20.30.2/32
PostUp = wg set %i private-key /etc/wireguard/signer.key

[Peer]
PublicKey = ...
Endpoint = coordinator.example.com:51820
AllowedIPs = 10.20.30.1/32
PersistentKeepalive = 25
```

Start the tunnel with `systemctl enable --now wg-quick@smpc`, and set `listen` in `signer.toml` to your address in the
tunnel. Let your firewall accept only port 7443 from the coordinator on this interface. `PersistentKeepalive` is
necessary, because the coordinator reaches your node only while your router remembers the tunnel.

After a restart of the coordinator host, WireGuard needs up to two minutes before it opens a new session. Your signer
node is unreachable until then. In our test, two nodes were back 41 and 91 seconds after the restart.

## Prepare for a failure of the coordinator

`smpc-coordinate` signs with the signer nodes directly. It needs a certificate that every signer node pins, so prepare it
before you need it. The [production guide](production.md) creates this certificate as `emergency.pem` on the administrator
machine and adds it to each signer node. For an older installation, do these two steps now:

1. Run `smpc-coordinate setup --name emergency --certificate emergency.pem --bundle emergency.json`.
2. Add the fingerprint of the bundle to each `signer.toml` as one more `[[coordinator]]`, and restart the nodes.

The machine also needs the policy file, the key record `key.json` and the bundles of the signer nodes. Write a file with the
addresses, and check that every node answers:

**On the administrator machine:**

```sh
. ~/thesmpc/env.sh
echo 'certificate = "emergency.pem"' > emergency.toml
for i in 1 2 3; do
  cat >> emergency.toml <<END

[[signer]]
name = "signer-$i"
address = "signer-$i.example.com:7443"
fingerprints = ["$(pin signer-$i.json)"]
END
done
nonce=$(openssl rand -hex 32)
smpc-coordinate status --config emergency.toml --policy release-signing.toml --nonce "$nonce" > status.json
smpc-verify status --policy release-signing.toml --nonce "$nonce" --response status.json
```

The last line must be `All signer nodes use the approval policy of the file.`

### Sign without the coordinator

The approvers work as always, and each one sends its token to this machine. The program checks the signature before it prints
the result:

- **Copy `approver-*.token` from each approver machine to the administrator machine.**

**On the administrator machine:**

```sh
. ~/thesmpc/env.sh
smpc-coordinate sign --config emergency.toml --policy release-signing.toml --record key.json \
  --token approver-1.token --token approver-2.token --file release.txt > result.json
python3 -c 'import json; print(json.load(open("result.json"))["signature_payload"])' > release.sig
smpc-verify signature --policy release-signing.toml --record key.json --file release.txt --signature - < release.sig
```

If a signer node fails in a session, the program names it. Ask the approvers for new tokens and sign again with
`--without NAME`, which leaves that signer node out.

## Create a key group

1. Collect the bundles of the signer nodes and approvers. Write the policy file with `smpc-verify policy`.
2. Send the same policy file to every signer node. Each operator compares it with the bundles that they received and
   installs it. All of them must see the same policy hash.

   ```console
   install -m 640 -o root -g smpc-signer release-signing.toml /etc/smpc-signer/policies/
   as_signer check-policy
   systemctl reload smpc-signer
   ```
3. Create the key group with the client. All `n` signer nodes must be reachable.
4. Store the policy file and the key record with your other public keys. You need both to verify a signature offline.
5. Back up every signer node now. A refresh is refused before that, and a lost node without a backup cannot be
   replaced.

If a creation fails, a second attempt can return `ERR_SESSION_LIMIT` or `ERR_KEY_EXISTS` for up to 60 seconds, until
the first session has expired at every signer node.

## Back up

```console
as_signer backup --output /var/lib/smpc-signer/backup-2026-12-24
```

The command works while the node runs. It prints the backup key once and stores it nowhere. Move the file off the
host, keep the backup key in another place than the file, and delete old backup files after a purge.

Make a new backup after each creation and each refresh. `smpc-signer status` shows which share generations are not in
a backup yet, and the client method `signer_status` shows the same for all signer nodes with their signatures.

The backup contains no policy file, no approver and no coordinator. Keep those files in your configuration management.

## Refresh the key shares

A refresh replaces the FROST shares of all signer nodes. The group key and all existing signatures stay valid. A
stolen share becomes useless when fewer than `t` former shares exist. Stolen shares and copies in backup files count.
A refresh takes three operator steps:

1. **Refresh.** Call `refresh` with the client. All `n` signer nodes must be reachable. Signing is refused with
   `ERR_REFRESH_ACTIVE` while the refresh runs.
2. **Back up every signer node.** The former shares still exist, and signing works. These backup files contain the
   former and the new shares.
3. **Purge.** Call `purge` with the client. Every signer node deletes its former shares. If a signer node has no backup
   of its new share, the purge returns `ERR_BACKUP_REQUIRED` and deletes nothing. Make that backup and call it again.

After the purge, make one more backup of every signer node and destroy all older backup files with their keys. The
older files still contain the former shares, and `t` of them are enough to calculate the private key of the group.

If a refresh fails, signing can stay blocked for up to 60 seconds. Then the old shares work as before, and you can
start the refresh again.

The PQ suite has no refresh and returns `ERR_REFRESH_UNSUPPORTED`. In the hybrid suite a refresh replaces the FROST
share only. The ML-DSA key of each signer node stays the same.

## Change the approvers

The approvers, the number of required approvals, the rate limit and the token lifetime can change at any time. Edit
the policy file on **every** signer node and run `systemctl reload smpc-signer` there. A signer node decides by its own file, so a removed
approver can still authorize signatures until `n` minus `t` plus 1 signer nodes have the new file.

Check the result with `signer_status` or `smpc-verify status`. Both compare the signed approval rules of all signer
nodes with your policy file.

The `key_id`, the suite, `t` and the signer nodes of a key group never change. A signer node refuses all requests for
a key group whose policy file no longer fits. To change one of them, create a new key group.

## Rotate a certificate

The certificates do not expire, because both sides pin their fingerprints. Rotate them when your own rules ask for
it, or when a private key could be known to someone else.

For a signer node:

1. Run `as_signer rotate-cert --bundle /var/lib/smpc-signer/next.json`. The first certificate stays active.
2. Send the new bundle to the operator of the coordinator, who permits both certificates. Change the file of
   `smpc-coordinate` to `fingerprints = ["<old>", "<new>"]`.
3. Run `as_signer rotate-cert --activate`, restart the signer node, and make a new backup. An older backup would bring
   the old certificate back.
4. Tell the operator of the coordinator to remove the old certificate, and remove it from the file of
   `smpc-coordinate`.

If the coordinator changes its certificate, you receive a new fingerprint. Add it to the `[[coordinator]]` entry of
every signer node and to every client, next to the old one, and remove the old one when the change is complete. A signer
node reads these entries only at the start, so restart it after each change. A reload is not enough.

## Restore a signer node

You need the newest backup file, its backup key and the current policy files. The commands use the names of the
[production guide](production.md).

1. Install the host as described above, with a new master key and `signer.toml`, but do not run `setup`. If the host still
   works and only its storage is lost, stop the service instead and empty the directory. The new master key replaces the
   old one:

   ```console
   systemctl stop smpc-signer smpc-signer-key
   rm -r /var/lib/smpc-signer
   install -d -m 700 -o smpc-signer -g smpc-signer /var/lib/smpc-signer
   openssl rand -hex 32 | systemd-creds encrypt --with-key=tpm2 --name=master-key - /etc/smpc-signer/master-key.cred
   systemctl start smpc-signer-key
   ```

2. Put the backup file and the file with its key into `~/thesmpc`, and restore the node. In a terminal you can also start
   `restore` alone and type the key:

   ```console
   . ~/thesmpc/env.sh
   install -m 600 -o smpc-signer -g smpc-signer backup-1 /var/lib/smpc-signer/backup-1
   sed -n 's/^Backup key: //p' backup-1.key | as_signer restore --input /var/lib/smpc-signer/backup-1
   rm /var/lib/smpc-signer/backup-1
   ```

3. Install the **current** policy files, and start the service. An old file can bring back an approver that you removed.

   ```console
   install -m 640 -o root -g smpc-signer release-signing.toml /etc/smpc-signer/policies/
   as_signer check-policy
   systemctl start smpc-signer
   ```

4. If the address of the host changed, tell the operator of the coordinator.
5. Make a new backup.

Never run two nodes from the same backup, and never start a node from a copy of its disk. A copied disk does not know
which approvals the node has used since then. The restored node refuses every approval from before the
restore and from the 60 seconds after it, because the clock of an approver can be 60 seconds ahead. Check the clock of the
new host before you restore. If it is slow, the node can accept an approval that was already used.

A backup from before the last refresh does not help after the purge, because the other signer nodes no longer have the
shares that fit. If you restored a backup from the second step of a refresh, the node also has its former share again.
Call `purge` once more, and then make a new backup.

## Stop and update

`systemctl stop` lets open requests finish, which takes up to 5 seconds. If `n` is greater than `t`, stop one signer node at a time, and signing continues with the others.

Compare the SHA-512 hash of each new program with the release before you install it. A program never opens a storage
file of a newer format than its own, so make a backup before an update.

## Logs and monitoring

While it runs, a signer node writes JSON lines to standard error. A failed start writes plain text. Watch for these
events:

| Event | Meaning |
| :--- | :--- |
| `token_rejected` | An approval was refused. The reason is only in this log, not in the answer. |
| `policies_kept` | A reload failed because a policy file is not valid. The former policies still apply, but the node will not start with this file. |
| `storage_error` | The disk is full or damaged. The node refuses requests that it cannot record. |

Export the audit records with `audit export` and keep them outside the host. Each record contains the hash of the one
before it, so a later change is visible.

## Error codes

A signing error says in `token_consumed` if the tokens were used. If they were, ask every approver for a new token before
you try again. The coordinator marks the tokens as used before the first signer node checks them. If every asked signer
node refuses them, the coordinator removes the mark.

| Code | What to do |
| :--- | :--- |
| `ERR_AUTH_TOKEN_INVALID` | The token has expired, or it is for another digest, suite or key group. If a signer node refused it, its log has the event `token_rejected` with the reason, for example a wrong service name or a wrong clock. |
| `ERR_AUTH_TOKEN_REPLAYED` | The token was used already, or it is twice in the request. If the connection broke, read the result with `stored_signature`. Otherwise ask for a new token. |
| `ERR_AUTH_TOKEN_CLASSICAL_DISALLOWED` | The PQ and hybrid suites accept only approvals with ML-DSA-65. |
| `ERR_APPROVALS_INSUFFICIENT` | Too few approvers signed. Collect new tokens from all of them and send the tokens together. |
| `ERR_RATE_LIMIT_EXCEEDED` | The policy limits the number of signatures. Wait for the end of the window, then ask for new tokens. |
| `ERR_POLICY_MISMATCH` | A signer node has another policy file, or none. Compare the output of `smpc-signer check-policy` on all hosts. |
| `ERR_SIGNERS_UNAVAILABLE` | Too few signer nodes answer. Signing needs `t` of them. A creation, a refresh and a purge need all `n`. |
| `ERR_SESSION_TIMEOUT` | The signer nodes were too slow. Check the load and the network of your nodes. |
| `ERR_NONCE_POOL_EXHAUSTED` | 100 signatures of this key group are in progress at a signer node. Try again after a moment. |
| `ERR_SESSION_LIMIT` | Too many sessions or requests of this client are open, or an earlier creation has not expired yet. Try again after 60 seconds. |
| `ERR_REFRESH_ACTIVE` | A refresh runs. Try again. |
| `ERR_DKG_ABORTED`, `ERR_REFRESH_ABORTED` | A signer node refused a step or did not answer. If `disputed_participants` has two numbers, the first node accuses the second one, and the coordinator cannot tell which one is right. Read the logs of both, and try again after 60 seconds. |
| `ERR_CHEATER_DETECTED` | One signer node sent an invalid share or signature. `offending_participant` is its position in the policy file, starting with 1. Stop that node and investigate its host. |
| `ERR_CLIENT_FORBIDDEN` | The `[[client]]` entry does not permit this operation or this key group. |

[SPEC.md](../SPEC.md) lists all codes in Section 12.
