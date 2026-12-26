# Coordinator guide

This page is for the people who install and run the coordinator. The signer nodes have their own
[guide](operations.md), and this page uses its terms. Try the [quickstart](quickstart.md) first. It runs all components
on one machine.

The coordinator relays the messages between the signer nodes. It holds no key, and the signer nodes and clients check
everything that it sends. It can still stop the service, so run it on a host that you watch.

It needs a connection to every signer node, and the clients need one to the coordinator. A signature takes about 5
network round trips to the slower one of the chosen signer nodes. With a round trip of 60 ms, we measured about 300 ms
on average. Our test fails above 500 ms.

## Install the coordinator

The directory `deploy` of the release contains the unit and a sample configuration.

```console
install -m 755 smpc-coordinator /usr/local/bin/
useradd --system --home-dir /var/lib/smpc-coordinator --shell /usr/sbin/nologin smpc-coordinator
install -d -m 750 -o root -g smpc-coordinator /etc/thesmpc
install -d -m 700 -o smpc-coordinator -g smpc-coordinator /var/lib/smpc-coordinator
install -m 640 -o root -g smpc-coordinator deploy/coordinator.toml /etc/thesmpc/
install -m 640 -o root -g smpc-coordinator signer-1.json signer-2.json signer-3.json /etc/thesmpc/
install -m 644 deploy/smpc-coordinator.service /etc/systemd/system/
systemctl daemon-reload
```

Fill in `/etc/thesmpc/coordinator.toml`:

```toml
name = "coordinator-1"
listen = "0.0.0.0:8443"
data_dir = "/var/lib/smpc-coordinator"
max_sessions = 256          # the default, for each client
key_session_seconds = 60    # the default, and the largest value
max_token_lifetime_seconds = 2592000    # the default, 30 days

[[signer]]                  # one entry for each signer node
address = "signer-1.example.com:7443"
bundle = "signer-1.json"

[[client]]                  # one entry for each client
name = "release-pipeline"
fingerprints = ["..."]      # tls_sha512 from the bundle of the client
operations = ["sign", "read"]
key_ids = ["release-signing"]
```

The operations are `init` (create a key group), `sign`, `refresh` (which includes the purge), `read` and `audit`. Give
a client only what it needs. Reserve `init` and `refresh` for operators.

The coordinator refuses an approval token that is valid for longer than `max_token_lifetime_seconds`. If the policy of a
key group permits a longer lifetime, raise this value too.

One client can use at most `max_sessions` sessions, 16 requests that read the database, and 16 requests for the signed
status at the same time. The coordinator checks its audit records for one request at a time. A request that finds no
place within 10 seconds ends with `ERR_SESSION_LIMIT`.

```console
runuser -u smpc-coordinator -- smpc-coordinator setup --bundle /var/lib/smpc-coordinator/coordinator-1.json
systemctl enable --now smpc-coordinator
```

Send the bundle to the operators of the signer nodes and of the clients. If an attacker replaces it on the way, they
trust the wrong coordinator, so compare its hash over a second channel. The coordinator reads its configuration only
at the start, so restart it after each change. A restart lets open requests finish.

Copy the database `/var/lib/smpc-coordinator` with your usual backup while the service is stopped. It contains the
audit records, the stored signatures and the names of the used approval tokens.

## Add a key group

1. Collect the bundles of all signer nodes. Compare the hash of each one with its operator, add a `[[signer]]` entry for
   it, and restart the coordinator.
2. Add a `[[client]]` entry for the client that creates the key group. It needs the operation `init`.
3. If you run one of the signer nodes, install the policy file there. The coordinator does not need it.
4. When all signer nodes answer, `signers_reachable` in the health answer has their number, and the client can create
   the key group.

If a creation or a refresh fails, a second attempt can return `ERR_SESSION_LIMIT` or `ERR_KEY_EXISTS` for up to 60
seconds, until the first session has expired at every signer node.

## Rotate a certificate

The certificates do not expire, because both sides pin their fingerprints. Rotate them when your own rules ask for it,
or when a private key could be known to someone else.

For the coordinator:

1. Run `smpc-coordinator rotate-cert --bundle /var/lib/smpc-coordinator/next.json` as the user of the service. The first
   certificate stays active.
2. Send the new bundle to the operators of all signer nodes and clients. They permit both fingerprints and restart their
   nodes. A reload is not enough for a signer node.
3. Run `smpc-coordinator rotate-cert --activate` and restart the coordinator.
4. Tell the operators to remove the old fingerprint.

When a signer node rotates its certificate, its operator sends you a new bundle. Add
`fingerprints = ["<old>", "<new>"]` to its `[[signer]]` entry and restart the coordinator. After the node uses the new
certificate, change the line to the new value only and restart again. Without that line the coordinator uses the
fingerprint in the first bundle, which is the old one.

## Restore the coordinator

The coordinator holds no key, so a new one can take its place. You lose its audit records and stored signatures if
you have no copy of its database. It also forgets which approval tokens were used, or those since the copy. The signer
nodes still know them. If `2t` is not greater than `n`, wait until the old tokens have expired before you start the new
coordinator, because other signer nodes could accept such a token once more for the same digest.

1. Install it with the same `[[signer]]` entries. Run `setup`, and give the new fingerprint to every signer node and
   every client.
2. Run `smpc-coordinator import-key --policy FILE` for each key group. All signer nodes must be reachable. They prove
   the key record again.

Until then the operators of the signer nodes can sign with `smpc-coordinate`. The
[operations guide](operations.md#prepare-for-a-failure-of-the-coordinator) describes it.

## Stop and update

`systemctl stop` lets open requests finish, which takes up to 65 seconds. Compare the SHA-512 hash of each new program
with the release before you install it. The coordinator never opens a database of a newer format than its own, so copy
the database before an update.

## Logs and monitoring

While it runs, the coordinator writes JSON lines to standard error. A failed start writes plain text. Watch for these
events:

| Event | Meaning |
| :--- | :--- |
| `CHEATER_DETECTED` | One signer node sent an invalid share or signature. `offending_participant` is its position in the policy file, starting with 1. Stop that node and investigate its host. |
| `signer_failed` | The named signer node failed in a signing session while another one answered correctly. For one hour it takes part only if the others are not enough. Read its log. |
| `DISPUTED` | One signer node accuses another one during a creation or a refresh. The answer names both. |
| `signer_unreachable` | A signer node does not answer, or it cannot write its storage. |
| `backup_required` | A purge was refused because the named signer nodes need a backup first. |
| `repair_waits` | A creation or a refresh is not complete, because a signer node missed its last step. The coordinator tries again every 5 seconds. |
| `storage_error` | The disk is full or damaged. The coordinator refuses requests that it cannot record. |

The coordinator also answers `GET` and `HEAD` for `/v1/health` to each pinned client. Give your monitoring system its
own `[[client]]` entry with `operations = []` and `key_ids = ["*"]`, which permits only this. Alert when `storage_ok` is false, because the
coordinator then refuses all signatures. `signers_reachable` counts the signer nodes of the
whole configuration. If all of them belong to one key group, alert when the number falls to `t`, because the next
failure stops signing.

Export the audit records with `smpc-coordinator audit export` and keep them outside the host. Each record contains the
hash of the one before it, so a later change is visible.
