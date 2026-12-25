# Quickstart

This page sets up a complete 2-of-3 installation on one Linux machine: three signer nodes, a coordinator, one
approver and one client. At the end you have signed a file, replaced all key shares, and recovered a lost signer
node.

One machine is enough to try it out. Do not use this installation for a real key, because whoever takes this machine
has all three shares. The
[operations guide](operations.md) and the [coordinator guide](coordinator.md) describe an installation on separate hosts.

## 1. Install

You need Linux on x86_64 or aarch64, OpenSSL for one command, and Python 3.13 or newer whose `ssl` module uses
OpenSSL 3.5 or newer. Use one of these three ways.

### With pip

```console
python3 -m venv venv && . venv/bin/activate
pip install "thesmpc[server,verify]"
```

This installs the programs of the release and the Python client. `pip` does not check our release signature, so use the
files of a release for real servers.

### From the source code

This needs Git and Docker. The programs are static, so they run on any Linux system with the same processor:

```console
git clone https://github.com/thesmpc/thesmpc.git && cd thesmpc
docker build -f demo/Dockerfile --target programs -o programs .
export PATH="$PWD/programs:$PATH"
python3 -m venv venv && . venv/bin/activate
pip install "./python[verify]"
```

This build saves time and is only for a trial. For real servers use a release, or build one with `scripts/release.sh`.

### From a release

Put these files from <https://thesmpc.com/download/> into one directory: the archive for your processor, the Python
client, `SHA512SUMS`, `SHA512SUMS.sig` and `release-key.pub`. The first command must print `OK` for two files. If it does
not, stop and download the file again.

```console
sha512sum --check --ignore-missing SHA512SUMS
tar -xzf thesmpc-1.3.1-$(uname -m)-linux.tar.gz
export PATH="$PWD/thesmpc-1.3.1-$(uname -m)-linux:$PATH"
python3 -m venv venv && . venv/bin/activate
pip install "thesmpc-1.3.1-py3-none-any.whl[verify]"
```

The hashes show a damaged download, but they do not prove where it comes from. The signature does. This command must
print `Signature Verified Successfully`:

```console
openssl pkeyutl -verify -pubin -inkey release-key.pub -rawin -in SHA512SUMS -sigfile SHA512SUMS.sig
```

### Raise the memory limit

A signer node locks its memory so that no secret reaches the swap space. The usual limit for this is too low, so
raise it for the shell that you use here:

```console
sudo prlimit --pid $$ --memlock=unlimited
```

## 2. Create three signer nodes

Each node encrypts its storage with a master key. A node does not accept a master key that is on the same device as
its storage, so this trial puts the keys into `/dev/shm`, which is in memory. They are gone after a restart of the
machine.

```sh
mkdir trial
cd trial
keys=/dev/shm/thesmpc-trial
mkdir -m 700 "$keys"
for i in 1 2 3; do
  mkdir -p "signer-$i/data" "signer-$i/policies"
  (umask 077 && openssl rand -hex 32 > "$keys/signer-$i")
  cat > "signer-$i/signer.toml" <<END
name = "signer-$i"
listen = "127.0.0.1:744$i"
data_dir = "data"
policy_dir = "policies"
master_key = { file = "$keys/signer-$i" }
END
  smpc-signer --config "signer-$i/signer.toml" setup --bundle "signer-$i.json"
done
```

A relative path in a configuration file starts at the directory of that file.

`setup` creates the identity key and the TLS key of the node. The bundle contains only their public parts. In a real
installation the operators send these files to each other and compare them over a second channel.

## 3. Create the coordinator and a client

```sh
mkdir -p coordinator/data
cat > coordinator/coordinator.toml <<END
name = "coordinator-1"
listen = "127.0.0.1:8443"
data_dir = "data"
END
for i in 1 2 3; do
  cat >> coordinator/coordinator.toml <<END

[[signer]]
address = "127.0.0.1:744$i"
bundle = "../signer-$i.json"
END
done
smpc-coordinator --config coordinator/coordinator.toml setup --bundle coordinator.json
smpc-coordinate setup --name client-1 --certificate client.pem --bundle client.json
```

Every connection is pinned in both directions. The coordinator needs the fingerprint of the client, and each signer
node needs the fingerprint of the coordinator:

```sh
pin() { python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["tls_sha512"])' "$1"; }
cat >> coordinator/coordinator.toml <<END

[[client]]
name = "client-1"
fingerprints = ["$(pin client.json)"]
operations = ["init", "sign", "refresh", "read", "audit"]
key_ids = ["*"]
END
for i in 1 2 3; do
  cat >> "signer-$i/signer.toml" <<END

[[coordinator]]
name = "coordinator-1"
fingerprints = ["$(pin coordinator.json)"]
END
done
```

## 4. Create an approver

The command asks for a passphrase that encrypts the key file.

```sh
smpc-approve keygen --iss alice --key alice.key --bundle alice.json
```

## 5. Write the policy

The policy file says which signer nodes form the key group, how many of them must sign, and who can approve. Every
signer node decides by its own copy of the file, even if the coordinator sends other values.

```sh
smpc-verify policy --key-id release-signing --suite HYBRID-FROST-ED25519-MLDSA65-v1 --t 2 \
  --service-name trial --signer signer-1.json --signer signer-2.json --signer signer-3.json \
  --approver alice.json --required-approvals 1 --output release-signing.toml
for i in 1 2 3; do
  cp release-signing.toml "signer-$i/policies/"
  smpc-signer --config "signer-$i/signer.toml" check-policy
done
```

## 6. Start everything

```sh
for i in 1 2 3; do
  smpc-signer --config "signer-$i/signer.toml" run 2> "signer-$i/log" &
  echo $! > "signer-$i/pid"
done
smpc-coordinator --config coordinator/coordinator.toml run 2> coordinator/log &
echo $! > coordinator/pid
sleep 1
```

## 7. Create the key group

The client trusts the policy file and the pinned certificate of the coordinator. It accepts the new key only after it
has checked the signed statements of all three signer nodes.

```sh
cat > client.py <<'END'
import hashlib, json, pathlib, sys
import thesmpc

client = thesmpc.Client(
    "127.0.0.1:8443",
    fingerprints=[thesmpc.bundle_fingerprint("coordinator.json")],
    certificate="client.pem",
)
policy = thesmpc.Policy.load("release-signing.toml")
command, *arguments = sys.argv[1:]
try:
    if command == "create":
        key = client.create_key(policy)
        pathlib.Path("key.json").write_text(json.dumps(dict(key.record)))
        print("created", key.key_id, "at epoch", key.key_epoch)
    elif command == "sign":
        file, token, output = map(pathlib.Path, arguments)
        digest = hashlib.sha512(file.read_bytes()).digest()
        signature = client.sign(client.key(policy), digest, [token.read_text().strip()])
        output.write_text(signature.payload.hex())
        print("signed by the signer nodes", *signature.participant_ids)
    elif command == "refresh":
        done = client.refresh(policy)
        print("epoch", done.key.key_epoch, "needs backups of", *done.backups_missing)
    elif command == "purge":
        client.purge(policy)
        print("the former shares are deleted")
    elif command == "status":
        for name, state in client.signer_status(policy).items():
            print(name, state)
    else:
        sys.exit(f"client.py: unknown command {command}")
except thesmpc.ThesmpcError as error:
    sys.exit(f"client.py: {error}")
END
python3 client.py create
```

## 8. Approve and sign

`smpc-approve` shows what the token approves and asks for the word `yes` and the passphrase. A token is valid for
one message, one key group and, unless you choose another time, 15 minutes.

```sh
echo "release 1.0" > release.txt
smpc-approve sign --key alice.key --service-name trial --key-id release-signing \
  --suite HYBRID-FROST-ED25519-MLDSA65-v1 --file release.txt > token
python3 client.py sign release.txt token release.sig
```

Anyone who has the policy file and the key record can check the signature without a network:

```sh
smpc-verify signature --policy release-signing.toml --record key.json --file release.txt --signature - < release.sig
```

A changed file fails:

```sh
echo "release 1.1" > changed.txt
! smpc-verify signature --policy release-signing.toml --record key.json --file changed.txt --signature - < release.sig
```

## 9. Back up every signer node

`backup` works while the node runs. It writes an encrypted file and prints the backup key once. Keep the two in
different places.

```sh
for i in 1 2 3; do
  smpc-signer --config "signer-$i/signer.toml" backup --output "backup-$i-a" | tee "backup-$i-a.txt"
done
```

## 10. Replace all key shares

A refresh has three steps: refresh, back up every signer node, and purge. The group key stays the same. The purge
deletes the former shares, and it is refused until every signer node has a backup of its new share. The second
command below shows that refusal.

```sh
python3 client.py refresh
! python3 client.py purge
for i in 1 2 3; do
  smpc-signer --config "signer-$i/signer.toml" backup --output "backup-$i-b" | tee "backup-$i-b.txt"
done
python3 client.py purge
python3 client.py status
```

Both sets of backup files contain the former shares. Make a new backup of every node, and destroy the older files:

```sh
for i in 1 2 3; do
  smpc-signer --config "signer-$i/signer.toml" backup --output "backup-$i-c" | tee "backup-$i-c.txt"
done
rm backup-?-a backup-?-a.txt backup-?-b backup-?-b.txt
```

## 11. Lose a signer node and restore it

Delete the storage of the third node. The other two still sign:

```sh
kill "$(cat signer-3/pid)"
sleep 1
rm -r signer-3/data
mkdir signer-3/data
smpc-approve sign --key alice.key --service-name trial --key-id release-signing \
  --suite HYBRID-FROST-ED25519-MLDSA65-v1 --file release.txt > token
python3 client.py sign release.txt token release.sig
```

Restore the node from its newest backup. The command asks for the backup key.

```sh
smpc-signer --config signer-3/signer.toml restore --input backup-3-c
smpc-signer --config signer-3/signer.toml run 2>> signer-3/log &
echo $! > signer-3/pid
sleep 1
python3 client.py status
```

A restored node accepts only approvals that you create more than 60 seconds after the restore.

## 12. Read the audit records

The coordinator records every session, and each signer node records every signature share that it released.

```sh
smpc-coordinator --config coordinator/coordinator.toml audit export
smpc-signer --config signer-1/signer.toml audit export
```

## 13. Stop and clean up

```sh
kill "$(cat coordinator/pid)" "$(cat signer-1/pid)" "$(cat signer-2/pid)" "$(cat signer-3/pid)"
wait
cd ..
rm -r trial /dev/shm/thesmpc-trial
```
