# Quickstart

> **This installation is a trial. Never use it for a real key.** All key shares, both approvers and the backups are on one
> machine, so whoever takes this machine can sign everything. The [production guide](production.md) sets up separate
> machines, and [the last section](#14-what-must-change-for-a-real-key) lists what must change.

This page sets up a complete installation on one Linux machine: three signer nodes, a coordinator, two approvers, an
administrator and an application. At the end you have signed a file, replaced all key shares, and recovered a lost signer
node.

The commands need no terminal, so a person, a script or an AI agent can run them as they are. There is one exception: step 2
may need `sudo`, and `sudo` can ask for a password. Each numbered step also works in a new shell, if you run `. trial/env.sh`
first.

## Words and choices

| Word | Meaning | In this trial | Can you change it later? |
| :--- | :--- | :--- | :--- |
| `n` | The number of signer nodes in the key group. Each one holds one share of the key | 3 | Never |
| `t` | The number of signer nodes that must take part in each signature | 2 | Never |
| `key_id` | Your name for the key group | `release-signing` | Never |
| `suite` | The signature algorithm, see the next table | the hybrid suite | Never |
| `iss` | The name of an approver. An approver is a system with its own key, for example a test system | `test-system` and `release-check` | Yes |
| `required_approvals` | The number of approvers that must agree to each signature | 2 | Yes |
| `service_name` | Your name for this installation. Each approval contains it, so an approval for another installation does not count | `trial` | Yes |

To change one of the first four, you create a new key group with a new public key. The others are in the policy file, which
you can edit on every signer node.

| Suite | A signature is | Choose it if |
| :--- | :--- | :--- |
| `FROST-ED25519-SHA512-v1` | One ordinary Ed25519 signature of 64 bytes | The recipient already checks Ed25519. A quantum computer could forge it later |
| `HYBRID-FROST-ED25519-MLDSA65-v1` | One Ed25519 signature and `t` ML-DSA-65 signatures | The signature must stay safe if one of the two algorithms breaks. A refresh replaces the Ed25519 shares only |
| `PQ-QUORUM-MLDSA65-v1` | `t` ML-DSA-65 signatures | You need only post-quantum signatures. It has no refresh |

## 1. Install

You need Linux on x86_64 or aarch64, OpenSSL for one command, and Python 3.13 or newer whose `ssl` module uses
OpenSSL 3.5 or newer. This command shows both versions:

```console
python3 -c 'import ssl, sys; print(sys.version.split()[0], ssl.OPENSSL_VERSION)'
```

If your system has an older one, install [uv](https://docs.astral.sh/uv/) and use `uv venv --seed --python 3.14 venv` below
in the place of `python3 -m venv venv`. The Python that uv downloads has a new OpenSSL.

The source code of each version is always available. We publish ready-built files later than the source code, after a person
has signed them. Look at <https://thesmpc.com/download/> to see whether version 1.3.3 is there.

### From the source code

This needs Git and Docker. The programs are static, so they run on any Linux system with the same processor:

```console
git clone --branch v1.3.3 https://github.com/thesmpc/thesmpc.git && cd thesmpc
docker build -f demo/Dockerfile --target programs -o programs .
export PATH="$PWD/programs:$PATH"
python3 -m venv venv && . venv/bin/activate
pip install "./python[verify]"
```

This build saves time and is only for a trial. For real servers use the signed files of a release, or build your own with
`scripts/release.sh`.

### From a release

If the download page lists version 1.3.3, put these files into one directory: the archive for your processor, the Python
client, `SHA512SUMS`, `SHA512SUMS.sig` and `release-key.pub`. The first command must print `Signature Verified Successfully`,
and the second one must print `OK` for each file that you have. If a check fails, nothing is installed. Then delete the files.

```console
openssl pkeyutl -verify -pubin -inkey release-key.pub -rawin -in SHA512SUMS -sigfile SHA512SUMS.sig &&
sha512sum --check --ignore-missing SHA512SUMS &&
tar -xzf thesmpc-1.3.3-$(uname -m)-linux.tar.gz &&
export PATH="$PWD/thesmpc-1.3.3-$(uname -m)-linux:$PATH" &&
python3 -m venv venv && . venv/bin/activate &&
pip install "./thesmpc-1.3.3-py3-none-any.whl[verify]"
```

Only the files on the download page have our signature. An archive that you build with `scripts/release.sh` has none, and
`release-key.pub` cannot check it. Compare the hashes of its programs with those of a colleague who built the same commit.

### With pip

If PyPI lists version 1.3.3 of the package `thesmpc-server`, these commands install the programs and the Python client:

```console
python3 -m venv venv && . venv/bin/activate
pip install "thesmpc[server,verify]"
```

`pip` does not check our release signature, so use the files of a release for real servers.

## 2. Create a directory for the trial

A signer node encrypts its storage with a master key. It does not accept a master key that is on the same device as its
storage, so this trial puts the master keys into `/dev/shm`, which is in memory. They are gone after a restart of the machine.

A signer node also locks its memory, so that no secret reaches the swap space. The usual limit for this is too low. `env.sh`
raises it for the shell, with `sudo` if it is necessary. If that fails, for example because `sudo` wants a password and there is
no terminal, `env.sh` says what you can do. In a container without this right, start the container with
`docker run --ulimit memlock=-1`.

```sh
mkdir trial
cd trial
mkdir -m 700 /dev/shm/thesmpc-trial backups backup-keys
cat > env.sh <<END
cd "$PWD"
export PATH="$PATH"
keys=/dev/shm/thesmpc-trial
END
cat >> env.sh <<'END'
# Print the fingerprint of the certificate in a bundle.
pin() { python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["tls_sha512"])' "$1"; }
raise() { prlimit --pid $$ --memlock=unlimited 2>/dev/null || sudo prlimit --pid $$ --memlock=unlimited; }
[ "$(ulimit -l)" = unlimited ] || [ "$(ulimit -l)" -ge 262144 ] || raise || {
  echo "No signer node can start, because the limit for locked memory is too low. Do one of these:" >&2
  echo "run '. trial/env.sh' in a terminal and give sudo your password, run everything as root," >&2
  echo "or start the container with 'docker run --ulimit memlock=-1'." >&2
  return 1
}
END
. ./env.sh
```

## 3. Create three signer nodes

```sh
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

## 4. Create the coordinator and its clients

The coordinator has two clients here. The administrator creates and refreshes keys, and the application only asks for
signatures. Each one has its own certificate.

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
smpc-coordinate setup --name administrator --certificate administrator.pem --bundle administrator.json
smpc-coordinate setup --name application --certificate application.pem --bundle application.json
```

Every connection is pinned in both directions. The coordinator needs the fingerprints of its clients, and each signer
node needs the fingerprint of the coordinator:

```sh
cat >> coordinator/coordinator.toml <<END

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
for i in 1 2 3; do
  cat >> "signer-$i/signer.toml" <<END

[[coordinator]]
name = "coordinator-1"
fingerprints = ["$(pin coordinator.json)"]
END
done
```

## 5. Create two approvers

The key file of an approver is encrypted with a passphrase. In a terminal, `smpc-approve` asks for it. Here it comes from a
file, because an approver is usually a system. On real servers each approver has its own machine, and its passphrase comes from
the secret store of that machine.

```sh
for name in test-system release-check; do
  (umask 077 && openssl rand -hex 32 > "$keys/$name")
  smpc-approve keygen --iss "$name" --key "$name.key" --bundle "$name.json" < "$keys/$name"
done
cat >> env.sh <<'END'
# approve NAME FILE: the approver NAME permits one signature of FILE, and writes the token NAME.token.
approve() {
  { echo yes; cat "$keys/$1"; } | smpc-approve sign --key "$1.key" --service-name trial \
    --key-id release-signing --suite HYBRID-FROST-ED25519-MLDSA65-v1 --file "$2" > "$1.token"
}
END
. ./env.sh
```

## 6. Write the policy

The policy file says which signer nodes form the key group, how many of them must sign, and who can approve. Every
signer node decides by its own copy of the file, even if the coordinator sends other values.

```sh
smpc-verify policy --key-id release-signing --suite HYBRID-FROST-ED25519-MLDSA65-v1 --t 2 \
  --service-name trial --signer signer-1.json --signer signer-2.json --signer signer-3.json \
  --approver test-system.json --approver release-check.json --required-approvals 2 \
  --output release-signing.toml
for i in 1 2 3; do
  cp release-signing.toml "signer-$i/policies/"
  smpc-signer --config "signer-$i/signer.toml" check-policy
done
```

## 7. Start everything

The two programs below are the clients. They trust the policy file and the pinned certificate of the coordinator.
`administrator.py wait 3` returns when the coordinator reaches three signer nodes.

```sh
cat > administrator.py <<'END'
import json, pathlib, sys, time
import thesmpc

client = thesmpc.Client(
    "127.0.0.1:8443",
    fingerprints=[thesmpc.bundle_fingerprint("coordinator.json")],
    certificate="administrator.pem",
)
policy = thesmpc.Policy.load("release-signing.toml")


def wait(number):
    end = time.monotonic() + 30
    while True:
        try:
            if client.health()["signers_reachable"] == number:
                return
            problem = "another number of signer nodes answers"
        except thesmpc.ThesmpcError as error:
            problem = error
        if time.monotonic() > end:
            sys.exit(f"administrator.py: {problem}")
        time.sleep(0.2)


command, *arguments = sys.argv[1:]
try:
    if command == "wait":
        wait(int(arguments[0]))
    elif command == "create":
        key = client.create_key(policy)
        pathlib.Path("key.json").write_text(json.dumps(dict(key.record)))
        print("created", key.key_id, "at epoch", key.key_epoch)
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
        sys.exit(f"administrator.py: unknown command {command}")
except thesmpc.ThesmpcError as error:
    sys.exit(f"administrator.py: {error}")
END
cat > application.py <<'END'
import hashlib, pathlib, sys
import thesmpc

client = thesmpc.Client(
    "127.0.0.1:8443",
    fingerprints=[thesmpc.bundle_fingerprint("coordinator.json")],
    certificate="application.pem",
)
policy = thesmpc.Policy.load("release-signing.toml")
file, output, *tokens = map(pathlib.Path, sys.argv[1:])
digest = hashlib.sha512(file.read_bytes()).digest()
try:
    signature = client.sign(client.key(policy), digest, [token.read_text().strip() for token in tokens])
except thesmpc.ThesmpcError as error:
    sys.exit(f"application.py: {error}")
output.write_text(signature.payload.hex())
print("signed by the signer nodes", *signature.participant_ids)
END
for i in 1 2 3; do
  smpc-signer --config "signer-$i/signer.toml" run > "signer-$i/log" 2>&1 < /dev/null &
  echo $! > "signer-$i/pid"
done
smpc-coordinator --config coordinator/coordinator.toml run > coordinator/log 2>&1 < /dev/null &
echo $! > coordinator/pid
python3 administrator.py wait 3
```

## 8. Create the key group

The administrator accepts the new key only after the client has checked the signed statements of all three signer nodes.

```sh
python3 administrator.py create
```

## 9. Approve and sign

`smpc-approve` shows what the token approves. In a terminal it asks for the word `yes` and the passphrase. A token is valid
for one message, one key group and, unless you choose another time, 15 minutes.

```sh
echo "release 1.0" > release.txt
approve test-system release.txt
approve release-check release.txt
python3 application.py release.txt release.sig test-system.token release-check.token
```

Anyone who has the policy file and the key record can check the signature without a network:

```sh
smpc-verify signature --policy release-signing.toml --record key.json --file release.txt --signature - < release.sig
```

A changed file fails, and one approval is not enough:

```sh
echo "release 1.1" > changed.txt
! smpc-verify signature --policy release-signing.toml --record key.json --file changed.txt --signature - < release.sig
approve test-system changed.txt
! python3 application.py changed.txt changed.sig test-system.token
```

## 10. Back up every signer node

`backup` works while the node runs. It writes an encrypted file and prints the backup key once. Whoever has the file and its
key has the share, so the two belong in different places. Here the keys go into the directory `backup-keys`, and nothing
prints them.

```sh
for i in 1 2 3; do
  (umask 077 && smpc-signer --config "signer-$i/signer.toml" backup --output "backups/$i-a" > "backup-keys/$i-a")
done
```

## 11. Replace all key shares

A refresh has three steps: refresh, back up every signer node, and purge. The group key stays the same. The purge
deletes the former shares, and it is refused until every signer node has a backup of its new share. The second
command below shows that refusal.

```sh
python3 administrator.py refresh
! python3 administrator.py purge
for i in 1 2 3; do
  (umask 077 && smpc-signer --config "signer-$i/signer.toml" backup --output "backups/$i-b" > "backup-keys/$i-b")
done
python3 administrator.py purge
python3 administrator.py status
```

Both sets of backup files contain the former shares. Make a new backup of every node, and destroy the older files:

```sh
for i in 1 2 3; do
  (umask 077 && smpc-signer --config "signer-$i/signer.toml" backup --output "backups/$i-c" > "backup-keys/$i-c")
done
rm backups/?-a backup-keys/?-a backups/?-b backup-keys/?-b
```

## 12. Lose a signer node and restore it

Delete the storage of the third node. The other two still sign:

```sh
kill "$(cat signer-3/pid)"
python3 administrator.py wait 2
rm -r signer-3/data
mkdir signer-3/data
approve test-system release.txt
approve release-check release.txt
python3 application.py release.txt release.sig test-system.token release-check.token
```

Restore the node from its newest backup. In a terminal, `restore` asks for the backup key.

```sh
sed -n 's/^Backup key: //p' backup-keys/3-c | smpc-signer --config signer-3/signer.toml restore --input backups/3-c
smpc-signer --config signer-3/signer.toml run >> signer-3/log 2>&1 < /dev/null &
echo $! > signer-3/pid
python3 administrator.py wait 3
python3 administrator.py status
```

A restored node accepts only approvals that you create more than 60 seconds after the restore.

The coordinator records every session, and each signer node records every signature share that it released. These commands
print the records:

```sh
smpc-coordinator --config coordinator/coordinator.toml audit export
smpc-signer --config signer-1/signer.toml audit export
```

## 13. Stop and clean up

```sh
for service in coordinator signer-1 signer-2 signer-3; do
  pid=$(cat "$service/pid")
  kill "$pid"
  while kill -0 "$pid" 2> /dev/null; do sleep 0.1; done
done
cd ..
rm -r trial /dev/shm/thesmpc-trial
```

## 14. What must change for a real key

| In this trial | For a real key |
| :--- | :--- |
| All signer nodes are on one machine | Put fewer than `t` of them in one place, and give them different administrators |
| Both approvers are on the same machine | Give each approver its own machine and its own passphrase |
| The administrator and the application use the same machine | Keep the certificate of the administrator away from the application |
| The backups and their keys are in one directory | Keep each backup key in another place than its file |
| The master keys disappear with a restart | Use one of the [ways to keep a master key](operations.md#the-master-key) |
| The programs come from a build for trials | Use signed files, or your own build from `scripts/release.sh` |

If a script or an AI agent does this work, do not let it print a passphrase, a backup key or a master key. Its output often
goes to a log or to another company. The [production guide](production.md) does each step on separate machines and ends with a
checklist.
