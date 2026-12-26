# Evaluation with Docker Compose

This directory starts three signer nodes and a coordinator on one machine. It is for an evaluation only, because
whoever takes this machine has all three shares. Never create a real key with it.

Each signer node has a network of its own, and only the coordinator is in all of them. No signer node can reach another
one or the internet.

The commands work on Linux and macOS. The programs of THESMPC run only on Linux, so the function `tool` starts each one in a
container. Copy the five programs of a release, or of a [build from source](../../docs/quickstart.md#from-the-source-code),
into this directory first, and run everything below in this directory.

## 1. Create the clients and the approvers

```sh
tool() { docker run --rm -i --user "$(id -u)" -v "$PWD":/work -w /work alpine:3.24 "./$@"; }
umask 077
for name in administrator application; do
  tool smpc-coordinate setup --name "$name" --certificate "$name.pem" --bundle "$name.json"
done
for name in approver-1 approver-2; do
  openssl rand -hex 32 > "$name.passphrase.key"
  tool smpc-approve keygen --iss "$name" --key "$name.key" --bundle "$name.json" < "$name.passphrase.key"
done
```

## 2. Create the services

`setup.sh` creates all keys and writes the configuration of each service. The administrator may create and refresh keys, and
the application may only ask for signatures.

```sh
umask 022
./setup.sh administrator.json application.json
```

The master keys go to `/dev/shm/thesmpc`, which is in memory, so they are gone after a restart of the machine. macOS has no
such directory, so there they go to the directory `keys` beside this file. To choose another one, set `KEYS` first. It must be
on another device than the Docker volumes. If `setup.sh` fails, it removes everything that it created.

## 3. Write the policy and start

The containers run with another user, so all users must be able to read the policy file.

```sh
tool smpc-verify policy --key-id release-signing --suite HYBRID-FROST-ED25519-MLDSA65-v1 --t 2 \
  --service-name evaluation --signer bundles/signer-1.json --signer bundles/signer-2.json \
  --signer bundles/signer-3.json --approver approver-1.json --approver approver-2.json \
  --required-approvals 2 --output release-signing.toml
for i in 1 2 3; do install -m 644 release-signing.toml "signer-$i/policies/"; done
docker compose up -d
```

The coordinator listens at `127.0.0.1:8443`. Set `PORT` to choose another port. The programs `administrator.py` and
`application.py` of the [quickstart](../../docs/quickstart.md#7-start-everything) create a key and sign with it. Change the
path of `coordinator.json` in them to `bundles/coordinator.json`.

## 4. Remove everything

This command deletes all key shares:

```sh
docker compose down -v
docker run --rm -v "$(sed -n 's/^KEYS=//p' .env)":/keys alpine:3.24 rm -rf /keys/signer-1 /keys/signer-2 /keys/signer-3
rm -rf .env bundles coordinator signer-1 signer-2 signer-3 administrator.* application.* approver-* release-signing.toml
```
