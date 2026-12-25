# Evaluation with Docker Compose

This directory starts three signer nodes and a coordinator on one machine. It is for an evaluation only, because
whoever takes this machine has all three shares.

Each signer node has a network of its own, and only the coordinator is in all of them. No signer node can reach another
one or the internet.

1. Copy `smpc-signer` and `smpc-coordinator` into this directory.
2. Create the certificate of your client with `smpc-coordinate setup --name client-1 --certificate client.pem --bundle
   client.json`.
3. Run `./setup.sh client.json`. It creates all keys and writes the configuration of each service. The master keys go
   to `/dev/shm/thesmpc`, which is in memory, so they are gone after a restart of the machine. To choose another
   directory, run `export KEYS=...` first. It must be on another device than the Docker volumes.
4. Create an approver with `smpc-approve keygen`. Write the policy file with `smpc-verify policy`, the bundle of the
   approver, and the bundles in the directory `bundles`.
5. Install the policy file for each signer node. The containers run with another user, so all users must be able to
   read it: `for i in 1 2 3; do install -m 644 release-signing.toml signer-$i/policies/; done`
6. Run `docker compose up -d`.

The coordinator listens at `127.0.0.1:8443`. Set `PORT` to choose another port. `docs/quickstart.md` shows how to create a
key and sign with it, starting with its section "Create the key group".

`docker compose down -v` stops everything and deletes all key shares.
