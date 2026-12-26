# Limits

## Audits and certification

The authors audited THESMPC themselves. The [report](../audit/REPORT.md) lists the findings, the fixes, and what the audit
did not test.

THESMPC contains no FIPS 140-3 validated module. It uses the algorithms of FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and
SP 800-38D (AES-GCM), but no laboratory has validated this code.

## What each attacker can still do

| Attacker | Cannot | Can |
| :--- | :--- | :--- |
| Someone who controls the coordinator | Sign without valid approvals, or learn or replace a key share | Stop the service, use up approval tokens, delay a purge, leave out its own audit records, and report a failure after it obtained a signature |
| Someone who controls up to `t` minus 1 signer nodes | Sign, or learn the private key of the group | Stop the creation, refresh, purge and import of keys, which need all `n` signer nodes. An example is a node that keeps back its own statement. If `n` is less than `2t` minus 1, also stop signing. Otherwise each of these nodes can make one signing session per hour fail, and that session uses up its approval tokens |
| Someone who has the certificate of a client | Use a key group or an operation that you did not permit for this client, or sign without valid approvals | Slow down the other clients with many parallel requests, and fill the disk of the coordinator with records of failed requests. Remove the client from the configuration to stop it |
| Someone who records the network traffic and later has a quantum computer | Read the recorded traffic or the recorded shares | Forge signatures of a key group with the FROST suite, because Ed25519 is not a post-quantum signature. The PQ and hybrid suites do not have this limit |
| Someone who steals one approver key | Authorize a signature, if the policy requires 2 or more approvals | Authorize signatures alone, if the policy requires only 1 approval |
| Someone who steals the disk of a signer node | Read any secret, as long as the storage master key was not on that disk | Use the disk if the master key was stored with it |
| Someone who has an old backup file and its key | Learn the private key of the group | Act as that signer node, because the file contains its identity key. Run `setup` for a new node and create new key groups with its bundle |

An approval token authorizes one message digest. If `2t` is not greater than `n`, two groups of `t` signer nodes can
have no node in common, and a dishonest coordinator can then obtain one signature from each of them with the same
tokens. The same can happen with an honest coordinator that lost its database or started from an old copy, because it
has forgotten the used tokens. With `t` minus 1 dishonest signer nodes a dishonest coordinator can obtain up to `n`
minus `t` plus 1 signatures. All of them cover the digest that your approvers approved.

## What only a new key group can repair

- A signer node that loses its storage and all of its backups cannot be replaced.
- The identity keys and the ML-DSA keys of a key group never change. A refresh replaces only the FROST shares.

A key group with the PQ suite has no refresh at all.

## Memory snapshots

A signer node keeps the secret nonces of an open signing session only in memory. If you copy the memory of a running
signer node and later continue from that copy, one nonce can be used twice, and that reveals the key share. Disable
memory snapshots, live migration and hibernation on every signer host.

A copy of the disk contains no nonce, but do not start a node from one. It does not know which approval tokens the
node has used since the copy. Use `smpc-signer backup` and `smpc-signer restore`. A restored node refuses
every token from before the restore and from the 60 seconds after it.

## Values that a client cannot check

A client verifies the key and the signature itself. The coordinator alone reports the following values, and a
dishonest coordinator can change them:

- `key_epoch` and `generation` of a signature
- `participant_ids` of a signature with the FROST suite
- `session_id`, except in the hybrid suite, whose signature contains it
- the answers of `GET /v1/health` and `GET /v1/audit/verify`
- `backups_missing` after a refresh. Use the signed status of the signer nodes to check the backups
- the participant that an error message names

## Python before version 3.15

THESMPC accepts only the key exchange group `X25519MLKEM768`. The Python module `ssl` cannot restrict the group
before Python 3.15. With an older version the pinned server enforces the group, because it accepts no other one.

## What has not been tested

- A loss of power. The tests stop the processes at each step and check that the data reached the disk before each
  answer.
- Constant-time behavior. It rests on the cryptographic libraries and their documentation.
- Signer hosts in three places, for days and with load. The black-box tests run on one machine, on real processors of both
  kinds, x86_64 and aarch64. Over the internet we tested one 2-of-3 group with test keys: a coordinator and a signer node
  on a server, and two signer nodes in another network.
- A master key that is bound to a real TPM chip. The test of the production guide uses a software TPM.
- A master key from Vault, a cloud KMS or another secret store. We tested only the interface, with a program that returns a
  key.
- Real firewalls and different administrators. The test of the production guide uses eight containers on one computer.
