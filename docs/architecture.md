# Architecture

This page shows how THESMPC is built, and why it is built that way. The [specification](../SPEC.md) has the exact
rules and the wire format.

The diagrams follow the [C4 model](https://c4model.com/), which describes a software system at several levels of detail.
Each diagram has a key. We show no System Landscape diagram, because this is one system, and no Code diagram, because
`cargo doc` generates that view from the source code.

## System context

![System Context diagram: approvers, operators, a business application and a recipient system around THESMPC](architecture/context.png)

*Figure 1. The people and systems around THESMPC. [SVG](architecture/context.svg), [DOT source](architecture/context.dot).*

A **business application** creates a message, for example a payment, a ledger record or the hash of a software release. It
asks **THESMPC** for a signature. An **approver** is another system with its own key, for example a payment check. It
decides whether this one message may be signed. A person can also approve, with the approval tool. The **operator** runs
the machines, writes the policy that names the approvers, and keeps the backups. There is usually one operator for each
signer node, so that no person can reach enough of them.

The **recipient system** is outside THESMPC. It checks the signature with the public key of the group and does not have to
know that several machines made it. With the FROST suite the signature is an ordinary Ed25519 signature.

## Containers

![Container diagram: four Rust programs, the signer nodes and their SQLite databases](architecture/container.png)

*Figure 2. The programs and data stores of THESMPC. [SVG](architecture/container.svg),
[DOT source](architecture/container.dot). In the C4 model, a container is a program or a data store. It has nothing to do
with Docker.*

| Container | What it does | Secrets |
| :--- | :--- | :--- |
| **Signer node** | Holds one key share. It checks each approval against its own policy file before it signs. A key group has 2 to 15 of them. | One key share, its identity keys, its TLS key |
| **Signer storage** | One SQLite file for each signer node, with the encrypted share, the used tokens and the audit chain | Only encrypted |
| **Coordinator** | Relays the messages between the signer nodes, because they never open a connection | None. Its TLS key identifies it, but signs nothing for you |
| **Coordinator database** | Public keys, used tokens, finished signatures and the audit chain of the coordinator | None |
| **Approval tool** | Creates the key of an approver and signs one approval token for each message | The approver key, encrypted with a passphrase |
| **Direct signing tool** | Runs the signing protocol without the coordinator, in an emergency | None |
| **Verification tool** | Checks keys, signatures and the status of signer nodes without a network, and writes policy files | None |

The approver passes the token to the business application as text, for example in a ticket or a file. The token contains no
secret. It permits one signature over one message digest, and it expires.

Every connection uses TLS 1.3 with the key exchange `X25519MLKEM768`. Both sides pin the SHA-512 hash of the certificate
of the other side, so no certificate authority is involved.

## Inside a signer node

![Component diagram: request server, signing sessions, key lifecycle, approval check, cryptography, storage, commands and backup](architecture/component.png)

*Figure 3. The components of a signer node. [SVG](architecture/component.svg),
[DOT source](architecture/component.dot).*

We show the components of the signer node and of no other program, because the signer node alone holds a key share.

- The **request server** accepts connections only from pinned coordinators. One thread owns the state of the node, and the
  server hands it one request at a time. Two requests can therefore never use the same nonce.
- **Signing sessions** creates a nonce pair for each session, keeps it in memory, and takes it out before it computes a
  signature share.
- The **approval check** compares each token with the policy file on this machine: the approver, the key, the digest, the
  lifetime and the number of approvers. What the coordinator says about an approval does not count.
- **Key lifecycle** runs the creation and the refresh of a key, and deletes former shares.
- **Cryptography** wraps `frost-ed25519` and AWS-LC. It also signs and checks the envelopes of the protocol.
- **Storage** encrypts every secret with AES-256-GCM and commits to the disk before the node answers.
- **Commands** are the tasks of the operator. **Backup** writes one encrypted file while the node runs, and restores a
  lost node from it.

## Deployment

![Deployment diagram: a coordinator in the business network and three signer hosts in three locations](architecture/deployment.png)

*Figure 4. A 2-of-3 key group in three locations. [SVG](architecture/deployment.svg),
[DOT source](architecture/deployment.dot).*

The three signer hosts are the important part of this figure. **Location 1** is a data centre, **location 2** a cloud
account, and **location 3** an office. Each **signer host** has its own administrators. One stolen password, one bad
administrator or one broken cloud account reaches one share, and one share cannot sign.

The **coordinator host** and the **application server** are in the **business network** here. If another company runs one
of the three signer nodes for you, your two nodes can sign without it, and it cannot sign without you.

A signer host needs no open port on the internet. The host in the office opens a WireGuard tunnel to the coordinator
itself. [Operations](operations.md#connect-a-signer-node-through-a-tunnel) shows the commands.

## One signature, step by step

![Dynamic diagram: six numbered steps from the approval to the finished signature](architecture/signing.png)

*Figure 5. The steps of one signature. [SVG](architecture/signing.svg), [DOT source](architecture/signing.dot).*

1. The approver reads what will be signed, and approves its digest with the approval tool.
2. The approver passes the approval token to the business application.
3. The business application sends the digest and the tokens to the coordinator.
4. The coordinator asks two signer nodes for a nonce commitment. The suite `PQ-QUORUM-MLDSA65-v1` does not need this step.
5. The coordinator sends the tokens and both commitments to the two nodes. Each node checks every token itself, marks the
   nonce and the tokens as used in one transaction, and only then returns its partial signature.
6. The coordinator combines the parts and returns one signature. The client verifies it with the group key.

The third node is not needed. If one of the first two is down, the coordinator takes the third one.

## Creation of a key

![Dynamic diagram: seven numbered steps of the creation of a key group](architecture/key-creation.png)

*Figure 6. The creation of a key group. [SVG](architecture/key-creation.svg),
[DOT source](architecture/key-creation.dot).*

The operators install the same policy file on every signer node first. The nodes then create the key together, with the
distributed key generation of FROST. The complete private key never exists on any machine.

The coordinator carries all messages of this protocol and could try to change them. Each message is therefore an envelope
with an Ed25519 and an ML-DSA-65 signature of its sender, and each share in it is encrypted for its receiver. In the last
step the client gets the group key with two signed statements of every node. It checks them against its own copy of
the policy file, so a coordinator cannot hand it a different key.

A refresh runs the same steps and gives every node a new share of the same key.

## Decisions and their price

| Decision | Reason | Price |
| :--- | :--- | :--- |
| We treat the coordinator as an attacker | It is the one program that talks to everybody, so it is the first target of an attack | Clients must verify what they receive, and [some values](limits.md#values-that-a-client-cannot-check) cannot be verified |
| Each signer node decides by its own policy file | A changed policy on one machine then changes nothing on the others | A change of the approvers needs a new file on every node |
| Nonces exist only in memory | A nonce that comes back from an old disk image could reveal the share | A restart of a node ends its open signing sessions |
| Former shares stay until every node has a backup of the new ones | A disk that fails just after a refresh must not cost you the key | A refresh has three steps, and an operator must finish them |
| `t` separate ML-DSA-65 signatures for the post-quantum suites | NIST has no standard for a threshold form of ML-DSA yet | Each signature has 3309 bytes, and a signature of the group contains `t` of them |
| AWS-LC and `frost-ed25519` for the cryptography | We do not write basic cryptography ourselves, and AWS-LC is in every program through `rustls` anyway | Constant-time behavior depends on these libraries, and we do not measure it |
| No other service is needed to start or to sign | Other systems can depend on THESMPC without a circle | Rate limits, permissions and approvals are built in |

[Limits](limits.md) describes what each attacker can still do with this design.
