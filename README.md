# THESMPC

THESMPC signs a message only when enough independent machines and enough approvers agree. The signing key is created in
shares, one on each signer node, and no machine ever holds the whole key.

With a 2-of-3 key group you can still sign when one signer node is down, and a thief who takes one signer node cannot sign
with it. Use it for payment instructions, ledger records and software releases.

![System Context diagram: approvers, operators and a business application use THESMPC, and a recipient system checks the signature](docs/architecture/context.png)

[Demo](#try-it) · [Quickstart](docs/quickstart.md) · [Production](docs/production.md) · [Architecture](docs/architecture.md) ·
[Limits](docs/limits.md) · [Specification](SPEC.md) · [Changes](CHANGELOG.md)

## How it works

1. Two to fifteen **signer nodes** create a key together. Each one keeps its own share.
2. An **approver** signs an approval for one exact message.
3. The **coordinator** carries the messages between the signer nodes. Each signer node checks the approval itself, with its
   own policy file, and then adds its part of the signature.
4. The **client** in your application verifies the finished signature before it returns it.

The design treats the coordinator as an attacker. It holds no key material, and it cannot produce a signature without valid
approvals. [Architecture](docs/architecture.md) explains each step with diagrams.

## Try it

You need Docker with Compose. This command starts three signer nodes and a coordinator on your computer, signs a payment,
and then attacks it. The payment needs two approvals:

```console
demo/run.sh
```

It shows that a changed payment fails, that one approval is not enough, that an approval from a stranger is refused, that two
of three nodes still sign, and that one node alone cannot. The first run compiles the programs, which takes some minutes. At the end the demo removes
its containers, networks and keys.

The [quickstart](docs/quickstart.md) does the same step by step on one Linux machine. Both are trials, because all key shares
are on one computer. For a real key, follow the [production guide](docs/production.md) on separate machines.

## Signature suites

| `suite_id` | Signature |
| :--- | :--- |
| `FROST-ED25519-SHA512-v1` | One ordinary Ed25519 signature (RFC 8032), made with FROST (RFC 9591) |
| `PQ-QUORUM-MLDSA65-v1` | `t` ML-DSA-65 signatures (FIPS 204) from `t` different signer nodes |
| `HYBRID-FROST-ED25519-MLDSA65-v1` | Both of the above over the same message |

## What is in this repository

| Part | Use |
| :--- | :--- |
| `smpc-signer` | The signer node. It holds one key share and checks every approval itself |
| `smpc-coordinator` | The coordinator. It carries the messages between the signer nodes and holds no key material |
| `smpc-verify` | Checks keys, signatures and the status of signer nodes offline, and writes policy files |
| `smpc-approve` | Creates an approver key and signs approval tokens |
| `smpc-coordinate` | Signs with the signer nodes directly when the coordinator is not available |
| [`thesmpc`](python/README.md) | The Python client. For any other language, see [how a client must check the answers](docs/clients.md) |

The whole product is here, and you run all of it yourself. No part of it needs a service of ours.

## Documentation

- [Quickstart](docs/quickstart.md): a trial with three signer nodes, a coordinator, two approvers and a client on one Linux
  machine
- [Production](docs/production.md): every command for an installation on separate machines, and a checklist
- [AI agents](docs/ai-agents.md): an agent asks for a payment, and two programs decide. The example plays a tricked agent
- [Operations](docs/operations.md): the work on signer nodes, for example backups, refresh and recovery
- [Coordinator](docs/coordinator.md): installation, permissions of clients, monitoring and recovery
- [Architecture](docs/architecture.md): C4 diagrams, the steps of the protocol, and the reasons for the design
- [Limits](docs/limits.md): what THESMPC does not protect against, and what a client cannot check
- [Clients in other languages](docs/clients.md): what a client must verify
- [Specification](SPEC.md): every requirement and the wire format
- [Traceability](docs/traceability.md): where each requirement is tested, and which ones no test covers
- [Internal audit](audit/REPORT.md): what it found, and what it did not test

## Build and test

You need Docker, because the signer node runs only on Linux. Download the libraries once. After that, most commands use a
container without a network.

```console
SMPC_NET=bridge scripts/dev.sh cargo fetch --locked        # download the libraries, once
scripts/dev.sh scripts/ci.sh                               # every check
scripts/dev.sh audit/evaluations/run_all.sh                # the probes of the internal audit
SMPC_CAP=SYS_PTRACE scripts/dev.sh scripts/ci.sh memory    # search the memory of a stopping signer node
```

These commands download packages:

```console
SMPC_NET=bridge scripts/dev.sh scripts/ci.sh audit         # known vulnerabilities of the dependencies
scripts/python_versions.sh                                 # the client with Python 3.13 to 3.15
scripts/release.sh ../release                              # the release files, each program built twice
python3 scripts/production.py ../release                   # the production guide on eight systems
```

To compare a release with the source code, check out its commit, run `scripts/release.sh`, and compare the SHA-512 hashes
of the programs with the file `SHA512SUMS` inside the archive.

## Help

[AGENTS.md](AGENTS.md) tells an AI agent what it can do alone and what needs a person.
[CONTRIBUTING.md](CONTRIBUTING.md) describes how to change the code, and [SECURITY.md](SECURITY.md) how to report a weakness.
If you want us to set THESMPC up for you, or need support, [write to us](https://rodmena.com/contact).

## Licence

The software in this repository has the licence Apache-2.0. The archive of a release contains the licences of the included
software in `THIRD-PARTY.txt`.
