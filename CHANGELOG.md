# Changes

Nobody released a version before 1.3.1. All programs and the Python client have the same version number. The version of
the protocol is separate. It is 1.1 in all versions below, so their messages, key groups and backup files are
compatible.

## 1.3.3 (2026-12-26)

Corrects the guides after a second review by a new reader. The programs and the client library are those of version 1.3.2 with
another version number.

- The production guide works on approver machines with any host name. Before, its later steps failed if a machine was not called
  `approver-1` or `approver-2`.
- The production guide says how an approver machine without a TPM gets its passphrase.
- The test of the production guide uses two machines with other host names, and one approver without a TPM.
- If the quickstart cannot raise the limit for locked memory, it says what you can do.
- The quickstart and `AGENTS.md` describe the files of a release correctly.
- The text in the diagrams has more contrast.

## 1.3.2 (2026-12-26)

Corrects what a new reader found when they followed the guides. The coordinator, the signer node and the client library work as
in version 1.3.1, and their messages, storage and backup files are the same.

Guides and examples:

- The quickstart is a trial, and it now says so before its first command. It uses two approvers, separate certificates for
  the administrator and the application, and a separate directory for the backup keys. It needs no terminal, and each step
  works in a new shell. It explains its words and the choice of the suite.
- The new [production guide](docs/production.md) has every command for an installation on separate machines. A script runs
  them on eight systems.
- The operations guide has the complete commands to sign without the coordinator, to restore a signer node, and to take the
  master key from your own secret store.
- The guide for other languages shows a request without a library.
- The compose example works on macOS, needs two client bundles, and removes everything if its setup fails.
- The new guide [AI agents](docs/ai-agents.md) has an agent without a key, two approvers with fixed rules, a payment program and
  a tool for the Model Context Protocol. A test runs all of it.
- [AGENTS.md](AGENTS.md) tells an AI agent what it can do alone and what needs a person.

Programs and packages:

- The limit for the signing time is 500 ms on average, with a network round trip of 60 ms. It was 300 ms, and the network needs
  most of that.
- `--help` describes what each command reads from standard input, and explains every option. A wrong suite name gives an error
  with the three valid names.
- `scripts/release.sh` works on a Linux host without `shasum`, and beside files that Git does not track. It says that its
  result has no signature.
- The Python package has a new option `server`, which adds the five programs on Linux from the package `thesmpc-server`. If PyPI
  lists `thesmpc-server` in version 1.3.2, `pip install "thesmpc[server]"` installs both.

## 1.3.1 (2026-12-25)

Repairs defects that a review of version 1.3.0 found in the coordinator. Update the coordinator. The signer nodes, the
tools and the Python client work the same as in version 1.3.0.

Changes that you can notice:

- One client has at most 16 places for requests that read the database, and 16 for the signed status. A request that
  finds no place within 10 seconds ends with `ERR_SESSION_LIMIT`.
- The coordinator refuses an approval token whose lifetime is longer than 30 days. The new setting
  `max_token_lifetime_seconds` changes this limit.
- If every asked signer node refuses the approval tokens, `token_consumed` is false, and you can use the tokens again.
- Two equal tokens in one request give `ERR_AUTH_TOKEN_REPLAYED`, and the token stays unused.

Repairs:

- One client with hundreds of connections could stop the signatures of all other clients with checks of the audit
  records, and slow them with requests for a key record or the signed status.
- The coordinator forgot a used token when it expired. If the clock of the host then moved back, it could accept the
  token again. It now keeps the token for one more day.
- A forged token could stay in the database without an end, or block a real token with the same name.
- A fault at the start of a creation could keep the name of the key group until the next start of the coordinator.
- The audit record of a purge or a refresh could contain the old epoch, if the request also completed an interrupted
  refresh.
- The coordinator writes no core file, because it would contain the private key of its certificate.
- The compose example creates the file of each master key with access for its owner only.

## 1.3.0 (2026-12-25)

The first version that is completely open source.

- The coordinator is a part of this repository, with its tests, its guide and the licence Apache-2.0.
- One archive for each processor contains all programs.
- The text and the diagrams describe an approver as a system with its own key.
- The quickstart also explains how to build the programs from the source code.
- A demo with Docker shows three signer nodes, a lost node and a refused signature.
- The specification describes one way of operation: you run every component yourself.

## 1.2.1 (2026-12-25)

Repairs defects that a review of version 1.1.1 found. Update the signer nodes, the tools and the Python client together.

Changes that you can notice:

- A restored signer node accepts only approvals that were created more than 60 seconds after the restore.
- A signer node refuses an approval whose complete lifetime, from `iat` to `exp`, is longer than the policy permits.
- A policy of the PQ or hybrid suite needs at least as many ML-DSA-65 approvers as `required_approvals`. Before, such a file
  was accepted, but nobody could approve a signature with it.
- The Python client refuses a policy file that a signer node would refuse, for example one with an unknown field.

Repairs:

- An invalid ML-DSA-65 key stops the creation of a key group, and the error names its sender.
- One faulty signer node can no longer stop `smpc-coordinate` or the repair of a key group with invented statements.
- Each error of a creation or refresh names the signer node that sent the wrong message.
- `smpc-coordinate --without` sends no request to the node that it leaves out.
- The Python client checks each field beside a signature.
- All verifiers refuse a group key with additional bytes or repeated keys.
- A backup during `rotate-cert` contains a certificate and a private key that fit.

## 1.2.0 (2026-12-25)

- The Python client has the name `thesmpc` for its installation too. Before, it was `thesmpc-py`.
- A release contains a source distribution of the Python client beside the wheel.
- New documentation: the architecture with C4 diagrams, and the checks that a client in another language needs.
- New files for contributors: `SECURITY.md`, `CONTRIBUTING.md` and this list.

## 1.1.1 (2026-12-25)

Not public.

- The files of the Python package have the same permissions on every machine, so its hash is the same too.
- The repository contains the public half of the release key.

## 1.1.0 (2026-12-25)

Not public. The first complete version: the signer node, the coordinator, the tools and the Python client, with the suites
FROST, ML-DSA-65 and hybrid, refresh, backup and restore.
