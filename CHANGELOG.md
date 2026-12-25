# Changes

Nobody released a version before 1.3.0. All programs and the Python client have the same version number. The version of the protocol is separate. It
is 1.1 in all versions below, so their messages, key groups and backup files are compatible.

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
