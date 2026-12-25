# Security

## Report a weakness

Write to <security@rodmena.co.uk>. Please do not open a public issue for it.

These points help us most:

- the version, which `smpc-signer --version` prints
- the steps that show the problem, or a program that does
- what an attacker needs first, for example control of the coordinator or of one signer node

Please give us time to repair the problem before you publish it. We tell you when a fix is available, and we name you in
the change log if you want that.

You may test your own installation as you like. Please do not test our servers without a written agreement.

## What counts

The [threat model](SPEC.md#11-threat-model) says what THESMPC promises. A way to break one of these promises is a weakness,
even if it needs a dishonest coordinator. For example:

- a signature without the required approvals
- one signer node, or up to `t` minus 1 of them, that learns the private key or signs alone
- a client that accepts a false group key or a false signature
- a request that stops a signer node or the coordinator

[Limits](docs/limits.md) lists what THESMPC does not protect against.

## Supported versions

We repair the newest version. A key group stays valid after an update of the programs.

## Audits

The authors audited THESMPC themselves. The [report](audit/REPORT.md) lists the findings and what was not tested.
