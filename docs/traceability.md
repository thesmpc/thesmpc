# Where each requirement is proved

`python3 scripts/spec_check.py --trace` reads this file. It fails if a requirement of [SPEC.md](../SPEC.md) has
neither a test in this repository nor a row here. Most requirements have a test that names them, for example:

    grep -rn "REQ-SIGN-040" tests crates scripts

The tables below hold the others. A row is not a proof. It says who proves the requirement, or why no test can.

## Duties of an operator

No program can check these rules. The operator documentation states them.

| Requirement | Who |
| :--- | :--- |
| REQ-ARCH-009 | The customer places fewer than `t` signer nodes in one trust domain. |
| REQ-ARCH-018 | A party that runs signer nodes for the customer. The customer sees it in the policy file, which lists each signer node. |
| REQ-OPS-003 | The operator of each signer host disables memory snapshots and live migration. |
| REQ-SEC-015 | The operator gives each signer node its own master key and its own unlock credential. |

## Not verified by a test

| Requirement | Reason |
| :--- | :--- |
| REQ-CRYP-013 | Constant-time behavior comes from the cryptographic libraries and their documentation. No test here measures it. |
| REQ-LANG-005 | The types of the secrets are a subject of the code review. The memory test shows only the result at the exit. |
| REQ-LANG-012 | `scripts/ci.sh audit` does the check. `.github/workflows/checks.yml` starts it for each change on `main` and once a week. |
| REQ-OPS-004 | A person checks it before a release. `audit/REPORT.md` has no open finding. |
| REQ-ARCH-019, 020, REQ-LANG-020, 022, REQ-OPS-007, 008, 022 | Withdrawn. |
| REQ-OPS-009 | `scripts/release.sh` compares two builds in new containers on one machine. A person compares them with a second machine before a release. For aarch64 that is a machine of GitHub, which `.github/workflows/release-arm.yml` starts for each version tag. |
| REQ-OPS-010 | `scripts/sign_release.sh` signs the hashes, and a person starts it, because no server and no automation has the private key. `docs/release-key.pub` is the public half. |

Two more limits have no requirement of their own:

- The crash tests stop processes. A loss of power is not tested. The evidence for it is the sync before each answer.
- The black-box tests run on one machine. They run on real x86_64 and aarch64 processors, but not on separate hosts.
