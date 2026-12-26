# THESMPC specification, protocol version 1.1

This is revision 10 (2026-12-26) of the normative specification. The number 1.1 is the version of the protocol, and the
signed data contain it, for example in `THESMPC-v1.1-envelope`. The programs have their own version numbers.

Normative Standards:
- RFC 9591 (FROST: Flexible Round-Optimized Schnorr Threshold Signatures)
- RFC 8032 (Edwards-Curve Digital Signature Algorithm — Ed25519)
- RFC 8037 (Ed25519 signatures in JOSE)
- RFC 7515 (JSON Web Signature)
- RFC 8785 (JSON Canonicalization Scheme)
- RFC 9106 (Argon2)
- RFC 10024 (Hybrid Post-Quantum Key Exchange X25519MLKEM768 for TLS 1.3)
- RFC 9864 (Fully-Specified Algorithms for JOSE and COSE)
- RFC 9964 (ML-DSA for JOSE and COSE)
- NIST FIPS 203 (ML-KEM-768)
- NIST FIPS 204 (ML-DSA-65)
- Specification Style: EARS, with wording rules derived from ASD-STE100 Issue 9

A `Why:` line gives a reason or an assumption. It is not a requirement.
Requirement IDs are permanent. Section 16 records every change after revision 1.
Section 15 lists the decisions behind the design, and requirements refer to them as D1 to D13.

---

## 1. Strict Service Scope

THESMPC does one thing. It signs a message only when enough independent signer nodes and approvers agree.
It protects payment instructions, ledger records, and software releases.
THESMPC ensures that no single server, disk, process memory, or trust domain ever holds a complete group signing key.

| Domain | In Scope (v1.1) | Out of Scope (Hard Boundary) |
| :--- | :--- | :--- |
| Signing Suites | `FROST-ED25519-SHA512-v1`, `PQ-QUORUM-MLDSA65-v1`, `HYBRID-FROST-ED25519-MLDSA65-v1`. | ECDSA (`secp256k1`, `P-256`), single-round preprocessed FROST, Trusted Dealer keygen in production, experimental threshold ML-DSA, general MPC, FHE. |
| Core Binaries | Two production Rust binaries: `smpc-coordinator` and `smpc-signer`. Three open command-line tools: `smpc-verify`, `smpc-approve`, and `smpc-coordinate`. | Web UI, SSO, tenant billing, LLM gateway logic, business workflows, wallets, storage of customer secrets. |
| Client & Verification | Thin Python client SDK (`thesmpc`) and black-box `pytest` adversarial suite. | Any secret key material or signing arithmetic inside Python. |
| Authorization | Independent verification of signed `approval token` artifacts from a required number of approvers, each bound to one `message digest`. | Ledger accounting, balance checks, human approval routing, or spend rules. |
| Security Controls | Hybrid PQ mTLS (`X25519MLKEM768`), hybrid PQ DKG share encapsulation, crash-safe single-use nonces, identifiable abort, explicit RAM zeroization. | Hardware HSM firmware, TEE attestation, cross-organization data analytics. |

### 1.1 Threat Model

| Adversary | THESMPC protects against it | Limit |
| :--- | :--- | :--- |
| Malicious coordinator | It cannot sign without a valid approval token. It cannot learn or replace a key share. | It can stop the service, use up approval tokens, withhold a purge, and omit its own audit records. It can report a failure after it obtained a signature. |
| Up to `t` minus 1 malicious signer nodes | They cannot sign, and they cannot learn the group private key. | They can stop DKG, refresh, and purge, which need all `n` signer nodes. They can stop signing if `n` is less than `2t` minus 1. Each one can spoil a signing session and its tokens, until the coordinator asks it last (REQ-SIGN-047). |
| Network recorder with a future quantum computer | Recorded traffic and recorded peer shares stay confidential. | A FROST-only key group has a classical signature, which such a computer can forge. |
| Thief of one approver key | One approver key cannot authorize a signature if the required approval count is 2 or more. | A required approval count of 1 makes that approver a single point of failure. |
| Thief of one signer disk | The disk holds only ciphertext. | The thief must not also hold the storage master key. REQ-SEC-023 keeps a credential file off that disk. |
| Restored disk image or snapshot | A restored signer node cannot reuse a nonce pair, because no nonce pair is on disk. | A snapshot of live memory defeats this. Section 14 forbids it. |
| Holder of an old backup file | One file with its backup key gives one key share and one identity key. It does not give the group private key. | The holder can act as that signer node. The operators must set up that node again with a new identity key, and then create new key groups. |

**Residual token risk.** Each approval token authorizes one `message digest`. If `2t` is not greater than `n`, two quorums can share no signer node.
A malicious coordinator can then obtain one signature from each quorum with the same tokens. Every such signature covers the same approved digest.
If `2t` is greater than `n`, this risk exists only when a shared signer node is also malicious.
With `t` minus 1 malicious signer nodes, the coordinator can obtain up to `n` minus `t` plus 1 signatures over the same approved digest.

**Stated limits.** These limits follow from the decision to recover only from backups (D2). The remedy for each one is a new key group.
- A signer node that loses its storage and all its backups cannot be replaced.
- The identity keys and PQ keys of a key group never change.

### 1.2 Operation

The customer runs the coordinator and the signer nodes. One coordinator serves one customer.
The customer can let another party run some signer nodes, but always fewer than `t` of a key group (REQ-ARCH-018).

### 1.3 Repository

One repository contains the whole product under Apache-2.0: the crates `smpc-crypto`, `smpc-proto`, `smpc-signer`, `smpc-coordinator`, `smpc-tools` and `smpc-testkit`, the Python package `thesmpc`, the package `thesmpc-server` with the programs, all tests, and this document.

---

## 2. Project Dictionary (ASD-STE100 Approved Vocabulary)

The specification, the schemas, the code, and the logs use these exact terms.

### Approved Technical Nouns (TNs)
- **coordinator**: The Rust orchestration binary (`smpc-coordinator`) that routes rounds, aggregates outputs, and writes audit records.
- **signer node**: An isolated Rust daemon (`smpc-signer`) that holds encrypted secrets and computes partial or quorum signatures.
- **client SDK**: The zero-secret Python package (`thesmpc`) used by external services to call the coordinator.
- **key group**: A logical signing identity defined by `key_id`, `suite_id`, threshold `t`, participant count `n`, and `group_key`.
- **suite ID**: An explicit versioned string naming one cryptographic signing mode.
- **key share**: One FROST secret scalar `s_i` that never leaves its signer node in plaintext.
- **PQ key**: One independent ML-DSA-65 private key held by one signer node.
- **verifying share**: The public verification material for one signer node within a key group.
- **group key**: The public verification artifact representing the complete key group.
- **nonce pair**: The single-use hiding and binding secret scalars `(d_i, e_i)` for one FROST session.
- **commit pair**: The public curve points `(D_i, E_i)` derived from one nonce pair.
- **signature share**: One FROST partial signature scalar `z_i`.
- **quorum bundle**: A canonical, participant-sorted set of `t` verified ML-DSA-65 signatures.
- **hybrid signature**: A composite output binding one FROST Ed25519 signature and one quorum bundle.
- **approval token**: A signed external JWS artifact bound to one `key_id`, one `suite_id`, and one `message digest`.
- **message digest**: The exact bytes that the quorum authorizes and signs. The caller submits a complete message or its hash. THESMPC does not hash it again.
- **KEM key**: A hybrid X25519 and ML-KEM-768 key pair that one signer node generates for one DKG or refresh session.
- **local storage**: The isolated SQLite database in WAL mode with full synchronous commits on each signer node.
- **audit record**: One immutable, SHA-512 hash-chained log entry written by the coordinator or by a signer node.
- **identity key**: The long-term key pair set of one signer node, with one Ed25519 key and one ML-DSA-65 key. It signs protocol packages, never client messages.
- **envelope**: The signed form of every protocol package. Section 12.1 defines its bytes. It carries one Ed25519 and one ML-DSA-65 signature.
- **confirmation**: The envelope with which one signer node states that it stored a new share generation as `PENDING`.
- **activation statement**: The envelope with which one signer node states that it made a share generation `ACTIVE`.
- **backup receipt**: The envelope with which one signer node names the share generations in its newest backup file.
- **share generation**: The set of `n` key shares and PQ keys that one DKG or refresh session creates.
- **generation ID**: The transcript hash of the session that created a share generation.
- **base generation**: The share generation that a refresh session starts from.
- **policy**: The local file on each signer node that defines one key group and its approvers.
- **policy hash**: The SHA-512 hash of the fixed policy fields that Section 12.1 lists.
- **transcript hash**: The SHA-512 hash of all `n` Round 1 envelopes of one session, sorted by participant ID.
- **customer**: The organization or person that owns the key groups.
- **approver**: A system that holds one approval signing key. A person can use `smpc-approve` in the same role. The `iss` claim names it.
- **required approval count**: The number of distinct approvers that must authorize one signature.
- **trust domain**: A set of hosts that one administrator credential, one hypervisor, or one cloud account can control.

### Approved Technical Verbs (TVs)
- **verify**: Execute a mathematical or cryptographic validity check.
- **check**: Inspect a non-cryptographic field, state, count, limit, or timestamp.
- **zeroize**: Overwrite a memory buffer with zero bytes using a non-optimizable memory barrier.
- **reject**: Refuse an input, return a deterministic error code, and stop processing.
- **abort**: Terminate an active protocol session and erase all temporary session state.

---

## 3. Languages, Toolchain, and Workspace Requirements

REQ-LANG-001: The system shall implement both `smpc-coordinator` and `smpc-signer` exclusively in Rust using Edition 2024.

REQ-LANG-002: The Rust workspace shall require a minimum Rust compiler version of 1.89.0.

REQ-LANG-003: The repository `thesmpc` shall contain the crates `smpc-crypto`, `smpc-proto`, `smpc-signer`, `smpc-coordinator`, `smpc-tools`, and the test-only crate `smpc-testkit`.

REQ-LANG-004: The Rust workspace shall forbid `unsafe` code across all workspace crates via `#![forbid(unsafe_code)]`.

REQ-LANG-005: The Rust workspace shall hold every secret scalar, private key, and nonce that it stores as bytes in `secrecy` types.
- Why: `aws-lc-rs` owns its loaded keys in C memory and wipes them when it frees them. The FROST library leaves copies on the stack. Wiping those copies is best effort.

REQ-LANG-006: The Rust workspace shall use `frost-ed25519` 3.0.0 or newer for FROST Ed25519 operations.

REQ-LANG-007: The Rust workspace shall use `aws-lc-rs` 1.20.0 or newer for FIPS 203 key encapsulation.
- Why: AWS-LC is in every program through `rustls` already. The authors of the crates `ml-kem` and `ml-dsa` state that nobody has audited them. See D11.

REQ-LANG-008: The Rust workspace shall use `aws-lc-rs` 1.20.0 or newer for every FIPS 204 signature.

REQ-LANG-009: The Rust workspace shall use `rustls` 0.23.46 or newer for all TLS 1.3 transport connections.

REQ-LANG-010: The Rust workspace shall use `rusqlite` with bundled SQLite compiled with WAL and secure-delete support.

REQ-LANG-011: The build pipeline shall compile static Linux release binaries with zero warnings under `cargo clippy -- -D warnings`.

REQ-LANG-012: The build pipeline shall execute `cargo audit` on every pull request and reject any security advisory that `.cargo/audit.toml` does not list.

REQ-LANG-027: IF `.cargo/audit.toml` lists an advisory, THEN a check in the build shall keep the affected code out of every binary.

REQ-LANG-013: The system shall implement the client SDK and black-box verification suite in Python 3.13 or newer.

REQ-LANG-014: The Python client SDK shall never generate, store, or process private signing keys or key shares.

REQ-LANG-015: The Python codebase shall pass `mypy --strict`, `ruff check`, and `pytest` with zero errors.

REQ-LANG-016: The Rust test suite shall check `aws-lc-rs` results against `ml-kem`, `ml-dsa`, and `fips204` in both directions.
- Why: one library that checks its own output cannot show its own fault. These three crates are test dependencies only.

REQ-LANG-017: The client SDK shall require a Python `ssl` module that links OpenSSL 3.5 or newer.
- Why: the Python version does not decide this. `python:3.13-slim` has OpenSSL 3.5.7, but `python:3.13-bookworm` has OpenSSL 3.0.22, which has no ML-KEM.

REQ-LANG-018: IF the linked OpenSSL is older than 3.5, THEN the client SDK shall raise a configuration error before it opens a connection.

REQ-LANG-019: The release binaries shall contain no code from the crate `smpc-testkit`.

REQ-LANG-020: WITHDRAWN: REQ-LANG-003 names the crate `smpc-coordinator`.

REQ-LANG-021: The repository shall build and pass all its tests without access to another repository of the project.

REQ-LANG-022: WITHDRAWN: one commit of one repository contains every crate.

REQ-LANG-023: The repository shall use the Apache-2.0 license.
- Why: anyone can then read, build, and change every program that they have to trust.

REQ-LANG-024: The repository shall contain no secret and no name of an internal service of its publisher.

REQ-LANG-025: The signer node shall use a memory allocator that overwrites each block with zero bytes before it frees the block.
- Why: `frost-core` 3.0.0 frees two buffers that contain a serialized key share in every Round 1.

REQ-LANG-026: The documentation shall state that the pinned server enforces the key exchange group for Python versions older than 3.15.
- Why: the Python `ssl` module offers no function for this before 3.15.

### 3.1 Verified Baseline (checked 2026-12-24)

| Item | Result | Source |
| :--- | :--- | :--- |
| `rustls` | The floor 0.23.46 is correct for RUSTSEC-2026-0346 through 0349. The newest stable version is 0.23.49. | RustSec database, crates.io |
| `frost-ed25519` | 3.0.0 is the newest version. RustSec lists no advisory for it. | crates.io, RustSec |
| `aws-lc-rs` | 1.20.0 has stable ML-DSA-65 and ML-KEM-768. Python `cryptography` 51.0.1 and OpenSSL 3.5 verify its ML-DSA-65 signatures. | Crate source, local test |
| `ml-kem` | 0.3.8 is the newest version. Tests only. | crates.io |
| `ml-dsa` | 0.1.3 is the newest version. Tests only. RUSTSEC-2025-0144 does not affect it. | crates.io, RustSec |
| `fips204` | 0.5.2 is the lowest safe version. Tests only. It fixes RUSTSEC-2026-0682 and RUSTSEC-2026-0707 (December 2026). | RustSec |
| RFC 10024, RFC 9964 | Both are Proposed Standards. The codepoint of `X25519MLKEM768` is `0x11EC`. | rfc-editor.org |
| RFC 9591 | It is an Informational RFC, not a standards-track RFC. | rfc-editor.org |
| Python client to a PQ-only server | Python 3.13, 3.14, and 3.15 connect with OpenSSL 3.5 or newer. A classical-only client gets a handshake failure. | Local test with `openssl s_server` |
| Rust 1.89 | The full dependency tree compiles with Rust 1.89.0. | Local test |

---

## 4. Architecture and Trust Boundaries

REQ-ARCH-001: The system shall separate the coordinator and each signer node into distinct OS processes.

REQ-ARCH-002: The coordinator shall hold zero key shares, zero PQ keys, and zero nonce pairs at all times.

REQ-ARCH-003: Each signer node shall hold at most one `ACTIVE` key share and one PQ key per key group.
- Why: a signer node also keeps `PENDING` and `RETIRED` shares. See Section 9.1.

REQ-ARCH-004: The system shall never reconstruct any group private key in memory or on disk.

REQ-ARCH-005: The coordinator shall enforce a minimum threshold `t` of 2 for every key group.

REQ-ARCH-006: The coordinator shall enforce a maximum participant count `n` of 15 for every key group.

REQ-ARCH-007: IF a create request specifies `t` greater than `n`, THEN the coordinator shall reject the request.

REQ-ARCH-008: IF a create request specifies `t` less than 2 or `n` greater than 15, THEN the coordinator shall reject the request.

REQ-ARCH-009: The production deployment shall place fewer than `t` signer nodes of one key group in the same trust domain.
- Why: separate processes on one server do not meet the goal in Section 1. See D1.

REQ-ARCH-010: IF `signer_ids` contains a duplicate or does not contain `n` entries, THEN the coordinator shall reject the create request.

REQ-ARCH-011: The coordinator shall assign participant IDs 1 through `n` in the order of `signer_ids`.

REQ-ARCH-012: IF a create request names an existing `key_id`, THEN the coordinator shall reject the request.

REQ-ARCH-013: IF an initialization request names a `key_id` that is `ACTIVE`, or `PENDING` with an unexpired session, THEN the signer node shall reject the request.
- Why: a coordinator that lost its state must not overwrite a live key share.

REQ-ARCH-014: IF a `key_id` does not match `^[a-z0-9][a-z0-9_-]{0,63}$`, THEN the receiving component shall reject the request.
- Why: assumption: the source gave no format, and `key_id` appears in URL paths and signed payloads.

REQ-ARCH-015: The signer nodes shall exchange protocol packages only through the coordinator.
- Why: the wire contract in Section 12 has no peer endpoint. The identity key gives end-to-end protection.

REQ-ARCH-016: The coordinator shall store key group metadata and audit records in one SQLite database with the settings of REQ-SEC-007.
- Why: assumption: the source named no coordinator store. One coordinator instance runs in v1.1. A coordinator failure stops signing but exposes no secret.

REQ-ARCH-017: The system shall start, create key groups, and sign without a connection to any service except its own coordinator and signer nodes.
- Why: other services can depend on THESMPC. A dependency in the other direction can prevent both from starting.

REQ-ARCH-018: WHERE another party operates signer nodes for the customer, that party shall operate fewer than `t` signer nodes of each key group.
- Why: the other party can then never sign alone.

REQ-ARCH-019: WITHDRAWN: it described a coordinator that the publisher operates.

REQ-ARCH-020: WITHDRAWN: together with REQ-ARCH-019.

### 4.1 Local Policy

- Why: without a local policy the coordinator can create a key group with a lower `t` or with its own signer nodes.

REQ-ARCH-021: Each signer node shall read one policy file for each key group from its local configuration.

REQ-ARCH-022: Each policy shall define `key_id`, `suite_id`, `t`, the ordered roster, the approvers, the required approval count, the rate limit, and the maximum token lifetime.

REQ-ARCH-032: Each policy shall define the service name that REQ-AUTH-012 compares with the `aud` claim.

REQ-ARCH-033: WHEN a create request starts, the coordinator shall reserve its `key_id` and record the open session in one storage transaction.
- Why: a fault between the two steps kept the `key_id` until the next start of the coordinator.

REQ-ARCH-023: The roster shall map each participant ID to one signer name and its pinned identity public keys.

REQ-ARCH-024: IF a request names a `key_id` without a policy, THEN the signer node shall reject the request.

REQ-ARCH-025: IF the `suite_id`, `t`, `n`, or policy hash of a request differs from the policy, THEN the signer node shall reject the request.

REQ-ARCH-026: IF the policy file does not match the policy hash of a stored key group, THEN the signer node shall reject its requests.
- Why: the approvers, the rate limit, and the token lifetime can change. The other fields never change for an existing key group.

REQ-ARCH-027: WHEN a signer node receives `SIGHUP`, the signer node shall load all policy files again.

REQ-ARCH-028: IF any policy file is invalid during a reload, THEN the signer node shall keep the complete previous policy set and log the error.

REQ-ARCH-029: IF any policy file is invalid at startup, THEN the signer node shall exit.

REQ-ARCH-030: The commands `smpc-signer setup`, `smpc-coordinator setup`, and `smpc-approve keygen` shall create their own keys and write a public bundle file.
- Why: each component keeps its private keys. The operators exchange only public bundles.

REQ-ARCH-031: The command `smpc-coordinator import-key` shall rebuild a key group record from the signed records of all `n` signer nodes.
- Why: the coordinator database is then not a single point of loss.

---

## 5. Crypto-Agility, Suites, and Primitives

REQ-CRYP-001: The system shall require an explicit `suite_id` on every key group, signing request, and audit record.

REQ-CRYP-002: The system shall accept exactly three suite IDs in v1.1: `FROST-ED25519-SHA512-v1`, `PQ-QUORUM-MLDSA65-v1`, and `HYBRID-FROST-ED25519-MLDSA65-v1`.

REQ-CRYP-003: IF any request omits `suite_id` or supplies an unknown `suite_id`, THEN the receiving component shall reject the request.

REQ-CRYP-004: The system shall encode all public keys, verifying shares, and signatures as variable-length byte arrays.

REQ-CRYP-005: The coordinator shall reject any public API request body larger than 131072 bytes.

REQ-CRYP-006: WHERE `suite_id` includes FROST, the system shall implement `FROST-ED25519-SHA512-v1` per RFC 9591 Section 6.1.

REQ-CRYP-007: WHERE `suite_id` includes FROST, every produced Ed25519 signature shall verify under RFC 8032.

REQ-CRYP-008: WHEN any component deserializes an Ed25519 point, the component shall verify prime-order subgroup membership.

REQ-CRYP-009: IF a deserialized Ed25519 point equals the identity element, THEN the component shall reject the input.

REQ-CRYP-010: WHEN any component deserializes an Ed25519 scalar, the component shall verify canonical encoding within group order.

REQ-CRYP-011: IF a deserialized Ed25519 scalar has nonzero top three bits, THEN the component shall reject the input.

REQ-CRYP-012: WHERE `suite_id` includes ML-DSA, the system shall implement hedged ML-DSA-65 per NIST FIPS 204.

REQ-CRYP-013: The system shall sign only with code that has no branch or memory index on secret data, except ML-DSA rejection sampling.
- Why: FIPS 204 signing repeats a random number of times, so its total time is never constant.

REQ-CRYP-014: Each signer node shall take all random bytes from the OS random generator, or from the AWS-LC generator that the OS generator seeds.

REQ-CRYP-015: The coordinator shall release a FROST signature only if it satisfies the cofactored equation from RFC 9591 Section 6.1.
- Why: `frost-ed25519` 3.0.0 sets its cofactor to 1 and checks the stricter equation without the factor 8. A signature that passes the stricter equation also passes the cofactored one.

REQ-CRYP-016: Each signer node shall reject any internal request body larger than 524288 bytes.
- Why: with `n` of 15, the Round 1 packages of 14 peers need about 201000 bytes in hexadecimal. The public limit is too small for them.

REQ-CRYP-017: The system shall encode every `group_key`, signing payload, and `signature_payload` exactly as Section 12.1 defines.

REQ-CRYP-018: IF a quorum bundle does not contain exactly `t` distinct, ascending participant IDs with valid signatures, THEN the verifier shall reject the bundle.

REQ-CRYP-019: IF an ML-DSA-65 public key is not exactly 1952 raw bytes, THEN the receiving component shall reject the key.
- Why: `aws-lc-rs` also accepts a second encoding. Two encodings of one key would pass a check for equal keys.

REQ-CRYP-020: IF a group key has a wrong length, or a repeated or invalid ML-DSA-65 key, THEN each verifier shall reject the signature.
- Why: a verifier that skips a damaged part can count one signer node twice.

---

## 6. Key Group Initialization and Pedersen DKG

REQ-DKG-001: The system shall execute two-round Pedersen DKG for every key group containing a FROST component.

REQ-DKG-002: The system shall disable trusted-dealer key generation in all production builds.

REQ-DKG-003: WHEN the coordinator starts key generation, the coordinator shall assign one unique 32-byte `session_id`.

REQ-DKG-004: WHEN a signer node enters DKG Round 1, the signer node shall generate a secret polynomial of degree `t` minus 1.

REQ-DKG-005: WHEN a signer node enters DKG Round 1, the signer node shall compute `t` Feldman commitment points.

REQ-DKG-006: WHEN a signer node enters DKG Round 1, the signer node shall compute a Schnorr proof of knowledge.

REQ-DKG-007: The signer node shall send every protocol package as an envelope that Section 12.1 defines.
- Why: revision 1 bound the session inside the proof of knowledge. `frost-core` 3.0.0 hashes only the identifier, the public key, and the commitment, and accepts no context.

REQ-DKG-008: WHEN a signer node receives peer Round 1 packages, the signer node shall verify every peer proof of knowledge.

REQ-DKG-009: IF any peer proof of knowledge fails verification, THEN the signer node shall abort the DKG session.

REQ-DKG-010: WHEN DKG Round 1 succeeds, each signer node shall evaluate its secret polynomial for every peer participant ID.

REQ-DKG-011: Each signer node shall encapsulate each peer polynomial share using hybrid X25519 plus ML-KEM-768 under the KEM key from the peer Round 1 package.

REQ-DKG-012: Each signer node shall derive each share encryption key from both the X25519 secret and the ML-KEM-768 secret via HKDF-SHA512.

REQ-DKG-013: Each signer node shall encrypt each peer polynomial share with 256-bit AEAD bound to `session_id` and both participant IDs.

REQ-DKG-014: The coordinator shall forward encrypted peer shares without decrypting them.

REQ-DKG-015: WHEN a signer node receives peer shares, the signer node shall decrypt each share and verify it against peer commitments.

REQ-DKG-016: IF any peer share fails Feldman verification, THEN the signer node shall return a signed complaint and abort the session.

REQ-DKG-017: WHEN all peer shares pass verification, each signer node shall sum received shares into its final key share.

REQ-DKG-018: Each signer node shall derive the FROST group key by summing all constant-term commitment points.

REQ-DKG-019: IF the derived FROST group key equals the identity element, THEN each signer node shall abort the DKG session.

REQ-DKG-020: WHERE `suite_id` includes ML-DSA, each signer node shall generate one local ML-DSA-65 key pair during initialization.

REQ-DKG-021: WHERE `suite_id` includes ML-DSA, each signer node shall include its ML-DSA-65 public key in its signed Round 1 package.

REQ-DKG-022: WHEN a signer node finishes its initialization computation, the signer node shall persist all encrypted secrets atomically in local storage with state `PENDING`.

REQ-DKG-023: WHEN initialization completes, each signer node shall zeroize all temporary polynomial coefficients and KEM secrets in RAM.

REQ-DKG-024: IF all `n` signer nodes do not confirm the identical `group_key` before timeout, THEN the coordinator shall abort the session.

### 6.1 Protection Against a Malicious Coordinator

- Why: without these requirements the coordinator can replace every peer KEM key with its own key. It then decrypts `n` minus 1 shares of each polynomial. If `t` is less than `n`, it can compute the group private key.

REQ-DKG-025: WHERE `suite_id` includes FROST, each signer node shall generate one new KEM key in Round 1 of each DKG or refresh session.

REQ-DKG-026: WHERE `suite_id` includes FROST, the signer node shall include its KEM public key, commitments, and proof of knowledge in its signed Round 1 package.

REQ-DKG-027: IF the identity signature on any peer package is invalid, THEN the signer node shall abort the session.

REQ-DKG-028: The signer node shall include `session_id`, both participant IDs, both X25519 public keys, and the ML-KEM-768 ciphertext in the HKDF info input.

REQ-DKG-029: IF an X25519 shared secret contains only zero bytes, THEN the signer node shall abort the session.

REQ-DKG-030: WHEN a signer node persists `PENDING` key material, the signer node shall return a confirmation signed by its identity key.

REQ-DKG-031: The coordinator shall send all `n` confirmations to every signer node.
- Why: the FROST DKG needs a broadcast channel for Round 1. The transcript hash shows whether the coordinator sent different packages to different signer nodes.

REQ-DKG-032: IF any confirmation differs from the one that the signer node returned, except in the sender, THEN the signer node shall reject the commit request.
- Why: the signer node keeps its stored state. A forged confirmation must not delete a `PENDING` share.

REQ-DKG-033: WHEN a signer node verifies `n` matching confirmations, the signer node shall set the share generation to `ACTIVE` and return an activation statement.

REQ-DKG-034: WHILE a key group is not `ACTIVE`, the signer node shall reject signing requests for that key group.

REQ-DKG-035: WHEN the coordinator receives a signed complaint, the coordinator shall record the accuser and the accused participant IDs as `DISPUTED`.
- Why: one complaint does not prove which of the two participants is at fault.

REQ-DKG-036: The coordinator shall abort a DKG or refresh session that lasts longer than its configured limit, which is 60 seconds by default.
- Why: assumption: 60 seconds is a proposal. The first measured 15-node DKG confirms or changes it.

REQ-DKG-037: The coordinator shall return the new `group_key` to the client only after it holds activation statements from all `n` signer nodes.
- Why: confirmations alone prove only `PENDING`. A coordinator could then replace the key group with a second initialization.

### 6.2 Session Rules

REQ-DKG-038: The signer node shall store the `n` Round 1 envelopes that it verified in Round 2.

REQ-DKG-039: The signer node shall take the Round 1 packages of the finalize step only from its own storage.
- Why: `frost-core` 3.0.0 checks the proofs and the commitment count only in `part2`. Its last step accepts a different set without a check.

REQ-DKG-040: WHEN the finalize step computes a key share, the signer node shall check that the key share matches its own verifying share.

REQ-DKG-041: IF a Round 1 request repeats a completed `session_id` of that key group, THEN the signer node shall reject the request.

REQ-DKG-042: IF a request repeats a completed step of an open session, THEN the signer node shall return the stored response.
- Why: a second, different envelope would make an honest signer node look malicious.

REQ-DKG-043: IF the received Round 1 set does not contain the unchanged envelope of the signer node, THEN the signer node shall abort the session.

REQ-DKG-044: WHILE a signer node has an open DKG or refresh session for a `key_id`, the signer node shall reject another session for that `key_id`.

REQ-DKG-045: WHILE a signer node has 16 open DKG or refresh sessions, the signer node shall reject new ones.
- Why: assumption: 16 is a proposal. Each open session holds secrets in memory.

REQ-DKG-046: WHEN a DKG or refresh session is older than 60 seconds at a signer node, the signer node shall delete its temporary session secrets.

REQ-DKG-047: The response of a create, refresh, or read request shall contain the `n` confirmations and the `n` activation statements of the `ACTIVE` generation.
- Why: the client can then verify `group_key` without trust in the coordinator. See REQ-TOOL-008.

REQ-DKG-048: WHERE `suite_id` equals `PQ-QUORUM-MLDSA65-v1`, the signer node shall return an empty share list in Round 2.
- Why: all suites then use the same four steps, and the finalize step never accepts a Round 1 package.

REQ-DKG-049: IF two participants of one key group supply the same ML-DSA-65 public key, THEN the signer node shall abort the session.
- Why: one signature could otherwise count for two participants.

REQ-DKG-050: IF a Round 1 envelope contains an invalid ML-DSA-65 public key, THEN the signer node shall abort the session and name its sender.
- Why: the key group would otherwise become active with a signer node that can never sign.

REQ-DKG-051: IF an envelope does not fit the current step of a session, THEN the coordinator shall abort the session and name the signer node that sent it.
- Why: an unchecked envelope lets one signer node put the blame on another one.

REQ-DKG-052: WHEN a session ends at its time limit, the coordinator shall open a new connection for its next request to each unanswered signer node.
- Why: the old connection still waits for the answer of the ended session.

---

## 7. Signing Protocols and Nonce Safety

REQ-SIGN-001: WHEN a client requests a signature, the coordinator shall create one signing session with a unique 32-byte `session_id`.

REQ-SIGN-002: The coordinator shall select exactly `t` active signer nodes for each signing session.

REQ-SIGN-003: The coordinator shall enforce a maximum session timeout of 30 seconds for every signing session.

REQ-SIGN-004: WHERE `suite_id` includes FROST, each selected signer node shall generate one fresh nonce pair in Round 1.

REQ-SIGN-005: The signer node shall derive each nonce pair from fresh OS randomness combined with its key share per RFC 9591.

REQ-SIGN-006: WHEN a signer node generates a nonce pair, the signer node shall keep the nonce pair only in process memory.
- Why: a stored nonce pair is never read after a restart. A rolled back disk could bring a used one back. See D12.

REQ-SIGN-007: The signer node shall record `session_id`, generation ID, expiry timestamp, and state `COMMITTED` in local storage for each nonce pair.

REQ-SIGN-008: WHEN local storage commits the session record, the signer node shall return only its public commit pair to the coordinator.

REQ-SIGN-009: WHILE a key group has 100 active nonce pairs, the signer node shall reject new Round 1 requests for that key group.

REQ-SIGN-010: WHEN the coordinator collects `t` valid commit pairs, the coordinator shall sort them by ascending participant ID.

REQ-SIGN-011: The coordinator shall send `session_id`, `key_id`, generation ID, `suite_id`, sorted commit list, `message_digest`, and `approval_tokens` to each selected signer node.

REQ-SIGN-012: WHERE `suite_id` includes FROST, WHEN a signer node receives a Round 2 request, the signer node shall check that the commit list contains `t` entries.

REQ-SIGN-013: IF the commit list contains duplicate participant IDs or unsorted entries, THEN the signer node shall reject the request.

REQ-SIGN-014: IF the signer node's own commit pair is absent from the commit list, THEN the signer node shall reject the request.

REQ-SIGN-015: WHERE `suite_id` includes FROST, WHEN a signer node receives a Round 2 request, the signer node shall check that `session_id` exists with state `COMMITTED`.

REQ-SIGN-016: WHERE `suite_id` includes FROST, IF `session_id` is absent, expired, or not in state `COMMITTED`, THEN the signer node shall reject the request.

REQ-SIGN-017: WHEN all checks and token verifications pass, the signer node shall set the session state to `CONSUMED` in local storage and sync disk.

REQ-SIGN-018: IF that storage transaction or its disk sync fails, THEN the signer node shall abort the session without returning any signature share.

REQ-SIGN-019: WHEN that storage transaction succeeds, the signer node shall compute its FROST signature share per RFC 9591 Section 5.2.

REQ-SIGN-020: WHEN FROST computation finishes, the signer node shall zeroize the nonce pair in RAM immediately.

REQ-SIGN-021: WHERE `suite_id` equals `PQ-QUORUM-MLDSA65-v1`, each selected signer node shall execute a single signing round after token verification.

REQ-SIGN-022: WHERE `suite_id` equals `PQ-QUORUM-MLDSA65-v1`, each signer node shall sign a domain-separated payload binding `suite_id`, `key_id`, and `message_digest`.

REQ-SIGN-023: WHERE `suite_id` equals `HYBRID-FROST-ED25519-MLDSA65-v1`, each signer node shall bind both signatures to one domain prefix and `session_id`.

REQ-SIGN-024: WHEN the coordinator receives all `t` responses, the coordinator shall verify every ML-DSA-65 signature and aggregate any FROST shares.

REQ-SIGN-025: WHEN aggregation succeeds, the coordinator shall verify the final signature or hybrid signature against `group_key` before returning it.

REQ-SIGN-026: IF either component of a hybrid signature fails verification, THEN the coordinator shall abort the session.

REQ-SIGN-027: IF a signing session expires before completion, THEN each signer node shall zeroize the nonce pair and close the session record.

REQ-SIGN-028: WHERE `suite_id` equals `FROST-ED25519-SHA512-v1`, each signer node shall sign the `message_digest` bytes without a prefix.
- Why: a standard Ed25519 verifier can then check the signature. The Ed25519 half of a hybrid signature covers the prefixed payload, so it does not verify against the bare digest.

REQ-SIGN-029: IF `message_digest` is empty, THEN the coordinator shall reject the request.

REQ-SIGN-030: IF a commit list contains a participant ID outside the key group, THEN the signer node shall reject the request.

REQ-SIGN-031: IF a Round 1 request repeats a `session_id` in local storage, THEN the signer node shall reject the request without changing the nonce pair.

REQ-SIGN-032: The signer node shall consume the session, count the request, record every token, and append the audit record in one storage transaction.
- Why: these actions must succeed or fail together. A crash between them can burn a token or permit a replay.

REQ-SIGN-033: WHEN a signer node starts, the signer node shall close every `COMMITTED` session record before it accepts a request.
- Why: the nonce pair of such a record is lost with the process memory.

REQ-SIGN-034: IF the requested generation is neither `ACTIVE` nor `RETIRED`, or is not that of the nonce pair, THEN the signer node shall reject the request.

REQ-SIGN-035: WHILE a key group has fewer than 100 active nonce pairs, the signer node shall accept valid Round 1 requests for that key group.

REQ-SIGN-036: IF fewer than `t` signer nodes answer Round 1 before the session timeout, THEN the coordinator shall return `ERR_SIGNERS_UNAVAILABLE`.

REQ-SIGN-037: WHEN a session fails, the coordinator shall state in the `token_consumed` error field whether its records keep the tokens as consumed.
- Why: a failure after the start of Round 2 usually consumes the approval tokens, and the caller then needs new ones. REQ-AUTH-035 defines the exception.

REQ-SIGN-038: The coordinator shall store each released signature under its `key_id` and each token `iss` and `jti` pair until the last token expires.

REQ-SIGN-039: WHEN an authorized client requests a stored signature by `key_id`, `iss`, and `jti`, the coordinator shall return the stored signature.
- Why: a client that loses the response cannot send the same token again. See REQ-AUTH-009.

REQ-SIGN-040: The signer node shall change a session from `COMMITTED` to `CONSUMED` only if exactly one record changes.
- Why: two concurrent Round 2 requests for one session must not both obtain a signature share.

REQ-SIGN-041: WHERE `suite_id` equals `PQ-QUORUM-MLDSA65-v1`, the signer node shall record the `session_id` of each Round 2 request and reject a repeated one.

REQ-SIGN-042: The signer node shall check a Round 2 request in the order of Section 12.3.
- Why: a fixed order gives one deterministic error code for each fault.

REQ-SIGN-043: IF `message_digest` is longer than 1024 bytes, THEN the receiving component shall reject the request.
- Why: assumption: 1024 bytes is a proposal. A caller hashes a longer message.

REQ-SIGN-044: IF a signing request contains more than 8 approval tokens, THEN the receiving component shall reject the request.

REQ-SIGN-045: WHEN a client closes its connection during a session, the coordinator shall complete the session and store its result.

REQ-SIGN-046: WHILE a client has 256 open sessions, the coordinator shall reject a new session of that client.
- Why: with one limit for all clients, slow sessions of one client blocked every other client.
- Why: assumption: 256 is a proposal, and the operator can configure another limit. A closed connection does not end its session, so connection limits do not limit sessions.

REQ-SIGN-047: IF one signer node fails in a signing session while another answers correctly, THEN the coordinator shall ask the failed node last for one hour.
- Why: with a fixed rotation, `t` minus 1 malicious signer nodes can spoil every session of a group with `n` equal to `2t` minus 1.
- Why: the coordinator does not exclude the node, so a group without a replacement can still sign.

REQ-SIGN-051: The coordinator shall record failed signer nodes separately for each key group.
- Why: a client can cause failures in its own key group. With one record, they moved healthy signer nodes to the end for every key group.

REQ-SIGN-048: IF a signer node returns an invalid commit pair in Round 1, THEN the coordinator shall replace that signer node before Round 2.

REQ-SIGN-049: WHEN a signer node receives an abort request for an open session, the signer node shall zeroize the nonce pair and close the session record.

REQ-SIGN-050: IF a signing session fails after Round 1, THEN the coordinator shall send an abort request to each signer node that returned a commit pair.
- Why: a session that fails before Round 2 would keep its nonce pair for 30 seconds, and a client with invalid tokens could use up all 100.
- Why: every honest signer node rejects a commit list with an invalid point. The session would fail after its tokens are used up.

---

## 8. Independent Authorization Verification

REQ-AUTH-001: Each signer node shall hold a locally pinned list of trusted issuer public keys for approval tokens.

REQ-AUTH-002: Each signer node shall accept the JWS `alg` value `ML-DSA-65` per RFC 9964, and the values `EdDSA` and `Ed25519` per RFC 8037 and RFC 9864.

REQ-AUTH-003: WHERE `suite_id` includes ML-DSA, each signer node shall reject classical-only approval tokens.

REQ-AUTH-004: WHEN a signer node receives a signing request, the signer node shall verify every approval token signature before deleting nonces.

REQ-AUTH-005: The signer node shall check that approval token `key_id` and `suite_id` match the requested key group.

REQ-AUTH-006: The signer node shall check that approval token `digest` matches `message_digest` byte for byte.

REQ-AUTH-007: The signer node shall check that approval token `exp` is greater than the local UTC clock.

REQ-AUTH-008: The signer node shall record the `iss` and `jti` pair of each consumed approval token in local storage until token expiry.

REQ-AUTH-009: IF an approval token fails any check or repeats a recorded `iss` and `jti` pair, THEN the signer node shall reject the request.

REQ-AUTH-010: WHERE a key group defines a signing rate limit, each signer node shall enforce that limit locally before signing.

REQ-AUTH-011: IF the JWS `alg` header differs from the algorithm pinned for that issuer key, THEN the signer node shall reject the token.

REQ-AUTH-012: IF the token `aud` claim differs from the service name of the policy, THEN the signer node shall reject the token.
- Why: assumption: a token for a test deployment must not work in production.

REQ-AUTH-013: IF the token `exp` claim exceeds the local UTC clock by more than the maximum token lifetime, THEN the signer node shall reject the token.
- Why: without this limit the stored token list has no maximum size.

REQ-AUTH-014: WHEN the coordinator starts Round 2, the coordinator shall record the `key_id`, `iss`, and `jti` of each token as consumed until 24 hours after token expiry.
- Why: the clock of a host can move back. A deleted record would then permit a second use of the token.

REQ-AUTH-015: IF a signing request repeats a consumed `iss` and `jti` pair of its `key_id`, THEN the coordinator shall return `ERR_AUTH_TOKEN_REPLAYED` without contacting a signer node.
- Why: each signer node knows only the tokens that it saw. In a 2-of-5 group, a second quorum can contain none of the first signer nodes.
- Why: the coordinator holds no approver key and cannot verify a token. A forged token for one key group must not block a real token of another one.

REQ-AUTH-016: Each signer node shall read signing rate limits only from its local configuration.
- Why: a malicious coordinator must not be able to raise a limit.

REQ-AUTH-017: WHEN the rate limit window ends, the signer node shall accept valid signing requests again.

REQ-AUTH-018: The coordinator shall hold a pinned list that maps each client certificate fingerprint to its permitted operations and `key_id` values.

REQ-AUTH-019: IF a client requests an operation or a `key_id` outside its list entry, THEN the coordinator shall return `ERR_CLIENT_FORBIDDEN`.
- Why: revision 1 let every client with a valid certificate create and refresh key groups.

REQ-AUTH-020: Each signer node shall hold in its local configuration the required approval count and the permitted approvers of each key group.
- Why: a malicious coordinator must not be able to lower the count or add an approver.

REQ-AUTH-021: IF valid tokens come from fewer distinct approvers than the required approval count, THEN the signer node shall reject the request.
- Why: with one approver, one stolen approval key can authorize any signature, for any number of signer nodes.

REQ-AUTH-022: The signer node shall count at most one approval token for each approver.

REQ-AUTH-023: IF a signer node has no approval configuration for a key group, THEN the signer node shall reject every signing request for that key group.

REQ-AUTH-024: IF the required approval count exceeds 8 or the number of approvers, or is 0, THEN the signer node shall reject the policy file.

REQ-AUTH-025: IF two permitted approvers have the same public key, THEN the signer node shall reject the policy file.
- Why: REQ-ARCH-028 and REQ-ARCH-029 define what follows at a reload and at startup.

REQ-AUTH-026: The signer node shall use a maximum token lifetime of 86400 seconds, unless its local configuration sets another value for the key group.
- Why: several approvers in different time zones need time to approve.

REQ-AUTH-027: IF an approval token lacks a claim from Section 8.1, THEN the signer node shall reject the token.

REQ-AUTH-028: IF the token `iat` claim exceeds the local UTC clock by more than 60 seconds, THEN the signer node shall reject the token.
- Why: a token from the future would pass the check of REQ-BKP-007.

REQ-AUTH-029: IF a token contains `crit`, a repeated member name, or invalid base64url text, THEN the signer node shall reject the token.
- Why: two parsers must not read different values from one token.

REQ-AUTH-030: The signer node shall ignore token claims that Section 8.1 does not list.
- Why: existing token issuers add their own claims.

REQ-AUTH-031: Each signer node shall include the SHA-512 hash of its approval policy in its signed key status.
- Why: a signer node with a different approver list is then visible. See REQ-TOOL-009.

REQ-AUTH-032: IF a token does not cover the signing request or is expired, THEN the coordinator shall return `ERR_AUTH_TOKEN_INVALID` before Round 1.
- A token covers a request if its `key_id`, `suite_id`, and `digest` claims are equal to the values of the request.
- Why: a mistake in a request then uses up no token.

REQ-AUTH-033: IF the time from `iat` to `exp` is not positive or exceeds the maximum token lifetime, THEN the signer node shall reject the token.
- Why: a comparison with the clock alone accepts a token near the end of a longer lifetime.

REQ-AUTH-034: IF a post-quantum policy names fewer ML-DSA-65 approvers than the required approval count, THEN the signer node shall reject the policy file.
- Why: only ML-DSA-65 tokens count for these suites, so nobody could ever approve a signature.

REQ-AUTH-035: IF each signer node of Round 2 refuses the tokens before their use, THEN the coordinator shall delete the consumed records of that session.
- These refusals are `ERR_AUTH_TOKEN_INVALID`, `ERR_AUTH_TOKEN_CLASSICAL_DISALLOWED`, `ERR_APPROVALS_INSUFFICIENT`, and `ERR_RATE_LIMIT_EXCEEDED`. After any other answer, or without an answer, the records stay.
- Why: the coordinator cannot verify a token. A client that knew the next `iss` and `jti` pair could block the real token with a forged one.
- Why: at least one signer node of each quorum is honest. It made no signature, so no complete signature exists.

REQ-AUTH-036: IF a token has an `iat` more than 60 seconds ahead or a wrong lifetime, THEN the coordinator shall return `ERR_AUTH_TOKEN_INVALID` before Round 1.
- A lifetime is wrong if the time from `iat` to `exp` is not positive, or exceeds the configured maximum. The default maximum is 30 days.
- Why: a forged token with a late `exp` stayed in the storage of the coordinator without an end.

REQ-AUTH-037: IF two tokens of a signing request have the same `iss` and `jti`, THEN the coordinator shall return `ERR_AUTH_TOKEN_REPLAYED` before Round 1.
- Why: the signer nodes refuse such a request, and the session would use up the token.

### 8.1 Approval Token Claims

| Claim | Type | Check |
| :--- | :--- | :--- |
| `iss` | string, 1 to 128 bytes | Selects the pinned approver key. REQ-AUTH-022 |
| `aud` | string | REQ-AUTH-012 |
| `jti` | string, 1 to 128 bytes | REQ-AUTH-008, REQ-AUTH-009, REQ-AUTH-015 |
| `iat` | integer, Unix seconds | REQ-AUTH-028, REQ-BKP-007 |
| `exp` | integer, Unix seconds | REQ-AUTH-007, REQ-AUTH-013 |
| `key_id`, `suite_id` | string | REQ-AUTH-005 |
| `digest` | lowercase hexadecimal string | REQ-AUTH-006 |

Each token uses the JWS Compact Serialization of RFC 7515. Any system that holds a pinned approver key can issue a token.
The tool `smpc-approve` is the reference issuer.

---

## 9. Proactive Share Refresh

REQ-REFR-001: WHERE `suite_id` includes FROST, the system shall run proactive share refresh without changing `group_key`, `t`, or `n`.

REQ-REFR-002: WHEN a refresh session starts, each signer node shall run Pedersen DKG with a zero constant polynomial term.

REQ-REFR-003: Each signer node shall encapsulate refresh peer shares with hybrid X25519 plus ML-KEM-768 per REQ-DKG-011 through REQ-DKG-013.

REQ-REFR-004: WHEN a signer node receives a peer refresh package, the signer node shall verify that the package contains exactly `t` minus 1 commitments.

REQ-REFR-005: IF a refresh package contains any other number of commitments, THEN the signer node shall abort the refresh session.

REQ-REFR-006: WHEN all refresh shares pass verification, each signer node shall add the delta share to its current key share.

REQ-REFR-007: Each signer node shall verify that the updated key share matches its updated verifying share before saving.

REQ-REFR-008: WHEN a signer node verifies `n` matching confirmations, the signer node shall make the new share `ACTIVE` and the former one `RETIRED` in one transaction.

REQ-REFR-009: WHILE a refresh session is active for a key group, the coordinator and signer nodes shall reject signing requests for that group.

REQ-REFR-010: WHERE `suite_id` equals `PQ-QUORUM-MLDSA65-v1`, the coordinator shall reject proactive refresh requests and require key rotation under a new `key_id`.

REQ-REFR-011: The signer node shall insert the identity element as the constant-term commitment before it verifies a peer refresh share.
- Why: revision 1 sent the identity element, which REQ-CRYP-009 forbids. `frost-core` 3.0.0 omits it from the package and inserts it on receipt. A package therefore cannot carry a nonzero constant term.

REQ-REFR-012: WHERE `suite_id` equals `HYBRID-FROST-ED25519-MLDSA65-v1`, the refresh session shall leave every PQ key unchanged.

### 9.1 Refresh Without Key Loss

- Why: revision 1 overwrote the old share at once. If a crash leaves fewer than `t` signer nodes on each epoch, no quorum exists and the group key is lost permanently.

REQ-REFR-013: The signer node shall store the updated share with state `PENDING` beside the current share, then return a signed confirmation.

REQ-REFR-014: The coordinator shall store the `n` confirmations before it sends them to any signer node.

REQ-REFR-015: WHEN the coordinator finds a signer node with a `PENDING` share and `n` confirmations for it, the coordinator shall send those confirmations again.

REQ-REFR-016: WHEN a signer node makes an updated share active, the signer node shall return a signed activation statement.

REQ-REFR-017: The signer node shall keep each `RETIRED` share that its newest backup contains until a purge.

REQ-REFR-018: WHEN a signer node verifies `n` activation statements and `n` backup receipts for its `ACTIVE` generation, the signer node shall delete every `RETIRED` share.
- Why: a signer node that loses its disk returns with its newest backup. The other signer nodes must still hold a share from that backup.

REQ-REFR-019: The signer node shall set the `key_epoch` of a new share generation to the `key_epoch` of its base generation plus 1.
- Why: a coordinator that chose the number could block every later refresh. The first `key_epoch` is 1.

REQ-REFR-020: WHEN a refresh session ends or times out, the coordinator and the signer nodes shall accept signing requests for that key group again.

REQ-REFR-021: IF a refresh session ends after finalize, THEN the signer node shall keep its `PENDING` share until a later session finalizes.
- Why: another signer node can already hold all `n` confirmations and use the new generation.

REQ-REFR-022: IF a signer node does not hold the base generation as `ACTIVE` or `RETIRED`, THEN the signer node shall reject the refresh request.

REQ-REFR-023: IF the newest backup of a signer node does not contain the base generation, THEN the signer node shall reject the refresh request.

REQ-REFR-024: The signer node shall hold at most one `PENDING` share generation for each key group.

REQ-REFR-025: WHEN a share generation becomes `RETIRED` and the newest backup does not contain it, the signer node shall delete that share generation.
- Why: no other signer node can have purged on the basis of it. The number of old shares then grows only with operator backups.

REQ-REFR-026: The commit and purge steps shall return the stored result if the signer node already completed them.

REQ-REFR-027: Each signer node shall store the confirmations, activation statements, and backup receipts that it verified, and return them with its key status.
- Why: any coordinator can then resume an interrupted session.

REQ-REFR-028: WHEN a refresh session ends, the coordinator shall report which signer nodes still need a backup before a purge.

REQ-REFR-029: The system shall keep at least one share generation that every signer node holds and that every newest backup contains.
- Why: this is the property that prevents key loss. It starts with the first complete set of backups.

REQ-REFR-030: IF a stored statement from a signer node fails its check, THEN the coordinator shall skip that statement and use the remaining statements.
- Why: one faulty signer node could otherwise stop the repair of a key group and the tool `smpc-coordinate`.

---

## 10. Transport, Storage, and Memory Security

REQ-SEC-001: All network links between coordinator, signer nodes, and clients shall enforce TLS 1.3 with mutual authentication (mTLS).

REQ-SEC-002: All TLS 1.3 handshakes shall require hybrid post-quantum key exchange `X25519MLKEM768` per RFC 10024.

REQ-SEC-003: IF a peer offers only classical key exchange during TLS handshake, THEN the receiving node shall reject the connection.

REQ-SEC-004: Each signer node shall authenticate the coordinator using pinned client certificate SHA-512 fingerprints.

REQ-SEC-005: Each signer node shall encrypt all secrets in local storage using 256-bit AEAD (AES-256-GCM or XChaCha20-Poly1305).

REQ-SEC-006: Each signer node shall obtain its storage master key at startup from a local credential file or from an operator passphrase.
- Why: any secret store can supply the file, for example a TPM, Kubernetes, or a vault agent. THESMPC contains no code for them.

REQ-SEC-007: Each signer node shall configure local storage with `PRAGMA journal_mode = WAL`, `PRAGMA synchronous = FULL`, and `PRAGMA secure_delete = ON`.

REQ-SEC-008: Each signer node shall disable OS core dumps via `RLIMIT_CORE = 0` at process startup.

REQ-SEC-009: No component shall write plaintext key shares, PQ keys, nonces, or KEM secrets to logs, metrics, or error payloads.

REQ-SEC-010: WHEN a signer node receives `SIGTERM` or `SIGINT`, the signer node shall zeroize all secret memory buffers before exiting.

REQ-SEC-011: Each signer node shall hold a pinned list of the identity public keys of its peer signer nodes.

REQ-SEC-012: The signer node shall accept a peer package only if both its Ed25519 signature and its ML-DSA-65 signature verify.

REQ-SEC-013: The coordinator shall terminate TLS in its own process.
- Why: a proxy or CDN that terminates TLS for `thesmpc.com` removes both the client certificate and the post-quantum key exchange. Only a proxy that forwards TCP is permitted.

REQ-SEC-014: Each signer node shall bind `key_id`, the record type, and the generation ID of a share as associated data to each stored ciphertext.

REQ-SEC-015: The production deployment shall give each signer node a different storage master key and a different unlock credential.
- Why: one credential that unlocks `t` signer nodes is one trust domain.

REQ-SEC-016: The coordinator shall authenticate each signer node using pinned server certificate SHA-512 fingerprints.

REQ-SEC-017: WHEN a signer node starts, the signer node shall lock its memory against swap.

REQ-SEC-018: IF the memory lock or the core dump limit fails, THEN the signer node shall exit before it loads a secret.

REQ-SEC-019: Each component shall accept two pinned fingerprints for each peer.
- Why: this permits certificate rotation without downtime.

REQ-SEC-020: IF the credential file permits access by users outside its owner and group, THEN the signer node shall exit before it loads a secret.

REQ-SEC-021: The signer node shall derive the storage master key from a passphrase with Argon2id and the second recommended option of RFC 9106.
- Why: that option uses 3 iterations, 4 lanes, and 64 MiB of memory.

REQ-SEC-022: The signer node shall read a passphrase only from a terminal or from standard input.
- Why: other processes can read command arguments and environment variables.

REQ-SEC-023: IF the credential file is on the same storage device as local storage, THEN the signer node shall exit before it loads a secret.
- Why: a stolen disk would otherwise contain both the ciphertext and its key.

REQ-SEC-024: No component shall resume a TLS session.
- Why: a resumed session skips the certificate check, so a removed pin would stay valid.

REQ-SEC-025: The signer node shall accept two or more coordinator identities, each with its own pinned fingerprints.
- Why: `smpc-coordinate` then needs no pin of the coordinator.

REQ-SEC-026: IF the memory lock limit is less than 268435456 bytes, THEN the signer node shall exit before it loads a secret.
- Why: with a smaller limit Argon2id fails after startup. A local test with 8 MiB showed this.

REQ-SEC-027: Each server shall close a connection that does not complete its TLS handshake or its request within 10 seconds.
- Why: assumption: 10 seconds is a proposal. A stalled client must not block other clients.

REQ-SEC-028: IF local storage has a newer schema version than the binary supports, THEN the component shall exit without changing that storage.

REQ-SEC-029: WHEN a purge completes, the signer node shall truncate the SQLite WAL file.
- Why: `secure_delete` does not clear earlier WAL frames, which can contain old shares.

REQ-SEC-030: WHILE 512 connections wait for their TLS handshake, each server shall close the oldest one of the busiest address for each new connection.
- Why: a peer without a pinned certificate cannot use up the places of pinned peers. The busiest address is the one with the most waiting connections. An IPv6 network of 64 bits counts as one address.

REQ-SEC-031: Each server shall write at most one log line per second about failed TLS handshakes.

REQ-SEC-032: WHILE a pinned peer has 1024 open connections, each server shall serve no further connection of that peer.
- Why: idle connections of one client blocked the signatures of another client. Each peer has its own places, and a further connection waits up to 10 seconds for one.

REQ-SEC-033: WHEN a server starts, the server shall raise its soft limit for open files to the hard limit.
- Why: the usual soft limit of 1024 files is as small as the number of connections of one peer.

REQ-SEC-034: IF the command `smpc-signer rotate-cert` fails, THEN the local storage shall contain the same certificate and private key as before.
- Why: a certificate without its private key would stop the signer node at its next start.

REQ-SEC-035: The coordinator shall serve at most 16 requests of one client that read its storage, and at most 16 that read the signed status, at the same time.
- A further request waits for up to 10 seconds, and then the coordinator returns `ERR_SESSION_LIMIT`. A session has its own limit in REQ-SIGN-046.
- Why: such requests need no session. Hundreds of them from one client made the signatures of another client slow, or stopped them.

REQ-SEC-036: The coordinator shall disable OS core dumps via `RLIMIT_CORE = 0` before it opens its TLS private key.

### 10.1 Backup and Restore

- Why: backups are the only way to recover. If more than `n` minus `t` signer nodes lose their storage without a backup, the group key is lost permanently.

REQ-BKP-001: The command `smpc-signer backup` shall write one encrypted file with all `ACTIVE` and `RETIRED` shares, PQ keys, identity key, TLS key, and key group metadata.

REQ-BKP-002: The command `smpc-signer backup` shall encrypt each file with a new random 256-bit backup key and show that key once.
- Why: assumption: a random key resists an offline attack on a stolen file. A chosen passphrase can be weak.

REQ-BKP-003: The backup file shall contain no nonce pair.

REQ-BKP-004: WHILE the newest backup does not contain the `ACTIVE` generation of a key group, the signer node shall report `backup_required`.
- Why: a refresh or a purge needs that backup.

REQ-BKP-005: WHEN a backup for a new `key_epoch` succeeds, the signer node shall show an instruction to destroy the earlier backup files.
- Why: `t` old backup files from one epoch can reconstruct the group key, even after a refresh.

REQ-BKP-006: IF local storage already exists, THEN the command `smpc-signer restore` shall exit without changing that storage.

REQ-BKP-007: WHILE a signer node runs from a restored backup, the signer node shall reject each approval token whose `iat` is not more than 60 seconds after the restore time.
- Why: the restored signer node does not know which tokens it consumed before the loss. REQ-AUTH-028 permits an `iat` of up to 60 seconds in the future.

REQ-BKP-008: The backup file shall contain no approver, required approval count, rate limit, token lifetime, or pinned fingerprint.
- Why: an old backup would otherwise bring back a revoked approver.

REQ-BKP-009: WHILE a restored signer node has no current policy file for a key group, the signer node shall reject every request for that key group.

REQ-BKP-010: WHEN a backup succeeds, the signer node shall create a backup receipt for each key group.

REQ-BKP-011: The command `smpc-signer backup` shall run while the signer node process serves requests.

REQ-BKP-012: IF the backup key or any byte of the backup file is wrong, THEN the command `smpc-signer restore` shall exit without creating local storage.

REQ-BKP-013: WHEN a backup file contains a `RETIRED` share, the command `smpc-signer backup` shall show an instruction to replace that file after the purge.
- Why: the backup of the second refresh step contains the former share. `t` such files can reconstruct the group key after the purge.

REQ-BKP-014: The command `smpc-signer backup` shall read the complete content of a backup file in one transaction.
- Why: a certificate rotation at the same time could otherwise put two halves of different pairs into the file.

REQ-BKP-015: IF the certificate and the private key of a backup file do not match, THEN the command `smpc-signer restore` shall exit without creating local storage.

---

## 11. Immutable Audit Trail and Identifiable Abort

REQ-AUD-001: WHEN any DKG, signing, or refresh session ends, the coordinator shall write one immutable audit record.

REQ-AUD-002: Each audit record shall contain the fields that Section 12.1 defines for an audit record.

REQ-AUD-003: Each audit record shall contain the SHA-512 hash of the preceding audit record in RFC 8785 canonical form.

REQ-AUD-004: IF aggregated FROST verification fails in Round 2, THEN the coordinator shall verify each signature share against its verifying share.

REQ-AUD-005: IF any ML-DSA-65 signature fails verification, THEN the coordinator shall identify the offending participant ID immediately.

REQ-AUD-006: WHEN the coordinator identifies an invalid share or signature, the coordinator shall log that participant ID as `CHEATER_DETECTED`.

REQ-AUD-007: WHEN the coordinator detects a cheating participant, the coordinator shall return an identifiable abort error naming that participant ID.

REQ-AUD-008: The first audit record shall contain a preceding hash of 64 zero bytes.

REQ-AUD-009: WHEN a signer node consumes an approval token, the signer node shall append one local audit record in the same storage transaction.
- Why: a malicious coordinator can omit or rewrite its own chain. The signer records show each signature that a signer node helped to make.

REQ-AUD-010: WHEN a caller sends a 32-byte nonce, the signer node shall sign that nonce, its audit record count, and its newest audit hash.
- Why: without the nonce and the count, an old statement can hide later signatures.

REQ-AUD-011: The commands `smpc-signer audit export` and `smpc-coordinator audit export` shall write every audit record as one JSON line.
- Why: an auditor can then calculate the hash chain with other software.

REQ-AUD-012: The coordinator shall check its audit chain for one request at a time, in the order of arrival, with at most one waiting request of each client.
- A further request of a client waits as in REQ-SEC-035.
- Why: the work grows with the number of records. Parallel checks of one client stopped the signatures of every other client.

REQ-AUD-013: WHEN a purge or refresh request completes an interrupted refresh, its audit record shall contain the new `key_epoch`.

---

## 12. Wire Contract and Deterministic Error Codes

All endpoints run over JSON/HTTP over mTLS (`TLS 1.3 + X25519MLKEM768`). All byte fields use lowercase hexadecimal encoding.

### Coordinator Public API (`smpc-coordinator`)
| Method & Path | Operation | Request Body | Response Body |
| :--- | :--- | :--- | :--- |
| `POST /v1/keys/init` | `init` | `key_id`, `suite_id`, `t`, `n`, `signer_ids[]` | Key record |
| `POST /v1/keys/{key_id}/sign` | `sign` | `suite_id`, `message_digest`, `approval_tokens[]` | `session_id`, `suite_id`, `key_epoch`, `generation`, `signature_payload`, `participant_ids[]` |
| `POST /v1/keys/{key_id}/refresh` | `refresh` | `suite_id` | Key record and `backups_missing[]` |
| `POST /v1/keys/{key_id}/purge` | `refresh` | `suite_id` | `key_id`, `generation` |
| `GET /v1/keys/{key_id}?nonce={nonce}` | `read` | None | Key record and `signer_status[]` |
| `GET /v1/keys/{key_id}/signatures?iss={iss}&jti={jti}` | `read` | None | The stored response of the sign request |
| `GET /v1/audit/verify` | `audit` | None | `record_count`, `head_sha512`, `chain_valid` |
| `GET /v1/health` | Any listed client | None | `version`, `git_commit`, `storage_ok`, `signers_reachable` |

A key record contains `key_id`, `suite_id`, `t`, `n`, `key_epoch`, `generation`, `group_key`, `verifying_shares{}`, `policy_hash`, `confirmations[]`, and `activations[]`.
The optional `nonce` has 32 bytes. If it is present, the coordinator adds the signed key status of each reachable signer node.
A client cannot check `key_epoch` and `generation` of a signature, `participant_ids` of a FROST signature, the health response, or the named participant of an error. These values depend on the coordinator.

### Signer Internal API (`smpc-signer`)
| Method & Path | Purpose |
| :--- | :--- |
| `POST /internal/init/round1` | Create the FROST polynomial, the KEM key, and the ML-DSA-65 key that the suite needs. Return the Round 1 envelope. |
| `POST /internal/init/round2` | Verify and store the `n` Round 1 envelopes. Return one share envelope for each peer. |
| `POST /internal/init/finalize` | Decrypt and verify the peer shares, persist the result as `PENDING`, and return a confirmation. |
| `POST /internal/init/commit` | Verify `n` confirmations, set the key group to `ACTIVE`, and return an activation statement. |
| `POST /internal/sign/round1` | Create a nonce pair in memory, persist the `COMMITTED` session record, and return `(D_i, E_i)`. |
| `POST /internal/sign/round2` | Verify `approval_tokens`, consume and `fsync` the session, and return FROST `z_i`, the ML-DSA-65 signature, or both. A PQ-only suite calls only this endpoint. |
| `POST /internal/sign/abort` | Delete the nonce pair of a failed session. A repeated request changes nothing. |
| `POST /internal/refresh/round1` | Create the zero-constant polynomial and the KEM key. Return the Round 1 envelope with `t` minus 1 commitments. |
| `POST /internal/refresh/round2` | Verify and store the `n` Round 1 envelopes. Return one share envelope for each peer. |
| `POST /internal/refresh/finalize` | Add the verified delta shares, persist the new share as `PENDING`, and return a confirmation. |
| `POST /internal/refresh/commit` | Verify `n` confirmations, make the new share `ACTIVE`, and return an activation statement. |
| `POST /internal/refresh/purge` | Verify `n` activation statements and `n` backup receipts, then delete every `RETIRED` share. |
| `GET /internal/keys/{key_id}?nonce={nonce}` | Return the signed key status, the public key package of each held generation, and the stored records. |
| `GET /internal/audit/head?nonce={nonce}` | Return the signed head of the local audit chain. |
| `GET /internal/health` | Test one write to the storage. Return `version`, `git_commit`, `storage_ok`, and `backup_required`. |

### 12.1 Canonical Encodings

All integers are unsigned and big-endian. `LP(x)` is the 4-byte length of `x`, then `x`. `+` joins bytes. A participant ID has 2 bytes. A `session_id` has 32 bytes.

| Object | Suite | Encoding |
| :--- | :--- | :--- |
| `group_key` | FROST | 32-byte compressed Ed25519 point |
| `group_key` | PQ quorum | `t` (2 bytes) `+` `n` (2 bytes) `+` `n` entries of participant ID and 1952-byte ML-DSA-65 public key, ascending |
| `group_key` | Hybrid | FROST `group_key` `+` PQ quorum `group_key` |
| Signing payload | FROST | `message_digest` |
| Signing payload | PQ quorum | `"THESMPC-v1.1-sign"` `+` `LP(suite_id)` `+` `LP(key_id)` `+` `LP(message_digest)` |
| Signing payload | Hybrid | PQ quorum signing payload with the hybrid `suite_id` `+` `LP(session_id)` |
| `signature_payload` | FROST | 64-byte RFC 8032 signature |
| `signature_payload` | PQ quorum | `t` (2 bytes) `+` `t` entries of participant ID and 3309-byte ML-DSA-65 signature, ascending |
| `verifying_shares` entry | FROST | 32-byte compressed Ed25519 point |
| `verifying_shares` entry | PQ quorum | 1952-byte ML-DSA-65 public key |
| `verifying_shares` entry | Hybrid | 32-byte point `+` 1952-byte public key |
| `signature_payload` | Hybrid | `session_id` `+` 64-byte Ed25519 signature `+` PQ quorum `signature_payload` |

The FIPS 204 context string is empty. The hybrid Ed25519 and ML-DSA-65 signatures cover the same signing payload.
The largest hybrid `signature_payload` (`t` of 15) has 49763 bytes, or 99526 hexadecimal characters. It fits the limit in REQ-CRYP-005.

An audit record contains `record_index`, `prev_sha512`, `session_id`, `session_type`, `key_id`, `suite_id`, `key_epoch`, `participant_ids`, `message_digest`, `approvals`, `outcome`, `offending_participants`, and a UTC `timestamp`.
The first `record_index` is 1, so the newest one equals the number of records.
`approvals` lists the `iss` and `jti` pair of each token. `message_digest` and `approvals` are `null` for DKG and refresh sessions.
`session_type` is `init`, `sign`, `refresh`, or `purge`. A purge has no session, so its `session_id` is `null`.
`outcome` is `COMPLETED`, `CHEATER_DETECTED`, `DISPUTED`, or the error code. After a crash of the coordinator, its next start writes `INTERRUPTED` for each open session. `offending_participants` names one cheater, or the accuser and the accused.
`key_epoch` is `null` if a create session fails. `participant_ids` is empty if a signing session ends before Round 2.
A signer node writes its own records with `record_index`, `prev_sha512`, `session_id`, `key_id`, `suite_id`, `key_epoch`, `generation`, `participant_id`, `message_digest`, `approvals`, and a UTC `timestamp`.
A signer record has no outcome, because the signer node writes it before it returns its signature share.

**Envelope.** The signed bytes are `"THESMPC-v1.1-envelope"` `+` `LP(type)` `+` `session_id` `+` `LP(key_id)` `+` `LP(suite_id)` `+` policy hash `+` sender (2 bytes) `+` receiver (2 bytes, 0 for all) `+` base generation ID (64 bytes, zero if none) `+` `LP(body)`.
Both identity signatures cover these bytes. A field that a type does not use contains zero bytes or an empty text.
`receipt` and `status` do not use `session_id` and the base generation. `audit-head` uses only its type, its body, and the zero receiver.

| `type` | Body |
| :--- | :--- |
| `round1` | `LP(commitments)` `+` `LP(proof of knowledge)` `+` `LP(X25519 public key)` `+` `LP(ML-KEM-768 public key)` `+` `LP(ML-DSA-65 public key)`. An unused field is empty. |
| `share` | Ephemeral X25519 public key (32 bytes) `+` ML-KEM-768 ciphertext (1088 bytes) `+` AES-256-GCM nonce (12 bytes) `+` ciphertext and tag (48 bytes) |
| `confirmation` | `key_epoch` (8 bytes) `+` SHA-512 of `group_key` `+` SHA-512 of the public key package `+` transcript hash |
| `activation` | The same body as the confirmation |
| `complaint` | Accused participant ID (2 bytes) `+` SHA-512 of the signed bytes of the bad share envelope |
| `receipt` | Number of generations (2 bytes) `+` each generation ID in ascending order |
| `status` | Caller nonce (32 bytes) `+` approval policy hash `+` number of held generations (2 bytes) `+` for each one: generation ID, `key_epoch` (8 bytes), state (1 byte), backup flag (1 byte) |
| `audit-head` | Caller nonce (32 bytes) `+` record count (8 bytes) `+` newest audit hash |

| Hash | Input of SHA-512 |
| :--- | :--- |
| Transcript hash | `"THESMPC-v1.1-transcript"` `+` for each participant in ascending order: `LP(signed bytes of its Round 1 envelope)` |
| Public key package | `"THESMPC-v1.1-package"` `+` `t` (2 bytes) `+` `n` (2 bytes) `+` for each participant: ID and `verifying_shares` entry |
| Policy hash | `"THESMPC-v1.1-policy"` `+` `LP(key_id)` `+` `LP(suite_id)` `+` `t` (2 bytes) `+` `n` (2 bytes) `+` for each participant: ID, Ed25519 public key, ML-DSA-65 public key |
| Approval policy hash | `"THESMPC-v1.1-approvals"` `+` required count (2 bytes) `+` maximum lifetime (8 bytes) `+` rate limit count (4 bytes) and window (4 bytes, zero if none) `+` `LP(aud)` `+` for each approver by ascending `iss`: `LP(iss)` `+` `LP(alg)` `+` `LP(public key)` |

The HKDF info input and the AES-256-GCM associated data of a share are `"THESMPC-v1.1-share"` `+` `session_id` `+` sender `+` receiver `+` ephemeral X25519 public key `+` receiver X25519 public key `+` ML-KEM-768 ciphertext.
The HKDF input key is the ML-KEM-768 secret `+` the X25519 secret. The salt is empty.

### 12.2 Open Tools

The crate `smpc-tools` contains three command-line tools.

REQ-TOOL-001: The tool `smpc-verify` shall verify a `signature_payload` against a `group_key` and a `message_digest` without a network connection.
- Why: a signature must stay verifiable without any service.

REQ-TOOL-002: The tool `smpc-verify` shall exit with status 0 only for a valid signature.

REQ-TOOL-003: The tool `smpc-approve` shall show the `key_id`, `suite_id`, and `message_digest`, then ask for confirmation before it signs a token.

REQ-TOOL-004: The tool `smpc-approve` shall store its approver key encrypted under a passphrase per REQ-SEC-021.

REQ-TOOL-005: The tool `smpc-coordinate` shall run one signing session with `t` signer nodes and print the signature.
- Why: a customer can sign while the coordinator is not available.

REQ-TOOL-006: The tool `smpc-coordinate` shall open no listening socket.

REQ-TOOL-007: The tool `smpc-coordinate` shall verify the signature against `group_key` before it prints the signature.

REQ-TOOL-008: The command `smpc-verify group-key` shall accept a key record only if its `n` confirmations and `n` activation statements match the roster of the caller.
- Why: the tool calculates the policy hash from the `suite_id`, `t`, and roster of the caller, never from the response.

REQ-TOOL-009: IF two signer nodes report different approval policy hashes, THEN the command `smpc-verify status` shall exit with a nonzero status.

REQ-TOOL-010: The command `smpc-approve sign --file` shall calculate the SHA-512 hash of a local file and show it as the `message_digest`.
- Why: an approver can then check what the approval covers.

REQ-TOOL-011: The client SDK shall verify each signature and key record against keys that its caller pinned, before it returns them.

REQ-TOOL-012: IF no verification library or tool is present, THEN the client SDK shall raise an error instead of an unverified result.

REQ-TOOL-013: The client SDK shall check the pinned coordinator fingerprint on every new connection before it sends a request.

REQ-TOOL-014: WHERE the operator uses the option `--without`, the tool `smpc-coordinate` shall send no request to the named signer node.

REQ-TOOL-015: IF a field beside a signature has a wrong form or contradicts the signature, THEN the client SDK shall raise an error.
- Why: a program could otherwise record a session or a participant that the signature does not contain.

REQ-TOOL-017: IF a suite name is unknown, THEN `smpc-verify` and `smpc-approve` shall print the three valid names.

REQ-TOOL-018: The help text of each command that asks for a secret shall describe its lines on standard input.

REQ-TOOL-016: The client SDK shall accept exactly the policy files that a signer node accepts, and calculate the same policy hash.
- Why: a different reading of one file makes a correct key record look false, or a wrong policy look good.

### 12.3 Order of Checks for a Round 2 Signing Request

1. Body size and request format.
2. Policy, suite, key group state, and generation.
3. Session state (FROST suites) or repeated `session_id` (PQ-only suite).
4. Each approval token: format, `iss`, `alg`, signature, `aud`, `key_id`, `suite_id`, `digest`, `exp`, lifetime, `iat`, and earlier use.
5. Number of distinct approvers.
6. Commit list (FROST suites).
7. Rate limit, in the same storage transaction that consumes the session.

### Deterministic Error Codes
Every error response shall return the HTTP status below with JSON `{"error_code": "<CODE>", "session_id": null | "...", "offending_participant": null | <id>, "disputed_participants": [], "token_consumed": true | false}` using only these codes:

| Code | HTTP | Returned for |
| :--- | :--- | :--- |
| `ERR_INVALID_PARAMS` | 400 | REQ-ARCH-007, 008, 010, 014, REQ-CRYP-003 (no `suite_id`), REQ-SIGN-012 to 014, 029, 030, 043, 044 |
| `ERR_UNKNOWN_SUITE` | 400 | REQ-CRYP-003 |
| `ERR_PAYLOAD_TOO_LARGE` | 413 | REQ-CRYP-005, 016 |
| `ERR_AUTH_TOKEN_INVALID` | 403 | REQ-AUTH-004 to 007, 011 to 013, 027 to 029, 032, 033, 036, REQ-BKP-007 |
| `ERR_AUTH_TOKEN_REPLAYED` | 409 | REQ-AUTH-009, 015, 037 |
| `ERR_AUTH_TOKEN_CLASSICAL_DISALLOWED` | 403 | REQ-AUTH-003 |
| `ERR_RATE_LIMIT_EXCEEDED` | 429 | REQ-AUTH-010 |
| `ERR_NONCE_STATE_INVALID` | 409 | REQ-SIGN-016, 031, 040, 041 |
| `ERR_NONCE_POOL_EXHAUSTED` | 503 | REQ-SIGN-009 |
| `ERR_STORAGE_SYNC_FAILED` | 500 | REQ-SIGN-018 |
| `ERR_REFRESH_ACTIVE` | 409 | REQ-REFR-009 |
| `ERR_REFRESH_UNSUPPORTED` | 400 | REQ-REFR-010 |
| `ERR_REFRESH_ABORTED` | 502 | REQ-REFR-005, 007, REQ-DKG-009, 016, 027, 029, 043, 046 in a refresh session |
| `ERR_BACKUP_REQUIRED` | 409 | REQ-REFR-018, 023 |
| `ERR_SESSION_TIMEOUT` | 504 | REQ-SIGN-003 |
| `ERR_SESSION_LIMIT` | 429 | REQ-DKG-044, 045, REQ-SIGN-046, REQ-SEC-035, REQ-AUD-012 |
| `ERR_CHEATER_DETECTED` | 502 | REQ-AUD-007, REQ-SIGN-026 |
| `ERR_CLIENT_FORBIDDEN` | 403 | REQ-AUTH-019 |
| `ERR_APPROVALS_INSUFFICIENT` | 403 | REQ-AUTH-021, 023 |
| `ERR_POLICY_MISMATCH` | 409 | REQ-ARCH-024 to 026, REQ-BKP-009 |
| `ERR_KEY_NOT_FOUND` | 404 | Unknown `key_id` |
| `ERR_KEY_EXISTS` | 409 | REQ-ARCH-012, 013 |
| `ERR_KEY_NOT_ACTIVE` | 409 | REQ-DKG-034 |
| `ERR_EPOCH_MISMATCH` | 409 | REQ-SIGN-034, REQ-REFR-022 |
| `ERR_SIGNATURE_NOT_FOUND` | 404 | REQ-SIGN-039, unknown or expired `jti` |
| `ERR_SIGNERS_UNAVAILABLE` | 503 | REQ-SIGN-036, and an unreachable signer node in a create, refresh, or purge request |
| `ERR_DKG_ABORTED` | 502 | REQ-DKG-009, 016, 019, 024, 027, 029, 032, 040, 041, 043, 046, 049 in a create session |
| `ERR_INTERNAL` | 500 | Any other fault, with no internal detail |

`disputed_participants` names the accuser and the accused of REQ-DKG-035. `offending_participant` names one participant only when the evidence proves its fault.
An error of a signer node that names another participant is an accusation, not a proof. The coordinator reports both as `disputed_participants`.

---

## 13. Conformance and Adversarial Verification

REQ-TEST-001: The Rust test suite shall pass all official RFC 9591 Section E.1 test vectors for `FROST-ED25519-SHA512-v1`.

REQ-TEST-002: The Rust test suite shall pass official NIST ACVP test vectors for ML-KEM-768 and ML-DSA-65 as Section 13.4 assigns them.

REQ-TEST-003: The Python verification suite shall verify every produced Ed25519 and ML-DSA-65 signature using independent cryptographic libraries.

REQ-TEST-004: The verification suite shall assert that no subset of `t` minus 1 signer nodes produces a valid signature, for every subset of each tested group.

REQ-TEST-005: The verification suite shall inject a corrupted FROST share and assert `ERR_CHEATER_DETECTED` with exact participant attribution.

REQ-TEST-006: The verification suite shall inject a corrupted ML-DSA-65 signature in hybrid mode and assert full session abort with exact attribution.

REQ-TEST-007: The verification suite shall replay a Round 2 request and assert `ERR_NONCE_STATE_INVALID` with zero second share emitted.

REQ-TEST-008: The verification suite shall kill a signer process immediately after it consumes a session and assert zero nonce reuse after restart.

REQ-TEST-009: The verification suite shall tamper with one byte of `approval_token` digest and assert `ERR_AUTH_TOKEN_INVALID` on every honest signer.

REQ-TEST-010: The verification suite shall replay a valid `approval_token` with the same `jti` and assert `ERR_AUTH_TOKEN_REPLAYED`.

REQ-TEST-011: The verification suite shall open a classical-only TLS 1.3 handshake and assert immediate connection rejection.

REQ-TEST-012: The verification suite shall execute proactive share refresh and assert that shares of two generations do not combine into a valid signature.

REQ-TEST-013: The verification suite shall verify `GET /v1/audit/verify` reports valid SHA-512 hash chains across all sessions.

### 13.1 Tests Added in Revision 2

REQ-TEST-014: The test suite shall supply the malicious signer node, the malicious coordinator, and the crash points that this section uses.
- Why: the malicious parties are an independent Python implementation of this document. They also find a mistake that the shared Rust code makes on both sides. REQ-LANG-014 applies to the client SDK only.

REQ-TEST-015: The verification suite shall substitute one peer KEM key in the coordinator and assert that every honest signer node aborts the DKG session.

REQ-TEST-016: The verification suite shall send different Round 1 packages to different signer nodes and assert that no key group becomes `ACTIVE`.

REQ-TEST-017: The verification suite shall kill each signer node at each refresh step and assert that every subset of `t` signer nodes signs after restart.

REQ-TEST-018: The verification suite shall restore a signer disk image that contains a `COMMITTED` session record and assert that Round 2 returns `ERR_NONCE_STATE_INVALID`.

REQ-TEST-019: The verification suite shall send two concurrent requests with one `jti` and assert that exactly one signature results.

REQ-TEST-020: The verification suite shall repeat a used token in a 2-of-5 group whose first quorum is offline, and assert `ERR_AUTH_TOKEN_REPLAYED`.

REQ-TEST-021: The verification suite shall create, sign with, and refresh a hybrid group with `t` and `n` of 15.

REQ-TEST-022: The verification suite shall exceed each limit in this document, assert the rejection, and then assert that a valid request succeeds.

REQ-TEST-023: The verification suite shall call each endpoint with a client certificate that lacks permission and assert `ERR_CLIENT_FORBIDDEN`.

### 13.2 Tests Added in Revision 3

REQ-TEST-024: The verification suite shall block all network access except between coordinator and signer nodes, then create a key group and sign.

REQ-TEST-025: The verification suite shall set a required approval count of 2 and assert that one token returns `ERR_APPROVALS_INSUFFICIENT`.

REQ-TEST-026: The verification suite shall send two tokens from one approver and assert `ERR_APPROVALS_INSUFFICIENT`.

REQ-TEST-027: The verification suite shall send tokens from two distinct approvers and assert a valid signature.

REQ-TEST-028: The verification suite shall delete the storage of one signer node, restore its backup, and assert a valid signature that includes that signer node.

REQ-TEST-029: The verification suite shall send a token with an `iat` of 60 seconds after the restore time to the restored signer node and assert `ERR_AUTH_TOKEN_INVALID`.

REQ-TEST-030: The verification suite shall stop the coordinator and assert that `smpc-coordinate` produces a valid signature.

REQ-TEST-031: The verification suite shall change one byte in each field of a valid signature and assert that `smpc-verify` rejects every changed copy.

### 13.3 Tests Added in Revision 4

REQ-TEST-032: The test suite shall execute the share generation rules in every reachable state of a 2-of-2 and a 2-of-3 group and assert REQ-REFR-029.
- Why: the events are crash, partial delivery, repeated sessions, backup, and disk loss with restore. A larger group gets long random runs.

REQ-TEST-033: The verification suite shall send a changed `t` or roster from the coordinator and assert `ERR_POLICY_MISMATCH` on every signer node.
- Why: no internal request carries an approval count, so the coordinator cannot change it.

REQ-TEST-034: The verification suite shall return a false `group_key` to the client and assert that `smpc-verify group-key` rejects the key record.

REQ-TEST-035: The verification suite shall withhold the commit step from one signer node and assert that the client receives no accepted key record.

REQ-TEST-036: The verification suite shall send two concurrent Round 2 requests with different digests for one session and assert at most one signature share.

REQ-TEST-037: The verification suite shall give a malicious signer node two valid Round 1 envelopes for one session and assert that no key group becomes `ACTIVE`.

REQ-TEST-038: The verification suite shall delete the storage of one signer node after a refresh, restore its newest backup, and assert a valid signature.

REQ-TEST-039: The verification suite shall request a purge before every signer node has a new backup and assert `ERR_BACKUP_REQUIRED` with no deleted share.

REQ-TEST-040: The verification suite shall restore a backup older than an approver removal and assert that the removed approver cannot authorize a signature.

REQ-TEST-041: The verification suite shall record the system calls of a signer node and assert that a disk sync precedes the Round 2 response.

REQ-TEST-042: The verification suite shall search the release binaries for crash point names and find none, and find them in the test binary.

REQ-TEST-043: The verification suite shall verify tokens, signatures, encodings, and audit chains with software that shares no code with THESMPC.

REQ-TEST-044: The verification suite shall repeat each rejected request without its defect and assert that the request succeeds.
- Why: a component that rejects everything must not pass a rejection test.

### 13.4 Assignment of NIST ACVP Vectors

| Vector set | Runs on | Reason |
| :--- | :--- | :--- |
| ML-DSA-65 key generation | `aws-lc-rs` | It accepts a seed. |
| ML-DSA-65 verification | `aws-lc-rs` | THESMPC uses only the empty context. The other contexts run through a test-only feature. |
| ML-DSA-65 signature generation | `ml-dsa` or `fips204` | `aws-lc-rs` always adds its own random value. |
| ML-KEM-768 decapsulation and key checks | `aws-lc-rs` | It accepts an expanded key and checks it at the first use. THESMPC never imports a decapsulation key. |
| ML-KEM-768 key generation and encapsulation | `ml-kem` | `aws-lc-rs` accepts no seed for them. |

REQ-LANG-016 connects both groups: each library checks the output of the other.

---

## 14. Production Readiness

REQ-OPS-001: The coordinator shall return its release version and Git commit on `GET /v1/health`.

REQ-OPS-002: Each component shall write logs as JSON lines that contain `session_id`, `key_id`, and the error code.

REQ-OPS-003: The production deployment shall disable memory snapshots and live migration for every signer host.

REQ-OPS-004: IF the production readiness audit reports an open critical or high finding, THEN the release process shall block the release.
- Why: a customer must not receive a program with a known severe fault.

REQ-OPS-005: WHILE the network round trip to each signer node is at most 60 milliseconds, the coordinator shall return signatures within 500 milliseconds on average.
- Why: a signature needs about 5 round trips, as measured. With 60 milliseconds for each one, that is 300 milliseconds. The rest is for the calculations of a busy computer.

REQ-OPS-006: The operator shall restore a lost signer node with `smpc-signer restore`, its newest backup file, and its current policy files.

REQ-OPS-007: WITHDRAWN: it named a beta label, and no version has one.

REQ-OPS-008: WITHDRAWN: together with REQ-OPS-007.

REQ-OPS-009: The release pipeline shall build each binary on two separate machines and reject the release if the SHA-512 hashes differ.
- Why: a customer can then compare a binary with the source code.

REQ-OPS-010: The release pipeline shall sign the SHA-512 hash of each release artifact and publish both.

REQ-OPS-011: The documentation shall state that THESMPC contains no FIPS 140-3 validated module.
- Why: it uses the FIPS 203 and FIPS 204 algorithms, but no laboratory has validated the code.

REQ-OPS-012: The documentation shall describe a refresh as three operator steps: refresh, back up every signer node, and purge.

REQ-OPS-013: The documentation shall state the limits of Section 1.1 and the values that a client cannot check.

REQ-OPS-014: The command `smpc-signer status` shall print each key group, its held generations, their states, and their backup state.

REQ-OPS-015: The command `smpc-signer rotate-cert` shall create a second TLS certificate while the first one stays valid.

REQ-OPS-016: WHEN the coordinator receives `SIGTERM`, the coordinator shall answer each open request within 65 seconds before it exits.
- Why: every session limit is shorter than 65 seconds. A stop without an answer uses up the tokens of the request.

REQ-OPS-017: WHEN a signer node receives `SIGTERM`, the signer node shall answer each open request within 5 seconds before it exits.

REQ-OPS-018: IF a signer node cannot write its storage, THEN `GET /internal/health` shall return a false `storage_ok`.
- Why: a full disk stops every signing session of the node, but the node can still read.

REQ-OPS-019: IF a signer node returns a false `storage_ok`, THEN the coordinator shall treat the signer node as unreachable.

REQ-OPS-020: IF the coordinator cannot write its storage for 10 seconds, THEN `GET /v1/health` shall return a false `storage_ok`.

REQ-OPS-021: WHEN a client sends `HEAD` to a `GET` path, the coordinator shall return the status and headers of `GET` without a body.
- Why: monitoring systems use `HEAD` for health checks.

REQ-OPS-022: WITHDRAWN: the coordinator is a part of this repository.

REQ-OPS-023: The release shall contain an installation guide of the coordinator and a quickstart with all components.

REQ-OPS-024: The documentation and the website shall claim an outside audit only after its report exists.
- Why: a claim without a report would be false.

REQ-OPS-025: The package `thesmpc-server` shall contain the programs of the release archive for the same processor without a change.
- Why: a user of `pip` then runs the same programs as a user of the signed archive.

REQ-OPS-026: The option `server` of the package `thesmpc` shall install the package `thesmpc-server` with the same version number.

REQ-OPS-027: The documentation shall state that `pip` does not check the release signature.

REQ-OPS-028: The quickstart shall state before its first command that its installation must not hold a real key.

REQ-OPS-029: Each numbered step of the quickstart shall work in a new shell without a terminal.
- Why: a script or an AI agent starts a new shell for each command.

REQ-OPS-030: The release shall contain a production guide with the commands for separate signer hosts, a coordinator, an application, and two approvers.

REQ-OPS-031: WHILE the working directory has only untracked changes, the release script shall build the commit on Linux and on macOS.

REQ-OPS-032: IF a tracked file differs from the commit, THEN the release script shall stop before the build.

REQ-OPS-033: IF the setup of the compose example fails, THEN the setup script shall remove each container, network, volume, and key that it created.

REQ-OPS-034: The release shall contain a guide with a complete example of an AI agent that requests signatures and holds no key.
- Why: an agent that reads text from strangers can follow their instructions. The example shows the approvers that stop such a request.

---

## 15. Decisions

These decisions shape the design. All of them are closed.

| ID | Decision | Result |
| :--- | :--- | :--- |
| D1 | Signer nodes that another party runs | At most `t` minus 1 of them. REQ-ARCH-018. |
| D2 | Recovery from lost signer storage | Encrypted backup files. Section 10.1. |
| D3 | Source of the storage master key | A local credential file or an operator passphrase. REQ-SEC-006. |
| D4 | Issuer of approval tokens | Any pinned approver key. `smpc-approve` is the reference issuer. |
| D5 | Maximum lifetime of an approval token | 24 hours by default. REQ-AUTH-026. |
| D6 | Maximum duration of a DKG or refresh session | 60 seconds by default, as an assumption. REQ-DKG-036. |
| D7 | Signing time | 500 milliseconds on average. REQ-OPS-005. |
| D8 | Operation | The customer runs every component. Section 1.2. |
| D9 | Launch audit | An internal audit permits a release. An outside audit follows. REQ-OPS-004, REQ-OPS-024. |
| D10 | License and repository | Apache-2.0 for the whole product, in one repository. Section 1.3. |
| D11 | Post-quantum library | `aws-lc-rs` in production. The crates `ml-kem`, `ml-dsa`, and `fips204` only in tests. |
| D12 | Storage of nonce pairs | Only in process memory. |
| D13 | Refresh without key loss | Three steps: refresh, back up, purge. |

---

## 16. Revision Record

Revisions 1 and 2 were drafts, and nobody published them. The tables name repositories and models that revision 7 removed.

### Revision 2

| Finding in revision 1 | Evidence | Resolution |
| :--- | :--- | :--- |
| If `t` is less than `n`, a malicious coordinator could replace peer KEM keys and compute the group private key. No requirement distributed or authenticated KEM keys. | Protocol analysis | REQ-DKG-007, 011, 025 to 033, REQ-SEC-011, 012 |
| A crash during refresh could destroy the group key permanently. | Protocol analysis | REQ-REFR-008, 013 to 019, 021, REQ-ARCH-003 |
| A restored disk image could cause nonce reuse. | Protocol analysis | REQ-SIGN-033 |
| Separate processes on one server met every requirement but not the goal in Section 1. | REQ-ARCH-001 | REQ-ARCH-009, REQ-SEC-015, D1 |
| The proof of knowledge could not bind `session_id` with the required crate. | `frost-core` 3.0.0, `keys/dkg.rs`, function `challenge` | REQ-DKG-007 |
| Refresh packages had to contain an identity element that REQ-CRYP-009 rejects. | `frost-core` 3.0.0, `keys/refresh.rs` | REQ-REFR-004, 005, 011 |
| The required crate does not use the cofactored equation. | `frost-ed25519` 3.0.0, function `cofactor` | REQ-CRYP-015 |
| REQ-SIGN-022 and REQ-SIGN-023 defined two different payloads for the hybrid suite. | Text | REQ-SIGN-022, 028, Section 12.1 |
| The replay test could fail at random when `2t` is not greater than `n`. | Quorum arithmetic | REQ-AUTH-014, 015 |
| The 128 KB limit on all endpoints blocked DKG for large groups. | Size calculation | REQ-CRYP-005, 016 |
| Every client with a certificate could create and refresh key groups. | Text | REQ-AUTH-018, 019 |
| Token use and nonce deletion were not atomic. A lost response lost the signature. | Text | REQ-SIGN-032, 037 to 039, REQ-DKG-037 |
| `group_key` and `signature_payload` had no defined encoding for PQ and hybrid suites. | Text | REQ-CRYP-017, 018, Section 12.1 |
| Constant-time ML-DSA signing is not possible, and tests cannot prove a negative. | FIPS 204 rejection sampling | REQ-CRYP-013, REQ-TEST-004 |
| Python 3.13 alone does not provide post-quantum TLS. | Container test | REQ-LANG-017, 018 |
| RFC 8032 does not define JWS. | RFC 8037 | REQ-AUTH-002 |
| Nine error conditions had no error code. | Section 12 | Error code table |
| The Round 2 request did not name the key group or its epoch. | Text | REQ-SIGN-011, 034 |
| Black-box tests needed forged shares, but no component could forge them. | REQ-TEST-005, REQ-LANG-014 | REQ-LANG-003, 019, REQ-TEST-014 |
| "`ml-dsa` or `fips204`" permitted both crates in production at the same time. | Text | REQ-LANG-008, 016 |
| Public keys and key state had no signed, two-step activation. | Text | REQ-DKG-021, 022 |
| Audit records had no canonical form, no first record rule, and no token identifier. | Text | REQ-AUD-002, 003, 008 |
| Signer nodes have no direct connection, so certificate pins cannot authenticate a peer. | Section 12 | REQ-SEC-004, 011, 016 |
| "Operator passkey" had two possible meanings. | Text | REQ-SEC-006, D3 |
| Two requirements used the verb "support", which names no operation. | House EARS lint rules | REQ-CRYP-002, REQ-REFR-001 |

### Revision 3

| Reason | Result |
| :--- | :--- |
| The product must not depend on another service. | REQ-ARCH-017, REQ-SEC-006, 020 to 022, REQ-LANG-024, REQ-TEST-024 |
| One stolen approver key could authorize any signature. | REQ-AUTH-020 to 025, REQ-TEST-025 to 027 |
| Requests and records now carry several tokens, so `jti` alone does not identify a token. | REQ-SIGN-011, 032, 038, 039, REQ-AUTH-004, 008, 009, 014, 015 |
| The approval lifetime had no value. | REQ-AUTH-013, 026 |
| The recovery of a lost signer node had no method. | REQ-BKP-001 to 007, REQ-AUTH-027, REQ-OPS-006, REQ-TEST-028, 029 |
| A customer must be able to verify, approve, and sign without the vendor. | REQ-TOOL-001 to 007, REQ-TEST-030, 031 |
| The vendor must never be able to sign alone. | REQ-ARCH-018 to 020 |
| The code is split into a public and a private repository. | REQ-LANG-003, 020 to 023, REQ-OPS-009, 010 |
| The order of the internal and the external audit was open. | REQ-OPS-007, 008, 011 |
| A session limit needed a value. | REQ-DKG-036 |
| Section 1 no longer names institutional custody. | Without ECDSA, THESMPC cannot sign for the largest cryptocurrency networks. |

### Revision 4

Four reviews attacked revision 3 before any code existed.

| Finding in revision 3 | Result |
| :--- | :--- |
| The coordinator could create a key group with a lower `t` or with other signer nodes. | REQ-ARCH-021 to 029, REQ-TEST-033 |
| The coordinator could return a false `group_key`, or replace a key group that the client already used. | REQ-DKG-037, 047, REQ-TOOL-008, REQ-TEST-034, 035 |
| `frost-core` 3.0.0 does not check the Round 1 set again in its last step. One malicious member could then control the group key. | REQ-DKG-038 to 043, REQ-TEST-037 |
| A disk failure after a refresh lost the key group, because the old shares were gone and no new backup existed. | REQ-REFR-008, 015, 017, 018, 021 to 029, REQ-BKP-001, 004, 010, 011, D13, REQ-TEST-017, 032, 038, 039 |
| The coordinator could choose the epoch number and block every later refresh. | REQ-REFR-019 |
| A restored backup could bring back a revoked approver. | REQ-BKP-007 to 009, REQ-AUTH-028, REQ-OPS-006, REQ-TEST-029, 040 |
| A forged confirmation could make a signer node delete its `PENDING` share. | REQ-DKG-032, 033 |
| Two concurrent Round 2 requests could use one nonce pair twice. | REQ-SIGN-040, REQ-TEST-036 |
| A nonce pair on disk had no use after a restart and added risk. | REQ-SIGN-006 to 008, 017 to 019, 027, 031 to 034, D12, REQ-TEST-008, 018 |
| The production ML-KEM and ML-DSA crates state that nobody audited them. AWS-LC is already present through `rustls`. | REQ-LANG-005, 007, 008, 016, REQ-CRYP-014, 019, D11, REQ-TEST-002 |
| The PQ-only suite had no nonce session, but the session checks applied to it. | REQ-SIGN-012, 015, 016, 041, REQ-DKG-048 |
| Several limits, encodings, and error codes had no definition. | REQ-SIGN-042 to 044, REQ-DKG-044 to 046, Section 12 |
| No requirement told a component how to get its first keys. | REQ-ARCH-030 |
| The loss of the coordinator database had no remedy. | REQ-ARCH-031, REQ-REFR-026, 027 |
| Token parsing left room for two different readings. | REQ-AUTH-002, 024, 025, 029 to 031 |
| Old shares stayed in the SQLite WAL file. A removed pin stayed valid in a resumed session. | REQ-SEC-014, 023 to 029, REQ-DKG-007, REQ-ARCH-003, 013 |
| Many tests could pass with a broken product. | REQ-TEST-012, 041 to 044, REQ-AUD-010, 011, REQ-TOOL-009 to 013 |
| The Python `ssl` module cannot restrict the key exchange group before version 3.15. | REQ-LANG-025, 026, REQ-SIGN-011, 045, REQ-OPS-012 to 015 |

Three details differ from the results of these reviews:
- There is no fixed limit on the number of held share generations. A limit of 4 could block every later refresh after a disk failure. REQ-REFR-025 limits the number instead.
- PQ-only initialization uses the same four steps as the other suites. The finalize step then never accepts a Round 1 package.
- The error code `ERR_BACKUP_REQUIRED` is new.

The build found these gaps in revision 4:

| Finding | Result |
| :--- | :--- |
| The service name decides who can authorize a signature, so it belongs to the policy. | REQ-ARCH-032, REQ-AUTH-012 |
| Two participants could present one ML-DSA-65 key, and one signature then counted twice. | REQ-DKG-049 |
| No request carries an approval count, so a test could not change it. | REQ-TEST-033 |
| `frost-ed25519` 3.0.0 requires `curve25519-dalek` 4.1.3, whose AVX-512 backend has the advisory RUSTSEC-2026-0620. The build excludes that backend. | REQ-LANG-012, 027 |
| The first `record_index`, the name of the time field, and the unused envelope fields had no definition. | Section 12.1 |
| The shared session driver relayed an accusation of a signer node as a proven fault. | Section 12, deterministic error codes |
| A forged token for one key group could block a real token of another one at the coordinator. | REQ-AUTH-014, 015, 032 |
| A closed client connection does not end its session, so the number of sessions had no limit. | REQ-SIGN-046 |
| A planned stop closed the connection of an open request after its token was used. | REQ-OPS-016, 017 |
| The values of `outcome` and `session_type` had no definition. The purge response repeated an error as a list. | Section 12, Section 12.1 |
| The malicious test parties are in Python, not in the crate `smpc-testkit`. | REQ-TEST-014 |
| No text told an operator that the backup before a purge still contains the former shares. | REQ-BKP-013 |
| The internal audit stopped a 3-of-5 group with 2 malicious signer nodes. The rotation never chose the 3 honest ones. | REQ-SIGN-047, 048, Section 1.1 |
| A client cannot check the `key_epoch` and the `generation` of a signature either. | Section 12 |
| The internal audit stopped all signatures for 29 seconds with idle connections from a stranger. | REQ-SEC-030, 031 |
| The internal audit stopped the signatures of one key group with 149 forged tokens for another one. | REQ-SIGN-009, 035, 049, 050 |
| The internal audit stopped the signatures of one client with idle connections and slow sessions of another client. | REQ-SEC-032, 033, REQ-SIGN-046 |
| The internal audit moved healthy signer nodes to the end for every key group with failures in one of them. | REQ-SIGN-051 |
| The signing time had no limit. | REQ-OPS-005, D7 |
| The internal audit filled the disk of a signer node. It refused to sign, but its health answer showed no fault. | REQ-OPS-018 to 020 |
| A `HEAD` request to the health address returned an error. | REQ-OPS-021 |
| The public quickstart needed a program that its readers do not have. | REQ-OPS-022, 023 |
| It was not clear which audit permits a release. An internal audit does, and an outside audit follows. | REQ-OPS-007, 008, 024, D9 |

### Revision 5

Revision 5 prepares the specification for readers outside the project. It changes no program and no message.

| Finding in revision 4 | Result |
| :--- | :--- |
| The Python package had one name for its import and another one for its installation. | Both are `thesmpc`. Sections 1, 1.3, and 2 |
| The text called the shared model a later release, but customers can use it now. | Section 1.2, D1, D8 |
| Some reasons named only a decision and its date. | REQ-LANG-007, 023, REQ-AUTH-026, REQ-OPS-004, 005, 007, 008, Section 10.1, Section 15 |

### Revision 6

Revision 6 repairs the findings of a review of version 1.1.1. The messages and the files keep their format.

| Finding in revision 5 | Result |
| :--- | :--- |
| A signer node could supply an ML-DSA-65 key that no library accepts, and the key group became active. | REQ-DKG-050 |
| A token with an `iat` in the future could be used a second time after a restore. | REQ-BKP-007, REQ-TEST-029 |
| One faulty signer node could stop the open tool and the repair of a key group with invented statements. | REQ-REFR-030, REQ-TOOL-014 |
| The client returned fields that contradicted the signature. | REQ-TOOL-015 |
| A signer node that answered too late also missed the next session on the same connection. | REQ-DKG-052 |
| The client and the signer nodes read one policy file in different ways. | REQ-TOOL-016, REQ-AUTH-034 |
| The verifiers accepted a group key with repeated keys or additional bytes. | REQ-CRYP-020 |
| Some envelopes reached a decision without a check of their session, step or sender. | REQ-DKG-051 |
| A backup during a certificate rotation could contain a certificate without its private key. | REQ-BKP-014, 015, REQ-SEC-034 |
| The maximum token lifetime applied to the time that was left, not to the complete lifetime. | REQ-AUTH-033 |

### Revision 7

Revision 7 opens the coordinator. It changes no program and no message.

| Finding in revision 6 | Result |
| :--- | :--- |
| The source code of the coordinator was closed, so nobody outside could check its behavior. | One open repository. Section 1.3, REQ-LANG-003, 020 to 024, D10 |
| The shared model and the self-hosted model had different rules for one product. | The customer runs every component. Section 1.2, REQ-ARCH-018 to 020, D1, D8 |
| The documentation could not describe the coordinator. | REQ-OPS-022, REQ-OPS-023 |

### Revision 8

A review of version 1.3.0 found six defects in the coordinator. No message of the protocol changes.

| Finding in revision 7 | Result |
| :--- | :--- |
| Requests that need no session had no limit. One client could stop or slow the signatures of every other client. | REQ-SEC-035, REQ-AUD-012 |
| The coordinator forgot a used token at its expiry, so a clock that moved back could permit a second use. | REQ-AUTH-014 |
| A forged token could stay in the storage without an end, and it could block a real token with the same name. | REQ-AUTH-035, 036, REQ-SIGN-037 |
| Two equal tokens in one request started a session and used up the token. | REQ-AUTH-037 |
| A fault at the start of a creation could keep the `key_id` until the next start of the coordinator. | REQ-ARCH-033 |
| The audit record of a purge or refresh could contain the epoch before an interrupted refresh. | REQ-AUD-013 |
| A core file of the coordinator could contain its TLS private key. | REQ-SEC-036 |

### Revision 9

Revision 9 adds a package with the programs. It changes no program and no message.

| Finding in revision 8 | Result |
| :--- | :--- |
| A person who wanted to try THESMPC had to compile the programs or unpack an archive. | REQ-OPS-025 to 027, Section 1.3 |

### Revision 10

Revision 10 records what a new reader could not do with the guides. No message of the protocol changes.

| Finding in revision 9 | Result |
| :--- | :--- |
| The quickstart taught choices that are unsafe for a real key, and it needed one terminal for all steps. | REQ-OPS-028, 029 |
| No guide had all commands for separate machines. | REQ-OPS-030 |
| The release script stopped on a Linux host without `shasum`, and beside files that `pip` wrote. | REQ-OPS-031, 032 |
| A failed setup of the compose example left containers, networks and volumes. | REQ-OPS-033 |
| No guide showed how an AI agent can use the system without a key. | REQ-OPS-034 |
| The limit of the signing time was 300 milliseconds. The network needs most of that, and a busy computer exceeded it. | REQ-OPS-005, D7 |
| The programs did not list the names of the suites, and did not say what they read without a terminal. | REQ-TOOL-017, 018 |
