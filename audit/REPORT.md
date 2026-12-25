# Internal audit of THESMPC 1.1

Date: 2026-12-24. The authors of the code did this audit. It does not replace an audit by an outside
cryptography firm.

The auditor tried to disprove the claims of the specification with real processes: signer nodes, the coordinator, the
tools and the Python client, all built with the release profile. Every finding below was reproduced live first.
`audit/evaluations` contains the probes. Run them with `scripts/dev.sh audit/evaluations/run_all.sh`.

## Findings

All six findings are fixed. After each fix the reproduction no longer worked, and a new test covers it.

### 1. High: two bad signer nodes stopped a 3-of-5 group

- **Failure:** signer nodes 1 and 3 answered Round 1 and then refused or lied in Round 2. All 12 of 12 signing sessions
  failed, and each one used up its approval tokens. The specification promised that 3 honest nodes can still sign.
- **Cause:** the coordinator chose the next `t` nodes in turn and remembered only nodes that did not answer at all. With
  this order, no choice contained only the honest nodes 2, 4 and 5.
- **Fix:** a node that fails in a session is asked last for one hour. A node with an invalid commitment is replaced
  before any token is used (REQ-SIGN-047, REQ-SIGN-048). `smpc-coordinate` names the node and has the option `--without`.
- **Remaining effect:** each bad node can still spoil one session per hour, together with its tokens.

### 2. Medium: a signer node with a full disk reported that it was healthy

- **Failure:** the node refused all signatures with `ERR_STORAGE_SYNC_FAILED`, which is correct. Its health answer still
  said `storage_ok: true`, so the coordinator went on to choose it.
- **Cause:** the health check only read from the database.
- **Fix:** both services now test a write. The coordinator treats a node that cannot write as unreachable
  (REQ-OPS-018 to 020).

### 3. High: a stranger with idle connections stopped all signatures

- **Failure:** a peer without a certificate opened 3000 connections and sent nothing. One signature took 29 seconds
  instead of 11 milliseconds. The coordinator uses the same server code.
- **Cause:** strangers and pinned peers shared one limit of 1024 connections.
- **Fix:** connections that have not completed their TLS handshake have their own limit, and the address with the most
  of them loses its oldest one. Failed handshakes write at most one log line per second (REQ-SEC-030, REQ-SEC-031).
- **Result:** the final run made 1443 signatures during a flood of 1.3 million connections. The slowest one took 1.04
  seconds, and in an earlier run it took 34 milliseconds. A lost connection attempt is repeated after one second.
- **Remaining effect:** a stranger with the same address as the coordinator, for example behind the same NAT, can still
  interrupt single connections. The operations page asks for a firewall rule.

### 4. High: a client of one key group stopped another key group

- **Failure:** a client that was only permitted to sign with `key-2` sent 149 requests with forged tokens. After that,
  no signature with `key-1` was possible while the requests went on.
- **Cause:** a signer node counted the nonce pairs of all key groups together, up to 100. A session that failed before
  Round 2 kept its pair for 30 seconds.
- **Fix:** each key group has its own limit, and the coordinator tells the signer nodes to delete the pair of a failed
  session (REQ-SIGN-009, REQ-SIGN-035, REQ-SIGN-049, REQ-SIGN-050).
- **Result:** no signature failed during 9915 hostile requests. With 300 requests in parallel, a signature took about
  half a second.

### 5. High: one client stopped the signatures of another client

- **Failure:** a client that was only permitted to sign with `key-2` opened 1300 idle connections, and a signature of
  another client with `key-1` took up to 9.4 seconds. With 400 slow sessions of `key-2`, the coordinator refused 78 of
  80 requests for `key-1` with `ERR_SESSION_LIMIT`.
- **Cause:** all clients shared 1024 connections and 256 sessions. The service also kept the usual limit of 1024 open
  files, which is as small as the number of connections.
- **Fix:** each peer has its own limit for connections, and each client its own limit for sessions. Each server raises
  its limit for open files at the start (REQ-SEC-032, REQ-SEC-033, REQ-SIGN-046).
- **Result:** no request failed in the same attack. Beside the idle connections, the slowest of 304 signatures took 30
  milliseconds.
- **Remaining effect:** a signer node accepts 1024 connections from one coordinator, so more than three hostile clients
  together could still use up those.
- **Correction:** this finding was not complete. A review of version 1.3.0 showed that one client was enough, with
  requests that need no session, for example for a check of the audit records. Version 1.3.1 limits them for each
  client (REQ-SEC-035, REQ-AUD-012), and `probe_coordinator_load.py` repeats the attack against each endpoint.

### 6. Medium: a client moved healthy signer nodes to the end for every key group

- **Failure:** during the attack of finding 5, sessions of `key-2` failed at healthy signer nodes. After that, the
  coordinator asked a slow node first for `key-1`.
- **Cause:** the fix of finding 1 kept one record of failed nodes for all key groups.
- **Fix:** the coordinator keeps this record for each key group (REQ-SIGN-051).
- **Remaining effect:** the first session of each key group that meets a dead or slow node waits for it, up to 5 seconds
  for a connection.

## Known and not changed

- Low: the aarch64 programs are static, but they have a fixed load address, because the Rust compiler supports a
  variable one with static linking only for x86_64 here. No defect is known that this would make worse.

## Checks that no test noticed

A second method removed one check of the code at a time and ran the test suite. If no test failed, the check had no
test. This does not show a defect in the product, but a later change could remove the check without notice. The
missing tests now exist for:

- the session, base, receiver, sender and content of each envelope during the creation of a key,
- a key record that joins the confirmations of one generation with the activation of another one,
- the comparison of the key in the Python client with the answer of `smpc-verify`,
- the limit of the coordinator for the length of a digest, and its token list when two requests come at the same time.

## Claims that survived

| Claim | How it was attacked | Result |
| :--- | :--- | :--- |
| No request stops a signer node | 9000 random changes of valid requests from a pinned peer, for all three suites | The same process answered each one with a defined error, and the key still signed |
| No request of a client stops the coordinator or uses a good token | 6000 random changes of valid requests | The same, and the token still worked once afterwards |
| One token gives at most one signature | 58802 signatures by 12 parallel clients during 135 refreshes, with 11718 tokens sent twice at the same time | No token had two signatures, and no other error appeared |
| A full disk releases nothing | The file system of a signer node and of the coordinator was full | Both refused, used no token, and worked again without a restart |
| A signer node does not grow | 86000 signatures and 2150 complete refreshes in 25 minutes | The memory stayed at 15804 KiB, with 14 open files. The storage grew by about 1.2 KiB for each signature |
| A refresh never loses a key | Every reachable state of the generation rules for 2 and 3 nodes, up to 1359639 states in one run, and a stop at each crash point of the real program | No state without a usable key |

## Closing statement

**What was exercised.** Creation, signature, refresh, backup, purge and restore ran from end to end with the release
programs for all three suites. The groups were 2-of-2, 2-of-3, 2-of-4, 2-of-5, 3-of-5 and 15-of-15. The coordinator
served up to 300 parallel requests. The longest run took 25 minutes. The signatures, tokens, key
records and audit chains were checked with Python `cryptography`, OpenSSL and an RFC 8785 library, which share no code
with the product. The quickstart, the systemd units and the compose example ran as the documentation prints them.

**What was not tested at all.** Everything ran on one computer with an ARM processor, and the x86_64 programs ran only
in an emulator. (Since 2026-12-25 the black-box tests also run on a real x86_64 processor.) No test used separate hosts, a real network with delay and loss, a loss of power, a TPM, or a running
time of days. No key was older than one hour, so the cleanup of records after one day ran only in tests with changed
times. Nobody measured whether the cryptographic operations take constant time.

**What remains unsure.** The six findings came from combinations that no requirement described, and more of this kind
can exist. Findings 4 to 6 have the same cause, a limit or a record that several key groups or clients share. The audit
found them with processes under stress. The areas with the least stress deserve the most doubt. These are many key
groups on one installation, slow networks between the hosts, and errors of an operator during a refresh. The design of
the key creation and the refresh is our own arrangement of published methods, and no outside cryptographer has reviewed
it.
