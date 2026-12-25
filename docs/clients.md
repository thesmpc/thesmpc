# Clients in other languages

A client sends requests to the coordinator and verifies every answer. The verification is the important part, because the
design treats the coordinator as an attacker. A client that skips a check below trusts the coordinator with your key.

The package `thesmpc` for Python does all of this, and its [README](../python/README.md) describes it. This page is for programs
without a client library, and for the authors of one.

From any language, send the requests of
[Section 12 of the specification](../SPEC.md#12-wire-contract-and-deterministic-error-codes) yourself, and let the program
`smpc-verify` check the answers:

```console
smpc-verify group-key --policy release-signing.toml --record key.json
smpc-verify signature --policy release-signing.toml --record key.json --file release.txt --signature -
smpc-verify status --policy release-signing.toml --nonce NONCE --response status.json
```

Its exit status is 0 only for a valid result.

The rest of this page is for the author of a client library. Section 12.1 of the specification defines every encoding, and
`python/thesmpc/_verify.py` implements them in about 450 lines.

## Trust

A client gets two things from its user, and it trusts nothing else:

- the policy file of the key group, which names the signer nodes, their identity keys and the approvers
- the SHA-512 fingerprint of the certificate of the coordinator, or two of them during a rotation

It never asks the coordinator for either of them.

## Connection

1. Use TLS 1.3 and present the client certificate.
2. Offer only the key exchange group `X25519MLKEM768`. If the TLS library cannot restrict the group, say so in the
   documentation. The coordinator accepts no other group.
3. Compare the SHA-512 hash of the DER form of the server certificate with the pinned fingerprints. Do this on every new
   connection, and before you send the request. Certificate authorities and host names have no meaning here.
4. Do not let the HTTP library open a second connection or follow a redirect, because nobody would check its certificate.

## Policy file

Reject the file unless all of this is true:

- The suite is one of the three known ones, and `key_id` matches `^[a-z0-9][a-z0-9_-]{0,63}$`.
- `t` is at least 2, `t` is not greater than the number of signer nodes, and there are at most 15 of them.
- Each identity key has the correct length, and no two signer nodes have the same name or the same key.
- The file has no unknown field at any level. A misspelled limit must not become a missing one.
- `required_approvals` is from 1 to 8. There are at least as many approvers whose tokens count, and for a post-quantum suite
  only ML-DSA-65 approvers count.
- `service_name` and each `iss` have 1 to 128 bytes. No two approvers have the same `iss` or the same key.
- The maximum token lifetime and both values of a rate limit are greater than 0.

`EdDSA` is another name of `Ed25519`. The policy hash contains only `Ed25519`.

## Key record

`POST /v1/keys/init`, `GET /v1/keys/{key_id}` and `POST /v1/keys/{key_id}/refresh` return a key record. Accept the group key
in it only if every check passes:

1. `key_id`, `suite_id`, `t`, `n` and `policy_hash` are equal to the values from your policy file. Calculate the policy hash
   yourself.
2. There is one verifying share for each signer node, with the numbers 1 to `n`.
3. There are exactly `n` confirmations and `n` activation statements, one of each from every signer node.
4. The signed bytes of each statement are equal to the bytes that you build from the policy and the record. Only the
   session and the base generation are unknown, and they must be equal in all `2n` statements.
5. Both signatures of each statement are valid, the Ed25519 one and the ML-DSA-65 one, with the identity keys from
   the policy file.

## Signature

- Verify the payload with the group key of a verified key record. The specification defines the signed bytes of each suite.
- In the post-quantum suites, require exactly `t` entries in ascending order, each from a different participant.
- Reject a payload or a group key with extra bytes, and a group key in which two participants have the same ML-DSA-65 key.
- Check the form of every field beside the signature: `session_id`, `key_epoch`, `generation` and `participant_ids`.
- In the post-quantum suites, `participant_ids` must be equal to the participants of the payload. In the hybrid suite,
  `session_id` must be equal to the first 32 bytes of the payload.

## Status of the signer nodes

Send a new random nonce of 32 bytes with each request. Accept the answer only if every signer node of the policy file
signed a status that contains this nonce and the hash of your approval rules. If one of them has other approvers, this
check finds it.

## Errors

A caller must be able to tell these cases apart:

| Case | Meaning |
| :--- | :--- |
| Configuration | A file or library on this machine does not permit safe use. No request was sent |
| Connection failed | No complete answer arrived. The coordinator may still have made the signature. Read it with `GET /v1/keys/{key_id}/signatures` before you ask for a new approval |
| Rejected | The coordinator answered with an error code. The participant that it names is a claim, not a proof |
| Verification failed | The answer does not match the pinned keys. Do not use any part of it |

## Rules

- Return only verified values. Name in the documentation the [values that nobody can check](limits.md#values-that-a-client-cannot-check).
- Without a library for Ed25519 or ML-DSA-65, raise an error. Never return an unverified result with a warning.
- Do not repeat a sign request automatically. Each approval token works once.
- Never handle a key share or an approver key.
- A digest has 1 to 1024 bytes, and a request body has at most 131072 bytes. Limit the size of an answer too.
- Test the library against `smpc-verify` in both directions, with valid answers and with one changed byte in each field.
