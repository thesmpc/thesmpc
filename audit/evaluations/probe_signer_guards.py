#!/usr/bin/env python3
"""Claim: a test notices the removal of each guard of the signer node. Usage: probe_signer_guards.py [NAME...]"""

from __future__ import annotations

from pathlib import Path

from engine import Probe, Removal

SIGN = "crates/smpc-signer/src/node/sign.rs"
KEYS = "crates/smpc-signer/src/node/keys.rs"
NODE = "crates/smpc-signer/src/node/mod.rs"
TOKEN = "crates/smpc-crypto/src/token.rs"
PROOF = "crates/smpc-proto/src/proof.rs"
SERVER = "crates/smpc-proto/src/server.rs"
DRIVER = "crates/smpc-proto/src/driver.rs"
POLICY = "crates/smpc-proto/src/policy.rs"
TLS = "crates/smpc-proto/src/tls.rs"
GROUP = "crates/smpc-crypto/src/group.rs"
COORDINATE = "crates/smpc-tools/src/bin/smpc-coordinate.rs"

STATE = (SIGN, "            _ => return Err(ErrorCode::NonceState.into()),", "            _ => {}")
CONSUME = (
    SIGN,
    "if changed.map_err(storage)? == 1 { Ok(()) } else { Err(ErrorCode::NonceState.into()) }",
    "changed.map(drop).map_err(storage)",
)
SESSION_END = (KEYS, "if open.expires <= Instant::now() {", "if false {")
REFRESH = "        if self.key_sessions.get(key_id).is_some_and(super::keys::KeySession::blocks_signing) {"
NO_REFRESH = "        if false {"
CLOSE = (
    NODE,
    "SET state = 'CLOSED' WHERE state = 'COMMITTED'\", []",
    "SET state = 'CLOSED' WHERE state = 'X'\", []",
)

REMOVALS = [
    # Signing
    Removal("session-state", [STATE]),
    Removal("session-update", [CONSUME], "the state was checked before, in the same transaction"),
    Removal("session-state-and-update", [STATE, CONSUME]),
    Removal("close-at-start", [CLOSE]),
    Removal("own-commitment", [(SIGN, "if !commits.contains(&nonce.pair.commit()) {", "if false {")]),
    Removal("round1-in-refresh", [(SIGN, f"        check_generation(&tx.generations(key_id)?, request.generation.0)?;\n{REFRESH}", f"        check_generation(&tx.generations(key_id)?, request.generation.0)?;\n{NO_REFRESH}")]),
    Removal("round2-in-refresh", [(SIGN, f"let epoch = check_generation(&tx.generations(key_id)?, request.generation.0)?;\n{REFRESH}", f"let epoch = check_generation(&tx.generations(key_id)?, request.generation.0)?;\n{NO_REFRESH}")]),
    Removal("nonce-limit", [(SIGN, ".count() >= MAX_NONCES", ".count() > MAX_NONCES")]),
    Removal("nonce-limit-per-key", [(SIGN, "filter(|nonce| nonce.key_id == *key_id).count()", "count()")]),
    Removal("abort", [(SIGN, "            self.nonces.remove(&session);\n            self.close", "            self.close")]),
    Removal("abort-of-another-key", [(SIGN, "is_some_and(|nonce| nonce.key_id == *key_id) {", "is_some() {")]),
    Removal("digest-limit", [(SIGN, "digest.len() > MAX_DIGEST_LEN", "digest.len() > MAX_DIGEST_LEN + 1")]),
    Removal("token-limit", [(SIGN, "tokens.len() > MAX_TOKENS", "tokens.len() > MAX_TOKENS + 1")]),
    # Approvals
    Removal("distinct-approvers", [(SIGN, "approvers.len() < usize::from", "approvals.len() < usize::from")]),
    Removal("used-token", [(SIGN, "if used.is_some()\n", "if used.is_some_and(|()| false)\n")]),
    Removal("same-token-twice", [(SIGN, "other.iss == approval.iss && other.jti", "false && other.jti")]),
    Removal("rate-limit", [(SIGN, "if count >= limit.count {", "if count > limit.count {")]),
    Removal("rate-release", [(SIGN, "at <= ?2", "at <= ?2 - 3600")]),
    Removal("audience", [(TOKEN, '(claims.aud == policy.audience, "aud")', '(true, "aud")')]),
    Removal("expiry", [(TOKEN, '(self.exp > now, "exp")', '(true, "exp")')]),
    Removal("future", [(TOKEN, "clock.now.saturating_add(MAX_CLOCK_SKEW)", "clock.now.saturating_add(MAX_CLOCK_SKEW + 60)")]),
    Removal("lifetime", [(TOKEN, "claims.exp.saturating_sub(clock.now) <= policy.max_lifetime", "true")]),
    Removal("complete-lifetime", [(TOKEN, "claims.iat < claims.exp && claims.exp - claims.iat <= policy.max_lifetime", "true")]),
    Removal("restore-time", [(TOKEN, "restored.saturating_add(MAX_CLOCK_SKEW)", "restored")]),
    Removal("ml-dsa-approvers", [(POLICY, "if suite.has_pq() && quantum < usize::from(approvals.required) {", "if quantum > 99 {")]),
    Removal("critical-header", [(TOKEN, 'if fields.contains_key("crit")', 'if false && fields.contains_key("crit")')]),
    Removal("classical-token", [(TOKEN, "if request.suite.has_pq() && approver", "if false && approver")]),
    # Creation and refresh
    Removal("policy-values", [(KEYS, "if (request.t, request.n, request.policy_hash.0) !=", "if false && (request.t, request.n, request.policy_hash.0) !=")]),
    Removal("repeated-session", [(KEYS, "params![session, key_id]).map_err(storage)? != 1", "params![session, key_id]).map_err(storage)? > 1")]),
    Removal("envelope-session", [(KEYS, "if header.session != self.session\n            ||", "if")]),
    Removal("envelope-base", [(KEYS, "            || header.base != self.base.unwrap_or(NO_BASE)\n", "")]),
    Removal("envelope-receiver", [(KEYS, "            || header.receiver != receiver\n", "")]),
    Removal("round1-senders", [(KEYS, "if !received.iter().map(|envelope| envelope.header.sender).eq(1..=group.n) || !received", "if !received")]),
    Removal("round1-own", [(KEYS, " || !received.contains(own) {", " {")]),
    Removal("round1-second-set", [(KEYS, "if first == received =>", "if !first.is_empty() =>")]),
    Removal("round1-parts", [(KEYS, "if fits { Ok(body) }", "if fits || true { Ok(body) }")]),
    Removal("confirmation-own", [(KEYS, "            || own.body != agreement.state.encode()\n", "")], "all statements must be equal, and this node signs one of them"),
    Removal("receipt-senders", [(KEYS, "if !receipts.iter().map(|receipt| receipt.header.sender).eq(1..=policy.group.n) {", "if receipts.is_empty() {")]),
    Removal("receipt-content", [(KEYS, "if !ReceiptBody::decode(&receipt.body).map_err(invalid)?.0.contains(&id) {", "if false {")]),
    Removal("session-end", [SESSION_END], "a timer deletes the session every second"),
    Removal("session-end-and-timer", [SESSION_END, (NODE, "self.key_sessions.retain(|_, session| session.expires > now);", "")]),
    Removal("key-session-limit", [(KEYS, "if open >= MAX_SESSIONS {", "if open > MAX_SESSIONS {")]),
    Removal("stored-policy", [(NODE, "if group.policy_hash != *policy.group.policy_hash() {", "if false {")]),
    Removal("statement-senders", [(PROOF, "if !list.iter().map(|envelope| envelope.header.sender).eq(1..=self.n) {", "if list.is_empty() {")]),
    Removal("statement-body", [(PROOF, "                || envelope.body != first.body\n", "")]),
    Removal("statement-session", [(PROOF, "                || header.session != expected.session\n", "")]),
    Removal("envelope-group", [(PROOF, '            || header.policy_hash != self.policy_hash\n        {\n            return Err(CryptoError::Protocol("the envelope', '        {\n            return Err(CryptoError::Protocol("the envelope')]),
    Removal("connections-per-peer", [(SERVER, "self.pins.names().map(|name| (name.to_owned(), places())).collect();", "{\n            let shared = places();\n            self.pins.names().map(|name| (name.to_owned(), Arc::clone(&shared))).collect()\n        };")]),
    Removal("file-limit", [(SERVER, "        raise_file_limit()?;\n", "        let _ = raise_file_limit;\n")]),
    Removal("creation-in-progress", [(KEYS, "Step::Done => return Err(ErrorCode::KeyExists.into()),", "Step::Done => {}")]),
    # Statements that reach the coordinator and the open tools
    Removal("round1-ml-dsa-key", [(KEYS, "let fits = valid\n", "let fits = (valid || true)\n")]),
    Removal("copied-ml-dsa-key", [(KEYS, "distinct_keys(context, &bodies)?;", "let _ = distinct_keys(context, &bodies);")]),
    Removal("step-sender", [(DRIVER, "(header.sender, header.receiver) == (id, receiver)", "header.receiver == receiver")]),
    Removal("step-session", [(DRIVER, "            && header.session == self.session\n", "")]),
    Removal("step-base", [(DRIVER, "            && header.base == self.base.unwrap_or(NO_BASE)\n", "")]),
    Removal("step-statement", [(DRIVER, "            && group.check(kind, &envelope).is_ok();", "            ;")]),
    Removal("complaint-evidence", [(DRIVER, "(sha512(&share.signed_bytes()) == body.evidence).then_some(body.accused)", "Some(body.accused)")]),
    Removal("stored-statement", [(DRIVER, "if !set.contains_key(&header.sender) && self.group.check(kind, &envelope).is_ok() {", "if !set.contains_key(&header.sender) {")]),
    Removal("left-out-node", [(COORDINATE, "filter(|(_, member)| !without.contains(&member.name))", "filter(|_| true)")]),
    Removal("certificate-and-key", [(TLS, "        CertifiedKey::from_der(", "        let _ = CertifiedKey::from_der("), (TLS, '.map_err(|error| format!("the certificate and its private key do not fit: {error}"))?;', ";")]),
    Removal("group-key-distinct", [(GROUP, "if !distinct.insert(public) {", "if !distinct.insert(public) && distinct.is_empty() {")]),
    Removal("record-activated", [(PROOF, "if confirmed != activated {", "if false {")]),
]  # fmt: skip


def test(place: Path, _: dict[str, str]) -> list[str]:
    command = "python -m pytest -q -x -p no:cacheprovider -n 3 --tb=no -r fE --ignore=test_memory.py --ignore=test_docs.py"
    return ["sh", "-c", f"cd {place}/tests/blackbox && {command}"]


if __name__ == "__main__":
    raise SystemExit(
        Probe(
            source=Path(__file__).resolve().parents[2],
            removals=REMOVALS,
            build=["cargo", "build", "-q", "--locked", "--profile", "fast", "-p", "smpc-signer", "-p", "smpc-tools", "-p", "smpc-testkit", "-p", "smpc-coordinator"],
            test=test,
            environment=lambda target: {"SMPC_BIN": f"{target}/fast"},
        ).main()
    )  # fmt: skip
