#!/usr/bin/env python3
"""Claim: a test notices the removal of each guard of the coordinator. Usage: probe_coordinator_guards.py [NAME...]"""

from __future__ import annotations

from pathlib import Path

from engine import Probe, Removal

SERVICE = "crates/smpc-coordinator/src/service.rs"
DB = "crates/smpc-coordinator/src/db.rs"
MONITOR = "crates/smpc-coordinator/src/monitor.rs"
CONFIG = "crates/smpc-coordinator/src/config.rs"
CLI = "crates/smpc-coordinator/src/cli.rs"
DRIVER = "crates/smpc-proto/src/driver.rs"

FIRST_LOOK = (SERVICE, "if self.db(|db| db.is_consumed(key_id, &approvals))? {", "if false {")
LEDGER = (
    DB,
    "if tx.execute(sql, values).map_err(storage)? != 1 {",
    "if tx.execute(sql, values).map_err(storage)? > 1 {",
)

REMOVALS = [
    # Permissions
    Removal("operation", [(CONFIG, "self.operations.contains(&operation) && key_id", "key_id")]),
    Removal("key-permission", [(CONFIG, " && key_id.is_none_or(key)", " && (key_id.is_none_or(key) || true)")]),
    Removal("audit-permission", [(SERVICE, "self.permit(request, Operation::Audit, None)?;\n", "")]),
    Removal("signature-permission", [(SERVICE, """self.permit(request, Operation::Read, Some(key_id))?;
                let values""", "let values")]),
    # Requests
    Removal("request-suite", [(SERVICE, "if suite.is_some_and(|suite| suite != stored) {", "if false {")]),
    Removal("signer-count", [(SERVICE, "if request.signer_ids.len() != usize::from(request.n) {", "if false {")]),
    Removal("digest-limit", [(SERVICE, "contains(&digest_len) ||", "contains(&digest_len.min(MAX_DIGEST_LEN)) ||")]),
    Removal("token-limit", [(SERVICE, "tokens.len() > MAX_TOKENS {", "tokens.len() > MAX_TOKENS + 1 {")]),
    Removal("no-token", [(SERVICE, "if request.approval_tokens.is_empty() {", "if false {")]),
    # Tokens
    Removal("first-look", [FIRST_LOOK]),
    Removal("ledger", [LEDGER]),
    Removal("first-look-and-ledger", [FIRST_LOOK, LEDGER]),
    Removal("token-expiry", [(DB, "DELETE FROM tokens WHERE exp <= ?1", "DELETE FROM tokens WHERE exp <= ?1 - 3600")]),
    Removal("token-margin", [(DB, "now.saturating_sub(TOKEN_MARGIN)", "now")]),
    Removal("token-times", [(SERVICE, "claims.check_times(now, max_lifetime).map_err(|_| ErrorCode::TokenInvalid)?;\n", "")]),
    Removal("token-twice", [(SERVICE, "if approvals.iter().any(|known| (&known.iss, &known.jti) == (&approval.iss, &approval.jti)) {", "if false {")]),
    Removal("lifetime-range", [(CONFIG, "if !(1..=MAX_TOKEN_LIFETIME).contains(&config.max_token_lifetime_seconds) {", "if false {")]),
    Removal("release-after-refusal", [(SERVICE, "if token_consumed && !error.token_consumed =>", "if false =>")]),
    Removal("release-after-any-error", [(DRIVER, "unused &= refused_tokens(&error);", "unused &= refused_tokens(&error) || true;")]),
    Removal("release-after-a-signature", [(DRIVER, "self.used = !unused || !answers.ids.is_empty();", "self.used = !unused;")]),
    Removal("consumed-if-the-last-step-fails", [(SERVICE, ".map_err(|error| ApiError { token_consumed, ..error.session(&session) })?;", ".map_err(|error| error.session(&session))?;")]),
    # Places
    Removal("reading-places", [(SERVICE, "place: place(&self.places(client)?.requests).await?", "place: place(&Arc::new(Semaphore::new(1))).await?")]),
    Removal("status-places", [(SERVICE, "place(&self.places(turn.client)?.statuses).await?", "place(&Arc::new(Semaphore::new(1))).await?")]),
    Removal("one-audit-check", [(SERVICE, "Arc::clone(&self.checks).acquire_owned()", "Arc::new(Semaphore::new(1)).acquire_owned()")]),
    Removal("audit-check-per-client", [(SERVICE, "place(&self.places(client)?.checks).await?", "place(&Arc::new(Semaphore::new(1))).await?")]),
    # Sessions
    Removal("session-limit", [(SERVICE, ".try_acquire_owned().map_err(|_| ErrorCode::SessionLimit)?", ".acquire_owned().await.map_err(|_| ErrorCode::SessionLimit)?")]),
    Removal("sign-in-refresh", [(SERVICE, "signing.try_read_owned().map_err(|_| ErrorCode::RefreshActive)?", "signing.read_owned().await")]),
    Removal("second-refresh", [(SERVICE, "let _change = lock.change.try_lock().map_err(|_| ErrorCode::RefreshActive)?;\n        let _signing = lock.signing.write().await;\n        let epoch = self.key(&group.key_id, None)?.1.key_epoch;\n        let session", "let _signing = lock.signing.write().await;\n        let epoch = self.key(&group.key_id, None)?.1.key_epoch;\n        let session")]),
    Removal("key-exists", [(DB, "_ => Err(ErrorCode::KeyExists.into()),", "_ => Ok(()),")]),
    Removal("start-in-one-step", [(DB, "insert_key(tx, row)?;\n            insert_session(tx, session, fields)\n        })", "insert_key(tx, row)\n        })?;\n        insert_session(&self.lock(), session, fields)")]),
    Removal("rest-of-a-creation", [(DB, '\n        WHERE record IS NULL AND pending IS NULL";', '\n        WHERE 0";')]),
    Removal("pending-key", [(DB, "WHERE key_id = ?1 AND record IS NULL AND pending IS NULL", "WHERE key_id = ?1 AND record IS NULL")]),
    Removal("client-leaves", [(SERVICE, "let task = tokio::spawn(async move {\n            let result = work.await;\n            drop(slot);\n            result\n        });\n        task.await.map_err(|_| ErrorCode::Internal)?", "let result = work.await;\n        drop(slot);\n        result")]),
    Removal("token-consumed", [(SERVICE, "let token_consumed = !quorum.is_empty();", "let token_consumed = quorum.is_empty();")]),
    Removal("failed-node-last", [(SERVICE, "            self.monitor.failed(&group.key_id, &member.name);\n", "")]),
    Removal("failed-node-per-key", [(MONITOR, "(key_id.to_owned(), name.to_owned())", "(String::new(), name.to_owned())"), (MONITOR, "&(key_id.to_owned(), (*name).clone())", "&(String::new(), (*name).clone())")]),
    Removal("sessions-per-client", [(SERVICE, "let own = || Places {\n            sessions: places(config.max_sessions as usize),", "let shared = places(config.max_sessions as usize);\n        let own = || Places {\n            sessions: Arc::clone(&shared),")]),
    Removal("full-disk-of-a-node", [(MONITOR, "if health.storage_ok)", "if health.storage_ok || true)")]),
    Removal("full-disk", [(SERVICE, "self.storage_ok.store(self.db(Db::test_write).is_ok(), Ordering::Relaxed);", "self.storage_ok.store(true, Ordering::Relaxed);")]),
    # Records
    Removal("interrupted", [(DB, 'append(tx, ended(fields, "INTERRUPTED", &[]))?;', "drop::<Value>(fields);")]),
    Removal("free-after-crash", [(DB, 'let sql = "DELETE FROM key_groups WHERE record IS NULL AND pending IS NULL";\n            tx.execute', 'let sql = "DELETE FROM key_groups WHERE 0";\n            tx.execute')]),
    Removal("epoch-after-repair", [(SERVICE, '            self.db(|db| db.set_record(&record))?;\n            set(fields, "key_epoch", record.key_epoch);', "            self.db(|db| db.set_record(&record))?;")]),
    Removal("core-file", [(CLI, "setrlimit(Resource::RLIMIT_CORE, 0, 0).map_err(text)?;", "setrlimit(Resource::RLIMIT_CORE, 1, 1).map_err(text)?;")]),
    Removal("audit-chain", [(DB, "filter(|next| next.hash == *hash)", "filter(|_| hash.len() > 1)")]),
    Removal("one-process", [(CLI, 'lock.try_lock().map_err(|_| "another coordinator process uses this database".to_owned())?;', "drop(lock.try_lock());")]),
]  # fmt: skip


def test(place: Path, _: dict[str, str]) -> list[str]:
    command = "python -m pytest -q -x -p no:cacheprovider -n 3 --tb=no -r fE"
    return ["sh", "-c", f"cd {place}/tests/coordinator && {command}"]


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
