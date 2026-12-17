# Step 3D, Checkpoint 2 report: schema v3 and the new audit kinds

**Commit:** `58f6882` on `step3d/rehash-tune-schema-v3`, after `fc84153`. No new dependencies; `login` does not write `LoginRehashed` yet.

## Schema v3 (`SCHEMA_VERSION = 3`; `AuditKind::ALL` has 13 kinds)
`ensure_schema`, one IMMEDIATE transaction: version 0 creates users and the v3 audit table; 1 creates the v3 audit table; 2 rebuilds (below); 3 commits and does nothing else; anything else is `Corrupt`. Versions 0 to 2 then set `user_version` to 3. Any error drops the transaction, so the file keeps its old version.

**The audit table's CHECK list:** `kind IN ('login_succeeded', 'login_migrated', 'login_bad_password', 'login_unknown_user', 'login_blocked_account_throttle', 'login_blocked_ip_throttle', 'login_blocked_expired', 'password_reset', 'dormant_expired', 'dormant_wrapped', 'account_imported', 'login_rehashed', 'account_import_refused')`. The other columns are unchanged. The column text is one `macro_rules!` literal, used by `CREATE TABLE audit` and by `CREATE TABLE audit_v3` through `concat!`, so the SQL is constant and built at compile time.

**The v2 to v3 rebuild**, with `?1` the only value and bound:
```sql
SELECT seq FROM sqlite_sequence WHERE name = 'audit';  -- old_seq: Option<i64>
DROP TRIGGER audit_no_update; DROP TRIGGER audit_no_delete; DROP TRIGGER audit_no_replace;
CREATE TABLE audit_v3 (...v3 columns...) STRICT;
INSERT INTO audit_v3 (id, ts, username, ip, kind, state_at_time)
    SELECT id, ts, username, ip, kind, state_at_time FROM audit ORDER BY id;
DROP TABLE audit;  ALTER TABLE audit_v3 RENAME TO audit;
UPDATE sqlite_sequence SET seq = max(seq, ?1) WHERE name = 'audit';  -- if old_seq; if 0 rows changed:
INSERT INTO sqlite_sequence (name, seq) VALUES ('audit', ?1);
CREATE INDEX audit_by_ip_ts ON audit (ip, ts); CREATE INDEX audit_by_username_ts ON audit (username, ts);
CREATE TRIGGER audit_no_update / audit_no_delete / audit_no_replace  (same text as v2)
PRAGMA user_version = 3;
```

## AccountImportRefused
**Trait method:** `insert_user_audited_if_absent(name, user, imported, refused) -> Result<bool, _>`.
On a conflict the store reads the existing state inside the same transaction (SQLite) or lock (memory) and appends `refused.with_state_at_time(state)` (`pub(crate)`), shape `(last_login, name, None, AccountImportRefused, Some(existing state))`. The user row is never touched; if the event cannot be stored, the call returns `Err` and nothing changes. Ripple: MemoryStore, SqliteStore, the `&S` forwarder, `GapStore`, `SlowStore`, and `FailingStore` (which now applies `fail_audit` to refusals too).

## Changed assertions
**Approved (7, wording as proposed):**
- `new_file_is_schema_version_2` was renamed `..._3`, with its tag `"v2"` → `"v3"`. Two asserts: `user_version(&db), 2` → `3`.
- `version_1_file_upgrades_and_keeps_users`: `user_version(&db), 2` → `3`.
- `reimport_does_not_downgrade_a_migrated_account`: `audit_count == events_before` → `events_before + 1`, and the new event is `ev(200, "alice", None, AccountImportRefused, Some(Migrated))`.
- `audit_import_..._writes_none` was renamed `..._writes_one`. Its expected list gains `ev(200, "alice", None, AccountImportRefused, Some(State::Migrated))`, and `audit_count == 2` → `3`.
- `strict_audit_failure_on_reset_and_import_changes_nothing`: `Ok(ImportOutcome::AlreadyExists)` → `Err(StoreError::Unavailable)`.
- `import_refuses_to_overwrite_an_account_in_any_state` (both stores): `events_before` → `events_before + 1`, plus a check that the last event is the refusal with the account's state.
- `assert_parallel_imports_create_once` (both stores): `audit_count == 1` → `8`, plus `count_for(AccountImportRefused) == 7`.

**Not in the approved list (please review):** `audit_never_contains_passwords_or_hashes` requires its scenario to reach every kind in `AuditKind::ALL`. I added one step (a refused re-import of `erin`, so the refusal event is really written and checked for secrets), and changed `for kind in AuditKind::ALL {` to `for kind in AuditKind::ALL.into_iter().filter(|k| *k != AuditKind::LoginRehashed) {`, because login cannot write that kind until Checkpoint 3, where the filter is removed.

Mechanical edits: the 3 test doubles' `insert_user_audited_if_absent` signatures.

## New tests (8; 170 became 178)
1. A v2 file with real data (users in 4 states, 11 rows, one per old kind, `seq` 40) upgrades: identical rows, ids and users; the counter is kept, the next id is 41, and a second open is a no-op.
2. After the upgrade, UPDATE, DELETE and REPLACE still fail, a bad kind is refused, and both new kinds insert.
3. to 5. Rollback (still v2, rows, ids, counter and 3 triggers unchanged, no `audit_v3`) when the upgrade fails early (stray `audit_v3`), late after the DROP and RENAME (stray table `audit_by_username_ts`), or on a v2 row that breaks a CHECK.
6. Versions 4 and 99 are refused and left as they were.
7. All 13 kinds round-trip on a new file, a v1-upgraded file and a v2-upgraded file, and all three end with the same table text.
8. Through the engine: a v2 file opened by `SqliteStore::open` takes 3 logins and 2 imports. The new events have ids 41 to 45 (`LoginMigrated` twice, `LoginSucceeded`, `AccountImported`, and `AccountImportRefused` with `Some(Expired)`).

## Mutation checks (scratch copies, deleted; each in a fresh target directory)
- **(1) Copy drops id 5:** 3 fail (`version_2_file_upgrades_...`, `upgraded_file_is_still_append_only_...`, `engine_uses_an_upgraded_v2_file_...`).
- **(2) Counter not carried over:** 2 fail (`version_2_file_upgrades_...`, `engine_uses_an_upgraded_v2_file_...`).
- **(3) `audit_no_delete` not recreated:** 2 fail (`version_2_file_upgrades_...` trigger list; `upgraded_file_is_still_append_only_...`, the DELETE goes through).

## Verification
Demo masked-identical to the Checkpoint 1 output (118 lines). Clippy: only the 2 known warnings; CRLF kept. 178 tests pass; 10 of 10 reruns passed.
