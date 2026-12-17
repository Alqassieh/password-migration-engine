# Step 3C, Checkpoint 1 report: compare-and-swap and `&self` login

Branch `step3c/concurrency-and-uniformity`, pushed once on request. CI run 49998454516 on `4de67a5` passed: 120 tests.

## Commits (from main `5a12122`)
1. `5e29b23` fix: retry journal_mode=WAL on SQLITE_BUSY when opening a new database
2. `4de67a5` feat: make login a compare-and-swap that one engine can run from many threads

## Flaky open fix (`5e29b23`)
- **Cause:** when several connections open a brand-new file at once, `PRAGMA journal_mode=WAL` can return SQLITE_BUSY immediately. SQLite does not run the busy handler for it, so the 5 s timeout never applied.
- **Fix:** `busy_timeout` is still set first. The WAL switch is then retried on SQLITE_BUSY after a 10 ms sleep, at most 500 tries (within the 5 s timeout), and then returns `Err(Unavailable)` as before.
- **New test:** `concurrent_open_of_a_new_file_is_reliable` (4 threads, 50 new files, about 0.45 s). With the retries disabled, it failed 5 of 5 runs.
- **Result:** 30 of 30 full-suite runs passed after the fix, and again 30 of 30 after Checkpoint 1.

## Store trait additions (as written)
```rust
fn put_user_audited_if_unchanged(
    &self,
    name: &str,
    expected: &UserRecord,
    new: UserRecord,
    event: AuditEvent,
) -> Result<bool, StoreError>;
fn insert_user_audited_if_absent(&self, name: &str, user: UserRecord, event: AuditEvent) -> Result<bool, StoreError>;
```
- `Ok(false)` means nothing was written and no event was stored.
- **MemoryStore:** compares and writes under its single lock.
- **SqliteStore:** an UPDATE whose WHERE covers all 6 columns, then the audit insert, in one IMMEDIATE transaction. It rolls back when `rows_affected != 1`.
- `UserRecord` derives `PartialEq` (no `Debug`).

## Mechanical edits (exact)
- **`let mut` to `let`:** 35, of which 30 are in `auth.rs` tests and 5 in `sqlite_store.rs` tests.
- **IP-map reads that now take the lock:** 6, all in `auth.rs` tests (4 `e.ips[IP].failures`, 1 `contains_key`, 1 in the `snapshot` helper).
- **CLI `mut` removals:** 2 (`main.rs:245` and `main.rs:342`), as approved.

## Changed assertions
None.

## Mutation check (scratch copy, deleted afterwards)
The compare-and-swap was replaced with an unconditional write in BOTH stores. In MemoryStore, the equality check was removed. In SqliteStore, the WHERE was reduced to `name = ?6`, with `?7..?11` still bound as `IS NOT NULL`. Result: 104 passed, **16 failed**:
- **MemoryStore (7):** `race_{migration_loses_to_another_migration, bad_password_loses_to_another_bad_password, success_loses_to_a_counter_change, login_loses_to_a_password_reset, lazy_expiry_loses_to_a_migration, restarts_are_bounded}::memory`, plus `parallel_logins_on_memory_store`.
- **SqliteStore (9):** the same 6 `::sqlite` tests, plus `race_login_loses_to_a_password_reset_from_another_connection`, `parallel_logins_on_sqlite_store` and `parallel_logins_across_two_sqlite_connections`.
- **Which invariant each covers:**
  - I1: all of them.
  - I2: migration race and the parallel tests.
  - I3: bad-password race and the parallel tests.
  - I4: both reset races.
  - I5: the success race (op count), the restart limit and the expiry race.

## Tests and runtime
- **Count:** 120 (103 before, +1 open test, +16 concurrency tests). The whole suite takes about 1.5 s locally and 0.56 s on CI.
- **Multi-threaded runtimes (8 threads, local):**
  - `parallel_logins_on_memory_store`: correct logins 11.5 ms, spread wrong guesses 0.8 ms, same-instant wrong guesses 0.8 ms.
  - `parallel_logins_on_sqlite_store`: correct logins 24.3 ms, spread wrong guesses 12.2 ms (4 counted, 4 throttled, 0 gave up), same-instant 4.8 ms.
  - `parallel_logins_across_two_sqlite_connections`: 46.2 ms.
  - `concurrent_open_of_a_new_file_is_reliable`: about 0.45 s.

## Recorded for 3D/3E, not fixed
- **Username oracle:** an unknown name charges the IP, but a throttled account does not, so `TooManyAttempts` reveals whether a name exists. Known limitation.
- **`kdf.rs`:** it uses `expect` in production code (`Params::new`, `hash_password`). Replace with proper errors in 3D.
