# Step 3D, Checkpoint 0: design proposal (read-only)

**Baseline:**
- `main` = `origin/main` = `v0.0.7-concurrency` = `073b2a0`.
- Branch `step3d/rehash-tune-schema-v3` created from it.
- Build is clean (only the known `rand` warning). `cargo test --workspace --locked`: 154 passed in 2.2 s, and 5 of 5 extra runs passed. No flakiness seen.

**Key finding for I3 (a live gap today, not just a 3D concern).** `KdfParams::verify` calls argon2 0.5.3 `verify_password`, which builds its parameters from the *stored* string (`T::Params::try_from(hash)` in password-hash 0.5.0). It also takes the stored algorithm and version. Argon2's own limits are `m <= u32::MAX` KiB and `t <= u32::MAX`, so whoever can write a hash row can make one login allocate terabytes, or run for years. It also means `argon2i` and `argon2d` hashes are accepted today.

## a) kdf.rs error handling
**Current production `expect` sites:**
- `Params::new(..).expect("valid params")` in `hash` and in `verify`;
- `hash_password(..).expect("hash")` in `hash`.

**Proposal:** a type that is valid by construction, and still never `expect`s.
- `KdfParams` keeps its private fields and gains read-only accessors `m_kib()`, `t()` and `p()`.
- **`pub fn KdfParams::new(m_kib, t, p) -> Result<KdfParams, KdfError>`:** validates with `argon2::Params::new` and against `STORED_HASH_LIMITS` (see e). The constants `OWASP` and `SIM_FAST` stay `const`, and a test checks that both pass `new`.
- **`pub enum KdfError { InvalidParams, Hashing, UnusableStoredHash }`:** derives `Debug`, `PartialEq` and `Copy`. It never carries a secret.
- **`pub(crate) fn hash(&self, secret) -> Result<String, KdfError>`:** both crate errors are mapped to `KdfError::Hashing`.
- **`pub(crate) fn check(&self, secret, stored) -> Result<Verified, KdfError>`:** new. `Verified { ok: bool, needs_rehash: bool }`. Hostile or garbage input gives `Err(UnusableStoredHash)`.
- **`pub fn verify(&self, secret, stored) -> bool`:** keeps its signature as `check(..).map(|v| v.ok).unwrap_or(false)`, so it fails closed. The CLI crack demo and 13 existing test asserts use it unchanged.

**Ripple through the engine:**
- `kdf_hash` returns `Result`. In `verify()` (the migration hash), `reset_password` and `wrap_dormant_users`, a `KdfError` maps to `StoreError::Unavailable`, so the public signatures are unchanged.
- An unusable stored hash in `login` maps to `StoreError::Corrupt` (see e).
- **Dummy hash:** `Engine::with_store` stays infallible and stores `dummy_hash: Option<String>`. If it could not be made, `dummy_verify` returns `Err(Unavailable)`, so every login past the gate fails closed with the same `Err` on every path. That case is unreachable with validated parameters, and a test covers it through a test-only constructor.

**Ripple elsewhere:** CLI 0 edits, `sim.rs` 0 edits.

**Mechanical test edits:** 5 `.unwrap()` additions on `SIM_FAST.hash` and `OWASP.hash` in `kdf.rs` tests (lines 119, 125, 138, 139, 147).

## b) hash_of restricted
- `pub fn hash_of` becomes `#[cfg(test)] pub(crate) fn hash_of`. Its 6 test uses stay as they are, so there are 0 test edits.
- **New `pub fn hash_preview(&self, name) -> Result<Option<String>, StoreError>`:** returns `kdf::preview(&hash)`, with `preview` changed so it never shows a single digest character:
  - Argon2 PHC: `$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hidden>` (the parameters and salt are not secret);
  - MD5: `md5$<hidden>`;
  - empty: `(empty / purged)` as today;
  - anything else: `<hidden>`.
- **Why the change is needed:** today's 72-character preview shows the *whole* MD5, and 18 digest characters (108 bits) of an Argon2 hash. Either is enough to test password guesses offline.
- `inspect_user` uses the same `preview`.

**Demo effect (needs your approval):** exactly 2 lines differ after masking, demo lines 14 and 20. `  [inspect] user0001 state=md5 hash=<MD5>` becomes `... hash=md5$<hidden>`. The Argon2 lines still mask to `<ARGON2>`, because the mask matches `$argon2id$...` up to the next space. The menu's inspect shows `md5$<hidden>` in the same way.

## c) Schema v3 (`SCHEMA_VERSION = 3`)
**`CREATE_AUDIT` becomes the v3 DDL:**
- the same table, indexes and 3 triggers;
- the `kind` CHECK gains `'login_rehashed', 'account_import_refused'` (13 kinds);
- `AuditKind::ALL` becomes `[AuditKind; 13]`.

**Paths in `ensure_schema`, all in the existing single IMMEDIATE transaction:**

| File version | Action |
|---|---|
| 0 | create the v3 schema |
| 1 | `CREATE_AUDIT` (v3) directly |
| 2 | rebuild the audit table (below) |
| 3 | no change |
| anything else, e.g. 4 or 99 | `Corrupt`, as today |

**The v2 to v3 rebuild.** Every statement is a constant; the one value is bound as `?1`.
```sql
SELECT seq FROM sqlite_sequence WHERE name = 'audit';            -- read into old_seq: Option<i64>
DROP TRIGGER audit_no_update; DROP TRIGGER audit_no_delete; DROP TRIGGER audit_no_replace;
CREATE TABLE audit_v3 ( ...same columns, v3 kind CHECK... ) STRICT;
INSERT INTO audit_v3 (id, ts, username, ip, kind, state_at_time)
    SELECT id, ts, username, ip, kind, state_at_time FROM audit ORDER BY id;
DROP TABLE audit;                                                  -- also drops its 2 indexes
ALTER TABLE audit_v3 RENAME TO audit;                              -- renames its sqlite_sequence row too
UPDATE sqlite_sequence SET seq = max(seq, ?1) WHERE name = 'audit'; -- only if old_seq was Some
CREATE INDEX audit_by_ip_ts ...; CREATE INDEX audit_by_username_ts ...; CREATE TRIGGER x3 ...;
PRAGMA user_version = 3;
```
- **Ids:** copying them explicitly keeps every id and its order.
- **AUTOINCREMENT:** carrying `old_seq` over keeps the counter exact, even if it was above `max(id)`, so an id is never reused.
- **Rollback:** any error drops the transaction, which rolls back. SQLite DDL is transactional, so the file stays exactly v2. `open` returns the mapped error, `Corrupt` for a constraint or schema clash.
- **No unsafe or string-built SQL.**

**Tests:**
1. A frozen `V2_SCHEMA` copy plus real data (users in all 4 states, 1 audit row of each of the 11 kinds, and `seq` set above `max(id)`) upgrades. Afterwards ids, order and content are identical, `seq` is kept, and the next id is `old_seq + 1`.
2. After the upgrade, raw UPDATE, DELETE and REPLACE still fail, a bad kind is still rejected, and both new kinds insert.
3. Rollback when the upgrade fails early (a stray table `audit_v3`) and late (a stray table named `audit_by_username_ts`, which fails *after* the DROP and RENAME). Both leave `user_version` 2, the original rows and ids, the 3 triggers, and no `audit_v3`.
4. Versions 4 and 99 are refused as `Corrupt`.
5. A fresh file is v3 with the same object list.
6. A v1 file goes straight to v3.
7. Reopening a v3 file is a no-op.
8. A row that breaks the CHECK, inserted with `ignore_check_constraints`, makes the copy fail and roll back.

**Changed assertions (version only):**
- `new_file_is_schema_version_2`: `assert_eq!(user_version(&db), 2)` (twice) becomes `3`, and the test is renamed `new_file_is_schema_version_3`.
- `version_1_file_upgrades_and_keeps_users`: `assert_eq!(user_version(&db), 2)` becomes `3`.

## d) New audit kinds
**`LoginRehashed`:**
- Shape: `(now, name, Some(ip), LoginRehashed, Some(Migrated))`.
- It replaces `LoginSucceeded` for that answer (one event per answer), inside the success compare-and-swap.

**`AccountImportRefused`:**
- Shape: `(last_login, name, None, AccountImportRefused, Some(<existing state>))`.
- It is written in the *same transaction* as the existence check. The trait method becomes `insert_user_audited_if_absent(name, user, imported: AuditEvent, refused: AuditEvent) -> Result<bool, _>`. On a conflict the store reads the existing state, stamps it into `refused` (new `pub(crate) AuditEvent::with_state_at_time`), appends it, and commits. A refused import still never changes the user row.
- Under the strict audit policy, a refusal whose event cannot be stored returns `Err` with nothing changed.
- **Ripple:** the trait, MemoryStore, SqliteStore and the `&S` forwarder, plus 3 test doubles (`FailingStore`, `GapStore`, `SlowStore`; mechanical, except that `FailingStore` must now apply `fail_audit` on refusals too).

**Changed assertions (5 tests from 3C, not 3):**
1. `reimport_does_not_downgrade_a_migrated_account`: `audit_count == events_before` becomes `events_before + 1`, and the last event is `(200, "alice", None, AccountImportRefused, Some(Migrated))`.
2. `audit_import_writes_one_event_and_a_refusal_writes_none`, renamed `..._and_a_refusal_writes_one`:
   - the expected list gains `ev(200, "alice", None, AccountImportRefused, Some(State::Migrated))`;
   - `audit_count == 2` becomes `3`.
3. `strict_audit_failure_on_reset_and_import_changes_nothing`: `Ok(ImportOutcome::AlreadyExists)` becomes `Err(StoreError::Unavailable)`. The snapshot and audit-count checks are unchanged.
4. `import_refuses_to_overwrite_an_account_in_any_state` (both stores): `audit_count == events_before` becomes `events_before + 1`, plus a check of the refused event's state.
5. `assert_parallel_imports_create_once` (both stores): `audit_count == 1` becomes `8`, plus `count_for(AccountImportRefused) == 7`.

## e) needs_rehash and hostile hashes (I2, I3, I5)
**Strict std-only parser:** `$argon2id$v=19$m=<d>,t=<d>,p=<d>$<salt>$<hash>`.
- Exactly 6 `$`-parts and exactly the `m,t,p` keys in that order, with no `keyid` or `data`.
- Decimal digits only, at most 10 per value, parsed as `u32` with no sign and no leading zeros.
- B64 characters only, with salt 11 to 64 characters and hash 22 to 86 characters.
- The total length is capped at 256.
- **Limits:** `STORED_HASH_LIMITS { m_kib: 262_144 (256 MiB), t: 16, p: 8 }`, raised to the policy's own values if those are higher. Argon2's minimum is `m >= 8p`.
- **Verification:** runs with an `Argon2` built from those *validated* numbers (`hash_password_into` into a bounded buffer, then a constant-time compare). It is never built from the crate's parse of the string.

**I3 answer: rejected as `Corrupt`.** Any hash that fails the parser or the limits (huge `m` or `t`, `p` over 8, argon2i or argon2d, `v=16`, extra fields, bad B64, oversize) never runs Argon2 with those parameters.
- `login` does one dummy verify and returns `Err(Corrupt)`, padded to 2 ops. Nothing is counted against the account or the IP (I7), and there is no rehash.
- Treating it as a wrong password instead would silently lock a real user out and count failures for corrupt data.
- The public `verify` returns `false` for it.

**Rehash rule:** `needs_rehash` is true when the stored `(m, t, p)` differs from the policy's, or the output length is not 32 bytes. It applies to Migrated accounts only (MD5 and wrapped accounts migrate anyway).

**Login change, one branch inside the existing success compare-and-swap:**
- The verdict's `new_hash` is computed when `ok && (state != Migrated || needs_rehash)`.
- On success with `state == Migrated && new_hash`, the compare-and-swap writes the new hash, resets the counters, sets `last_login` and writes the `LoginRehashed` event, all together.
- The outcome stays `Success { migrated_now: false, from: Migrated }`, so no public or CLI change.
- **On a lost race the cached verdict is dropped as usual,** because the hash changed:
  - another login rehashed first: re-verify at the policy parameters, no rehash, `LoginSucceeded`, 3 ops;
  - a reset landed in the gap: re-verify against the reset hash, 3 ops.

**Op table changes (I5):**

| Path | Ops |
|---|---|
| Migrated, stale parameters, correct password | 2 (verify old, hash new) |
| Migrated, stale parameters, wrong password | **2** (verify, then one dummy) |
| Hostile or unusable hash | 2 (padded `Err`) |
| Lost races | +1 per re-verify, as before |

All other rows are unchanged, and the dummy hash still uses the policy's current parameters.

**Where cost still differs:** the *op count* is now independent of the password on every path. Wall time still varies with the *stored* parameters, though. A verify at old cheap parameters is faster, so timing can reveal that an account carries old parameters, but never whether the password is right. The extra dummy (my recommendation, R4) keeps such accounts at least as slow as an unknown user. Without it, a wrong guess on a stale account would be measurably *faster* than an unknown name, which is a username oracle while the parameters change.

## f) tune
**Search:** `pub fn recommend(target: Duration, ceiling_kib: u32, mut time: impl FnMut(KdfParams) -> Result<Duration, KdfError>) -> Result<Recommendation, KdfError>`.
1. Start at the OWASP floor (19456, 2, 1), with `p` fixed at 1.
2. Double `m` while the measured time is at or under the target and `2m <= ceiling`.
3. Binary-search `m` in 1024 KiB steps between the last good and first bad value.
4. If `m` reached the ceiling with time to spare, raise `t` by 1 up to `t = 10`.
5. Each probe takes the median of 3 timings.
6. If even the floor exceeds the target, return the floor, flagged `slower_than_target`.
7. The search is bounded at under 64 probes.

**Determinism:** the result is a pure function of the timer's answers, so a fake timer (for example `ms = m * t / 1000`) gives exact, repeatable results. The tests check:
- the floor is never undercut;
- the ceiling is never exceeded;
- it stops when `t` hits 10;
- the call count is bounded;
- the same inputs give the same output.

**Ceiling:** default 256 MiB, and capped at `STORED_HASH_LIMITS.m_kib`, so anything it recommends is always verifiable.

**CLI:** `cargo run -- tune [--target-ms N (default 250)] [--max-mib N (default 256)]`, using a real timer (`Instant` around `KdfParams::hash`). It never builds an engine or opens a store. It prints the steps it measured, then `recommended: m=<..> t=<..> p=1 (~<ms> ms per hash here)` and `Nothing was read or changed.` It is added to `help`.

## g) export vs hash_of
Export is an explicit admin action:
- **`pub fn export_hashes(&mut self, names: &[String]) -> Result<Vec<(String, String)>, StoreError>`:** new.
- `export_hash_slice` becomes `&mut self`.

`&mut` means they cannot be called through the shared `&Engine` that serves logins, and the doc comments say they are exclusive admin operations.

**CLI edits:**
- `main.rs:69` uses `hash_preview`, and `:575` (menu inspect) does too.
- `:113` (the "raw MD5 at rest?" check) uses `b.export_hashes`.
- `:350` (export) and `:498` (menu crack demo, which already has `&mut Engine`) use `export_hashes`.
- `main.rs:342` goes back from `let eng` to `let mut eng` (undoing one of 3C's 2 removals).
- The 3 `.expect("known user")` at 69, 350 and 498 disappear.

**What stays restricted:** no `&self` method returns or prints a digest.

**Not covered:** opening the SQLite file directly reads everything. Anyone with file access is out of scope.

## h) Username oracle: proposal and results from a scratch copy
- **Variant A:** the throttled-account path also calls `record_ip_failure`.
- **Variant B (recommended):** variant A, plus both expired paths (lazy and already expired), which have the same oracle for `Expire` policies.
- **Demo:** masked-identical for both variants (118 lines, simulation numbers unchanged). The menu smoke test is unaffected.
- **Failing tests:** A fails 5, B fails 6.

**Assertions that would change:**
1. `account_throttled_attempts_are_not_counted_as_failures`:
   - The loop `10 × matches!(.., Throttled{scope: Account, ..})` becomes 5 × `Account`, then `Throttled{scope: Ip, ..}`. The IP is blocked after 5 free failures.
   - `ips[IP].failures == 1` becomes `6`.
   - Account `failures == 1` is unchanged.
2. `race_bad_password_loses_to_another_bad_password` (both stores): `e.ip_failures(IP3) == 0` becomes `1`.
3. `parallel_logins_on_{memory,sqlite}_store`:
   - spread guesses: `ip_failures == bad` becomes `bad + throttled`;
   - same instant: `ip_failures == 1` becomes `THREADS`.
4. B only, `expired_account_is_revealed_without_the_right_password`: `!ips.contains_key(IP)` becomes `ips[IP].failures == 1`.

**Recommendation: B.** Every `Denied` answer then charges the IP equally.

**Trade-off:** a real user who keeps retrying a locked or expired account now throttles their own IP, shared NAT IPs included. An unknown-name typo already does that today. The internal `retry_at` still differs (a test documents it as surprising), but `PublicOutcome` hides it.

## i) Risks, and what is left for 3E and Phase 2
**Risks:**
- The v2 to v3 rebuild is the riskiest change. It is covered by the copy and rollback tests and a mutation check (Checkpoint 2).
- 256 MiB limit × 16 permits = 4 GiB worst case, if stored hashes may legitimately use the full ceiling. That is acceptable only because only an admin sets the parameters.

**Left for 3E and Phase 2:**
- **IP burst gap:** up to gate-capacity failures beyond the free ones, because check and count are separate.
- **Audit retention and rotation:** the log is append-only and unbounded.
- **Restart limit:** under heavy contention a login can return `Err` after 4 lost rounds.
- **Connection pool:** `SqliteStore` uses one `Mutex<Connection>`, which serializes everything.
- **Not audited:** shed logins (by design), and IP-throttled answers still write a row.
- **Process-wide state:** batch, reset and import stay unconditional across processes, and the admission cap is per process.
- **Remaining production `expect`s, outside `kdf.rs`:**
  - CLI: 9 (file I/O in `cmd_export`, plus the "known user" ones, 3 of which go away in b);
  - `sim.rs`: 7 (`"in-memory store"`, `"workspace root"`).
- **`rand`:** an unused dependency, untouched as instructed.

**Decisions I need:**
1. the b demo diff (2 lines);
2. AccountImportRefused written atomically, with the 5 assertion changes;
3. R4: a dummy op after a wrong guess on stale parameters;
4. the limits `256 MiB / t 16 / p 8`;
5. h, variant A or B.
