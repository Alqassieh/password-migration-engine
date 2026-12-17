# Step 3C final report: concurrency and uniformity

Branch `step3c/concurrency-and-uniformity`, from main `5a12122` (v0.0.6-audit-log). Not merged.
**Commits:** `5e29b23` fix WAL retry; `4de67a5` compare-and-swap and `&self` login; `d7017d2` admission gate, uniform cost, public outcome; `073b2a0` import never overwrites.

## Compare-and-swap API (Store)
`put_user_audited_if_unchanged(&self, name, expected: &UserRecord, new, event) -> Result<bool, StoreError>` and `insert_user_audited_if_absent(&self, name, user, event) -> Result<bool, StoreError>`. `Ok(false)` means nothing was written and no event was stored.
MemoryStore checks and writes under one lock. SqliteStore runs an UPDATE whose WHERE covers every column (or `INSERT .. ON CONFLICT DO NOTHING`), then the audit insert, in one IMMEDIATE transaction, rolling back unless exactly 1 row changed. `UserRecord` derives `PartialEq` (no `Debug`).

## Login flow (`&self`; import, reset and the batch jobs stay `&mut self`, documented as exclusive)
IP check under a short lock (if blocked: audit, `Throttled { Ip }`), then an admission permit (or `Overloaded`), then up to 4 rounds: read, check the throttle and expiry on the fresh record, verify (reused while state and hash are unchanged), compare-and-swap the record and its event. A lost round writes and audits nothing; after 4 lost rounds, `Err(Unavailable)` with nothing counted.

## Admission gate
`AdmissionGate { new(capacity), try_acquire() -> Option<Permit<'_>>, in_flight(), capacity() }`: one `AtomicUsize` raised by a compare-and-swap loop, never waits, and the RAII `Permit` gives its place back on drop. The default capacity is 16 (`Policy::with_max_concurrent_logins`). Shed logins return `Overloaded { retry_at: now + 1 }` with 0 store access and 0 Argon2, are counted in `shed_count()`, and are not audited (documented on `login`).

## Argon2 operations per attempt (each row has a test)
IP throttled, shed, first read fails: 0. Unknown user, account throttled, lazy expiry, already expired, MD5 wrong: 1 dummy verify. MD5 correct: 1 hash. Wrapped wrong, migrated wrong or correct: 1 verify. **Wrapped correct: 2** (verify, then rehash). **Any `Err` after work began: padded to 2.** Lost races: +1 per re-verification (MD5 migration lost: 2, wrapped: 3).

## Public mapping
`Success` → `Success`; `InvalidCredentials`, `Throttled { Account }`, `PasswordResetRequired` → `Denied`; `Throttled { Ip }`, `Overloaded` → `TooManyAttempts { retry_after = retry_at.saturating_sub(now) }`; `Err` → `Unavailable`. Not used by the CLI yet.

## Mechanical edits
Existing tests: 35 `let mut` became `let` (30 `auth.rs`, 5 `sqlite_store.rs`) and 6 IP-map reads take the lock. CLI: 2 `mut` removed (`main.rs:245`, `:342`). Plus 2 widened `use` lines in this step's own `concurrency_tests.rs`.

## Changed assertions (approved at Checkpoint 0, section g)
1. **`reimport_downgrades_a_migrated_account` was renamed to `reimport_does_not_downgrade_a_migrated_account`.**
   - Doc comment: "Surprising: importing an existing username silently replaces a migrated account with MD5." became "Importing an existing username is refused and leaves the account as it was."
   - `e.import_md5_hash("alice", &md5_hex("other"), 200).unwrap();` became `assert_eq!(e.import_md5_hash(..).unwrap(), ImportOutcome::AlreadyExists);`
   - `assert_eq!(e.state_of("alice").unwrap(), Some(State::Md5));` became `Some(State::Migrated)`.
   - `assert_eq!(hash(&e, "alice"), md5_hex("other"));` became `assert!(SIM_FAST.verify(PW, &hash(&e, "alice")));`
   - Added: the audit count is unchanged.
2. **`audit_import_events_record_the_previous_state` was renamed to `audit_import_writes_one_event_and_a_refusal_writes_none`.**
   - The doc comment was replaced.
   - The re-import line became `assert_eq!(.., ImportOutcome::AlreadyExists)`.
   - The expected event `ev(200, "alice", None, AccountImported, Some(State::Migrated))` was removed.
   - Added: `audit_count == 2`.
3. **`strict_audit_failure_on_reset_and_import_changes_nothing`.**
   - Old: `assert_audit_failure_changes_nothing(&mut e, &["alice"], |e| e.import_md5_hash("alice", &md5_hex("x"), 200));`
   - New: with `fail_audit` on, `assert_eq!(e.import_md5_hash("alice", ..), Ok(ImportOutcome::AlreadyExists))`, the snapshot is unchanged, and the audit count is unchanged.

## Mutation checks (scratch copies, deleted)
Compare-and-swap made unconditional (both stores): 16 fail. No unknown-user dummy verify: 2 fail. No `Err` padding: 4 fail. Import overwrites again: 7 fail (the 3 changed tests, refusal in every state on both stores, parallel import on both stores).

## Tests, runtime, verification
- **Count:** 154 (103 at v0.0.6). The suite takes 2.2 s locally. 15 of 15 reruns passed, and 30 of 30 after Checkpoint 1.
- **Multi-threaded tests, in ms:** correct logins (memory 13.5, SQLite 27.0); spread wrong guesses (12.6, 22.5); same-instant wrong guesses (11.4, 21.4); two SQLite connections 51.9; admission cap 25.8; gate holders 6.0; parallel imports (3.6, 22.7); concurrent open 618.
- **Demo:** 118 lines on both versions, identical after masking, against a worktree of v0.0.6-audit-log (removed afterwards).
- **Menu:** user0003 + dragonfly moves md5 2500 / migrated 0 to 2499 / 1. Cargo.toml and Cargo.lock unchanged; no database files.
- **Clippy:** `Rng::next` only, plus cargo's own `unused dependency rand` warning, which is on main too.

## Noticed, not changed (3D/3E)
- **Username oracle:** an unknown user charges the IP, but a throttled account does not, so `TooManyAttempts` reveals a name's existence. Known limitation.
- **`kdf.rs`:** uses `expect` in production code. `rand` is an unused dependency (a `Cargo.toml` change is outside this step).
- **IP-throttle gap:** the IP check and the failure count are separate, so a burst from one IP can exceed the free failures by up to the gate's capacity.
- **Admin writes:** they stay unconditional, which is safe only if no other process logs in at the same time. The admission cap is per process.
- **Audit gaps:** shed logins and refused imports are not audited (candidate audit kinds for 3D). IP-throttled answers still write an audit row and are never shed.
- **Restart limit:** under heavy contention a login can return `Err` after 4 lost rounds, as intended.
- **Dummy cost:** it matches only hashes made with the current parameters (`needs_rehash` in 3D).
