# Step 3C, Checkpoint 0: concurrency and uniformity design proposal

Proposal only. Written 2026-12-17. No code has changed.

**Status:** branch `step3c/concurrency-and-uniformity` created from `main`, which matches `origin/main` at `5a12122` (tag `v0.0.6-audit-log`). `cargo build --workspace --locked` passes. `cargo test --workspace --locked` passed 103/103 on 5 reruns, **but the first run failed 102/103** (see section 0).

**Decisions I need from you:**

1. **The wrapped-account cost rule (section e).** I recommend R2 plus R3: a correct password on a wrapped account costs 2 operations, and every `Err` returned after Argon2 work is padded to 2. This conflicts with the literal "exactly one per attempt on every path", which no design can meet for a wrapped account that migrates.
2. **The changed assertions for import (section g).** There are 3 tests, not 2: the third is a strict-audit test that re-imports.
3. **Removing 2 `mut` keywords in the CLI** that would otherwise become compiler warnings (section c). Rule 6 allows CLI edits only for forced match arms.
4. **A 4th `PublicOutcome` variant, `Unavailable`, for `Err` (section f).**
5. **Whether to fix the pre-existing flaky SQLite open (section 0) in this step.**

---

## 0) Pre-existing flaky test found while running the baseline (not caused by this step)

- **Which test:** `sqlite_store::tests::concurrent_writers_with_separate_connections`, from Step 3B-2.
- **How often:** it failed 1 time in 45 full-suite runs, and 13 times in 150 runs of the test alone. The error is `Err(Unavailable)`.
- **Diagnosis:** I added temporary `eprintln`s to `SqliteStore::open`, then reverted them; the tree is clean.
  - When four connections open a brand-new file at the same moment, the first `PRAGMA journal_mode=WAL` can return `SQLITE_BUSY` immediately ("database is locked").
  - SQLite does not run the busy handler for that pragma in this situation, so the 5-second busy timeout never applies.
- **Effect in production:** two processes that create the same new database file at the same instant can fail to open it. Once the file exists in WAL mode, the problem goes away.
- **CI:** CI passed on 5a12122 by luck.
- **Proposed fix (needs your approval because it is outside 3C):**
  - Retry the WAL pragma while it returns `SQLITE_BUSY`, sleeping a few milliseconds between tries, for a total that stays inside the existing busy timeout (5 s). Then fail with `Unavailable` as today.
  - The change is about 10 lines in `open` plus one test that runs the 4-thread open 50 times.
  - No schema change, no new dependency.
- **If you'd rather not fix it now:** the new 3C multi-threaded SQLite tests open their connections one after another before starting threads, so they are not affected. The old test stays flaky.

## a) Compare-and-swap Store API

### New trait methods (all fallible, all atomic with their audit event)

```rust
/// Replaces the record with `new` only if the stored record still equals `expected` in every field, and
/// appends `event` in the same atomic step. Ok(true): both written. Ok(false): the record changed (or no
/// longer exists) since it was read; nothing is written and no event is stored.
fn put_user_audited_if_unchanged(&self, name: &str, expected: &UserRecord, new: UserRecord, event: AuditEvent)
    -> Result<bool, StoreError>;

/// Inserts the record only if no account has this name, and appends `event` in the same atomic step.
/// Ok(true): both written. Ok(false): the name exists; nothing is written and no event is stored.
fn insert_user_audited_if_absent(&self, name: &str, user: UserRecord, event: AuditEvent) -> Result<bool, StoreError>;
```

- **No extra append path for a lost race.** A lost compare-and-swap writes nothing and stores no event. The login re-reads and makes its decision again. The final decision is then audited exactly once, either by a compare-and-swap that wins or by `append_audit` for a no-change answer such as "account throttled".
  - If the restarts run out, the login returns `Err(Unavailable)` without an event, the same as every other `Err` today.
- **Kept as they are:**
  - `put_user_audited` and `put_users_audited` stay unconditional, because the admin operations (reset and the two batch jobs) overwrite on purpose. Their exclusivity is covered in section c.
  - `put_user` and `put_users` also stay. Engine does not use them.
- **`UserRecord` gets `#[derive(PartialEq)]`.** All of its fields are already comparable. I am NOT adding `Debug`: it would make it easy to print a hash in a log or test message.

### MemoryStore
Inside its single mutex:
- **Compare-and-swap:** look up `name`. If the stored record is present and `== expected`, insert `new` and push the event; return `true`. Otherwise return `false`.
- **Insert-if-absent:** the same, but checks `!contains_key`.
- Nothing can fail once the lock is held, so both writes happen or neither does.

### SqliteStore
- **Compare-and-swap:** `BEGIN IMMEDIATE`, then:
  ```sql
  UPDATE users SET hash = ?1, state = ?2, failures = ?3, next_allowed = ?4, last_login = ?5
   WHERE name = ?6 AND hash = ?7 AND state = ?8 AND failures = ?9 AND next_allowed = ?10 AND last_login = ?11
  ```
  - If `rows_affected == 1`, run `insert_audit` and commit, returning `true`.
  - If it is 0, drop the transaction (rollback) and return `false`.
  - Any error rolls back both writes and returns `Err`.
  - Every value is a bound parameter. Text compares byte for byte (BINARY collation).
- **Insert-if-absent:** `BEGIN IMMEDIATE`, then `INSERT INTO users (...) VALUES (...) ON CONFLICT (name) DO NOTHING`. If `rows_affected == 1`, insert the audit row and commit, returning `true`. Otherwise roll back and return `false`.
- **Note:** `SqliteStore` has one `Mutex<Connection>`, so threads in one process run their store calls one at a time. Compare-and-swap is what keeps two processes, or two `SqliteStore` connections, correct. Section h tests both cases.

## b) Login control flow

```text
login(&self, name, password, ip, now) -> Result<LoginOutcome, StoreError>
  ops = 0                                        // Argon2-cost operations done by this attempt
  // 1) IP check: short lock on the in-memory IP map; no Argon2, no store read
  if ip is blocked:
      append_audit(LoginBlockedIpThrottle, state None)?        // Err here: 0 ops, nothing counted
      return Throttled { Ip, retry_at }
  // 2) admission: never waits
  permit = gate.try_acquire() else { shed += 1; return Overloaded { retry_at: now + 1 } }   // no store access
  // 3) up to MAX_ROUNDS = 4 rounds (the first try plus 3 restarts)
  cached = None                                  // (state, hash) -> verdict { ok, new_hash: Option<String> }
  for round in 0..MAX_ROUNDS:
      user = store.get_user(name) ?→ pad_err    // read Err: pad, then Err (pad does nothing while ops == 0)
      if user is None:                           // unknown user
          if ops == 0: dummy_verify(password)
          append_audit(LoginUnknownUser, None) ?→ pad_err
          record_ip_failure(ip); return InvalidCredentials { retry_at }
      if now < user.next_allowed:                // account throttled
          if ops == 0: dummy_verify(password)
          append_audit(LoginBlockedAccountThrottle, user.state) ?→ pad_err
          return Throttled { Account, retry_at: user.next_allowed }
      if Expire && user.state == Md5 && now >= deadline:   // lazy expiry
          if ops == 0: dummy_verify(password)
          new = user with hash cleared, state Expired
          if CAS(user, new, LoginBlockedExpired md5) ?→ pad_err: return PasswordResetRequired
          continue                               // lost: restart from the read
      if user.state == Expired:
          if ops == 0: dummy_verify(password)
          append_audit(LoginBlockedExpired, Expired) ?→ pad_err
          return PasswordResetRequired
      // verification: depends only on (state, hash)
      verdict = cached if cached matches (user.state, user.hash), else:
          Md5:        ok = ct_eq(md5(pw), hash); if ok { new_hash = kdf.hash(pw) } else { dummy_verify(pw) }   // 1 op
          WrappedMd5: ok = kdf.verify(md5(pw), hash);            // 1 op
                      if ok { new_hash = kdf.hash(pw) }          // +1 op, only on a correct password
          Migrated:   ok = kdf.verify(pw, hash)                  // 1 op
          cached = verdict
      if !ok:
          new = user with failures + 1, next_allowed = now + backoff(failures + 1)
          if CAS(user, new, LoginBadPassword user.state) ?→ pad_err:
              ip_next = record_ip_failure(ip)    // only after the write succeeded
              return InvalidCredentials { retry_at: max(acct, ip) }
          continue                               // lost: re-read and re-check the gates; verdict reused if (state, hash) unchanged
      else:
          new = user with failures 0, next_allowed 0, last_login now, plus (new_hash, Migrated) if the verdict has one
          if CAS(user, new, LoginMigrated / LoginSucceeded, from user.state) ?→ pad_err: return Success { migrated_now, from }
          continue
  pad_err(); return Err(Unavailable)             // too many lost races
  // permit dropped here, and on every return above (RAII)

pad_err: before returning any Err, perform dummy_verify until ops >= 2 if ops > 0 (rule R3, section e).
```

- **Which state counts as "before" for audit events:** always the state of the record the winning compare-and-swap replaced. That is the fresh record, never a stale one.

### What happens on a lost race, per path
On a lost round nothing is written and nothing is audited; the next round's outcome is audited once.

| Path that lost | What changed underneath | Next round |
|---|---|---|
| Migrate (MD5 or wrapped, correct password) | another login migrated it (state and hash changed) | Restart. The new Argon2id hash is verified (+1 op), giving `Success { migrated_now: false, from: Migrated }` and a `LoginSucceeded` event. No second rehash, so I2 holds. |
| Migrate | only counters changed (a concurrent wrong guess) | Cached verdict and `new_hash` reused, no new op. If the fresh record is now throttled, the answer is `Throttled { Account }`. Otherwise the compare-and-swap is retried on the fresh counters. |
| Migrate | `reset_password` ran (state Migrated, new hash) | Restart, verify against the reset hash. The old password now fails, so the answer is `LoginBadPassword` on the reset record. The reset hash is kept, so I4 holds. |
| Bad password | counters changed | Verdict reused. If throttled now: `LoginBlockedAccountThrottle`, failures untouched. Otherwise failures = fresh + 1. I3 holds: every `LoginBadPassword` event is exactly one +1. |
| Bad password | state or hash changed (migrated, reset) | Restart and verify again (+1 op). |
| Success (already migrated) | counters changed | Verdict reused. Counters are reset on the fresh record; if the fresh record is throttled, the answer is `Throttled { Account }`. |
| Success | hash changed (reset) | Restart, verify against the new hash. |
| Lazy expiry | a login migrated it first, or a reset ran | Restart, then take the verification path (no new dummy op, because `ops` is already 1; see section e). |
| Lazy expiry | another lazy expiry won | Restart, then "already expired" with `append_audit` (no new op). |
| Any path | the record changes on every round (a hostile or broken writer) | After 4 rounds: `Err(Unavailable)` (padded), no event, nothing counted against the account or the IP. |

The gates (account throttle, expiry) are re-checked on each fresh record, because the fresh record is the truth. Only the verification result is cached, and only while (state, hash) stay the same (I5).

## c) Interior mutability and `&self`

- **`ips`:** `BTreeMap<String, IpRecord>` becomes `Mutex<BTreeMap<String, IpRecord>>`.
  - The lock is held only for the IP check and for `record_ip_failure`, never during Argon2 or store calls.
  - A poisoned lock returns `Err(Unavailable)`. This happens before any Argon2 work, so it costs 0 ops.
- **New fields:**
  - `gate: AdmissionGate`
  - `shed: AtomicU64`
  - `dummy_hash: String`
  - `argon2_ops: AtomicU64`, a crate-private counter that every Argon2 call goes through and that the tests read
- **Become `&self`:** `login` and `inspect_user` (it only reads and calls `login`).
- **Stay `&mut self`:** `import_md5_hash`, `reset_password`, `expire_dormant`, `wrap_dormant_users`. Each gets a doc line: "Exclusive admin operation: must not run while logins are in flight, in this process or in any other process sharing the database."
  - Within one process, `&mut self` already makes this true. Across processes it is a documented rule only; see risks.
- **Thread safety:** `Engine<MemoryStore>` and `Engine<SqliteStore>` will be `Sync`. Every field is `Sync`, and `Mutex<Connection>` is `Sync` because `Connection: Send`. `Engine<FailingStore>` is not `Sync`, because it uses `Cell`; it is only used in single-threaded tests.

### Mechanical edits this causes (estimate; exact counts in the Checkpoint 1 report)
- **About 35 `let mut e` become `let e`:** 30 in `auth.rs` tests and 5 in `sqlite_store.rs` tests. These are bindings that only call `login` or `inspect_user`. Leaving `mut` would give `unused_mut` warnings.
- **6 reads of `e.ips` in `auth.rs` tests** become `e.ips.lock().unwrap()...`. There are 5 assertions plus the `snapshot` helper.
- **CLI (needs approval):** 2 `let mut eng` become `let eng`, at `main.rs:245` (the inspect command) and `main.rs:342` (export). They would otherwise be compiler warnings. All other CLI and `sim.rs` engines still call `&mut self` methods.
- **No changed assertions in Checkpoint 1.**

## d) Admission gate

```rust
/// A non-blocking cap on concurrent logins past the IP check. Std only: one AtomicUsize.
pub struct AdmissionGate { in_flight: AtomicUsize, capacity: usize }
impl AdmissionGate {
    pub fn new(capacity: usize) -> Self;          // capacity 0 sheds everything (useful in tests)
    /// Takes a permit if one is free; never waits. A compare_exchange loop, so the count never goes above capacity.
    pub fn try_acquire(&self) -> Option<Permit<'_>>;
    pub fn in_flight(&self) -> usize;
}
pub struct Permit<'a> { gate: &'a AdmissionGate }
impl Drop for Permit<'_> { fn drop(&mut self) { self.gate.in_flight.fetch_sub(1, Ordering::AcqRel); } }
```

- **Capacity:** `Policy::with_max_concurrent_logins(self, n) -> Self`, default **16**.
  - Each in-flight OWASP Argon2 uses 19 MiB, so 16 cap Argon2 memory near 304 MiB.
  - The simulation, demo and menu run one login at a time, so they never shed with any capacity of 1 or more.
- **Where it is taken:** right after the IP check, before the first store read. The permit is held until `login` returns, including the write.
  - That limits in-flight logins, not only Argon2 calls. A permit released between the hash and the write would allow more concurrent writers than intended, for no gain.
- **How a shed request is reported:**
  - **Outcome:** a new variant `LoginOutcome::Overloaded { retry_at: u64 }`, with `retry_at = now + 1`.
  - **Notice text:** "The service is busy. Try again in 1s (t=…)." It is added in `policy.rs`, inside `notice()`; that is the one forced match arm, in the engine crate.
  - **No forced CLI edits:** both CLI matches on `LoginOutcome` (`main.rs:75` is an `if let`; `main.rs:627` ends in `other =>`) and the match in `sim.rs:276` (ends in `_ => {}`) already have catch-alls.
- **Shed counter:** `shed: AtomicU64` with `pub fn shed_count(&self) -> u64`.
  - Shed requests are **not audited**. This is the one deliberate exception to "every answer is audited" (I8), and it will be documented on `login`. A shed must stay cheap: no store read, no write, no Argon2.
  - The detector sees shed load only through this counter.

## e) Argon2-cost operations per login path

"Op" is one Argon2id computation with the policy's parameters. The **dummy hash** is created once in `Engine::with_store` as `kdf.hash(<fixed placeholder>)`; that creation is not counted per attempt. A dummy verify runs `kdf.verify(password, &dummy_hash)` and ignores the result.

| # | Path | Ops performed | Ops per attempt |
|---|---|---|---|
| 1 | IP throttled | none (before admission) | 0 |
| 2 | Shed (`Overloaded`) | none | 0 |
| 3 | Store read fails in the first round | none | 0 |
| 4 | Unknown user | dummy verify | 1 |
| 5 | Account throttled | dummy verify | 1 |
| 6 | Lazy expiry (MD5 at the deadline) | dummy verify | 1 |
| 7 | Already expired | dummy verify | 1 |
| 8 | MD5, wrong password | dummy verify (the MD5 check itself is not Argon2) | 1 |
| 9 | MD5, correct password | hash for migration | 1 |
| 10 | Wrapped, wrong password | verify real hash | 1 |
| 11 | **Wrapped, correct password** | verify real hash + hash for migration | **2** |
| 12 | Migrated, wrong password | verify real hash | 1 |
| 13 | Migrated, correct password | verify real hash | 1 |
| 14 | Any `Err` after work began (write fails, later read fails, restarts run out) | padded with dummy verifies to **2** (R3) | 2 |
| 15 | Lost race where (state, hash) changed | +1 per re-verification | 1 + restarts (+1 more if case 11) |

### Why a wrapped account cannot be "exactly one"
Migrating a wrapped account needs two things: proof of the password (a verify against Argon2id(MD5(pw))) and a new salted hash of the password itself. Both are full Argon2 computations, and no cheaper equivalent exists. The options:

- **R2 (recommended): allow 2 ops on case 11 only.**
  - That extra cost comes only with a `Success` answer, which already tells the caller the password was right. A wrong password on a wrapped account costs 1, the same as an unknown user.
  - Timing therefore shows nothing that the response doesn't.
- **R3 (recommended, required by R2): pad every `Err` after work began to 2 ops.**
  - Without it, a failing store recreates the Step 3B-3 timing finding on wrapped accounts: a correct password gives a slow `Err` (2 ops), a wrong one a fast `Err` (1 op), and neither is counted.
  - With padding, every such `Err` costs 2, so I7 holds.
  - It is cheap, because it happens only while the store is failing.
- **Rejected: always 2 ops on every path.** Fully uniform, but it doubles the cost of every login, including every attacker guess, and halves throughput under the cap.
- **Rejected: 2 ops for every wrapped account, right or wrong.** That would make a wrapped account cost more than an unknown name, which reveals that the username exists.

### Already-migrated accounts
One verify on success or failure. A success doesn't rehash (no `needs_rehash` until 3D), so it is 1 op either way.

### Where cost still differs (honest list)
- **Verify vs hash:** a verify parses a PHC string, and a hash generates a salt (an OsRng call) and encodes one. These differ by microseconds against milliseconds of Argon2.
- **Stored hashes made with other parameters:** verify runs with the parameters inside the stored hash. A hash made under different parameters (after future tuning) costs differently from the dummy. That is part of Step 3D (`needs_rehash`).
- **MD5 check:** `md5_hex` plus `ct_eq` adds microseconds on MD5 paths only.
- **Lost races (case 15):** they add ops. They are caused by concurrent legitimate changes, and an attacker who races their own requests against an MD5 account triggers at most one migration.
- **IP-throttled and shed answers (0 ops)** are fast. That is intended: the response itself already says "too many attempts".
- **Store latency:** audit and record writes differ in fsync count. An append is 1 write; a compare-and-swap is an UPDATE plus an INSERT, with one fsync per commit. The two are roughly equal, but not measured as equal.

### How it is tested
`argon2_ops` is incremented inside the engine's only two Argon2 wrappers. For each row of the table, a test measures the change in the count across one `login` call and asserts the exact number. No wall-clock timing is used.

## f) PublicOutcome

```rust
/// What an outside caller may be told. Built only through `LoginOutcome::public`.
pub enum PublicOutcome {
    Success,
    /// Wrong password, unknown user, throttled account, or expired account: one indistinguishable answer.
    Denied,
    /// Only for IP-scope throttling and load shedding, which describe the caller's network, not an account.
    TooManyAttempts { retry_after: u64 },
    /// The store failed (any Err). Proposed 4th variant; see below.
    Unavailable,
}
impl LoginOutcome { pub fn public(&self, now: u64) -> PublicOutcome; }
pub fn public_result(r: &Result<LoginOutcome, StoreError>, now: u64) -> PublicOutcome;  // Err -> Unavailable
```

| LoginOutcome | PublicOutcome |
|---|---|
| `Success { .. }` | `Success` |
| `InvalidCredentials { .. }` (wrong password or unknown user) | `Denied` |
| `Throttled { scope: Account, .. }` | `Denied` |
| `PasswordResetRequired` | `Denied` |
| `Throttled { scope: Ip, retry_at }` | `TooManyAttempts { retry_after: retry_at - now }` |
| `Overloaded { retry_at }` | `TooManyAttempts { retry_after: retry_at - now }` |
| `Err(_)` | `Unavailable` |

- **`retry_at` is dropped.** `Denied` carries no value, which closes the Step 2 username leak (where `retry_at` differed between known and unknown names) at the public boundary.
- **What a legitimate user sees:**
  - **Locked out by backoff:** `Denied` even with the right password, until `next_allowed`, which is at most 1 hour. They recover by waiting.
    - Attempts while locked are not counted, so retrying doesn't make it worse.
    - The internal notice ("Too many attempts from this account…") is for operators and logs only.
  - **Expired:** `Denied` for every password. They recover through `reset_password`, which has to be reached by a separate route, such as a "forgot password" flow that always answers "if the account exists, we sent instructions".
- **Known tradeoff:** a real user can't tell "wrong password" from "locked" or "expired", so support load goes up. That is the price of not telling an attacker that an account exists, is locked, or is expired.
- **Why a 4th variant:** reporting a store failure as `Denied` would make users retry passwords, and reporting it as `TooManyAttempts` would be untrue. `Unavailable` reveals nothing about the account, because every path returns the same `Err` (I7).
- **Where it is used:** not in the CLI in this step. The CLI keeps printing the detailed internal outcome, so demo output is unchanged.

## g) Import: no downgrade

- **New behavior:** `import_md5_hash(&mut self, name, md5, last_login) -> Result<ImportOutcome, StoreError>` with `pub enum ImportOutcome { Imported, AlreadyExists }`.
  - It uses `insert_user_audited_if_absent`: one atomic step, with no separate read first, so the read-then-write race noted in 3B-3 is gone.
  - The event is `AccountImported`, with `state_at_time = None` (always a new account) and `ts = last_login`, as before.
- **A refused import writes nothing and stores no event.** No new audit kind (rule 2). An `AccountImportRefused` kind would be a 3D candidate.
- **Callers:** none need edits. The CLI's `or_exit(e.import_md5_hash(..))` and `sim.rs`'s `.expect(..)` ignore the value, and the tests use `.unwrap()`. `ImportOutcome` is not `#[must_use]`, so there are no new warnings. The CSV data has no duplicate usernames (checked), so the simulation's numbers can't change.

### Existing tests that assert the old behavior, and the proposed changes

1. **`auth.rs` `reimport_downgrades_a_migrated_account`**, renamed to `reimport_does_not_downgrade_a_migrated_account`.
   - Doc comment, old: `/// Surprising: importing an existing username silently replaces a migrated account with MD5.`
     New: `/// Importing an existing username is refused and leaves the account as it was.`
   - Old: `e.import_md5_hash("alice", &md5_hex("other"), 200).unwrap();`
     New: `assert_eq!(e.import_md5_hash("alice", &md5_hex("other"), 200).unwrap(), ImportOutcome::AlreadyExists);`
   - Old: `assert_eq!(e.state_of("alice").unwrap(), Some(State::Md5));`
     New: `assert_eq!(e.state_of("alice").unwrap(), Some(State::Migrated));`
   - Old: `assert_eq!(hash(&e, "alice"), md5_hex("other"));`
     New: `assert!(SIM_FAST.verify(PW, &hash(&e, "alice")));`
2. **`auth.rs` `audit_import_events_record_the_previous_state`**, renamed to `audit_import_writes_one_event_and_a_refusal_writes_none`.
   - Doc comment, old: `/// The re-import downgrade (a known weakness, not fixed here) is visible: the event keeps the prior state.`
     New: `/// A new account's import is audited; a refused re-import changes nothing and writes no event.`
   - Old: `e.import_md5_hash("alice", &md5_hex("other"), 200).unwrap();`
     New: `assert_eq!(e.import_md5_hash("alice", &md5_hex("other"), 200).unwrap(), ImportOutcome::AlreadyExists);`
   - In the expected list, the old line `ev(200, "alice", None, AuditKind::AccountImported, Some(State::Migrated)),` is **removed**. The other two expected events are unchanged.
3. **`auth.rs` `strict_audit_failure_on_reset_and_import_changes_nothing`.** This is the one you might not expect. It re-imports `alice`, and its shared helper then asserts that the retry writes one event; a refused re-import writes none.
   - Old: `assert_audit_failure_changes_nothing(&mut e, &["alice"], |e| e.import_md5_hash("alice", &md5_hex("x"), 200));`
   - New (4 lines; `fail_audit` is on, and a refusal involves no audit write, so it doesn't fail):
     ```rust
     let before = snapshot(&e, "alice");
     e.store.fail_audit.set(true);
     assert_eq!(e.import_md5_hash("alice", &md5_hex("x"), 200), Ok(ImportOutcome::AlreadyExists));
     e.store.fail_audit.set(false);
     assert_eq!(snapshot(&e, "alice"), before);
     ```
   - The line that imports `new` keeps using the helper, unchanged.

No other existing test re-imports an existing name. I checked every `import_md5_hash` call in the three source files.

## h) Race tests

### Deterministic lost races (test-only wrapper, both stores)
```rust
/// Forwards to `inner`. After the get_user call numbered `fire_on` (1 = the first) for `name`, runs the hook
/// once with `&inner`, so another writer's change lands between the login's read and its compare-and-swap.
struct GapStore<S: Store> { inner: S, name: String, fire_on: usize, calls: AtomicUsize, hook: Mutex<Option<Box<dyn FnOnce(&S) + Send>>> }
// A `repeat` variant runs the hook after EVERY read, to drive the restart limit.
```
- **On SqliteStore,** the hook uses a **second `SqliteStore` connection on the same file** and a real second `Engine`: `Engine::reset_password`, a second `login`, or `expire_dormant`. That is a true cross-connection race.
- **On MemoryStore,** the hook writes the same record and event straight into `&inner`, exactly as the real call would.

One test per path, each run on both stores:
1. **Migrate loses to another migration:** exactly one `LoginMigrated`. The loser returns `Success { migrated_now: false }` with a `LoginSucceeded` event, and the final hash verifies (I2 in miniature).
2. **Bad password loses to another bad password:** failures = 2, and there are 2 `LoginBadPassword` events. If the fresh record is throttled, the loser is audited as throttled and failures stays 1 (I3).
3. **Success loses to a counter change:** the verdict is reused with no new Argon2 op (checked with the op counter), and the counters are reset on the fresh record (I5).
4. **Login loses to `reset_password`:** the reset hash and state are kept, and the old password is now `LoginBadPassword` on the reset record (I4).
5. **Lazy expiry loses to a concurrent migration:** the account stays Migrated. Expiry never overwrites it.
6. **Restart limit:** the hook changes the hash after every read. The result is `Err(Unavailable)` after exactly 4 reads, with no event from the login, no IP failure counted, and the hook's last value intact. Ops are padded to at least 2.

### Multi-threaded tests
These use `std::thread::scope`, a shared `&Engine` (no `Arc`), and a `Barrier`. Each prints its runtime.
- **I2 on MemoryStore and on SqliteStore:** 8 threads, the correct password on one MD5 account. Expected: exactly 1 `LoginMigrated`, 7 `LoginSucceeded` (each a `Success` without rehash), and a final hash that verifies. The total audit count is exact. The final hash equals the hash written by the one `LoginMigrated`, which shows the 7 successes did not rewrite it.
- **I3 on both stores:** 8 threads, wrong passwords, one account, each thread on its own IP so the IP throttle can't interfere. Expected: `failures == count(LoginBadPassword)`, `count(LoginBadPassword) + count(LoginBlockedAccountThrottle) == 8`, and IP failures counted == `count(LoginBadPassword)`.
- **Cross-connection SQLite:** two `Engine`s on two connections to one file, 4 threads each, repeating I2 and I3. Connections are opened one after another before the threads start, to avoid the section 0 bug.
- **Admission (Checkpoint 2):**
  - At capacity 1, a gate held by a test permit sheds every login, with exactly 0 ops and 0 writes.
  - Once the permit is released, logins pass again.
  - Repeated calls on every return path (including `Err` from FailingStore) leave `in_flight == 0`.

## i) Risks, what can't be made uniform, and what is left for 3D

**Risks**
- **IP-throttle gap:** the IP check and `record_ip_failure` are separate short critical sections. N parallel requests from one IP can all pass the check before any failure is recorded, so one IP can get up to `capacity` guesses beyond its free limit in one burst. Fixing that means reserving an attempt at check time; I'm noting it, not fixing it.
- **Admin operations stay unconditional:** a `reset_password` or batch job in another process can overwrite a login's concurrent counter update. For reset that is intended (the reset wins).
  - A batch job in another process could overwrite an account that a login just migrated: it would read MD5, the login migrates it, then the batch writes Expired or Wrapped.
  - That is why the admin operations are documented as exclusive. A conditional batch write is a possible later change.
- **Per-process cap:** the admission cap counts one `Engine` in one process, not all processes on a database.
- **SQLite runs one store call at a time per connection:** Argon2 runs in parallel, but each process has one store connection.
- **Throttled requests still write:** IP-throttled requests write an audit row (an fsync) before admission and are never shed. The 3B-3 finding (throttled requests can grow the table) still applies.
- **Dummy-hash cost at construction:** every `Engine` now costs one Argon2 hash to build: about 20–50 ms at OWASP, times the 5 engines the demo creates. Timings are masked in the comparison.
- **Shed is invisible to the detector** except through `shed_count()`.

**Cannot be made uniform:** wrapped-account success (2 ops, revealed by the success anyway); 0-op IP-throttle and shed answers (revealed by the response anyway); stored hashes with other parameters; microsecond-level verify/hash/MD5 differences; extra ops on lost races.

**Left for Step 3D:**
- `needs_rehash` and the tune command, which matter for the dummy cost matching the stored hashes.
- New audit kinds: shed, import refused, restarts exhausted.
- Any schema change.

## Noticed, not changed
- The flaky WAL open in section 0.
- `kdf.rs` calls `expect` in production code (`Params::new(...).expect("valid params")` and `hash_password(...).expect("hash")`). This predates this step. With fixed, valid parameters they cannot fail in practice, but the code doesn't follow the no-`expect` rule.
- `sim.rs` calls `.expect("in-memory store")`. That predates this step, and is acceptable because the simulation only ever uses MemoryStore.
