# Step 3C, Checkpoint 2 report: admission gate, uniform cost, public outcome

Commit `d7017d2` on `step3c/concurrency-and-uniformity` (after `5e29b23` and `4de67a5`). No new dependencies, no schema change, no new audit kinds. The CLI is unchanged in this checkpoint.

## Admission gate (`admission.rs`, std only)
`AdmissionGate::new(capacity)`, `try_acquire(&self) -> Option<Permit<'_>>`, `in_flight()`, `capacity()`. It is one `AtomicUsize`, raised with a `compare_exchange_weak` loop, so the count never goes above capacity, and it never waits. `Permit` gives its place back on `Drop`.
- **Capacity:** `Policy::with_max_concurrent_logins(n)`, default `DEFAULT_MAX_CONCURRENT_LOGINS = 16`. 0 sheds everything.
- **In `login`:** the permit is taken right after the IP check and held until `login` returns.
- **A shed login:** returns `LoginOutcome::Overloaded { retry_at: now + 1 }` with 0 store access and 0 Argon2. It increments `shed_count()` and is not audited, which `login` documents as the one exception.
- **Forced match arm:** only `notice()` in `policy.rs`.

## Argon2 operations per attempt, as tested (`argon2_ops` stays crate-private)
- **Rows 1 to 3, IP throttled / shed / first read fails:** 0 each (an `Err` before any work is not padded).
- **Rows 4 to 8, unknown user / account throttled / lazy expiry / already expired (right or wrong password) / MD5 wrong:** 1 dummy verify each.
- **Row 9, MD5 correct:** 1 (migration hash).
- **Row 10, wrapped wrong:** 1 (verify).
- **Row 11, wrapped correct:** **2** (verify, then migration hash).
- **Rows 12 and 13, migrated wrong / correct:** 1 verify each.
- **Row 14, any `Err` after work began:** **2** on all 10 paths. Store writes fail, the answer is `Err(Unavailable)`, and the account and IP are unchanged. Right and wrong passwords on MD5, wrapped and migrated accounts all cost 2.
- **Row 15, lost races:** an MD5 migration that loses costs 2, a reset race 2, a counter-only race 1 (the check is reused), and a wrapped migration that loses 3. Giving up after the round limit costs 2 (padded).
- **The dummy hash:** made once in `Engine::with_store` with the policy's KDF, with no accessor and no `Debug`.

## Public mapping (`LoginOutcome::public(now)`, `public_result(&Result, now)`)
- `Success { .. }` → `Success`.
- `InvalidCredentials` (wrong password or unknown user), `Throttled { Account }`, `PasswordResetRequired` → `Denied`.
- `Throttled { Ip, retry_at }` and `Overloaded { retry_at }` → `TooManyAttempts { retry_after: retry_at.saturating_sub(now) }`.
- `Err(_)` → `Unavailable`.
- A test shows the 5 denial paths give identical `Denied`, even though their internal `retry_at` values differ.

## Mechanical edits
- **Existing test bodies and assertions:** 0.
- **Imports:** 2 `use` lines widened in the Checkpoint 1 test module (`AtomicUsize`, `Duration`).
- **CLI:** 0 edits.

## Mutation checks (scratch copy, deleted afterwards)
- **(a) No dummy verify for an unknown user:** 2 tests fail: `cost_row_04_unknown_user_is_one_dummy_verify` and `cost_row_14_store_failure_on_every_path_is_the_same_err_at_two_ops`.
- **(b) No `Err` padding:** 4 tests fail: `cost_row_14_...`, `failing_store_costs_the_same_for_right_and_wrong_passwords`, and `race_restart_limit_err_is_padded_and_releases_the_permit::{memory, sqlite}`.

## Tests and runtime
- **Count:** 148 (120 + 28 new). The whole suite takes 2.4 s locally, and 15 of 15 reruns passed.
- **New multi-threaded tests:**
  - `admission_cap_holds_under_parallel_logins`: 23.5 ms, 8 threads at capacity 2, 2 completed and 6 shed, at most 2 store reads at once.
  - `concurrent_holders_never_exceed_the_capacity`: 7.6 ms.
- **Earlier multi-threaded tests now** (the dummy verifies make them slightly slower):
  - Memory: 12.4 / 13.6 / 10.1 ms.
  - SQLite: 24.9 / 31.3 / 18.8 ms.
  - Two connections: 67.9 ms.
