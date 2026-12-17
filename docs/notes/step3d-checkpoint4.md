# Step 3D, Checkpoint 4 report: tune (item 5) and the username oracle (item 6, variant B)

**Commits:** `7d35e26` (tune) and `1412251` (oracle) on `step3d/rehash-tune-schema-v3`. **CI:** run 50010055998 on `1412251`: **success**, 206 engine and 2 CLI tests. No new dependencies, no schema or audit-kind changes.

## Tune (`engine::tune`, std only)
**Signature:** `recommend(target, ceiling_kib, time: impl FnMut(KdfParams) -> Result<Duration, KdfError>) -> Result<Recommendation, KdfError>`.
- **Recommendation:** `{ params, time, slower_than_target, probes: Vec<Probe { params, time }> }`.
- **Real timer:** `real_timer` (an `Instant` around `KdfParams::hash`, which stays `pub(crate)`).

**Search:**
1. Start at the floor (19456, 2, 1). If it is already over the target, return the floor flagged `slower_than_target`.
2. Double `m` while the median of 3 timings is within the target. If doubling would pass the ceiling, try the ceiling itself.
3. Binary-search `m` in 1024 KiB steps.
4. Only at the ceiling: `t + 1` while within the target, up to 10.

**Bounds:** `p` stays 1; the ceiling is capped at `STORED_HASH_LIMITS.m_kib` (128 MiB), and one below the floor is `Err(InvalidParams)`; at most 1 + 3 + 1 + 7 + 8 = 20 probes; the result is a pure function of the timer's answers.

**CLI:** `tune [--target-ms N] [--max-mib N]`, defaults 250 and 128. It prints each step and `recommended: m=.. t=.. p=1 (~N ms per hash here)`, then `Nothing was read or changed.` It never builds an engine or opens a store. It is in `help`.
- **Rejected with exit 2 and a message:** 0, a non-number, a negative number, a missing value, `--max-mib` below 19 or above 128, an unknown flag.

**Tests:**
- 9 with a fake timer (`m*t/k` ms): the largest `m` within the target (124928 KiB at 1000 KiB/ms); the floor never undercut and flagged when too slow; the ceiling never exceeded and capped at the limits; `t` stops at 10 or at the target; a ceiling below the floor refused; at most 20 probes across 672 speed/target/ceiling combinations, exactly 3 timer calls per probe; same timings, same result; the median ignores an outlier; a timer error is returned. Every result passes `KdfParams::new` and is within the limits.
- 2 CLI parser tests in `main.rs` (no new crates).

**By hand, release build:**
Defaults: 19456 → 38912 → 77824 → 131072 (t=2, 232 ms; t=3 299 ms, over), so `recommended: m=131072 t=2 p=1 (~232 ms per hash here)`. `--target-ms 50 --max-mib 64` gives `m=32768 t=2`.

## Username oracle (variant B)
The account-throttled path and both expired paths (lazy expiry and already expired) call `record_ip_failure`. Each does so only after its event (or, for lazy expiry, its compare-and-swap) is stored; a store error charges nothing. `login`'s doc comment states the trade-off: a real user retrying a locked or expired account throttles their own IP, including a shared one.

**Changed assertions (the 6 approved in section h):**
1. `account_throttled_attempts_are_not_counted_as_failures`:
   - The loop `for _ in 0..10 { assert!(matches!(e.login("alice", "wrong", IP, 101).unwrap(), LoginOutcome::Throttled { scope: Scope::Account, .. })); }` became `for i in 0..10`, expecting `Scope::Account` for `i < 5`, else `Scope::Ip`.
   - `e.ips.lock().unwrap()[IP].failures, 1` became `6`.
2. `expired_account_is_revealed_without_the_right_password`: `assert!(!e.ips.lock().unwrap().contains_key(IP));` became `assert_eq!(e.ips.lock().unwrap()[IP].failures, 1);`.
3. and 4. `race_bad_password_loses_to_another_bad_password` (memory and SQLite): `assert_eq!(e.ip_failures(IP3), 0);` became `1`.
5. and 6. In `parallel_logins_on_{memory,sqlite}_store`:
   - spread guesses: `assert_eq!(ip_failures as usize, bad);` became `bad + throttled`;
   - same instant: `assert_eq!(ip_failures, 1);` became `THREADS as u32`.

**New tests (3):**
- A locked account and an unknown name give identical public answers (6 × `Denied`, then `TooManyAttempts` with the same `retry_after`) and identical IP counts. The account's own failures are not touched.
- The same for an expired account (lazy expiry, then already expired), plus a separate already-expired check.
- A failing store returns `Err` and charges nothing on all three paths.

## Mutation checks (scratch copies, all sources touched, deleted afterwards)
- **No charge on the throttled path:** 6 fail. The 4 changed tests (both stores where they apply) and `locked_account_and_unknown_name_throttle_the_ip_alike`.
- **No charge on the expired paths:** 2 fail: `expired_account_and_unknown_name_throttle_the_ip_alike` and `expired_account_is_revealed_without_the_right_password`.

## Verification
Demo masked-identical to the Checkpoint 3 output (118 lines). Clippy: only the 2 known warnings (one new test nit fixed: `is_multiple_of`); CRLF kept. 206 engine and 2 CLI tests pass; 10 of 10 reruns passed.
