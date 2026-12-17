# Step 3D, Checkpoint 3 report: rehash on login (item 4, I2, I5, R4)

**Commit:** `866680d` on `step3d/rehash-tune-schema-v3`, after `58f6882`. CI run 50007892775 on `866680d`: **success**, 194 tests. No new dependencies; no tune, oracle or schema changes.

## Behaviour
**When it rehashes.** A correct password on a **Migrated** account whose `check()` reports `needs_rehash` (other `m`, `t` or `p` than the policy's, or another output length) gets a new hash at the policy's parameters.
- It is written in the **same compare-and-swap** as the counter reset (failures 0, next_allowed 0, last_login now).
- It is audited as `LoginRehashed` with `state_at_time` `Some(Migrated)`, in place of `LoginSucceeded`.
- The answer stays `Success { migrated_now: false, from: Migrated }`.

**When it never rehashes:** a wrong password; a hash already at the policy's parameters; MD5 and wrapped accounts (they migrate, as before); an unusable hash (still `Err(Corrupt)` at 2 operations).

**Caching:** the check, including its new hash, is reused only while `(state, hash)` are unchanged. After a lost race against another rehash or a reset, the hash has changed, so the password is checked again: no second rehash, and `LoginSucceeded` or `LoginBadPassword`.

**Dummy hash:** still made once at the policy's *current* parameters.

## Argon2 operations per attempt (changes to the 3C table; the rest is unchanged)
| Path | Ops |
|---|---|
| Migrated, current parameters, right or wrong password | 1 |
| Migrated, stale parameters, correct (verify old, hash new) | **2** |
| Migrated, stale parameters, wrong (R4: verify, then one dummy at the policy's parameters) | **2** |
| Lost to a reset (wrong now) or to another rehash | 2 + 1 = 3 |
| A bad guess landed in the gap (only counters changed, check reused) | 2 |
| Any `Err` after work began (failing store, stale or current, right or wrong password) | 2 |
| Unusable stored hash | 2, `Err(Corrupt)` |

**Guarantee for stale accounts:** it is about *time*, not equal operation counts. A wrong guess is never faster than an unknown user's answer, because its extra dummy alone costs a policy-parameter verify. It can be slower, by the cost of verifying the stale hash at its *old* parameters. So timing can reveal that an account still has an old-parameter hash, but never whether a password was right. The `login` doc comment says this.

**Not padded (noticed, not changed):** wrapped hashes made with old parameters. A wrong guess there costs 1 operation, at the old parameters.

## Changed assertions
- **Existing tests:** none changed, apart from the accepted Checkpoint 2 item. `audit_never_contains_passwords_or_hashes` now has a rehashing login (`gina`, planted with a hash at `KdfParams::new(16, 1, 1)`, which differs from the SIM_FAST policy), and its loop is back to exactly the original text: `for kind in AuditKind::ALL {`.
- **Mechanical edits:** 0.

## New tests (16; 178 became 194)
Tests that run on both stores use policy `KdfParams::new(16, 1, 1)` and a stale hash at SIM_FAST:
1. **Parameters match:** 1 operation, `LoginSucceeded`, hash unchanged.
2. **Stale hash rehashed:** 2 operations, one `LoginRehashed` with `Some(Migrated)`. The new hash `check`s as `{ ok: true, needs_rehash: false }`, the counters are reset, and the next login costs 1 and writes `LoginSucceeded`.
3. **Wrong guess on a stale hash:** 2 operations; the hash is unchanged, failures go to 1, and the event is `LoginBadPassword`.
4. **Three lost races:**
   - a reset in the gap: 3 operations; the reset survives, then `LoginBadPassword`;
   - another rehash first: 3 operations, exactly 1 `LoginRehashed` plus 1 `LoginSucceeded`;
   - a bad guess in the gap: 2 operations, 2 reads, the check reused, then `LoginRehashed`.
5. **Parallel, memory and SQLite:** 8 threads give 8 `Success`, exactly 1 `LoginRehashed`, 7 `LoginSucceeded` and 8 events.
   - A `RecordingStore` records each compare-and-swap that won. The one `LoginRehashed` write's hash equals the final stored hash, every `LoginSucceeded` write kept it, and it is at the policy's parameters.
6. **Operation counts (auth, `FailingStore`):** stale or current × right or wrong, working or failing writes. They cost 2, 2, 1, 1 when working, and `Err(Unavailable)` at 2 on every failing path, with nothing changed.
7. **Hostile hashes under the rehash policy:** all 27 give `Err(Corrupt)` at 2 operations; never replaced, no event. The existing hostile tests pass unchanged.

## Mutation checks (scratch copies, all sources touched, deleted afterwards)
- **(a) Rehash on a failed guess:** 5 fail. `wrong_guess_on_a_stale_hash_never_rehashes` ×2, `race_rehash_reuses_its_check_after_a_bad_guess_in_the_gap` ×2, `rehash_op_counts_per_path_and_with_a_failing_store`.
- **(b) Rehash without checking `needs_rehash`:** 26 fail. These are the new skip, rehash, parallel and race tests, plus existing tests that see `LoginRehashed` where `LoginSucceeded` was expected (cost row 13, `second_login_does_not_rehash`, the audit-sequence tests, the 3C parallel and race tests, the SQLite engine tests).
- **(c) Unconditional write on the rehash path:** 8 fail: both parallel-rehash tests and all three lost-race scenarios on both stores.
- **(d) R4 removed:** 3 fail. `wrong_guess_on_a_stale_hash_never_rehashes` ×2 and `rehash_op_counts_per_path_and_with_a_failing_store`.

## Verification
- **Demo:** masked-identical to the Checkpoint 2 output (118 lines).
- **Clippy:** only the 2 known warnings. CRLF is kept.
- **Tests:** 194 passed locally, and 10 of 10 reruns passed.
- **Parallel rehash:** memory 13.0 ms, SQLite 41.6 ms.
