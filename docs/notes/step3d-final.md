# Step 3D final report: rehash, tune, schema v3 (branch `step3d/rehash-tune-schema-v3`, not merged)

## What each checkpoint changed
- **CP0** (`1a34e78`, notes only): the proposal. Approved: demo preview change, refused-import event, R4, limits m 128 MiB / t 10 / p 4, oracle variant B.
- **CP1** (`fc84153`): no `unwrap`/`expect` left in `kdf.rs` production code. `KdfParams::new` returns `Result`. A strict std-only PHC parser enforces `STORED_HASH_LIMITS`, and Argon2 runs only with the checked numbers. `check() -> Verified { ok, needs_rehash }`. An unusable stored hash is `Err(Corrupt)` at 2 operations. The dummy hash is an `Option` (fails closed). `hash_of` is test-only. New `hash_preview` (no digest characters) and `export_hashes(&mut self)`.
- **CP2** (`58f6882`): schema v3 (13 audit kinds, adding `login_rehashed` and `account_import_refused`). A v2 file is rebuilt in one IMMEDIATE transaction and rolls back fully on failure; versions 4 and up are refused as `Corrupt`. A refused import is audited in the same transaction or lock as the existence check.
- **CP3** (`866680d`): a correct password on a Migrated account with stale parameters is rehashed in the same compare-and-swap as the counter reset, audited as `LoginRehashed`. R4: a wrong guess there pays one extra dummy check.
- **CP4** (`7d35e26`, `1412251`): `engine::tune::recommend` plus the CLI `tune`. Oracle variant B: an account in backoff and both expired paths charge the IP like an unknown name.
- **CP5:** verification only (below). No code changes.

## v3 schema SQL (constant at compile time; `?1` is the only value and is bound)
```sql
CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, username TEXT NOT NULL, ip TEXT,
  kind TEXT NOT NULL CHECK (kind IN ('login_succeeded','login_migrated','login_bad_password','login_unknown_user',
  'login_blocked_account_throttle','login_blocked_ip_throttle','login_blocked_expired','password_reset','dormant_expired',
  'dormant_wrapped','account_imported','login_rehashed','account_import_refused')), state_at_time TEXT CHECK (...)) STRICT;
-- v2 -> v3, all in one IMMEDIATE transaction: read the old seq; drop the 3 triggers; CREATE TABLE audit_v3 (same columns);
INSERT INTO audit_v3 (id, ts, username, ip, kind, state_at_time) SELECT id, ts, username, ip, kind, state_at_time FROM audit ORDER BY id;
DROP TABLE audit; ALTER TABLE audit_v3 RENAME TO audit;
UPDATE sqlite_sequence SET seq = max(seq, ?1) WHERE name = 'audit';  -- if 0 rows: INSERT INTO sqlite_sequence VALUES ('audit', ?1)
-- recreate 2 indexes (ip, ts) and (username, ts) and triggers audit_no_update/no_delete/no_replace; PRAGMA user_version = 3
```

## Argon2 operations per login attempt
| Path | Ops |
|---|---|
| IP throttled; shed by the admission gate; the first store read fails | 0 |
| Unknown user; account in backoff; lazy expiry; already expired; MD5 wrong | 1 (dummy) |
| MD5 correct; wrapped wrong; Migrated at current parameters (right or wrong) | 1 |
| Wrapped correct; Migrated stale correct (rehash); Migrated stale wrong (R4) | 2 |
| Any `Err` after work began; unusable stored hash (`Err(Corrupt)`) | 2 (padded) |
| Lost race: reset or rehash in the gap / a bad guess in the gap (check reused) | 3 / 2 |

## Public answers and the oracle
`PublicOutcome` gives `Success`, `Denied` (wrong password, account in backoff, reset required), `TooManyAttempts { retry_after }` (IP throttle or shed only) or `Unavailable` (any `Err`).

Every denied answer about an account now charges the IP exactly like an unknown name, after its event is stored; a store `Err` charges nothing. Tests show a locked account, an expired account and an unknown name give the same answers (6 × `Denied`, then `TooManyAttempts`) and the same IP counts.

Trade-off (documented on `login`): a real user retrying a locked or expired account throttles their own IP.

## Every changed assertion in the step
| Test | Old | New | Why |
|---|---|---|---|
| `new_file_is_schema_version_2` (renamed `_3`) | tag `"v2"`; 2 × `user_version(&db), 2` | `"v3"`; `3` | version 2 -> 3 |
| `version_1_file_upgrades_and_keeps_users` | `user_version(&db), 2` | `3` | version 2 -> 3 |
| `reimport_does_not_downgrade_a_migrated_account` | `audit_count == events_before` | `events_before + 1`, plus the refusal event | AccountImportRefused (d) |
| `audit_import_..._writes_none` (renamed `_writes_one`) | 2 events, `audit_count == 2` | `+ ev(200,"alice",None,AccountImportRefused,Some(Migrated))`, `3` | (d) |
| `strict_audit_failure_on_reset_and_import_changes_nothing` | `Ok(ImportOutcome::AlreadyExists)` | `Err(StoreError::Unavailable)` | (d): the refusal must be stored |
| `import_refuses_to_overwrite_..._in_any_state` ×2 stores | `events_before` | `events_before + 1`, plus a last-event check | (d) |
| `assert_parallel_imports_create_once` ×2 stores | `audit_count == 1` | `8`, plus `count_for(AccountImportRefused) == 7` | (d) |
| `audit_never_contains_passwords_or_hashes` | its scenario | `+` refused `erin` import, `+` `gina` rehash login (loop text unchanged in the end) | reach the 13 kinds; accepted at CP2 |
| `account_throttled_attempts_are_not_counted_as_failures` | `for _ in 0..10` all `Scope::Account`; `[IP].failures, 1` | `i < 5` Account else `Scope::Ip`; `6` | oracle B |
| `expired_account_is_revealed_without_the_right_password` | `!e.ips...contains_key(IP)` | `e.ips...[IP].failures, 1` | oracle B |
| `race_bad_password_loses_to_another_bad_password` ×2 | `ip_failures(IP3), 0` | `1` | oracle B |
| `parallel_logins_on_{memory,sqlite}_store` | `ip_failures as usize, bad`; `ip_failures, 1` | `bad + throttled`; `THREADS as u32` | oracle B |

**Mechanical edits:** 5 `.unwrap()` on `hash()` in `kdf.rs` tests (CP1), and 3 test-double signatures (CP2). CP3 and CP4: 0.

## Verification (CP5)
- **Tests:** 206 engine + 2 CLI (154 at the tag). Engine suite median 4.59 s (4.45 to 5.01 s); 15 of 15 reruns passed.
- **Multi-threaded tests** (s, 3 runs each): admission capacity 0.01, admission cap 0.03; rehash once mem/SQLite 0.02/0.04; imports 0.01/0.10; logins 0.03/0.06; two connections 0.05; SQLite audit appends 0.20, concurrent open 0.50, concurrent writers 0.16.
- **Clippy:** only `Rng::next` and the unused `rand`. `Cargo.toml`/`Cargo.lock` unchanged against main; no database files tracked; `.gitignore` unchanged.
- **Demo against a worktree of `v0.0.7-concurrency`:** after masking only the 2 approved lines differ (`[inspect] user0001 state=md5 hash=<MD5>` became `hash=md5$<hidden>`; lines 14 and 20 under `cargo run`). Simulation numbers are identical.
- **Menu:** user0003 shows `md5$<hidden>`; `dragonfly` signs in and upgrades it (md5 2499 / migrated 1).
- **Real v2 file:** made by the v0.0.7 engine (a temporary test file in the worktree, since the CLI writes no SQLite): 27 rows, max id 27, 12 users. Opened by the new code: `user_version` 3, 27 rows, max id 27, rows and users byte-identical, 2 indexes and 3 triggers present, UPDATE and DELETE refused, next events ids 28 and 29 (including `account_import_refused`), reopening a no-op. Files deleted afterwards.
- **`tune`:** the defaults give `m=131072 t=2 p=1 (~223 ms)`; `--target-ms 50 --max-mib 64` gives `m=31744 t=2`. `--max-mib 256` and `--target-ms abc` exit with 2.
- **`unwrap`/`expect` left in production:** none in the engine except `sim.rs` (7), where 6 are on the in-memory store the simulation builds itself and 1 is the workspace root from `CARGO_MANIFEST_DIR`. The CLI has 7: 6 are the export file I/O and 1 is `main.rs:674`, the state of a user that has just signed in.

## Commits and CI
Step: `fc84153`, `58f6882`, `866680d`, `7d35e26`, `1412251`. Notes: `1a34e78`, `8955b54`, `0a62c49`, `910634a`, `4186ff6`, plus this report. **CI** on the last code commit `1412251`: run 50010055998, **success** (206 + 2 tests).

## Noticed, not changed
- Wrapped hashes made with old parameters are not padded (a wrong guess costs 1 operation, at the old parameters).
- Admin writes (reset, wrap, expire, import overwrite paths) are unconditional, not compare-and-swap.
- IP burst gap (parallel guesses pass before the throttle counts them); no audit retention; restart-limit contention, and IP and admission state are per process; a single `Mutex<Connection>`, no pool.
- The remaining `expect` calls above; shed logins not audited; the internal `retry_at` differs between unknown and known users (not public).
- A CLI usage error piped into a reader that closes early (`| head -1`) can panic on the broken pipe (exit 101, not 2); this already happens at the tag. The unused `rand` dependency.
