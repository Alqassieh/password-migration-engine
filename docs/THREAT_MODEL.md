# Threat model

This covers the engine in `crates/engine` as it exists today.

**There is no network deployment yet.** No HTTP server exists. The caller passes the client IP as a string, and the IP throttle and the admission gate live in the memory of one process. They are not shared between processes and are lost on restart (L8).

Every "tested" statement below names the tests. Run them with `cargo test --workspace --locked <name>`. A name ending in `_` is a prefix. "Operations" means Argon2 runs counted by the engine, not wall-clock time.

## Assets

1. **Users' passwords.** Never stored. Only a hash is kept, and passwords are never written to the audit log.
2. **The stored hashes.** MD5 before migration; Argon2id after, or Argon2id of the MD5 for wrapped accounts.
3. **The audit log.** Who tried what, when, from which IP, and in which account state.
4. **Availability of login.** Argon2 is deliberately expensive, so it is a resource to protect.

## Attackers

### ONLINE attackers (through the login function)

#### A1. Online guesser

**Can:**
- Try passwords for any username at the rate the throttles allow.
- Measure response time.

**Cannot:**
- Tell a wrong password from an unknown, locked or expired account by the answer, or by how soon its IP is throttled.
- Make a wrong password migrate or rehash an account.

**Controls:**
- **One public answer:** `PublicOutcome` gives the same `Denied` for all four cases.
- **Account backoff:** doubles on each failure and resets on success.
- **IP throttle:** every denied answer is charged to the IP exactly as an unknown name is. Within the hour-long window, the first 6 failures from one IP are answered normally; the 6th starts a backoff (2 s, then doubling up to 1 hour), so the 7th attempt is refused (over HTTP: 429).
- **Dummy check:** unknown, locked (backoff) and expired accounts still run one Argon2 check (a dummy), so each path has a fixed operation count. A login stopped by the IP throttle runs none.

**Tests:**
- `denied_is_identical_for_wrong_password_unknown_user_throttled_and_expired`, `public_outcome_maps_every_path`
- `locked_account_and_unknown_name_throttle_the_ip_alike`, `expired_account_and_unknown_name_throttle_the_ip_alike`
- `account_backoff_doubles_and_success_resets_it`, `account_backoff_blocks_even_the_right_password_until_retry_at`
- `ip_is_throttled_after_the_sixth_failure`, `ip_block_lifts_at_retry_at_but_keeps_escalating_within_the_window`
- `cost_row_` (14), `wrong_password_never_migrates`, `wrong_guess_on_a_stale_hash_never_rehashes`

**Residual risk:**
- L1: a parallel burst passes before the throttle counts it.
- L6: stale-parameter hashes can be slower, which reveals staleness, not the password.
- L8: the state is per process.
- L11: the internal `retry_at` differs; only `PublicOutcome` hides it.

#### A4. Concurrency and denial-of-service attacker

**Can:**
- Send many logins at once, for one account or many.
- Race a login against another login or against an admin action.

**Cannot:**
- Make two logins both migrate or rehash an account.
- Make a failure count get lost.
- Make more than the admission capacity (default 16) run Argon2 at the same time in one process.
- Make a shed login do any Argon2 work.

**Controls:**
- **Compare-and-swap writes:** at most 4 rounds; on a lost race the password is checked again.
- **The admission gate:** sheds logins over its capacity.
- **Error padding:** a store error after work began is padded to 2 operations.

**Tests:**
- `parallel_logins_on_`, `parallel_logins_across_two_sqlite_connections`, `parallel_correct_logins_rehash_once_on_`
- `race_` (the lost-race scenarios on both stores, including `race_restarts_are_bounded`)
- `admission_cap_holds_under_parallel_logins`, `concurrent_holders_never_exceed_the_capacity`, `shed_at_capacity_zero_costs_nothing_and_touches_no_store`
- `poisoned_memory_store_reports_unavailable_instead_of_panicking`

**Residual risk:**
- L1: burst gap.
- L3: a hot account can exhaust the 4 rounds; the error is padded.
- L4: one connection mutex.
- L7: shed logins are not audited.
- L8: the cap is per process.

### OFFLINE and LOCAL attackers (with the database file)

#### A2. Thief with a copy of the database file

**Can:**
- Run a dictionary attack at their own speed on every hash.
- Read usernames, IPs and timestamps from the audit table.

**Cannot:**
- Attack all Argon2id accounts with one pass: each hash has its own salt and costs about 19 MiB and 2 passes per guess.
- Find any plaintext password, in the users table or in the audit log.

**Measured (the project's own attacker, not John; [docs/evidence/results.md](evidence/results.md)):**
- MD5: 1000 of 2500 synthetic accounts in under 8 ms.
- Argon2id: 0 of the same 2500 in 60 s.

**Controls:**
- **Migration:** on the next correct login (Argon2id, a random salt, OWASP parameters).
- **Dormant accounts:** at the deadline they are wrapped (Argon2id of the MD5) or expired (hash removed, reset required).

**Tests:**
- `correct_password_migrates_md5_account`, `correct_login_unwraps_to_a_direct_argon2id_hash`
- `kdf_salts_each_hash_randomly`, `owasp_hash_is_argon2id_phc_with_expected_params`
- `wrap_only_touches_accounts_dormant_long_enough`, `expire_dormant_expires_only_remaining_md5_accounts`
- `audit_never_contains_passwords_or_hashes`, `plaintext_password_never_reaches_the_database_files`
- Command: `export --db` followed by the attack in [docs/evidence/commands.txt](evidence/commands.txt).

**Residual risk:**
- L18: weak passwords still fall given time; there is no pepper.
- L19: un-migrated MD5 accounts are exposed until the deadline, and wrapped ones fall to a dictionary at Argon2id cost.
- L2: the audit log holds a growing history of usernames and IPs.

#### A3. Attacker who can write to the database file

**Can:**
- Replace any account's hash with one whose password they know. That is full account takeover; no design inside the file can prevent it.
- Drop the audit triggers and rewrite history.
- Corrupt rows.

**Cannot:**
- Make the engine run Argon2 with a planted hash's own parameters. Malformed or over-limit hashes are refused before Argon2 runs: `Err(Corrupt)` at 2 operations, with nothing counted and nothing rehashed.
- Get the engine to accept an unknown schema version, an invalid state, an unknown audit kind, or a non-database file. Each is refused.

**Controls:**
- **The PHC parser:** strict and std-only, with stored-hash limits (m ≤ 128 MiB, t ≤ 10, p ≤ 4).
- **Checks on read:** row values are validated as they are read.
- **The schema version:** checked on open.

**Tests:**
- `hostile_stored_hashes_are_refused_without_running_argon2`, `hostile_stored_hash_is_corrupt_at_two_ops_and_counts_nothing`
- `planted_hostile_hashes_are_refused`, `hostile_stored_hashes_are_never_rehashed`, `well_formed_planted_hash_is_an_ordinary_wrong_password`
- `versions_4_and_99_are_refused_and_left_alone`, `invalid_state_row_is_corrupt`
- `negative_or_oversized_number_row_is_corrupt`, `unknown_audit_kind_read_back_is_corrupt`, `non_database_file_is_corrupt`

**Residual risk:**
- L13: the triggers can be dropped.
- L14: permissions are set only at creation.
- L15: there is no hash chain, so rewritten history is not detectable.

#### A5. Insider with admin access

**Can:**
- Reset any password.
- Export every stored hash (`export_hashes`).
- Run wrap and expire.
- Import accounts.

**Cannot:**
- Read a plaintext password.
- Overwrite an existing account by importing it again: the import is refused and audited.
- Change an account without an audit event.

**Controls:**
- **Exclusive admin operations:** `&mut self`, so they never run alongside logins on the same engine instance.
- **Audited writes:** every write goes with its audit event, in one transaction.
- **Import:** insert-if-absent.

**Tests:**
- `audit_reset_password_event`, `audit_wrap_dormant_events`, `audit_expire_dormant_events`
- `audit_import_writes_one_event_and_a_refusal_writes_one`, `import_refuses_to_overwrite_an_account_in_any_state`
- `engine_never_uses_unaudited_writes`, `strict_audit_failure_` (7)

**Residual risk:**
- L9: admin operations are not authenticated.
- L5: admin writes are unconditional, and the cap is per process.
- L13 and L15: an insider with file access can drop or rewrite audit rows.

## Limitations (numbered; (H) = the planned HTTP server phase would address it)

**L1–L5:**
- **L1:** a burst of parallel guesses from one IP passes before the throttle counts it (H).
- **L2:** no audit retention; the log grows without limit.
- **L3:** restart-limit contention under a hot account (4 rounds, then a padded `Err`).
- **L4:** a single `Mutex<Connection>` per store; no pool.
- **L5:** admin writes are unconditional; the admission cap is per process (H for the cap).

**L6–L11:**
- **L6:** wrapped hashes with old parameters are not padded.
  - A wrong guess on a Migrated account with stale parameters can be slower than an unknown user's answer (never faster).
- **L7:** shed logins are not audited (H).
- **L8:** no network server; IP and admission state are per process and lost on restart (H).
- **L9:** admin operations are not authenticated (H).
- **L10:** a CLI usage error into a closed pipe panics (exit 101, not 2).
- **L11:** the internal `retry_at` differs between unknown and known users; only `PublicOutcome` hides it (H).

**L12–L15:**
- **L12:** 7 `expect` calls in `sim.rs` and 7 in the CLI.
- **L13:** anyone with write access to the file can drop the audit triggers.
- **L14:** file permissions are set only when the file is created; an existing file keeps its mode.
- **L15:** no hash chain or signature on audit rows.

**L16: withdrawn.** It claimed that the `-wal` and `-shm` files are created with the umask. A check with the project's `SqliteStore` (umask 0022) showed both get the database file's mode, 0600. They are covered by L14.

**L17–L19:**
- **L17:** `crack_demo.sh` needs `bc` and a jumbo John; the data, passwords and wordlist are synthetic.
- **L18:** usernames are predictable; no pepper or hardware-protected secret.
- **L19:** accounts that never log in stay MD5 until the deadline; wrapped hashes still fall to a dictionary at Argon2id cost.

**L20 (HTTP server):**
- **L20:** a request that hyper cannot parse (for example a garbage request line, or more than 32 headers) never reaches the server's code. hyper answers it itself, with `400 Bad Request` or `431 Request Header Fields Too Large`, no body, and only `connection` and `content-length` headers: WITHOUT the server's `Cache-Control`, `X-Content-Type-Options` and `Referrer-Policy`. The answer reveals nothing and nothing reaches the engine. Pinned by `hyper_answers_unparseable_requests_itself_without_our_headers`, so a change in hyper's behaviour is noticed.
