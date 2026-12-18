# Password Migration Engine

A Rust engine that moves a legacy table of unsalted MD5 password hashes to Argon2id on each user's next correct login, without forcing password resets.

<!-- TODO: Origins/attribution: waiting for the repo owner -->

## Why it matters

Many old systems still store fast, unsalted hashes. If that table leaks, an attacker can test a whole wordlist against every account at once. Forcing every user to reset is disruptive, so the usual fix is to upgrade each hash when the user next proves they know the password. This repository implements that upgrade path and tests its security properties, including the parts that are easy to get wrong: timing, races and planted data.

## The problem

You start with a table of 2500 accounts stored as `md5(password)`. You may not know the passwords. You can only upgrade a hash when a user logs in with the right one, and some users never come back. Meanwhile, the login path must not reveal which usernames exist. It must not let two parallel logins corrupt each other, and it must not let a planted hash make the server run Argon2 with absurd parameters. The engine handles all four account states (`md5`, `wrapped`, `migrated`, `expired`) behind one `login()` call.

## Architecture

```mermaid
flowchart LR
    CLI["CLI: demo, menu, inspect, export, tune"] --> Login
    subgraph engine["engine crate"]
        Login["Engine::login: admission gate, IP and account throttles, compare-and-swap"]
        Kdf["kdf: Argon2id, strict PHC parser, legacy MD5 check"]
        Policy["policy: account states, PublicOutcome"]
        Login --> Kdf
        Login --> Policy
    end
    Login --> Store["Store trait"]
    Store --> Mem["MemoryStore"]
    Store --> Sql["SqliteStore: schema v3, WAL, append-only audit table"]
```

- **The CLI:** the `crates/cli` binary (`password-migration`) is a demo and admin tool. It is not a network service.
- **The engine:** `crates/engine` holds the logic.
- **The stores:** every state change and its audit event are written in one transaction (SQLite) or under one lock (memory).

## Quick start

Needs a Rust toolchain. There are no other dependencies at run time.

```sh
cargo test --workspace --locked                  # the full test suite (212 tests)
cargo run -- demo                                # three scripted demos: one user, dormant accounts, a 30-day simulation
cargo run                                        # interactive menu over 2500 synthetic accounts (option 7 quits)
cargo run --release -- inspect user0003 --day 7  # simulate 7 days (about a minute), show one account, then prompt for a live login
cargo run --release -- tune                      # recommends Argon2id parameters for this machine; reads and changes nothing
cargo run --release -- export --db john_demo/accounts.db --count 50   # NEW SQLite file, real logins, hash slices
cargo run -- seed --db demo.db --count 100      # NEW owner-only SQLite file: 100 synthetic md5 accounts, no logins
export PME_ADMIN_TOKEN=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')   # admin token, 48 characters
cargo run --release -- serve --db demo.db        # HTTP login server on 127.0.0.1:8080 (POST /login); Ctrl-C stops it
scripts/demo-traffic.sh http://127.0.0.1:8080 40 # second terminal: 40 logins (7 in 10 right password, 2 wrong, 1 unknown user)
# status page: http://127.0.0.1:8080/admin/ (paste the token; print it with: echo "$PME_ADMIN_TOKEN")
cargo run -- help                                # every command and option
```

- **Data:** the synthetic accounts and their plaintext passwords are in `user_table.csv` and `sim_credentials.csv` (simulation only).
- **Speed:** use `--release` for `inspect --day N`; a debug build simulates at OWASP cost very slowly (more than 10 minutes for 7 days here).
- **`export`:** refuses an existing database file. Without `--count` it exports all 2500 accounts, which took 64.7 s in the measured run.
- **Status page:** `/admin/` needs the admin token (`PME_ADMIN_TOKEN`, at least 32 characters) and works only from loopback unless `serve` is given `--admin-allow-remote`.
- **The offline-attack measurement:** reproduce it with [docs/evidence/commands.txt](docs/evidence/commands.txt).
- **`serve`:** needs an existing database (from `seed`) and never creates, imports or migrates accounts itself; only a correct login migrates one. Opening a schema v1 or v2 file upgrades it to v3 (the same as every other command that opens a database), and the startup banner shows the schema version. The server is still being built (Phase 2); its added dependencies are listed in [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md).

## What is tested, and where

Run any row with `cargo test --workspace --locked <name>`. A name ending in `_` is a prefix that selects several tests.

| Claim | Test name(s) or command | Tests in |
|---|---|---|
| A correct login migrates an MD5 or wrapped account to Argon2id; a wrong password never does | `correct_password_migrates_md5_account`, `correct_login_unwraps_to_a_direct_argon2id_hash`, `wrong_password_never_migrates`, `wrong_password_never_migrates_on_disk`, `engine_migration_survives_reopen` | [auth.rs](crates/engine/src/auth.rs), [sqlite_store.rs](crates/engine/src/sqlite_store.rs) |
| Every login path runs a fixed, tested number of Argon2 operations; a store error after Argon2 work has begun is padded to 2 (operation counts, not wall-clock time) | `cost_row_` (14 tests), `store_failure_before_any_work_is_not_padded`, `failing_store_costs_the_same_for_right_and_wrong_passwords`, `rehash_op_counts_per_path_and_with_a_failing_store` | [auth.rs](crates/engine/src/auth.rs) |
| The public answer is the same for a wrong password, an unknown user, a locked account and an expired account | `denied_is_identical_for_wrong_password_unknown_user_throttled_and_expired`, `public_outcome_maps_every_path` | [auth.rs](crates/engine/src/auth.rs) |
| The IP throttle counts an existing account exactly like an unknown name | `locked_account_and_unknown_name_throttle_the_ip_alike`, `expired_account_and_unknown_name_throttle_the_ip_alike`, `unknown_username_is_invalid_and_counts_against_the_ip` | [auth.rs](crates/engine/src/auth.rs) |
| Hashes with old Argon2 parameters are upgraded only after a correct password, and only once under concurrency | `stale_hash_is_rehashed_on_a_correct_login`, `wrong_guess_on_a_stale_hash_never_rehashes`, `rehash_is_skipped_when_parameters_match`, `parallel_correct_logins_rehash_once_on_`, `race_rehash_` | [concurrency_tests.rs](crates/engine/src/concurrency_tests.rs) |
| A planted malformed or oversized hash is refused before Argon2 runs (`Err(Corrupt)`, 2 operations), on both stores | `hostile_stored_hashes_are_refused_without_running_argon2`, `hostile_stored_hash_is_corrupt_at_two_ops_and_counts_nothing`, `planted_hostile_hashes_are_refused` | [kdf.rs](crates/engine/src/kdf.rs), [auth.rs](crates/engine/src/auth.rs), [concurrency_tests.rs](crates/engine/src/concurrency_tests.rs) |
| Parallel logins lose no failure count and migrate an account once | `parallel_logins_on_`, `parallel_logins_across_two_sqlite_connections`, `race_migration_loses_to_another_migration`, `race_login_loses_to_a_password_reset` | [concurrency_tests.rs](crates/engine/src/concurrency_tests.rs) |
| At most N logins (default 16) run Argon2 at the same time; the rest are shed without any Argon2 work | `admission_cap_holds_under_parallel_logins`, `concurrent_holders_never_exceed_the_capacity`, `shed_at_capacity_zero_costs_nothing_and_touches_no_store` | [admission.rs](crates/engine/src/admission.rs), [concurrency_tests.rs](crates/engine/src/concurrency_tests.rs), [auth.rs](crates/engine/src/auth.rs) |
| The SQLite audit table rejects UPDATE, DELETE and REPLACE; no audit row contains a password or hash, and no plaintext password reaches the database files | `raw_update_of_audit_rows_fails`, `raw_delete_of_audit_rows_fails`, `upgraded_file_is_still_append_only_and_takes_the_new_kinds`, `audit_never_contains_passwords_or_hashes`, `plaintext_password_never_reaches_the_database_files` | [sqlite_store.rs](crates/engine/src/sqlite_store.rs), [auth.rs](crates/engine/src/auth.rs) |
| A state change and its audit event are stored together, or neither is | `strict_audit_failure_` (7 tests), `engine_never_uses_unaudited_writes`, `failing_audit_insert_leaves_user_unchanged` | [auth.rs](crates/engine/src/auth.rs), [sqlite_store.rs](crates/engine/src/sqlite_store.rs) |
| Upgrading a version 2 file keeps every row, id and counter, rolls back fully on failure, and refuses unknown versions | `version_2_file_upgrades_keeping_every_row_id_and_the_counter`, `failed_v2_upgrade_` (3 tests), `versions_4_and_99_are_refused_and_left_alone` | [sqlite_store.rs](crates/engine/src/sqlite_store.rs) |
| A new database file is readable and writable by its owner only (Unix), and `export --db` never reuses an existing file | `database_file_is_owner_only`, `export_db_file_is_owner_only`, `export_db_refuses_an_existing_file_and_leaves_it_untouched` | [sqlite_store.rs](crates/engine/src/sqlite_store.rs), [main.rs](crates/cli/src/main.rs) |
| `tune` never recommends less than the OWASP minimum (19 MiB, t=2, p=1) or more than 128 MiB, and its search is bounded | `never_goes_below_the_floor_and_flags_a_slow_machine`, `never_exceeds_the_ceiling_and_raises_t_up_to_10`, `probe_count_is_bounded_for_any_machine_speed`; `cargo run --release -- tune` | [tune.rs](crates/engine/src/tune.rs) |
| Offline, unsalted MD5 falls to a wordlist almost at once; the same accounts as Argon2id do not within the same time limit | measured, see Results; commands in [commands.txt](docs/evidence/commands.txt) | [results.md](docs/evidence/results.md) |

## Results

**The measurement:**
- **Machine:** a 2-vCPU AMD EPYC 7763.
- **Hashes:** 2500 synthetic accounts (1000 weak, 1500 strong), exported from a real SQLite file made with `export --db`.
- **Wordlist:** `wordlist.txt`, 5000 words.
- **Order and runs:** MD5 then Argon2id in the same run, with a 60 s limit per stage, 3 runs.
- **The attacker:** John the Ripper could not be built on this machine (details in [environment.txt](docs/evidence/environment.txt)). The comparison therefore used the project's own single-threaded attacker, not John.

| Measured, this machine | Unsalted MD5 | Argon2id (m=19456 KiB, t=2, p=1, per-user salt) |
|---|---|---|
| Accounts cracked within 60 s | 1000 weak + 0 strong (each run) | 0 + 0 (each run) |
| Wall time | 5.6 / 5.9 / 7.3 ms for the whole list | 60.0 s (limit reached) |
| Guesses per second | 888,714 / 851,539 / 685,460 | 54.7 / 54.0 / 52.3 |

**Computed from those measurements, not measured:**
- Each guess costs 13,106 to 16,247 times more against Argon2id than against MD5.
- Exhausting the list against all 2500 salted hashes would take about 64 hours.

Argon2id cracked nothing in 60 s because it only reached word 2 of the list. The earliest weak password in this data set is word 5. No strong password is in the wordlist, so neither attack can crack one.

**The earlier John run** (`john_results/`): 2026-11-30, John 1.9.0-jumbo with `password.lst` (~1.8 M words), on other hardware, with hashes from the in-memory export, not this SQLite export.
- **MD5:** 1000/2500 cracked in under 1 s at ~3,096 MC/s.
- **Argon2id:** 0/2500 in 60 s at ~196 C/s.
- It was not re-run in this step.

These numbers show relative cost on one machine with synthetic passwords. They are not real-world crack rates. A GPU or a tuned cracker is faster against both formats, and weak passwords remain crackable given enough time.

## Threat model summary

- **Online guessers** get the same answers, and the same IP throttling, for real and unknown accounts. Account backoff and the IP throttle limit guessing within one process: the first 6 failures from one IP within an hour are answered, and the 6th starts a backoff, so the 7th is refused.
- **A thief with a copy of the database** must attack each Argon2id hash separately at memory-hard cost. MD5 accounts that have not migrated yet are still exposed.
- **Anyone who can write to the database file** can take over an account by planting a hash, or drop the audit triggers. Malformed hashes are refused before Argon2 runs.
- **Concurrent logins** cannot double-migrate or lose a failure count, and Argon2 work is capped by the admission gate.
- **Admin operations** are audited but not authenticated. There is no network server yet.

The full model, per attacker, is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Limitations

These are known and not fixed. Numbered as in the threat model (L16 was withdrawn after a check showed it was wrong); (H) marks items the planned HTTP server phase would address.

- **Online limits:**
  - L1: a burst of parallel guesses from one IP can pass before the throttle counts them (H).
  - L3: a hot account under heavy parallel logins can exhaust the 4 compare-and-swap rounds and return a padded error.
  - L7: logins shed by the admission gate are not audited (H).
  - L8: IP and admission state are per process and lost on restart (H).
  - L11: the internal `retry_at` still differs between unknown and known users; only `PublicOutcome` hides it (H: the server would return only `PublicOutcome`).
- **Timing:**
  - L6: wrapped hashes with old parameters are not padded, so a wrong guess there costs 1 operation at the old parameters.
  - L6: a wrong guess on a Migrated account with old parameters can be slower than an unknown user's answer. It is never faster, so it reveals that the hash is stale, not whether the password was right.
- **Storage and audit:**
  - L2: the audit log grows without limit; there is no retention or pruning.
  - L4: one `Mutex<Connection>` per store; there is no connection pool.
  - L13: anyone with write access to the file can drop the audit triggers.
  - L14: file permissions are set only when the file is created.
  - L15: there is no hash chain or signature on audit rows.
- **Admin:**
  - L5: admin writes (reset, wrap, expire) are unconditional rather than compare-and-swap, and the admission cap is per process (H for the cap).
  - L9: admin operations are not authenticated (H).
- **Code:**
  - L10: a CLI usage error written into a closed pipe panics (exit 101 instead of 2).
  - L12: 7 `expect` calls remain in the simulation and 7 in the CLI.
- **Data and evidence:**
  - L17: `crack_demo.sh` needs `bc` and a jumbo John. The data, passwords and wordlist are synthetic.
  - L18: usernames are predictable, and there is no pepper or hardware-protected secret. A stolen file slows the attack on weak passwords but does not stop it.
  - L19: accounts that never log in stay MD5 until the deadline wraps or expires them. A wrapped hash still falls to a dictionary, at Argon2id cost.
- **HTTP server:**
  - L20: a request hyper cannot parse (a garbage request line, more than 32 headers) is answered by hyper itself (400 or 431, no body) without the server's three security headers. Nothing reaches the engine.

## Roadmap

Planned, not started:
- An HTTP server with shared throttling and admission state, authenticated admin endpoints, and only `PublicOutcome` in responses.
- Audit retention and a hash chain over audit rows.
- A connection pool.
- A permission check when an existing database file is opened.
- Removing the remaining `expect` calls and handling broken pipes in the CLI.
