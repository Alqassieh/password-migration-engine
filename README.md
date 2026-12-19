# Password Migration Engine

A Rust engine that moves a legacy table of unsalted MD5 password hashes to Argon2id on each user's next correct login, without forcing password resets. It includes an HTTP login server and a read-only status page.

*Started as a university group class project. I wrote part of the original code, then extended it on my own into this version: a SQLite store, an HTTP login server, a status dashboard, a threat model and a test suite. Built with AI assistance (Claude Code).*

## Why it matters

Many old systems still store fast, unsalted hashes. If that table leaks, an attacker can test a whole wordlist against every account at once. Forcing every user to reset is disruptive, so the usual fix is to upgrade each hash when the user next proves they know the password. This repository implements that upgrade path and tests its security properties, including the parts that are easy to get wrong: timing, races and planted data.

## The problem

You start with a table of 2500 accounts stored as `md5(password)`. You may not know the passwords. You can only upgrade a hash when a user logs in with the right one, and some users never come back. Meanwhile, the login path must not reveal which usernames exist. It must not let two parallel logins corrupt each other, and it must not let a planted hash make the server run Argon2 with absurd parameters. The engine handles all four account states (`md5`, `wrapped`, `migrated`, `expired`) behind one `login()` call.

## Architecture

```mermaid
flowchart LR
    Client["HTTP client"] -->|"POST /login"| Http
    Browser["Browser on loopback"] -->|"GET /admin/ and /admin/status"| Http
    CLI["CLI: demo, menu, inspect, export, tune, seed, serve"] --> Login
    CLI -->|"serve"| Http
    subgraph server["server crate: hyper on tokio"]
        Http["Accept loop: connection cap, timeouts, input limits, security headers"]
        Admin["Admin: bearer token, loopback only, per-peer throttle"]
        Page["Status page: HTML, JS and CSS compiled in"]
        Http --> Admin
        Http --> Page
    end
    Http -->|"spawn_blocking"| Login
    Admin -->|"read-only"| Status
    subgraph engine["engine crate"]
        Login["Engine::login: admission gate, IP and account throttles, compare-and-swap"]
        Status["Status reads: counts, audit by kind, recent events"]
        Kdf["kdf: Argon2id, strict PHC parser, legacy MD5 check"]
        Policy["policy: account states, PublicOutcome"]
        Login --> Kdf
        Login --> Policy
    end
    Login --> Store["Store trait"]
    Status --> Store
    Store --> Mem["MemoryStore"]
    Store --> Sql["SqliteStore: schema v3, WAL, append-only audit table"]
```

- **The engine:** `crates/engine` holds the logic.
- **The server:** `crates/server` is the network layer. It returns only the engine's public answer, and it never creates, imports or migrates accounts itself. Only a correct login migrates one.
- **The CLI:** the `crates/cli` binary (`password-migration`) runs the demos and admin tools, and starts the server with `serve`.
- **The stores:** every state change and its audit event are written in one transaction (SQLite) or under one lock (memory).

## Quick start

Needs a Rust toolchain. There are no other dependencies at run time; the demo traffic script needs bash and curl.

```sh
cargo test --workspace --locked                  # the full test suite (283 tests)
cargo run -- demo                                # three scripted demos: one user, dormant accounts, a 30-day simulation
cargo run                                        # interactive menu over 2500 synthetic accounts (option 7 quits)
cargo run --release -- inspect user0003 --day 7  # simulate 7 days (about a minute and a quarter), show one account, then prompt for a live login
cargo run --release -- tune                      # recommends Argon2id parameters for this machine; reads and changes nothing
cargo run --release -- export --db john_demo/accounts.db --count 50   # NEW SQLite file, real logins, hash slices
cargo run -- help                                # every command and option
```

The HTTP server and the status page:

```sh
cargo run -- seed --db demo.db --count 200       # NEW owner-only SQLite file: 200 synthetic md5 accounts, no logins
export PME_ADMIN_TOKEN=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')   # a random 48-character admin token
echo "$PME_ADMIN_TOKEN"                          # copy it: the status page asks for it
cargo run --release -- serve --db demo.db        # http://127.0.0.1:8080; Ctrl-C stops it
scripts/demo-traffic.sh http://127.0.0.1:8080 40 # in a second terminal: 40 logins (7 in 10 right password, 2 wrong, 1 unknown user)
```

Then open `http://127.0.0.1:8080/admin/` and paste the token.

![The status page after a demo run: 200 seeded accounts, 28 logged in](docs/status-page.png)

*Rendered from a real run: 200 seeded accounts, 40 demo logins, 28 migrated.*

**In GitHub Codespaces:** the default private port forwarding redirects the page's API call to a GitHub sign-in page, so the page shows "Server unavailable". Set port 8080 to Public for the demo (and back to Private afterwards), or read the same data with `curl -H "Authorization: Bearer $PME_ADMIN_TOKEN" http://127.0.0.1:8080/admin/status`.
- **Data:** the synthetic accounts and their plaintext passwords are in `user_table.csv` and `sim_credentials.csv` (simulation only).
- **Speed:** use `--release` for `inspect --day N` and `serve`; a debug build runs Argon2 at OWASP cost very slowly.
- **`export`:** refuses an existing database file. Without `--count` it exports all 2500 accounts, which took 64.7 s in the measured run.
- **`serve`:** needs an existing database (from `seed`). Opening a schema v1 or v2 file upgrades it to v3, like every other command that opens a database, and the startup banner shows the schema version.
- **Status page:** `/admin/` needs the admin token (`PME_ADMIN_TOKEN`, at least 32 characters) and works only from loopback unless `serve` is given `--admin-allow-remote`.
- **The offline-attack measurement:** reproduce it with [docs/evidence/commands.txt](docs/evidence/commands.txt).

## HTTP server

`serve` listens on `127.0.0.1:8080` by default. Any other bind address prints a warning, because the server has no TLS: anywhere beyond loopback, put it behind a reverse proxy that terminates TLS and rate-limits.

**What it exposes:**
- **`POST /login`:** takes `{"username": ..., "password": ...}` as `application/json`. It answers with one of the four public outcomes only:
  - `200 {"result":"success"}`;
  - `401 {"result":"denied"}`: the same bytes for a wrong password, an unknown user, a locked account and an expired one;
  - `429 {"result":"too_many_attempts"}` with `Retry-After`: the IP throttle or the admission gate;
  - `503 {"result":"unavailable"}`.

  Requests that break the input limits are refused before the engine sees them, with fixed answers: 400 (malformed JSON, a username over 128 bytes, a password over 256 bytes), 405, 413 (a body over 4 KiB) and 415.
- **`GET /admin/status`:** aggregate JSON (counts per state, the migrated percentage, audit counts per kind, the shed count, the gate's in-flight logins and capacity, and the last 50 events), with `Authorization: Bearer <token>`. It never contains a hash or a password. See [docs/evidence/status_sample.json](docs/evidence/status_sample.json).
- **`GET /admin/`:** the status page, which polls `/admin/status` every 5 s.

**Who can reach admin:**
- **No usable token, or a non-loopback peer without `--admin-allow-remote`:** `/admin/...` answers 404, the same bytes as an unknown path.
- **The token:** compared in constant time. A missing and a wrong token get the same 401, and failures are throttled per peer.

**Limits:**
- **Connections:** at most 64 open at once, and HTTP/1.1 with one request per connection.
- **Timeouts:** 5 s to send the headers and 10 s for the whole request.
- **Argon2:** at most 16 logins run it at once; the rest are shed with 429.
- **Headers:** every answer the server writes carries `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`. The page also gets a strict CSP and `X-Frame-Options: DENY`.

**Client IP and dependencies:** the client IP is the TCP peer; `X-Forwarded-For` is ignored. The added dependencies are listed in [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md).

## What is tested, and where

Run any row with `cargo test --workspace --locked <name>`. A name ending in `_` is a prefix that selects several tests.

**Engine:**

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

**HTTP server (S1 to S10):**

| Claim | Test name(s) | Tests in |
|---|---|---|
| S1. It binds to loopback by default; any other address prints a no-TLS warning | `default_bind_is_127_0_0_1`, `bind_warning_only_for_non_loopback`, `serve_binary_warns_on_0_0_0_0` | [main.rs](crates/cli/src/main.rs), [lib.rs](crates/server/src/lib.rs), [serve.rs](crates/cli/tests/serve.rs) |
| S2. The client IP is the TCP peer; `X-Forwarded-For`, `X-Real-IP` and `Forwarded` are ignored | `x_forwarded_for_is_ignored` | [login.rs](crates/server/tests/login.rs) |
| S3. `/login` answers only the four public outcomes; Denied is byte-identical for all four cases; no internal field leaks; malformed input is refused before any engine work | `success_is_200`, `denied_is_byte_identical_for_wrong_password_unknown_user_locked_and_expired`, `ip_throttle_is_429_with_retry_after`, `failing_store_is_503`, `responses_never_carry_internal_fields`, `malformed_json_unknown_fields_and_duplicates_are_400_before_any_engine_work` | [login.rs](crates/server/tests/login.rs) |
| S4. Input limits, timeouts and the connection cap hold; passwords and tokens never reach a response, stdout or stderr | `body_over_4_kib_is_413`, `username_129_bytes_is_400`, `password_257_bytes_is_400`, `wrong_or_missing_content_type_is_415`, `slow_headers_are_cut_by_the_header_timeout`, `slow_body_is_cut_by_the_total_timeout`, `silent_and_stalled_clients_are_released_and_free_their_slot`, `connection_cap_holds`, `secrets_never_reach_stdout_or_stderr` | [login.rs](crates/server/tests/login.rs), [hardening.rs](crates/server/tests/hardening.rs), [serve.rs](crates/cli/tests/serve.rs) |
| S5. A flood is shed with 429 and never runs more than the gate's capacity; Argon2 never blocks the runtime | `flood_is_shed_with_429_and_in_flight_never_exceeds_capacity`, `argon2_does_not_block_the_runtime` | [hardening.rs](crates/server/tests/hardening.rs), [login.rs](crates/server/tests/login.rs) |
| S6. Admin needs a 32-character token and a loopback peer (else 404); missing and wrong tokens get identical 401s; failures are throttled per peer in bounded memory; the compare is constant-time; the method is checked last | `admin_is_404_when_token_unset_or_short`, `admin_is_404_for_non_loopback_peer_without_flag`, `wrong_and_missing_token_give_identical_401`, `admin_failures_are_throttled_per_peer`, `throttle_memory_is_bounded`, `token_compare_is_constant_time_by_construction`, `wrong_method_is_405_only_after_404_and_auth_checks` | [admin.rs (tests)](crates/server/tests/admin.rs), [admin.rs](crates/server/src/admin.rs) |
| S7. The status JSON holds aggregates and the last 50 events, never a hash or password; reading it changes nothing | `status_has_every_field_and_no_hash`, `admin_requests_touch_nothing_on_the_login_path`, `status_reads_change_nothing`, `recent_audit_is_capped_at_100_and_keeps_the_newest`, `memory_and_sqlite_agree_on_the_status_reads` | [admin.rs (tests)](crates/server/tests/admin.rs), [auth.rs](crates/engine/src/auth.rs), [sqlite_store.rs](crates/engine/src/sqlite_store.rs) |
| S8. Every answer carries the three security headers; the page has a strict CSP and no inline script, external URL or unsafe DOM call | `every_response_has_the_three_security_headers`, `status_page_has_the_csp`, `static_files_have_no_inline_script_or_external_url`, `static_routes_are_404_when_admin_is_disabled_or_remote` | [hardening.rs](crates/server/tests/hardening.rs), [status_page.rs](crates/server/tests/status_page.rs) |
| S9. Ctrl-C lets an in-flight login finish, ends within the grace period with idle connections open, and exits 0 | `shutdown_lets_an_in_flight_login_finish`, `shutdown_with_open_idle_connections_ends_within_the_grace_period`, `serve_binary_stops_with_exit_0_on_sigint_and_prints_the_banner_without_the_token` | [login.rs](crates/server/tests/login.rs), [hardening.rs](crates/server/tests/hardening.rs), [serve.rs](crates/cli/tests/serve.rs) |
| S10. `serve` never creates or changes a database by itself; `seed` makes a new owner-only file and refuses an existing path | `serve_refuses_a_missing_db_and_creates_nothing`, `server_writes_nothing_without_a_login`, `seed_refuses_an_existing_path_untouched`, `seed_file_is_owner_only_with_n_md5_accounts_and_no_login_events` | [serve.rs](crates/cli/tests/serve.rs), [login.rs](crates/server/tests/login.rs) |

## Results

**The offline-attack measurement:**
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

**The HTTP server, on the same machine:**
- **Flood test:** 32 parallel correct logins against a gate of 2 at OWASP cost. In each of 20 runs, the result was 2 × 200 and 30 × 429, and in-flight logins never exceeded 2.
- **Demo run:** `seed` 200 accounts, then `demo-traffic.sh` with 40 logins. The script got 200=28, 401=6 and 429=6. The status page then showed 28 migrated (14.0%), and 40 new audit rows: `login_migrated` 28, `login_bad_password` 6 and `login_blocked_ip_throttle` 6. The JSON is in [status_sample.json](docs/evidence/status_sample.json).

## Threat model summary

- **Online guessers** get the same answers, and the same IP throttling, for real and unknown accounts. Account backoff and the IP throttle limit guessing within one process: the first 6 failures from one IP within an hour are answered, and the 6th starts a backoff, so the 7th is refused.
- **Network attackers** reach only `/login` and the gated `/admin/` routes. They get the four public answers only, and input limits, timeouts, a connection cap and the admission gate bound what they can cost the server. There is no TLS, so traffic on the path is readable unless a TLS proxy is used.
- **A thief with a copy of the database** must attack each Argon2id hash separately at memory-hard cost. MD5 accounts that have not migrated yet are still exposed.
- **Anyone who can write to the database file** can take over an account by planting a hash, or drop the audit triggers. Malformed hashes are refused before Argon2 runs.
- **Concurrent logins** cannot double-migrate or lose a failure count, and Argon2 work is capped by the admission gate.
- **Admin:** the HTTP admin surface is read-only and needs a token. The CLI admin operations are audited but not authenticated.

The full model, per attacker, is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Limitations

These are known and not fixed. Numbered as in the threat model (L16 was withdrawn after a check showed it was wrong).

- **Online limits:**
  - L1: a burst of parallel guesses from one IP can pass before the throttle counts them, and many IPs get past a per-IP throttle.
  - L3: a hot account under heavy parallel logins can exhaust the 4 compare-and-swap rounds and return a padded error.
  - L7: logins shed by the admission gate are not audited. Only the shed count on the status page records them.
  - L8: the IP throttle and admission state are per process, lost on restart and not shared between processes.
  - L11: the internal `retry_at` still differs between unknown and known users. The server returns only `PublicOutcome`, so this is closed on the network path but still visible to library callers.
  - L26: each IP gets 6 answered failures per hour before the backoff starts; after that, one guess per backoff period (2 s, doubling up to 1 hour).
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
  - L5: admin writes (reset, wrap, expire) are unconditional rather than compare-and-swap, and the admission cap is per process.
  - L9: the CLI admin operations are not authenticated. The HTTP admin surface is read-only and token-protected.
  - L23: the admin token is a static bearer secret with no expiry or rotation (only a restart with a new value). A stolen token gives read access to the status data, including recent usernames and IPs.
- **HTTP server:**
  - L20: a request hyper cannot parse (a garbage request line, more than 32 headers) is answered by hyper itself (400 or 431, no body) without the server's three security headers. Nothing reaches the engine.
  - L21: no TLS. Beyond loopback, passwords and the admin token cross the network in clear unless a TLS reverse proxy is used.
  - L22: `X-Forwarded-For` is ignored on purpose. Behind a proxy, every user therefore shares the proxy's IP and one IP throttle, so one attacker can lock everyone out of logins for up to an hour. Rate-limit at the proxy; a trusted-proxy setting is future work.
  - L24: the `--deadline-days` deadline is counted from server start and not stored, so a restart moves it.
  - L25: HTTP/1.1 only, with one request per connection (no keep-alive, no HTTP/2).
  - L27: there is no CSRF token. There are also no cookies, `/login` requires `application/json` (so a cross-origin browser request needs a preflight), and no CORS headers are sent. These are reasons, not a guarantee.
- **Code:**
  - L10: a CLI usage error written into a closed pipe panics (exit 101 instead of 2).
  - L12: 7 `expect` calls remain in the simulation and 7 in the CLI.
- **Data and evidence:**
  - L17: `crack_demo.sh` needs `bc` and a jumbo John. The data, passwords and wordlist are synthetic.
  - L18: usernames are predictable, and there is no pepper or hardware-protected secret. A stolen file slows the attack on weak passwords but does not stop it.
  - L19: accounts that never log in stay MD5 until the deadline wraps or expires them. A wrapped hash still falls to a dictionary, at Argon2id cost.

## Roadmap

**Done:**
- The HTTP server (Phase 2): only `PublicOutcome` in responses, and token-protected, read-only admin status.
- The status page.

**Planned, not started:**
- TLS and reverse-proxy deployment guidance.
- A trusted-proxy setting, so the client IP can come from a configured proxy's header.
- Audit retention, and a hash chain over audit rows.
- A connection pool.
- A permission check when an existing database file is opened.
- Removing the remaining `expect` calls and handling broken pipes in the CLI.
