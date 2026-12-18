# Threat model

This covers the engine in `crates/engine` and the HTTP server in `crates/server` (started by `password-migration serve`) as they exist today.

**The deployment model:**
- **Binding:** the server listens on `127.0.0.1` by default, has no TLS, and is meant to sit behind a TLS reverse proxy anywhere beyond loopback.
- **The client IP:** the TCP peer address.
- **Per-process state:** the IP throttle, the admission gate and the admin throttle live in the memory of one process. They are not shared between processes and are lost on restart (L8).

Every "tested" statement below names the tests. Run them with `cargo test --workspace --locked <name>`. A name ending in `_` is a prefix. "Operations" means Argon2 runs counted by the engine, not wall-clock time.

## Assets

1. **Users' passwords.** Never stored. Only a hash is kept, and passwords are never written to the audit log.
2. **The stored hashes.** MD5 before migration; Argon2id after, or Argon2id of the MD5 for wrapped accounts.
3. **The audit log.** Who tried what, when, from which IP, and in which account state.
4. **Availability of login.** Argon2 is deliberately expensive, so it is a resource to protect.
5. **The admin token** (`PME_ADMIN_TOKEN`). It grants read access to the status data, which includes recent usernames and IPs.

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
- L11: the internal `retry_at` differs; only `PublicOutcome` hides it. The server returns only `PublicOutcome`, so this is closed on the network path.
- L26: 6 answered failures per IP per hour, then one guess per backoff period.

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

#### A6. Network attacker

Anyone who can reach the server's TCP port.

**Can:**
- Send any bytes: malformed, oversized or slow requests.
- Flood the port with connections and logins.
- Hold connections open without sending anything.
- Guess passwords and admin tokens.
- Without TLS, read and change traffic on the path, including passwords and the admin token (L21).

**Cannot (each tied to tests):**
- **Get more than the public answer:** `/login` returns only the four `PublicOutcome` answers with fixed bodies, and no internal field (`retry_at`, scope, state, hash) reaches a response.
  - `success_is_200`, `ip_throttle_is_429_with_retry_after`, `failing_store_is_503`, `responses_never_carry_internal_fields`
- **Tell the denied cases apart:** a wrong password, an unknown user, a locked account and an expired account get byte-identical answers.
  - `denied_is_byte_identical_for_wrong_password_unknown_user_locked_and_expired`
- **Reach the engine with bad input:** the Content-Type, the declared length, a 4 KiB body limit, JSON with exactly two string fields, and the username and password lengths are all checked before any engine work, with nothing audited.
  - `malformed_json_unknown_fields_and_duplicates_are_400_before_any_engine_work`, `body_over_4_kib_is_413`, `username_129_bytes_is_400`, `password_257_bytes_is_400`, `wrong_or_missing_content_type_is_415`, `server_writes_nothing_without_a_login`
- **Hold connections or slots:** a 5 s header timeout and a 10 s total timeout apply, and at most 64 connections are open at once.
  - `slow_headers_are_cut_by_the_header_timeout`, `slow_body_is_cut_by_the_total_timeout`, `silent_and_stalled_clients_are_released_and_free_their_slot`, `connection_cap_holds`
- **Run more than the gate's capacity of Argon2 at once, or stall the server with it:** extra logins are shed with 429, and Argon2 runs off the async runtime.
  - `flood_is_shed_with_429_and_in_flight_never_exceeds_capacity`, `argon2_does_not_block_the_runtime`
- **Choose their throttle key:** the client IP is the TCP peer; `X-Forwarded-For`, `X-Real-IP` and `Forwarded` are ignored.
  - `x_forwarded_for_is_ignored`
- **Use the admin routes without the token and a loopback peer:** without a usable token, or from a non-loopback peer (unless `--admin-allow-remote`), `/admin/...` answers 404 like an unknown path, before any method check.
  - `admin_is_404_when_token_unset_or_short`, `admin_is_404_for_non_loopback_peer_without_flag`, `static_routes_are_404_when_admin_is_disabled_or_remote`, `wrong_method_is_405_only_after_404_and_auth_checks`
- **Learn whether a token guess was close:**
  - The compare is constant-time, on fixed 256-byte buffers with the length folded in.
  - A missing and a wrong token get the same 401.
  - Failures are throttled per peer (IPv4 address or IPv6 /64), and the throttle table is bounded at 4096 peers.
  - While a peer is blocked, nothing is compared at all.
  - `token_compare_is_constant_time_by_construction`, `wrong_and_missing_token_give_identical_401`, `admin_failures_are_throttled_per_peer`, `throttle_memory_is_bounded`
- **Change anything through admin:** admin is read-only, its JSON holds aggregates and the last 50 events (never a hash or password), and reading it touches neither the login path nor any write path.
  - `status_has_every_field_and_no_hash`, `admin_requests_touch_nothing_on_the_login_path`, `status_reads_change_nothing`
- **Run script in the status page, frame it, or have answers cached:**
  - Every answer the server writes carries `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`.
  - The page has a strict CSP and `X-Frame-Options: DENY`.
  - It uses no inline script and no external URL, and writes API text only through `textContent`.
  - `every_response_has_the_three_security_headers`, `status_page_has_the_csp`, `static_files_have_no_inline_script_or_external_url`
- **Find a password or token in the server's output:** `secrets_never_reach_stdout_or_stderr`, `serve_binary_stops_with_exit_0_on_sigint_and_prints_the_banner_without_the_token`

**What is NOT covered:**
- L21: no TLS.
- L22: behind a proxy, all users share one IP throttle.
- L1 and L8: distributed guessing from many IPs, and per-process state.
- L7: shed logins are not audited.
- L20: hyper's own 400 and 431 answers lack the security headers.
- L23: the admin token is a static secret.
- L24: the deadline is not persisted.
- L25: HTTP/1.1 only.
- L26: 6 answered failures per IP.
- L27: no CSRF token.
- **Volumetric floods:** a flood of traffic beyond what the connection cap and timeouts absorb (bandwidth, SYN floods) is the network's or the proxy's job.

**Residual risk:** the items above.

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
- L9: the CLI admin operations are not authenticated. The HTTP admin surface is read-only and token-protected (A6).
- L5: admin writes are unconditional, and the cap is per process.
- L13 and L15: an insider with file access can drop or rewrite audit rows.

## Limitations (numbered)

**L1–L5:**
- **L1:** a burst of parallel guesses from one IP passes before the throttle counts it, and many IPs get past a per-IP throttle. The HTTP server does not change this.
- **L2:** no audit retention; the log grows without limit.
- **L3:** restart-limit contention under a hot account (4 rounds, then a padded `Err`).
- **L4:** a single `Mutex<Connection>` per store; no pool.
- **L5:** admin writes are unconditional; the admission cap is per process.

**L6–L11:**
- **L6:** wrapped hashes with old parameters are not padded.
  - A wrong guess on a Migrated account with stale parameters can be slower than an unknown user's answer (never faster).
- **L7:** shed logins are not audited. The server counts them (the shed count on the status page) but writes no audit row.
- **L8:** the IP throttle, admission state and admin throttle are per process, lost on restart, and not shared between processes.
- **L9:** split in Phase 2.
  - **CLI admin:** reset, wrap, expire, import and export are not authenticated; anyone who can run the CLI on the database file can use them. This stays.
  - **HTTP admin:** read-only (`GET /admin/status` and the page), token-protected, and loopback-only by default (A6).
- **L10:** a CLI usage error into a closed pipe panics (exit 101, not 2).
- **L11:** the internal `retry_at` differs between unknown and known users; only `PublicOutcome` hides it. Addressed on the network path: the server returns only `PublicOutcome` (`responses_never_carry_internal_fields`). It is still visible to code that calls the library directly.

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

**L21–L27 (HTTP server):**
- **L21:** no TLS. Beyond loopback, passwords and the admin token cross the network in clear unless a TLS reverse proxy is used.
- **L22:** `X-Forwarded-For` is ignored on purpose, since trusting it without a configured trusted proxy would let any client choose its throttle key.
  - **The consequence:** behind a proxy, every user arrives from the proxy's IP and shares one IP throttle. One attacker can trip it and lock everyone out of logins for up to an hour.
  - **Mitigation:** rate limiting at the proxy. A trusted-proxy setting is future work.
- **L23:** the admin token is a static bearer secret with no expiry or rotation, other than restarting with a new value.
  - **A stolen token** gives read access to the status data, including the last 50 usernames and IPs.
  - **In the browser,** the page keeps it in `sessionStorage` for the tab's lifetime, readable by script on the same origin; the CSP allows only the page's own script.
- **L24:** the `--deadline-days` deadline is counted from server start and not stored, so a restart moves it.
- **L25:** HTTP/1.1 only, with one request per connection: no keep-alive, no HTTP/2.
- **L26:** each IP gets 6 answered failures per hour; the 6th starts a backoff of 2 s that doubles up to 1 hour, so a patient guesser still gets one guess per backoff period. Tested by `ip_is_throttled_after_the_sixth_failure` and `ip_block_lifts_at_retry_at_but_keeps_escalating_within_the_window`.
- **L27:** no CSRF token. There are also no cookies, `/login` requires `application/json` (so a cross-origin browser request needs a CORS preflight), and no CORS headers are sent. This is documented as a reason, not a guarantee.
