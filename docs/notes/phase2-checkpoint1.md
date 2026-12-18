# Phase 2, Checkpoint 1: server skeleton, `serve`, `seed`, POST /login

## State
- **Commit:** `cb1ecbc` on `phase2/http-server`.
- **CI:** run 50206905667 passed. Its clippy step showed only the 2 known items.
- **Tests:** 245 pass (they were 212): engine 207 (206 + 1 new), CLI 9 unit + 5 binary, server 9 unit + 15 socket.
- **Flakiness:** I ran the full suite 10 times in a row (about 8 s each). 10 of 10 passed.
- **Clippy:** only the 2 known items, `Rng::next` and `unused dependency rand`. A new `large_enum_variant` on `AdminSetting` was fixed by boxing the token.
- **Demo:** `cargo run -- demo` exits 0 and prints 118 lines. After masking it is identical to the `v0.1.0-foundation` output.
- **Line endings:** every new or edited `.rs` file and `Cargo.toml` is CRLF on every line. `DEPENDENCIES.md` and this note are LF.

## Dependencies
- **Exactly the approved set:** the 7 direct dependencies with the approved pins and features, plus the 5 `--precise` pins.
- **Cargo.lock:** 26 new entries and the `server` crate; 0 existing entries changed. `cargo build --workspace --locked` passes.
- **docs/DEPENDENCIES.md:** one row per new crate (version, licence, release date, yanked: no, direct or transitive and through what, why). The 2 Windows-only entries are flagged. The commands used are included, and I re-ran them against the tag's lock: 27 new, 0 changed.
- **Dev-dependencies:** none.

## What was added
- **crates/server** (lib, about 680 lines with its unit tests):
  - `lib.rs`: accept loop, connection cap, timeouts, routing, Ctrl-C.
  - `login.rs`: the checks and `respond(PublicOutcome)`.
  - `http.rs`: the fixed response builders and the 3 security headers.
  - `admin.rs`: the token setting for the banner. There are no /admin routes yet; every /admin path answers 404.
- **CLI:** `serve` and `seed` with the help text, banner, warnings and exit codes from Checkpoint 0 (c). One help line was added per decision 4: `--db PATH` explains that a v1 or v2 file is upgraded to v3. The banner shows the schema version.
- **Engine:** one new read-only method, `SqliteStore::schema_version()`, plus one new test. Existing engine lines are unchanged: the diff is 22 lines added, 0 removed. Every other engine file is byte-identical to the tag.
- **CLI file:** in `main.rs`, 3 existing import lines were extended. Everything else in it is added code.
- **README:** a `seed` line and a `serve` line in Quick start, plus one bullet: `serve` needs an existing database and never creates or migrates accounts itself, and a v1 or v2 file is upgraded. The full README update is Checkpoint 5.

## Tests marked [1], by requirement
- **S1:** `bind_warning_only_for_non_loopback`, `default_bind_is_127_0_0_1`, `serve_binary_warns_on_0_0_0_0` (the warning is on stderr for 0.0.0.0; a loopback bind prints none).
- **S2:** `x_forwarded_for_is_ignored`. Changing `X-Forwarded-For`, `X-Real-IP` and `Forwarded` headers give exactly the same status sequence as a control run without them, and every audit IP is 127.0.0.1.
- **S3, success and uniformity:** `success_is_200`; `denied_is_byte_identical_for_wrong_password_unknown_user_locked_and_expired`. Each of the four cases gets a fresh database and server. The audit kind proves which path each case took, and the raw bytes are compared.
- **S3, other outcomes:** `ip_throttle_is_429_with_retry_after`, `failing_store_is_503`, `responses_never_carry_internal_fields` (only the 4 fixed bodies and 7 allowed headers), and `each_public_outcome_has_one_fixed_answer`.
- **S3/S4, refusals:** `malformed_json_unknown_fields_and_duplicates_are_400_before_any_engine_work`, `body_over_4_kib_is_413` (declared and chunked), `username_129_bytes_is_400`, `password_257_bytes_is_400`, `wrong_or_missing_content_type_is_415` and `wrong_method_is_405_and_unknown_path_is_404`.
  - **What "before any engine work" means:** each refusal test checks no new audit row, a shed count of 0, the account unchanged, and the IP not charged (5 wrong logins afterwards are all still 401).
  - **Boundaries:** a 128-byte username and a 256-byte password are accepted.
- **S5:** `argon2_does_not_block_the_runtime`. With 1 worker thread and a login blocked for 1.5 s, a 404 is still answered in under 500 ms, and the test checks that the login was still running at that moment.
- **S9:** `shutdown_lets_an_in_flight_login_finish` runs in-process.
- **S9, binary:** `serve_binary_stops_with_exit_0_on_sigint_and_prints_the_banner_without_the_token`. It checks the banner lines and makes a real login through the binary (the account becomes migrated). After SIGINT it checks for exit 0 and that neither the token nor the password appears in stdout or stderr. The SIGINT test was not flaky in the 10 runs, so it stays.
- **S10:** `serve_refuses_a_missing_db_and_creates_nothing` (exit 2, nothing created; a folder is refused too), `seed_refuses_an_existing_path_untouched` (exit 2), `seed_file_is_owner_only_with_n_md5_accounts_and_no_login_events` (mode 0600, schema v3, N md5 accounts in CSV order, N `account_imported` rows only), and `server_writes_nothing_without_a_login`.

## Findings
1. **A JSON array was accepted as a login body (fixed).** serde's derived `Deserialize` also accepts a JSON array for a struct, so `["alice","pw"]` was a valid login. A unit test caught it. Now the body's first character after whitespace must be `{`, and the 400 tests include the array case.
2. **The IP throttle allows 6 failures, not 5.** With `ip_free_failures = 5`, the first 6 failures from one IP answer 401 and the 7th answers 429; the 6th failure is the one that sets the block. Engine behaviour is unchanged. The tests compare against a control run instead of hard-coding a count.
3. **Not fixed yet, for Checkpoint 3 (S8):** hyper writes its own answers to unparseable requests without our headers. I measured `HTTP/1.1 400` for a garbage request line and `431` for more than 32 headers. Both have only `connection` and `content-length: 0`, without `Cache-Control`, `X-Content-Type-Options` or `Referrer-Policy`. They have no body and reveal nothing, but S8 says "every response". Options for Checkpoint 3: (a) document it as a hyper limitation; or (b) catch the parse error ourselves and write a fixed response with the headers. Option (b) means handling hyper's error type at the connection level and writing to the socket ourselves; I will propose the exact design at Checkpoint 3.
4. **Seed speed:** `seed --count 20` took 0.06 s in a debug build. The full 2500 has not been timed yet.
