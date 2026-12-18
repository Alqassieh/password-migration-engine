# Phase 2, Checkpoint 0: design proposal (read-only)

## State
- **Commit:** main = origin/main = `v0.1.0-foundation^{}` = `649db16a9b7899b85c366b0bc13027a925cebae1`.
- **Branches:** `phase2/http-server` was created from main. It has no commits of its own yet, so its CI result is main's. `notes/phase2` was created from `phase2/http-server` and holds only this file.
- **CI of the last code commit (`649db16`):** run 50023066011 (main) and run 50023071676 (tag), both **success**.
- **Toolchain:** this is a fresh Codespace, so Rust was installed with rustup into `~/.rustup` and `~/.cargo`, the approved exception. Versions: cargo 1.100.1 (2026-11-05), rustc 1.100.1 (2026-11-25), clippy 0.1.100. Nothing else was installed. The worktree stayed clean.
- **Build and tests:** `cargo build --workspace --locked` passes. `cargo test --workspace --locked` passes 206 engine + 6 CLI tests.
- **Clippy:** two items, the same set as before. Please confirm these are the "2 known warnings":
  1. `method next can be confused for the standard trait method` (`sim::Rng::next`).
  2. `unused dependency rand` (engine manifest). Cargo 1.100 reports it in every build too. `crates/engine/Cargo.toml` already explains why `rand` is kept (the getrandom feature for argon2's OsRng). No change is proposed.
- **Demo baseline:** `cargo run -- demo` exits 0 and prints 118 lines. Two runs were identical after masking. The mask replaces `$argon2id$...` up to the next space with `<ARGON2>`, and replaces timings `N.NNs)` with `<T>s)`. This output is the reference for every later checkpoint.
- **Line endings:** every `.rs` file is CRLF. README and THREAT_MODEL are LF. New `.rs` files will be CRLF. The new static files (html/js/css) and notes will be LF.

---

## a) Dependencies

**How these numbers were measured:**
- **Scratch copies:** each option was built in its own scratch copy of the repo (`git archive HEAD`), with a stub `crates/server` added. The repo's Cargo.toml and Cargo.lock were not touched.
- **Lock delta:** each copy started from the repo's committed Cargo.lock, so cargo added only the new crates. "New in Cargo.lock" counts `[[package]]` entries that are not in today's lock (48 entries), not counting the `server` crate itself. In every option, 0 existing entries changed version.
- **crates.io:** release dates, yank status and licences were read from the crates.io API on 2026-12-18.
- **Freshness rule:** I pin nothing released less than 14 days ago, so before 2026-12-04. Where cargo picked a newer transitive version, I name the older pin below; it is applied with `cargo update -p X --precise V`.

### Option (i): axum + tokio + serde + serde_json
| Crate | Pin | Features | Licence | Released | Yanked |
|---|---|---|---|---|---|
| axum | =0.8.9 | `default-features = false`, `http1`, `tokio` | MIT | 2026-04-14 | no |
| tokio | =1.54.1 | `default-features = false`, `rt-multi-thread`, `net`, `time`, `signal`, `sync`, `macros` | MIT | 2026-10-21 | no (1.54.0 is yanked; 1.54.2 is 7 days old) |
| serde | =1.0.228 | `default-features = false`, `std`, `derive` | MIT OR Apache-2.0 | 2025-09-27 | no (1.0.229 is yanked; 1.0.230 is 10 days old) |
| serde_json | =1.0.154 | `default-features = false`, `std` | MIT OR Apache-2.0 | 2026-10-11 | no (1.0.155 to .157 are under 14 days old) |
| subtle | =2.6.1 | `default-features = false` | BSD-3-Clause | 2024-06-24 | no |

- **Lock delta:** **38 new entries**, 2 of them Windows-only (`windows-sys`, `windows-link`) and not compiled on Linux.
- **What axum brings:** the 38 include `axum-core`, `tower`, `tower-layer`, `tower-service`, `matchit`, `mime`, `percent-encoding`, `sync_wrapper`, `slab` and `futures-util`/`futures-task`.
- **Finding: `axum::serve` sets no timer.** I checked `axum-0.8.9/src/serve/mod.rs:391`: it builds `hyper_util::server::conn::auto::Builder::new(TokioExecutor)` and never calls `.timer(...)`.
  - **Effect:** hyper's `header_read_timeout` only works when a timer is set, so there is **no header read timeout**. There is also no hook for the connection cap or a total request timeout.
  - **Consequence:** to meet S4 with axum, I would still have to write my own accept loop on top of hyper. axum would then only provide routing for 5 fixed paths.

### Option (ii): std only, with a hand-written HTTP/1.1 parser
**Advantages:**
- **No dependencies:** 0 new crates, no supply-chain exposure, and every line can be audited in this repo.

**Risks of writing the HTTP parser:**
- **Request smuggling and framing:** `Content-Length` vs `Transfer-Encoding`, duplicate or conflicting `Content-Length`, chunked decoding, obsolete line folding, bare `\n` vs `\r\n`, header names or values with NUL or control bytes, and pipelined bytes left over after a request. Each is a known source of request-smuggling bugs once a reverse proxy sits in front, and S1 requires one for any non-loopback bind.
- **Slow clients:** partial reads and slowloris would need per-socket read timeouts and a thread per connection. Without async, the connection cap is also the cap on threads.
- **JSON:** it would need a hand-written JSON parser too (escapes, `\u` surrogates, duplicate keys, depth).
- **Ctrl-C (S9):** std has no signal API. A graceful Ctrl-C needs `libc::sigaction` (unsafe, which is forbidden) or a crate such as `ctrlc`/`signal-hook`. So std-only cannot meet S9 without either unsafe code or a dependency.
- **Testing burden:** each of these needs its own tests. hyper's parser (`httparse`) has years of fuzzing behind it.

### Option (iii) (recommended): hyper + hyper-util + http-body-util + tokio + serde + serde_json + subtle
| Crate | Pin | Features | Why | Licence | Released | Yanked |
|---|---|---|---|---|---|---|
| hyper | =1.13.0 | `default-features = false`, `http1`, `server` | HTTP/1.1 parsing and framing; `header_read_timeout`, `max_buf_size`, `max_headers`, `keep_alive(false)`, `auto_date_header(false)` | MIT | 2026-11-23 | no (1.13.1 is 11 days old) |
| hyper-util | =0.1.21 | `default-features = false`, `tokio` | `TokioIo` and `TokioTimer`. The timer is what turns on the header read timeout. | MIT | 2026-09-24 | no (0.1.22 is 9 days old) |
| http-body-util | =0.1.5 | `default-features = false` | `Limited`, a hard cap on body size, and `Full` for responses | MIT | 2026-08-12 | no |
| tokio | =1.54.1 | as in (i) | runtime, `TcpListener`, `spawn_blocking`, `time::timeout`, `signal::ctrl_c`, `Semaphore` for the connection cap, `select!` | MIT | 2026-10-21 | no |
| serde | =1.0.228 | as in (i) | `#[derive(Deserialize)] #[serde(deny_unknown_fields)]` for the login body; `Serialize` for /admin/status | MIT OR Apache-2.0 | 2025-09-27 | no |
| serde_json | =1.0.154 | as in (i) | JSON in and out | MIT OR Apache-2.0 | 2026-10-11 | no |
| subtle | =2.6.1 | `default-features = false` | constant-time token comparison (S6). **Already in Cargo.lock** through argon2/digest, so it adds 0 crates. | BSD-3-Clause | 2024-06-24 | no |

**Lock delta:** **26 new entries.** 2 are Windows-only and not compiled on Linux. 0 existing entries change.
- **The 26:** atomic-waker 1.1.2, bytes 1.12.2, errno 0.3.15, futures-core 0.3.34, http 1.6.0, http-body 1.1.0, http-body-util 0.1.5, httparse 1.10.1, httpdate 1.0.3*, hyper 1.13.0, hyper-util 0.1.21, itoa 1.0.19, memchr 2.8.3*, mio 1.2.5*, pin-project-lite 0.2.19, serde 1.0.228, serde_core 1.0.228, serde_derive 1.0.228, serde_json 1.0.154, signal-hook-registry 1.4.8*, socket2 0.6.5*, tokio 1.54.1, tokio-macros 2.7.2, zmij 1.0.23, windows-link 0.2.1, windows-sys 0.61.2.
- **The pins marked \*:** cargo's own choices were 0 to 13 days old, so I pin the previous versions. For example, `httpdate` 1.0.4 was released 2026-12-14, so it is pinned at 1.0.3.
- **Checks:** all 26 are not yanked. Their licences are MIT, Apache-2.0, MIT OR Apache-2.0, or Unlicense OR MIT (memchr). `zmij` is serde_json 1.0.154's float formatter.
- **Total:** 60 distinct crates are built for the server crate on Linux, including engine's own.
- **Compile proof:** a scratch `lib.rs` with this exact feature set compiles. It exercises `http1::Builder` with `.timer(TokioTimer).header_read_timeout(..).keep_alive(false).max_buf_size(8192)`, `Limited`, `serde_json::from_slice` into a `deny_unknown_fields` struct, `spawn_blocking`, `Semaphore::try_acquire_owned`, `select!` with `ctrl_c`, and `subtle::ConstantTimeEq`. The one feature I had missed was tokio `macros`, needed for `select!` (+1 crate, `tokio-macros`). It is included in the counts above.

### Comparison and recommendation
| | (i) axum | (ii) std-only | (iii) hyper |
|---|---|---|---|
| New Cargo.lock entries | 38 | 0 | 26 |
| Header timeout, connection cap | needs our own accept loop anyway | hand-written | built in (timer) plus our own loop (~60 lines) |
| HTTP parsing | hyper (fuzzed) | **hand-written (smuggling risk)** | hyper (fuzzed) |
| Ctrl-C without unsafe | yes | **no** (needs a crate or unsafe) | yes |
| Routing for 5 paths | Router | `match` | `match (method, path)`, explicit and auditable |

**Recommendation: (iii).**
- **Against (i):** axum's main added value is routing, and with 5 fixed paths a `match` is clearer. For S4 we need our own hyper loop in either case. (iii) is 12 crates smaller.
- **Against (ii):** it cannot meet S9 without unsafe code, and it puts an HTTP parser on the attack surface.
- **No dev-dependencies:** tests use `std::net::TcpStream`, see (f).
- **Profiles:** I propose no profile change.

**Please approve this exact list:** the 7 direct dependencies above with these pins and features, plus the 5 `--precise` pins for transitive crates. If you prefer (i), I will re-pin the same way. Its lock delta would then be 38 with the same freshness handling.

---

## b) Crate layout
**Proposed: a new `crates/server` library crate.** The `cli` binary depends on it, and the binary stays `password-migration`.
- **`server` (lib):**
  - `config.rs`: `ServeConfig` and parsing of the bind address and port.
  - `http.rs`: the accept loop, connection cap, timeouts, routing and security headers.
  - `login.rs`: /login.
  - `admin.rs`: token check, admin throttle, /admin/status (CP2).
  - `static/`: index.html, app.js, style.css. They are compiled in with `include_str!`, so nothing is read from disk at run time.
  - **Public API:** `pub fn serve(config, engine, shutdown) -> Result<(), ServeError>`. `run_until(listener, engine, config, shutdown_future)` is for tests.
  - **Generic store:** it is generic over `S: Store + Send + Sync + 'static`, so tests can inject a failing store.
- **`cli`:** only argument parsing for `serve` and `seed`, and the startup banner. It builds `Engine<SqliteStore>` and calls `server::serve`.

**Why not put it all in `cli`:**
- **Dependencies stay separate:** the engine stays dependency-free of tokio and hyper, and so do the engine's 206 tests.
- **Tests:** the server's tests live next to it and use real sockets.
- **Scope of the async code:** `main.rs` (933 lines) does not grow by 1000 lines of async code.

**Cost:** the cli binary now links tokio and hyper, even for `demo`. The demo output is unaffected.

**Alternative:** an optional `server` feature on `cli`. I do not recommend it: `--locked` builds in CI would then have to cover two feature sets.

---

## c) CLI additions
**Help lines**, appended to `print_usage()` after `tune`. The existing lines stay unchanged, so the demo stays unchanged.
```
  cargo run -- serve --db PATH [options]      run the HTTP login server on an EXISTING database (Ctrl-C stops it)
      --bind ADDR              IP address to listen on (default 127.0.0.1; any other address prints a no-TLS warning)
      --port N                 TCP port, 0 to 65535; 0 picks a free port (default 8080)
      --max-connections N      open connections at once, 1 to 1024 (default 64)
      --strategy wrap|expire   expire: an MD5 account logging in after the deadline must reset (default wrap: the server never wraps)
      --deadline-days N        migration deadline, N days after the server starts (default: no deadline)
      --admin-allow-remote     also serve /admin/ to non-loopback peers (still needs PME_ADMIN_TOKEN)
      env PME_ADMIN_TOKEN      admin token, at least 32 characters; unset or shorter disables /admin/ (404)
  cargo run -- seed --db PATH [--count N]     create a NEW database of N synthetic MD5 accounts for `serve` (no logins)
      --count N                how many accounts, 1 to 2500 (default 2500)
```

**Startup banner for `serve`**, on stdout. It never prints the token, its length or a prefix.
```
Password Storage Migration Engine: HTTP server
  listening:   http://127.0.0.1:8080
  database:    accounts.db (schema v3, 2500 accounts: md5 2500, wrapped 0, migrated 0, expired 0)
  policy:      Argon2id m=19456 KiB t=2 p=1, strategy wrap, deadline none
  admission:   at most 16 logins at once; at most 64 connections
  admin:       disabled (PME_ADMIN_TOKEN is not set)        | enabled, loopback peers only | enabled for ALL peers (--admin-allow-remote)
  Ctrl-C stops the server.
```
- **No-TLS warning:** `--bind` with a non-loopback address prints this on stderr: `warning: listening on 0.0.0.0 without TLS. Passwords and the admin token would cross the network in clear text. Run it only behind a TLS reverse proxy.`
- **Remote admin warning:** `--admin-allow-remote` prints a similar warning on stderr.

**Deadline and strategy semantics:**
- **Absolute deadline:** `Policy` needs a fixed deadline. `--deadline-days N` sets it to server start + N × 86400, and the banner prints it as an absolute Unix time.
- **Not persisted:** a restart moves the deadline. This is documented.
- **Only `expire` acts at the deadline:** with `wrap`, nothing happens at the deadline, because wrapping is the batch job `wrap_dormant_users`, which the server never runs (S10).

**Exit codes**, consistent with `export`:
| Command | 0 | 1 | 2 |
|---|---|---|---|
| serve | clean stop after Ctrl-C | DB cannot be opened, bind fails, runtime error, store error at startup | usage error, or `--db` path missing or not a regular file (nothing is created) |
| seed | file created and filled | cannot create, open or import | usage error, or the path already exists (left untouched) |

**`seed` details:**
- **File creation:** it reuses `create_new_db` (`create_new` + mode 0600, so an existing path gets exit 2 and is left untouched).
- **Filling:** it calls `import_md5_hash(username, md5, 0)` for the first N rows of `user_table.csv`. It performs no logins, so N `account_imported` audit rows are the only events.
- **Partial failure:** if an import fails mid-way, it exits 1 and says the file is incomplete and should be deleted. It never deletes the file itself, beyond the existing empty-file cleanup inside `create_new_db`.
- **Output:** it prints the path, schema version, account count and `passwords are in sim_credentials.csv (simulation only)`.

**`serve` and S10:**
- **Existence check:** `serve` first checks that `--db` exists and is a regular file. Only then does it call `SqliteStore::open`, which would otherwise create a file.
- **Remaining race:** the file can still be removed between the check and the open. Then `open` creates an empty file, and the server serves 0 accounts and says so. This is documented as a known race.
- **Schema upgrade:** `SqliteStore::open` upgrades a v1 or v2 file to v3. That is a schema upgrade, not account migration, and it is existing behaviour. I propose to keep it and document it.

---

## d) Read-only engine API for S7
**New on `Engine<S: Store>`**, all `&self` and purely additive:
```rust
/// The most audit events `recent_audit` returns.
pub const STATUS_AUDIT_MAX: usize = 100;
pub fn recent_audit(&self, limit: usize) -> Result<Vec<AuditRecord>, StoreError>;   // limit capped at STATUS_AUDIT_MAX
pub fn audit_count(&self) -> Result<usize, StoreError>;
pub fn audit_count_by_kind(&self) -> Result<Vec<(AuditKind, usize)>, StoreError>;  // all 13 kinds, AuditKind::ALL order, zeros included
pub fn admission_in_flight(&self) -> usize;   // gate.in_flight()
pub fn admission_capacity(&self) -> usize;    // gate.capacity()
```
**Already there:**
- **Counts:** `counts()` (4 × `count_in_state`), `user_count()` and `shed_count()`.
- **Consistency:** `counts()` uses 4 separate queries, not one snapshot. Under live logins the four counts can be one login apart. That is acceptable for a status page and will be documented.

**Read-only getters on `Policy`**, for the banner: `kdf() -> KdfParams`, `strategy() -> DormantStrategy`, `migration_deadline() -> u64`, `max_concurrent_logins() -> usize`. The fields stay `pub(crate)`.

**Store backing:**
- **Already there:** `recent_audit` and `audit_count` exist on the `Store` trait, and `count_in_state` too.
- **Missing:** counts per kind. It becomes a new trait method with a default implementation:
```rust
/// Counts stored events per kind: every kind in `AuditKind::ALL` order, 0 if none.
fn audit_count_by_kind(&self) -> Result<Vec<(AuditKind, usize)>, StoreError> { /* default: tally recent_audit(usize::MAX) */ }
```
- **Why a default:** the 4 test stores (`FailingStore`, `GapStore`, `SlowStore`, `RecordingStore`) and every existing test keep compiling **with no edit**.
- **Overrides:** `MemoryStore` tallies under its lock. `SqliteStore` runs the constant query `SELECT kind, COUNT(*) FROM audit GROUP BY kind` (no parameters, no string building), and an unknown kind text maps to `Corrupt`. The `&S` blanket implementation forwards it.

**No write path:**
- **Calls:** the new methods call only `recent_audit`, `audit_count`, `audit_count_by_kind`, `count_in_state` and the gate's two atomic loads. No `put_*` or `append_audit` call, no IP-map access, no Argon2.
- **Tests:**
  - each method leaves `audit_count`, `counts`, `argon2_ops` and `shed_count` unchanged;
  - memory and SQLite agree;
  - the per-kind counts add up to `audit_count`;
  - `recent_audit(1000)` returns at most 100;
  - a failing store gives `Err`.
- **No hashes:** `AuditRecord` never holds a hash or a password, by construction and by `audit_never_contains_passwords_or_hashes`.

---

## e) Request flow for POST /login
```
accept loop:
  permit = conn_semaphore.acquire_owned().await        // connection cap: stop accepting while full (kernel backlog holds the rest)
  (tcp, peer) = listener.accept()                       // peer: SocketAddr from the TCP connection, the only source of the client IP (S2)
  spawn: timeout(TOTAL_TIMEOUT = 10 s,
           http1::Builder.timer(TokioTimer).header_read_timeout(5 s).keep_alive(false)
                .max_buf_size(8192).max_headers(32).auto_date_header(false)
                .serve_connection(TokioIo(tcp), service_fn(|req| route(req, peer, app)))
         )                                                // permit dropped when the connection ends

route(POST "/login"):                                     // every check below runs BEFORE any engine call
  content-type media type != application/json (optional "; charset=utf-8", case-insensitive) -> 415
  Content-Length present and > 4096                                                          -> 413
  body = Limited::new(body, 4096).collect()   over the limit -> 413, read error -> 400
  creds: LoginBody{username, password} = serde_json::from_slice(body)   (deny_unknown_fields; duplicate keys refused)
        Err(_) -> 400   // the serde error text is DROPPED: it can quote input, including the password
  username.len() not in 1..=128 or password.len() not in 1..=256 (bytes)                     -> 400
  ip  = peer.ip().to_canonical().to_string()             // ::ffff:127.0.0.1 -> 127.0.0.1; no header is ever read for it
  now = SystemTime::now().duration_since(UNIX_EPOCH)     // Err (clock before 1970) -> 503, no engine call
        .as_secs()
  result = spawn_blocking(move || engine.login(&creds.username, &creds.password, &ip, now)).await
           // Arc<Engine<S>>; Argon2 runs on the blocking pool, never on a runtime worker.
           // The admission gate inside login() sheds above capacity (Overloaded); there is NO second limiter in the server.
           // Runtime max_blocking_threads = max_connections, so a request never queues for a thread.
  public = match result { Ok(r) => public_result(&r, now), Err(JoinError) => Unavailable }
  respond(public)

respond(PublicOutcome):          // the ONLY constructor of /login responses
  Success                     -> 200  {"result":"success"}
  Denied                      -> 401  {"result":"denied"}
  TooManyAttempts{retry_after}-> 429  {"result":"too_many_attempts"}  + Retry-After: max(1, retry_after)
                                       (only IP throttle and Overloaded map here: PublicOutcome guarantees it)
  Unavailable                 -> 503  {"result":"unavailable"}
```
**Mapping:**
- `Ok(Throttled{Account})`, `Ok(InvalidCredentials)` and `Ok(PasswordResetRequired)` all map to `Denied`.
- `Ok(Throttled{Ip})` and `Ok(Overloaded)` map to 429.
- `Err(Unavailable | Corrupt)` and a panicked blocking task map to 503.
- `retry_at`, `scope`, `state`, `from` and `migrated_now` never leave the engine, because only `PublicOutcome` reaches `respond`.

**Other routes:** wrong method gives 405 with `Allow`. An unknown path gives 404. All error bodies are fixed `&'static [u8]` constants.

**Why the Denied response is identical:**
1. **One constructor:** the body is one constant, and the headers come from one function: the security headers (S8), `Content-Type: application/json`, `Content-Length`, and `Connection: close` (hyper adds it, since keep-alive is off).
2. **No Date header:** `auto_date_header(false)` removes the only per-second header. So two Denied answers are **byte-for-byte identical**.

**Tests for uniformity:**
- `denied_is_byte_identical_for_wrong_password_unknown_user_locked_and_expired`: one fresh server per case, so the IP throttle state does not mix. The cases are a wrong password; an unknown user; a locked account (two quick wrong attempts, then the right password inside the backoff); and an expired account (prepared with `expire_dormant` before the server starts). The test compares the **raw response bytes**.
- A second test checks that no `/login` response contains `retry`, `state`, `argon`, `md5`, `$` or the username.

**Timing:** equal timing still rests on the engine's operation counts (1 Argon2 operation on every Denied path). This phase adds no further timing claim.

---

## f) HTTP test strategy
**Test harness:**
- **The server:** each server test starts the real server on `127.0.0.1:0` with `run_until(listener, engine, config, shutdown_rx)` on its own runtime thread. It uses a `SqliteStore` in a temp file, or `MemoryStore`, or a local failing store.
- **The client:** a ~40-line **std `TcpStream`** client in the test module writes raw HTTP/1.1 and reads to EOF (the server closes every connection). It splits the status line, headers and body. This adds **no dev-dependency**.
- **Raw requests:** because the client writes raw bytes, it can also send malformed and slow requests.
- **Short timeouts:** `ServeConfig` holds the timeouts, so tests use 300 ms instead of 5 s and 10 s.
- **The real binary:** a few tests run the actual executable through `env!("CARGO_BIN_EXE_password-migration")`, in `crates/cli/tests/serve.rs`. They send SIGINT with `Command::new("kill").args(["-INT", pid])`, the system binary, so no unsafe.
- **Argon2 cost:** in a debug build one OWASP login takes about 0.6 s here (measured). The flood test uses OWASP so that permits really overlap; everything else uses `SIM_FAST`.

**Tests per requirement.** The checkpoint that adds each test is in brackets.
| Req | Tests |
|---|---|
| S1 | `default_bind_is_127_0_0_1` and `bind_warning_only_for_non_loopback` (unit tests: 0.0.0.0, ::, 192.168.1.5 warn; 127.0.0.1 and ::1 do not) [1]; `serve_binary_warns_on_0_0_0_0` [1] |
| S2 | `x_forwarded_for_is_ignored`: 6 wrong logins with changing `X-Forwarded-For` and `X-Real-IP` still throttle the peer (6th answer 429), and the audit IP is `127.0.0.1` [1] |
| S3 | `success_is_200`, `denied_is_byte_identical_for_...` (above), `ip_throttle_is_429_with_retry_after`, `failing_store_is_503`, `responses_never_carry_internal_fields`, `malformed_json_unknown_fields_and_duplicates_are_400_before_any_engine_work` (audit_count, shed_count and argon2-free timing unchanged) [1] |
| S4 | `body_over_4_kib_is_413`, `username_129_bytes_is_400`, `password_257_bytes_is_400`, `wrong_or_missing_content_type_is_415` [1]; `slow_headers_are_cut_by_the_header_timeout`, `slow_body_is_cut_by_the_total_timeout`, `connection_cap_holds` (cap 2, two idle sockets, the third gets no answer until one times out), `secrets_never_reach_stdout_or_stderr` (binary, marker password and marker token) [3] |
| S5 | `flood_is_shed_with_429_and_in_flight_never_exceeds_capacity` (below) [3]; `argon2_does_not_block_the_runtime`: 1 worker thread; a slow login is in progress and a 404 request still answers in under 100 ms [1] |
| S6 | `admin_is_404_when_token_unset_or_short`, `admin_is_404_for_non_loopback_peer_without_flag` (peer check as a unit test on `IpAddr`, because tests cannot connect from a non-loopback address), `wrong_and_missing_token_give_identical_401`, `admin_failures_are_throttled_per_peer`, `token_compare_is_constant_time_by_construction` (fixed 256-byte buffers, length compared with `ct_eq`) [2] |
| S7 | `status_has_every_field_and_no_hash`: the JSON is checked against a seeded DB, and no value contains `$argon2` or 32 hex characters; `recent_is_capped_at_100`; engine read-only tests from (d) [2] |
| S8 | `every_response_has_the_three_security_headers` (200, 400, 401, 404, 405, 413, 415, 429, 503, static); `status_page_has_the_csp`; `static_files_have_no_inline_script_or_external_url` [3, 4] |
| S9 | `shutdown_lets_an_in_flight_login_finish`; `serve_binary_stops_with_exit_0_on_sigint_and_prints_the_banner_without_the_token` [1] |
| S10 | `serve_refuses_a_missing_db_and_creates_nothing` (exit 2); `seed_refuses_an_existing_path_untouched` (exit 2); `seed_file_is_owner_only_with_n_md5_accounts_and_no_login_events`; `server_writes_nothing_without_a_login` (GETs and refused requests leave counts and audit_count unchanged) [1] |

**Flood test** (S5):
- **Setup:** capacity 2, OWASP parameters, max-connections 64. One account is already migrated, so every correct login is a 1-operation `Success` with no IP failure counted.
- **The flood:** 32 std threads start together on a `Barrier`, and each POSTs the correct password once.
- **The sampler:** a thread polls `engine.admission_in_flight()` in a tight loop and records the maximum.
- **Assertions:**
  - every status is 200 or 429;
  - at least one of each;
  - the number of 429s equals the change in `engine.shed_count()`, so every 429 came from the gate and none from the IP throttle;
  - the sampled maximum is at most 2;
  - `admission_in_flight() == 0` at the end;
  - every 429 has `Retry-After: 1`.

**Mutation checks** (CP3), each made temporarily and reverted:
- capacity check `>=` turned into `>` in the gate: the flood test must fail;
- one header removed from the shared header function: the S8 test must fail;
- the `Denied` body built per variant: the uniformity test must fail.

---

## g) Status page
**Files**, all served under `/admin/`. A remote peer, or a server with no token, gets 404 for the page too.
- `index.html` (~45 lines): a header, the token form (a password-type input that is never pre-filled), and the dashboard sections. It loads no inline script and no inline style.
- `app.js` (~150 lines):
  - **Token:** kept in `sessionStorage` under one key and sent as `Authorization: Bearer <token>` by `fetch('/admin/status', {cache:'no-store'})`, never in a URL.
  - **Refresh:** every 5 s with `setTimeout`, paused while `document.hidden`.
  - **Answers:** 401 clears the stored token and shows **"Unauthorized: the token was refused"**. 429 shows "Too many attempts, wait N s". Other errors show "Server unavailable".
  - **Escaping:** all text goes in through `textContent`, never `innerHTML`, because usernames are attacker-controlled.
  - A "forget token" button.
- `style.css` (~80 lines): CSS variables, light by default, `prefers-color-scheme: dark`, and a single column below 600 px. It uses system fonts only.
- **Total:** under 300 lines, with no framework and no external URL.

**What the page shows:**
- **Migration:** a progress bar for the migrated percentage, and four counters (md5, wrapped, migrated, expired) with the total.
- **Gate:** in_flight / capacity and the shed count.
- **Audit:** total audit rows, and a table of counts for each of the 13 kinds.
- **Events:** the last 50 events (time, kind, username, ip, state). The JSON allows up to 100 with `?limit=N`.
- **Freshness:** "last updated" time.

**`/admin/status` JSON:** the values below are placeholders, not measured numbers.
```json
{"server_time": 1765000000,
 "accounts": {"total": 2500, "md5": 2400, "wrapped": 0, "migrated": 100, "expired": 0},
 "migrated_percent": 4.0,
 "audit": {"total": 2700, "by_kind": {"login_succeeded": 0, "...all 13 kinds...": 0}},
 "shed_count": 0,
 "gate": {"in_flight": 0, "capacity": 16},
 "recent": [{"id": 2700, "ts": 1765000000, "kind": "login_migrated", "username": "user0007", "ip": "127.0.0.1", "state": "md5"}]}
```

---

## h) Threat model and README additions
**THREAT_MODEL, new attacker A6, "Network attacker":** anyone who can reach the TCP port.
- **Capabilities:** sends any bytes, floods, holds connections open slowly, guesses passwords and admin tokens, and (without TLS) reads and changes traffic on the path.
- **Mitigations, each tied to a test:**
  - only `PublicOutcome` is returned;
  - Denied is byte-identical;
  - input limits apply before any engine work;
  - header and total timeouts;
  - the connection cap;
  - the admission gate (flood test);
  - the admin token is compared in constant time, failures are throttled per IP, and admin is loopback-only by default and read-only;
  - the S8 headers and CSP.

**Still NOT covered** (new limitation numbers continue after L19):
- **No TLS:** non-loopback use requires a TLS reverse proxy.
- **Behind a proxy, one IP for everyone:** `X-Forwarded-For` is ignored on purpose, since trusting it without a configured trusted proxy would let any client choose its throttle key. The consequence is that every user arrives from the proxy's IP and shares one IP throttle. One attacker could then trip it and lock everyone out of logins for up to an hour. Mitigation: rate limiting at the proxy. A trusted-proxy setting is future work.
- **Throttle state per process:** the IP throttle and admission state live in one process, are lost on restart (L8), and are not shared across processes. There is no per-user rate limit across processes.
- **Distributed guessing:** many IPs still get past the per-IP throttle (L1).
- **Shed logins:** they are still not audited (L7). Only the counter on the status page records them.
- **Admin protection:** the admin token is a static bearer secret with no expiry or rotation, and a stolen token gives read access. The CLI admin operations are still unauthenticated (L9 stays for the CLI).
- **No CSRF protection:** there are no cookies. `/login` requires `application/json`, which makes a cross-origin browser request preflight, and no CORS headers are sent. This is documented as a reason, not a guarantee.
- **Deadline not persisted:** the `--deadline-days` deadline is relative to process start.
- **HTTP/1.1 only:** one request per connection.

**Limitations updated:**
- **L11** (internal `retry_at` differs): addressed on the network path, because only `PublicOutcome` is returned.
- **L9:** split into "CLI admin is unauthenticated" (stays) and "HTTP admin is read-only and token-protected" (new).

**README:**
- **Architecture:** the diagram gains `server crate → Engine::login`.
- **Quick start:** `seed` and `serve`, with `PME_ADMIN_TOKEN=$(openssl rand -hex 32)`, then opening `http://127.0.0.1:8080/admin/`.
- **Test table:** new rows for S1 to S10.
- **Threat summary:** the A6 bullet.
- **Roadmap:** updated.

---

## i) Risks, and what to cut
**Risks:**
1. **Freshness pins:** `cargo update --precise` downgrades must hold under `--locked` in CI. Mitigation: the lock is committed, and CI already uses `--locked`.
2. **Timing-based tests** (timeouts, connection cap, flood): they can be flaky on a slow CI runner. Mitigation:
   - margins of 3× or more;
   - assertions on order and counts, not exact milliseconds;
   - for the flood, only invariants (in_flight ≤ capacity, 429s equal to the shed delta), never an exact split.
3. **Debug Argon2 is slow** (~0.6 s for each OWASP login): the flood test takes about 2 to 5 s. All other tests use `SIM_FAST`.
4. **Shared IP throttle on localhost:** every test client is `127.0.0.1`, so the IP throttle is shared. Mitigation: one fresh server (and engine) per test that counts failures.
5. **Panics in a blocking task:** a panic inside `spawn_blocking` becomes a 503 (JoinError). The engine's mutexes map a poisoned lock to `Unavailable` already.
6. **Line endings:** new `.rs` files must be CRLF. I will check this with `file` at each stop.
7. **`max_blocking_threads = max_connections`:** this bounds the threads but not the IP-throttle audit writes. Every request that passes parsing can still reach SQLite. The connection cap bounds that.

**To finish in about 4 checkpoints, I would cut, in this order:**
1. `?limit=N` on /admin/status, keeping a fixed 50.
2. The access log. The server would then print only the banner and errors, and S4's "never in logs" would hold trivially.
3. The binary-level SIGINT test. I would keep the in-process `run_until` shutdown test.
4. If needed, merge CP3 into CP1 and CP2: the limits and headers are small once the request path exists.

**Decisions I need from you:**
1. Approve the dependency list in (a): option (iii), with the exact pins and features, the 5 transitive `--precise` pins, and no dev-dependencies.
2. Status codes for input refusals: 413 (body too large), 415 (wrong Content-Type), 405 (wrong method), and 400 for malformed JSON or field lengths. Or should all of them be 400, which matches the letter of S3?
3. Confirm the 2 known clippy items listed under "State".
4. `serve` on a v1 or v2 database upgrades its schema (existing `SqliteStore::open` behaviour). Should it stay, as documented, or should `serve` refuse anything that is not v3?
