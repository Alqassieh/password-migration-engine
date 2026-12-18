# Phase 2, Checkpoint 2: S6 and S7 (GET /admin/status), read-only engine status API

## State
- **Commit:** `4cf425c` on `phase2/http-server`. **CI:** run 50209845217 passed. Its clippy step shows only the 2 known items.
- **Tests:** 267 pass (245 at Checkpoint 1): engine 214 (+7 new), CLI 9 unit + 5 binary, server 16 unit + 16 login + 7 admin. The full suite passed 10 times out of 10 (about 16 s each).
- **Clippy:** only the 2 known items, also with `--all-targets`.
- **Cargo.lock:** unchanged; no new dependency.
- **Demo:** 118 lines, identical to `v0.1.0-foundation` after masking.
- **Line endings:** CRLF on every line of every new or edited `.rs` file.

## Engine (read-only, `&self`, additive)
- **Engine methods:** `STATUS_AUDIT_MAX = 100`, `recent_audit` (capped at 100), `audit_count`, `audit_count_by_kind` (13 kinds in `AuditKind::ALL` order, zeros included), `admission_in_flight` and `admission_capacity`.
- **Policy getters:** `kdf`, `strategy`, `migration_deadline` and `max_concurrent_logins`.
- **`Store::audit_count_by_kind`, with a default:** the default tallies `recent_audit(usize::MAX)`. The 4 test stores compile unchanged, and `FailingStore` exercises the default.
  - **Overrides:** `MemoryStore` counts under its lock. `SqliteStore` runs the constant query `SELECT kind, COUNT(*) FROM audit GROUP BY kind`; an unknown kind is reported as `Corrupt`. The `&S` forwarder passes it through.
- **No existing test was edited.** The only changed lines in existing engine code are 2 `use` lines, extended mechanically (`AuditRecord` in `auth.rs`, `tally_kinds` in `sqlite_store.rs`). Everything else is added.
- **New engine tests (7):**
  - `status_reads_change_nothing`: audit_count, counts, argon2_ops, shed_count and the IP failures stay the same.
  - `recent_audit_is_capped_at_100_and_keeps_the_newest`.
  - `audit_count_by_kind_lists_all_13_kinds_in_order_and_adds_up`.
  - `status_reads_fail_with_a_failing_store`.
  - `admission_getters_and_policy_getters_report_the_configuration`.
  - `memory_and_sqlite_agree_on_the_status_reads`: the same script on both stores; reading leaves the SQLite rows and argon2_ops unchanged.
  - `unknown_audit_kind_in_the_file_is_corrupt`: the CHECK is bypassed with `ignore_check_constraints`.

## Server: GET /admin/status
**The checks, in order:**
1. No usable token: 404.
2. A non-loopback peer without `--admin-allow-remote`: 404.
3. A peer in backoff: 429 with `Retry-After`. The token is not compared at all, so the right token and a wrong one get the same bytes.
4. A missing or wrong token: one identical 401 with `{"error":"unauthorized"}` and `WWW-Authenticate: Bearer`. A missing header is compared as an empty token, so both cases do the same work.
5. A method other than GET: 405 with `Allow: GET`.
6. The JSON, built on the blocking pool.

**Token comparison:** the first 256 bytes of the presented token go into a zeroed fixed buffer, which `subtle::ct_eq` compares with the token's buffer. The two lengths are compared with `ct_eq` too and folded into the same result, so there is no early exit at any length.

**Admin throttle:**
- **Keys:** an IPv4 address, or the /64 prefix of an IPv6 address. A /64 is one key because one IPv6 client usually controls a whole /64.
- **Rule:** 6 failures are answered 401, and the 6th starts a 2 s backoff. Later failures double it, up to 900 s. Failures are forgotten after 1 h, and a success forgets the peer.
- **Memory bound: 4096 peers.** When the table is full, entries that are out of their window and not blocked are dropped first. Otherwise the oldest entry goes, preferring an unblocked one, so a blocked peer survives a flood. Each entry is about 64 bytes, under 1 MiB with the hash table's overhead.
- **Cost:** the bound test feeds 10,000 addresses and takes about 3 s in debug, because of the O(n) scan once the table is full.

**JSON:** `server_time`, `accounts` (total and the 4 states), `migrated_percent` (1 decimal), `audit.total`, `audit.by_kind` (13 kinds in ALL order), `shed_count`, `gate` (`in_flight` and `capacity`), and `recent`: the newest 50 events, newest first, each with `id ts kind username ip state` only. The reads are separate calls, not one snapshot.

## Tests marked [2], and the extra ones
- **Who may reach the route:**
  - `admin_is_404_when_token_unset_or_short`: every method gives the same bytes as an unknown path.
  - `admin_is_404_for_non_loopback_peer_without_flag`: uses a real non-loopback peer (the machine's own address, 10.0.4.75 here) through a 0.0.0.0 bind. With the flag the answer is 200; with the flag but no token, 404.
  - `only_loopback_peers_without_the_flag` (unit).
- **Identical 401:** `wrong_and_missing_token_give_identical_401`, with 6 cases: none, wrong same length, a prefix, `Basic`, a double space, and the token in the query string.
- **Throttle:** `admin_failures_are_throttled_per_peer` checks a 429 with `Retry-After: 2` whose bytes are the same for the right and the wrong token; the login route still works for this peer; another peer is unaffected; and the right token works after the backoff. Unit tests: `throttle_blocks_after_the_sixth_failure_and_doubles_up_to_15_minutes`, `throttle_forgets_failures_after_the_window`, `ipv6_peers_are_counted_per_64_prefix`, `throttle_memory_is_bounded`, `token_compare_is_constant_time_by_construction` (lengths 0 to 599 against a 32-byte and a 256-byte token) and `bearer_token_needs_one_bearer_header`.
- **JSON:** `status_has_every_field_and_no_hash` runs against a SQLite store with 60 accounts. It checks the exact keys, the counts, `migrated_percent` 1.7, the kind order in the raw text, 50 events newest first, no `$argon2`, no `md5$`, no run of 32 hex digits, and neither the password nor the token.
- **Method checked last:** `wrong_method_is_405_only_after_404_and_auth_checks`. A tokenless or remote server answers 404, and a request without the token gets 401 before any 405.
- **Never touches the login path:** `admin_requests_touch_nothing_on_the_login_path`. After 30 GETs, 3 failures and one 405, a counting store saw 0 account reads and 0 writes; counts, audit_count, shed_count and in_flight are unchanged; and 6 wrong logins are still answered 401.
  - **argon2_ops:** it is crate-private, so the server tests cannot read it. The engine test `status_reads_change_nothing` covers it, and with no account read, the login path never ran.
- **Binary:** the banner shows all 3 admin cases (unset, too short, and enabled for all peers with its stderr warning), plus enabled loopback-only from Checkpoint 1. Through the binary, `/admin/status` answers 200 with the right token and 401 with a wrong one. The token never appears in a response, stdout or stderr.
- **Finding 3 (your decision):** `hyper_answers_unparseable_requests_itself_without_our_headers` pins the exact bytes of hyper's 400 and 431 answers. It is documented as **L20** in THREAT_MODEL and README.
- **Finding 2:** README and THREAT_MODEL now say that the first 6 failures from one IP within an hour are answered, the 6th starts the backoff, and the 7th is refused. The Checkpoint 1 report already says 6.
- **Harness refactor:** to share the harness, the CP1 helpers in `crates/server/tests/login.rs` moved verbatim into `tests/common/mod.rs`. No test body changed, and all 15 CP1 tests still pass.

## Mutation checks (scratch copy, reverted; the repo file was compared byte for byte afterwards)
| Mutation | Tests that fail |
|---|---|
| 1. Loopback check removed | `admin_is_404_for_non_loopback_peer_without_flag`, `wrong_method_is_405_only_after_404_and_auth_checks` |
| 2. A different 401 body for a missing token | `wrong_and_missing_token_give_identical_401` |
| 3. Admin throttle removed | `admin_failures_are_throttled_per_peer` |

## Open point
- **The non-loopback tests may not have run in CI.** On a machine with no non-loopback address, they print `SKIPPED` and pass. cargo hides the output of passing tests, so the CI log cannot show whether they ran there. Locally they ran (no `SKIPPED`). Option: make the skip fail when a `CI` environment variable is set. Should I add that?
