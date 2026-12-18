# Phase 2, Checkpoint 3: hardening and proof (S4, S5, S8, S9)

## State
- **Commit:** `79511a1` on `phase2/http-server`. **CI:** run 50212646152 passed (275 tests). Its clippy step shows only the 2 known items.
- **Test-only checkpoint:** no production code changed. The changes are a new `crates/server/tests/hardening.rs` (7 tests), 1 new binary test in `crates/cli/tests/serve.rs`, and the CI rule in `admin.rs`.
- **Tests:** 275 pass (267 at Checkpoint 2): engine 214, CLI 9 unit + 6 binary, server 16 unit + 16 login + 7 admin + 7 hardening.
- **Reruns:** the full suite passed 10 times out of 10, 20.9 to 21.4 s each (mean 21.1 s, debug build, already compiled).
- **Unchanged:** Cargo.lock (no new dependency), every existing test, and the demo (118 lines, identical to `v0.1.0-foundation` after masking).
- **Clippy:** only the 2 known items, also with `--all-targets`.
- **Line endings:** CRLF on every line of the 3 changed `.rs` files.

## Your answer on the open point: CI must not skip
- **How:** the 3 tests that need a non-loopback address now call `required_non_loopback_ip`. Without an address it prints SKIPPED and passes locally, but fails when `CI` is set.
- **Proof:** both paths ran in a network namespace with no non-loopback address (`unshare -rn`). Without `CI`: 3 SKIPPED, 7 passed. With `CI=1`: the 3 tests failed at `admin.rs:65`.
- **In CI:** GitHub Actions always sets `CI=true`, and run 50212646152 is green, so the runner has a non-loopback address and the tests really ran. No fallback was needed.

## New tests ([3] in the table, plus yours)
- **S4 header timeout:** `slow_headers_are_cut_by_the_header_timeout`. Headers stop mid-line; the 0.3 s header timeout closes the connection, long before the 10 s total.
- **S4 total timeout:** `slow_body_is_cut_by_the_total_timeout`. The body stops mid-way; the connection closes after about 1 s (the total timeout) with no answer, and the audit holds only the import event.
- **S4 slots freed:** `silent_and_stalled_clients_are_released_and_free_their_slot`. With 1 slot, a client that sends nothing, then one that stops mid-body, each blocks the next request only until its timeout. The waiting request is then answered.
- **S4 connection cap:** `connection_cap_holds`. With cap 2 and two idle sockets, a third request gets no answer for 0.5 s. When one idle socket closes, it is answered within 1 s. The cap is then filled again, and a fourth request waits until the other idle socket is cut by the header timeout.
- **S4 secrets:** `secrets_never_reach_stdout_or_stderr`, through the binary. A marker password and a marker token are sent in requests answered 401, 400 (twice), 413, 415, 401, 401 and 200. No marker appears in any response, the banner, stdout or stderr, and stderr is empty.
- **S8 headers:** `every_response_has_the_three_security_headers`. 15 answers cover all 9 statuses (200 400 401 404 405 413 415 429 503); /login gives all 9 and /admin/status gives 200 401 404 405 429 503. 503 comes from a failing store, and the two 429s come from the login IP throttle and the admin throttle. Each answer has all three headers.
- **S5 flood:** `flood_is_shed_with_429_and_in_flight_never_exceeds_capacity`, exactly as designed in (f): gate 2, OWASP parameters, 32 clients released by a Barrier against one already-migrated account, and an in_flight sampler. It checks invariants only:
  - every reply is 200 or 429, with at least one of each;
  - the number of 429s equals the shed_count delta;
  - sampled in_flight never exceeds 2, and is 0 at the end;
  - every 429 has `Retry-After: 1`.
- **S5 flood loop: 20 out of 20 passed**, 2.8 to 3.4 s per test run. The flood itself took 1.5 to 1.9 s. Every run gave 2 × 200, 30 × 429, max in_flight 2, with 19 to 32 million samples. No margin had to be widened.
- **S9 in-flight login:** `shutdown_lets_an_in_flight_login_finish` already existed from Checkpoint 1 and is unchanged.
- **S9 idle connections:** `shutdown_with_open_idle_connections_ends_within_the_grace_period`. With 3 idle sockets and one stuck mid-body, and a 1 s grace, stop returns in under 2.5 s. Every socket is closed and the port refuses connections.

## Mutation checks (scratch copy; each file restored and compared byte for byte afterwards)
| Mutation | Tests that fail |
|---|---|
| 1. Gate `current >= capacity` changed to `>` (engine) | `flood_is_shed_with_429_and_in_flight_never_exceeds_capacity` |
| 2. `Referrer-Policy` removed from `SECURITY_HEADERS` | `every_response_has_the_three_security_headers` |
| 3. A different Denied body for the account throttle (`"reason":"locked"`) | `denied_is_byte_identical_for_wrong_password_unknown_user_locked_and_expired`, `responses_never_carry_internal_fields` |
| 4. Connection-cap acquire replaced by an unbounded semaphore | `connection_cap_holds`, `silent_and_stalled_clients_are_released_and_free_their_slot` |
| 5. `.header_read_timeout(...)` removed | `slow_headers_are_cut_by_the_header_timeout` (hyper's default of 30 s applies) |
- **Mutation 2 first attempt:** removing the entry alone did not compile (`SECURITY_HEADERS` is a `[_; 3]` array), so the mutation also sets the length to 2.
- **Mutation 3:** cargo stopped at the first failing test binary (login), so the hardening binary did not run for it. That does not affect the result.

## Notes
- **Mistake in the timing script:** my first 10 reruns all passed, but the timing failed (`bc` is not installed). I ran the 10 again with bash arithmetic; those are the times above.
- **Docs:** README and THREAT_MODEL were not changed in this checkpoint. Their S4, S5 and S8 entries will point to these tests in Checkpoint 5.
- **Not started:** the status page, as instructed.
