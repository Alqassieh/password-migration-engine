# Phase 2, final report: the HTTP server and the status page

## State
- **Branch:** `phase2/http-server` at `d8c1041`. **CI:** run 50219228694 passed (283 tests); its clippy step shows only the 2 known items. Nothing was merged to main and nothing was tagged; main is still `v0.1.0-foundation` (`649db16`).
- **CI per checkpoint, all passed:** CP1 `cb1ecbc` run 50206905667, CP2 `4cf425c` run 50209845217, CP3 `79511a1` run 50212646152, CP4 `dab4ebb` run 50215091282, CP5 `d8c1041` run 50219228694.
- **Tests:** 283, up from 212 before the phase: engine 214 (206 + 8 new), CLI 9 unit + 6 binary, server 17 unit + 16 login + 7 admin + 7 hardening + 7 status page.
- **Runtime:** the full suite passed 10 times out of 10, 20.6 to 21.3 s each (mean 20.8 s, debug, already compiled). From a clean worktree, including compilation: 79 s.
- **Clippy:** only the 2 known items, with `--all-targets`, locally and in CI.
- **Demo:** 118 lines, identical to `v0.1.0-foundation` after masking.
- **Line endings:** CRLF for every changed `.rs` file and Cargo.toml; LF for Cargo.lock (as on main), the markdown, JSON, static files and `.sh`. No file is mixed.

## What each checkpoint added
- **CP1:** the `server` crate (hyper on tokio, own accept loop, connection cap, header and total timeouts, input limits, fixed answers with 3 security headers), `POST /login` returning only `PublicOutcome`, `serve` and `seed`, `SqliteStore::schema_version`, `docs/DEPENDENCIES.md`, and 21 tests.
- **CP2:** the read-only engine status API (`recent_audit` capped at 100, `audit_count`, `audit_count_by_kind`, the admission and Policy getters, `Store::audit_count_by_kind` with a default) and `GET /admin/status`: a token with constant-time compare, loopback only, a per-peer throttle bounded at 4096 entries, one identical 401, the method checked last. L20 was documented and pinned by a test.
- **CP3:** tests only: timeouts, the cap, the 3 headers on every status, the 32-client flood (20 out of 20 runs), shutdown with idle connections, and secrets through the binary. Also 5 mutation checks and the CI-must-not-skip rule.
- **CP4:** the status page (`/admin/`, 297 lines, strict CSP, `textContent` only), `scripts/demo-traffic.sh`, and `docs/evidence/status_sample.json`.
- **CP5:** the 2 UI fixes (ts 0 shows "not recorded", with a test; cards keep their own height); README (architecture, quick start, HTTP section, S1–S10 rows, results, L20–L27, roadmap); THREAT_MODEL (A6; L9 split; L11 closed on the network path; L1, L5, L7, L8 updated; L21–L27); the DEPENDENCIES heading fix below.

## Changed assertions and mechanical edits (the whole phase)
- **No existing assertion changed.** The one assertion change is the one you requested: `every_response_has_the_three_security_headers` (my own CP3 test) gained the 3 static responses in CP4.
- **Lines changed in pre-existing code:** `Cargo.toml` (the `members` line), `crates/cli/src/main.rs` (3 `use` lines extended), `auth.rs` (1 `use` line, `AuditRecord`), `sqlite_store.rs` (1 `use` line, `tally_kinds`). Everything else in pre-existing files was added.
- **Edits to this phase's own tests:** in CP2 the CP1 harness moved verbatim from `tests/login.rs` to `tests/common/mod.rs`; in CP3 the `admin.rs` non-loopback skip became `required_non_loopback_ip`, which fails under `CI`.

## Dependencies
- **Direct:** 7 (hyper, hyper-util, http-body-util, tokio, serde, serde_json, subtle), all `default-features = false`, plus 5 `--precise` pins. No dev-dependencies.
- **Cargo.lock against main:** 48 to 75 entries. The delta is exactly the 26 approved new crates plus `server`, with 0 existing entries changed or removed. Every DEPENDENCIES.md row's version matches Cargo.lock.
- **Fixed in CP5:** DEPENDENCIES.md had 27 rows under "The 26 new crates". `subtle` is direct but was already in main's lock through argon2, and the heading now says so.

## Verification in this checkpoint
- **Test names:** all 156 names cited in README and THREAT_MODEL exist in `cargo test -- --list` (some as `::memory`/`::sqlite` pairs; 2 backticked tokens are audit kinds, not tests).
- **Links:** all 53 relative links resolve. No image links, no external links.
- **Every README command from a clean detached worktree of `d8c1041`, each exit 0:**
  - `cargo test` (283), `demo` (118 lines), the menu (input `7`), `inspect user0003 --day 7` (75 s), `tune`, `export --count 50` (owner-only file), `help`;
  - `seed --count 200`, the token `export`/`echo`, `serve --release`, `demo-traffic.sh 40`, `/admin/` answering 200 text/html, and SIGINT.
- **Manual run (the release binary, main tree):** before md5 200, migrated 0, audit 200; traffic `200=28 401=6 429=6`; after md5 172, migrated 28 (14.0%), audit 240 (`login_migrated` 28, `login_bad_password` 6, `login_blocked_ip_throttle` 6). SIGINT gave exit 0, stderr was empty, and the token was in no output.
- **Node stub-DOM harness** (scratchpad only): 21 out of 21 checks pass, including ts 0 shown as "not recorded" with the raw 0 in `title`.

## Decisions made (beyond your explicit instructions)
- **`/admin` without the slash is 404, not a redirect.** Only 3 exact static paths exist; HEAD on them is 405.
- **The admin throttle:** keyed per IPv4 address or IPv6 /64. 6 failures are answered, then the backoff runs from 2 s up to 900 s, over a 1 h window. A blocked peer's token is not compared at all.
- **The static routes ignore Authorization,** so they never feed the admin throttle.
- **`demo-traffic.sh` sends correct logins first;** otherwise the IP throttle blocks them.
- **The README token command** uses `head | od` instead of the `openssl rand` in (h), so it needs no openssl.
- **Limitations:** shed logins and per-process state stay under the existing L7 and L8 (updated) rather than new numbers. L26 (6 answered failures per IP) and L27 (no CSRF token, from (h)) were added.
- **The roadmap** keeps 2 older open items (a permission check on open, removing `expect` calls) next to your 4.

## What is NOT covered
No TLS (L21). Behind a proxy, one shared IP throttle (L22). Distributed guessing (L1). Per-process state (L8). Shed logins unaudited (L7). hyper's own 400 and 431 answers lack our headers (L20). A static admin token (L23). A deadline that is not persisted (L24). HTTP/1.1 only, one request per connection (L25). 6 answered failures per IP (L26). No CSRF token (L27). Volumetric network floods. Unauthenticated CLI admin (L9). And all the offline and local limits from Phase 1.

## Noticed but not changed
- **Missing screenshot:** `docs/images/status-page.png` was not in this Codespace. The README has `<!-- TODO: screenshot of status page -->` where it would go; the origin TODO comment is kept.
- **Mermaid not rendered:** `mmdc` is not installed, and `npx` would have downloaded it. The diagram was checked by hand only.
- **`inspect --day 7` took 75 s** against the README's "about a minute".
- **Cargo's stderr warning:** `cargo run` prints cargo's own `unused dependency rand` warning to stderr. It is not server output; with the binary run directly, stderr is empty.
- **Status JSON timing:** it is built from separate reads, not one snapshot, so under traffic its numbers can be a moment apart.
- **Screen readers:** the page's 429 countdown rewrites the `aria-live` line every second, which could be chatty.
- **Demo traffic reruns:** a rerun within the backoff gets 429s; the script's comment says so.
- **Slow bound test:** the admin throttle bound test takes about 3 s in debug (an O(n) scan once full).
- **Stale count:** "283 tests" in the README will go stale.
- **Unchecked dates:** DEPENDENCIES.md release dates and yank status are from 2026-12-18 (CP1) and were not re-checked.

## Claims I am not fully sure about
- **The Mermaid diagram renders on GitHub.** It was not rendered here.
- **"Constant-time" is by construction** (`subtle::ct_eq` on fixed buffers), not measured timing.
- **"Under 1 MiB" for 4096 throttle entries** is an estimate (about 64 bytes each plus HashMap overhead).
- **The flood's 2 × 200 / 30 × 429 split** is specific to this machine; the test asserts invariants only.
- **The L27 CSRF reasoning** (a preflight, no CORS headers) is argued, not tested.
- **Browser rendering** is covered only by your Chromium check (light, dark, mobile, 401) and my stub-DOM harness; no other browser was tried.
