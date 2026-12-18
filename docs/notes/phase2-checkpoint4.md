# Phase 2, Checkpoint 4: the status page (g, S8) and the demo traffic script

## State
- **Commit:** `dab4ebb` on `phase2/http-server`. **CI:** run 50215091282 passed (282 tests). Its clippy step shows only the 2 known items.
- **Tests:** 282 pass (275 at Checkpoint 3): +6 in `tests/status_page.rs`, and +1 unit test, `only_the_three_files_are_served`.
- **Reruns:** the full suite passed 10 times out of 10, 20.7 to 21.4 s each (mean 21.1 s).
- **Unchanged:** Cargo.lock (no new dependency), the existing tests (apart from the requested extension of the header test), and the demo (identical after masking).
- **Clippy:** only the 2 known items, also with `--all-targets`.
- **Line endings:** CRLF in the `.rs` files; LF in the static files, the `.sh` and the JSON.
- **Production changes, all in the server crate:** a new `static_files.rs`; in `http.rs`, the `static_file` builder, the CSP constant and 2 extra header imports (the `use` line was re-wrapped); in `lib.rs`, `mod static_files` and one route arm. `/admin/status` is untouched.

## Static routes
- **The routes:** `GET /admin/`, `/admin/app.js` and `/admin/style.css`, from `include_str!` of `crates/server/static/`.
- **Gating:** 404 without a usable token, 404 for a non-loopback peer without `--admin-allow-remote`, and no token check. Other methods (HEAD included) get 405 `Allow: GET`, only after those checks.
- **Headers:** each file answer carries the three S8 headers, the exact CSP you specified and `X-Frame-Options: DENY`.
- **`/admin` (no slash) is 404, by choice.** A redirect would be a fourth route needing the same gating, plus a `Location` header to keep fixed; the README and the page URL both use `/admin/`. Only those three exact paths are served: `/admin/index.html`, `/admin/app.js/` and `/admin//` are all 404.
- **Throttle:** the static routes do not read the Authorization header, so a wrong token there never counts against the admin throttle (tested).

## The page: 297 lines (html 70, js 144, css 83)
- **Layout:** a header (name, server time, last updated) and an `aria-live="polite"` status line. The token form has a password input with `autocomplete=off`, no `name`, and is never pre-filled; together with `form-action 'none'`, the token cannot reach a URL even with JS off.
- **Sections:** progress (a `<progress>` and four labelled counters: text, not colour alone), the gate (in flight, capacity, shed count), audit (total and the 13 kinds, zero rows muted, each with a share bar), and the 50 recent events (local time, with the raw unix time in `title`). The empty state reads "No events yet."
- **Token handling:** sessionStorage only, with every access in try/catch. The input is cleared right after submit, and the token is sent only as `Authorization: Bearer` via `fetch('/admin/status', {cache: 'no-store'})`.
- **States:**
  - **Polling:** one `setTimeout` at a time and no overlapping requests; paused while `document.hidden`.
  - **401:** the token is dropped, the data cleared and the form shown again.
  - **429:** a countdown from `Retry-After`, with no requests until it ends.
  - **Anything else:** the last data stays visible, dimmed, with retries after 5, 10, 20, then 30 s.
- **Rules held:** API text goes into the page only through `textContent`. No innerHTML, eval, inline handlers, style attributes, external URLs, fonts or images.
- **Design:** a system font stack, light and dark via CSS variables, one column under 600 px, tables that scroll in their own container, visible `:focus-visible` outlines, `lang="en"` and a `<title>`.
- **`node --check app.js`:** OK (node v24.22.2).
- **No headless browser is installed, so there is no screenshot.** Instead, a stub-DOM harness in node, kept in the scratchpad and not in the repo, ran `app.js` against `status_sample.json`. With sessionStorage throwing, 19 checks passed: rendering, the 5 s timer, no request while hidden, retries at 5/10/20/30/30 s with the data kept and dimmed, the 429 countdown, 401 clearing everything, and the token never in the page.
- **Correction:** while trimming, I briefly merged the `-webkit-` and `-moz-` progress pseudo-elements into one selector list. Browsers drop a whole rule when one selector is unknown, so I split them back before committing.

## Tests
- `status_page_has_the_csp`: the exact header on all 3, plus `X-Frame-Options`.
- `static_files_have_no_inline_script_or_external_url`: checks the served bytes, which must equal the files, for all the patterns you listed; `" on[a-z]+="` is checked by a small scanner, since there is no regex crate. Every `<script>` has `src="/admin/`, and the files must be LF.
- `static_routes_are_404_when_admin_is_disabled_or_remote`: unset token, short token, and a real remote peer, which fails under CI as agreed. GET, POST and HEAD each give the same bytes as an unknown path for the same method; hyper sends no body for HEAD.
- `static_routes_do_not_need_the_token_but_status_does`.
- `static_content_types_and_405`.
- `static_files_are_under_300_lines_in_total`.
- `every_response_has_the_three_security_headers`: now also covers the 3 static answers.

## The demo traffic script and the manual run
- **`scripts/demo-traffic.sh [URL] [N]`:** bash and curl only, `set -u`. Request bodies go to curl on stdin, so passwords are neither printed nor on the command line.
- **Finding, and the fix:** my first version interleaved the rows, so the 6th failure came early and the IP throttle (all traffic from 127.0.0.1) answered 429 even to correct logins: 200=13 401=6 429=21. It now sends the correct logins first, then the wrong passwords, then the unknown users. The 7/2/1 mix is unchanged, and the header comment explains why 429 appears.
- **Manual run:** release build, `seed --db demo.db --count 200`, then `PME_ADMIN_TOKEN=<token> serve --db demo.db` (banner: `admin: enabled, loopback peers only`).
  - **Before:** total 200, md5 200, migrated 0, 0.0%; audit 200 (`account_imported` 200).
  - **`demo-traffic.sh http://127.0.0.1:8080 40`:** 28 correct, 8 wrong and 4 unknown; `200=28 401=6 429=6` in 1.6 s.
  - **After:** md5 172, migrated 28, 14.0%; audit 240 (`login_migrated` 28, `login_bad_password` 6, `login_blocked_ip_throttle` 6). shed 0, gate 0/16.
  - **Afterwards:** the server exited 0 on SIGINT with an empty stderr. The token was in no output and no saved file.
- **`docs/evidence/status_sample.json`:** that "after" response, saved verbatim (5662 bytes, 50 events). Checked: no `$argon2`, no `md5$`, no run of 32 hex digits, and not the token.
- **README:** 4 quick-start lines (token, serve, demo-traffic, page URL) and one bullet saying the page needs the token and works from loopback only by default. Nothing else changed.
