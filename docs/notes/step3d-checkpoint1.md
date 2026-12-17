# Step 3D, Checkpoint 1 report: kdf.rs hardening and restricted hash reads

**Commit:** `fc84153` on `step3d/rehash-tune-schema-v3`, from `073b2a0` (v0.0.7-concurrency). No new dependencies; no schema, audit-kind, oracle or tune changes.

## kdf.rs (items 1 and I3, scope widened as instructed)
**No `expect` or `unwrap` left in production code.**
- **Parameters:** `KdfParams::new(m, t, p) -> Result<KdfParams, KdfError>` validates with argon2's rules. `OWASP` and `SIM_FAST` stay `const` (a test checks that `new` accepts them). There are accessors `m_kib()`, `t()` and `p()`.
- **Errors:** `KdfError { InvalidParams, Hashing, UnusableStoredHash }`. None carries a secret.
- **Hashing:** `hash() -> Result<String, KdfError>`.
- **Checking:** `check(secret, stored) -> Result<Verified { ok, needs_rehash }, KdfError>`. `verify() -> bool` is unchanged on the outside and fails closed.
- **Strict std-only parser:** `$argon2id$v=19$m=<d>,t=<d>,p=<d>$<salt>$<hash>`; digits only (no sign, no leading zero, at most 10); canonical unpadded Base64, salt 8 to 48 bytes, output 16 to 64 bytes, at most 256 characters.
- **Limits:** `STORED_HASH_LIMITS = { m 131072 KiB, t 10, p 4 }`, each raised to the policy's own value if that is higher.
- **How Argon2 runs:** with `Params` built from the *checked numbers* (`hash_password_into` into a buffer the size of the stored output, then a constant-time compare). It is never built from the crate's parse of the string.
- **`needs_rehash`:** true when `(m, t, p)` differs from the policy's or the output is not 32 bytes. It is computed and tested, but `login` does not use it yet (Checkpoint 3).

## Engine
- **Unusable stored hash (I3):** `Err(Corrupt)` after exactly 2 operations (1 dummy plus 1 padding); nothing counted against the account or the IP, no audit row, no rehash. `argon2_ops` counts only Argon2 runs that happened. The 3C cost table is unchanged plus the row "unusable stored hash: 2".
- **KDF failures:** `kdf_hash` failures map to `Unavailable` (in reset, wrap and migration).
- **Dummy hash:** `dummy_hash` is `Option`. Without one, every login past the gate is `Err(Unavailable)` at 0 operations; this is unreachable with valid parameters and tested through a test-only constructor.

## Item 2: hash reads
- **`hash_of`:** now `#[cfg(test)] pub(crate)`.
- **New `pub fn hash_preview`:** uses the new `preview`, which shows no digest character: `md5$<hidden>`, `$argon2id$v=19$m=..,t=..,p=..$<salt>$<hidden>`, `(empty / purged)` or `<hidden>`.
- **Admin exports (`&mut self`):** new `export_hashes(&mut self, &[String])`, and `export_hash_slice` is now `&mut self` too.
- **CLI edits, exactly those listed in g:** `:69` and the menu inspect use `hash_preview`; `:113`, the `export` command and the crack demo use `export_hashes`; `:342` goes back to `let mut eng`. Forced extra edit: the now-unused `preview` dropped from the `use` line. `expect` in `main.rs`: 10 before, 7 now.

## Changed assertions: none
Mechanical edits: 5 `.unwrap()` additions on `SIM_FAST.hash` and `OWASP.hash` in the `kdf.rs` tests. No other existing test line touched.

## New tests (16; 154 became 170)
- **kdf (9):** valid constants; invalid parameters refused; `check` match, mismatch and `needs_rehash` (other parameters, other output length); an OWASP hash checked by OWASP and SIM_FAST; limit boundaries and raising; strict Base64; `preview` shows no digest; 27 hostile vectors refused under SIM_FAST and OWASP in under 50 ms each.
- **The 27 hostile vectors:** absurd and just-over-limit `m` and `t`, `p=5`, `m<8p`, `t=0`, argon2i, argon2d, `v=16`, a missing version, `keyid`, `data`, reordered or missing fields, a leading zero, `+`, 11 digits, an extra segment, a bad character, padding, a short salt, a long digest, oversize, empty, MD5 text, and a non-ASCII digit.
- **Engine (5):** every vector × {Migrated, Wrapped} × {right, wrong} gives `Err(Corrupt)` at 2 operations in under 500 ms, with record, audit, IP unchanged and the permit returned; a well-formed planted hash is an ordinary wrong password (1 op); no dummy hash fails closed; `hash_preview`; `export_hashes`.
- **Store-planted (2):** every vector written through `put_user` on MemoryStore and SqliteStore gives `Err(Corrupt)` at 2 operations, under 500 ms each.
- **Memory:** not measured directly; that would need an `unsafe` counting allocator. It is bounded by construction (Argon2 is never built from an unchecked number), shown by the time limits, and shown by the mutation check below.

## Mutation check (scratch copy, deleted afterwards)
`check` was changed back to main's behaviour: `Argon2::default().verify_password(.., &PasswordHash::new(stored))`.
- **The 4 hostile tests** each abort on the first vector: `memory allocation of 4398046507008 bytes failed`, SIGABRT. They were run one at a time with a timeout, because the abort kills the test binary.
- **3 more tests fail** on `needs_rehash`: `check_reports_match_and_needs_rehash`, `check_flags_another_output_length_for_rehash` and `owasp_hash_checks_without_rehash`. The other 161 pass.

## Verification
- **Demo against v0.0.7-concurrency:** 118 lines; after masking only the 2 approved lines differ (14 and 20: `hash=<MD5>` became `hash=md5$<hidden>`). Simulation numbers identical; Argon2 previews now end in `$<hidden>` and still mask equal.
- **Menu smoke test:** user0003 shows `hash=md5$<hidden>`; log in with `dragonfly`; the counts go from md5 2500 to 2499 / migrated 1.
- **`export --count 3`:** writes 3 full Argon2id lines, as before.
- **Clippy:** only the 2 known warnings (`Rng::next` and the unused `rand`). CRLF is kept.
- **Tests:** 170 passed. The suite takes 4.5 s (from 2.2 s); the new OWASP-cost `check` test accounts for about 2.3 s in debug. 10 of 10 reruns passed.
