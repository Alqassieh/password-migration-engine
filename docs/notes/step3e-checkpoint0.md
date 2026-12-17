# Step 3E, Checkpoint 0: plan (read-only)

## State
- **Commit:** main = origin/main = `v0.0.8-rehash-tune-schema-v3^{}` = `1412251a22e5a4e1b8cdba39991b50f1cc2de412`.
- **Branch:** `step3e/docs-and-offline-attack` created from main. It has no commits of its own yet, so its CI result is main's: run 50011848626, success.
- **Build and tests:** `cargo build --workspace --locked` OK. `cargo test --workspace --locked`: 206 engine + 2 CLI tests pass, 4.67 s.
- **Machine:** 2 vCPU, AMD EPYC 7763, Ubuntu 24.04.5 LTS. `sudo` works. The apt lists are empty, so `apt-get update` is needed first.
- **John:** not installed. Per your instruction it is installed only at CP1.
  - **Risk:** Ubuntu's `john` package is likely the *core* 1.9.0 build. That build may have no `raw-md5` and no `argon2` format (both are "jumbo" formats).
  - **If so, at CP1 I stop and report.** The fallback would be to cite `john_results/` clearly labelled "earlier run, other hardware, john 1.9.0-jumbo, password.lst, MemoryStore export, 2026-11-30". The new SQLite export and its slices would still be committed, as counts and a sha256 only, never the hashes.

## (a) The CLI addition: `export --db PATH` (CLI only, about 30 lines; no engine change)
**Code:**
1. **Argument:** `ExportArgs` gains `db: Option<String>`. The parser gets the arm `"--db" => db = Some(it.next().ok_or("--db needs a file path")?.to_string())`.
2. **Generic function:** `fn migrate_and_export<S: Store>(eng: &mut Engine<S>, slice: &[DataUser], dir: &Path)` holds today's body, moved as-is. It differs in one way: the MD5 slice is written from `eng.export_hashes(&names)` *before* the logins, not from the CSV. So in the `--db` case both slices are read from the database file.
   - For the memory path the bytes are identical: the stored MD5 is the CSV's hex. I'll verify that with `cmp` against a v0.0.8 export.
3. **Memory path:** without `--db`, `build_engine(slice, OWASP policy)` as today, then `migrate_and_export`.
4. **SQLite path:** with `--db PATH`:
   - `OpenOptions::new().write(true).create_new(true).mode(0o600).open(PATH)`. If the file already exists this fails, and the command prints `error: PATH already exists; choose a new path (nothing was changed)` and exits 2. `create_new` makes the check atomic: no check-then-create race, never reuse, never overwrite.
   - Then `SqliteStore::open(PATH)` initialises the empty file at schema v3, followed by `Engine::with_store(OWASP policy, store)`, `import_md5_hash` for each user (`or_exit`), and `migrate_and_export`.
   - At the end it prints the path, `user_version` and the account count.
5. **Help line:** `      --db PATH                build the accounts in a NEW SQLite file and export from it (refuses an existing file)`.

**Permissions:** the main `.db` file is 0600 (`create_new` + `mode`, and `SqliteStore` already does this). SQLite creates `-wal` and `-shm` itself with the process umask, typically 0644. They are *not* covered (a new limitation, item L16 below). The demo path will be `john_demo/accounts.db`, which is ignored by `.gitignore` (`/john_demo/`, `*.db*`).

**Why not a test-only helper:** the evidence must be reproducible by a reader with one `cargo run` command. A `#[cfg(test)]` helper is not reachable from the binary, so the claim "exported from a real SQLite file made by this code" would rest on a test only I ran. The CLI is also the code path a user actually runs.

**Tests (CLI crate):**
- the parser accepts `--db x.db` and refuses `--db` with no value;
- `migrate_and_export` against a `SqliteStore` in a temp file with 3 users writes 3 MD5 lines that match `md5_hex` of their passwords and 3 Argon2 lines that `KdfParams::check` accepts. The file is deleted afterwards.
- The existing-file refusal is checked by hand (it calls `process::exit`).

## (b) The John experiment (CP1, one run, same machine, MD5 and Argon2id back to back)
- **Accounts:** all 2500 (1000 weak and 1500 strong by `answer_key.txt`).
- **Export:** `cargo run --release -- export --db john_demo/accounts.db --dir john_demo`. `md5_slice.txt` is the 2500 MD5 hashes read from the file before migration. `argon2_slice.txt` is the same 2500 accounts after real logins at OWASP (m=19456, t=2, p=1), read back from the file.
- **Wordlist:** the repo's `wordlist.txt` (5000 lines; it is in the repo, so a reader can rerun it). If the package ships `password.lst`, a second MD5 + Argon2id pair is run with it too, both labelled by wordlist. The old run used `password.lst` (~1.8 M words).
- **Commands, run directly** (`crack_demo.sh` needs `bc`, which is not installed; I won't edit the script):
  - `john --format=raw-md5 --wordlist=wordlist.txt --max-run-time=60 --pot=john_demo/md5.pot john_demo/md5_slice.txt`
  - `john --format=argon2 --wordlist=wordlist.txt --max-run-time=60 --pot=john_demo/argon2.pot john_demo/argon2_slice.txt`
  - `john --show --format=<fmt> --pot=<pot> <file>` for each.
- **Reported, per format, same run:**
  1. Guesses per second: the final `C/s` value John prints in its status line. Not converted or extrapolated; the ratio is one division, shown as computed.
  2. Accounts cracked within the fixed 60 s limit, split by the answer key into weak and strong.
  3. Wall time from `date +%s.%N` before and after each `john` call (shell arithmetic in `awk`). For MD5 this is the time to exhaust the wordlist if under 60 s.
- **Recorded:** `john --version` (the first line of `john` output), the package version (`dpkg -s john`), `lscpu` model and CPU count, `OMP_NUM_THREADS` if set, the date, the git commit, and `user_version` and row counts of the database.
- **Evidence in `docs/evidence/`:** `commands.txt`, `environment.txt`, the raw John logs (status lines only, no hashes), `cracked_md5_users.txt` (usernames only), the Argon2 equivalent, `results.md` (a short table), and `sha256` of both slices.
  - **Not committed:** the `.db` file, the hash slices, the pot files, and any plaintext passwords. They stay in the ignored `john_demo/`.

## (c) Outlines
**README.md** (LF, like the current one; it replaces the current 64 lines, whose demo instructions are kept in "Quick start"):
1. Title + one-line what-it-is.
   - A marked line `<!-- TODO: Origins/attribution: waiting for the repo owner -->` (no credit text, no LICENSE, no guessing; per your decision).
2. Why it matters (3 lines).
3. The problem (one paragraph: a legacy unsalted MD5 table; migrating without forcing resets).
4. Architecture: Mermaid (CLI → Engine{login, admission gate, policy} → Store trait → MemoryStore | SqliteStore(v3, audit triggers); kdf strict parser).
5. Quick start: `cargo test --workspace --locked`, `cargo run -- demo`, `cargo run`, `cargo run -- inspect user0003`, `cargo run -- tune`, `cargo run --release -- export --db ...`.
6. What is proven and where (the table in d).
7. Results (CP1 numbers with machine and versions).
8. Threat model summary (5 lines, with a link).
9. Limitations (with a link to the list).
10. Roadmap (HTTP server phase).

**docs/THREAT_MODEL.md:**
- **Assets:** passwords, stored hashes, the audit trail, availability.
- **ONLINE attackers:**
  - A1, an online guesser: brute force, username enumeration, timing.
  - A4, concurrency/DoS: races, floods.
- **OFFLINE and LOCAL attackers:**
  - A2, a stolen database file: dictionary cracking of MD5 versus Argon2id, wrapped hashes, the audit content.
  - A3, write access to the file: planted hashes, a hostile PHC, dropped triggers, version tampering.
  - A5, an admin or insider: reset, export, import.
- **Per attacker:** can / cannot / control / test(s), plus the residual risk with a pointer to its L-number.

## (d) Draft claim table (only claims backed by a test or command; ✗ = kept out)
| Claim | Proof |
|---|---|
| Every login path costs a fixed, tested number of Argon2 runs; any store error is padded to 2 | `cost_row_01`..`cost_row_14_*`, `failing_store_costs_the_same_for_right_and_wrong_passwords`, `rehash_op_counts_per_path_and_with_a_failing_store` |
| Public answer identical for wrong password, unknown user, locked and expired | `denied_is_identical_for_wrong_password_unknown_user_throttled_and_expired` |
| IP throttle reveals nothing about whether a name exists | `locked_account_and_unknown_name_throttle_the_ip_alike`, `expired_account_and_unknown_name_throttle_the_ip_alike`, `unknown_username_is_invalid_and_counts_against_the_ip` |
| MD5 accounts migrate to Argon2id on the next correct login, without a reset | `cost_row_09_*`, `cost_row_11_*`, demo `cargo run -- demo`, menu smoke |
| Stale Argon2 parameters are upgraded only after a correct password, exactly once under concurrency | `stale_hash_is_rehashed_on_a_correct_login`, `wrong_guess_on_a_stale_hash_never_rehashes`, `parallel_correct_logins_rehash_once_on_{memory,sqlite}_store`, `race_rehash_*` |
| A planted hostile hash is never run with its own parameters (`Err(Corrupt)`, 2 ops, fast) | `hostile_stored_hashes_are_refused_without_running_argon2`, `hostile_stored_hash_is_corrupt_at_two_ops_and_counts_nothing`, `planted_hostile_hashes_are_refused::{memory,sqlite}` |
| Concurrent logins lose no failure count and migrate once | `parallel_logins_on_{memory,sqlite}_store`, `parallel_logins_across_two_sqlite_connections`, `race_migration_loses_to_another_migration::*`, `race_login_loses_to_a_password_reset::*` |
| At most N logins run Argon2 at once (admission gate) | `admission_cap_holds_under_parallel_logins`, `concurrent_holders_never_exceed_the_capacity` |
| The audit log is append-only in SQL and never contains passwords or hashes | `upgraded_file_is_still_append_only_and_takes_the_new_kinds`, `audit_never_contains_passwords_or_hashes` |
| Every state change writes its audit event atomically, or nothing changes | `strict_audit_failure_*_changes_nothing` (3 tests), `throttled_account_with_failing_writes_*` |
| v2→v3 upgrade keeps every row, id and counter, rolls back on failure, refuses unknown versions | `version_2_file_upgrades_keeping_every_row_id_and_the_counter`, `failed_v2_upgrade_*` (3), `versions_4_and_99_are_refused_and_left_alone` |
| The database file is created owner-only (Unix) | `database_file_is_owner_only` |
| `tune` never recommends below OWASP or above 128 MiB, and is bounded | `never_goes_below_the_floor_and_flags_a_slow_machine`, `never_exceeds_the_ceiling_and_raises_t_up_to_10`, `probe_count_is_bounded_for_any_machine_speed`; `cargo run --release -- tune` |
| MD5 vs Argon2id guesses per second and accounts cracked in 60 s | CP1 evidence only (this machine, this run) |
| ✗ "about 16 million times slower" (old run, other hardware) | not reproduced: kept out unless CP1 measures it |
| ✗ "constant-time login" | false as stated (old-parameter stale verify, L6): kept out; we say "fixed operation count per path" |
| ✗ "resistant to GPU cracking" | not measured here: kept out |

## (e) Limitations (H = fixed or addressed by the planned HTTP server phase)
1. IP burst gap: parallel guesses from one IP pass before the throttle counts them (H, with a front-door limiter).
2. Audit retention: unbounded growth, no pruning.
3. Restart-limit contention: a hot account under parallel logins can exhaust the 4 CAS rounds (`Err`, padded).
4. A single `Mutex<Connection>` per store, no pool.
5. Admin writes (reset, wrap, expire) are unconditional, not CAS; the admission cap is per process (H).
6. Wrapped hashes with old parameters are not padded (a wrong guess costs 1 op at the old parameters); stale Migrated wrong guesses can be slower than an unknown user's.
7. Shed logins are not audited (H).
8. No network server: IP and admission state are per process and lost on restart (H).
9. No authentication or authorisation of admin operations (`&mut self` only) (H).
10. A CLI usage error into a closed pipe panics (exit 101 instead of 2).
11. The internal `retry_at` differs between unknown and known users; only `PublicOutcome` hides it (H: the server returns only `PublicOutcome`).
12. `expect` in `sim.rs` (7) and the CLI (7).
13. Anyone with write access to the file can drop the audit triggers and rewrite history.
14. File permissions are only set when the file is created; an existing file keeps its mode.
15. No hash chain or signature on audit rows (the idea is not implemented).
16. *(new)* `-wal` and `-shm` files are created by SQLite with the umask (they can hold recent hashes).
17. *(new)* `crack_demo.sh` needs `bc` and a jumbo John; the data, passwords and wordlist are synthetic (results show relative cost, not real-world crack rates).
18. *(new)* `user0001` style usernames are predictable; there is no per-account secret pepper or HSM (offline attack on a stolen DB is slowed, not prevented, for weak passwords).
19. *(new)* MD5 accounts that never log in stay MD5 until the deadline wrap or expiry; wrapped MD5 still falls to a dictionary at Argon2 cost.

## (f) Licence and attribution (report only; nothing changed)
- **Exists:** git author "Alqassieh" on all 30 commits (first commit `073279b`, "Add files via upload", 2026-12-16). Course traces:
  - `GROUP_NUMBER = 14` in the CLI;
  - "user_table_group14.csv" in `john_results/results_summary.txt`;
  - "Mandatory failure case for the Password Storage Migration project" in `crack_demo.sh`.
- **Missing:** no LICENSE file; no `license` field in any of the 3 `Cargo.toml` files (checked); no course name, instructor, institution, or the names of other group members; no source attribution for the dataset or the wordlist; no file headers.
- **Decision needed from you:** credit for the course and group, and whether a licence is allowed for the course work.

## (g) Hygiene proposals (not done)
- **Branches:** keep all 8 tags `v0.0.1`..`v0.0.8`. The 9 merged step branches (`refactor/workspace-split` .. `step3d/*`) can be deleted after a final release, since the tags keep their commits. Keep the `notes/*` branches or merge them into one `docs/notes/` folder on main.
- **`.gitignore`:** add `docs/evidence/*.db*` defensively; `john_demo/` is already ignored.
- **Stray files:** none tracked. `target/` is ignored.
- **Release:** tag `v0.1.0-foundation` on main after 3E merges.
