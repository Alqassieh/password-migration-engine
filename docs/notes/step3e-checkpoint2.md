# Step 3E, Checkpoint 2: README.md and docs/THREAT_MODEL.md

**Commits:** `8d317da` (both documents) and `649db16` (a README quick-start fix) on `step3e/docs-and-offline-attack`.
**CI:** run 50021437401 on `649db16`, **success** (206 engine + 6 CLI tests). No code changes.

## What was written
- **README.md** (LF as before, 151 lines including the table), sections in the CP0 order:
  - title, one line, and the attribution TODO comment (no origin, credit or licence text; no LICENSE file);
  - why it matters, the problem, a Mermaid diagram, quick start (7 commands);
  - the 14-row claim table: each claim names its tests (or the evidence command) and the files that hold them;
  - results: the project's own single-threaded attacker, a statement that John could not be built here, computed figures labelled, and the earlier John run on a separate, labelled line;
  - threat model summary (5 lines and a link), limitations grouped with (H) marks, and the roadmap.
  - The 3 dropped claims are absent, as are the words "secure" and "production-ready".
- **docs/THREAT_MODEL.md:** "no network deployment yet" up front, the 4 assets, then A1 and A4 under ONLINE and A2, A3 and A5 under OFFLINE/LOCAL. Each attacker has can / cannot / controls / tests / residual risk (L-numbers), followed by the full L1-L19 list.

## Claims removed or corrected while checking (please review)
1. **L16 withdrawn** ("`-wal`/`-shm` created with the umask"). I proposed it at CP0, and it was false. With umask 0022, the project's `SqliteStore` (scratch harness, not committed) and the system SQLite 3.45.1 both gave `-wal` and `-shm` mode 0600, copied from the database file. The numbering is kept, and THREAT_MODEL.md states why L16 was withdrawn.
2. **Cost row corrected.** The first draft said every store error is padded. A failure on the very first read costs 0 operations, so the row now says "after Argon2 work has begun" and cites `store_failure_before_any_work_is_not_padded`.
3. **Audit row corrected.** The first draft said "no database file contains a password or hash". The users table does hold hashes. The row now says no audit row holds a password or hash, and no plaintext password reaches the files.

## Verification (clean detached worktree at `8d317da`, removed afterwards)
- **`cargo test --workspace --locked`:** 206 + 6 pass.
- **`cargo run -- demo`:** exit 0, 118 lines.
- **`cargo run` (menu, input `3`, `7`):** exit 0.
- **`cargo run --release -- tune`:** exit 0, `m=131072 t=2 p=1 (~230 ms)`.
- **`export --db john_demo/accounts.db --count 50`:** exit 0, file mode 600, worktree still clean (`john_demo/` is ignored).
- **`cargo run -- help`:** exit 0. A first try piped into `head` exited 101: that is L10, the known broken-pipe panic, not a fault in the command.
- **`inspect user0003 --day 7`:** in a debug build it was still simulating when my 600 s timeout stopped it. With `--release` it took 69 s and stopped at its password prompt. The README now uses `--release` and says so; that is commit `649db16`.
- **Test names:** all 68 cited names exist in `cargo test -- --list`. Each was run as its own filter: every one selects at least one test, and all pass. The prefixes select `cost_row_` 14, `strict_audit_failure_` 7, `failed_v2_upgrade_` 3 and `race_rehash_` 6.
- **Links:** all 28 relative links in both documents resolve.
- **Mermaid:** `mmdc` is not installed, and I did not install it, since that is an npm download you have not approved. Checked by hand: every label quoted, one named subgraph with `end`, plain `-->` edges.

## Not fully sure about
- **Mermaid:** whether GitHub renders the diagram; it has not been machine-checked.
- **L6 "never faster":** "a stale-parameter wrong guess is never faster than an unknown user's" rests on the operation count (the extra dummy at policy parameters), not on a wall-clock test.
- **A2, one pass:** "cannot attack all Argon2id accounts in one pass" is inferred from per-user salts (`kdf_salts_each_hash_randomly`), not measured beyond the evidence run.
- **A3, takeover:** "a file writer can take over any account" is stated as a property of the design. `well_formed_planted_hash_is_an_ordinary_wrong_password` only shows that a planted well-formed hash is used as normal.
