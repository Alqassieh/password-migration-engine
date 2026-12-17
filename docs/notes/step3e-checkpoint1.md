# Step 3E, Checkpoint 1: `export --db`, John attempts, and the offline-attack evidence

**Commits on `step3e/docs-and-offline-attack`:** `978ae1d` (CLI) and `fde6649` (evidence).
**CI:** run 50016590115 on `fde6649`: **success** (206 engine + 6 CLI tests).
This report replaces the earlier "stopped" version of this file, which is kept in git history (`3d94d6b`).

## John the Ripper: not usable here (no John number was measured on this machine)
- **apt core build:** `john` 1.9.0-2build1 had no `raw-md5` and no `argon2`. It was removed with `apt-get remove -y john john-data`; dpkg shows `rc` (config files only).
- **Jumbo source:**
  - **Tag:** the release tag is `1.9.0-Jumbo-1`, with a capital J; no lowercase `1.9.0-jumbo-1` exists. I treated it as the tag you meant (flagged here).
  - **Commit:** `a16c8a76259ab870c07e5123c237b1900402d9a6`, cloned to `~/tools/john`, outside the repo.
  - **Build packages:** all 6 were already installed. `apt-get install` upgraded openssl, libssl3t64 and libssl-dev to 3.0.13-0ubuntu3.18.
- **Build results:**
  - `./configure && make -sj2` with gcc 13.3.0: `blake2.h:112: size of array element is not a multiple of its alignment` (in `argon2_core_plug.o`).
  - The one fix attempt, `./configure CC=clang` (clang 18.1.3), fails on the same lines.
  - I stopped there. No other source, fork, snap, binary or source patch was tried. Details are in `docs/evidence/environment.txt`.

## `export --db PATH` (`978ae1d`, CLI only, no engine change, no new dependency)
- **Creating the file:** `create_new_db` opens the path with `create_new(true)` and `mode(0o600)` on Unix, then calls `SqliteStore::open`.
  - An existing path gives `error: PATH already exists; choose a new path (nothing was changed)` and exit 2. The check and the creation are one step, so there is no race.
  - If the open fails, the empty file just created is removed.
- **Writing the slices:** the body of `cmd_export` moved into a generic `write_slices<S: Store>`. The MD5 slice is now read from the store *before* the logins and the Argon2id slice *after*. Without `--db`, `md5_slice.txt` and `answer_key.txt` are byte-identical to v0.0.8 (checked with `cmp`, 50 accounts).
- **Help:** gains `--db PATH  build the accounts in a NEW SQLite file and export from it (refuses an existing file)`.
- **Tests (4 new; CLI 2 → 6):**
  - `export_db_option_is_parsed`
  - `export_db_refuses_an_existing_file_and_leaves_it_untouched`
  - `export_db_file_is_owner_only` (Unix)
  - `export_db_slices_match_the_accounts_in_the_file`: re-opens the file, checks that `export_hashes` equals `argon2_slice.txt`, that each hash verifies and its state is Migrated, and that the MD5 lines equal `md5_hex(password)`.
- **By hand:** mode 600, and no `-wal`/`-shm` left after a clean close. A second run on the same path and `--db` without a value both exit 2.

## The measurement (`docs/evidence/`; option 2, labelled "the project's own attacker, not John")
- **Export:** `export --db john_demo/accounts.db` (in the ignored `john_demo/`): 2500 accounts in 64.7 s.
  - The file: `user_version` 3, 2500 migrated, 5000 audit rows, 3 triggers, every hash at m=19456,t=2,p=1.
  - The evidence keeps the sha256 of each slice, not the hashes.
- **Attacker:** the menu's unchanged `crack_md5` and `crack_argon2`, single-threaded, reading the exported files through a scratch-only `crack-files` command. Its patch is committed as `own_attacker_harness.patch` (CRLF; `git apply` verified, not merged into the code).
- **Runs:** 3 runs, MD5 then Argon2id back to back, `wordlist.txt` (5000 words), a 60 s limit per stage. `password.lst` was not used: there is no working jumbo build.

| Measured | MD5 (runs 1/2/3) | Argon2id OWASP (runs 1/2/3) |
|---|---|---|
| Cracked within 60 s | 1000 weak + 0 strong (each run) | 0 + 0 (each run) |
| Wall time | 5.6 / 5.9 / 7.3 ms (whole list) | 60.0 s (limit) |
| Guesses/s | 888,714 / 851,539 / 685,460 | 54.7 / 54.0 / 52.3 |

**Why Argon2id cracked nothing:** in 60 s it covered word 1 and part of word 2 against all 2500 salts, and the earliest weak password is word 5 (the median is word 763).

**Computed, not measured:**
- Per-guess cost ratio: 16,247 / 15,769 / 13,106 times.
- Exhausting the list would take about 64 h; MD5 took under 8 ms.

**Option 1:** `john_results/` is cited in `results.md` only as "earlier run, 2026-11-30, jumbo, password.lst, other hardware, MemoryStore export".

## Verification
- Tests: 206 engine + 6 CLI pass. Clippy shows only the 2 known warnings. CRLF is kept in `main.rs`.
- Demo masked-identical to v0.0.8 (118 lines).
- **Not committed:** the `.db` file, the slices, pot files and passwords. A scan of `docs/evidence/` found no Argon2 PHC string and no 32-hex MD5.
- **Left outside the repo:** `~/tools/john` (the failed build), `~/.john/`, the scratch harness, and `john_demo/` (ignored).
