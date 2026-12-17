# Step 3E, Checkpoint 1: STOPPED, John has no raw-md5 or argon2 format

**State:** branch `step3e/docs-and-offline-attack` = main = `1412251`, no new commits. CI for that commit: run 50011848626 (main), success. No CLI code written yet: without John, the export has nothing to feed, so I stopped before any code change.

## What was installed (approved; outside the repo)
- **Command:** `sudo apt-get update && sudo apt-get install -y john`, exit 0.
- **Packages:** `john 1.9.0-2build1` and `john-data 1.9.0-2build1` (Ubuntu 24.04.5 LTS), binary `/usr/sbin/john`.
- **Side effect:** the first run created `~/.john/` (outside the repo).
- **The repo** is untouched: `git status` is clean before and after.
- **Version line:** `John the Ripper password cracker, version 1.9.0` (Solar Designer's *core* build, not jumbo). It runs 2 OpenMP threads.
- **Machine:** 2 CPUs, AMD EPYC 7763 64-Core Processor.

## Formats check
- **`john --list=formats`:** `Unknown option`. The core build has no `--list`.
- **Formats from `john` usage and `john --test=0`:** `descrypt/bsdicrypt/md5crypt/bcrypt/LM/AFS/tripcode/dummy/crypt`.
  - **raw-md5:** missing. md5crypt is the salted `$1$` crypt, a different scheme from an unsalted hex MD5.
  - **argon2:** missing.
- **Decision:** both are missing, so nothing else was built or downloaded, per your rule.

## Fallback options (your decision)
1. **Reuse `john_results/`.** Cite it verbatim and label it "earlier run, 2026-11-30, john 1.9.0-jumbo, password.lst, different hardware, hashes from the MemoryStore export, not from SQLite".
   - **Plus:** still add `export --db` and its tests, and record in `docs/evidence/` that the SQLite export produces the same slice format: `user_version`, counts, sha256 of the MD5 slice and `cmp` with the CSV MD5 slice. No cracking numbers would be claimed for this machine.
2. **Same-machine numbers without John.** The project's own built-in dictionary attack (menu option 6) can be run on the SQLite export, with MD5 and Argon2id timed in one run. It is labelled "project's own attacker, not John": it shows relative cost on this machine, not a tool's real crack rate.
3. **A jumbo John from another source** (snap `john-the-ripper`, or a source build of openwall/john `bleeding-jumbo`). This would be a download or build that you have not approved. I have not tried it.
4. **hashcat from apt.** Ubuntu 24.04 ships 6.2.6, which (to my knowledge) has no Argon2 mode, and it needs OpenCL. I have not checked; I'd say this is unlikely to help.

**My recommendation:** 1 + 2 together. They are honest, need no new downloads, and give a same-machine MD5 vs Argon2id comparison, clearly labelled. Option 3 is the only way to get real John numbers on SQLite-exported hashes.

The installed core `john` can be removed with `sudo apt-get remove john john-data` if you want; I left it installed.
