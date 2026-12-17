# Offline dictionary attack: MD5 vs Argon2id, same machine, same run (2026-12-17)

**Attacker:** the project's own attacker, not John the Ripper. A jumbo John could not be built here (see `environment.txt`), so no John number in this file was measured on this machine.

**Setup:**
- **Hashes:** exported from a real SQLite file made by this code (`export --db`; see `export_check.txt`). There are 2500 synthetic accounts, 1000 weak and 1500 strong.
- **Wordlist:** `wordlist.txt` (5000 words).
- **Hardware:** 2 vCPU AMD EPYC 7763.
- **Attacker behaviour:** single-threaded, using the menu's `crack_md5` and `crack_argon2` code unchanged (`own_attacker_harness.patch`).
- **Order:** MD5 first, then Argon2id, in one process, with a fixed 60 s limit per stage. The run was done 3 times.

| Measured (3 runs) | Unsalted MD5 | Argon2id (m=19456 KiB, t=2, p=1, per-user salt) |
|---|---|---|
| Accounts cracked within 60 s | 1000 weak + 0 strong, all 3 runs | 0 weak + 0 strong, all 3 runs |
| Wall time | 5.6 / 5.9 / 7.3 ms (the whole list, once for all accounts) | 60.0 s (limit reached) |
| Guesses per second | 888,714 / 851,539 / 685,460 hashes/s | 54.7 / 54.0 / 52.3 verifications/s |
| Work done | 5000 candidates, each tested against every account at once | 3282 / 3243 / 3139 verifications (word 1 against all 2500 accounts, then part of word 2) |

**Why Argon2id cracked nothing in 60 s:**
- Every candidate must be checked against each account's own salt.
- In 60 s the attacker got through only the first word and part of the second, across the 2500 accounts.
- The earliest weak password is word 5 of the list (median word 763).
- No strong password is in the wordlist, so neither attack can ever crack one.

**Computed from the measurements above (not measured):**
- Per-guess cost ratio, MD5 hashes/s divided by Argon2id verifications/s in the same run: 16,247 / 15,769 / 13,106 times.
- Exhausting the list against all 2500 salted hashes at about 54 verifications/s would take 5000 × 2500 / 54 ≈ 231,000 s, about 64 hours. MD5 took under 8 ms for the same list.

**Limits of this evidence:**
- Single-threaded; a CPU-only attacker in Rust.
- Synthetic passwords and a small wordlist.
- A GPU or a tuned cracker would be faster on both sides.
- This shows relative cost on one machine, not real-world crack rates.

**The earlier John run (`john_results/`, NOT this machine, NOT this export):**
- **Run:** 2026-11-30, John 1.9.0-jumbo with `password.lst` (~1.8 M words), on different hardware, with hashes from the in-memory export.
- **MD5:** 1000/2500 cracked (all weak) in under 1 s at ~3,096 MC/s.
- **Argon2id:** 0/2500 in 60 s at ~196 C/s.
- It is cited as recorded there and was not reproduced in this step.
