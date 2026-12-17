## Success case — run the secure system

```
cargo run
```

This opens an interactive menu over a table of 2500 accounts, all starting as unsalted MD5.
Walk through the secure migration:

1. Inspect a specific user's state and stored hash - This shows whether an account has been migrated
2. Log in as a specific user with the password found in sim_credentials.csv as plaintext - this manually migrates a user
3. Shows the migration status for all users
4. Runs the expiration feature that expires or wraps the stored md5 hashes
5. Rate-limit demo: repeated failed logins against one account make the required wait before the next attempt double each time (2s, 4s, 8s, ...); the system also throttles by IP after several failed attempts from the same address.


## Failure case — run the attack

The attack is an offline dictionary attack on the password table, run **before vs after** migration.

**Quick, in-program (no external tools):**


cargo run    →  choose option 6 (crack comparison)

It takes 20 still-MD5 accounts, cracks their MD5 instantly, migrates them to Argon2id, re-runs the
same attack, and prints the before/after.

**With the real tool, John the Ripper (the authoritative test):**

First write the hash files the attacker would work from:

```
cargo run -- export
```

Expected: MD5 gives up all ~1000 weak passwords in under a second; Argon2id yields almost nothing in a
minute. A saved run is in `john_results/`.

## How the mechanism and attack are implemented

**The migration mechanism** (`crates/engine/src/`):

- Each account carries a state: `md5`, `wrapped`, `migrated`, or `expired`.
- On login (`login()`), a still-`md5` account is verified against its MD5 hash with a
  constant-time comparison. On success the password is immediately re-hashed with Argon2id —
  a fresh per-user salt, OWASP parameters (19 MiB memory, 2 iterations, 1 lane), stored as a
  self-describing PHC string — and the old MD5 value is overwritten. A wrong guess never
  migrates. An already-`migrated` account verifies directly against Argon2id.
- Users who never log in are handled at a migration deadline by one of two strategies that you choose at runtime. Option A (expire) deletes the stored MD5 hash and forces a password reset on the next login; 
  Option B (wrap) re-stores it as `Argon2id(MD5(password))` so no fast hash is left at rest. You pick between them in the menu's option 4, which prompts `expire or wrap?`
- Online guessing is slowed by a per-account escalating backoff (doubling, capped at an hour) and
  a per-IP throttle after five failures.

**The attack** (offline dictionary / wordlist):

- In-program (`crack_md5` and `crack_argon2` in `crates/cli/src/main.rs`): against MD5 it hashes each wordlist
  entry once and looks it up against all targets at once — because the hashes are unsalted, one pass
  hits every account. Against Argon2id it must verify each candidate against every salt separately,
  at memory-hard cost, under a time budget — which is why it recovers almost nothing.
- John the Ripper: `cargo run -- export` writes `md5_slice.txt` (the stolen MD5 table) and
  `argon2_slice.txt` (the same accounts after migration); John attacks each file with
  `--format=raw-md5` and `--format=argon2` respectively.

