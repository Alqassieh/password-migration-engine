# Dependencies added in Phase 2

Phase 2 (the HTTP server, `crates/server`) adds 7 direct dependencies, approved at Phase 2 Checkpoint 0.
Before Phase 2, `Cargo.lock` had 48 entries. It now has 75: these 26 crates plus the workspace's own `server`
crate. No entry that was already there changed version.

## How these were checked
- **Date:** all checks were made on 2026-12-18. The release dates and yank status come from the crates.io API,
  for example `https://crates.io/api/v1/crates/hyper/1.13.0`.
- **Not too new:** no version was released less than 14 days before the check. Where cargo chose a newer
  version of an indirect dependency, the previous release is pinned instead. These 5 pins are marked \* below.
- **Windows-only:** `windows-sys` and `windows-link` are only used when building for Windows. They are listed in
  `Cargo.lock` but are not compiled on Linux.
- **Not added:** there are no dev-dependencies. The tests use a `std::net::TcpStream` client.
- **Feature flags:** every direct dependency is declared with `default-features = false` and only the features
  it needs. They are listed in `crates/server/Cargo.toml`.

## The 26 new crates, and `subtle`
`subtle` is a direct dependency of `server` but not a new lock entry: it was already in `Cargo.lock` through argon2, at the same version. The other 26 rows are the new entries.

| Crate | Version | Licence | Released | Yanked | Direct or transitive | Why |
|---|---|---|---|---|---|---|
| hyper | 1.13.0 | MIT | 2026-11-23 | no | direct | HTTP/1.1 parsing and framing; header read timeout, buffer and header limits |
| hyper-util | 0.1.21 | MIT | 2026-09-24 | no | direct | `TokioIo` and `TokioTimer`. The timer is what turns on hyper's header read timeout |
| http-body-util | 0.1.5 | MIT | 2026-08-12 | no | direct | `Limited`, a hard cap on the body size, and `Full` for fixed responses |
| tokio | 1.54.1 | MIT | 2026-10-21 | no | direct | runtime, TCP listener, `spawn_blocking`, timeouts, Ctrl-C, connection-cap semaphore |
| serde | 1.0.228 | MIT OR Apache-2.0 | 2025-09-27 | no | direct | `Deserialize` for the login body (`deny_unknown_fields`) |
| serde_json | 1.0.154 | MIT OR Apache-2.0 | 2026-10-11 | no | direct | JSON parsing |
| subtle | 2.6.1 | BSD-3-Clause | 2024-06-24 | no | direct (already in the lock through argon2) | constant-time admin token comparison |
| atomic-waker | 1.1.2 | Apache-2.0 OR MIT | 2023-09-25 | no | transitive (hyper) | task wake-up primitive |
| bytes | 1.12.2 | MIT | 2026-11-17 | no | transitive (hyper, http, http-body, ...) | byte buffers for bodies |
| errno | 0.3.15 | MIT OR Apache-2.0 | 2026-11-12 | no | transitive (signal-hook-registry) | OS error codes for signal handling |
| futures-core | 0.3.34 | MIT OR Apache-2.0 | 2026-08-11 | no | transitive (hyper, http-body-util) | `Stream`/`Future` traits |
| http | 1.6.0 | MIT OR Apache-2.0 | 2026-12-01 | no | transitive (hyper) | request, response and header types |
| http-body | 1.1.0 | MIT | 2026-07-13 | no | transitive (hyper) | the `Body` trait |
| httparse | 1.10.1 | MIT OR Apache-2.0 | 2025-03-03 | no | transitive (hyper) | the HTTP/1 request parser |
| httpdate | 1.0.3\* | MIT OR Apache-2.0 | 2023-08-13 | no | transitive (hyper) | Date header formatting (the server turns the Date header off) |
| itoa | 1.0.19 | MIT OR Apache-2.0 | 2026-11-09 | no | transitive (http, hyper, serde_json) | integer formatting |
| memchr | 2.8.3\* | Unlicense OR MIT | 2026-07-08 | no | transitive (serde_json) | fast byte search |
| mio | 1.2.5\* | MIT | 2026-11-13 | no | transitive (tokio) | non-blocking sockets (epoll) |
| pin-project-lite | 0.2.19 | Apache-2.0 OR MIT | 2026-12-02 | no | transitive (tokio, hyper, ...) | safe pin projection |
| serde_core | 1.0.228 | MIT OR Apache-2.0 | 2025-09-27 | no | transitive (serde, serde_json) | serde's core traits |
| serde_derive | 1.0.228 | MIT OR Apache-2.0 | 2025-09-27 | no | transitive (serde) | the `derive` macros |
| signal-hook-registry | 1.4.8\* | MIT OR Apache-2.0 | 2025-12-25 | no | transitive (tokio) | Unix signal registration (Ctrl-C) |
| socket2 | 0.6.5\* | MIT OR Apache-2.0 | 2026-07-13 | no | transitive (tokio) | socket options |
| tokio-macros | 2.7.2 | MIT | 2026-07-29 | no | transitive (tokio, `macros` feature) | `select!` support |
| zmij | 1.0.23 | MIT | 2026-07-13 | no | transitive (serde_json) | float formatting |
| windows-sys | 0.61.2 | MIT OR Apache-2.0 | 2025-10-06 | no | transitive (tokio, mio, socket2, errno), **Windows only** | Windows API bindings |
| windows-link | 0.2.1 | MIT OR Apache-2.0 | 2025-10-06 | no | transitive (windows-sys), **Windows only** | Windows linking support |

## Commands used
```sh
# The lock delta: list the [[package]] entries before and after, then compare them.
lock_entries() { grep -A1 '^name = ' "$1" | grep -E '^name|^version' | paste - - | awk '{print $3"@"$6}' | tr -d '"' | sort; }
git show v0.1.0-foundation:Cargo.lock > /tmp/old.lock
comm -13 <(lock_entries /tmp/old.lock) <(lock_entries Cargo.lock)   # new entries: the 26 above plus server@0.1.0
comm -23 <(lock_entries /tmp/old.lock) <(lock_entries Cargo.lock)   # changed or removed entries: none

# The 5 pins to versions at least 14 days old
cargo update -p httpdate --precise 1.0.3
cargo update -p memchr --precise 2.8.3
cargo update -p mio --precise 1.2.5
cargo update -p socket2 --precise 0.6.5
cargo update -p signal-hook-registry --precise 1.4.8

# Which crate pulls each indirect dependency in
cargo tree --locked -i <crate> --target all -e normal,build --depth 1

# Release date, yank status and licence of one exact version
curl -s https://crates.io/api/v1/crates/<crate>/<version>   # fields: created_at, yanked, license

cargo build --workspace --locked
```
