//! SQLite-backed implementation of `Store`, with an append-only audit table.
//!
//! Every query is parameterized; the only SQL built from constants is the schema and the PRAGMAs.
//! Errors are mapped to `StoreError` without keeping any SQL text, username, hash or message.

use crate::policy::State;
use crate::store::{AuditEvent, AuditKind, AuditRecord, Store, StoreError, UserRecord};
use rusqlite::{ffi, params, Connection, ErrorCode, OpenFlags, OptionalExtension, TransactionBehavior};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

/// The schema version this code creates and understands (stored in `PRAGMA user_version`).
const SCHEMA_VERSION: i64 = 2;

/// The first schema version (users table only), which this code upgrades to `SCHEMA_VERSION`.
const SCHEMA_VERSION_1: i64 = 1;

/// How long a connection waits for another connection's lock before giving up.
const BUSY_TIMEOUT: Duration = Duration::from_millis(5000);

/// How long to wait between tries when switching a new file to WAL finds it locked.
const WAL_RETRY_SLEEP: Duration = Duration::from_millis(10);

/// How many times to try switching to WAL: the tries and their sleeps stay within `BUSY_TIMEOUT`.
const WAL_MAX_TRIES: u32 = (BUSY_TIMEOUT.as_millis() / WAL_RETRY_SLEEP.as_millis()) as u32;

const CREATE_SCHEMA: &str = "
CREATE TABLE users (
    name         TEXT    NOT NULL PRIMARY KEY,
    hash         TEXT    NOT NULL,
    state        TEXT    NOT NULL CHECK (state IN ('md5', 'wrapped', 'migrated', 'expired')),
    failures     INTEGER NOT NULL CHECK (failures >= 0 AND failures <= 4294967295),
    next_allowed INTEGER NOT NULL CHECK (next_allowed >= 0),
    last_login   INTEGER NOT NULL CHECK (last_login >= 0)
) STRICT;
CREATE INDEX users_by_state ON users (state);
";

/// Version 2 adds the audit table. The triggers make it append-only for ordinary SQL; anyone with write
/// access to the file can still drop them, so they guard against mistakes, not a hostile administrator.
/// `audit_no_replace` exists because `INSERT OR REPLACE` on an existing id deletes the old row without
/// firing DELETE triggers.
const CREATE_AUDIT: &str = "
CREATE TABLE audit (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts            INTEGER NOT NULL CHECK (ts >= 0),
    username      TEXT    NOT NULL CHECK (length(CAST(username AS BLOB)) <= 128),
    ip            TEXT             CHECK (ip IS NULL OR length(CAST(ip AS BLOB)) <= 64),
    kind          TEXT    NOT NULL CHECK (kind IN ('login_succeeded', 'login_migrated', 'login_bad_password',
                      'login_unknown_user', 'login_blocked_account_throttle', 'login_blocked_ip_throttle',
                      'login_blocked_expired', 'password_reset', 'dormant_expired', 'dormant_wrapped',
                      'account_imported')),
    state_at_time TEXT             CHECK (state_at_time IS NULL OR state_at_time IN ('md5', 'wrapped', 'migrated', 'expired'))
) STRICT;
CREATE INDEX audit_by_ip_ts       ON audit (ip, ts);
CREATE INDEX audit_by_username_ts ON audit (username, ts);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER audit_no_replace BEFORE INSERT ON audit
    WHEN NEW.id IS NOT NULL AND EXISTS (SELECT 1 FROM audit WHERE id = NEW.id)
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
";

const INSERT_AUDIT: &str = "INSERT INTO audit (ts, username, ip, kind, state_at_time) VALUES (?1, ?2, ?3, ?4, ?5)";

const SELECT_RECENT_AUDIT: &str = "SELECT id, ts, username, ip, kind, state_at_time FROM \
     (SELECT id, ts, username, ip, kind, state_at_time FROM audit ORDER BY id DESC LIMIT ?1) ORDER BY id";

const UPSERT: &str = "INSERT INTO users (name, hash, state, failures, next_allowed, last_login) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
     ON CONFLICT (name) DO UPDATE SET hash = excluded.hash, state = excluded.state, failures = excluded.failures, \
     next_allowed = excluded.next_allowed, last_login = excluded.last_login";

/// Compare-and-swap: changes the row only if every column still has the value that was read.
const UPDATE_IF_UNCHANGED: &str = "UPDATE users SET hash = ?1, state = ?2, failures = ?3, next_allowed = ?4, last_login = ?5 \
     WHERE name = ?6 AND hash = ?7 AND state = ?8 AND failures = ?9 AND next_allowed = ?10 AND last_login = ?11";

const INSERT_IF_ABSENT: &str = "INSERT INTO users (name, hash, state, failures, next_allowed, last_login) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT (name) DO NOTHING";

const SELECT_USER: &str = "SELECT hash, state, failures, next_allowed, last_login FROM users WHERE name = ?1";

/// Keeps user records in a SQLite database file.
pub struct SqliteStore {
    conn: Mutex<Connection>,
}

impl SqliteStore {
    /// Creates or opens the database at `path`, a plain file path (URI names are not interpreted).
    ///
    /// Applies the PRAGMAs, creates the schema in a new file, upgrades a version 1 file to version 2, and refuses
    /// a file whose schema version is unknown (`Corrupt`). An empty path or `:memory:` is refused (`Unavailable`) before any file is created.
    /// On Unix, a newly created file is readable and writable by its owner only.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        if path.as_os_str().is_empty() || path.as_os_str() == ":memory:" {
            return Err(StoreError::Unavailable);
        }
        create_owner_only(path)?;

        // The default flags would also allow `file:` URIs; leave that out so the path is only ever a path.
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut conn = Connection::open_with_flags(path, flags).map_err(to_store_error)?;

        // The busy timeout must be set before the WAL switch, so every later lock wait is covered by it.
        conn.busy_timeout(BUSY_TIMEOUT).map_err(to_store_error)?;
        enable_wal(&conn)?;
        conn.pragma_update(None, "synchronous", "FULL").map_err(to_store_error)?;
        conn.pragma_update(None, "foreign_keys", true).map_err(to_store_error)?;

        ensure_schema(&mut conn)?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    /// Locks the connection. A lock poisoned by a panic elsewhere is reported as `Unavailable`.
    fn conn(&self) -> Result<MutexGuard<'_, Connection>, StoreError> {
        self.conn.lock().map_err(|_| StoreError::Unavailable)
    }
}

impl Store for SqliteStore {
    fn get_user(&self, name: &str) -> Result<Option<UserRecord>, StoreError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare_cached(SELECT_USER).map_err(to_store_error)?;
        let raw: Option<RawRecord> = stmt
            .query_row(params![name], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)))
            .optional()
            .map_err(to_store_error)?;
        raw.map(decode).transpose()
    }

    fn put_user(&self, name: &str, user: UserRecord) -> Result<(), StoreError> {
        let conn = self.conn()?;
        upsert(&conn, name, &user)
    }

    fn put_users(&self, batch: Vec<(String, UserRecord)>) -> Result<(), StoreError> {
        let mut conn = self.conn()?;
        // IMMEDIATE takes the write lock up front, so waiting is covered by the busy timeout; a deferred
        // transaction could fail half-way when it upgrades from reading to writing.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(to_store_error)?;
        for (name, user) in &batch {
            // On any error, `tx` is dropped without commit and rusqlite rolls the whole batch back.
            upsert(&tx, name, user)?;
        }
        tx.commit().map_err(to_store_error)
    }

    fn user_count(&self) -> Result<usize, StoreError> {
        let conn = self.conn()?;
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0)).map_err(to_store_error)?;
        usize::try_from(n).map_err(|_| StoreError::Corrupt)
    }

    fn count_in_state(&self, state: State) -> Result<usize, StoreError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare_cached("SELECT COUNT(*) FROM users WHERE state = ?1").map_err(to_store_error)?;
        let n: i64 = stmt.query_row(params![state_to_text(state)], |row| row.get(0)).map_err(to_store_error)?;
        usize::try_from(n).map_err(|_| StoreError::Corrupt)
    }

    fn names_in_state(&self, state: State) -> Result<Vec<String>, StoreError> {
        let conn = self.conn()?;
        let mut stmt =
            conn.prepare_cached("SELECT name FROM users WHERE state = ?1 ORDER BY name").map_err(to_store_error)?;
        let rows = stmt.query_map(params![state_to_text(state)], |row| row.get(0)).map_err(to_store_error)?;
        let names = rows.collect::<Result<Vec<String>, _>>().map_err(to_store_error)?;
        Ok(names)
    }

    fn put_user_audited(&self, name: &str, user: UserRecord, event: AuditEvent) -> Result<(), StoreError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(to_store_error)?;
        // On any error, `tx` is dropped without commit and rusqlite rolls back both writes.
        upsert(&tx, name, &user)?;
        insert_audit(&tx, &event)?;
        tx.commit().map_err(to_store_error)
    }

    fn append_audit(&self, event: AuditEvent) -> Result<(), StoreError> {
        let conn = self.conn()?;
        insert_audit(&conn, &event)
    }

    fn put_user_audited_if_unchanged(
        &self,
        name: &str,
        expected: &UserRecord,
        new: UserRecord,
        event: AuditEvent,
    ) -> Result<bool, StoreError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(to_store_error)?;
        let changed = {
            let mut stmt = tx.prepare_cached(UPDATE_IF_UNCHANGED).map_err(to_store_error)?;
            stmt.execute(params![
                new.hash,
                state_to_text(new.state),
                new.failures,
                to_i64(new.next_allowed)?,
                to_i64(new.last_login)?,
                name,
                expected.hash,
                state_to_text(expected.state),
                expected.failures,
                to_i64(expected.next_allowed)?,
                to_i64(expected.last_login)?,
            ])
            .map_err(to_store_error)?
        };
        if changed != 1 {
            // Lost the race (or the account is gone): dropping `tx` rolls back, and no event is stored.
            return Ok(false);
        }
        insert_audit(&tx, &event)?;
        tx.commit().map_err(to_store_error)?;
        Ok(true)
    }

    fn insert_user_audited_if_absent(&self, name: &str, user: UserRecord, event: AuditEvent) -> Result<bool, StoreError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(to_store_error)?;
        let inserted = {
            let mut stmt = tx.prepare_cached(INSERT_IF_ABSENT).map_err(to_store_error)?;
            stmt.execute(params![
                name,
                user.hash,
                state_to_text(user.state),
                user.failures,
                to_i64(user.next_allowed)?,
                to_i64(user.last_login)?,
            ])
            .map_err(to_store_error)?
        };
        if inserted != 1 {
            // The name exists: dropping `tx` rolls back, and no event is stored.
            return Ok(false);
        }
        insert_audit(&tx, &event)?;
        tx.commit().map_err(to_store_error)?;
        Ok(true)
    }

    fn put_users_audited(&self, batch: Vec<(String, UserRecord)>, events: Vec<AuditEvent>) -> Result<(), StoreError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(to_store_error)?;
        // On any error, `tx` is dropped without commit and rusqlite rolls back every record and event.
        for (name, user) in &batch {
            upsert(&tx, name, user)?;
        }
        for event in &events {
            insert_audit(&tx, event)?;
        }
        tx.commit().map_err(to_store_error)
    }

    fn recent_audit(&self, limit: usize) -> Result<Vec<AuditRecord>, StoreError> {
        let conn = self.conn()?;
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = conn.prepare_cached(SELECT_RECENT_AUDIT).map_err(to_store_error)?;
        let rows = stmt
            .query_map(params![limit], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?))
            })
            .map_err(to_store_error)?;
        let raw = rows.collect::<Result<Vec<RawAudit>, _>>().map_err(to_store_error)?;
        raw.into_iter().map(decode_audit).collect()
    }

    fn audit_count(&self) -> Result<usize, StoreError> {
        let conn = self.conn()?;
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM audit", [], |row| row.get(0)).map_err(to_store_error)?;
        usize::try_from(n).map_err(|_| StoreError::Corrupt)
    }
}

/// Switches the database to WAL mode.
///
/// When several connections open a brand-new file at the same moment, `PRAGMA journal_mode=WAL` can return
/// SQLITE_BUSY at once: SQLite does not call the busy handler for it. So a busy answer is retried after a short
/// sleep, at most `WAL_MAX_TRIES` times (within `BUSY_TIMEOUT` in total), and then reported as `Unavailable`.
fn enable_wal(conn: &Connection) -> Result<(), StoreError> {
    for _ in 0..WAL_MAX_TRIES {
        match conn.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get::<_, String>(0)) {
            Ok(mode) if mode.eq_ignore_ascii_case("wal") => return Ok(()),
            Ok(_) => return Err(StoreError::Unavailable),
            Err(rusqlite::Error::SqliteFailure(err, _)) if err.code == ErrorCode::DatabaseBusy => {
                std::thread::sleep(WAL_RETRY_SLEEP);
            }
            Err(e) => return Err(to_store_error(e)),
        }
    }
    Err(StoreError::Unavailable)
}

/// Creates the schema in a new database, upgrades a version 1 database, or checks the version of an existing one.
/// Runs inside an IMMEDIATE transaction, so two processes opening a new file at once cannot both create it, and a
/// failed upgrade rolls back completely (the file stays at version 1, its users untouched).
fn ensure_schema(conn: &mut Connection) -> Result<(), StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(to_store_error)?;
    let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0)).map_err(to_store_error)?;
    match version {
        0 => {
            tx.execute_batch(CREATE_SCHEMA).map_err(to_store_error)?;
            tx.execute_batch(CREATE_AUDIT).map_err(to_store_error)?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION).map_err(to_store_error)?;
        }
        SCHEMA_VERSION_1 => {
            tx.execute_batch(CREATE_AUDIT).map_err(to_store_error)?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION).map_err(to_store_error)?;
        }
        SCHEMA_VERSION => {}
        _ => return Err(StoreError::Corrupt),
    }
    tx.commit().map_err(to_store_error)
}

/// Writes one record (insert or replace). Values that cannot be stored fail before any SQL runs.
fn upsert(conn: &Connection, name: &str, user: &UserRecord) -> Result<(), StoreError> {
    let next_allowed = to_i64(user.next_allowed)?;
    let last_login = to_i64(user.last_login)?;
    let mut stmt = conn.prepare_cached(UPSERT).map_err(to_store_error)?;
    stmt.execute(params![name, user.hash, state_to_text(user.state), user.failures, next_allowed, last_login])
        .map_err(to_store_error)?;
    Ok(())
}

/// Appends one audit row. Values that cannot be stored fail before any SQL runs.
fn insert_audit(conn: &Connection, event: &AuditEvent) -> Result<(), StoreError> {
    let ts = to_i64(event.ts())?;
    let mut stmt = conn.prepare_cached(INSERT_AUDIT).map_err(to_store_error)?;
    stmt.execute(params![
        ts,
        event.username(),
        event.ip(),
        event.kind().as_text(),
        event.state_at_time().map(state_to_text)
    ])
    .map_err(to_store_error)?;
    Ok(())
}

/// (id, ts, username, ip, kind, state_at_time) as stored.
type RawAudit = (i64, i64, String, Option<String>, String, Option<String>);

/// Rebuilds an event through `AuditEvent::new`, so the caps apply to read-back rows too.
fn decode_audit((id, ts, username, ip, kind, state): RawAudit) -> Result<AuditRecord, StoreError> {
    let kind = AuditKind::from_text(&kind).ok_or(StoreError::Corrupt)?;
    let state = state.as_deref().map(state_from_text).transpose()?;
    Ok(AuditRecord {
        id: u64::try_from(id).map_err(|_| StoreError::Corrupt)?,
        event: AuditEvent::new(
            u64::try_from(ts).map_err(|_| StoreError::Corrupt)?,
            &username,
            ip.as_deref(),
            kind,
            state,
        ),
    })
}

/// (hash, state, failures, next_allowed, last_login) as stored.
type RawRecord = (String, String, i64, i64, i64);

fn decode((hash, state, failures, next_allowed, last_login): RawRecord) -> Result<UserRecord, StoreError> {
    Ok(UserRecord {
        hash,
        state: state_from_text(&state)?,
        failures: u32::try_from(failures).map_err(|_| StoreError::Corrupt)?,
        next_allowed: u64::try_from(next_allowed).map_err(|_| StoreError::Corrupt)?,
        last_login: u64::try_from(last_login).map_err(|_| StoreError::Corrupt)?,
    })
}

fn to_i64(v: u64) -> Result<i64, StoreError> {
    i64::try_from(v).map_err(|_| StoreError::Corrupt)
}

/// The stored spelling of each state. Kept separate from `State::label()` so display text can never
/// change stored data.
fn state_to_text(state: State) -> &'static str {
    match state {
        State::Md5 => "md5",
        State::WrappedMd5 => "wrapped",
        State::Migrated => "migrated",
        State::Expired => "expired",
    }
}

fn state_from_text(text: &str) -> Result<State, StoreError> {
    match text {
        "md5" => Ok(State::Md5),
        "wrapped" => Ok(State::WrappedMd5),
        "migrated" => Ok(State::Migrated),
        "expired" => Ok(State::Expired),
        _ => Err(StoreError::Corrupt),
    }
}

/// Maps a rusqlite error to a `StoreError`, dropping everything it carries (SQL text, messages, values).
fn to_store_error(e: rusqlite::Error) -> StoreError {
    use rusqlite::Error as E;
    match e {
        E::SqliteFailure(err, _) => match err.code {
            ErrorCode::DatabaseCorrupt
            | ErrorCode::NotADatabase
            | ErrorCode::ConstraintViolation
            | ErrorCode::TypeMismatch => StoreError::Corrupt,
            // A generic SQL error, such as a missing table: the schema is not what this code expects.
            ErrorCode::Unknown if err.extended_code.get() & 0xff == ffi::SQLITE_ERROR => StoreError::Corrupt,
            _ => StoreError::Unavailable,
        },
        E::FromSqlConversionFailure(..)
        | E::InvalidColumnType(..)
        | E::IntegralValueOutOfRange(..)
        | E::Utf8Error(..)
        | E::SqlInputError { .. } => StoreError::Corrupt,
        _ => StoreError::Unavailable,
    }
}

/// Creates the file readable and writable by its owner only, if it does not exist yet. SQLite then gives
/// its `-wal` and `-shm` files the same permissions. An existing file keeps its mode.
#[cfg(unix)]
fn create_owner_only(path: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .map(|_| ())
        .map_err(|_| StoreError::Unavailable)
}

#[cfg(not(unix))]
fn create_owner_only(_path: &Path) -> Result<(), StoreError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Engine;
    use crate::kdf::{md5_hex, SIM_FAST};
    use crate::policy::{DormantStrategy, LoginOutcome, Policy};
    use crate::store::MemoryStore;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Barrier};
    use std::time::Instant;

    const PW: &str = "right-pw";
    const IP: &str = "10.0.0.1";

    /// A unique database path under the system temp folder. Dropping it deletes the
    /// `.db`, `.db-wal` and `.db-shm` files, and a `.db-journal` left if switching to WAL failed.
    struct TempDb {
        path: PathBuf,
    }

    impl TempDb {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let db = TempDb { path: std::env::temp_dir().join(format!("pme-test-{}-{}-{}.db", std::process::id(), tag, n)) };
            db.remove_files();
            db
        }

        fn with_suffix(&self, suffix: &str) -> PathBuf {
            let mut s = self.path.clone().into_os_string();
            s.push(suffix);
            PathBuf::from(s)
        }

        fn open(&self) -> SqliteStore {
            SqliteStore::open(&self.path).unwrap()
        }

        /// A plain rusqlite connection, for tests that must reach past `SqliteStore`.
        fn raw(&self) -> Connection {
            let c = Connection::open(&self.path).unwrap();
            c.busy_timeout(BUSY_TIMEOUT).unwrap();
            c
        }

        fn remove_files(&self) {
            for suffix in ["", "-wal", "-shm", "-journal"] {
                let _ = std::fs::remove_file(self.with_suffix(suffix));
            }
        }
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            self.remove_files();
        }
    }

    fn rec(state: State, hash: &str, failures: u32, next_allowed: u64, last_login: u64) -> UserRecord {
        UserRecord { hash: hash.to_string(), state, failures, next_allowed, last_login }
    }

    /// Every field of a record, for comparisons (UserRecord itself has no PartialEq or Debug).
    fn fields(u: &UserRecord) -> (String, State, u32, u64, u64) {
        (u.hash.clone(), u.state, u.failures, u.next_allowed, u.last_login)
    }

    fn get(s: &impl Store, name: &str) -> Option<(String, State, u32, u64, u64)> {
        s.get_user(name).unwrap().as_ref().map(fields)
    }

    fn policy(strategy: DormantStrategy, deadline: u64) -> Policy {
        Policy::new(SIM_FAST, strategy, deadline)
    }

    // ---------- a) store conformance, run for both stores ----------
    fn conformance<S: Store>(s: &S) {
        assert_eq!(s.user_count().unwrap(), 0);
        assert!(s.get_user("nobody").unwrap().is_none());

        // Round trip, then replace.
        s.put_user("bob", rec(State::Md5, "h1", 0, 0, 5)).unwrap();
        assert_eq!(get(s, "bob"), Some(("h1".to_string(), State::Md5, 0, 0, 5)));
        s.put_user("bob", rec(State::Migrated, "h2", 3, 7, 9)).unwrap();
        assert_eq!(get(s, "bob"), Some(("h2".to_string(), State::Migrated, 3, 7, 9)));
        assert_eq!(s.user_count().unwrap(), 1);

        // A batch writes every record, including a replacement of an existing one.
        let batch = vec![
            ("\u{e9}mile".to_string(), rec(State::Md5, "e", 0, 0, 1)),
            ("alice".to_string(), rec(State::Md5, "a", 0, 0, 2)),
            ("Zed".to_string(), rec(State::Md5, "z", 0, 0, 3)),
            ("bob".to_string(), rec(State::Expired, "", 1, 2, 4)),
            ("carol".to_string(), rec(State::WrappedMd5, "c", 0, 0, 5)),
        ];
        let expected: Vec<_> = batch.iter().map(|(n, u)| (n.clone(), fields(u))).collect();
        s.put_users(batch).unwrap();
        for (name, f) in &expected {
            assert_eq!(get(s, name).as_ref(), Some(f), "record {name}");
        }
        assert_eq!(s.user_count().unwrap(), 5);
        s.put_users(Vec::new()).unwrap();
        assert_eq!(s.user_count().unwrap(), 5);

        assert_eq!(s.count_in_state(State::Md5).unwrap(), 3);
        assert_eq!(s.count_in_state(State::WrappedMd5).unwrap(), 1);
        assert_eq!(s.count_in_state(State::Migrated).unwrap(), 0);
        assert_eq!(s.count_in_state(State::Expired).unwrap(), 1);

        // Sorted byte by byte, like Rust strings: 'Z' < 'a' < 'e-acute'.
        assert_eq!(s.names_in_state(State::Md5).unwrap(), ["Zed", "alice", "\u{e9}mile"]);
        assert_eq!(s.names_in_state(State::Expired).unwrap(), ["bob"]);
        assert!(s.names_in_state(State::Migrated).unwrap().is_empty());
    }

    #[test]
    fn memory_store_conformance() {
        conformance(&MemoryStore::default());
    }

    #[test]
    fn sqlite_store_conformance() {
        let db = TempDb::new("conformance");
        conformance(&db.open());
    }

    // ---------- b) persistence ----------
    #[test]
    fn records_survive_reopen() {
        let db = TempDb::new("reopen");
        let big = i64::MAX as u64;
        {
            let s = db.open();
            s.put_user("alice", rec(State::Migrated, "$argon2id$x", 0, 0, 10)).unwrap();
            s.put_users(vec![
                ("bob".to_string(), rec(State::Md5, "5f4dcc3b5aa765d61d8327deb882cf99", 4, big, big)),
                ("carol".to_string(), rec(State::Expired, "", 0, 0, 0)),
            ])
            .unwrap();
        }
        let s = db.open();
        assert_eq!(get(&s, "alice"), Some(("$argon2id$x".to_string(), State::Migrated, 0, 0, 10)));
        assert_eq!(get(&s, "bob"), Some(("5f4dcc3b5aa765d61d8327deb882cf99".to_string(), State::Md5, 4, big, big)));
        assert_eq!(get(&s, "carol"), Some((String::new(), State::Expired, 0, 0, 0)));
        assert_eq!(s.user_count().unwrap(), 3);
    }

    // ---------- c) engine end to end ----------
    #[test]
    fn engine_migration_survives_reopen() {
        let db = TempDb::new("engine");
        {
            let mut e = Engine::with_store(policy(DormantStrategy::Wrap, 100_000), db.open());
            e.import_md5_hash("alice", &md5_hex(PW), 0).unwrap();
            e.import_md5_hash("bob", &md5_hex(PW), 0).unwrap();
            assert_eq!(e.login("alice", PW, IP, 100).unwrap(), LoginOutcome::Success { migrated_now: true, from: State::Md5 });
        }
        let e = Engine::with_store(policy(DormantStrategy::Wrap, 100_000), db.open());
        assert_eq!(e.state_of("alice").unwrap(), Some(State::Migrated));
        let hash = e.hash_of("alice").unwrap().unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(SIM_FAST.verify(PW, &hash));
        assert_eq!(e.login("alice", PW, IP, 200).unwrap(), LoginOutcome::Success { migrated_now: false, from: State::Migrated });
        assert_eq!(e.hash_of("alice").unwrap().unwrap(), hash);
        assert_eq!(e.state_of("bob").unwrap(), Some(State::Md5));
    }

    #[test]
    fn wrong_password_never_migrates_on_disk() {
        let db = TempDb::new("wrongpw");
        {
            let mut e = Engine::with_store(policy(DormantStrategy::Wrap, 100_000), db.open());
            e.import_md5_hash("alice", &md5_hex(PW), 0).unwrap();
        }
        assert_eq!(get(&db.open(), "alice"), Some((md5_hex(PW), State::Md5, 0, 0, 0)));
        {
            let e = Engine::with_store(policy(DormantStrategy::Wrap, 100_000), db.open());
            assert_eq!(e.login("alice", "wrong", IP, 100).unwrap(), LoginOutcome::InvalidCredentials { retry_at: 102 });
        }
        let (hash, state, failures, next_allowed, last_login) = get(&db.open(), "alice").unwrap();
        // Unchanged: state, hash and last login.
        assert_eq!(state, State::Md5);
        assert_eq!(hash, md5_hex(PW));
        assert_eq!(last_login, 0);
        // Changed as designed: the account's failure counter and next allowed time.
        assert_eq!(failures, 1);
        assert_eq!(next_allowed, 102);
    }

    // ---------- d) dormant strategies persist ----------
    #[test]
    fn expire_persists_after_reopen() {
        let db = TempDb::new("expire");
        {
            let mut e = Engine::with_store(policy(DormantStrategy::Expire, 1_000), db.open());
            for name in ["a", "b", "c"] {
                e.import_md5_hash(name, &md5_hex(PW), 0).unwrap();
            }
            e.login("a", PW, IP, 100).unwrap();
            assert_eq!(e.expire_dormant(1_000).unwrap(), 2);
        }
        let e = Engine::with_store(policy(DormantStrategy::Expire, 1_000), db.open());
        let c = e.counts().unwrap();
        assert_eq!((c.md5, c.wrapped, c.migrated, c.expired), (0, 0, 1, 2));
        for name in ["b", "c"] {
            assert_eq!(e.state_of(name).unwrap(), Some(State::Expired));
            assert_eq!(e.hash_of(name).unwrap().as_deref(), Some(""));
        }
        assert_eq!(e.login("b", PW, IP, 1_001).unwrap(), LoginOutcome::PasswordResetRequired);
    }

    #[test]
    fn wrap_persists_after_reopen() {
        let db = TempDb::new("wrap");
        {
            let mut e = Engine::with_store(policy(DormantStrategy::Wrap, 100_000), db.open());
            e.import_md5_hash("dormant", &md5_hex(PW), 0).unwrap();
            e.import_md5_hash("recent", &md5_hex(PW), 900).unwrap();
            assert_eq!(e.wrap_dormant_users(1_000, 500).unwrap(), 1);
        }
        let e = Engine::with_store(policy(DormantStrategy::Wrap, 100_000), db.open());
        let c = e.counts().unwrap();
        assert_eq!((c.md5, c.wrapped, c.migrated, c.expired), (1, 1, 0, 0));
        assert_eq!(e.state_of("dormant").unwrap(), Some(State::WrappedMd5));
        assert!(e.hash_of("dormant").unwrap().unwrap().starts_with("$argon2id$"));
        assert_eq!(e.state_of("recent").unwrap(), Some(State::Md5));
        assert_eq!(e.login("dormant", PW, IP, 1_001).unwrap(), LoginOutcome::Success { migrated_now: true, from: State::WrappedMd5 });
    }

    // ---------- e) hostile names ----------
    #[test]
    fn hostile_usernames_round_trip() {
        let db = TempDb::new("hostile");
        let long = "n".repeat(100_000);
        let names = ["x'; DROP TABLE users;--", "", long.as_str(), "\u{540d}\u{524d}-\u{dc}n\u{ef}c\u{f8}d\u{e9}-\u{1f642}", "a\"b", "%_*?"];
        {
            let s = db.open();
            for (i, name) in names.iter().enumerate() {
                s.put_user(name, rec(State::Md5, &format!("hash{i}"), 0, 0, i as u64)).unwrap();
            }
        }
        let s = db.open();
        for (i, name) in names.iter().enumerate() {
            assert_eq!(get(&s, name), Some((format!("hash{i}"), State::Md5, 0, 0, i as u64)));
        }
        assert_eq!(s.user_count().unwrap(), names.len());
        let mut sorted: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        sorted.sort();
        assert_eq!(s.names_in_state(State::Md5).unwrap(), sorted);
        let tables: i64 =
            db.raw().query_row("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'users'", [], |r| r.get(0)).unwrap();
        assert_eq!(tables, 1);
    }

    // ---------- f) corruption ----------
    /// Writes a row that breaks the CHECK constraints, through a raw connection that ignores them.
    fn insert_bad_row(db: &TempDb, name: &str, state: &str, failures: i64, next_allowed: i64) {
        let raw = db.raw();
        raw.pragma_update(None, "ignore_check_constraints", true).unwrap();
        raw.execute(
            "INSERT INTO users (name, hash, state, failures, next_allowed, last_login) VALUES (?1, 'h', ?2, ?3, ?4, 0)",
            params![name, state, failures, next_allowed],
        )
        .unwrap();
    }

    #[test]
    fn invalid_state_row_is_corrupt() {
        let db = TempDb::new("badstate");
        let s = db.open();
        insert_bad_row(&db, "evil", "hacked", 0, 0);
        assert!(matches!(s.get_user("evil"), Err(StoreError::Corrupt)));
    }

    #[test]
    fn negative_or_oversized_number_row_is_corrupt() {
        let db = TempDb::new("badnum");
        let s = db.open();
        insert_bad_row(&db, "neg-failures", "md5", -1, 0);
        insert_bad_row(&db, "neg-time", "md5", 0, -5);
        insert_bad_row(&db, "huge-failures", "md5", 4_294_967_296, 0);
        for name in ["neg-failures", "neg-time", "huge-failures"] {
            assert!(matches!(s.get_user(name), Err(StoreError::Corrupt)), "{name}");
        }
    }

    #[test]
    fn non_database_file_is_corrupt() {
        let db = TempDb::new("notadb");
        std::fs::write(&db.path, vec![0x42u8; 4096]).unwrap();
        assert!(matches!(SqliteStore::open(&db.path), Err(StoreError::Corrupt)));
    }

    // ---------- g) open failures ----------
    #[test]
    fn open_directory_is_unavailable() {
        assert!(matches!(SqliteStore::open(std::env::temp_dir()), Err(StoreError::Unavailable)));
    }

    #[test]
    fn open_in_missing_directory_is_unavailable() {
        let dir = std::env::temp_dir().join(format!("pme-missing-dir-{}", std::process::id()));
        assert!(!dir.exists());
        assert!(matches!(SqliteStore::open(dir.join("x.db")), Err(StoreError::Unavailable)));
        assert!(!dir.exists());
    }

    // ---------- h) schema version ----------
    #[test]
    fn unknown_schema_version_is_refused() {
        let db = TempDb::new("version");
        drop(db.open());
        db.raw().pragma_update(None, "user_version", 99).unwrap();
        assert!(matches!(SqliteStore::open(&db.path), Err(StoreError::Corrupt)));
        db.raw().pragma_update(None, "user_version", SCHEMA_VERSION).unwrap();
        assert!(SqliteStore::open(&db.path).is_ok());
    }

    // ---------- i) WAL ----------
    #[test]
    fn journal_mode_is_wal() {
        let db = TempDb::new("wal");
        let s = db.open();
        let own: String = s.conn().unwrap().pragma_query_value(None, "journal_mode", |r| r.get(0)).unwrap();
        assert_eq!(own, "wal");
        // WAL is stored in the file, so a separate connection sees it too.
        let other: String = db.raw().pragma_query_value(None, "journal_mode", |r| r.get(0)).unwrap();
        assert_eq!(other, "wal");
    }

    // ---------- j) concurrency ----------
    #[test]
    fn concurrent_writers_with_separate_connections() {
        const THREADS: usize = 4;
        const SINGLE: usize = 50;
        const BATCH: usize = 10;
        let db = TempDb::new("concurrent");
        let start = Instant::now();
        let barrier = Arc::new(Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|t| {
                let path = db.path.clone();
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || -> Result<(), StoreError> {
                    barrier.wait(); // every thread opens the new file at the same moment
                    let s = SqliteStore::open(&path)?;
                    for i in 0..SINGLE {
                        s.put_user(&format!("t{t}-u{i:03}"), rec(State::Md5, "h", 0, 0, i as u64))?;
                    }
                    let batch = (0..BATCH).map(|i| (format!("t{t}-b{i:03}"), rec(State::Migrated, "h", 0, 0, 0))).collect();
                    s.put_users(batch)
                })
            })
            .collect();
        for h in handles {
            assert_eq!(h.join().unwrap(), Ok(()));
        }
        eprintln!("concurrent_writers_with_separate_connections: {:.2?}", start.elapsed());
        let s = db.open();
        assert_eq!(s.user_count().unwrap(), THREADS * (SINGLE + BATCH));
        assert_eq!(s.count_in_state(State::Migrated).unwrap(), THREADS * BATCH);
        assert_eq!(get(&s, "t3-u049"), Some(("h".to_string(), State::Md5, 0, 0, 49)));
    }

    /// Four connections opening the same brand-new file at once, 50 times over. Before the WAL retry, about
    /// one run in ten failed with Unavailable because the WAL switch returned SQLITE_BUSY at once.
    #[test]
    fn concurrent_open_of_a_new_file_is_reliable() {
        const THREADS: usize = 4;
        const ROUNDS: usize = 50;
        let start = Instant::now();
        for round in 0..ROUNDS {
            let db = TempDb::new("concurrent-open");
            let barrier = Barrier::new(THREADS);
            std::thread::scope(|scope| {
                let handles: Vec<_> = (0..THREADS)
                    .map(|_| {
                        scope.spawn(|| {
                            barrier.wait();
                            SqliteStore::open(&db.path).map(|s| s.user_count())
                        })
                    })
                    .collect();
                for h in handles {
                    assert_eq!(h.join().unwrap(), Ok(Ok(0)), "round {round}");
                }
            });
            assert_eq!(db.raw().pragma_query_value(None, "journal_mode", |r| r.get::<_, String>(0)).unwrap(), "wal");
        }
        eprintln!("concurrent_open_of_a_new_file_is_reliable: {:.2?}", start.elapsed());
    }

    // ---------- k) batch atomicity ----------
    /// Puts one known record in place and returns what it looks like.
    fn seed_keep(s: &SqliteStore) -> Option<(String, State, u32, u64, u64)> {
        s.put_user("keep", rec(State::Md5, "keep-hash", 0, 0, 1)).unwrap();
        get(s, "keep")
    }

    fn assert_no_partial_writes(s: &SqliteStore, keep_before: &Option<(String, State, u32, u64, u64)>) {
        assert_eq!(&get(s, "keep"), keep_before);
        for name in ["a", "boom", "bad", "c"] {
            assert!(s.get_user(name).unwrap().is_none(), "{name} must not exist");
        }
        assert_eq!(s.user_count().unwrap(), 1);
    }

    #[test]
    fn batch_failure_mid_transaction_rolls_back() {
        let db = TempDb::new("rollback");
        let s = db.open();
        let keep_before = seed_keep(&s);
        // A trigger, added only for this test, aborts the insert of the third record in the batch.
        db.raw()
            .execute_batch(
                "CREATE TRIGGER reject_boom BEFORE INSERT ON users WHEN NEW.name = 'boom' \
                 BEGIN SELECT RAISE(ABORT, 'rejected by test trigger'); END;",
            )
            .unwrap();
        let batch = vec![
            ("a".to_string(), rec(State::Md5, "a", 0, 0, 0)),
            ("keep".to_string(), rec(State::Migrated, "changed", 9, 9, 9)),
            ("boom".to_string(), rec(State::Md5, "b", 0, 0, 0)),
            ("c".to_string(), rec(State::Md5, "c", 0, 0, 0)),
        ];
        assert!(s.put_users(batch).is_err());
        assert_no_partial_writes(&s, &keep_before);
    }

    #[test]
    fn batch_with_unrepresentable_value_writes_nothing() {
        let db = TempDb::new("unrepresentable");
        let s = db.open();
        let keep_before = seed_keep(&s);
        let batch = vec![
            ("a".to_string(), rec(State::Md5, "a", 0, 0, 0)),
            ("keep".to_string(), rec(State::Migrated, "changed", 9, 9, 9)),
            ("bad".to_string(), rec(State::Md5, "b", 0, u64::MAX, 0)), // above i64::MAX
            ("c".to_string(), rec(State::Md5, "c", 0, 0, 0)),
        ];
        assert!(s.put_users(batch).is_err());
        assert_no_partial_writes(&s, &keep_before);
    }

    // ---------- l) file permissions ----------
    #[cfg(unix)]
    #[test]
    fn database_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let db = TempDb::new("mode");
        let s = db.open();
        s.put_user("alice", rec(State::Md5, "h", 0, 0, 0)).unwrap();
        for suffix in ["", "-wal", "-shm"] {
            let mode = std::fs::metadata(db.with_suffix(suffix)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "file{suffix}");
        }
    }

    #[test]
    fn empty_path_is_refused_before_creating_a_file() {
        assert!(matches!(SqliteStore::open(""), Err(StoreError::Unavailable)));
        assert!(matches!(SqliteStore::open(Path::new("")), Err(StoreError::Unavailable)));
    }

    #[test]
    fn memory_path_is_refused_before_creating_a_file() {
        // Tests run in the crate folder, so a file named ":memory:" would appear there if one were created.
        assert!(!Path::new(":memory:").exists());
        assert!(matches!(SqliteStore::open(":memory:"), Err(StoreError::Unavailable)));
        assert!(!Path::new(":memory:").exists());
    }

    // ---------- m) audit log ----------
    use crate::store::{AuditEvent, AuditKind, AuditRecord};

    fn ev(ts: u64, name: &str, ip: Option<&str>, kind: AuditKind, state: Option<State>) -> AuditEvent {
        AuditEvent::new(ts, name, ip, kind, state)
    }

    fn all_audit(s: &impl Store) -> Vec<AuditRecord> {
        s.recent_audit(usize::MAX).unwrap()
    }

    /// The audit methods, run for both stores.
    fn audit_conformance<S: Store>(s: &S) {
        assert_eq!(s.audit_count().unwrap(), 0);
        assert!(all_audit(s).is_empty());

        // Every kind and every state, and no state, round trip; ids are 1, 2, 3, ...
        let mut expected = Vec::new();
        let states = [None, Some(State::Md5), Some(State::WrappedMd5), Some(State::Migrated), Some(State::Expired)];
        for (i, kind) in AuditKind::ALL.into_iter().enumerate() {
            let event = ev(i as u64, &format!("user{i}"), Some("10.0.0.1"), kind, states[i % states.len()]);
            s.append_audit(event.clone()).unwrap();
            expected.push(event);
        }
        // Hostile text, a capped multi-byte name and a missing IP are stored as given.
        let hostile = ev(100, "x'; DROP TABLE audit;--", Some("'; --"), AuditKind::LoginUnknownUser, None);
        let capped = ev(101, &("\u{e9}".repeat(100)), None, AuditKind::LoginUnknownUser, None);
        assert_eq!(capped.username().len(), 128);
        for event in [hostile, capped] {
            s.append_audit(event.clone()).unwrap();
            expected.push(event);
        }

        // An audited single write stores the record and the event.
        let one = ev(200, "bob", Some("10.0.0.2"), AuditKind::LoginMigrated, Some(State::Md5));
        s.put_user_audited("bob", rec(State::Migrated, "h", 0, 0, 200), one.clone()).unwrap();
        expected.push(one);
        assert_eq!(get(s, "bob"), Some(("h".to_string(), State::Migrated, 0, 0, 200)));

        // An audited batch stores every record and every event, events in the given order.
        let batch = vec![
            ("a".to_string(), rec(State::Expired, "", 0, 0, 0)),
            ("b".to_string(), rec(State::Expired, "", 0, 0, 0)),
        ];
        let events = vec![
            ev(300, "a", None, AuditKind::DormantExpired, Some(State::Md5)),
            ev(300, "b", None, AuditKind::DormantExpired, Some(State::Md5)),
        ];
        s.put_users_audited(batch, events.clone()).unwrap();
        expected.extend(events);
        assert_eq!(s.count_in_state(State::Expired).unwrap(), 2);
        s.put_users_audited(Vec::new(), Vec::new()).unwrap();

        let expected: Vec<AuditRecord> =
            expected.into_iter().enumerate().map(|(i, event)| AuditRecord { id: i as u64 + 1, event }).collect();
        assert_eq!(s.audit_count().unwrap(), expected.len());
        assert_eq!(all_audit(s), expected);
        // recent_audit(n) returns the newest n events, oldest first.
        assert_eq!(s.recent_audit(2).unwrap(), expected[expected.len() - 2..]);
        assert_eq!(s.recent_audit(expected.len() + 10).unwrap(), expected);
        assert!(s.recent_audit(0).unwrap().is_empty());
    }

    #[test]
    fn memory_store_audit_conformance() {
        audit_conformance(&MemoryStore::default());
    }

    #[test]
    fn sqlite_store_audit_conformance() {
        let db = TempDb::new("audit-conformance");
        audit_conformance(&db.open());
    }

    // ---------- n) schema version 2 and the upgrade ----------
    /// The version 1 schema exactly as tag v0.0.5-sqlite-store created it.
    const V1_SCHEMA: &str = "
CREATE TABLE users (
    name         TEXT    NOT NULL PRIMARY KEY,
    hash         TEXT    NOT NULL,
    state        TEXT    NOT NULL CHECK (state IN ('md5', 'wrapped', 'migrated', 'expired')),
    failures     INTEGER NOT NULL CHECK (failures >= 0 AND failures <= 4294967295),
    next_allowed INTEGER NOT NULL CHECK (next_allowed >= 0),
    last_login   INTEGER NOT NULL CHECK (last_login >= 0)
) STRICT;
CREATE INDEX users_by_state ON users (state);
PRAGMA user_version = 1;
";

    /// Builds a version 1 file with two users, the way the previous release left it.
    fn make_v1_file(db: &TempDb) {
        let raw = db.raw();
        raw.execute_batch(V1_SCHEMA).unwrap();
        raw.execute_batch(
            "INSERT INTO users VALUES ('alice', '5f4dcc3b5aa765d61d8327deb882cf99', 'md5', 2, 50, 10);
             INSERT INTO users VALUES ('bob', '$argon2id$x', 'migrated', 0, 0, 20);",
        )
        .unwrap();
    }

    fn user_version(db: &TempDb) -> i64 {
        db.raw().pragma_query_value(None, "user_version", |r| r.get(0)).unwrap()
    }

    /// Names of the schema objects of the given type that belong to the audit table.
    fn audit_objects(db: &TempDb, kind: &str) -> Vec<String> {
        let raw = db.raw();
        let mut stmt = raw
            .prepare("SELECT name FROM sqlite_master WHERE type = ?1 AND tbl_name = 'audit' AND name NOT LIKE 'sqlite_%' ORDER BY name")
            .unwrap();
        let rows = stmt.query_map(params![kind], |r| r.get(0)).unwrap();
        rows.collect::<Result<Vec<String>, _>>().unwrap()
    }

    #[test]
    fn new_file_is_schema_version_2() {
        let db = TempDb::new("v2");
        drop(db.open());
        assert_eq!(user_version(&db), 2);
        assert_eq!(audit_objects(&db, "table"), ["audit"]);
        assert_eq!(audit_objects(&db, "index"), ["audit_by_ip_ts", "audit_by_username_ts"]);
        assert_eq!(audit_objects(&db, "trigger"), ["audit_no_delete", "audit_no_replace", "audit_no_update"]);
        // Opening again changes nothing.
        let s = db.open();
        assert_eq!(user_version(&db), 2);
        assert_eq!(s.audit_count().unwrap(), 0);
    }

    #[test]
    fn version_1_file_upgrades_and_keeps_users() {
        let db = TempDb::new("upgrade");
        make_v1_file(&db);
        assert_eq!(user_version(&db), 1);
        let s = db.open();
        assert_eq!(user_version(&db), 2);
        assert_eq!(audit_objects(&db, "trigger").len(), 3);
        assert_eq!(get(&s, "alice"), Some(("5f4dcc3b5aa765d61d8327deb882cf99".to_string(), State::Md5, 2, 50, 10)));
        assert_eq!(get(&s, "bob"), Some(("$argon2id$x".to_string(), State::Migrated, 0, 0, 20)));
        assert_eq!(s.user_count().unwrap(), 2);
        assert_eq!(s.audit_count().unwrap(), 0);
        // The upgraded file takes audited writes, and they survive a reopen.
        let event = ev(30, "alice", Some(IP), AuditKind::LoginBadPassword, Some(State::Md5));
        s.put_user_audited("alice", rec(State::Md5, "5f4dcc3b5aa765d61d8327deb882cf99", 3, 60, 10), event.clone()).unwrap();
        drop(s);
        let s = db.open();
        assert_eq!(all_audit(&s), [AuditRecord { id: 1, event }]);
        assert_eq!(get(&s, "alice").unwrap().2, 3);
    }

    #[test]
    fn failed_upgrade_leaves_version_1() {
        let db = TempDb::new("bad-upgrade");
        make_v1_file(&db);
        // A stray table named audit makes the upgrade fail half-way.
        db.raw().execute_batch("CREATE TABLE audit (x INTEGER);").unwrap();
        assert!(matches!(SqliteStore::open(&db.path), Err(StoreError::Corrupt)));
        assert_eq!(user_version(&db), 1);
        assert!(audit_objects(&db, "index").is_empty());
        assert!(audit_objects(&db, "trigger").is_empty());
        let users: i64 = db.raw().query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0)).unwrap();
        assert_eq!(users, 2);
    }

    // ---------- o) the audit table is append-only ----------
    /// A store with three events (ids 1, 2, 3) and a raw connection to the same file.
    fn seeded_audit(tag: &str) -> (TempDb, SqliteStore) {
        let db = TempDb::new(tag);
        let s = db.open();
        for i in 0..3 {
            s.append_audit(ev(i, &format!("u{i}"), Some(IP), AuditKind::LoginUnknownUser, None)).unwrap();
        }
        (db, s)
    }

    #[test]
    fn raw_update_of_audit_rows_fails() {
        let (db, s) = seeded_audit("no-update");
        let before = all_audit(&s);
        let raw = db.raw();
        assert!(raw.execute("UPDATE audit SET username = 'forged' WHERE id = 2", []).is_err());
        assert!(raw.execute("UPDATE audit SET ts = 0", []).is_err());
        assert!(raw
            .execute(
                "INSERT INTO audit (id, ts, username, kind) VALUES (2, 9, 'forged', 'login_unknown_user') \
                 ON CONFLICT (id) DO UPDATE SET username = excluded.username",
                [],
            )
            .is_err());
        assert_eq!(all_audit(&s), before);
    }

    #[test]
    fn raw_delete_of_audit_rows_fails() {
        let (db, s) = seeded_audit("no-delete");
        let before = all_audit(&s);
        let raw = db.raw();
        assert!(raw.execute("DELETE FROM audit WHERE id = 2", []).is_err());
        assert!(raw.execute("DELETE FROM audit", []).is_err());
        assert_eq!(all_audit(&s), before);
    }

    #[test]
    fn replace_of_an_existing_audit_id_fails_but_ordinary_inserts_work() {
        let (db, s) = seeded_audit("no-replace");
        let before = all_audit(&s);
        let raw = db.raw();
        // Without the audit_no_replace trigger, these would delete row 2 and insert a forged one.
        for sql in [
            "INSERT OR REPLACE INTO audit (id, ts, username, kind) VALUES (2, 9, 'forged', 'login_unknown_user')",
            "REPLACE INTO audit (id, ts, username, kind) VALUES (2, 9, 'forged', 'login_unknown_user')",
        ] {
            assert!(raw.execute(sql, []).is_err(), "{sql}");
        }
        assert_eq!(all_audit(&s), before);
        // Ordinary inserts are not blocked: through the store (no id), raw with no id, and raw with a new id.
        s.append_audit(ev(10, "ok1", None, AuditKind::LoginUnknownUser, None)).unwrap();
        raw.execute("INSERT INTO audit (ts, username, kind) VALUES (11, 'ok2', 'login_unknown_user')", []).unwrap();
        raw.execute("INSERT INTO audit (id, ts, username, kind) VALUES (50, 12, 'ok3', 'login_unknown_user')", []).unwrap();
        let after = all_audit(&s);
        assert_eq!(after[..3], before[..]);
        let tail: Vec<(u64, &str)> = after[3..].iter().map(|r| (r.id, r.event.username())).collect();
        assert_eq!(tail, [(4, "ok1"), (5, "ok2"), (50, "ok3")]);
    }

    #[test]
    fn audit_check_constraints_reject_bad_rows() {
        let (db, s) = seeded_audit("audit-check");
        let raw = db.raw();
        let long = "u".repeat(129);
        let long_ip = "9".repeat(65);
        // (ts, username, ip, kind, state_at_time)
        type Row<'a> = (i64, &'a str, Option<&'a str>, &'a str, Option<&'a str>);
        let bad: [Row; 5] = [
            (0, "u", None, "login_hacked", None),
            (0, "u", None, "LoginUnknownUser", None),
            (0, &long, None, "login_unknown_user", None),
            (0, "u", Some(&long_ip), "login_unknown_user", None),
            (-1, "u", None, "login_unknown_user", Some("md5")),
        ];
        for (ts, name, ip, kind, state) in bad {
            assert!(
                raw.execute(
                    "INSERT INTO audit (ts, username, ip, kind, state_at_time) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![ts, name, ip, kind, state]
                )
                .is_err(),
                "{kind} {}",
                name.len()
            );
        }
        assert!(raw
            .execute("INSERT INTO audit (ts, username, kind, state_at_time) VALUES (0, 'u', 'login_unknown_user', 'gone')", [])
            .is_err());
        assert_eq!(s.audit_count().unwrap(), 3);
    }

    #[test]
    fn unknown_audit_kind_read_back_is_corrupt() {
        let (db, s) = seeded_audit("audit-corrupt");
        let raw = db.raw();
        raw.pragma_update(None, "ignore_check_constraints", true).unwrap();
        raw.execute("INSERT INTO audit (ts, username, kind) VALUES (5, 'u', 'login_hacked')", []).unwrap();
        assert_eq!(s.recent_audit(10), Err(StoreError::Corrupt));
        assert_eq!(s.audit_count().unwrap(), 4);
    }

    // ---------- p) audited writes are atomic ----------
    /// Adds a test-only trigger that aborts any audit insert for the username 'boom'.
    fn reject_boom_events(db: &TempDb) {
        db.raw()
            .execute_batch(
                "CREATE TRIGGER reject_boom_event BEFORE INSERT ON audit WHEN NEW.username = 'boom' \
                 BEGIN SELECT RAISE(ABORT, 'rejected by test trigger'); END;",
            )
            .unwrap();
    }

    #[test]
    fn failing_audit_insert_leaves_user_unchanged() {
        let db = TempDb::new("audit-atomic-1");
        let s = db.open();
        let keep_before = seed_keep(&s);
        reject_boom_events(&db);
        let boom = ev(1, "boom", None, AuditKind::LoginBadPassword, Some(State::Md5));
        assert!(s.put_user_audited("keep", rec(State::Migrated, "changed", 9, 9, 9), boom.clone()).is_err());
        assert!(s.put_user_audited("new", rec(State::Md5, "n", 0, 0, 0), boom.clone()).is_err());
        assert_eq!(get(&s, "keep"), keep_before);
        assert!(s.get_user("new").unwrap().is_none());
        assert_eq!(s.audit_count().unwrap(), 0);
        // The same in a batch: the first event is fine, the second is rejected, so nothing at all is written.
        let batch = vec![
            ("a".to_string(), rec(State::Md5, "a", 0, 0, 0)),
            ("keep".to_string(), rec(State::Migrated, "changed", 9, 9, 9)),
        ];
        let events = vec![ev(2, "a", None, AuditKind::DormantExpired, Some(State::Md5)), boom];
        assert!(s.put_users_audited(batch, events).is_err());
        assert_no_partial_writes(&s, &keep_before);
        assert_eq!(s.audit_count().unwrap(), 0);
    }

    #[test]
    fn unrepresentable_value_leaves_no_audit_row() {
        let db = TempDb::new("audit-atomic-2");
        let s = db.open();
        let keep_before = seed_keep(&s);
        let event = ev(1, "keep", None, AuditKind::LoginBadPassword, Some(State::Md5));
        // A record value above i64::MAX: the event is not written.
        assert!(s.put_user_audited("keep", rec(State::Md5, "changed", 1, u64::MAX, 1), event.clone()).is_err());
        // An event timestamp above i64::MAX: the record is not written.
        let bad_ts = ev(u64::MAX, "keep", None, AuditKind::LoginBadPassword, Some(State::Md5));
        assert!(s.put_user_audited("keep", rec(State::Md5, "changed", 1, 2, 1), bad_ts.clone()).is_err());
        assert!(s.append_audit(bad_ts.clone()).is_err());
        assert_eq!(get(&s, "keep"), keep_before);
        assert_eq!(s.audit_count().unwrap(), 0);
        // The same in a batch, for both kinds of bad value.
        let batch = vec![
            ("a".to_string(), rec(State::Md5, "a", 0, 0, 0)),
            ("bad".to_string(), rec(State::Md5, "b", 0, u64::MAX, 0)),
        ];
        assert!(s.put_users_audited(batch, vec![event.clone()]).is_err());
        let batch = vec![("a".to_string(), rec(State::Md5, "a", 0, 0, 0))];
        assert!(s.put_users_audited(batch, vec![event, bad_ts]).is_err());
        assert_no_partial_writes(&s, &keep_before);
        assert_eq!(s.audit_count().unwrap(), 0);
    }

    // ---------- q) engine on SQLite ----------
    #[test]
    fn engine_audit_sequence_survives_reopen() {
        let db = TempDb::new("engine-audit");
        let ip9 = "10.0.0.9";
        let expected = {
            let mut e = Engine::with_store(policy(DormantStrategy::Expire, 100_000), db.open());
            e.import_md5_hash("alice", &md5_hex(PW), 0).unwrap();
            e.import_md5_hash("bob", &md5_hex(PW), 0).unwrap();
            e.import_md5_hash("carol", &md5_hex(PW), 0).unwrap();
            e.login("alice", "wrong", IP, 100).unwrap();
            e.login("alice", PW, IP, 101).unwrap();
            e.login("alice", PW, IP, 102).unwrap();
            e.login("alice", PW, IP, 103).unwrap();
            e.login("ghost", "x", ip9, 104).unwrap();
            e.login("bob", PW, IP, 100_000).unwrap();
            e.login("bob", PW, IP, 100_001).unwrap();
            e.reset_password("bob", "new-pw", 100_002).unwrap();
            assert_eq!(e.expire_dormant(100_003).unwrap(), 1);
            vec![
                ev(0, "alice", None, AuditKind::AccountImported, None),
                ev(0, "bob", None, AuditKind::AccountImported, None),
                ev(0, "carol", None, AuditKind::AccountImported, None),
                ev(100, "alice", Some(IP), AuditKind::LoginBadPassword, Some(State::Md5)),
                ev(101, "alice", Some(IP), AuditKind::LoginBlockedAccountThrottle, Some(State::Md5)),
                ev(102, "alice", Some(IP), AuditKind::LoginMigrated, Some(State::Md5)),
                ev(103, "alice", Some(IP), AuditKind::LoginSucceeded, Some(State::Migrated)),
                ev(104, "ghost", Some(ip9), AuditKind::LoginUnknownUser, None),
                ev(100_000, "bob", Some(IP), AuditKind::LoginBlockedExpired, Some(State::Md5)),
                ev(100_001, "bob", Some(IP), AuditKind::LoginBlockedExpired, Some(State::Expired)),
                ev(100_002, "bob", None, AuditKind::PasswordReset, Some(State::Expired)),
                ev(100_003, "carol", None, AuditKind::DormantExpired, Some(State::Md5)),
            ]
        };
        let expected: Vec<AuditRecord> =
            expected.into_iter().enumerate().map(|(i, event)| AuditRecord { id: i as u64 + 1, event }).collect();
        let s = db.open();
        assert_eq!(all_audit(&s), expected);
        // Logging continues after the reopen, with the next id.
        let e = Engine::with_store(policy(DormantStrategy::Expire, 100_000), s);
        e.login("bob", "new-pw", IP, 100_004).unwrap();
        let s = db.open();
        assert_eq!(s.audit_count().unwrap(), 13);
        assert_eq!(
            s.recent_audit(1).unwrap(),
            [AuditRecord { id: 13, event: ev(100_004, "bob", Some(IP), AuditKind::LoginSucceeded, Some(State::Migrated)) }]
        );
    }

    // ---------- r) concurrent audit appends ----------
    #[test]
    fn concurrent_audit_appends_with_separate_connections() {
        const THREADS: usize = 4;
        const APPENDS: usize = 50;
        const AUDITED: usize = 10;
        const BATCH: usize = 5;
        let per_thread = APPENDS + AUDITED + BATCH;
        let db = TempDb::new("concurrent-audit");
        let start = Instant::now();
        let barrier = Arc::new(Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|t| {
                let path = db.path.clone();
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || -> Result<(), StoreError> {
                    barrier.wait(); // every thread opens the new file at the same moment
                    let s = SqliteStore::open(&path)?;
                    let name = format!("t{t}");
                    let mut seq = 0u64;
                    for _ in 0..APPENDS {
                        s.append_audit(ev(seq, &name, Some(IP), AuditKind::LoginUnknownUser, None))?;
                        seq += 1;
                    }
                    for i in 0..AUDITED {
                        let event = ev(seq, &name, Some(IP), AuditKind::LoginBadPassword, Some(State::Md5));
                        s.put_user_audited(&format!("{name}-u{i}"), rec(State::Md5, "h", 1, 2, 0), event)?;
                        seq += 1;
                    }
                    let batch = (0..BATCH).map(|i| (format!("{name}-b{i}"), rec(State::Expired, "", 0, 0, 0))).collect();
                    let events = (0..BATCH as u64)
                        .map(|i| ev(seq + i, &name, None, AuditKind::DormantExpired, Some(State::Md5)))
                        .collect();
                    s.put_users_audited(batch, events)
                })
            })
            .collect();
        for h in handles {
            assert_eq!(h.join().unwrap(), Ok(()));
        }
        eprintln!("concurrent_audit_appends_with_separate_connections: {:.2?}", start.elapsed());
        let s = db.open();
        let all = all_audit(&s);
        assert_eq!(all.len(), THREADS * per_thread);
        assert_eq!(s.audit_count().unwrap(), THREADS * per_thread);
        assert_eq!(s.user_count().unwrap(), THREADS * (AUDITED + BATCH));
        // Ids are strictly increasing, from 1 with no gaps, and each thread's events keep their own order.
        let ids: Vec<u64> = all.iter().map(|r| r.id).collect();
        assert!(ids.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(ids, (1..=(THREADS * per_thread) as u64).collect::<Vec<_>>());
        for t in 0..THREADS {
            let name = format!("t{t}");
            let seqs: Vec<u64> = all.iter().filter(|r| r.event.username() == name).map(|r| r.event.ts()).collect();
            assert_eq!(seqs, (0..per_thread as u64).collect::<Vec<_>>(), "{name}");
        }
    }

    // ---------- s) no plaintext password reaches the files ----------
    #[test]
    fn plaintext_password_never_reaches_the_database_files() {
        const CANARY: &str = "Canary-Pw-7f3a9c!";
        const WRONG: &str = "Canary-Wrong-91b2e4";
        const RESET: &str = "Canary-Reset-5d8e1f";
        let db = TempDb::new("plaintext");
        let contains = |bytes: &[u8], needle: &str| bytes.windows(needle.len()).any(|w| w == needle.as_bytes());
        // Returns how many files it scanned, and whether the stored username was seen (proof the scan sees text).
        let scan = |when: &str| {
            let (mut scanned, mut saw_name) = (0, false);
            for suffix in ["", "-wal"] {
                let Ok(bytes) = std::fs::read(db.with_suffix(suffix)) else { continue };
                scanned += 1;
                saw_name |= contains(&bytes, "canary-user");
                for secret in [CANARY, WRONG, RESET] {
                    assert!(!contains(&bytes, secret), "a plaintext password is in the file{suffix} ({when})");
                }
            }
            (scanned, saw_name)
        };
        {
            let mut e = Engine::with_store(policy(DormantStrategy::Expire, 100_000), db.open());
            e.import_md5_hash("canary-user", &md5_hex(CANARY), 0).unwrap();
            e.import_md5_hash("canary-user2", &md5_hex(CANARY), 0).unwrap();
            e.login("canary-user", WRONG, IP, 100).unwrap();
            e.login("canary-user", CANARY, IP, 101).unwrap();
            e.login("canary-user", CANARY, IP, 102).unwrap();
            e.login("canary-user", CANARY, IP, 103).unwrap();
            e.login("ghost", CANARY, IP, 104).unwrap();
            e.login("canary-user2", CANARY, IP, 100_000).unwrap();
            e.reset_password("canary-user2", RESET, 100_001).unwrap();
            e.login("canary-user2", RESET, IP, 100_002).unwrap();
            assert_eq!(db.open().audit_count().unwrap(), 10);
            // While the store is open, the recent writes are in the -wal file.
            let wal = std::fs::metadata(db.with_suffix("-wal")).unwrap().len();
            assert!(wal > 0);
            assert_eq!(scan("while open"), (2, true));
        }
        let (scanned, saw_name) = scan("after close");
        assert!(scanned >= 1);
        assert!(saw_name, "the username was not found, so the scan is not seeing stored text");
    }
}
