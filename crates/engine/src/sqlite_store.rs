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

        conn.busy_timeout(BUSY_TIMEOUT).map_err(to_store_error)?;
        let mode: String =
            conn.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0)).map_err(to_store_error)?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(StoreError::Unavailable);
        }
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
        let mut e = Engine::with_store(policy(DormantStrategy::Wrap, 100_000), db.open());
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
            let mut e = Engine::with_store(policy(DormantStrategy::Wrap, 100_000), db.open());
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
        let mut e = Engine::with_store(policy(DormantStrategy::Expire, 1_000), db.open());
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
        let mut e = Engine::with_store(policy(DormantStrategy::Wrap, 100_000), db.open());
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
}
