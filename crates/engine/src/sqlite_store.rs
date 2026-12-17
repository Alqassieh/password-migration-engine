//! SQLite-backed implementation of `Store`.
//!
//! Every query is parameterized; the only SQL built from constants is the schema and the PRAGMAs.
//! Errors are mapped to `StoreError` without keeping any SQL text, username, hash or message.

use crate::policy::State;
use crate::store::{Store, StoreError, UserRecord};
use rusqlite::{ffi, params, Connection, ErrorCode, OpenFlags, OptionalExtension, TransactionBehavior};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

/// The schema version this code creates and understands (stored in `PRAGMA user_version`).
const SCHEMA_VERSION: i64 = 1;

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
    /// Applies the PRAGMAs, creates the schema in a new file, and refuses a file whose schema version is
    /// unknown (`Corrupt`). An empty path or `:memory:` is refused (`Unavailable`) before any file is created.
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
}

/// Creates the schema in a new database, or checks the version of an existing one.
/// Runs inside an IMMEDIATE transaction, so two processes opening a new file at once cannot both create it.
fn ensure_schema(conn: &mut Connection) -> Result<(), StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(to_store_error)?;
    let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0)).map_err(to_store_error)?;
    match version {
        0 => {
            tx.execute_batch(CREATE_SCHEMA).map_err(to_store_error)?;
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
