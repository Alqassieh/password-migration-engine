//! Storage interface for user records, and its in-memory implementation.

use crate::policy::State;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard};

/// One stored account. The fields are visible only inside this crate.
#[derive(Clone)]
pub struct UserRecord {
    pub(crate) hash: String,
    pub(crate) state: State,
    pub(crate) failures: u32,
    pub(crate) next_allowed: u64,
    pub(crate) last_login: u64,
}

/// Why a store operation failed. Variants carry no data, so they can never hold a password,
/// a hash or a username.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The store could not be reached or used right now (I/O, busy, poisoned lock). Retrying may help.
    Unavailable,
    /// A stored record exists but cannot be decoded. Retrying will not help; it needs investigation.
    Corrupt,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            StoreError::Unavailable => "account store unavailable",
            StoreError::Corrupt => "stored account record is corrupt",
        })
    }
}

impl std::error::Error for StoreError {}

/// Where the engine keeps its user records.
///
/// Records are passed by value: editing a returned record changes nothing until it is written back.
/// Every method takes `&self`, so an implementation handles its own locking.
pub trait Store {
    /// Returns a copy of the user's record.
    fn get_user(&self, name: &str) -> Result<Option<UserRecord>, StoreError>;

    /// Inserts the record, or replaces the existing one.
    fn put_user(&self, name: &str, user: UserRecord) -> Result<(), StoreError>;

    /// Inserts or replaces every record in the batch. All-or-nothing: on error, none is written.
    fn put_users(&self, batch: Vec<(String, UserRecord)>) -> Result<(), StoreError>;

    /// Returns the total number of accounts.
    fn user_count(&self) -> Result<usize, StoreError>;

    /// Returns the number of accounts in the given migration state.
    fn count_in_state(&self, state: State) -> Result<usize, StoreError>;

    /// Lists the usernames in the given migration state, in sorted order.
    fn names_in_state(&self, state: State) -> Result<Vec<String>, StoreError>;
}

/// Keeps all records in memory, sorted by username.
#[derive(Default)]
pub struct MemoryStore {
    users: Mutex<BTreeMap<String, UserRecord>>,
}

impl MemoryStore {
    /// Locks the table. A lock poisoned by a panic elsewhere is reported as `Unavailable`.
    fn lock(&self) -> Result<MutexGuard<'_, BTreeMap<String, UserRecord>>, StoreError> {
        self.users.lock().map_err(|_| StoreError::Unavailable)
    }
}

impl Store for MemoryStore {
    fn get_user(&self, name: &str) -> Result<Option<UserRecord>, StoreError> {
        Ok(self.lock()?.get(name).cloned())
    }

    fn put_user(&self, name: &str, user: UserRecord) -> Result<(), StoreError> {
        self.lock()?.insert(name.to_string(), user);
        Ok(())
    }

    fn put_users(&self, batch: Vec<(String, UserRecord)>) -> Result<(), StoreError> {
        // One lock for the whole batch: once it is held, nothing below can fail.
        let mut users = self.lock()?;
        for (name, user) in batch {
            users.insert(name, user);
        }
        Ok(())
    }

    fn user_count(&self) -> Result<usize, StoreError> {
        Ok(self.lock()?.len())
    }

    fn count_in_state(&self, state: State) -> Result<usize, StoreError> {
        Ok(self.lock()?.values().filter(|u| u.state == state).count())
    }

    fn names_in_state(&self, state: State) -> Result<Vec<String>, StoreError> {
        Ok(self.lock()?.iter().filter(|(_, u)| u.state == state).map(|(n, _)| n.clone()).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{catch_unwind, AssertUnwindSafe};

    #[test]
    fn poisoned_memory_store_reports_unavailable_instead_of_panicking() {
        let s = MemoryStore::default();
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let _guard = s.users.lock().unwrap();
            panic!("poison the lock on purpose");
        }));
        assert_eq!(s.user_count(), Err(StoreError::Unavailable));
        assert!(s.get_user("anyone").is_err());
    }
}
