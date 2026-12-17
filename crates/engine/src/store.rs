//! Storage interface for user records, and its in-memory implementation.

use crate::policy::State;
use std::collections::BTreeMap;
use std::sync::Mutex;

/// One stored account. The fields are visible only inside this crate.
#[derive(Clone)]
pub struct UserRecord {
    pub(crate) hash: String,
    pub(crate) state: State,
    pub(crate) failures: u32,
    pub(crate) next_allowed: u64,
    pub(crate) last_login: u64,
}

/// Where the engine keeps its user records.
///
/// Records are passed by value: editing a returned record changes nothing until `put_user` is called.
/// Every method takes `&self`, so an implementation handles its own locking.
pub trait Store {
    /// Returns a copy of the user's record.
    fn get_user(&self, name: &str) -> Option<UserRecord>;

    /// Inserts the record, or replaces the existing one.
    fn put_user(&self, name: &str, user: UserRecord);

    /// Returns the total number of accounts.
    fn user_count(&self) -> usize;

    /// Lists the usernames in the given migration state, in sorted order.
    fn names_in_state(&self, state: State) -> Vec<String>;
}

/// Keeps all records in memory, sorted by username.
#[derive(Default)]
pub struct MemoryStore {
    users: Mutex<BTreeMap<String, UserRecord>>,
}

impl Store for MemoryStore {
    fn get_user(&self, name: &str) -> Option<UserRecord> {
        self.users.lock().unwrap().get(name).cloned()
    }

    fn put_user(&self, name: &str, user: UserRecord) {
        self.users.lock().unwrap().insert(name.to_string(), user);
    }

    fn user_count(&self) -> usize {
        self.users.lock().unwrap().len()
    }

    fn names_in_state(&self, state: State) -> Vec<String> {
        self.users.lock().unwrap().iter().filter(|(_, u)| u.state == state).map(|(n, _)| n.clone()).collect()
    }
}
