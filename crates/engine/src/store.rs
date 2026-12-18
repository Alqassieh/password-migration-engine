//! Storage interface for user records, and its in-memory implementation.

use crate::policy::State;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard};

/// One stored account. The fields are visible only inside this crate.
///
/// `PartialEq` compares every field and is what compare-and-swap writes check. There is deliberately no
/// `Debug`, so a hash cannot end up in a log or an assertion message by accident.
#[derive(Clone, PartialEq)]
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

/// The longest username an audit event keeps, in bytes.
pub const AUDIT_USERNAME_MAX_BYTES: usize = 128;

/// The longest IP address an audit event keeps, in bytes.
pub const AUDIT_IP_MAX_BYTES: usize = 64;

/// What an audit event records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditKind {
    /// A correct password on an account that was already migrated.
    LoginSucceeded,
    /// A correct password that upgraded an MD5 or wrapped account to Argon2id.
    LoginMigrated,
    /// A wrong password on an existing account.
    LoginBadPassword,
    /// A login for a username that has no account.
    LoginUnknownUser,
    /// A login refused because the account is in backoff.
    LoginBlockedAccountThrottle,
    /// A login refused because the IP address is in backoff. The account is not looked up.
    LoginBlockedIpThrottle,
    /// A login refused because the account is expired. With `state_at_time = Md5`, this login expired it.
    LoginBlockedExpired,
    /// A password was reset directly to a new Argon2id hash.
    PasswordReset,
    /// The expire batch job purged an MD5 hash.
    DormantExpired,
    /// The wrap batch job wrapped an MD5 hash as Argon2id(MD5).
    DormantWrapped,
    /// A legacy MD5 hash was imported as a new account.
    AccountImported,
    /// A correct login on a migrated account whose hash was made with other parameters than the policy's
    /// rehashed it at the policy's parameters. (Schema v3; written from Step 3D checkpoint 3.)
    LoginRehashed,
    /// An import was refused because the name already exists. `state_at_time` is the existing account's state;
    /// the account is not changed. (Schema v3.)
    AccountImportRefused,
}

impl AuditKind {
    /// Every kind, in declaration order.
    pub const ALL: [AuditKind; 13] = [
        AuditKind::LoginSucceeded,
        AuditKind::LoginMigrated,
        AuditKind::LoginBadPassword,
        AuditKind::LoginUnknownUser,
        AuditKind::LoginBlockedAccountThrottle,
        AuditKind::LoginBlockedIpThrottle,
        AuditKind::LoginBlockedExpired,
        AuditKind::PasswordReset,
        AuditKind::DormantExpired,
        AuditKind::DormantWrapped,
        AuditKind::AccountImported,
        AuditKind::LoginRehashed,
        AuditKind::AccountImportRefused,
    ];

    /// The stored spelling of each kind. An explicit mapping, so renaming a variant can never change stored data.
    pub fn as_text(self) -> &'static str {
        match self {
            AuditKind::LoginSucceeded => "login_succeeded",
            AuditKind::LoginMigrated => "login_migrated",
            AuditKind::LoginBadPassword => "login_bad_password",
            AuditKind::LoginUnknownUser => "login_unknown_user",
            AuditKind::LoginBlockedAccountThrottle => "login_blocked_account_throttle",
            AuditKind::LoginBlockedIpThrottle => "login_blocked_ip_throttle",
            AuditKind::LoginBlockedExpired => "login_blocked_expired",
            AuditKind::PasswordReset => "password_reset",
            AuditKind::DormantExpired => "dormant_expired",
            AuditKind::DormantWrapped => "dormant_wrapped",
            AuditKind::AccountImported => "account_imported",
            AuditKind::LoginRehashed => "login_rehashed",
            AuditKind::AccountImportRefused => "account_import_refused",
        }
    }

    /// The kind with the given stored spelling, if there is one.
    pub fn from_text(text: &str) -> Option<AuditKind> {
        AuditKind::ALL.into_iter().find(|k| k.as_text() == text)
    }
}

/// One audit log entry. It never holds a password, a password attempt or a hash.
///
/// The username and IP are attacker-controlled text, kept as data only. `AuditEvent::new` is the only way to
/// build one, and it caps both, so no caller can skip the caps. Code that displays them must escape them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEvent {
    ts: u64,
    username: String,
    ip: Option<String>,
    kind: AuditKind,
    state_at_time: Option<State>,
}

impl AuditEvent {
    /// Builds an event, cutting the username to `AUDIT_USERNAME_MAX_BYTES` and the IP to `AUDIT_IP_MAX_BYTES`,
    /// each on a character boundary.
    ///
    /// `ts` is the engine's `now`. `ip` is `None` on paths that have no IP. `state_at_time` is the account's
    /// state before this event changed anything, or `None` when there is no account or it was not looked up.
    pub fn new(ts: u64, username: &str, ip: Option<&str>, kind: AuditKind, state_at_time: Option<State>) -> Self {
        Self {
            ts,
            username: cap(username, AUDIT_USERNAME_MAX_BYTES),
            ip: ip.map(|ip| cap(ip, AUDIT_IP_MAX_BYTES)),
            kind,
            state_at_time,
        }
    }

    pub fn ts(&self) -> u64 {
        self.ts
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn ip(&self) -> Option<&str> {
        self.ip.as_deref()
    }

    pub fn kind(&self) -> AuditKind {
        self.kind
    }

    pub fn state_at_time(&self) -> Option<State> {
        self.state_at_time
    }

    /// The same event with `state_at_time` set: for a store that learns the state inside its own transaction.
    pub(crate) fn with_state_at_time(mut self, state: State) -> Self {
        self.state_at_time = Some(state);
        self
    }
}

/// Returns at most `max` bytes of `s`, cut on a character boundary.
fn cap(s: &str, max: usize) -> String {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or_default().to_string()
}

/// An event as read back from a store, with the id the store gave it (1, 2, 3, ... in insert order).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditRecord {
    pub id: u64,
    pub event: AuditEvent,
}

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

    /// Writes the record and appends the event, all-or-nothing.
    fn put_user_audited(&self, name: &str, user: UserRecord, event: AuditEvent) -> Result<(), StoreError>;

    /// Appends one event, for paths that change no record.
    fn append_audit(&self, event: AuditEvent) -> Result<(), StoreError>;

    /// Replaces the record with `new` only if the stored record still equals `expected` in every field, and
    /// appends `event` in the same atomic step.
    ///
    /// `Ok(true)`: both were written. `Ok(false)`: the record changed or no longer exists since it was read;
    /// nothing was written and no event was stored.
    fn put_user_audited_if_unchanged(
        &self,
        name: &str,
        expected: &UserRecord,
        new: UserRecord,
        event: AuditEvent,
    ) -> Result<bool, StoreError>;

    /// Inserts the record only if no account has this name, and appends `imported` in the same atomic step.
    ///
    /// `Ok(true)`: the record and `imported` were written. `Ok(false)`: the name exists; the account was not
    /// changed, and `refused` was appended with `state_at_time` set to the existing account's state, in the same
    /// atomic step as the existence check. If that event cannot be stored, the result is `Err` and nothing was
    /// written.
    fn insert_user_audited_if_absent(
        &self,
        name: &str,
        user: UserRecord,
        imported: AuditEvent,
        refused: AuditEvent,
    ) -> Result<bool, StoreError>;

    /// Writes every record and appends every event, all-or-nothing: on error, no record and no event is written.
    fn put_users_audited(&self, batch: Vec<(String, UserRecord)>, events: Vec<AuditEvent>) -> Result<(), StoreError>;

    /// Returns the newest `limit` events, oldest first (ascending id).
    fn recent_audit(&self, limit: usize) -> Result<Vec<AuditRecord>, StoreError>;

    /// Returns the total number of stored events.
    fn audit_count(&self) -> Result<usize, StoreError>;

    /// Counts the stored events per kind: every kind, in `AuditKind::ALL` order, 0 for a kind with no event.
    /// Read-only. This default reads every event; `MemoryStore` and `SqliteStore` override it with a direct count.
    fn audit_count_by_kind(&self) -> Result<Vec<(AuditKind, usize)>, StoreError> {
        let records = self.recent_audit(usize::MAX)?;
        Ok(tally_kinds(records.iter().map(|r| (r.event.kind(), 1))))
    }
}

/// Adds up `(kind, count)` pairs into one entry per kind, in `AuditKind::ALL` order, zeros included.
pub(crate) fn tally_kinds(pairs: impl IntoIterator<Item = (AuditKind, usize)>) -> Vec<(AuditKind, usize)> {
    let mut counts: Vec<(AuditKind, usize)> = AuditKind::ALL.into_iter().map(|kind| (kind, 0)).collect();
    for (kind, n) in pairs {
        if let Some(slot) = counts.iter_mut().find(|(k, _)| *k == kind) {
            slot.1 += n;
        }
    }
    counts
}

/// The records and the audit log, behind one lock so an audited write is atomic.
#[derive(Default)]
struct Inner {
    users: BTreeMap<String, UserRecord>,
    /// Append-only and unbounded. Ids are 1, 2, 3, ... so the id of an entry is its index plus one.
    audit: Vec<AuditRecord>,
}

impl Inner {
    fn append(&mut self, event: AuditEvent) {
        let id = self.audit.len() as u64 + 1;
        self.audit.push(AuditRecord { id, event });
    }
}

/// Keeps all records in memory, sorted by username, with an unbounded in-memory audit log.
#[derive(Default)]
pub struct MemoryStore {
    inner: Mutex<Inner>,
}

impl MemoryStore {
    /// Locks the store. A lock poisoned by a panic elsewhere is reported as `Unavailable`.
    fn lock(&self) -> Result<MutexGuard<'_, Inner>, StoreError> {
        self.inner.lock().map_err(|_| StoreError::Unavailable)
    }
}

impl Store for MemoryStore {
    fn get_user(&self, name: &str) -> Result<Option<UserRecord>, StoreError> {
        Ok(self.lock()?.users.get(name).cloned())
    }

    fn put_user(&self, name: &str, user: UserRecord) -> Result<(), StoreError> {
        self.lock()?.users.insert(name.to_string(), user);
        Ok(())
    }

    fn put_users(&self, batch: Vec<(String, UserRecord)>) -> Result<(), StoreError> {
        // One lock for the whole batch: once it is held, nothing below can fail.
        let mut inner = self.lock()?;
        for (name, user) in batch {
            inner.users.insert(name, user);
        }
        Ok(())
    }

    fn user_count(&self) -> Result<usize, StoreError> {
        Ok(self.lock()?.users.len())
    }

    fn count_in_state(&self, state: State) -> Result<usize, StoreError> {
        Ok(self.lock()?.users.values().filter(|u| u.state == state).count())
    }

    fn names_in_state(&self, state: State) -> Result<Vec<String>, StoreError> {
        Ok(self.lock()?.users.iter().filter(|(_, u)| u.state == state).map(|(n, _)| n.clone()).collect())
    }

    fn put_user_audited(&self, name: &str, user: UserRecord, event: AuditEvent) -> Result<(), StoreError> {
        // Once the lock is held, nothing below can fail.
        let mut inner = self.lock()?;
        inner.users.insert(name.to_string(), user);
        inner.append(event);
        Ok(())
    }

    fn append_audit(&self, event: AuditEvent) -> Result<(), StoreError> {
        self.lock()?.append(event);
        Ok(())
    }

    fn put_user_audited_if_unchanged(
        &self,
        name: &str,
        expected: &UserRecord,
        new: UserRecord,
        event: AuditEvent,
    ) -> Result<bool, StoreError> {
        // The comparison and both writes happen under one lock, so no other write can land in between.
        let mut inner = self.lock()?;
        if inner.users.get(name) != Some(expected) {
            return Ok(false);
        }
        inner.users.insert(name.to_string(), new);
        inner.append(event);
        Ok(true)
    }

    fn insert_user_audited_if_absent(
        &self,
        name: &str,
        user: UserRecord,
        imported: AuditEvent,
        refused: AuditEvent,
    ) -> Result<bool, StoreError> {
        let mut inner = self.lock()?;
        if let Some(existing) = inner.users.get(name).map(|u| u.state) {
            inner.append(refused.with_state_at_time(existing));
            return Ok(false);
        }
        inner.users.insert(name.to_string(), user);
        inner.append(imported);
        Ok(true)
    }

    fn put_users_audited(&self, batch: Vec<(String, UserRecord)>, events: Vec<AuditEvent>) -> Result<(), StoreError> {
        // Once the lock is held, nothing below can fail.
        let mut inner = self.lock()?;
        for (name, user) in batch {
            inner.users.insert(name, user);
        }
        for event in events {
            inner.append(event);
        }
        Ok(())
    }

    fn recent_audit(&self, limit: usize) -> Result<Vec<AuditRecord>, StoreError> {
        let inner = self.lock()?;
        let start = inner.audit.len().saturating_sub(limit);
        Ok(inner.audit.get(start..).unwrap_or_default().to_vec())
    }

    fn audit_count(&self) -> Result<usize, StoreError> {
        Ok(self.lock()?.audit.len())
    }

    fn audit_count_by_kind(&self) -> Result<Vec<(AuditKind, usize)>, StoreError> {
        let inner = self.lock()?;
        Ok(tally_kinds(inner.audit.iter().map(|r| (r.event.kind(), 1))))
    }
}

/// Lets several test engines share one store by reference (for example, a second engine that lands a reset or a
/// login between another engine's read and its write). Test-only: production code owns its store.
#[cfg(test)]
impl<S: Store + ?Sized> Store for &S {
    fn get_user(&self, name: &str) -> Result<Option<UserRecord>, StoreError> {
        (**self).get_user(name)
    }
    fn put_user(&self, name: &str, user: UserRecord) -> Result<(), StoreError> {
        (**self).put_user(name, user)
    }
    fn put_users(&self, batch: Vec<(String, UserRecord)>) -> Result<(), StoreError> {
        (**self).put_users(batch)
    }
    fn user_count(&self) -> Result<usize, StoreError> {
        (**self).user_count()
    }
    fn count_in_state(&self, state: State) -> Result<usize, StoreError> {
        (**self).count_in_state(state)
    }
    fn names_in_state(&self, state: State) -> Result<Vec<String>, StoreError> {
        (**self).names_in_state(state)
    }
    fn put_user_audited(&self, name: &str, user: UserRecord, event: AuditEvent) -> Result<(), StoreError> {
        (**self).put_user_audited(name, user, event)
    }
    fn append_audit(&self, event: AuditEvent) -> Result<(), StoreError> {
        (**self).append_audit(event)
    }
    fn put_user_audited_if_unchanged(
        &self,
        name: &str,
        expected: &UserRecord,
        new: UserRecord,
        event: AuditEvent,
    ) -> Result<bool, StoreError> {
        (**self).put_user_audited_if_unchanged(name, expected, new, event)
    }
    fn insert_user_audited_if_absent(
        &self,
        name: &str,
        user: UserRecord,
        imported: AuditEvent,
        refused: AuditEvent,
    ) -> Result<bool, StoreError> {
        (**self).insert_user_audited_if_absent(name, user, imported, refused)
    }
    fn put_users_audited(&self, batch: Vec<(String, UserRecord)>, events: Vec<AuditEvent>) -> Result<(), StoreError> {
        (**self).put_users_audited(batch, events)
    }
    fn recent_audit(&self, limit: usize) -> Result<Vec<AuditRecord>, StoreError> {
        (**self).recent_audit(limit)
    }
    fn audit_count(&self) -> Result<usize, StoreError> {
        (**self).audit_count()
    }
    fn audit_count_by_kind(&self) -> Result<Vec<(AuditKind, usize)>, StoreError> {
        (**self).audit_count_by_kind()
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
            let _guard = s.inner.lock().unwrap();
            panic!("poison the lock on purpose");
        }));
        assert_eq!(s.user_count(), Err(StoreError::Unavailable));
        assert!(s.get_user("anyone").is_err());
    }

    #[test]
    fn audit_kind_texts_are_unique_and_round_trip() {
        let texts: Vec<&str> = AuditKind::ALL.iter().map(|k| k.as_text()).collect();
        let mut unique = texts.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), AuditKind::ALL.len());
        for kind in AuditKind::ALL {
            assert_eq!(AuditKind::from_text(kind.as_text()), Some(kind));
        }
        assert_eq!(AuditKind::from_text("LoginSucceeded"), None);
        assert_eq!(AuditKind::from_text(""), None);
    }
}
