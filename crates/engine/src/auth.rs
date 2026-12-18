use crate::admission::AdmissionGate;
use crate::kdf::{backoff, ct_eq, md5_hex, preview, KdfError, Verified};
use crate::policy::{DormantStrategy, LoginOutcome, Policy, Scope, State};
use crate::store::{AuditEvent, AuditKind, AuditRecord, MemoryStore, Store, StoreError, UserRecord};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// How many times one login may read the account and try its compare-and-swap write before giving up with
/// `Err(Unavailable)`: the first try plus three restarts after lost races.
const MAX_LOGIN_ROUNDS: usize = 4;

/// Every `Err` returned after Argon2 work began is padded with dummy verifies up to this many operations, so a
/// failing store cannot tell a correct password (which may have cost 2) from a wrong one.
const ERR_PADDED_OPS: u32 = 2;

/// The secret behind the dummy hash. Its value does not matter: the dummy hash is only ever verified to spend
/// the same Argon2 work as a real check, and the result is thrown away.
const DUMMY_SECRET: &str = "uniform-cost-placeholder";

/// The most audit events `Engine::recent_audit` returns.
pub const STATUS_AUDIT_MAX: usize = 100;

struct IpRecord {
    failures: u32,
    last_failure: u64,
    next_allowed: u64,
}

/// What `import_md5_hash` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportOutcome {
    /// A new account was created in the `Md5` state.
    Imported,
    /// An account with this name already exists; it was left exactly as it was.
    AlreadyExists,
}

#[derive(Default)]
pub struct Counts {
    pub md5: usize,
    pub wrapped: usize,
    pub migrated: usize,
    pub expired: usize,
}

/// The password migration engine.
///
/// `login` and `inspect_user` take `&self`, so one engine can serve many threads (`Engine<MemoryStore>` and
/// `Engine<SqliteStore>` are `Sync`). Import, reset and the batch jobs take `&mut self`: they are exclusive admin
/// operations.
pub struct Engine<S: Store = MemoryStore> {
    store: S,
    /// Per-IP failure counters. The lock is held only for short in-memory updates, never during Argon2 or store calls.
    ips: Mutex<BTreeMap<String, IpRecord>>,
    policy: Policy,
    /// Every Argon2 computation this engine performs (verify or hash). Crate-private; read by tests.
    argon2_ops: AtomicU64,
    /// An Argon2id hash made once at construction with the policy's parameters. Verifying it spends one real
    /// check's worth of work on paths that have no real hash to check. Never exposed. `None` only if hashing
    /// failed at construction (unreachable with valid parameters); every login past the gate then fails closed.
    dummy_hash: Option<String>,
    /// Caps the logins past the IP check; the rest are shed.
    gate: AdmissionGate,
    /// How many logins were shed by the gate.
    shed: AtomicU64,
}

/// The result of checking a password against one (state, hash) pair. It depends on nothing else, so after a lost
/// race it is reused as long as the fresh record has the same state and hash.
struct Verdict {
    state: State,
    hash: String,
    ok: bool,
    /// The new Argon2id hash of the password, at the policy's parameters: when a correct password migrates an
    /// MD5 or wrapped account, or rehashes a migrated account whose hash was made with other parameters.
    new_hash: Option<String>,
}

impl Engine {
    /// Initializes an empty password migration engine with the given policy.
    pub fn new(policy: Policy) -> Self {
        Self::with_store(policy, MemoryStore::default())
    }
}

impl<S: Store> Engine<S> {
    /// Initializes an engine that keeps its user records in the given store.
    pub fn with_store(policy: Policy, store: S) -> Self {
        let dummy_hash = policy.kdf.hash(DUMMY_SECRET).ok();
        let gate = AdmissionGate::new(policy.max_concurrent_logins);
        Self {
            store,
            ips: Mutex::new(BTreeMap::new()),
            policy,
            argon2_ops: AtomicU64::new(0),
            dummy_hash,
            gate,
            shed: AtomicU64::new(0),
        }
    }

    /// How many logins the admission gate has shed. Shed logins are not audited, so this is their only record.
    pub fn shed_count(&self) -> u64 {
        self.shed.load(Ordering::Relaxed)
    }

    /// The admission gate, for tests that hold a permit or check that every permit was given back.
    #[cfg(test)]
    pub(crate) fn gate(&self) -> &AdmissionGate {
        &self.gate
    }

    /// How many Argon2 computations this engine has performed so far (tests only; the counter is crate-private).
    #[cfg(test)]
    pub(crate) fn argon2_ops(&self) -> u64 {
        self.argon2_ops.load(Ordering::Relaxed)
    }

    /// The store, for tests that check records and audit events directly.
    #[cfg(test)]
    pub(crate) fn store(&self) -> &S {
        &self.store
    }

    /// The failure count currently recorded for an IP (0 if none), for tests.
    #[cfg(test)]
    pub(crate) fn ip_failures(&self, ip: &str) -> u32 {
        self.ips.lock().map(|ips| ips.get(ip).map_or(0, |r| r.failures)).unwrap_or(0)
    }

    /// Drops the dummy hash, as if it could not be made at construction (tests only).
    #[cfg(test)]
    pub(crate) fn without_dummy_hash(mut self) -> Self {
        self.dummy_hash = None;
        self
    }

    /// One dummy verify: the same Argon2 work as a real check, result ignored. Counted in `ops`.
    fn dummy_verify(&self, password: &str, ops: &mut u32) -> Result<(), StoreError> {
        let dummy = self.dummy_hash.as_deref().ok_or(StoreError::Unavailable)?;
        *ops += 1;
        let _ = self.kdf_check(password, dummy);
        Ok(())
    }

    /// Argon2id check through the policy's KDF. Counted only when Argon2 actually ran: an unusable stored hash
    /// is refused before any Argon2 work.
    fn kdf_check(&self, secret: &str, stored: &str) -> Result<Verified, KdfError> {
        let verified = self.policy.kdf.check(secret, stored)?;
        self.argon2_ops.fetch_add(1, Ordering::Relaxed);
        Ok(verified)
    }

    /// Argon2id hash through the policy's KDF, counted. A hashing failure (unreachable with valid parameters)
    /// is reported as `Unavailable`: nothing can be written without the hash.
    fn kdf_hash(&self, secret: &str) -> Result<String, StoreError> {
        let hash = self.policy.kdf.hash(secret).map_err(|_| StoreError::Unavailable)?;
        self.argon2_ops.fetch_add(1, Ordering::Relaxed);
        Ok(hash)
    }

    /// Loads an existing legacy MD5 hash into the database in the unmigrated `Md5` state.
    ///
    /// Exclusive admin operation: it must not run while logins are in flight, in this process or in any other
    /// process sharing the database.
    ///
    /// Never overwrites: if the name already exists, in any state, the account is not changed and the result is
    /// `AlreadyExists`. The check and the write are one atomic store call, so a concurrent import of the same name
    /// cannot slip in between.
    ///
    /// Either answer is audited in that same store call: a new account gets an `AccountImported` event (state
    /// before: none), and a refusal gets an `AccountImportRefused` event carrying the existing account's state.
    /// Under the strict audit policy, a refusal whose event cannot be stored returns `Err`. This method has no
    /// `now`, so the event's timestamp is `last_login` as given; the event id, not its timestamp, gives the true
    /// order of imports.
    pub fn import_md5_hash(&mut self, name: &str, existing_md5_hash: &str, last_login: u64) -> Result<ImportOutcome, StoreError> {
        let user = UserRecord {
            hash: existing_md5_hash.to_lowercase(),
            state: State::Md5,
            failures: 0,
            next_allowed: 0,
            last_login,
        };
        let imported = AuditEvent::new(last_login, name, None, AuditKind::AccountImported, None);
        // The store fills in the existing account's state.
        let refused = AuditEvent::new(last_login, name, None, AuditKind::AccountImportRefused, None);
        if self.store.insert_user_audited_if_absent(name, user, imported, refused)? {
            Ok(ImportOutcome::Imported)
        } else {
            Ok(ImportOutcome::AlreadyExists)
        }
    }

    /// Returns the current migration state of a given user.
    pub fn state_of(&self, name: &str) -> Result<Option<State>, StoreError> {
        Ok(self.store.get_user(name)?.map(|u| u.state))
    }

    /// Returns a copy of the stored hash of a given user (empty once expired). Tests only: outside this crate a
    /// digest can be read only through the explicit admin exports (`export_hashes`, `export_hash_slice`).
    #[cfg(test)]
    pub(crate) fn hash_of(&self, name: &str) -> Result<Option<String>, StoreError> {
        Ok(self.store.get_user(name)?.map(|u| u.hash))
    }

    /// Returns a display form of the user's stored hash that shows no digest character (see `kdf::preview`).
    pub fn hash_preview(&self, name: &str) -> Result<Option<String>, StoreError> {
        Ok(self.store.get_user(name)?.map(|u| preview(&u.hash)))
    }

    /// Returns the total number of accounts.
    pub fn user_count(&self) -> Result<usize, StoreError> {
        self.store.user_count()
    }

    /// Lists the usernames currently in the given migration state, in sorted order.
    pub fn usernames_in_state(&self, state: State) -> Result<Vec<String>, StoreError> {
        self.store.names_in_state(state)
    }

    /// Counts how many accounts are currently in each migration state.
    pub fn counts(&self) -> Result<Counts, StoreError> {
        Ok(Counts {
            md5: self.store.count_in_state(State::Md5)?,
            wrapped: self.store.count_in_state(State::WrappedMd5)?,
            migrated: self.store.count_in_state(State::Migrated)?,
            expired: self.store.count_in_state(State::Expired)?,
        })
    }

    // ---------- Read-only status (for the HTTP status page) ----------
    // None of these writes, takes the IP lock, touches the admission gate or runs Argon2.

    /// The newest audit events, oldest first: at most `limit`, and never more than `STATUS_AUDIT_MAX`.
    pub fn recent_audit(&self, limit: usize) -> Result<Vec<AuditRecord>, StoreError> {
        self.store.recent_audit(limit.min(STATUS_AUDIT_MAX))
    }

    /// The total number of stored audit events.
    pub fn audit_count(&self) -> Result<usize, StoreError> {
        self.store.audit_count()
    }

    /// The stored audit events per kind: all 13 kinds in `AuditKind::ALL` order, zeros included.
    pub fn audit_count_by_kind(&self) -> Result<Vec<(AuditKind, usize)>, StoreError> {
        self.store.audit_count_by_kind()
    }

    /// How many logins hold an admission permit right now.
    pub fn admission_in_flight(&self) -> usize {
        self.gate.in_flight()
    }

    /// The most logins that can hold an admission permit at once.
    pub fn admission_capacity(&self) -> usize {
        self.gate.capacity()
    }

    /// Returns when the IP may try again, if it is blocked now. Forgets failures once the window has passed.
    /// A poisoned lock is reported as `Unavailable` (nothing has been done yet at this point).
    fn ip_blocked_until(&self, ip: &str, now: u64) -> Result<Option<u64>, StoreError> {
        let mut ips = self.ips.lock().map_err(|_| StoreError::Unavailable)?;
        if let Some(rec) = ips.get_mut(ip) {
            if now.saturating_sub(rec.last_failure) > self.policy.ip_window_secs {
                rec.failures = 0;
                rec.next_allowed = 0;
            }
            if now < rec.next_allowed {
                return Ok(Some(rec.next_allowed));
            }
        }
        Ok(None)
    }

    /// Tracks failed login attempts per IP address and applies backoff after free attempts.
    ///
    /// Called only after the attempt's audit event (and record change) are stored. A poisoned lock is recovered
    /// rather than reported: the write has already committed, and the map holds only plain counters.
    fn record_ip_failure(&self, ip: &str, now: u64) -> u64 {
        let window = self.policy.ip_window_secs;
        let free = self.policy.ip_free_failures;
        let cap = self.policy.max_delay_secs;
        let mut ips = self.ips.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let rec = ips.entry(ip.to_string()).or_insert(IpRecord { failures: 0, last_failure: 0, next_allowed: 0 });
        if now.saturating_sub(rec.last_failure) > window {
            rec.failures = 0;
        }
        rec.failures += 1;
        rec.last_failure = now;
        if rec.failures > free {
            rec.next_allowed = now + backoff(rec.failures - free, cap);
        }
        rec.next_allowed
    }

    /// Checks a password against one (state, hash) pair, and computes the new hash when a correct password
    /// migrates the account (MD5 or wrapped) or its migrated hash needs a rehash (other parameters than the policy).
    ///
    /// Costs one Argon2 operation, or two in these cases: a correct password on a wrapped account (verify, then
    /// the migration hash); a correct password on a migrated account that needs a rehash (verify, then the new
    /// hash); and, rule R4, a wrong password on such a stale migrated account (verify, then one dummy verify at
    /// the policy's parameters). An MD5 check is not Argon2, so a wrong MD5 password spends a dummy verify instead.
    ///
    /// A stored hash that is not usable (malformed, or parameters over `STORED_HASH_LIMITS`) is never run: one
    /// dummy verify is spent instead and the record is reported `Err(Corrupt)`, which `login` pads to 2 operations.
    fn verify(&self, password: &str, user: &UserRecord, ops: &mut u32) -> Result<Verdict, StoreError> {
        let ok = match user.state {
            State::Md5 => {
                let ok = ct_eq(&md5_hex(password), &user.hash);
                if !ok {
                    self.dummy_verify(password, ops)?;
                }
                ok
            }
            State::WrappedMd5 => self.verify_stored(&md5_hex(password), password, &user.hash, ops)?.ok,
            State::Migrated => {
                let verified = self.verify_stored(password, password, &user.hash, ops)?;
                if verified.needs_rehash && !verified.ok {
                    // R4: a stale (often cheaper) hash must not answer a wrong guess faster than an unknown user,
                    // whose dummy verify runs at the policy's parameters.
                    self.dummy_verify(password, ops)?;
                }
                return self.with_new_hash(password, user, verified.ok, verified.ok && verified.needs_rehash, ops);
            }
            State::Expired => false,
        };
        self.with_new_hash(password, user, ok, ok && user.state != State::Migrated, ops)
    }

    /// Finishes a verdict: hashes the password at the policy's parameters when `rehash` is set (counted in `ops`).
    fn with_new_hash(&self, password: &str, user: &UserRecord, ok: bool, rehash: bool, ops: &mut u32) -> Result<Verdict, StoreError> {
        let new_hash = if rehash {
            *ops += 1;
            Some(self.kdf_hash(password)?)
        } else {
            None
        };
        Ok(Verdict { state: user.state, hash: user.hash.clone(), ok, new_hash })
    }

    /// One Argon2 check of `secret` against a stored hash, counted in `ops`. An unusable stored hash costs one
    /// dummy verify instead (keyed by `password`) and is `Err(Corrupt)`; it is never rehashed.
    fn verify_stored(&self, secret: &str, password: &str, stored: &str, ops: &mut u32) -> Result<Verified, StoreError> {
        match self.kdf_check(secret, stored) {
            Ok(verified) => {
                *ops += 1;
                Ok(verified)
            }
            Err(_) => {
                self.dummy_verify(password, ops)?;
                Err(StoreError::Corrupt)
            }
        }
    }

    /// Authenticates a user, enforces per-IP/per-account throttling, and silently upgrades hashes to Argon2id on success.
    ///
    /// A store failure is returned as `Err`, never as a login outcome. It fails closed: nothing is counted
    /// against the account or the IP, and no success or migration is reported.
    ///
    /// Every answer writes one audit event, together with the record change if there is one. The audit policy
    /// is strict: if the event cannot be stored, the login returns `Err` and nothing changes or is counted.
    ///
    /// Safe to call from many threads at once. Every record write is a compare-and-swap against the record this
    /// call read, so it never overwrites a change it did not see. On a lost race nothing is written or audited and
    /// the call starts again from the read, keeping its password check while the account's state and hash are
    /// unchanged. After `MAX_LOGIN_ROUNDS` lost races it returns `Err(Unavailable)`, with nothing counted.
    ///
    /// Load shedding: right after the IP check, the login must get a permit from the admission gate (capacity
    /// `Policy::with_max_concurrent_logins`, default 16). If none is free it returns `Overloaded` at once, without
    /// waiting, any store access or any Argon2 work, and only `shed_count` records it. **Shed logins are the one
    /// deliberate exception to "every answer is audited"**: auditing them would make a shed request as costly as
    /// the load it is meant to refuse.
    ///
    /// IP accounting: every denied answer about an account charges the IP exactly like an unknown username does
    /// (a wrong password, an account in backoff, and an expired account, both when this login expires it and
    /// afterwards), always after its event is stored; a store error charges nothing. So how soon an IP gets
    /// throttled does not reveal whether a name exists. The trade-off: a real user who keeps retrying a locked
    /// or expired account throttles their own IP (and so everyone behind a shared address), just as repeated
    /// typos of a username already did.
    ///
    /// Rehash on login: a correct password on a migrated account whose hash was made with other parameters than
    /// the policy's (`kdf::Verified::needs_rehash`) gets a new hash at the policy's parameters, written in the
    /// same compare-and-swap as the counter reset and audited as `LoginRehashed` instead of `LoginSucceeded`. The
    /// answer is still `Success { migrated_now: false, from: Migrated }`. A wrong password, a hash already at the
    /// policy's parameters, an MD5 or wrapped account (they migrate instead) and an unusable hash never rehash.
    /// After a lost race the hash has changed, so the password is checked again against the new hash.
    ///
    /// Uniform cost: every attempt that gets a permit performs exactly one Argon2 operation before answering,
    /// whatever the path (unknown user, throttled or expired account, wrong or right password), using a dummy
    /// hash at the policy's current parameters where there is no real one. The exceptions cost 2: a correct
    /// password on a wrapped account (verify, then the migration hash) or on a stale migrated account (verify,
    /// then the rehash), which the `Success` answer reveals anyway; and (R4) a wrong password on a stale migrated
    /// account (verify, then one dummy). Every `Err` returned after Argon2 work began is padded to 2 operations,
    /// so a failing store gives the same answer at the same cost on every path. Lost races add one operation
    /// per re-verification.
    ///
    /// For stale migrated accounts the guarantee is about time, not the count: a wrong guess is never faster
    /// than an unknown user's answer (its extra dummy verify alone costs as much). It can be slower by the cost
    /// of verifying the stale hash, which depends on that hash's old parameters, so timing can reveal that an
    /// account still has an old-parameter hash (never whether a password was right). Wrapped hashes made with
    /// old parameters are not padded this way (see the Step 3D notes).
    ///
    /// A stored hash that is malformed or names parameters over `kdf::STORED_HASH_LIMITS` is never run (a
    /// planted hash could otherwise cost terabytes of memory or hours of CPU): the login returns `Err(Corrupt)`
    /// after 2 dummy operations, with nothing counted against the account or the IP.
    pub fn login(&self, name: &str, password: &str, ip: &str, now: u64) -> Result<LoginOutcome, StoreError> {
        // 1) Check per-IP rate limit
        if let Some(retry_at) = self.ip_blocked_until(ip, now)? {
            self.store.append_audit(AuditEvent::new(now, name, Some(ip), AuditKind::LoginBlockedIpThrottle, None))?;
            return Ok(LoginOutcome::Throttled { scope: Scope::Ip, retry_at });
        }

        // 2) Admission: never waits. The permit is held until this function returns, on every path.
        let Some(_permit) = self.gate.try_acquire() else {
            self.shed.fetch_add(1, Ordering::Relaxed);
            return Ok(LoginOutcome::Overloaded { retry_at: now.saturating_add(1) });
        };

        // Without a dummy hash the uniform cost cannot be kept, so every login fails closed (unreachable with
        // valid parameters: see `dummy_hash`).
        if self.dummy_hash.is_none() {
            return Err(StoreError::Unavailable);
        }

        // 3) Read, decide and write, again from a fresh read after each lost race
        let mut ops = 0u32;
        let result = self.login_rounds(name, password, ip, now, &mut ops);
        if result.is_err() && ops > 0 {
            while ops < ERR_PADDED_OPS {
                if self.dummy_verify(password, &mut ops).is_err() {
                    break;
                }
            }
        }
        result
    }

    /// Up to `MAX_LOGIN_ROUNDS` read-decide-write rounds. `ops` counts this attempt's Argon2 operations.
    fn login_rounds(&self, name: &str, password: &str, ip: &str, now: u64, ops: &mut u32) -> Result<LoginOutcome, StoreError> {
        let mut cached: Option<Verdict> = None;
        for _ in 0..MAX_LOGIN_ROUNDS {
            if let Some(outcome) = self.login_round(name, password, ip, now, &mut cached, ops)? {
                return Ok(outcome);
            }
        }
        Err(StoreError::Unavailable)
    }

    /// One read-decide-write round of `login`. Returns `None` when its compare-and-swap lost a race.
    fn login_round(
        &self,
        name: &str,
        password: &str,
        ip: &str,
        now: u64,
        cached: &mut Option<Verdict>,
        ops: &mut u32,
    ) -> Result<Option<LoginOutcome>, StoreError> {
        let event = |kind: AuditKind, state: Option<State>| AuditEvent::new(now, name, Some(ip), kind, state);

        // Reject unknown usernames while still counting against the IP (only once the event is stored)
        let Some(user) = self.store.get_user(name)? else {
            if *ops == 0 {
                self.dummy_verify(password, ops)?;
            }
            self.store.append_audit(event(AuditKind::LoginUnknownUser, None))?;
            let retry_at = self.record_ip_failure(ip, now).max(now);
            return Ok(Some(LoginOutcome::InvalidCredentials { retry_at }));
        };

        // Per-account escalating delay, checked on every fresh read
        if now < user.next_allowed {
            if *ops == 0 {
                self.dummy_verify(password, ops)?;
            }
            self.store.append_audit(event(AuditKind::LoginBlockedAccountThrottle, Some(user.state)))?;
            // Charged like an unknown user, so the IP throttle does not reveal that this name exists.
            self.record_ip_failure(ip, now);
            return Ok(Some(LoginOutcome::Throttled { scope: Scope::Account, retry_at: user.next_allowed }));
        }

        // Option A: expire legacy MD5 hashes once the migration deadline passes
        if self.policy.strategy == DormantStrategy::Expire && user.state == State::Md5 && now >= self.policy.migration_deadline {
            if *ops == 0 {
                self.dummy_verify(password, ops)?;
            }
            let mut expired = user.clone();
            expired.hash.clear();
            expired.state = State::Expired;
            let won = self.store.put_user_audited_if_unchanged(
                name,
                &user,
                expired,
                event(AuditKind::LoginBlockedExpired, Some(State::Md5)),
            )?;
            if !won {
                return Ok(None);
            }
            // Charged like an unknown user (only once the write and its event are stored).
            self.record_ip_failure(ip, now);
            return Ok(Some(LoginOutcome::PasswordResetRequired));
        }
        if user.state == State::Expired {
            if *ops == 0 {
                self.dummy_verify(password, ops)?;
            }
            self.store.append_audit(event(AuditKind::LoginBlockedExpired, Some(State::Expired)))?;
            // Charged like an unknown user, so the IP throttle does not reveal that this name exists.
            self.record_ip_failure(ip, now);
            return Ok(Some(LoginOutcome::PasswordResetRequired));
        }

        // Verify credentials, reusing an earlier result while (state, hash) are unchanged
        let reuse = matches!(cached, Some(v) if v.state == user.state && v.hash == user.hash);
        if !reuse {
            *cached = Some(self.verify(password, &user, ops)?);
        }
        let Some(verdict) = cached.as_ref() else {
            return Err(StoreError::Unavailable);
        };

        let mut new = user.clone();
        // Never upgrade on a failed guess; apply exponential backoff instead
        if !verdict.ok {
            new.failures += 1;
            let acct_next = now + backoff(new.failures, self.policy.max_delay_secs);
            new.next_allowed = acct_next;
            let ev = event(AuditKind::LoginBadPassword, Some(user.state));
            if !self.store.put_user_audited_if_unchanged(name, &user, new, ev)? {
                return Ok(None);
            }
            let ip_next = self.record_ip_failure(ip, now);
            return Ok(Some(LoginOutcome::InvalidCredentials { retry_at: acct_next.max(ip_next) }));
        }

        // On valid login, reset counters and silently rehash into direct Argon2id
        let from = user.state;
        new.failures = 0;
        new.next_allowed = 0;
        new.last_login = now;
        let migrated_now = verdict.new_hash.is_some() && from != State::Migrated;
        let rehashed = verdict.new_hash.is_some() && from == State::Migrated;
        if let Some(hash) = &verdict.new_hash {
            new.hash = hash.clone();
            new.state = State::Migrated;
        }
        let kind = if migrated_now {
            AuditKind::LoginMigrated
        } else if rehashed {
            AuditKind::LoginRehashed
        } else {
            AuditKind::LoginSucceeded
        };
        if !self.store.put_user_audited_if_unchanged(name, &user, new, event(kind, Some(from)))? {
            return Ok(None);
        }
        Ok(Some(LoginOutcome::Success { migrated_now, from }))
    }

    /// Resets an expired or forgotten password directly into a fresh Argon2id hash.
    /// Writes a `PasswordReset` audit event (no IP) with the record; an unknown name writes nothing.
    ///
    /// Exclusive admin operation: it must not run while logins are in flight, in this process or in any other
    /// process sharing the database. Its write is unconditional on purpose: the reset wins.
    pub fn reset_password(&mut self, name: &str, new_password: &str, now: u64) -> Result<bool, StoreError> {
        match self.store.get_user(name)? {
            None => Ok(false),
            Some(mut u) => {
                let before = u.state;
                u.hash = self.kdf_hash(new_password)?;
                u.state = State::Migrated;
                u.failures = 0;
                u.next_allowed = 0;
                u.last_login = now;
                self.store.put_user_audited(name, u, AuditEvent::new(now, name, None, AuditKind::PasswordReset, Some(before)))?;
                Ok(true)
            }
        }
    }

    /// Option A batch job: purges all remaining unmigrated MD5 hashes after the deadline.
    /// All changes and their `DormantExpired` audit events are written in one batch, so a store failure leaves
    /// every account as it was and writes no event.
    ///
    /// Exclusive admin operation: it must not run while logins are in flight, in this process or in any other
    /// process sharing the database (its batch write is unconditional).
    pub fn expire_dormant(&mut self, now: u64) -> Result<usize, StoreError> {
        if now < self.policy.migration_deadline {
            return Ok(0);
        }
        let mut batch = Vec::new();
        let mut events = Vec::new();
        for name in self.store.names_in_state(State::Md5)? {
            if let Some(mut u) = self.store.get_user(&name)? {
                events.push(AuditEvent::new(now, &name, None, AuditKind::DormantExpired, Some(u.state)));
                u.hash.clear();
                u.state = State::Expired;
                batch.push((name, u));
            }
        }
        let n = batch.len();
        self.store.put_users_audited(batch, events)?;
        Ok(n)
    }

    /// Option B batch job: wraps inactive MD5 hashes as Argon2id(MD5(password)) at rest.
    /// All changes and their `DormantWrapped` audit events are written in one batch, so a store failure leaves
    /// every account as it was and writes no event.
    ///
    /// Exclusive admin operation: it must not run while logins are in flight, in this process or in any other
    /// process sharing the database (its batch write is unconditional).
    pub fn wrap_dormant_users(&mut self, now: u64, dormant_after_secs: u64) -> Result<usize, StoreError> {
        let mut batch = Vec::new();
        let mut events = Vec::new();
        for name in self.store.names_in_state(State::Md5)? {
            let Some(mut u) = self.store.get_user(&name)? else { continue };
            if now.saturating_sub(u.last_login) >= dormant_after_secs {
                events.push(AuditEvent::new(now, &name, None, AuditKind::DormantWrapped, Some(u.state)));
                let wrapped = self.kdf_hash(&u.hash)?;
                u.hash = wrapped;
                u.state = State::WrappedMd5;
                batch.push((name, u));
            }
        }
        let n = batch.len();
        self.store.put_users_audited(batch, events)?;
        Ok(n)
    }

    /// Returns the stored hashes of the named users that exist, in the order given, for the cracking demo.
    ///
    /// Exclusive admin operation: it takes `&mut self`, so it cannot be reached through the shared `&Engine` that
    /// serves logins. It and `export_hash_slice` are the only ways to read a full digest from outside this crate.
    pub fn export_hashes(&mut self, names: &[String]) -> Result<Vec<(String, String)>, StoreError> {
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            if let Some(u) = self.store.get_user(name)? {
                out.push((name.clone(), u.hash));
            }
        }
        Ok(out)
    }

    /// Exports sample `username:hash` slices formatted for hashcat and John the Ripper.
    ///
    /// Exclusive admin operation (`&mut self`), like `export_hashes`: it prints full digests.
    pub fn export_hash_slice(&mut self, count: usize) -> Result<(), StoreError> {
        let sections = [
            (State::Md5, "MD5 (unsalted)  | hashcat -m 0 --username | john --format=raw-md5"),
            (State::WrappedMd5, "Argon2id(MD5(pw)) wrapped | candidates must be MD5 hex strings"),
            (State::Migrated, "Argon2id PHC | john --format=argon2"),
        ];
        for (state, title) in sections {
            println!("# {}", title);
            let mut shown = 0;
            for name in self.store.names_in_state(state)?.into_iter().take(count) {
                if let Some(u) = self.store.get_user(&name)? {
                    println!("{}:{}", name, u.hash);
                    shown += 1;
                }
            }
            if shown == 0 {
                println!("# (none in this state)");
            }
        }
        Ok(())
    }

    /// Displays a user's stored state before and after attempting a live login.
    pub fn inspect_user(&self, name: &str, probe: &str, ip: &str, now: u64) -> Result<(), StoreError> {
        match self.store.get_user(name)? {
            None => {
                println!("  [inspect] {}: not found", name);
                return Ok(());
            }
            Some(u) => println!("  [inspect] {} state={} hash={}", name, u.state.label(), preview(&u.hash)),
        }
        let out = self.login(name, probe, ip, now)?;
        println!("            login(t={}, ip={}) -> {:?}", now, ip, out);
        println!("            notice: {}", out.notice(now));
        if let Some(u) = self.store.get_user(name)? {
            println!("            state after = {}", u.state.label());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::SIM_FAST;

    const DEADLINE: u64 = 100_000;
    const PW: &str = "right-pw";
    const IP: &str = "10.0.0.1";

    /// Builds an engine whose listed accounts all start as MD5 of `PW`, last seen at t=0.
    fn engine_with(strategy: DormantStrategy, names: &[&str]) -> Engine {
        let mut e = Engine::new(Policy::new(SIM_FAST, strategy, DEADLINE));
        for name in names {
            e.import_md5_hash(name, &md5_hex(PW), 0).unwrap();
        }
        e
    }

    fn hash(e: &Engine, name: &str) -> String {
        e.store.get_user(name).unwrap().unwrap().hash
    }

    fn is_migrating_success(out: LoginOutcome, expected_from: State) -> bool {
        out == LoginOutcome::Success { migrated_now: true, from: expected_from }
    }

    // ---------- a) correct password on an md5 account ----------
    #[test]
    fn correct_password_migrates_md5_account() {
        let e = engine_with(DormantStrategy::Wrap, &["alice"]);
        assert!(is_migrating_success(e.login("alice", PW, IP, 100).unwrap(), State::Md5));
        assert_eq!(e.state_of("alice").unwrap(), Some(State::Migrated));
        assert!(hash(&e, "alice").starts_with("$argon2id$"));
        assert!(!hash(&e, "alice").contains(&md5_hex(PW)));
        // The new hash is of the password itself, not of its MD5.
        assert!(SIM_FAST.verify(PW, &hash(&e, "alice")));
    }

    #[test]
    fn second_login_does_not_rehash() {
        let e = engine_with(DormantStrategy::Wrap, &["alice"]);
        e.login("alice", PW, IP, 100).unwrap();
        let before = hash(&e, "alice");
        let out = e.login("alice", PW, IP, 101).unwrap();
        assert_eq!(out, LoginOutcome::Success { migrated_now: false, from: State::Migrated });
        assert_eq!(hash(&e, "alice"), before);
    }

    // ---------- b) wrong password never migrates ----------
    #[test]
    fn wrong_password_never_migrates() {
        let e = engine_with(DormantStrategy::Wrap, &["alice"]);
        let out = e.login("alice", "wrong", IP, 100).unwrap();
        assert_eq!(out, LoginOutcome::InvalidCredentials { retry_at: 102 });
        assert_eq!(e.state_of("alice").unwrap(), Some(State::Md5));
        assert_eq!(hash(&e, "alice"), md5_hex(PW));
    }

    // ---------- c) per-account backoff ----------
    #[test]
    fn account_backoff_blocks_even_the_right_password_until_retry_at() {
        let e = engine_with(DormantStrategy::Wrap, &["alice"]);
        assert_eq!(e.login("alice", "wrong", IP, 100).unwrap(), LoginOutcome::InvalidCredentials { retry_at: 102 });
        let blocked = LoginOutcome::Throttled { scope: Scope::Account, retry_at: 102 };
        assert_eq!(e.login("alice", PW, IP, 100).unwrap(), blocked);
        assert_eq!(e.login("alice", PW, IP, 101).unwrap(), blocked);
        assert!(is_migrating_success(e.login("alice", PW, IP, 102).unwrap(), State::Md5));
    }

    #[test]
    fn account_backoff_doubles_and_success_resets_it() {
        let e = engine_with(DormantStrategy::Wrap, &["alice"]);
        assert_eq!(e.login("alice", "wrong", IP, 100).unwrap(), LoginOutcome::InvalidCredentials { retry_at: 102 });
        assert_eq!(e.login("alice", "wrong", IP, 102).unwrap(), LoginOutcome::InvalidCredentials { retry_at: 106 });
        assert_eq!(e.store.get_user("alice").unwrap().unwrap().failures, 2);
        e.login("alice", PW, IP, 106).unwrap();
        assert_eq!(e.store.get_user("alice").unwrap().unwrap().failures, 0);
        assert_eq!(e.store.get_user("alice").unwrap().unwrap().next_allowed, 0);
        // The next failure starts again from the 2 second delay.
        assert_eq!(e.login("alice", "wrong", IP, 200).unwrap(), LoginOutcome::InvalidCredentials { retry_at: 202 });
    }

    #[test]
    fn account_throttled_attempts_are_not_counted_as_failures() {
        let e = engine_with(DormantStrategy::Wrap, &["alice"]);
        e.login("alice", "wrong", IP, 100).unwrap();
        // Each account-throttled answer charges the IP like an unknown user; after 5 free failures the IP is blocked.
        for i in 0..10 {
            let expected = if i < 5 { Scope::Account } else { Scope::Ip };
            assert!(matches!(e.login("alice", "wrong", IP, 101).unwrap(), LoginOutcome::Throttled { scope, .. } if scope == expected), "{i}");
        }
        assert_eq!(e.store.get_user("alice").unwrap().unwrap().failures, 1);
        assert_eq!(e.ips.lock().unwrap()[IP].failures, 6);
    }

    // ---------- d) unknown usernames ----------
    #[test]
    fn unknown_username_is_invalid_and_counts_against_the_ip() {
        let e = engine_with(DormantStrategy::Wrap, &[]);
        assert!(matches!(e.login("ghost", PW, IP, 100).unwrap(), LoginOutcome::InvalidCredentials { .. }));
        assert_eq!(e.ips.lock().unwrap()[IP].failures, 1);
        assert_eq!(e.state_of("ghost").unwrap(), None);
    }

    /// Surprising: the retry_at value tells a caller whether the username exists.
    #[test]
    fn retry_at_differs_between_unknown_and_known_usernames() {
        let e = engine_with(DormantStrategy::Wrap, &["alice"]);
        assert_eq!(e.login("ghost", "wrong", "10.0.0.1", 100).unwrap(), LoginOutcome::InvalidCredentials { retry_at: 100 });
        assert_eq!(e.login("alice", "wrong", "10.0.0.2", 100).unwrap(), LoginOutcome::InvalidCredentials { retry_at: 102 });
    }

    // ---------- e) per-IP throttle ----------
    /// Surprising: with 5 free failures, the 6th attempt is still evaluated and only the 7th is throttled.
    #[test]
    fn ip_is_throttled_after_the_sixth_failure() {
        let names = ["u1", "u2", "u3", "u4", "u5", "u6", "u7"];
        let e = engine_with(DormantStrategy::Wrap, &names);
        for name in &names[..6] {
            assert_eq!(e.login(name, "wrong", IP, 100).unwrap(), LoginOutcome::InvalidCredentials { retry_at: 102 });
        }
        // Even a correct password is refused from this IP, while another IP is unaffected.
        assert_eq!(e.login("u7", PW, IP, 100).unwrap(), LoginOutcome::Throttled { scope: Scope::Ip, retry_at: 102 });
        assert!(is_migrating_success(e.login("u7", PW, "10.0.0.2", 100).unwrap(), State::Md5));
    }

    #[test]
    fn sixth_attempt_with_correct_password_still_succeeds() {
        let names = ["u1", "u2", "u3", "u4", "u5", "u6"];
        let e = engine_with(DormantStrategy::Wrap, &names);
        for name in &names[..5] {
            e.login(name, "wrong", IP, 100).unwrap();
        }
        assert!(is_migrating_success(e.login("u6", PW, IP, 100).unwrap(), State::Md5));
    }

    /// The block itself lifts at retry_at; the failure count survives until the window passes.
    #[test]
    fn ip_block_lifts_at_retry_at_but_keeps_escalating_within_the_window() {
        let e = engine_with(DormantStrategy::Wrap, &[]);
        for i in 0..6 {
            e.login(&format!("ghost{}", i), "wrong", IP, 100).unwrap();
        }
        assert_eq!(e.login("ghost6", "wrong", IP, 102).unwrap(), LoginOutcome::InvalidCredentials { retry_at: 106 });
        assert!(matches!(e.login("ghost7", "wrong", IP, 105).unwrap(), LoginOutcome::Throttled { scope: Scope::Ip, .. }));
    }

    #[test]
    fn ip_failures_are_forgotten_after_the_window() {
        let e = engine_with(DormantStrategy::Wrap, &["alice"]);
        for i in 0..6 {
            e.login(&format!("ghost{}", i), "wrong", IP, 100).unwrap();
        }
        let after_window = 100 + e.policy.ip_window_secs + 1;
        e.login("ghost6", "wrong", IP, after_window).unwrap();
        assert_eq!(e.ips.lock().unwrap()[IP].failures, 1);
        assert!(is_migrating_success(e.login("alice", PW, IP, after_window).unwrap(), State::Md5));
    }

    /// Surprising: unlike the account counter, the IP counter is not cleared by a successful login.
    #[test]
    fn successful_login_does_not_reset_ip_failures() {
        let e = engine_with(DormantStrategy::Wrap, &["alice"]);
        e.login("ghost", "wrong", IP, 100).unwrap();
        e.login("alice", PW, IP, 101).unwrap();
        assert_eq!(e.ips.lock().unwrap()[IP].failures, 1);
    }

    // ---------- f) expire strategy ----------
    #[test]
    fn expire_strategy_still_migrates_just_before_the_deadline() {
        let e = engine_with(DormantStrategy::Expire, &["alice"]);
        assert!(is_migrating_success(e.login("alice", PW, IP, DEADLINE - 1).unwrap(), State::Md5));
    }

    #[test]
    fn expire_strategy_requires_reset_at_the_deadline() {
        let e = engine_with(DormantStrategy::Expire, &["alice"]);
        assert_eq!(e.login("alice", PW, IP, DEADLINE).unwrap(), LoginOutcome::PasswordResetRequired);
        assert_eq!(e.state_of("alice").unwrap(), Some(State::Expired));
        assert_eq!(hash(&e, "alice"), "");
    }

    #[test]
    fn reset_password_migrates_an_expired_account() {
        let mut e = engine_with(DormantStrategy::Expire, &["alice"]);
        e.login("alice", PW, IP, DEADLINE).unwrap();
        assert!(e.reset_password("alice", "new-pw", DEADLINE + 1).unwrap());
        assert_eq!(e.state_of("alice").unwrap(), Some(State::Migrated));
        assert!(matches!(e.login("alice", PW, IP, DEADLINE + 2).unwrap(), LoginOutcome::InvalidCredentials { .. }));
        let out = e.login("alice", "new-pw", IP, DEADLINE + 4).unwrap();
        assert_eq!(out, LoginOutcome::Success { migrated_now: false, from: State::Migrated });
        assert!(!e.reset_password("ghost", "new-pw", DEADLINE + 5).unwrap());
    }

    /// Surprising: an expired account answers PasswordResetRequired to any password, and no failure is counted.
    #[test]
    fn expired_account_is_revealed_without_the_right_password() {
        let e = engine_with(DormantStrategy::Expire, &["alice"]);
        assert_eq!(e.login("alice", "wrong", IP, DEADLINE).unwrap(), LoginOutcome::PasswordResetRequired);
        assert_eq!(e.ips.lock().unwrap()[IP].failures, 1);
    }

    // ---------- g) expire_dormant ----------
    #[test]
    fn expire_dormant_does_nothing_before_the_deadline() {
        let mut e = engine_with(DormantStrategy::Expire, &["alice", "bob"]);
        assert_eq!(e.expire_dormant(DEADLINE - 1).unwrap(), 0);
        assert_eq!(e.counts().unwrap().md5, 2);
        assert_eq!(hash(&e, "alice"), md5_hex(PW));
    }

    #[test]
    fn expire_dormant_expires_only_remaining_md5_accounts() {
        let mut e = engine_with(DormantStrategy::Expire, &["alice", "bob", "carol"]);
        e.login("alice", PW, IP, 100).unwrap();
        assert_eq!(e.expire_dormant(DEADLINE).unwrap(), 2);
        assert_eq!(e.state_of("alice").unwrap(), Some(State::Migrated));
        for name in ["bob", "carol"] {
            assert_eq!(e.state_of(name).unwrap(), Some(State::Expired));
            assert_eq!(hash(&e, name), "");
        }
        assert_eq!(e.expire_dormant(DEADLINE).unwrap(), 0);
    }

    // ---------- h) wrap strategy ----------
    #[test]
    fn wrap_only_touches_accounts_dormant_long_enough() {
        let mut e = engine_with(DormantStrategy::Wrap, &["dormant"]);
        e.import_md5_hash("recent", &md5_hex(PW), 501).unwrap();
        assert_eq!(e.wrap_dormant_users(1_000, 500).unwrap(), 1);
        assert_eq!(e.state_of("dormant").unwrap(), Some(State::WrappedMd5));
        assert!(hash(&e, "dormant").starts_with("$argon2id$"));
        assert!(SIM_FAST.verify(&md5_hex(PW), &hash(&e, "dormant")));
        assert_eq!(e.state_of("recent").unwrap(), Some(State::Md5));
        assert_eq!(hash(&e, "recent"), md5_hex(PW));
        // Exactly 500 seconds of inactivity is enough.
        assert_eq!(e.wrap_dormant_users(1_001, 500).unwrap(), 1);
    }

    #[test]
    fn correct_login_unwraps_to_a_direct_argon2id_hash() {
        let mut e = engine_with(DormantStrategy::Wrap, &["alice"]);
        e.wrap_dormant_users(1_000, 500).unwrap();
        assert!(is_migrating_success(e.login("alice", PW, IP, 1_001).unwrap(), State::WrappedMd5));
        assert_eq!(e.state_of("alice").unwrap(), Some(State::Migrated));
        assert!(SIM_FAST.verify(PW, &hash(&e, "alice")));
        assert!(!SIM_FAST.verify(&md5_hex(PW), &hash(&e, "alice")));
    }

    #[test]
    fn wrong_password_does_not_convert_a_wrapped_account() {
        let mut e = engine_with(DormantStrategy::Wrap, &["alice"]);
        e.wrap_dormant_users(1_000, 500).unwrap();
        let before = hash(&e, "alice");
        assert!(matches!(e.login("alice", "wrong", IP, 1_001).unwrap(), LoginOutcome::InvalidCredentials { .. }));
        assert_eq!(e.state_of("alice").unwrap(), Some(State::WrappedMd5));
        assert_eq!(hash(&e, "alice"), before);
    }

    // ---------- i) counts ----------
    #[test]
    fn counts_match_states_after_mixed_operations() {
        let mut e = engine_with(DormantStrategy::Wrap, &["active", "dormant"]);
        e.import_md5_hash("recent1", &md5_hex(PW), DEADLINE - 10).unwrap();
        e.import_md5_hash("recent2", &md5_hex(PW), DEADLINE - 10).unwrap();
        e.login("active", PW, IP, 100).unwrap();
        e.login("recent1", "wrong", IP, 100).unwrap();
        e.wrap_dormant_users(DEADLINE, 500).unwrap();
        let c = e.counts().unwrap();
        assert_eq!((c.md5, c.wrapped, c.migrated, c.expired), (2, 1, 1, 0));
        // Surprising: both batch jobs run whatever strategy the policy selected.
        assert_eq!(e.expire_dormant(DEADLINE).unwrap(), 2);
        e.reset_password("recent2", "new-pw", DEADLINE).unwrap();
        e.import_md5_hash("late", &md5_hex(PW), DEADLINE).unwrap();
        let c = e.counts().unwrap();
        assert_eq!((c.md5, c.wrapped, c.migrated, c.expired), (1, 1, 2, 1));
    }

    // ---------- import ----------
    /// Importing an existing username is refused and leaves the account as it was.
    #[test]
    fn reimport_does_not_downgrade_a_migrated_account() {
        let mut e = engine_with(DormantStrategy::Wrap, &["alice"]);
        e.login("alice", PW, IP, 100).unwrap();
        let events_before = e.store.audit_count().unwrap();
        assert_eq!(e.import_md5_hash("alice", &md5_hex("other"), 200).unwrap(), ImportOutcome::AlreadyExists);
        assert_eq!(e.state_of("alice").unwrap(), Some(State::Migrated));
        assert!(SIM_FAST.verify(PW, &hash(&e, "alice")));
        assert_eq!(e.store.audit_count().unwrap(), events_before + 1);
        assert_eq!(events(&e)[events_before], ev(200, "alice", None, AuditKind::AccountImportRefused, Some(State::Migrated)));
    }

    // ---------- store failures (test-only store double) ----------
    use std::cell::Cell;

    /// Wraps a MemoryStore. Reads, single writes and batch writes can each be made to fail on their own.
    /// `fail_writes` fails every single write (record or audit), like a store that cannot write at all;
    /// `fail_audit` fails only the audit part of the audited methods. Plain `put_user`/`put_users` calls are
    /// counted, to prove the engine never writes without an audit event.
    #[derive(Default)]
    struct FailingStore {
        inner: MemoryStore,
        fail_reads: Cell<bool>,
        fail_writes: Cell<bool>,
        fail_batch: Cell<bool>,
        fail_audit: Cell<bool>,
        unaudited_writes: Cell<usize>,
    }

    fn fail_if(flag: &Cell<bool>) -> Result<(), StoreError> {
        if flag.get() {
            Err(StoreError::Unavailable)
        } else {
            Ok(())
        }
    }

    impl Store for FailingStore {
        fn get_user(&self, name: &str) -> Result<Option<UserRecord>, StoreError> {
            fail_if(&self.fail_reads)?;
            self.inner.get_user(name)
        }
        fn put_user(&self, name: &str, user: UserRecord) -> Result<(), StoreError> {
            self.unaudited_writes.set(self.unaudited_writes.get() + 1);
            fail_if(&self.fail_writes)?;
            self.inner.put_user(name, user)
        }
        fn put_users(&self, batch: Vec<(String, UserRecord)>) -> Result<(), StoreError> {
            self.unaudited_writes.set(self.unaudited_writes.get() + 1);
            fail_if(&self.fail_batch)?;
            self.inner.put_users(batch)
        }
        fn user_count(&self) -> Result<usize, StoreError> {
            fail_if(&self.fail_reads)?;
            self.inner.user_count()
        }
        fn count_in_state(&self, state: State) -> Result<usize, StoreError> {
            fail_if(&self.fail_reads)?;
            self.inner.count_in_state(state)
        }
        fn names_in_state(&self, state: State) -> Result<Vec<String>, StoreError> {
            fail_if(&self.fail_reads)?;
            self.inner.names_in_state(state)
        }
        fn put_user_audited(&self, name: &str, user: UserRecord, event: AuditEvent) -> Result<(), StoreError> {
            fail_if(&self.fail_writes)?;
            fail_if(&self.fail_audit)?;
            self.inner.put_user_audited(name, user, event)
        }
        fn append_audit(&self, event: AuditEvent) -> Result<(), StoreError> {
            fail_if(&self.fail_writes)?;
            fail_if(&self.fail_audit)?;
            self.inner.append_audit(event)
        }
        fn put_user_audited_if_unchanged(
            &self,
            name: &str,
            expected: &UserRecord,
            new: UserRecord,
            event: AuditEvent,
        ) -> Result<bool, StoreError> {
            fail_if(&self.fail_writes)?;
            // Like the real stores: a lost compare-and-swap returns before the audit write is attempted.
            if self.inner.get_user(name)?.as_ref() != Some(expected) {
                return Ok(false);
            }
            fail_if(&self.fail_audit)?;
            self.inner.put_user_audited_if_unchanged(name, expected, new, event)
        }
        fn insert_user_audited_if_absent(
            &self,
            name: &str,
            user: UserRecord,
            imported: AuditEvent,
            refused: AuditEvent,
        ) -> Result<bool, StoreError> {
            fail_if(&self.fail_writes)?;
            // Both answers write an audit event (imported or refused), so both fail with it.
            fail_if(&self.fail_audit)?;
            self.inner.insert_user_audited_if_absent(name, user, imported, refused)
        }
        fn put_users_audited(&self, batch: Vec<(String, UserRecord)>, events: Vec<AuditEvent>) -> Result<(), StoreError> {
            fail_if(&self.fail_batch)?;
            fail_if(&self.fail_audit)?;
            self.inner.put_users_audited(batch, events)
        }
        fn recent_audit(&self, limit: usize) -> Result<Vec<AuditRecord>, StoreError> {
            fail_if(&self.fail_reads)?;
            self.inner.recent_audit(limit)
        }
        fn audit_count(&self) -> Result<usize, StoreError> {
            fail_if(&self.fail_reads)?;
            self.inner.audit_count()
        }
    }

    fn failing_engine(strategy: DormantStrategy, names: &[&str]) -> Engine<FailingStore> {
        let mut e = Engine::with_store(Policy::new(SIM_FAST, strategy, DEADLINE), FailingStore::default());
        for name in names {
            e.import_md5_hash(name, &md5_hex(PW), 0).unwrap();
        }
        e
    }

    /// Everything a login can change, read past the failure switches.
    #[derive(Debug, PartialEq)]
    struct Snapshot {
        /// (state, hash, failures, next_allowed, last_login)
        account: Option<(State, String, u32, u64, u64)>,
        /// (failures, last_failure, next_allowed) for IP
        ip: Option<(u32, u64, u64)>,
    }

    fn snapshot(e: &Engine<FailingStore>, name: &str) -> Snapshot {
        Snapshot {
            account: e.store.inner.get_user(name).unwrap().map(|u| (u.state, u.hash, u.failures, u.next_allowed, u.last_login)),
            ip: e.ips.lock().unwrap().get(IP).map(|r| (r.failures, r.last_failure, r.next_allowed)),
        }
    }

    #[test]
    fn read_failure_is_a_store_error_and_counts_nothing() {
        let e = failing_engine(DormantStrategy::Wrap, &["alice"]);
        e.login("ghost", "wrong", IP, 100).unwrap(); // give the IP an existing failure record
        let before = snapshot(&e, "alice");
        assert_eq!(before.ip, Some((1, 100, 0)));
        e.store.fail_reads.set(true);
        assert_eq!(e.login("alice", PW, IP, 101), Err(StoreError::Unavailable));
        assert_eq!(e.login("alice", "wrong", IP, 101), Err(StoreError::Unavailable));
        assert_eq!(e.login("ghost", "wrong", IP, 101), Err(StoreError::Unavailable));
        assert_eq!(snapshot(&e, "alice"), before);
    }

    #[test]
    fn unknown_user_with_failing_writes_is_a_store_error_and_counts_nothing() {
        let e = failing_engine(DormantStrategy::Wrap, &["alice"]);
        e.store.fail_writes.set(true);
        e.store.fail_batch.set(true);
        let before = snapshot(&e, "alice");
        assert_eq!(e.login("ghost", "wrong", IP, 100), Err(StoreError::Unavailable));
        let after = snapshot(&e, "alice");
        // The event cannot be stored, so nothing is counted: no account is touched and the IP is not charged.
        assert_eq!(after.account, before.account);
        assert_eq!(before.ip, None);
        assert_eq!(after.ip, None);
    }

    #[test]
    fn throttled_account_with_failing_writes_is_a_store_error_and_changes_nothing() {
        let e = failing_engine(DormantStrategy::Wrap, &["alice"]);
        assert_eq!(e.login("alice", "wrong", IP, 100), Ok(LoginOutcome::InvalidCredentials { retry_at: 102 }));
        let before = snapshot(&e, "alice");
        e.store.fail_writes.set(true);
        assert_eq!(e.login("alice", PW, IP, 101), Err(StoreError::Unavailable));
        assert_eq!(snapshot(&e, "alice"), before);
    }

    #[test]
    fn expire_save_failure_is_a_store_error_and_changes_nothing() {
        let e = failing_engine(DormantStrategy::Expire, &["alice"]);
        let before = snapshot(&e, "alice");
        e.store.fail_writes.set(true);
        assert_eq!(e.login("alice", PW, IP, DEADLINE), Err(StoreError::Unavailable));
        assert_eq!(snapshot(&e, "alice"), before);
        assert_eq!(before.account.as_ref().unwrap().0, State::Md5);
        assert_eq!(before.ip, None);
        // Once the store works again, the account expires as usual.
        e.store.fail_writes.set(false);
        assert_eq!(e.login("alice", PW, IP, DEADLINE), Ok(LoginOutcome::PasswordResetRequired));
    }

    #[test]
    fn wrong_password_save_failure_counts_against_neither_account_nor_ip() {
        let e = failing_engine(DormantStrategy::Wrap, &["alice"]);
        let before = snapshot(&e, "alice");
        e.store.fail_writes.set(true);
        assert_eq!(e.login("alice", "wrong", IP, 100), Err(StoreError::Unavailable));
        assert_eq!(snapshot(&e, "alice"), before);
        assert_eq!(before.account.as_ref().unwrap().2, 0);
        assert_eq!(before.ip, None);
    }

    #[test]
    fn right_password_save_failure_reports_no_success_or_migration() {
        let e = failing_engine(DormantStrategy::Wrap, &["alice"]);
        let before = snapshot(&e, "alice");
        e.store.fail_writes.set(true);
        assert_eq!(e.login("alice", PW, IP, 100), Err(StoreError::Unavailable));
        assert_eq!(snapshot(&e, "alice"), before);
        assert_eq!(before.account.as_ref().unwrap().0, State::Md5);
        assert_eq!(before.account.as_ref().unwrap().1, md5_hex(PW));
        assert_eq!(before.ip, None);
    }

    #[test]
    fn failed_batch_leaves_every_account_unchanged() {
        let names = ["a1", "a2", "a3"];
        let mut e = failing_engine(DormantStrategy::Expire, &names);
        e.login("a1", PW, IP, 100).unwrap();
        let before: Vec<Snapshot> = names.iter().map(|n| snapshot(&e, n)).collect();
        e.store.fail_batch.set(true);
        assert_eq!(e.expire_dormant(DEADLINE), Err(StoreError::Unavailable));
        assert_eq!(e.wrap_dormant_users(DEADLINE, 500), Err(StoreError::Unavailable));
        let after: Vec<Snapshot> = names.iter().map(|n| snapshot(&e, n)).collect();
        assert_eq!(after, before);
        // Once the store works again, the same batch goes through.
        e.store.fail_batch.set(false);
        assert_eq!(e.expire_dormant(DEADLINE), Ok(2));
    }

    // ---------- audit log ----------
    use crate::store::{AuditRecord, AUDIT_IP_MAX_BYTES, AUDIT_USERNAME_MAX_BYTES};

    fn ev(ts: u64, name: &str, ip: Option<&str>, kind: AuditKind, state: Option<State>) -> AuditEvent {
        AuditEvent::new(ts, name, ip, kind, state)
    }

    /// Every stored event, oldest first.
    fn events<S: Store>(e: &Engine<S>) -> Vec<AuditEvent> {
        e.store.recent_audit(usize::MAX).unwrap().into_iter().map(|r| r.event).collect()
    }

    /// The events stored after the first `skip` ones.
    fn events_after<S: Store>(e: &Engine<S>, skip: usize) -> Vec<AuditEvent> {
        events(e).split_off(skip)
    }

    #[test]
    fn audit_success_and_migration_events() {
        let mut e = engine_with(DormantStrategy::Wrap, &["alice"]);
        e.wrap_dormant_users(1_000, 500).unwrap();
        e.import_md5_hash("carol", &md5_hex(PW), 1_000).unwrap();
        let skip = e.store.audit_count().unwrap();
        e.login("alice", PW, IP, 1_001).unwrap();
        e.login("alice", PW, IP, 1_002).unwrap();
        e.login("carol", PW, IP, 1_003).unwrap();
        assert_eq!(
            events_after(&e, skip),
            [
                ev(1_001, "alice", Some(IP), AuditKind::LoginMigrated, Some(State::WrappedMd5)),
                ev(1_002, "alice", Some(IP), AuditKind::LoginSucceeded, Some(State::Migrated)),
                ev(1_003, "carol", Some(IP), AuditKind::LoginMigrated, Some(State::Md5)),
            ]
        );
    }

    #[test]
    fn audit_bad_password_event() {
        let e = engine_with(DormantStrategy::Wrap, &["alice"]);
        e.login("alice", "wrong", IP, 100).unwrap();
        e.login("alice", PW, IP, 102).unwrap();
        e.login("alice", "wrong", IP, 200).unwrap();
        let all = events(&e);
        assert_eq!(all[1], ev(100, "alice", Some(IP), AuditKind::LoginBadPassword, Some(State::Md5)));
        assert_eq!(all[3], ev(200, "alice", Some(IP), AuditKind::LoginBadPassword, Some(State::Migrated)));
        assert_eq!(all.len(), 4);
    }

    #[test]
    fn audit_unknown_user_event() {
        let e = engine_with(DormantStrategy::Wrap, &[]);
        e.login("ghost", "wrong", IP, 100).unwrap();
        assert_eq!(events(&e), [ev(100, "ghost", Some(IP), AuditKind::LoginUnknownUser, None)]);
    }

    #[test]
    fn audit_account_throttle_event() {
        let e = engine_with(DormantStrategy::Wrap, &["alice"]);
        e.login("alice", "wrong", IP, 100).unwrap();
        e.login("alice", PW, IP, 101).unwrap();
        assert_eq!(
            events_after(&e, 1),
            [
                ev(100, "alice", Some(IP), AuditKind::LoginBadPassword, Some(State::Md5)),
                ev(101, "alice", Some(IP), AuditKind::LoginBlockedAccountThrottle, Some(State::Md5)),
            ]
        );
    }

    #[test]
    fn audit_ip_throttle_event_does_not_look_up_the_account() {
        let e = engine_with(DormantStrategy::Wrap, &["alice"]);
        for i in 0..6 {
            e.login(&format!("ghost{i}"), "wrong", IP, 100).unwrap();
        }
        assert!(matches!(e.login("alice", PW, IP, 100).unwrap(), LoginOutcome::Throttled { scope: Scope::Ip, .. }));
        let all = events(&e);
        assert_eq!(all.len(), 1 + 6 + 1);
        assert_eq!(all[6], ev(100, "ghost5", Some(IP), AuditKind::LoginUnknownUser, None));
        assert_eq!(all[7], ev(100, "alice", Some(IP), AuditKind::LoginBlockedIpThrottle, None));
    }

    #[test]
    fn audit_lazy_expiry_and_already_expired_events() {
        let e = engine_with(DormantStrategy::Expire, &["alice"]);
        e.login("alice", PW, IP, DEADLINE).unwrap();
        e.login("alice", "wrong", IP, DEADLINE + 1).unwrap();
        assert_eq!(
            events_after(&e, 1),
            [
                ev(DEADLINE, "alice", Some(IP), AuditKind::LoginBlockedExpired, Some(State::Md5)),
                ev(DEADLINE + 1, "alice", Some(IP), AuditKind::LoginBlockedExpired, Some(State::Expired)),
            ]
        );
    }

    #[test]
    fn audit_reset_password_event() {
        let mut e = engine_with(DormantStrategy::Expire, &["alice"]);
        e.login("alice", PW, IP, DEADLINE).unwrap();
        assert!(e.reset_password("alice", "new-pw", DEADLINE + 2).unwrap());
        let n = e.store.audit_count().unwrap();
        assert_eq!(events(&e)[n - 1], ev(DEADLINE + 2, "alice", None, AuditKind::PasswordReset, Some(State::Expired)));
        // An unknown name changes nothing and writes no event.
        assert!(!e.reset_password("ghost", "new-pw", DEADLINE + 3).unwrap());
        assert_eq!(e.store.audit_count().unwrap(), n);
    }

    /// A new account's import is audited; a refused re-import changes nothing and writes one refusal event.
    #[test]
    fn audit_import_writes_one_event_and_a_refusal_writes_one() {
        let mut e = engine_with(DormantStrategy::Wrap, &[]);
        e.import_md5_hash("alice", &md5_hex(PW), 7).unwrap();
        e.login("alice", PW, IP, 100).unwrap();
        assert_eq!(e.import_md5_hash("alice", &md5_hex("other"), 200).unwrap(), ImportOutcome::AlreadyExists);
        assert_eq!(
            events(&e),
            [
                ev(7, "alice", None, AuditKind::AccountImported, None),
                ev(100, "alice", Some(IP), AuditKind::LoginMigrated, Some(State::Md5)),
                ev(200, "alice", None, AuditKind::AccountImportRefused, Some(State::Migrated)),
            ]
        );
        assert_eq!(e.store.audit_count().unwrap(), 3);
    }

    #[test]
    fn audit_expire_dormant_events() {
        let mut e = engine_with(DormantStrategy::Expire, &["carol", "alice", "bob"]);
        e.login("alice", PW, IP, 100).unwrap();
        let skip = e.store.audit_count().unwrap();
        assert_eq!(e.expire_dormant(DEADLINE - 1).unwrap(), 0);
        assert_eq!(e.store.audit_count().unwrap(), skip);
        assert_eq!(e.expire_dormant(DEADLINE).unwrap(), 2);
        assert_eq!(
            events_after(&e, skip),
            [
                ev(DEADLINE, "bob", None, AuditKind::DormantExpired, Some(State::Md5)),
                ev(DEADLINE, "carol", None, AuditKind::DormantExpired, Some(State::Md5)),
            ]
        );
        // A batch with nothing to do writes no event.
        assert_eq!(e.expire_dormant(DEADLINE).unwrap(), 0);
        assert_eq!(e.store.audit_count().unwrap(), skip + 2);
    }

    #[test]
    fn audit_wrap_dormant_events() {
        let mut e = engine_with(DormantStrategy::Wrap, &["dormant2", "dormant1"]);
        e.import_md5_hash("recent", &md5_hex(PW), 501).unwrap();
        let skip = e.store.audit_count().unwrap();
        assert_eq!(e.wrap_dormant_users(1_000, 500).unwrap(), 2);
        assert_eq!(
            events_after(&e, skip),
            [
                ev(1_000, "dormant1", None, AuditKind::DormantWrapped, Some(State::Md5)),
                ev(1_000, "dormant2", None, AuditKind::DormantWrapped, Some(State::Md5)),
            ]
        );
        assert_eq!(e.wrap_dormant_users(1_000, 500).unwrap(), 0);
        assert_eq!(e.store.audit_count().unwrap(), skip + 2);
    }

    #[test]
    fn audit_inspect_user_writes_only_its_login_events() {
        let e = engine_with(DormantStrategy::Wrap, &["alice"]);
        e.inspect_user("alice", "wrong", IP, 100).unwrap();
        assert_eq!(events_after(&e, 1), [ev(100, "alice", Some(IP), AuditKind::LoginBadPassword, Some(State::Md5))]);
        // An unknown name returns before logging in, so it writes nothing.
        e.inspect_user("ghost", "wrong", IP, 200).unwrap();
        assert_eq!(e.store.audit_count().unwrap(), 2);
    }

    #[test]
    fn audit_events_are_in_order() {
        let ip9 = "10.0.0.9";
        let mut e = engine_with(DormantStrategy::Wrap, &["alice", "bob"]);
        e.login("alice", "wrong", IP, 100).unwrap();
        e.login("alice", PW, IP, 101).unwrap();
        e.login("alice", PW, IP, 102).unwrap();
        e.login("ghost", "x", ip9, 103).unwrap();
        e.wrap_dormant_users(1_000, 500).unwrap();
        e.login("bob", PW, IP, 1_001).unwrap();
        e.reset_password("alice", "new-pw", 1_002).unwrap();
        e.login("alice", "new-pw", IP, 1_003).unwrap();
        let expected = [
            ev(0, "alice", None, AuditKind::AccountImported, None),
            ev(0, "bob", None, AuditKind::AccountImported, None),
            ev(100, "alice", Some(IP), AuditKind::LoginBadPassword, Some(State::Md5)),
            ev(101, "alice", Some(IP), AuditKind::LoginBlockedAccountThrottle, Some(State::Md5)),
            ev(102, "alice", Some(IP), AuditKind::LoginMigrated, Some(State::Md5)),
            ev(103, "ghost", Some(ip9), AuditKind::LoginUnknownUser, None),
            ev(1_000, "bob", None, AuditKind::DormantWrapped, Some(State::Md5)),
            ev(1_001, "bob", Some(IP), AuditKind::LoginMigrated, Some(State::WrappedMd5)),
            ev(1_002, "alice", None, AuditKind::PasswordReset, Some(State::Migrated)),
            ev(1_003, "alice", Some(IP), AuditKind::LoginSucceeded, Some(State::Migrated)),
        ];
        let expected: Vec<AuditRecord> =
            expected.into_iter().enumerate().map(|(i, event)| AuditRecord { id: i as u64 + 1, event }).collect();
        assert_eq!(e.store.recent_audit(usize::MAX).unwrap(), expected);
        assert_eq!(e.store.recent_audit(3).unwrap(), expected[7..]);
        assert!(e.store.recent_audit(0).unwrap().is_empty());
        assert_eq!(e.store.audit_count().unwrap(), 10);
    }

    #[test]
    fn audit_never_contains_passwords_or_hashes() {
        const CANARY: &str = "Canary-Pw-7f3a9c!";
        const WRONG: &str = "Canary-Wrong-91b2e4";
        const RESET: &str = "Canary-Reset-5d8e1f";
        const IP2: &str = "10.0.0.2";
        let names = ["alice", "bob", "carol", "dave", "erin", "frank"];
        let mut e = Engine::new(Policy::new(SIM_FAST, DormantStrategy::Expire, DEADLINE));
        let mut hashes = vec![md5_hex(CANARY)];
        let collect = |e: &Engine, hashes: &mut Vec<String>| {
            for n in names {
                if let Some(h) = e.hash_of(n).unwrap().filter(|h| !h.is_empty()) {
                    hashes.push(h);
                }
            }
        };
        for n in &names[..4] {
            e.import_md5_hash(n, &md5_hex(CANARY), 0).unwrap();
        }
        e.login("alice", WRONG, IP, 100).unwrap(); // bad password
        e.login("alice", CANARY, IP, 101).unwrap(); // account throttle
        e.login("alice", CANARY, IP, 102).unwrap(); // migrated from md5
        e.login("alice", CANARY, IP, 103).unwrap(); // succeeded
        e.login("ghost", CANARY, IP, 104).unwrap(); // unknown user
        collect(&e, &mut hashes);
        e.wrap_dormant_users(200, 0).unwrap(); // bob, carol, dave wrapped
        collect(&e, &mut hashes);
        e.login("bob", CANARY, IP, 201).unwrap(); // migrated from wrapped
        e.reset_password("carol", RESET, 202).unwrap();
        e.login("carol", RESET, IP, 203).unwrap();
        collect(&e, &mut hashes);
        for i in 0..6 {
            e.login(&format!("ghost{i}"), WRONG, IP2, 300).unwrap();
        }
        e.login("dave", CANARY, IP2, 300).unwrap(); // IP throttle
        e.import_md5_hash("erin", &md5_hex(CANARY), 0).unwrap();
        e.import_md5_hash("frank", &md5_hex(CANARY), 0).unwrap();
        e.login("frank", CANARY, IP, DEADLINE).unwrap(); // lazy expiry
        e.login("frank", CANARY, IP, DEADLINE + 1).unwrap(); // already expired
        e.expire_dormant(DEADLINE).unwrap(); // erin
        e.import_md5_hash("erin", &md5_hex(CANARY), 0).unwrap(); // import refused
        // gina has a migrated hash made with other parameters than the policy's: her login rehashes it.
        let stale = crate::kdf::KdfParams::new(16, 1, 1).unwrap().hash(CANARY).unwrap();
        hashes.push(stale.clone());
        e.store.put_user("gina", UserRecord { hash: stale, state: State::Migrated, failures: 0, next_allowed: 0, last_login: 0 }).unwrap();
        e.login("gina", CANARY, IP, 400).unwrap(); // rehashed
        hashes.push(hash(&e, "gina"));
        collect(&e, &mut hashes);

        let mut forbidden: Vec<String> = [CANARY, WRONG, RESET].iter().flat_map(|p| [p.to_string(), md5_hex(p)]).collect();
        forbidden.extend(hashes);
        forbidden.push("$argon2".to_string());
        let all = events(&e);
        for event in &all {
            let fields = [
                event.username().to_string(),
                event.ip().unwrap_or("").to_string(),
                event.kind().as_text().to_string(),
                event.state_at_time().map(|s| s.label()).unwrap_or("").to_string(),
                event.ts().to_string(),
                format!("{event:?}"),
            ];
            for field in &fields {
                for f in &forbidden {
                    assert!(!field.contains(f.as_str()), "event field {field:?} contains a secret");
                }
            }
        }
        // The scenario reaches every kind, so every kind was checked.
        for kind in AuditKind::ALL {
            assert!(all.iter().any(|ev| ev.kind() == kind), "{kind:?} not reached");
        }
    }

    #[test]
    fn audit_caps_username_and_ip() {
        let e = engine_with(DormantStrategy::Wrap, &[]);
        let long_name = "n".repeat(100_000);
        let long_ip = "9".repeat(100_000);
        assert!(matches!(e.login(&long_name, PW, &long_ip, 100).unwrap(), LoginOutcome::InvalidCredentials { .. }));
        let stored = &events(&e)[0];
        assert_eq!(stored.username(), "n".repeat(AUDIT_USERNAME_MAX_BYTES));
        assert_eq!(stored.ip(), Some("9".repeat(AUDIT_IP_MAX_BYTES).as_str()));
        assert_eq!((AUDIT_USERNAME_MAX_BYTES, AUDIT_IP_MAX_BYTES), (128, 64));

        // Cut on a character boundary: a 2-byte or 4-byte character that would cross the cap is dropped whole.
        let two_byte = "a".repeat(127) + "\u{e9}";
        let four_byte = "d".repeat(126) + "\u{1f642}";
        let ip = "b".repeat(63) + "\u{e9}";
        let capped = ev(0, &two_byte, Some(&ip), AuditKind::LoginUnknownUser, None);
        assert_eq!(capped.username(), "a".repeat(127));
        assert_eq!(capped.ip(), Some("b".repeat(63).as_str()));
        assert_eq!(ev(0, &four_byte, None, AuditKind::LoginUnknownUser, None).username(), "d".repeat(126));
        // Exactly at the cap is kept whole, and short or empty values are untouched.
        let exact = "c".repeat(126) + "\u{e9}";
        assert_eq!(ev(0, &exact, None, AuditKind::LoginUnknownUser, None).username(), exact);
        assert_eq!(ev(0, "", Some(""), AuditKind::LoginUnknownUser, None).username(), "");
    }

    #[test]
    fn engine_never_uses_unaudited_writes() {
        let mut e = failing_engine(DormantStrategy::Expire, &["a", "b", "c", "d", "e"]);
        e.login("a", "wrong", IP, 100).unwrap();
        e.login("a", PW, IP, 101).unwrap();
        e.login("a", PW, IP, 102).unwrap();
        e.login("a", PW, IP, 103).unwrap();
        e.login("ghost", "wrong", IP, 104).unwrap();
        e.reset_password("b", "new-pw", 105).unwrap();
        e.wrap_dormant_users(200, 0).unwrap();
        e.login("c", PW, IP, 201).unwrap();
        for i in 0..6 {
            e.login(&format!("ghost{i}"), "wrong", "10.0.0.2", 300).unwrap();
        }
        e.login("d", PW, "10.0.0.2", 300).unwrap();
        e.import_md5_hash("f", &md5_hex(PW), 0).unwrap();
        e.import_md5_hash("g", &md5_hex(PW), 0).unwrap();
        e.login("f", PW, IP, DEADLINE).unwrap();
        e.login("f", PW, IP, DEADLINE + 1).unwrap();
        e.inspect_user("d", PW, IP, DEADLINE + 2).unwrap();
        assert_eq!(e.expire_dormant(DEADLINE + 3).unwrap(), 1);
        assert_eq!(e.store.unaudited_writes.get(), 0);
        assert!(e.store.audit_count().unwrap() > 20);
    }

    /// Runs `act` with only the audit part of the store failing. Checks that it returns a store error and
    /// changes no listed account, no IP counter and no audit row; then that it succeeds once the store works.
    fn assert_audit_failure_changes_nothing<T: std::fmt::Debug>(
        e: &mut Engine<FailingStore>,
        names: &[&str],
        act: impl Fn(&mut Engine<FailingStore>) -> Result<T, StoreError>,
    ) {
        let before: Vec<Snapshot> = names.iter().map(|n| snapshot(e, n)).collect();
        let events_before = e.store.inner.audit_count().unwrap();
        e.store.fail_audit.set(true);
        let result = act(e);
        e.store.fail_audit.set(false);
        assert!(matches!(result, Err(StoreError::Unavailable)), "expected a store error, got {result:?}");
        let after: Vec<Snapshot> = names.iter().map(|n| snapshot(e, n)).collect();
        assert_eq!(after, before);
        assert_eq!(e.store.inner.audit_count().unwrap(), events_before);
        // The same call goes through once the audit can be written, so the failure above came from the audit.
        let retried = act(e);
        assert!(retried.is_ok(), "{retried:?}");
        assert_eq!(e.store.inner.audit_count().unwrap(), events_before + 1);
    }

    #[test]
    fn strict_audit_failure_on_ip_throttle_changes_nothing() {
        let mut e = failing_engine(DormantStrategy::Wrap, &["alice"]);
        for i in 0..6 {
            e.login(&format!("ghost{i}"), "wrong", IP, 100).unwrap();
        }
        assert_audit_failure_changes_nothing(&mut e, &["alice"], |e| e.login("alice", PW, IP, 101));
        assert_eq!(snapshot(&e, "alice").ip, Some((6, 100, 102)));
    }

    #[test]
    fn strict_audit_failure_on_unknown_user_changes_nothing() {
        let mut e = failing_engine(DormantStrategy::Wrap, &["alice"]);
        let e2 = failing_engine(DormantStrategy::Wrap, &["alice"]);
        e2.store.fail_audit.set(true);
        assert_eq!(e2.login("ghost", "wrong", IP, 100), Err(StoreError::Unavailable));
        assert_eq!(snapshot(&e2, "alice").ip, None);
        assert_audit_failure_changes_nothing(&mut e, &["alice", "ghost"], |e| e.login("ghost", "wrong", IP, 100));
    }

    #[test]
    fn strict_audit_failure_on_account_throttle_changes_nothing() {
        let mut e = failing_engine(DormantStrategy::Wrap, &["alice"]);
        e.login("alice", "wrong", IP, 100).unwrap();
        assert_audit_failure_changes_nothing(&mut e, &["alice"], |e| e.login("alice", PW, IP, 101));
    }

    #[test]
    fn strict_audit_failure_on_expired_paths_changes_nothing() {
        // Lazy expiry at the deadline: the account stays MD5 with its hash.
        let mut e = failing_engine(DormantStrategy::Expire, &["alice"]);
        assert_audit_failure_changes_nothing(&mut e, &["alice"], |e| e.login("alice", PW, IP, DEADLINE));
        // Already expired.
        assert_audit_failure_changes_nothing(&mut e, &["alice"], |e| e.login("alice", PW, IP, DEADLINE + 1));
    }

    #[test]
    fn strict_audit_failure_on_password_checks_changes_nothing() {
        let mut e = failing_engine(DormantStrategy::Wrap, &["alice"]);
        // Wrong password: neither the account nor the IP is charged.
        assert_audit_failure_changes_nothing(&mut e, &["alice"], |e| e.login("alice", "wrong", IP, 100));
        // Right password, migrating (after the backoff from the retry above): no new hash, no success.
        assert_audit_failure_changes_nothing(&mut e, &["alice"], |e| e.login("alice", PW, IP, 200));
        // Right password, already migrated.
        assert_audit_failure_changes_nothing(&mut e, &["alice"], |e| e.login("alice", PW, IP, 300));
    }

    #[test]
    fn strict_audit_failure_on_reset_and_import_changes_nothing() {
        let mut e = failing_engine(DormantStrategy::Wrap, &["alice"]);
        assert_audit_failure_changes_nothing(&mut e, &["alice"], |e| e.reset_password("alice", "new-pw", 100));
        let before = snapshot(&e, "alice");
        let events_before = e.store.inner.audit_count().unwrap();
        e.store.fail_audit.set(true);
        assert_eq!(e.import_md5_hash("alice", &md5_hex("x"), 200), Err(StoreError::Unavailable));
        e.store.fail_audit.set(false);
        assert_eq!(snapshot(&e, "alice"), before);
        assert_eq!(e.store.inner.audit_count().unwrap(), events_before);
        assert_audit_failure_changes_nothing(&mut e, &["new"], |e| e.import_md5_hash("new", &md5_hex("x"), 300));
    }

    #[test]
    fn strict_audit_failure_on_batch_jobs_changes_nothing() {
        let names = ["a1", "a2"];
        let mut e = failing_engine(DormantStrategy::Expire, &names[..1]);
        assert_audit_failure_changes_nothing(&mut e, &names[..1], |e| e.expire_dormant(DEADLINE));
        let mut e = failing_engine(DormantStrategy::Wrap, &names[..1]);
        assert_audit_failure_changes_nothing(&mut e, &names[..1], |e| e.wrap_dormant_users(1_000, 500));
        // With two accounts, neither record nor either event is written.
        let mut e = failing_engine(DormantStrategy::Expire, &names);
        let before: Vec<Snapshot> = names.iter().map(|n| snapshot(&e, n)).collect();
        e.store.fail_audit.set(true);
        assert_eq!(e.expire_dormant(DEADLINE), Err(StoreError::Unavailable));
        assert_eq!(names.iter().map(|n| snapshot(&e, n)).collect::<Vec<_>>(), before);
        assert_eq!(e.store.inner.audit_count().unwrap(), 2);
    }

    // ---------- uniform cost (table e), admission and the public outcome ----------
    use crate::policy::{public_result, PublicOutcome};

    /// Runs one call and returns its result with the number of Argon2 operations it performed.
    fn with_ops<S: Store, T>(e: &Engine<S>, call: impl FnOnce(&Engine<S>) -> T) -> (T, u64) {
        let before = e.argon2_ops();
        let out = call(e);
        (out, e.argon2_ops() - before)
    }

    /// alice is MD5, wally is wrapped and migr is migrated, all with password PW and no failures.
    fn seed_states<S: Store>(e: &mut Engine<S>) {
        e.import_md5_hash("alice", &md5_hex(PW), 1_000).unwrap();
        e.import_md5_hash("migr", &md5_hex(PW), 1_000).unwrap();
        e.import_md5_hash("wally", &md5_hex(PW), 0).unwrap();
        assert_eq!(e.wrap_dormant_users(1_000, 500).unwrap(), 1);
        assert_eq!(e.login("migr", PW, IP, 1_001).unwrap(), LoginOutcome::Success { migrated_now: true, from: State::Md5 });
    }

    fn states_engine(strategy: DormantStrategy) -> Engine {
        let mut e = Engine::new(Policy::new(SIM_FAST, strategy, DEADLINE));
        seed_states(&mut e);
        e
    }

    fn failing_states_engine(strategy: DormantStrategy, capacity: usize) -> Engine<FailingStore> {
        let policy = Policy::new(SIM_FAST, strategy, DEADLINE).with_max_concurrent_logins(capacity);
        let mut e = Engine::with_store(policy, FailingStore::default());
        seed_states(&mut e);
        e
    }

    #[test]
    fn cost_row_01_ip_throttled_is_zero() {
        let e = states_engine(DormantStrategy::Wrap);
        for i in 0..6 {
            e.login(&format!("ghost{i}"), "wrong", IP, 2_000).unwrap();
        }
        let (out, ops) = with_ops(&e, |e| e.login("alice", PW, IP, 2_000).unwrap());
        assert!(matches!(out, LoginOutcome::Throttled { scope: Scope::Ip, .. }));
        assert_eq!(ops, 0);
    }

    #[test]
    fn cost_row_02_shed_is_zero() {
        let mut e = Engine::new(Policy::new(SIM_FAST, DormantStrategy::Wrap, DEADLINE).with_max_concurrent_logins(0));
        e.import_md5_hash("alice", &md5_hex(PW), 0).unwrap();
        let (out, ops) = with_ops(&e, |e| e.login("alice", PW, IP, 100).unwrap());
        assert_eq!(out, LoginOutcome::Overloaded { retry_at: 101 });
        assert_eq!(ops, 0);
    }

    #[test]
    fn cost_row_03_first_read_failure_is_zero() {
        let e = failing_states_engine(DormantStrategy::Wrap, 16);
        e.store.fail_reads.set(true);
        let (out, ops) = with_ops(&e, |e| e.login("alice", PW, IP, 2_000));
        assert_eq!(out, Err(StoreError::Unavailable));
        assert_eq!(ops, 0);
    }

    #[test]
    fn cost_row_04_unknown_user_is_one_dummy_verify() {
        let e = states_engine(DormantStrategy::Wrap);
        let (out, ops) = with_ops(&e, |e| e.login("ghost", PW, IP, 2_000).unwrap());
        assert!(matches!(out, LoginOutcome::InvalidCredentials { .. }));
        assert_eq!(ops, 1);
    }

    #[test]
    fn cost_row_05_throttled_account_is_one_dummy_verify() {
        let e = states_engine(DormantStrategy::Wrap);
        e.login("migr", "wrong", IP, 2_000).unwrap();
        let (out, ops) = with_ops(&e, |e| e.login("migr", PW, IP, 2_000).unwrap());
        assert!(matches!(out, LoginOutcome::Throttled { scope: Scope::Account, .. }));
        assert_eq!(ops, 1);
    }

    #[test]
    fn cost_row_06_lazy_expiry_is_one_dummy_verify() {
        let e = states_engine(DormantStrategy::Expire);
        let (out, ops) = with_ops(&e, |e| e.login("alice", PW, IP, DEADLINE).unwrap());
        assert_eq!(out, LoginOutcome::PasswordResetRequired);
        assert_eq!(e.state_of("alice").unwrap(), Some(State::Expired));
        assert_eq!(ops, 1);
    }

    #[test]
    fn cost_row_07_already_expired_is_one_dummy_verify() {
        let e = states_engine(DormantStrategy::Expire);
        e.login("alice", PW, IP, DEADLINE).unwrap();
        for password in [PW, "wrong"] {
            let (out, ops) = with_ops(&e, |e| e.login("alice", password, IP, DEADLINE + 1).unwrap());
            assert_eq!(out, LoginOutcome::PasswordResetRequired);
            assert_eq!(ops, 1);
        }
    }

    #[test]
    fn cost_row_08_md5_wrong_password_is_one_dummy_verify() {
        let e = states_engine(DormantStrategy::Wrap);
        let (out, ops) = with_ops(&e, |e| e.login("alice", "wrong", IP, 2_000).unwrap());
        assert!(matches!(out, LoginOutcome::InvalidCredentials { .. }));
        assert_eq!(ops, 1);
    }

    #[test]
    fn cost_row_09_md5_correct_password_is_one_migration_hash() {
        let e = states_engine(DormantStrategy::Wrap);
        let (out, ops) = with_ops(&e, |e| e.login("alice", PW, IP, 2_000).unwrap());
        assert_eq!(out, LoginOutcome::Success { migrated_now: true, from: State::Md5 });
        assert_eq!(ops, 1);
    }

    #[test]
    fn cost_row_10_wrapped_wrong_password_is_one_verify() {
        let e = states_engine(DormantStrategy::Wrap);
        let (out, ops) = with_ops(&e, |e| e.login("wally", "wrong", IP, 2_000).unwrap());
        assert!(matches!(out, LoginOutcome::InvalidCredentials { .. }));
        assert_eq!(ops, 1);
    }

    /// The one exception (R2): verify, then the migration hash. Only a Success reveals it, and Success says so anyway.
    #[test]
    fn cost_row_11_wrapped_correct_password_is_verify_plus_migration_hash() {
        let e = states_engine(DormantStrategy::Wrap);
        let (out, ops) = with_ops(&e, |e| e.login("wally", PW, IP, 2_000).unwrap());
        assert_eq!(out, LoginOutcome::Success { migrated_now: true, from: State::WrappedMd5 });
        assert_eq!(ops, 2);
    }

    #[test]
    fn cost_row_12_migrated_wrong_password_is_one_verify() {
        let e = states_engine(DormantStrategy::Wrap);
        let (out, ops) = with_ops(&e, |e| e.login("migr", "wrong", IP, 2_000).unwrap());
        assert!(matches!(out, LoginOutcome::InvalidCredentials { .. }));
        assert_eq!(ops, 1);
    }

    #[test]
    fn cost_row_13_migrated_correct_password_is_one_verify() {
        let e = states_engine(DormantStrategy::Wrap);
        let (out, ops) = with_ops(&e, |e| e.login("migr", PW, IP, 2_000).unwrap());
        assert_eq!(out, LoginOutcome::Success { migrated_now: false, from: State::Migrated });
        assert_eq!(ops, 1);
    }

    /// Row 14 and I7: with the store unable to write, every path that began work answers the same Err after
    /// exactly 2 operations, and nothing is counted against the account or the IP.
    #[test]
    fn cost_row_14_store_failure_on_every_path_is_the_same_err_at_two_ops() {
        type Setup = fn(&Engine<FailingStore>);
        let cases: [(DormantStrategy, &str, &str, u64, Setup); 10] = [
            (DormantStrategy::Wrap, "ghost", PW, 2_000, |_| {}),
            (DormantStrategy::Wrap, "alice", "wrong", 2_000, |_| {}),
            (DormantStrategy::Wrap, "alice", PW, 2_000, |_| {}),
            (DormantStrategy::Wrap, "wally", "wrong", 2_000, |_| {}),
            (DormantStrategy::Wrap, "wally", PW, 2_000, |_| {}),
            (DormantStrategy::Wrap, "migr", "wrong", 2_000, |_| {}),
            (DormantStrategy::Wrap, "migr", PW, 2_000, |_| {}),
            (DormantStrategy::Wrap, "migr", PW, 2_000, |e| {
                e.login("migr", "wrong", "10.0.0.7", 2_000).unwrap(); // account throttled until 2_002
            }),
            (DormantStrategy::Expire, "alice", PW, DEADLINE, |_| {}),
            (DormantStrategy::Expire, "alice", PW, DEADLINE + 1, |e| {
                e.login("alice", PW, "10.0.0.7", DEADLINE).unwrap(); // already expired
            }),
        ];
        for (strategy, name, password, now, setup) in cases {
            let e = failing_states_engine(strategy, 16);
            setup(&e);
            let before = snapshot(&e, name);
            e.store.fail_writes.set(true);
            let (out, ops) = with_ops(&e, |e| e.login(name, password, IP, now));
            assert_eq!(out, Err(StoreError::Unavailable), "{name}/{password}/{now}");
            assert_eq!(ops, 2, "{name}/{password}/{now}");
            assert_eq!(snapshot(&e, name), before, "{name}/{password}/{now}");
            assert_eq!(e.gate().in_flight(), 0);
        }
    }

    /// The Step 3B-3 timing oracle: with a failing store, right and wrong passwords now cost the same.
    #[test]
    fn failing_store_costs_the_same_for_right_and_wrong_passwords() {
        for name in ["alice", "wally", "migr"] {
            let costs: Vec<u64> = [PW, "wrong"]
                .iter()
                .map(|password| {
                    let e = failing_states_engine(DormantStrategy::Wrap, 16);
                    e.store.fail_writes.set(true);
                    let (out, ops) = with_ops(&e, |e| e.login(name, password, IP, 2_000));
                    assert_eq!(out, Err(StoreError::Unavailable));
                    ops
                })
                .collect();
            assert_eq!(costs, [2, 2], "{name}");
        }
    }

    /// An Err before any work (the IP-throttled append, or the first read) is not padded.
    #[test]
    fn store_failure_before_any_work_is_not_padded() {
        let e = failing_states_engine(DormantStrategy::Wrap, 16);
        for i in 0..6 {
            e.login(&format!("ghost{i}"), "wrong", IP, 2_000).unwrap();
        }
        e.store.fail_writes.set(true);
        let (out, ops) = with_ops(&e, |e| e.login("alice", PW, IP, 2_000));
        assert_eq!((out, ops), (Err(StoreError::Unavailable), 0));
        e.store.fail_writes.set(false);
        e.store.fail_reads.set(true);
        let (out, ops) = with_ops(&e, |e| e.login("alice", PW, "10.0.0.8", 2_000));
        assert_eq!((out, ops), (Err(StoreError::Unavailable), 0));
    }

    #[test]
    fn shed_at_capacity_zero_costs_nothing_and_touches_no_store() {
        let policy = Policy::new(SIM_FAST, DormantStrategy::Wrap, DEADLINE).with_max_concurrent_logins(0);
        let mut e = Engine::with_store(policy, FailingStore::default());
        e.import_md5_hash("alice", &md5_hex(PW), 0).unwrap();
        let events_before = e.store.inner.audit_count().unwrap();
        // Any store access would now return Err instead of Overloaded.
        for flag in [&e.store.fail_reads, &e.store.fail_writes, &e.store.fail_batch, &e.store.fail_audit] {
            flag.set(true);
        }
        for (i, (name, password)) in [("alice", PW), ("alice", "wrong"), ("ghost", "x")].into_iter().enumerate() {
            let (out, ops) = with_ops(&e, |e| e.login(name, password, IP, 100));
            assert_eq!(out, Ok(LoginOutcome::Overloaded { retry_at: 101 }));
            assert_eq!(ops, 0);
            assert_eq!(e.shed_count(), i as u64 + 1);
        }
        assert_eq!(e.store.inner.audit_count().unwrap(), events_before);
        assert_eq!(snapshot(&e, "alice").ip, None);
        assert_eq!(e.store.unaudited_writes.get(), 0);
    }

    #[test]
    fn shed_while_the_only_permit_is_held_then_admitted_once_released() {
        let mut e = Engine::new(Policy::new(SIM_FAST, DormantStrategy::Wrap, DEADLINE).with_max_concurrent_logins(1));
        e.import_md5_hash("alice", &md5_hex(PW), 0).unwrap();
        let events_before = e.store.audit_count().unwrap();
        let permit = e.gate().try_acquire().unwrap();
        for i in 0..5u64 {
            let (out, ops) = with_ops(&e, |e| e.login("alice", PW, IP, 100 + i).unwrap());
            assert_eq!(out, LoginOutcome::Overloaded { retry_at: 101 + i });
            assert_eq!(ops, 0);
        }
        assert_eq!(e.shed_count(), 5);
        assert_eq!(e.store.audit_count().unwrap(), events_before);
        assert_eq!(e.state_of("alice").unwrap(), Some(State::Md5));
        drop(permit);
        assert_eq!(e.login("alice", PW, IP, 200).unwrap(), LoginOutcome::Success { migrated_now: true, from: State::Md5 });
        assert_eq!((e.shed_count(), e.gate().in_flight()), (5, 0));
    }

    /// At capacity 1, every return path gives the permit back: none of these calls is ever shed.
    #[test]
    fn permits_are_released_on_every_return_path() {
        let e = failing_states_engine(DormantStrategy::Wrap, 1);
        for round in 0..3u64 {
            let t = 2_000 + 10_000 * round;
            let outcomes = [
                e.login("migr", PW, "10.0.3.1", t),
                e.login("ghost", "x", "10.0.3.2", t),
                e.login("alice", "wrong", "10.0.3.3", t),
                e.login("alice", PW, "10.0.3.3", t), // account throttled
                {
                    e.store.fail_writes.set(true);
                    let r = e.login("migr", "wrong", "10.0.3.4", t); // Err after work
                    e.store.fail_writes.set(false);
                    r
                },
                {
                    e.store.fail_reads.set(true);
                    let r = e.login("migr", PW, "10.0.3.5", t); // Err before work
                    e.store.fail_reads.set(false);
                    r
                },
            ];
            for out in &outcomes {
                assert!(!matches!(out, Ok(LoginOutcome::Overloaded { .. })), "round {round}: {outcomes:?}");
            }
            assert!(outcomes[4].is_err() && outcomes[5].is_err());
            assert_eq!(e.gate().in_flight(), 0);
        }
        assert_eq!(e.shed_count(), 0);
    }

    #[test]
    fn public_outcome_maps_every_path() {
        let e = states_engine(DormantStrategy::Expire);
        let now = 2_000;
        let public = |r: Result<LoginOutcome, StoreError>| public_result(&r, now);
        assert_eq!(public(e.login("migr", PW, IP, now)), PublicOutcome::Success);
        assert_eq!(public(e.login("alice", PW, IP, now)), PublicOutcome::Success); // migrates
        assert_eq!(public(e.login("wally", "wrong", IP, now)), PublicOutcome::Denied);
        assert_eq!(public(e.login("ghost", "wrong", IP, now)), PublicOutcome::Denied);
        assert_eq!(public(e.login("wally", PW, IP, now)), PublicOutcome::Denied); // account throttled
        // IP throttled: retry_after is retry_at - now.
        for i in 0..4 {
            e.login(&format!("ghost{i}"), "wrong", IP, now).unwrap();
        }
        let throttled = e.login("migr", PW, IP, now).unwrap();
        let LoginOutcome::Throttled { scope: Scope::Ip, retry_at } = throttled else { panic!("{throttled:?}") };
        assert_eq!(throttled.public(now), PublicOutcome::TooManyAttempts { retry_after: retry_at - now });
        // Expired (lazily now, then already), shed, store errors, and a retry time already passed.
        let x = states_engine(DormantStrategy::Expire);
        assert_eq!(public_result(&x.login("alice", "wrong", IP, DEADLINE), DEADLINE), PublicOutcome::Denied);
        assert_eq!(public_result(&x.login("alice", PW, IP, DEADLINE + 1), DEADLINE + 1), PublicOutcome::Denied);
        assert_eq!(LoginOutcome::Overloaded { retry_at: now + 1 }.public(now), PublicOutcome::TooManyAttempts { retry_after: 1 });
        assert_eq!(public_result(&Err(StoreError::Unavailable), now), PublicOutcome::Unavailable);
        assert_eq!(public_result(&Err(StoreError::Corrupt), now), PublicOutcome::Unavailable);
        assert_eq!(
            LoginOutcome::Throttled { scope: Scope::Ip, retry_at: 5 }.public(10),
            PublicOutcome::TooManyAttempts { retry_after: 0 }
        );
        assert_eq!(LoginOutcome::Overloaded { retry_at: 5 }.public(10), PublicOutcome::TooManyAttempts { retry_after: 0 });
    }

    #[test]
    fn denied_is_identical_for_wrong_password_unknown_user_throttled_and_expired() {
        let e = states_engine(DormantStrategy::Expire);
        let wrong = e.login("migr", "wrong", "10.0.4.1", 2_000);
        let unknown = e.login("ghost", PW, "10.0.4.2", 2_000);
        let throttled = e.login("migr", PW, "10.0.4.3", 2_000);
        let expiring = e.login("alice", PW, "10.0.4.4", DEADLINE);
        let expired = e.login("alice", "wrong", "10.0.4.5", DEADLINE + 1);
        // Internally they differ (even retry_at differs between a wrong password and an unknown name)...
        assert_ne!(wrong, unknown);
        assert!(matches!(throttled, Ok(LoginOutcome::Throttled { scope: Scope::Account, .. })));
        assert_eq!((&expiring, &expired), (&Ok(LoginOutcome::PasswordResetRequired), &Ok(LoginOutcome::PasswordResetRequired)));
        // ...but an outside caller gets one identical answer.
        let public = [
            public_result(&wrong, 2_000),
            public_result(&unknown, 2_000),
            public_result(&throttled, 2_000),
            public_result(&expiring, DEADLINE),
            public_result(&expired, DEADLINE + 1),
        ];
        assert_eq!(public, [PublicOutcome::Denied; 5]);
    }

    // ---------- Step 3D checkpoint 1: hostile stored hashes, dummy hash, previews and exports ----------
    use crate::kdf::hostile;
    use std::time::{Duration, Instant};

    fn plant(e: &Engine, name: &str, state: State, stored: &str) {
        let user = UserRecord { hash: stored.to_string(), state, failures: 0, next_allowed: 0, last_login: 0 };
        e.store.put_user(name, user).unwrap();
    }

    /// I3: a planted hash with absurd or malformed parameters is never run. The login answers Err(Corrupt) after
    /// exactly 2 (dummy) operations, quickly, for a right or a wrong password alike, and nothing is counted.
    #[test]
    fn hostile_stored_hash_is_corrupt_at_two_ops_and_counts_nothing() {
        for (label, stored) in hostile::hashes() {
            for state in [State::Migrated, State::WrappedMd5] {
                for password in [PW, "wrong"] {
                    let e = engine_with(DormantStrategy::Wrap, &[]);
                    plant(&e, "alice", state, &stored);
                    let events_before = e.store.audit_count().unwrap();
                    let start = Instant::now();
                    let (out, ops) = with_ops(&e, |e| e.login("alice", password, IP, 100));
                    let took = start.elapsed();
                    assert_eq!(out, Err(StoreError::Corrupt), "{label} {state:?} {password}");
                    assert_eq!(ops, 2, "{label} {state:?} {password}");
                    assert!(took < Duration::from_millis(500), "{label}: took {took:?}");
                    let u = e.store.get_user("alice").unwrap().unwrap();
                    assert_eq!((u.state, u.hash.as_str(), u.failures, u.next_allowed), (state, stored.as_str(), 0, 0), "{label}");
                    assert_eq!(e.store.audit_count().unwrap(), events_before, "{label}");
                    assert!(!e.ips.lock().unwrap().contains_key(IP), "{label}");
                    assert_eq!(e.gate().in_flight(), 0);
                }
            }
        }
    }

    /// The control case: the same shape with sane parameters is an ordinary wrong password (1 operation).
    #[test]
    fn well_formed_planted_hash_is_an_ordinary_wrong_password() {
        let e = engine_with(DormantStrategy::Wrap, &[]);
        plant(&e, "alice", State::Migrated, &hostile::usable());
        let (out, ops) = with_ops(&e, |e| e.login("alice", PW, IP, 100).unwrap());
        assert!(matches!(out, LoginOutcome::InvalidCredentials { .. }));
        assert_eq!(ops, 1);
        assert_eq!(e.store.get_user("alice").unwrap().unwrap().failures, 1);
    }

    /// Without a dummy hash the uniform cost cannot hold, so every login past the gate fails closed at 0 ops.
    #[test]
    fn engine_without_a_dummy_hash_fails_every_login_closed() {
        let mut e = engine_with(DormantStrategy::Wrap, &[]);
        e.import_md5_hash("alice", &md5_hex(PW), 0).unwrap();
        e.import_md5_hash("migr", &md5_hex(PW), 0).unwrap();
        e.login("migr", PW, IP, 1).unwrap();
        let e = e.without_dummy_hash();
        let events_before = e.store.audit_count().unwrap();
        for (name, password) in [("alice", PW), ("alice", "wrong"), ("migr", PW), ("migr", "wrong"), ("ghost", PW)] {
            let (out, ops) = with_ops(&e, |e| e.login(name, password, "10.0.9.9", 100));
            assert_eq!((out, ops), (Err(StoreError::Unavailable), 0), "{name}/{password}");
        }
        assert_eq!(e.state_of("alice").unwrap(), Some(State::Md5));
        assert_eq!(e.store.audit_count().unwrap(), events_before);
        assert_eq!(e.gate().in_flight(), 0);
    }

    #[test]
    fn hash_preview_hides_every_digest_character() {
        let e = engine_with(DormantStrategy::Wrap, &["alice", "bob"]);
        assert_eq!(e.hash_preview("alice").unwrap().as_deref(), Some("md5$<hidden>"));
        e.login("bob", PW, IP, 100).unwrap();
        let full = hash(&e, "bob");
        let (head, digest) = full.rsplit_once('$').unwrap();
        let shown = e.hash_preview("bob").unwrap().unwrap();
        assert_eq!(shown, format!("{head}$<hidden>"));
        assert!(!shown.contains(digest) && !shown.contains(&digest[..6]));
        assert_eq!(e.hash_preview("ghost").unwrap(), None);
    }

    #[test]
    fn export_hashes_returns_full_hashes_in_order_and_skips_unknown_names() {
        let mut e = engine_with(DormantStrategy::Wrap, &["alice", "bob"]);
        e.login("bob", PW, IP, 100).unwrap();
        let names: Vec<String> = ["bob", "ghost", "alice"].iter().map(|n| n.to_string()).collect();
        let exported = e.export_hashes(&names).unwrap();
        assert_eq!(exported, [("bob".to_string(), hash(&e, "bob")), ("alice".to_string(), md5_hex(PW))]);
        assert!(SIM_FAST.verify(PW, &exported[0].1));
    }

    // ---------- Step 3D checkpoint 3: rehash cost (I5, R4) ----------
    /// A policy a little stronger than SIM_FAST, so a SIM_FAST-era migrated hash is stale.
    fn rehash_policy() -> Policy {
        Policy::new(crate::kdf::KdfParams::new(16, 1, 1).unwrap(), DormantStrategy::Wrap, DEADLINE)
    }

    /// Operation counts for a migrated account with a current or a stale hash, right or wrong password, with a
    /// working store and with a store whose writes fail. With the failing store every path is the same Err at 2
    /// operations, so right and wrong passwords cost the same; nothing is counted.
    #[test]
    fn rehash_op_counts_per_path_and_with_a_failing_store() {
        let stale = SIM_FAST.hash(PW).unwrap();
        let fresh = crate::kdf::KdfParams::new(16, 1, 1).unwrap().hash(PW).unwrap();
        // (stored hash, password, ops with a working store, ops when writes fail)
        let cases = [(&stale, PW, 2), (&stale, "wrong", 2), (&fresh, PW, 1), (&fresh, "wrong", 1)];
        for (stored, password, ops_ok) in cases {
            for failing in [false, true] {
                let e = Engine::with_store(rehash_policy(), FailingStore::default());
                let user = UserRecord { hash: stored.clone(), state: State::Migrated, failures: 0, next_allowed: 0, last_login: 0 };
                e.store.inner.put_user("alice", user).unwrap();
                let before = snapshot(&e, "alice");
                e.store.fail_writes.set(failing);
                let (out, ops) = with_ops(&e, |e| e.login("alice", password, IP, 100));
                let label = format!("stale={} {password} failing={failing}", *stored == stale);
                if failing {
                    assert_eq!((out, ops), (Err(StoreError::Unavailable), 2), "{label}");
                    assert_eq!(snapshot(&e, "alice"), before, "{label}");
                } else {
                    assert!(out.is_ok(), "{label}");
                    assert_eq!(ops, ops_ok, "{label}");
                }
            }
        }
    }

    /// Hostile or unusable stored hashes stay Err(Corrupt) at 2 operations under a policy that would otherwise
    /// rehash, and are never replaced.
    #[test]
    fn hostile_stored_hashes_are_never_rehashed() {
        for (label, stored) in hostile::hashes() {
            let e = Engine::new(rehash_policy());
            plant(&e, "alice", State::Migrated, &stored);
            let (out, ops) = with_ops(&e, |e| e.login("alice", PW, IP, 100));
            assert_eq!((out, ops), (Err(StoreError::Corrupt), 2), "{label}");
            assert_eq!(hash(&e, "alice"), stored, "{label}");
            assert_eq!(e.store.audit_count().unwrap(), 0, "{label}");
        }
    }

    // ---------- Step 3D checkpoint 4: the username oracle (variant B) ----------
    const PROBE_IP: &str = "10.0.5.5";

    /// The public answers an IP gets for `n` attempts on `name` at `now`.
    fn probe_answers<S: Store>(e: &Engine<S>, name: &str, n: usize, now: u64) -> Vec<PublicOutcome> {
        (0..n).map(|_| public_result(&e.login(name, "guess", PROBE_IP, now), now)).collect()
    }

    /// An IP probing a locked account sees exactly what an IP probing an unknown name sees, and is throttled after
    /// the same number of attempts.
    #[test]
    fn locked_account_and_unknown_name_throttle_the_ip_alike() {
        let locked = engine_with(DormantStrategy::Wrap, &["alice"]);
        locked.login("alice", "wrong", "10.0.0.7", 100).unwrap(); // in backoff until 102, from another IP
        let unknown = engine_with(DormantStrategy::Wrap, &["alice"]);
        let a = probe_answers(&locked, "alice", 9, 101);
        let b = probe_answers(&unknown, "ghost", 9, 101);
        assert_eq!(a, b);
        assert_eq!(a[..6], [PublicOutcome::Denied; 6]);
        assert!(a[6..].iter().all(|o| matches!(o, PublicOutcome::TooManyAttempts { .. })), "{a:?}");
        assert_eq!(locked.ip_failures(PROBE_IP), unknown.ip_failures(PROBE_IP));
        assert_eq!(locked.store.get_user("alice").unwrap().unwrap().failures, 1); // never counted on the account
    }

    /// The same for an expired account: the first attempt expires it lazily, the rest find it expired.
    #[test]
    fn expired_account_and_unknown_name_throttle_the_ip_alike() {
        let expired = engine_with(DormantStrategy::Expire, &["alice"]);
        let unknown = engine_with(DormantStrategy::Expire, &["alice"]);
        let a = probe_answers(&expired, "alice", 9, DEADLINE + 1);
        let b = probe_answers(&unknown, "ghost", 9, DEADLINE + 1);
        assert_eq!(a, b);
        assert_eq!(a[..6], [PublicOutcome::Denied; 6]);
        assert!(a[6..].iter().all(|o| matches!(o, PublicOutcome::TooManyAttempts { .. })), "{a:?}");
        assert_eq!(expired.state_of("alice").unwrap(), Some(State::Expired));
        assert_eq!(expired.ip_failures(PROBE_IP), 6);
        // Already expired (from a fresh IP): charged too.
        expired.login("alice", PW, "10.0.5.6", DEADLINE + 2).unwrap();
        assert_eq!(expired.ip_failures("10.0.5.6"), 1);
    }

    /// I7 on the newly charged paths: if the event (or the expiry write) cannot be stored, the answer is Err and
    /// the IP is not charged.
    #[test]
    fn failing_store_charges_nothing_on_the_throttled_and_expired_paths() {
        // Account throttle.
        let e = failing_engine(DormantStrategy::Wrap, &["alice"]);
        e.login("alice", "wrong", "10.0.0.7", 100).unwrap();
        e.store.fail_audit.set(true);
        assert_eq!(e.login("alice", PW, PROBE_IP, 101), Err(StoreError::Unavailable));
        assert_eq!(e.ip_failures(PROBE_IP), 0);
        // Lazy expiry: the compare-and-swap with its event fails.
        let e = failing_engine(DormantStrategy::Expire, &["alice"]);
        e.store.fail_audit.set(true);
        assert_eq!(e.login("alice", PW, PROBE_IP, DEADLINE), Err(StoreError::Unavailable));
        assert_eq!((e.ip_failures(PROBE_IP), e.state_of("alice").unwrap()), (0, Some(State::Md5)));
        // Already expired.
        e.store.fail_audit.set(false);
        e.login("alice", PW, "10.0.0.7", DEADLINE).unwrap();
        e.store.fail_audit.set(true);
        assert_eq!(e.login("alice", PW, PROBE_IP, DEADLINE + 1), Err(StoreError::Unavailable));
        assert_eq!(e.ip_failures(PROBE_IP), 0);
    }

    // ---------- Read-only status methods (Phase 2) ----------

    /// Everything a status read could change: audit rows, account counts, Argon2 work, shed logins, IP failures.
    fn status_snapshot<S: Store>(e: &Engine<S>, ip: &str) -> (usize, (usize, usize, usize, usize), u64, u64, u32) {
        let c = e.counts().unwrap();
        (e.audit_count().unwrap(), (c.md5, c.wrapped, c.migrated, c.expired), e.argon2_ops(), e.shed_count(), e.ip_failures(ip))
    }

    #[test]
    fn status_reads_change_nothing() {
        let e = engine_with(DormantStrategy::Wrap, &["a", "b", "c"]);
        e.login("a", PW, IP, 10).unwrap();
        e.login("b", "wrong", IP, 11).unwrap();
        e.login("nobody", "wrong", IP, 12).unwrap();
        let before = status_snapshot(&e, IP);
        for _ in 0..20 {
            assert_eq!(e.recent_audit(50).unwrap().len(), 6);
            e.audit_count().unwrap();
            e.audit_count_by_kind().unwrap();
            e.admission_in_flight();
            e.admission_capacity();
        }
        assert_eq!(status_snapshot(&e, IP), before);
        assert_eq!(e.gate().in_flight(), 0);
    }

    #[test]
    fn recent_audit_is_capped_at_100_and_keeps_the_newest() {
        let names: Vec<String> = (0..150).map(|i| format!("user{i:03}")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let e = engine_with(DormantStrategy::Wrap, &refs);
        let all = e.recent_audit(1000).unwrap();
        assert_eq!(all.len(), STATUS_AUDIT_MAX);
        assert_eq!(all.iter().map(|r| r.id).collect::<Vec<_>>(), (51..=150).collect::<Vec<u64>>());
        assert_eq!(e.recent_audit(5).unwrap().iter().map(|r| r.id).collect::<Vec<_>>(), vec![146, 147, 148, 149, 150]);
        assert!(e.recent_audit(0).unwrap().is_empty());
        assert_eq!(e.audit_count().unwrap(), 150);
    }

    #[test]
    fn audit_count_by_kind_lists_all_13_kinds_in_order_and_adds_up() {
        let e = engine_with(DormantStrategy::Wrap, &["a", "b"]);
        e.login("a", PW, IP, 10).unwrap();
        e.login("b", "wrong", IP, 11).unwrap();
        e.login("b", "wrong", IP, 11).unwrap();
        e.login("ghost", "wrong", IP, 12).unwrap();
        let by_kind = e.audit_count_by_kind().unwrap();
        assert_eq!(by_kind.iter().map(|(k, _)| *k).collect::<Vec<_>>(), AuditKind::ALL.to_vec());
        assert_eq!(by_kind.iter().map(|(_, n)| n).sum::<usize>(), e.audit_count().unwrap());
        let count = |kind: AuditKind| by_kind.iter().find(|(k, _)| *k == kind).map(|(_, n)| *n);
        assert_eq!(count(AuditKind::AccountImported), Some(2));
        assert_eq!(count(AuditKind::LoginMigrated), Some(1));
        assert_eq!(count(AuditKind::LoginBadPassword), Some(1));
        assert_eq!(count(AuditKind::LoginBlockedAccountThrottle), Some(1));
        assert_eq!(count(AuditKind::LoginUnknownUser), Some(1));
        assert_eq!(count(AuditKind::PasswordReset), Some(0));
    }

    #[test]
    fn status_reads_fail_with_a_failing_store() {
        let e = failing_engine(DormantStrategy::Wrap, &["alice"]);
        assert_eq!(e.audit_count_by_kind().unwrap()[10], (AuditKind::AccountImported, 1));
        e.store.fail_reads.set(true);
        assert_eq!(e.recent_audit(10).err(), Some(StoreError::Unavailable));
        assert_eq!(e.audit_count().err(), Some(StoreError::Unavailable));
        assert_eq!(e.audit_count_by_kind().err(), Some(StoreError::Unavailable));
        assert_eq!((e.admission_in_flight(), e.admission_capacity()), (0, crate::policy::DEFAULT_MAX_CONCURRENT_LOGINS));
    }

    #[test]
    fn admission_getters_and_policy_getters_report_the_configuration() {
        let policy = Policy::new(SIM_FAST, DormantStrategy::Expire, 777).with_max_concurrent_logins(3);
        assert_eq!((policy.kdf(), policy.strategy(), policy.migration_deadline(), policy.max_concurrent_logins()), (SIM_FAST, DormantStrategy::Expire, 777, 3));
        let e = Engine::new(policy);
        assert_eq!((e.admission_in_flight(), e.admission_capacity()), (0, 3));
        let permit = e.gate().try_acquire();
        assert!(permit.is_some());
        assert_eq!(e.admission_in_flight(), 1);
        drop(permit);
        assert_eq!(e.admission_in_flight(), 0);
    }
}
