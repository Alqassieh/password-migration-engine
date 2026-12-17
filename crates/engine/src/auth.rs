use crate::kdf::{backoff, ct_eq, md5_hex, preview};
use crate::policy::{DormantStrategy, LoginOutcome, Policy, Scope, State};
use crate::store::{MemoryStore, Store, StoreError, UserRecord};
use std::collections::BTreeMap;

struct IpRecord {
    failures: u32,
    last_failure: u64,
    next_allowed: u64,
}

#[derive(Default)]
pub struct Counts {
    pub md5: usize,
    pub wrapped: usize,
    pub migrated: usize,
    pub expired: usize,
}

pub struct Engine<S: Store = MemoryStore> {
    store: S,
    ips: BTreeMap<String, IpRecord>,
    policy: Policy,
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
        Self { store, ips: BTreeMap::new(), policy }
    }

    /// Loads an existing legacy MD5 hash into the database in the unmigrated `Md5` state.
    pub fn import_md5_hash(&mut self, name: &str, existing_md5_hash: &str, last_login: u64) -> Result<(), StoreError> {
        self.store.put_user(
            name,
            UserRecord {
                hash: existing_md5_hash.to_lowercase(),
                state: State::Md5,
                failures: 0,
                next_allowed: 0,
                last_login,
            },
        )
    }

    /// Returns the current migration state of a given user.
    pub fn state_of(&self, name: &str) -> Result<Option<State>, StoreError> {
        Ok(self.store.get_user(name)?.map(|u| u.state))
    }

    /// Returns a copy of the stored hash of a given user (empty once expired).
    pub fn hash_of(&self, name: &str) -> Result<Option<String>, StoreError> {
        Ok(self.store.get_user(name)?.map(|u| u.hash))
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

    /// Tracks failed login attempts per IP address and applies backoff after free attempts.
    fn record_ip_failure(&mut self, ip: &str, now: u64) -> u64 {
        let window = self.policy.ip_window_secs;
        let free = self.policy.ip_free_failures;
        let cap = self.policy.max_delay_secs;
        let rec = self
            .ips
            .entry(ip.to_string())
            .or_insert(IpRecord { failures: 0, last_failure: 0, next_allowed: 0 });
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

    /// Authenticates a user, enforces per-IP/per-account throttling, and silently upgrades hashes to Argon2id on success.
    ///
    /// A store failure is returned as `Err`, never as a login outcome. It fails closed: nothing is counted
    /// against the account or the IP, and no success or migration is reported.
    pub fn login(&mut self, name: &str, password: &str, ip: &str, now: u64) -> Result<LoginOutcome, StoreError> {
        // 1) Check per-IP rate limit
        if let Some(rec) = self.ips.get_mut(ip) {
            if now.saturating_sub(rec.last_failure) > self.policy.ip_window_secs {
                rec.failures = 0;
                rec.next_allowed = 0;
            }
            if now < rec.next_allowed {
                return Ok(LoginOutcome::Throttled { scope: Scope::Ip, retry_at: rec.next_allowed });
            }
        }

        // Reject unknown usernames while still counting against the IP
        let Some(mut user) = self.store.get_user(name)? else {
            let retry_at = self.record_ip_failure(ip, now).max(now);
            return Ok(LoginOutcome::InvalidCredentials { retry_at });
        };

        let kdf = self.policy.kdf;
        let strategy = self.policy.strategy;
        let deadline = self.policy.migration_deadline;
        let cap = self.policy.max_delay_secs;

        // 2) Check per-account escalating delay
        if now < user.next_allowed {
            return Ok(LoginOutcome::Throttled { scope: Scope::Account, retry_at: user.next_allowed });
        }

        // 3) Option A: expire legacy MD5 hashes once the migration deadline passes
        if strategy == DormantStrategy::Expire && user.state == State::Md5 && now >= deadline {
            user.hash.clear();
            user.state = State::Expired;
            self.store.put_user(name, user.clone())?;
        }
        if user.state == State::Expired {
            return Ok(LoginOutcome::PasswordResetRequired);
        }

        // 4) Verify credentials based on the account's current hash format
        let ok = match user.state {
            State::Md5 => ct_eq(&md5_hex(password), &user.hash),
            State::WrappedMd5 => kdf.verify(&md5_hex(password), &user.hash),
            State::Migrated => kdf.verify(password, &user.hash),
            State::Expired => false,
        };

        // Never upgrade on a failed guess; apply exponential backoff instead
        if !ok {
            user.failures += 1;
            let acct_next = now + backoff(user.failures, cap);
            user.next_allowed = acct_next;
            self.store.put_user(name, user)?;
            let ip_next = self.record_ip_failure(ip, now);
            return Ok(LoginOutcome::InvalidCredentials { retry_at: acct_next.max(ip_next) });
        }

        // 5) On valid login, reset counters and silently rehash into direct Argon2id
        let from = user.state;
        user.failures = 0;
        user.next_allowed = 0;
        user.last_login = now;
        let migrated_now = from != State::Migrated;
        if migrated_now {
            user.hash = kdf.hash(password);
            user.state = State::Migrated;
        }
        self.store.put_user(name, user)?;
        Ok(LoginOutcome::Success { migrated_now, from })
    }

    /// Resets an expired or forgotten password directly into a fresh Argon2id hash.
    pub fn reset_password(&mut self, name: &str, new_password: &str, now: u64) -> Result<bool, StoreError> {
        let kdf = self.policy.kdf;
        match self.store.get_user(name)? {
            None => Ok(false),
            Some(mut u) => {
                u.hash = kdf.hash(new_password);
                u.state = State::Migrated;
                u.failures = 0;
                u.next_allowed = 0;
                u.last_login = now;
                self.store.put_user(name, u)?;
                Ok(true)
            }
        }
    }

    /// Option A batch job: purges all remaining unmigrated MD5 hashes after the deadline.
    /// All changes are written in one batch, so a store failure leaves every account as it was.
    pub fn expire_dormant(&mut self, now: u64) -> Result<usize, StoreError> {
        if now < self.policy.migration_deadline {
            return Ok(0);
        }
        let mut batch = Vec::new();
        for name in self.store.names_in_state(State::Md5)? {
            if let Some(mut u) = self.store.get_user(&name)? {
                u.hash.clear();
                u.state = State::Expired;
                batch.push((name, u));
            }
        }
        let n = batch.len();
        self.store.put_users(batch)?;
        Ok(n)
    }

    /// Option B batch job: wraps inactive MD5 hashes as Argon2id(MD5(password)) at rest.
    /// All changes are written in one batch, so a store failure leaves every account as it was.
    pub fn wrap_dormant_users(&mut self, now: u64, dormant_after_secs: u64) -> Result<usize, StoreError> {
        let kdf = self.policy.kdf;
        let mut batch = Vec::new();
        for name in self.store.names_in_state(State::Md5)? {
            let Some(mut u) = self.store.get_user(&name)? else { continue };
            if now.saturating_sub(u.last_login) >= dormant_after_secs {
                let wrapped = kdf.hash(&u.hash);
                u.hash = wrapped;
                u.state = State::WrappedMd5;
                batch.push((name, u));
            }
        }
        let n = batch.len();
        self.store.put_users(batch)?;
        Ok(n)
    }

    /// Exports sample `username:hash` slices formatted for hashcat and John the Ripper.
    pub fn export_hash_slice(&self, count: usize) -> Result<(), StoreError> {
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
    pub fn inspect_user(&mut self, name: &str, probe: &str, ip: &str, now: u64) -> Result<(), StoreError> {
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
        let mut e = engine_with(DormantStrategy::Wrap, &["alice"]);
        assert!(is_migrating_success(e.login("alice", PW, IP, 100).unwrap(), State::Md5));
        assert_eq!(e.state_of("alice").unwrap(), Some(State::Migrated));
        assert!(hash(&e, "alice").starts_with("$argon2id$"));
        assert!(!hash(&e, "alice").contains(&md5_hex(PW)));
        // The new hash is of the password itself, not of its MD5.
        assert!(SIM_FAST.verify(PW, &hash(&e, "alice")));
    }

    #[test]
    fn second_login_does_not_rehash() {
        let mut e = engine_with(DormantStrategy::Wrap, &["alice"]);
        e.login("alice", PW, IP, 100).unwrap();
        let before = hash(&e, "alice");
        let out = e.login("alice", PW, IP, 101).unwrap();
        assert_eq!(out, LoginOutcome::Success { migrated_now: false, from: State::Migrated });
        assert_eq!(hash(&e, "alice"), before);
    }

    // ---------- b) wrong password never migrates ----------
    #[test]
    fn wrong_password_never_migrates() {
        let mut e = engine_with(DormantStrategy::Wrap, &["alice"]);
        let out = e.login("alice", "wrong", IP, 100).unwrap();
        assert_eq!(out, LoginOutcome::InvalidCredentials { retry_at: 102 });
        assert_eq!(e.state_of("alice").unwrap(), Some(State::Md5));
        assert_eq!(hash(&e, "alice"), md5_hex(PW));
    }

    // ---------- c) per-account backoff ----------
    #[test]
    fn account_backoff_blocks_even_the_right_password_until_retry_at() {
        let mut e = engine_with(DormantStrategy::Wrap, &["alice"]);
        assert_eq!(e.login("alice", "wrong", IP, 100).unwrap(), LoginOutcome::InvalidCredentials { retry_at: 102 });
        let blocked = LoginOutcome::Throttled { scope: Scope::Account, retry_at: 102 };
        assert_eq!(e.login("alice", PW, IP, 100).unwrap(), blocked);
        assert_eq!(e.login("alice", PW, IP, 101).unwrap(), blocked);
        assert!(is_migrating_success(e.login("alice", PW, IP, 102).unwrap(), State::Md5));
    }

    #[test]
    fn account_backoff_doubles_and_success_resets_it() {
        let mut e = engine_with(DormantStrategy::Wrap, &["alice"]);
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
        let mut e = engine_with(DormantStrategy::Wrap, &["alice"]);
        e.login("alice", "wrong", IP, 100).unwrap();
        for _ in 0..10 {
            assert!(matches!(e.login("alice", "wrong", IP, 101).unwrap(), LoginOutcome::Throttled { scope: Scope::Account, .. }));
        }
        assert_eq!(e.store.get_user("alice").unwrap().unwrap().failures, 1);
        assert_eq!(e.ips[IP].failures, 1);
    }

    // ---------- d) unknown usernames ----------
    #[test]
    fn unknown_username_is_invalid_and_counts_against_the_ip() {
        let mut e = engine_with(DormantStrategy::Wrap, &[]);
        assert!(matches!(e.login("ghost", PW, IP, 100).unwrap(), LoginOutcome::InvalidCredentials { .. }));
        assert_eq!(e.ips[IP].failures, 1);
        assert_eq!(e.state_of("ghost").unwrap(), None);
    }

    /// Surprising: the retry_at value tells a caller whether the username exists.
    #[test]
    fn retry_at_differs_between_unknown_and_known_usernames() {
        let mut e = engine_with(DormantStrategy::Wrap, &["alice"]);
        assert_eq!(e.login("ghost", "wrong", "10.0.0.1", 100).unwrap(), LoginOutcome::InvalidCredentials { retry_at: 100 });
        assert_eq!(e.login("alice", "wrong", "10.0.0.2", 100).unwrap(), LoginOutcome::InvalidCredentials { retry_at: 102 });
    }

    // ---------- e) per-IP throttle ----------
    /// Surprising: with 5 free failures, the 6th attempt is still evaluated and only the 7th is throttled.
    #[test]
    fn ip_is_throttled_after_the_sixth_failure() {
        let names = ["u1", "u2", "u3", "u4", "u5", "u6", "u7"];
        let mut e = engine_with(DormantStrategy::Wrap, &names);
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
        let mut e = engine_with(DormantStrategy::Wrap, &names);
        for name in &names[..5] {
            e.login(name, "wrong", IP, 100).unwrap();
        }
        assert!(is_migrating_success(e.login("u6", PW, IP, 100).unwrap(), State::Md5));
    }

    /// The block itself lifts at retry_at; the failure count survives until the window passes.
    #[test]
    fn ip_block_lifts_at_retry_at_but_keeps_escalating_within_the_window() {
        let mut e = engine_with(DormantStrategy::Wrap, &[]);
        for i in 0..6 {
            e.login(&format!("ghost{}", i), "wrong", IP, 100).unwrap();
        }
        assert_eq!(e.login("ghost6", "wrong", IP, 102).unwrap(), LoginOutcome::InvalidCredentials { retry_at: 106 });
        assert!(matches!(e.login("ghost7", "wrong", IP, 105).unwrap(), LoginOutcome::Throttled { scope: Scope::Ip, .. }));
    }

    #[test]
    fn ip_failures_are_forgotten_after_the_window() {
        let mut e = engine_with(DormantStrategy::Wrap, &["alice"]);
        for i in 0..6 {
            e.login(&format!("ghost{}", i), "wrong", IP, 100).unwrap();
        }
        let after_window = 100 + e.policy.ip_window_secs + 1;
        e.login("ghost6", "wrong", IP, after_window).unwrap();
        assert_eq!(e.ips[IP].failures, 1);
        assert!(is_migrating_success(e.login("alice", PW, IP, after_window).unwrap(), State::Md5));
    }

    /// Surprising: unlike the account counter, the IP counter is not cleared by a successful login.
    #[test]
    fn successful_login_does_not_reset_ip_failures() {
        let mut e = engine_with(DormantStrategy::Wrap, &["alice"]);
        e.login("ghost", "wrong", IP, 100).unwrap();
        e.login("alice", PW, IP, 101).unwrap();
        assert_eq!(e.ips[IP].failures, 1);
    }

    // ---------- f) expire strategy ----------
    #[test]
    fn expire_strategy_still_migrates_just_before_the_deadline() {
        let mut e = engine_with(DormantStrategy::Expire, &["alice"]);
        assert!(is_migrating_success(e.login("alice", PW, IP, DEADLINE - 1).unwrap(), State::Md5));
    }

    #[test]
    fn expire_strategy_requires_reset_at_the_deadline() {
        let mut e = engine_with(DormantStrategy::Expire, &["alice"]);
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
        let mut e = engine_with(DormantStrategy::Expire, &["alice"]);
        assert_eq!(e.login("alice", "wrong", IP, DEADLINE).unwrap(), LoginOutcome::PasswordResetRequired);
        assert!(!e.ips.contains_key(IP));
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
    /// Surprising: importing an existing username silently replaces a migrated account with MD5.
    #[test]
    fn reimport_downgrades_a_migrated_account() {
        let mut e = engine_with(DormantStrategy::Wrap, &["alice"]);
        e.login("alice", PW, IP, 100).unwrap();
        e.import_md5_hash("alice", &md5_hex("other"), 200).unwrap();
        assert_eq!(e.state_of("alice").unwrap(), Some(State::Md5));
        assert_eq!(hash(&e, "alice"), md5_hex("other"));
    }

    // ---------- store failures (test-only store double) ----------
    use std::cell::Cell;

    /// Wraps a MemoryStore. Reads, single writes and batch writes can each be made to fail on their own.
    #[derive(Default)]
    struct FailingStore {
        inner: MemoryStore,
        fail_reads: Cell<bool>,
        fail_writes: Cell<bool>,
        fail_batch: Cell<bool>,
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
            fail_if(&self.fail_writes)?;
            self.inner.put_user(name, user)
        }
        fn put_users(&self, batch: Vec<(String, UserRecord)>) -> Result<(), StoreError> {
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
            ip: e.ips.get(IP).map(|r| (r.failures, r.last_failure, r.next_allowed)),
        }
    }

    #[test]
    fn read_failure_is_a_store_error_and_counts_nothing() {
        let mut e = failing_engine(DormantStrategy::Wrap, &["alice"]);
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
    fn unknown_user_is_unaffected_by_failing_writes() {
        let mut e = failing_engine(DormantStrategy::Wrap, &["alice"]);
        e.store.fail_writes.set(true);
        e.store.fail_batch.set(true);
        let before = snapshot(&e, "alice");
        assert_eq!(e.login("ghost", "wrong", IP, 100), Ok(LoginOutcome::InvalidCredentials { retry_at: 100 }));
        let after = snapshot(&e, "alice");
        // Unchanged behavior: no account is touched, and the unknown name counts once against the IP.
        assert_eq!(after.account, before.account);
        assert_eq!(before.ip, None);
        assert_eq!(after.ip, Some((1, 100, 0)));
    }

    #[test]
    fn throttled_account_is_unaffected_by_failing_writes() {
        let mut e = failing_engine(DormantStrategy::Wrap, &["alice"]);
        assert_eq!(e.login("alice", "wrong", IP, 100), Ok(LoginOutcome::InvalidCredentials { retry_at: 102 }));
        let before = snapshot(&e, "alice");
        e.store.fail_writes.set(true);
        assert_eq!(e.login("alice", PW, IP, 101), Ok(LoginOutcome::Throttled { scope: Scope::Account, retry_at: 102 }));
        assert_eq!(snapshot(&e, "alice"), before);
    }

    #[test]
    fn expire_save_failure_is_a_store_error_and_changes_nothing() {
        let mut e = failing_engine(DormantStrategy::Expire, &["alice"]);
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
        let mut e = failing_engine(DormantStrategy::Wrap, &["alice"]);
        let before = snapshot(&e, "alice");
        e.store.fail_writes.set(true);
        assert_eq!(e.login("alice", "wrong", IP, 100), Err(StoreError::Unavailable));
        assert_eq!(snapshot(&e, "alice"), before);
        assert_eq!(before.account.as_ref().unwrap().2, 0);
        assert_eq!(before.ip, None);
    }

    #[test]
    fn right_password_save_failure_reports_no_success_or_migration() {
        let mut e = failing_engine(DormantStrategy::Wrap, &["alice"]);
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
}
