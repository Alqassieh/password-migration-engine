use crate::kdf::{backoff, ct_eq, md5_hex, preview};
use crate::policy::{DormantStrategy, LoginOutcome, Policy, Scope, State};
use std::collections::BTreeMap;

pub struct User {
    pub hash: String,
    pub state: State,
    failures: u32,
    next_allowed: u64,
    last_login: u64,
}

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

pub struct Engine {
    pub users: BTreeMap<String, User>,
    ips: BTreeMap<String, IpRecord>,
    policy: Policy,
}

impl Engine {
    /// Initializes an empty password migration engine with the given policy.
    pub fn new(policy: Policy) -> Self {
        Self { users: BTreeMap::new(), ips: BTreeMap::new(), policy }
    }

    /// Loads an existing legacy MD5 hash into the database in the unmigrated `Md5` state.
    pub fn import_md5_hash(&mut self, name: &str, existing_md5_hash: &str, last_login: u64) {
        self.users.insert(
            name.to_string(),
            User {
                hash: existing_md5_hash.to_lowercase(),
                state: State::Md5,
                failures: 0,
                next_allowed: 0,
                last_login,
            },
        );
    }

    /// Returns the current migration state of a given user.
    pub fn state_of(&self, name: &str) -> Option<State> {
        self.users.get(name).map(|u| u.state)
    }

    /// Counts how many accounts are currently in each migration state.
    pub fn counts(&self) -> Counts {
        let mut c = Counts::default();
        for u in self.users.values() {
            match u.state {
                State::Md5 => c.md5 += 1,
                State::WrappedMd5 => c.wrapped += 1,
                State::Migrated => c.migrated += 1,
                State::Expired => c.expired += 1,
            }
        }
        c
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
    pub fn login(&mut self, name: &str, password: &str, ip: &str, now: u64) -> LoginOutcome {
        // 1) Check per-IP rate limit
        if let Some(rec) = self.ips.get_mut(ip) {
            if now.saturating_sub(rec.last_failure) > self.policy.ip_window_secs {
                rec.failures = 0;
                rec.next_allowed = 0;
            }
            if now < rec.next_allowed {
                return LoginOutcome::Throttled { scope: Scope::Ip, retry_at: rec.next_allowed };
            }
        }

        // Reject unknown usernames while still counting against the IP
        if !self.users.contains_key(name) {
            let retry_at = self.record_ip_failure(ip, now).max(now);
            return LoginOutcome::InvalidCredentials { retry_at };
        }

        let kdf = self.policy.kdf;
        let strategy = self.policy.strategy;
        let deadline = self.policy.migration_deadline;
        let cap = self.policy.max_delay_secs;
        let user = self.users.get_mut(name).unwrap();

        // 2) Check per-account escalating delay
        if now < user.next_allowed {
            return LoginOutcome::Throttled { scope: Scope::Account, retry_at: user.next_allowed };
        }

        // 3) Option A: expire legacy MD5 hashes once the migration deadline passes
        if strategy == DormantStrategy::Expire && user.state == State::Md5 && now >= deadline {
            user.hash.clear();
            user.state = State::Expired;
        }
        if user.state == State::Expired {
            return LoginOutcome::PasswordResetRequired;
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
            let ip_next = self.record_ip_failure(ip, now);
            return LoginOutcome::InvalidCredentials { retry_at: acct_next.max(ip_next) };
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
        LoginOutcome::Success { migrated_now, from }
    }

    /// Resets an expired or forgotten password directly into a fresh Argon2id hash.
    pub fn reset_password(&mut self, name: &str, new_password: &str, now: u64) -> bool {
        let kdf = self.policy.kdf;
        match self.users.get_mut(name) {
            None => false,
            Some(u) => {
                u.hash = kdf.hash(new_password);
                u.state = State::Migrated;
                u.failures = 0;
                u.next_allowed = 0;
                u.last_login = now;
                true
            }
        }
    }

    /// Option A batch job: purges all remaining unmigrated MD5 hashes after the deadline.
    pub fn expire_dormant(&mut self, now: u64) -> usize {
        if now < self.policy.migration_deadline {
            return 0;
        }
        let mut n = 0;
        for u in self.users.values_mut() {
            if u.state == State::Md5 {
                u.hash.clear();
                u.state = State::Expired;
                n += 1;
            }
        }
        n
    }

    /// Option B batch job: wraps inactive MD5 hashes as Argon2id(MD5(password)) at rest.
    pub fn wrap_dormant_users(&mut self, now: u64, dormant_after_secs: u64) -> usize {
        let kdf = self.policy.kdf;
        let mut n = 0;
        for u in self.users.values_mut() {
            if u.state == State::Md5 && now.saturating_sub(u.last_login) >= dormant_after_secs {
                let wrapped = kdf.hash(&u.hash);
                u.hash = wrapped;
                u.state = State::WrappedMd5;
                n += 1;
            }
        }
        n
    }

    /// Exports sample `username:hash` slices formatted for hashcat and John the Ripper.
    pub fn export_hash_slice(&self, count: usize) {
        let sections = [
            (State::Md5, "MD5 (unsalted)  | hashcat -m 0 --username | john --format=raw-md5"),
            (State::WrappedMd5, "Argon2id(MD5(pw)) wrapped | candidates must be MD5 hex strings"),
            (State::Migrated, "Argon2id PHC | john --format=argon2"),
        ];
        for (state, title) in sections {
            println!("# {}", title);
            let mut shown = 0;
            for (name, u) in self.users.iter().filter(|(_, u)| u.state == state).take(count) {
                println!("{}:{}", name, u.hash);
                shown += 1;
            }
            if shown == 0 {
                println!("# (none in this state)");
            }
        }
    }

    /// Displays a user's stored state before and after attempting a live login.
    pub fn inspect_user(&mut self, name: &str, probe: &str, ip: &str, now: u64) {
        match self.users.get(name) {
            None => {
                println!("  [inspect] {}: not found", name);
                return;
            }
            Some(u) => println!("  [inspect] {} state={} hash={}", name, u.state.label(), preview(&u.hash)),
        }
        let out = self.login(name, probe, ip, now);
        println!("            login(t={}, ip={}) -> {:?}", now, ip, out);
        println!("            notice: {}", out.notice(now));
        if let Some(u) = self.users.get(name) {
            println!("            state after = {}", u.state.label());
        }
    }
}
