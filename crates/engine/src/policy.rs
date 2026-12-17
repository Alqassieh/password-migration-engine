use crate::kdf::KdfParams;

// ---------- Data Models ----------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Md5,
    WrappedMd5,
    Migrated,
    Expired,
}

impl State {
    /// Returns a human-readable label for the current migration state.
    pub fn label(&self) -> &'static str {
        match self {
            State::Md5 => "md5",
            State::WrappedMd5 => "wrapped",
            State::Migrated => "migrated",
            State::Expired => "expired",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Scope {
    Account,
    Ip,
}

#[derive(Debug, PartialEq)]
pub enum LoginOutcome {
    Success { migrated_now: bool, from: State },
    InvalidCredentials { retry_at: u64 },
    Throttled { scope: Scope, retry_at: u64 },
    PasswordResetRequired,
}

impl LoginOutcome {
    /// Generates a user-friendly status message explaining the login result or wait time.
    pub fn notice(&self, now: u64) -> String {
        match self {
            LoginOutcome::Success { migrated_now: true, from } => {
                format!("Signed in. Password storage upgraded (was: {}).", from.label())
            }
            LoginOutcome::Success { .. } => "Signed in.".to_string(),
            LoginOutcome::InvalidCredentials { retry_at } => format!(
                "Incorrect username or password. Try again in {}s (t={}).",
                retry_at.saturating_sub(now),
                retry_at
            ),
            LoginOutcome::Throttled { scope, retry_at } => format!(
                "Too many attempts from this {}. Try again in {}s (t={}).",
                if *scope == Scope::Ip { "network address" } else { "account" },
                retry_at.saturating_sub(now),
                retry_at
            ),
            LoginOutcome::PasswordResetRequired => {
                "Your old password has expired. Please reset it to continue.".to_string()
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum DormantStrategy {
    Expire, // OWASP Option A: purge legacy MD5 hashes after deadline and force reset
    Wrap,   // OWASP Option B: wrap MD5 hashes inside Argon2id(MD5(password))
}

pub struct Policy {
    pub(crate) kdf: KdfParams,
    pub(crate) strategy: DormantStrategy,
    pub(crate) migration_deadline: u64,
    pub(crate) max_delay_secs: u64,
    pub(crate) ip_free_failures: u32,
    pub(crate) ip_window_secs: u64,
}

impl Policy {
    /// Creates a migration policy with standard rate-limiting defaults.
    pub fn new(kdf: KdfParams, strategy: DormantStrategy, migration_deadline: u64) -> Self {
        Self {
            kdf,
            strategy,
            migration_deadline,
            max_delay_secs: 3600,
            ip_free_failures: 5,
            ip_window_secs: 3600,
        }
    }
}
