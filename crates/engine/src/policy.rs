use crate::kdf::KdfParams;
use crate::store::StoreError;

/// The default number of logins that may be past the IP check at once (see `Policy::with_max_concurrent_logins`).
pub const DEFAULT_MAX_CONCURRENT_LOGINS: usize = 16;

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
    /// Shed by the admission gate before any work: too many logins were in progress. Not audited.
    Overloaded { retry_at: u64 },
}

/// What an outside caller may be told about a login. Built only through `LoginOutcome::public` or `public_result`.
///
/// Wrong password, unknown user, throttled account and expired account all become the same `Denied`, so the
/// answer reveals neither whether a username exists nor the state of its account. A legitimate user who is
/// locked out or expired also just sees `Denied`: they recover by waiting out the backoff, or by a reset reached
/// through a separate route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicOutcome {
    Success,
    Denied,
    /// Only for IP-scope throttling and load shedding, which describe the caller's network or the service,
    /// never an account.
    TooManyAttempts { retry_after: u64 },
    /// The account store failed.
    Unavailable,
}

/// Maps a login result, including a store error, to what an outside caller may see.
pub fn public_result(result: &Result<LoginOutcome, StoreError>, now: u64) -> PublicOutcome {
    match result {
        Ok(outcome) => outcome.public(now),
        Err(_) => PublicOutcome::Unavailable,
    }
}

impl LoginOutcome {
    /// What an outside caller may be told about this outcome.
    pub fn public(&self, now: u64) -> PublicOutcome {
        match self {
            LoginOutcome::Success { .. } => PublicOutcome::Success,
            LoginOutcome::InvalidCredentials { .. }
            | LoginOutcome::Throttled { scope: Scope::Account, .. }
            | LoginOutcome::PasswordResetRequired => PublicOutcome::Denied,
            LoginOutcome::Throttled { scope: Scope::Ip, retry_at } | LoginOutcome::Overloaded { retry_at } => {
                PublicOutcome::TooManyAttempts { retry_after: retry_at.saturating_sub(now) }
            }
        }
    }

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
            LoginOutcome::Overloaded { retry_at } => format!(
                "The service is busy. Try again in {}s (t={}).",
                retry_at.saturating_sub(now),
                retry_at
            ),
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
    pub(crate) max_concurrent_logins: usize,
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
            max_concurrent_logins: DEFAULT_MAX_CONCURRENT_LOGINS,
        }
    }

    /// The Argon2id parameters new hashes are made with.
    pub fn kdf(&self) -> KdfParams {
        self.kdf
    }

    /// What happens to MD5 accounts at the deadline.
    pub fn strategy(&self) -> DormantStrategy {
        self.strategy
    }

    /// The migration deadline (Unix seconds).
    pub fn migration_deadline(&self) -> u64 {
        self.migration_deadline
    }

    /// How many logins may be past the IP check at once.
    pub fn max_concurrent_logins(&self) -> usize {
        self.max_concurrent_logins
    }

    /// Sets how many logins may be past the IP check at once; further logins are shed with
    /// `LoginOutcome::Overloaded`. 0 sheds every login. The default is `DEFAULT_MAX_CONCURRENT_LOGINS` (16).
    pub fn with_max_concurrent_logins(mut self, max: usize) -> Self {
        self.max_concurrent_logins = max;
        self
    }
}
