//! The admin token setting. The /admin routes themselves arrive in Phase 2 Checkpoint 2; until then every /admin
//! path answers 404 like any unknown path.

use std::ffi::OsString;
use std::fmt;
use subtle::ConstantTimeEq;

/// The environment variable that holds the admin token.
pub const ADMIN_TOKEN_ENV: &str = "PME_ADMIN_TOKEN";

/// The shortest accepted token, in characters.
pub const ADMIN_TOKEN_MIN_CHARS: usize = 32;

/// The longest accepted token, in bytes (the size of the fixed comparison buffer).
pub const ADMIN_TOKEN_MAX_BYTES: usize = 256;

/// The admin token. It has no `Display`, and its `Debug` prints nothing of the token, not even its length.
pub struct AdminToken {
    bytes: [u8; ADMIN_TOKEN_MAX_BYTES],
    len: usize,
}

impl fmt::Debug for AdminToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AdminToken(<redacted>)")
    }
}

impl AdminToken {
    /// Compares a presented token with this one in constant time for every presented length up to
    /// `ADMIN_TOKEN_MAX_BYTES`: both are compared as zero-padded fixed-size buffers, together with their lengths.
    /// A longer presented token is refused at once, which reveals only that it was over the cap.
    pub fn matches(&self, presented: &[u8]) -> bool {
        let mut buf = [0u8; ADMIN_TOKEN_MAX_BYTES];
        let Some(dst) = buf.get_mut(..presented.len()) else {
            return false;
        };
        dst.copy_from_slice(presented);
        let same_bytes = buf[..].ct_eq(&self.bytes[..]);
        let same_len = (presented.len() as u64).ct_eq(&(self.len as u64));
        (same_bytes & same_len).into()
    }
}

/// What the environment says about admin access.
#[derive(Debug)]
pub enum AdminSetting {
    /// `PME_ADMIN_TOKEN` is not set.
    Unset,
    /// Set, but shorter than `ADMIN_TOKEN_MIN_CHARS`.
    TooShort,
    /// Set, but longer than `ADMIN_TOKEN_MAX_BYTES` or not valid UTF-8.
    Unusable,
    /// A usable token.
    Enabled(Box<AdminToken>),
}

impl AdminSetting {
    /// Reads `PME_ADMIN_TOKEN`.
    pub fn from_env() -> Self {
        Self::from_value(std::env::var_os(ADMIN_TOKEN_ENV))
    }

    /// Classifies a raw value of the variable.
    pub fn from_value(value: Option<OsString>) -> Self {
        let Some(value) = value else {
            return AdminSetting::Unset;
        };
        let Ok(text) = value.into_string() else {
            return AdminSetting::Unusable;
        };
        if text.chars().count() < ADMIN_TOKEN_MIN_CHARS {
            return AdminSetting::TooShort;
        }
        let mut bytes = [0u8; ADMIN_TOKEN_MAX_BYTES];
        let Some(dst) = bytes.get_mut(..text.len()) else {
            return AdminSetting::Unusable;
        };
        dst.copy_from_slice(text.as_bytes());
        AdminSetting::Enabled(Box::new(AdminToken { bytes, len: text.len() }))
    }

    /// The banner's description. It never includes the token or its length.
    pub fn describe(&self, allow_remote: bool) -> &'static str {
        match (self, allow_remote) {
            (AdminSetting::Unset, _) => "disabled (PME_ADMIN_TOKEN is not set)",
            (AdminSetting::TooShort, _) => "disabled (PME_ADMIN_TOKEN is shorter than 32 characters)",
            (AdminSetting::Unusable, _) => "disabled (PME_ADMIN_TOKEN is longer than 256 bytes or not valid UTF-8)",
            (AdminSetting::Enabled(_), false) => "enabled, loopback peers only",
            (AdminSetting::Enabled(_), true) => "enabled for ALL peers (--admin-allow-remote)",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    fn enabled(value: &str) -> AdminToken {
        match AdminSetting::from_value(Some(value.into())) {
            AdminSetting::Enabled(t) => *t,
            other => panic!("not enabled: {other:?}"),
        }
    }

    #[test]
    fn the_setting_needs_32_characters_and_at_most_256_bytes() {
        assert!(matches!(AdminSetting::from_value(None), AdminSetting::Unset));
        assert!(matches!(AdminSetting::from_value(Some(TOKEN[..31].into())), AdminSetting::TooShort));
        assert!(matches!(AdminSetting::from_value(Some("x".repeat(257).into())), AdminSetting::Unusable));
        enabled(TOKEN);
        enabled(&"x".repeat(256));
    }

    #[test]
    fn matches_only_the_exact_token() {
        let t = enabled(TOKEN);
        assert!(t.matches(TOKEN.as_bytes()));
        assert!(!t.matches(&TOKEN.as_bytes()[..31]));
        assert!(!t.matches(format!("{TOKEN}\0").as_bytes()));
        assert!(!t.matches(b""));
        assert!(!t.matches("x".repeat(300).as_bytes()));
        assert!(!t.matches(TOKEN.to_uppercase().as_bytes()));
    }

    #[test]
    fn debug_and_describe_never_show_the_token() {
        let setting = AdminSetting::from_value(Some(TOKEN.into()));
        let shown = format!("{:?} {} {}", setting, setting.describe(false), setting.describe(true));
        assert!(!shown.contains(TOKEN) && !shown.contains("0123") && !shown.contains("32 "), "{shown}");
    }
}
