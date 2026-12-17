use argon2::password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use md5::{Digest, Md5};

// ---------- KDF Parameters ----------
#[derive(Clone, Copy, Debug)]
pub struct KdfParams {
    m_kib: u32,
    t: u32,
    p: u32,
}

/// OWASP minimum recommended parameters for Argon2id (19 MiB memory, 2 iterations, 1 lane).
pub const OWASP: KdfParams = KdfParams { m_kib: 19_456, t: 2, p: 1 };
/// Lightweight parameters used solely to keep the multi-day simulation fast.
pub const SIM_FAST: KdfParams = KdfParams { m_kib: 8, t: 1, p: 1 };

impl KdfParams {
    /// Hashes a secret using Argon2id with a fresh random salt and returns a PHC-formatted string.
    pub(crate) fn hash(&self, secret: &str) -> String {
        let params = Params::new(self.m_kib, self.t, self.p, None).expect("valid params");
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let salt = SaltString::generate(&mut OsRng);
        argon.hash_password(secret.as_bytes(), &salt).expect("hash").to_string()
    }

    /// Verifies a plaintext secret against a stored Argon2id PHC string.
    pub fn verify(&self, secret: &str, stored: &str) -> bool {
        let params = Params::new(self.m_kib, self.t, self.p, None).expect("valid params");
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        match PasswordHash::new(stored) {
            Ok(parsed) => argon.verify_password(secret.as_bytes(), &parsed).is_ok(),
            Err(_) => false,
        }
    }
}

/// Computes an unsalted lowercase hexadecimal MD5 hash (the legacy format).
pub fn md5_hex(pw: &str) -> String {
    Md5::digest(pw.as_bytes()).iter().map(|b| format!("{:02x}", b)).collect()
}

/// Compares two strings in constant time to prevent timing side-channel leaks.
pub(crate) fn ct_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Calculates exponential backoff delay (2^failures seconds) capped at `cap`.
pub(crate) fn backoff(exp: u32, cap: u64) -> u64 {
    (1u64 << exp.min(20)).min(cap)
}

/// Truncates long PHC hash strings for clean console display.
pub fn preview(h: &str) -> String {
    if h.is_empty() {
        "(empty / purged)".to_string()
    } else if h.len() > 72 {
        format!("{}...", &h[..72])
    } else {
        h.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_hex_matches_known_vectors() {
        assert_eq!(md5_hex(""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex("password"), "5f4dcc3b5aa765d61d8327deb882cf99");
    }

    #[test]
    fn ct_eq_accepts_equal_strings() {
        assert!(ct_eq("", ""));
        assert!(ct_eq("abc123", "abc123"));
    }

    #[test]
    fn ct_eq_rejects_different_strings_of_equal_length() {
        assert!(!ct_eq("abc123", "abc124"));
        assert!(!ct_eq("abc123", "xbc123"));
    }

    #[test]
    fn ct_eq_rejects_different_lengths() {
        assert!(!ct_eq("abc", "abcd"));
        assert!(!ct_eq("abcd", "abc"));
        assert!(!ct_eq("", "a"));
    }

    #[test]
    fn backoff_doubles_each_step() {
        let delays: Vec<u64> = (1..=5).map(|n| backoff(n, 3600)).collect();
        assert_eq!(delays, [2, 4, 8, 16, 32]);
    }

    #[test]
    fn backoff_respects_the_cap() {
        assert_eq!(backoff(11, 3600), 2048);
        assert_eq!(backoff(12, 3600), 3600);
        assert_eq!(backoff(13, 3600), 3600);
    }

    #[test]
    fn backoff_does_not_overflow_for_huge_exponents() {
        assert_eq!(backoff(64, 3600), 3600);
        assert_eq!(backoff(u32::MAX, 3600), 3600);
        // Without a limiting cap, the exponent itself saturates at 20.
        assert_eq!(backoff(u32::MAX, u64::MAX), 1 << 20);
    }

    #[test]
    fn kdf_round_trip_verifies() {
        let stored = SIM_FAST.hash("correct horse");
        assert!(SIM_FAST.verify("correct horse", &stored));
    }

    #[test]
    fn kdf_rejects_wrong_password() {
        let stored = SIM_FAST.hash("correct horse");
        assert!(!SIM_FAST.verify("battery staple", &stored));
    }

    #[test]
    fn kdf_verify_returns_false_for_garbage_stored_strings() {
        for garbage in ["", "not a hash", "$argon2id$", "$argon2id$v=19$m=8,t=1,p=1", "5f4dcc3b5aa765d61d8327deb882cf99"] {
            assert!(!SIM_FAST.verify("password", garbage), "accepted {:?}", garbage);
        }
    }

    #[test]
    fn kdf_salts_each_hash_randomly() {
        let first = SIM_FAST.hash("same password");
        let second = SIM_FAST.hash("same password");
        assert_ne!(first, second);
        assert!(SIM_FAST.verify("same password", &first));
        assert!(SIM_FAST.verify("same password", &second));
    }

    #[test]
    fn owasp_hash_is_argon2id_phc_with_expected_params() {
        let stored = OWASP.hash("password");
        assert!(stored.starts_with("$argon2id$"), "got {}", stored);
        assert!(stored.contains("m=19456,t=2,p=1"), "got {}", stored);
    }
}
