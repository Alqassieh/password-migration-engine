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
