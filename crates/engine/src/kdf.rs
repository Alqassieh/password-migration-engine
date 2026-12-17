use argon2::password_hash::{rand_core::OsRng, PasswordHasher, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use md5::{Digest, Md5};

// ---------- KDF Parameters ----------
/// Argon2id parameters. Every value of this type is valid for the argon2 crate: the constants are, and
/// `KdfParams::new` checks, so hashing with them never fails for a parameter reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    m_kib: u32,
    t: u32,
    p: u32,
}

/// OWASP minimum recommended parameters for Argon2id (19 MiB memory, 2 iterations, 1 lane).
pub const OWASP: KdfParams = KdfParams { m_kib: 19_456, t: 2, p: 1 };
/// Lightweight parameters used solely to keep the multi-day simulation fast.
pub const SIM_FAST: KdfParams = KdfParams { m_kib: 8, t: 1, p: 1 };

/// The largest parameters a *stored* hash may name before this code will run Argon2 on it. A stored hash is
/// data, and Argon2 allocates `m` KiB and loops `t` times, so these bounds are what stops a planted hash from
/// costing terabytes or hours. Each bound is raised to the policy's own value when that is higher (see
/// `KdfParams::stored_limits`), so the policy's own hashes always verify.
pub const STORED_HASH_LIMITS: KdfLimits = KdfLimits { m_kib: 131_072, t: 10, p: 4 };

/// Upper bounds for the parameters of a stored hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfLimits {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

/// Why a KDF operation could not be done. Never carries a secret, a hash or a parameter value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KdfError {
    /// The parameters are not valid Argon2 parameters.
    InvalidParams,
    /// Hashing failed inside the argon2 crate (unreachable with valid parameters).
    Hashing,
    /// A stored hash is not a well-formed Argon2id v19 PHC string within `STORED_HASH_LIMITS`. Argon2 was not run.
    UnusableStoredHash,
}

/// The result of checking a password against a stored hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verified {
    /// The password matches.
    pub ok: bool,
    /// The stored hash was made with parameters (or an output length) other than these, so it should be redone.
    pub needs_rehash: bool,
}

/// The output length, in bytes, of every hash this code makes (the argon2 crate's default).
const OUTPUT_LEN: usize = 32;

/// No well-formed stored hash within the limits is longer than this.
const MAX_PHC_LEN: usize = 256;

impl KdfParams {
    /// Checks the parameters against the argon2 crate's rules (for example `m_kib >= 8 * p`).
    pub fn new(m_kib: u32, t: u32, p: u32) -> Result<KdfParams, KdfError> {
        Params::new(m_kib, t, p, None).map_err(|_| KdfError::InvalidParams)?;
        Ok(KdfParams { m_kib, t, p })
    }

    /// Memory cost in KiB.
    pub const fn m_kib(&self) -> u32 {
        self.m_kib
    }

    /// Number of iterations.
    pub const fn t(&self) -> u32 {
        self.t
    }

    /// Degree of parallelism (lanes).
    pub const fn p(&self) -> u32 {
        self.p
    }

    /// The bounds a stored hash must stay within: `STORED_HASH_LIMITS`, each raised to these parameters' value.
    pub fn stored_limits(&self) -> KdfLimits {
        KdfLimits {
            m_kib: STORED_HASH_LIMITS.m_kib.max(self.m_kib),
            t: STORED_HASH_LIMITS.t.max(self.t),
            p: STORED_HASH_LIMITS.p.max(self.p),
        }
    }

    /// Hashes a secret using Argon2id with a fresh random salt and returns a PHC-formatted string.
    pub(crate) fn hash(&self, secret: &str) -> Result<String, KdfError> {
        let params = Params::new(self.m_kib, self.t, self.p, None).map_err(|_| KdfError::InvalidParams)?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let salt = SaltString::generate(&mut OsRng);
        argon.hash_password(secret.as_bytes(), &salt).map(|h| h.to_string()).map_err(|_| KdfError::Hashing)
    }

    /// Checks a secret against a stored Argon2id PHC string, and says whether the stored hash should be redone
    /// with these parameters.
    ///
    /// The stored string is parsed here (std only, strictly: `$argon2id$v=19$m=<m>,t=<t>,p=<p>$<salt>$<hash>`),
    /// its parameters are checked against `stored_limits()`, and Argon2 runs with an instance built from those
    /// checked numbers. It is never built from the argon2 crate's own parse of the string. Anything else,
    /// including argon2i/argon2d, other versions, extra fields and parameters over the limits, is
    /// `Err(UnusableStoredHash)` without running Argon2.
    pub(crate) fn check(&self, secret: &str, stored: &str) -> Result<Verified, KdfError> {
        let phc = parse_phc(stored).ok_or(KdfError::UnusableStoredHash)?;
        if !within_limits(phc.m_kib, phc.t, phc.p, self.stored_limits()) {
            return Err(KdfError::UnusableStoredHash);
        }
        let salt = b64_decode(phc.salt).ok_or(KdfError::UnusableStoredHash)?;
        let expected = b64_decode(phc.hash).ok_or(KdfError::UnusableStoredHash)?;
        let params =
            Params::new(phc.m_kib, phc.t, phc.p, Some(expected.len())).map_err(|_| KdfError::UnusableStoredHash)?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut computed = vec![0u8; expected.len()];
        argon.hash_password_into(secret.as_bytes(), &salt, &mut computed).map_err(|_| KdfError::UnusableStoredHash)?;
        Ok(Verified {
            ok: ct_eq_bytes(&computed, &expected),
            needs_rehash: (phc.m_kib, phc.t, phc.p) != (self.m_kib, self.t, self.p) || expected.len() != OUTPUT_LEN,
        })
    }

    /// Verifies a plaintext secret against a stored Argon2id PHC string. Fails closed: an unusable stored hash
    /// is `false` (see `check`).
    pub fn verify(&self, secret: &str, stored: &str) -> bool {
        self.check(secret, stored).map(|v| v.ok).unwrap_or(false)
    }
}

/// The parts of a well-formed stored hash, before the limits are applied.
struct Phc<'a> {
    m_kib: u32,
    t: u32,
    p: u32,
    salt: &'a str,
    hash: &'a str,
}

/// Parses `$argon2id$v=19$m=<m>,t=<t>,p=<p>$<salt>$<hash>` exactly; anything else is `None`.
fn parse_phc(stored: &str) -> Option<Phc<'_>> {
    if stored.len() > MAX_PHC_LEN {
        return None;
    }
    let mut parts = stored.split('$');
    let (empty, alg, version, params) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let (salt, hash) = (parts.next()?, parts.next()?);
    if parts.next().is_some() || !empty.is_empty() || alg != "argon2id" || version != "v=19" {
        return None;
    }
    let mut fields = params.split(',');
    let m_kib = param(fields.next()?, "m=")?;
    let t = param(fields.next()?, "t=")?;
    let p = param(fields.next()?, "p=")?;
    if fields.next().is_some() {
        return None;
    }
    let b64_ok = |s: &str, min: usize, max: usize| (min..=max).contains(&s.len()) && s.bytes().all(|c| b64_value(c).is_some());
    // Salt 8 to 48 bytes, output 16 to 64 bytes.
    if !b64_ok(salt, 11, 64) || !b64_ok(hash, 22, 86) {
        return None;
    }
    Some(Phc { m_kib, t, p, salt, hash })
}

/// One `key=<decimal>` field: digits only, no sign, no leading zero, at most 10 digits, fits in a u32.
fn param(field: &str, key: &str) -> Option<u32> {
    let digits = field.strip_prefix(key)?;
    let well_formed = !digits.is_empty()
        && digits.len() <= 10
        && digits.bytes().all(|c| c.is_ascii_digit())
        && !(digits.len() > 1 && digits.starts_with('0'));
    if well_formed {
        digits.parse().ok()
    } else {
        None
    }
}

/// Whether stored parameters are within the limits (and positive).
fn within_limits(m_kib: u32, t: u32, p: u32, limits: KdfLimits) -> bool {
    (1..=limits.m_kib).contains(&m_kib) && (1..=limits.t).contains(&t) && (1..=limits.p).contains(&p)
}

/// The value of one character of the standard Base64 alphabet (PHC strings use it without padding).
fn b64_value(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some(u32::from(c - b'A')),
        b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decodes unpadded standard Base64. Rejects impossible lengths and non-zero leftover bits.
fn b64_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        acc = (acc << 6) | b64_value(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (acc == 0).then_some(out)
}

/// Computes an unsalted lowercase hexadecimal MD5 hash (the legacy format).
pub fn md5_hex(pw: &str) -> String {
    Md5::digest(pw.as_bytes()).iter().map(|b| format!("{:02x}", b)).collect()
}

/// Compares two strings in constant time to prevent timing side-channel leaks.
pub(crate) fn ct_eq(a: &str, b: &str) -> bool {
    ct_eq_bytes(a.as_bytes(), b.as_bytes())
}

/// Compares two byte strings in constant time (for equal lengths).
fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Calculates exponential backoff delay (2^failures seconds) capped at `cap`.
pub(crate) fn backoff(exp: u32, cap: u64) -> u64 {
    (1u64 << exp.min(20)).min(cap)
}

/// A display form of a stored hash that never shows any digest character: the parameters and salt of an
/// Argon2id PHC string (they are not secret), `md5$<hidden>` for a legacy MD5 hash, and `<hidden>` otherwise.
pub fn preview(h: &str) -> String {
    if h.is_empty() {
        "(empty / purged)".to_string()
    } else if h.len() == 32 && h.bytes().all(|c| c.is_ascii_hexdigit()) {
        "md5$<hidden>".to_string()
    } else if let (Some(_), Some((head, _digest))) = (parse_phc(h), h.rsplit_once('$')) {
        format!("{head}$<hidden>")
    } else {
        "<hidden>".to_string()
    }
}

/// Hostile and malformed stored hashes, shared by the kdf, engine and store tests. Each must be refused by
/// `KdfParams::check` without running Argon2 (with SIM_FAST or OWASP as the policy).
#[cfg(test)]
pub(crate) mod hostile {
    /// 16 bytes of salt and 32 bytes of output, canonical unpadded Base64.
    pub(crate) const SALT: &str = "c2FsdHNhbHRzYWx0c2FsdA";
    pub(crate) const DIGEST: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    /// A well-formed, cheap hash (m=8, t=1, p=1) that no password matches: the control case.
    pub(crate) fn usable() -> String {
        format!("$argon2id$v=19$m=8,t=1,p=1${SALT}${DIGEST}")
    }

    pub(crate) fn hashes() -> Vec<(&'static str, String)> {
        let phc = |alg: &str, v: &str, params: &str| format!("${alg}${v}${params}${SALT}${DIGEST}");
        vec![
            ("absurd m (4 TiB)", phc("argon2id", "v=19", "m=4294967295,t=1,p=1")),
            ("m one over the limit", phc("argon2id", "v=19", "m=131073,t=1,p=1")),
            ("absurd t", phc("argon2id", "v=19", "m=8,t=4294967295,p=1")),
            ("t one over the limit", phc("argon2id", "v=19", "m=8,t=11,p=1")),
            ("p over the limit", phc("argon2id", "v=19", "m=64,t=1,p=5")),
            ("m below 8p", phc("argon2id", "v=19", "m=8,t=1,p=4")),
            ("zero t", phc("argon2id", "v=19", "m=8,t=0,p=1")),
            ("argon2i", phc("argon2i", "v=19", "m=8,t=1,p=1")),
            ("argon2d", phc("argon2d", "v=19", "m=8,t=1,p=1")),
            ("v=16", phc("argon2id", "v=16", "m=8,t=1,p=1")),
            ("no version", format!("$argon2id$m=8,t=1,p=1${SALT}${DIGEST}")),
            ("keyid field", phc("argon2id", "v=19", "m=8,t=1,p=1,keyid=AAAA")),
            ("data field", phc("argon2id", "v=19", "m=8,t=1,p=1,data=AAAA")),
            ("fields reordered", phc("argon2id", "v=19", "t=1,m=8,p=1")),
            ("field missing", phc("argon2id", "v=19", "m=8,t=1")),
            ("leading zero", phc("argon2id", "v=19", "m=08,t=1,p=1")),
            ("plus sign", phc("argon2id", "v=19", "m=+8,t=1,p=1")),
            ("11 digits", phc("argon2id", "v=19", "m=00000000008,t=1,p=1")),
            ("extra segment", format!("{}$AAAA", usable())),
            ("bad Base64 character", format!("$argon2id$v=19$m=8,t=1,p=1$c2Fsd*NhbHRzYWx0c2FsdA${DIGEST}")),
            ("Base64 padding", format!("$argon2id$v=19$m=8,t=1,p=1${SALT}==${DIGEST}")),
            ("salt too short", format!("$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbH${DIGEST}")),
            ("digest too long", format!("$argon2id$v=19$m=8,t=1,p=1${SALT}${}", "A".repeat(87))),
            ("oversize", format!("$argon2id$v=19$m=8,t=1,p=1${SALT}${}", "A".repeat(300))),
            ("empty", String::new()),
            ("legacy MD5 text", "5f4dcc3b5aa765d61d8327deb882cf99".to_string()),
            ("unicode", format!("$argon2id$v=19$m=８,t=1,p=1${SALT}${DIGEST}")),
        ]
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
        let stored = SIM_FAST.hash("correct horse").unwrap();
        assert!(SIM_FAST.verify("correct horse", &stored));
    }

    #[test]
    fn kdf_rejects_wrong_password() {
        let stored = SIM_FAST.hash("correct horse").unwrap();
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
        let first = SIM_FAST.hash("same password").unwrap();
        let second = SIM_FAST.hash("same password").unwrap();
        assert_ne!(first, second);
        assert!(SIM_FAST.verify("same password", &first));
        assert!(SIM_FAST.verify("same password", &second));
    }

    #[test]
    fn owasp_hash_is_argon2id_phc_with_expected_params() {
        let stored = OWASP.hash("password").unwrap();
        assert!(stored.starts_with("$argon2id$"), "got {}", stored);
        assert!(stored.contains("m=19456,t=2,p=1"), "got {}", stored);
    }

    // ---------- Step 3D: validated parameters, strict parsing, bounded verification ----------
    use std::time::{Duration, Instant};

    #[test]
    fn constants_are_valid_params() {
        assert_eq!(KdfParams::new(19_456, 2, 1), Ok(OWASP));
        assert_eq!(KdfParams::new(8, 1, 1), Ok(SIM_FAST));
        assert_eq!((OWASP.m_kib(), OWASP.t(), OWASP.p()), (19_456, 2, 1));
    }

    #[test]
    fn invalid_params_are_refused_at_construction() {
        for (m, t, p) in [(7, 1, 1), (8, 0, 1), (8, 1, 0), (8, 1, 2), (0, 0, 0)] {
            assert_eq!(KdfParams::new(m, t, p), Err(KdfError::InvalidParams), "m={m} t={t} p={p}");
        }
    }

    #[test]
    fn check_reports_match_and_needs_rehash() {
        let stored = SIM_FAST.hash("pw").unwrap();
        assert_eq!(SIM_FAST.check("pw", &stored), Ok(Verified { ok: true, needs_rehash: false }));
        assert_eq!(SIM_FAST.check("other", &stored), Ok(Verified { ok: false, needs_rehash: false }));
        // The same hash seen from a policy with other parameters: still verifies, but should be redone.
        let stronger = KdfParams::new(16, 2, 1).unwrap();
        assert_eq!(stronger.check("pw", &stored), Ok(Verified { ok: true, needs_rehash: true }));
        assert_eq!(stronger.check("other", &stored), Ok(Verified { ok: false, needs_rehash: true }));
    }

    #[test]
    fn check_flags_another_output_length_for_rehash() {
        let params = Params::new(8, 1, 1, Some(16)).unwrap();
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let salt = SaltString::generate(&mut OsRng);
        let stored = argon.hash_password(b"pw", &salt).unwrap().to_string();
        assert_eq!(SIM_FAST.check("pw", &stored), Ok(Verified { ok: true, needs_rehash: true }));
    }

    #[test]
    fn owasp_hash_checks_without_rehash() {
        let stored = OWASP.hash("pw").unwrap();
        assert_eq!(OWASP.check("pw", &stored), Ok(Verified { ok: true, needs_rehash: false }));
        assert_eq!(SIM_FAST.check("pw", &stored), Ok(Verified { ok: true, needs_rehash: true }));
    }

    #[test]
    fn hostile_stored_hashes_are_refused_without_running_argon2() {
        assert_eq!(SIM_FAST.check("pw", &hostile::usable()), Ok(Verified { ok: false, needs_rehash: false }));
        for (label, stored) in hostile::hashes() {
            for policy in [SIM_FAST, OWASP] {
                let start = Instant::now();
                assert_eq!(policy.check("pw", &stored), Err(KdfError::UnusableStoredHash), "{label}");
                assert!(!policy.verify("pw", &stored), "{label}");
                assert!(start.elapsed() < Duration::from_millis(50), "{label}: {:?}", start.elapsed());
            }
        }
    }

    #[test]
    fn stored_limits_are_inclusive_and_raised_to_the_policy() {
        let l = STORED_HASH_LIMITS;
        assert_eq!((l.m_kib, l.t, l.p), (131_072, 10, 4));
        assert!(within_limits(131_072, 10, 4, l));
        assert!(within_limits(1, 1, 1, l));
        assert!(!within_limits(131_073, 1, 1, l));
        assert!(!within_limits(8, 11, 1, l));
        assert!(!within_limits(8, 1, 5, l));
        assert!(!within_limits(0, 1, 1, l) && !within_limits(8, 0, 1, l) && !within_limits(8, 1, 0, l));
        assert_eq!(SIM_FAST.stored_limits(), l);
        assert_eq!(OWASP.stored_limits(), l);
        let big = KdfParams::new(262_144, 12, 8).unwrap();
        assert_eq!(big.stored_limits(), KdfLimits { m_kib: 262_144, t: 12, p: 8 });
    }

    #[test]
    fn b64_decode_is_strict() {
        assert_eq!(b64_decode("TWFu").as_deref(), Some(&b"Man"[..]));
        assert_eq!(b64_decode("TWE").as_deref(), Some(&b"Ma"[..]));
        assert_eq!(b64_decode("TQ").as_deref(), Some(&b"M"[..]));
        assert_eq!(b64_decode("").as_deref(), Some(&b""[..]));
        assert_eq!(b64_decode("T"), None); // impossible length
        assert_eq!(b64_decode("TR"), None); // non-zero leftover bits
        assert_eq!(b64_decode("TQ=="), None);
        assert_eq!(b64_decode("T-Fu"), None);
        assert_eq!(b64_decode(hostile::SALT).map(|b| b.len()), Some(16));
    }

    #[test]
    fn preview_never_shows_a_digest_character() {
        assert_eq!(preview(""), "(empty / purged)");
        assert_eq!(preview("5f4dcc3b5aa765d61d8327deb882cf99"), "md5$<hidden>");
        let stored = SIM_FAST.hash("pw").unwrap();
        let (head, digest) = stored.rsplit_once('$').unwrap();
        assert_eq!(preview(&stored), format!("{head}$<hidden>"));
        assert!(preview(&stored).starts_with("$argon2id$v=19$m=8,t=1,p=1$"));
        assert!(!preview(&stored).contains(&digest[..8]));
        for (label, h) in hostile::hashes() {
            let shown = preview(&h);
            assert!(!shown.contains(hostile::DIGEST) && !shown.contains("5f4dcc3b"), "{label}: {shown}");
        }
        assert_eq!(preview("not a hash"), "<hidden>");
    }
}
