//! GET /admin/status: read-only aggregates for the status page, behind a bearer token.
//!
//! Order of checks, so that nothing is revealed to a caller who may not see the route:
//! 1. no usable token configured -> 404 (as for any unknown path);
//! 2. non-loopback peer without `--admin-allow-remote` -> 404;
//! 3. peer in admin backoff -> 429 (no token comparison at all, so a blocked peer learns nothing);
//! 4. missing or wrong token -> one identical 401, and the failure is counted;
//! 5. a method other than GET -> 405;
//! 6. the status JSON, read on the blocking pool.
//!
//! None of this touches the login path: no Argon2, no login IP throttle, no admission permit, no write.

use crate::http::{self, Body};
use crate::{App, ServeConfig};
use engine::auth::Engine;
use engine::store::{AuditKind, Store, StoreError};
use hyper::body::Incoming;
use hyper::header::{HeaderMap, AUTHORIZATION};
use hyper::{Method, Request, Response, StatusCode};
use serde::ser::{SerializeMap, Serializer};
use serde::Serialize;
use std::collections::HashMap;
use std::ffi::OsString;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

/// The environment variable that holds the admin token.
pub const ADMIN_TOKEN_ENV: &str = "PME_ADMIN_TOKEN";

/// The shortest accepted token, in characters.
pub const ADMIN_TOKEN_MIN_CHARS: usize = 32;

/// The longest accepted token, in bytes (the size of the fixed comparison buffer).
pub const ADMIN_TOKEN_MAX_BYTES: usize = 256;

/// How many audit events /admin/status returns (newest first).
pub const STATUS_RECENT_EVENTS: usize = 50;

/// Failed admin authentications a peer may make before backoff starts; the next failure starts it.
pub const ADMIN_FREE_FAILURES: u32 = 5;

/// The longest admin backoff.
pub const ADMIN_MAX_BACKOFF: Duration = Duration::from_secs(900);

/// A peer's failures are forgotten this long after its last one.
pub const ADMIN_FAILURE_WINDOW: Duration = Duration::from_secs(3600);

/// The most peers the admin throttle remembers at once. Each entry is a 24-byte key plus a 40-byte record, so
/// the table stays well under 1 MiB (with the hash table's own overhead) however many addresses fail.
pub const ADMIN_THROTTLE_MAX_PEERS: usize = 4096;

// ---------- the token ----------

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
    /// Compares a presented token with this one without any early exit: the first `ADMIN_TOKEN_MAX_BYTES` bytes
    /// of the presented token are copied into a zeroed fixed-size buffer and compared with `subtle` against this
    /// token's buffer, and the two lengths are compared with `subtle` too and folded into the same result. The
    /// work is the same for every presented token; a longer one simply has a different length.
    pub fn matches(&self, presented: &[u8]) -> bool {
        let mut buf = [0u8; ADMIN_TOKEN_MAX_BYTES];
        let head = presented.get(..ADMIN_TOKEN_MAX_BYTES).unwrap_or(presented);
        if let Some(dst) = buf.get_mut(..head.len()) {
            dst.copy_from_slice(head);
        }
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
    Enabled(Arc<AdminToken>),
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
        AdminSetting::Enabled(Arc::new(AdminToken { bytes, len: text.len() }))
    }

    /// The token, if admin access is enabled.
    pub fn token(&self) -> Option<Arc<AdminToken>> {
        match self {
            AdminSetting::Enabled(token) => Some(Arc::clone(token)),
            _ => None,
        }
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

/// Whether a peer may reach the admin routes at all: loopback always, others only with `--admin-allow-remote`.
pub fn admin_peer_allowed(ip: IpAddr, allow_remote: bool) -> bool {
    allow_remote || ip.to_canonical().is_loopback()
}

// ---------- the throttle ----------

/// Who the admin throttle counts: an IPv4 address, or the /64 prefix of an IPv6 address (one IPv6 client
/// usually controls a whole /64, so counting single addresses would let it try 2^64 times).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum PeerKey {
    V4(Ipv4Addr),
    V6Prefix(u64),
}

pub(crate) fn peer_key(ip: IpAddr) -> PeerKey {
    match ip.to_canonical() {
        IpAddr::V4(v4) => PeerKey::V4(v4),
        IpAddr::V6(v6) => PeerKey::V6Prefix((u128::from(v6) >> 64) as u64),
    }
}

struct Failures {
    count: u32,
    last: Instant,
    blocked_until: Option<Instant>,
}

impl Failures {
    fn blocked_at(&self, now: Instant) -> bool {
        self.blocked_until.is_some_and(|until| now < until)
    }
}

/// Failed admin authentications per peer, in memory, at most `max_peers` entries.
///
/// The first `ADMIN_FREE_FAILURES` failures within `ADMIN_FAILURE_WINDOW` are free. Each later failure blocks the
/// peer for 2, 4, 8, ... seconds, at most `ADMIN_MAX_BACKOFF`. A success forgets the peer.
///
/// When the table is full, entries whose window has passed (and that are not blocked) are dropped first; if it is
/// still full, the entry that failed longest ago is dropped, preferring one that is not blocked. So memory is
/// bounded whatever the number of addresses; the cost is that an attacker with thousands of addresses can push
/// out an older entry. Per-address throttling cannot stop such an attacker anyway.
pub(crate) struct AdminThrottle {
    peers: Mutex<HashMap<PeerKey, Failures>>,
    max_peers: usize,
}

impl AdminThrottle {
    pub(crate) fn new(max_peers: usize) -> Self {
        Self { peers: Mutex::new(HashMap::new()), max_peers: max_peers.max(1) }
    }

    fn peers(&self) -> std::sync::MutexGuard<'_, HashMap<PeerKey, Failures>> {
        // The map holds plain counters; a panic elsewhere cannot leave it inconsistent.
        self.peers.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Whole seconds (at least 1) the peer must still wait, if it is blocked now.
    pub(crate) fn blocked_for(&self, key: PeerKey, now: Instant) -> Option<u64> {
        let peers = self.peers();
        let until = peers.get(&key)?.blocked_until?;
        let wait = until.checked_duration_since(now).filter(|d| !d.is_zero())?;
        Some(wait.as_secs() + u64::from(wait.subsec_nanos() > 0))
    }

    pub(crate) fn record_failure(&self, key: PeerKey, now: Instant) {
        let mut peers = self.peers();
        if !peers.contains_key(&key) && peers.len() >= self.max_peers {
            peers.retain(|_, f| f.blocked_at(now) || now.saturating_duration_since(f.last) <= ADMIN_FAILURE_WINDOW);
            if peers.len() >= self.max_peers {
                let oldest = peers.iter().min_by_key(|(_, f)| (f.blocked_at(now), f.last)).map(|(k, _)| *k);
                if let Some(oldest) = oldest {
                    peers.remove(&oldest);
                }
            }
        }
        let f = peers.entry(key).or_insert(Failures { count: 0, last: now, blocked_until: None });
        if now.saturating_duration_since(f.last) > ADMIN_FAILURE_WINDOW {
            f.count = 0;
            f.blocked_until = None;
        }
        f.count = f.count.saturating_add(1);
        f.last = now;
        if f.count > ADMIN_FREE_FAILURES {
            let doublings = (f.count - ADMIN_FREE_FAILURES).min(20);
            let backoff = Duration::from_secs(1u64 << doublings).min(ADMIN_MAX_BACKOFF);
            f.blocked_until = Some(now + backoff);
        }
    }

    pub(crate) fn record_success(&self, key: PeerKey) {
        self.peers().remove(&key);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.peers().len()
    }
}

// ---------- the route ----------

/// The bearer token from the only `Authorization` header, or `None`. Several headers, another scheme or no
/// header all give `None`, which is then compared like any wrong token.
fn bearer_token(headers: &HeaderMap) -> Option<&[u8]> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return None;
    };
    let bytes = value.as_bytes();
    let scheme = bytes.get(..7)?;
    scheme.eq_ignore_ascii_case(b"bearer ").then(|| bytes.get(7..)).flatten()
}

/// GET /admin/status, with the checks in the order listed at the top of this module.
pub(crate) async fn status<S>(req: Request<Incoming>, peer: SocketAddr, app: Arc<App<S>>) -> Response<Body>
where
    S: Store + Send + Sync + 'static,
{
    let config: &ServeConfig = &app.config;
    let Some(token) = config.admin_token.as_deref() else {
        return http::not_found();
    };
    if !admin_peer_allowed(peer.ip(), config.admin_allow_remote) {
        return http::not_found();
    }
    let key = peer_key(peer.ip());
    let now = Instant::now();
    if let Some(wait) = app.admin_throttle.blocked_for(key, now) {
        return http::too_many_requests(wait);
    }
    // A missing header is compared as an empty token, so both cases do the same work and get the same answer.
    if !token.matches(bearer_token(req.headers()).unwrap_or_default()) {
        app.admin_throttle.record_failure(key, now);
        return http::unauthorized();
    }
    app.admin_throttle.record_success(key);
    if req.method() != Method::GET {
        return http::method_not_allowed("GET");
    }
    let Some(server_time) = crate::login::unix_now() else {
        return http::unavailable();
    };
    let engine = Arc::clone(&app.engine);
    match tokio::task::spawn_blocking(move || status_json(&engine, server_time)).await {
        Ok(Ok(body)) => http::json_owned(StatusCode::OK, body),
        _ => http::unavailable(),
    }
}

// ---------- the JSON ----------

#[derive(Serialize)]
struct Status<'a> {
    server_time: u64,
    accounts: Accounts,
    migrated_percent: f64,
    audit: AuditSummary,
    shed_count: u64,
    gate: Gate,
    /// The newest `STATUS_RECENT_EVENTS` events, newest first.
    recent: Vec<Event<'a>>,
}

#[derive(Serialize)]
struct Accounts {
    total: usize,
    md5: usize,
    wrapped: usize,
    migrated: usize,
    expired: usize,
}

#[derive(Serialize)]
struct AuditSummary {
    total: usize,
    by_kind: ByKind,
}

/// The 13 kinds as a JSON object, in `AuditKind::ALL` order.
struct ByKind(Vec<(AuditKind, usize)>);

impl Serialize for ByKind {
    fn serialize<Z: Serializer>(&self, serializer: Z) -> Result<Z::Ok, Z::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (kind, n) in &self.0 {
            map.serialize_entry(kind.as_text(), n)?;
        }
        map.end()
    }
}

#[derive(Serialize)]
struct Gate {
    in_flight: usize,
    capacity: usize,
}

/// One audit event: never a hash or a password (an `AuditEvent` cannot hold one).
#[derive(Serialize)]
struct Event<'a> {
    id: u64,
    ts: u64,
    kind: &'static str,
    username: &'a str,
    ip: Option<&'a str>,
    state: Option<&'static str>,
}

/// Reads the aggregates (each read is separate, so under live logins they can be a few events apart) and
/// serializes them. Runs on the blocking pool: the store calls can wait on SQLite.
fn status_json<S: Store>(engine: &Engine<S>, server_time: u64) -> Result<Vec<u8>, StoreError> {
    let c = engine.counts()?;
    let total = c.md5 + c.wrapped + c.migrated + c.expired;
    let by_kind = engine.audit_count_by_kind()?;
    let audit_total = engine.audit_count()?;
    let records = engine.recent_audit(STATUS_RECENT_EVENTS)?;
    let recent = records
        .iter()
        .rev()
        .map(|r| Event {
            id: r.id,
            ts: r.event.ts(),
            kind: r.event.kind().as_text(),
            username: r.event.username(),
            ip: r.event.ip(),
            state: r.event.state_at_time().map(|s| s.label()),
        })
        .collect();
    let migrated_percent = if total == 0 { 0.0 } else { (c.migrated as f64 * 1000.0 / total as f64).round() / 10.0 };
    let status = Status {
        server_time,
        accounts: Accounts { total, md5: c.md5, wrapped: c.wrapped, migrated: c.migrated, expired: c.expired },
        migrated_percent,
        audit: AuditSummary { total: audit_total, by_kind: ByKind(by_kind) },
        shed_count: engine.shed_count(),
        gate: Gate { in_flight: engine.admission_in_flight(), capacity: engine.admission_capacity() },
        recent,
    };
    serde_json::to_vec(&status).map_err(|_| StoreError::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    fn enabled(value: &str) -> Arc<AdminToken> {
        match AdminSetting::from_value(Some(value.into())) {
            AdminSetting::Enabled(t) => t,
            other => panic!("not enabled: {other:?}"),
        }
    }

    #[test]
    fn the_setting_needs_32_characters_and_at_most_256_bytes() {
        assert!(matches!(AdminSetting::from_value(None), AdminSetting::Unset));
        assert!(matches!(AdminSetting::from_value(Some(TOKEN[..31].into())), AdminSetting::TooShort));
        assert!(matches!(AdminSetting::from_value(Some("x".repeat(257).into())), AdminSetting::Unusable));
        assert!(AdminSetting::from_value(Some(TOKEN[..31].into())).token().is_none());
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
        assert!(!t.matches(TOKEN.to_uppercase().as_bytes()));
    }

    /// The comparison has no early exit: every length from 0 to well over the buffer goes through the same
    /// fixed-size compare, and only the exact token matches. A 256-byte token is matched only by itself, not by
    /// a longer value that starts with it (the length is folded in).
    #[test]
    fn token_compare_is_constant_time_by_construction() {
        let full = "y".repeat(ADMIN_TOKEN_MAX_BYTES);
        let t = enabled(&full);
        assert!(t.matches(full.as_bytes()));
        for len in 0..600 {
            let presented = "y".repeat(len);
            assert_eq!(t.matches(presented.as_bytes()), len == ADMIN_TOKEN_MAX_BYTES, "{len}");
        }
        let short = enabled(TOKEN);
        for len in 0..600 {
            let presented: String = TOKEN.chars().cycle().take(len).collect();
            assert_eq!(short.matches(presented.as_bytes()), len == TOKEN.len(), "{len}");
        }
    }

    #[test]
    fn debug_and_describe_never_show_the_token() {
        let setting = AdminSetting::from_value(Some(TOKEN.into()));
        let shown = format!("{:?} {} {}", setting, setting.describe(false), setting.describe(true));
        assert!(!shown.contains(TOKEN) && !shown.contains("0123") && !shown.contains("32 "), "{shown}");
    }

    #[test]
    fn only_loopback_peers_without_the_flag() {
        for ip in ["127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1"] {
            assert!(admin_peer_allowed(ip.parse().unwrap(), false), "{ip}");
        }
        for ip in ["10.0.0.1", "192.168.1.5", "0.0.0.0", "2001:db8::1", "::ffff:10.0.0.1"] {
            assert!(!admin_peer_allowed(ip.parse().unwrap(), false), "{ip}");
            assert!(admin_peer_allowed(ip.parse().unwrap(), true), "{ip}");
        }
    }

    #[test]
    fn bearer_token_needs_one_bearer_header() {
        let mut h = HeaderMap::new();
        assert_eq!(bearer_token(&h), None);
        h.insert(AUTHORIZATION, "Bearer abc".parse().unwrap());
        assert_eq!(bearer_token(&h), Some(&b"abc"[..]));
        h.insert(AUTHORIZATION, "bearer abc".parse().unwrap());
        assert_eq!(bearer_token(&h), Some(&b"abc"[..]));
        h.insert(AUTHORIZATION, "Basic abc".parse().unwrap());
        assert_eq!(bearer_token(&h), None);
        h.insert(AUTHORIZATION, "Bearer".parse().unwrap());
        assert_eq!(bearer_token(&h), None);
        h.insert(AUTHORIZATION, "Bearer abc".parse().unwrap());
        h.append(AUTHORIZATION, "Bearer abc".parse().unwrap());
        assert_eq!(bearer_token(&h), None);
    }

    fn key(ip: &str) -> PeerKey {
        peer_key(ip.parse().unwrap())
    }

    #[test]
    fn throttle_blocks_after_the_sixth_failure_and_doubles_up_to_15_minutes() {
        let t = AdminThrottle::new(16);
        let k = key("10.0.0.1");
        let t0 = Instant::now();
        for _ in 0..ADMIN_FREE_FAILURES {
            t.record_failure(k, t0);
            assert_eq!(t.blocked_for(k, t0), None);
        }
        t.record_failure(k, t0);
        assert_eq!(t.blocked_for(k, t0), Some(2));
        assert_eq!(t.blocked_for(k, t0 + Duration::from_millis(1500)), Some(1));
        assert_eq!(t.blocked_for(k, t0 + Duration::from_secs(2)), None);
        let mut now = t0 + Duration::from_secs(2);
        let mut waits = Vec::new();
        for _ in 0..12 {
            t.record_failure(k, now);
            let wait = t.blocked_for(k, now).unwrap();
            waits.push(wait);
            now += Duration::from_secs(wait);
        }
        assert_eq!(waits, [4, 8, 16, 32, 64, 128, 256, 512, 900, 900, 900, 900]);
        // Another peer is not affected; a success forgets the peer.
        assert_eq!(t.blocked_for(key("10.0.0.2"), now - Duration::from_secs(1)), None);
        t.record_success(k);
        assert_eq!(t.blocked_for(k, now - Duration::from_secs(1)), None);
    }

    #[test]
    fn throttle_forgets_failures_after_the_window() {
        let t = AdminThrottle::new(16);
        let k = key("10.0.0.1");
        let t0 = Instant::now();
        for _ in 0..ADMIN_FREE_FAILURES {
            t.record_failure(k, t0);
        }
        let later = t0 + ADMIN_FAILURE_WINDOW + Duration::from_secs(1);
        t.record_failure(k, later);
        assert_eq!(t.blocked_for(k, later), None, "the old failures still counted");
    }

    #[test]
    fn ipv6_peers_are_counted_per_64_prefix() {
        assert_eq!(key("2001:db8:1:2::1"), key("2001:db8:1:2:ffff:ffff:ffff:ffff"));
        assert_ne!(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"));
        assert_eq!(key("::ffff:10.1.2.3"), key("10.1.2.3"));
    }

    /// 10,000 distinct failing addresses never make the table grow past its bound, and a blocked peer is kept
    /// while unblocked entries can be dropped.
    #[test]
    fn throttle_memory_is_bounded() {
        let t = AdminThrottle::new(ADMIN_THROTTLE_MAX_PEERS);
        let t0 = Instant::now();
        let attacker = key("192.0.2.1");
        for _ in 0..=ADMIN_FREE_FAILURES {
            t.record_failure(attacker, t0);
        }
        for i in 0..10_000u32 {
            t.record_failure(PeerKey::V4(Ipv4Addr::from(0x0a00_0000 + i)), t0 + Duration::from_millis(1));
            assert!(t.len() <= ADMIN_THROTTLE_MAX_PEERS);
        }
        assert_eq!(t.len(), ADMIN_THROTTLE_MAX_PEERS);
        assert_eq!(t.blocked_for(attacker, t0), Some(2), "the blocked peer was evicted");
    }
}
