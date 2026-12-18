//! GET /admin/status over a real socket: who may see it, the identical 401, the per-peer throttle, the JSON,
//! and that it never touches the login path.

mod common;

use common::*;
use engine::auth::Engine;
use engine::kdf::{md5_hex, SIM_FAST};
use engine::policy::{DormantStrategy, Policy, State};
use engine::sqlite_store::SqliteStore;
use engine::store::{AuditEvent, AuditKind, AuditRecord, MemoryStore, Store, StoreError, UserRecord};
use server::{AdminSetting, ServeConfig};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const TOKEN: &str = "TOKEN-MARKER-0123456789-abcdefghijklmnop";
const PW: &str = "correct horse";

fn config(token: Option<&str>, allow_remote: bool) -> ServeConfig {
    ServeConfig {
        admin_token: token.and_then(|t| AdminSetting::from_value(Some(t.into())).token()),
        admin_allow_remote: allow_remote,
        ..ServeConfig::default()
    }
}

fn request(addr: SocketAddr, method: &str, path: &str, authorization: Option<&str>) -> Reply {
    let auth = authorization.map(|a| format!("Authorization: {a}\r\n")).unwrap_or_default();
    let length = if method == "GET" { "" } else { "Content-Length: 0\r\n" };
    send(addr, format!("{method} {path} HTTP/1.1\r\nHost: t\r\n{auth}{length}\r\n").as_bytes())
}

fn status(addr: SocketAddr, authorization: Option<&str>) -> Reply {
    request(addr, "GET", "/admin/status", authorization)
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

fn memory_engine(names: &[&str]) -> Arc<Engine> {
    let mut e = Engine::new(Policy::new(SIM_FAST, DormantStrategy::Wrap, u64::MAX));
    for n in names {
        e.import_md5_hash(n, &md5_hex(PW), 0).unwrap();
    }
    Arc::new(e)
}

/// This machine's own non-loopback address (no packet is sent: a UDP connect only picks the route). A client
/// that connects to it is seen by the server as a non-loopback peer.
fn non_loopback_ip() -> Option<IpAddr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    let ip = s.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

/// `non_loopback_ip`, for a test that needs one. Without such an address the test is skipped locally (it prints
/// SKIPPED and passes), but FAILS when the `CI` environment variable is set, so CI can never skip it silently.
fn required_non_loopback_ip(test: &str) -> Option<IpAddr> {
    let ip = non_loopback_ip();
    if ip.is_none() {
        assert!(std::env::var_os("CI").is_none(), "{test}: CI is set but this machine has no non-loopback address");
        eprintln!("SKIPPED ({test}): this machine has no non-loopback address");
    }
    ip
}

fn via(ip: IpAddr, server: &TestServer) -> SocketAddr {
    SocketAddr::new(ip, server.addr.port())
}

fn assert_no_secret(r: &Reply) {
    let text = String::from_utf8_lossy(&r.raw);
    assert!(!text.contains(TOKEN) && !text.contains("MARKER") && !text.contains(PW), "{text}");
}

// ---------- S6: who may reach the route ----------

#[test]
fn admin_is_404_when_token_unset_or_short() {
    for token in [None, Some("short-token-of-31-characters-xx")] {
        let server = start_with(memory_engine(&["a"]), 2, config(token, true), "127.0.0.1:0");
        let unknown = request(server.addr, "GET", "/no-such-path", None).raw;
        for (method, auth) in [("GET", None), ("GET", Some(bearer(TOKEN))), ("POST", Some(bearer(TOKEN))), ("DELETE", None)] {
            let r = request(server.addr, method, "/admin/status", auth.as_deref());
            assert_eq!(r.raw, unknown, "{token:?} {method}: the route must look like any unknown path");
        }
    }
}

#[test]
fn admin_is_404_for_non_loopback_peer_without_flag() {
    let Some(ip) = required_non_loopback_ip("admin_is_404_for_non_loopback_peer_without_flag") else {
        return;
    };
    let local = start_with(memory_engine(&["a"]), 2, config(Some(TOKEN), false), "0.0.0.0:0");
    let unknown = request(via(ip, &local), "GET", "/no-such-path", None).raw;
    for method in ["GET", "POST"] {
        let r = request(via(ip, &local), method, "/admin/status", Some(&bearer(TOKEN)));
        assert_eq!(r.raw, unknown, "{method} from {ip}");
    }
    assert_eq!(status(local.addr_on_loopback(), Some(&bearer(TOKEN))).status, 200);

    let remote = start_with(memory_engine(&["a"]), 2, config(Some(TOKEN), true), "0.0.0.0:0");
    assert_eq!(status(via(ip, &remote), Some(&bearer(TOKEN))).status, 200);
    assert_eq!(status(via(ip, &remote), Some("Bearer wrong")).status, 401);

    let no_token = start_with(memory_engine(&["a"]), 2, config(None, true), "0.0.0.0:0");
    assert_eq!(status(via(ip, &no_token), Some(&bearer(TOKEN))).status, 404);
}

trait Loopback {
    fn addr_on_loopback(&self) -> SocketAddr;
}

impl Loopback for TestServer {
    fn addr_on_loopback(&self) -> SocketAddr {
        SocketAddr::new("127.0.0.1".parse().unwrap(), self.addr.port())
    }
}

#[test]
fn wrong_and_missing_token_give_identical_401() {
    let server = start_with(memory_engine(&["a"]), 2, config(Some(TOKEN), false), "127.0.0.1:0");
    let wrong_same_length = "X".repeat(TOKEN.len());
    let plain = "/admin/status".to_string();
    let cases: Vec<(String, Option<String>)> = vec![
        (plain.clone(), None),
        (plain.clone(), Some(bearer(&wrong_same_length))),
        (plain.clone(), Some(bearer(&TOKEN[..TOKEN.len() - 1]))),
        (plain.clone(), Some(format!("Basic {TOKEN}"))),
        (plain, Some(format!("Bearer  {TOKEN}"))),
        (format!("/admin/status?token={TOKEN}"), None),
    ];
    let replies: Vec<Reply> = cases.iter().map(|(path, auth)| request(server.addr, "GET", path, auth.as_deref())).collect();
    for r in &replies {
        assert_eq!(r.raw, replies[0].raw);
        assert_no_secret(r);
    }
    let r = &replies[0];
    assert_eq!((r.status, r.body.as_str()), (401, r#"{"error":"unauthorized"}"#));
    assert_eq!(r.header("www-authenticate").as_deref(), Some("Bearer"));
}

#[test]
fn admin_failures_are_throttled_per_peer() {
    let engine = memory_engine(&["a"]);
    let server = start_with(Arc::clone(&engine), 2, config(Some(TOKEN), true), "0.0.0.0:0");
    let me = server.addr_on_loopback();
    // 6 failures are answered 401; the 6th starts a 2 s backoff.
    for _ in 0..6 {
        assert_eq!(status(me, Some("Bearer wrong")).status, 401);
    }
    // While blocked, the right token and a wrong one get the same bytes: nothing is compared.
    let right = status(me, Some(&bearer(TOKEN)));
    let wrong = status(me, Some("Bearer wrong"));
    assert_eq!((right.status, right.header("retry-after").as_deref()), (429, Some("2")));
    assert_eq!(right.raw, wrong.raw);
    assert_no_secret(&right);
    // The login route has its own, separate throttle: this peer can still log in.
    let login = br#"{"username":"a","password":"correct horse"}"#;
    let mut req = format!("POST /login HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", login.len()).into_bytes();
    req.extend_from_slice(login);
    assert_eq!(send(me, &req).status, 200);
    // Another peer is not affected.
    if let Some(ip) = required_non_loopback_ip("admin_failures_are_throttled_per_peer") {
        assert_eq!(status(via(ip, &server), Some(&bearer(TOKEN))).status, 200);
    }
    // After the backoff the right token works again.
    std::thread::sleep(Duration::from_millis(2100));
    assert_eq!(status(me, Some(&bearer(TOKEN))).status, 200);
}

// ---------- S7: the JSON ----------

/// True if `text` holds 32 hex digits in a row (an MD5 digest or a long hash fragment).
fn has_hex_run(text: &str) -> bool {
    let mut run = 0;
    for c in text.chars() {
        run = if c.is_ascii_hexdigit() { run + 1 } else { 0 };
        if run >= 32 {
            return true;
        }
    }
    false
}

#[test]
fn status_has_every_field_and_no_hash() {
    let db = TempDb::new("status");
    let names: Vec<String> = (0..60).map(|i| format!("user{i:03}")).collect();
    let mut e = Engine::with_store(Policy::new(SIM_FAST, DormantStrategy::Wrap, u64::MAX), SqliteStore::open(&db.0).unwrap());
    for n in &names {
        e.import_md5_hash(n, &md5_hex(PW), 0).unwrap();
    }
    let server = start_with(Arc::new(e), 2, config(Some(TOKEN), false), "127.0.0.1:0");
    for (user, pw) in [("user000", PW), ("user001", "wrong")] {
        let body = format!(r#"{{"username":"{user}","password":"{pw}"}}"#);
        let req = format!("POST /login HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        send(server.addr, req.as_bytes());
    }

    let r = status(server.addr, Some(&bearer(TOKEN)));
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-type").as_deref(), Some("application/json"));
    assert_eq!(r.header("cache-control").as_deref(), Some("no-store"));
    assert_no_secret(&r);
    assert!(!r.body.contains("$argon2") && !r.body.contains("md5$") && !has_hex_run(&r.body), "{}", r.body);

    let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
    let keys = |v: &serde_json::Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    let mut top = keys(&v);
    top.sort();
    assert_eq!(top, ["accounts", "audit", "gate", "migrated_percent", "recent", "server_time", "shed_count"]);
    assert_eq!(v["accounts"], serde_json::json!({"total": 60, "md5": 59, "wrapped": 0, "migrated": 1, "expired": 0}));
    assert_eq!(v["migrated_percent"], 1.7);
    assert_eq!((v["shed_count"].as_u64(), v["gate"]["in_flight"].as_u64(), v["gate"]["capacity"].as_u64()), (Some(0), Some(0), Some(16)));
    assert!(v["server_time"].as_u64().unwrap().abs_diff(unix_now()) < 60);

    // All 13 kinds, in AuditKind::ALL order in the raw text, adding up to the total.
    assert_eq!(v["audit"]["total"], 62);
    let by_kind = &v["audit"]["by_kind"];
    let positions: Vec<usize> = AuditKind::ALL.iter().map(|k| r.body.find(&format!("\"{}\":", k.as_text())).unwrap()).collect();
    assert!(positions.windows(2).all(|w| w[0] < w[1]), "kinds out of order");
    assert_eq!(by_kind.as_object().unwrap().len(), 13);
    assert_eq!(by_kind.as_object().unwrap().values().map(|n| n.as_u64().unwrap()).sum::<u64>(), 62);
    assert_eq!((by_kind["account_imported"].as_u64(), by_kind["login_migrated"].as_u64(), by_kind["login_bad_password"].as_u64()), (Some(60), Some(1), Some(1)));

    // The newest 50 events, newest first, each with exactly these fields.
    let recent = v["recent"].as_array().unwrap();
    assert_eq!(recent.len(), 50);
    let ids: Vec<u64> = recent.iter().map(|e| e["id"].as_u64().unwrap()).collect();
    assert_eq!(ids, (13..=62).rev().collect::<Vec<u64>>());
    let mut event_keys = keys(&recent[0]);
    event_keys.sort();
    assert_eq!(event_keys, ["id", "ip", "kind", "state", "ts", "username"]);
    assert_eq!(recent[0]["kind"], "login_bad_password");
    assert_eq!((recent[0]["username"].as_str(), recent[0]["ip"].as_str(), recent[0]["state"].as_str()), (Some("user001"), Some("127.0.0.1"), Some("md5")));
    assert_eq!((recent[1]["kind"].as_str(), recent[1]["state"].as_str()), (Some("login_migrated"), Some("md5")));
    assert!(recent[2]["ip"].is_null() && recent[2]["state"].is_null());
}

// ---------- S6/S7: admin never touches the login path ----------

/// A memory store that counts account reads and every write. The login path always reads the account (or writes
/// an IP-throttle event); the admin path must do neither.
#[derive(Default)]
struct CountingStore {
    inner: MemoryStore,
    counters: Arc<Counters>,
}

/// Shared with the test, which keeps a clone: the engine owns the store itself.
#[derive(Default)]
struct Counters {
    account_reads: AtomicUsize,
    writes: AtomicUsize,
}

impl Counters {
    fn now(&self) -> (usize, usize) {
        (self.account_reads.load(Ordering::SeqCst), self.writes.load(Ordering::SeqCst))
    }
}

impl CountingStore {
    fn write(&self) {
        self.counters.writes.fetch_add(1, Ordering::SeqCst);
    }
}

impl Store for CountingStore {
    fn get_user(&self, n: &str) -> Result<Option<UserRecord>, StoreError> {
        self.counters.account_reads.fetch_add(1, Ordering::SeqCst);
        self.inner.get_user(n)
    }
    fn put_user(&self, n: &str, u: UserRecord) -> Result<(), StoreError> {
        self.write();
        self.inner.put_user(n, u)
    }
    fn put_users(&self, b: Vec<(String, UserRecord)>) -> Result<(), StoreError> {
        self.write();
        self.inner.put_users(b)
    }
    fn user_count(&self) -> Result<usize, StoreError> {
        self.inner.user_count()
    }
    fn count_in_state(&self, s: State) -> Result<usize, StoreError> {
        self.inner.count_in_state(s)
    }
    fn names_in_state(&self, s: State) -> Result<Vec<String>, StoreError> {
        self.inner.names_in_state(s)
    }
    fn put_user_audited(&self, n: &str, u: UserRecord, e: AuditEvent) -> Result<(), StoreError> {
        self.write();
        self.inner.put_user_audited(n, u, e)
    }
    fn append_audit(&self, e: AuditEvent) -> Result<(), StoreError> {
        self.write();
        self.inner.append_audit(e)
    }
    fn put_user_audited_if_unchanged(&self, n: &str, x: &UserRecord, u: UserRecord, e: AuditEvent) -> Result<bool, StoreError> {
        self.write();
        self.inner.put_user_audited_if_unchanged(n, x, u, e)
    }
    fn insert_user_audited_if_absent(&self, n: &str, u: UserRecord, i: AuditEvent, r: AuditEvent) -> Result<bool, StoreError> {
        self.write();
        self.inner.insert_user_audited_if_absent(n, u, i, r)
    }
    fn put_users_audited(&self, b: Vec<(String, UserRecord)>, e: Vec<AuditEvent>) -> Result<(), StoreError> {
        self.write();
        self.inner.put_users_audited(b, e)
    }
    fn recent_audit(&self, l: usize) -> Result<Vec<AuditRecord>, StoreError> {
        self.inner.recent_audit(l)
    }
    fn audit_count(&self) -> Result<usize, StoreError> {
        self.inner.audit_count()
    }
    fn audit_count_by_kind(&self) -> Result<Vec<(AuditKind, usize)>, StoreError> {
        self.inner.audit_count_by_kind()
    }
}

#[test]
fn admin_requests_touch_nothing_on_the_login_path() {
    let store = CountingStore::default();
    let counters = Arc::clone(&store.counters);
    let mut e = Engine::with_store(Policy::new(SIM_FAST, DormantStrategy::Wrap, u64::MAX), store);
    for n in ["a", "b", "c"] {
        e.import_md5_hash(n, &md5_hex(PW), 0).unwrap();
    }
    let engine = Arc::new(e);
    let server = start_with(Arc::clone(&engine), 2, config(Some(TOKEN), false), "127.0.0.1:0");
    let snapshot = |e: &Engine<CountingStore>| {
        let c = e.counts().unwrap();
        (e.audit_count().unwrap(), (c.md5, c.migrated), e.shed_count(), e.admission_in_flight())
    };
    let before = snapshot(&engine);
    let io_before = counters.now();
    for _ in 0..30 {
        assert_eq!(status(server.addr, Some(&bearer(TOKEN))).status, 200);
    }
    for _ in 0..3 {
        assert_eq!(status(server.addr, Some("Bearer wrong")).status, 401);
    }
    assert_eq!(request(server.addr, "POST", "/admin/status", Some(&bearer(TOKEN))).status, 405);
    assert_eq!(snapshot(&engine), before);
    assert_eq!(counters.now(), io_before, "the admin path read an account or wrote");
    // The login IP throttle was not charged by the admin failures: 6 wrong logins are still answered 401.
    for i in 0..6 {
        let body = format!(r#"{{"username":"ghost{i}","password":"x"}}"#);
        let req = format!("POST /login HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        assert_eq!(send(server.addr, req.as_bytes()).status, 401);
    }
}

// ---------- the method is checked last ----------

#[test]
fn wrong_method_is_405_only_after_404_and_auth_checks() {
    let off = start_with(memory_engine(&["a"]), 2, config(None, false), "127.0.0.1:0");
    for method in ["POST", "DELETE", "PUT"] {
        assert_eq!(request(off.addr, method, "/admin/status", Some(&bearer(TOKEN))).status, 404, "{method}");
    }
    let on = start_with(memory_engine(&["a"]), 2, config(Some(TOKEN), false), "127.0.0.1:0");
    assert_eq!(request(on.addr, "POST", "/admin/status", None).status, 401);
    assert_eq!(request(on.addr, "POST", "/admin/status", Some("Bearer wrong")).status, 401);
    let r = request(on.addr, "POST", "/admin/status", Some(&bearer(TOKEN)));
    assert_eq!((r.status, r.header("allow").as_deref()), (405, Some("GET")));
    assert_eq!(status(on.addr, Some(&bearer(TOKEN))).status, 200);
    if let Some(ip) = required_non_loopback_ip("wrong_method_is_405_only_after_404_and_auth_checks") {
        let remote_off = start_with(memory_engine(&["a"]), 2, config(Some(TOKEN), false), "0.0.0.0:0");
        assert_eq!(request(via(ip, &remote_off), "POST", "/admin/status", Some(&bearer(TOKEN))).status, 404);
    }
}
