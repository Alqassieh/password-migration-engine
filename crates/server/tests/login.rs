//! POST /login over a real socket: a std `TcpStream` client against `run_until` on 127.0.0.1:0.

use engine::auth::Engine;
use engine::kdf::{md5_hex, SIM_FAST};
use engine::policy::{DormantStrategy, LoginOutcome, Policy, State};
use engine::sqlite_store::SqliteStore;
use engine::store::{AuditEvent, AuditRecord, MemoryStore, Store, StoreError, UserRecord};
use server::{run_until, ServeConfig};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PW: &str = "correct horse";

// ---------- harness ----------

/// A server on its own runtime thread; stopped (and joined) by `stop` or on drop.
struct TestServer {
    addr: SocketAddr,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<JoinHandle<io::Result<()>>>,
}

fn start<S: Store + Send + Sync + 'static>(engine: Arc<Engine<S>>, workers: usize) -> TestServer {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(workers).enable_all().build()?;
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener)?;
            run_until(listener, engine, ServeConfig::default(), async {
                let _ = rx.await;
            })
            .await
        })
    });
    TestServer { addr, stop: Some(tx), thread: Some(thread) }
}

impl TestServer {
    fn stop(mut self) -> io::Result<()> {
        self.stop_inner()
    }

    fn stop_inner(&mut self) -> io::Result<()> {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        match self.thread.take() {
            Some(t) => t.join().unwrap(),
            None => Ok(()),
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        let _ = self.stop_inner();
    }
}

/// One raw HTTP exchange; the server closes the connection after every response.
struct Reply {
    raw: Vec<u8>,
    status: u16,
    head: String,
    body: String,
}

impl Reply {
    fn header(&self, name: &str) -> Option<String> {
        self.head.lines().skip(1).find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_string())
        })
    }
}

fn send(addr: SocketAddr, request: &[u8]) -> Reply {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    // A refusal can be sent (and the socket closed) before the whole request was written: keep reading anyway.
    let _ = s.write_all(request);
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            // A reset after the response (the server closed with request bytes unread) ends the reply.
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset && !raw.is_empty() => break,
            Err(e) => panic!("read failed after {} bytes: {e}", raw.len()),
        }
    }
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    Reply { raw, status, head: head.to_string(), body: body.to_string() }
}

fn post(addr: SocketAddr, content_type: Option<&str>, extra_headers: &str, body: &[u8]) -> Reply {
    let ct = content_type.map(|c| format!("Content-Type: {c}\r\n")).unwrap_or_default();
    let mut req = format!("POST /login HTTP/1.1\r\nHost: test\r\n{ct}{extra_headers}Content-Length: {}\r\n\r\n", body.len()).into_bytes();
    req.extend_from_slice(body);
    send(addr, &req)
}

fn login(addr: SocketAddr, username: &str, password: &str) -> Reply {
    login_with(addr, username, password, "")
}

fn login_with(addr: SocketAddr, username: &str, password: &str, extra_headers: &str) -> Reply {
    let body = format!(r#"{{"username":"{username}","password":"{password}"}}"#);
    post(addr, Some("application/json"), extra_headers, body.as_bytes())
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// A database path under the system temp folder; the file and its -wal/-shm are removed on drop.
struct TempDb(PathBuf);

impl TempDb {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        TempDb(std::env::temp_dir().join(format!("pme-server-{}-{}-{}.db", tag, std::process::id(), n)))
    }

    /// Every audit row, read through a second connection.
    fn audit(&self) -> Vec<AuditRecord> {
        SqliteStore::open(&self.0).unwrap().recent_audit(usize::MAX).unwrap()
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let mut p = self.0.clone().into_os_string();
            p.push(suffix);
            let _ = std::fs::remove_file(p);
        }
    }
}

fn sqlite_engine(db: &TempDb, policy: Policy, names: &[&str]) -> Engine<SqliteStore> {
    let mut e = Engine::with_store(policy, SqliteStore::open(&db.0).unwrap());
    for n in names {
        e.import_md5_hash(n, &md5_hex(PW), 0).unwrap();
    }
    e
}

fn wrap_policy() -> Policy {
    Policy::new(SIM_FAST, DormantStrategy::Wrap, u64::MAX)
}

/// The four Denied paths in one database: `alice` (migrated; for a wrong password), `locked` (migrated, in
/// account backoff for at least 10 more seconds), `gone` (expired) and the unknown `nobody`.
/// The IPs used here are not 127.0.0.1, so the test client's IP starts clean.
fn denied_fixture(db: &TempDb) -> Engine<SqliteStore> {
    let now = unix_now();
    let deadline = now - 500;
    let mut e = sqlite_engine(db, Policy::new(SIM_FAST, DormantStrategy::Expire, deadline), &["alice", "locked", "gone"]);
    for name in ["alice", "locked"] {
        assert!(matches!(e.login(name, PW, "10.9.9.9", now - 1000).unwrap(), LoginOutcome::Success { .. }));
    }
    assert_eq!(e.expire_dormant(now - 400).unwrap(), 1);
    // Each wrong guess at the moment it is allowed doubles the backoff.
    let mut t = now - 60;
    for i in 0..6 {
        match e.login("locked", "wrong", &format!("10.8.0.{i}"), t).unwrap() {
            LoginOutcome::InvalidCredentials { retry_at } => t = retry_at,
            other => panic!("{other:?}"),
        }
    }
    assert!(t > now + 10, "locked until {t}, now {now}");
    assert_eq!(e.state_of("gone").unwrap(), Some(State::Expired));
    e
}

/// Fails every store call.
struct FailingStore;

impl Store for FailingStore {
    fn get_user(&self, _: &str) -> Result<Option<UserRecord>, StoreError> {
        Err(StoreError::Unavailable)
    }
    fn put_user(&self, _: &str, _: UserRecord) -> Result<(), StoreError> {
        Err(StoreError::Unavailable)
    }
    fn put_users(&self, _: Vec<(String, UserRecord)>) -> Result<(), StoreError> {
        Err(StoreError::Unavailable)
    }
    fn user_count(&self) -> Result<usize, StoreError> {
        Err(StoreError::Unavailable)
    }
    fn count_in_state(&self, _: State) -> Result<usize, StoreError> {
        Err(StoreError::Unavailable)
    }
    fn names_in_state(&self, _: State) -> Result<Vec<String>, StoreError> {
        Err(StoreError::Unavailable)
    }
    fn put_user_audited(&self, _: &str, _: UserRecord, _: AuditEvent) -> Result<(), StoreError> {
        Err(StoreError::Unavailable)
    }
    fn append_audit(&self, _: AuditEvent) -> Result<(), StoreError> {
        Err(StoreError::Unavailable)
    }
    fn put_user_audited_if_unchanged(&self, _: &str, _: &UserRecord, _: UserRecord, _: AuditEvent) -> Result<bool, StoreError> {
        Err(StoreError::Unavailable)
    }
    fn insert_user_audited_if_absent(&self, _: &str, _: UserRecord, _: AuditEvent, _: AuditEvent) -> Result<bool, StoreError> {
        Err(StoreError::Unavailable)
    }
    fn put_users_audited(&self, _: Vec<(String, UserRecord)>, _: Vec<AuditEvent>) -> Result<(), StoreError> {
        Err(StoreError::Unavailable)
    }
    fn recent_audit(&self, _: usize) -> Result<Vec<AuditRecord>, StoreError> {
        Err(StoreError::Unavailable)
    }
    fn audit_count(&self) -> Result<usize, StoreError> {
        Err(StoreError::Unavailable)
    }
}

/// A memory store whose `get_user` blocks for `delay` (a stand-in for slow Argon2 or disk work in a login).
struct SlowStore {
    inner: MemoryStore,
    delay: Duration,
}

impl Store for SlowStore {
    fn get_user(&self, name: &str) -> Result<Option<UserRecord>, StoreError> {
        std::thread::sleep(self.delay);
        self.inner.get_user(name)
    }
    fn put_user(&self, n: &str, u: UserRecord) -> Result<(), StoreError> {
        self.inner.put_user(n, u)
    }
    fn put_users(&self, b: Vec<(String, UserRecord)>) -> Result<(), StoreError> {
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
        self.inner.put_user_audited(n, u, e)
    }
    fn append_audit(&self, e: AuditEvent) -> Result<(), StoreError> {
        self.inner.append_audit(e)
    }
    fn put_user_audited_if_unchanged(&self, n: &str, x: &UserRecord, u: UserRecord, e: AuditEvent) -> Result<bool, StoreError> {
        self.inner.put_user_audited_if_unchanged(n, x, u, e)
    }
    fn insert_user_audited_if_absent(&self, n: &str, u: UserRecord, i: AuditEvent, r: AuditEvent) -> Result<bool, StoreError> {
        self.inner.insert_user_audited_if_absent(n, u, i, r)
    }
    fn put_users_audited(&self, b: Vec<(String, UserRecord)>, e: Vec<AuditEvent>) -> Result<(), StoreError> {
        self.inner.put_users_audited(b, e)
    }
    fn recent_audit(&self, l: usize) -> Result<Vec<AuditRecord>, StoreError> {
        self.inner.recent_audit(l)
    }
    fn audit_count(&self) -> Result<usize, StoreError> {
        self.inner.audit_count()
    }
}

fn slow_engine(delay: Duration) -> Arc<Engine<SlowStore>> {
    Arc::new(Engine::with_store(wrap_policy(), SlowStore { inner: MemoryStore::default(), delay }))
}

const BODIES: [&str; 4] = [
    r#"{"result":"success"}"#,
    r#"{"result":"denied"}"#,
    r#"{"result":"too_many_attempts"}"#,
    r#"{"result":"unavailable"}"#,
];

/// Nothing internal in a /login answer: only one of the four fixed bodies, and no state, hash or retry time.
fn assert_public_only(r: &Reply, username: &str) {
    assert!(BODIES.contains(&r.body.as_str()), "body {:?}", r.body);
    let text = String::from_utf8_lossy(&r.raw).to_lowercase();
    for word in ["retry_at", "state", "argon", "md5", "migrated", "expired", "wrapped", "scope", "$", "locked", "throttle"] {
        assert!(!text.contains(word), "{word:?} in {text:?}");
    }
    if !username.is_empty() {
        assert!(!text.contains(&username.to_lowercase()), "username in {text:?}");
    }
}

// ---------- S3: the public outcome only ----------

#[test]
fn success_is_200() {
    let db = TempDb::new("success");
    let server = start(Arc::new(sqlite_engine(&db, wrap_policy(), &["alice"])), 2);
    let r = login(server.addr, "alice", PW);
    assert_eq!((r.status, r.body.as_str()), (200, r#"{"result":"success"}"#));
    assert_public_only(&r, "alice");
    assert_eq!(db.audit().last().map(|a| a.event.kind().as_text()), Some("login_migrated"));
}

#[test]
fn denied_is_byte_identical_for_wrong_password_unknown_user_locked_and_expired() {
    let cases = [
        ("alice", "wrong", "login_bad_password"),
        ("nobody", PW, "login_unknown_user"),
        ("locked", PW, "login_blocked_account_throttle"),
        ("gone", PW, "login_blocked_expired"),
    ];
    let mut answers = Vec::new();
    for (name, password, kind) in cases {
        // A fresh database, engine and server per case: no IP or account state is shared between cases.
        let db = TempDb::new("denied");
        let server = start(Arc::new(denied_fixture(&db)), 2);
        let r = login(server.addr, name, password);
        assert_eq!(r.status, 401, "{name}");
        assert_public_only(&r, name);
        // The case really took the path it names.
        let last = db.audit().last().map(|a| (a.event.kind().as_text(), a.event.username().to_string()));
        assert_eq!(last, Some((kind, name.to_string())));
        answers.push(r.raw);
    }
    for raw in &answers[1..] {
        assert_eq!(raw, &answers[0], "{:?} vs {:?}", String::from_utf8_lossy(raw), String::from_utf8_lossy(&answers[0]));
    }
}

#[test]
fn ip_throttle_is_429_with_retry_after() {
    let db = TempDb::new("ip-throttle");
    let server = start(Arc::new(sqlite_engine(&db, wrap_policy(), &[])), 2);
    let replies: Vec<Reply> = (0..10).map(|i| login(server.addr, &format!("ghost{i}"), "nope")).collect();
    let first_429 = replies.iter().position(|r| r.status == 429).expect("the IP throttle never answered 429");
    assert!(first_429 >= 5, "at least the first 5 failures are free, got 429 at {first_429}");
    assert!(replies[..first_429].iter().all(|r| r.status == 401));
    for r in &replies[first_429..] {
        assert_eq!(r.status, 429);
        let retry: u64 = r.header("retry-after").and_then(|v| v.parse().ok()).expect("Retry-After");
        assert!((1..=3600).contains(&retry), "{retry}");
        assert_public_only(r, "");
    }
}

#[test]
fn failing_store_is_503() {
    let server = start(Arc::new(Engine::with_store(wrap_policy(), FailingStore)), 2);
    let r = login(server.addr, "alice", PW);
    assert_eq!((r.status, r.body.as_str()), (503, r#"{"result":"unavailable"}"#));
    assert_public_only(&r, "alice");
}

#[test]
fn responses_never_carry_internal_fields() {
    let db = TempDb::new("internal");
    let server = start(Arc::new(denied_fixture(&db)), 2);
    // Every outcome the engine can give for this client: success, the denied paths, then the IP throttle.
    let mut replies = vec![login(server.addr, "alice", PW)];
    for (name, pw) in [("alice", "x"), ("nobody", "x"), ("locked", PW), ("gone", PW), ("nobody2", "x"), ("nobody3", "x"), ("nobody4", "x")] {
        replies.push(login(server.addr, name, pw));
    }
    let statuses: Vec<u16> = replies.iter().map(|r| r.status).collect();
    assert_eq!(statuses[0], 200);
    assert!(statuses.contains(&401) && statuses.contains(&429), "{statuses:?}");
    for r in &replies {
        assert_public_only(r, "");
        let names: Vec<String> = r.head.lines().skip(1).filter_map(|l| l.split_once(':')).map(|(n, _)| n.to_lowercase()).collect();
        let allowed = ["content-type", "cache-control", "x-content-type-options", "referrer-policy", "connection", "content-length", "retry-after"];
        assert!(names.iter().all(|n| allowed.contains(&n.as_str())), "{names:?}");
    }
}

// ---------- S2: the TCP peer is the client IP ----------

#[test]
fn x_forwarded_for_is_ignored() {
    // Control: the same 10 failures without any forwarding header, on a fresh server.
    let control_db = TempDb::new("xff-control");
    let control = start(Arc::new(sqlite_engine(&control_db, wrap_policy(), &[])), 2);
    let expected: Vec<u16> = (0..10).map(|i| login(control.addr, &format!("ghost{i}"), "nope").status).collect();
    assert!(expected.contains(&401) && expected.contains(&429), "{expected:?}");

    let db = TempDb::new("xff");
    let server = start(Arc::new(sqlite_engine(&db, wrap_policy(), &[])), 2);
    let mut statuses = Vec::new();
    for i in 0..10 {
        let spoof = format!("X-Forwarded-For: 203.0.113.{i}\r\nX-Real-IP: 198.51.100.{i}\r\nForwarded: for=192.0.2.{i}\r\n");
        statuses.push(login_with(server.addr, &format!("ghost{i}"), "nope", &spoof).status);
    }
    // A different claimed IP on every request changes nothing: the peer's own throttle answers exactly as before.
    assert_eq!(statuses, expected);
    let ips: Vec<Option<String>> = db.audit().iter().map(|a| a.event.ip().map(str::to_string)).collect();
    assert_eq!(ips.len(), 10);
    assert!(ips.iter().all(|ip| ip.as_deref() == Some("127.0.0.1")), "{ips:?}");
}

// ---------- S3 / S4: refused before any engine work ----------

/// Sends each request, checks its status, and then checks that the engine did nothing: no audit row, nothing
/// shed, and the client's IP not charged (5 wrong logins afterwards are all still 401).
fn assert_refused_without_engine_work(cases: &[(Vec<u8>, u16)]) {
    let db = TempDb::new("refused");
    let engine = Arc::new(sqlite_engine(&db, wrap_policy(), &["alice"]));
    let server = start(Arc::clone(&engine), 2);
    let before = db.audit().len();
    for (request, status) in cases {
        let r = send(server.addr, request);
        assert_eq!(r.status, *status, "{:?} -> {:?}", String::from_utf8_lossy(request), r.head);
        assert!(!r.body.contains("result"), "{:?}", r.body);
    }
    assert_eq!(db.audit().len(), before, "a refused request reached the engine");
    assert_eq!(engine.shed_count(), 0);
    assert_eq!(engine.state_of("alice").unwrap(), Some(State::Md5));
    for i in 0..5 {
        assert_eq!(login(server.addr, &format!("ghost{i}"), "nope").status, 401);
    }
}

fn raw_post(content_type: Option<&str>, body: &str) -> Vec<u8> {
    let ct = content_type.map(|c| format!("Content-Type: {c}\r\n")).unwrap_or_default();
    format!("POST /login HTTP/1.1\r\nHost: t\r\n{ct}Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

#[test]
fn malformed_json_unknown_fields_and_duplicates_are_400_before_any_engine_work() {
    let j = Some("application/json");
    let cases: Vec<(Vec<u8>, u16)> = [
        "not json",
        "",
        r#"{"username":"alice"}"#,
        r#"{"username":"alice","password":"correct horse","admin":true}"#,
        r#"{"username":"alice","password":"x","password":"correct horse"}"#,
        r#"{"username":1,"password":"correct horse"}"#,
        r#"{"username":"","password":"correct horse"}"#,
        r#"{"username":"alice","password":""}"#,
        r#"["alice","correct horse"]"#,
    ]
    .iter()
    .map(|b| (raw_post(j, b), 400))
    .collect();
    assert_refused_without_engine_work(&cases);
}

#[test]
fn body_over_4_kib_is_413() {
    let big = format!(r#"{{"username":"alice","password":"{}"}}"#, "p".repeat(5000));
    // Declared too large, and too large while streaming (chunked, no Content-Length).
    let chunked = format!(
        "POST /login HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        big.len(),
        big
    );
    assert_refused_without_engine_work(&[(raw_post(Some("application/json"), &big), 413), (chunked.into_bytes(), 413)]);
}

#[test]
fn username_129_bytes_is_400() {
    let at_cap = format!(r#"{{"username":"{}","password":"x"}}"#, "é".repeat(64)); // 128 bytes: allowed
    let over = format!(r#"{{"username":"{}","password":"x"}}"#, "u".repeat(129));
    assert_refused_without_engine_work(&[(raw_post(Some("application/json"), &over), 400)]);
    let db = TempDb::new("name-cap");
    let server = start(Arc::new(sqlite_engine(&db, wrap_policy(), &[])), 2);
    assert_eq!(send(server.addr, &raw_post(Some("application/json"), &at_cap)).status, 401);
}

#[test]
fn password_257_bytes_is_400() {
    let over = format!(r#"{{"username":"alice","password":"{}"}}"#, "p".repeat(257));
    assert_refused_without_engine_work(&[(raw_post(Some("application/json"), &over), 400)]);
    let db = TempDb::new("pw-cap");
    let server = start(Arc::new(sqlite_engine(&db, wrap_policy(), &["alice"])), 2);
    let at_cap = format!(r#"{{"username":"alice","password":"{}"}}"#, "p".repeat(256));
    assert_eq!(send(server.addr, &raw_post(Some("application/json"), &at_cap)).status, 401);
}

#[test]
fn wrong_or_missing_content_type_is_415() {
    let body = r#"{"username":"alice","password":"correct horse"}"#;
    let cases: Vec<(Vec<u8>, u16)> = [Some("text/plain"), Some("application/x-www-form-urlencoded"), Some("application/json; charset=latin1"), None]
        .iter()
        .map(|ct| (raw_post(*ct, body), 415))
        .collect();
    assert_refused_without_engine_work(&cases);
}

#[test]
fn wrong_method_is_405_and_unknown_path_is_404() {
    let cases = vec![
        (b"GET /login HTTP/1.1\r\nHost: t\r\n\r\n".to_vec(), 405),
        (b"PUT /login HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n".to_vec(), 405),
        (b"GET / HTTP/1.1\r\nHost: t\r\n\r\n".to_vec(), 404),
        (b"GET /admin/status HTTP/1.1\r\nHost: t\r\n\r\n".to_vec(), 404),
        (b"POST /login/ HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n".to_vec(), 404),
    ];
    assert_refused_without_engine_work(&cases);
    let db = TempDb::new("405");
    let server = start(Arc::new(sqlite_engine(&db, wrap_policy(), &[])), 2);
    assert_eq!(send(server.addr, b"GET /login HTTP/1.1\r\nHost: t\r\n\r\n").header("allow").as_deref(), Some("POST"));
}

// ---------- S5: logins never block the runtime ----------

#[test]
fn argon2_does_not_block_the_runtime() {
    // One worker thread. A login that blocks for 1.5 s (in the store, like Argon2 would) is in progress; if it ran
    // on the worker, nothing else could be answered until it ended.
    let server = start(slow_engine(Duration::from_millis(1500)), 1);
    let addr = server.addr;
    let done = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&done);
    let slow = std::thread::spawn(move || {
        let r = login(addr, "nobody", "x");
        flag.store(true, Ordering::SeqCst);
        r.status
    });
    std::thread::sleep(Duration::from_millis(300));
    let t = Instant::now();
    let r = send(addr, b"GET /elsewhere HTTP/1.1\r\nHost: t\r\n\r\n");
    let took = t.elapsed();
    assert_eq!(r.status, 404);
    assert!(!done.load(Ordering::SeqCst), "the slow login ended before the probe was answered; the test proves nothing");
    assert!(took < Duration::from_millis(500), "the runtime was blocked for {took:?}");
    assert_eq!(slow.join().unwrap(), 401);
}

// ---------- S9: graceful shutdown ----------

#[test]
fn shutdown_lets_an_in_flight_login_finish() {
    let server = start(slow_engine(Duration::from_millis(800)), 2);
    let addr = server.addr;
    let slow = std::thread::spawn(move || login(addr, "nobody", "x"));
    std::thread::sleep(Duration::from_millis(200));
    let t = Instant::now();
    server.stop().unwrap();
    // The in-flight login got its answer, and stop waited for it.
    let r = slow.join().unwrap();
    assert_eq!((r.status, r.body.as_str()), (401, r#"{"result":"denied"}"#));
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    // After the stop, nothing listens any more.
    assert!(TcpStream::connect(addr).is_err());
}

// ---------- S10: nothing is written without a login ----------

#[test]
fn server_writes_nothing_without_a_login() {
    let db = TempDb::new("no-writes");
    let engine = Arc::new(sqlite_engine(&db, wrap_policy(), &["alice", "bob"]));
    let server = start(Arc::clone(&engine), 2);
    let before = (db.audit().len(), engine.counts().unwrap().md5);
    for req in [
        &b"GET / HTTP/1.1\r\nHost: t\r\n\r\n"[..],
        b"GET /login HTTP/1.1\r\nHost: t\r\n\r\n",
        b"POST /nope HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n",
        b"GET /admin/status HTTP/1.1\r\nHost: t\r\n\r\n",
    ] {
        send(server.addr, req);
    }
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!((db.audit().len(), engine.counts().unwrap().md5), before);
    drop(server);
    assert_eq!((db.audit().len(), engine.counts().unwrap().md5), before);
}
