//! The socket test harness shared by the server's integration tests: a server on its own runtime thread, a std
//! `TcpStream` client, a temporary database, and stores that fail or block.
#![allow(dead_code)] // each test crate uses a different part

use engine::auth::Engine;
use engine::sqlite_store::SqliteStore;
use engine::store::{AuditEvent, AuditRecord, MemoryStore, Store, StoreError, UserRecord};
use engine::policy::State;
use server::{run_until, ServeConfig};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---------- harness ----------

/// A server on its own runtime thread; stopped (and joined) by `stop` or on drop.
pub struct TestServer {
    pub addr: SocketAddr,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<JoinHandle<io::Result<()>>>,
}

pub fn start<S: Store + Send + Sync + 'static>(engine: Arc<Engine<S>>, workers: usize) -> TestServer {
    start_with(engine, workers, ServeConfig::default(), "127.0.0.1:0")
}

/// A server with this config, listening on `bind` (for example `0.0.0.0:0` to accept non-loopback peers).
pub fn start_with<S: Store + Send + Sync + 'static>(engine: Arc<Engine<S>>, workers: usize, config: ServeConfig, bind: &str) -> TestServer {
    let listener = std::net::TcpListener::bind(bind).unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(workers).enable_all().build()?;
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener)?;
            run_until(listener, engine, config, async {
                let _ = rx.await;
            })
            .await
        })
    });
    TestServer { addr, stop: Some(tx), thread: Some(thread) }
}

impl TestServer {
    pub fn stop(mut self) -> io::Result<()> {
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
pub struct Reply {
    pub raw: Vec<u8>,
    pub status: u16,
    pub head: String,
    pub body: String,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<String> {
        self.head.lines().skip(1).find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_string())
        })
    }
}

pub fn send(addr: SocketAddr, request: &[u8]) -> Reply {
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

pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// A database path under the system temp folder; the file and its -wal/-shm are removed on drop.
pub struct TempDb(pub PathBuf);

impl TempDb {
    pub fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        TempDb(std::env::temp_dir().join(format!("pme-server-{}-{}-{}.db", tag, std::process::id(), n)))
    }

    /// Every audit row, read through a second connection.
    pub fn audit(&self) -> Vec<AuditRecord> {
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

/// Fails every store call.
pub struct FailingStore;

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
pub struct SlowStore {
    pub inner: MemoryStore,
    pub delay: Duration,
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
