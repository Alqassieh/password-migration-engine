//! S4 timeouts and the connection cap, S8 headers on every answer, S5 the flood, S9 shutdown with idle connections.

mod common;

use common::*;
use engine::auth::Engine;
use engine::kdf::{md5_hex, OWASP, SIM_FAST};
use engine::policy::{DormantStrategy, LoginOutcome, Policy};
use server::{AdminSetting, ServeConfig};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

const PW: &str = "correct horse";
const TOKEN: &str = "TOKEN-MARKER-0123456789-abcdefghijklmnop";

fn memory_engine(names: &[&str]) -> Arc<Engine> {
    let mut e = Engine::new(Policy::new(SIM_FAST, DormantStrategy::Wrap, u64::MAX));
    for n in names {
        e.import_md5_hash(n, &md5_hex(PW), 0).unwrap();
    }
    Arc::new(e)
}

fn timeouts(header: Duration, total: Duration, max_connections: usize) -> ServeConfig {
    ServeConfig { header_read_timeout: header, request_timeout: total, max_connections, ..ServeConfig::default() }
}

fn connect(addr: SocketAddr, read_timeout: Duration) -> TcpStream {
    let s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(read_timeout)).unwrap();
    s
}

/// Reads until the server closes the connection; returns what was read and how long it took. Panics if the
/// connection is still open after the socket's read timeout.
fn wait_for_close(s: &mut TcpStream) -> (Vec<u8>, Duration) {
    let start = Instant::now();
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match s.read(&mut buf) {
            Ok(0) => return (out, start.elapsed()),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::ConnectionReset => return (out, start.elapsed()),
            Err(e) => panic!("still open after {:?} ({e}); read so far: {:?}", start.elapsed(), String::from_utf8_lossy(&out)),
        }
    }
}

/// True if the socket gets no byte (and no close) within `wait`.
fn silent_for(s: &mut TcpStream, wait: Duration) -> bool {
    s.set_read_timeout(Some(wait)).unwrap();
    let mut buf = [0u8; 1];
    matches!(s.read(&mut buf), Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut))
}

const GET: &[u8] = b"GET /elsewhere HTTP/1.1\r\nHost: t\r\n\r\n";

// ---------- S4: timeouts ----------

/// A client that stops in the middle of its headers is cut by the header timeout (0.3 s), long before the total
/// timeout (10 s) would do it.
#[test]
fn slow_headers_are_cut_by_the_header_timeout() {
    let server = start_with(memory_engine(&[]), 2, timeouts(Duration::from_millis(300), Duration::from_secs(10), 4), "127.0.0.1:0");
    let mut s = connect(server.addr, Duration::from_secs(5));
    s.write_all(b"POST /login HTTP/1.1\r\nHost: t\r\nContent-Ty").unwrap();
    let (_, took) = wait_for_close(&mut s);
    assert!(took >= Duration::from_millis(200) && took < Duration::from_secs(3), "closed after {took:?}");
}

/// A client that sends its headers and then stops in the middle of the body is cut by the total timeout. No
/// answer is written, and nothing reaches the engine.
#[test]
fn slow_body_is_cut_by_the_total_timeout() {
    let db = TempDb::new("slow-body");
    let engine = Arc::new(sqlite_engine_with(&db, &["alice"]));
    let server = start_with(Arc::clone(&engine), 2, timeouts(Duration::from_millis(300), Duration::from_secs(1), 4), "127.0.0.1:0");
    let mut s = connect(server.addr, Duration::from_secs(8));
    s.write_all(b"POST /login HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"username\":\"al").unwrap();
    let (reply, took) = wait_for_close(&mut s);
    assert!(reply.is_empty(), "{:?}", String::from_utf8_lossy(&reply));
    assert!(took >= Duration::from_millis(800) && took < Duration::from_secs(5), "closed after {took:?}");
    assert_eq!(db.audit().len(), 1, "only the import event");
}

fn sqlite_engine_with(db: &TempDb, names: &[&str]) -> Engine<engine::sqlite_store::SqliteStore> {
    let store = engine::sqlite_store::SqliteStore::open(&db.0).unwrap();
    let mut e = Engine::with_store(Policy::new(SIM_FAST, DormantStrategy::Wrap, u64::MAX), store);
    for n in names {
        e.import_md5_hash(n, &md5_hex(PW), 0).unwrap();
    }
    e
}

/// With one slot: a client that sends nothing, and then one that stops mid-body, each hold the slot only until
/// a timeout releases it; the next request is then answered.
#[test]
fn silent_and_stalled_clients_are_released_and_free_their_slot() {
    let server = start_with(memory_engine(&[]), 2, timeouts(Duration::from_millis(300), Duration::from_millis(800), 1), "127.0.0.1:0");
    for opening in [&b""[..], b"POST /login HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: 50\r\n\r\n{"] {
        let mut holder = connect(server.addr, Duration::from_secs(5));
        holder.write_all(opening).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let mut next = connect(server.addr, Duration::from_secs(5));
        next.write_all(GET).unwrap();
        // The slot is taken: no answer yet.
        assert!(silent_for(&mut next, Duration::from_millis(150)), "answered while the slot was held");
        let (_, took) = wait_for_close(&mut holder);
        assert!(took < Duration::from_secs(2), "held for {took:?}");
        next.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let (reply, _) = wait_for_close(&mut next);
        assert!(reply.starts_with(b"HTTP/1.1 404 "), "{:?}", String::from_utf8_lossy(&reply));
    }
}

/// Cap 2: two idle sockets take both slots; a third request is not answered until one of them closes (then it
/// is answered at once), and a fourth waits until the other idle socket is cut by the timeout.
#[test]
fn connection_cap_holds() {
    let server = start_with(memory_engine(&[]), 2, timeouts(Duration::from_secs(2), Duration::from_secs(3), 2), "127.0.0.1:0");
    let idle_a = connect(server.addr, Duration::from_secs(10));
    let mut idle_b = connect(server.addr, Duration::from_secs(10));
    std::thread::sleep(Duration::from_millis(100));

    let mut third = connect(server.addr, Duration::from_secs(10));
    third.write_all(GET).unwrap();
    assert!(silent_for(&mut third, Duration::from_millis(500)), "the third connection was served past the cap");
    let closed_at = Instant::now();
    drop(idle_a);
    third.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let (reply, _) = wait_for_close(&mut third);
    assert!(reply.starts_with(b"HTTP/1.1 404 "), "{:?}", String::from_utf8_lossy(&reply));
    assert!(closed_at.elapsed() < Duration::from_secs(1), "answered only after {:?}", closed_at.elapsed());

    // idle_b still holds a slot; the next two requests take the free one in turn, so hold it with a new idle socket.
    let _idle_c = connect(server.addr, Duration::from_secs(10));
    std::thread::sleep(Duration::from_millis(100));
    let mut fourth = connect(server.addr, Duration::from_secs(10));
    fourth.write_all(GET).unwrap();
    assert!(silent_for(&mut fourth, Duration::from_millis(300)), "the fourth connection was served past the cap");
    // idle_b is cut by the 2 s header timeout, which frees a slot for the fourth.
    let (_, held) = wait_for_close(&mut idle_b);
    assert!(held < Duration::from_secs(4), "{held:?}");
    fourth.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let (reply, _) = wait_for_close(&mut fourth);
    assert!(reply.starts_with(b"HTTP/1.1 404 "), "{:?}", String::from_utf8_lossy(&reply));
}

// ---------- S8: the three headers on every answer ----------

fn login_request(body: &str, content_type: &str) -> Vec<u8> {
    format!("POST /login HTTP/1.1\r\nHost: t\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

fn admin_request(method: &str, token: Option<&str>) -> Vec<u8> {
    let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
    let length = if method == "GET" { "" } else { "Content-Length: 0\r\n" };
    format!("{method} /admin/status HTTP/1.1\r\nHost: t\r\n{auth}{length}\r\n").into_bytes()
}

fn with_token() -> ServeConfig {
    ServeConfig { admin_token: AdminSetting::from_value(Some(TOKEN.into())).token(), ..ServeConfig::default() }
}

#[test]
fn every_response_has_the_three_security_headers() {
    let ok = start_with(memory_engine(&["alice"]), 2, with_token(), "127.0.0.1:0");
    let failing = start_with(Arc::new(Engine::with_store(Policy::new(SIM_FAST, DormantStrategy::Wrap, u64::MAX), FailingStore)), 2, with_token(), "127.0.0.1:0");
    let tokenless = start(memory_engine(&[]), 2);
    let good = format!(r#"{{"username":"alice","password":"{PW}"}}"#);
    let big = format!(r#"{{"username":"alice","password":"{}"}}"#, "p".repeat(5000));

    let mut replies: Vec<(&str, u16, Reply)> = vec![
        ("/login", 200, send(ok.addr, &login_request(&good, "application/json"))),
        ("/login", 400, send(ok.addr, &login_request("not json", "application/json"))),
        ("/login", 401, send(ok.addr, &login_request(r#"{"username":"alice","password":"x"}"#, "application/json"))),
        ("/login", 404, send(ok.addr, b"POST /login/x HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n")),
        ("/login", 405, send(ok.addr, b"GET /login HTTP/1.1\r\nHost: t\r\n\r\n")),
        ("/login", 413, send(ok.addr, &login_request(&big, "application/json"))),
        ("/login", 415, send(ok.addr, &login_request(&good, "text/plain"))),
        ("/login", 503, send(failing.addr, &login_request(&good, "application/json"))),
        ("/admin/status", 200, send(ok.addr, &admin_request("GET", Some(TOKEN)))),
        ("/admin/status", 401, send(ok.addr, &admin_request("GET", None))),
        ("/admin/status", 404, send(tokenless.addr, &admin_request("GET", Some(TOKEN)))),
        ("/admin/status", 405, send(ok.addr, &admin_request("POST", Some(TOKEN)))),
        ("/admin/status", 503, send(failing.addr, &admin_request("GET", Some(TOKEN)))),
        ("/admin/", 200, send(ok.addr, b"GET /admin/ HTTP/1.1\r\nHost: t\r\n\r\n")),
        ("/admin/app.js", 200, send(ok.addr, b"GET /admin/app.js HTTP/1.1\r\nHost: t\r\n\r\n")),
        ("/admin/style.css", 200, send(ok.addr, b"GET /admin/style.css HTTP/1.1\r\nHost: t\r\n\r\n")),
    ];
    // 429 on both routes: the login IP throttle (unknown names), then the admin throttle.
    let throttle = start_with(memory_engine(&[]), 2, with_token(), "127.0.0.1:0");
    let login_429 = (0..10).map(|i| send(throttle.addr, &login_request(&format!(r#"{{"username":"g{i}","password":"x"}}"#), "application/json"))).find(|r| r.status == 429);
    replies.push(("/login", 429, login_429.expect("no 429 from the login IP throttle")));
    let admin_429 = (0..10).map(|_| send(throttle.addr, &admin_request("GET", Some("wrong")))).find(|r| r.status == 429);
    replies.push(("/admin/status", 429, admin_429.expect("no 429 from the admin throttle")));

    for (route, status, r) in &replies {
        assert_eq!(r.status, *status, "{route}: {:?}", r.head);
        assert_eq!(r.header("cache-control").as_deref(), Some("no-store"), "{route} {status}");
        assert_eq!(r.header("x-content-type-options").as_deref(), Some("nosniff"), "{route} {status}");
        assert_eq!(r.header("referrer-policy").as_deref(), Some("no-referrer"), "{route} {status}");
    }
    let mut covered: Vec<u16> = replies.iter().map(|(_, s, _)| *s).collect();
    covered.sort();
    covered.dedup();
    assert_eq!(covered, [200, 400, 401, 404, 405, 413, 415, 429, 503]);
}

// ---------- S5: the flood ----------

/// 32 clients at once against a gate of 2, OWASP parameters, one migrated account and the right password.
/// Only invariants are checked, never an exact split between 200 and 429.
#[test]
fn flood_is_shed_with_429_and_in_flight_never_exceeds_capacity() {
    const CLIENTS: usize = 32;
    let mut e = Engine::new(Policy::new(OWASP, DormantStrategy::Wrap, u64::MAX).with_max_concurrent_logins(2));
    e.import_md5_hash("alice", &md5_hex(PW), 0).unwrap();
    assert!(matches!(e.login("alice", PW, "10.9.9.9", 1).unwrap(), LoginOutcome::Success { migrated_now: true, .. }));
    let engine = Arc::new(e);
    let server = start_with(Arc::clone(&engine), 4, ServeConfig::default(), "127.0.0.1:0");
    let shed_before = engine.shed_count();

    // The sampler reads in_flight as fast as it can for the whole flood.
    let stop = Arc::new(AtomicBool::new(false));
    let max_seen = Arc::new(AtomicUsize::new(0));
    let samples = Arc::new(AtomicUsize::new(0));
    let sampler = {
        let (engine, stop, max_seen, samples) = (Arc::clone(&engine), Arc::clone(&stop), Arc::clone(&max_seen), Arc::clone(&samples));
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                max_seen.fetch_max(engine.admission_in_flight(), Ordering::SeqCst);
                samples.fetch_add(1, Ordering::Relaxed);
            }
        })
    };

    let barrier = Arc::new(Barrier::new(CLIENTS));
    let started = Instant::now();
    let body = format!(r#"{{"username":"alice","password":"{PW}"}}"#);
    let replies: Vec<Reply> = (0..CLIENTS)
        .map(|_| {
            let (barrier, request, addr) = (Arc::clone(&barrier), login_request(&body, "application/json"), server.addr);
            std::thread::spawn(move || {
                barrier.wait();
                send(addr, &request)
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect();
    stop.store(true, Ordering::SeqCst);
    sampler.join().unwrap();

    let ok = replies.iter().filter(|r| r.status == 200).count();
    let shed: Vec<&Reply> = replies.iter().filter(|r| r.status == 429).collect();
    eprintln!(
        "flood: {ok} x 200, {} x 429 in {:?}; max in_flight {}; {} samples",
        shed.len(),
        started.elapsed(),
        max_seen.load(Ordering::SeqCst),
        samples.load(Ordering::Relaxed)
    );
    assert_eq!(ok + shed.len(), CLIENTS, "{:?}", replies.iter().map(|r| r.status).collect::<Vec<_>>());
    assert!(ok >= 1 && !shed.is_empty(), "{ok} x 200, {} x 429", shed.len());
    assert_eq!(shed.len() as u64, engine.shed_count() - shed_before, "every 429 must come from the gate");
    assert!(max_seen.load(Ordering::SeqCst) <= 2, "in_flight reached {}", max_seen.load(Ordering::SeqCst));
    assert_eq!(engine.admission_in_flight(), 0);
    for r in shed {
        assert_eq!(r.header("retry-after").as_deref(), Some("1"));
        assert_eq!(r.body, r#"{"result":"too_many_attempts"}"#);
    }
}

// ---------- S9: shutdown with idle connections ----------

/// Idle connections and a client stuck mid-body do not hold the server past its grace period.
#[test]
fn shutdown_with_open_idle_connections_ends_within_the_grace_period() {
    let config = ServeConfig { shutdown_grace: Duration::from_secs(1), ..timeouts(Duration::from_secs(30), Duration::from_secs(60), 8) };
    let server = start_with(memory_engine(&[]), 2, config, "127.0.0.1:0");
    let mut idle: Vec<TcpStream> = (0..3).map(|_| connect(server.addr, Duration::from_secs(10))).collect();
    let mut stuck = connect(server.addr, Duration::from_secs(10));
    stuck.write_all(b"POST /login HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: 50\r\n\r\n{").unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let addr = server.addr;
    let t = Instant::now();
    server.stop().unwrap();
    let took = t.elapsed();
    assert!(took < Duration::from_millis(2500), "stop took {took:?} with a 1 s grace");
    for s in idle.iter_mut().chain(std::iter::once(&mut stuck)) {
        wait_for_close(s);
    }
    assert!(TcpStream::connect(addr).is_err());
}
