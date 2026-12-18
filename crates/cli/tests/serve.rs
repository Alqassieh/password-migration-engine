//! `seed` and `serve` as a user runs them: the real binary, its exit codes and its output.

use engine::auth::Engine;
use engine::kdf::SIM_FAST;
use engine::policy::{DormantStrategy, Policy, State};
use engine::sim::prepare_users;
use engine::sqlite_store::SqliteStore;
use engine::store::Store;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_password-migration");

/// A fresh folder under the system temp folder, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("pme-cli-it-{}-{}-{}", tag, std::process::id(), nanos));
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).env_remove("PME_ADMIN_TOKEN").output().unwrap()
}

fn seed(path: &Path, count: &str) -> Output {
    run(&["seed", "--db", path.to_str().unwrap(), "--count", count])
}

/// A running `serve`; killed on drop if a test fails before stopping it.
struct Served {
    child: Child,
    stdout: BufReader<std::process::ChildStdout>,
    banner: Vec<String>,
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Starts `serve` and reads its banner up to the "Ctrl-C stops the server." line.
fn serve(args: &[&str], token: Option<&str>) -> Served {
    let mut cmd = Command::new(BIN);
    cmd.arg("serve").args(args).stdout(Stdio::piped()).stderr(Stdio::piped()).env_remove("PME_ADMIN_TOKEN");
    if let Some(t) = token {
        cmd.env("PME_ADMIN_TOKEN", t);
    }
    let mut child = cmd.spawn().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut banner = Vec::new();
    loop {
        let mut line = String::new();
        assert!(stdout.read_line(&mut line).unwrap() > 0, "serve ended before its banner: {banner:?}");
        let line = line.trim_end().to_string();
        let last = line == "  Ctrl-C stops the server.";
        banner.push(line);
        if last {
            break;
        }
    }
    Served { child, stdout, banner }
}

impl Served {
    fn port(&self) -> u16 {
        let line = self.banner.iter().find(|l| l.contains("listening:")).unwrap();
        line.rsplit(':').next().unwrap().parse().unwrap()
    }

    /// Sends SIGINT (through the system `kill`) and returns the exit code, the rest of stdout, and stderr.
    fn interrupt(mut self) -> (Option<i32>, String, String) {
        let pid = self.child.id().to_string();
        assert!(Command::new("kill").args(["-INT", &pid]).status().unwrap().success());
        let start = Instant::now();
        let status = loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                break s;
            }
            assert!(start.elapsed() < Duration::from_secs(20), "serve did not stop after SIGINT");
            std::thread::sleep(Duration::from_millis(20));
        };
        let mut rest = String::new();
        self.stdout.read_to_string(&mut rest).unwrap();
        let mut err = String::new();
        self.child.stderr.take().unwrap().read_to_string(&mut err).unwrap();
        (status.code(), rest, err)
    }
}

fn post_login(port: u16, username: &str, password: &str) -> String {
    let body = format!(r#"{{"username":"{username}","password":"{password}"}}"#);
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    write!(s, "POST /login HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}", body.len(), body).unwrap();
    let mut reply = String::new();
    s.read_to_string(&mut reply).unwrap();
    reply
}

fn get_status(port: u16, authorization: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    write!(s, "GET /admin/status HTTP/1.1\r\nHost: t\r\nAuthorization: {}\r\n\r\n", authorization).unwrap();
    let mut reply = String::new();
    s.read_to_string(&mut reply).unwrap();
    reply
}

// ---------- S10 ----------

#[test]
fn serve_refuses_a_missing_db_and_creates_nothing() {
    let tmp = TempDir::new("missing");
    let path = tmp.0.join("nothing-here.db");
    let out = run(&["serve", "--db", path.to_str().unwrap(), "--port", "0"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("does not exist"));
    assert!(!path.exists());
    assert_eq!(std::fs::read_dir(&tmp.0).unwrap().count(), 0, "a file was created");
    // A folder is not a database either.
    assert_eq!(run(&["serve", "--db", tmp.0.to_str().unwrap(), "--port", "0"]).status.code(), Some(2));
}

#[test]
fn seed_refuses_an_existing_path_untouched() {
    let tmp = TempDir::new("seed-exists");
    let path = tmp.0.join("accounts.db");
    std::fs::write(&path, b"not mine").unwrap();
    let out = seed(&path, "3");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("already exists"));
    assert_eq!(std::fs::read(&path).unwrap(), b"not mine");
}

#[cfg(unix)]
#[test]
fn seed_file_is_owner_only_with_n_md5_accounts_and_no_login_events() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new("seed");
    let path = tmp.0.join("accounts.db");
    let out = seed(&path, "25");
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("25 accounts, all md5, no logins"));
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);

    let store = SqliteStore::open(&path).unwrap();
    assert_eq!(store.schema_version().unwrap(), 3);
    let audit = store.recent_audit(usize::MAX).unwrap();
    assert_eq!(audit.len(), 25);
    assert!(audit.iter().all(|a| a.event.kind().as_text() == "account_imported"));
    let e = Engine::with_store(Policy::new(SIM_FAST, DormantStrategy::Wrap, u64::MAX), store);
    let c = e.counts().unwrap();
    assert_eq!((c.md5, c.wrapped, c.migrated, c.expired), (25, 0, 0, 0));
    // The first 25 rows of the CSV, in order.
    let names: Vec<String> = prepare_users().into_iter().take(25).map(|u| u.username).collect();
    assert_eq!(e.usernames_in_state(State::Md5).unwrap(), names);
}

// ---------- S1 and S9 ----------

#[cfg(unix)]
#[test]
fn serve_binary_stops_with_exit_0_on_sigint_and_prints_the_banner_without_the_token() {
    const TOKEN: &str = "MARKER-0123456789-abcdefghij-TOKEN";
    let tmp = TempDir::new("serve");
    let path = tmp.0.join("accounts.db");
    assert_eq!(seed(&path, "3").status.code(), Some(0));
    let served = serve(&["--db", path.to_str().unwrap(), "--port", "0"], Some(TOKEN));
    let banner = served.banner.join("\n");
    for expected in [
        "listening:   http://127.0.0.1:",
        "(schema v3, 3 accounts: md5 3, wrapped 0, migrated 0, expired 0)",
        "policy:      Argon2id m=19456 KiB t=2 p=1, strategy wrap, deadline none",
        "admission:   at most 16 logins at once; at most 64 connections",
        "admin:       enabled, loopback peers only",
    ] {
        assert!(banner.contains(expected), "{expected:?} not in\n{banner}");
    }

    // A real login through the binary migrates the account (user0001's password from the simulation CSV).
    let user = prepare_users().into_iter().next().unwrap();
    let reply = post_login(served.port(), &user.username, &user.password);
    assert!(reply.starts_with("HTTP/1.1 200 "), "{reply}");

    // The status route works through the binary with the token from the environment, and never echoes it.
    let ok = get_status(served.port(), &format!("Bearer {TOKEN}"));
    assert!(ok.starts_with("HTTP/1.1 200 ") && ok.contains(r#""migrated":1"#), "{ok}");
    let refused = get_status(served.port(), "Bearer MARKER-wrong");
    assert!(refused.starts_with("HTTP/1.1 401 "), "{refused}");
    for reply in [&ok, &refused] {
        assert!(!reply.contains(TOKEN) && !reply.contains("MARKER") && !reply.contains(&user.password), "{reply}");
    }

    let (code, rest, err) = served.interrupt();
    assert_eq!(code, Some(0), "stderr: {err}");
    assert!(rest.contains("stopped."), "{rest}");
    for text in [&banner, &rest, &err] {
        assert!(!text.contains(TOKEN) && !text.contains("MARKER"), "the token leaked: {text}");
        assert!(!text.contains(&user.password), "the password leaked: {text}");
    }
    let store = SqliteStore::open(&path).unwrap();
    let e = Engine::with_store(Policy::new(SIM_FAST, DormantStrategy::Wrap, u64::MAX), store);
    assert_eq!(e.state_of(&user.username).unwrap(), Some(State::Migrated));
}

#[cfg(unix)]
#[test]
fn serve_binary_warns_on_0_0_0_0() {
    let tmp = TempDir::new("serve-any");
    let path = tmp.0.join("accounts.db");
    assert_eq!(seed(&path, "1").status.code(), Some(0));
    let served = serve(&["--db", path.to_str().unwrap(), "--bind", "0.0.0.0", "--port", "0"], Some("short"));
    assert!(served.banner.iter().any(|l| l.contains("listening:   http://0.0.0.0:")), "{:?}", served.banner);
    assert!(served.banner.iter().any(|l| l.contains("admin:       disabled (PME_ADMIN_TOKEN is shorter than 32 characters)")));
    let (code, _, err) = served.interrupt();
    assert_eq!(code, Some(0));
    assert!(err.contains("warning: listening on 0.0.0.0 without TLS") && err.contains("reverse proxy"), "{err}");

    // A loopback bind prints no warning; with no token, admin is disabled.
    let served = serve(&["--db", path.to_str().unwrap(), "--port", "0"], None);
    assert!(served.banner.iter().any(|l| l == "  admin:       disabled (PME_ADMIN_TOKEN is not set)"), "{:?}", served.banner);
    let (code, _, err) = served.interrupt();
    assert_eq!(code, Some(0));
    assert!(!err.contains("warning"), "{err}");

    // --admin-allow-remote with a usable token: enabled for every peer, with its own warning, never the token.
    const TOKEN: &str = "REMOTE-MARKER-0123456789-abcdefghijkl";
    let served = serve(&["--db", path.to_str().unwrap(), "--port", "0", "--admin-allow-remote"], Some(TOKEN));
    assert!(served.banner.iter().any(|l| l == "  admin:       enabled for ALL peers (--admin-allow-remote)"), "{:?}", served.banner);
    let banner = served.banner.join("\n");
    let (code, rest, err) = served.interrupt();
    assert_eq!(code, Some(0));
    assert!(err.contains("warning: --admin-allow-remote serves /admin/ to every peer"), "{err}");
    for text in [&banner, &rest, &err] {
        assert!(!text.contains(TOKEN) && !text.contains("MARKER"), "the token leaked: {text}");
    }
}

/// One raw request; a reset after an early answer (for example 413 with the body unread) ends the reply.
fn raw(port: u16, request: &[u8]) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let _ = s.write_all(request);
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset && !out.is_empty() => break,
            Err(e) => panic!("read failed: {e}"),
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

// ---------- S4: secrets stay out of the output ----------

#[cfg(unix)]
#[test]
fn secrets_never_reach_stdout_or_stderr() {
    const TOKEN: &str = "TOKENMARKER-0123456789-abcdefghijklmnop";
    const PASSWORD: &str = "PASSWORDMARKER-zyxw";
    let tmp = TempDir::new("secrets");
    let path = tmp.0.join("accounts.db");
    assert_eq!(seed(&path, "3").status.code(), Some(0));
    let served = serve(&["--db", path.to_str().unwrap(), "--port", "0"], Some(TOKEN));
    let port = served.port();
    let login = |body: &str, content_type: &str| {
        raw(port, format!("POST /login HTTP/1.1\r\nHost: t\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes())
    };
    let status = |token: &str| raw(port, format!("GET /admin/status HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer {token}\r\n\r\n").as_bytes());
    let replies = [
        (login(&format!(r#"{{"username":"user0001","password":"{PASSWORD}"}}"#), "application/json"), "401"),
        (login(&format!(r#"{{"username":"user0001","password":"{PASSWORD}","x":"{PASSWORD}"}}"#), "application/json"), "400"),
        (login(&format!(r#"{{"username":"user0001","password":{PASSWORD}}}"#), "application/json"), "400"),
        (login(&format!(r#"{{"username":"user0001","password":"{PASSWORD}{}"}}"#, "p".repeat(5000)), "application/json"), "413"),
        (login(&format!(r#"{{"username":"user0001","password":"{PASSWORD}"}}"#), "text/plain"), "415"),
        (status(&format!("{TOKEN}-wrong")), "401"),
        (status(PASSWORD), "401"),
        (status(TOKEN), "200"),
    ];
    for (reply, code) in &replies {
        assert!(reply.starts_with(&format!("HTTP/1.1 {code} ")), "expected {code}: {reply}");
        assert!(!reply.contains("MARKER"), "a secret came back in a response: {reply}");
    }
    let banner = served.banner.join("\n");
    let (code, rest, err) = served.interrupt();
    assert_eq!(code, Some(0));
    assert!(err.is_empty(), "unexpected stderr: {err}");
    for text in [&banner, &rest, &err] {
        assert!(!text.contains("MARKER"), "a secret reached the output: {text}");
    }
}
