use argon2::password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use md5::{Digest, Md5};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

const DAY: u64 = 86_400;
const GROUP_NUMBER: u32 = 14;
/// The legacy user table: what a database thief would steal (username + unsalted MD5 only).
const DB_CSV: &str = "user_table.csv";
/// Simulation-only file: plaintext passwords and weak/strong labels used to drive simulated logins.
/// The Engine (the "database") never reads or stores anything from this file.
const CRED_CSV: &str = "sim_credentials.csv";
const SIM_USE_OWASP: bool = false; // Set to true to run the 30-day simulation at full OWASP cost
const DEADLINE_DAY: u64 = 14; // migration window used by the simulation and the inspect command

/// Resolves a data file relative to the project folder (where Cargo.toml lives), so the
/// program finds its CSVs no matter which directory it is started from.
fn data_path(file: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2).expect("workspace root").join(file)
}

// ---------- KDF Parameters ----------
#[derive(Clone, Copy, Debug)]
struct KdfParams {
    m_kib: u32,
    t: u32,
    p: u32,
}

/// OWASP minimum recommended parameters for Argon2id (19 MiB memory, 2 iterations, 1 lane).
const OWASP: KdfParams = KdfParams { m_kib: 19_456, t: 2, p: 1 };
/// Lightweight parameters used solely to keep the multi-day simulation fast.
const SIM_FAST: KdfParams = KdfParams { m_kib: 8, t: 1, p: 1 };

impl KdfParams {
    /// Hashes a secret using Argon2id with a fresh random salt and returns a PHC-formatted string.
    fn hash(&self, secret: &str) -> String {
        let params = Params::new(self.m_kib, self.t, self.p, None).expect("valid params");
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let salt = SaltString::generate(&mut OsRng);
        argon.hash_password(secret.as_bytes(), &salt).expect("hash").to_string()
    }

    /// Verifies a plaintext secret against a stored Argon2id PHC string.
    fn verify(&self, secret: &str, stored: &str) -> bool {
        let params = Params::new(self.m_kib, self.t, self.p, None).expect("valid params");
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        match PasswordHash::new(stored) {
            Ok(parsed) => argon.verify_password(secret.as_bytes(), &parsed).is_ok(),
            Err(_) => false,
        }
    }
}

/// Computes an unsalted lowercase hexadecimal MD5 hash (the legacy format).
fn md5_hex(pw: &str) -> String {
    Md5::digest(pw.as_bytes()).iter().map(|b| format!("{:02x}", b)).collect()
}

/// Compares two strings in constant time to prevent timing side-channel leaks.
fn ct_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Calculates exponential backoff delay (2^failures seconds) capped at `cap`.
fn backoff(exp: u32, cap: u64) -> u64 {
    (1u64 << exp.min(20)).min(cap)
}

/// Truncates long PHC hash strings for clean console display.
fn preview(h: &str) -> String {
    if h.is_empty() {
        "(empty / purged)".to_string()
    } else if h.len() > 72 {
        format!("{}...", &h[..72])
    } else {
        h.to_string()
    }
}

// ---------- Data Models ----------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Md5,
    WrappedMd5,
    Migrated,
    Expired,
}

impl State {
    /// Returns a human-readable label for the current migration state.
    fn label(&self) -> &'static str {
        match self {
            State::Md5 => "md5",
            State::WrappedMd5 => "wrapped",
            State::Migrated => "migrated",
            State::Expired => "expired",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Scope {
    Account,
    Ip,
}

#[derive(Debug, PartialEq)]
enum LoginOutcome {
    Success { migrated_now: bool, from: State },
    InvalidCredentials { retry_at: u64 },
    Throttled { scope: Scope, retry_at: u64 },
    PasswordResetRequired,
}

impl LoginOutcome {
    /// Generates a user-friendly status message explaining the login result or wait time.
    fn notice(&self, now: u64) -> String {
        match self {
            LoginOutcome::Success { migrated_now: true, from } => {
                format!("Signed in. Password storage upgraded (was: {}).", from.label())
            }
            LoginOutcome::Success { .. } => "Signed in.".to_string(),
            LoginOutcome::InvalidCredentials { retry_at } => format!(
                "Incorrect username or password. Try again in {}s (t={}).",
                retry_at.saturating_sub(now),
                retry_at
            ),
            LoginOutcome::Throttled { scope, retry_at } => format!(
                "Too many attempts from this {}. Try again in {}s (t={}).",
                if *scope == Scope::Ip { "network address" } else { "account" },
                retry_at.saturating_sub(now),
                retry_at
            ),
            LoginOutcome::PasswordResetRequired => {
                "Your old password has expired. Please reset it to continue.".to_string()
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum DormantStrategy {
    Expire, // OWASP Option A: purge legacy MD5 hashes after deadline and force reset
    Wrap,   // OWASP Option B: wrap MD5 hashes inside Argon2id(MD5(password))
}

struct Policy {
    kdf: KdfParams,
    strategy: DormantStrategy,
    migration_deadline: u64,
    max_delay_secs: u64,
    ip_free_failures: u32,
    ip_window_secs: u64,
}

impl Policy {
    /// Creates a migration policy with standard rate-limiting defaults.
    fn new(kdf: KdfParams, strategy: DormantStrategy, migration_deadline: u64) -> Self {
        Self {
            kdf,
            strategy,
            migration_deadline,
            max_delay_secs: 3600,
            ip_free_failures: 5,
            ip_window_secs: 3600,
        }
    }
}

struct User {
    hash: String,
    state: State,
    failures: u32,
    next_allowed: u64,
    last_login: u64,
}

struct IpRecord {
    failures: u32,
    last_failure: u64,
    next_allowed: u64,
}

#[derive(Default)]
struct Counts {
    md5: usize,
    wrapped: usize,
    migrated: usize,
    expired: usize,
}

struct Engine {
    users: BTreeMap<String, User>,
    ips: BTreeMap<String, IpRecord>,
    policy: Policy,
}

impl Engine {
    /// Initializes an empty password migration engine with the given policy.
    fn new(policy: Policy) -> Self {
        Self { users: BTreeMap::new(), ips: BTreeMap::new(), policy }
    }

    /// Loads an existing legacy MD5 hash into the database in the unmigrated `Md5` state.
    fn import_md5_hash(&mut self, name: &str, existing_md5_hash: &str, last_login: u64) {
        self.users.insert(
            name.to_string(),
            User {
                hash: existing_md5_hash.to_lowercase(),
                state: State::Md5,
                failures: 0,
                next_allowed: 0,
                last_login,
            },
        );
    }

    /// Returns the current migration state of a given user.
    fn state_of(&self, name: &str) -> Option<State> {
        self.users.get(name).map(|u| u.state)
    }

    /// Counts how many accounts are currently in each migration state.
    fn counts(&self) -> Counts {
        let mut c = Counts::default();
        for u in self.users.values() {
            match u.state {
                State::Md5 => c.md5 += 1,
                State::WrappedMd5 => c.wrapped += 1,
                State::Migrated => c.migrated += 1,
                State::Expired => c.expired += 1,
            }
        }
        c
    }

    /// Tracks failed login attempts per IP address and applies backoff after free attempts.
    fn record_ip_failure(&mut self, ip: &str, now: u64) -> u64 {
        let window = self.policy.ip_window_secs;
        let free = self.policy.ip_free_failures;
        let cap = self.policy.max_delay_secs;
        let rec = self
            .ips
            .entry(ip.to_string())
            .or_insert(IpRecord { failures: 0, last_failure: 0, next_allowed: 0 });
        if now.saturating_sub(rec.last_failure) > window {
            rec.failures = 0;
        }
        rec.failures += 1;
        rec.last_failure = now;
        if rec.failures > free {
            rec.next_allowed = now + backoff(rec.failures - free, cap);
        }
        rec.next_allowed
    }

    /// Authenticates a user, enforces per-IP/per-account throttling, and silently upgrades hashes to Argon2id on success.
    fn login(&mut self, name: &str, password: &str, ip: &str, now: u64) -> LoginOutcome {
        // 1) Check per-IP rate limit
        if let Some(rec) = self.ips.get_mut(ip) {
            if now.saturating_sub(rec.last_failure) > self.policy.ip_window_secs {
                rec.failures = 0;
                rec.next_allowed = 0;
            }
            if now < rec.next_allowed {
                return LoginOutcome::Throttled { scope: Scope::Ip, retry_at: rec.next_allowed };
            }
        }

        // Reject unknown usernames while still counting against the IP
        if !self.users.contains_key(name) {
            let retry_at = self.record_ip_failure(ip, now).max(now);
            return LoginOutcome::InvalidCredentials { retry_at };
        }

        let kdf = self.policy.kdf;
        let strategy = self.policy.strategy;
        let deadline = self.policy.migration_deadline;
        let cap = self.policy.max_delay_secs;
        let user = self.users.get_mut(name).unwrap();

        // 2) Check per-account escalating delay
        if now < user.next_allowed {
            return LoginOutcome::Throttled { scope: Scope::Account, retry_at: user.next_allowed };
        }

        // 3) Option A: expire legacy MD5 hashes once the migration deadline passes
        if strategy == DormantStrategy::Expire && user.state == State::Md5 && now >= deadline {
            user.hash.clear();
            user.state = State::Expired;
        }
        if user.state == State::Expired {
            return LoginOutcome::PasswordResetRequired;
        }

        // 4) Verify credentials based on the account's current hash format
        let ok = match user.state {
            State::Md5 => ct_eq(&md5_hex(password), &user.hash),
            State::WrappedMd5 => kdf.verify(&md5_hex(password), &user.hash),
            State::Migrated => kdf.verify(password, &user.hash),
            State::Expired => false,
        };

        // Never upgrade on a failed guess; apply exponential backoff instead
        if !ok {
            user.failures += 1;
            let acct_next = now + backoff(user.failures, cap);
            user.next_allowed = acct_next;
            let ip_next = self.record_ip_failure(ip, now);
            return LoginOutcome::InvalidCredentials { retry_at: acct_next.max(ip_next) };
        }

        // 5) On valid login, reset counters and silently rehash into direct Argon2id
        let from = user.state;
        user.failures = 0;
        user.next_allowed = 0;
        user.last_login = now;
        let migrated_now = from != State::Migrated;
        if migrated_now {
            user.hash = kdf.hash(password);
            user.state = State::Migrated;
        }
        LoginOutcome::Success { migrated_now, from }
    }

    /// Resets an expired or forgotten password directly into a fresh Argon2id hash.
    fn reset_password(&mut self, name: &str, new_password: &str, now: u64) -> bool {
        let kdf = self.policy.kdf;
        match self.users.get_mut(name) {
            None => false,
            Some(u) => {
                u.hash = kdf.hash(new_password);
                u.state = State::Migrated;
                u.failures = 0;
                u.next_allowed = 0;
                u.last_login = now;
                true
            }
        }
    }

    /// Option A batch job: purges all remaining unmigrated MD5 hashes after the deadline.
    fn expire_dormant(&mut self, now: u64) -> usize {
        if now < self.policy.migration_deadline {
            return 0;
        }
        let mut n = 0;
        for u in self.users.values_mut() {
            if u.state == State::Md5 {
                u.hash.clear();
                u.state = State::Expired;
                n += 1;
            }
        }
        n
    }

    /// Option B batch job: wraps inactive MD5 hashes as Argon2id(MD5(password)) at rest.
    fn wrap_dormant_users(&mut self, now: u64, dormant_after_secs: u64) -> usize {
        let kdf = self.policy.kdf;
        let mut n = 0;
        for u in self.users.values_mut() {
            if u.state == State::Md5 && now.saturating_sub(u.last_login) >= dormant_after_secs {
                let wrapped = kdf.hash(&u.hash);
                u.hash = wrapped;
                u.state = State::WrappedMd5;
                n += 1;
            }
        }
        n
    }

    /// Exports sample `username:hash` slices formatted for hashcat and John the Ripper.
    fn export_hash_slice(&self, count: usize) {
        let sections = [
            (State::Md5, "MD5 (unsalted)  | hashcat -m 0 --username | john --format=raw-md5"),
            (State::WrappedMd5, "Argon2id(MD5(pw)) wrapped | candidates must be MD5 hex strings"),
            (State::Migrated, "Argon2id PHC | john --format=argon2"),
        ];
        for (state, title) in sections {
            println!("# {}", title);
            let mut shown = 0;
            for (name, u) in self.users.iter().filter(|(_, u)| u.state == state).take(count) {
                println!("{}:{}", name, u.hash);
                shown += 1;
            }
            if shown == 0 {
                println!("# (none in this state)");
            }
        }
    }

    /// Displays a user's stored state before and after attempting a live login.
    fn inspect_user(&mut self, name: &str, probe: &str, ip: &str, now: u64) {
        match self.users.get(name) {
            None => {
                println!("  [inspect] {}: not found", name);
                return;
            }
            Some(u) => println!("  [inspect] {} state={} hash={}", name, u.state.label(), preview(&u.hash)),
        }
        let out = self.login(name, probe, ip, now);
        println!("            login(t={}, ip={}) -> {:?}", now, ip, out);
        println!("            notice: {}", out.notice(now));
        if let Some(u) = self.users.get(name) {
            println!("            state after = {}", u.state.label());
        }
    }
}

// ---------- CSV Dataset Loader ----------
struct Row {
    username: String,
    password: String,
    md5_hash: String,
    is_weak: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Tier {
    Daily,
    Occasional,
    Dormant,
}

impl Tier {
    /// Returns the simulated daily probability that a user in this tier logs in.
    fn daily_login_prob(&self) -> f64 {
        match self {
            Tier::Daily => 0.90,
            Tier::Occasional => 0.10,
            Tier::Dormant => 0.01,
        }
    }
}

struct DataUser {
    username: String,
    password: String,
    md5_hash: String,
    is_weak: bool,
    tier: Tier,
    ip: String,
}

/// Parses one line of the legacy user table: `user_id,username,md5_hash,scheme`.
fn parse_db_row(line: &str) -> Result<(String, String), String> {
    let cols: Vec<&str> = line.split(',').collect();
    let [_id, username, md5, scheme] = cols.as_slice() else {
        return Err(format!("expected 4 columns, found {}", cols.len()));
    };
    if scheme.trim().to_lowercase() != "md5" {
        return Err(format!("unsupported scheme '{}'", scheme.trim()));
    }
    let md5 = md5.trim().to_lowercase();
    if md5.len() != 32 || !md5.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("md5_hash is not 32 hex characters".to_string());
    }
    Ok((username.trim().to_string(), md5))
}

/// Parses one line of the simulation credentials file: `user_id,username,password_plain,is_weak`.
/// Splits from both ends so a password that contains commas still parses correctly.
fn parse_cred_row(line: &str) -> Result<(String, String, bool), String> {
    let mut head = line.splitn(3, ',');
    let (Some(_id), Some(username), Some(rest)) = (head.next(), head.next(), head.next()) else {
        return Err("expected 4 columns".to_string());
    };
    let Some((pw, is_weak)) = rest.rsplit_once(',') else {
        return Err("expected 4 columns".to_string());
    };

    let mut pw = pw.to_string();
    if pw.len() >= 2 && pw.starts_with('"') && pw.ends_with('"') {
        pw = pw[1..pw.len() - 1].replace("\"\"", "\"");
    }
    let is_weak = match is_weak.trim().to_lowercase().as_str() {
        "true" | "1" => true,
        "false" | "0" => false,
        other => return Err(format!("is_weak '{}' is not True/False", other)),
    };
    Ok((username.trim().to_string(), pw, is_weak))
}

/// Reads a CSV from the project folder and returns its data lines with 1-based line numbers,
/// skipping the header, blank lines and any UTF-8 BOM. Exits with a clear message if the file is missing.
fn read_data_lines(file: &str) -> Vec<(usize, String)> {
    let path = data_path(file);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("Cannot read {} ({})", path.display(), e);
            std::process::exit(1);
        }
    };
    text.trim_start_matches('\u{feff}')
        .lines()
        .enumerate()
        .map(|(i, raw)| (i + 1, raw.trim_end_matches('\r').to_string()))
        .filter(|(n, line)| !line.trim().is_empty() && !(*n == 1 && line.starts_with("user_id")))
        .collect()
}

/// Loads the user table and the simulation credentials, joins them by username,
/// and checks that every MD5 in the table matches its simulated password.
fn load_rows() -> Vec<Row> {
    println!("Dataset: user table {} + simulation credentials {}", DB_CSV, CRED_CSV);

    let mut creds: BTreeMap<String, (String, bool)> = BTreeMap::new();
    for (n, line) in read_data_lines(CRED_CSV) {
        match parse_cred_row(&line) {
            Err(msg) => println!("  warning: {} line {} skipped: {}", CRED_CSV, n, msg),
            Ok((username, password, is_weak)) => match creds.entry(username) {
                Entry::Occupied(e) => {
                    println!("  warning: {} line {} skipped: duplicate username {}", CRED_CSV, n, e.key())
                }
                Entry::Vacant(e) => {
                    e.insert((password, is_weak));
                }
            },
        }
    }

    let mut rows = Vec::new();
    let mut seen = BTreeSet::new();
    let mut mismatches = 0;
    for (n, line) in read_data_lines(DB_CSV) {
        let (username, md5_hash) = match parse_db_row(&line) {
            Ok(r) => r,
            Err(msg) => {
                println!("  warning: {} line {} skipped: {}", DB_CSV, n, msg);
                continue;
            }
        };
        if !seen.insert(username.clone()) {
            println!("  warning: {} line {} skipped: duplicate username {}", DB_CSV, n, username);
            continue;
        }
        let Some((password, is_weak)) = creds.remove(&username) else {
            println!("  warning: {} line {} skipped: no simulation credentials for {}", DB_CSV, n, username);
            continue;
        };
        if md5_hex(&password) != md5_hash {
            mismatches += 1;
            println!("  warning: {} line {}: md5_hash does not match the simulated password for {}", DB_CSV, n, username);
        }
        rows.push(Row { username, password, md5_hash, is_weak });
    }
    for username in creds.keys() {
        println!("  warning: {} has credentials for {}, who is not in {}", CRED_CSV, username, DB_CSV);
    }
    println!("  loaded {} accounts ({} md5/password mismatches)", rows.len(), mismatches);
    if rows.is_empty() {
        eprintln!("No usable rows found.");
        std::process::exit(1);
    }
    rows
}

// ---------- Simulation & Demo Helpers ----------
struct Rng(u64);
impl Rng {
    /// Generates the next deterministic pseudo-random 64-bit integer.
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    /// Generates a deterministic floating-point number in [0, 1).
    fn f64(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// Returns the expected weak password ratio based on `group_number % 4`.
fn weak_fraction(group_number: u32) -> f64 {
    [0.10, 0.25, 0.40, 0.55][(group_number % 4) as usize]
}

/// Assigns realistic login frequency tiers (20% Daily, 35% Occasional, 45% Dormant) and IPs to CSV users.
fn prepare_users() -> Vec<DataUser> {
    let rows = load_rows();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    rows.into_iter()
        .enumerate()
        .map(|(i, r)| {
            let x = rng.f64();
            let tier = if x < 0.20 {
                Tier::Daily
            } else if x < 0.55 {
                Tier::Occasional
            } else {
                Tier::Dormant
            };
            DataUser {
                username: r.username,
                password: r.password,
                md5_hash: r.md5_hash,
                is_weak: r.is_weak,
                tier,
                ip: format!("10.0.{}.{}", i / 250, i % 250 + 1),
            }
        })
        .collect()
}

/// Populates a new `Engine` instance with all users imported from the CSV dataset.
fn build_engine(users: &[DataUser], policy: Policy) -> Engine {
    let mut e = Engine::new(policy);
    for u in users {
        e.import_md5_hash(&u.username, &u.md5_hash, 0);
    }
    e
}

/// Runs a multi-day login simulation to measure migration progress and exposed weak hashes over time.
/// With `verbose = false` it prints nothing and just returns the engine as it stands after `last_day`
/// (used by the `inspect` command to reach a realistic mid-migration state).
#[allow(clippy::too_many_arguments)]
fn simulate(
    label: &str,
    users: &[DataUser],
    strategy: DormantStrategy,
    kdf: KdfParams,
    last_day: u64,
    deadline_day: u64,
    checkpoints: &[u64],
    seed: u64,
    verbose: bool,
) -> Engine {
    if verbose {
        println!("\n--- {} | deadline = day {} | kdf = {:?} ---", label, deadline_day, kdf);
        println!("   day |   md5 | wrapped | migrated | expired | weak-pw MD5 at rest");
    }
    let mut eng = build_engine(users, Policy::new(kdf, strategy, deadline_day * DAY));
    let mut rng = Rng(seed);
    let (mut ok_logins, mut resets) = (0usize, 0usize);
    let start = Instant::now();

    let row = |day: u64, eng: &Engine| {
        let c = eng.counts();
        let weak_md5 = users.iter().filter(|u| u.is_weak && eng.state_of(&u.username) == Some(State::Md5)).count();
        println!(
            "  {:>4} | {:>5} | {:>7} | {:>8} | {:>7} | {:>19}",
            day, c.md5, c.wrapped, c.migrated, c.expired, weak_md5
        );
    };
    if verbose {
        row(0, &eng);
    }

    for day in 1..=last_day {
        let day_start = day * DAY;
        if day == deadline_day {
            match strategy {
                DormantStrategy::Expire => {
                    eng.expire_dormant(day_start);
                }
                DormantStrategy::Wrap => {
                    eng.wrap_dormant_users(day_start, 14 * DAY);
                }
            }
        }
        for u in users {
            if rng.f64() < u.tier.daily_login_prob() {
                let now = day_start + rng.next() % DAY;
                match eng.login(&u.username, &u.password, &u.ip, now) {
                    LoginOutcome::PasswordResetRequired => {
                        eng.reset_password(&u.username, &u.password, now);
                        resets += 1;
                    }
                    LoginOutcome::Success { .. } => ok_logins += 1,
                    _ => {}
                }
            }
        }
        if verbose && checkpoints.contains(&day) {
            row(day, &eng);
        }
    }
    if verbose {
        println!("  ({} successful logins, {} forced resets, {:.2?})", ok_logins, resets, start.elapsed());
    }
    eng
}

/// Prints a formatted login outcome and user notice.
fn show(label: &str, out: &LoginOutcome, now: u64) {
    println!("  {:<34} -> {:?}", label, out);
    println!("      notice: {}", out.notice(now));
}

/// Demonstrates single-user rehash-on-next-login, exponential backoff, and per-IP rate limiting.
fn demo_single_user(users: &[DataUser]) {
    let u = &users[0];
    println!("\n=== 1. Single-user inspection: {} (OWASP params {:?}) ===", u.username, OWASP);
    let mut e = Engine::new(Policy::new(OWASP, DormantStrategy::Expire, 10_000));
    e.import_md5_hash(&u.username, &u.md5_hash, 0);
    let home = "198.51.100.7";
    let attacker = "203.0.113.9";

    e.inspect_user(&u.username, "wrong-guess", home, 100);
    let out = e.login(&u.username, &u.password, home, 101);
    show("correct pw inside delay (t=101)", &out, 101);
    e.inspect_user(&u.username, &u.password, home, 103);
    println!("  stored: {}", preview(&e.users[&u.username].hash));
    e.inspect_user(&u.username, "wrong-guess", home, 200);

    println!("  -- escalating per-account delay (2^failures seconds) --");
    let mut now = 202;
    for _ in 0..3 {
        if let LoginOutcome::InvalidCredentials { retry_at } = e.login(&u.username, "bad", home, now) {
            println!("  failed at t={} -> next attempt allowed at t={} (+{}s)", now, retry_at, retry_at - now);
            now = retry_at;
        }
    }
    let out = e.login(&u.username, &u.password, home, now);
    show("legit user after waiting", &out, now);

    println!("  -- per-IP throttle: attacker sprays 10 attempts --");
    for i in 0..10u64 {
        let t = 1000 + i;
        let out = e.login(&format!("victim{}", i), "123456", attacker, t);
        println!("  t={} {:?}", t, out);
    }
    let out = e.login(&u.username, &u.password, home, 1010);
    show("legit IP unaffected (t=1010)", &out, 1010);
}

/// Compares OWASP Option A (expire + forced reset) vs Option B (Argon2id wrapping) on a dormant user.
fn demo_dormant(users: &[DataUser]) {
    // Skip users[0]: demo 1 already uses that account, so pick a different dormant user here.
    let u = users.iter().skip(1).find(|u| u.tier == Tier::Dormant).unwrap_or(&users[0]);
    println!("\n=== 2. Dormant account handling: {} (OWASP params) ===", u.username);
    let ip = "198.51.100.20";
    let deadline = 1_000;

    println!("\n-- Option A: expire / purge --");
    let mut a = Engine::new(Policy::new(OWASP, DormantStrategy::Expire, deadline));
    a.import_md5_hash(&u.username, &u.md5_hash, 0);
    println!("  expired {} account(s)", a.expire_dormant(2_000));
    a.inspect_user(&u.username, &u.password, ip, 2_001);
    a.reset_password(&u.username, "new-pw-123", 2_002);
    a.inspect_user(&u.username, "new-pw-123", ip, 2_003);

    println!("\n-- Option B: wrap as Argon2id(MD5(pw)) --");
    let mut b = Engine::new(Policy::new(OWASP, DormantStrategy::Wrap, deadline));
    b.import_md5_hash(&u.username, &u.md5_hash, 0);
    println!("  wrapped {} account(s)", b.wrap_dormant_users(900, 500));
    println!("  raw MD5 still present at rest? {}", b.users.values().any(|x| x.hash == u.md5_hash));
    b.inspect_user(&u.username, "wrong-pw", ip, 2_000);
    b.inspect_user(&u.username, &u.password, ip, 2_100);
}

/// Runs the 30-day simulation across the full CSV dataset and prints before/after hashcat slices.
fn demo_simulation(users: &[DataUser]) {
    let n = users.len();
    let weak = users.iter().filter(|u| u.is_weak).count();
    let unique_md5: BTreeSet<&str> = users.iter().map(|u| u.md5_hash.as_str()).collect();
    let tier = |t: Tier| users.iter().filter(|u| u.tier == t).count();

    println!("\n=== 3. Multi-day simulation on {} ({} accounts, group {}) ===", DB_CSV, n, GROUP_NUMBER);
    println!(
        "  weak (is_weak=True): {} = {:.0}% (group {} % 4 = {} -> target {:.0}%)",
        weak,
        100.0 * weak as f64 / n as f64,
        GROUP_NUMBER,
        GROUP_NUMBER % 4,
        100.0 * weak_fraction(GROUP_NUMBER)
    );
    println!(
        "  distinct MD5 hashes: {} for {} accounts ({} accounts share a hash with another account)",
        unique_md5.len(),
        n,
        n - unique_md5.len()
    );
    println!(
        "  tiers (assigned, not in CSV): Daily {} / Occasional {} / Dormant {}",
        tier(Tier::Daily),
        tier(Tier::Occasional),
        tier(Tier::Dormant)
    );

    let kdf = if SIM_USE_OWASP { OWASP } else { SIM_FAST };
    if !SIM_USE_OWASP {
        println!(
            "  NOTE: simulation uses the cheap profile {:?}; set SIM_USE_OWASP = true for final numbers.",
            SIM_FAST
        );
    }
    let checkpoints = [1, 7, 30];
    simulate("Option A (expire)", users, DormantStrategy::Expire, kdf, 30, DEADLINE_DAY, &checkpoints, 42, true);
    simulate("Option B (wrap)", users, DormantStrategy::Wrap, kdf, 30, DEADLINE_DAY, &checkpoints, 42, true);

    println!("\n=== hashcat / John export slice (OWASP params, first {} accounts) ===", users.len().min(6));
    let k = users.len().min(6);
    let sample = &users[..k];
    let mut mini = build_engine(sample, Policy::new(OWASP, DormantStrategy::Wrap, 1_000_000));
    println!("\n--- BEFORE migration ---");
    mini.export_hash_slice(3);
    let half = k / 2;
    for u in &sample[..half] {
        mini.login(&u.username, &u.password, &u.ip, 10);
    }
    mini.wrap_dormant_users(10, 5);
    println!("\n--- AFTER migration ---");
    mini.export_hash_slice(3);
}

// ---------- Command-line interface ----------
struct InspectArgs {
    username: String,
    day: u64,
    strategy: DormantStrategy,
}

/// Parses `inspect <username> [--day N] [--strategy wrap|expire]`.
fn parse_inspect_args(args: &[String]) -> Result<InspectArgs, String> {
    let mut username: Option<String> = None;
    let mut day = 0u64;
    let mut strategy = DormantStrategy::Wrap;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--day" => {
                let v = it.next().ok_or("--day needs a number")?;
                day = v.parse().map_err(|_| format!("--day expects a whole number, got '{}'", v))?;
            }
            "--strategy" => {
                let v = it.next().ok_or("--strategy needs 'wrap' or 'expire'")?;
                strategy = match v.as_str() {
                    "wrap" => DormantStrategy::Wrap,
                    "expire" => DormantStrategy::Expire,
                    other => return Err(format!("--strategy must be 'wrap' or 'expire', got '{}'", other)),
                };
            }
            flag if flag.starts_with("--") => return Err(format!("unknown option '{}'", flag)),
            name => {
                if username.is_some() {
                    return Err("give only one username".to_string());
                }
                username = Some(name.to_string());
            }
        }
    }
    let username = username.ok_or("missing <username>")?;
    if day > 365 {
        return Err("--day must be 365 or less".to_string());
    }
    Ok(InspectArgs { username, day, strategy })
}

/// Live-artifact mode: shows one account's current migration state, then lets the operator type
/// passwords and see the login-time behavior for that state (MD5 verify + upgrade, wrapped verify +
/// upgrade, direct Argon2id verify, forced reset, or throttling after wrong guesses).
fn cmd_inspect(args: &[String]) {
    let opts = match parse_inspect_args(args) {
        Ok(o) => o,
        Err(msg) => {
            eprintln!("error: {}\n", msg);
            print_usage();
            std::process::exit(2);
        }
    };

    let users = prepare_users();
    let Some(target) = users.iter().find(|u| u.username == opts.username) else {
        eprintln!("No account named '{}' in {}.", opts.username, DB_CSV);
        std::process::exit(1);
    };
    let strategy_label = match opts.strategy {
        DormantStrategy::Wrap => "wrap (Option B)",
        DormantStrategy::Expire => "expire (Option A)",
    };
    println!(
        "\n=== Live inspect: {} | day {} | never-logged-in strategy: {} | deadline day {} ===",
        target.username, opts.day, strategy_label, DEADLINE_DAY
    );

    // Day 0 is the untouched legacy table. For later days, replay the same login simulation as the demo
    // (same seed), but at full OWASP parameters so the stored hashes look exactly like production.
    let mut eng = if opts.day == 0 {
        build_engine(&users, Policy::new(OWASP, opts.strategy, DEADLINE_DAY * DAY))
    } else {
        println!("  advancing the login simulation {} day(s) at OWASP params (this can take several seconds)...", opts.day);
        simulate("", &users, opts.strategy, OWASP, opts.day, DEADLINE_DAY, &[], 42, false)
    };
    let c = eng.counts();
    println!(
        "  table now: md5 {} | wrapped {} | migrated {} | expired {}",
        c.md5, c.wrapped, c.migrated, c.expired
    );

    // Live logins happen midway through the chosen day (so day 13 is still before a day-14 deadline),
    // and the clock then advances in real seconds, so throttling delays behave as they would live.
    let base = opts.day * DAY + DAY / 2;
    let clock = Instant::now();
    loop {
        print!("\nPassword to try for {} (blank line to quit): ", target.username);
        io::stdout().flush().ok();
        let mut line = String::new();
        match io::stdin().read_line(&mut line) {
            Ok(0) | Err(_) => break, // end of input
            Ok(_) => {}
        }
        let password = line.trim_end_matches(['\r', '\n']);
        if password.is_empty() {
            break;
        }
        let now = base + clock.elapsed().as_secs();
        eng.inspect_user(&target.username, password, &target.ip, now);
    }
}

// ---------- Hash export for the cracking demo ----------
struct ExportArgs {
    count: usize,
    dir: String,
}

/// Parses `export [--count N] [--dir DIR]`.
fn parse_export_args(args: &[String]) -> Result<ExportArgs, String> {
    let mut count = usize::MAX; // all accounts by default
    let mut dir = "john_demo".to_string();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--count" => {
                let v = it.next().ok_or("--count needs a number")?;
                count = v.parse().map_err(|_| format!("--count expects a whole number, got '{}'", v))?;
                if count == 0 {
                    return Err("--count must be at least 1".to_string());
                }
            }
            "--dir" => {
                dir = it.next().ok_or("--dir needs a folder name")?.to_string();
            }
            other => return Err(format!("unexpected argument '{}'", other)),
        }
    }
    Ok(ExportArgs { count, dir })
}

/// Writes the before/after hash slices that the cracking demo (crack_demo.sh) feeds to John the Ripper:
///   md5_slice.txt    - `username:md5hex`, the legacy table exactly as a thief steals it today
///   argon2_slice.txt - `username:$argon2id$...`, the SAME accounts after rehash-on-login migration
///   answer_key.txt   - `username:weak|strong`, so the demo can score hits without reading plaintext
/// The Argon2id hashes are produced through the real `login()` rehash path at OWASP parameters, so the
/// after-file contains exactly the hashes this system would store in production.
fn cmd_export(args: &[String]) {
    let opts = match parse_export_args(args) {
        Ok(o) => o,
        Err(msg) => {
            eprintln!("error: {}\n", msg);
            print_usage();
            std::process::exit(2);
        }
    };

    let users = prepare_users();
    let n = opts.count.min(users.len());
    let slice = &users[..n];
    let dir = data_path(&opts.dir);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("Cannot create {} ({})", dir.display(), e);
        std::process::exit(1);
    }

    // BEFORE: the unsalted-MD5 table, one `username:hash` per line (hashcat -m 0 / john --format=raw-md5).
    let md5_path = dir.join("md5_slice.txt");
    let mut md5_file = BufWriter::new(File::create(&md5_path).expect("create md5_slice.txt"));
    for u in slice {
        writeln!(md5_file, "{}:{}", u.username, u.md5_hash).expect("write md5 line");
    }
    md5_file.flush().ok();

    // AFTER: migrate the same slice through the actual rehash-on-login mechanism at OWASP parameters.
    // Distinct IPs and timestamps keep the per-IP / per-account throttles from interfering.
    let mut eng = build_engine(slice, Policy::new(OWASP, DormantStrategy::Wrap, u64::MAX / 2));
    println!("  migrating {} accounts via rehash-on-login at OWASP params (a few seconds)...", n);
    for (i, u) in slice.iter().enumerate() {
        eng.login(&u.username, &u.password, &u.ip, 1 + i as u64);
    }
    let argon_path = dir.join("argon2_slice.txt");
    let mut argon_file = BufWriter::new(File::create(&argon_path).expect("create argon2_slice.txt"));
    for u in slice {
        let stored = &eng.users[&u.username].hash;
        writeln!(argon_file, "{}:{}", u.username, stored).expect("write argon2 line");
    }
    argon_file.flush().ok();

    // Scoring key: which accounts are weak vs strong (labels only, never plaintext).
    let key_path = dir.join("answer_key.txt");
    let mut key_file = BufWriter::new(File::create(&key_path).expect("create answer_key.txt"));
    let weak = slice.iter().filter(|u| u.is_weak).count();
    for u in slice {
        writeln!(key_file, "{}:{}", u.username, if u.is_weak { "weak" } else { "strong" }).expect("write key line");
    }
    key_file.flush().ok();

    println!("\nWrote {} accounts ({} weak / {} strong) to {}:", n, weak, n - weak, dir.display());
    println!("  md5_slice.txt     (before: unsalted MD5)");
    println!("  argon2_slice.txt  (after: Argon2id, per-user salt, OWASP m=19MiB t=2 p=1)");
    println!("  answer_key.txt    (weak/strong labels for scoring)");
    println!("\nRun the cracking demo with:  ./crack_demo.sh");
}

/// Prints command-line usage.
fn print_usage() {
    println!("Usage:");
    println!("  cargo run                                  launch the interactive menu (default)");
    println!("  cargo run -- demo                          run the three scripted demos");
    println!("  cargo run -- inspect <username> [options]  show one account's migration state, then log in live");
    println!("      --day N                  advance the login simulation N days first (default 0 = untouched MD5 table)");
    println!(
        "      --strategy wrap|expire   how never-logged-in accounts are handled at the day-{} deadline (default wrap)",
        DEADLINE_DAY
    );
    println!("  cargo run -- export [--count N] [--dir DIR] write John/hashcat hash files for the cracking demo");
    println!("      --count N                how many accounts to export (default all)");
    println!("      --dir DIR                output folder under the project (default john_demo)");
    println!("  cargo run -- help                          show this message");
    println!();
    println!("Example: cargo run -- inspect user057 --day 7");
    println!("Example: cargo run -- export && ./crack_demo.sh");
    println!("Passwords for each account are in {} (simulation only).", CRED_CSV);
}

// ---------- Interactive menu + in-program cracking demo ----------

/// Reads one line from stdin; None on end-of-input.
fn read_line() -> Option<String> {
    let mut s = String::new();
    match io::stdin().read_line(&mut s) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(s),
    }
}

/// Prints a prompt and returns the trimmed line the user types.
fn prompt(msg: &str) -> Option<String> {
    print!("{}", msg);
    io::stdout().flush().ok();
    read_line().map(|s| s.trim_end_matches(['\r', '\n']).to_string())
}

/// Loads the bundled common-password dictionary (wordlist.txt) for the in-program crack demo.
fn load_wordlist() -> Vec<String> {
    let path = data_path("wordlist.txt");
    match std::fs::read_to_string(&path) {
        Ok(text) => text
            .lines()
            .map(|l| l.trim_end_matches('\r').to_string())
            .filter(|l| !l.is_empty())
            .collect(),
        Err(e) => {
            eprintln!("Could not read {} ({}); the crack demo needs it.", path.display(), e);
            Vec::new()
        }
    }
}

/// Offline dictionary attack against unsalted MD5. Because the hashes are unsalted, one pass of the
/// dictionary attacks every target at once: hash each word once and look it up. Returns the cracked
/// (username, password) pairs, the time taken, and how many candidates were hashed.
fn crack_md5(targets: &[(String, String)], wordlist: &[String]) -> (Vec<(String, String)>, Duration, usize) {
    let mut by_hash: HashMap<&str, Vec<&str>> = HashMap::new();
    for (name, h) in targets {
        by_hash.entry(h.as_str()).or_default().push(name.as_str());
    }
    let start = Instant::now();
    let mut cracked = Vec::new();
    for word in wordlist {
        if let Some(names) = by_hash.get(md5_hex(word).as_str()) {
            for n in names {
                cracked.push(((*n).to_string(), word.clone()));
            }
        }
    }
    (cracked, start.elapsed(), wordlist.len())
}

/// Offline dictionary attack against Argon2id. Each hash has its own salt, so every candidate must be
/// verified against every unsolved target separately (no shared lookup) at memory-hard cost. Stops at
/// `budget`. Returns the cracked pairs, the time taken, and how many verifications were performed.
fn crack_argon2(targets: &[(String, String)], wordlist: &[String], budget: Duration) -> (Vec<(String, String)>, Duration, usize) {
    let start = Instant::now();
    let mut cracked = Vec::new();
    let mut solved = vec![false; targets.len()];
    let mut verifications = 0usize;
    'words: for word in wordlist {
        for (i, (name, stored)) in targets.iter().enumerate() {
            if solved[i] {
                continue;
            }
            if start.elapsed() >= budget {
                break 'words;
            }
            verifications += 1;
            if OWASP.verify(word, stored) {
                solved[i] = true;
                cracked.push((name.clone(), word.clone()));
            }
        }
    }
    (cracked, start.elapsed(), verifications)
}

/// Menu option: pick up to 20 accounts still on MD5, crack them, migrate them to Argon2id via the
/// real rehash-on-login path, then run the same dictionary attack again and show the before/after.
fn menu_crack_comparison(eng: &mut Engine, users: &[DataUser], wordlist: &[String], rng: &mut Rng, budget_secs: u64) {
    if wordlist.is_empty() {
        println!("  (no wordlist loaded - cannot run the crack demo)");
        return;
    }
    let md5_names: Vec<String> = eng
        .users
        .iter()
        .filter(|(_, u)| u.state == State::Md5)
        .map(|(n, _)| n.clone())
        .collect();
    if md5_names.is_empty() {
        println!("  No un-migrated (MD5) accounts left to attack.");
        return;
    }
    let want = 20.min(md5_names.len());
    // Partial Fisher-Yates shuffle to pick `want` distinct accounts at random.
    let mut pool = md5_names;
    for i in 0..want {
        let j = i + (rng.next() as usize) % (pool.len() - i);
        pool.swap(i, j);
    }
    let chosen: Vec<String> = pool[..want].to_vec();

    let dmap: HashMap<&str, &DataUser> = users.iter().map(|u| (u.username.as_str(), u)).collect();
    let weak = chosen.iter().filter(|n| dmap.get(n.as_str()).map(|d| d.is_weak).unwrap_or(false)).count();
    println!("\n  Picked {} accounts still on unsalted MD5 ({} weak / {} strong).", want, weak, want - weak);

    // BEFORE: attack the MD5 hashes.
    let md5_targets: Vec<(String, String)> = chosen.iter().map(|n| (n.clone(), eng.users[n].hash.clone())).collect();
    println!("\n  [1] Dictionary attack on the UNSALTED MD5 hashes ({} words)...", wordlist.len());
    let (md5_cracked, md5_time, md5_tries) = crack_md5(&md5_targets, wordlist);
    let md5_rate = md5_tries as f64 / md5_time.as_secs_f64().max(1e-9);
    println!("      cracked {}/{} in {:.3?}  (~{:.0} hashes/sec, one pass over the list)", md5_cracked.len(), want, md5_time, md5_rate);
    for (n, p) in md5_cracked.iter().take(5) {
        println!("        {} -> {}", n, p);
    }
    if md5_cracked.len() > 5 {
        println!("        ... and {} more", md5_cracked.len() - 5);
    }

    // MIGRATE: rehash-on-login each chosen account (one at a time, only these accounts).
    println!("\n  [2] Migrating those {} accounts to Argon2id (rehash-on-login, OWASP params)...", want);
    let mut t = 1u64;
    for n in &chosen {
        if let Some(d) = dmap.get(n.as_str()) {
            eng.login(&d.username, &d.password, &d.ip, t);
            t += 1;
        }
    }
    let migrated = chosen.iter().filter(|n| eng.users[n.as_str()].state == State::Migrated).count();
    println!("      {} now stored as Argon2id, each with its own salt.", migrated);

    // AFTER: attack the same accounts' Argon2id hashes with the same dictionary.
    let argon_targets: Vec<(String, String)> = chosen.iter().map(|n| (n.clone(), eng.users[n].hash.clone())).collect();
    println!("\n  [3] Same dictionary against the Argon2id hashes (budget {}s)...", budget_secs);
    let (a_cracked, a_time, a_tries) = crack_argon2(&argon_targets, wordlist, Duration::from_secs(budget_secs));
    let a_rate = a_tries as f64 / a_time.as_secs_f64().max(1e-9);
    println!("      cracked {}/{} in {:.1?}  ({} verifications, ~{:.0}/sec)", a_cracked.len(), want, a_time, a_tries, a_rate);

    // COMPARISON.
    println!("\n  === Comparison ===");
    println!("    Unsalted MD5 : {}/{} cracked in {:.3?}  (~{:.0} hashes/sec)", md5_cracked.len(), want, md5_time, md5_rate);
    println!("    Argon2id     : {}/{} cracked in {:.1?}  (~{:.0} verifications/sec)", a_cracked.len(), want, a_time, a_rate);
    if a_rate > 0.0 {
        let full_secs = (wordlist.len() * want) as f64 / a_rate;
        println!("    Exhausting the list against all {} salted hashes would take ~{:.0} min, versus {:.3?} for MD5.", want, full_secs / 60.0, md5_time);
    }
    println!("    Migration turns an instant break of every weak account into slow, per-account work;");
    println!("    the strong passwords never fall to the dictionary in either case.");
}

/// Interactive menu: one in-memory table the operator drives. Accounts start on MD5 and migrate only
/// when logged into, so the mix of states builds up live. This is the default `cargo run` entry point.
fn interactive() {
    println!("Password Storage Migration Engine: MD5 -> Argon2id (interactive)");
    let users = prepare_users();
    let wordlist = load_wordlist();
    let mut eng = build_engine(&users, Policy::new(OWASP, DormantStrategy::Wrap, DEADLINE_DAY * DAY));
    let mut rng = Rng(0xDEAD_BEEF_1234_5678);
    let dmap: HashMap<&str, &DataUser> = users.iter().map(|u| (u.username.as_str(), u)).collect();
    let clock = Instant::now();
    println!("Loaded {} accounts, all starting as unsalted MD5.", eng.users.len());

    loop {
        let c = eng.counts();
        println!("\n--- Menu  [md5 {} | migrated {} | wrapped {} | expired {}] ---", c.md5, c.migrated, c.wrapped, c.expired);
        println!("  1) Inspect a user (state + stored hash)");
        println!("  2) Log in as a user (watch that one account migrate)");
        println!("  3) Show migration stats");
        println!("  4) Run dormant policy on remaining MD5 (expire or wrap)");
        println!("  5) Rate-limit demo (repeated bad logins on one user)");
        println!("  6) Crack comparison (20 random MD5 accounts: crack -> migrate -> re-attack)");
        println!("  7) Quit");
        let choice = match prompt("> ") {
            Some(s) => s,
            None => break,
        };
        match choice.as_str() {
            "1" => {
                if let Some(name) = prompt("  username: ") {
                    match eng.users.get(&name) {
                        Some(u) => println!("  {} state={} hash={}", name, u.state.label(), preview(&u.hash)),
                        None => println!("  no such user '{}'", name),
                    }
                }
            }
            "2" => {
                let name = match prompt("  username: ") {
                    Some(s) => s,
                    None => continue,
                };
                let pw = match prompt("  password: ") {
                    Some(s) => s,
                    None => continue,
                };
                if !eng.users.contains_key(&name) {
                    println!("  no such user '{}'", name);
                    continue;
                }
                let before = eng.users[&name].state.label().to_string();
                let ip = dmap.get(name.as_str()).map(|d| d.ip.clone()).unwrap_or_else(|| "203.0.113.1".to_string());
                let now = clock.elapsed().as_secs();
                let out = eng.login(&name, &pw, &ip, now);
                println!("  before: {}", before);
                println!("  result: {}", out.notice(now));
                println!("  after:  {}", eng.users[&name].state.label());
            }
            "3" => {
                let c = eng.counts();
                let weak_md5 = users.iter().filter(|u| u.is_weak && eng.state_of(&u.username) == Some(State::Md5)).count();
                println!("  md5 {} | wrapped {} | migrated {} | expired {}", c.md5, c.wrapped, c.migrated, c.expired);
                println!("  weak passwords still stored as crackable MD5: {}", weak_md5);
            }
            "4" => {
                let now = DEADLINE_DAY * DAY + 1;
                match prompt("  expire or wrap? ").as_deref() {
                    Some("expire") => println!("  expired {} dormant MD5 account(s) (next login forces a reset).", eng.expire_dormant(now)),
                    Some("wrap") => println!("  wrapped {} dormant MD5 account(s) as Argon2id(MD5(pw)).", eng.wrap_dormant_users(now, 0)),
                    _ => println!("  type 'expire' or 'wrap'"),
                }
            }
            "5" => {
                let name = match prompt("  username to hammer: ") {
                    Some(s) => s,
                    None => continue,
                };
                if !eng.users.contains_key(&name) {
                    println!("  no such user '{}'", name);
                    continue;
                }
                let ip = dmap.get(name.as_str()).map(|d| d.ip.clone()).unwrap_or_else(|| "203.0.113.9".to_string());
                let mut now = clock.elapsed().as_secs() + 1;
                for _ in 0..5 {
                    match eng.login(&name, "wrong-guess", &ip, now) {
                        LoginOutcome::InvalidCredentials { retry_at } => {
                            println!("  failed at t={} -> next attempt allowed at t={} (+{}s)", now, retry_at, retry_at.saturating_sub(now));
                            now = retry_at;
                        }
                        LoginOutcome::Throttled { scope, retry_at } => {
                            println!("  throttled ({:?}) until t={}", scope, retry_at);
                            now = retry_at;
                        }
                        other => println!("  {:?}", other),
                    }
                }
            }
            "6" => menu_crack_comparison(&mut eng, &users, &wordlist, &mut rng, 8),
            "7" | "q" | "quit" | "exit" => {
                println!("bye");
                break;
            }
            "" => {}
            _ => println!("  unknown choice"),
        }
    }
}

/// Entry point: launches the interactive menu by default, or runs a single command such as `inspect`.
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("menu") => interactive(),
        Some("demo") => {
            println!("Password Storage Migration Engine: MD5 -> Argon2id");
            let users = prepare_users();
            demo_single_user(&users);
            demo_dormant(&users);
            demo_simulation(&users);
        }
        Some("inspect") => {
            println!("Password Storage Migration Engine: MD5 -> Argon2id");
            cmd_inspect(&args[1..]);
        }
        Some("export") => {
            println!("Password Storage Migration Engine: MD5 -> Argon2id");
            cmd_export(&args[1..]);
        }
        Some("help" | "-h" | "--help") => print_usage(),
        Some(other) => {
            eprintln!("Unknown command '{}'.\n", other);
            print_usage();
            std::process::exit(2);
        }
    }
}