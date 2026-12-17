use crate::auth::Engine;
use crate::kdf::{md5_hex, KdfParams};
use crate::policy::{DormantStrategy, LoginOutcome, Policy, State};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Instant;

pub const DAY: u64 = 86_400;
/// The legacy user table: what a database thief would steal (username + unsalted MD5 only).
pub const DB_CSV: &str = "user_table.csv";
/// Simulation-only file: plaintext passwords and weak/strong labels used to drive simulated logins.
/// The Engine (the "database") never reads or stores anything from this file.
pub const CRED_CSV: &str = "sim_credentials.csv";

/// Resolves a data file relative to the project folder (where Cargo.toml lives), so the
/// program finds its CSVs no matter which directory it is started from.
pub fn data_path(file: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2).expect("workspace root").join(file)
}

// ---------- CSV Dataset Loader ----------
struct Row {
    username: String,
    password: String,
    md5_hash: String,
    is_weak: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Tier {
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

pub struct DataUser {
    pub username: String,
    pub password: String,
    pub md5_hash: String,
    pub is_weak: bool,
    pub tier: Tier,
    pub ip: String,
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
pub struct Rng(pub u64);
impl Rng {
    /// Generates the next deterministic pseudo-random 64-bit integer.
    pub fn next(&mut self) -> u64 {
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

/// Assigns realistic login frequency tiers (20% Daily, 35% Occasional, 45% Dormant) and IPs to CSV users.
pub fn prepare_users() -> Vec<DataUser> {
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
pub fn build_engine(users: &[DataUser], policy: Policy) -> Engine {
    let mut e = Engine::new(policy);
    for u in users {
        e.import_md5_hash(&u.username, &u.md5_hash, 0).expect("in-memory store");
    }
    e
}

/// Runs a multi-day login simulation to measure migration progress and exposed weak hashes over time.
/// With `verbose = false` it prints nothing and just returns the engine as it stands after `last_day`
/// (used by the `inspect` command to reach a realistic mid-migration state).
#[allow(clippy::too_many_arguments)]
pub fn simulate(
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
        let c = eng.counts().expect("in-memory store");
        let weak_md5 = users.iter().filter(|u| u.is_weak && eng.state_of(&u.username).expect("in-memory store") == Some(State::Md5)).count();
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
                    eng.expire_dormant(day_start).expect("in-memory store");
                }
                DormantStrategy::Wrap => {
                    eng.wrap_dormant_users(day_start, 14 * DAY).expect("in-memory store");
                }
            }
        }
        for u in users {
            if rng.f64() < u.tier.daily_login_prob() {
                let now = day_start + rng.next() % DAY;
                match eng.login(&u.username, &u.password, &u.ip, now).expect("in-memory store") {
                    LoginOutcome::PasswordResetRequired => {
                        eng.reset_password(&u.username, &u.password, now).expect("in-memory store");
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
