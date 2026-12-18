use engine::auth::{Engine, ImportOutcome};
use engine::kdf::{md5_hex, OWASP, SIM_FAST};
use engine::policy::{DormantStrategy, LoginOutcome, Policy, State, DEFAULT_MAX_CONCURRENT_LOGINS};
use engine::sqlite_store::SqliteStore;
use engine::store::{Store, StoreError};
use engine::sim::{build_engine, data_path, prepare_users, simulate, DataUser, Rng, Tier, CRED_CSV, DAY, DB_CSV};
use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const GROUP_NUMBER: u32 = 14;
const SIM_USE_OWASP: bool = false; // Set to true to run the 30-day simulation at full OWASP cost
const DEADLINE_DAY: u64 = 14; // migration window used by the simulation and the inspect command

/// Returns the expected weak password ratio based on `group_number % 4`.
fn weak_fraction(group_number: u32) -> f64 {
    [0.10, 0.25, 0.40, 0.55][(group_number % 4) as usize]
}

/// Prints a formatted login outcome and user notice.
fn show(label: &str, out: &LoginOutcome, now: u64) {
    println!("  {:<34} -> {:?}", label, out);
    println!("      notice: {}", out.notice(now));
}

/// One-shot commands stop when the account store fails, instead of showing a login result.
fn or_exit<T>(r: Result<T, StoreError>) -> T {
    r.unwrap_or_else(|e| {
        eprintln!("error: {}; stopping.", e);
        std::process::exit(1)
    })
}

/// In the interactive menu, a store failure is reported and the menu carries on.
fn report_store_error(e: StoreError) {
    println!("  Storage error: {}. Please try again.", e);
}

/// Unwraps a store result inside the menu loop. On failure it reports the error, then runs
/// `continue` (back to the menu), or the control-flow keyword given as the second argument.
macro_rules! or_menu {
    ($r:expr) => {
        or_menu!($r, continue)
    };
    ($r:expr, $flow:tt) => {
        match $r {
            Ok(v) => v,
            Err(e) => {
                report_store_error(e);
                $flow;
            }
        }
    };
}

/// Demonstrates single-user rehash-on-next-login, exponential backoff, and per-IP rate limiting.
fn demo_single_user(users: &[DataUser]) {
    let u = &users[0];
    println!("\n=== 1. Single-user inspection: {} (OWASP params {:?}) ===", u.username, OWASP);
    let mut e = Engine::new(Policy::new(OWASP, DormantStrategy::Expire, 10_000));
    or_exit(e.import_md5_hash(&u.username, &u.md5_hash, 0));
    let home = "198.51.100.7";
    let attacker = "203.0.113.9";

    or_exit(e.inspect_user(&u.username, "wrong-guess", home, 100));
    let out = or_exit(e.login(&u.username, &u.password, home, 101));
    show("correct pw inside delay (t=101)", &out, 101);
    or_exit(e.inspect_user(&u.username, &u.password, home, 103));
    println!("  stored: {}", or_exit(e.hash_preview(&u.username)).unwrap_or_default());
    or_exit(e.inspect_user(&u.username, "wrong-guess", home, 200));

    println!("  -- escalating per-account delay (2^failures seconds) --");
    let mut now = 202;
    for _ in 0..3 {
        if let LoginOutcome::InvalidCredentials { retry_at } = or_exit(e.login(&u.username, "bad", home, now)) {
            println!("  failed at t={} -> next attempt allowed at t={} (+{}s)", now, retry_at, retry_at - now);
            now = retry_at;
        }
    }
    let out = or_exit(e.login(&u.username, &u.password, home, now));
    show("legit user after waiting", &out, now);

    println!("  -- per-IP throttle: attacker sprays 10 attempts --");
    for i in 0..10u64 {
        let t = 1000 + i;
        let out = or_exit(e.login(&format!("victim{}", i), "123456", attacker, t));
        println!("  t={} {:?}", t, out);
    }
    let out = or_exit(e.login(&u.username, &u.password, home, 1010));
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
    or_exit(a.import_md5_hash(&u.username, &u.md5_hash, 0));
    println!("  expired {} account(s)", or_exit(a.expire_dormant(2_000)));
    or_exit(a.inspect_user(&u.username, &u.password, ip, 2_001));
    or_exit(a.reset_password(&u.username, "new-pw-123", 2_002));
    or_exit(a.inspect_user(&u.username, "new-pw-123", ip, 2_003));

    println!("\n-- Option B: wrap as Argon2id(MD5(pw)) --");
    let mut b = Engine::new(Policy::new(OWASP, DormantStrategy::Wrap, deadline));
    or_exit(b.import_md5_hash(&u.username, &u.md5_hash, 0));
    println!("  wrapped {} account(s)", or_exit(b.wrap_dormant_users(900, 500)));
    let at_rest = or_exit(b.export_hashes(std::slice::from_ref(&u.username)));
    println!("  raw MD5 still present at rest? {}", at_rest.first().map(|(_, h)| h.as_str()) == Some(u.md5_hash.as_str()));
    or_exit(b.inspect_user(&u.username, "wrong-pw", ip, 2_000));
    or_exit(b.inspect_user(&u.username, &u.password, ip, 2_100));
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
    or_exit(mini.export_hash_slice(3));
    let half = k / 2;
    for u in &sample[..half] {
        or_exit(mini.login(&u.username, &u.password, &u.ip, 10));
    }
    or_exit(mini.wrap_dormant_users(10, 5));
    println!("\n--- AFTER migration ---");
    or_exit(mini.export_hash_slice(3));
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
    let eng = if opts.day == 0 {
        build_engine(&users, Policy::new(OWASP, opts.strategy, DEADLINE_DAY * DAY))
    } else {
        println!("  advancing the login simulation {} day(s) at OWASP params (this can take several seconds)...", opts.day);
        simulate("", &users, opts.strategy, OWASP, opts.day, DEADLINE_DAY, &[], 42, false)
    };
    let c = or_exit(eng.counts());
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
        or_exit(eng.inspect_user(&target.username, password, &target.ip, now));
    }
}

// ---------- Hash export for the cracking demo ----------
struct ExportArgs {
    count: usize,
    dir: String,
    db: Option<String>,
}

/// Parses `export [--count N] [--dir DIR] [--db PATH]`.
fn parse_export_args(args: &[String]) -> Result<ExportArgs, String> {
    let mut count = usize::MAX; // all accounts by default
    let mut dir = "john_demo".to_string();
    let mut db = None;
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
            "--db" => {
                let v = it.next().ok_or("--db needs a file path")?;
                if v.is_empty() {
                    return Err("--db needs a file path".to_string());
                }
                db = Some(v.to_string());
            }
            other => return Err(format!("unexpected argument '{}'", other)),
        }
    }
    Ok(ExportArgs { count, dir, db })
}

/// Creates a NEW database file (owner-only on Unix) and opens it as a store. An existing path is refused
/// (code 2) and left untouched: `create_new` makes the check and the creation one step.
fn create_new_db(path: &Path) -> Result<SqliteStore, (i32, String)> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map_err(|e| match e.kind() {
        io::ErrorKind::AlreadyExists => (2, format!("{} already exists; choose a new path (nothing was changed)", path.display())),
        _ => (1, format!("cannot create {} ({})", path.display(), e)),
    })?;
    SqliteStore::open(path).map_err(|e| {
        let _ = std::fs::remove_file(path); // only the empty file created just above
        (1, format!("cannot open {} as a database ({})", path.display(), e))
    })
}

/// Writes the three files for `slice` from the accounts in `eng`'s store and returns how many accounts it wrote.
fn write_slices<S: Store>(eng: &mut Engine<S>, slice: &[DataUser], dir: &Path) -> usize {
    let n = slice.len();
    let names: Vec<String> = slice.iter().map(|u| u.username.clone()).collect();

    // BEFORE: the unsalted-MD5 table as stored, one `username:hash` per line (hashcat -m 0 / john --format=raw-md5).
    let md5_path = dir.join("md5_slice.txt");
    let mut md5_file = BufWriter::new(File::create(&md5_path).expect("create md5_slice.txt"));
    for (name, stored) in or_exit(eng.export_hashes(&names)) {
        writeln!(md5_file, "{}:{}", name, stored).expect("write md5 line");
    }
    md5_file.flush().ok();

    // AFTER: migrate the same slice through the actual rehash-on-login mechanism at OWASP parameters.
    // Distinct IPs and timestamps keep the per-IP / per-account throttles from interfering.
    println!("  migrating {} accounts via rehash-on-login at OWASP params (a few seconds)...", n);
    for (i, u) in slice.iter().enumerate() {
        or_exit(eng.login(&u.username, &u.password, &u.ip, 1 + i as u64));
    }
    let argon_path = dir.join("argon2_slice.txt");
    let mut argon_file = BufWriter::new(File::create(&argon_path).expect("create argon2_slice.txt"));
    for (name, stored) in or_exit(eng.export_hashes(&names)) {
        writeln!(argon_file, "{}:{}", name, stored).expect("write argon2 line");
    }
    argon_file.flush().ok();

    // Scoring key: which accounts are weak vs strong (labels only, never plaintext).
    let key_path = dir.join("answer_key.txt");
    let mut key_file = BufWriter::new(File::create(&key_path).expect("create answer_key.txt"));
    for u in slice {
        writeln!(key_file, "{}:{}", u.username, if u.is_weak { "weak" } else { "strong" }).expect("write key line");
    }
    key_file.flush().ok();
    n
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

    // The accounts live in memory (default) or in a NEW SQLite file (--db); either way both slices are read
    // back from the store, the MD5 one before migration and the Argon2id one after.
    let policy = Policy::new(OWASP, DormantStrategy::Wrap, u64::MAX / 2);
    let n = match &opts.db {
        None => write_slices(&mut build_engine(slice, policy), slice, &dir),
        Some(path) => {
            let store = create_new_db(Path::new(path)).unwrap_or_else(|(code, msg)| {
                eprintln!("error: {}", msg);
                std::process::exit(code)
            });
            let mut eng = Engine::with_store(policy, store);
            for u in slice {
                or_exit(eng.import_md5_hash(&u.username, &u.md5_hash, 0));
            }
            let n = write_slices(&mut eng, slice, &dir);
            println!("  database: {} (new SQLite file, schema v3, {} accounts)", path, or_exit(eng.user_count()));
            n
        }
    };

    let weak = slice.iter().filter(|u| u.is_weak).count();
    println!("\nWrote {} accounts ({} weak / {} strong) to {}:", n, weak, n - weak, dir.display());
    println!("  md5_slice.txt     (before: unsalted MD5)");
    println!("  argon2_slice.txt  (after: Argon2id, per-user salt, OWASP m=19MiB t=2 p=1)");
    println!("  answer_key.txt    (weak/strong labels for scoring)");
    println!("\nRun the cracking demo with:  ./crack_demo.sh");
}

/// Prints command-line usage.
// ---------- Parameter tuning ----------
struct TuneArgs {
    target: Duration,
    ceiling_kib: u32,
}

/// Parses `tune [--target-ms N] [--max-mib N]`. The ceiling must be between the floor (19 MiB) and 128 MiB.
fn parse_tune_args(args: &[String]) -> Result<TuneArgs, String> {
    let floor_mib = engine::tune::FLOOR.m_kib().div_ceil(1024);
    let max_mib = engine::tune::DEFAULT_CEILING_KIB / 1024;
    let mut target_ms: u64 = engine::tune::DEFAULT_TARGET.as_millis() as u64;
    let mut mib: u32 = max_mib;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--target-ms" => {
                let v = it.next().ok_or("--target-ms needs a number of milliseconds")?;
                target_ms = v.parse().map_err(|_| format!("--target-ms expects a whole number, got '{}'", v))?;
                if target_ms == 0 {
                    return Err("--target-ms must be at least 1".to_string());
                }
            }
            "--max-mib" => {
                let v = it.next().ok_or("--max-mib needs a number of MiB")?;
                mib = v.parse().map_err(|_| format!("--max-mib expects a whole number, got '{}'", v))?;
                if mib < floor_mib || mib > max_mib {
                    return Err(format!("--max-mib must be between {} (the OWASP floor) and {}, got {}", floor_mib, max_mib, mib));
                }
            }
            other => return Err(format!("unexpected argument '{}'", other)),
        }
    }
    Ok(TuneArgs { target: Duration::from_millis(target_ms), ceiling_kib: mib * 1024 })
}

/// Recommends Argon2id parameters for this machine by timing real hashes. It never builds an engine or opens a
/// store: nothing is read or changed.
fn cmd_tune(args: &[String]) {
    let opts = match parse_tune_args(args) {
        Ok(o) => o,
        Err(msg) => {
            eprintln!("error: {}\n", msg);
            print_usage();
            std::process::exit(2);
        }
    };
    println!(
        "tune: target {} ms per hash, memory ceiling {} MiB, p=1 (each step is the median of {} timed hashes)",
        opts.target.as_millis(),
        opts.ceiling_kib / 1024,
        engine::tune::TIMINGS_PER_PROBE
    );
    let rec = match engine::tune::recommend(opts.target, opts.ceiling_kib, engine::tune::real_timer) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: tuning failed ({:?}); nothing was read or changed.", e);
            std::process::exit(1);
        }
    };
    for probe in &rec.probes {
        let p = probe.params;
        let verdict = if probe.time <= opts.target { "within target" } else { "over target" };
        println!("  m={:>6} KiB t={:>2} p={}: {:>8.1?}  {}", p.m_kib(), p.t(), p.p(), probe.time, verdict);
    }
    let p = rec.params;
    println!("recommended: m={} t={} p={} (~{} ms per hash here)", p.m_kib(), p.t(), p.p(), rec.time.as_millis());
    if rec.slower_than_target {
        println!("  note: even the OWASP floor is slower than the target here; the floor is still the minimum.");
    }
    println!("Nothing was read or changed.");
}

// ---------- HTTP server and its demo database ----------
/// The most accounts `seed` can create: the rows of the CSV.
const SEED_MAX: usize = 2500;

/// The longest accepted `--deadline-days` (100 years).
const DEADLINE_DAYS_MAX: u64 = 36_500;

struct ServeArgs {
    db: String,
    bind: IpAddr,
    port: u16,
    max_connections: usize,
    strategy: DormantStrategy,
    deadline_days: Option<u64>,
    admin_allow_remote: bool,
}

/// Parses `serve --db PATH [--bind ADDR] [--port N] [--max-connections N] [--strategy wrap|expire]
/// [--deadline-days N] [--admin-allow-remote]`. The bind address is an IP address, never a host name.
fn parse_serve_args(args: &[String]) -> Result<ServeArgs, String> {
    let mut db = None;
    let mut bind = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut port = server::DEFAULT_PORT;
    let mut max_connections = server::DEFAULT_MAX_CONNECTIONS;
    let mut strategy = DormantStrategy::Wrap;
    let mut deadline_days = None;
    let mut admin_allow_remote = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--db" => {
                let v = it.next().filter(|v| !v.is_empty()).ok_or("--db needs a file path")?;
                db = Some(v.to_string());
            }
            "--bind" => {
                let v = it.next().ok_or("--bind needs an IP address")?;
                bind = v.parse().map_err(|_| format!("--bind expects an IP address such as 127.0.0.1, got '{}'", v))?;
            }
            "--port" => {
                let v = it.next().ok_or("--port needs a number")?;
                port = v.parse().map_err(|_| format!("--port expects a whole number from 0 to 65535, got '{}'", v))?;
            }
            "--max-connections" => {
                let v = it.next().ok_or("--max-connections needs a number")?;
                max_connections = v.parse().map_err(|_| format!("--max-connections expects a whole number, got '{}'", v))?;
                if !(1..=server::MAX_CONNECTIONS_LIMIT).contains(&max_connections) {
                    return Err(format!("--max-connections must be between 1 and {}", server::MAX_CONNECTIONS_LIMIT));
                }
            }
            "--strategy" => {
                let v = it.next().ok_or("--strategy needs 'wrap' or 'expire'")?;
                strategy = match v.as_str() {
                    "wrap" => DormantStrategy::Wrap,
                    "expire" => DormantStrategy::Expire,
                    other => return Err(format!("--strategy must be 'wrap' or 'expire', got '{}'", other)),
                };
            }
            "--deadline-days" => {
                let v = it.next().ok_or("--deadline-days needs a number of days")?;
                let days: u64 = v.parse().map_err(|_| format!("--deadline-days expects a whole number, got '{}'", v))?;
                if days > DEADLINE_DAYS_MAX {
                    return Err(format!("--deadline-days must be at most {}", DEADLINE_DAYS_MAX));
                }
                deadline_days = Some(days);
            }
            "--admin-allow-remote" => admin_allow_remote = true,
            other => return Err(format!("unexpected argument '{}'", other)),
        }
    }
    let db = db.ok_or("serve needs --db PATH (create one with `seed`)")?;
    Ok(ServeArgs { db, bind, port, max_connections, strategy, deadline_days, admin_allow_remote })
}

/// Seconds since the Unix epoch; a clock before 1970 stops the command.
fn unix_now_or_exit() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_else(|_| {
        eprintln!("error: the system clock is before 1970; stopping.");
        std::process::exit(1)
    })
}

/// Runs the HTTP server on an EXISTING database until Ctrl-C. It never creates the file (exit 2 if it is missing).
fn cmd_serve(args: &[String]) {
    let opts = match parse_serve_args(args) {
        Ok(o) => o,
        Err(msg) => {
            eprintln!("error: {}\n", msg);
            print_usage();
            std::process::exit(2);
        }
    };
    let path = Path::new(&opts.db);
    if !std::fs::metadata(path).is_ok_and(|m| m.is_file()) {
        eprintln!("error: {} does not exist or is not a regular file; create one with `seed` (nothing was created)", opts.db);
        std::process::exit(2);
    }
    // A schema v1 or v2 file is upgraded to v3 here (existing `SqliteStore::open` behaviour); accounts are untouched.
    let store = SqliteStore::open(path).unwrap_or_else(|e| {
        eprintln!("error: cannot open {} as a database ({})", opts.db, e);
        std::process::exit(1)
    });
    let schema = or_exit(store.schema_version());
    let start = unix_now_or_exit();
    let deadline = opts.deadline_days.map(|d| start.saturating_add(d.saturating_mul(DAY)));
    let policy = Policy::new(OWASP, opts.strategy, deadline.unwrap_or(u64::MAX));
    let engine = Engine::with_store(policy, store);
    let c = or_exit(engine.counts());
    let admin = server::AdminSetting::from_env();

    let addr = SocketAddr::new(opts.bind, opts.port);
    let listener = std::net::TcpListener::bind(addr).unwrap_or_else(|e| {
        eprintln!("error: cannot listen on {} ({})", addr, e);
        std::process::exit(1)
    });
    if let Some(warning) = server::bind_warning(opts.bind) {
        eprintln!("{}", warning);
    }
    if opts.admin_allow_remote {
        eprintln!("warning: --admin-allow-remote serves /admin/ to every peer. Without TLS the admin token crosses the network in clear text.");
    }

    let strategy = match opts.strategy {
        DormantStrategy::Wrap => "wrap",
        DormantStrategy::Expire => "expire",
    };
    let deadline = match (deadline, opts.deadline_days) {
        (Some(t), Some(d)) => format!("{} (Unix time, {} days after start)", t, d),
        _ => "none".to_string(),
    };
    let config = server::ServeConfig {
        max_connections: opts.max_connections,
        admin_token: admin.token(),
        admin_allow_remote: opts.admin_allow_remote,
        ..server::ServeConfig::default()
    };
    let banner = |local: SocketAddr| {
        println!("Password Storage Migration Engine: HTTP server");
        println!("  listening:   http://{}", local);
        println!(
            "  database:    {} (schema v{}, {} accounts: md5 {}, wrapped {}, migrated {}, expired {})",
            opts.db,
            schema,
            c.md5 + c.wrapped + c.migrated + c.expired,
            c.md5,
            c.wrapped,
            c.migrated,
            c.expired
        );
        println!("  policy:      Argon2id m={} KiB t={} p={}, strategy {}, deadline {}", OWASP.m_kib(), OWASP.t(), OWASP.p(), strategy, deadline);
        println!("  admission:   at most {} logins at once; at most {} connections", DEFAULT_MAX_CONCURRENT_LOGINS, opts.max_connections);
        println!("  admin:       {}", admin.describe(opts.admin_allow_remote));
        println!("  Ctrl-C stops the server.");
    };
    match server::serve(listener, Arc::new(engine), config, banner) {
        Ok(()) => println!("  stopped."),
        Err(e) => {
            eprintln!("error: the server failed ({})", e);
            std::process::exit(1);
        }
    }
}

struct SeedArgs {
    db: String,
    count: usize,
}

/// Parses `seed --db PATH [--count N]`.
fn parse_seed_args(args: &[String]) -> Result<SeedArgs, String> {
    let mut db = None;
    let mut count = SEED_MAX;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--db" => {
                let v = it.next().filter(|v| !v.is_empty()).ok_or("--db needs a file path")?;
                db = Some(v.to_string());
            }
            "--count" => {
                let v = it.next().ok_or("--count needs a number")?;
                count = v.parse().map_err(|_| format!("--count expects a whole number, got '{}'", v))?;
                if !(1..=SEED_MAX).contains(&count) {
                    return Err(format!("--count must be between 1 and {}", SEED_MAX));
                }
            }
            other => return Err(format!("unexpected argument '{}'", other)),
        }
    }
    let db = db.ok_or("seed needs --db PATH (a new file)")?;
    Ok(SeedArgs { db, count })
}

/// Creates a NEW owner-only database holding the first N accounts of the CSV, all in the md5 state. No login is
/// made, so the only audit events are the N imports.
fn cmd_seed(args: &[String]) {
    let opts = match parse_seed_args(args) {
        Ok(o) => o,
        Err(msg) => {
            eprintln!("error: {}\n", msg);
            print_usage();
            std::process::exit(2);
        }
    };
    let users = prepare_users();
    let store = create_new_db(Path::new(&opts.db)).unwrap_or_else(|(code, msg)| {
        eprintln!("error: {}", msg);
        std::process::exit(code)
    });
    let schema = or_exit(store.schema_version());
    // Imports never hash a password; the policy is not stored in the file.
    let mut eng = Engine::with_store(Policy::new(SIM_FAST, DormantStrategy::Wrap, u64::MAX), store);
    for u in users.iter().take(opts.count) {
        match eng.import_md5_hash(&u.username, &u.md5_hash, 0) {
            Ok(ImportOutcome::Imported) => {}
            Ok(ImportOutcome::AlreadyExists) | Err(_) => {
                eprintln!("error: importing {} failed; {} is incomplete, delete it before trying again.", u.username, opts.db);
                std::process::exit(1);
            }
        }
    }
    let c = or_exit(eng.counts());
    println!("  database: {} (new SQLite file, schema v{}, {} accounts, all md5, no logins)", opts.db, schema, c.md5);
    println!("  passwords for these synthetic accounts are in {} (simulation only)", CRED_CSV);
    println!("  next: cargo run --release -- serve --db {}", opts.db);
}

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
    println!("  cargo run -- export [--count N] [--dir DIR] [--db PATH] write John/hashcat hash files for the cracking demo");
    println!("      --count N                how many accounts to export (default all)");
    println!("      --dir DIR                output folder under the project (default john_demo)");
    println!("      --db PATH                build the accounts in a NEW SQLite file and export from it (refuses an existing file)");
    println!("  cargo run -- tune [--target-ms N] [--max-mib N] recommend Argon2id parameters for this machine (reads and changes nothing)");
    println!("      --target-ms N            time budget for one hash (default 250)");
    println!("      --max-mib N              memory ceiling in MiB, 19 to 128 (default 128)");
    println!("  cargo run -- serve --db PATH [options]      run the HTTP login server on an EXISTING database (Ctrl-C stops it)");
    println!("      --db PATH                the database file (from `seed`); a schema v1 or v2 file is upgraded to v3 when opened");
    println!("      --bind ADDR              IP address to listen on (default 127.0.0.1; any other address prints a no-TLS warning)");
    println!("      --port N                 TCP port, 0 to 65535; 0 picks a free port (default 8080)");
    println!("      --max-connections N      open connections at once, 1 to 1024 (default 64)");
    println!("      --strategy wrap|expire   expire: an MD5 account logging in after the deadline must reset (default wrap: the server never wraps)");
    println!("      --deadline-days N        migration deadline, N days after the server starts (default: no deadline)");
    println!("      --admin-allow-remote     also serve /admin/ to non-loopback peers (still needs PME_ADMIN_TOKEN)");
    println!("      env PME_ADMIN_TOKEN      admin token, at least 32 characters; unset or shorter disables /admin/ (404)");
    println!("  cargo run -- seed --db PATH [--count N]     create a NEW database of N synthetic MD5 accounts for `serve` (no logins)");
    println!("      --count N                how many accounts, 1 to 2500 (default 2500)");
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
fn menu_crack_comparison(eng: &mut Engine, users: &[DataUser], wordlist: &[String], rng: &mut Rng, budget_secs: u64) -> Result<(), StoreError> {
    if wordlist.is_empty() {
        println!("  (no wordlist loaded - cannot run the crack demo)");
        return Ok(());
    }
    let md5_names = eng.usernames_in_state(State::Md5)?;
    if md5_names.is_empty() {
        println!("  No un-migrated (MD5) accounts left to attack.");
        return Ok(());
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
    let md5_targets: Vec<(String, String)> = eng.export_hashes(&chosen)?;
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
            eng.login(&d.username, &d.password, &d.ip, t)?;
            t += 1;
        }
    }
    let migrated = chosen.iter().map(|n| eng.state_of(n)).collect::<Result<Vec<_>, _>>()?.into_iter().filter(|s| *s == Some(State::Migrated)).count();
    println!("      {} now stored as Argon2id, each with its own salt.", migrated);

    // AFTER: attack the same accounts' Argon2id hashes with the same dictionary.
    let argon_targets: Vec<(String, String)> = eng.export_hashes(&chosen)?;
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
    Ok(())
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
    println!("Loaded {} accounts, all starting as unsalted MD5.", or_exit(eng.user_count()));

    loop {
        match eng.counts() {
            Ok(c) => println!("\n--- Menu  [md5 {} | migrated {} | wrapped {} | expired {}] ---", c.md5, c.migrated, c.wrapped, c.expired),
            Err(e) => println!("\n--- Menu  [storage error: {}] ---", e),
        }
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
                    match (or_menu!(eng.state_of(&name)), or_menu!(eng.hash_preview(&name))) {
                        (Some(state), Some(shown)) => println!("  {} state={} hash={}", name, state.label(), shown),
                        _ => println!("  no such user '{}'", name),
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
                let Some(state_before) = or_menu!(eng.state_of(&name)) else {
                    println!("  no such user '{}'", name);
                    continue;
                };
                let before = state_before.label();
                let ip = dmap.get(name.as_str()).map(|d| d.ip.clone()).unwrap_or_else(|| "203.0.113.1".to_string());
                let now = clock.elapsed().as_secs();
                let out = or_menu!(eng.login(&name, &pw, &ip, now));
                println!("  before: {}", before);
                println!("  result: {}", out.notice(now));
                println!("  after:  {}", or_menu!(eng.state_of(&name)).expect("known user").label());
            }
            "3" => {
                let c = or_menu!(eng.counts());
                let weak_md5 = or_menu!(users.iter().filter(|u| u.is_weak).map(|u| eng.state_of(&u.username)).collect::<Result<Vec<_>, _>>()).into_iter().filter(|s| *s == Some(State::Md5)).count();
                println!("  md5 {} | wrapped {} | migrated {} | expired {}", c.md5, c.wrapped, c.migrated, c.expired);
                println!("  weak passwords still stored as crackable MD5: {}", weak_md5);
            }
            "4" => {
                let now = DEADLINE_DAY * DAY + 1;
                match prompt("  expire or wrap? ").as_deref() {
                    Some("expire") => println!("  expired {} dormant MD5 account(s) (next login forces a reset).", or_menu!(eng.expire_dormant(now))),
                    Some("wrap") => println!("  wrapped {} dormant MD5 account(s) as Argon2id(MD5(pw)).", or_menu!(eng.wrap_dormant_users(now, 0))),
                    _ => println!("  type 'expire' or 'wrap'"),
                }
            }
            "5" => {
                let name = match prompt("  username to hammer: ") {
                    Some(s) => s,
                    None => continue,
                };
                if or_menu!(eng.state_of(&name)).is_none() {
                    println!("  no such user '{}'", name);
                    continue;
                }
                let ip = dmap.get(name.as_str()).map(|d| d.ip.clone()).unwrap_or_else(|| "203.0.113.9".to_string());
                let mut now = clock.elapsed().as_secs() + 1;
                for _ in 0..5 {
                    match or_menu!(eng.login(&name, "wrong-guess", &ip, now), break) {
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
            "6" => or_menu!(menu_crack_comparison(&mut eng, &users, &wordlist, &mut rng, 8)),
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
        Some("tune") => cmd_tune(&args[1..]),
        Some("serve") => cmd_serve(&args[1..]),
        Some("seed") => {
            println!("Password Storage Migration Engine: MD5 -> Argon2id");
            cmd_seed(&args[1..]);
        }
        Some("help" | "-h" | "--help") => print_usage(),
        Some(other) => {
            eprintln!("Unknown command '{}'.\n", other);
            print_usage();
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn tune_args_default_to_250_ms_and_128_mib() {
        let a = parse_tune_args(&[]).unwrap();
        assert_eq!((a.target, a.ceiling_kib), (Duration::from_millis(250), 131_072));
        let a = parse_tune_args(&args(&["--target-ms", "500", "--max-mib", "19"])).unwrap();
        assert_eq!((a.target, a.ceiling_kib), (Duration::from_millis(500), 19_456));
    }

    #[test]
    fn tune_rejects_bad_arguments() {
        for bad in [
            &["--target-ms", "0"][..],
            &["--target-ms", "abc"],
            &["--target-ms", "-5"],
            &["--target-ms"],
            &["--max-mib", "0"],
            &["--max-mib", "18"],
            &["--max-mib", "129"],
            &["--max-mib", "1.5"],
            &["--max-mib"],
            &["--fast"],
        ] {
            assert!(parse_tune_args(&args(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn default_bind_is_127_0_0_1() {
        let a = parse_serve_args(&args(&["--db", "x.db"])).unwrap();
        assert_eq!((a.bind, a.port, a.max_connections), (IpAddr::V4(Ipv4Addr::LOCALHOST), 8080, 64));
        assert_eq!((a.strategy, a.deadline_days, a.admin_allow_remote), (DormantStrategy::Wrap, None, false));
    }

    #[test]
    fn serve_args_are_parsed_and_checked() {
        let a = parse_serve_args(&args(&[
            "--db", "a.db", "--bind", "::1", "--port", "0", "--max-connections", "1024", "--strategy", "expire",
            "--deadline-days", "14", "--admin-allow-remote",
        ]))
        .unwrap();
        assert_eq!((a.db.as_str(), a.bind, a.port, a.max_connections), ("a.db", "::1".parse().unwrap(), 0, 1024));
        assert_eq!((a.strategy, a.deadline_days, a.admin_allow_remote), (DormantStrategy::Expire, Some(14), true));
        for bad in [
            &[][..],
            &["--db"],
            &["--db", ""],
            &["--db", "a", "--bind", "localhost"],
            &["--db", "a", "--port", "65536"],
            &["--db", "a", "--max-connections", "0"],
            &["--db", "a", "--max-connections", "1025"],
            &["--db", "a", "--strategy", "purge"],
            &["--db", "a", "--deadline-days", "-1"],
            &["--db", "a", "--deadline-days", "36501"],
            &["--db", "a", "--verbose"],
        ] {
            assert!(parse_serve_args(&args(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn seed_args_are_parsed_and_checked() {
        let a = parse_seed_args(&args(&["--db", "s.db"])).unwrap();
        assert_eq!((a.db.as_str(), a.count), ("s.db", 2500));
        assert_eq!(parse_seed_args(&args(&["--db", "s.db", "--count", "1"])).unwrap().count, 1);
        for bad in [&[][..], &["--count", "5"], &["--db", "s.db", "--count", "0"], &["--db", "s.db", "--count", "2501"], &["--db", "s.db", "-x"]] {
            assert!(parse_seed_args(&args(bad)).is_err(), "{bad:?}");
        }
    }

    /// A fresh path under the system temp folder; the folder (and anything in it) is removed on drop.
    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
            let dir = std::env::temp_dir().join(format!("pme-cli-{}-{}-{}", tag, std::process::id(), nanos));
            std::fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn export_db_option_is_parsed() {
        assert_eq!(parse_export_args(&[]).unwrap().db, None);
        let a = parse_export_args(&args(&["--db", "x/accounts.db", "--count", "3"])).unwrap();
        assert_eq!((a.db.as_deref(), a.count), (Some("x/accounts.db"), 3));
        assert!(parse_export_args(&args(&["--db"])).is_err());
        assert!(parse_export_args(&args(&["--db", ""])).is_err());
    }

    #[test]
    fn export_db_refuses_an_existing_file_and_leaves_it_untouched() {
        let tmp = TempDir::new("exists");
        let path = tmp.0.join("accounts.db");
        std::fs::write(&path, b"not mine").unwrap();
        match create_new_db(&path) {
            Err((code, msg)) => assert!(code == 2 && msg.contains("already exists"), "{code} {msg}"),
            Ok(_) => panic!("an existing file was reused"),
        }
        assert_eq!(std::fs::read(&path).unwrap(), b"not mine");
    }

    #[cfg(unix)]
    #[test]
    fn export_db_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new("mode");
        let path = tmp.0.join("accounts.db");
        let store = create_new_db(&path).unwrap();
        drop(store);
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn export_db_slices_match_the_accounts_in_the_file() {
        let tmp = TempDir::new("slices");
        let path = tmp.0.join("accounts.db");
        let users: Vec<DataUser> = prepare_users().into_iter().take(4).collect();
        let policy = || Policy::new(SIM_FAST, DormantStrategy::Wrap, u64::MAX / 2);
        let mut eng = Engine::with_store(policy(), create_new_db(&path).unwrap());
        for u in &users {
            eng.import_md5_hash(&u.username, &u.md5_hash, 0).unwrap();
        }
        assert_eq!(write_slices(&mut eng, &users, &tmp.0), 4);
        drop(eng);

        let read = |file: &str| -> Vec<(String, String)> {
            std::fs::read_to_string(tmp.0.join(file))
                .unwrap()
                .lines()
                .map(|l| {
                    let (n, h) = l.split_once(':').unwrap();
                    (n.to_string(), h.to_string())
                })
                .collect()
        };
        let md5 = read("md5_slice.txt");
        let argon = read("argon2_slice.txt");
        // The MD5 slice is the legacy hash of each account's password, in order.
        assert_eq!(md5, users.iter().map(|u| (u.username.clone(), md5_hex(&u.password))).collect::<Vec<_>>());
        // The Argon2id slice is exactly what the file holds after the migration, and each hash verifies.
        let mut reopened = Engine::with_store(policy(), SqliteStore::open(&path).unwrap());
        let names: Vec<String> = users.iter().map(|u| u.username.clone()).collect();
        assert_eq!(argon, reopened.export_hashes(&names).unwrap());
        for (u, (_, stored)) in users.iter().zip(&argon) {
            assert!(stored.starts_with("$argon2id$") && SIM_FAST.verify(&u.password, stored), "{}", u.username);
            assert_eq!(reopened.state_of(&u.username).unwrap(), Some(State::Migrated));
        }
        let key = std::fs::read_to_string(tmp.0.join("answer_key.txt")).unwrap();
        assert_eq!(key.lines().count(), 4);
    }
}
