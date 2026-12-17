//! Concurrency tests for `login`, run on both stores.
//!
//! Deterministic lost races use `GapStore`, which runs a hook right after a login reads an account, so another
//! writer's change lands between that read and the login's compare-and-swap write. Multi-threaded tests share one
//! `&Engine` across `std::thread::scope` threads.

use crate::auth::{Engine, ImportOutcome};
use crate::kdf::{md5_hex, SIM_FAST};
use crate::policy::{DormantStrategy, LoginOutcome, Policy, Scope, State};
use crate::sqlite_store::SqliteStore;
use crate::store::{AuditEvent, AuditKind, AuditRecord, Store, StoreError, UserRecord};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Barrier;
use std::time::{Duration, Instant};

const DEADLINE: u64 = 100_000;
const PW: &str = "right-pw";
const IP: &str = "10.0.0.1";
const IP2: &str = "10.0.0.2";
const IP3: &str = "10.0.0.3";

fn policy(strategy: DormantStrategy) -> Policy {
    Policy::new(SIM_FAST, strategy, DEADLINE)
}

/// A unique database path under the system temp folder; dropping it deletes the database and its side files.
struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let db = TempDb { path: std::env::temp_dir().join(format!("pme-race-{}-{}-{}.db", std::process::id(), tag, n)) };
        db.remove_files();
        db
    }

    fn open(&self) -> SqliteStore {
        SqliteStore::open(&self.path).unwrap()
    }

    fn remove_files(&self) {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut s = self.path.clone().into_os_string();
            s.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(s));
        }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        self.remove_files();
    }
}

/// Runs a scenario once on a MemoryStore and once on a new SqliteStore file.
macro_rules! on_both_stores {
    ($($scenario:ident),* $(,)?) => {$(
        mod $scenario {
            #[test]
            fn memory() {
                super::$scenario(crate::store::MemoryStore::default());
            }
            #[test]
            fn sqlite() {
                let db = super::TempDb::new(stringify!($scenario));
                super::$scenario(db.open());
            }
        }
    )*};
}

/// The hook gets the wrapped store, the account name just read, and how many times that name has been read.
type Hook<S> = Box<dyn FnMut(&S, &str, usize)>;

/// Forwards every call to `inner`. After each `get_user`, it runs the hook, so the hook's writes land in the gap
/// between a login's read and its compare-and-swap.
struct GapStore<S: Store> {
    inner: S,
    reads: RefCell<BTreeMap<String, usize>>,
    hook: RefCell<Hook<S>>,
}

impl<S: Store> GapStore<S> {
    fn new(inner: S, hook: impl FnMut(&S, &str, usize) + 'static) -> Self {
        Self { inner, reads: RefCell::new(BTreeMap::new()), hook: RefCell::new(Box::new(hook)) }
    }

    fn reads_of(&self, name: &str) -> usize {
        self.reads.borrow().get(name).copied().unwrap_or(0)
    }
}

impl<S: Store> Store for GapStore<S> {
    fn get_user(&self, name: &str) -> Result<Option<UserRecord>, StoreError> {
        let found = self.inner.get_user(name)?;
        let n = {
            let mut reads = self.reads.borrow_mut();
            let n = reads.entry(name.to_string()).or_insert(0);
            *n += 1;
            *n
        };
        (self.hook.borrow_mut())(&self.inner, name, n);
        Ok(found)
    }
    fn put_user(&self, name: &str, user: UserRecord) -> Result<(), StoreError> {
        self.inner.put_user(name, user)
    }
    fn put_users(&self, batch: Vec<(String, UserRecord)>) -> Result<(), StoreError> {
        self.inner.put_users(batch)
    }
    fn user_count(&self) -> Result<usize, StoreError> {
        self.inner.user_count()
    }
    fn count_in_state(&self, state: State) -> Result<usize, StoreError> {
        self.inner.count_in_state(state)
    }
    fn names_in_state(&self, state: State) -> Result<Vec<String>, StoreError> {
        self.inner.names_in_state(state)
    }
    fn put_user_audited(&self, name: &str, user: UserRecord, event: AuditEvent) -> Result<(), StoreError> {
        self.inner.put_user_audited(name, user, event)
    }
    fn append_audit(&self, event: AuditEvent) -> Result<(), StoreError> {
        self.inner.append_audit(event)
    }
    fn put_user_audited_if_unchanged(
        &self,
        name: &str,
        expected: &UserRecord,
        new: UserRecord,
        event: AuditEvent,
    ) -> Result<bool, StoreError> {
        self.inner.put_user_audited_if_unchanged(name, expected, new, event)
    }
    fn insert_user_audited_if_absent(
        &self,
        name: &str,
        user: UserRecord,
        imported: AuditEvent,
        refused: AuditEvent,
    ) -> Result<bool, StoreError> {
        self.inner.insert_user_audited_if_absent(name, user, imported, refused)
    }
    fn put_users_audited(&self, batch: Vec<(String, UserRecord)>, events: Vec<AuditEvent>) -> Result<(), StoreError> {
        self.inner.put_users_audited(batch, events)
    }
    fn recent_audit(&self, limit: usize) -> Result<Vec<AuditRecord>, StoreError> {
        self.inner.recent_audit(limit)
    }
    fn audit_count(&self) -> Result<usize, StoreError> {
        self.inner.audit_count()
    }
}

// ---------- helpers ----------

/// Imports each name as MD5 of `PW`, last seen at t=0, through a temporary engine on the same store.
fn seed<S: Store>(store: &S, strategy: DormantStrategy, names: &[&str]) {
    let mut e = Engine::with_store(policy(strategy), store);
    for name in names {
        e.import_md5_hash(name, &md5_hex(PW), 0).unwrap();
    }
}

fn events<S: Store>(s: &S) -> Vec<AuditEvent> {
    s.recent_audit(usize::MAX).unwrap().into_iter().map(|r| r.event).collect()
}

fn count<S: Store>(s: &S, kind: AuditKind) -> usize {
    events(s).iter().filter(|e| e.kind() == kind).count()
}

fn count_for<S: Store>(s: &S, name: &str, kind: AuditKind) -> usize {
    events(s).iter().filter(|e| e.kind() == kind && e.username() == name).count()
}

fn record<S: Store>(s: &S, name: &str) -> UserRecord {
    s.get_user(name).unwrap().unwrap()
}

fn ev(ts: u64, name: &str, ip: Option<&str>, kind: AuditKind, state: Option<State>) -> AuditEvent {
    AuditEvent::new(ts, name, ip, kind, state)
}

// ---------- deterministic lost races (I1 to I5), both stores ----------

on_both_stores!(
    race_migration_loses_to_another_migration,
    race_bad_password_loses_to_another_bad_password,
    race_success_loses_to_a_counter_change,
    race_login_loses_to_a_password_reset,
    race_lazy_expiry_loses_to_a_migration,
    race_restarts_are_bounded,
);

/// I2 in miniature: the login that loses keeps the winner's hash and reports a plain success.
fn race_migration_loses_to_another_migration<S: Store + 'static>(store: S) {
    seed(&store, DormantStrategy::Wrap, &["alice"]);
    let winner_hash = Rc::new(RefCell::new(String::new()));
    let seen = Rc::clone(&winner_hash);
    let e = Engine::with_store(
        policy(DormantStrategy::Wrap),
        GapStore::new(store, move |inner: &S, _name: &str, n: usize| {
            if n == 1 {
                let other = Engine::with_store(policy(DormantStrategy::Wrap), inner);
                assert_eq!(other.login("alice", PW, IP2, 100).unwrap(), LoginOutcome::Success { migrated_now: true, from: State::Md5 });
                *seen.borrow_mut() = record(inner, "alice").hash;
            }
        }),
    );
    let out = e.login("alice", PW, IP, 100).unwrap();
    assert_eq!(out, LoginOutcome::Success { migrated_now: false, from: State::Migrated });
    let s = &e.store().inner;
    let after = record(s, "alice");
    assert_eq!(after.state, State::Migrated);
    assert_eq!(after.hash, *winner_hash.borrow(), "the loser must not rewrite the winner's hash");
    assert!(SIM_FAST.verify(PW, &after.hash));
    assert_eq!(
        events(s)[1..],
        [
            ev(100, "alice", Some(IP2), AuditKind::LoginMigrated, Some(State::Md5)),
            ev(100, "alice", Some(IP), AuditKind::LoginSucceeded, Some(State::Migrated)),
        ]
    );
    // Its own migration hash was discarded, then it verified the winner's hash: 2 Argon2 operations, 2 reads.
    assert_eq!(e.argon2_ops(), 2);
    assert_eq!(e.store().reads_of("alice"), 2);
}

/// I3: every recorded failure is one LoginBadPassword event, whether the fresh record still lets the guess in
/// (alice: counters re-applied) or now throttles it (bob: audited as throttled, failure not counted).
fn race_bad_password_loses_to_another_bad_password<S: Store + 'static>(store: S) {
    seed(&store, DormantStrategy::Wrap, &["alice", "bob"]);
    let e = Engine::with_store(
        policy(DormantStrategy::Wrap),
        GapStore::new(store, move |inner: &S, name: &str, n: usize| {
            if n == 1 {
                let other = Engine::with_store(policy(DormantStrategy::Wrap), inner);
                // alice's other guess was long enough ago that its backoff has passed; bob's was not.
                let at = if name == "alice" { 50 } else { 100 };
                assert!(matches!(other.login(name, "wrong", IP2, at).unwrap(), LoginOutcome::InvalidCredentials { .. }));
            }
        }),
    );
    // alice: the counter change is re-applied to the fresh record (failures 1 -> 2).
    assert_eq!(e.login("alice", "wrong", IP, 100).unwrap(), LoginOutcome::InvalidCredentials { retry_at: 104 });
    // bob: the fresh record is throttled until 102, so this guess is not counted.
    assert_eq!(e.login("bob", "wrong", IP3, 100).unwrap(), LoginOutcome::Throttled { scope: Scope::Account, retry_at: 102 });
    let s = &e.store().inner;
    assert_eq!(record(s, "alice").failures, 2);
    assert_eq!(count_for(s, "alice", AuditKind::LoginBadPassword), 2);
    assert_eq!(record(s, "bob").failures, 1);
    assert_eq!(count_for(s, "bob", AuditKind::LoginBadPassword), 1);
    assert_eq!(count_for(s, "bob", AuditKind::LoginBlockedAccountThrottle), 1);
    assert_eq!(e.ip_failures(IP), 1);
    assert_eq!(e.ip_failures(IP3), 1);
    assert_eq!((e.store().reads_of("alice"), e.store().reads_of("bob")), (2, 2));
}

/// I5: only counters changed, so the password check is reused (no second Argon2 operation) and the success
/// resets the counters on the fresh record.
fn race_success_loses_to_a_counter_change<S: Store + 'static>(store: S) {
    seed(&store, DormantStrategy::Wrap, &["alice"]);
    Engine::with_store(policy(DormantStrategy::Wrap), &store).login("alice", PW, IP, 10).unwrap();
    let migrated_hash = record(&store, "alice").hash;
    let e = Engine::with_store(
        policy(DormantStrategy::Wrap),
        GapStore::new(store, move |inner: &S, _name: &str, n: usize| {
            if n == 1 {
                let other = Engine::with_store(policy(DormantStrategy::Wrap), inner);
                other.login("alice", "wrong", IP2, 50).unwrap();
            }
        }),
    );
    assert_eq!(e.login("alice", PW, IP, 100).unwrap(), LoginOutcome::Success { migrated_now: false, from: State::Migrated });
    assert_eq!(e.argon2_ops(), 1, "the verification must be reused after a counter-only change");
    assert_eq!(e.store().reads_of("alice"), 2);
    let s = &e.store().inner;
    let after = record(s, "alice");
    assert_eq!((after.failures, after.next_allowed, after.last_login), (0, 0, 100));
    assert_eq!(after.hash, migrated_hash);
    let n = s.audit_count().unwrap();
    assert_eq!(
        events(s)[n - 2..],
        [
            ev(50, "alice", Some(IP2), AuditKind::LoginBadPassword, Some(State::Migrated)),
            ev(100, "alice", Some(IP), AuditKind::LoginSucceeded, Some(State::Migrated)),
        ]
    );
}

/// I4: a login that read the account before a reset never overwrites the reset; the old password now fails.
fn race_login_loses_to_a_password_reset<S: Store + 'static>(store: S) {
    seed(&store, DormantStrategy::Wrap, &["alice"]);
    let e = Engine::with_store(
        policy(DormantStrategy::Wrap),
        GapStore::new(store, move |inner: &S, _name: &str, n: usize| {
            if n == 1 {
                let mut admin = Engine::with_store(policy(DormantStrategy::Wrap), inner);
                assert!(admin.reset_password("alice", "new-pw", 100).unwrap());
            }
        }),
    );
    assert!(matches!(e.login("alice", PW, IP, 100).unwrap(), LoginOutcome::InvalidCredentials { .. }));
    let s = &e.store().inner;
    let after = record(s, "alice");
    assert_eq!(after.state, State::Migrated);
    assert!(SIM_FAST.verify("new-pw", &after.hash), "the reset hash must survive");
    assert!(!SIM_FAST.verify(PW, &after.hash));
    assert_eq!(after.failures, 1);
    assert_eq!(count(s, AuditKind::LoginMigrated), 0);
    assert_eq!(
        events(s)[1..],
        [
            ev(100, "alice", None, AuditKind::PasswordReset, Some(State::Md5)),
            ev(100, "alice", Some(IP), AuditKind::LoginBadPassword, Some(State::Migrated)),
        ]
    );
    // Its discarded migration hash, then a verify against the reset hash.
    assert_eq!(e.argon2_ops(), 2);
}

/// A lazy expiry that loses to a migration never expires the migrated account.
fn race_lazy_expiry_loses_to_a_migration<S: Store + 'static>(store: S) {
    seed(&store, DormantStrategy::Expire, &["alice"]);
    let e = Engine::with_store(
        policy(DormantStrategy::Expire),
        GapStore::new(store, move |inner: &S, _name: &str, n: usize| {
            if n == 1 {
                let other = Engine::with_store(policy(DormantStrategy::Expire), inner);
                assert!(matches!(other.login("alice", PW, IP2, DEADLINE - 1).unwrap(), LoginOutcome::Success { .. }));
            }
        }),
    );
    assert_eq!(e.login("alice", PW, IP, DEADLINE).unwrap(), LoginOutcome::Success { migrated_now: false, from: State::Migrated });
    let s = &e.store().inner;
    let after = record(s, "alice");
    assert_eq!(after.state, State::Migrated);
    assert!(SIM_FAST.verify(PW, &after.hash));
    assert_eq!(count(s, AuditKind::LoginBlockedExpired), 0);
    assert_eq!(count(s, AuditKind::LoginMigrated), 1);
}

/// I5: a record that changes after every read makes the login give up after 4 rounds, with nothing written,
/// audited or counted by it.
fn race_restarts_are_bounded<S: Store + 'static>(store: S) {
    seed(&store, DormantStrategy::Wrap, &["alice"]);
    let e = Engine::with_store(
        policy(DormantStrategy::Wrap),
        GapStore::new(store, move |inner: &S, _name: &str, n: usize| {
            // Another writer touches the record after every read (unaudited, to keep the event count exact).
            let mut u = record(inner, "alice");
            u.last_login = n as u64;
            inner.put_user("alice", u).unwrap();
        }),
    );
    let events_before = e.store().inner.audit_count().unwrap();
    assert_eq!(e.login("alice", "wrong", IP, 100), Err(StoreError::Unavailable));
    assert_eq!(e.store().reads_of("alice"), 4);
    assert_eq!(e.login("alice", PW, IP, 100), Err(StoreError::Unavailable));
    assert_eq!(e.store().reads_of("alice"), 8);
    let s = &e.store().inner;
    assert_eq!(s.audit_count().unwrap(), events_before);
    assert_eq!(e.ip_failures(IP), 0);
    let after = record(s, "alice");
    assert_eq!((after.state, after.failures, after.last_login), (State::Md5, 0, 8));
    assert_eq!(after.hash, md5_hex(PW));
}

/// I4 across two SQLite connections: the reset comes from a second connection and a second engine, as it would
/// from another process.
#[test]
fn race_login_loses_to_a_password_reset_from_another_connection() {
    let db = TempDb::new("reset-other-conn");
    let store = db.open();
    seed(&store, DormantStrategy::Wrap, &["alice"]);
    let path = db.path.clone();
    let e = Engine::with_store(
        policy(DormantStrategy::Wrap),
        GapStore::new(store, move |_inner: &SqliteStore, _name: &str, n: usize| {
            if n == 1 {
                let mut admin = Engine::with_store(policy(DormantStrategy::Wrap), SqliteStore::open(&path).unwrap());
                assert!(admin.reset_password("alice", "new-pw", 100).unwrap());
            }
        }),
    );
    assert!(matches!(e.login("alice", PW, IP, 100).unwrap(), LoginOutcome::InvalidCredentials { .. }));
    let fresh = db.open();
    let after = record(&fresh, "alice");
    assert!(SIM_FAST.verify("new-pw", &after.hash));
    assert_eq!((after.state, after.failures), (State::Migrated, 1));
    assert_eq!(count(&fresh, AuditKind::LoginMigrated), 0);
    assert_eq!(count(&fresh, AuditKind::PasswordReset), 1);
}

// ---------- multi-threaded logins on one shared &Engine (I2, I3) ----------

const THREADS: usize = 8;

/// Runs `THREADS` logins at once on one shared engine, each from its own IP, and returns their results.
fn run_parallel<S: Store + Sync>(
    e: &Engine<S>,
    label: &str,
    attempt: impl Fn(&Engine<S>, &str, usize) -> Result<LoginOutcome, StoreError> + Sync,
) -> Vec<Result<LoginOutcome, StoreError>> {
    let barrier = Barrier::new(THREADS);
    let start = Instant::now();
    let results = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..THREADS)
            .map(|t| {
                let (barrier, attempt) = (&barrier, &attempt);
                scope.spawn(move || {
                    barrier.wait();
                    attempt(e, &format!("10.0.1.{t}"), t)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect::<Vec<_>>()
    });
    eprintln!("{label}: {:.2?}", start.elapsed());
    results
}

/// I2: N parallel correct logins on one MD5 account give exactly one migration and N-1 plain successes.
fn assert_parallel_correct_logins_migrate_once<S: Store + Sync>(e: &Engine<S>, label: &str) {
    let results = run_parallel(e, label, |e, ip, _| e.login("alice", PW, ip, 100));
    let migrated = results.iter().filter(|r| matches!(r, Ok(LoginOutcome::Success { migrated_now: true, .. }))).count();
    let plain = results
        .iter()
        .filter(|r| **r == Ok(LoginOutcome::Success { migrated_now: false, from: State::Migrated }))
        .count();
    assert_eq!((migrated, plain), (1, THREADS - 1), "{results:?}");
    let s = e.store();
    assert_eq!(count_for(s, "alice", AuditKind::LoginMigrated), 1);
    assert_eq!(count_for(s, "alice", AuditKind::LoginSucceeded), THREADS - 1);
    assert_eq!(events(s).iter().filter(|e| e.username() == "alice").count(), 1 + THREADS);
    let after = record(s, "alice");
    assert_eq!(after.state, State::Migrated);
    assert!(SIM_FAST.verify(PW, &after.hash));
}

/// I3: N parallel wrong guesses at one instant: exactly one is counted, the rest find the account throttled.
fn assert_parallel_wrong_guesses_at_one_instant<S: Store + Sync>(e: &Engine<S>, label: &str) {
    let results = run_parallel(e, label, |e, ip, _| e.login("alice", "wrong", ip, 100));
    let s = e.store();
    let bad = count(s, AuditKind::LoginBadPassword);
    let throttled = count(s, AuditKind::LoginBlockedAccountThrottle);
    assert_eq!((bad, throttled), (1, THREADS - 1), "{results:?}");
    assert_eq!(record(s, "alice").failures, 1);
    let ip_failures: u32 = (0..THREADS).map(|t| e.ip_failures(&format!("10.0.1.{t}"))).sum();
    assert_eq!(ip_failures, THREADS as u32);
}

/// I3 with spread-out times, so several guesses pass the throttle check and race on the counter. Some may lose
/// all 4 rounds (Err); whatever happens, every counted failure is exactly one LoginBadPassword event.
fn assert_parallel_wrong_guesses_lose_no_updates<S: Store + Sync>(e: &Engine<S>, label: &str) {
    let results = run_parallel(e, label, |e, ip, t| e.login("bob", "wrong", ip, 1_000 * (t as u64 + 1)));
    let s = e.store();
    let bad = count_for(s, "bob", AuditKind::LoginBadPassword);
    let throttled = count_for(s, "bob", AuditKind::LoginBlockedAccountThrottle);
    let errors = results.iter().filter(|r| **r == Err(StoreError::Unavailable)).count();
    assert_eq!(bad + throttled + errors, THREADS, "{results:?}");
    assert_eq!(record(s, "bob").failures as usize, bad);
    let ip_failures: u32 = (0..THREADS).map(|t| e.ip_failures(&format!("10.0.1.{t}"))).sum();
    assert_eq!(ip_failures as usize, bad + throttled);
    assert!(bad >= 1);
    eprintln!("{label}: {bad} counted, {throttled} throttled, {errors} gave up");
}

fn parallel_scenarios<S: Store + Sync>(store: S, label: &str) {
    seed(&store, DormantStrategy::Wrap, &["alice", "bob"]);
    let e = Engine::with_store(policy(DormantStrategy::Wrap), store);
    assert_parallel_correct_logins_migrate_once(&e, &format!("{label} correct logins"));
    assert_parallel_wrong_guesses_lose_no_updates(&e, &format!("{label} spread wrong guesses"));
}

#[test]
fn parallel_logins_on_memory_store() {
    parallel_scenarios(crate::store::MemoryStore::default(), "memory");
    let store = crate::store::MemoryStore::default();
    seed(&store, DormantStrategy::Wrap, &["alice"]);
    let e = Engine::with_store(policy(DormantStrategy::Wrap), store);
    assert_parallel_wrong_guesses_at_one_instant(&e, "memory wrong guesses at one instant");
}

#[test]
fn parallel_logins_on_sqlite_store() {
    let db = TempDb::new("parallel");
    parallel_scenarios(db.open(), "sqlite");
    let db = TempDb::new("parallel-instant");
    let store = db.open();
    seed(&store, DormantStrategy::Wrap, &["alice"]);
    let e = Engine::with_store(policy(DormantStrategy::Wrap), store);
    assert_parallel_wrong_guesses_at_one_instant(&e, "sqlite wrong guesses at one instant");
}

/// I2 and I3 across two SQLite connections (two engines on one file), 4 threads each. Connections are opened one
/// after another before any thread starts.
#[test]
fn parallel_logins_across_two_sqlite_connections() {
    let db = TempDb::new("two-conns");
    seed(&db.open(), DormantStrategy::Wrap, &["alice", "bob"]);
    let engines = [
        Engine::with_store(policy(DormantStrategy::Wrap), db.open()),
        Engine::with_store(policy(DormantStrategy::Wrap), db.open()),
    ];
    let barrier = Barrier::new(THREADS);
    let start = Instant::now();
    let results: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..THREADS)
            .map(|t| {
                let (barrier, e) = (&barrier, &engines[t % 2]);
                scope.spawn(move || {
                    barrier.wait();
                    let ip = format!("10.0.2.{t}");
                    (e.login("alice", PW, &ip, 100), e.login("bob", "wrong", &ip, 100))
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    eprintln!("parallel_logins_across_two_sqlite_connections: {:.2?}", start.elapsed());
    let s = db.open();
    let migrated = results.iter().filter(|(a, _)| matches!(a, Ok(LoginOutcome::Success { migrated_now: true, .. }))).count();
    assert_eq!(migrated, 1, "{results:?}");
    assert_eq!(count_for(&s, "alice", AuditKind::LoginMigrated), 1);
    assert_eq!(count_for(&s, "alice", AuditKind::LoginSucceeded), THREADS - 1);
    assert!(SIM_FAST.verify(PW, &record(&s, "alice").hash));
    assert_eq!(count_for(&s, "bob", AuditKind::LoginBadPassword), 1);
    assert_eq!(count_for(&s, "bob", AuditKind::LoginBlockedAccountThrottle), THREADS - 1);
    assert_eq!(record(&s, "bob").failures, 1);
}

// ---------- Checkpoint 2: cost on lost races, padding, and the admission cap under threads ----------

on_both_stores!(race_wrapped_migration_loses_costs_three_ops, race_restart_limit_err_is_padded_and_releases_the_permit);

/// Row 15 of the cost table: a correct password on a wrapped account that loses to another migration spends its
/// verify and migration hash (2), then verifies the winner's hash (+1).
fn race_wrapped_migration_loses_costs_three_ops<S: Store + 'static>(store: S) {
    seed(&store, DormantStrategy::Wrap, &["alice"]);
    assert_eq!(Engine::with_store(policy(DormantStrategy::Wrap), &store).wrap_dormant_users(1_000, 500).unwrap(), 1);
    let e = Engine::with_store(
        policy(DormantStrategy::Wrap),
        GapStore::new(store, move |inner: &S, _name: &str, n: usize| {
            if n == 1 {
                let other = Engine::with_store(policy(DormantStrategy::Wrap), inner);
                let won = other.login("alice", PW, IP2, 1_001).unwrap();
                assert_eq!(won, LoginOutcome::Success { migrated_now: true, from: State::WrappedMd5 });
            }
        }),
    );
    let before = e.argon2_ops();
    assert_eq!(e.login("alice", PW, IP, 1_001).unwrap(), LoginOutcome::Success { migrated_now: false, from: State::Migrated });
    assert_eq!(e.argon2_ops() - before, 3);
    assert_eq!(count(&e.store().inner, AuditKind::LoginMigrated), 1);
}

/// Giving up after the restart limit is an Err after work began, so it is padded to 2 operations, and its
/// permit is given back (at capacity 1, the next login is not shed).
fn race_restart_limit_err_is_padded_and_releases_the_permit<S: Store + 'static>(store: S) {
    seed(&store, DormantStrategy::Wrap, &["alice"]);
    let e = Engine::with_store(
        policy(DormantStrategy::Wrap).with_max_concurrent_logins(1),
        GapStore::new(store, move |inner: &S, _name: &str, n: usize| {
            let mut u = record(inner, "alice");
            u.last_login = n as u64;
            inner.put_user("alice", u).unwrap();
        }),
    );
    for password in ["wrong", PW] {
        let before = e.argon2_ops();
        assert_eq!(e.login("alice", password, IP, 100), Err(StoreError::Unavailable));
        // One operation (dummy verify for a wrong MD5 password, or the migration hash), reused each round, padded to 2.
        assert_eq!(e.argon2_ops() - before, 2, "{password}");
        assert_eq!(e.gate().in_flight(), 0);
    }
    assert_eq!(e.shed_count(), 0);
}

/// A MemoryStore whose reads take 20 ms, and which records how many reads run at the same moment. Every store
/// access a login makes past the IP check happens while it holds a permit.
#[derive(Default)]
struct SlowStore {
    inner: crate::store::MemoryStore,
    active: AtomicUsize,
    max_active: AtomicUsize,
}

impl Store for SlowStore {
    fn get_user(&self, name: &str) -> Result<Option<UserRecord>, StoreError> {
        let now = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_active.fetch_max(now, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(20));
        let found = self.inner.get_user(name);
        self.active.fetch_sub(1, Ordering::SeqCst);
        found
    }
    fn put_user(&self, name: &str, user: UserRecord) -> Result<(), StoreError> {
        self.inner.put_user(name, user)
    }
    fn put_users(&self, batch: Vec<(String, UserRecord)>) -> Result<(), StoreError> {
        self.inner.put_users(batch)
    }
    fn user_count(&self) -> Result<usize, StoreError> {
        self.inner.user_count()
    }
    fn count_in_state(&self, state: State) -> Result<usize, StoreError> {
        self.inner.count_in_state(state)
    }
    fn names_in_state(&self, state: State) -> Result<Vec<String>, StoreError> {
        self.inner.names_in_state(state)
    }
    fn put_user_audited(&self, name: &str, user: UserRecord, event: AuditEvent) -> Result<(), StoreError> {
        self.inner.put_user_audited(name, user, event)
    }
    fn append_audit(&self, event: AuditEvent) -> Result<(), StoreError> {
        self.inner.append_audit(event)
    }
    fn put_user_audited_if_unchanged(
        &self,
        name: &str,
        expected: &UserRecord,
        new: UserRecord,
        event: AuditEvent,
    ) -> Result<bool, StoreError> {
        self.inner.put_user_audited_if_unchanged(name, expected, new, event)
    }
    fn insert_user_audited_if_absent(
        &self,
        name: &str,
        user: UserRecord,
        imported: AuditEvent,
        refused: AuditEvent,
    ) -> Result<bool, StoreError> {
        self.inner.insert_user_audited_if_absent(name, user, imported, refused)
    }
    fn put_users_audited(&self, batch: Vec<(String, UserRecord)>, events: Vec<AuditEvent>) -> Result<(), StoreError> {
        self.inner.put_users_audited(batch, events)
    }
    fn recent_audit(&self, limit: usize) -> Result<Vec<AuditRecord>, StoreError> {
        self.inner.recent_audit(limit)
    }
    fn audit_count(&self) -> Result<usize, StoreError> {
        self.inner.audit_count()
    }
}

/// 8 threads at capacity 2: never more than 2 logins inside at once, every login is either shed or completed,
/// shed_count is exact, and shed logins are not audited.
#[test]
fn admission_cap_holds_under_parallel_logins() {
    let e = Engine::with_store(policy(DormantStrategy::Wrap).with_max_concurrent_logins(2), SlowStore::default());
    let results = run_parallel(&e, "admission_cap_holds_under_parallel_logins", |e, ip, t| {
        e.login(&format!("ghost{t}"), "x", ip, 100)
    });
    let shed = results.iter().filter(|r| matches!(r, Ok(LoginOutcome::Overloaded { retry_at: 101 }))).count();
    let completed = results.iter().filter(|r| matches!(r, Ok(LoginOutcome::InvalidCredentials { .. }))).count();
    eprintln!("admission_cap_holds_under_parallel_logins: {completed} completed, {shed} shed");
    assert_eq!(shed + completed, THREADS, "{results:?}");
    assert!(completed >= 1);
    assert_eq!(e.shed_count(), shed as u64);
    assert!(e.store().max_active.load(Ordering::SeqCst) <= 2);
    assert_eq!(e.gate().in_flight(), 0);
    assert_eq!(e.store().audit_count().unwrap(), completed);
}

// ---------- Checkpoint 3: import never overwrites ----------

on_both_stores!(import_refuses_to_overwrite_an_account_in_any_state, import_creates_a_new_account);

/// Re-importing a Migrated, Wrapped, Expired or MD5 account is refused: the record and the audit log are untouched.
fn import_refuses_to_overwrite_an_account_in_any_state<S: Store>(store: S) {
    let mut e = Engine::with_store(policy(DormantStrategy::Expire), store);
    e.import_md5_hash("migr", &md5_hex(PW), 1_000).unwrap();
    e.import_md5_hash("wally", &md5_hex(PW), 0).unwrap();
    e.import_md5_hash("alice", &md5_hex(PW), 1_000).unwrap();
    assert_eq!(e.wrap_dormant_users(1_000, 500).unwrap(), 1);
    e.login("migr", PW, IP, 1_001).unwrap();
    e.import_md5_hash("exp", &md5_hex(PW), 1_000).unwrap();
    assert_eq!(e.login("exp", PW, IP, DEADLINE).unwrap(), LoginOutcome::PasswordResetRequired);
    for (name, state) in [("migr", State::Migrated), ("wally", State::WrappedMd5), ("exp", State::Expired), ("alice", State::Md5)] {
        let before = record(e.store(), name);
        assert_eq!(before.state, state);
        let events_before = e.store().audit_count().unwrap();
        assert_eq!(e.import_md5_hash(name, &md5_hex("other"), 5).unwrap(), ImportOutcome::AlreadyExists, "{name}");
        assert!(record(e.store(), name) == before, "{name} was changed");
        assert_eq!(e.store().audit_count().unwrap(), events_before + 1, "{name}");
        assert_eq!(events(e.store()).last(), Some(&ev(5, name, None, AuditKind::AccountImportRefused, Some(state))), "{name}");
    }
}

fn import_creates_a_new_account<S: Store>(store: S) {
    let mut e = Engine::with_store(policy(DormantStrategy::Wrap), store);
    let upper = md5_hex(PW).to_uppercase();
    assert_eq!(e.import_md5_hash("newbie", &upper, 42).unwrap(), ImportOutcome::Imported);
    let u = record(e.store(), "newbie");
    assert_eq!((u.state, u.hash.as_str(), u.failures, u.next_allowed, u.last_login), (State::Md5, md5_hex(PW).as_str(), 0, 0, 42));
    assert_eq!(events(e.store()), [ev(42, "newbie", None, AuditKind::AccountImported, None)]);
    assert_eq!(e.login("newbie", PW, IP, 100).unwrap(), LoginOutcome::Success { migrated_now: true, from: State::Md5 });
}

/// 8 engines (one per thread, sharing one store) import the same new name at once: exactly one creates it.
fn assert_parallel_imports_create_once<X: Store + Send, C: Store>(engines: Vec<Engine<X>>, check: &C, label: &str) {
    assert_eq!(engines.len(), THREADS);
    let barrier = Barrier::new(THREADS);
    let start = Instant::now();
    let results: Vec<Result<ImportOutcome, StoreError>> = std::thread::scope(|scope| {
        let handles: Vec<_> = engines
            .into_iter()
            .enumerate()
            .map(|(t, mut e)| {
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    e.import_md5_hash("newbie", &md5_hex(&format!("pw{t}")), t as u64)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    eprintln!("{label}: {:.2?}", start.elapsed());
    let imported = results.iter().filter(|r| **r == Ok(ImportOutcome::Imported)).count();
    let refused = results.iter().filter(|r| **r == Ok(ImportOutcome::AlreadyExists)).count();
    assert_eq!((imported, refused), (1, THREADS - 1), "{results:?}");
    assert_eq!(count_for(check, "newbie", AuditKind::AccountImported), 1);
    assert_eq!(check.audit_count().unwrap(), 8);
    assert_eq!(count_for(check, "newbie", AuditKind::AccountImportRefused), 7);
    // The stored hash and timestamp are those of the one import that won.
    let winner = results.iter().position(|r| *r == Ok(ImportOutcome::Imported)).unwrap();
    let u = record(check, "newbie");
    assert_eq!((u.hash, u.last_login), (md5_hex(&format!("pw{winner}")), winner as u64));
}

#[test]
fn parallel_imports_of_one_name_on_memory_store() {
    let store = crate::store::MemoryStore::default();
    let engines = (0..THREADS).map(|_| Engine::with_store(policy(DormantStrategy::Wrap), &store)).collect();
    assert_parallel_imports_create_once(engines, &store, "parallel_imports_of_one_name_on_memory_store");
}

#[test]
fn parallel_imports_of_one_name_on_sqlite_store() {
    let db = TempDb::new("parallel-import");
    // One connection per engine, opened one after another before any thread starts.
    let engines = (0..THREADS).map(|_| Engine::with_store(policy(DormantStrategy::Wrap), db.open())).collect();
    assert_parallel_imports_create_once(engines, &db.open(), "parallel_imports_of_one_name_on_sqlite_store");
}

// ---------- Step 3D checkpoint 1: hostile hashes planted through the store ----------

on_both_stores!(planted_hostile_hashes_are_refused);

/// I3 on both stores: every hostile hash, written straight into the store, makes the login answer Err(Corrupt)
/// at 2 operations within a short time, and leaves the record and the audit log as they were.
fn planted_hostile_hashes_are_refused<S: Store>(store: S) {
    let vectors = crate::kdf::hostile::hashes();
    for (i, (_, stored)) in vectors.iter().enumerate() {
        let user = UserRecord { hash: stored.clone(), state: State::Migrated, failures: 0, next_allowed: 0, last_login: 0 };
        store.put_user(&format!("planted{i}"), user).unwrap();
    }
    let e = Engine::with_store(policy(DormantStrategy::Wrap), store);
    for (i, (label, stored)) in vectors.iter().enumerate() {
        let name = format!("planted{i}");
        let before = e.argon2_ops();
        let start = Instant::now();
        assert_eq!(e.login(&name, PW, IP, 100), Err(StoreError::Corrupt), "{label}");
        assert!(start.elapsed() < Duration::from_millis(500), "{label}: took {:?}", start.elapsed());
        assert_eq!(e.argon2_ops() - before, 2, "{label}");
        let u = record(e.store(), &name);
        assert_eq!((u.hash.as_str(), u.failures), (stored.as_str(), 0), "{label}");
    }
    assert_eq!(e.store().audit_count().unwrap(), 0);
    assert_eq!(e.ip_failures(IP), 0);
}

// ---------- Step 3D checkpoint 3: rehash on login ----------
use crate::kdf::{KdfParams, Verified};
use std::sync::Mutex;

/// The policy parameters of these tests: a little stronger than SIM_FAST, so a SIM_FAST-era hash is stale.
fn current() -> KdfParams {
    KdfParams::new(16, 1, 1).unwrap()
}

fn rehash_policy() -> Policy {
    Policy::new(current(), DormantStrategy::Wrap, DEADLINE)
}

/// Writes a migrated account whose hash of PW was made with `kdf`.
fn plant_migrated<S: Store>(store: &S, name: &str, kdf: KdfParams, failures: u32) -> UserRecord {
    let user = UserRecord { hash: kdf.hash(PW).unwrap(), state: State::Migrated, failures, next_allowed: 0, last_login: 0 };
    store.put_user(name, user.clone()).unwrap();
    user
}

/// The hash verifies PW and is already at the policy's parameters.
fn at_policy(hash: &str) -> bool {
    current().check(PW, hash) == Ok(Verified { ok: true, needs_rehash: false })
}

on_both_stores!(
    rehash_is_skipped_when_parameters_match,
    stale_hash_is_rehashed_on_a_correct_login,
    wrong_guess_on_a_stale_hash_never_rehashes,
    race_rehash_loses_to_a_password_reset,
    race_rehash_loses_to_another_rehash,
    race_rehash_reuses_its_check_after_a_bad_guess_in_the_gap,
);

fn rehash_is_skipped_when_parameters_match<S: Store>(store: S) {
    let before = plant_migrated(&store, "alice", current(), 0);
    let e = Engine::with_store(rehash_policy(), store);
    let ops = e.argon2_ops();
    assert_eq!(e.login("alice", PW, IP, 100).unwrap(), LoginOutcome::Success { migrated_now: false, from: State::Migrated });
    assert_eq!(e.argon2_ops() - ops, 1);
    assert_eq!(events(e.store()), [ev(100, "alice", Some(IP), AuditKind::LoginSucceeded, Some(State::Migrated))]);
    assert_eq!(record(e.store(), "alice").hash, before.hash);
}

/// I2: one rehash, after the right password only, in the success write (counters reset, LoginRehashed); the new
/// hash is at the policy's parameters, so the next login does not rehash again.
fn stale_hash_is_rehashed_on_a_correct_login<S: Store>(store: S) {
    let before = plant_migrated(&store, "alice", SIM_FAST, 1);
    assert_eq!(current().check(PW, &before.hash), Ok(Verified { ok: true, needs_rehash: true }));
    let e = Engine::with_store(rehash_policy(), store);
    let ops = e.argon2_ops();
    assert_eq!(e.login("alice", PW, IP, 100).unwrap(), LoginOutcome::Success { migrated_now: false, from: State::Migrated });
    assert_eq!(e.argon2_ops() - ops, 2); // verify the old hash, hash at the policy's parameters
    assert_eq!(events(e.store()), [ev(100, "alice", Some(IP), AuditKind::LoginRehashed, Some(State::Migrated))]);
    let after = record(e.store(), "alice");
    assert_ne!(after.hash, before.hash);
    assert!(at_policy(&after.hash));
    assert_eq!((after.state, after.failures, after.next_allowed, after.last_login), (State::Migrated, 0, 0, 100));
    let ops = e.argon2_ops();
    assert_eq!(e.login("alice", PW, IP, 101).unwrap(), LoginOutcome::Success { migrated_now: false, from: State::Migrated });
    assert_eq!(e.argon2_ops() - ops, 1);
    assert_eq!(events(e.store()).last().map(|ev| ev.kind()), Some(AuditKind::LoginSucceeded));
    assert_eq!(record(e.store(), "alice").hash, after.hash);
}

/// I2 and R4: a wrong guess on a stale account keeps its hash, counts a failure, and costs 2 operations.
fn wrong_guess_on_a_stale_hash_never_rehashes<S: Store>(store: S) {
    let before = plant_migrated(&store, "alice", SIM_FAST, 0);
    let e = Engine::with_store(rehash_policy(), store);
    let ops = e.argon2_ops();
    assert!(matches!(e.login("alice", "wrong", IP, 100).unwrap(), LoginOutcome::InvalidCredentials { .. }));
    assert_eq!(e.argon2_ops() - ops, 2);
    let after = record(e.store(), "alice");
    assert_eq!((after.hash.as_str(), after.failures), (before.hash.as_str(), 1));
    assert_eq!(events(e.store()), [ev(100, "alice", Some(IP), AuditKind::LoginBadPassword, Some(State::Migrated))]);
}

/// A reset lands between the read and the rehash write: the write loses, the password is checked again against
/// the reset hash (wrong now), and the reset survives. 2 + 1 operations.
fn race_rehash_loses_to_a_password_reset<S: Store + 'static>(store: S) {
    plant_migrated(&store, "alice", SIM_FAST, 0);
    let e = Engine::with_store(
        rehash_policy(),
        GapStore::new(store, move |inner: &S, _name: &str, n: usize| {
            if n == 1 {
                let mut admin = Engine::with_store(rehash_policy(), inner);
                assert!(admin.reset_password("alice", "new-pw", 100).unwrap());
            }
        }),
    );
    let ops = e.argon2_ops();
    assert!(matches!(e.login("alice", PW, IP, 100).unwrap(), LoginOutcome::InvalidCredentials { .. }));
    assert_eq!(e.argon2_ops() - ops, 3);
    let s = &e.store().inner;
    let after = record(s, "alice");
    assert!(current().verify("new-pw", &after.hash) && after.failures == 1);
    assert_eq!(count(s, AuditKind::LoginRehashed), 0);
    assert_eq!(events(s).iter().map(|ev| ev.kind()).collect::<Vec<_>>(), [AuditKind::PasswordReset, AuditKind::LoginBadPassword]);
}

/// Another login rehashes first: this one's write loses, it checks again against the new hash (at the policy's
/// parameters now, so no second rehash) and answers with LoginSucceeded. 2 + 1 operations.
fn race_rehash_loses_to_another_rehash<S: Store + 'static>(store: S) {
    plant_migrated(&store, "alice", SIM_FAST, 0);
    let e = Engine::with_store(
        rehash_policy(),
        GapStore::new(store, move |inner: &S, _name: &str, n: usize| {
            if n == 1 {
                let other = Engine::with_store(rehash_policy(), inner);
                let won = other.login("alice", PW, IP2, 100).unwrap();
                assert_eq!(won, LoginOutcome::Success { migrated_now: false, from: State::Migrated });
            }
        }),
    );
    let ops = e.argon2_ops();
    assert_eq!(e.login("alice", PW, IP, 100).unwrap(), LoginOutcome::Success { migrated_now: false, from: State::Migrated });
    assert_eq!(e.argon2_ops() - ops, 3);
    let s = &e.store().inner;
    assert_eq!((count(s, AuditKind::LoginRehashed), count(s, AuditKind::LoginSucceeded)), (1, 1));
    assert_eq!(events(s)[0].ip(), Some(IP2)); // the other login's rehash came first
    assert!(at_policy(&record(s, "alice").hash));
}

/// A bad guess lands in the gap: only the counters changed, so the check (and its new hash) is reused with no
/// further operation, and the rehash write resets the counters.
fn race_rehash_reuses_its_check_after_a_bad_guess_in_the_gap<S: Store + 'static>(store: S) {
    let before = plant_migrated(&store, "alice", SIM_FAST, 0);
    let e = Engine::with_store(
        rehash_policy(),
        GapStore::new(store, move |inner: &S, _name: &str, n: usize| {
            if n == 1 {
                let other = Engine::with_store(rehash_policy(), inner);
                assert!(matches!(other.login("alice", "wrong", IP2, 50).unwrap(), LoginOutcome::InvalidCredentials { .. }));
            }
        }),
    );
    let ops = e.argon2_ops();
    assert_eq!(e.login("alice", PW, IP, 100).unwrap(), LoginOutcome::Success { migrated_now: false, from: State::Migrated });
    assert_eq!(e.argon2_ops() - ops, 2);
    assert_eq!(e.store().reads_of("alice"), 2);
    let s = &e.store().inner;
    assert_eq!(events(s).iter().map(|ev| ev.kind()).collect::<Vec<_>>(), [AuditKind::LoginBadPassword, AuditKind::LoginRehashed]);
    let after = record(s, "alice");
    assert!(after.hash != before.hash && at_policy(&after.hash) && after.failures == 0);
}

/// Forwards every call to `inner`, and records the (kind, hash) of each compare-and-swap write that won.
struct RecordingStore<S: Store> {
    inner: S,
    writes: Mutex<Vec<(AuditKind, String)>>,
}

impl<S: Store> Store for RecordingStore<S> {
    fn get_user(&self, name: &str) -> Result<Option<UserRecord>, StoreError> {
        self.inner.get_user(name)
    }
    fn put_user(&self, name: &str, user: UserRecord) -> Result<(), StoreError> {
        self.inner.put_user(name, user)
    }
    fn put_users(&self, batch: Vec<(String, UserRecord)>) -> Result<(), StoreError> {
        self.inner.put_users(batch)
    }
    fn user_count(&self) -> Result<usize, StoreError> {
        self.inner.user_count()
    }
    fn count_in_state(&self, state: State) -> Result<usize, StoreError> {
        self.inner.count_in_state(state)
    }
    fn names_in_state(&self, state: State) -> Result<Vec<String>, StoreError> {
        self.inner.names_in_state(state)
    }
    fn put_user_audited(&self, name: &str, user: UserRecord, event: AuditEvent) -> Result<(), StoreError> {
        self.inner.put_user_audited(name, user, event)
    }
    fn append_audit(&self, event: AuditEvent) -> Result<(), StoreError> {
        self.inner.append_audit(event)
    }
    fn put_user_audited_if_unchanged(
        &self,
        name: &str,
        expected: &UserRecord,
        new: UserRecord,
        event: AuditEvent,
    ) -> Result<bool, StoreError> {
        let written = (event.kind(), new.hash.clone());
        let won = self.inner.put_user_audited_if_unchanged(name, expected, new, event)?;
        if won {
            self.writes.lock().unwrap().push(written);
        }
        Ok(won)
    }
    fn insert_user_audited_if_absent(
        &self,
        name: &str,
        user: UserRecord,
        imported: AuditEvent,
        refused: AuditEvent,
    ) -> Result<bool, StoreError> {
        self.inner.insert_user_audited_if_absent(name, user, imported, refused)
    }
    fn put_users_audited(&self, batch: Vec<(String, UserRecord)>, events: Vec<AuditEvent>) -> Result<(), StoreError> {
        self.inner.put_users_audited(batch, events)
    }
    fn recent_audit(&self, limit: usize) -> Result<Vec<AuditRecord>, StoreError> {
        self.inner.recent_audit(limit)
    }
    fn audit_count(&self) -> Result<usize, StoreError> {
        self.inner.audit_count()
    }
}

/// I2 under threads: 8 correct logins on one stale account give exactly one rehash. The final hash is the one
/// the LoginRehashed write stored, every LoginSucceeded write kept it, and it is at the policy's parameters.
fn assert_parallel_logins_rehash_once<S: Store + Sync>(store: S, label: &str) {
    let before = plant_migrated(&store, "alice", SIM_FAST, 0);
    let e = Engine::with_store(rehash_policy(), RecordingStore { inner: store, writes: Mutex::new(Vec::new()) });
    let results = run_parallel(&e, label, |e, ip, _| e.login("alice", PW, ip, 100));
    let success = Ok(LoginOutcome::Success { migrated_now: false, from: State::Migrated });
    assert!(results.iter().all(|r| *r == success), "{results:?}");
    let s = &e.store().inner;
    assert_eq!((count(s, AuditKind::LoginRehashed), count(s, AuditKind::LoginSucceeded)), (1, THREADS - 1));
    assert_eq!(s.audit_count().unwrap(), THREADS);
    let writes = e.store().writes.lock().unwrap().clone();
    assert_eq!(writes.len(), THREADS);
    let rehashed: Vec<&String> = writes.iter().filter(|(k, _)| *k == AuditKind::LoginRehashed).map(|(_, h)| h).collect();
    assert_eq!(rehashed.len(), 1);
    let final_hash = record(s, "alice").hash;
    assert_eq!(*rehashed[0], final_hash);
    assert!(writes.iter().all(|(_, h)| *h == final_hash));
    assert!(final_hash != before.hash && at_policy(&final_hash));
}

#[test]
fn parallel_correct_logins_rehash_once_on_memory_store() {
    assert_parallel_logins_rehash_once(crate::store::MemoryStore::default(), "parallel rehash memory");
}

#[test]
fn parallel_correct_logins_rehash_once_on_sqlite_store() {
    let db = TempDb::new("parallel-rehash");
    assert_parallel_logins_rehash_once(db.open(), "parallel rehash sqlite");
}
