//! Recommends Argon2id parameters for this machine. It only measures and recommends: it never reads or changes
//! any account data.
//!
//! The search takes its timer as a parameter, so it is a pure function of the timings it is given: tests inject a
//! fake timer and get exact, repeatable results; the CLI passes `real_timer`.

use crate::kdf::{KdfError, KdfParams, OWASP, STORED_HASH_LIMITS};
use std::time::{Duration, Instant};

/// The lowest parameters ever recommended: the OWASP minimum for Argon2id (19 MiB, t=2, p=1).
pub const FLOOR: KdfParams = OWASP;

/// The default time budget for one hash.
pub const DEFAULT_TARGET: Duration = Duration::from_millis(250);

/// The default and largest memory ceiling, in KiB (128 MiB): the same as `STORED_HASH_LIMITS.m_kib`, so a
/// recommended hash can always be verified.
pub const DEFAULT_CEILING_KIB: u32 = STORED_HASH_LIMITS.m_kib;

/// The search never raises `t` above this.
pub const MAX_T: u32 = 10;

/// Memory is searched in steps of this many KiB (1 MiB).
pub const M_STEP_KIB: u32 = 1024;

/// Each probe times this many hashes and keeps the median.
pub const TIMINGS_PER_PROBE: usize = 3;

/// One measured parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Probe {
    pub params: KdfParams,
    /// The median of `TIMINGS_PER_PROBE` timings.
    pub time: Duration,
}

/// What `recommend` found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recommendation {
    /// The recommended parameters (p is always 1).
    pub params: KdfParams,
    /// The measured median time of one hash with `params`.
    pub time: Duration,
    /// Even the floor took longer than the target: `params` is the floor anyway, never lower.
    pub slower_than_target: bool,
    /// Every probe, in the order it was measured.
    pub probes: Vec<Probe>,
}

/// Times one real Argon2id hash with `params` (for the CLI).
pub fn real_timer(params: KdfParams) -> Result<Duration, KdfError> {
    let start = Instant::now();
    params.hash("tune-probe-secret")?;
    Ok(start.elapsed())
}

/// Finds the strongest parameters whose median hash time is at most `target`, between the floor and the ceiling.
///
/// 1. Measure the floor (19456 KiB, t=2). If it is already slower than `target`, return the floor, flagged.
/// 2. Double `m` while the doubled value is within the ceiling and its time is within `target`; if doubling
///    would pass the ceiling, try the ceiling itself.
/// 3. Binary-search `m` in `M_STEP_KIB` steps between the last value within `target` and the first one over it.
/// 4. If `m` reached the ceiling with time to spare, raise `t` by 1 while the time stays within `target`, up
///    to `MAX_T`.
///
/// `p` stays 1. The ceiling is capped at `STORED_HASH_LIMITS.m_kib`; a ceiling below the floor is
/// `Err(InvalidParams)`. A timer error is returned as it is. The search makes at most 1 + 3 + 1 + 7 + 8 = 20
/// probes with the largest ceiling (always fewer than 64).
pub fn recommend(
    target: Duration,
    ceiling_kib: u32,
    time: impl FnMut(KdfParams) -> Result<Duration, KdfError>,
) -> Result<Recommendation, KdfError> {
    let ceiling = ceiling_kib.min(STORED_HASH_LIMITS.m_kib);
    if ceiling < FLOOR.m_kib() {
        return Err(KdfError::InvalidParams);
    }
    let mut search = Search { time, probes: Vec::new() };

    // 1) The floor.
    let floor_time = search.probe(FLOOR.m_kib(), FLOOR.t())?;
    if floor_time > target {
        return Ok(Recommendation { params: FLOOR, time: floor_time, slower_than_target: true, probes: search.probes });
    }
    let (mut good_m, mut good_time) = (FLOOR.m_kib(), floor_time);
    let mut bad_m: Option<u32> = None;

    // 2) Double m; then try the ceiling itself if doubling would pass it.
    while bad_m.is_none() && good_m < ceiling {
        let m = good_m.saturating_mul(2).min(ceiling);
        let t = search.probe(m, FLOOR.t())?;
        if t <= target {
            (good_m, good_time) = (m, t);
        } else {
            bad_m = Some(m);
        }
    }

    // 3) Binary search between the last good and the first bad m, in whole steps.
    if let Some(mut bad) = bad_m {
        while bad - good_m > M_STEP_KIB {
            let half_steps = (bad - good_m) / 2 / M_STEP_KIB;
            let mid = good_m + half_steps.max(1) * M_STEP_KIB;
            if mid >= bad {
                break;
            }
            let t = search.probe(mid, FLOOR.t())?;
            if t <= target {
                (good_m, good_time) = (mid, t);
            } else {
                bad = mid;
            }
        }
    }

    // 4) At the ceiling with time to spare: more iterations.
    let mut good_t = FLOOR.t();
    if good_m == ceiling {
        while good_t < MAX_T {
            let t = search.probe(good_m, good_t + 1)?;
            if t > target {
                break;
            }
            (good_t, good_time) = (good_t + 1, t);
        }
    }

    let params = KdfParams::new(good_m, good_t, 1)?;
    Ok(Recommendation { params, time: good_time, slower_than_target: false, probes: search.probes })
}

/// The search state: the timer and every probe so far.
struct Search<F> {
    time: F,
    probes: Vec<Probe>,
}

impl<F: FnMut(KdfParams) -> Result<Duration, KdfError>> Search<F> {
    /// Measures (m, t, p=1) `TIMINGS_PER_PROBE` times and records the median.
    fn probe(&mut self, m_kib: u32, t: u32) -> Result<Duration, KdfError> {
        let params = KdfParams::new(m_kib, t, 1)?;
        let mut timings = [Duration::ZERO; TIMINGS_PER_PROBE];
        for slot in &mut timings {
            *slot = (self.time)(params)?;
        }
        timings.sort();
        let median = timings[TIMINGS_PER_PROBE / 2];
        self.probes.push(Probe { params, time: median });
        Ok(median)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// A fake machine: one hash takes `m_kib * t / kib_per_ms` milliseconds.
    fn linear(kib_per_ms: u32) -> impl FnMut(KdfParams) -> Result<Duration, KdfError> {
        move |p| Ok(Duration::from_millis(u64::from(p.m_kib()) * u64::from(p.t()) / u64::from(kib_per_ms)))
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn assert_sane(r: &Recommendation, ceiling: u32) {
        let p = r.params;
        assert_eq!(KdfParams::new(p.m_kib(), p.t(), p.p()), Ok(p));
        assert!(p.m_kib() >= FLOOR.m_kib() && p.t() >= FLOOR.t() && p.p() == 1, "{p:?}");
        assert!(p.m_kib() <= ceiling.min(STORED_HASH_LIMITS.m_kib), "{p:?}");
        assert!(p.m_kib() <= STORED_HASH_LIMITS.m_kib && p.t() <= STORED_HASH_LIMITS.t && p.p() <= STORED_HASH_LIMITS.p);
        assert!(p.t() <= MAX_T);
        assert!(r.probes.len() < 64, "{} probes", r.probes.len());
        assert!(r.probes.iter().all(|pr| pr.params.m_kib() <= ceiling && pr.params.m_kib() >= FLOOR.m_kib()));
    }

    #[test]
    fn finds_the_largest_m_within_the_target() {
        // 1000 KiB per ms at t=2: 250 ms allows m = 125000 KiB, which rounds down to whole MiB steps from the floor.
        let r = recommend(ms(250), DEFAULT_CEILING_KIB, linear(1000)).unwrap();
        assert_sane(&r, DEFAULT_CEILING_KIB);
        assert!(!r.slower_than_target);
        assert_eq!((r.params.m_kib(), r.params.t()), (124_928, 2));
        assert!(r.time <= ms(250));
        // One more step would be over the target.
        assert!(u64::from(r.params.m_kib() + M_STEP_KIB) * 2 / 1000 > 250);
    }

    #[test]
    fn never_goes_below_the_floor_and_flags_a_slow_machine() {
        let r = recommend(ms(250), DEFAULT_CEILING_KIB, linear(10)).unwrap(); // floor takes 3891 ms
        assert_eq!(r.params, FLOOR);
        assert!(r.slower_than_target);
        assert_eq!(r.probes.len(), 1);
        assert_eq!(r.time, ms(3891));
        for target in [0, 1, 100] {
            let r = recommend(ms(target), DEFAULT_CEILING_KIB, linear(100)).unwrap();
            assert_eq!((r.params, r.slower_than_target), (FLOOR, true), "{target}");
        }
    }

    #[test]
    fn never_exceeds_the_ceiling_and_raises_t_up_to_10() {
        // A very fast machine: the ceiling is reached and t climbs to its cap.
        let r = recommend(ms(250), DEFAULT_CEILING_KIB, linear(1_000_000)).unwrap();
        assert_sane(&r, DEFAULT_CEILING_KIB);
        assert_eq!((r.params.m_kib(), r.params.t(), r.params.p()), (DEFAULT_CEILING_KIB, MAX_T, 1));
        // A ceiling above the stored-hash limit is capped at it.
        let r = recommend(ms(250), u32::MAX, linear(1_000_000)).unwrap();
        assert_eq!(r.params.m_kib(), STORED_HASH_LIMITS.m_kib);
        // A smaller ceiling, still above the floor.
        let r = recommend(ms(250), 32_768, linear(1_000_000)).unwrap();
        assert_sane(&r, 32_768);
        assert_eq!((r.params.m_kib(), r.params.t()), (32_768, MAX_T));
    }

    #[test]
    fn stops_raising_t_when_the_target_is_reached() {
        // At the ceiling, t=2 takes 131 ms, t=3 197 ms, t=4 262 ms: stop at t=3.
        let r = recommend(ms(250), DEFAULT_CEILING_KIB, linear(2000)).unwrap();
        assert_sane(&r, DEFAULT_CEILING_KIB);
        assert_eq!((r.params.m_kib(), r.params.t()), (DEFAULT_CEILING_KIB, 3));
    }

    #[test]
    fn ceiling_below_the_floor_is_refused() {
        assert_eq!(recommend(ms(250), FLOOR.m_kib() - 1, linear(1000)), Err(KdfError::InvalidParams));
        assert!(recommend(ms(250), FLOOR.m_kib(), linear(1000)).is_ok());
    }

    #[test]
    fn probe_count_is_bounded_for_any_machine_speed() {
        let mut most = 0;
        for kib_per_ms in [1, 10, 50, 77, 100, 150, 200, 333, 500, 777, 1000, 1500, 2000, 4000, 10_000, 1_000_000] {
            for target in [1, 50, 100, 250, 500, 1000, 5000] {
                for ceiling in [FLOOR.m_kib(), 20_000, 40_000, 65_536, 100_000, DEFAULT_CEILING_KIB] {
                    let calls = Cell::new(0usize);
                    let mut timer = linear(kib_per_ms);
                    let r = recommend(ms(target), ceiling, |p| {
                        calls.set(calls.get() + 1);
                        timer(p)
                    })
                    .unwrap();
                    assert_sane(&r, ceiling);
                    assert!(r.time <= ms(target) || r.slower_than_target);
                    assert_eq!(calls.get(), r.probes.len() * TIMINGS_PER_PROBE);
                    most = most.max(r.probes.len());
                }
            }
        }
        assert!(most <= 20, "{most} probes");
    }

    #[test]
    fn same_timings_give_the_same_recommendation() {
        let a = recommend(ms(250), DEFAULT_CEILING_KIB, linear(700)).unwrap();
        let b = recommend(ms(250), DEFAULT_CEILING_KIB, linear(700)).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn each_probe_keeps_the_median_of_three_timings() {
        // Every third timing is a huge outlier; the median ignores it.
        let n = Cell::new(0u32);
        let r = recommend(ms(250), DEFAULT_CEILING_KIB, |p| {
            n.set(n.get() + 1);
            let base = u64::from(p.m_kib()) * u64::from(p.t()) / 1000;
            Ok(if n.get().is_multiple_of(3) { ms(1_000_000) } else { ms(base) })
        })
        .unwrap();
        assert_eq!((r.params.m_kib(), r.params.t()), (124_928, 2));
    }

    #[test]
    fn a_timer_error_is_returned() {
        let n = Cell::new(0u32);
        let out = recommend(ms(250), DEFAULT_CEILING_KIB, |p| {
            n.set(n.get() + 1);
            if n.get() == 5 {
                Err(KdfError::Hashing)
            } else {
                Ok(Duration::from_millis(u64::from(p.m_kib()) / 1000))
            }
        });
        assert_eq!(out, Err(KdfError::Hashing));
        assert_eq!(recommend(ms(250), DEFAULT_CEILING_KIB, |_| Err(KdfError::Hashing)), Err(KdfError::Hashing));
    }
}
