//! A non-blocking cap on concurrent logins (std only).

use std::sync::atomic::{AtomicUsize, Ordering};

/// Limits how many logins may be past the IP check at once. `try_acquire` never waits: when the gate is full,
/// the caller is shed at once instead of queueing.
pub struct AdmissionGate {
    in_flight: AtomicUsize,
    capacity: usize,
}

impl AdmissionGate {
    /// A gate that admits at most `capacity` holders at once. A capacity of 0 sheds everything.
    pub fn new(capacity: usize) -> Self {
        Self { in_flight: AtomicUsize::new(0), capacity }
    }

    /// Takes a permit if one is free, or returns `None` at once. The count is raised with a compare-and-swap
    /// loop, so it never goes above the capacity, not even for a moment; the loop only repeats when another
    /// thread changed the count in between, never to wait for a permit.
    pub fn try_acquire(&self) -> Option<Permit<'_>> {
        let mut current = self.in_flight.load(Ordering::Acquire);
        loop {
            if current >= self.capacity {
                return None;
            }
            match self.in_flight.compare_exchange_weak(current, current + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(Permit { gate: self }),
                Err(actual) => current = actual,
            }
        }
    }

    /// How many permits are held right now.
    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }

    /// The most permits that can be held at once.
    pub fn capacity(&self) -> usize {
        self.capacity
    }
}

/// A held place in the gate. Dropping it gives the place back, on every return path.
pub struct Permit<'a> {
    gate: &'a AdmissionGate,
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.gate.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::time::{Duration, Instant};

    #[test]
    fn permits_are_capped_and_given_back_on_drop() {
        let gate = AdmissionGate::new(2);
        let a = gate.try_acquire().unwrap();
        let b = gate.try_acquire().unwrap();
        assert!(gate.try_acquire().is_none());
        assert_eq!(gate.in_flight(), 2);
        drop(a);
        assert_eq!(gate.in_flight(), 1);
        let c = gate.try_acquire().unwrap();
        assert!(gate.try_acquire().is_none());
        drop((b, c));
        assert_eq!(gate.in_flight(), 0);
        assert!(AdmissionGate::new(0).try_acquire().is_none());
        assert_eq!(AdmissionGate::new(16).capacity(), 16);
    }

    /// 8 threads at capacity 2: the number of permits held at once (counted inside each permit's lifetime)
    /// never exceeds 2, and every thread is either admitted or shed.
    #[test]
    fn concurrent_holders_never_exceed_the_capacity() {
        const THREADS: usize = 8;
        let gate = AdmissionGate::new(2);
        let active = AtomicUsize::new(0);
        let max_active = AtomicUsize::new(0);
        let barrier = Barrier::new(THREADS);
        let start = Instant::now();
        let admitted: Vec<bool> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..THREADS)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        let Some(_permit) = gate.try_acquire() else { return false };
                        let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                        max_active.fetch_max(now, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(5));
                        active.fetch_sub(1, Ordering::SeqCst);
                        true
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        eprintln!("concurrent_holders_never_exceed_the_capacity: {:.2?}", start.elapsed());
        let completed = admitted.iter().filter(|a| **a).count();
        assert!(max_active.load(Ordering::SeqCst) <= 2);
        assert!(completed >= 1);
        assert_eq!(completed + admitted.iter().filter(|a| !**a).count(), THREADS);
        assert_eq!(gate.in_flight(), 0);
    }
}
