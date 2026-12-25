// SPDX-License-Identifier: Apache-2.0

//! Permits for the workers of a pool that hold a target, out of a limit that
//! can change while the pool runs (the operator's `--jobs`).
//!
//! The pool has a thread for every worker the limit could ever allow, because
//! no thread can be added to a running `thread::scope`; a worker without a
//! permit waits. A limit that is lowered takes effect as the workers finish
//! their targets.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// How long a worker without a permit waits before it asks again.
pub(crate) const PARKED: Duration = Duration::from_millis(200);

#[derive(Default)]
pub(crate) struct Permits(AtomicUsize);

impl Permits {
    /// Take a permit if fewer than `limit` are out. No worker is exempt from
    /// the limit, and with a limit of at least 1 the pool cannot stop: when no
    /// permit is to be had, some worker holds one and will give it back.
    pub(crate) fn take(&self, limit: usize) -> Option<Permit<'_>> {
        let mut out = self.out();
        while out < limit {
            match self
                .0
                .compare_exchange(out, out + 1, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return Some(Permit(&self.0)),
                Err(actual) => out = actual,
            }
        }
        None
    }

    /// How many permits are out.
    pub(crate) fn out(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

/// Gives its permit back when it is dropped, also by an early return or a
/// panic: a permit that is lost lowers the limit for the rest of the run.
pub(crate) struct Permit<'a>(&'a AtomicUsize);

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lowered_limit_holds_as_permits_come_back() {
        let permits = Permits::default();
        let mut held: Vec<_> = (0..3).map(|_| permits.take(3).unwrap()).collect();
        assert!(permits.take(3).is_none(), "a fourth permit out of three");
        assert!(permits.take(2).is_none());
        held.pop();
        assert!(permits.take(2).is_none(), "two are still out");
        held.pop();
        assert_eq!(permits.out(), 1);
        let last = permits.take(2).expect("one is out of two");
        // At a limit of 1 a second worker never joins.
        assert!(permits.take(1).is_none());
        drop((held, last));
        assert!(permits.take(1).is_some());
        assert_eq!(permits.out(), 0);
    }
}
