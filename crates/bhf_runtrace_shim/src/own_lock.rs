// SPDX-License-Identifier: Apache-2.0

//! A lock for what the shim keeps from one hook to the next.

use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicBool, Ordering};

/// A value for one thread at a time.
///
/// Not a `Mutex`: a child forked while another thread had the lock must be
/// able to go on. A holder needs microseconds. One that has not let go after
/// about a second is taken for a thread that no longer exists.
///
/// Whoever takes the lock holds a [`crate::reentrancy::HookGuard`], so that a
/// signal handler that interrupts it and reaches a hook does not come here to
/// wait for its own thread.
pub struct OwnLock<T> {
    locked: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: `with` hands the value to one thread at a time.
unsafe impl<T: Send> Sync for OwnLock<T> {}

impl<T> OwnLock<T> {
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        const YIELDS: u32 = 64;
        const NAPS: u32 = 1000;
        let mut waits = 0;
        while self.locked.swap(true, Ordering::Acquire) && waits < YIELDS + NAPS {
            wait(waits >= YIELDS);
            waits += 1;
        }
        // SAFETY: the lock makes this the only reference.
        let result = f(unsafe { &mut *self.value.get() });
        self.locked.store(false, Ordering::Release);
        result
    }

    /// Free the lock in a forked child: its one thread does not have it.
    pub fn free_in_child(&self) {
        self.locked.store(false, Ordering::Release);
    }
}

/// Let another thread run, for a millisecond when `nap`. Raw system calls: the
/// scheduler hooks are not to take the shim's own waiting for the target's.
fn wait(nap: bool) {
    let millisecond = libc::timespec {
        tv_sec: 0,
        tv_nsec: 1_000_000,
    };
    // SAFETY: plain system calls; the time is read before the call returns.
    unsafe {
        if nap {
            let rest = std::ptr::null_mut::<libc::timespec>();
            libc::syscall(libc::SYS_nanosleep, &millisecond, rest);
        } else {
            libc::syscall(libc::SYS_sched_yield);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_thread_at_a_time() {
        static COUNT: OwnLock<u64> = OwnLock::new(0);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| (0..10_000).for_each(|_| COUNT.with(|count| *count += 1)));
            }
        });
        assert_eq!(COUNT.with(|count| *count), 40_000);
    }

    /// What a child inherits from a thread that is gone does not stop it.
    #[test]
    fn a_lock_nobody_frees_is_taken_in_the_end() {
        let lock = OwnLock::new(0);
        lock.locked.store(true, Ordering::Release);
        assert_eq!(lock.with(|value| *value), 0);
        lock.locked.store(true, Ordering::Release);
        lock.free_in_child();
        assert!(!lock.locked.load(Ordering::Acquire));
    }
}
