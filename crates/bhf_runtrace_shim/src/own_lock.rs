// SPDX-License-Identifier: Apache-2.0

//! A lock for what the shim keeps from one hook to the next.

use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::reentrancy::this_thread;
use crate::tsan::unseen;

/// A value for one thread at a time.
///
/// Not a `Mutex`, for two reasons. A thread may come here while it has the
/// value: a signal handler that interrupted a hook reaches another one. It is
/// turned away, where it would wait for itself. And a child forked while
/// another thread had the value must be able to go on
/// ([`free_in_child`](Self::free_in_child)). Holders need microseconds; one
/// that has not let go after about a second is taken for a thread that no
/// longer exists.
pub struct OwnLock<T> {
    /// Who has the value, by [`this_thread`]; 0 while nobody has.
    owner: AtomicUsize,
    value: UnsafeCell<T>,
}

// SAFETY: `with` hands the value to one thread at a time.
unsafe impl<T: Send> Sync for OwnLock<T> {}

impl<T> OwnLock<T> {
    pub const fn new(value: T) -> Self {
        Self {
            owner: AtomicUsize::new(0),
            value: UnsafeCell::new(value),
        }
    }

    /// Run `f`, which uses memory of the shim alone, on the value once no other
    /// thread has it. `None`, without a call, when the calling thread has it
    /// already.
    pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        self.hold(|value| unseen(|| f(value)))
    }

    /// As [`with`](Self::with), for an `f` that copies the value, or compares
    /// it with what the target has: ThreadSanitizer is to see that.
    pub fn read<R>(&self, f: impl FnOnce(&T) -> R) -> Option<R> {
        self.hold(|value| f(value))
    }

    fn hold<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        if !self.take(this_thread()) {
            return None;
        }
        // SAFETY: the lock makes this the only reference.
        let result = f(unsafe { &mut *self.value.get() });
        self.owner.store(0, Ordering::Release);
        Some(result)
    }

    fn take(&self, me: usize) -> bool {
        const YIELDS: u32 = 64;
        const NAPS: u32 = 1000;
        for waits in 0..YIELDS + NAPS {
            let (taken, seen) = (Ordering::Acquire, Ordering::Relaxed);
            match self.owner.compare_exchange(0, me, taken, seen) {
                Ok(_) => return true,
                Err(owner) if owner == me => return false,
                Err(_) => wait(waits >= YIELDS),
            }
        }
        self.owner.store(me, Ordering::Relaxed);
        true
    }

    /// Free the lock in a forked child: its one thread does not have it.
    pub fn free_in_child(&self) {
        self.owner.store(0, Ordering::Release);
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
                scope.spawn(|| (0..10_000).for_each(|_| COUNT.with(|count| *count += 1).unwrap()));
            }
        });
        assert_eq!(COUNT.with(|count| *count), Some(40_000));
    }

    #[test]
    fn a_thread_does_not_wait_for_itself() {
        let lock = OwnLock::new(1);
        assert_eq!(lock.with(|_| lock.with(|value| *value)), Some(None));
        assert_eq!(lock.with(|value| *value), Some(1));
    }

    /// What a child inherits from a thread that is gone does not stop it.
    #[test]
    fn a_lock_nobody_frees_is_taken_in_the_end() {
        let lock = OwnLock::new(0);
        let gone = std::thread::spawn(this_thread).join().unwrap();
        lock.owner.store(gone, Ordering::Release);
        assert_eq!(lock.with(|value| *value), Some(0));
        lock.owner.store(gone, Ordering::Release);
        lock.free_in_child();
        assert_eq!(lock.owner.load(Ordering::Acquire), 0);
    }
}
