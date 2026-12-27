// SPDX-License-Identifier: Apache-2.0

//! A set of descriptor numbers for the hooks of all threads: it takes no lock
//! and no memory from the heap.

use std::sync::atomic::{AtomicU64, Ordering};

/// Well above the usual RLIMIT_NOFILE. A set holds no number beyond.
const NUMBERS: usize = 65_536;

pub(crate) struct FdSet([AtomicU64; NUMBERS / 64]);

impl FdSet {
    pub(crate) const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; NUMBERS / 64])
    }

    /// The word and the bit of `fd`, when a set can hold it.
    fn slot(&self, fd: i32) -> Option<(&AtomicU64, u64)> {
        let fd = usize::try_from(fd).ok()?;
        Some((self.0.get(fd / 64)?, 1 << (fd % 64)))
    }

    pub(crate) fn insert(&self, fd: i32) {
        if let Some((word, bit)) = self.slot(fd) {
            word.fetch_or(bit, Ordering::Relaxed);
        }
    }

    pub(crate) fn contains(&self, fd: i32) -> bool {
        self.slot(fd)
            .is_some_and(|(word, bit)| word.load(Ordering::Relaxed) & bit != 0)
    }

    /// Take `fd` out. Whether it was in, or `None` for a number no set holds.
    pub(crate) fn remove(&self, fd: i32) -> Option<bool> {
        let (word, bit) = self.slot(fd)?;
        // Most closes are of a number that is not in, and cost only the load.
        Some(self.contains(fd) && word.fetch_and(!bit, Ordering::Relaxed) & bit != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_is_in_until_it_is_taken_out_once() {
        let set = FdSet::new();
        for fd in [0, 63, 64, 65_535] {
            set.insert(fd);
        }
        for fd in [0, 63, 64, 65_535] {
            assert!(set.contains(fd), "{fd}");
            assert_eq!(set.remove(fd), Some(true), "{fd}");
            assert!(!set.contains(fd), "{fd}");
            assert_eq!(set.remove(fd), Some(false), "{fd}");
        }
    }

    #[test]
    fn a_number_out_of_range_is_never_in() {
        let set = FdSet::new();
        for fd in [-1, 65_536, i32::MIN, i32::MAX] {
            set.insert(fd);
            assert!(!set.contains(fd), "{fd}");
            assert_eq!(set.remove(fd), None, "{fd}");
        }
        assert!((0..65_536).all(|fd| !set.contains(fd)));
    }
}
