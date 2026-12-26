// SPDX-License-Identifier: Apache-2.0

//! How often something was written to the runtrace log.
//!
//! bhf reads the log after an input and takes what is new in it for that
//! input's doing. A harness that runs several inputs before bhf looks has to
//! stop at the first that left something, so its driver compares this count
//! ([`bhf_shim_event_count`]) before and after each.
//!
//! The processes the harness forks add to the same count. A program that one of
//! them starts has a shim and a count of its own, so that it is started counts
//! ([`add`]), whether or not the log takes that event.

use std::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

static COUNT: AtomicPtr<AtomicU64> = AtomicPtr::new(std::ptr::null_mut());

/// Make the count, in memory that forked children share. Called when the shim is
/// loaded: a harness that asks later finds it, and what is written before that
/// belongs to no input.
pub(crate) fn make() {
    // SAFETY: a new mapping, used only when the call succeeded. A raw call, so
    // that ThreadSanitizer does not take it for the target's.
    let mapped = unsafe {
        libc::syscall(
            libc::SYS_mmap,
            std::ptr::null_mut::<libc::c_void>(),
            size_of::<AtomicU64>(),
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1 as libc::c_long,
            0 as libc::c_long,
        )
    } as *mut libc::c_void;
    if mapped != libc::MAP_FAILED {
        COUNT.store(mapped.cast(), Ordering::Release);
    }
}

pub(crate) fn add() {
    // SAFETY: null, or a mapping that is never unmapped.
    if let Some(count) = unsafe { COUNT.load(Ordering::Acquire).as_ref() } {
        count.fetch_add(1, Ordering::Relaxed);
    }
}

/// Where the harness's driver finds the count. Null where there is none: what an
/// input left in the log can then only be told by reading it.
#[no_mangle]
pub extern "C" fn bhf_shim_event_count() -> *const AtomicU64 {
    COUNT.load(Ordering::Acquire)
}
