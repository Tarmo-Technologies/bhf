// SPDX-License-Identifier: Apache-2.0

//! What ThreadSanitizer is not to see.
//!
//! In a target built with it, the shim's `memcpy` and its like are functions
//! of ThreadSanitizer, so it knows what the shim reads and writes. It knows
//! nothing of the shim's locks, which are atomic operations in code it did not
//! compile, and takes two hooks that use the same memory of the shim one after
//! the other for a data race. Telling it of the locks would be worse: they
//! would order the target's own threads for it, and hide the races between
//! them.

extern "C" {
    fn bhf_tsan_look_away();
    fn bhf_tsan_look_back();
}

/// Run `f`, whose reads and writes are all of memory that only the shim has.
/// What it does with memory of the target would go unseen too.
pub fn unseen<R>(f: impl FnOnce() -> R) -> R {
    // SAFETY: plain calls, which mark the calling thread and may be nested.
    unsafe { bhf_tsan_look_away() };
    let result = f();
    // SAFETY: as above, once for each mark.
    unsafe { bhf_tsan_look_back() };
    result
}
