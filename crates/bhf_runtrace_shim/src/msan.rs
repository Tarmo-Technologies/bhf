// SPDX-License-Identifier: Apache-2.0

//! What MemorySanitizer has to be told.
//!
//! It takes memory for set when code it compiled stored something there, or a
//! library function it has its own version of. What the shim stores looks
//! unset to it. So its library functions must not check what they are passed
//! while the shim calls them, and what a hook stores for the target has to be
//! declared set.

extern "C" {
    fn bhf_msan_checks_off();
    fn bhf_msan_checks_on();
    fn bhf_msan_is_set(at: *const libc::c_void, size: usize);
    fn bhf_msan_is_present() -> libc::c_int;
}

/// Whether the program has MemorySanitizer.
pub(crate) fn is_present() -> bool {
    // SAFETY: a plain call.
    unsafe { bhf_msan_is_present() != 0 }
}

/// While it lives, MemorySanitizer's library functions check nothing in the
/// calling thread. May be nested.
pub(crate) struct ChecksOff(());

impl ChecksOff {
    pub(crate) fn new() -> Self {
        // SAFETY: a plain call, undone when this is dropped.
        unsafe { bhf_msan_checks_off() };
        Self(())
    }
}

impl Drop for ChecksOff {
    fn drop(&mut self) {
        // SAFETY: as above.
        unsafe { bhf_msan_checks_on() };
    }
}

/// The shim has stored something at `at` that the target may read.
pub(crate) fn is_set<T: ?Sized>(at: &T) {
    // SAFETY: the bytes of a value that can be read.
    unsafe { bhf_msan_is_set(std::ptr::from_ref(at).cast(), std::mem::size_of_val(at)) };
}
