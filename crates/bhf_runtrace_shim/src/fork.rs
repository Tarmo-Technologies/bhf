// SPDX-License-Identifier: Apache-2.0

//! What the shim starts over in a forked child of the target.
//!
//! The child has a copy of everything, and one thread. What another thread of
//! the parent was at when it forked is never finished there.

extern "C" fn start_child() {
    crate::execution_log::start_child();
    crate::fakes::fuzz_input::start_child();
    crate::fakes::input_file::start_child();
    crate::hooks::sysv_shm::start_child();
}

#[used]
#[link_section = ".init_array"]
static REGISTER_AT_LOAD: extern "C" fn() = register_at_load;

extern "C" fn register_at_load() {
    // SAFETY: registers a handler that allocates nothing and waits for nobody.
    unsafe {
        libc::pthread_atfork(None, None, Some(start_child));
    }
}
