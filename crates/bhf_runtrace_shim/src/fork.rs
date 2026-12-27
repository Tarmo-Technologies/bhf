// SPDX-License-Identifier: Apache-2.0

//! What lets a forked child of the target go on without the other threads.
//!
//! The child has a copy of everything, and one thread. What another thread of
//! the parent was at when it forked is never finished there. So the shim's
//! locks are free in a child, and what the shim makes once and keeps is made
//! as it is loaded, when the target has no second thread: a child would wait
//! for ever for the one that was making it.

use crate::{fakes, gate, policy};

extern "C" fn start_child() {
    crate::execution_log::start_child();
    fakes::fuzz_input::start_child();
    fakes::input_file::start_child();
    crate::hooks::sysv_shm::start_child();
}

#[used]
#[link_section = ".init_array"]
static PREPARE_AT_LOAD: extern "C" fn() = prepare_at_load;

extern "C" fn prepare_at_load() {
    // SAFETY: registers a handler that allocates nothing and waits for nobody.
    unsafe {
        libc::pthread_atfork(None, None, Some(start_child));
    }
    crate::event_count::make();
    make_what_is_kept();
}

/// Ask for everything that the first call makes. Most of it allocates, which
/// no hook may do.
fn make_what_is_kept() {
    let _errno = crate::jsonl::ErrnoKept::now();
    let _guard = crate::reentrancy::HookGuard::acquire();
    fakes::data::run_seed();
    fakes::envcap::record_path();
    fakes::envcap::replay_map();
    fakes::fuzz_input::shared();
    fakes::input_file::path();
    fakes::mode::current();
    gate::entry_path();
    policy::owned_dir_prefix();
}
