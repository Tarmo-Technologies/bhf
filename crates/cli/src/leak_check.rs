// SPDX-License-Identifier: Apache-2.0

//! LeakSanitizer's check at the end of a process that may not be traced.
//!
//! The check comes when the input has run, and stops the process with `ptrace` to
//! look at its memory. Firejail's default profile and a container without
//! `SYS_PTRACE` do not let it. The runtime then says so and ends the process as its
//! options have a crash end it, by SIGABRT or an exit code. There was no crash.

use std::sync::Once;

const REFUSED: &str = "LeakSanitizer has encountered a fatal error";

/// What it comes to, for the user.
pub(crate) const NOTE: &str =
    "LeakSanitizer could not look for leaks, which takes ptrace: the sandbox or the container \
     does not allow it (`--sandbox none`, or Docker's `--cap-add=SYS_PTRACE`, does)";

/// Whether that is how a process ended that wrote `stderr`.
pub(crate) fn was_refused(stderr: &str) -> bool {
    stderr.contains(REFUSED)
}

/// [`NOTE`], once for all the runs of this process.
pub(crate) fn say_refused() {
    static SAID: Once = Once::new();
    SAID.call_once(|| bhfeprintln!("bhf: note: {NOTE}"));
}
