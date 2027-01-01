// SPDX-License-Identifier: Apache-2.0

//! A start without address-space randomization, for the harnesses whose
//! sanitizer's runtime needs one.
//!
//! MemorySanitizer and ThreadSanitizer keep their shadow memory at addresses of
//! their own. A kernel that randomizes 32 bits of a mapping's address
//! (`vm.mmap_rnd_bits`, the default of Ubuntu 24.04) often puts the program or
//! one of its libraries there, and the process ends before its `main`. LLVM's
//! runtimes from release 18 on start such a process again without
//! randomization, where nothing refuses them `personality(2)`; older ones and
//! GCC's do not. AddressSanitizer did the same with its heap before LLVM 17.

use std::path::Path;
use std::process::Command;

/// Start `command` without randomization when `binary`, which it runs, needs
/// that. What `command` starts in turn is started so too, except by a setuid
/// program: the kernel turns randomization on again for one.
pub fn give_if_needed(command: &mut Command, binary: &Path) {
    if crate::sanitizer_runtime::SanitizerRuntime::of(binary).fixed_addresses {
        give(command);
    }
}

/// Start `command` without randomization. Where the kernel refuses that, as a
/// container's seccomp profile has it do, it is started with.
#[cfg(target_os = "linux")]
pub fn give(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: personality(2) is a plain syscall, safe between fork and exec; the
    // closure allocates nothing.
    unsafe {
        command.pre_exec(|| {
            let current = libc::personality(0xffff_ffff);
            if current != -1 {
                libc::personality((current | libc::ADDR_NO_RANDOMIZE) as libc::c_ulong);
            }
            Ok(())
        });
    }
}

#[cfg(not(target_os = "linux"))]
pub fn give(_command: &mut Command) {}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// The addresses of a program started so are the same in every run, also
    /// where another program starts it.
    #[test]
    fn a_program_started_so_has_the_same_addresses_each_time() {
        let map = |fixed: bool| {
            let mut command = Command::new("sh");
            command.args(["-c", "grep -m1 libc /proc/self/maps | cut -d- -f1"]);
            if fixed {
                give(&mut command);
            }
            let output = command.output().unwrap();
            assert!(output.status.success(), "{output:?}");
            output.stdout
        };
        if (0..4).all(|_| map(false) == map(false)) {
            eprintln!("skipping: the host does not randomize addresses");
            return;
        }
        let first = map(true);
        if (0..8).any(|_| map(true) != first) {
            // A container's seccomp profile refuses personality(2).
            // SAFETY: personality(2) with this argument only reads.
            let refused = unsafe { libc::personality(0xffff_ffff) } == -1;
            assert!(refused, "randomization stayed on");
        }
    }
}
