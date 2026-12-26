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
//! GCC's do not.

use std::path::Path;
use std::process::Command;

/// The functions that start those runtimes. Their names stay in a stripped
/// binary: it exports them, or takes them from a shared library.
const RUNTIME_STARTS: [&[u8]; 2] = [b"__msan_init", b"__tsan_init"];

/// Start `command` without randomization when `binary`, which it runs, needs
/// that. What `command` starts in turn is started so too, except by a setuid
/// program: the kernel turns randomization on again for one.
pub fn give_if_needed(command: &mut Command, binary: &Path) {
    if needed_by(binary) {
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

/// Whether `binary` has a runtime that needs its addresses. Read once for each
/// build of it.
#[cfg(target_os = "linux")]
pub fn needed_by(binary: &Path) -> bool {
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::SystemTime;
    /// A binary, and which build of it.
    type Build = (PathBuf, u64, Option<SystemTime>);
    static KNOWN: Mutex<Option<HashMap<Build, bool>>> = Mutex::new(None);
    let Ok(file) = std::fs::metadata(binary) else {
        return false;
    };
    let build = (binary.to_path_buf(), file.len(), file.modified().ok());
    let known = || {
        KNOWN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    if let Some(needed) = known().get_or_insert_with(HashMap::new).get(&build) {
        return *needed;
    }
    let needed = names_a_runtime_start(binary).unwrap_or(false);
    known()
        .get_or_insert_with(HashMap::new)
        .insert(build, needed);
    needed
}

/// Only Linux has the runtimes, and the call that turns randomization off.
#[cfg(not(target_os = "linux"))]
pub fn needed_by(_binary: &Path) -> bool {
    false
}

/// Whether `binary` is an ELF file that holds one of [`RUNTIME_STARTS`].
#[cfg(target_os = "linux")]
fn names_a_runtime_start(binary: &Path) -> std::io::Result<bool> {
    use std::io::Read;
    const CHUNK: usize = 1024 * 1024;
    let finders = RUNTIME_STARTS.map(memchr::memmem::Finder::new);
    let longest = RUNTIME_STARTS.iter().map(|name| name.len()).max();
    let overlap = longest.unwrap_or_default().saturating_sub(1);
    let mut file = std::fs::File::open(binary)?;
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)?;
    if &magic != b"\x7fELF" {
        return Ok(false);
    }
    let mut held = Vec::with_capacity(CHUNK + overlap);
    loop {
        let read = (&mut file).take(CHUNK as u64).read_to_end(&mut held)?;
        if finders.iter().any(|finder| finder.find(&held).is_some()) {
            return Ok(true);
        }
        if read == 0 {
            return Ok(false);
        }
        // A name can lie across two chunks.
        held.drain(..held.len().saturating_sub(overlap));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::fs;

    /// The runtime is known by its name in an ELF file, wherever that lies, and
    /// a file that is built again is read again.
    #[test]
    fn a_runtime_that_needs_its_addresses_is_found_in_the_binary() {
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join("main");
        let holding = |name: &[u8], at: usize| {
            let mut bytes = b"\x7fELF".to_vec();
            bytes.resize(at, 0);
            bytes.extend_from_slice(name);
            bytes.push(0);
            fs::write(&binary, bytes).unwrap();
            needed_by(&binary)
        };
        assert!(holding(b"__msan_init", 5000));
        assert!(!holding(b"__asan_init", 5001));
        // Across the end of what is read at once.
        assert!(holding(b"__tsan_init", 1024 * 1024));
        assert!(holding(b"__tsan_init", 1024 * 1024 - 1));
        // Only a program has a runtime: a script that names one has none.
        fs::write(&binary, "#!/bin/sh\n# __tsan_init\n").unwrap();
        assert!(!needed_by(&binary));
        assert!(!needed_by(&dir.path().join("missing")));
    }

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
