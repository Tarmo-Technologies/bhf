// SPDX-License-Identifier: Apache-2.0

//! What a sanitizer's runtime in a program asks of the kernel for itself, which
//! a sandbox can keep from it.

use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SanitizerRuntime {
    /// The memory at addresses of its own, as MemorySanitizer and
    /// ThreadSanitizer do for their shadow, and AddressSanitizer before LLVM 17
    /// for its heap ([`crate::fixed_addresses`]).
    pub fixed_addresses: bool,
    /// To trace the program when it ends, with ptrace(2), as LeakSanitizer
    /// does, which AddressSanitizer has in it.
    pub finds_leaks: bool,
}

const FIXED_ADDRESSES: SanitizerRuntime = SanitizerRuntime {
    fixed_addresses: true,
    finds_leaks: false,
};
const FINDS_LEAKS: SanitizerRuntime = SanitizerRuntime {
    fixed_addresses: false,
    finds_leaks: true,
};

/// A name that a binary with the runtime holds. The start functions' stay in a
/// stripped one: it exports them, or takes them from a shared library.
#[cfg(target_os = "linux")]
const NAMES: [(&[u8], SanitizerRuntime); 5] = [
    (b"__asan_init", FINDS_LEAKS),
    (b"__lsan_init", FINDS_LEAKS),
    (b"liblsan.so", FINDS_LEAKS),
    (b"__msan_init", FIXED_ADDRESSES),
    (b"__tsan_init", FIXED_ADDRESSES),
];

/// What a clang leaves in each object it compiles, and so in the binary, ahead
/// of its version.
#[cfg(target_os = "linux")]
const CLANG: &[u8] = b"clang version ";

/// The first LLVM whose AddressSanitizer has its heap where the kernel puts
/// nothing else. Before it about one start in four ends before `main` on a
/// kernel with 32 bits of mmap randomization, without a word.
#[cfg(target_os = "linux")]
const ASAN_HEAP_MOVED: u32 = 17;

impl SanitizerRuntime {
    /// All that a program whose runtime is not known may ask for.
    pub const ANY: Self = Self {
        fixed_addresses: FIXED_ADDRESSES.fixed_addresses,
        finds_leaks: FINDS_LEAKS.finds_leaks,
    };

    /// The one in `binary`, which is read once for each build of it.
    #[cfg(target_os = "linux")]
    pub fn of(binary: &Path) -> Self {
        use crate::remembered::{remembered, Remembered};
        use std::path::PathBuf;
        use std::time::SystemTime;
        /// A binary, and which build of it.
        type Build = (PathBuf, u64, Option<SystemTime>);
        static KNOWN: Remembered<Build, SanitizerRuntime> = Remembered::new(Default::default);
        let Ok(file) = std::fs::metadata(binary) else {
            return Self::default();
        };
        let build = (binary.to_path_buf(), file.len(), file.modified().ok());
        remembered(&KNOWN, build, |_| {
            named_in(binary).ok().flatten().unwrap_or_default()
        })
    }

    /// No other host has a sandbox, or lets a program fix its addresses.
    #[cfg(not(target_os = "linux"))]
    pub fn of(_binary: &Path) -> Self {
        Self::default()
    }
}

/// The runtime of the first of [`NAMES`] in `binary`, if that is an ELF file. No
/// program has two runtimes.
#[cfg(target_os = "linux")]
fn named_in(binary: &Path) -> std::io::Result<Option<SanitizerRuntime>> {
    use std::io::Read;
    const CHUNK: usize = 1024 * 1024;
    /// [`CLANG`], a major version and the dot after it.
    const LONGEST: usize = CLANG.len() + 4;
    let finders = NAMES.map(|(name, runtime)| (memchr::memmem::Finder::new(name), runtime));
    let clang = memchr::memmem::Finder::new(CLANG);
    let mut file = std::fs::File::open(binary)?;
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)?;
    if &magic != b"\x7fELF" {
        return Ok(None);
    }
    let mut held = Vec::with_capacity(CHUNK + LONGEST);
    let mut found: Option<SanitizerRuntime> = None;
    let mut old_clang = false;
    loop {
        let read = (&mut file).take(CHUNK as u64).read_to_end(&mut held)?;
        old_clang = old_clang
            || clang
                .find_iter(&held)
                .filter_map(|at| major_version(&held[at + CLANG.len()..]))
                .any(|major| major < ASAN_HEAP_MOVED);
        found = found.or_else(|| {
            let holds =
                |(finder, _): &&(memchr::memmem::Finder<'_>, _)| finder.find(&held).is_some();
            finders.iter().find(holds).map(|(_, runtime)| *runtime)
        });
        match found {
            // Only AddressSanitizer's addresses depend on the version.
            Some(runtime) if runtime.fixed_addresses => return Ok(found),
            Some(runtime) if old_clang => {
                return Ok(Some(SanitizerRuntime {
                    fixed_addresses: true,
                    ..runtime
                }))
            }
            _ if read == 0 => return Ok(found),
            _ => {}
        }
        // A name can lie across two chunks.
        held.drain(..held.len().saturating_sub(LONGEST - 1));
    }
}

/// The number that `version` starts with, if a dot ends it.
#[cfg(target_os = "linux")]
fn major_version(version: &[u8]) -> Option<u32> {
    let digits = version
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    if version.get(digits) != Some(&b'.') {
        return None;
    }
    std::str::from_utf8(&version[..digits]).ok()?.parse().ok()
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::fs;

    /// The runtime is known by its name in an ELF file, wherever that lies, and
    /// a file that is built again is read again.
    #[test]
    fn a_runtime_is_found_in_the_binary() {
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join("main");
        let holding = |name: &[u8], at: usize| {
            let mut bytes = b"\x7fELF".to_vec();
            bytes.resize(at, 0);
            bytes.extend_from_slice(name);
            bytes.push(0);
            fs::write(&binary, bytes).unwrap();
            SanitizerRuntime::of(&binary)
        };
        assert_eq!(holding(b"__msan_init", 5000), FIXED_ADDRESSES);
        assert_eq!(holding(b"__asan_init", 5001), FINDS_LEAKS);
        assert_eq!(holding(b"__ubsan_init", 5002), SanitizerRuntime::default());
        // Across the end of what is read at once.
        assert_eq!(holding(b"__tsan_init", 1024 * 1024), FIXED_ADDRESSES);
        assert_eq!(holding(b"liblsan.so.0", 1024 * 1024 - 1), FINDS_LEAKS);
        // Only a program has a runtime: a script that names one has none.
        fs::write(&binary, "#!/bin/sh\n# __tsan_init\n").unwrap();
        assert_eq!(SanitizerRuntime::of(&binary), SanitizerRuntime::default());
        // AddressSanitizer needs one before LLVM 17, whose clang names itself at
        // the end of the binary.
        let built_by = |version: &str, runtime: &[u8], at: usize| {
            let mut bytes = b"\x7fELF".to_vec();
            bytes.extend_from_slice(runtime);
            bytes.resize(at, 0);
            bytes.extend_from_slice(version.as_bytes());
            bytes.push(0);
            fs::write(&binary, bytes).unwrap();
            SanitizerRuntime::of(&binary)
        };
        for (version, needs_one) in [
            ("Ubuntu clang version 14.0.0-1ubuntu1.1", true),
            ("Debian clang version 16.0.6 (15~deb12u1)", true),
            ("clang version 9.0.1", true),
            ("Debian clang version 17.0.6", false),
            ("clang version 20.1.2", false),
            ("clang version unknown", false),
        ] {
            for at in [6000, 1024 * 1024 - 15, 3 * 1024 * 1024 + 7] {
                assert_eq!(
                    built_by(version, b"__asan_init", at),
                    SanitizerRuntime {
                        fixed_addresses: needs_one,
                        finds_leaks: true,
                    },
                    "{version} at {at}"
                );
            }
        }
        assert_eq!(
            built_by("clang version 14.0.0", b"__ubsan_init", 6000),
            SanitizerRuntime::default()
        );
        let missing = dir.path().join("missing");
        assert_eq!(SanitizerRuntime::of(&missing), SanitizerRuntime::default());
    }
}
