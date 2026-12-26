// SPDX-License-Identifier: Apache-2.0
//! What the shim's integration tests share: the built shim, and a C probe
//! compiled into a directory of its own to run with the shim preloaded.

// Each test uses a part of it.
#![allow(dead_code)]

use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::SystemTime;

fn target_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("CARGO_TARGET_DIR") {
        return PathBuf::from(dir);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root above crates/bhf_runtrace_shim")
        .join("target")
}

fn changed(path: &Path) -> Option<SystemTime> {
    path.metadata().ok()?.modified().ok()
}

/// When the newest source file below `dir` was changed.
fn newest_source(dir: &Path) -> Option<SystemTime> {
    let entries = std::fs::read_dir(dir).ok()?;
    let paths = entries.flatten().map(|entry| entry.path());
    paths
        .filter_map(|path| {
            if path.is_dir() {
                newest_source(&path)
            } else {
                changed(&path)
            }
        })
        .max()
}

/// The shim cdylib that was built last; `None`, with a note on stderr, where
/// none is. Cargo does not build it for these tests, so one older than its
/// sources is used all the same, with a note that a failing test shows.
pub fn shim_so() -> Option<PathBuf> {
    let built = ["debug", "release"]
        .map(|profile| target_dir().join(profile).join("libbhf_runtrace_shim.so"))
        .into_iter()
        .filter(|shim| shim.is_file())
        .max_by_key(|shim| changed(shim));
    let Some(shim) = built else {
        eprintln!("skipping: the shim is not built (cargo build -p bhf_runtrace_shim)");
        return None;
    };
    if changed(&shim) < newest_source(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src")) {
        eprintln!("note: {} is older than its sources", shim.display());
    }
    Some(shim)
}

/// A directory of a test's own, which goes when this is dropped.
pub fn test_dir() -> tempfile::TempDir {
    let mut named = tempfile::Builder::new();
    named.prefix("bhf-shim-").tempdir().expect("a directory")
}

fn cc() -> Option<&'static str> {
    ["cc", "gcc", "clang"].into_iter().find(|c| {
        Command::new(c)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

/// Have `command` start its program at the same addresses in every run; it
/// does not start at all where a process may not ask for that, as in a
/// container.
fn at_fixed_addresses(command: &mut Command) {
    // SAFETY: the closure makes one system call, which is allowed after a fork.
    unsafe {
        command.pre_exec(
            || match libc::personality(libc::ADDR_NO_RANDOMIZE as libc::c_ulong) {
                -1 => Err(std::io::Error::last_os_error()),
                _ => Ok(()),
            },
        );
    }
}

/// A compiled C program, the shim to preload into it, and a directory both
/// may write to. The directory goes when this is dropped.
pub struct Probe {
    dir: tempfile::TempDir,
    shim: PathBuf,
    program: PathBuf,
    /// The runtimes of some sanitizers do not start wherever the program and
    /// its libraries happen to be.
    at_fixed_addresses: bool,
}

impl Probe {
    /// Compile `source`; `None`, with the reason on stderr, where no shim is
    /// built or no C compiler is at hand.
    pub fn compile(source: &str) -> Option<Self> {
        let shim = shim_so()?;
        let Some(cc) = cc() else {
            eprintln!("skipping: no C compiler");
            return None;
        };
        let probe = Self::new(shim, source);
        let built = probe.build(cc, &[]).status().unwrap();
        assert!(built.success(), "the probe must compile");
        Some(probe)
    }

    /// As [`compile`](Self::compile), under `sanitizer`; `None`, with the
    /// reason on stderr, also where no compiler has that one, or where it
    /// would not start in every run.
    pub fn compile_with_sanitizer(source: &str, sanitizer: &str) -> Option<Self> {
        let mut probe = Self::new(shim_so()?, source);
        probe.at_fixed_addresses = true;
        let sanitize = format!("-fsanitize={sanitizer}");
        let built = ["clang", "gcc"].iter().any(|cc| {
            let mut build = probe.build(cc, &["-g", &sanitize]);
            build.stderr(Stdio::null());
            build.status().is_ok_and(|status| status.success())
        });
        if !built {
            eprintln!("skipping: no compiler here builds with {sanitize}");
            return None;
        }
        let mut any_program = Command::new("true");
        at_fixed_addresses(&mut any_program);
        if let Err(error) = any_program.status() {
            eprintln!("skipping: no program starts at fixed addresses here: {error}");
            return None;
        }
        Some(probe)
    }

    fn new(shim: PathBuf, source: &str) -> Self {
        let dir = test_dir();
        std::fs::write(dir.path().join("probe.c"), source).unwrap();
        let program = dir.path().join("probe");
        Self {
            dir,
            shim,
            program,
            at_fixed_addresses: false,
        }
    }

    /// The command that compiles the probe with `cc`.
    fn build(&self, cc: &str, flags: &[&str]) -> Command {
        let mut command = Command::new(cc);
        command
            .args(["-O1", "-fno-builtin", "-pthread", "-o"])
            .arg(&self.program)
            .arg(self.path("probe.c"))
            .args(flags)
            // Where glibc older than 2.34 has the message queues.
            .arg("-lrt");
        command
    }

    /// Compile `source` to a library that, loaded behind the shim, stands
    /// for the C library in `functions`: they get the version by which the
    /// shim's hooks ask for the real ones.
    pub fn library_behind_the_shim(&self, source: &str, functions: &[&str]) -> PathBuf {
        let library = self.path("behind.so");
        let versions = self.path("behind.map");
        let first_glibc = if cfg!(target_arch = "aarch64") {
            "GLIBC_2.17"
        } else {
            "GLIBC_2.2.5"
        };
        let functions = functions.join("; ");
        std::fs::write(self.path("behind.c"), source).unwrap();
        std::fs::write(&versions, format!("{first_glibc} {{ {functions}; }};\n")).unwrap();
        let mut build = Command::new(cc().expect("the compiler of the probe"));
        build
            .args(["-O1", "-fno-builtin", "-pthread", "-shared", "-fPIC"])
            .arg(format!("-Wl,--version-script={}", versions.display()))
            .arg("-o")
            .arg(&library)
            .arg(self.path("behind.c"))
            .arg("-ldl");
        assert!(
            build.status().unwrap().success(),
            "the library must compile"
        );
        library
    }

    /// The shim that is preloaded.
    pub fn shim(&self) -> &Path {
        &self.shim
    }

    /// A path in the probe's own directory.
    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// The probe without the shim.
    pub fn alone(&self) -> Command {
        let mut command = Command::new(&self.program);
        if self.at_fixed_addresses {
            at_fixed_addresses(&mut command);
        }
        command
    }

    /// The probe with the shim preloaded, writing its events to `log`.
    pub fn command(&self, log: &Path) -> Command {
        let mut command = self.alone();
        command
            .env("LD_PRELOAD", &self.shim)
            .env("BHF_RUNTRACE_LOG", log)
            .env("BHF_RUNTRACE_MODE", "audit");
        command
    }
}
