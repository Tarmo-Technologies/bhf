// SPDX-License-Identifier: Apache-2.0
//! What the shim's integration tests share: the built shim, and a C probe
//! compiled into a directory of its own to run with the shim preloaded.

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

/// A compiled C program, the shim to preload into it, and a directory both
/// may write to. The directory goes when this is dropped.
pub struct Probe {
    dir: tempfile::TempDir,
    shim: PathBuf,
    program: PathBuf,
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
        let dir = test_dir();
        let file = dir.path().join("probe.c");
        std::fs::write(&file, source).unwrap();
        let program = dir.path().join("probe");
        let built = Command::new(cc)
            .args(["-O1", "-fno-builtin", "-pthread", "-o"])
            .arg(&program)
            .arg(&file)
            // Where glibc older than 2.34 has the message queues.
            .arg("-lrt")
            .status()
            .unwrap();
        assert!(built.success(), "the probe must compile");
        Some(Self { dir, shim, program })
    }

    /// A path in the probe's own directory.
    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// The probe with the shim preloaded, writing its events to `log`.
    pub fn command(&self, log: &Path) -> Command {
        let mut command = Command::new(&self.program);
        command
            .env("LD_PRELOAD", &self.shim)
            .env("BHF_RUNTRACE_LOG", log)
            .env("BHF_RUNTRACE_MODE", "audit");
        command
    }
}
