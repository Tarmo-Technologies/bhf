// SPDX-License-Identifier: Apache-2.0

//! Harnesses in the sandboxes this host has. A test skips where its sandbox
//! does not work, and says so.
#![cfg(target_os = "linux")]

use replay_min::{HarnessRunner, SandboxConfig};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn runs(command: &mut Command) -> bool {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Firejail, where it can start a program without a network.
fn firejail() -> Option<PathBuf> {
    let works = runs(Command::new("firejail").args(["--quiet", "--net=none", "--", "true"]));
    if !works {
        eprintln!("skipping: firejail does not work here");
        return None;
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join("firejail"))
        .find(|tool| tool.is_file())
}

/// `source` built with `flags` by the first of `compilers` that can.
fn built(dir: &Path, compilers: &[&str], source: &str, flags: &[&str]) -> Option<PathBuf> {
    let binary = dir.join("harness");
    std::fs::write(dir.join("harness.c"), source).unwrap();
    compilers
        .iter()
        .any(|compiler| {
            runs(
                Command::new(compiler)
                    .args(flags)
                    .arg(dir.join("harness.c"))
                    .arg("-o")
                    .arg(&binary),
            )
        })
        .then_some(binary)
}

/// How many of `count` runs of `runner`'s harness did not end well.
fn failures(runner: &HarnessRunner, io_file: &Path, count: usize) -> usize {
    (0..count)
        .filter(|_| !runs(&mut runner.command_wrapped(io_file).unwrap()))
        .count()
}

/// A ThreadSanitizer build ends before its `main` where the kernel puts it, or
/// one of its libraries, in the place of its shadow memory. GCC's runtime does
/// not start itself again then, and LLVM's cannot in firejail. With 32 bits of
/// randomization nine starts of ten end so.
#[test]
fn a_thread_sanitizer_build_starts_every_time() {
    const RUNS: usize = 12;
    let dir = tempfile::tempdir().unwrap();
    let io_file = dir.path().join("input");
    let source = "int main(void) { return 0; }\n";
    for compilers in [&["gcc"][..], &["clang"][..]] {
        let Some(harness) = built(dir.path(), compilers, source, &["-fsanitize=thread"]) else {
            eprintln!("skipping: {compilers:?} does not build with ThreadSanitizer");
            continue;
        };
        let direct = HarnessRunner::direct(harness);
        assert_eq!(failures(&direct, &io_file, RUNS), 0, "{compilers:?}");
        if let Some(firejail) = firejail() {
            let sandboxed = direct.with_sandbox(SandboxConfig::firejail(firejail));
            assert_eq!(
                failures(&sandboxed, &io_file, RUNS),
                0,
                "{compilers:?} in firejail"
            );
        }
    }
}
