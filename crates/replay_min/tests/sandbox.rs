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

/// Bubblewrap, where it can start a program.
fn bubblewrap() -> Option<SandboxConfig> {
    let works = runs(Command::new("bwrap").args(["--ro-bind", "/", "/", "--", "true"]));
    if !works {
        eprintln!("skipping: bubblewrap does not work here");
    }
    works.then(|| SandboxConfig::bubblewrap("bwrap"))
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

/// How many of `count` runs of `runner`'s harness did not end well. A start that
/// firejail gave up says nothing of the harness, and is made again.
fn failures(runner: &HarnessRunner, input: &Path, count: usize) -> usize {
    const ATTEMPTS: usize = 20;
    let run = || {
        let mut command = runner.command_wrapped(input).unwrap();
        command.stdin(Stdio::null()).output().unwrap()
    };
    let fails = |_: &usize| {
        let mut outputs = (0..ATTEMPTS).map(|_| run());
        let output = outputs.find(|output| !replay_min::firejail_gave_up(&output.stderr));
        !output
            .expect("firejail gave up each start")
            .status
            .success()
    };
    (0..count).filter(fails).count()
}

/// A ThreadSanitizer build ends before its `main` where the kernel puts it, or
/// one of its libraries, in the place of its shadow memory. GCC's runtime does
/// not start itself again then, and LLVM's cannot in firejail. With 32 bits of
/// randomization nine starts of ten end so.
#[test]
fn a_thread_sanitizer_build_starts_every_time() {
    const RUNS: usize = 12;
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input");
    let source = "int main(void) { return 0; }\n";
    for compilers in [&["gcc"][..], &["clang"][..]] {
        let Some(harness) = built(dir.path(), compilers, source, &["-fsanitize=thread"]) else {
            eprintln!("skipping: {compilers:?} does not build with ThreadSanitizer");
            continue;
        };
        let direct = HarnessRunner::direct(harness);
        assert_eq!(failures(&direct, &input, RUNS), 0, "{compilers:?}");
        if let Some(firejail) = firejail() {
            let sandboxed = direct.with_sandbox(SandboxConfig::firejail(firejail));
            assert_eq!(
                failures(&sandboxed, &input, RUNS),
                0,
                "{compilers:?} in firejail"
            );
        }
    }
}

/// An executable script at `path`.
fn script(path: PathBuf, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// A harness in bubblewrap reads its input wherever that is and however it is
/// named, and changes nothing beside it.
#[test]
fn an_input_is_only_read_in_bubblewrap() {
    let Some(bubblewrap) = bubblewrap() else {
        return;
    };
    let own = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(&own).unwrap();
    let harness_dir = tempfile::tempdir_in(&own).unwrap();
    let harness = script(
        harness_dir.path().join("main"),
        "dir=$(dirname \"$1\")\necho changed > \"$1\"\necho made > \"$dir/made\"\ncat \"$1\"",
    );
    let runner = HarnessRunner::direct(harness).with_sandbox(bubblewrap);
    for parent in [std::env::temp_dir(), own] {
        let dir = tempfile::tempdir_in(parent).unwrap();
        let input = dir.path().join("crash.bin");
        std::fs::write(&input, "the input").unwrap();
        for name in [
            input.as_path(),
            Path::new("crash.bin"),
            Path::new("./crash.bin"),
        ] {
            // A path that is relative to the directory that bhf is in.
            std::env::set_current_dir(dir.path()).unwrap();
            let mut command = runner.command_wrapped(name).unwrap();
            let output = command.arg(name).output().unwrap();
            let shown = String::from_utf8_lossy(&output.stdout);
            assert_eq!(shown, "the input", "{}: {output:?}", name.display());
        }
        assert!(!dir.path().join("made").exists());
        assert_eq!(std::fs::read(&input).unwrap(), b"the input");
    }
}

/// `/tmp` is empty in bubblewrap, but for what a harness runs with: a library
/// that it was linked with there, an emulator, and the system that this is given.
#[test]
fn bubblewrap_shows_what_a_harness_runs_with() {
    let Some(bubblewrap) = bubblewrap() else {
        return;
    };
    let [project, work] = [(); 2].map(|()| tempfile::tempdir().unwrap());
    let input = work.path().join("input");
    std::fs::write(&input, "").unwrap();
    std::fs::write(
        project.path().join("one.c"),
        "int one(void) { return 0; }\n",
    )
    .unwrap();
    let library = project.path().join("libone.so");
    let shared = runs(
        Command::new("cc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&library)
            .arg(project.path().join("one.c")),
    );
    let link = format!("-L{0} -lone -Wl,-rpath,{0}", project.path().display());
    let link: Vec<&str> = link.split(' ').collect();
    let source = "int one(void);\nint main(void) { return one(); }\n";
    std::fs::write(work.path().join("harness.c"), source).unwrap();
    let harness = work.path().join("harness");
    let linked = runs(
        Command::new("cc")
            .arg(work.path().join("harness.c"))
            .arg("-o")
            .arg(&harness)
            .args(link),
    );
    if !(shared && linked) {
        eprintln!("skipping: no C compiler");
        return;
    }
    let direct = HarnessRunner::direct(&harness).with_sandbox(bubblewrap.clone());
    assert!(runs(&mut direct.command_wrapped(&input).unwrap()));

    let [emulator, system] = [(); 2].map(|()| tempfile::tempdir().unwrap());
    let run = "[ \"$1\" = -L ] && [ -d \"$2\" ] && [ -f \"$3\" ]";
    let program = script(emulator.path().join("bin/qemu-any"), run);
    let args = vec!["-L".to_owned(), system.path().display().to_string()];
    let emulated = HarnessRunner::qemu_user(program, args, &harness).with_sandbox(bubblewrap);
    assert!(runs(&mut emulated.command_wrapped(&input).unwrap()));
}
