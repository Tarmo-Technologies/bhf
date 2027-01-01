// SPDX-License-Identifier: Apache-2.0
//
// What a target does after a check of its own failed stays what its source says when
// the build is repaired: a macro for the function it calls then does not let
// it go on.

use std::path::PathBuf;
use std::process::Command;

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

mod support;

fn have_clang() -> bool {
    let present = ["clang", "clang++", "make"].iter().all(|tool| {
        Command::new(tool)
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success())
    });
    support::require_tool(present, "clang, clang++ and make")
}

/// `bhf auto` on `source` for its function `grade`: the log and the work directory.
fn auto(tag: &str, (file, source): (&str, &str), options: &[&str]) -> (String, TestDir) {
    let src = TestDir::new(&format!("checks-{tag}-src"));
    std::fs::write(src.join(file), source).unwrap();
    let work = TestDir::new(&format!("checks-{tag}-work"));
    let output = Command::new(PathBuf::from(env!("CARGO_BIN_EXE_bhf")))
        .args(["auto", src.to_str().unwrap(), "--target", "grade"])
        .args(["--work-dir", work.to_str().unwrap()])
        .args(["--cc", "clang", "--cxx", "clang++"])
        .args(options)
        .output()
        .expect("run bhf auto");
    let log = String::from_utf8_lossy(&output.stdout).into_owned()
        + &String::from_utf8_lossy(&output.stderr);
    (log, work)
}

/// Of the harness, for the `int` 1.
#[cfg(unix)]
fn run_with_one(work: &std::path::Path, log: &str) -> std::process::Output {
    let harness = std::fs::read_dir(work.join("harnesses"))
        .expect("harnesses")
        .map(|entry| entry.unwrap().path().join("main"))
        .find(|path| path.exists())
        .unwrap_or_else(|| panic!("no harness: {log}"));
    let input = work.join("one.bin");
    std::fs::write(&input, [1, 0, 0, 0]).unwrap();
    Command::new(harness)
        .arg(&input)
        .output()
        .expect("run the harness")
}

#[test]
#[cfg(unix)]
fn a_missing_trap_intrinsic_still_traps() {
    if !have_clang() {
        eprintln!("skip: clang/make unavailable");
        return;
    }
    let source = "int grade(int x) {\n    if (x == 1) __debugbreak();\n    return x / 2;\n}\n";
    for file in ["grades.cpp", "grades.c"] {
        let (log, work) = auto(file, (file, source), &["--deps-only"]);
        let run = run_with_one(&work, &log);
        assert!(!run.status.success(), "{file}: {run:?}");
    }
}
