// SPDX-License-Identifier: Apache-2.0
//
// What a target does after a check of its own failed stays what its source says when
// the build is repaired: a stub or a macro for the function it calls then does not let
// it go on. Nor is the target itself stubbed.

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

/// Its caller has no code behind the call. The stub returned there, and what came next
/// was a finding of its own.
#[test]
#[cfg(unix)]
fn a_missing_handler_that_does_not_return_rejects_the_input() {
    if !have_clang() {
        eprintln!("skip: clang/make unavailable");
        return;
    }
    let source = "#include <stdio.h>\n\
         extern void acme_panic(const char *why) __attribute__((noreturn));\n\
         int grade(int x) {\n\
         \x20   if (x == 1) acme_panic(\"x is one\");\n\
         \x20   printf(\"grade went on with %d\\n\", x);\n\
         \x20   return x / 2;\n\
         }\n";
    let (log, work) = auto(
        "noreturn",
        ("grades.c", source),
        &["--per-target-time", "5"],
    );
    let run = run_with_one(&work, &log);
    assert!(!run.status.success(), "{run:?}");
    let printed = String::from_utf8_lossy(&run.stdout).into_owned();
    assert!(!printed.contains("went on with 1"), "{printed}");
    let findings = std::fs::read(work.join("results/findings.json")).expect("findings.json");
    let findings: serde_json::Value = serde_json::from_slice(&findings).unwrap();
    assert_eq!(findings["findings"], serde_json::json!([]), "{log}");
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

/// The linker's name for it has its parameters. The harness then fuzzed the stub.
#[test]
fn a_target_the_linker_misses_is_not_stubbed() {
    if !have_clang() {
        eprintln!("skip: clang/make unavailable");
        return;
    }
    let source = "#include <cstdlib>\n\
         int grade(int x) asm(\"grade_v2\");\n\
         int grade(int x) {\n    if (x == 1) abort();\n    return x / 2;\n}\n";
    let (log, work) = auto("target", ("grades.cpp", source), &["--deps-only"]);
    assert!(!log.contains("built_not_fuzzed"), "{log}");
    let stubs = std::fs::read_dir(work.join("harnesses"))
        .into_iter()
        .flatten()
        .flat_map(|harness| std::fs::read_dir(harness.unwrap().path().join("repairs")))
        .flatten()
        .map(|file| file.unwrap().path())
        .filter(|path| path.to_string_lossy().contains("auto_stubs"))
        .map(|path| std::fs::read_to_string(path).unwrap())
        .collect::<String>();
    assert!(!stubs.contains("grade"), "{stubs}");
}

/// clang takes a C++ standard for an error there.
#[test]
fn a_cxx_standard_leaves_c_alone() {
    if !have_clang() {
        eprintln!("skip: clang/make unavailable");
        return;
    }
    let source = "int grade(int x) { return x / 2; }\n";
    let (log, _work) = auto(
        "cxx-std",
        ("grades.c", source),
        &["--deps-only", "--cxx-std", "c++20"],
    );
    assert!(log.contains("built_not_fuzzed"), "{log}");
}
