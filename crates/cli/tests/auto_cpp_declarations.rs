// SPDX-License-Identifier: Apache-2.0
//
// A C++ target whose declaration cannot be made from its return type, name and
// parameter types (`extern "C"`, `inline`, a deduced type) is called through its
// own: the harness includes the source, or the header that declares it. One made up
// for it did not link, or did not compile.

use std::path::PathBuf;
use std::process::Command;

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

mod support;

fn have(tool: &str) -> bool {
    let present = Command::new(tool)
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success());
    support::require_tool(present, tool)
}

/// `bhf auto --deps-only` on `files` (name, text) for `target`: the log.
fn build(tag: &str, files: &[(&str, &str)], target: &str) -> String {
    let src = TestDir::new(&format!("cpp-decl-{tag}-src"));
    for (name, text) in files {
        std::fs::write(src.join(name), text).unwrap();
    }
    let work = TestDir::new(&format!("cpp-decl-{tag}-work"));
    let output = Command::new(PathBuf::from(env!("CARGO_BIN_EXE_bhf")))
        .args(["auto", src.to_str().unwrap(), "--target", target])
        .args(["--work-dir", work.to_str().unwrap()])
        // A stub of the target would link too.
        .args(["--deps-only", "--no-stubs"])
        .args(["--cc", "clang", "--cxx", "clang++"])
        .output()
        .expect("run bhf auto");
    String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr)
}

#[test]
fn a_target_is_called_through_its_own_declaration() {
    if !have("clang++") || !have("make") {
        eprintln!("skip: clang++/make unavailable");
        return;
    }
    for (tag, source) in [
        (
            "c-linkage",
            "extern \"C\" int grade(int x) { return x / 2; }\n",
        ),
        ("inline", "inline int grade(int x) { return x / 2; }\n"),
        (
            "constexpr",
            "constexpr int grade(int x) { return x / 2; }\n",
        ),
        ("deduced", "auto grade(int x) { return x / 2; }\n"),
        ("trailing", "auto grade(int x) -> int { return x / 2; }\n"),
        (
            "deduced-void",
            "int last;\nauto grade(int x) { last = x / 2; }\n",
        ),
    ] {
        let log = build(tag, &[("grade.cpp", source)], "grade");
        assert!(log.contains("built_not_fuzzed"), "{tag}: {log}");
    }
    for (tag, specifier, header_body) in [
        ("noexcept", "int grade(int x) noexcept", ";"),
        (
            "header-constexpr",
            "constexpr int grade(int x)",
            " { return x / 2; }",
        ),
    ] {
        let header = format!("#pragma once\nnamespace school {{ {specifier}{header_body} }}\n");
        let source = if header_body == ";" {
            format!(
                "#include \"grade.h\"\nnamespace school {{ {specifier} {{ return x / 2; }} }}\n"
            )
        } else {
            "#include \"grade.h\"\nint half(int x) { return school::grade(x); }\n".to_owned()
        };
        let files = [("grade.h", header.as_str()), ("grade.cpp", source.as_str())];
        let log = build(tag, &files, "school::grade");
        assert!(log.contains("built_not_fuzzed"), "{tag}: {log}");
    }
}

/// It has no address and no code: there is nothing for a harness to call.
#[test]
fn a_consteval_target_is_said_to_run_at_compile_time() {
    let source = "consteval int grade(int x) { return x / 2; }\n";
    let log = build("consteval", &[("grade.cpp", source)], "grade");
    assert!(log.contains("report_only"), "{log}");
    assert!(log.contains("consteval"), "{log}");
    assert!(log.contains("compile time"), "{log}");
}
