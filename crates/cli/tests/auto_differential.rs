// SPDX-License-Identifier: Apache-2.0
//! End-to-end: `bhf auto --differential clang:gcc` flags a cross-compiler
//! divergence as a BHF-301 finding.
//!
//! The fixture's function traps only under gcc (`#if !defined(__clang__)`), so
//! the normal (clang) run survives and builds a corpus, while the gcc build
//! crashes on those same inputs — a deterministic exit-code divergence the
//! post-pass must catch. (A target that crashed under the primary compiler would
//! leave an empty corpus queue and is already caught as an ordinary crash.)
//! Gated on clang + gcc + make; skipped otherwise.

use std::path::Path;
use std::process::Command;

mod support;

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

fn have(tool: &str) -> bool {
    let present = {
        Command::new(tool)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    };
    support::require_tool(present, tool)
}

fn tempdir(name: &str) -> TestDir {
    TestDir::new(&format!("diff-e2e-{name}"))
}

/// Read every finding.json under `<work>/results/findings/` and return the parsed values.
fn read_findings(work: &Path) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(work.join("results").join("findings")) else {
        return out;
    };
    for entry in entries.flatten() {
        let f = entry.path().join("finding.json");
        if let Ok(bytes) = std::fs::read(&f) {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                out.push(v);
            }
        }
    }
    out
}

#[test]
fn auto_differential_flags_cross_compiler_divergence() {
    if !have("clang") || !have("gcc") || !have("make") {
        eprintln!("skip: needs clang + gcc + make");
        return;
    }
    let src = tempdir("src");
    // Traps only under gcc: the normal clang run survives (building a corpus),
    // the gcc differential build crashes (SIGILL) on the same inputs.
    std::fs::write(
        src.join("probe.c"),
        "#include <stddef.h>\n\
         int probe(const unsigned char* d, size_t n) {\n\
         #if !defined(__clang__)\n\
             __builtin_trap();\n\
         #endif\n\
             return (n > 0) ? (int)d[0] : 0;\n\
         }\n",
    )
    .unwrap();

    let work = tempdir("work");
    let out = Command::new(env!("CARGO_BIN_EXE_bhf"))
        .args(["auto", src.to_str().unwrap()])
        .args(["--languages", "c"])
        .args(["--per-target-time", "2"])
        .args(["--differential", "clang:gcc"])
        .arg("--no-discovery-cache")
        .arg("--work-dir")
        .arg(&work)
        .output()
        .expect("spawn bhf");
    let stderr = String::from_utf8_lossy(&out.stderr);

    let findings = read_findings(&work);
    let diff: Vec<_> = findings
        .iter()
        .filter(|f| {
            f["rule_id"] == "BHF-301"
                && f["analysis"]["engine"] == "bhf.dynamic.differential.replay"
        })
        .collect();
    assert!(
        !diff.is_empty(),
        "expected a BHF-301 differential finding (clang traps, gcc does not).\nstderr:\n{stderr}"
    );
    // The finding names both compilers and preserves the reproducing input.
    let f = diff[0];
    assert_eq!(f["finding_kind"], "differential");
    assert_eq!(f["differential"]["compiler_a"], "clang");
    assert_eq!(f["differential"]["compiler_b"], "gcc");
}

/// A source from before C99 builds at an older standard only. Both sides of the
/// check are built at the one that the fuzzed build needed, not at the
/// compilers' own.
#[test]
fn auto_differential_builds_both_sides_at_the_standard_of_the_harness() {
    if !have("clang") || !have("gcc") || !have("make") {
        eprintln!("skip: needs clang + gcc + make");
        return;
    }
    let src = tempdir("old-src");
    std::fs::write(
        src.join("old.c"),
        "int parse_old(d, n) const unsigned char *d; unsigned long n;\n\
         {\n\
         #if !defined(__clang__)\n\
             __builtin_trap();\n\
         #endif\n\
             return n > 1 ? total(d, n) : -1;\n\
         }\n\
         int total(d, n) const unsigned char *d; unsigned long n;\n\
         {\n\
             return d[0] + d[n - 1];\n\
         }\n",
    )
    .unwrap();
    let work = tempdir("old-work");
    let out = Command::new(env!("CARGO_BIN_EXE_bhf"))
        .args(["auto", src.to_str().unwrap()])
        .args(["--languages", "c", "--target", "parse_old"])
        .args(["--per-target-time", "2"])
        .args(["--differential", "clang:gcc"])
        .arg("--no-discovery-cache")
        .arg("--work-dir")
        .arg(&work)
        .output()
        .expect("spawn bhf");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let found = read_findings(&work).iter().any(|f| {
        f["rule_id"] == "BHF-301" && f["analysis"]["engine"] == "bhf.dynamic.differential.replay"
    });
    assert!(
        found,
        "both sides must build, and yield the divergence.\nstderr:\n{stderr}"
    );
}

/// A `--differential` compiler given as a path under a directory with a space
/// heads the diff recipe as `$(DIFF_CC)`, so it must stay one shell word.
#[cfg(unix)]
#[test]
fn auto_differential_accepts_a_compiler_path_with_spaces() {
    if !have("clang") || !have("gcc") || !have("make") {
        eprintln!("skip: needs clang + gcc + make");
        return;
    }
    let Ok(gcc) = which::which("gcc") else {
        eprintln!("skip: gcc not on PATH");
        return;
    };
    let tools_root = tempdir("tools");
    let tools = tools_root.join("gnu tools");
    std::fs::create_dir_all(&tools).unwrap();
    let spaced_gcc = tools.join("gcc");
    std::os::unix::fs::symlink(&gcc, &spaced_gcc).unwrap();

    let src = tempdir("spaced-src");
    std::fs::write(
        src.join("probe.c"),
        "#include <stddef.h>\n\
         int probe(const unsigned char* d, size_t n) {\n\
         #if !defined(__clang__)\n\
             __builtin_trap();\n\
         #endif\n\
             return (n > 0) ? (int)d[0] : 0;\n\
         }\n",
    )
    .unwrap();
    let work = tempdir("spaced-work");
    let out = Command::new(env!("CARGO_BIN_EXE_bhf"))
        .args(["auto", src.to_str().unwrap()])
        .args(["--languages", "c"])
        .args(["--per-target-time", "2"])
        .arg("--differential")
        .arg(format!("clang:{}", spaced_gcc.display()))
        .arg("--no-discovery-cache")
        .arg("--work-dir")
        .arg(&work)
        .output()
        .expect("spawn bhf");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let found = read_findings(&work).iter().any(|f| {
        f["rule_id"] == "BHF-301" && f["analysis"]["engine"] == "bhf.dynamic.differential.replay"
    });
    assert!(
        found,
        "the spaced compiler path must build the diff side and yield the divergence.\n\
         stderr:\n{stderr}"
    );
}
