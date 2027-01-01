// SPDX-License-Identifier: Apache-2.0
//! A target that fuzzed only because `--force` invented one of its arguments is
//! counted as forced, and its findings are marked forced with low severity and
//! confidence: the invented value may be what crashed it. A target that fuzzed
//! without `--force` keeps its own severity in the same run.

use std::path::{Path, PathBuf};
use std::process::Command;

mod support;

/// `parse_handle` takes a pointer to a type the tree never defines, and crashes
/// on any pointer bhf can make up. `decode_plain` takes only input and has a
/// real overflow.
const TREE: &str = r#"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
struct opaque_handle;
int parse_handle(struct opaque_handle *h, const uint8_t *d, size_t n) {
    if (n < 2) return 0;
    return **(int **)h + d[0];
}
int decode_plain(const uint8_t *d, size_t n) {
    char small[4];
    if (n < 8) return 0;
    memcpy(small, d, n);
    return small[0];
}
"#;

fn have_c() -> bool {
    support::require_tool(
        which::which("clang").is_ok() && which::which("make").is_ok(),
        "c",
    )
}

fn have_ada() -> bool {
    support::require_tool(
        which::which("gnatmake").is_ok() && which::which("gprbuild").is_ok(),
        "ada toolchain",
    )
}

fn read_json(path: &Path) -> serde_json::Value {
    let raw = std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

/// `bhf auto <root> --force`: its run.json and findings.json.
fn forced_run(root: &Path, work: &Path) -> (serde_json::Value, serde_json::Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_bhf"))
        .arg("auto")
        .arg(root)
        .arg("--work-dir")
        .arg(work)
        .args(["--force", "--per-target-time", "4", "--no-discovery-cache"])
        .output()
        .expect("spawn bhf auto");
    assert!(
        work.join("auto/run.json").is_file(),
        "no run.json: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (
        read_json(&work.join("auto/run.json")),
        read_json(&work.join("results/findings.json")),
    )
}

fn harness_of(run: &serde_json::Value, name: &str) -> String {
    run["targets"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|target| target["name"] == name)
        .and_then(|target| target["harness_id"].as_str())
        .unwrap_or_else(|| panic!("no target {name}: {run}"))
        .to_owned()
}

fn findings_of(findings: &serde_json::Value, harness: &str) -> Vec<serde_json::Value> {
    findings["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|finding| finding["fuzz"]["harness_id"] == harness)
        .cloned()
        .collect()
}

fn check_invented_argument(file: &str) {
    if !have_c() {
        eprintln!("skipping: no clang and make");
        return;
    }
    let tmp = tempfile::Builder::new()
        .prefix("bhf-force-confidence-")
        .tempdir()
        .expect("tempdir");
    let root = tmp.path().join("src");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join(file), TREE).unwrap();
    let (run, findings) = forced_run(&root, &tmp.path().join("work"));
    assert_eq!(run["summary"]["built_and_fuzzed"], 2, "{run}");
    assert_eq!(run["summary"]["forced"], 1, "{run}");

    let forced = findings_of(&findings, &harness_of(&run, "parse_handle"));
    assert!(!forced.is_empty(), "parse_handle must crash: {findings}");
    for finding in &forced {
        assert_eq!(finding["fidelity"]["forced"], true, "{finding}");
        assert_eq!(finding["severity"], "low", "{finding}");
        assert_eq!(finding["confidence"]["level"], "low", "{finding}");
    }

    let plain = findings_of(&findings, &harness_of(&run, "decode_plain"));
    assert!(!plain.is_empty(), "decode_plain must crash: {findings}");
    for finding in &plain {
        assert_eq!(finding["fidelity"]["forced"], false, "{finding}");
        assert_ne!(finding["severity"], "low", "{finding}");
    }
}

#[test]
fn an_invented_c_argument_marks_the_findings_forced() {
    check_invented_argument("handle.c");
}

#[test]
fn an_invented_cpp_argument_marks_the_findings_forced() {
    check_invented_argument("handle.cpp");
}

#[test]
fn an_invented_ada_argument_counts_the_target_as_forced() {
    if !have_ada() {
        eprintln!("skipping: no gnatmake and gprbuild");
        return;
    }
    let fixture: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/force_fuzz/ada_opaque_param")
        .canonicalize()
        .expect("fixture");
    let tmp = tempfile::Builder::new()
        .prefix("bhf-force-confidence-ada-")
        .tempdir()
        .expect("tempdir");
    let (run, _) = forced_run(&fixture, &tmp.path().join("work"));
    assert_eq!(run["summary"]["built_and_fuzzed"], 1, "{run}");
    assert_eq!(run["summary"]["forced"], 1, "{run}");
}
