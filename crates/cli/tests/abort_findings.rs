// SPDX-License-Identifier: Apache-2.0

//! What a run makes of a target that ends itself with `abort()`: a finding for each
//! place that calls it, with the stack that led there. A failed assertion, which
//! aborts too, is the target's word on its input, and no finding. A target that
//! another signal ends has crashed, whichever runtime says so.
#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

mod support;

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

/// Gives up in two places, for a quarter of the inputs each, and rejects another
/// quarter.
const TARGET: &str = r#"
#undef NDEBUG
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
static volatile int seen;
__attribute__((noinline)) static void read_blob(const uint8_t *data) {
    seen += data[1];
    abort();
}
__attribute__((noinline)) static void read_name(const uint8_t *data) {
    seen += data[2];
    abort();
}
__attribute__((noinline)) static void read_header(const uint8_t *data) {
    assert(data[0] == 255);
    seen++;
}
int bhf_run_one(const uint8_t *data, size_t size) {
    if (size < 4) return 0;
    if (data[0] % 4 == 0) read_blob(data);
    if (data[0] % 4 == 1) read_name(data);
    if (data[0] % 4 == 2) read_header(data);
    return 0;
}
"#;

const COVERAGE: &str = "-fsanitize-coverage=trace-pc-guard,trace-cmp";

/// The harness `H-ABORT` of `target` in `work`, built with the `-fsanitize` options
/// `flags`.
fn build(work: &Path, target: &str, flags: &[&str]) {
    let dir = work.join("harnesses/H-ABORT");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("target.c"), target).unwrap();
    let driver = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime/bhf_driver.c");
    let built = Command::new("clang")
        .current_dir(&dir)
        .args(["-O1", "-g"])
        .args(flags)
        .args(["-o", "main", "target.c"])
        .arg(&driver)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&built.stderr);
    assert!(built.status.success(), "{stderr}");
}

fn bhf(args: &[&str], path: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bhf"))
        .args(args)
        .arg(path)
        .env("DEBUGINFOD_URLS", "")
        .env_remove("ASAN_OPTIONS")
        .env_remove("UBSAN_OPTIONS")
        .output()
        .unwrap()
}

/// A run over the harness in `work`: its summary, its findings and what it said.
fn fuzz(work: &Path) -> (serde_json::Value, Vec<PathBuf>, String) {
    let seeds = ["40000", "50000", "60000"].map(|seed| ["--seed-input", seed]);
    let mut args = vec!["fuzz", "--harness", "H-ABORT", "--engine", "builtin"];
    args.extend(seeds.as_flattened());
    args.extend([
        "--rng-seed",
        "5",
        "--sandbox",
        "none",
        "--iterations",
        "200",
    ]);
    let output = bhf(&args, work);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    let summary = fs::read(work.join("fuzz_runs/H-ABORT-latest.json")).unwrap();
    let findings = fs::read_dir(work.join("results/findings"))
        .into_iter()
        .flatten()
        .map(|entry| entry.unwrap().path())
        .collect();
    (serde_json::from_slice(&summary).unwrap(), findings, stderr)
}

fn record(finding: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(finding.join("finding.json")).unwrap()).unwrap()
}

/// The functions that `findings` of the rule `rule` are in. Each has its stack and
/// the report, and replays.
fn places(findings: &[PathBuf], rule: &str) -> Vec<String> {
    let place_of = |finding: &PathBuf| {
        let record = record(finding);
        assert_eq!(record["rule_id"], rule, "{record:#}");
        let place = record["exception"]["stack"][0]["function"].clone();
        let place = place.as_str().unwrap().to_owned();
        assert_eq!(record["actionability"]["sink"]["function"], place);
        let log = fs::read_to_string(finding.join("sanitizer.log")).unwrap();
        assert!(log.contains(&format!("in {place} ")), "{log}");
        let replay = bhf(&["replay"], finding);
        let said = String::from_utf8_lossy(&replay.stdout).into_owned();
        assert_eq!(replay.status.code(), Some(0), "{said}");
        place
    };
    let mut places: Vec<_> = findings.iter().map(place_of).collect();
    places.sort();
    places
}

fn clang_runs() -> bool {
    let present = Command::new("clang")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success());
    support::require_tool(present, "clang")
}

/// UBSan's runtime reports an `abort()` as ASan's does, and clang links it into a
/// build that has only its coverage instrumentation.
#[test]
fn each_place_that_aborts_is_a_finding_with_its_stack() {
    if !clang_runs() {
        return;
    }
    for sanitizer in ["-fsanitize=address", "-fsanitize=undefined", COVERAGE] {
        let root = TestDir::new("aborts");
        let work = root.join("work");
        build(&work, TARGET, &[sanitizer, COVERAGE]);
        let (summary, findings, stderr) = fuzz(&work);
        let places = places(&findings, "BHF-210");
        assert_eq!(places, ["read_blob", "read_name"], "{sanitizer}: {stderr}");
        for finding in &findings {
            assert_eq!(record(finding)["exception"]["signal"], "SIGABRT");
        }
        let stateful = &summary["execution"]["stateful_crashes"];
        assert!(stateful.is_null(), "{sanitizer}: {stateful}");
        assert!(!stderr.contains("did not repeat"), "{sanitizer}: {stderr}");
    }
}

/// Without ASan that runtime, and that of any other sanitizer, answers the other
/// fatal signals, too, and ends the process with an exit code.
#[test]
fn a_fault_in_a_build_without_asan_is_a_finding() {
    if !clang_runs() {
        return;
    }
    let target = TARGET.replace("abort();", "*(volatile int *)(size_t)(data[3] & 1) = 1;");
    for (sanitizer, name) in [
        ("-fsanitize=undefined", "UBSAN_SEGV"),
        ("-fsanitize=memory", "MSAN_SEGV"),
        ("-fsanitize=leak", "LSAN_SEGV"),
        (COVERAGE, "UBSAN_SEGV"),
    ] {
        let root = TestDir::new("faults");
        let work = root.join("work");
        build(&work, &target, &[sanitizer, "-fno-sanitize=null", COVERAGE]);
        let (_, findings, stderr) = fuzz(&work);
        let places = places(&findings, "BHF-206");
        assert_eq!(places, ["read_blob", "read_name"], "{sanitizer}: {stderr}");
        for finding in &findings {
            assert_eq!(record(finding)["exception"]["name"], name);
        }
    }
}

/// A build without a sanitizer's runtime tells no more than the signal, and what a
/// failed assertion printed is still the target's word.
#[test]
fn without_a_sanitizers_runtime_the_aborts_are_one_finding() {
    if !clang_runs() {
        return;
    }
    let root = TestDir::new("aborts-plain");
    let work = root.join("work");
    build(&work, TARGET, &[]);
    let (summary, findings, stderr) = fuzz(&work);
    assert_eq!(findings.len(), 1, "{stderr}");
    let record = record(&findings[0]);
    assert_eq!(record["rule_id"], "BHF-210");
    assert_eq!(record["exception"]["signal"], "SIGABRT");
    let stateful = &summary["execution"]["stateful_crashes"];
    assert!(stateful.is_null(), "{stateful}: {stderr}");
    assert!(!stderr.contains("did not repeat"), "{stderr}");
}
