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
    build_file(work, "target.c", target, flags);
}

/// The same of a target in C++.
fn build_cpp(work: &Path, target: &str, flags: &[&str]) {
    build_file(work, "target.cc", target, &[flags, &["-lstdc++"]].concat());
}

fn build_file(work: &Path, name: &str, target: &str, flags: &[&str]) {
    let dir = work.join("harnesses/H-ABORT");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(name), target).unwrap();
    let driver = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime/bhf_driver.c");
    let built = Command::new("clang")
        .current_dir(&dir)
        .args(["-O1", "-g", "-o", "main", name])
        .arg(&driver)
        .args(flags)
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
    fuzz_from(work, &["40000", "50000", "60000"], "200")
}

/// The same from other `seeds`, for so many `iterations`.
fn fuzz_from(
    work: &Path,
    seeds: &[&str],
    iterations: &str,
) -> (serde_json::Value, Vec<PathBuf>, String) {
    let mut args = vec!["fuzz", "--harness", "H-ABORT", "--engine", "builtin"];
    args.extend(seeds.iter().flat_map(|seed| ["--seed-input", *seed]));
    args.extend(["--rng-seed", "5", "--sandbox", "none"]);
    args.extend(["--iterations", iterations]);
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

/// Throws one of three exceptions, none of which gets past `parse_records`: the
/// frames of each `abort()` are the same.
const THROWS: &str = r#"
#include <cstddef>
#include <cstdint>
#include <stdexcept>
struct BadHeader : std::runtime_error { using std::runtime_error::runtime_error; };
struct BadLength : std::runtime_error { using std::runtime_error::runtime_error; };
struct BadName : std::runtime_error { using std::runtime_error::runtime_error; };
static volatile int seen;
__attribute__((noinline)) static void header(int at) { seen += at; throw BadHeader("header"); }
__attribute__((noinline)) static void length(int at) { seen += at; throw BadLength("length"); }
__attribute__((noinline)) static void name(int at) { seen += at; throw BadName("name"); }
__attribute__((noinline)) static void parse_records(const uint8_t *data) noexcept {
    if (data[0] % 4 == 0) header(data[1]);
    if (data[0] % 4 == 1) length(data[1]);
    if (data[0] % 4 == 2) name(data[1]);
}
extern "C" int bhf_run_one(const uint8_t *data, size_t size) {
    if (size >= 4) parse_records(data);
    return 0;
}
"#;

/// Only what the C++ runtime writes before it aborts tells one uncaught exception from
/// another, whether the input is a seed, which runs alone, or one that the loop made.
#[test]
fn each_exception_that_ends_the_target_in_one_place_is_a_finding() {
    if !clang_runs() {
        return;
    }
    let root = TestDir::new("exceptions");
    for seeds in [&["40000", "50000", "60000"][..], &["40000"]] {
        let work = root.join(format!("work-{}", seeds.len()));
        build_cpp(&work, THROWS, &["-fsanitize=address", COVERAGE]);
        let (_, findings, stderr) = fuzz_from(&work, seeds, "300");
        let exception = |finding: &PathBuf| {
            let record = record(finding);
            assert_eq!(record["rule_id"], "BHF-231", "{record:#}");
            // The report of the abort has the names of the functions.
            let log = fs::read_to_string(finding.join("sanitizer.log")).unwrap();
            assert!(log.contains("in parse_records"), "{log}");
            record["exception"]["check"].as_str().unwrap().to_owned()
        };
        let mut thrown: Vec<_> = findings.iter().map(exception).collect();
        thrown.sort();
        assert_eq!(thrown, ["BadHeader", "BadLength", "BadName"], "{stderr}");
    }
}

/// A target that has its stderr no more when it crashes takes the report with it, and
/// is known by how the process ends. One that ends itself with the exit code of a
/// sanitizer's runtime did not crash.
#[test]
fn a_crash_of_a_target_that_put_its_stderr_away_is_a_finding() {
    if !clang_runs() {
        return;
    }
    let target = |put_away: &str, end: &str| {
        format!(
            "#include <fcntl.h>\n#include <stddef.h>\n#include <stdint.h>\n#include <stdio.h>\n\
             #include <stdlib.h>\n#include <unistd.h>\n\
             int bhf_run_one(const uint8_t *data, size_t size) {{\n\
                 static int away;\n\
                 if (!away) {{ away = 1; {put_away} }}\n\
                 if (size >= 4 && data[0] % 4 == 0) {{ {end} }}\n\
                 return 0;\n\
             }}\n"
        )
    };
    let quiet = "if (!freopen(\"/dev/null\", \"w\", stderr)) return 0;";
    let closed = "close(2);";
    let close_all = "for (int fd = 0; fd < 64; fd++) close(fd); abort();";
    for (sanitizer, put_away, end) in [
        ("-fsanitize=address", quiet, "abort();"),
        (COVERAGE, quiet, "abort();"),
        ("-fsanitize=address", closed, "abort();"),
        ("-fsanitize=address", "", close_all),
        (
            "-fsanitize=address",
            quiet,
            "volatile char *block = malloc(size); block[size] = data[1]; free((void *)block);",
        ),
    ] {
        let root = TestDir::new("put-away");
        let work = root.join("work");
        build(&work, &target(put_away, end), &[sanitizer, COVERAGE]);
        let (summary, findings, stderr) = fuzz_from(&work, &["40000", "50000"], "200");
        let what = format!("{sanitizer}, {put_away} {end}: {stderr}");
        assert_eq!(findings.len(), 1, "{what}");
        let record = record(&findings[0]);
        assert_eq!(record["rule_id"], "BHF-210", "{what}");
        assert_eq!(record["exception"]["signal"], "SIGABRT", "{what}");
        let stateful = &summary["execution"]["stateful_crashes"];
        assert!(stateful.is_null(), "{stateful}: {what}");
        let replay = bhf(&["replay"], &findings[0]);
        let said = String::from_utf8_lossy(&replay.stdout).into_owned();
        assert_eq!(replay.status.code(), Some(0), "{what}: {said}");
    }

    // The empty input always runs alone.
    let root = TestDir::new("exits-alike");
    let work = root.join("work");
    let quiet = format!("{quiet} if (size == 0) exit(88);");
    let exits = target(&quiet, "_exit(88);");
    build(&work, &exits, &["-fsanitize=address", COVERAGE]);
    let (_, findings, stderr) = fuzz_from(&work, &["", "40000", "50000"], "200");
    assert!(findings.is_empty(), "{stderr}");
}

/// Everything that this target has to say goes through one function, which is so deep
/// that the calls that end in its `abort()` do not tell an assertion from a crash.
const LOGS: &str = r#"
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
static volatile int seen;
#define DEEP(name, next) \
    __attribute__((noinline)) static void name(const char *what) { next(what); seen++; }
__attribute__((noinline)) static void dump_and_exit(const char *what) {
    fprintf(stderr, "%s\n", what);
    abort();
}
DEEP(fail, dump_and_exit)
DEEP(send_to_log, fail)
DEEP(flush, send_to_log)
DEEP(log_fatal, flush)
__attribute__((noinline)) static void check(int kind) {
    static const char *const messages[] = {
        "Assertion `kind < 3' failed.", "Assertion `kind != 2' failed.", "the free list is broken"};
    if (kind < 3) log_fatal(messages[kind]);
    seen++;
}
int bhf_run_one(const uint8_t *data, size_t size) {
    if (size >= 4) check(data[0] % 4);
    return 0;
}
"#;

#[test]
fn a_crash_by_the_calls_of_a_failed_assertion_is_a_finding() {
    if !clang_runs() {
        return;
    }
    let root = TestDir::new("logs");
    let work = root.join("work");
    build(&work, LOGS, &["-fsanitize=address", COVERAGE]);
    let (_, findings, stderr) = fuzz_from(&work, &["40000", "70000"], "600");
    assert_eq!(findings.len(), 1, "{stderr}");
    let log = fs::read_to_string(findings[0].join("sanitizer.log")).unwrap();
    assert!(log.contains("the free list is broken"), "{log}");
}
