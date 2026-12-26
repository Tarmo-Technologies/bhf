// SPDX-License-Identifier: Apache-2.0

//! What the builds of one `bhf auto` sweep share: the objects of the sources
//! that several targets link, and, for the lanes after the fuzzed build, the
//! parts that repairs gave it.
#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::process::Command;

mod support;

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

/// A project whose parsers need a helper from another file, which only the
/// repair of the failed link finds.
fn write_project(src: &Path, parsers: &[&str]) {
    fs::create_dir_all(src).unwrap();
    let mut parser_c =
        String::from("extern int field_sum(const unsigned char *d, unsigned long n);\n");
    for (index, parser) in parsers.iter().enumerate() {
        parser_c += &format!(
            "int {parser}(const unsigned char *d, unsigned long n) {{\n\
             \x20   if (n < 2 || d[0] != {index}) return -1;\n\
             \x20   return field_sum(d + 1, n - 1);\n\
             }}\n"
        );
    }
    fs::write(src.join("parsers.c"), parser_c).unwrap();
    fs::write(
        src.join("fields.c"),
        "int field_sum(const unsigned char *d, unsigned long n) {\n\
         \x20   int sum = 0;\n\
         \x20   for (unsigned long i = 0; i < n; i++) sum += d[i];\n\
         \x20   return sum;\n\
         }\n",
    )
    .unwrap();
}

/// `bhf auto src` with a clang that writes each of its command lines to `log`.
/// A pass of one second can end on a busy host before the target has run.
fn sweep(root: &Path, src: &Path, log: &Path, args: &[&str]) -> String {
    let tools = root.join("tools");
    fs::create_dir_all(&tools).unwrap();
    let path = std::env::var("PATH").unwrap();
    fs::write(
        tools.join("clang"),
        format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\nPATH='{path}' exec clang \"$@\"\n",
            log.display()
        ),
    )
    .unwrap();
    fs::set_permissions(tools.join("clang"), fs::Permissions::from_mode(0o755)).unwrap();
    let output = support::bhf_cargo_command()
        .current_dir(root)
        .env("PATH", format!("{}:{path}", tools.display()))
        .args(["auto", "--work-dir"])
        .arg(root.join("work"))
        .args(["--per-target-time", "5"])
        .args(args)
        .arg(src)
        .output()
        .expect("run bhf auto");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The targets called `names` of the run in `work`, all of which were fuzzed.
fn fuzzed(work: &Path, names: &[&str], stderr: &str) -> Vec<serde_json::Value> {
    let run = fs::read_to_string(work.join("auto/run.json")).expect("run.json exists");
    let run: serde_json::Value = serde_json::from_str(&run).expect("run.json parses");
    let targets = run["targets"].as_array().expect("targets");
    let fuzzed = names.iter().map(|name| {
        let target = targets.iter().find(|target| target["name"] == *name);
        let outcome = target.map(|target| &target["outcome"]["outcome"]);
        assert_eq!(
            outcome.and_then(serde_json::Value::as_str),
            Some("built_and_fuzzed"),
            "{name}; stderr=\n{stderr}"
        );
        target.unwrap().clone()
    });
    fuzzed.collect()
}

#[test]
fn a_sweep_compiles_a_source_once_for_all_of_its_targets() {
    if !support::libfuzzer_toolchain_available("object reuse") {
        eprintln!("skipping: clang+libfuzzer unavailable");
        return;
    }
    let root = TestDir::new("object reuse");
    let (src, work, log) = (root.join("src"), root.join("work"), root.join("calls"));
    let parsers = ["parse_header", "parse_record", "parse_trailer"];
    write_project(&src, &parsers);
    // Left by a run that was cut off, whose bhf is gone.
    let links = work.join("object-cache/bin");
    fs::create_dir_all(&links).unwrap();
    symlink(root.join("gone/bhf"), links.join("clang")).unwrap();
    let stderr = sweep(&root, &src, &log, &["--jobs", "2"]);

    let targets = fuzzed(&work, &parsers, &stderr);
    let calls = fs::read_to_string(&log).unwrap();
    let compiles = |source: &str, lane: &str| {
        let of_source = |call: &&str| {
            call.contains(source) && call.contains(lane) && !call.contains("-fsyntax-only")
        };
        calls.lines().filter(of_source).count()
    };
    for (source, lane) in [
        ("/parsers.c", "-fsanitize=address"),
        ("/fields.c", "-fsanitize=address"),
        ("/parsers.c", "-fcoverage-mapping"),
        ("/bhf_driver.c", ""),
    ] {
        assert_eq!(compiles(source, lane), 1, "{source} {lane}:\n{calls}");
    }
    assert!(!work.join("object-cache").exists());

    // By hand, `make` runs the compiler itself.
    let harness = work
        .join("harnesses")
        .join(targets[0]["harness_id"].as_str().unwrap());
    let by_hand = Command::new("make")
        .args(["-B", "main"])
        .current_dir(&harness)
        .env(
            "AUTO_EXTRA_SOURCES",
            format!("\"{}\"", src.join("fields.c").display()),
        )
        .output()
        .unwrap();
    assert!(
        by_hand.status.success(),
        "{}",
        String::from_utf8_lossy(&by_hand.stderr)
    );
}

/// A macro the build does not define is missing in every language standard.
/// Each is asked, and none has code generated.
#[test]
fn a_standard_that_does_not_help_generates_no_code() {
    if !support::libfuzzer_toolchain_available("other standard") {
        eprintln!("skipping: clang+libfuzzer unavailable");
        return;
    }
    let root = TestDir::new("other standard");
    let (src, work, log) = (root.join("src"), root.join("work"), root.join("calls"));
    fs::create_dir_all(&src).unwrap();
    fs::write(
        src.join("parsers.c"),
        "int parse_limited(const unsigned char *d, unsigned long n) {\n\
         \x20   if (n < 2 || n > PARSER_LIMIT) return -1;\n\
         \x20   return d[0] + d[1];\n\
         }\n",
    )
    .unwrap();
    let stderr = sweep(&root, &src, &log, &[]);
    fuzzed(&work, &["parse_limited"], &stderr);
    let calls = fs::read_to_string(&log).unwrap();
    let (checks, builds): (Vec<&str>, Vec<&str>) = calls
        .lines()
        .filter(|call| call.contains("-std=gnu"))
        .partition(|call| call.contains("-fsyntax-only"));
    assert!(checks.len() >= 3, "{calls}");
    assert!(builds.is_empty(), "{builds:#?}");
}

/// MemorySanitizer and ThreadSanitizer replay the corpus in builds of their
/// own, which need the helper as much as the fuzzed build did. So does the one of
/// another engine.
#[test]
fn a_replay_build_links_what_the_repairs_found() {
    if !support::libfuzzer_toolchain_available("lane parts") {
        eprintln!("skipping: clang+libfuzzer unavailable");
        return;
    }
    let root = TestDir::new("lane parts");
    let (src, work, log) = (root.join("src"), root.join("work"), root.join("calls"));
    write_project(&src, &["parse_header"]);
    let stderr = sweep(&root, &src, &log, &["--target", "parse_header"]);
    let targets = fuzzed(&work, &["parse_header"], &stderr);
    let lanes = &targets[0]["lanes"];
    for lane in ["msan", "tsan", "cov"] {
        assert_eq!(
            lanes[lane]["built"], true,
            "{lane}: {lanes:#}; stderr=\n{stderr}"
        );
    }
    let harness = targets[0]["harness_id"].as_str().unwrap();
    let output = support::bhf_cargo_command()
        .current_dir(&*root)
        .args(["fuzz", "--engine", "libfuzzer", "--time", "2"])
        .args(["--sandbox", "none", "--harness", harness])
        .arg(&work)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(stderr.contains("make libfuzzer"), "{stderr}");
}
