// SPDX-License-Identifier: Apache-2.0
// Linux only: the replays build with clang's MemorySanitizer.
#![cfg(target_os = "linux")]

//! After a sweep the corpora of several targets are replayed at the same time.
//! Those that a run with a `--campaign-time` has no time for are in its
//! reports, and the next run over the work directory begins with them.

use std::path::Path;
use std::process::{Command, Output};

use serde_json::{json, Value};

mod support;
#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

/// `parse_<own>`, whose MSan build waits for the one of `parse_<other>` to run
/// at the same time, for at most 20 s, and leaves the file `met` when it does.
fn waiting_target(own: &str, other: &str, dir: &Path) -> String {
    format!(
        "#include <stddef.h>\n\
         #include <stdio.h>\n\
         #include <unistd.h>\n\
         #define IS_THERE(file) (access(\"{dir}/\" file, F_OK) == 0)\n\
         #define TOUCH(file) fclose(fopen(\"{dir}/\" file, \"w\"))\n\
         int parse_{own}(const unsigned char *data, size_t len) {{\n\
         #if defined(__has_feature)\n\
         #if __has_feature(memory_sanitizer)\n\
             if (!IS_THERE(\"met\")) {{\n\
                 TOUCH(\"{own}\");\n\
                 for (int i = 0; i < 200 && !IS_THERE(\"{other}\") && !IS_THERE(\"met\"); i++)\n\
                     usleep(100000);\n\
                 if (IS_THERE(\"{other}\"))\n\
                     TOUCH(\"met\");\n\
                 remove(\"{dir}/{own}\");\n\
             }}\n\
         #endif\n\
         #endif\n\
             return len > 0 && data[0] == 'x';\n\
         }}\n",
        dir = dir.display()
    )
}

fn sweep(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bhf"))
        .current_dir(root)
        .args(["auto", "src", "--passes", "fuzz", "--no-minimize"])
        .args(args)
        .output()
        .expect("run bhf auto")
}

fn have_clang() -> bool {
    let found = Command::new("clang").arg("--version").output().is_ok();
    if !found {
        eprintln!("skipping: no clang for the MemorySanitizer build");
    }
    support::require_tool(found, "clang")
}

#[test]
fn the_corpora_of_two_targets_are_replayed_at_the_same_time() {
    if !have_clang() {
        return;
    }
    let root = TestDir::new("auto-replay-jobs");
    let src = root.join("src");
    std::fs::create_dir_all(&src).unwrap();
    for (own, other) in [("left", "right"), ("right", "left")] {
        let target = waiting_target(own, other, &root);
        std::fs::write(src.join(format!("{own}.c")), target).unwrap();
    }
    let args = ["--jobs", "2", "--per-target-time", "2", "--timeout", "25s"];
    let out = sweep(&root, &args);
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(
        log.contains("replaying the corpora of 2 target(s)"),
        "{log}"
    );
    assert!(root.join("met").exists(), "one after the other:\n{log}");
}

/// `parse_<name>`, whose MSan build waits for 11 s when the file `slow` in
/// `dir` is there, and removes it.
fn target_slow_once(name: &str, dir: &Path) -> String {
    format!(
        "#include <stddef.h>\n\
         #include <stdio.h>\n\
         #include <unistd.h>\n\
         int parse_{name}(const unsigned char *data, size_t len) {{\n\
         #if defined(__has_feature)\n\
         #if __has_feature(memory_sanitizer)\n\
             if (remove(\"{dir}/slow\") == 0)\n\
                 sleep(11);\n\
         #endif\n\
         #endif\n\
             return len > 0 && data[0] == 'x';\n\
         }}\n",
        dir = dir.display()
    )
}

/// What `auto/run.json` says of the replays: what they left out, the classes
/// that only a replay detects and in how many targets it did not, and how many
/// targets ran under ThreadSanitizer.
fn replays_in_run_json(work: &Path) -> (Value, Vec<(String, Value)>, usize) {
    let run = std::fs::read(work.join("auto/run.json")).unwrap();
    let run: Value = serde_json::from_slice(&run).unwrap();
    let classes = run["summary"]["unobservable_classes"].as_array().unwrap();
    let classes = classes
        .iter()
        .map(|class| {
            (
                class["class"].as_str().unwrap().to_owned(),
                class["targets"].clone(),
            )
        })
        .filter(|(class, _)| class == "uninitialized-reads" || class == "data-races")
        .collect();
    let targets = run["targets"].as_array().unwrap();
    let raced = targets
        .iter()
        .filter(|target| target["fidelity"]["concurrency"]["status"] == "exercised")
        .count();
    let left_out = run["summary"]["corpora_not_replayed"].clone();
    (left_out, classes, raced)
}

/// Both targets are fuzzed at once, for longer than the campaign and the time
/// left after it. Their corpora are replayed one after the other, since no host
/// has the memory a target may take here, and the first takes the 10 s in which
/// replays may start.
#[test]
fn a_corpus_there_was_no_time_for_is_reported_and_replayed_by_the_next_run() {
    if !have_clang() {
        return;
    }
    let root = TestDir::new("auto-replay-campaign");
    let src = root.join("src");
    std::fs::create_dir_all(&src).unwrap();
    for name in ["left", "right"] {
        let target = target_slow_once(name, &root);
        std::fs::write(src.join(format!("{name}.c")), target).unwrap();
    }
    std::fs::write(root.join("slow"), "").unwrap();
    let work = root.join("bhf_work");
    let args = [
        "--jobs",
        "2",
        "--timeout",
        "25s",
        "--rss-limit-mb",
        "1000000",
    ];
    let budget = ["--campaign-time", "1", "--per-target-time", "12"];
    let args = [args.as_slice(), budget.as_slice()].concat();

    let out = sweep(&root, &args);
    let log = String::from_utf8_lossy(&out.stderr);
    let said = "the corpora of 1 target(s) were not replayed after the sweep, because the \
                --campaign-time is spent; they are UNMEASURED for: uninitialized reads, data races, ";
    assert!(log.contains(said), "{log}");
    for report in ["auto/run.md", "auto/summary.txt"] {
        let text = std::fs::read_to_string(work.join(report)).unwrap();
        assert!(text.contains(said), "{report}:\n{text}\n{log}");
    }
    let (left_out, classes, raced) = replays_in_run_json(&work);
    let left_out = left_out["harness_ids"].as_array().unwrap();
    let harness = work.join("harnesses").join(left_out[0].as_str().unwrap());
    assert!(harness.join("main").is_file(), "{log}");
    assert!(!harness.join("main_msan").exists(), "{log}");
    assert_eq!(left_out.len(), 1, "{log}");
    let in_one = ["uninitialized-reads", "data-races"].map(|class| (class.to_owned(), json!(1)));
    assert_eq!(classes, in_one, "{log}");
    assert_eq!(raced, 1, "{log}");

    let out = sweep(&root, &[args.as_slice(), ["--resume"].as_slice()].concat());
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(harness.join("main_msan").is_file(), "{log}");
    assert_eq!(
        replays_in_run_json(&work),
        (Value::Null, vec![], 2),
        "{log}"
    );
}
