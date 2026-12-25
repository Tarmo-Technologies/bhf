// SPDX-License-Identifier: Apache-2.0
// Linux only: the replays build with clang's MemorySanitizer.
#![cfg(target_os = "linux")]

//! After a sweep the corpora of several targets are replayed at the same time.
//! None is started once the `--campaign-time` is spent, and the run says so.

use std::path::Path;
use std::process::{Command, Output};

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

/// The one target fuzzes for longer than the campaign and the time that is
/// left after it.
#[test]
fn nothing_is_replayed_after_the_campaign_and_the_run_says_so() {
    if !have_clang() {
        return;
    }
    let root = TestDir::new("auto-replay-campaign");
    let src = root.join("src");
    std::fs::create_dir_all(&src).unwrap();
    let target = "#include <stddef.h>\n\
                  int parse_flag(const unsigned char *data, size_t len) {\n\
                      return len > 0 && data[0] == 'x';\n\
                  }\n";
    std::fs::write(src.join("flag.c"), target).unwrap();
    let out = sweep(&root, &["--campaign-time", "1", "--per-target-time", "12"]);
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(
        log.contains(
            "the corpora of 1 target(s) were not replayed after the sweep, because the \
             --campaign-time is spent; they are UNMEASURED for: uninitialized reads, data races, "
        ),
        "{log}"
    );
    let harnesses = std::fs::read_dir(root.join("bhf_work/harnesses")).unwrap();
    for harness in harnesses.flatten() {
        assert!(harness.path().join("main").is_file(), "{log}");
        assert!(!harness.path().join("main_msan").exists(), "{log}");
    }
}
