// SPDX-License-Identifier: Apache-2.0

//! A crash of the builtin loop's process that its input alone does not repeat is
//! no finding, since it takes what inputs before it left behind. The run looks for
//! those and saves them, in their order, with the crash that they lead to.
#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

mod support;

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

fn clang_runs() -> bool {
    let present = Command::new("clang")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success());
    support::require_tool(present, "clang")
}

struct Pass {
    root: TestDir,
    summary: serde_json::Value,
    stderr: String,
}

/// What a run saved of one crash.
struct Saved {
    kind: String,
    inputs: Vec<Vec<u8>>,
    files: Vec<PathBuf>,
    report: String,
}

impl Pass {
    fn findings(&self) -> usize {
        self.summary["findings"].as_array().unwrap().len()
    }

    /// How many crashes did not repeat with their input alone.
    fn seen(&self) -> u64 {
        self.summary["execution"]["stateful_crashes"]["seen"]
            .as_u64()
            .unwrap_or(0)
    }

    fn saved(&self) -> Vec<Saved> {
        let saved = self.summary["execution"]["stateful_crashes"]["saved"].as_array();
        saved
            .into_iter()
            .flatten()
            .map(|crash| {
                let dir = self.root.join("work").join(crash["dir"].as_str().unwrap());
                let mut files: Vec<PathBuf> = fs::read_dir(&dir)
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .filter(|path| path.extension().is_some_and(|ext| ext == "bin"))
                    .collect();
                files.sort();
                assert_eq!(files.len() as u64, crash["inputs"].as_u64().unwrap());
                Saved {
                    kind: crash["kind"].as_str().unwrap().to_owned(),
                    inputs: files.iter().map(|file| fs::read(file).unwrap()).collect(),
                    files,
                    report: fs::read_to_string(dir.join("report.txt")).unwrap(),
                }
            })
            .collect()
    }

    /// The harness on these files, by hand.
    fn run(&self, files: &[PathBuf]) -> std::process::Output {
        Command::new(self.root.join("work/harnesses/H-CRASH/main"))
            .args(files)
            .env("DEBUGINFOD_URLS", "")
            .output()
            .unwrap()
    }
}

/// A run over a target that does `run` with each input, and keeps `kept` from one
/// to the next.
fn pass(name: &str, kept: &str, run: &str, args: &[&str]) -> Pass {
    let root = TestDir::new(&format!("stateful-{name}"));
    let dir = root.join("work/harnesses/H-CRASH");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("target.c"),
        format!(
            "#include <stddef.h>\n#include <stdint.h>\n#include <stdlib.h>\n#include <string.h>\n\
             static volatile int sink;\n{kept}\n\
             int bhf_run_one(const uint8_t *data, size_t size) {{\n{run}\nreturn 0;\n}}\n"
        ),
    )
    .unwrap();
    let driver = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime/bhf_driver.c");
    let compiled = |args: &[&str]| {
        let built = Command::new("clang")
            .current_dir(&dir)
            .args(["-O1", "-g"])
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&built.stderr);
        assert!(built.status.success(), "{stderr}");
    };
    compiled(&["-c", "-o", "driver.o", driver.to_str().unwrap()]);
    compiled(&[
        "-fsanitize=address",
        "-fsanitize-coverage=inline-8bit-counters,trace-cmp",
        "-o",
        "main",
        "target.c",
        "driver.o",
    ]);
    let output = Command::new(env!("CARGO_BIN_EXE_bhf"))
        .arg("fuzz")
        .arg(root.join("work"))
        .args(["--harness", "H-CRASH", "--engine", "builtin"])
        .args(["--rng-seed", "5", "--sandbox", "none", "--max-len", "32"])
        .args(args)
        .env("DEBUGINFOD_URLS", "")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    let summary = fs::read(root.join("work/fuzz_runs/H-CRASH-latest.json")).unwrap();
    Pass {
        summary: serde_json::from_slice(&summary).unwrap(),
        stderr,
        root,
    }
}

/// One command makes a session, one closes it, and one uses it, whether it is
/// closed or not.
const SESSION: &str = "static char *session;";
const COMMANDS: &str = "if (size < 5) return 0;\n\
     if (!memcmp(data, \"open!\", 5)) { free(session); session = malloc(8); session[0] = 1; }\n\
     if (!memcmp(data, \"close\", 5) && session) { free(session); }\n\
     if (!memcmp(data, \"using\", 5) && session) { sink += session[size & 7]; }";

fn commands(iterations: &'static str) -> [&'static str; 8] {
    [
        "--seed-input",
        "open!",
        "--seed-input",
        "close",
        "--seed-input",
        "using",
        "--iterations",
        iterations,
    ]
}

#[test]
fn a_crash_is_saved_with_the_inputs_it_takes() {
    if !clang_runs() {
        return;
    }
    let pass = pass("session", SESSION, COMMANDS, &commands("4000"));
    assert_eq!(pass.findings(), 0, "{}", pass.stderr);
    assert!(pass.seen() >= 1);
    let saved = pass.saved();
    // A session that is closed and then used, and one that is closed twice.
    let kinds: Vec<&str> = saved.iter().map(|crash| crash.kind.as_str()).collect();
    assert!(kinds.contains(&"heap-use-after-free"), "{kinds:?}");
    for crash in &saved {
        let commands: Vec<&[u8]> = crash.inputs.iter().map(|input| &input[..5]).collect();
        match crash.kind.as_str() {
            "heap-use-after-free" => assert_eq!(commands, [b"open!", b"close", b"using"]),
            _ => assert_eq!(commands[..2], [b"open!", b"close"]),
        }
        assert!(crash.report.contains("bhf_run_one"), "{}", crash.report);
        // They are all it takes, and it takes them all.
        let all = pass.run(&crash.files);
        let report = String::from_utf8_lossy(&all.stderr);
        assert!(report.contains(&crash.kind), "{report}");
        for left_out in 0..crash.files.len() {
            let mut files = crash.files.clone();
            files.remove(left_out);
            assert!(pass.run(&files).status.success());
        }
        let dir = crash.files[0].parent().unwrap().display().to_string();
        assert!(pass.stderr.contains(&dir), "{}", pass.stderr);
    }
}

/// What a crash takes can have run a long time before it: the queue has it still.
#[test]
fn an_input_of_long_ago_is_found_in_the_queue() {
    if !clang_runs() {
        return;
    }
    // Only the seed itself opens it, and what uses it is not found soon.
    let run = "unsigned sum = 2166136261u;\n\
         if (size == 9 && !session && !memcmp(data, \"open-this\", 9)) { session = malloc(8); free(session); }\n\
         for (size_t i = 0; i < size; i++) sum = (sum ^ data[i]) * 16777619u;\n\
         if (session && size > 3 && (sum >> 8) % 60000 == 77) sink += session[size & 7];";
    let pass = pass(
        "long-ago",
        SESSION,
        run,
        &["--seed-input", "open-this", "--iterations", "400000"],
    );
    assert_eq!(pass.findings(), 0, "{}", pass.stderr);
    let saved = pass.saved();
    assert_eq!(saved.len(), 1, "{}", pass.stderr);
    assert_eq!(saved[0].kind, "heap-use-after-free");
    assert_eq!(saved[0].inputs.len(), 2);
    assert_eq!(saved[0].inputs[0], b"open-this");
}

/// A crash that nothing repeats is counted, and the run goes on.
#[test]
fn a_crash_that_nothing_repeats_is_counted() {
    if !clang_runs() {
        return;
    }
    // Not of the inputs: of how many this process ran.
    let run = "static unsigned runs;\n\
         if (getenv(\"BHF_FRAMED\") || getenv(\"BHF_ZYGOTE\")) runs++;\n\
         if (runs == 9000) { char *gone = malloc(8); free(gone); sink += gone[size & 7]; }";
    let pass = pass("count", "", run, &["--iterations", "20000"]);
    assert_eq!(pass.findings(), 0, "{}", pass.stderr);
    assert_eq!(pass.seen(), 2);
    assert_eq!(pass.saved().len(), 0);
    assert!(
        pass.stderr.contains("2 crash(es)"),
        "it is said: {}",
        pass.stderr
    );
}

/// One that its input alone repeats is a finding as before, and none of these.
#[test]
fn a_crash_of_one_input_is_a_finding() {
    if !clang_runs() {
        return;
    }
    let run = "if (size > 4 && !memcmp(data, \"crash\", 5)) { char *gone = malloc(8); free(gone); sink += gone[size & 7]; }";
    let pass = pass(
        "alone",
        "",
        run,
        &["--seed-input", "crasx", "--iterations", "4000"],
    );
    assert_eq!(pass.findings(), 1, "{}", pass.stderr);
    assert_eq!(pass.seen(), 0);
}

/// An `abort()` that takes what an input before it left is saved too. A failed
/// assertion is the target's word on its input, and that takes the harness to say,
/// since the process that crashed is not heard.
#[test]
fn an_abort_over_two_inputs_is_saved_and_a_failed_assertion_is_not() {
    if !clang_runs() {
        return;
    }
    let pass_that_ends = |name: &str, end: &str| {
        let run = format!(
            "if (size < 5) return 0;\n\
             if (!memcmp(data, \"open!\", 5)) opened = 1;\n\
             if (!memcmp(data, \"using\", 5) && opened) {end};"
        );
        let seeds = ["--seed-input", "open!", "--seed-input", "using"];
        let args = [&seeds[..], &["--iterations", "2000"]].concat();
        pass(name, "#include <assert.h>\nstatic int opened;", &run, &args)
    };
    let aborted = pass_that_ends("abort", "abort()");
    assert_eq!(aborted.findings(), 0, "{}", aborted.stderr);
    let saved = aborted.saved();
    assert_eq!(saved.len(), 1, "{}", aborted.stderr);
    assert_eq!(saved[0].kind, "fatal-signal");
    assert_eq!(saved[0].inputs.len(), 2);
    assert!(
        saved[0].report.contains("in bhf_run_one"),
        "{}",
        saved[0].report
    );

    let asserted = pass_that_ends("assert", "assert(!opened)");
    assert_eq!(asserted.findings(), 0, "{}", asserted.stderr);
    assert_eq!((asserted.seen(), asserted.saved().len()), (0, 0));
    assert!(
        !asserted.stderr.contains("crash(es)"),
        "{}",
        asserted.stderr
    );
    assert!(!asserted
        .root
        .join("work/fuzz_runs/H-CRASH-stateful")
        .exists());
}
