// SPDX-License-Identifier: Apache-2.0

//! A leak is found on an input that reaches nothing new. LeakSanitizer looks
//! for leaks when a process ends, and the loop's process does not: only the
//! inputs it was about to keep, for what they reach, were run in a process of
//! their own. An input that leaves more on the heap than it found there is run
//! in one too, as long as the target does not just keep things.

#![cfg(target_os = "linux")]

use std::fs;
use std::path::Path;
use std::process::Command;

mod support;
use support::{build_driver_harness, saved_queue};

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

/// A run on harness `id` from `seeds`: its summary, and the rule and the input
/// of each finding.
fn fuzz(
    work: &Path,
    id: &str,
    seeds: &[&str],
    env: &[(&str, &str)],
    more: &[&str],
) -> (serde_json::Value, Vec<(String, Vec<u8>)>) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_bhf"));
    command
        .arg("fuzz")
        .arg(work)
        .args(["--harness", id, "--sandbox", "none", "--timeout", "5s"])
        .args(["--rng-seed", "1"])
        .env_remove("BHF_ZYGOTE")
        .envs(env.iter().copied())
        .args(more);
    for seed in seeds {
        command.args(["--seed-input", seed]);
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let findings = fs::read_dir(work.join("results/findings"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let record = fs::read(entry.path().join("finding.json")).ok()?;
            let record: serde_json::Value = serde_json::from_slice(&record).ok()?;
            let input = fs::read(entry.path().join("testcase.bin")).ok()?;
            Some((record["rule_id"].as_str()?.to_owned(), input))
        })
        .collect();
    (serde_json::from_slice(&output.stdout).unwrap(), findings)
}

/// What one branch allocates another one forgets, and each of them is taken by
/// a seed: the input that takes both reaches nothing new. So it does where the target
/// refuses an input by ending the process.
#[test]
fn a_leak_that_takes_two_known_branches_is_found() {
    const TARGET: &str = "#include <stddef.h>\n#include <stdint.h>\n#include <stdlib.h>\n\
         static volatile int refused;\n\
         __attribute__((noinline)) static char *name_in(const uint8_t *data, size_t size) {\n\
           char *name = malloc(size);\n\
           name[0] = (char)data[0];\n\
           return name;\n\
         }\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           char *volatile name = 0;\n\
           if (size < 2) return 0;\n\
           if (data[0] == 'N') name = name_in(data, size);\n\
           if (data[1] == 'X') { refused++; return 1; }\n\
           free(name);\n\
           return 0;\n\
         }\n";
    let root = TestDir::new("fuzz-leaks-two-branches");
    // What a function that is still running points to is not lost.
    let exits = TARGET.replace("return 1;", "name = 0; exit(1);");
    // One process start for all, or one for each.
    for (id, env, target) in [
        ("H-FORKED", &[][..], TARGET),
        ("H-STARTED", &[("BHF_ZYGOTE", "0")][..], TARGET),
        ("H-EXITS", &[][..], &exits),
    ] {
        let work = root.join(id);
        if !build_driver_harness(&work, id, target) {
            return;
        }
        let (summary, findings) = fuzz(&work, id, &["N.", ".X"], env, &["--iterations", "20000"]);
        assert_eq!(findings.len(), 1, "{findings:?}: {summary}");
        let (rule, input) = &findings[0];
        assert_eq!(rule, "BHF-208");
        assert!(input.starts_with(b"NX"), "{input:?}");
        assert!(
            summary["fresh_reruns"]["kept_memory"].as_u64() >= Some(1),
            "{summary}"
        );
    }
}

/// A target that keeps something of every input, or of some, loses nothing. It
/// is asked a few times, and not for what it is known to do.
#[test]
fn what_a_target_keeps_is_looked_into_now_and_then() {
    const TARGET: &str = "#include <stddef.h>\n#include <stdint.h>\n#include <stdlib.h>\n\
         struct entry { struct entry *next; };\n\
         static struct entry *all;\n\
         static void *known[256];\n\
         static volatile int sink;\n\
         __attribute__((noinline)) static void keep(void) {\n\
           struct entry *entry = malloc(sizeof *entry);\n\
           entry->next = all;\n\
           all = entry;\n\
         }\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           if (size < 2) return 0;\n\
           if (data[0] == 'K') keep();\n\
           if (!known[data[1]]) known[data[1]] = malloc(8);\n\
           if (data[0] == 'A') sink++;\n\
           if (data[1] == 'B') sink--;\n\
           return 0;\n\
         }\n";
    let root = TestDir::new("fuzz-leaks-kept");
    let work = root.join("work");
    if !build_driver_harness(&work, "H-KEEPS", TARGET) {
        return;
    }
    let (summary, findings) = fuzz(
        &work,
        "H-KEEPS",
        &["K.", "AB"],
        &[],
        &["--iterations", "60000"],
    );
    assert!(findings.is_empty(), "{findings:?}");
    // Four ways through it keep something every time: with a 'B' or not, and
    // with an entry of `known` to make or not. What `known` keeps is there the
    // second time.
    let looked_into = summary["fresh_reruns"]["kept_memory"].as_u64().unwrap();
    assert!((1..=4).contains(&looked_into), "{summary}");
    // They were run for what they keep and are not saved, as the inputs that
    // reach something new are, the seeds here among them.
    let checked = summary["fresh_reruns"]["checked"].as_u64().unwrap();
    let queue = saved_queue(&work, "H-KEEPS").len() as u64;
    assert!(queue <= checked - looked_into, "{queue}: {summary}");

    // Nothing is to be found then.
    let (summary, _) = fuzz(
        &work,
        "H-KEEPS",
        &["K.", "AB"],
        &[("ASAN_OPTIONS", "detect_leaks=0")],
        &["--iterations", "20000", "--no-saved-corpus"],
    );
    assert_eq!(summary["fresh_reruns"]["kept_memory"], 0, "{summary}");
}
