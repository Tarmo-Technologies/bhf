// SPDX-License-Identifier: Apache-2.0

//! How the builtin engine shares a run among the inputs it has kept.
//!
//! It picked them by what they had found alone, so on a target that takes
//! long over some inputs, those had nearly all of the time: half of the picks
//! took a thousand times as long as the other half. In a run that ends after a
//! time, how long an input takes now counts; in one that ends after a number of
//! executions it does not, so that such a run can be repeated.

#![cfg(unix)]

use serde_json::Value;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::Path;
use std::process::Command;

mod support;

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

/// Takes 20 ms over an input that begins with 'S', of which there are eight
/// kinds, and no time over others. Every input it takes long over adds a byte
/// to the file `SLOW_RUNS` names.
const TARGET: &str = "#include <fcntl.h>\n#include <stddef.h>\n#include <stdint.h>\n\
     #include <stdlib.h>\n#include <unistd.h>\n\
     static volatile unsigned seen;\n\
     static void slow(unsigned kind) {\n\
         int runs = open(getenv(\"SLOW_RUNS\"), O_WRONLY | O_APPEND);\n\
         if (runs >= 0) { if (write(runs, \"S\", 1) == 1) seen = kind; close(runs); }\n\
         usleep(20000);\n\
     }\n\
     int bhf_run_one(const uint8_t *data, size_t size) {\n\
         if (size < 2) return 0;\n\
         if (data[0] == 'S') {\n\
             switch (data[1] & 7) {\n\
             case 0: slow(10); break; case 1: slow(11); break;\n\
             case 2: slow(12); break; case 3: slow(13); break;\n\
             case 4: slow(14); break; case 5: slow(15); break;\n\
             case 6: slow(16); break; case 7: slow(17); break;\n\
             }\n\
         } else if (data[0] == 'q') {\n\
             seen = data[1];\n\
         }\n\
         return 0;\n\
     }\n";

const ID: &str = "H-SCHEDULE";

fn clang_runs() -> bool {
    let present = Command::new("clang")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success());
    support::require_tool(present, "clang")
}

fn build_harness(work: &Path) {
    let dir = work.join("harnesses").join(ID);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("target.c"), TARGET).unwrap();
    let driver = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime/bhf_driver.c");
    let built = Command::new("clang")
        .current_dir(&dir)
        .args(["-O1", "-g", "-fsanitize=address"])
        .arg("-fsanitize-coverage=inline-8bit-counters,pc-table,trace-cmp")
        .args(["-o", "main", "target.c"])
        .arg(&driver)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
}

/// What a run did, from one slow and one quick seed.
#[derive(Debug, PartialEq)]
struct Run {
    executions: u64,
    /// Of them, and of the engine's own re-runs, those that took long.
    slow: u64,
    queue: BTreeSet<OsString>,
}

impl Run {
    fn slow_share(&self) -> f64 {
        self.slow as f64 / self.executions as f64
    }
}

fn fuzz(tag: &str, budget: &[&str]) -> Run {
    let work = TestDir::new(tag);
    build_harness(&work);
    let slow_runs = work.join("slow-runs");
    std::fs::write(&slow_runs, "").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_bhf"))
        .arg("fuzz")
        .arg(work.path())
        .args(["--harness", ID, "--quiet", "--sandbox", "none"])
        .args(["--seed-input", "S0", "--seed-input", "quick"])
        .args(["--rng-seed", "7"])
        .args(budget)
        .env("SLOW_RUNS", &slow_runs)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary = std::fs::read(work.join(format!("fuzz_runs/{ID}-latest.json"))).unwrap();
    let summary: Value = serde_json::from_slice(&summary).unwrap();
    Run {
        executions: summary["executions"].as_u64().unwrap(),
        slow: std::fs::metadata(&slow_runs).unwrap().len(),
        queue: std::fs::read_dir(work.join("corpus").join(ID).join("queue"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect(),
    }
}

/// Eight of the entries take long and one or two do not. By what they found
/// they are picked alike; in a run that has a time, the slow ones are not. And
/// what a run with `--iterations` does follows from its `--rng-seed` alone,
/// not from how long the target took this time.
#[test]
fn a_run_that_has_a_time_does_not_spend_it_on_the_slow_inputs() {
    if !clang_runs() {
        eprintln!("skipping: clang unavailable");
        return;
    }
    let counted = fuzz("schedule-counted", &["--iterations", "400"]);
    assert_eq!(counted.executions, 400);
    assert!(counted.queue.len() >= 9, "{counted:?}");
    assert!(counted.slow_share() > 0.4, "{counted:?}");
    let again = fuzz("schedule-again", &["--iterations", "400"]);
    assert_eq!(counted, again);

    let timed = fuzz("schedule-timed", &["--time", "6s"]);
    assert!(timed.queue.len() >= 9, "{timed:?}");
    // A fifth of it on an idle machine. The re-runs of the slow entries take
    // as many whatever the picks are, and weigh more in the short run that a
    // busy one leaves time for.
    assert!(
        timed.slow_share() < counted.slow_share() * 0.75,
        "{timed:?} {counted:?}"
    );
}
