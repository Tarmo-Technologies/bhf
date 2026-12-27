// SPDX-License-Identifier: Apache-2.0

//! The process the builtin loop runs its inputs in is a fork of a harness that
//! has run none, so what ends it costs no start of the harness: a target that
//! crashes, hangs, calls `exit()` or outgrows its memory limit on many of its
//! inputs is started once for the loop. What such a pass finds is what one
//! finds that starts the harness each time (`BHF_ZYGOTE=0`).
#![cfg(target_os = "linux")]

use std::collections::BTreeSet;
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

/// A target whose every start leaves a line in `starts`: what it was started
/// as. `run` is the body of `bhf_run_one(data, size)`, for a size over 0.
fn target(starts: &Path, start_up: &str, run: &str) -> String {
    format!(
        "#include <assert.h>\n#include <fcntl.h>\n#include <pthread.h>\n#include <stddef.h>\n#include <stdint.h>\n\
         #include <stdlib.h>\n#include <string.h>\n#include <unistd.h>\n\
         static void *idle(void *arg) {{ for (;;) pause(); return arg; }}\n\
         __attribute__((no_sanitize(\"coverage\"))) static void say(const char *what) {{\n\
             int log = open(\"{starts}\", O_WRONLY | O_CREAT | O_APPEND, 0644);\n\
             if (write(log, what, strlen(what)) < 0) _exit(9);\n\
             close(log);\n\
         }}\n\
         __attribute__((constructor, no_sanitize(\"coverage\"))) static void started(void) {{\n\
             const char *as = getenv(\"BHF_FRAMED\") ? \"loop\\n\"\n\
                 : getenv(\"BHF_ZYGOTE\") && strcmp(getenv(\"BHF_ZYGOTE\"), \"1\") == 0 ? \"forks\\n\"\n\
                 : \"alone\\n\";\n\
             say(as);\n\
             (void)idle;\n\
             {start_up}\n\
         }}\n\
         __attribute__((noinline)) static int past_the_end(const uint8_t *data, size_t size) {{\n\
             volatile uint8_t *copy = malloc(size);\n\
             int past = copy[size + 1];\n\
             free((void *)copy);\n\
             return past + data[0];\n\
         }}\n\
         __attribute__((noinline)) static int on_a(size_t size) {{ return (int)size * 3; }}\n\
         static int nest(const uint8_t *data, size_t size, unsigned at);\n\
         __attribute__((noinline)) static int list(const uint8_t *data, size_t size, unsigned at) {{\n\
             return nest(data, size, at + 1) + 1;\n\
         }}\n\
         __attribute__((noinline)) static int pair(const uint8_t *data, size_t size, unsigned at) {{\n\
             return data[at % size] & 4 ? nest(data, size, at + 1) + 2 : nest(data, size, at + 3) + 3;\n\
         }}\n\
         __attribute__((noinline)) static int nest(const uint8_t *data, size_t size, unsigned at) {{\n\
             switch (data[at % size] >> 3 & 3) {{\n\
             case 0: return list(data, size, at) + 4;\n\
             case 1: return pair(data, size, at) + 5;\n\
             case 2: return list(data, size, at + 1) + 6;\n\
             default: return pair(data, size, at + 1) + 7;\n\
             }}\n\
         }}\n\
         __attribute__((noinline)) static int spin(void) {{ volatile int on = 1; while (on) {{}} return on; }}\n\
         int bhf_run_one(const uint8_t *data, size_t size) {{\n\
             static int runs;\n\
             (void)past_the_end; (void)on_a; (void)spin; (void)nest;\n\
             runs++;\n\
             if (size == 0) return 0;\n\
             {run}\n\
             return runs;\n\
         }}\n",
        starts = starts.display()
    )
}

/// Build `target` with bhf's driver into `<dir>/main`.
fn build_into(dir: &Path, target: &str) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("target.c"), target).unwrap();
    let driver = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime/bhf_driver.c");
    let built = Command::new("clang")
        .current_dir(dir)
        .args(["-O1", "-g", "-fsanitize=address"])
        .arg("-fsanitize-coverage=trace-pc-guard,trace-cmp")
        .args(["-o", "main", "target.c", "-lpthread"])
        .arg(driver)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
}

struct Pass {
    summary: serde_json::Value,
    stderr: String,
    starts: Vec<String>,
    /// The rule of each finding, with the function it was found in.
    found: BTreeSet<(String, String)>,
    root: TestDir,
}

impl Pass {
    /// How often the harness was started `as` one of the three.
    fn starts(&self, started_as: &str) -> usize {
        self.starts
            .iter()
            .filter(|line| *line == started_as)
            .count()
    }

    fn number(&self, field: &str) -> u64 {
        self.summary[field]
            .as_u64()
            .unwrap_or_else(|| panic!("no {field}: {:#}", self.summary))
    }
}

/// How the harnesses of a pass are run.
#[derive(Clone, Copy, PartialEq)]
enum With {
    Forks,
    Starts,
}

fn pass(name: &str, start_up: &str, run: &str, seeds: &[&str], args: &[&str], with: With) -> Pass {
    let root = TestDir::new(&format!("persistent-{name}-{}", with as u8));
    let work = root.join("work");
    let starts = root.join("starts.log");
    let source = target(&starts, start_up, run);
    build_into(&work.join("harnesses/H-LOOP"), &source);
    let mut command = Command::new(env!("CARGO_BIN_EXE_bhf"));
    command
        .arg("fuzz")
        .arg(&work)
        .args(["--harness", "H-LOOP", "--engine", "builtin"])
        .args(["--rng-seed", "7", "--sandbox", "none"])
        .env_remove("BHF_ZYGOTE");
    if with == With::Starts {
        command.env("BHF_ZYGOTE", "0");
    }
    for (index, seed) in seeds.iter().enumerate() {
        let path = root.join(format!("seed-{index}"));
        fs::write(&path, seed).unwrap();
        command.arg("--seed-file").arg(path);
    }
    for arg in args {
        if let Some(build) = arg.strip_prefix("build:") {
            let second: PathBuf = root.join(build);
            build_into(&second, &source);
            command.arg(second.join("main"));
        } else {
            command.arg(arg);
        }
    }
    let output = command.output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        matches!(output.status.code(), Some(0 | 1)),
        "{:?}\n{stderr}",
        output.status
    );
    let summary =
        serde_json::from_slice(&fs::read(work.join("fuzz_runs/H-LOOP-latest.json")).unwrap())
            .unwrap();
    Pass {
        summary,
        stderr,
        starts: fs::read_to_string(&starts)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect(),
        found: findings(&work),
        root,
    }
}

fn findings(work: &Path) -> BTreeSet<(String, String)> {
    let Ok(entries) = fs::read_dir(work.join("results/findings")) else {
        return BTreeSet::new();
    };
    entries
        .flatten()
        .filter_map(|entry| fs::read(entry.path().join("finding.json")).ok())
        .map(|bytes| {
            let finding: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let text = |value: &serde_json::Value| value.as_str().unwrap_or_default().to_owned();
            let site = text(&finding["actionability"]["sink"]["function"]);
            (text(&finding["rule_id"]), site)
        })
        .collect()
}

/// The findings of a pass that has one: its rule, and the function it is in.
fn only(rule: &str, function: &str) -> BTreeSet<(String, String)> {
    BTreeSet::from([(rule.to_owned(), function.to_owned())])
}

const SEEDS: [&str; 4] = ["A1", "B2", "C3", "D4"];

/// Half of the inputs crash the target.
#[test]
fn a_crash_does_not_take_a_start_of_the_harness() {
    if !clang_runs() {
        eprintln!("skipping: needs clang");
        return;
    }
    let run = "if (data[0] == 'A') return on_a(size);\n\
               if (data[size - 1] & 1) return past_the_end(data, size);";
    let args = ["--iterations", "400"];
    let forked = pass("crash", "", run, &SEEDS, &args, With::Forks);
    let started = pass("crash", "", run, &SEEDS, &args, With::Starts);
    assert_eq!(forked.found, only("BHF-201", "past_the_end"));
    assert_eq!(started.found, forked.found);
    // Each crash was a start of the loop's process, and one alone but for the
    // crashes reported before.
    assert!(started.starts("loop") > 40, "{:?}", started.starts);
    assert_eq!(forked.starts("loop"), 0, "{:?}", forked.starts);
    // The loop's, and the re-runs' of new inputs.
    assert!(forked.starts("forks") <= 2, "{:?}", forked.starts);
    // The symbolized re-run of the one finding, and its evidence.
    assert!(forked.starts("alone") <= 4, "{:?}", forked.starts);
    assert_eq!(forked.number("executions"), started.number("executions"));
    let ends = &forked.summary["execution"]["process_ends"];
    assert!(ends["crashed"].as_u64() > Some(40), "{ends}");
    assert_eq!(ends["exited"].as_u64(), Some(0), "{ends}");
    let ends = &started.summary["execution"]["process_ends"];
    assert!(ends["died"].as_u64() > Some(40), "{ends}");
}

/// An input on which the target calls `exit()` ran: what it reached counts, and
/// it needs no run of its own.
#[test]
fn an_exit_is_the_end_of_a_run() {
    if !clang_runs() {
        eprintln!("skipping: needs clang");
        return;
    }
    let run = "if (data[0] == 'A') { on_a(size); exit(0); }\n\
               if (data[0] == 'B') { if (size > 2) exit(1); exit(3); }\n\
               if (data[0] == 'C') { volatile int more = on_a(size); (void)more; _exit(0); }\n\
               if (data[0] & 1) exit(0);";
    let seeds = ["", "A1", "B2", "B23", "C3", "D4", "E5"];
    let args = ["--iterations", "300"];
    let forked = pass("exit", "", run, &seeds, &args, With::Forks);
    let started = pass("exit", "", run, &seeds, &args, With::Starts);
    assert!(forked.found.is_empty(), "{:?}", forked.found);
    assert!(started.found.is_empty(), "{:?}", started.found);
    assert!(started.starts("loop") > 40, "{:?}", started.starts);
    assert_eq!(forked.starts("loop"), 0, "{:?}", forked.starts);
    assert!(forked.starts("forks") <= 2, "{:?}", forked.starts);
    // The empty input runs in a process of its own, which is a fork as well.
    assert_eq!(forked.starts("alone"), 0, "{:?}", forked.starts);
    assert_eq!(forked.number("executions"), started.number("executions"));
    let ends = &forked.summary["execution"]["process_ends"];
    assert!(ends["exited"].as_u64() > Some(40), "{ends}");
    assert_eq!(ends["crashed"].as_u64(), Some(0), "{ends}");
    let edges = |pass: &Pass| pass.summary["coverage"]["edges"].as_u64();
    assert!(edges(&forked) >= Some(8), "{:#}", forked.summary);
    assert_eq!(edges(&forked), edges(&started));
}

/// An input on which an assertion fails is rejected, and once a run alone has said
/// that this is why the process ends there, most of the next ones take no such run. The
/// crash of an input next to those is still a finding.
#[test]
fn a_failed_assertion_is_the_end_of_a_run() {
    if !clang_runs() {
        eprintln!("skipping: needs clang");
        return;
    }
    let run =
        "if (size > 1 && data[0] == 'R' && data[1] == '0') return past_the_end(data, size);\n\
               assert(data[0] != 'R');";
    let args = ["--iterations", "1500"];
    let forked = pass("assert", "", run, &["R1", "xy"], &args, With::Forks);
    assert_eq!(forked.found, only("BHF-201", "past_the_end"));
    let ends = &forked.summary["execution"]["process_ends"];
    let count = |end: &str| ends[end].as_u64().unwrap();
    assert!(count("exited") > 200, "{ends}");
    // The first failures on each path that the driver calls the target by, one in
    // sixteen of the others, and what is run again of the crash.
    assert!(count("crashed") < 40 + count("exited") / 8, "{ends}");
    assert!(
        forked.summary["execution"]["stateful_crashes"].is_null(),
        "{:#}",
        forked.summary
    );
}

/// A target that closes the descriptors it did not open, as a daemon does, still
/// has its crashes reported: what the sanitizer says goes to one of them.
#[test]
fn a_crash_after_the_target_closed_all_descriptors_is_a_finding() {
    if !clang_runs() {
        eprintln!("skipping: needs clang");
        return;
    }
    let run = "if (data[0] == 'K') {\n\
                   for (int fd = 3; fd < 64; fd++) close(fd);\n\
                   return past_the_end(data, size);\n\
               }";
    let seeds = ["A1", "K1", "B2", "K2"];
    let args = ["--iterations", "20"];
    let pass = pass("closed", "", run, &seeds, &args, With::Forks);
    let expected = only("BHF-201", "past_the_end");
    assert_eq!(pass.found, expected, "{}", pass.stderr);
    assert_eq!(pass.starts("loop"), 0, "{:?}", pass.starts);
}

/// A target that rejects every input, by `exit()`, still is one nothing can be
/// said about.
#[test]
fn a_target_that_exits_on_every_input_with_an_error_is_told() {
    if !clang_runs() {
        eprintln!("skipping: needs clang");
        return;
    }
    let root = TestDir::new("persistent-rejects");
    let work = root.join("work");
    let starts = root.join("starts.log");
    let source = target(&starts, "", "").replace("if (size == 0) return 0;", "exit(2);");
    build_into(&work.join("harnesses/H-LOOP"), &source);
    let output = Command::new(env!("CARGO_BIN_EXE_bhf"))
        .arg("fuzz")
        .arg(&work)
        .args(["--harness", "H-LOOP", "--engine", "builtin"])
        .args(["--iterations", "20", "--sandbox", "none"])
        .env_remove("BHF_ZYGOTE")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("rejected all"), "{stderr}");
}

#[test]
fn a_hang_does_not_take_a_start_for_the_next_input() {
    if !clang_runs() {
        eprintln!("skipping: needs clang");
        return;
    }
    let run = "if (data[0] == 'H') return spin();";
    let seeds = ["A1", "H1", "B2", "H2", "C3"];
    let args = ["--iterations", "6", "--timeout", "1s"];
    let pass = pass("hang", "", run, &seeds, &args, With::Forks);
    let expected = only("BHF-230", "spin");
    assert_eq!(pass.found, expected, "{}", pass.stderr);
    let observed = pass.summary["hangs"]["observed"].as_u64();
    assert!(observed >= Some(2), "{:#}", pass.summary);
    assert_eq!(pass.starts("loop"), 0, "{:?}", pass.starts);
    assert!(pass.starts("forks") <= 2, "{:?}", pass.starts);
}

/// Once the pass has re-run the hangs it does, the others do not take `--timeout`
/// each.
#[test]
fn a_target_that_hangs_often_is_not_waited_for_each_time() {
    if !clang_runs() {
        eprintln!("skipping: needs clang");
        return;
    }
    let run = "while (data[0] & 1) { usleep(100000); say(\"waits\\n\"); }";
    let args = ["--iterations", "100", "--timeout", "1s"];
    let seeds = ["B2", "D4", "A1", "C3"];
    let pass = pass("hangs", "", run, &seeds, &args, With::Forks);
    let rules: Vec<_> = pass.found.iter().map(|(rule, _)| rule.as_str()).collect();
    assert_eq!(rules, ["BHF-230"], "{}", pass.stderr);
    let hangs = &pass.summary["hangs"];
    let observed = hangs["observed"].as_u64().unwrap() as usize;
    assert!(observed > 12, "{hangs}");
    assert_eq!(hangs["confirmed"], 4, "{hangs}");
    // In tenths of a second: `--timeout` for each of the four, twice that for its
    // re-run, and a fifth of it for any other, more on a busy host.
    let waited = pass.starts("waits");
    let all_of_it = 4 * (10 + 20);
    assert!(waited < all_of_it + 8 * (observed - 4), "{waited} {hangs}");
}

/// The first input of a process can take longer than any that the queue knows of: a
/// process that was stopped left a lock, and the next one waits for it.
#[test]
fn a_target_that_hangs_often_has_the_time_that_a_first_input_takes() {
    if !clang_runs() {
        eprintln!("skipping: needs clang");
        return;
    }
    let run = "static int held;\n\
               if (!held && open(\"lock\", O_CREAT | O_EXCL, 0600) < 0) usleep(300000);\n\
               held = 1;\n\
               while (data[0] & 1) usleep(1000);\n\
               say(\"ends\\n\");";
    let args = ["--iterations", "60", "--timeout", "500ms"];
    let pass = pass("lock", "", run, &["B2", "D4"], &args, With::Forks);
    let hangs = &pass.summary["hangs"];
    assert_eq!(hangs["confirmed"], 4, "{hangs}");
    // About every sixth input hangs, and every process that follows waits.
    assert!(hangs["observed"].as_u64() < Some(20), "{hangs}");
}

/// To fill the memory takes longer than what an input of the queue takes.
#[test]
fn a_target_that_hangs_often_is_still_seen_to_run_out_of_memory() {
    if !clang_runs() {
        eprintln!("skipping: needs clang");
        return;
    }
    let run = "while (data[0] == 'H') usleep(1000);\n\
               for (int step = 0; data[0] == 'M' && step < 16; step++) {\n\
                   char *volatile more = malloc(16 << 20);\n\
                   memset(more, 1, 16 << 20);\n\
                   usleep(40000);\n\
               }";
    let seeds = ["R1", "H1", "H2", "H3", "H4", "M1"];
    let args = [
        "--iterations",
        "6",
        "--timeout",
        "2s",
        "--rss-limit-mb",
        "128",
    ];
    let pass = pass("fills-late", "", run, &seeds, &args, With::Forks);
    let hangs = &pass.summary["hangs"];
    assert_eq!(hangs["confirmed"], 4, "{hangs}: {}", pass.stderr);
    let rules: Vec<_> = pass.found.iter().map(|(rule, _)| rule.as_str()).collect();
    assert_eq!(rules, ["BHF-209", "BHF-230"], "{hangs}: {}", pass.stderr);
}

/// `--timeout` is for an input. What a process takes to start is no reason to drop a
/// finding whose repetition takes one, nor to call an input that is slow a hang.
#[test]
fn a_target_that_is_slow_to_start_has_its_findings_and_no_hang() {
    if !clang_runs() {
        eprintln!("skipping: needs clang");
        return;
    }
    let args = ["--iterations", "8", "--timeout", "300ms"];
    let run = "if (data[0] == 'A') return past_the_end(data, size);\n\
               if (data[0] == 'B') usleep(400000);";
    let pass = pass(
        "slow-start",
        "usleep(700000);",
        run,
        &SEEDS,
        &args,
        With::Forks,
    );
    assert_eq!(
        pass.found,
        only("BHF-201", "past_the_end"),
        "{}",
        pass.stderr
    );
    let hangs = &pass.summary["hangs"];
    assert_eq!(hangs["confirmed"], 0, "{hangs}: {}", pass.stderr);
    assert_ne!(hangs["observed"], 0, "{hangs}: {}", pass.stderr);
}

/// A process that ends as it starts, once, is not how all of them go: the loop goes
/// on in forks, as it would have.
#[test]
fn a_harness_that_ends_at_its_first_start_is_started_again() {
    if !clang_runs() {
        eprintln!("skipping: needs clang");
        return;
    }
    let start_up = "if (as[0] != 'a' && open(\"began\", O_CREAT | O_EXCL, 0600) >= 0) _exit(1);";
    let args = ["--iterations", "60"];
    let run = "return on_a(size);";
    for (with, started_as) in [(With::Forks, "forks"), (With::Starts, "loop")] {
        let pass = pass("ends-first", start_up, run, &SEEDS, &args, with);
        assert_eq!(
            pass.starts[..2],
            [started_as, started_as],
            "{}",
            pass.stderr
        );
        assert!(
            !pass.stderr.contains("fresh process per input"),
            "{}",
            pass.stderr
        );
        assert!(pass.starts("alone") < 8, "{:?}", pass.starts);
        assert_eq!(
            pass.starts("loop") != 0,
            with == With::Starts,
            "{:?}",
            pass.starts
        );
    }
}

/// What a target prints as it starts is no answer to an input, and one that closes all
/// the descriptors it did not open closes no pipe that the inputs need: its harness
/// takes one start more for that.
#[test]
fn a_start_up_that_prints_or_closes_descriptors_leaves_the_pipes_to_the_inputs() {
    if !clang_runs() {
        eprintln!("skipping: needs clang");
        return;
    }
    let prints = "if (write(1, \"Hello\\n\", 6) != 6) _exit(9);";
    let closes = "for (int fd = 3; fd < 1024; fd++) close(fd);";
    let args = ["--iterations", "200"];
    let run = "if (data[0] == 'A') return past_the_end(data, size);";
    for (name, start_up, starts) in [("prints", prints, 1), ("closes", closes, 2)] {
        for (with, started_as) in [(With::Forks, "forks"), (With::Starts, "loop")] {
            let pass = pass(name, start_up, run, &SEEDS, &args, with);
            let told = format!("{name}: {:?}\n{}", pass.starts, pass.stderr);
            assert_eq!(pass.found, only("BHF-201", "past_the_end"), "{told}");
            assert!(pass.starts(started_as) >= starts, "{told}");
            // One for each that crashed, not one for each input.
            let alone = pass.starts("alone");
            assert!(alone <= pass.starts(started_as) + 8, "{told}");
            assert_eq!(pass.starts("loop") != 0, with == With::Starts, "{told}");
            assert_eq!(pass.summary["execution"]["forkserver"], true, "{told}");
            assert!(pass.summary["hangs"].is_null(), "{told}");
        }
    }
}

/// The harness takes no more than so much of an input (1 MiB), and none of what is
/// left for the size of the next one.
#[test]
fn an_input_longer_than_the_harness_takes_does_not_upset_the_next() {
    if !clang_runs() {
        eprintln!("skipping: needs clang");
        return;
    }
    let long = "A".repeat((3 << 20) + 5);
    let args = ["--iterations", "60", "--max-len", "4000000"];
    let run = "if (size > 1 << 20) return past_the_end(data, size);\n\
               if (data[0] == 'B') exit(3);\n\
               return on_a(size);";
    for with in [With::Forks, With::Starts] {
        let pass = pass("long", "", run, &[&long, "B2", "C3"], &args, with);
        let told = format!("{:?}\n{}", pass.starts, pass.stderr);
        assert_eq!(pass.found, BTreeSet::new(), "{told}");
        assert!(pass.summary["hangs"].is_null(), "{told}");
        let ends = &pass.summary["execution"]["process_ends"];
        assert_eq!(ends["crashed"], 0, "{ends}: {told}");
        if with == With::Forks {
            assert_eq!(ends["died"], 0, "{ends}: {told}");
            assert_eq!(pass.starts("loop"), 0, "{told}");
        }
    }
}

/// The limit is one input's. A target that keeps some of each gets another process
/// before what the others left is held against one.
#[test]
fn what_the_inputs_before_left_is_not_held_against_one() {
    if !clang_runs() {
        eprintln!("skipping: needs clang");
        return;
    }
    let run = "static char *kept;\n\
               char *block = malloc((size_t)8 << 20);\n\
               memset(block, 1, (size_t)8 << 20);\n\
               memcpy(block, &kept, sizeof kept);\n\
               kept = block;";
    let args = ["--iterations", "400", "--rss-limit-mb", "250"];
    let pass = pass("keeps", "", run, &SEEDS, &args, With::Forks);
    assert_eq!(pass.found, BTreeSet::new(), "{}", pass.stderr);
    let ends = &pass.summary["execution"]["process_ends"];
    assert_eq!(ends["died"], 0, "{ends}: {}", pass.stderr);
    assert_eq!(pass.starts("loop"), 0, "{:?}", pass.starts);
}

/// Nor does an input that takes too much memory take it twice, once some have.
#[test]
fn a_target_that_takes_much_memory_often_does_not_take_it_twice_each_time() {
    if !clang_runs() {
        eprintln!("skipping: needs clang");
        return;
    }
    let run = "if (data[0] & 1) {\n\
                   say(\"filled\\n\");\n\
                   size_t much = (size_t)300 << 20;\n\
                   volatile char *block = malloc(much);\n\
                   for (size_t at = 0; at < much; at += 4096) block[at] = 1;\n\
                   usleep(300000);\n\
                   free((void *)block);\n\
               }";
    let args = ["--iterations", "120", "--rss-limit-mb", "150"];
    let pass = pass("fills", "", run, &SEEDS, &args, With::Forks);
    let rules: Vec<_> = pass.found.iter().map(|(rule, _)| rule.as_str()).collect();
    assert_eq!(rules, ["BHF-209"], "{}", pass.stderr);
    let ends = &pass.summary["execution"]["process_ends"];
    let died = ends["died"].as_u64().unwrap() as usize;
    let filled = pass.starts("filled");
    assert!(died > 16 && filled < died + 8, "{filled} {ends}");
}

/// Each way down a recursion ends with another function on top of the stack.
/// Only a few of them are worth a run with symbols.
#[test]
fn a_recursion_is_not_symbolized_for_every_way_through_it() {
    if !clang_runs() {
        eprintln!("skipping: needs clang");
        return;
    }
    let run = "if (data[0] & 1) return nest(data, size, 0);";
    let args = ["--iterations", "400"];
    let pass = pass("recursion", "", run, &SEEDS, &args, With::Forks);
    let rules: BTreeSet<_> = pass.found.iter().map(|(rule, _)| rule.as_str()).collect();
    assert_eq!(rules, BTreeSet::from(["BHF-207"]), "{}", pass.stderr);
    let crashed = &pass.summary["execution"]["process_ends"]["crashed"];
    assert!(crashed.as_u64() > Some(60), "{crashed}");
    let symbolized = pass.starts("alone");
    assert!(
        symbolized < 12,
        "{symbolized} of {crashed}: {:?}",
        pass.found
    );
}

/// An input that takes more than `--rss-limit-mb` is a finding, whoever holds it
/// to the limit.
#[test]
fn an_input_that_outgrows_its_memory_limit_is_a_finding() {
    if !clang_runs() {
        eprintln!("skipping: needs clang");
        return;
    }
    let run = "if (data[0] == 'M') {\n\
                   size_t much = (size_t)400 << 20;\n\
                   volatile char *block = malloc(much);\n\
                   for (size_t at = 0; at < much; at += 4096) block[at] = 1;\n\
                   usleep(300000);\n\
                   free((void *)block);\n\
               }";
    let seeds = ["A1", "M1", "B2", "M2", "C3"];
    let args = ["--iterations", "6", "--rss-limit-mb", "200"];
    let pass = pass("memory", "", run, &seeds, &args, With::Forks);
    let rules: Vec<_> = pass.found.iter().map(|(rule, _)| rule.as_str()).collect();
    assert_eq!(rules, ["BHF-209"], "{}", pass.stderr);
    assert_eq!(pass.starts("loop"), 0, "{:?}", pass.starts);
    assert!(pass.starts("forks") <= 2, "{:?}", pass.starts);
}

/// A target with a thread of its own from the start cannot be forked. It is
/// asked once, and started for the loop from then on.
#[test]
fn a_target_that_cannot_be_forked_is_started_for_the_loop() {
    if !clang_runs() {
        eprintln!("skipping: needs clang");
        return;
    }
    let run = "if (data[size - 1] & 1) return past_the_end(data, size);";
    let start_up = "pthread_t thread; pthread_create(&thread, 0, idle, 0);";
    let args = ["--iterations", "60"];
    let pass = pass("threaded", start_up, run, &SEEDS, &args, With::Forks);
    assert_eq!(pass.found, only("BHF-201", "past_the_end"));
    assert_eq!(pass.starts("forks"), 1, "{:?}", pass.starts);
    assert!(pass.starts("loop") > 3, "{:?}", pass.starts);
    assert_eq!(pass.summary["execution"]["forkserver"], true);
}

/// Two builds of a target that counts its inputs, exits on some and crashes on
/// others hold the same count on every input they are compared on.
#[test]
fn two_builds_stay_in_step_over_exits_and_crashes() {
    if !clang_runs() {
        eprintln!("skipping: needs clang");
        return;
    }
    let run = "if (data[0] == 'A') exit(0);\n\
               if (data[size - 1] == '7') return past_the_end(data, size);\n\
               if (runs % 5 == 4) exit(1);";
    let seeds = ["A1", "B2", "C3", "D4", "E7", "F6"];
    let args = [
        "--iterations",
        "200",
        "--differential-harness",
        "build:second",
    ];
    let pass = pass("in-step", "", run, &seeds, &args, With::Forks);
    let compared = &pass.summary["differential"];
    assert_eq!(compared["divergences"].as_u64(), Some(0), "{compared:#}");
    // Not those that crash the first.
    assert!(compared["executions"].as_u64() >= Some(150), "{compared:#}");
    assert_eq!(pass.starts("loop"), 0, "{:?}", pass.starts);
    // One for each build's persistent process, and the re-runs'.
    assert!(pass.starts("forks") <= 3, "{:?}", pass.starts);
    let expected = only("BHF-201", "past_the_end");
    assert_eq!(pass.found, expected, "{:?}", pass.root.join("work"));
}
