// SPDX-License-Identifier: Apache-2.0

//! The builtin loop makes several inputs ahead of the answers to those before
//! them, and the harness runs them one after another until one shows something.
//! What a pass keeps, reports and counts is of the input that did it, wherever
//! in such a round that one was.
#![cfg(any(target_os = "linux", windows))]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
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

/// What a target uses of the system, by the names both have.
const SYSTEM: &str = if cfg!(windows) {
    "#include <fcntl.h>\n#include <io.h>\n#include <windows.h>\n\
     #define open(path) _open(path, _O_WRONLY | _O_CREAT | _O_APPEND | _O_BINARY, 0600)\n\
     #define look(path) _open(path, _O_RDONLY | _O_BINARY)\n\
     #define read_at(file, to, size, at) (_lseek(file, at, SEEK_SET), _read(file, to, size))\n\
     #define write _write\n\
     #define wait_ms Sleep\n"
} else {
    "#include <fcntl.h>\n#include <unistd.h>\n\
     #define open(path) (open)(path, O_WRONLY | O_CREAT | O_APPEND, 0644)\n\
     #define look(path) (open)(path, O_RDONLY)\n\
     #define read_at pread\n\
     #define wait_ms(ms) usleep((ms) * 1000)\n"
};

/// A target that has a function of its own for each digit an input begins with,
/// and notes for every input of the loop how many were made with it: `run` is what
/// it does beside that, for an input that is not empty.
fn build_into(dir: &Path, rounds: &Path, run: &str) {
    // A `switch` that only adds would be one table and no branch.
    let functions: String = (0..10)
        .map(|digit| {
            format!(
                "__attribute__((noinline)) static void on_{digit}(void) {{ sink += {digit} + 1; }}\n"
            )
        })
        .collect();
    let digits: String = (0..10)
        .map(|digit| format!("case '{digit}': on_{digit}(); break;\n"))
        .collect();
    let source = format!(
        "#include <stddef.h>\n#include <stdint.h>\n#include <stdio.h>\n#include <stdlib.h>\n\
         #include <string.h>\n{SYSTEM}\
         static volatile int sink;\n{functions}\
         __attribute__((no_sanitize(\"coverage\"))) static void note_round(void) {{\n\
             static int log = -1, seen = -1;\n\
             uint32_t made = 0;\n\
             const char *file = getenv(\"BHF_COV_SEEN_SHM\");\n\
             if (!getenv(\"BHF_FRAMED\") || !file) return;\n\
             if (log < 0) log = open(\"{rounds}\");\n\
             if (seen < 0) seen = look(file);\n\
             if (read_at(seen, &made, 4, 20) == 4 && made > 1 && write(log, \"r\", 1) < 0) _exit(9);\n\
         }}\n\
         __attribute__((noinline)) static int past_the_end(const uint8_t *data, size_t size) {{\n\
             volatile uint8_t *copy = malloc(size);\n\
             int past = copy[size + 1];\n\
             free((void *)copy);\n\
             return past + data[0];\n\
         }}\n\
         __attribute__((noinline)) static int spin(void) {{ volatile int on = 1; while (on) {{}} return on; }}\n\
         int bhf_run_one(const uint8_t *data, size_t size) {{\n\
             (void)past_the_end; (void)spin;\n\
             note_round();\n\
             if (size == 0) return 0;\n\
             switch (data[0]) {{\n{digits}default: break;\n}}\n\
             {run}\n\
             return sink;\n\
         }}\n",
        rounds = rounds.display().to_string().replace('\\', "/")
    );
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("target.c"), source).unwrap();
    let driver = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime/bhf_driver.c");
    let compiled = |args: &[&str]| {
        let built = Command::new("clang")
            .current_dir(dir)
            .args(["-O1", "-g"])
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&built.stderr);
        assert!(built.status.success(), "{stderr}");
    };
    compiled(&["-c", "-o", "driver.o", driver.to_str().unwrap()]);
    let main = format!("main{}", std::env::consts::EXE_SUFFIX);
    let mut link = vec![
        "-fsanitize=address",
        "-fsanitize-coverage=inline-8bit-counters,trace-cmp",
        "-D_CRT_SECURE_NO_WARNINGS",
        "-o",
        &main,
        "target.c",
        "driver.o",
    ];
    if cfg!(target_os = "linux") {
        link.push("-Wl,--wrap=_exit,--wrap=_Exit,--wrap=dlclose");
    }
    compiled(&link);
}

struct Pass {
    root: TestDir,
    summary: serde_json::Value,
    /// How many runs were of a round of more than one, as the target saw it.
    in_rounds: usize,
}

impl Pass {
    fn number(&self, field: &str) -> u64 {
        let mut value = &self.summary;
        for part in field.split('.') {
            value = &value[part];
        }
        value
            .as_u64()
            .unwrap_or_else(|| panic!("no {field}: {:#}", self.summary))
    }

    /// The saved queue, by name.
    fn queue(&self) -> BTreeMap<String, Vec<u8>> {
        fs::read_dir(self.root.join("work/corpus/H-LOOP/queue"))
            .unwrap()
            .flatten()
            .map(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                (name, fs::read(entry.path()).unwrap())
            })
            .collect()
    }

    /// The rule of each finding, with the first byte of its input.
    fn found(&self) -> BTreeSet<(String, char)> {
        let Ok(entries) = fs::read_dir(self.root.join("work/results/findings")) else {
            return BTreeSet::new();
        };
        entries
            .flatten()
            .filter_map(|entry| {
                let finding = fs::read(entry.path().join("finding.json")).ok()?;
                let finding: serde_json::Value = serde_json::from_slice(&finding).unwrap();
                let input = fs::read(entry.path().join("input.bin"))
                    .or_else(|_| fs::read(entry.path().join("testcase.bin")))
                    .unwrap_or_else(|_| panic!("no input in {}", entry.path().display()));
                let rule = finding["rule_id"].as_str().unwrap().to_owned();
                Some((rule, char::from(input[0])))
            })
            .collect()
    }
}

/// How a pass runs its inputs.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Inputs {
    /// In rounds, in a fork of a harness that ran none.
    #[cfg(target_os = "linux")]
    InForks,
    /// In rounds, in a harness started for the loop, as on Windows.
    InOneStarted,
    /// One by one.
    ByThemselves,
}

/// Each way there is here.
#[cfg(target_os = "linux")]
const WAYS: &[Inputs] = &[Inputs::InForks, Inputs::InOneStarted, Inputs::ByThemselves];
#[cfg(windows)]
const WAYS: &[Inputs] = &[Inputs::InOneStarted, Inputs::ByThemselves];
/// The one a run uses of itself.
const USUAL: Inputs = WAYS[0];

fn pass(name: &str, run: &str, inputs: Inputs, args: &[&str]) -> Pass {
    let root = TestDir::new(&format!("run-ahead-{name}-{inputs:?}"));
    let work = root.join("work");
    let rounds = root.join("rounds.log");
    build_into(&work.join("harnesses/H-LOOP"), &rounds, run);
    let mut bhf = Command::new(env!("CARGO_BIN_EXE_bhf"));
    #[cfg(windows)]
    support::with_sanitizer_runtime(&mut bhf);
    #[cfg(unix)]
    if args.contains(&"--runtime-oracles") {
        support::configure_runtrace_shim(&mut bhf);
    }
    let output = bhf
        .arg("fuzz")
        .arg(&work)
        .args(["--harness", "H-LOOP", "--engine", "builtin"])
        .args(["--rng-seed", "7", "--sandbox", "none", "--max-len", "16"])
        .args(["--seed-input", "seed"])
        .args(args)
        .env(
            "BHF_RUN_AHEAD",
            if inputs == Inputs::ByThemselves {
                "0"
            } else {
                "1"
            },
        )
        .env(
            "BHF_ZYGOTE",
            if inputs == Inputs::InOneStarted {
                "0"
            } else {
                "1"
            },
        )
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        matches!(output.status.code(), Some(0 | 1)),
        "{:?}\n{stderr}",
        output.status
    );
    let summary = fs::read(work.join("fuzz_runs/H-LOOP-latest.json")).unwrap();
    let in_rounds = fs::read(&rounds).map_or(0, |log| log.len());
    let pass = Pass {
        root,
        summary: serde_json::from_slice(&summary).unwrap(),
        in_rounds,
    };
    // The target cannot tell a run after a round from one in it.
    let run_ahead = pass.number("execution.run_ahead") as usize;
    assert!(run_ahead <= in_rounds, "{run_ahead} of {in_rounds}");
    pass
}

/// What is kept is the input that showed something, not one that was made with
/// it: the queue has one for each digit, and beside those only what differs in
/// something else the target looks at.
#[test]
fn what_is_kept_is_what_showed_something() {
    if !clang_runs() {
        return;
    }
    for &inputs in WAYS {
        let pass = pass("kept", "", inputs, &["--iterations", "30000"]);
        assert_eq!(pass.number("executions"), 30_000);
        let one_by_one = inputs == Inputs::ByThemselves;
        assert_eq!(pass.in_rounds < 20_000, one_by_one, "{}", pass.in_rounds);
        // Each that is kept runs again, and that is no execution of the pass.
        let queued = pass.queue().len() as u64;
        assert!(pass.number("execution.run_again") >= queued - 1);
        let what_for = |purpose| pass.number(&format!("execution.run_again_for.{purpose}"));
        assert!(what_for("stability") >= queued - 1, "{:?}", pass.summary);
        // This target allocates nothing.
        assert_eq!(what_for("memory"), 0, "{:?}", pass.summary);
        let all: u64 = ["comparisons", "stability", "memory", "state"]
            .map(what_for)
            .iter()
            .sum();
        assert_eq!(all, pass.number("execution.run_again"));
        let queue = pass.queue();
        let first: BTreeSet<char> = queue.values().map(|input| char::from(input[0])).collect();
        for digit in '0'..='9' {
            assert!(first.contains(&digit), "{digit}: {queue:?}");
        }
        // The digits, and the seed or what is like it.
        assert!(queue.len() <= 12, "{queue:?}");
    }
}

/// An input is kept for how often it does something, too, and that is read after
/// the round it was in.
#[test]
fn an_input_is_kept_for_how_often_it_does_something() {
    if !clang_runs() {
        return;
    }
    let run = "for (size_t i = 1; i < size; i++) if (data[i] == 'x') on_9();";
    let pass = pass("counts", run, USUAL, &["--iterations", "30000"]);
    assert!(
        pass.number("execution.run_ahead") > 15_000,
        "{:#}",
        pass.summary
    );
    let times: BTreeSet<usize> = pass
        .queue()
        .values()
        .map(|input| input[1..].iter().filter(|byte| **byte == b'x').count())
        .collect();
    for (class, count) in [(1, 1..2), (2, 2..3), (3, 3..4), (4, 4..8), (8, 8..16)] {
        assert!(
            times.iter().any(|times| count.contains(times)),
            "{class}: {times:?}"
        );
    }
}

/// An input that ends the process, or runs for too long, is found out whichever
/// of its round it was, and the others of the round have run too.
#[test]
fn an_input_that_ends_the_process_is_found_out() {
    if !clang_runs() {
        return;
    }
    let run = "if (data[0] == '3') return past_the_end(data, size);\n\
               if (size > 1 && data[0] == '5' && data[1] == '5') spin();\n\
               if (data[0] == '7') exit(0);";
    // A process with AddressSanitizer starts in a tenth of a second on Windows, and
    // hundreds do here.
    let (runs, timeout) = if cfg!(windows) {
        ("1000", "1s")
    } else {
        ("3000", "100ms")
    };
    let args = ["--iterations", runs, "--timeout", timeout];
    for &inputs in WAYS {
        let pass = pass("ends", run, inputs, &args);
        assert_eq!(pass.number("executions").to_string(), runs);
        // Of a harness that is started for the loop, and not forked, all that is
        // known is that it is gone.
        let started = cfg!(windows) || inputs == Inputs::InOneStarted;
        let ends: &[&str] = if started {
            &["died", "timed_out"]
        } else {
            &["crashed", "exited", "timed_out"]
        };
        for how in ends {
            let ends = pass.number(&format!("execution.process_ends.{how}"));
            assert!(ends > 0, "{how}: {:#}", pass.summary);
        }
        let first: BTreeSet<char> = pass
            .queue()
            .values()
            .map(|input| char::from(input[0]))
            .collect();
        assert!(!first.contains(&'3'), "a crash is no queue entry");
        for digit in "012468".chars() {
            assert!(first.contains(&digit), "{digit}: {first:?}");
        }
        let one_by_one = inputs == Inputs::ByThemselves;
        assert_eq!(pass.in_rounds < 100, one_by_one, "{}", pass.in_rounds);
        let found = pass.found();
        let of: BTreeSet<char> = found.iter().map(|(_, input)| *input).collect();
        assert_eq!(of, BTreeSet::from(['3', '5']), "{inputs:?}: {found:?}");
    }
}

/// Windows looks into a process that dies of an exception nobody handles, or of
/// `abort()`, before that is over, which takes a second. The harness is one that it
/// leaves alone, and so are the programs that the harness starts.
#[cfg(windows)]
#[test]
fn an_input_that_ends_the_process_is_not_reported_to_windows() {
    if !clang_runs() {
        return;
    }
    let run = "if (!(GetErrorMode() & SEM_NOGPFAULTERRORBOX)) return past_the_end(data, size);";
    let pass = pass("unreported", run, USUAL, &["--iterations", "200"]);
    assert_eq!(pass.found(), BTreeSet::new());
}

/// An input that takes more memory than it may is the one that is reported: that
/// takes it longer than a round may go on for, so none runs after it.
#[test]
fn an_input_that_takes_too_much_memory_is_found_out() {
    if !clang_runs() {
        return;
    }
    let run = "static char *kept;\n\
               if (data[0] == '4') {\n\
                   kept = malloc(300 << 20);\n\
                   memset(kept, 1, 300 << 20);\n\
                   sink += kept[size];\n\
               }";
    let args = ["--iterations", "600", "--rss-limit-mb", "200"];
    for &inputs in WAYS {
        let pass = pass("memory", run, inputs, &args);
        assert_eq!(pass.number("executions"), 600);
        let ahead = inputs != Inputs::ByThemselves;
        assert_eq!(
            pass.in_rounds > 100,
            ahead,
            "{inputs:?}: {}",
            pass.in_rounds
        );
        let found = pass.found();
        assert_eq!(
            found,
            BTreeSet::from([("BHF-209".to_owned(), '4')]),
            "{inputs:?}"
        );
    }
}

/// What an input has the system do is in the runtime oracles' event log. That is
/// read after a round, and an input that left something there ends its round: the
/// finding is of the one that opened the file it is the name of, and the shell
/// command that is the same each time is of none.
#[cfg(target_os = "linux")]
#[test]
fn an_event_is_of_the_input_that_raised_it() {
    if !clang_runs() {
        return;
    }
    let run = "if (data[0] == '7' && size > 4) {\n\
                   char path[17] = {0};\n\
                   memcpy(path, data, size);\n\
                   int file = look(path);\n\
                   if (file >= 0) close(file);\n\
               }\n\
               if (data[0] == '2' && size > 4) sink += access(\"/etc/of-the-target\", 0);";
    let args = ["--iterations", "30000", "--runtime-oracles", "on"];
    for &inputs in WAYS {
        let pass = pass("events", run, inputs, &args);
        assert_eq!(pass.number("executions"), 30_000);
        let one_by_one = inputs == Inputs::ByThemselves;
        assert_eq!(pass.in_rounds < 15_000, one_by_one, "{}", pass.in_rounds);
        let mut found = pass.found();
        // `note_round` makes its log in a directory that others can write to.
        found.retain(|(rule, _)| rule != "BHF-417");
        assert_eq!(
            found,
            BTreeSet::from([("BHF-405".to_owned(), '7')]),
            "{inputs:?}"
        );
    }
}

/// A pass of `bhf auto` writes what the target compares with into the log that the
/// oracles' events are in, and runs its inputs in rounds all the same.
#[test]
fn a_sweep_runs_its_inputs_in_rounds() {
    if !clang_runs() {
        return;
    }
    let root = TestDir::new("run-ahead-sweep");
    let (tree, work) = (root.join("tree"), root.join("work"));
    fs::create_dir_all(&tree).unwrap();
    fs::write(
        tree.join("words.c"),
        "#include <stddef.h>\n#include <stdint.h>\n\
         int count_words(const uint8_t *data, size_t size) {\n\
             int words = 0;\n\
             for (size_t i = 0; i < size; i++)\n\
                 if (data[i] != ' ' && (i == 0 || data[i - 1] == ' ')) words++;\n\
             return words;\n\
         }\n",
    )
    .unwrap();
    let mut bhf = Command::new(env!("CARGO_BIN_EXE_bhf"));
    support::with_sanitizer_runtime(&mut bhf);
    #[cfg(unix)]
    support::configure_runtrace_shim(&mut bhf);
    let output = bhf
        .arg("auto")
        .arg(&tree)
        .arg("--work-dir")
        .arg(&work)
        .args(["--per-target-time", "4"])
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stderr);
    let passes: Vec<serde_json::Value> = fs::read_dir(work.join("fuzz_runs"))
        .unwrap_or_else(|error| panic!("{error}: {said}"))
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .ends_with("-latest.json")
        })
        .map(|entry| serde_json::from_slice(&fs::read(entry.path()).unwrap()).unwrap())
        .collect();
    assert_eq!(passes.len(), 1, "{said}");
    let ahead = passes[0]["execution"]["run_ahead"].as_u64();
    assert!(ahead.is_some_and(|runs| runs > 0), "{:#}", passes[0]);
}

/// A pass of so many executions is the same each time for the same `--rng-seed`,
/// though the harness answers sooner when the inputs of a round take long, and so
/// never at the same place.
#[test]
fn a_pass_does_not_depend_on_how_long_its_rounds_take() {
    if !clang_runs() {
        return;
    }
    let run = "if (size > 6 && data[6] % 8 == 1) wait_ms(2);\n\
               for (size_t i = 0; i + 1 < size; i++)\n\
                   if (data[i] == 'a' + (int)i && data[i + 1] == 'b' + (int)i) sink++;";
    let slow = pass("same", run, USUAL, &["--iterations", "6000"]);
    let again = pass("same-again", run, USUAL, &["--iterations", "6000"]);
    assert!(slow.in_rounds > 3_000, "{}", slow.in_rounds);
    assert_eq!(slow.queue(), again.queue());
    assert_eq!(slow.number("corpus_new"), again.number("corpus_new"));
}
