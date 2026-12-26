// SPDX-License-Identifier: Apache-2.0

//! The builtin loop runs its inputs in one process, one after another, and some
//! targets keep state from each. One that an input leaves where it does nothing
//! with the others any more, as a receiver in its fault state, is given another
//! process, and one that does the same each time keeps its own.
#![cfg(any(target_os = "linux", windows))]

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

/// A target that takes frames: `first` is what it does with one before it looks
/// at it. Each byte of one that begins with an S has to go with those before it,
/// which no single comparison gives away, and each that does has a function of its
/// own. It notes every process that runs input after input.
fn build_into(dir: &Path, processes: &Path, first: &str) {
    let steps: String = (0..12)
        .map(|n| {
            format!("__attribute__((noinline)) static void step_{n}(void) {{ sink += {n} + 1; }}\n")
        })
        .collect();
    let table: String = (0..12).map(|n| format!("step_{n}, ")).collect();
    let source = format!(
        "#include <stddef.h>\n#include <stdint.h>\n#include <stdio.h>\n#include <stdlib.h>\n\
         #include <string.h>\n#include <assert.h>\n\
         #ifndef _WIN32\n#include <sys/mman.h>\n#include <unistd.h>\n#endif\n\
         static volatile int sink;\n{steps}\
         __attribute__((no_sanitize(\"coverage\"))) static void note_process(void) {{\n\
             static int noted;\n\
             FILE *log;\n\
             if (noted || !getenv(\"BHF_FRAMED\")) return;\n\
             noted = 1;\n\
             log = fopen(\"{processes}\", \"ab\");\n\
             if (!log || fputc('p', log) == EOF || fclose(log)) abort();\n\
         }}\n\
         __attribute__((noinline)) static int take(const uint8_t *data, size_t size) {{\n\
             static void (*const step[])(void) = {{{table}}};\n\
             uint8_t sum = 7;\n\
             if (data[0] != 'S') return 0;\n\
             for (size_t i = 1; i < size && i <= 12; i++) {{\n\
                 sum = (uint8_t)((sum * 31) ^ data[i - 1]);\n\
                 if ((data[i] & 0x0f) != (sum & 0x0f)) return 0;\n\
                 step[i - 1]();\n\
             }}\n\
             return 1;\n\
         }}\n\
         int bhf_run_one(const uint8_t *data, size_t size) {{\n\
             note_process();\n\
             if (size == 0) return 0;\n\
             {first}\n\
             return take(data, size);\n\
         }}\n",
        processes = processes.display().to_string().replace('\\', "/")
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
    compiled(&[
        "-fsanitize=address",
        "-fsanitize-coverage=inline-8bit-counters,trace-cmp",
        "-o",
        &format!("main{}", std::env::consts::EXE_SUFFIX),
        "target.c",
        "driver.o",
        #[cfg(target_os = "linux")]
        "-Wl,--wrap=_exit,--wrap=_Exit,--wrap=dlclose",
    ]);
}

struct Pass {
    summary: serde_json::Value,
    stderr: String,
    /// How many processes ran input after input.
    processes: usize,
    /// The inputs it saved.
    queue: Vec<Vec<u8>>,
}

impl Pass {
    fn edges(&self) -> u64 {
        self.summary["coverage"]["edges"].as_u64().unwrap()
    }

    fn stuck(&self) -> u64 {
        self.summary["stability"]["stuck"]["processes"]
            .as_u64()
            .unwrap_or(0)
    }

    fn renewed(&self) -> u64 {
        self.summary["execution"]["renewed"]
            .as_u64()
            .unwrap_or_else(|| panic!("{:#}", self.summary))
    }
}

/// A pass over the target that does `first`; its processes are forks of a harness
/// that ran nothing, or each is started, as on other systems.
fn pass(name: &str, first: &str, forks: bool, args: &[&str]) -> Pass {
    let root = TestDir::new(&format!("state-between-{name}-{forks}"));
    let work = root.join("work");
    let processes = root.join("processes.log");
    build_into(&work.join("harnesses/H-STATE"), &processes, first);
    let output = Command::new(env!("CARGO_BIN_EXE_bhf"))
        .arg("fuzz")
        .arg(&work)
        .args(["--harness", "H-STATE", "--engine", "builtin"])
        .args(["--rng-seed", "3", "--sandbox", "none", "--max-len", "32"])
        .args(["--seed-input", "Sxxxxxxxxxxxxx"])
        .args(args)
        .env("BHF_ZYGOTE", if forks { "1" } else { "0" })
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    let summary = fs::read(work.join("fuzz_runs/H-STATE-latest.json")).unwrap();
    Pass {
        summary: serde_json::from_slice(&summary).unwrap(),
        stderr,
        processes: fs::read(&processes).map_or(0, |log| log.len()),
        queue: support::saved_queue(&work, "H-STATE"),
    }
}

/// One frame in sixteen, by its first byte, is a fault, and the target does not
/// come out of that state.
const FAULTS: &str = "static int fault; if (fault) return -1;\n\
                      if ((data[0] & 0xf0) == 0xf0) { fault = 1; return -1; }";

/// A target that is left in its fault state by one input after another is fuzzed
/// all the same: what a run finds is about what it finds in the target without
/// that state, and the run says so.
#[test]
fn a_target_that_is_stuck_after_some_input_goes_on_in_another_process() {
    if !clang_runs() {
        return;
    }
    for (forks, executions) in [(true, "60000"), (false, "30000")] {
        if forks && cfg!(windows) {
            continue;
        }
        let args = ["--iterations", executions];
        let without = pass("no-fault", "", forks, &args);
        let with = pass("fault", FAULTS, forks, &args);
        assert_eq!(without.stuck(), 0, "{:#}", without.summary);
        assert!(without.edges() > 20, "{:#}", without.summary);
        assert!(
            with.edges() + 4 >= without.edges(),
            "{} of {} edges: {:#}",
            with.edges(),
            without.edges(),
            with.summary
        );
        assert!(with.stuck() > 10, "{:#}", with.summary);
        assert_eq!(with.renewed(), with.stuck(), "{:#}", with.summary);
        assert!(with.processes > with.stuck() as usize, "{}", with.processes);
        assert!(
            with.stderr.contains("did not come out of"),
            "{}",
            with.stderr
        );
        assert!(
            !without.stderr.contains("did not come out of"),
            "{}",
            without.stderr
        );
    }
}

/// A target that does something once in its process's life, one that remembers
/// what it was given, and one that does something else each time, by chance, are
/// none that is stuck.
#[test]
fn a_target_that_does_as_a_new_one_would_keeps_its_process() {
    if !clang_runs() {
        return;
    }
    let once = "static int ready; if (!ready) { ready = 1; sink++; step_11(); }";
    let remembers = "static uint8_t last[32]; static size_t held;\n\
                     if (held == size && !memcmp(last, data, size)) return sink++;\n\
                     if (size <= 32) { memcpy(last, data, size); held = size; }";
    let by_chance = "static uint32_t state = 1; int n;\n\
                     for (n = 0; n < 12; n++) {\n\
                         state = state * 1103515245u + 12345u;\n\
                         if (state >> 30 & 1) step_0(); else step_1();\n\
                         if (state >> 29 & 1) switch (n) {\n\
                         case 0: step_2(); break; case 1: step_3(); break; case 2: step_4(); break;\n\
                         case 3: step_5(); break; case 4: step_6(); break; default: step_7(); }\n\
                     }";
    for (name, first) in [
        ("plain", ""),
        ("once", once),
        ("remembers", remembers),
        ("by-chance", by_chance),
    ] {
        let pass = pass(name, first, true, &["--iterations", "60000"]);
        assert_eq!(pass.stuck(), 0, "{name}: {:#}", pass.summary);
        assert_eq!(pass.renewed(), 0, "{name}: {:#}", pass.summary);
        assert_eq!(pass.processes, 1, "{name}: {:#}", pass.summary);
    }
}

/// Nor is one with an assertion that some input fails, which ends the process it is in:
/// each time that input runs again to see how the target does, for one. How it ended is
/// known of a fork; of a process that was started, only that it did.
#[test]
fn a_target_that_fails_an_assertion_is_not_stuck() {
    if !clang_runs() {
        return;
    }
    let asserts = "if (size > 4 && data[0] == 'S') {\n\
                       uint8_t sum = 0;\n\
                       for (size_t i = 1; i < size; i++) sum += data[i];\n\
                       if ((sum & 0x3f) == 0x15) { step_2(); step_3(); assert(size < 4); }\n\
                   }";
    for (forks, executions, end) in [(true, "150000", "exited"), (false, "20000", "died")] {
        if forks && cfg!(windows) {
            continue;
        }
        let pass = pass("asserts", asserts, forks, &["--iterations", executions]);
        let ended = pass.summary["execution"]["process_ends"][end].as_u64();
        assert!(ended > Some(16), "{:#}", pass.summary);
        assert_eq!(pass.stuck(), 0, "{:#}", pass.summary);
        assert_eq!(pass.renewed(), 0, "{:#}", pass.summary);
        assert!(
            !pass.stderr.contains("did not come out of"),
            "{}",
            pass.stderr
        );
    }
}

/// An input that takes the target from one state to the next, as one that logs in, does
/// something else when it runs again. It is kept all the same, with the comparisons it
/// comes to then: only it gets a target there.
#[test]
fn an_input_that_changes_the_state_is_kept() {
    if !clang_runs() {
        return;
    }
    let session = "static int state;\n\
                   if (size >= 4) {\n\
                       if (state == 0 && !memcmp(data, \"LOGI\", 4)) { state = 1; return 1; }\n\
                       if (state == 1 && !memcmp(data, \"OPEN\", 4)) { state = 2; return 2; }\n\
                       if (state == 2 && !memcmp(data, \"DATA\", 4)) { step_11(); return 3; }\n\
                   }";
    for forks in [true, false] {
        if forks && cfg!(windows) {
            continue;
        }
        let pass = pass("session", session, forks, &["--iterations", "60000"]);
        for command in ["LOGI", "OPEN", "DATA"] {
            let kept = |input: &Vec<u8>| input.starts_with(command.as_bytes());
            let told = format!("{command}: {:?}\n{:#}", pass.queue, pass.summary);
            assert!(pass.queue.iter().any(kept), "{told}");
        }
    }
}

/// A run of so many inputs does the same each time, however long they take: what it
/// makes of a target that keeps state has nothing to do with the clock.
#[cfg(target_os = "linux")]
#[test]
fn a_run_of_so_many_inputs_can_be_repeated() {
    if !clang_runs() {
        return;
    }
    let rolls = "static unsigned state;\n\
                 state = (state * 31 + data[0]) & 15;\n\
                 if (data[0] & 1) usleep(1000);\n\
                 switch (state) {\n\
                 case 1: step_1(); break; case 2: step_2(); break; case 3: step_3(); break;\n\
                 case 4: step_4(); break; case 5: step_5(); break; case 6: step_6(); break;\n\
                 case 7: step_7(); break; case 8: step_8(); break; case 9: step_9(); break;\n\
                 }";
    let runs: Vec<_> = std::thread::scope(|scope| {
        let run = |n: usize| {
            scope.spawn(move || {
                let mut pass = pass(
                    &format!("rolls-{n}"),
                    rolls,
                    true,
                    &["--iterations", "5000"],
                );
                pass.queue.sort();
                (
                    pass.queue.clone(),
                    pass.edges(),
                    pass.renewed(),
                    pass.stuck(),
                )
            })
        };
        let runs = [run(0), run(1), run(2), run(3)];
        runs.map(|run| run.join().unwrap()).into()
    });
    assert!(runs.windows(2).all(|two| two[0] == two[1]), "{runs:?}");
}

/// Nor is one stuck that some input brings back: a mode that is switched on and
/// off again. Another process for each time it is on would cost far more than
/// the inputs that it runs in the meantime.
#[test]
fn a_target_that_comes_back_by_itself_keeps_its_process() {
    if !clang_runs() {
        return;
    }
    for one_in in [8, 64] {
        let mode = format!(
            "static int other; unsigned all = 0; size_t at;\n\
             for (at = 0; at < size; at++) all = all * 33 + data[at];\n\
             if ((all >> 7) % {one_in} == 3) {{ other = !other; return 0; }}\n\
             if (other) {{ step_11(); return 0; }}"
        );
        let name = format!("mode-{one_in}");
        let pass = pass(&name, &mode, true, &["--iterations", "60000"]);
        assert!(pass.edges() > 10, "{:#}", pass.summary);
        assert!(pass.renewed() < 100, "{one_in}: {:#}", pass.summary);
    }
}

/// What the target keeps is bounded by time as well, in a run that has one: a
/// table that fills up, or a thread left behind by each input, is gone with its
/// process. A run of so many executions does the same each time. (Where bhf has to
/// start a harness for that, it takes a hundred seconds and more to come to it.)
#[cfg(target_os = "linux")]
#[test]
fn a_process_is_replaced_after_a_while() {
    if !clang_runs() {
        return;
    }
    let timed = pass("timed", "", true, &["--time", "12s"]);
    assert_eq!(timed.renewed(), 1, "{:#}", timed.summary);
    assert_eq!(timed.stuck(), 0, "{:#}", timed.summary);
    assert_eq!(timed.processes, 2);
}

/// A harness that is started and not forked: another process takes over from one
/// that has grown by much, before it has had its time.
#[cfg(target_os = "linux")]
#[test]
fn a_started_process_that_has_grown_makes_way() {
    if !clang_runs() {
        return;
    }
    // Once it has run for a while, so that what it takes at first is known.
    let grows = "static unsigned ran;\n\
                 if (++ran == 20000 &&\n\
                     mmap(NULL, 600u << 20, PROT_READ | PROT_WRITE,\n\
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0) == MAP_FAILED)\n\
                     return -1;";
    let pass = pass("grows", grows, false, &["--time", "9s"]);
    assert!(pass.renewed() > 0, "{:#}", pass.summary);
    assert_eq!(pass.stuck(), 0, "{:#}", pass.summary);
    assert_eq!(pass.processes as u64, pass.renewed() + 1);
}
