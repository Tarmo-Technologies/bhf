// SPDX-License-Identifier: Apache-2.0
//! The event log of a long persistent run. A harness writes some thousand
//! times what the log may hold, so most executions leave no trace in it. What
//! an execution does leave must be whole, or a close that is missing reads as
//! a descriptor leak; and a sink the target reaches for the first time after
//! hours must still be there.

#![cfg(target_os = "linux")]

use serde_json::Value;
use std::path::PathBuf;

mod support;
use support::Probe;

const MIB: u64 = 1024 * 1024;
/// The most events of a log bhf is certain to read.
const PARSED_BYTES: u64 = 16 * MIB;

/// Each execution opens a file, reads a setting eight times (some 2 KiB of
/// events) and closes the file; the last one may open another file between.
/// `fork` runs each input in a child of its own, as a desocketed server does.
/// So does `clone`, as bhf's driver does it: from a process that has done the
/// target's start-up and runs no input, and without what is registered to run
/// at a fork. Its executions write 50 KiB each.
const PROBE: &str = r#"
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
extern void bhf_shim_set_fuzz_input(const uint8_t *, size_t) __attribute__((weak));

static char setting[201];
static volatile int found;

static void input(const char *text) {
    bhf_shim_set_fuzz_input((const uint8_t *)text, strlen(text));
}

static void touch(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd >= 0) close(fd);
}

static void execution(const char *file, long settings, const char *sink) {
    int fd;
    input("an input");
    fd = open(file, O_RDONLY);
    for (long i = 0; i < settings; i++) found += getenv(setting) != NULL;
    if (sink) touch(sink);
    close(fd);
}

/* A path the input does not hold: untainted. Then one it does. */
static void taint(void) {
    char path[64];
    for (int i = 0; i < 100; i++) {
        input("an input");
        snprintf(path, sizeof path, "/bhf-probe/fixed/%d", i);
        touch(path);
    }
    input("has /bhf-probe/fixed/99 in it");
    touch("/bhf-probe/fixed/99");
    input("has /bhf-probe/from-the-input in it");
    touch("/bhf-probe/from-the-input");
    input("an input");
    touch("/bhf-probe/from-the-input");
}

/* A name from the input in a fixed directory: opened, then deleted. */
static void delete(long n) {
    char name[32], path[64];
    for (long i = 0; i < n; i++) {
        snprintf(name, sizeof name, "name-%ld", i);
        snprintf(path, sizeof path, "/bhf-probe/uploads/%s", name);
        input(name);
        touch(path);
        unlink(path);
    }
}

/* The same four sinks in every execution. */
static void four(void) {
    const char *path = "/bhf-probe/fixed";
    input("an input");
    unlink(path);
    rmdir(path);
    found += truncate(path, 1);
    found += chmod(path, 0777);
}

/* A name from every input is one more variable that is read. */
static void variables(long n) {
    char name[32];
    for (long i = 0; i < n; i++) {
        snprintf(name, sizeof name, "OPTION_%ld", i);
        input(name);
        found += getenv(name) != NULL;
    }
    input("an input");
    found += getenv("DB_PASSWORD") != NULL;
}

int main(int argc, char **argv) {
    const char *how = argv[1], *file = argv[2], *sink = argc > 4 ? argv[4] : NULL;
    long n = atol(argv[3]);
    memset(setting, 'S', sizeof setting - 1);
    if (!strcmp(how, "loop"))
        for (long i = 0; i < n; i++) execution(file, 8, i == n - 1 ? sink : NULL);
    if (!strcmp(how, "clone")) touch("/bhf-probe/start-up");
    if (!strcmp(how, "fork") || !strcmp(how, "clone"))
        for (long i = 0; i < n; i++) {
            int cloned = how[0] == 'c';
            pid_t child = cloned ? syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0) : fork();
            if (child == 0) {
                execution(file, cloned ? 230 : 8, i == n - 1 ? sink : NULL);
                _exit(0);
            }
            waitpid(child, NULL, 0);
        }
    if (!strcmp(how, "large")) execution(file, n, sink);
    if (!strcmp(how, "leak")) {
        /* The first execution closes the file the last ones leave open. */
        for (long i = 0; i < n; i++) execution(file, 8, i == 0 ? sink : NULL);
        for (long i = 0; i < 200; i++) {
            input("an input");
            found += open(sink, O_RDONLY) >= 0;
        }
    }
    if (!strcmp(how, "taint")) taint();
    if (!strcmp(how, "delete")) delete(n);
    if (!strcmp(how, "four")) for (long i = 0; i < n; i++) four();
    if (!strcmp(how, "variables")) variables(n);
    return 0;
}
"#;

struct LongRun {
    probe: Probe,
    file: PathBuf,
    log: PathBuf,
}

impl LongRun {
    fn new() -> Option<Self> {
        let probe = Probe::compile(PROBE)?;
        // Beside the log everything is bhf's own and leaves no event.
        let logs = probe.path("log");
        std::fs::create_dir(&logs).unwrap();
        let file = probe.path("settings.conf");
        std::fs::write(&file, "x").unwrap();
        Some(Self {
            log: logs.join("runtrace.jsonl"),
            file,
            probe,
        })
    }

    fn run(&self, how: &str, n: u32, sink: Option<&str>) {
        let mut command = self.probe.command(&self.log);
        command.arg(how).arg(&self.file).arg(n.to_string());
        command.args(sink);
        let status = command.status().unwrap();
        assert!(status.success(), "{how} {n}: {status}");
    }

    /// As many executions as fill the log past the point from which it keeps
    /// only some.
    fn fill(&self) {
        self.run("loop", 6_000, None);
    }

    /// Begin with a log of `bytes`, the marker and then `line` again and again,
    /// which is a JSON object of one string.
    fn fill_with(&self, line: &str, bytes: u64) {
        let marker = "{\"e\":\"shim_loaded\"}\n";
        let rest = bytes as usize - marker.len();
        // The last one is longer, for all to be that many bytes.
        let (lines, missing) = (rest / line.len(), rest % line.len());
        let last = line.replacen(":\"", &format!(":\"{}", "x".repeat(missing)), 1);
        let log = [marker, &line.repeat(lines - 1), &last].concat();
        assert_eq!(log.len() as u64, bytes);
        std::fs::write(&self.log, log).unwrap();
        let _ = std::fs::remove_file(self.log.with_extension("jsonl.seen"));
    }

    fn len(&self) -> u64 {
        std::fs::metadata(&self.log).unwrap().len()
    }

    /// Every line of the log, each of which must be one JSON object.
    fn events(&self) -> Vec<Value> {
        self.events_behind(0)
    }

    /// Those from an offset on.
    fn events_behind(&self, offset: u64) -> Vec<Value> {
        let text = std::fs::read_to_string(&self.log).unwrap();
        let text = &text[offset as usize..];
        assert!(text.ends_with('\n'), "the log ends inside a line");
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}")))
            .collect()
    }
}

fn kind(event: &Value) -> &str {
    event["e"].as_str().unwrap()
}

fn has_path(events: &[Value], path: &str) -> bool {
    events.iter().any(|event| event["p"] == path)
}

/// The paths whose descriptor the log leaves open, read as bhf's leak oracle
/// reads them: a `log_cut` says the execution's later events are not there.
fn left_open(events: &[Value]) -> Vec<String> {
    let mut open = std::collections::BTreeMap::new();
    let mut leaked = Vec::new();
    for event in events {
        match kind(event) {
            "open" if event["r"].as_i64() >= Some(0) => {
                let path = event["p"].as_str().unwrap().to_owned();
                leaked.extend(open.insert(event["d"].as_i64(), path));
            }
            "close" => {
                open.remove(&event["d"].as_i64());
            }
            "log_cut" => open.clear(),
            _ => {}
        }
    }
    leaked.extend(open.into_values());
    leaked
}

/// Each run of eight settings, which an execution cut short would not have.
fn assert_whole(events: &[Value]) {
    let mut settings = 0;
    for event in events {
        match kind(event) {
            "getenv" => settings += 1,
            "open" if settings > 0 && event["r"].as_i64() >= Some(0) => {
                panic!("an execution begins inside another")
            }
            "close" => {
                assert_eq!(settings, 8, "an execution is not whole");
                settings = 0;
            }
            _ => {}
        }
    }
    assert_eq!(settings, 0, "the last execution is not whole");
    assert_eq!(left_open(events), Vec::<String>::new());
}

/// A path no other execution opens, with a `..` as an oracle looks for.
fn sink(name: &str) -> String {
    format!("/bhf-probe/{name}/../sink")
}

#[test]
fn a_sink_reached_late_in_a_long_run_is_logged_and_every_execution_is_whole() {
    let Some(run) = LongRun::new() else { return };
    let late = sink("late");
    run.run("loop", 20_000, Some(&late));
    assert!(run.len() <= PARSED_BYTES, "{} bytes", run.len());
    let events = run.events();
    assert_whole(&events);
    assert!(has_path(&events, &late), "the late sink is not in the log");
}

/// A harness that crashes often starts often. What earlier processes logged
/// is known to the next one, so it does not log it again.
#[test]
fn a_restarted_harness_logs_only_what_no_earlier_process_logged() {
    let Some(run) = LongRun::new() else { return };
    run.fill();
    let filled = run.len();
    for _ in 0..100 {
        run.run("loop", 1, None);
    }
    let grown = run.len() - filled;
    assert!(grown < 20_000, "100 known executions added {grown} bytes");
    let late = sink("after-restarts");
    run.run("loop", 1, Some(&late));
    let events = run.events();
    assert_whole(&events);
    assert!(has_path(&events, &late), "the late sink is not in the log");
}

#[test]
fn inputs_run_in_forked_children_share_what_was_logged() {
    let Some(run) = LongRun::new() else { return };
    run.fill();
    let filled = run.len();
    let late = sink("in-a-child");
    run.run("fork", 300, Some(&late));
    let grown = run.len() - filled;
    assert!(grown < 40_000, "300 known executions added {grown} bytes");
    let events = run.events();
    assert_whole(&events);
    assert!(has_path(&events, &late), "the late sink is not in the log");
}

/// The process that forks them has seen an empty log, and none of them writes
/// so much itself that it would look at the size again.
#[test]
fn processes_forked_one_after_another_do_not_outgrow_the_log() {
    let Some(run) = LongRun::new() else { return };
    let late = sink("in-the-last");
    run.run("clone", 600, Some(&late));
    assert!(run.len() <= PARSED_BYTES, "{} bytes", run.len());
    let events = run.events();
    assert_eq!(left_open(&events), Vec::<String>::new());
    assert!(has_path(&events, &late), "the late sink is not in the log");
}

/// A leak is seen only in the execution that has it, whose events may all be
/// known: some known executions are logged as well.
#[test]
fn a_leak_that_starts_late_is_logged() {
    let Some(run) = LongRun::new() else { return };
    let file = run.probe.path("left-open.conf");
    std::fs::write(&file, "x").unwrap();
    let file = file.to_str().unwrap();
    run.run("leak", 12_000, Some(file));
    let mut open = left_open(&run.events());
    open.dedup();
    assert_eq!(open, [file]);
}

/// A value the target also uses without the input holding it is a constant
/// the input happens to repeat. The log leaves most executions out by now, so
/// the shim itself has to remember that it saw the value untainted.
#[test]
fn a_value_seen_untainted_is_not_logged_as_tainted_later() {
    let Some(run) = LongRun::new() else { return };
    run.fill();
    run.run("taint", 0, None);
    let events = run.events();
    let taints = |path: &str| -> Vec<bool> {
        let of_path = events.iter().filter(|event| event["p"] == path);
        of_path.map(|event| event["u"] == 1).collect()
    };
    assert!(
        !taints("/bhf-probe/fixed/99").contains(&true),
        "seen untainted, then logged as tainted"
    );
    assert_eq!(
        taints("/bhf-probe/from-the-input"),
        [true, false],
        "tainted first, then not: bhf has to see both"
    );
}

/// One execution can write more than the log holds. Its end is missing, which
/// the log says, and the next new sink still fits.
#[test]
fn an_execution_larger_than_the_log_is_marked_as_cut() {
    let Some(run) = LongRun::new() else { return };
    run.run("large", 90_000, None);
    let late = sink("after-the-cut");
    run.run("loop", 1, Some(&late));
    assert!(run.len() <= PARSED_BYTES, "{} bytes", run.len());
    let events = run.events();
    assert!(events.iter().any(|event| kind(event) == "log_cut"));
    assert_eq!(left_open(&events), Vec::<String>::new());
    assert!(has_path(&events, &late), "the late sink is not in the log");
}

/// Comparisons only have the first half of the log, also inside an execution
/// that goes on when that is full. The probe compares its first argument with
/// one mode after another, the last ones behind the large execution.
#[test]
fn comparisons_stop_when_an_execution_fills_their_share_of_the_log() {
    let Some(run) = LongRun::new() else { return };
    let mut command = run.probe.command(&run.log);
    command.env("BHF_CMPLOG", "1");
    command.arg("large").arg(&run.file).arg("50000");
    let status = command.status().unwrap();
    assert!(status.success(), "{status}");
    let events = run.events();
    let compared_with = |mode: &str| {
        let hex: String = mode.bytes().map(|byte| format!("{byte:02x}")).collect();
        events.iter().any(|event| event["b"] == hex.as_str())
    };
    assert!(compared_with("large"), "before the large execution");
    assert!(!compared_with("taint"), "behind it");
}

/// A target opens a file and then deletes it, by a path that only ends with
/// bytes of the input. The open asks whether the input holds the whole path,
/// and the deletion whether it holds a part.
#[test]
fn a_path_is_tainted_where_it_is_deleted_though_not_where_it_is_opened() {
    let Some(run) = LongRun::new() else { return };
    run.fill();
    run.run("delete", 10, None);
    let events = run.events();
    let tainted = |of_kind: &str| -> Vec<bool> {
        let events = events.iter().filter(|event| kind(event) == of_kind);
        events.map(|event| event["u"] == 1).collect()
    };
    assert_eq!(tainted("fs_destroy"), [true; 10]);
}

/// bhf's C and C++ driver writes its comparisons to the same file, a megabyte
/// in every process. bhf does not count them when it reads the log.
#[test]
fn comparisons_of_the_driver_take_no_room_from_the_events() {
    let Some(run) = LongRun::new() else { return };
    let comparisons = 20 * MIB;
    let comparison = "{\"e\":\"cmplog\",\"k\":\"memcmp\",\"a\":\"616263\",\"b\":\"\"}\n";
    run.fill_with(comparison, comparisons);
    let late = sink("behind-comparisons");
    run.run("loop", 1, Some(&late));
    let events = run.events_behind(comparisons);
    assert!(has_path(&events, &late), "the late sink is not in the log");
    // The events themselves stay within what bhf reads of them.
    let last = sink("last");
    run.run("loop", 20_000, Some(&last));
    let bytes = run.len() - comparisons;
    assert!(bytes <= PARSED_BYTES, "{bytes} bytes of events");
    let events = run.events_behind(comparisons);
    assert_whole(&events);
    assert!(has_path(&events, &last), "the last sink is not in the log");
}

/// Wherever in an execution the log has no more room for whole ones, each of
/// its events is logged in the end.
#[test]
fn an_event_that_no_longer_fits_an_execution_is_logged_by_itself() {
    let Some(run) = LongRun::new() else { return };
    for room in (0..400).step_by(20) {
        let filled = 14 * MIB - room;
        run.fill_with("{\"e\":\"getenv\",\"n\":\"FILLER\",\"r\":null}\n", filled);
        run.run("four", 300, None);
        let events = run.events_behind(filled);
        for api in ["unlink", "rmdir", "truncate"] {
            let logged = events.iter().any(|event| event["a"] == api);
            assert!(logged, "no {api} in a log with room for {room} bytes");
        }
        let modes = events.iter().any(|event| kind(event) == "insecure_chmod");
        assert!(modes, "no chmod in a log with room for {room} bytes");
    }
}

/// Of the many variables a target reads only some are in the log, and a name
/// that tells of a secret is not one of the many.
#[test]
fn a_secret_read_late_is_logged() {
    let Some(run) = LongRun::new() else { return };
    run.fill();
    run.run("variables", 300, None);
    let events = run.events();
    let read = |name: &str| events.iter().any(|event| event["n"] == name);
    assert!(read("OPTION_0"), "the first one");
    assert!(!read("OPTION_299"), "one of too many");
    assert!(read("DB_PASSWORD"), "a secret");
}
