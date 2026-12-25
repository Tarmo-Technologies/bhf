// SPDX-License-Identifier: Apache-2.0
//! What a sink's argument is compared with while other threads of the target
//! use the current input too, and in a child forked meanwhile. An argument
//! that is wrongly called untainted once is never reported afterwards.

#![cfg(target_os = "linux")]

use serde_json::Value;

mod support;
use support::Probe;

/// Opens a path, which is also its input, for each of 500 inputs, in a child
/// each if its argument says so, while three threads read the input all the
/// time. A child that has to wait for one of them would do so forever.
const PROBE: &str = r#"
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
extern void bhf_shim_set_fuzz_input(const uint8_t *, size_t) __attribute__((weak));
extern uint64_t bhf_shim_fuzz_stub_value(const char *) __attribute__((weak));

static void *use_input(void *unused) {
    for (;;) bhf_shim_fuzz_stub_value("sensor");
    return unused;
}

static void execution(int n) {
    char path[32];
    int size = snprintf(path, sizeof path, "/bhf-probe/%04d", n);
    bhf_shim_set_fuzz_input((const uint8_t *)path, size);
    close(open(path, O_RDONLY));
}

static int in_child(int n) {
    int status;
    pid_t child = fork();
    if (child == 0) {
        alarm(20);
        execution(n);
        _exit(0);
    }
    return waitpid(child, &status, 0) == child && status == 0;
}

int main(int argc, char **argv) {
    for (int i = 0; i < 3; i++) {
        pthread_t thread;
        pthread_create(&thread, NULL, use_input, NULL);
    }
    for (int n = 0; n < 500; n++) {
        if (!strcmp(argv[argc - 1], "fork")) {
            if (!in_child(n)) return 1;
        } else {
            execution(n);
        }
    }
    return 0;
}
"#;

/// The paths the probe opened that no event says came from the input.
fn untainted(how: &str) -> Vec<String> {
    let Some(probe) = Probe::compile(PROBE) else {
        return Vec::new();
    };
    let log = probe.path("runtrace.jsonl");
    let mut command = probe.command(&log);
    command.arg(how).env("BHF_RUNTRACE_MODE", "fuzz_driven");
    let status = command.status().unwrap();
    assert!(status.success(), "{status}");
    let text = std::fs::read_to_string(log).unwrap();
    let events: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let tainted = |path: &str| events.iter().any(|e| e["p"] == path && e["u"] == 1);
    let paths = (0..500).map(|n| format!("/bhf-probe/{n:04}"));
    paths.filter(|path| !tainted(path)).collect()
}

#[test]
fn a_sink_waits_for_threads_that_use_the_input() {
    assert_eq!(untainted("threads"), [""; 0]);
}

#[test]
fn a_child_does_not_wait_for_threads_it_does_not_have() {
    assert_eq!(untainted("fork"), [""; 0]);
}
