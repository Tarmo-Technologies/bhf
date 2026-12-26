// SPDX-License-Identifier: Apache-2.0
//! What a sink's argument is compared with while other threads of the target
//! use the current input too, and in a child forked meanwhile. An argument
//! that is wrongly called untainted once is never reported afterwards.

#![cfg(target_os = "linux")]

use serde_json::Value;

mod support;
use support::Probe;

/// Opens the path its input begins with, for each of 200 inputs, while three
/// threads read the input all the time. With `fork` each open is in a child. A
/// child that waits for one of the threads gives up after a second at best.
/// With `file` the inputs go through the shim's file, as from an interpreter's
/// driver, so one of the threads may be the first to see that there is another,
/// and is then busy with it for a while: the inputs are long.
const PROBE: &str = r#"
#pragma GCC diagnostic ignored "-Wunused-result"
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
extern void bhf_shim_set_fuzz_input(const uint8_t *, size_t) __attribute__((weak));
extern uint64_t bhf_shim_fuzz_stub_value(const char *) __attribute__((weak));

static void *use_input(void *unused) {
    for (;;) bhf_shim_fuzz_stub_value("sensor");
    return unused;
}

static int shim_file = -1;

static void publish(uint64_t number, const char *input, uint64_t size) {
    off_t place = (1 + number % 2) << 24;
    if (shim_file < 0) {
        bhf_shim_set_fuzz_input((const uint8_t *)input, size);
        return;
    }
    pwrite(shim_file, &size, 8, place);
    pwrite(shim_file, input, size, place + 8);
    pwrite(shim_file, &number, 8, 0);
}

static void execution(int n) {
    static char input[1 << 16];
    snprintf(input, sizeof input, "/bhf-probe/%04d", n);
    publish(n + 1, input, sizeof input);
    close(open(input, O_RDONLY));
}

static double seconds(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return now.tv_sec + now.tv_nsec / 1e9;
}

/* Whether the execution ends well, and few of them take a second. */
static int in_child(int n) {
    static int slow;
    int status;
    double start = seconds();
    pid_t child = fork();
    if (child == 0) {
        alarm(20);
        execution(n);
        _exit(0);
    }
    waitpid(child, &status, 0);
    slow += seconds() - start >= 1;
    return status == 0 && slow < 5;
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    if (!strcmp(argv[2], "file")) shim_file = atoi(getenv("BHF_SHIM_INPUT_FD"));
    for (int i = 0; i < 3; i++) {
        pthread_t thread;
        pthread_create(&thread, NULL, use_input, NULL);
    }
    for (int n = 0; n < 200; n++) {
        if (strcmp(argv[1], "fork")) {
            execution(n);
        } else if (!in_child(n)) {
            return 1;
        }
    }
    return 0;
}
"#;

/// The paths the probe opened that no event says came from the input.
fn untainted(how: &str, publish: &str) -> Vec<String> {
    let Some(probe) = Probe::compile(PROBE) else {
        return Vec::new();
    };
    let log = probe.path("runtrace.jsonl");
    let mut command = probe.command(&log);
    command.args([how, publish]);
    command.env("BHF_SHIM_INPUT_FILE", probe.path("input.bin"));
    // The seed of the random stream comes from all of an input.
    command.env("BHF_FAKE_DETERMINISM", "1");
    command.env("BHF_RUNTRACE_MODE", "fuzz_driven");
    let status = command.status().unwrap();
    assert!(status.success(), "{status}");
    let text = std::fs::read_to_string(log).unwrap();
    let events: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let tainted = |path: &str| events.iter().any(|e| e["p"] == path && e["u"] == 1);
    let paths = (0..200).map(|n| format!("/bhf-probe/{n:04}"));
    paths.filter(|path| !tainted(path)).collect()
}

#[test]
fn a_sink_waits_for_threads_that_use_the_input() {
    assert_eq!(untainted("threads", "call"), [""; 0]);
    assert_eq!(untainted("threads", "file"), [""; 0]);
}

#[test]
fn a_child_does_not_wait_for_threads_it_does_not_have() {
    assert_eq!(untainted("fork", "call"), [""; 0]);
    assert_eq!(untainted("fork", "file"), [""; 0]);
}
