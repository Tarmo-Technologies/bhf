// SPDX-License-Identifier: Apache-2.0
//! MemorySanitizer knows of the stores of code it compiled, and the shim is
//! not such code. A target built with it must run under the shim all the same,
//! may read all that a hook gives it, and still gets a report for what it
//! leaves unset itself.

#![cfg(target_os = "linux")]

mod support;

use std::process::ExitStatus;

use support::Probe;

/// Calls hooks for three inputs, unless `argv[1]` is `start`. Where it is
/// `unset`, measures a string afterwards of which it set nothing.
const PROBE: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <mqueue.h>
#include <sanitizer/msan_interface.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

extern void bhf_shim_set_fuzz_input(const uint8_t *, size_t) __attribute__((weak));
extern void *msgQCreate(int, int, int) __attribute__((weak));
extern int msgQReceive(void *, char *, unsigned, int) __attribute__((weak));
extern void *xQueueCreate(unsigned long, unsigned long) __attribute__((weak));
extern int xQueueReceive(void *, void *, unsigned long) __attribute__((weak));
extern int CFE_SB_RcvMsg(void **, unsigned, int) __attribute__((weak));

/* What a function leaves on the stack is unset for the ones called next. */
__attribute__((noinline)) static void leave_the_stack_unset(void) {
    char unset[32768];
    __asm__ volatile("" : : "r"(unset) : "memory");
}

static void may_read(const char *what, const void *at, size_t size) {
    if (__msan_test_shadow(at, size) == -1) return;
    fprintf(stderr, "%s looks unset\n", what);
    exit(3);
}
#define GIVES(what, call, at, size) \
    do { leave_the_stack_unset(); if (call) may_read(what, at, size); } while (0)

static void files(const char *path) {
    char text[16];
    struct stat found;
    int fd;
    ssize_t n;
    leave_the_stack_unset();
    fd = open(path, O_RDONLY);
    GIVES("a file", (n = read(fd, text, sizeof text)) > 0, text, n);
    close(fd);
    leave_the_stack_unset();
    if (access(path, R_OK) && stat(path, &found) && getenv("BHF_PROBE_NAME")) exit(4);
    leave_the_stack_unset();
    FILE *file = fopen("/dev/null", "r");
    if (file) fclose(file);
    leave_the_stack_unset();
    snprintf(text, sizeof text, path);
    leave_the_stack_unset();
    void *library = dlopen(path, RTLD_NOW);
    if (library) dlclose(library);
}

static void messages(void) {
    char text[64];
    unsigned priority;
    struct mq_attr about;
    void *body;
    ssize_t n;
    mqd_t queue = mq_open("/bhf-probe", O_RDONLY);
    GIVES("a queue's properties", !mq_getattr(queue, &about), &about, sizeof about);
    GIVES("a message", (n = mq_receive(queue, text, sizeof text, &priority)) > 0, text, n);
    if (n > 0) may_read("its priority", &priority, sizeof priority);
    mq_close(queue);
    if (!msgQCreate) return;
    char vx[64], item[16];
    GIVES("a VxWorks message", (n = msgQReceive(msgQCreate(4, 64, 0), vx, 64, 0)) > 0, vx, n);
    GIVES("a FreeRTOS item", xQueueReceive(xQueueCreate(4, 16), item, 0) == 1, item, 16);
    GIVES("where a cFE message is", !CFE_SB_RcvMsg(&body, 1, 0), &body, sizeof body);
    if (!CFE_SB_RcvMsg(&body, 1, 0)) may_read("a cFE message", body, 64);
}

static void segments(void) {
    int id = shmget(IPC_PRIVATE, 64, IPC_CREAT | 0600);
    struct shmid_ds about;
    char *bytes = shmat(id, NULL, 0);
    if (bytes == (char *)-1) return;
    may_read("a segment", bytes, 64);
    GIVES("a segment's properties", !shmctl(id, IPC_STAT, &about), &about.shm_segsz, 8);
    shmdt(bytes);
    shmctl(id, IPC_RMID, NULL);
}

static void clocks_and_chance(void) {
    struct timespec now, then;
    struct timeval day;
    char random_bytes[8];
    GIVES("clock_gettime", !clock_gettime(CLOCK_REALTIME, &now), &now, sizeof now);
    GIVES("timespec_get", timespec_get(&then, TIME_UTC), &then, sizeof then);
    GIVES("gettimeofday", !gettimeofday(&day, NULL), &day, sizeof day);
    GIVES("getrandom", getrandom(random_bytes, 8, 0) == 8, random_bytes, 8);
}

int main(int argc, char **argv) {
    static const char input[] = "/bhf-probe/../input and what comes after it %x";
    char path[20], unset[8];
    if (!strcmp(argv[1], "start")) return 0;
    for (int i = 0; i < 3; i++) {
        leave_the_stack_unset();
        if (bhf_shim_set_fuzz_input)
            bhf_shim_set_fuzz_input((const uint8_t *)input, sizeof input);
        memcpy(path, input, 19);
        path[19] = 0;
        files(path);
        messages();
        segments();
        clocks_and_chance();
    }
    return !strcmp(argv[1], "unset") && strlen(unset) == 1234;
}
"#;

/// The probe with the shim preloaded, in one of its passes, and what it says.
fn run(probe: &Probe, pass: &str, how: &str, world: Option<&str>) -> (ExitStatus, String) {
    let log = probe.path("log").join("runtrace.jsonl");
    let _ = std::fs::remove_file(&log);
    let mut command = probe.command(&log);
    command
        .env("BHF_RUNTRACE_MODE", pass)
        .env("BHF_FAKE_CLOCK", "1")
        .env("BHF_FAKE_DETERMINISM", "1")
        .env("MSAN_OPTIONS", "symbolize=0")
        .envs(world.map(|variable| (variable, probe.path("world"))))
        .arg(how);
    let output = command.output().unwrap();
    let said = String::from_utf8_lossy(&output.stderr).into_owned();
    let text = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(text.contains(r#""e":"open""#), "{pass}: {said}\n{text}");
    (output.status, said)
}

/// The probe; `None`, with the reason on stderr, where it does not run
/// without the shim.
fn probe() -> Option<Probe> {
    let probe = Probe::compile_with_sanitizer(PROBE, "memory")?;
    // Beside the log everything is bhf's own and leaves no event.
    std::fs::create_dir(probe.path("log")).unwrap();
    let mut alone = probe.command(&probe.path("log").join("none.jsonl"));
    alone.env_remove("LD_PRELOAD").arg("start");
    if !alone.output().unwrap().status.success() {
        eprintln!("skipping: MemorySanitizer does not run here");
        return None;
    }
    Some(probe)
}

const PASSES: [&str; 4] = ["audit", "empty", "rng", "fuzz_driven"];

#[test]
fn a_target_runs_and_may_read_what_the_hooks_give_it() {
    let Some(probe) = probe() else { return };
    for pass in PASSES {
        let (status, said) = run(&probe, pass, "set", None);
        assert!(status.success(), "{pass}: {said}");
    }
}

/// What a recorded environment holds, the shim has read from a file and keeps
/// on the heap.
#[test]
fn a_target_may_read_a_recorded_environment() {
    let Some(probe) = probe() else { return };
    for world in ["BHF_ENVCAP_RECORD", "BHF_ENVCAP_REPLAY"] {
        let (status, said) = run(&probe, "fuzz_driven", "set", Some(world));
        assert!(status.success(), "{world}: {said}");
        let recorded = std::fs::read_to_string(probe.path("world")).unwrap();
        assert!(recorded.lines().count() > 3, "{world}: {recorded}");
    }
}

#[test]
fn what_the_target_leaves_unset_is_reported() {
    let Some(probe) = probe() else { return };
    for pass in PASSES {
        let (status, said) = run(&probe, pass, "unset", None);
        assert!(!status.success(), "{pass}");
        assert!(
            said.contains("Uninitialized bytes in strlen"),
            "{pass}: {said}"
        );
        let caller = said.lines().find(|line| line.contains("#0 "));
        assert!(
            caller.is_some_and(|frame| frame.contains("/probe+")),
            "{pass}: {said}"
        );
    }
}
