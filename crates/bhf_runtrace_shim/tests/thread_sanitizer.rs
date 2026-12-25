// SPDX-License-Identifier: Apache-2.0
//! What ThreadSanitizer reports about a target is the target's. It sees what
//! hooks of two threads write to memory of the shim, but not the lock that
//! lets one of them in at a time, so it can take that for a data race. A
//! message two threads receive into one buffer is a race, and has to stay one.

#![cfg(target_os = "linux")]

use std::fs::File;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

mod support;
use support::Probe;

/// Two threads go through every hook that keeps something from one call to the
/// next. `apart` they have files, queues and segments of their own, and are
/// gone when the next input begins; with `leave` the inputs go by while they
/// run. With `share` both receive messages into one buffer, without a lock, and
/// with `race` they write to it themselves.
const PROBE: &str = r#"
#define _GNU_SOURCE
#pragma GCC diagnostic ignored "-Wunused-result"
#include <fcntl.h>
#include <mqueue.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/shm.h>
#include <time.h>
#include <unistd.h>
extern void bhf_shim_set_fuzz_input(const uint8_t *, size_t) __attribute__((weak));
extern uint64_t bhf_shim_fuzz_stub_value(const char *) __attribute__((weak));
extern void bhf_sched_yield(void) __attribute__((weak));
extern void *msgQCreate(int, int, int) __attribute__((weak));
extern int msgQReceive(void *, char *, unsigned, int) __attribute__((weak));
extern void *xQueueCreate(unsigned long, unsigned long) __attribute__((weak));
extern int xQueueReceive(void *, void *, unsigned long) __attribute__((weak));
extern int CFE_SB_RcvMsg(void **, unsigned, int) __attribute__((weak));

static int faking;
static int done;
static char shared[8192];

/* Longer than the path of the log, so that the two are compared. */
#define LONG_NAME "/bhf-probe/a-directory-with-quite-a-long-name/and-one-more-in-it/until-it-is-long"

static void files(const char *name, int round) {
    char path[256], buffer[64];
    snprintf(path, sizeof path, LONG_NAME "/%s/%d", name, round);
    int fd = open(path, O_RDONLY);
    if (fd >= 0) {
        read(fd, buffer, sizeof buffer);
        close(fd);
    }
    FILE *stream = fopen(path, "r");
    if (stream) fclose(stream);
    getenv(name);
    snprintf(path, sizeof path, "/%s", name);
    fd = shm_open(path, O_RDWR | O_CREAT, 0600);
    if (fd >= 0) close(fd);
    shm_unlink(path);
}

static void segments(int key) {
    char seen = 0;
    int ids[] = {shmget(IPC_PRIVATE, 70000, 0600), shmget(key, 5000, IPC_CREAT | 0600)};
    for (int i = 0; i < 2; i++) {
        char *memory = shmat(ids[i], NULL, 0);
        if (memory == (char *)-1) continue;
        seen += memory[0];
        memory[1] = seen;
        shmdt(memory);
    }
    shmctl(ids[0], IPC_RMID, NULL);
}

static void messages(const char *name) {
    char path[64], buffer[8192];
    void *message = NULL;
    snprintf(path, sizeof path, "/%s", name);
    mqd_t queue = mq_open(path, O_RDONLY);
    mq_receive(queue, buffer, sizeof buffer, NULL);
    mq_close(queue);
    msgQReceive(msgQCreate(4, 64, 0), buffer, 64, 0);
    xQueueReceive(xQueueCreate(4, 16), buffer, 0);
    if (CFE_SB_RcvMsg(&message, 1, 0) == 0) buffer[0] += *(char *)message;
}

static void *work(void *name) {
    int rounds = 0;
    char bytes[16];
    do {
        files(name, rounds);
        if (faking) {
            segments(strlen(name));
            messages(name);
            bhf_shim_fuzz_stub_value(name);
        }
        getrandom(bytes, sizeof bytes, 0);
        time(NULL);
        bhf_sched_yield();
    } while (++rounds < 3 || __atomic_load_n(&done, __ATOMIC_RELAXED) == 1);
    return NULL;
}

static void *receive(void *name) {
    mqd_t queue = mq_open(name, O_RDONLY);
    mq_receive(queue, shared, sizeof shared, NULL);
    return NULL;
}

static void *write_shared(void *name) {
    shared[0] = *(char *)name;
    return NULL;
}

static void input(int n) {
    static char bytes[2][8192];
    size_t size = 4096 + 1000 * (n % 4);
    memset(bytes[n % 2], 'A' + n % 26, size);
    bhf_shim_set_fuzz_input((const uint8_t *)bytes[n % 2], size);
}

static void two_threads(void *(*run)(void *), int inputs_meanwhile) {
    pthread_t threads[2];
    pthread_create(&threads[0], NULL, run, "/one");
    pthread_create(&threads[1], NULL, run, "/other");
    for (int n = 0; n < inputs_meanwhile; n++) {
        usleep(2000);
        input(n);
    }
    __atomic_store_n(&done, 2, __ATOMIC_RELAXED);
    pthread_join(threads[0], NULL);
    pthread_join(threads[1], NULL);
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    faking = strcmp(getenv("BHF_RUNTRACE_MODE"), "audit") != 0;
    if (!strcmp(argv[1], "race")) {
        two_threads(write_shared, 0);
        return 0;
    }
    if (!strcmp(argv[1], "share")) {
        input(0);
        two_threads(receive, 0);
    }
    if (!strcmp(argv[1], "apart"))
        for (int n = 0; n < 8; n++) {
            input(n);
            two_threads(work, 0);
        }
    if (!strcmp(argv[1], "leave")) {
        done = 1;
        input(0);
        two_threads(work, 40);
    }
    return 0;
}
"#;

/// What ThreadSanitizer says about `command`; `None` when it does not end in a
/// minute.
fn reports(probe: &Probe, mut command: Command) -> Option<Vec<String>> {
    let path = probe.path("reports");
    command
        // Reports without source lines need no symbolizer that asks a server.
        .env("TSAN_OPTIONS", "exitcode=0:report_thread_leaks=0")
        .env("DEBUGINFOD_URLS", "")
        .stdout(Stdio::null())
        .stderr(File::create(&path).unwrap());
    let mut child = command.spawn().unwrap();
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if start.elapsed() > Duration::from_secs(60) {
            child.kill().unwrap();
            child.wait().unwrap();
            return None;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let text = String::from_utf8_lossy(&std::fs::read(&path).unwrap()).into_owned();
    assert!(status.success(), "{status}: {text}");
    let reports = text.split("WARNING: ThreadSanitizer: ").skip(1);
    Some(reports.map(str::to_owned).collect())
}

/// The probe, or `None`, with the reason on stderr, where ThreadSanitizer does
/// not report the race the probe has without the shim: a compiler may lack it,
/// and its runtime does not start on every kernel.
fn probe() -> Option<Probe> {
    let probe = Probe::compile_with_sanitizer(PROBE, "thread")?;
    let mut command = Command::new(probe.path("probe"));
    command.arg("race").env("BHF_RUNTRACE_MODE", "none");
    if reports(&probe, command).is_some_and(|reports| !reports.is_empty()) {
        return Some(probe);
    }
    eprintln!("skipping: ThreadSanitizer does not work here");
    None
}

/// What ThreadSanitizer says about the probe with the shim in `mode`.
fn with_shim(probe: &Probe, how: &str, mode: &str, extra: &[(&str, &str)]) -> Vec<String> {
    let mut command = probe.command(&probe.path("runtrace.jsonl"));
    command.arg(how).env("BHF_RUNTRACE_MODE", mode);
    command.envs(extra.iter().copied());
    let reports = reports(probe, command);
    reports.unwrap_or_else(|| panic!("{how} {mode} {extra:?} does not end"))
}

/// The log takes every event at first, and holds those of an execution back
/// once it is over 8 MiB: hooks of several threads share them then.
#[test]
fn hooks_do_not_race() {
    let Some(probe) = probe() else {
        return;
    };
    let filled = "{\"e\":\"filled\"}\n".repeat(700_000);
    let mut found = Vec::new();
    for mode in ["audit", "rng", "fuzz_driven"] {
        for before in ["", &filled] {
            for how in ["apart", "leave"] {
                std::fs::write(probe.path("runtrace.jsonl"), before).unwrap();
                let faked = [("BHF_FAKE_CLOCK", "1"), ("BHF_FAKE_DETERMINISM", "1")];
                let reports = with_shim(&probe, how, mode, &faked);
                let run = format!("{how} {mode} after {} bytes", before.len());
                found.extend(reports.iter().map(|report| format!("{run}: {report}")));
            }
        }
    }
    assert!(found.is_empty(), "{}", found.join("\n"));
}

/// Each input starts the scheduler over in the thread that is there first.
#[test]
fn the_scheduler_does_not_race() {
    let Some(probe) = probe() else {
        return;
    };
    let reports = with_shim(&probe, "leave", "audit", &[("BHF_SCHED", "1")]);
    assert_eq!(reports, [""; 0]);
}

/// The buffer a message goes to is the target's, and no lock of the shim's
/// orders its threads.
#[test]
fn a_race_for_a_message_buffer_is_reported() {
    let Some(probe) = probe() else {
        return;
    };
    let reports = with_shim(&probe, "share", "fuzz_driven", &[]);
    let of_buffer = |report: &String| report.contains("'shared'");
    assert!(reports.iter().any(of_buffer), "{reports:?}");
}
