// SPDX-License-Identifier: Apache-2.0
//! `bhf_shim_event_count`, by which a harness that runs several inputs without
//! a word to bhf knows the one that left something in the event log.

#![cfg(target_os = "linux")]

mod support;
use support::Probe;

const MIB: usize = 1024 * 1024;

/// Prints what the count grew by in each of the things it does.
const PROBE: &str = r#"
#include <fcntl.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
extern void bhf_shim_set_fuzz_input(const uint8_t *, size_t) __attribute__((weak));
extern const volatile uint64_t *bhf_shim_event_count(void) __attribute__((weak));
static const volatile uint64_t *count;
static volatile int found;

static void look(void) {
    int fd = open("/bhf-probe/missing", O_RDONLY);
    if (fd >= 0) close(fd);
}
static void nothing(void) { found += abs(found); }
static void compare(void) {
    static char left[64], right[64];
    left[0] = (char)('A' + found % 3);
    found += strcmp(left, right);
}
static void in_a_child(void) {
    pid_t child = fork();
    if (child == 0) {
        look();
        _exit(0);
    }
    waitpid(child, NULL, 0);
}
static void start_a_program(void) {
    char *argv[] = {"true", NULL}, *env[] = {NULL};
    pid_t child;
    if (posix_spawnp(&child, "true", NULL, NULL, argv, env) == 0) waitpid(child, NULL, 0);
}
static void grown(const char *what, void (*does)(void)) {
    uint64_t before = *count;
    bhf_shim_set_fuzz_input((const uint8_t *)"an input", 8);
    does();
    printf("%s %llu\n", what, (unsigned long long)(*count - before));
}

int main(void) {
    count = bhf_shim_event_count ? bhf_shim_event_count() : NULL;
    if (!count) return puts("none"), 0;
    grown("nothing", nothing);
    grown("compare", compare);
    grown("look", look);
    grown("again", look);
    grown("child", in_a_child);
    for (int i = 0; i < 4; i++) grown("program", start_a_program);
    return 0;
}
"#;

/// What the count grew by, by what the probe did, with a log that has `full`
/// bytes in it already.
fn grown(full: usize) -> Option<Vec<(String, u64)>> {
    let probe = Probe::compile(PROBE)?;
    let log = probe.path("runtrace.jsonl");
    let event = "{\"e\":\"getenv\",\"n\":\"FILLER\",\"r\":null}\n";
    std::fs::write(&log, event.repeat(full.div_ceil(event.len()))).unwrap();
    let output = probe.command(&log).env("BHF_CMPLOG", "1").output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let grown = String::from_utf8(output.stdout).unwrap();
    let line = |line: &str| {
        let (what, by) = line.split_once(' ')?;
        Some((what.to_owned(), by.parse().ok()?))
    };
    Some(grown.lines().filter_map(line).collect())
}

#[test]
fn the_count_grows_with_the_events_in_the_log() {
    let Some(grown) = grown(0) else {
        return;
    };
    // The last time it did that.
    let of = |what: &str| grown.iter().rfind(|(name, _)| name == what).unwrap().1;
    assert_eq!(of("nothing"), 0, "{grown:?}");
    // It is for no input in particular.
    assert_eq!(of("compare"), 0, "{grown:?}");
    assert_eq!(of("look"), 1, "{grown:?}");
    assert_eq!(of("again"), 1, "{grown:?}");
    assert_eq!(of("child"), 1, "{grown:?}");
    assert!(of("program") >= 1, "{grown:?}");
}

/// A long log takes only what is new to it, and bhf reads no more than that. A
/// program that was started counts all the same: what it leaves in the log is
/// its own to count.
#[test]
fn what_a_long_log_does_not_take_does_not_count() {
    let Some(grown) = grown(9 * MIB) else {
        return;
    };
    // The last time it did that.
    let of = |what: &str| grown.iter().rfind(|(name, _)| name == what).unwrap().1;
    assert_eq!(of("nothing"), 0, "{grown:?}");
    // As the first untainted use of the path, and then as one like others.
    assert_eq!(of("look"), 1, "{grown:?}");
    assert_eq!(of("again"), 1, "{grown:?}");
    assert_eq!(of("child"), 0, "{grown:?}");
    assert!(of("program") >= 1, "{grown:?}");
}
