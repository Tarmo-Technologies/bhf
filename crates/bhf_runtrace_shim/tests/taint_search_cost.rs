// SPDX-License-Identifier: Apache-2.0
//! The shim looks for a sink's argument in the current input. In a sanitized
//! target each `memcmp` it makes for that is a call of the sanitizer's, so a
//! search that compares at every offset of the input costs more than all else
//! a hook does.

#![cfg(target_os = "linux")]

mod support;

use support::Probe;

/// Has a `memcmp` of its own, as a sanitized program has, and counts its calls
/// while hooks run that take a path. No part of the path is in the input.
const PROBE: &str = r#"
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

extern void bhf_shim_set_fuzz_input(const uint8_t *, size_t) __attribute__((weak));

static unsigned long calls;

int memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *x = a, *y = b;
    calls++;
    for (; n; n--, x++, y++) if (*x != *y) return *x < *y ? -1 : 1;
    return 0;
}
int bcmp(const void *a, const void *b, size_t n) { return memcmp(a, b, n); }

int main(void) {
    static uint8_t input[4096];
    unsigned x = 1;
    for (size_t i = 0; i < sizeof input; i++) {
        x = x * 1103515245 + 12345;
        input[i] = 'A' + (x >> 16) % 26;
    }
    if (!bhf_shim_set_fuzz_input) return 77;
    for (int i = 0; i < 2; i++) {
        bhf_shim_set_fuzz_input(input, sizeof input);
        calls = 0;
        open("/etc/probe/settings.conf", O_RDONLY);
        unsigned long whole = calls;
        calls = 0;
        unlink("/etc/probe/settings.conf");
        if (i) printf("%lu %lu\n", whole, calls);
    }
    return 0;
}
"#;

#[test]
fn a_sinks_argument_is_not_compared_at_every_offset_of_the_input() {
    let Some(probe) = Probe::compile(PROBE) else {
        return;
    };
    std::fs::create_dir(probe.path("log")).unwrap();
    let log = probe.path("log").join("runtrace.jsonl");
    let output = probe.command(&log).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let said = String::from_utf8(output.stdout).unwrap();
    let calls: Vec<u64> = said
        .split_whitespace()
        .map(|n| n.parse().unwrap())
        .collect();
    let [whole, part] = calls[..] else {
        panic!("{said}")
    };
    // The names of a mode and of bhf's own files are compared as well.
    assert!(whole < 100, "{whole} comparisons for a path that is opened");
    assert!(part < 100, "{part} comparisons for a path that is deleted");
    let events = std::fs::read_to_string(&log).unwrap();
    assert!(
        events.contains(r#""e":"open","p":"/etc/probe/settings.conf""#),
        "{events}"
    );
    assert!(events.contains(r#""e":"fs_destroy""#), "{events}");
}
