// SPDX-License-Identifier: Apache-2.0
//! The input an interpreter's driver publishes in a file, which the shim
//! compares a sink's argument with.

#![cfg(target_os = "linux")]

use serde_json::Value;

mod support;
use support::Probe;

/// Publishes the input that is its second argument in the file the first one
/// names with the process id behind it, then opens the path the input holds.
/// The call comes after a deep one that left no zero on the stack.
const PROBE: &str = r#"
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

__attribute__((noinline)) static void fill_stack(void) {
    volatile char used[65536];
    for (unsigned i = 0; i < sizeof used; i++) used[i] = 0x25;
}

int main(int argc, char **argv) {
    char name[4096];
    int fd;
    snprintf(name, sizeof name, "%s.%d", argv[1], (int)getpid());
    fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0 || write(fd, argv[2], strlen(argv[2])) < 0) return 2;
    close(fd);
    fill_stack();
    open("/bhf-probe/from-the-input", O_RDONLY);
    return 0;
}
"#;

#[test]
fn a_path_from_a_published_input_is_tainted() {
    let Some(probe) = Probe::compile(PROBE) else {
        return;
    };
    let logs = probe.path("log");
    std::fs::create_dir(&logs).unwrap();
    let log = logs.join("runtrace.jsonl");
    let input = logs.join("input.bin");
    let mut command = probe.command(&log);
    command.env("BHF_SHIM_INPUT_FILE", &input);
    command.arg(&input).arg("open /bhf-probe/from-the-input");
    let status = command.status().unwrap();
    assert!(status.success(), "{status}");
    let events: Vec<Value> = std::fs::read_to_string(&log)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let open = events
        .iter()
        .find(|event| event["p"] == "/bhf-probe/from-the-input")
        .expect("the open is logged");
    assert_eq!((&open["u"], &open["o"]), (&1.into(), &5.into()));
}
