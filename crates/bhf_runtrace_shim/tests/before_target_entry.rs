// SPDX-License-Identifier: Apache-2.0
//! What an interpreter looks for before its harness calls the target is not
//! faked. Ruby takes the first directory of its load path that has a file, and
//! PHP the first spelling of an extension's path that loads: a fake in place
//! of the first one they tried kept both from starting.

#![cfg(target_os = "linux")]

mod support;
use support::Probe;

/// Looks for a file and a library that do not exist, marks the target's entry
/// as a driver does, and looks for them again. Prints what was there.
const PROBE: &str = r#"
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>

static void look(const char *when) {
    int file = open("/bhf-probe/missing.conf", O_RDONLY);
    void *library = dlopen("/bhf-probe/missing", RTLD_LAZY);
    printf("%s: %s, %s\n", when, file >= 0 ? "file" : "no file",
           library ? "library" : "no library");
}

int main(void) {
    look("before");
    if (open(getenv("BHF_TARGET_ENTRY_SHM"), O_RDWR | O_CREAT, 0600) < 0) return 1;
    look("after");
    return 0;
}
"#;

fn run(probe: &Probe, gated: bool) -> String {
    let mut command = probe.command(&probe.path("runtrace.jsonl"));
    command
        .env("BHF_RUNTRACE_MODE", "empty")
        .env("BHF_TARGET_ENTRY_SHM", probe.path("entry.shm"));
    if gated {
        command.env("BHF_RUNTRACE_AFTER_TARGET_ENTRY", "1");
    }
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn nothing_is_faked_before_the_target_is_entered() {
    let Some(probe) = Probe::compile(PROBE) else {
        return;
    };
    assert_eq!(
        run(&probe, true),
        "before: no file, no library\nafter: file, library\n"
    );
    // A compiled harness has no interpreter that starts first.
    assert_eq!(
        run(&probe, false),
        "before: file, library\nafter: file, library\n"
    );
}
