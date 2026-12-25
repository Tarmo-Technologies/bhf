// SPDX-License-Identifier: Apache-2.0
//! The record of what the shim served a target (`BHF_ENVCAP_RECORD`).

#![cfg(target_os = "linux")]

mod support;
use support::Probe;

/// Reads a file that the shim fakes, and does then what a daemon does as it
/// starts: it closes every descriptor and leaves its directory. After that it
/// reads another one.
const PROBE: &str = r#"
#include <fcntl.h>
#include <unistd.h>

static int reads(const char *path) {
    char bytes[64];
    int file = open(path, O_RDONLY);
    return read(file, bytes, sizeof bytes) == sizeof bytes && close(file) == 0;
}

int main(void) {
    if (!reads("/bhf-probe/first.conf")) return 1;
    for (int fd = 3; fd < 256; fd++) close(fd);
    if (chdir("/")) return 2;
    return reads("/bhf-probe/second.conf") ? 0 : 3;
}
"#;

#[test]
fn a_record_goes_on_when_the_target_closes_every_descriptor() {
    let Some(probe) = Probe::compile(PROBE) else {
        return;
    };
    let world = probe.path("world");
    let mut command = probe.command(&probe.path("runtrace.jsonl"));
    command.current_dir(world.parent().unwrap());
    command.env("BHF_ENVCAP_RECORD", "world");
    command.env("BHF_RUNTRACE_MODE", "rng");
    let status = command.status().unwrap();
    assert!(status.success(), "{status}");
    let record = std::fs::read_to_string(&world).unwrap();
    for path in ["/bhf-probe/first.conf", "/bhf-probe/second.conf"] {
        let name: String = path.bytes().map(|byte| format!("{byte:02x}")).collect();
        let served = record
            .lines()
            .filter_map(|line| line.strip_prefix(&name)?.strip_prefix(':'));
        assert_eq!(served.count(), 1, "{path} in {record}");
    }
}
