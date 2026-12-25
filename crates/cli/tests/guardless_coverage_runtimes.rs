// SPDX-License-Identifier: Apache-2.0

//! GCC's `trace-pc` coverage has no guards to number, so the runtimes that take
//! it name an edge by the address the hook returns to. A position-independent
//! program is loaded somewhere else in every process: an edge has to keep its
//! place in the map all the same, or each restart of a harness looks like code
//! no earlier input reached.

#![cfg(target_os = "linux")]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

const TARGET: &str = r#"
#include <stdio.h>
__attribute__((noinline)) static int classify(const char *word) {
    int seen = 0;
    for (; *word; word++) {
        if (*word >= '0' && *word <= '9') seen |= 1;
        else if (*word == '-') seen |= 2;
        else seen |= 4;
    }
    return seen;
}
int main(int argc, char **argv) {
    int all = 0;
    for (int i = 1; i < argc; i++) all += classify(argv[i]);
    printf("%d\n", all);
    return 0;
}
"#;

fn repository_file(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative)
        .canonicalize()
        .unwrap_or_else(|error| panic!("{relative}: {error}"))
}

fn run(command: &mut Command) {
    let output = command
        .output()
        .unwrap_or_else(|e| panic!("{command:?}: {e}"));
    assert!(output.status.success(), "{command:?}: {output:?}");
}

/// The edges a program instrumented by gcc and linked with `runtime` reports
/// for one set of arguments, for each of `processes` runs.
fn edges_of_each_process(runtime: &str, processes: usize) -> Vec<BTreeSet<usize>> {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("target.c");
    std::fs::write(&source, TARGET).unwrap();
    let object = dir.path().join("target.o");
    run(Command::new("gcc")
        .args(["-O0", "-g", "-fPIE", "-fsanitize-coverage=trace-pc", "-c"])
        .arg(&source)
        .arg("-o")
        .arg(&object));
    let program = dir.path().join("target");
    run(Command::new("gcc")
        .args(["-g", "-fPIE", "-pie", "-o"])
        .arg(&program)
        .arg(&object)
        .arg(repository_file(runtime)));
    (0..processes)
        .map(|process| {
            let map = dir.path().join(format!("map-{process}"));
            std::fs::write(&map, vec![0u8; 1 << 16]).unwrap();
            run(Command::new(&program)
                .args(["12", "-3", "word"])
                .env("BHF_COV_SHM", &map));
            std::fs::read(&map)
                .unwrap()
                .iter()
                .enumerate()
                .filter(|(_, reached)| **reached != 0)
                .map(|(edge, _)| edge)
                .collect()
        })
        .collect()
}

#[test]
fn an_edge_keeps_its_place_in_every_process() {
    if Command::new("gcc").arg("--version").output().is_err() {
        eprintln!("skip: gcc unavailable");
        return;
    }
    for runtime in ["ada_runtime/adafuzz_cov.c", "c_runtime/bhf_service_cov.c"] {
        let runs = edges_of_each_process(runtime, 4);
        assert!(runs[0].len() >= 8, "{runtime}: {runs:?}");
        for other in &runs[1..] {
            assert_eq!(other, &runs[0], "{runtime}");
        }
    }
}
