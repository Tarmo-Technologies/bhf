// SPDX-License-Identifier: Apache-2.0

//! What a `bhf fuzz` that ends before its time leaves behind. The queue was
//! written when the pass ended, so a run stopped by Ctrl-C, or killed, lost
//! every input it had kept, and a multi-worker campaign its findings too,
//! while its workers went on running.

#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod support;

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

/// Each further byte of `path` is a new edge, and "path!" an overflow.
const TARGET: &str = r#"#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
static volatile unsigned reached;
int bhf_run_one(const uint8_t *data, size_t size) {
    if (size > 0 && data[0] == 'p') { reached = 1;
        if (size > 1 && data[1] == 'a') { reached = 2;
            if (size > 2 && data[2] == 't') { reached = 3;
                if (size > 3 && data[3] == 'h') { reached = 4;
                    if (size > 4 && data[4] == '!') {
                        volatile char *heap = malloc(4);
                        heap[size] = 1;
                        free((void *)heap);
                    }
                }
            }
        }
    }
    return 0;
}
"#;

fn build_harness(work: &Path, id: &str) -> bool {
    let present = Command::new("clang")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success());
    if !support::require_tool(present, "clang") {
        eprintln!("skipping: clang unavailable");
        return false;
    }
    let dir = work.join("harnesses").join(id);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("target.c"), TARGET).unwrap();
    let driver = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime/bhf_driver.c");
    let built = Command::new("clang")
        .current_dir(&dir)
        .args([
            "-O1",
            "-g",
            "-fsanitize=address",
            "-fsanitize-coverage=trace-pc-guard,trace-cmp",
            "-o",
            "main",
            "target.c",
        ])
        .arg(&driver)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    true
}

fn start(work: &Path, id: &str, more: &[&str]) -> Child {
    Command::new(env!("CARGO_BIN_EXE_bhf"))
        .arg("fuzz")
        .arg(work)
        .args(["--harness", id, "--quiet", "--seed-input", "seed"])
        .args(["--time", "120s", "--sandbox", "none"])
        .args(more)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn queue(work: &Path, id: &str) -> Vec<Vec<u8>> {
    let mut inputs: Vec<Vec<u8>> = fs::read_dir(work.join("corpus").join(id).join("queue"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| fs::read(entry.path()).unwrap())
        .collect();
    inputs.sort();
    inputs
}

fn has_path(queue: &[Vec<u8>]) -> bool {
    queue.iter().any(|input| input.starts_with(b"path"))
}

fn findings(work: &Path) -> Vec<PathBuf> {
    fs::read_dir(work.join("results/findings"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.join("finding.json").is_file())
        .collect()
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < deadline, "not in 60 s: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn signal(child: &Child, signal: i32) {
    let pid = libc::pid_t::try_from(child.id()).unwrap();
    // SAFETY: signals a child this test owns and has not reaped.
    assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
}

/// The pids of the processes whose command line names `work`.
fn processes_of(work: &Path) -> Vec<i32> {
    let work = work.to_str().unwrap();
    fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok())
        .filter(|pid| {
            fs::read(format!("/proc/{pid}/cmdline"))
                .is_ok_and(|line| String::from_utf8_lossy(&line).contains(work))
        })
        .collect()
}

/// Ctrl-C: the run ends within seconds of its two minutes, by the signal, and
/// leaves what one that ran to its end does: the queue, the finding, the
/// summary on stdout and in `fuzz_runs/`, and `results/`, which says the run is
/// partial.
#[test]
fn a_run_that_is_told_to_stop_saves_what_it_found() {
    let root = TestDir::new("fuzz-stop");
    let work = root.join("work");
    if !build_harness(&work, "H-STOP") {
        return;
    }
    let child = start(&work, "H-STOP", &[]);
    wait_until("a finding", || !findings(&work).is_empty());
    // As `timeout` sends it, to its command and then to the group it is in.
    signal(&child, libc::SIGINT);
    std::thread::sleep(Duration::from_millis(5));
    signal(&child, libc::SIGINT);
    let told = Instant::now();
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(told.elapsed() < Duration::from_secs(9), "{stderr}");
    assert_eq!(output.status.signal(), Some(libc::SIGINT), "{stderr}");
    assert!(stderr.contains("stopping"), "{stderr}");

    let saved = queue(&work, "H-STOP");
    assert!(has_path(&saved), "{saved:?}");
    let summary: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["findings"].as_array().unwrap().len(), 1);
    assert_eq!(summary["corpus_persisted"], saved.len(), "{saved:?}");
    assert!(work.join("fuzz_runs/H-STOP-latest.json").is_file());
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(work.join("results/manifest.json")).unwrap()).unwrap();
    let producer = &manifest["producers"][0];
    assert_eq!(producer["command"], "fuzz", "{manifest}");
    assert_eq!(producer["status"], "partial", "{manifest}");
    assert_eq!(processes_of(&work), Vec::<i32>::new());
}

/// Nothing can be done at a SIGKILL: the queue has what was found and checked
/// up to then, since each input is saved once it is.
#[test]
fn a_killed_run_leaves_the_inputs_it_had_checked() {
    let root = TestDir::new("fuzz-killed");
    let work = root.join("work");
    if !build_harness(&work, "H-KILLED") {
        return;
    }
    let mut child = start(&work, "H-KILLED", &[]);
    wait_until("the queue while the run goes on", || {
        has_path(&queue(&work, "H-KILLED"))
    });
    assert_eq!(child.try_wait().unwrap(), None);
    child.kill().unwrap();
    child.wait().unwrap();
    let saved = queue(&work, "H-KILLED");
    assert!(
        !saved.iter().any(|input| input.starts_with(b"path!")),
        "the input that crashes is a finding: {saved:?}"
    );
}

/// A signal to the campaign alone: its workers end too, what they found is
/// merged, and the campaign ends by the signal.
#[test]
fn a_campaign_that_is_told_to_stop_merges_what_its_workers_found() {
    let root = TestDir::new("fuzz-stop-workers");
    let work = root.join("work");
    if !build_harness(&work, "H-MANY") {
        return;
    }
    let child = start(&work, "H-MANY", &["--workers", "2"]);
    let workers = [0, 1].map(|n| work.join(format!("worker-H-MANY-{n}")));
    wait_until("a finding of each worker", || {
        workers.iter().all(|worker| !findings(worker).is_empty())
    });
    assert_eq!(findings(&work), Vec::<PathBuf>::new());
    signal(&child, libc::SIGTERM);
    let told = Instant::now();
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(told.elapsed() < Duration::from_secs(20), "{stderr}");
    assert_eq!(output.status.signal(), Some(libc::SIGTERM), "{stderr}");

    assert_eq!(findings(&work).len(), 1, "{stderr}");
    assert!(has_path(&queue(&work, "H-MANY")), "{stderr}");
    let summary: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["workers_completed"], 2, "{summary}");
    assert_eq!(processes_of(&work), Vec::<i32>::new());
}

/// Workers whose campaign is gone have nobody to work for: they stop, and save
/// what they had for the next one.
#[test]
fn the_workers_of_a_killed_campaign_stop() {
    let root = TestDir::new("fuzz-killed-workers");
    let work = root.join("work");
    if !build_harness(&work, "H-GONE") {
        return;
    }
    let mut child = start(&work, "H-GONE", &["--workers", "2"]);
    let workers = [0, 1].map(|n| work.join(format!("worker-H-GONE-{n}")));
    wait_until("inputs of each worker", || {
        workers
            .iter()
            .all(|worker| has_path(&queue(worker, "H-GONE")))
    });
    child.kill().unwrap();
    child.wait().unwrap();
    wait_until("the workers' end", || processes_of(&work).is_empty());
    for worker in &workers {
        assert!(worker.join("fuzz_runs/H-GONE-latest.json").is_file());
    }
}
