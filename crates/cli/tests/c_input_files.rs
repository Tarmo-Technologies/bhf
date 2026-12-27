// SPDX-License-Identifier: Apache-2.0

//! The files that a C harness makes of its inputs, for a target that takes the
//! path of one: where bhf's driver puts them, and what stays of them.

#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

mod support;

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

/// Writes the path of its file and what the file holds to `paths`, and `beside` it
/// writes one more. An input that begins with `d` is unpacked there as well: into
/// directories that are 300 deep, with a file in each, and one that nobody may write
/// to. One that begins with `!` ends the process before the file is removed.
const HARNESS: &str = r#"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include "bhf_decode.h"
static void unpack(const char *path) {
    char place[4096], member[4200];
    int depth, at = snprintf(place, sizeof place, "%s.d", path);
    for (depth = 0; depth < 300; depth++) {
        FILE *file;
        if (mkdir(place, 0700) != 0) abort();
        snprintf(member, sizeof member, "%s/member", place);
        file = fopen(member, "w");
        if (!file) abort();
        fclose(file);
        at += snprintf(place + at, sizeof place - at, "/%d", depth % 10);
    }
    snprintf(place, sizeof place, "%s.d/0/1", path);
    chmod(place, 0500);
    snprintf(place, sizeof place, "%s.d/0", path);
    chmod(place, 0);
}
int bhf_run_one(const uint8_t *Data, size_t Size) {
    char path[bhf_tempfile_path_len], beside[bhf_tempfile_path_len + 4], read[64] = {0};
    const char *made = bhf_make_tempfile(Data, Size, path);
    FILE *file = made ? fopen(path, "r") : NULL;
    if (!file) abort();
    if (!fgets(read, sizeof read, file)) read[0] = 0;
    fclose(file);
    file = fopen(getenv("PATHS"), "a");
    fprintf(file, "%s %s\n", path, read);
    fclose(file);
    snprintf(beside, sizeof beside, "%s.out", path);
    file = fopen(beside, "w");
    if (file) fclose(file);
    if (Size && (Data[0] == 'd' || Data[0] == '!')) unpack(path);
    if (Size && Data[0] == '!') raise(SIGKILL);
    unlink(path);
    return 0;
}
"#;

/// Build the harness with bhf's driver in `dir`. None without a C compiler.
fn build(dir: &Path) -> Option<PathBuf> {
    let present = Command::new("cc").arg("--version").output().is_ok();
    if !support::require_tool(present, "cc") {
        eprintln!("skipping: no C compiler");
        return None;
    }
    let runtime = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime");
    let (source, harness) = (dir.join("harness.c"), dir.join("harness"));
    std::fs::write(&source, HARNESS).unwrap();
    let output = Command::new("cc")
        .args(["-O1", "-w", "-o"])
        .arg(&harness)
        .arg("-I")
        .arg(&runtime)
        .arg(&source)
        .arg(runtime.join("bhf_driver.c"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Some(harness)
}

/// The harness, given one input after another.
struct Driver {
    child: Child,
    paths: PathBuf,
}

impl Driver {
    fn start(harness: &Path, paths: PathBuf) -> Self {
        let mut child = Command::new(harness)
            .env("BHF_FRAMED", "1")
            .env("PATHS", &paths)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdout.as_mut().unwrap().read_exact(&mut [0]).unwrap();
        Self { child, paths }
    }

    /// Run `input`: the path of its file, and what the file held.
    fn run(&mut self, input: &str) -> (PathBuf, String) {
        let frames = self.child.stdin.as_mut().unwrap();
        frames
            .write_all(&(input.len() as u32).to_le_bytes())
            .unwrap();
        frames.write_all(input.as_bytes()).unwrap();
        // No answer comes for an input that ends the process.
        let _ = self.child.stdout.as_mut().unwrap().read(&mut [0]);
        let paths = std::fs::read_to_string(&self.paths).unwrap();
        let (path, held) = paths.lines().last().unwrap().split_once(' ').unwrap();
        (PathBuf::from(path), held.to_owned())
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}

/// Each input is in a file of its own name, in memory where the host has a place
/// for that, and two processes at work do not use the same.
#[test]
fn an_input_is_in_a_file_of_its_own_in_memory() {
    let dir = TestDir::new("c-input-files");
    let Some(harness) = build(&dir) else { return };
    let mut one = Driver::start(&harness, dir.join("one"));
    let mut other = Driver::start(&harness, dir.join("other"));
    let (first, held) = one.run("first");
    assert_eq!(held, "first");
    let (second, held) = one.run("second");
    assert_eq!(held, "second");
    assert_ne!(first, second);
    assert_eq!(first.as_os_str().len(), second.as_os_str().len());
    let (elsewhere, held) = other.run("elsewhere");
    assert_eq!(held, "elsewhere");
    assert_ne!(first.parent(), elsewhere.parent());
    if std::fs::write("/dev/shm/bhf-test-can-write", "").is_ok() {
        std::fs::remove_file("/dev/shm/bhf-test-can-write").unwrap();
        assert!(first.starts_with("/dev/shm"), "{first:?}");
    }
}

/// What a process that died in an input leaves, the next one removes.
#[test]
fn a_file_left_by_a_process_that_died_goes_with_the_next() {
    let dir = TestDir::new("c-input-files-left");
    let Some(harness) = build(&dir) else { return };
    let mut left = Vec::new();
    for _ in 0..40 {
        let (path, _) = Driver::start(&harness, dir.join("paths")).run("!");
        left.extend([path.with_extension("d"), path]);
    }
    let mut next = Driver::start(&harness, dir.join("paths"));
    next.run("next");
    // Another harness at work on this host has taken some of the directories, and
    // may since have left them.
    left.retain(|path| path.exists());
    assert!(left.len() < 20, "{left:?}");
}

/// What a target writes beside its input goes when the input is done, so that it
/// does not fill the memory.
#[test]
fn what_a_target_writes_beside_its_input_goes_with_the_input() {
    let dir = TestDir::new("c-input-files-beside");
    let Some(harness) = build(&dir) else { return };
    let mut driver = Driver::start(&harness, dir.join("paths"));
    for input in ["x", "deep", "x", "deep", "x"] {
        let (path, _) = driver.run(input);
        let place = path.parent().unwrap();
        assert_eq!(entries(place), Vec::<PathBuf>::new(), "after `{input}`");
    }
}

fn entries(dir: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(dir).unwrap();
    entries.map(|entry| entry.unwrap().path()).collect()
}
