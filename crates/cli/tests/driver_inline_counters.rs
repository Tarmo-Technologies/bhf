// SPDX-License-Identifier: Apache-2.0
//! The C driver's coverage and comparison runtime, one small harness at a time.
//!
//! Inline 8-bit counters (`-fsanitize-coverage=inline-8bit-counters`) are what
//! the C and C++ harnesses are built with, by clang and by MSVC: the target
//! counts its own edges in its own memory, and the driver adds those counters
//! to the shared edge and hit-count maps after every input, and when the
//! process ends in the middle of one. Exercised here with clang.

#![cfg(any(unix, windows))]

mod support;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

const COUNTERS: &str = "-fsanitize-coverage=inline-8bit-counters,trace-cmp";
/// The counters of a generated harness, which come with a measure of the stack: on
/// Linux a word every function writes, on Windows the driver's look at it at the
/// comparisons.
const COUNTERS_AND_STACK: &str = if cfg!(windows) {
    COUNTERS
} else {
    "-fsanitize-coverage=inline-8bit-counters,trace-cmp,stack-depth"
};
/// The link options the generated Makefile adds for inline counters.
#[cfg(target_os = "linux")]
const WRAP_ENDS: &str = "-Wl,--wrap=_exit,--wrap=_Exit,--wrap=dlclose";

fn have(tool: &str) -> bool {
    let found = Command::new(tool).arg("--version").output().is_ok();
    if !found {
        eprintln!("skipping: {tool} unavailable");
    }
    support::require_tool(found, tool)
}

/// The driver under test. `BHF_TEST_DRIVER` names another one, such as the last
/// release's, to see which of these tests it fails.
fn driver() -> PathBuf {
    std::env::var_os("BHF_TEST_DRIVER").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime/bhf_driver.c"),
        PathBuf::from,
    )
}

fn run_checked(command: &mut Command) -> Output {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

/// A harness made of `source` (which defines `bhf_run_one`) and the driver.
struct Harness {
    dir: tempfile::TempDir,
    binary: PathBuf,
}

/// A static link has no `_exit()` but the wrapper's: nothing else asks for libc's.
#[cfg(target_os = "linux")]
#[test]
fn a_static_harness_ends_as_the_target_ends() {
    if !have("clang") {
        return;
    }
    let source = "#include <stdlib.h>\n#include <unistd.h>\n\
                  int bhf_run_one(const uint8_t *data, size_t size) {\n\
                      if (size && data[0] == 'e') exit(1);\n\
                      if (size && data[0] == '_') _exit(5);\n\
                      if (size && data[0] == 'E') _Exit(6);\n\
                      return 0;\n\
                  }\n";
    // Compiled with the counters, and linked without a sanitizer's runtime, whose
    // interceptors need a dynamic libc.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("target.c"),
        format!("#include <stddef.h>\n#include <stdint.h>\n{source}"),
    )
    .unwrap();
    let clang = |args: &[&str]| {
        let mut command = Command::new("clang");
        command.current_dir(dir.path()).args(args);
        command.output().unwrap()
    };
    let driver = driver();
    let object = ["-O1", "-c", "-o", "driver.o", driver.to_str().unwrap()];
    assert!(clang(&object).status.success());
    assert!(clang(&["-O1", COUNTERS_AND_STACK, "-c", "target.c"])
        .status
        .success());
    let mut linked = 0;
    for how in ["-static", "-static-pie", "-pie"] {
        let link = clang(&[how, "-o", "main", "target.o", "driver.o", WRAP_ENDS]);
        if !link.status.success() {
            eprintln!("no {how} link here");
            continue;
        }
        linked += 1;
        for (input, code) in [("x", 0), ("e", 1), ("_", 5), ("E", 6)] {
            std::fs::write(dir.path().join("input"), input).unwrap();
            let mut run = Command::new(dir.path().join("main"));
            let status = run.arg(dir.path().join("input")).status().unwrap();
            assert_eq!(status.code(), Some(code), "{how} {input}: {status}");
        }
    }
    assert_ne!(linked, 0);
}

impl Harness {
    fn build(compiler: &str, flags: &[&str], link: &[&str], source: &str) -> Self {
        Self::with_driver(&[], compiler, flags, link, source)
    }

    /// With `driver_flags` for the driver alone.
    fn with_driver(
        driver_flags: &[&str],
        compiler: &str,
        flags: &[&str],
        link: &[&str],
        source: &str,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.c");
        std::fs::write(
            &target,
            format!("#include <stddef.h>\n#include <stdint.h>\n{source}"),
        )
        .unwrap();
        let object = dir.path().join("driver.o");
        run_checked(
            Command::new(compiler)
                .args(["-O1", "-g", "-D_GNU_SOURCE"])
                .args(driver_flags)
                .args(["-c", "-o"])
                .arg(&object)
                .arg(driver()),
        );
        let binary = dir
            .path()
            .join(format!("harness{}", std::env::consts::EXE_SUFFIX));
        run_checked(
            Command::new(compiler)
                .args(["-O1", "-g", "-D_GNU_SOURCE"])
                .args(flags)
                .arg("-o")
                .arg(&binary)
                .arg(&target)
                .arg(&object)
                .args(link),
        );
        Self { dir, binary }
    }

    fn clang(flags: &[&str], link: &[&str], source: &str) -> Self {
        Self::build("clang", flags, link, source)
    }

    fn map(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn command(&self) -> Command {
        let mut command = Command::new(&self.binary);
        command
            .current_dir(self.dir.path())
            .env("BHF_COV_SHM", self.map("cov"))
            .env("BHF_COV_CNT_SHM", self.map("cnt"))
            .env("BHF_COV_EXTENT_SHM", self.map("extent"))
            // A crash report asks no server for debug information, as in bhf.
            .env("DEBUGINFOD_URLS", "")
            .env_remove("BHF_COV_MAP_BYTES");
        support::with_sanitizer_runtime(&mut command);
        command
    }

    /// One input in a process of its own.
    fn run_file(&self, input: &[u8]) -> Output {
        let path = self.map("input.bin");
        std::fs::write(&path, input).unwrap();
        self.command().arg(&path).output().unwrap()
    }

    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.map(name)).unwrap_or_default()
    }

    /// The edges both maps hold, which must agree; the maps are then cleared.
    fn take_edges(&self) -> Vec<usize> {
        let (edges, counts) = (self.read("cov"), self.read("cnt"));
        assert_eq!(edges.len(), counts.len());
        for (edge, (bit, hits)) in edges.iter().zip(&counts).enumerate() {
            assert_eq!(
                *bit != 0,
                *hits != 0,
                "edge {edge} is in both maps or neither"
            );
        }
        self.clear("cov");
        self.clear("cnt");
        set_bytes(&edges)
    }

    /// Zero a map in place: a running harness has it mapped.
    fn clear(&self, name: &str) {
        let len = std::fs::metadata(self.map(name)).map_or(0, |file| file.len());
        self.store(name, 0, &vec![0; usize::try_from(len).unwrap()]);
    }

    fn store(&self, name: &str, offset: u64, bytes: &[u8]) {
        use std::io::{Seek, SeekFrom};
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.map(name))
            .unwrap();
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(bytes).unwrap();
    }
}

fn set_bytes(map: &[u8]) -> Vec<usize> {
    map.iter()
        .enumerate()
        .filter_map(|(at, byte)| (*byte != 0).then_some(at))
        .collect()
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// A harness in the engine's loop: one length-prefixed input at a time.
struct Loop {
    child: std::process::Child,
}

impl Loop {
    fn start(mut command: Command) -> Self {
        let child = command
            .env("BHF_FRAMED", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut harness = Self { child };
        assert!(harness.answered(), "the harness said it is ready");
        harness
    }

    fn answered(&mut self) -> bool {
        self.answer().is_some()
    }

    fn answer(&mut self) -> Option<u8> {
        let mut byte = [0u8];
        let answers = self.child.stdout.as_mut().unwrap();
        answers.read_exact(&mut byte).is_ok().then_some(byte[0])
    }

    /// Whether the harness answered the input, rather than ended.
    fn run(&mut self, input: &[u8]) -> bool {
        self.feed(input).is_some()
    }

    /// The byte it answers `input` with, unless it ended.
    fn feed(&mut self, input: &[u8]) -> Option<u8> {
        let mut frame = u32::try_from(input.len()).unwrap().to_ne_bytes().to_vec();
        frame.extend_from_slice(input);
        self.send(&frame)
    }

    /// The same for the inputs that [`Seen::lay_out`] left for it.
    fn go_on(&mut self) -> Option<u8> {
        self.send(&(u32::MAX - 1).to_ne_bytes())
    }

    fn send(&mut self, frame: &[u8]) -> Option<u8> {
        self.child.stdin.as_mut().unwrap().write_all(frame).unwrap();
        self.answer()
    }
}

impl Drop for Loop {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A harness makes the maps that are not there, except for an engine that was
/// killed before the harness was up: a later run may have removed them.
#[test]
fn a_harness_makes_no_maps_for_an_engine_that_is_gone() {
    if !have("clang") {
        return;
    }
    let harness = Harness::clang(
        &["-fsanitize-coverage=trace-pc-guard"],
        &[],
        "int bhf_run_one(const uint8_t *data, size_t size) { return size && data[0] == 'x'; }\n",
    );
    let maps = ["cov", "cnt", "extent"].map(|map| harness.map(map));
    let made = || maps.iter().filter(|map| map.exists()).count();
    let (stdin, engine) = std::io::pipe().unwrap();
    drop(engine);
    let late = harness
        .command()
        .env("BHF_FRAMED", "1")
        .stdin(stdin)
        .output()
        .unwrap();
    assert!(late.status.success(), "{late:?}");
    assert_eq!(made(), 0);

    let mut in_time = Loop::start(harness.command());
    assert!(in_time.run(b"input"));
    assert_eq!(made(), 3);
}

#[test]
fn inline_counters_reach_the_edge_and_hit_count_maps() {
    if !have("clang") {
        return;
    }
    let harness = Harness::clang(
        &[COUNTERS],
        &[],
        "int bhf_run_one(const uint8_t *data, size_t size) {\n\
           int score = 0;\n\
           for (size_t i = 0; i < size; i++) { if (data[i] == 'W') score += 2; else score++; }\n\
           return score > 3 ? 1 : 0;\n\
         }\n",
    );
    assert!(harness.run_file(b"WWWWxyz").status.success());
    let counts = harness.read("cnt");
    assert_eq!(counts.len(), 1 << 16);
    assert!(
        counts.iter().any(|&hits| hits >= 4),
        "the loop body's hit count (7 iterations) is recorded: max {}",
        counts.iter().max().unwrap()
    );
    let covered = harness.take_edges();
    assert!(covered.len() >= 3, "the run's edges: {covered:?}");
}

/// Each input's edges are its own: what start-up reached is no input's, and
/// nothing is left over from the input before.
/// A harness built by hand in one command has the driver compiled with the
/// target's flags. Its edges are the target's all the same: the driver's own
/// would be coverage that says nothing of the target, and differ between the
/// ways an input is run.
#[test]
fn the_driver_has_no_edges_of_its_own() {
    if !have("clang") {
        return;
    }
    let source = "int bhf_run_one(const uint8_t *data, size_t size) {\n\
                      if (size > 1 && data[0] == 'A') return data[1];\n\
                      return 0;\n\
                  }\n";
    for flags in [COUNTERS, "-fsanitize-coverage=trace-pc-guard,trace-cmp"] {
        let apart = Harness::clang(&[flags], &[], source);
        let together = Harness::clang(&[flags], &[], source);
        run_checked(
            Command::new("clang")
                .args(["-O1", "-g", "-D_GNU_SOURCE", flags, "-o"])
                .arg(&together.binary)
                .arg(together.dir.path().join("target.c"))
                .arg(driver()),
        );
        let [apart, together] = [apart, together].map(|harness| {
            assert!(harness.run_file(b"AB").status.success());
            (harness.take_edges().len(), word(&harness.read("extent"), 0))
        });
        assert!(apart.0 > 0, "{flags}: {apart:?}");
        assert_eq!(together, apart, "{flags}");
    }
}

#[test]
fn each_input_in_the_loop_gets_its_own_counts() {
    if !have("clang") {
        return;
    }
    let harness = Harness::clang(
        &[COUNTERS],
        &[],
        "static volatile int sink;\n\
         __attribute__((constructor)) static void start(void) {\n\
           for (int i = 0; i < 40; i++) sink += i;\n\
         }\n\
         __attribute__((noinline)) static void one(void) { sink++; }\n\
         __attribute__((noinline)) static void other(void) { sink += 2; }\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           for (size_t i = 0; i < size; i++) { if (data[i] == 'a') one(); else other(); }\n\
           return 0;\n\
         }\n",
    );
    let mut looped = Loop::start(harness.command());
    let start_up = harness.take_edges();
    assert!(
        !start_up.is_empty(),
        "the constructor's edges are in the map"
    );
    let edges_of = |looped: &mut Loop, input: &[u8]| {
        assert!(looped.run(input));
        let most = *harness.read("cnt").iter().max().unwrap();
        (harness.take_edges(), most)
    };
    let (first, most) = edges_of(&mut looped, b"aaaaa");
    assert!(
        (4..=5).contains(&most),
        "five iterations, not start-up's forty: {most}"
    );
    assert!(first.iter().all(|edge| !start_up.contains(edge)));
    let (second, _) = edges_of(&mut looped, b"bbb");
    assert_ne!(first, second, "one branch each");
    assert_eq!(edges_of(&mut looped, b"aaaaa"), (first, most));
}

/// The engine's inputs come through the harness's stdin, and are not the
/// target's: it finds its stdin empty, and a process that it forks and that
/// returns to the driver too does not go on with them. The answers do not go
/// where the programs it starts could write either.
#[cfg(unix)]
#[test]
fn the_loop_shares_its_pipes_with_nothing_the_target_starts() {
    if !have("clang") {
        return;
    }
    // What this test's own process was started with is not the driver's.
    let source = "#include <fcntl.h>\n#include <poll.h>\n#include <stdlib.h>\n#include <unistd.h>\n\
         static char inherited[64];\n\
         __attribute__((constructor)) static void note_inherited(void) {\n\
           for (int fd = 3; fd < 64; fd++) inherited[fd] = fcntl(fd, F_GETFD) != -1;\n\
         }\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           struct pollfd in = {0, POLLIN, 0}; char byte; pid_t pid = getpid();\n\
           if (size && data[0] == 'r' && (poll(&in, 1, 0) != 1 || read(0, &byte, 1) != 0)) _exit(3);\n\
           if (size && data[0] == 'f') fork();\n\
           if (size && data[0] == 'c')\n\
             for (int fd = 3; fd < 64; fd++)\n\
               if (!inherited[fd] && fcntl(fd, F_GETFD) == 0) _exit(4);\n\
           if (size && data[0] == 'p') {\n\
             int log = open(\"pids\", O_WRONLY | O_CREAT | O_APPEND, 0600);\n\
             if (write(log, &pid, sizeof pid) != sizeof pid) _exit(5);\n\
             close(log);\n\
           }\n\
           return 0;\n\
         }\n";
    let harness = Harness::clang(&[COUNTERS], &[], source);
    let mut looped = Loop::start(harness.command());
    assert!(looped.run(b"read"), "an empty stdin");
    assert!(
        looped.run(b"check"),
        "no descriptor is left to a program that is started"
    );
    assert!(looped.run(b"fork"));
    for _ in 0..8 {
        assert!(looped.run(b"pid"));
    }
    let expected = looped.child.id().to_ne_bytes().repeat(8);
    assert_eq!(harness.read("pids"), expected, "one process has them all");
}

/// An input that left more blocks on the heap than it found there is answered
/// with a 2, by a harness that could look for leaks: one may be lost.
#[cfg(target_os = "linux")]
#[test]
fn the_loop_says_when_an_input_kept_memory() {
    if !have("clang") {
        return;
    }
    let source = "#include <stdlib.h>\n\
         static void *kept[8]; static int count;\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           void *volatile block = malloc(40);\n\
           if (size && data[0] == 'k') { kept[count++] = block; return 0; }\n\
           if (size && data[0] == 'l') return 0;\n\
           if (size && data[0] == 'f') free(kept[--count]);\n\
           free(block);\n\
           return 0;\n\
         }\n";
    for (flags, kept) in [(&["-fsanitize=address"][..], 2), (&[][..], 1)] {
        let harness = Harness::clang(flags, &[], source);
        let mut looped = Loop::start(harness.command());
        let answers = [b"-", b"k", b"-", b"f", b"l", b"-"].map(|input| looped.feed(input));
        assert_eq!(
            answers,
            [1, kept, 1, 1, kept, 1].map(Some),
            "built with {flags:?}"
        );
    }
}

/// A harness whose end is chosen by the input's first byte, after a branch
/// only that input takes.
#[cfg(target_os = "linux")]
const ENDS: &str = "#include <stdlib.h>\n#include <unistd.h>\n#include <sys/wait.h>\n\
     static volatile int sink;\n\
     __attribute__((noinline)) static void only_here(int n) { for (int i = 0; i < n; i++) sink += i; }\n\
     int bhf_run_one(const uint8_t *data, size_t size) {\n\
       if (size == 0) return 0;\n\
       char *volatile block = malloc(4);\n\
       only_here(size > 1 ? data[1] : 0);\n\
       switch (data[0]) {\n\
         case 'e': exit(3);\n\
         case '_': _exit(4);\n\
         case 'E': _Exit(5);\n\
         case 'a': abort();\n\
         case 'o': block[size > 1 ? 5 : 0] = 1; break;\n\
         case 'f': { pid_t child = fork(); if (child == 0) { only_here(9); _exit(0); } int s; waitpid(child, &s, 0); break; }\n\
         default: break;\n\
       }\n\
       free(block);\n\
       return 0;\n\
     }\n";

/// The counters are the process's own memory: every way it can end in the
/// middle of an input has to leave them in the maps.
#[cfg(target_os = "linux")]
#[test]
fn an_input_that_ends_the_process_leaves_its_edges_in_the_maps() {
    use std::os::unix::process::ExitStatusExt;
    if !have("clang") {
        return;
    }
    for sanitizers in [&[][..], &["-fsanitize=address,undefined"][..]] {
        let mut flags = vec![COUNTERS];
        flags.extend_from_slice(sanitizers);
        let harness = Harness::clang(&flags, &[WRAP_ENDS], ENDS);
        let run = |input: &[u8]| {
            std::fs::write(harness.map("input.bin"), input).unwrap();
            let status = harness
                .command()
                .arg(harness.map("input.bin"))
                .env("ASAN_OPTIONS", "abort_on_error=1:detect_leaks=0")
                .stderr(Stdio::null())
                .status()
                .unwrap();
            let loops = *harness.read("cnt").iter().max().unwrap();
            (status, harness.take_edges(), loops)
        };
        let (_, clean, iterations) = run(b"-\x07");
        assert!(clean.len() > 3 && iterations >= 6, "{clean:?}");
        for (input, code, signal) in [
            (b"e\x07", Some(3), None),
            (b"_\x07", Some(4), None),
            (b"E\x07", Some(5), None),
            (b"a\x07", None, Some(libc::SIGABRT)),
        ] {
            let (status, edges, loops) = run(input);
            let what = char::from(input[0]);
            assert_eq!(status.code(), code, "{what} {sanitizers:?}");
            assert_eq!(status.signal(), signal, "{what} {sanitizers:?}");
            assert_eq!(loops, iterations, "{what} {sanitizers:?}: counted once");
            assert!(
                edges.iter().any(|edge| !clean.contains(edge)),
                "{what} {sanitizers:?}: its own branch is in the map"
            );
        }
        if !sanitizers.is_empty() {
            let (status, edges, loops) = run(b"o\x07");
            assert_eq!(status.signal(), Some(libc::SIGABRT), "ASan's report");
            assert_eq!(loops, iterations);
            assert!(edges.iter().any(|edge| !clean.contains(edge)));
        }
        let (status, _, loops) = run(b"f\x01");
        assert!(status.success());
        assert!(
            loops > iterations,
            "the forked child's nine iterations are in the map: {loops}"
        );
    }
}

/// The same of the ends a process has on Windows.
#[cfg(windows)]
#[test]
fn an_input_that_ends_the_process_leaves_its_edges_in_the_maps() {
    if !have("clang") {
        return;
    }
    const ENDS: &str = "#include <stdlib.h>\n\
         static volatile int sink;\n\
         __attribute__((noinline)) static void only_here(int n) { for (int i = 0; i < n; i++) sink += i; }\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           if (size < 2) return 0;\n\
           char *volatile block = malloc(4);\n\
           int *volatile nowhere = 0;\n\
           only_here(data[1]);\n\
           switch (data[0]) {\n\
             case 'e': exit(3);\n\
             case '_': _exit(4);\n\
             case 'a': abort();\n\
             case 'n': *nowhere = 1; break;\n\
             case 'o': block[5] = 1; break;\n\
             default: break;\n\
           }\n\
           free(block);\n\
           return 0;\n\
         }\n";
    const FAILS_FAST: i32 = 0xC000_0409_u32 as i32;
    for (sanitizers, ends) in [
        (
            &[][..],
            &[(b'e', 3), (b'_', 4), (b'a', FAILS_FAST), (b'n', 0x39)][..],
        ),
        (
            &["-fsanitize=address"],
            &[
                (b'e', 3),
                (b'_', 4),
                (b'a', FAILS_FAST),
                (b'n', 1),
                (b'o', 1),
            ],
        ),
    ] {
        let mut flags = vec![COUNTERS];
        flags.extend_from_slice(sanitizers);
        let harness = Harness::clang(&flags, &[], ENDS);
        let run = |input: &[u8]| {
            let status = harness.run_file(input).status;
            let loops = *harness.read("cnt").iter().max().unwrap();
            (status.code(), harness.take_edges(), loops)
        };
        let (_, clean, iterations) = run(b"-\x07");
        assert!(clean.len() > 3 && iterations >= 6, "{clean:?}");
        for &(how, code) in ends {
            let (status, edges, loops) = run(&[how, 7]);
            let what = char::from(how);
            assert_eq!(status, Some(code), "{what} {sanitizers:?}");
            assert_eq!(loops, iterations, "{what} {sanitizers:?}: counted once");
            assert!(
                edges.iter().any(|edge| !clean.contains(edge)),
                "{what} {sanitizers:?}: its own branch is in the map"
            );
        }
    }
}

/// Recursion as deep as the input is long reaches the stack-depth word: with
/// inline counters no callback of an edge runs whose frame could tell.
#[cfg(any(target_os = "linux", windows))]
#[test]
fn stack_depth_is_measured_without_a_coverage_callback() {
    if !have("clang") {
        return;
    }
    let harness = Harness::clang(
        &[COUNTERS_AND_STACK],
        &[],
        "static volatile int sink;\n\
         __attribute__((noinline)) static int down(size_t n) {\n\
           volatile char frame[200]; frame[n % 200] = (char)n;\n\
           return n ? down(n - 1) + frame[n % 200] : sink;\n\
         }\n\
         int bhf_run_one(const uint8_t *data, size_t size) { (void)data; sink = down(size); return 0; }\n",
    );
    let mut command = harness.command();
    command.env("BHF_STACK_DEPTH_SHM", harness.map("depth"));
    let mut looped = Loop::start(command);
    let mut depth_of = |len: usize| {
        harness.clear("depth");
        assert!(looped.run(&vec![0; len]));
        u64::from_ne_bytes(harness.read("depth").try_into().unwrap())
    };
    let (shallow, deep) = (depth_of(1), depth_of(50));
    assert!(shallow > 0 && deep > shallow + 40 * 200, "{shallow} {deep}");
    assert_eq!(
        depth_of(1),
        shallow,
        "each input is measured from the start"
    );
}

/// A target that loads its plug-in, calls it and unloads it again, with something
/// else where it was after that, so that it moves.
#[cfg(target_os = "linux")]
const LOADS_A_PLUGIN: &str = "#include <dlfcn.h>\n#include <stdlib.h>\n#include <sys/mman.h>\n\
     int bhf_run_one(const uint8_t *data, size_t size) {\n\
       if (size) mmap(0, 4096 * (size_t)(1 + data[0]), PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);\n\
       void *library = dlopen(\"./plugin.so\", RTLD_NOW);\n\
       if (!library) abort();\n\
       int (*parse)(const uint8_t *, size_t) = (int (*)(const uint8_t *, size_t))dlsym(library, \"parse\");\n\
       int result = parse(data, size);\n\
       dlclose(library);\n\
       return result;\n\
     }\n";
#[cfg(windows)]
const LOADS_A_PLUGIN: &str = "#include <stdlib.h>\n#include <windows.h>\n\
     int bhf_run_one(const uint8_t *data, size_t size) {\n\
       HMODULE library = LoadLibraryA(\"plugin.dll\");\n\
       if (!library) abort();\n\
       int (*parse)(const uint8_t *, size_t) =\n\
           (int (*)(const uint8_t *, size_t))(void (*)(void))GetProcAddress(library, \"parse\");\n\
       int result = parse(data, size);\n\
       FreeLibrary(library);\n\
       if (!VirtualAlloc(library, 4096, MEM_RESERVE, PAGE_NOACCESS)) abort();\n\
       return result;\n\
     }\n";

/// A library loaded and unloaded by every input: its counters go away with it,
/// and come back somewhere else. Its edges are seen, numbered the same each
/// time, and the driver never reads the memory that is gone.
#[cfg(any(target_os = "linux", windows))]
#[test]
fn a_library_loaded_for_each_input_keeps_its_edge_numbers() {
    if !have("clang") {
        return;
    }
    // On Windows a DLL gets the driver's functions by way of AddressSanitizer's
    // runtime, and those for the guards are not among them.
    #[cfg(target_os = "linux")]
    let (builds, link, library): (&[&[&str]], &[&str], _) = (
        &[
            &["-fPIC", COUNTERS],
            &["-fPIC", "-fsanitize-coverage=trace-pc-guard,trace-cmp"],
        ],
        &[WRAP_ENDS, "-rdynamic", "-ldl"],
        "plugin.so",
    );
    #[cfg(windows)]
    let (builds, link, library): (&[&[&str]], &[&str], _) =
        (&[&["-fsanitize=address", COUNTERS]], &[], "plugin.dll");
    for flags in builds {
        let harness = Harness::clang(flags, link, LOADS_A_PLUGIN);
        let plugin = harness.map("plugin.c");
        std::fs::write(
            &plugin,
            "#include <stddef.h>\n#include <stdint.h>\n\
             #if defined(_WIN32)\n__declspec(dllexport)\n#endif\n\
             int parse(const uint8_t *data, size_t size) {\n\
               int n = 0;\n\
               for (size_t i = 0; i < size; i++) { if (data[i] == 'x') n += 2; else n--; }\n\
               return n & 1;\n\
             }\n",
        )
        .unwrap();
        run_checked(
            Command::new("clang")
                .args(["-O1", "-shared"])
                .args(*flags)
                .arg("-o")
                .arg(harness.map(library))
                .arg(&plugin),
        );
        let mut looped = Loop::start(harness.command());
        harness.take_edges();
        let mut seen = Vec::new();
        for _ in 0..5 {
            assert!(looped.run(b"xy"), "{flags:?}: the harness lives on");
            seen.push(harness.take_edges());
        }
        assert!(seen[0].len() >= 4, "{flags:?}: {:?}", seen[0]);
        assert!(
            seen.iter().all(|edges| *edges == seen[0]),
            "{flags:?}: the same input reaches the same edges: {seen:?}"
        );
    }
}

/// What an input reached is in the maps too when a shared library ends the
/// process for the target, whichever way the library has the function's address,
/// or a plug-in loaded for the input does; and when a library unloads the plug-in.
#[cfg(target_os = "linux")]
#[test]
fn a_call_in_a_library_that_ends_a_run_or_a_plugin_loses_no_edges() {
    if !have("clang") {
        return;
    }
    const TARGET: &str = "#include <dlfcn.h>\n#include <stdlib.h>\n\
         void leave(int how); void unload(void *library);\n\
         static volatile int sink;\n\
         __attribute__((noinline)) static void only_here(int n) { for (int i = 0; i < n; i++) sink += i; }\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           if (size < 2) return 0;\n\
           only_here(data[1]);\n\
           if (data[0] == '_' || data[0] == 'E') leave(data[0]);\n\
           if (data[0] == 'p' || data[0] == 'u') {\n\
             void *library = dlopen(\"./plugin.so\", RTLD_NOW);\n\
             if (!library) abort();\n\
             ((void (*)(int, int))dlsym(library, \"plugin\"))(data[0], data[1]);\n\
             unload(library);\n\
           }\n\
           return 0;\n\
         }\n";
    const HELPER: &str = "#include <dlfcn.h>\n#include <stdlib.h>\n#include <unistd.h>\n\
         void leave(int how) { if (how == '_') _exit(4); _Exit(5); }\n\
         void unload(void *library) { dlclose(library); }\n";
    const PLUGIN: &str = "#include <unistd.h>\n\
         static volatile int sink;\n\
         void plugin(int how, int n) {\n\
           for (int i = 0; i < n; i++) sink += i;\n\
           if (how == 'p') _exit(6);\n\
         }\n";
    let library = |harness: &Harness, name: &str, source: &str, flags: &[&str]| {
        let path = harness.map(&format!("{name}.c"));
        std::fs::write(&path, source).unwrap();
        run_checked(
            Command::new("clang")
                .args(["-O1", "-shared", "-fPIC", "-D_GNU_SOURCE"])
                .args(flags)
                .arg("-o")
                .arg(harness.map(&format!("{name}.so")))
                .arg(&path),
        );
    };
    for sanitizer in [&[][..], &["-fsanitize=address"]] {
        for bound in [
            &["-Wl,-z,relro,-z,now"][..],
            &["-Wl,-z,lazy", "-Wl,-z,norelro"],
            &["-fno-plt", "-Wl,-z,relro"],
        ] {
            let what = format!("{sanitizer:?} {bound:?}");
            // The harness is linked against the helper, which has to be there.
            let helper = tempfile::tempdir().unwrap();
            let source = helper.path().join("helper.c");
            std::fs::write(&source, HELPER).unwrap();
            let object = helper.path().join("libhelper.so");
            run_checked(
                Command::new("clang")
                    .args(["-O1", "-shared", "-fPIC", "-D_GNU_SOURCE"])
                    .args(bound)
                    .arg("-o")
                    .arg(&object)
                    .arg(&source),
            );
            let object = object.display().to_string();
            let mut flags = vec![COUNTERS];
            flags.extend_from_slice(sanitizer);
            let harness = Harness::clang(
                &flags,
                &[
                    WRAP_ENDS,
                    "-rdynamic",
                    &object,
                    &format!("-Wl,-rpath,{}", helper.path().display()),
                    "-ldl",
                ],
                TARGET,
            );
            let mut plugin_flags = vec![COUNTERS];
            plugin_flags.extend_from_slice(bound);
            library(&harness, "plugin", PLUGIN, &plugin_flags);

            let run = |input: &[u8]| {
                let status = harness.run_file(input).status;
                let loops = harness
                    .read("cnt")
                    .iter()
                    .filter(|&&count| count >= 8)
                    .count();
                (status.code(), harness.take_edges(), loops)
            };
            let (code, clean, own) = run(b"-\x09");
            assert_eq!(code, Some(0), "{what}");
            assert!(own >= 1, "{what}: the target's nine iterations: {clean:?}");
            for (how, code) in [(b'_', 4), (b'E', 5)] {
                let (status, edges, loops) = run(&[how, 9]);
                assert_eq!(status, Some(code), "{what}");
                assert_eq!(loops, own, "{what}, {}: {edges:?}", char::from(how));
            }
            for (how, code) in [(b'p', 6), (b'u', 0)] {
                let (status, edges, loops) = run(&[how, 9]);
                assert_eq!(status, Some(code), "{what}");
                assert!(
                    loops > own,
                    "{what}, {}: the plug-in's nine iterations: {edges:?}",
                    char::from(how)
                );
            }
        }
    }
}

/// A program with more instrumented libraries than the driver once had room
/// for: the edges of every one of them are recorded.
#[cfg(target_os = "linux")]
#[test]
fn the_counters_of_every_library_are_read() {
    if !have("clang") {
        return;
    }
    const LIBRARIES: usize = 24;
    let calls: String = (0..LIBRARIES)
        .map(|n| format!("n += part{n}(size);"))
        .collect();
    let declarations: String = (0..LIBRARIES)
        .map(|n| format!("int part{n}(size_t);"))
        .collect();
    let dir = tempfile::tempdir().unwrap();
    let mut link = vec![format!("-Wl,-rpath,{}", dir.path().display())];
    for n in 0..LIBRARIES {
        let source = dir.path().join(format!("part{n}.c"));
        std::fs::write(
            &source,
            format!(
                "#include <stddef.h>\nint part{n}(size_t size) {{ return (int)size + {n}; }}\n"
            ),
        )
        .unwrap();
        let library = dir.path().join(format!("libpart{n}.so"));
        run_checked(
            Command::new("clang")
                .args(["-O1", "-shared", "-fPIC", COUNTERS, "-o"])
                .arg(&library)
                .arg(&source),
        );
        link.push(library.display().to_string());
    }
    let link: Vec<&str> = link.iter().map(String::as_str).collect();
    let harness = Harness::clang(
        &[COUNTERS],
        &link,
        &format!(
            "{declarations}\nint bhf_run_one(const uint8_t *data, size_t size) \
             {{ int n = 0; (void)data; {calls} return n; }}\n"
        ),
    );
    assert!(harness.run_file(b"abc").status.success());
    assert!(harness.take_edges().len() > LIBRARIES);
}

/// The same input reaches the same edges in every process. GCC's `trace-pc`
/// gives an edge by its address, and a position-independent program is loaded
/// somewhere else each time.
#[cfg(target_os = "linux")]
#[test]
fn gcc_edges_have_the_same_numbers_in_every_process() {
    if !have("gcc") {
        return;
    }
    let harness = Harness::build(
        "gcc",
        &["-fPIE", "-fsanitize-coverage=trace-pc,trace-cmp"],
        &["-pie"],
        "static volatile int sink;\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           for (size_t i = 0; i < size; i++) { if (data[i] == 'a') sink++; else sink += 2; }\n\
           return 0;\n\
         }\n",
    );
    let runs: Vec<_> = (0..4)
        .map(|_| {
            assert!(harness.run_file(b"abab").status.success());
            harness.take_edges()
        })
        .collect();
    assert!(runs[0].len() >= 3, "{:?}", runs[0]);
    assert!(runs.iter().all(|edges| *edges == runs[0]), "{runs:?}");
}

/// The engine's side of the file in which it shares what it has seen with the
/// driver (`BHF_COV_SEEN_SHM`): a word of the driver's, one of its own, the depth
/// from which on a stack is new, and, from the second page on, the classes of hit
/// counts it has seen of each edge. After them come the inputs it made ahead.
struct Seen<'a>(&'a Harness);

impl Seen<'_> {
    const CLASSES: usize = 4096;
    const AHEAD: usize = Self::CLASSES + (1 << 16);
    const AHEAD_BYTES: usize = 256 << 10;
    const WRITTEN: u32 = 1;
    const NOTHING_NEW: u32 = 2;

    fn command(&self) -> Command {
        self.0
            .store("seen", 0, &vec![0; Self::AHEAD + Self::AHEAD_BYTES]);
        self.deeper_from(u64::MAX);
        self.again()
    }

    /// For another process that goes on with what was seen so far.
    fn again(&self) -> Command {
        let mut command = self.0.command();
        command
            .env("BHF_COV_SEEN_SHM", self.0.map("seen"))
            .env("BHF_STACK_DEPTH_SHM", self.0.map("depth"));
        command
    }

    /// Before a run: whether its hit counts are wanted whatever they show.
    fn begin(&self, wanted: bool) {
        let mut words = [0u8; 8];
        words[4] = u8::from(wanted);
        self.0.store("seen", 0, &words);
        self.0.store("depth", 0, &[0; 8]);
        self.0.clear("cov");
        self.0.clear("cnt");
    }

    /// A stack of `depth` bytes or more is one the engine has not seen.
    fn deeper_from(&self, depth: u64) {
        self.0.store("seen", 8, &depth.to_ne_bytes());
    }

    fn said(&self) -> u32 {
        word(&self.0.read("seen"), 0)
    }

    /// Leave `inputs` for the driver to run one after another from the one at
    /// `from` on, and to stop at the end of one once it took `within` with them.
    fn lay_out(&self, inputs: &[&[u8]], from: usize, within: Duration) {
        let store = |at: u64, words: Vec<usize>| {
            let words: Vec<u8> = words
                .into_iter()
                .flat_map(|word| u32::try_from(word).unwrap().to_ne_bytes())
                .collect();
            self.0.store("seen", at, &words);
        };
        let mut end = 0;
        let ends = inputs.iter().map(|input| {
            end += input.len();
            end
        });
        store(16, vec![from, inputs.len(), within.as_millis() as usize]);
        store(32, ends.collect());
        self.0.store("seen", Self::AHEAD as u64, &inputs.concat());
    }

    /// Whether the driver said that it stops at an input that raised an event, or
    /// that none can.
    fn counts_events(&self) -> bool {
        word(&self.0.read("seen"), 28) == 1
    }

    /// Which of them it ran last.
    fn ran_last(&self) -> usize {
        word(&self.0.read("seen"), 16) as usize
    }

    /// What the maps hold that was not seen before, by edge. It is from now on,
    /// if `learn`.
    fn news(&self, learn: bool) -> Vec<usize> {
        let class = |hits: u8| match hits {
            0 => 0u8,
            1 => 1,
            2 => 2,
            3 => 4,
            4..=7 => 8,
            8..=15 => 16,
            16..=31 => 32,
            32..=127 => 64,
            128.. => 128,
        };
        let mut classes = self.0.read("seen")[Self::CLASSES..Self::AHEAD].to_vec();
        let mut news = Vec::new();
        for (edge, hits) in self.0.read("cnt").into_iter().enumerate() {
            if class(hits) & !classes[edge] != 0 {
                news.push(edge);
                classes[edge] |= class(hits);
            }
        }
        if learn {
            self.0.store("seen", Self::CLASSES as u64, &classes);
        }
        news
    }
}

/// The driver as it is built, and without the instructions that look at many
/// counters at once.
const VECTORS: [&[&str]; 2] = [&[], &["-DBHF_NO_VECTORS"]];

/// Most inputs show nothing the engine has not seen: no edge, and no edge hit
/// so often or so seldom. The driver sees that for itself, says so, and leaves
/// the maps as they were, which the engine then has not to read or to clear.
#[test]
fn an_input_that_shows_nothing_new_leaves_nothing_in_the_maps() {
    if !have("clang") {
        return;
    }
    const TARGET: &str = "#include <stdlib.h>\nstatic volatile int sink;\nvoid *volatile kept;\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           if (size < 2) return 0;\n\
           if (data[0] == 'b') sink += 2;\n\
           if (data[0] == 'k') kept = malloc(100);\n\
           for (unsigned i = 0; i < data[1]; i++) sink++;\n\
           if (data[0] == 'x') abort();\n\
           return 0;\n\
         }\n";
    for driver_flags in VECTORS {
        let harness = Harness::with_driver(
            driver_flags,
            "clang",
            &[COUNTERS, "-fsanitize=address"],
            &[],
            TARGET,
        );
        let seen = Seen(&harness);
        let mut looped = Loop::start(seen.command());
        let run = |looped: &mut Loop, input: &[u8], wanted: bool| {
            seen.begin(wanted);
            let answer = looped.feed(input);
            (seen.said(), answer)
        };
        let empty = |name: &str| harness.read(name).iter().all(|byte| *byte == 0);

        assert_eq!(run(&mut looped, b"a\x01", false), (Seen::WRITTEN, Some(1)));
        assert!(!harness.take_edges().is_empty());
        assert_eq!(run(&mut looped, b"a\x01", false), (Seen::WRITTEN, Some(1)));
        assert!(!seen.news(true).is_empty(), "the engine learns it only now");
        for _ in 0..3 {
            let same = run(&mut looped, b"a\x01", false);
            assert_eq!(same, (Seen::NOTHING_NEW, Some(1)));
            assert!(empty("cov") && empty("cnt"));
        }
        // Another edge.
        assert_eq!(run(&mut looped, b"b\x01", false).0, Seen::WRITTEN);
        let news = seen.news(true);
        let edges = harness.take_edges();
        assert!(
            edges.len() > news.len() && !news.is_empty(),
            "all of it is there"
        );
        assert_eq!(run(&mut looped, b"b\x01", false).0, Seen::NOTHING_NEW);

        // Every count an edge can have, and what the engine makes of it.
        let mut written = 0;
        for hits in 0..=255 {
            let input = [b'a', hits];
            assert_eq!(run(&mut looped, &input, true).0, Seen::WRITTEN, "wanted");
            let is_news = !seen.news(false).is_empty();
            let said = run(&mut looped, &input, false).0;
            let expected = [Seen::NOTHING_NEW, Seen::WRITTEN][usize::from(is_news)];
            assert_eq!(said, expected, "{hits} rounds, {driver_flags:?}");
            assert_eq!(seen.news(true).is_empty(), !is_news);
            written += usize::from(is_news);
        }
        assert!((8..=17).contains(&written), "{written}");

        // One that kept memory is looked into by its path.
        if cfg!(target_os = "linux") {
            assert_eq!(run(&mut looped, b"k\x01", false), (Seen::WRITTEN, Some(2)));
            assert!(!seen.news(true).is_empty());
            assert_eq!(run(&mut looped, b"k\x01", false), (Seen::WRITTEN, Some(2)));
            assert!(seen.news(true).is_empty());
        }

        // One that ends the process.
        assert_eq!(run(&mut looped, b"x\x01", false), (Seen::WRITTEN, None));
        assert!(!seen.news(false).is_empty());
    }
}

/// The engine makes several inputs before it knows what became of the first of
/// them, since nearly all show nothing. The driver runs them one after another
/// without a word, up to one that does show something, or keeps memory, or ends
/// the process: which one that was it leaves in the file.
#[test]
fn inputs_made_ahead_run_until_one_shows_something() {
    if !have("clang") {
        return;
    }
    let harness = Harness::clang(
        &[COUNTERS, "-fsanitize=address"],
        &[],
        "#include <stdio.h>\n#include <stdlib.h>\n\
         #if defined(_WIN32)\n#include <windows.h>\n#define usleep(us) Sleep((us) / 1000)\n\
         #else\n#include <unistd.h>\n#endif\n\
         static volatile int sink;\nvoid *volatile kept;\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           FILE *ran = fopen(\"ran\", \"a\");\n\
           fprintf(ran, \"%.*s \", (int)size, (const char *)data);\n\
           fclose(ran);\n\
           if (!size) return 0;\n\
           if (data[0] == 'n') sink += 2;\n\
           if (data[0] == 'k') kept = malloc(100);\n\
           if (data[0] == 's') usleep(60000);\n\
           if (data[0] == 'e') exit(3);\n\
           if (data[0] == 'o') sink += data[size];\n\
           return 0;\n\
         }\n",
    );
    let seen = Seen(&harness);
    let ran = || {
        let ran = String::from_utf8(harness.read("ran")).unwrap();
        let _ = std::fs::remove_file(harness.map("ran"));
        let ran: Vec<String> = ran.split_terminator(' ').map(str::to_owned).collect();
        ran
    };
    let long = Duration::from_secs(60);
    let mut looped = Loop::start(seen.command());
    let go_on = |looped: &mut Loop, inputs: &[&[u8]], from: usize, within: Duration| {
        seen.lay_out(inputs, from, within);
        seen.begin(false);
        let answer = looped.go_on();
        (answer, seen.ran_last(), seen.said())
    };
    // What is known: these, each run on its own.
    for input in [&b"a"[..], b"k", b"s", b""] {
        seen.begin(false);
        looped.run(input);
        seen.news(true);
    }
    seen.begin(false);
    looped.run(b"n");
    let edges_of_n = harness.take_edges();
    ran();

    let inputs: [&[u8]; 6] = [b"a", b"", b"aa", b"n", b"a4", b"a5"];
    let stopped = go_on(&mut looped, &inputs, 0, long);
    assert_eq!(stopped, (Some(1), 3, Seen::WRITTEN));
    assert_eq!(ran(), ["a", "", "aa", "n"]);
    assert!(!seen.news(true).is_empty());
    assert_eq!(
        harness.take_edges(),
        edges_of_n,
        "those before it left none"
    );
    // The rest, when the engine has looked at that one.
    let rest = go_on(&mut looped, &inputs, 4, long);
    assert_eq!(rest, (Some(1), 5, Seen::NOTHING_NEW));
    assert_eq!(ran(), ["a4", "a5"]);
    assert!(harness.take_edges().is_empty());

    // Time is up: the engine has other things to do too.
    let within = Duration::from_millis(20);
    let late = go_on(&mut looped, &[b"a", b"s", b"a"], 0, within);
    assert_eq!(late, (Some(1), 1, Seen::NOTHING_NEW));

    if cfg!(target_os = "linux") {
        let kept = go_on(&mut looped, &[b"a", b"k", b"a"], 0, long);
        assert_eq!(kept, (Some(2), 1, Seen::WRITTEN));
    }
    ran();

    // Each has a block of its own size: this one reads the byte after it.
    let crash: [&[u8]; 4] = [b"a", b"a", b"over", b"a"];
    let crashed = go_on(&mut looped, &crash, 0, long);
    assert_eq!((crashed.0, crashed.1), (None, 2));
    assert_eq!(ran(), ["a", "a", "over"]);
    // Another process has the rest.
    let mut looped = Loop::start(seen.again());
    let rest = go_on(&mut looped, &crash, 3, long);
    assert_eq!((rest.0, rest.1), (Some(1), 3));
    let exited = go_on(&mut looped, &[b"a", b"exit", b"a"], 0, long);
    assert_eq!((exited.0, exited.1), (None, 1));
    ran();

    // What the target wrote over is not run, nor is what there is no file for.
    let mut looped = Loop::start(seen.again());
    harness.store("seen", 16, &[0; 8]);
    seen.lay_out(&[b"a", b"a"], 0, long);
    harness.store("seen", 32 + 4, &u32::MAX.to_ne_bytes());
    seen.begin(false);
    assert_eq!((looped.go_on(), seen.ran_last()), (Some(1), 0));
    assert_eq!(ran(), ["a"]);
    let mut looped = Loop::start(harness.command());
    assert_eq!(looped.go_on(), Some(1));
    assert!(looped.run(b"b"));
    assert_eq!(ran(), ["b"]);
}

/// What the engine finds in the event log after a round is of the input that
/// ended it. So one that left something there does, as the runtrace shim counts
/// it, and the engine is told whether the harness can tell. Where there is no
/// shim, no input leaves anything there, and that is what the engine is told.
#[test]
fn an_input_that_raised_an_event_ends_a_round() {
    if !have("clang") {
        return;
    }
    const TARGET: &str = "static uint64_t events;\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           if (size && data[0] == 'e') events++;\n\
           return 0;\n\
         }\n";
    let run = |source: &str| {
        let harness = Harness::clang(&[COUNTERS], &[], source);
        let seen = Seen(&harness);
        let mut looped = Loop::start(seen.command());
        let counts_events = seen.counts_events();
        for input in [&b"a"[..], b"e"] {
            seen.begin(false);
            assert!(looped.run(input));
            seen.news(true);
        }
        seen.lay_out(&[b"a", b"a", b"e", b"a"], 0, Duration::from_secs(60));
        seen.begin(false);
        assert_eq!(looped.go_on(), Some(1));
        let stopped_at = seen.ran_last();
        assert_eq!(seen.said(), Seen::NOTHING_NEW);
        (counts_events, stopped_at)
    };
    let has_a_shim = cfg!(target_os = "linux");
    assert_eq!(run(TARGET), (!has_a_shim, 3));
    if has_a_shim {
        let stands_for_the_shim = |answer: &str| {
            format!(
                "{TARGET}const volatile uint64_t *bhf_shim_event_count(void) {{ return {answer}; }}\n"
            )
        };
        assert_eq!(run(&stands_for_the_shim("&events")), (true, 2));
        assert_eq!(run(&stands_for_the_shim("0")), (false, 3));
    }
}

/// A deeper stack is news without a new edge, and so is a comparison that got
/// further. The engine then wants the edges of the input that did it.
#[cfg(target_os = "linux")]
#[test]
fn an_input_with_other_news_leaves_its_edges_in_the_maps() {
    if !have("clang") {
        return;
    }
    let harness = Harness::clang(
        &[COUNTERS_AND_STACK],
        &[],
        "static volatile int sink;\n\
         __attribute__((noinline)) static void leaf(void) { sink++; }\n\
         __attribute__((noinline)) static void there(void) { leaf(); sink++; }\n\
         __attribute__((noinline)) static void far(unsigned bytes) {\n\
           volatile char room[bytes + 1];\n\
           room[bytes] = 1;\n\
           there();\n\
           sink += room[bytes];\n\
         }\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           if (size) far(data[0] * 1000u);\n\
           return 0;\n\
         }\n",
    );
    let seen = Seen(&harness);
    let mut looped = Loop::start(seen.command());
    let run = |looped: &mut Loop, input: &[u8]| {
        seen.begin(false);
        assert!(looped.run(input));
        let depth = u64::from_ne_bytes(harness.read("depth").try_into().unwrap());
        (seen.said(), depth)
    };
    run(&mut looped, &[1]);
    seen.news(true);
    let (said, shallow) = run(&mut looped, &[1]);
    assert_eq!(said, Seen::NOTHING_NEW);
    let (said, deep) = run(&mut looped, &[50]);
    assert_eq!(said, Seen::NOTHING_NEW, "as deep as that is known");
    assert!(
        shallow >= 1000 && deep >= shallow + 48_000,
        "{shallow} {deep}"
    );

    seen.deeper_from(deep);
    assert_eq!(run(&mut looped, &[1]).0, Seen::NOTHING_NEW);
    assert_eq!(run(&mut looped, &[50]), (Seen::WRITTEN, deep));
    assert!(!harness.take_edges().is_empty());
    seen.deeper_from(deep + 1);
    assert_eq!(run(&mut looped, &[50]).0, Seen::NOTHING_NEW);

    let mut command = seen.command();
    command.env("BHF_CMP_PROGRESS_SHM", harness.map("progress"));
    let mut looped = Loop::start(command);
    for _ in 0..2 {
        assert_eq!(run(&mut looped, &[1]).0, Seen::WRITTEN);
        seen.news(true);
    }
}

/// Wherever an edge's counter is among the others, the driver sees it: the first
/// time each is hit is news, and the second is not.
#[test]
fn the_driver_sees_the_counter_of_every_edge() {
    if !have("clang") {
        return;
    }
    const EDGES: usize = 300;
    let cases: String = (0..EDGES)
        .map(|n| format!("case {n}: __asm__ volatile(\"\" : : \"r\"({n})); sink++; break;\n"))
        .collect();
    let source = format!(
        "static volatile int sink;\n\
         int bhf_run_one(const uint8_t *data, size_t size) {{\n\
           if (size < 2) return 0;\n\
           switch (data[0] | data[1] << 8) {{\n{cases}}}\n\
           return 0;\n\
         }}\n"
    );
    for driver_flags in VECTORS {
        let harness = Harness::with_driver(driver_flags, "clang", &[COUNTERS], &[], &source);
        let seen = Seen(&harness);
        let mut looped = Loop::start(seen.command());
        let mut reached = std::collections::BTreeSet::new();
        for case in 0..=EDGES as u16 {
            for expected in [Seen::WRITTEN, Seen::NOTHING_NEW] {
                seen.begin(false);
                assert!(looped.run(&case.to_le_bytes()));
                assert_eq!(seen.said(), expected, "case {case}, {driver_flags:?}");
                reached.extend(seen.news(true));
            }
        }
        assert!(reached.len() > EDGES, "{}", reached.len());
    }
}

/// The driver can only speak for the counters. With edges that come to the maps
/// another way all is written as ever, and where it knows of none it says nothing.
#[test]
fn a_harness_with_other_edges_writes_them_all() {
    if !have("clang") {
        return;
    }
    for (coverage, expected) in [
        (&["-fsanitize-coverage=trace-pc-guard"][..], true),
        (&[], false),
    ] {
        let harness = Harness::clang(
            coverage,
            &[],
            "static volatile int sink;\n\
             int bhf_run_one(const uint8_t *data, size_t size) {\n\
               if (size && data[0] == 'a') sink++;\n\
               return 0;\n\
             }\n",
        );
        let seen = Seen(&harness);
        let mut looped = Loop::start(seen.command());
        for _ in 0..2 {
            seen.begin(false);
            assert!(looped.run(b"a"));
            assert_ne!(seen.said(), Seen::NOTHING_NEW, "{coverage:?}");
            seen.news(true);
            assert_eq!(!harness.take_edges().is_empty(), expected);
        }
    }
}

/// A target with more edges than a 64 KiB map holds: in a map of the size the
/// engine asks for, each has a byte of its own.
#[test]
fn the_edge_maps_are_as_large_as_the_engine_asks() {
    if !have("clang") {
        return;
    }
    // Every line is a branch of its own; the input takes one side of each.
    const FUNCTIONS: usize = 400;
    const BRANCHES: usize = 100;
    let mut source = String::from("static volatile unsigned sink;\n");
    let mut calls = String::new();
    for f in 0..FUNCTIONS {
        source.push_str(&format!("static void part{f}(unsigned c) {{\n"));
        for n in 0..BRANCHES {
            source.push_str(&format!("if (sink + c == {n}u) sink = {n}u;\n"));
        }
        source.push_str("}\n");
        calls.push_str(&format!("part{f}(c);\n"));
    }
    source.push_str(&format!(
        "int bhf_run_one(const uint8_t *data, size_t size) {{\n\
         unsigned c = size ? data[0] : 0;\n{calls}return 0; }}\n"
    ));
    let harness = Harness::clang(&["-O0", COUNTERS], &[], &source);
    let run = |bytes: &str| {
        for map in ["cov", "cnt", "extent"] {
            let _ = std::fs::remove_file(harness.map(map));
        }
        std::fs::write(harness.map("input.bin"), b"\xff").unwrap();
        let mut command = harness.command();
        command.arg(harness.map("input.bin"));
        if !bytes.is_empty() {
            command.env("BHF_COV_MAP_BYTES", bytes);
        }
        assert!(command.status().unwrap().success());
        let edges = word(&harness.read("extent"), 0);
        (harness.read("cov").len(), edges, harness.take_edges().len())
    };
    let (len, edges, small) = run("");
    assert_eq!(len, 1 << 16);
    assert!(edges > 1 << 16, "{edges} edges are more than the map holds");
    let (len, _, whole) = run("131072");
    assert_eq!(len, 1 << 17);
    assert!(
        whole > small && whole >= FUNCTIONS * BRANCHES,
        "{small} bytes for {whole} edges"
    );
    for unusable in ["100000", "1024", "999999999999", "x"] {
        assert_eq!(run(unusable).0, 1 << 16, "{unusable}");
    }
}

const COMPARES: &str = "#include <string.h>\n\
     static volatile int sink;\n\
     int bhf_run_one(const uint8_t *data, size_t size) {\n\
       uint32_t word; uint16_t half;\n\
       if (size < 40) return 0;\n\
       memcpy(&word, data, 4); memcpy(&half, data + 4, 2);\n\
       if (word == 0x11223344u) sink++;\n\
       if (half == 0x5566u) sink++;\n\
       for (size_t i = 8; i < size; i++) if (data[i] == (uint8_t)(i * 7)) sink++;\n\
       if (memcmp(data + 8, \"magicword\", 9) == 0) sink++;\n\
       return 0;\n\
     }\n";

/// The records of the operand ring, by the layout `cmplog::ring` reads.
#[derive(Debug, PartialEq)]
struct Pair {
    site: u32,
    flags: u8,
    a: Vec<u8>,
    b: Vec<u8>,
}

fn ring(map: &[u8]) -> Vec<Pair> {
    let used = word(map, 4);
    assert_ne!(used & 0x8000_0000, 0, "records of this layout");
    let mut at = 8;
    let end = 8 + (used & 0x7fff_ffff) as usize;
    let mut pairs = Vec::new();
    while at < end {
        let (la, lb) = (usize::from(map[at + 5]), usize::from(map[at + 6]));
        pairs.push(Pair {
            site: word(map, at),
            flags: map[at + 4],
            a: map[at + 8..at + 8 + la].to_vec(),
            b: map[at + 8 + la..at + 8 + la + lb].to_vec(),
        });
        at += (8 + la + lb + 3) & !3;
    }
    assert_eq!(at, end);
    pairs
}

/// The tokens of the token log, by the layout the engine reads.
fn tokens(log: &[u8]) -> Vec<Vec<u8>> {
    let mut at = 4;
    let mut tokens = Vec::new();
    while at < 4 + word(log, 0) as usize {
        let len = usize::from(log[at]);
        tokens.push(log[at + 1..at + 1 + len].to_vec());
        at += 1 + len;
    }
    tokens
}

/// Comparisons are recorded for the inputs the engine arms the ring for, each
/// site's first few pairs only, with the constant side marked; the tokens they
/// teach are the constants, in both byte orders.
#[test]
fn comparisons_are_recorded_for_the_inputs_the_ring_is_armed_for() {
    if !have("clang") {
        return;
    }
    let harness = Harness::clang(&[COUNTERS, "-fsanitize=address"], &[], COMPARES);
    let mut command = harness.command();
    command
        .env("BHF_CMP_SHM", harness.map("ring"))
        .env("BHF_VP_SHM", harness.map("tokens"));
    let mut looped = Loop::start(command);
    let mut input = vec![b'.'; 2000];
    input[..6].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
    assert!(looped.run(&input));
    assert_eq!(word(&harness.read("ring"), 4), 0, "not armed, not recorded");
    assert_eq!(word(&harness.read("tokens"), 0), 0, "nor any token");

    harness.store("ring", 0, &[1, 0, 0, 0, 0, 0, 0, 0]);
    assert!(looped.run(&input));
    let pairs = ring(&harness.read("ring"));
    let with = |operand: &[u8]| {
        pairs
            .iter()
            .find(|pair| pair.a == operand || pair.b == operand)
            .unwrap_or_else(|| panic!("{operand:02x?} is not in {pairs:?}"))
    };
    let four = with(&0x1122_3344u32.to_le_bytes());
    assert_eq!(
        (&four.a[..], &four.b[..]),
        (&[0x44, 0x33, 0x22, 0x11][..], &[1, 2, 3, 4][..])
    );
    assert_eq!(four.flags, 1 | 2, "an integer pair whose first is constant");
    let two = with(&0x5566u16.to_le_bytes());
    assert_ne!(two.site, four.site, "each comparison has its own site");
    let text = with(b"magicword");
    assert_eq!((text.site, text.flags), (0, 0));
    assert_eq!(text.a, vec![b'.'; 9]);
    let looping = pairs
        .iter()
        .filter(|pair| pair.a.len() == 1 && pair.b.len() == 1)
        .count();
    assert!(
        (1..=8 * 2).contains(&looping),
        "a loop over 2,000 bytes leaves room for the rest: {looping} pairs"
    );

    let learnt = tokens(&harness.read("tokens"));
    for token in [
        &[0x44, 0x33, 0x22, 0x11][..],
        &[0x11, 0x22, 0x33, 0x44][..],
        &[0x66, 0x55][..],
        &[0x55, 0x66][..],
    ] {
        assert!(
            learnt.iter().any(|t| t == token),
            "{token:02x?} {learnt:02x?}"
        );
    }
    assert!(
        !learnt.iter().any(|t| t == &[1, 2, 3, 4]),
        "what the input held is no token: {learnt:02x?}"
    );

    harness.store("ring", 0, &[0; 8]);
    assert!(looped.run(&input));
    assert_eq!(word(&harness.read("ring"), 4), 0, "disarmed again");
}

/// A target that says how many calls of the comparison hooks its own code has,
/// of the two it is compiled with, each time an input runs.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const COUNTS_CALLS: &str = "#include <string.h>\n#include <unistd.h>\n#include <fcntl.h>\n\
     #include <stdlib.h>\n#include <pthread.h>\n\
     #define HOOK __sanitizer_cov_trace_const_cmp4\n\
     #define PLAIN __attribute__((noinline, no_sanitize(\"coverage\")))\n\
     extern void HOOK(uint32_t, uint32_t);\n\
     static volatile int sink;\n\
     __attribute__((noinline)) static void gate(uint32_t word) {\n\
       if (word == 0x11223344u) sink++;\n\
       if ((word ^ sink) == 0x55667788u) sink++;\n\
     }\n\
     PLAIN static int calls(void) {\n\
       const unsigned char *at = (const unsigned char *)gate, *to = (const unsigned char *)HOOK;\n\
       int n = 0;\n\
     #if defined(__x86_64__)\n\
       for (int i = 0; i < 200; i++) {\n\
         int32_t by; memcpy(&by, at + i + 1, 4);\n\
         n += at[i] == 0xe8 && at + i + 5 + by == to;\n\
       }\n\
     #else\n\
       for (int i = 0; i < 400; i += 4) {\n\
         uint32_t word; memcpy(&word, at + i, 4);\n\
         n += word >> 26 == 0x25 && at + i + (int32_t)(word << 6) / 16 == to;\n\
       }\n\
     #endif\n\
       return n;\n\
     }\n\
     PLAIN static void *sleeps(void *arg) { pause(); return arg; }\n\
     int bhf_run_one(const uint8_t *data, size_t size) {\n\
       uint32_t word; char text; int fd; pthread_t thread;\n\
       if (size < 6) return 0;\n\
       memcpy(&word, data, 4); gate(word);\n\
       if (!memcmp(data, \"thread\", 6)) pthread_create(&thread, 0, sleeps, 0);\n\
       text = (char)('0' + calls());\n\
       fd = open(getenv(\"CALLS\"), O_WRONLY | O_CREAT | O_APPEND, 0600);\n\
       if (write(fd, &text, 1) != 1) abort();\n\
       close(fd);\n\
       return 0;\n\
     }\n";

/// The instrumented code calls a hook for each comparison, which costs a target
/// that compares much up to half of its time. In the loop those calls are there
/// for the inputs that are recorded, and only for those.
#[test]
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn the_hooks_are_called_for_the_inputs_that_are_recorded() {
    if !have("clang") {
        return;
    }
    let harness = Harness::clang(
        &[COUNTERS, "-fsanitize=address", "-pthread"],
        &[],
        COUNTS_CALLS,
    );
    let command = || {
        let mut command = harness.command();
        command
            .env("BHF_CMP_SHM", harness.map("ring"))
            .env("CALLS", harness.map("calls"));
        command
    };
    let arm = |on: u8| harness.store("ring", 0, &[on, 0, 0, 0, 0, 0, 0, 0]);
    let calls = || String::from_utf8(harness.read("calls")).unwrap();

    let mut looped = Loop::start(command());
    for input in [b"inputs", b"others"] {
        assert!(looped.run(input));
    }
    assert_eq!(calls(), "00", "nothing is recorded");
    for round in 1..=2 {
        arm(1);
        assert!(looped.run(b"inputs"));
        let constants: Vec<_> = ring(&harness.read("ring"))
            .into_iter()
            .map(|pair| pair.a)
            .collect();
        for constant in [0x1122_3344u32, 0x5566_7788] {
            assert!(
                constants.contains(&constant.to_le_bytes().to_vec()),
                "{constant:x} in {constants:x?}"
            );
        }
        arm(0);
        assert!(looped.run(b"inputs"));
        assert_eq!(calls(), "00".to_string() + &"20".repeat(round));
    }

    // With a second thread the code is changed once more, back to what it was
    // compiled to, and then left alone.
    assert!(looped.run(b"thread"));
    arm(1);
    assert!(looped.run(b"inputs"));
    arm(0);
    assert!(looped.run(b"inputs"));
    assert!(looped.run(b"inputs"));
    assert_eq!(calls(), "0020200222");
    drop(looped);

    // A run on a file is one input: its code is as it was compiled.
    std::fs::remove_file(harness.map("calls")).unwrap();
    std::fs::write(harness.map("input.bin"), b"inputs").unwrap();
    run_checked(command().arg(harness.map("input.bin")));
    assert_eq!(calls(), "2");

    // So is that of a loop whose every input is recorded.
    std::fs::remove_file(harness.map("calls")).unwrap();
    let mut progress = command();
    progress.env("BHF_CMP_PROGRESS_SHM", harness.map("progress"));
    let mut looped = Loop::start(progress);
    assert!(looped.run(b"inputs"));
    assert!(looped.run(b"inputs"));
    assert_eq!(calls(), "22");
}

/// How many pairs each site has in the ring.
fn pairs_by_site(pairs: &[Pair]) -> HashMap<u32, usize> {
    let mut by_site = HashMap::new();
    for pair in pairs {
        *by_site.entry(pair.site).or_default() += 1;
    }
    by_site
}

/// A comparison records its first eight pairs, whatever others the program
/// makes: one of a large program's is not left out for those of another.
#[test]
fn each_comparison_of_a_large_program_records_its_first_pairs() {
    if !have("clang") {
        return;
    }
    const COMPARISONS: u32 = 1500;
    let compares: String = (0..COMPARISONS)
        .map(|n| format!("if (word * {}u == other + {n}u) sink++;\n", 2 * n + 3))
        .collect();
    let harness = Harness::clang(
        &[COUNTERS],
        &[],
        &format!(
            "#include <string.h>\nstatic volatile int sink;\n\
             int bhf_run_one(const uint8_t *data, size_t size) {{\n\
             uint32_t word, other; if (size < 8) return 0;\n\
             memcpy(&word, data, 4); memcpy(&other, data + 4, 4);\n\
             for (int i = 0; i < 20; i++, word += 0x01010101u) {{\n{compares}}}\n\
             return 0; }}\n"
        ),
    );
    let mut command = harness.command();
    command.env("BHF_CMP_SHM", harness.map("ring"));
    let mut looped = Loop::start(command);
    for _ in 0..2 {
        harness.store("ring", 0, &[1, 0, 0, 0, 0, 0, 0, 0]);
        assert!(looped.run(b"somebody"));
        let by_site = pairs_by_site(&ring(&harness.read("ring")));
        assert!(by_site.values().all(|pairs| *pairs <= 8), "{by_site:?}");
        let whole = by_site.values().filter(|pairs| **pairs == 8).count();
        // Two that share a place in the driver's count share their eight.
        assert!(whole > COMPARISONS as usize * 97 / 100, "{whole}");
    }
}

/// A switch is a comparison with each of its labels, all of them recorded and
/// learnt, however often a loop comes to it, and so is one after it.
#[test]
fn a_switch_records_each_of_its_labels() {
    if !have("clang") {
        return;
    }
    let labels = |first: u32| (0..12).map(move |n| first + n * 0x0101_0101);
    let cases = |first: u32| -> String {
        labels(first)
            .map(|label| format!("case {label}u: on({label}u); break;\n"))
            .collect()
    };
    let harness = Harness::clang(
        &[COUNTERS],
        &[],
        &format!(
            "#include <string.h>\nstatic volatile uint32_t sink;\n\
             __attribute__((noinline)) static void on(uint32_t label) {{ sink += label; }}\n\
             int bhf_run_one(const uint8_t *data, size_t size) {{\n\
             uint32_t word;\n\
             for (size_t i = 0; i + 4 <= size; i += 4) {{\n\
             memcpy(&word, data + i, 4);\n\
             switch (word) {{\n{}default: break;\n}}\n}}\n\
             for (size_t i = 0; i + 4 <= size; i += 4) {{\n\
             memcpy(&word, data + i, 4);\n\
             switch (word) {{\n{}default: break;\n}}\n}}\n\
             return 0; }}\n",
            cases(0x1122_3344),
            cases(0x2143_6587),
        ),
    );
    let mut command = harness.command();
    command
        .env("BHF_CMP_SHM", harness.map("ring"))
        .env("BHF_VP_SHM", harness.map("tokens"));
    let mut looped = Loop::start(command);
    // Each label once, which is equal and no pair, among many other values.
    let words: Vec<u8> = labels(0x1122_3344)
        .chain(labels(0x2143_6587))
        .chain((0..400).map(|n| 0x6000_0000 + n))
        .flat_map(u32::to_le_bytes)
        .collect();
    for _ in 0..2 {
        harness.store("ring", 0, &[1, 0, 0, 0, 0, 0, 0, 0]);
        assert!(looped.run(&words));
        let pairs = ring(&harness.read("ring"));
        for label in labels(0x1122_3344).chain(labels(0x2143_6587)) {
            let of_label = pairs
                .iter()
                .filter(|pair| pair.b == label.to_le_bytes() && pair.flags == 1 | 4)
                .count();
            assert_eq!(of_label, 8, "{label:#x}");
        }
    }
    let learnt = tokens(&harness.read("tokens"));
    for label in labels(0x1122_3344).chain(labels(0x2143_6587)) {
        for token in [label.to_le_bytes(), label.to_be_bytes()] {
            assert!(learnt.contains(&token.to_vec()), "{token:02x?}");
        }
    }
}

/// A constant is a token once, however often it is compared with among how many
/// others, and in however many processes: the log has room for each.
#[test]
fn the_token_log_has_each_token_once() {
    if !have("clang") {
        return;
    }
    const CONSTANTS: u32 = 1000;
    let compares: String = (0..CONSTANTS)
        .map(|n| format!("if (word == {}u) sink++;\n", 0x1234_5678 + n * 7919))
        .collect();
    let harness = Harness::clang(
        &[COUNTERS],
        &[],
        &format!(
            "#include <string.h>\nstatic volatile int sink;\n\
             int bhf_run_one(const uint8_t *data, size_t size) {{\n\
             uint32_t word; if (size < 4) return 0; memcpy(&word, data, 4);\n{compares}\
             return 0; }}\n"
        ),
    );
    harness.store("ring", 0, &[0; 8]);
    let mut known = Vec::new();
    for process in 0..2 {
        let mut command = harness.command();
        command
            .env("BHF_CMP_SHM", harness.map("ring"))
            .env("BHF_VP_SHM", harness.map("tokens"));
        let mut looped = Loop::start(command);
        harness.store("ring", 0, &[1, 0, 0, 0, 0, 0, 0, 0]);
        for _ in 0..3 {
            assert!(looped.run(b"some"));
        }
        known = tokens(&harness.read("tokens"));
        // Both byte orders of each.
        assert_eq!(known.len(), 2 * CONSTANTS as usize, "process {process}");
    }
    known.sort();
    known.dedup();
    assert_eq!(known.len(), 2 * CONSTANTS as usize);
}

/// The comparisons go to the log of a run until it holds 8 MiB. Each process
/// may add a MiB, and a target that crashes a lot has thousands of them.
#[test]
fn a_full_log_gets_no_more_comparisons() {
    if !have("clang") {
        return;
    }
    const FULL: u64 = 8 << 20;
    let harness = Harness::clang(
        &[COUNTERS],
        &[],
        "#include <string.h>\nstatic volatile int sink;\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           uint32_t word; if (size < 4) return 0; memcpy(&word, data, 4);\n\
           if (word == 0x12345678u) sink++;\n\
           return 0; }\n",
    );
    let input = harness.map("input.bin");
    std::fs::write(&input, b"some").unwrap();
    let grown_from = |bytes: u64| {
        let log = harness.map("runtrace.jsonl");
        let file = std::fs::File::create(&log).unwrap();
        file.set_len(bytes).unwrap();
        run_checked(
            harness
                .command()
                .env("BHF_CMPLOG", "1")
                .env("BHF_RUNTRACE_LOG", &log)
                .arg(&input),
        );
        std::fs::metadata(&log).unwrap().len() - bytes
    };
    assert!(grown_from(0) > 0);
    assert!(grown_from(FULL - 1) > 0);
    assert_eq!(grown_from(FULL), 0);
}

const SEARCHES: &str = "#include <string.h>\n\
     static volatile int sink;\n\
     static const char marker[] = {0, 't', 'h', 'r', 'e', 'e', 0};\n\
     int bhf_run_one(const uint8_t *data, size_t size) {\n\
       char text[65];\n\
       if (size != 64) return 0;\n\
       memcpy(text, data, 64); text[64] = 0;\n\
       if (strstr(text, \"needle-one\")) sink++;\n\
     #ifndef _WIN32\n\
       if (strcasestr(text, \"Two: \")) sink++;\n\
       if (memmem(data, size, marker, sizeof marker)) sink++;\n\
     #endif\n\
       if (strstr(text, \"klmn\")) sink++;\n\
       if (strstr(text, \"a needle that is far too long to put into any input\")) sink++;\n\
       if (strstr(text + 60, \"at the end\")) sink++;\n\
       return 0;\n\
     }\n";

/// A search that finds nothing is recorded as what to put where: what it looks
/// for in the place of the start of the text, and of its middle, so that a
/// target which wants to see something before it does. What it looks for is a
/// token too, found or not. A build without a sanitizer has the same from the
/// linker's wrappers, except on Windows, whose linker has none and whose C
/// library has only the first of the three searches.
#[test]
fn a_search_is_recorded_with_what_it_looks_for() {
    if !have("clang") {
        return;
    }
    const WRAP: &str = "-Wl,--wrap=strstr,--wrap=strcasestr,--wrap=memmem";
    let input: Vec<u8> = (b'0'..b'0' + 64).collect();
    assert!(input.windows(4).any(|part| part == b"klmn"));
    let builds = [
        (&[COUNTERS, "-fsanitize=address"][..], &[][..]),
        (&[COUNTERS], &[WRAP]),
    ];
    let here = |needle: &[u8]| !cfg!(windows) || needle != b"Two: " && needle != b"\0three\0";
    for (flags, link) in &builds[..if cfg!(windows) { 1 } else { 2 }] {
        let harness = Harness::clang(flags, link, SEARCHES);
        let mut command = harness.command();
        command
            .env("BHF_CMP_SHM", harness.map("ring"))
            .env("BHF_VP_SHM", harness.map("tokens"))
            .env("BHF_CMPLOG", "1")
            .env("BHF_RUNTRACE_LOG", harness.map("log"));
        let mut looped = Loop::start(command);
        assert!(looped.run(&input));
        assert_eq!(word(&harness.read("ring"), 4), 0, "not armed, not recorded");
        harness.store("ring", 0, &[1, 0, 0, 0, 0, 0, 0, 0]);
        assert!(looped.run(&input));

        let pairs: Vec<(Vec<u8>, Vec<u8>)> = ring(&harness.read("ring"))
            .into_iter()
            .filter(|pair| pair.b.len() > 1 && pair.site == 0)
            .map(|pair| {
                assert_eq!(pair.flags, 4, "what is looked for is not the input's");
                (pair.a, pair.b)
            })
            .collect();
        let expected: [(&[u8], &[u8]); 7] = [
            (&input[..10], b"needle-one"),
            (&input[32..42], b"needle-one"),
            (&input[..5], b"Two: "),
            (&input[32..37], b"Two: "),
            (&input[..7], b"\0three\0"),
            (&input[32..39], b"\0three\0"),
            (&input[60..], b"at the end"),
        ];
        let wanted: Vec<_> = expected
            .iter()
            .filter(|(_, needle)| here(needle))
            .map(|(a, b)| (a.to_vec(), b.to_vec()))
            .collect();
        assert_eq!(pairs, wanted, "{flags:?}");
        let learnt = tokens(&harness.read("tokens"));
        for token in [&b"needle-one"[..], b"Two: ", b"\0three\0", b"klmn"] {
            assert_eq!(
                learnt.contains(&token.to_vec()),
                here(token),
                "{token:?} in {learnt:?}"
            );
        }
        assert!(learnt.iter().all(|token| token.len() <= 32), "{learnt:?}");
        let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
        let log = String::from_utf8(harness.read("log")).unwrap();
        for (text, needle) in [expected[0], expected[4]] {
            let line = format!("\"a\":\"{}\",\"b\":\"{}\"", hex(text), hex(needle));
            assert_eq!(log.contains(&line), here(needle), "{line} in {log}");
        }
    }
}

/// The linker's wrappers answer as the functions they stand for do, in a static
/// program too: the C library has none of them there that only the program's own
/// calls would have brought in, since those go to the wrapper. The harness of a
/// cross build with a static toolchain crashed at its first `strcasecmp`.
#[cfg(target_os = "linux")]
#[test]
fn the_wrappers_answer_in_a_static_program() {
    const WRAP: &str = "-Wl,--wrap=memcmp,--wrap=bcmp,--wrap=strcmp,--wrap=strncmp,\
        --wrap=strcasecmp,--wrap=strncasecmp,--wrap=strstr,--wrap=strcasestr,--wrap=memmem";
    const CALLS: &str = "#include <string.h>\n#include <strings.h>\n\
         #define SAME(e) if ((e) != 0) return __LINE__\n\
         #define LESS(e) if ((e) >= 0) return __LINE__\n\
         #define MORE(e) if ((e) <= 0) return __LINE__\n\
         int bhf_run_one(const uint8_t *data, size_t size) { (void)data; (void)size; return 0; }\n\
         static int check(const char *volatile text, const char *volatile none) {\n\
           SAME(memcmp(text, \"Some\\0Text\", 9)); LESS(memcmp(text, \"Some\\0aext\", 9));\n\
           SAME(bcmp(text, \"Some\", 4)); if (!bcmp(text, \"Sone\", 4)) return __LINE__;\n\
           SAME(strcmp(text, \"Some\")); LESS(strcmp(text, \"Some more\")); MORE(strcmp(text, none));\n\
           SAME(strncmp(text, \"Something\", 4)); LESS(strncmp(text, \"Something\", 5));\n\
           SAME(strcasecmp(text, \"sOME\")); MORE(strcasecmp(text, \"SNOW\"));\n\
           SAME(strncasecmp(text, \"SOMEthing\", 4)); LESS(strncasecmp(text, \"SOMEthing\", 5));\n\
           if (strstr(text, \"me\") != text + 2 || strstr(text, none) != text) return __LINE__;\n\
           if (strstr(text, \"Me\") || strstr(text, \"Some more\")) return __LINE__;\n\
           if (strcasestr(text, \"ME\") != text + 2 || strcasestr(text, \"mee\")) return __LINE__;\n\
           if (memmem(text, 9, \"e\\0T\", 3) != text + 3 || memmem(text, 4, \"e\\0\", 2)) return __LINE__;\n\
           return 0;\n\
         }\n\
         int LLVMFuzzerInitialize(int *argc, char ***argv) {\n\
           int line = check(\"Some\\0Text\", \"\"); (void)argc; (void)argv;\n\
           if (line) _exit(line);\n\
           return 0;\n\
         }\n";
    let source = format!("#include <unistd.h>\n{CALLS}");
    for (compiler, link) in [("gcc", "-static"), ("gcc", "-rdynamic")] {
        if !have(compiler) {
            continue;
        }
        let harness = Harness::build(compiler, &["-fno-builtin", link], &[WRAP], &source);
        let output = harness.run_file(b"x");
        assert_eq!(output.status.code(), Some(0), "{link}: {output:?}");
    }
}

/// A zero is everywhere in an input: a comparison with one is recorded when no
/// small edit makes the other side of it, and two addresses never are.
#[test]
fn a_zero_is_recorded_beside_a_value_of_more_than_one_byte() {
    if !have("clang") {
        return;
    }
    let source = "#include <string.h>\n\
         static volatile int sink;\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           uint32_t magic, small; uint64_t here, there;\n\
           if (size < 24) return 0;\n\
           memcpy(&magic, data, 4); memcpy(&small, data + 4, 4);\n\
           memcpy(&here, data + 8, 8); memcpy(&there, data + 16, 8);\n\
           if (magic == 0x11223344u) sink++;\n\
           if (small == 77u) sink++;\n\
           if (here == there) sink++;\n\
           return 0;\n\
         }\n";
    let harness = Harness::clang(&[COUNTERS, "-fsanitize=address"], &[], source);
    let mut command = harness.command();
    command.env("BHF_CMP_SHM", harness.map("ring"));
    let mut looped = Loop::start(command);
    let mut pairs_of = |here: u64, there: u64| {
        let mut input = vec![0u8; 8];
        input.extend_from_slice(&here.to_le_bytes());
        input.extend_from_slice(&there.to_le_bytes());
        harness.store("ring", 0, &[1, 0, 0, 0, 0, 0, 0, 0]);
        assert!(looped.run(&input));
        ring(&harness.read("ring"))
    };
    let holds = |pairs: &[Pair], operand: &[u8]| {
        pairs
            .iter()
            .any(|pair| pair.a == operand || pair.b == operand)
    };
    let pairs = pairs_of(0, 0x0102_0304_0506);
    let magic = pairs
        .iter()
        .find(|pair| pair.a == 0x1122_3344u32.to_le_bytes())
        .unwrap_or_else(|| panic!("no pair of the magic number in {pairs:?}"));
    assert_eq!(magic.b, [0; 4]);
    assert!(!holds(&pairs, &77u32.to_le_bytes()), "{pairs:?}");
    assert!(holds(&pairs, &0x0102_0304_0506u64.to_le_bytes()));

    let heap = 0x7f12_3456_7000u64;
    assert!(!holds(&pairs_of(heap, heap + 0x40), &heap.to_le_bytes()));
    // Far apart, they are two numbers that happen to be large.
    assert!(holds(&pairs_of(heap, heap >> 3), &heap.to_le_bytes()));
}

/// The engine maps a file before the harness opens it: a harness that maps less
/// of it must not cut it short under the engine.
#[test]
fn a_map_larger_than_the_harness_uses_keeps_its_size() {
    if !have("clang") {
        return;
    }
    let harness = Harness::clang(
        &[COUNTERS],
        &[],
        "int bhf_run_one(const uint8_t *data, size_t size) { return size && data[0] == 'a'; }\n",
    );
    for map in ["cov", "cnt"] {
        std::fs::write(harness.map(map), vec![0u8; 1 << 18]).unwrap();
    }
    assert!(harness.run_file(b"abc").status.success());
    assert_eq!(harness.read("cov").len(), 1 << 18);
    assert!(!harness.take_edges().is_empty());
}

/// Every C compiler a harness can be built with takes the driver, without a
/// warning.
#[test]
fn the_driver_compiles_without_warnings() {
    let dir = tempfile::tempdir().unwrap();
    for (compiler, flags) in [
        ("clang", &["-O2"][..]),
        ("clang", &["-O2", "-fsanitize=address,undefined", COUNTERS]),
        ("gcc", &["-O2", "-std=gnu99"]),
        (
            "gcc",
            &[
                "-O1",
                "-fsanitize=address",
                "-fsanitize-coverage=trace-pc,trace-cmp",
            ],
        ),
        ("x86_64-w64-mingw32-gcc", &["-O1"]),
        ("aarch64-linux-gnu-gcc", &["-O1"]),
        ("arm-linux-gnueabihf-gcc", &["-O1"]),
    ] {
        if !have(compiler) {
            continue;
        }
        let output = run_checked(
            Command::new(compiler)
                .args(["-Wall", "-Wextra", "-D_GNU_SOURCE"])
                .args(flags)
                .args(["-c", "-o"])
                .arg(dir.path().join("driver.o"))
                .arg(Path::new(&driver())),
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "",
            "{compiler} {flags:?}"
        );
    }
}
