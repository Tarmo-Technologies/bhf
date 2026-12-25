// SPDX-License-Identifier: Apache-2.0
//! The C driver's fresh-run mode (`BHF_FRESH_FORKS=1`), spoken to directly.
//!
//! The process starts once, runs the target's own start-up, and then forks a
//! child for each input it is given. The child is what a process started on
//! that one input is: nothing ran in it before, it has its own working
//! directory and no descriptor of the engine's, and it ends through `exit()`,
//! with LeakSanitizer's check at the end.

#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

mod support;

const READY: u8 = b'F';
const LOWER_PRIORITY: u32 = 1;
const LEAKS_WHEN_UNBALANCED: u32 = 2;

const ENDED: u32 = 0;
const TIMED_OUT: u32 = 2;
const TOO_BIG: u32 = 3;
const NOT_RUN: u32 = 4;

fn compiler_runs(compiler: &str) -> bool {
    let present = Command::new(compiler)
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success());
    let runs = support::require_tool(present, compiler);
    if !runs {
        eprintln!("skipping: {compiler} unavailable");
    }
    runs
}

fn clang_runs() -> bool {
    compiler_runs("clang")
}

/// A harness made of `source`, which defines `bhf_run_one`, and the driver.
struct Harness {
    dir: tempfile::TempDir,
}

impl Drop for Harness {
    /// A test that fails leaves nothing of its target's running.
    fn drop(&mut self) {
        let binary = self.dir.path().join("harness");
        for process in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
            let pid = process.file_name().to_string_lossy().parse::<i32>();
            let runs_it =
                std::fs::read_link(process.path().join("exe")).is_ok_and(|exe| exe == binary);
            if let (Ok(pid), true) = (pid, runs_it) {
                // SAFETY: a process of this test's own binary.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        }
    }
}

impl Harness {
    fn build(flags: &[&str], source: &str) -> Self {
        Self::build_with("clang", flags, source)
    }

    fn build_with(compiler: &str, flags: &[&str], source: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.c");
        std::fs::write(
            &target,
            format!(
                "#define _GNU_SOURCE\n#include <stddef.h>\n#include <stdint.h>\n\
                 #include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n\
                 #include <signal.h>\n#include <unistd.h>\n{source}"
            ),
        )
        .unwrap();
        // The driver is compiled on its own, as a generated Makefile compiles
        // it: optimized, and without the target's sanitizer flags.
        let compile = |args: &[&str], input: &Path, output: &Path| {
            let done = Command::new(compiler)
                .args(args)
                .arg("-o")
                .arg(output)
                .arg(input)
                .output()
                .unwrap();
            assert!(
                done.status.success(),
                "{}",
                String::from_utf8_lossy(&done.stderr)
            );
        };
        let driver = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime/bhf_driver.c");
        let object = dir.path().join("driver.o");
        compile(&["-O2", "-g", "-c"], &driver, &object);
        let mut args = vec!["-O1", "-g", "-pthread"];
        args.extend(flags);
        let object = object.display().to_string();
        args.push(&object);
        compile(&args, &target, &dir.path().join("harness"));
        std::fs::create_dir(dir.path().join("start")).unwrap();
        std::fs::create_dir(dir.path().join("run")).unwrap();
        Self { dir }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(self.dir.path().join("harness"));
        command
            .current_dir(self.dir.path().join("start"))
            .env_remove("BHF_FRAMED")
            .env("TMPDIR", "/elsewhere")
            .env("ASAN_OPTIONS", "symbolize=0:abort_on_error=0");
        command
    }

    /// The mode, or what the harness wrote when it turns it down.
    fn try_start(&self) -> Result<FreshForks, String> {
        static STARTS: AtomicU32 = AtomicU32::new(0);
        let log = self.dir.path().join(format!(
            "stderr-{}.txt",
            STARTS.fetch_add(1, Ordering::Relaxed)
        ));
        let mut child = self
            .command()
            .env("BHF_FRESH_FORKS", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(std::fs::File::create(&log).unwrap())
            .spawn()
            .unwrap();
        let mut ready = [0u8];
        let answered = child.stdout.as_mut().unwrap().read_exact(&mut ready);
        let mut started = FreshForks {
            child,
            log,
            read: 0,
            run_dir: self.dir.path().join("run"),
        };
        if answered.is_err() || ready[0] != READY {
            let _ = started.child.wait();
            return Err(std::fs::read_to_string(&started.log).unwrap_or_default());
        }
        Ok(started)
    }

    fn start(&self) -> FreshForks {
        self.try_start()
            .unwrap_or_else(|log| panic!("turned down: {log}"))
    }

    /// The same input the other way: a process started on its file.
    fn run_file(&self, input: &[u8]) -> std::process::Output {
        let path = self.dir.path().join("input.bin");
        std::fs::write(&path, input).unwrap();
        self.command()
            .arg(&path)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }
}

struct FreshForks {
    child: Child,
    log: PathBuf,
    read: usize,
    run_dir: PathBuf,
}

#[derive(Clone, Copy)]
struct Limits {
    timeout: Duration,
    rss_mb: u32,
    flags: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(20),
            rss_mb: 0,
            flags: 0,
        }
    }
}

/// How a run ended, and what it wrote to stderr.
struct Run {
    how: u32,
    value: u32,
    stderr: String,
}

impl Run {
    fn status(&self) -> ExitStatus {
        assert_eq!(self.how, ENDED, "{}", self.stderr);
        ExitStatus::from_raw(self.value as i32)
    }

    fn code(&self) -> i32 {
        self.status()
            .code()
            .unwrap_or_else(|| panic!("{}: {}", self.status(), self.stderr))
    }
}

impl FreshForks {
    fn run(&mut self, input: &[u8]) -> Run {
        self.run_within(input, Limits::default())
    }

    fn run_within(&mut self, input: &[u8], limits: Limits) -> Run {
        let dir = self.run_dir.clone();
        self.run_in(&dir, input, limits)
    }

    fn run_in(&mut self, dir: &Path, input: &[u8], limits: Limits) -> Run {
        let dir = dir.to_str().unwrap().as_bytes();
        let mut frame = Vec::new();
        for word in [
            u32::try_from(input.len()).unwrap(),
            u32::try_from(limits.timeout.as_millis()).unwrap(),
            limits.rss_mb,
            limits.flags,
            u32::try_from(dir.len()).unwrap(),
        ] {
            frame.extend_from_slice(&word.to_ne_bytes());
        }
        frame.extend_from_slice(dir);
        frame.extend_from_slice(input);
        self.child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(&frame)
            .unwrap();
        let mut answer = [0u8; 8];
        self.child
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut answer)
            .unwrap_or_else(|error| {
                panic!(
                    "no answer: {error}: {}",
                    std::fs::read_to_string(&self.log).unwrap_or_default()
                )
            });
        let log = std::fs::read(&self.log).unwrap();
        let stderr = String::from_utf8_lossy(&log[self.read..]).into_owned();
        self.read = log.len();
        Run {
            how: u32::from_ne_bytes(answer[..4].try_into().unwrap()),
            value: u32::from_ne_bytes(answer[4..].try_into().unwrap()),
            stderr,
        }
    }
}

impl Drop for FreshForks {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn running(pid: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        // A zombie is not running: whoever inherits it has not reaped it yet.
        !stat
            .rsplit(')')
            .next()
            .unwrap_or_default()
            .trim_start()
            .starts_with('Z')
    })
}

fn gone_within(pid: i32, wait: Duration) -> bool {
    let until = Instant::now() + wait;
    while Instant::now() < until {
        if !running(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

/// Every input runs in a process no input ran in before it, however the one
/// before it ended, and the target's start-up runs once for all of them.
#[test]
fn each_input_runs_in_a_process_that_ran_nothing_before_it() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &[],
        "static int runs;\n\
         __attribute__((constructor)) static void start(void) { fputs(\"started\\n\", stderr); }\n\
         int LLVMFuzzerInitialize(int *argc, char ***argv) {\n\
           (void)argc; (void)argv; fputs(\"initialized\\n\", stderr); return 0;\n\
         }\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           runs++;\n\
           if (size && data[0] == 'a') abort();\n\
           if (size && data[0] == 's') raise(SIGSEGV);\n\
           if (size && data[0] == 'x') exit(40 + runs);\n\
           if (size && data[0] == '_') _exit(50 + runs);\n\
           fprintf(stderr, \"run %d of %.*s in %d bytes\\n\", runs, (int)size, data, (int)size);\n\
           return 0;\n\
         }\n",
    );
    let mut fresh = harness.start();
    let first = fresh.run(b"one");
    assert!(first.status().success(), "{}", first.stderr);
    // The start-up's own output is not this input's, but nothing before the
    // first answer separates the two in the log.
    assert!(first.stderr.contains("run 1 of one in 3 bytes"));
    assert_eq!(first.stderr.matches("started").count(), 1);
    assert_eq!(first.stderr.matches("initialized").count(), 1);

    assert_eq!(fresh.run(b"a").status().signal(), Some(libc::SIGABRT));
    assert_eq!(fresh.run(b"s").status().signal(), Some(libc::SIGSEGV));
    assert_eq!(fresh.run(b"x").code(), 41);
    assert_eq!(fresh.run(b"_").code(), 51);
    let empty = fresh.run(b"");
    assert!(empty.status().success());
    assert_eq!(empty.stderr, "run 1 of  in 0 bytes\n");
    let last = fresh.run(b"two");
    assert!(last.status().success());
    assert_eq!(last.stderr, "run 1 of two in 3 bytes\n");
}

/// The child has the surroundings of a process started on the input's file:
/// its own directory, in `TMPDIR` too, an empty stdin, nothing of the
/// engine's open, the signal state the target's start-up left, and a process
/// group of its own.
#[test]
fn a_fresh_run_has_the_surroundings_of_a_process_of_its_own() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &[],
        "#include <dirent.h>\n#include <sys/resource.h>\n\
         static int answered;\n\
         static void on_child(int sig) { (void)sig; answered++; }\n\
         int LLVMFuzzerInitialize(int *argc, char ***argv) {\n\
           (void)argc; (void)argv; signal(SIGCHLD, on_child); return 0;\n\
         }\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           char cwd[4096], byte;\n\
           sigset_t blocked;\n\
           int open_files = 0;\n\
           (void)data; (void)size;\n\
           DIR *fds = opendir(\"/proc/self/fd\");\n\
           for (struct dirent *e; (e = readdir(fds));)\n\
             if (e->d_name[0] != '.' && atoi(e->d_name) != dirfd(fds)) open_files++;\n\
           closedir(fds);\n\
           sigprocmask(SIG_BLOCK, 0, &blocked);\n\
           raise(SIGCHLD);\n\
           fprintf(stderr, \"cwd=%s tmp=%s stdin=%d files=%d blocked=%d handled=%d leader=%d nice=%d\\n\",\n\
             getcwd(cwd, sizeof cwd), getenv(\"TMPDIR\"), (int)read(0, &byte, 1), open_files,\n\
             sigismember(&blocked, SIGCHLD), answered, getpgrp() == getpid(),\n\
             getpriority(PRIO_PROCESS, 0));\n\
           return 0;\n\
         }\n",
    );
    let mut fresh = harness.start();
    // SAFETY: getpriority reads this process's nice value.
    let nice = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
    let expected = |dir: &Path, nice: i32| {
        format!(
            "cwd={dir} tmp={dir} stdin=0 files=3 blocked=0 handled=1 leader=1 nice={nice}\n",
            dir = dir.display()
        )
    };
    let dir = harness.dir.path().join("run");
    let run = fresh.run(b"x");
    assert_eq!(run.stderr, expected(&dir, nice));
    let other = harness.dir.path().join("another");
    std::fs::create_dir(&other).unwrap();
    let lowered = fresh.run_in(
        &other,
        b"x",
        Limits {
            flags: LOWER_PRIORITY,
            ..Limits::default()
        },
    );
    assert_eq!(lowered.stderr, expected(&other, (nice + 10).min(19)));
    // Only that run was lowered.
    assert_eq!(fresh.run(b"x").stderr, expected(&dir, nice));

    // With no directory named, it runs where the harness was started, in the
    // same temporary directory, wherever the run before it was.
    let start = harness.dir.path().join("start");
    let unnamed = fresh.run_in(Path::new(""), b"x", Limits::default());
    assert_eq!(
        unnamed.stderr,
        expected(&start, nice).replace(&format!("tmp={}", start.display()), "tmp=/elsewhere")
    );

    // With nowhere to run it, the input is not run, and the next one is.
    let missing = harness.dir.path().join("missing");
    let run = fresh.run_in(&missing, b"x", Limits::default());
    assert_eq!((run.how, run.stderr.as_str()), (NOT_RUN, ""));
    assert_eq!(fresh.run(b"x").stderr, expected(&dir, nice));
}

/// A run that does not end is ended at its time limit, with what it started.
#[test]
fn a_run_past_its_time_is_ended_with_its_descendants() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &[],
        "int bhf_run_one(const uint8_t *data, size_t size) {\n\
           if (size && data[0] == 'h') {\n\
             pid_t helper = fork();\n\
             if (helper) fprintf(stderr, \"%d\\n\", (int)helper);\n\
             for (;;) usleep(1000);\n\
           }\n\
           if (size && data[0] == 'd') {\n\
             pid_t helper = fork();\n\
             if (helper) fprintf(stderr, \"%d\\n\", (int)helper);\n\
             else for (;;) usleep(1000);\n\
           }\n\
           return 0;\n\
         }\n",
    );
    let mut fresh = harness.start();
    let started = Instant::now();
    let hung = fresh.run_within(
        b"h",
        Limits {
            timeout: Duration::from_millis(300),
            ..Limits::default()
        },
    );
    let took = started.elapsed();
    assert_eq!(hung.how, TIMED_OUT, "{}", hung.stderr);
    assert!(
        took >= Duration::from_millis(300) && took < Duration::from_secs(5),
        "{took:?}"
    );
    let helper: i32 = hung.stderr.trim().parse().unwrap();
    assert!(gone_within(helper, Duration::from_secs(5)));

    // A run that ends but leaves a process behind does not keep it, or the
    // answer, waiting.
    let started = Instant::now();
    let left = fresh.run(b"d");
    assert!(left.status().success());
    assert!(started.elapsed() < Duration::from_secs(5));
    let helper: i32 = left.stderr.trim().parse().unwrap();
    assert!(gone_within(helper, Duration::from_secs(5)));
    assert!(fresh.run(b"x").status().success());
}

/// The engine hanging up ends a run still going, with what it started, and
/// then the harness. The harness being killed ends the run too.
#[test]
fn a_run_ends_with_the_engine_or_the_process_that_forked_it() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &[],
        "int bhf_run_one(const uint8_t *data, size_t size) {\n\
           (void)data; (void)size;\n\
           pid_t helper = fork();\n\
           if (!helper) for (;;) usleep(1000);\n\
           FILE *f = fopen(\"pid\", \"w\");\n\
           fprintf(f, \"%d %d\\n\", (int)getpid(), (int)helper);\n\
           fclose(f);\n\
           for (;;) usleep(1000);\n\
         }\n",
    );
    let dir = harness.dir.path().join("run");
    for hang_up in [true, false] {
        let _ = std::fs::remove_file(dir.join("pid"));
        let mut fresh = harness.start();
        let name = dir.to_str().unwrap().as_bytes();
        let mut frame = Vec::new();
        for word in [1, 60_000, 0, 0, u32::try_from(name.len()).unwrap()] {
            frame.extend_from_slice(&word.to_ne_bytes());
        }
        frame.extend_from_slice(name);
        frame.push(b'x');
        let mut requests = fresh.child.stdin.take().unwrap();
        requests.write_all(&frame).unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        let pids: Vec<i32> = loop {
            let text = std::fs::read_to_string(dir.join("pid")).unwrap_or_default();
            if text.ends_with('\n') {
                break text
                    .split_whitespace()
                    .map(|pid| pid.parse().unwrap())
                    .collect();
            }
            assert!(Instant::now() < until, "the run never started");
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(running(pids[0]) && running(pids[1]), "{pids:?}");
        if hang_up {
            drop(requests);
            for pid in &pids {
                assert!(gone_within(*pid, Duration::from_secs(5)), "{pids:?}");
            }
            assert!(fresh.child.wait().unwrap().success());
        } else {
            fresh.child.kill().unwrap();
            assert!(gone_within(pids[0], Duration::from_secs(5)), "{pids:?}");
            // SAFETY: this test's own helper process, which outlives the run
            // only because nothing is left to end its group.
            unsafe { libc::kill(pids[1], libc::SIGKILL) };
        }
    }
}

#[test]
fn a_run_past_its_memory_limit_is_ended() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &[],
        "char *grown;\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           if (size && data[0] == 'm') {\n\
             size_t n = 300u << 20;\n\
             grown = malloc(n);\n\
             memset(grown, 1, n);\n\
             for (;;) usleep(1000);\n\
           }\n\
           return 0;\n\
         }\n",
    );
    let mut fresh = harness.start();
    let limits = Limits {
        rss_mb: 128,
        ..Limits::default()
    };
    let grown = fresh.run_within(b"m", limits);
    assert_eq!(grown.how, TOO_BIG, "{}", grown.stderr);
    assert!(
        (129..=400).contains(&grown.value),
        "the size it had: {} MiB",
        grown.value
    );
    assert!(fresh.run_within(b"x", limits).status().success());
}

/// A forked child has only the thread that forked it: a target that starts
/// one of its own before the first input is run in processes of its own.
#[test]
fn a_target_that_starts_a_thread_first_turns_the_mode_down() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &[],
        "#include <pthread.h>\n\
         static void *idle(void *arg) { for (;;) usleep(100000); return arg; }\n\
         __attribute__((constructor)) static void start(void) {\n\
           pthread_t thread; pthread_create(&thread, 0, idle, 0);\n\
         }\n\
         int bhf_run_one(const uint8_t *data, size_t size) { (void)data; (void)size; return 0; }\n",
    );
    assert!(harness.try_start().is_err());
}

const LEAKS: &str = "\
    #include <stddef.h>\n\
    static char *kept;\n\
    __attribute__((constructor)) static void start(void) { kept = malloc(100); }\n\
    __attribute__((noinline)) static void leak(size_t n) {\n\
      char *volatile p = malloc(n); p[0] = 1; p = 0;\n\
    }\n\
    int bhf_run_one(const uint8_t *data, size_t size) {\n\
      if (!size) return 0;\n\
      if (data[0] == 'l') leak(33);\n\
      /* As many blocks freed as allocated, and one of them lost. */\n\
      if (data[0] == 's') { leak(44); free(kept); kept = 0; }\n\
      /* Kept for the next input: reachable, not a leak. */\n\
      if (data[0] == 'k') { static char *cache; cache = malloc(55); cache[0] = 1; }\n\
      if (data[0] == 'r') { char *p = malloc(5); p = realloc(p, 5000); free(p); }\n\
      return 0;\n\
    }\n";

/// LeakSanitizer's check runs at the end of a fresh run as at the end of any
/// process, and says the same.
#[test]
fn a_leak_is_reported_from_a_fresh_run() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(&["-fsanitize=address"], LEAKS);
    let mut fresh = harness.start();
    for flags in [0, LEAKS_WHEN_UNBALANCED] {
        let limits = Limits {
            flags,
            ..Limits::default()
        };
        let clean = fresh.run_within(b"r", limits);
        assert!(clean.status().success(), "{flags}: {}", clean.stderr);
        let leaked = fresh.run_within(b"l", limits);
        assert!(!leaked.status().success(), "{flags}: {}", leaked.stderr);
        assert!(
            leaked
                .stderr
                .contains("Direct leak of 33 byte(s) in 1 object(s)"),
            "{flags}: {}",
            leaked.stderr
        );
        let swapped = fresh.run_within(b"s", limits);
        assert!(
            swapped
                .stderr
                .contains("Direct leak of 44 byte(s) in 1 object(s)"),
            "{flags}: {}",
            swapped.stderr
        );
        let cached = fresh.run_within(b"k", limits);
        assert!(cached.status().success(), "{flags}: {}", cached.stderr);
    }
    // The process the engine reports a finding from says the same.
    let alone = harness.run_file(b"l");
    assert!(!alone.status.success());
    assert!(
        String::from_utf8_lossy(&alone.stderr).contains("Direct leak of 33 byte(s) in 1 object(s)")
    );
}

/// The only copy of a lost block's address may be on the part of the stack the
/// target used, at any distance below the driver's own frame. The check takes
/// it for a reference wherever a later frame covers it without writing to it,
/// so the driver wipes that part first. GCC's build of the driver lost three
/// of these leaks before it did.
#[test]
fn a_lost_block_is_reported_wherever_its_address_was_kept() {
    if !compiler_runs("gcc") {
        return;
    }
    let harness = Harness::build_with(
        "gcc",
        &["-fsanitize=address"],
        "#include <alloca.h>\n\
         __attribute__((noinline)) static void lose(char *volatile *slot) {\n\
           *slot = malloc(33); (*slot)[0] = 1;\n\
         }\n\
         __attribute__((noinline)) static int leak(unsigned below) {\n\
           char *volatile *area = alloca(below + 16);\n\
           lose(area);\n\
           return area[0][0];\n\
         }\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           return size == 1 ? leak(data[0] * 16u) : 0;\n\
         }\n",
    );
    let mut fresh = harness.start();
    let lost = |stderr: &str| stderr.contains("Direct leak of 33 byte(s)");
    let missed: Vec<u32> = (0..=128u8)
        .filter(|below| !lost(&fresh.run(&[*below]).stderr))
        .map(|below| u32::from(below) * 16)
        .collect();
    assert!(missed.is_empty(), "in a fork, not at {missed:?}");
    let missed: Vec<u32> = (0..=16u8)
        .filter(|below| {
            !lost(&String::from_utf8_lossy(
                &harness.run_file(&[*below]).stderr,
            ))
        })
        .map(|below| u32::from(below) * 16)
        .collect();
    assert!(
        missed.is_empty(),
        "in a process of its own, not at {missed:?}"
    );
}

/// Told to, a run whose allocations were all freed ends without the check,
/// which takes most of a fresh run's time. What a run cannot be blamed for, a
/// block the target's start-up lost, tells whether the check ran.
#[test]
fn a_run_that_freed_what_it_allocated_can_do_without_the_leak_check() {
    if !clang_runs() {
        return;
    }
    let target = format!(
        "{}\n__attribute__((constructor)) static void lose(void) {{ leak(66); }}\n",
        LEAKS
    );
    let harness = Harness::build(&["-fsanitize=address"], &target);
    let mut fresh = harness.start();
    let checked = |run: &Run| run.stderr.contains("Direct leak of 66 byte(s)");
    let gated = Limits {
        flags: LEAKS_WHEN_UNBALANCED,
        ..Limits::default()
    };
    for input in [&b"r"[..], b"", b"x"] {
        let run = fresh.run_within(input, Limits::default());
        assert!(checked(&run), "{input:?}: {}", run.stderr);
        assert!(!run.status().success());
        let run = fresh.run_within(input, gated);
        assert!(!checked(&run), "{input:?}: {}", run.stderr);
        assert!(run.status().success(), "{input:?}: {}", run.stderr);
    }
    for input in [&b"l"[..], b"s", b"k"] {
        let run = fresh.run_within(input, gated);
        assert!(checked(&run), "{input:?}: {}", run.stderr);
    }
    // A process started on the input's file always checks.
    let alone = harness.run_file(b"x");
    assert!(String::from_utf8_lossy(&alone.stderr).contains("Direct leak of 66 byte(s)"));
}

/// A target with its own `__lsan_is_turned_off` keeps it.
#[test]
fn a_targets_own_word_on_the_leak_check_stands() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &["-fsanitize=address"],
        &format!("{LEAKS}\nint __lsan_is_turned_off(void) {{ return 1; }}\n"),
    );
    let mut fresh = harness.start();
    let run = fresh.run(b"l");
    assert!(run.status().success(), "{}", run.stderr);
}

/// The inputs of a long pass leave nothing behind in the process that forks
/// the runs: it neither grows nor runs out of descriptors.
#[test]
fn the_forking_process_stays_as_it_started() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &["-fsanitize=address"],
        "int bhf_run_one(const uint8_t *data, size_t size) { return size && data[0] == 'e' ? 1 : 0; }\n",
    );
    let mut fresh = harness.start();
    let pid = fresh.child.id();
    let resident = || -> usize {
        std::fs::read_to_string(format!("/proc/{pid}/statm"))
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<usize>()
            .unwrap()
            * 4
    };
    let descriptors = || {
        std::fs::read_dir(format!("/proc/{pid}/fd"))
            .unwrap()
            .count()
    };
    let big = vec![b'x'; 700_000];
    assert!(fresh.run(&big).status().success());
    let (kib, open) = (resident(), descriptors());
    for size in (0..400).map(|n| n * 1_750) {
        assert!(fresh.run(&big[..size]).status().success());
    }
    assert!(
        resident() <= kib + 512,
        "grew from {kib} KiB to {} KiB",
        resident()
    );
    assert_eq!(descriptors(), open);
}
