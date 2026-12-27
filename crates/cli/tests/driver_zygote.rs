// SPDX-License-Identifier: Apache-2.0
//! The C driver's zygote (`BHF_ZYGOTE=1`), spoken to directly.
//!
//! The process starts once, runs the target's own start-up, and then forks the
//! processes that run inputs. One kind runs a single input, as a process
//! started on that input's file does: nothing ran in it before, it has its own
//! working directory and no descriptor of the engine's, and it ends through
//! `exit()`, with LeakSanitizer's check at the end. The other takes one input
//! after another, as a harness started with `BHF_FRAMED=1` does.

#![cfg(target_os = "linux")]

use std::collections::BTreeSet;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

mod support;

const READY: u8 = b'Z';
const LOWER_PRIORITY: u32 = 1;
const LEAKS_WHEN_UNBALANCED: u32 = 2;
const PERSISTENT: u32 = 4;
const NEVER_RENEWED: u32 = 8;

/// What a persistent process answers an input with.
const RAN: u8 = 1;
const RAN_AND_KEPT: u8 = 2;

const ENDED: u32 = 0;
const EXITED: u32 = 1;
const TIMED_OUT: u32 = 2;
const TOO_BIG: u32 = 3;
const NOT_RUN: u32 = 4;
const DISMISSED: u32 = 5;
const EXITED_KEPT: u32 = 7;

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
        Self::with_driver(&[], compiler, flags, source)
    }

    /// With `driver_flags` for the driver alone.
    fn with_driver(driver_flags: &[&str], compiler: &str, flags: &[&str], source: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.c");
        std::fs::write(
            &target,
            format!(
                "#define _GNU_SOURCE\n#include <stddef.h>\n#include <stdint.h>\n\
                 #include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n\
                 #include <signal.h>\n#include <unistd.h>\n#include <sys/wait.h>\n{source}"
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
        let mut args = vec!["-O2", "-g", "-c"];
        args.extend(driver_flags);
        compile(&args, &driver, &object);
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
    fn try_start(&self) -> Result<Zygote, String> {
        self.try_start_with(&[])
    }

    fn try_start_with(&self, env: &[(&str, &str)]) -> Result<Zygote, String> {
        static STARTS: AtomicU32 = AtomicU32::new(0);
        let log = self.dir.path().join(format!(
            "stderr-{}.txt",
            STARTS.fetch_add(1, Ordering::Relaxed)
        ));
        let mut child = self
            .command()
            .env("BHF_ZYGOTE", "1")
            .env("BHF_CORE_DUMPS", "0")
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(std::fs::File::create(&log).unwrap())
            .spawn()
            .unwrap();
        let mut ready = [0u8];
        let answered = child.stdout.as_mut().unwrap().read_exact(&mut ready);
        let mut started = Zygote {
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

    fn start(&self) -> Zygote {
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

struct Zygote {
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

impl Zygote {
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
        self.answer()
    }

    fn answer(&mut self) -> Run {
        let mut answer = [0u8; 8];
        self.read_exact(&mut answer);
        let log = std::fs::read(&self.log).unwrap();
        let stderr = String::from_utf8_lossy(&log[self.read..]).into_owned();
        self.read = log.len();
        Run {
            how: u32::from_ne_bytes(answer[..4].try_into().unwrap()),
            value: u32::from_ne_bytes(answer[4..].try_into().unwrap()),
            stderr,
        }
    }

    /// Fails when nothing comes for a minute, longer than any of the limits
    /// here: a process that keeps none of them would be waited for for ever.
    fn read_exact(&mut self, bytes: &mut [u8]) {
        let answers = self.child.stdout.as_mut().unwrap();
        let mut ready = libc::pollfd {
            fd: answers.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one initialized pollfd, for the duration of the call.
        let polled = unsafe { libc::poll(&mut ready, 1, 60_000) };
        let read = match polled {
            1 => answers.read_exact(bytes),
            _ => Err(std::io::ErrorKind::TimedOut.into()),
        };
        if let Err(error) = read {
            let log = std::fs::read_to_string(&self.log).unwrap_or_default();
            panic!("no answer: {error}: {log}");
        }
    }

    /// Have it fork a process for input after input, the first of which may
    /// take `first`.
    fn persist(&mut self, first: Duration, limits: Limits) {
        let mut request = Vec::new();
        for word in [
            u32::try_from(first.as_millis()).unwrap(),
            u32::try_from(limits.timeout.as_millis()).unwrap(),
            limits.rss_mb,
            limits.flags | PERSISTENT,
            0,
        ] {
            request.extend_from_slice(&word.to_ne_bytes());
        }
        self.child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(&request)
            .unwrap();
    }

    /// End that process between two inputs, as the engine does to have
    /// another one.
    fn run_out(&mut self) {
        let end = u32::MAX.to_ne_bytes();
        self.child.stdin.as_mut().unwrap().write_all(&end).unwrap();
        let mut sync = [0u8];
        self.read_exact(&mut sync);
        assert_eq!(sync[0], 0);
        assert_eq!(self.answer().how, DISMISSED);
    }

    /// Run `input` in that process. How the process ended, when it did.
    fn feed(&mut self, input: &[u8]) -> Option<Run> {
        match self.fed(input) {
            RAN | RAN_AND_KEPT => None,
            0 => Some(self.answer()),
            other => panic!("{other} is neither"),
        }
    }

    /// The same for the inputs the engine made ahead ([`Harness::lay_out`]).
    fn go_on(&mut self) -> Option<Run> {
        match self.answered(&(u32::MAX - 1).to_ne_bytes()) {
            RAN => None,
            0 => Some(self.answer()),
            other => panic!("{other} is neither"),
        }
    }

    /// Run `input` in that process, and what byte it is answered with.
    fn fed(&mut self, input: &[u8]) -> u8 {
        let mut frame = u32::try_from(input.len()).unwrap().to_ne_bytes().to_vec();
        frame.extend_from_slice(input);
        self.answered(&frame)
    }

    fn answered(&mut self, frame: &[u8]) -> u8 {
        self.child.stdin.as_mut().unwrap().write_all(frame).unwrap();
        let mut sync = [0u8];
        self.read_exact(&mut sync);
        sync[0]
    }
}

impl Drop for Zygote {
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
/// group of its own. No handler the target has for its forks has run.
#[test]
fn a_fresh_run_has_the_surroundings_of_a_process_of_its_own() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &[],
        "#include <dirent.h>\n#include <pthread.h>\n#include <sys/resource.h>\n\
         extern pid_t _Fork(void) __attribute__((weak));\n\
         static int answered, forked;\n\
         static void on_child(int sig) { (void)sig; answered++; }\n\
         static void at_fork(void) { forked = _Fork != 0; }\n\
         int LLVMFuzzerInitialize(int *argc, char ***argv) {\n\
           (void)argc; (void)argv; signal(SIGCHLD, on_child);\n\
           return pthread_atfork(0, 0, at_fork);\n\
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
           fprintf(stderr, \"cwd=%s tmp=%s stdin=%d files=%d blocked=%d handled=%d leader=%d nice=%d forked=%d\\n\",\n\
             getcwd(cwd, sizeof cwd), getenv(\"TMPDIR\"), (int)read(0, &byte, 1), open_files,\n\
             sigismember(&blocked, SIGCHLD), answered, getpgrp() == getpid(),\n\
             getpriority(PRIO_PROCESS, 0), forked);\n\
           return 0;\n\
         }\n",
    );
    // What the tests were started with, such as a CI runner's own files, is none
    // of the harness's.
    for entry in std::fs::read_dir("/proc/self/fd").unwrap() {
        let fd: i32 = entry
            .unwrap()
            .file_name()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        if fd > 2 {
            // SAFETY: FD_CLOEXEC only says that a program started from here does
            // not get the descriptor, which stays open in this process.
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
    }
    let mut fresh = harness.start();
    // SAFETY: getpriority reads this process's nice value.
    let nice = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
    let expected = |dir: &Path, nice: i32| {
        format!(
            "cwd={dir} tmp={dir} stdin=0 files=3 blocked=0 handled=1 leader=1 nice={nice} forked=0\n",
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

/// The driver is compiled without the target's sanitizer flags. What it stores
/// in a local is as unknown to MemorySanitizer as what the target, whose frames
/// were there before, left: a C++ library's start-up was enough for the
/// `sigaction` of the driver to be reported, in place of what the target does.
#[test]
fn memory_sanitizer_reports_the_target_and_not_the_driver() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &["-fsanitize=memory", "-Wno-uninitialized"],
        "static void keep(volatile char *at) { at[0] = 1; }\n\
         static void (*volatile kept)(volatile char *) = keep;\n\
         /* Leaves nothing but what is not initialized where the driver's\n\
          * frames come to lie. */\n\
         __attribute__((noinline)) static void soil(void) {\n\
             volatile char deep[256 * 1024];\n\
             kept(deep);\n\
         }\n\
         __attribute__((constructor)) static void start_up(void) { soil(); }\n\
         void bhf_run_one(const uint8_t *data, size_t size) {\n\
             int *fields = malloc(4 * sizeof *fields);\n\
             soil();\n\
             if (size && data[0] == 'u' && fields[1] > 3) puts(\"large\");\n\
             free(fields);\n\
         }\n",
    );
    let reported = |stderr: &[u8]| {
        let text = String::from_utf8_lossy(stderr).into_owned();
        (text.contains("use-of-uninitialized-value"), text)
    };
    // As bhf's replays and its engine have it, and as it is by hand.
    for dumps in ["0", "1"] {
        let input = harness.dir.path().join("input");
        for (bytes, expected) in [("fine", false), ("u", true)] {
            std::fs::write(&input, bytes).unwrap();
            let run = harness
                .command()
                .env("BHF_CORE_DUMPS", dumps)
                .args([&input, &input])
                .output()
                .unwrap();
            let (found, text) = reported(&run.stderr);
            assert_eq!(found, expected, "dumps {dumps}, {bytes}: {text}");
            assert!(!text.contains("Uninitialized bytes in"), "{text}");
        }

        let mut framed = harness
            .command()
            .env("BHF_CORE_DUMPS", dumps)
            .env("BHF_FRAMED", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut answer = [0u8; 1];
        let mut to = framed.stdin.take().unwrap();
        let mut from = framed.stdout.take().unwrap();
        let mut answered = from.read_exact(&mut answer).is_ok();
        for _ in 0..3 {
            answered = answered
                && to.write_all(&4u32.to_le_bytes()).is_ok()
                && to.write_all(b"fine").is_ok()
                && from.read_exact(&mut answer).is_ok();
        }
        drop(to);
        let ended = framed.wait_with_output().unwrap();
        let (found, text) = reported(&ended.stderr);
        assert!(answered && !found, "dumps {dumps}, framed: {text}");
    }

    let mut zygote = harness.start();
    for _ in 0..2 {
        let run = zygote.run(b"fine");
        assert_eq!(run.code(), 0, "{}", run.stderr);
        assert!(!reported(run.stderr.as_bytes()).0, "{}", run.stderr);
        let run = zygote.run(b"u");
        assert!(reported(run.stderr.as_bytes()).0, "{}", run.stderr);
        assert!(
            !run.stderr.contains("Uninitialized bytes in"),
            "{}",
            run.stderr
        );
    }
    zygote.persist(Duration::from_secs(10), Limits::default());
    for _ in 0..3 {
        assert_eq!(zygote.fed(b"fine"), RAN);
    }
    zygote.run_out();
}

/// A harness built by hand in one command has the target's sanitizer in the
/// driver too. The driver reads the program's code for the calls it takes out,
/// and where the code shares its segment with the constants, as on AArch64 by
/// default, AddressSanitizer reported that: no harness built so got ready.
#[test]
fn a_driver_built_with_address_sanitizer_gets_ready() {
    for compiler in ["clang", "gcc"] {
        if !compiler_runs(compiler) {
            continue;
        }
        let harness = Harness::with_driver(
            &["-fsanitize=address"],
            compiler,
            &["-fsanitize=address", "-Wl,-z,noseparate-code"],
            "void bhf_run_one(const uint8_t *data, size_t size) {\n\
                 if (size && data[0] == 'x') puts(\"a constant\");\n\
             }\n",
        );
        let mut zygote = harness.start();
        let run = zygote.run(b"x");
        assert_eq!(run.code(), 0, "{compiler}: {}", run.stderr);
        zygote.persist(Duration::from_secs(10), Limits::default());
        assert!(zygote.feed(b"x").is_none(), "{compiler}");
        zygote.run_out();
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
/// of these leaks before it did, and one with AddressSanitizer, which moves and
/// aligns a function's arrays, half of those next to the driver's frame, by
/// where the stack happened to begin.
#[test]
fn a_lost_block_is_reported_wherever_its_address_was_kept() {
    const LOSES: &str = "#include <alloca.h>\n\
         __attribute__((noinline)) static void lose(char *volatile *slot) {\n\
           *slot = malloc(33); (*slot)[0] = 1;\n\
         }\n\
         __attribute__((noinline)) static int leak(unsigned below) {\n\
           char *volatile *area = alloca(below + 16);\n\
           lose(area);\n\
           return area[0][0];\n\
         }\n\
         /* The part of the stack nearest to the driver's. */\n\
         __attribute__((noinline, no_sanitize_address)) static int near(void) {\n\
           char *volatile slots[40];\n\
           char *lost = malloc(33);\n\
           for (int i = 0; i < 40; i++) slots[i] = lost;\n\
           lost[0] = 1;\n\
           return slots[7][0];\n\
         }\n\
         __attribute__((no_sanitize_address))\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           if (size != 1) return 0;\n\
           return data[0] == 255 ? near() : leak(data[0] * 16u);\n\
         }\n";
    const NEAR: u8 = 255;
    for compiler in ["gcc", "clang"] {
        if !compiler_runs(compiler) {
            continue;
        }
        for driver_flags in [&[][..], &["-fsanitize=address"]] {
            let build = format!("{compiler}, driver {driver_flags:?}");
            let harness =
                Harness::with_driver(driver_flags, compiler, &["-fsanitize=address"], LOSES);
            let lost = |stderr: &str| stderr.contains("Direct leak of 33 byte(s)");
            // Each process has its stack begin somewhere else.
            for start in 0..6 {
                let mut fresh = harness.start();
                let furthest = if start == 0 { 128 } else { 12 };
                let missed: Vec<u8> = (0..=furthest)
                    .chain([NEAR])
                    .filter(|below| !lost(&fresh.run(&[*below]).stderr))
                    .collect();
                assert!(missed.is_empty(), "{build}: in a fork, not at {missed:?}");
            }
            let missed: Vec<u8> = (0..=16)
                .chain([NEAR; 6])
                .filter(|below| {
                    let run = harness.run_file(&[*below]);
                    !lost(&String::from_utf8_lossy(&run.stderr))
                })
                .collect();
            assert!(
                missed.is_empty(),
                "{build}: in a process of its own, not at {missed:?}"
            );
        }
    }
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

/// Each input may keep the block it allocates, lose it, or free one an earlier
/// input kept, in a thread of its own or not.
const KEEPS: &str = "#include <pthread.h>\n\
     static void *kept[64];\n\
     static int count;\n\
     static void *volatile passed;\n\
     static void *allocate(void *unused) { passed = malloc(40); return unused; }\n\
     static void *release(void *unused) { free(passed); return unused; }\n\
     static void in_a_thread(void *(*run)(void *)) {\n\
       pthread_t thread;\n\
       pthread_create(&thread, 0, run, 0);\n\
       pthread_join(thread, 0);\n\
     }\n\
     int bhf_run_one(const uint8_t *data, size_t size) {\n\
       void *volatile block = malloc(40);\n\
       switch (size ? data[0] : 0) {\n\
         case 'k': kept[count++] = block; return 0;\n\
         case 's': free(kept[count - 1]); kept[count - 1] = block; return 0;\n\
         case 'f': free(kept[--count]); break;\n\
         case 'l': return 0;\n\
         case 'a': in_a_thread(allocate); free(passed); break;\n\
         case 'r': passed = malloc(40); in_a_thread(release); break;\n\
         default: break;\n\
       }\n\
       free(block);\n\
       return 0;\n\
     }\n";

/// An input that leaves more blocks on the heap than it found there may have
/// lost one. The engine is told, by processes that can look for leaks.
#[test]
fn a_persistent_process_says_when_an_input_kept_memory() {
    if !clang_runs() {
        return;
    }
    let answers = |compiler: &str, flags: &[&str]| {
        let harness = Harness::build_with(compiler, flags, KEEPS);
        let mut process = harness.start();
        process.persist(Duration::from_secs(20), Limits::default());
        // The first thread leaves its stack for the next one.
        for warm_up in [b"a", b"r"] {
            process.fed(warm_up);
        }
        [
            b"-", b"k", b"k", b"-", b"s", b"f", b"-", b"l", b"a", b"r", b"l", b"f",
        ]
        .map(|input| process.fed(input))
    };
    let told = [
        RAN,
        RAN_AND_KEPT,
        RAN_AND_KEPT,
        RAN,
        RAN,
        RAN,
        RAN,
        RAN_AND_KEPT,
        RAN,
        RAN,
        RAN_AND_KEPT,
        RAN,
    ];
    assert_eq!(answers("clang", &["-fsanitize=address"]), told);
    if compiler_runs("gcc") {
        assert_eq!(answers("gcc", &["-fsanitize=address"]), told);
    }
    // Nothing counts the blocks, or nothing could tell a leak.
    assert_eq!(answers("clang", &[]), [RAN; 12]);
    assert_eq!(answers("clang", &["-fsanitize=thread"]), [RAN; 12]);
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
        "#include <sys/resource.h>\n\
         int LLVMFuzzerInitialize(int *argc, char ***argv) {\n\
           struct rlimit files = {32, 32};\n\
           (void)argc; (void)argv; return setrlimit(RLIMIT_NOFILE, &files);\n\
         }\n\
         int bhf_run_one(const uint8_t *data, size_t size) { return size && data[0] == 'e' ? 1 : 0; }\n",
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
    let limits = Limits {
        rss_mb: 4096,
        ..Limits::default()
    };
    let big = vec![b'x'; 700_000];
    let mut runs = |count: usize| {
        for n in 0..count {
            let size = big.len() / count * (n + 1);
            assert!(fresh.run_within(&big[..size], limits).status().success());
        }
        for _ in 0..count / 4 {
            fresh.persist(WAIT, limits);
            assert!(fresh.feed(b"x").is_none());
            fresh.run_out();
        }
    };
    // The first ones bring in the pages of the program and its libraries that
    // the process had not used yet, on some kernels a megabyte of them.
    runs(20);
    let kib = resident();
    runs(400);
    assert!(
        resident() <= kib + 512,
        "grew from {kib} KiB to {} KiB",
        resident()
    );
}

/// Appends a line to `log` in the directory it runs in: a persistent process's
/// stderr is nobody's to read.
const NOTE: &str = "#include <stdarg.h>\n#include <fcntl.h>\n\
    static void note(const char *format, ...) {\n\
      char line[256];\n\
      va_list args;\n\
      va_start(args, format);\n\
      int n = vsnprintf(line, sizeof line, format, args);\n\
      va_end(args);\n\
      if (n >= (int)sizeof line) n = (int)sizeof line - 1, line[n - 1] = '\\n';\n\
      int fd = open(\"log\", O_WRONLY | O_APPEND | O_CREAT, 0600);\n\
      if (write(fd, line, (size_t)n) < 0) abort();\n\
      close(fd);\n\
    }\n";

impl Harness {
    /// What the target noted since the last call.
    fn notes(&self) -> Vec<String> {
        let log = self.dir.path().join("start/log");
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        let _ = std::fs::remove_file(&log);
        text.lines().map(str::to_owned).collect()
    }
}

const WAIT: Duration = Duration::from_secs(20);

/// The persistent process keeps what its inputs leave behind, runs where the
/// harness was started, and says nothing on stderr but a sanitizer's report.
/// The next one, like a fresh run in between, starts from the target's
/// start-up again, which ran once.
#[test]
fn a_persistent_process_runs_one_input_after_another_until_it_ends() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &["-fsanitize=address"],
        &format!(
            "{NOTE}\
             static int runs;\n\
             int LLVMFuzzerInitialize(int *argc, char ***argv) {{\n\
               (void)argc; (void)argv; note(\"start-up\\n\"); return 0;\n\
             }}\n\
             int bhf_run_one(const uint8_t *data, size_t size) {{\n\
               char byte;\n\
               const char *framed = getenv(\"BHF_FRAMED\");\n\
               note(\"%d %.*s of %d framed=%s stdin=%d\\n\", ++runs, (int)size, data,\n\
                    (int)size, framed ? framed : \"-\", (int)read(0, &byte, 1));\n\
               printf(\"printed\\n\"); fflush(stdout);\n\
               fprintf(stderr, \"warned\\n\");\n\
               if (size == 5 && !memcmp(data, \"crash\", 5)) return data[size + runs - 3];\n\
               return 0;\n\
             }}\n"
        ),
    );
    let mut zygote = harness.start();
    zygote.persist(WAIT, Limits::default());
    assert!(zygote.feed(b"one").is_none());
    assert!(zygote.feed(b"").is_none());
    let big = vec![b'b'; 300_000];
    assert!(zygote.feed(&big).is_none());
    let crashed = zygote.feed(b"crash").expect("it ended");
    assert_eq!(crashed.code(), 1);
    assert!(
        crashed.stderr.contains("heap-buffer-overflow"),
        "{}",
        crashed.stderr
    );
    assert!(!crashed.stderr.contains("warned"), "{}", crashed.stderr);
    let notes = harness.notes();
    assert_eq!(
        notes[..3],
        [
            "start-up",
            "1 one of 3 framed=1 stdin=0",
            "2  of 0 framed=1 stdin=0"
        ]
    );
    assert!(notes[3].starts_with("3 bbbb"), "{}", notes[3]);
    assert_eq!(notes[4..], ["4 crash of 5 framed=1 stdin=0"]);

    // The same input alone: a fresh run, with all of its stderr.
    let alone = zygote.run_in(Path::new(""), b"crash", Limits::default());
    assert_eq!(alone.code(), 0);
    assert_eq!(alone.stderr, "warned\n");
    assert_eq!(zygote.run(b"elsewhere").code(), 0);
    zygote.persist(WAIT, Limits::default());
    assert!(zygote.feed(b"two").is_none());
    assert_eq!(
        harness.notes(),
        [
            "1 crash of 5 framed=- stdin=0",
            "1 two of 3 framed=1 stdin=0"
        ]
    );
}

/// The file in which the engine leaves inputs for the driver, after what it has
/// seen of the target (`BHF_COV_SEEN_SHM`).
const SEEN_BYTES: usize = 4096 + (1 << 16) + (256 << 10);

impl Harness {
    fn seen(&self) -> PathBuf {
        self.dir.path().join("seen")
    }

    /// With every edge known, whatever its count: no input shows anything.
    fn start_all_seen(&self) -> Zygote {
        let mut seen = vec![0u8; SEEN_BYTES];
        seen[4096..4096 + (1 << 16)].fill(0xff);
        std::fs::write(self.seen(), seen).unwrap();
        let file = |name: &str| self.dir.path().join(name).to_str().unwrap().to_owned();
        self.try_start_with(&[
            ("BHF_COV_SHM", &file("cov")),
            ("BHF_COV_CNT_SHM", &file("cnt")),
            ("BHF_COV_SEEN_SHM", &file("seen")),
        ])
        .unwrap()
    }

    fn lay_out(&self, inputs: &[&[u8]], from: usize) {
        let mut words = vec![from, inputs.len(), 60_000, 0];
        let mut end = 0;
        words.extend(inputs.iter().map(|input| {
            end += input.len();
            end
        }));
        let mut seen = std::fs::File::options()
            .write(true)
            .open(self.seen())
            .unwrap();
        seen.seek(SeekFrom::Start(16)).unwrap();
        for word in words {
            let word = u32::try_from(word).unwrap();
            seen.write_all(&word.to_ne_bytes()).unwrap();
        }
        seen.seek(SeekFrom::Start(4096 + (1 << 16))).unwrap();
        seen.write_all(&inputs.concat()).unwrap();
    }

    fn ran_last(&self) -> u32 {
        let seen = std::fs::read(self.seen()).unwrap();
        u32::from_ne_bytes(seen[16..20].try_into().unwrap())
    }
}

/// The inputs made ahead of the answers to those before them are inputs like
/// any other: each has the time an input may take, and one that ends the
/// process is known by its place.
#[test]
fn each_of_the_inputs_made_ahead_is_held_to_its_limits() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &["-fsanitize-coverage=inline-8bit-counters"],
        &format!(
            "{NOTE}\
             int bhf_run_one(const uint8_t *data, size_t size) {{\n\
               note(\"%.*s\\n\", (int)size, data);\n\
               if (data[0] == 's') usleep(400000);\n\
               if (data[0] == 'h') for (;;) pause();\n\
               if (data[0] == 'e') exit(3);\n\
               if (data[0] == 'a') abort();\n\
               return 0;\n\
             }}\n"
        ),
    );
    let mut zygote = harness.start_all_seen();
    let limits = Limits {
        timeout: Duration::from_millis(1000),
        ..Limits::default()
    };
    // Longer in all than one of them may take.
    let slow: [&[u8]; 6] = [b"1", b"s", b"s", b"s", b"s", b"6"];
    harness.lay_out(&slow, 0);
    zygote.persist(WAIT, limits);
    assert!(zygote.go_on().is_none());
    assert_eq!(harness.ran_last(), 5);
    assert_eq!(harness.notes(), ["1", "s", "s", "s", "s", "6"]);

    let ends: [&[u8]; 7] = [b"1", b"2", b"hang", b"4", b"exit", b"abort", b"7"];
    harness.lay_out(&ends, 0);
    let hung = zygote.go_on().expect("it was stopped");
    assert_eq!((hung.how, harness.ran_last()), (TIMED_OUT, 2));
    // The next process has those that come after it.
    for (from, how, at) in [(3, EXITED, 4), (5, ENDED, 5)] {
        zygote.persist(WAIT, limits);
        harness.lay_out(&ends, from);
        let ended = zygote.go_on().expect("it ended");
        assert_eq!((ended.how, harness.ran_last()), (how, at));
    }
    zygote.persist(WAIT, limits);
    harness.lay_out(&ends, 6);
    assert!(zygote.go_on().is_none());
    assert_eq!(
        harness.notes(),
        ["1", "2", "hang", "4", "exit", "abort", "7"]
    );
    // And then one that comes by itself.
    assert!(zygote.feed(b"8").is_none());
    assert_eq!(harness.notes(), ["8"]);
}

/// What the target's start-up wrote to a stream and did not flush is written
/// once, not by each process as it ends.
#[test]
fn what_the_start_up_left_in_a_stream_is_written_once() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &[],
        "static FILE *journal;\n\
         int LLVMFuzzerInitialize(int *argc, char ***argv) {\n\
           (void)argc; (void)argv;\n\
           journal = fopen(\"journal\", \"a\"); return fprintf(journal, \"begun\\n\") < 0;\n\
         }\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           fprintf(journal, \"%.*s\\n\", (int)size, data);\n\
           if (data[0] == 'e') exit(0);\n\
           return 0;\n\
         }\n",
    );
    let mut zygote = harness.start();
    for input in [b"one", b"two"] {
        assert!(zygote.run(input).status().success());
    }
    zygote.persist(WAIT, Limits::default());
    assert!(zygote.feed(b"three").is_none());
    assert_eq!(zygote.feed(b"end").expect("it ended").how, EXITED);
    let journal = std::fs::read_to_string(harness.dir.path().join("start/journal")).unwrap();
    assert_eq!(journal, "begun\none\ntwo\nthree\nend\n");
}

/// A report names the library a crash was in, by its file and the offset there,
/// also one that the target loads while it runs an input.
#[test]
fn a_crash_in_a_library_loaded_later_is_named() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &["-fsanitize=address", "-ldl"],
        "#include <dlfcn.h>\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           if (size && data[0] == 'n') return *(volatile int *)8;\n\
           if (!size || data[0] != 'l') return 0;\n\
           void *library = dlopen(getenv(\"LATER\"), RTLD_NOW);\n\
           if (!library) abort();\n\
           return ((int (*)(volatile int *))dlsym(library, \"read_it\"))((int *)8);\n\
         }\n",
    );
    let source = harness.dir.path().join("later.c");
    let library = harness.dir.path().join("liblater.so");
    std::fs::write(&source, "int read_it(volatile int *at) { return *at; }\n").unwrap();
    let built = Command::new("clang")
        .args(["-shared", "-fPIC", "-O1", "-o"])
        .args([&library, &source])
        .status()
        .unwrap();
    assert!(built.success());
    let library = library.to_str().unwrap();
    let mut zygote = harness.try_start_with(&[("LATER", library)]).unwrap();
    let frame = |run: &Run, module: &str| {
        let top = run.stderr.lines().find(|line| line.contains("#0 "));
        assert!(
            top.is_some_and(|top| top.contains(&format!("{module}+0x"))),
            "{}",
            run.stderr
        );
    };
    frame(&zygote.run(b"n"), "/harness");
    frame(&zygote.run(b"l"), library);
    zygote.persist(WAIT, Limits::default());
    assert!(zygote.feed(b"x").is_none());
    frame(&zygote.feed(b"l").expect("it ended"), library);
}

/// An input whose code calls `exit()` ran to its end, with an exit status and
/// all it reached recorded: that is not a crash, and not one to run again on
/// its own. A crash is one wherever it comes, in an exit handler too. None of
/// them looks for the leaks of all the inputs before, or dumps core.
#[test]
fn a_target_that_exits_is_told_apart_from_one_that_crashes() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &[
            "-fsanitize=address",
            "-fsanitize-coverage=inline-8bit-counters",
            "-Wl,--wrap=_exit",
        ],
        "__attribute__((noinline)) static void lose(void) { char *volatile p = malloc(64); p = 0; }\n\
         static char *volatile gone;\n\
         static void late(void) { *gone = 1; }\n\
         __attribute__((noinline)) static void die(int code) { exit(code); }\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           lose();\n\
           if (!size) return 0;\n\
           if (data[0] == 'e') die(3);\n\
           if (data[0] == 'z') exit(0);\n\
           if (data[0] == 'E') _exit(4);\n\
           if (data[0] == 'a') abort();\n\
           if (data[0] == 'c') return data[size];\n\
           if (data[0] == 'f') { pid_t pid = fork(); if (!pid) exit(5); while (wait(0) > 0) {} abort(); }\n\
           if (data[0] == 'F') { pid_t pid = fork(); if (!pid) exit(5); while (wait(0) > 0) {} return data[size]; }\n\
           if (data[0] == 'l') { gone = malloc(1); free(gone); atexit(late); exit(0); }\n\
           return 0;\n\
         }\n",
    );
    let map = harness.dir.path().join("map");
    std::fs::write(&map, vec![0u8; 1 << 16]).unwrap();
    let mut zygote = harness
        .try_start_with(&[("BHF_COV_SHM", map.to_str().unwrap())])
        .unwrap();
    let reached = || {
        std::fs::read(&map)
            .unwrap()
            .iter()
            .filter(|byte| **byte != 0)
            .count()
    };
    let mut before = 0;
    let mut end = |input: &[u8]| {
        zygote.persist(WAIT, Limits::default());
        assert!(zygote.feed(b"x").is_none());
        before = reached();
        let run = zygote.feed(input).expect("it ended");
        assert!(!run.stderr.contains("LeakSanitizer"), "{}", run.stderr);
        assert!(
            !ExitStatus::from_raw(run.value as i32).core_dumped(),
            "a core dump"
        );
        (run, before)
    };
    let (exits, before) = end(b"e");
    assert_eq!(
        (exits.how, exits.value),
        (EXITED_KEPT, 3 << 8),
        "{}",
        exits.stderr
    );
    assert!(reached() > before, "what it reached was recorded");
    let (exits, _) = end(b"z");
    assert_eq!(
        (exits.how, exits.value),
        (EXITED_KEPT, 0),
        "{}",
        exits.stderr
    );
    let (exits, _) = end(b"E");
    assert_eq!(
        (exits.how, exits.value),
        (EXITED, 4 << 8),
        "{}",
        exits.stderr
    );
    let (aborts, _) = end(b"a");
    assert_eq!(aborts.status().signal(), Some(libc::SIGABRT));
    let (crashes, _) = end(b"c");
    assert_eq!(crashes.code(), 1);
    assert!(crashes.stderr.contains("heap-buffer-overflow"));
    // The exit of a process the target forked is not its own.
    let (aborts, _) = end(b"f");
    assert_eq!(aborts.status().signal(), Some(libc::SIGABRT));
    let (crashes, _) = end(b"F");
    assert_eq!(crashes.code(), 1);
    assert!(crashes.stderr.contains("heap-buffer-overflow"));
    let (crashes, _) = end(b"l");
    assert_eq!(crashes.code(), 1);
    assert!(
        crashes.stderr.contains("heap-use-after-free"),
        "{}",
        crashes.stderr
    );
}

/// The edges of a library have the same numbers in every process of a run, in
/// whatever order each of them loads its libraries.
#[test]
fn a_library_has_the_same_edges_in_every_process() {
    if !clang_runs() {
        return;
    }
    const COVERED: &str = "-fsanitize-coverage=inline-8bit-counters";
    let harness = Harness::build(
        &[COVERED, "-rdynamic", "-ldl"],
        "#include <dlfcn.h>\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           void *library;\n\
           if (!size) return 0;\n\
           library = dlopen(getenv(data[0] == 'a' ? \"LIB_A\" : \"LIB_B\"), RTLD_NOW);\n\
           if (!library) abort();\n\
           return ((int (*)(int))dlsym(library, \"run\"))((int)size);\n\
         }\n",
    );
    let file = |name: &str| harness.dir.path().join(name).to_str().unwrap().to_owned();
    for (name, body) in [
        ("a", "return n > 5 ? 1 : 0;"),
        (
            "b",
            "int sum = 0; while (n-- > 0) sum += n & 1 ? 3 : n; return sum;",
        ),
    ] {
        let source = file(&format!("{name}.c"));
        std::fs::write(&source, format!("int run(int n) {{ {body} }}\n")).unwrap();
        let built = Command::new("clang")
            .args(["-shared", "-fPIC", "-O1", COVERED, "-o"])
            .args([&file(&format!("lib{name}.so")), &source])
            .status()
            .unwrap();
        assert!(built.success());
    }
    for (name, bytes) in [("cov", 1 << 16), ("cnt", 1 << 16), ("seen", SEEN_BYTES)] {
        std::fs::write(file(name), vec![0u8; bytes]).unwrap();
    }
    let start = || {
        harness
            .try_start_with(&[
                ("LIB_A", &file("liba.so")),
                ("LIB_B", &file("libb.so")),
                ("BHF_COV_SHM", &file("cov")),
                ("BHF_COV_CNT_SHM", &file("cnt")),
                ("BHF_COV_SEEN_SHM", &file("seen")),
            ])
            .unwrap()
    };
    let edges = |zygote: &mut Zygote, input: &[u8]| -> Vec<usize> {
        // In place: the harness has it mapped.
        let map = std::fs::File::options().write(true).open(file("cov"));
        map.unwrap().write_all(&vec![0u8; 1 << 16]).unwrap();
        assert!(zygote.feed(input).is_none());
        let map = std::fs::read(file("cov")).unwrap();
        (0..map.len()).filter(|edge| map[*edge] != 0).collect()
    };
    let mut zygote = start();
    zygote.persist(WAIT, Limits::default());
    let a = edges(&mut zygote, b"a");
    let b = edges(&mut zygote, b"b");
    assert!(a.iter().any(|edge| !b.contains(edge)), "{a:?} {b:?}");
    assert!(b.iter().any(|edge| !a.contains(edge)), "{a:?} {b:?}");
    zygote.run_out();
    zygote.persist(WAIT, Limits::default());
    assert_eq!(edges(&mut zygote, b"b"), b, "loaded first");
    assert_eq!(edges(&mut zygote, b"a"), a, "loaded second");
    // Another start of the harness, too.
    drop(zygote);
    let mut zygote = start();
    zygote.persist(WAIT, Limits::default());
    assert_eq!(edges(&mut zygote, b"b"), b);
    assert_eq!(edges(&mut zygote, b"a"), a);
}

/// What an input did to the buffer that it came in shows when that is freed: the
/// crash is that input's, and the harness goes on with the next.
#[test]
fn a_crash_in_the_free_of_an_input_is_that_inputs() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &["-fsanitize=address"],
        "int bhf_run_one(const uint8_t *data, size_t size) {\n\
           if (size && data[0] == 'f') free((void *)data);\n\
           return 0;\n\
         }\n",
    );
    let mut zygote = harness.start();
    for _ in 0..2 {
        zygote.persist(WAIT, Limits::default());
        assert!(zygote.feed(b"x").is_none());
        let crashed = zygote.feed(b"f").expect("it ended");
        assert_eq!(crashed.code(), 1);
        assert!(crashed.stderr.contains("double-free"), "{}", crashed.stderr);
    }
}

/// `exit()` is where a process of its own would be looked at for leaks. One that runs
/// input after input says whether the one that called it may have lost a block.
#[test]
fn an_input_that_exits_says_whether_it_kept_memory() {
    if !clang_runs() {
        return;
    }
    let ends = |flags: &[&str]| {
        let harness = Harness::build(
            flags,
            "static char *volatile block;\n\
             int bhf_run_one(const uint8_t *data, size_t size) {\n\
               if (size < 2) return 0;\n\
               if (data[0] == 'k' || data[0] == 'f') block = malloc(64);\n\
               if (data[0] == 'f') free(block);\n\
               block = 0;\n\
               if (data[1] == 'e') exit(3);\n\
               if (data[1] == '_') _exit(3);\n\
               return 0;\n\
             }\n",
        );
        let mut zygote = harness.start();
        [b"-e", b"ke", b"fe", b"k_"].map(|input| {
            zygote.persist(WAIT, Limits::default());
            assert!(zygote.feed(b"x").is_none());
            let run = zygote.feed(input).expect("it ended");
            assert_eq!(run.value, 3 << 8, "{}", run.stderr);
            run.how
        })
    };
    assert_eq!(
        ends(&["-fsanitize=address", "-Wl,--wrap=_exit"]),
        [EXITED, EXITED_KEPT, EXITED, EXITED]
    );
    // Nothing could tell a leak.
    assert_eq!(ends(&["-Wl,--wrap=_exit"]), [EXITED; 4]);
}

/// The time limit holds for each input by itself, and the first may take
/// longer. Past it the process is ended, with what the target started.
#[test]
fn a_persistent_process_is_held_to_the_limits_of_each_input() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &[],
        &format!(
            "{NOTE}\
             static char *grown;\n\
             int bhf_run_one(const uint8_t *data, size_t size) {{\n\
               if (!size) return 0;\n\
               if (data[0] == 's') usleep(100000);\n\
               if (data[0] == 'S') usleep(700000);\n\
               if (data[0] == 'h') {{\n\
                 pid_t helper = fork();\n\
                 if (helper) note(\"%d %d\\n\", (int)getpid(), (int)helper);\n\
                 for (;;) usleep(1000);\n\
               }}\n\
               if (data[0] == 'm') {{\n\
                 grown = malloc(300u << 20);\n\
                 memset(grown, 1, 300u << 20);\n\
                 for (;;) usleep(1000);\n\
               }}\n\
               return 0;\n\
             }}\n"
        ),
    );
    let mut zygote = harness.start();
    let limits = Limits {
        timeout: Duration::from_millis(400),
        rss_mb: 128,
        ..Limits::default()
    };
    zygote.persist(WAIT, limits);
    assert!(zygote.feed(b"S").is_none(), "the first has longer");
    for _ in 0..8 {
        assert!(zygote.feed(b"s").is_none(), "each has its own limit");
    }
    std::thread::sleep(Duration::from_millis(600));
    assert!(zygote.feed(b"s").is_none(), "none runs between two inputs");
    let started = Instant::now();
    let hung = zygote.feed(b"h").expect("it ended");
    let took = started.elapsed();
    assert_eq!(hung.how, TIMED_OUT);
    assert!((1..=128).contains(&hung.value), "{} MiB", hung.value);
    assert!(
        took >= Duration::from_millis(390) && took < Duration::from_secs(10),
        "{took:?}"
    );
    for pid in harness.notes()[0].split_whitespace() {
        assert!(gone_within(pid.parse().unwrap(), Duration::from_secs(5)));
    }
    zygote.persist(
        WAIT,
        Limits {
            timeout: WAIT,
            ..limits
        },
    );
    let grown = zygote.feed(b"m").expect("it ended");
    assert_eq!(grown.how, TOO_BIG);
    assert!((129..=400).contains(&grown.value), "{} MiB", grown.value);
    zygote.persist(WAIT, limits);
    assert!(zygote.feed(b"x").is_none());
}

/// The memory limit is one of the input under way. A process that outgrows it between
/// two inputs, as a thread of the target's can have it do, answers for neither, and
/// makes way for another one.
#[test]
fn a_process_that_outgrows_its_limit_between_two_inputs_answers_for_neither() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &[],
        &format!(
            "#include <pthread.h>\n{NOTE}\
             static void *fill(void *none) {{\n\
               usleep(100000);\n\
               char *volatile much = malloc(300u << 20);\n\
               memset(much, 1, 300u << 20);\n\
               note(\"filled\\n\");\n\
               pause();\n\
               return none;\n\
             }}\n\
             int bhf_run_one(const uint8_t *data, size_t size) {{\n\
               pthread_t thread;\n\
               if (size && data[0] == 't') pthread_create(&thread, NULL, fill, NULL);\n\
               if (size && data[0] == 'p') note(\"%d\\n\", (int)getpid());\n\
               return 0;\n\
             }}\n"
        ),
    );
    let mut zygote = harness.start();
    let limits = Limits {
        rss_mb: 128,
        ..Limits::default()
    };
    zygote.persist(WAIT, limits);
    assert!(zygote.feed(b"p").is_none());
    let before = harness.notes();
    assert!(zygote.feed(b"t").is_none());
    let until = Instant::now() + WAIT;
    while harness.notes().is_empty() {
        assert!(Instant::now() < until, "it does not fill the memory");
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(300));
    // The process holds too much during this one, and may be seen to.
    if let Some(ended) = zygote.feed(b"x") {
        assert_eq!(ended.how, TOO_BIG, "{}", ended.stderr);
        zygote.persist(WAIT, limits);
    }
    assert!(zygote.feed(b"p").is_none());
    let after = harness.notes();
    assert_eq!((before.len(), after.len()), (1, 1), "{before:?} {after:?}");
    assert_ne!(before, after);
    zygote.run_out();
}

/// Of a longer input than it takes, the harness reads the rest as well: the size of
/// the next one comes after it.
#[test]
fn an_input_that_is_too_long_is_read_to_its_end() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &[],
        &format!(
            "{NOTE}\
             int bhf_run_one(const uint8_t *data, size_t size) {{\n\
               note(\"%c %zu\\n\", size ? data[0] : '-', size);\n\
               return 0;\n\
             }}\n"
        ),
    );
    let mut zygote = harness.start();
    zygote.persist(WAIT, Limits::default());
    for input in [vec![b'a'; (3 << 20) + 5], vec![b'b'], vec![b'c'; 1 << 20]] {
        assert!(zygote.feed(&input).is_none());
    }
    assert_eq!(harness.notes(), ["a 1048576", "b 1", "c 1048576"]);
    zygote.run_out();
}

/// What the target's constructors and its start-up print goes nowhere, and a start-up
/// that closes the descriptors it does not know is waited for with BHF_PIPES_LATE.
#[test]
fn the_pipes_are_out_of_the_way_of_the_targets_start_up() {
    if !clang_runs() {
        return;
    }
    let print = "if (write(1, \"Zero\\n\", 5) != 5) _exit(9);";
    let build = |constructor: &str, initialize: &str| {
        Harness::build(
            &[],
            &format!(
                "__attribute__((constructor)) static void first(void) {{ {constructor} }}\n\
                 int LLVMFuzzerInitialize(int *argc, char ***argv) {{\n\
                   (void)argc; (void)argv; {initialize} return 0;\n\
                 }}\n\
                 int bhf_run_one(const uint8_t *data, size_t size) {{\n\
                   (void)size; if (data[0] == 'x') exit(7); return 0;\n\
                 }}\n"
            ),
        )
    };
    let speaks = |zygote: Result<Zygote, String>| {
        let mut zygote = zygote.unwrap_or_else(|log| panic!("turned down: {log}"));
        assert_eq!(zygote.run(b"a").code(), 0);
        assert_eq!(zygote.run(b"x").code(), 7);
        zygote.persist(WAIT, Limits::default());
        assert!(zygote.feed(b"a").is_none());
        assert_eq!(zygote.feed(b"x").expect("it ended").how, EXITED);
    };
    speaks(build(print, print).try_start());
    let closes = build("", "for (int fd = 3; fd < 1024; fd++) close(fd);");
    assert!(closes.try_start().is_err());
    speaks(closes.try_start_with(&[("BHF_PIPES_LATE", "1")]));
}

/// The persistent process and the zygote end when the engine hangs up, in the
/// middle of an input or between two, and with the zygote when that is killed.
#[test]
fn a_persistent_process_ends_with_the_engine_or_the_zygote() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &[],
        &format!(
            "{NOTE}\
             int bhf_run_one(const uint8_t *data, size_t size) {{\n\
               note(\"%d\\n\", (int)getpid());\n\
               if (size && data[0] == 'h') for (;;) usleep(1000);\n\
               return 0;\n\
             }}\n"
        ),
    );
    for (input, hang_up) in [(b"h", true), (b"x", true), (b"h", false), (b"x", false)] {
        let mut zygote = harness.start();
        zygote.persist(WAIT, Limits::default());
        assert!(zygote.feed(b"x").is_none());
        let mut requests = zygote.child.stdin.take().unwrap();
        let mut frame = 1u32.to_ne_bytes().to_vec();
        frame.extend_from_slice(input);
        requests.write_all(&frame).unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        let mut notes = Vec::new();
        while notes.len() < 2 {
            assert!(Instant::now() < until, "the run never started");
            std::thread::sleep(Duration::from_millis(10));
            notes.extend(harness.notes());
        }
        let pid: i32 = notes[1].parse().unwrap();
        assert!(running(pid));
        if hang_up {
            drop(requests);
            assert!(zygote.child.wait().unwrap().success());
        } else {
            zygote.child.kill().unwrap();
        }
        assert!(gone_within(pid, Duration::from_secs(5)));
    }
}

/// A target that forks and returns in both processes has one of them run the
/// next input, and one answer for each.
#[test]
fn a_process_the_target_forked_takes_no_further_input() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &[],
        &format!(
            "{NOTE}\
             int bhf_run_one(const uint8_t *data, size_t size) {{\n\
               note(\"%.*s %d\\n\", (int)size, data, (int)getpid());\n\
               if (fork() < 0) abort();\n\
               usleep(2000);\n\
               return 0;\n\
             }}\n"
        ),
    );
    let mut zygote = harness.start();
    zygote.persist(WAIT, Limits::default());
    for input in [b"1", b"2", b"3", b"4", b"5"] {
        assert!(zygote.feed(input).is_none());
    }
    std::thread::sleep(Duration::from_millis(100));
    let notes = harness.notes();
    let pid = notes[0].split_once(' ').unwrap().1.to_owned();
    let expected: Vec<String> = (1..=5).map(|n| format!("{n} {pid}")).collect();
    assert_eq!(notes, expected);
}

/// A target that keeps something of every input would run out of it: the
/// process is renewed first, between two inputs, and the engine sees nothing
/// of it unless it asked for one that is not.
#[test]
fn a_process_that_grows_with_every_input_is_renewed() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &[],
        &format!(
            "#include <sys/resource.h>\n{NOTE}\
             int LLVMFuzzerInitialize(int *argc, char ***argv) {{\n\
               struct rlimit files = {{256, 256}};\n\
               (void)argc; (void)argv; setrlimit(RLIMIT_NOFILE, &files); return 0;\n\
             }}\n\
             int bhf_run_one(const uint8_t *data, size_t size) {{\n\
               (void)data; (void)size;\n\
               if (open(\"/dev/null\", O_RDONLY) < 0) exit(9);\n\
               if (size) note(\"%d\\n\", (int)getpid());\n\
               return 0;\n\
             }}\n"
        ),
    );
    let mut zygote = harness.start();
    zygote.persist(WAIT, Limits::default());
    for n in 0..1000 {
        let input: &[u8] = if n % 250 == 0 { b"x" } else { b"" };
        assert!(zygote.feed(input).is_none(), "input {n}");
    }
    let mut pids = harness.notes();
    pids.dedup();
    assert_eq!(pids.len(), 4, "{pids:?}");
    drop(zygote);
    let mut zygote = harness.start();
    zygote.persist(
        WAIT,
        Limits {
            flags: NEVER_RENEWED,
            ..Limits::default()
        },
    );
    let ended = (0..1000).find_map(|_| zygote.feed(b"")).expect("it ended");
    assert_eq!((ended.how, ended.value), (EXITED, 9 << 8));
}

/// Threads that go on after the input they were made for take time from all that
/// come after it.
#[test]
fn a_process_that_keeps_a_thread_of_every_input_is_renewed() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &["-pthread"],
        &format!(
            "#include <pthread.h>\n{NOTE}\
             static void *stay(void *none) {{ pause(); return none; }}\n\
             int bhf_run_one(const uint8_t *data, size_t size) {{\n\
               static int pool;\n\
               pthread_t thread;\n\
               for (; pool < 40; pool++) pthread_create(&thread, NULL, stay, NULL);\n\
               if (size && data[0] == 't') pthread_create(&thread, NULL, stay, NULL);\n\
               if (size > 1) note(\"%d\\n\", (int)getpid());\n\
               return 0;\n\
             }}\n"
        ),
    );
    let mut zygote = harness.start();
    // Those of a pool stay, and there are no more of them after a while.
    for (input, processes) in [(&b"x"[..], 1), (b"t", 3)] {
        zygote.persist(WAIT, Limits::default());
        for n in 0..641 {
            let noted = [input, b"!"].concat();
            let input = if n % 320 == 0 { &noted[..] } else { input };
            assert!(zygote.feed(input).is_none(), "input {n}");
        }
        zygote.run_out();
        let mut pids = harness.notes();
        pids.dedup();
        assert_eq!(pids.len(), processes, "{pids:?}");
    }
}

/// None of its processes calls a hook for each comparison unless the comparisons
/// are recorded, which they are for one input at a time.
#[test]
#[cfg(target_arch = "x86_64")]
fn the_processes_call_no_hook_that_has_nothing_to_record() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &[
            "-fsanitize=address",
            "-fsanitize-coverage=inline-8bit-counters,trace-cmp",
        ],
        &format!(
            "{NOTE}\
             extern void __sanitizer_cov_trace_const_cmp4(uint32_t, uint32_t);\n\
             static volatile int sink;\n\
             __attribute__((noinline)) static void gate(uint32_t word) {{\n\
               if (word == 0x11223344u) sink++;\n\
             }}\n\
             __attribute__((noinline, no_sanitize(\"coverage\"))) static int calls(void) {{\n\
               const unsigned char *at = (const unsigned char *)gate;\n\
               int n = 0;\n\
               for (int i = 0; i < 100; i++) {{\n\
                 int32_t by; memcpy(&by, at + i + 1, 4);\n\
                 n += at[i] == 0xe8 && (uintptr_t)(at + i + 5 + by)\n\
                        == (uintptr_t)__sanitizer_cov_trace_const_cmp4;\n\
               }}\n\
               return n;\n\
             }}\n\
             int bhf_run_one(const uint8_t *data, size_t size) {{\n\
               gate((uint32_t)size); note(\"%.*s %d\\n\", (int)size, data, calls()); return 0;\n\
             }}\n"
        ),
    );
    let ring = harness.dir.path().join("ring");
    let arm = |on: u8| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&ring)
            .unwrap();
        file.write_all(&[on, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    };
    arm(0);
    let mut zygote = harness
        .try_start_with(&[("BHF_CMP_SHM", ring.to_str().unwrap())])
        .unwrap();
    let here = Path::new("");
    assert_eq!(zygote.run_in(here, b"alone", Limits::default()).code(), 0);
    for _ in 0..2 {
        zygote.persist(WAIT, Limits::default());
        for (input, on) in [(b"first", 0), (b"armed", 1), (b"after", 0)] {
            arm(on);
            assert!(zygote.feed(input).is_none());
        }
        zygote.run_out();
    }
    assert_eq!(
        harness.notes(),
        ["alone 0", "first 0", "armed 1", "after 0", "first 0", "armed 1", "after 0"]
    );
}

/// The names in `text` that come right before an opening parenthesis.
fn called(text: &str) -> BTreeSet<&str> {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices('(')
        .map(|(at, _)| &text[text[..at].rfind(|c| !word(c)).map_or(0, |end| end + 1)..at])
        .filter(|name| !name.is_empty())
        .collect()
}

/// The runtrace shim stands in for many of libc's functions, and one more is a
/// line there: none of them may be what the driver runs the inputs with. With
/// the shim's `mmap()`, which shares no memory, the forking process never saw
/// an input start, and none was held to its time limit under `bhf auto`.
#[test]
fn the_forking_process_calls_no_function_the_shim_stands_in_for() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let driver = std::fs::read_to_string(crates.join("../c_runtime/bhf_driver.c")).unwrap();
    let from = driver.find("/* /proc/self/task has two").unwrap();
    let to = from + driver[from..].find("BHF_NOCOV int main(").unwrap();
    let mut code = String::new();
    for (index, part) in driver[from..to].split("/*").enumerate() {
        code += if index == 0 {
            part
        } else {
            part.split_once("*/").unwrap().1
        };
    }
    let calls = called(&code);
    for name in ["bhf_map_own", "dl_iterate_phdr", "waitid"] {
        assert!(calls.contains(name), "{name} is not in it");
    }

    let mut stood_in_for = BTreeSet::new();
    let hooks = crates.join("bhf_runtrace_shim/src/hooks");
    for file in std::fs::read_dir(hooks).unwrap() {
        let source = std::fs::read_to_string(file.unwrap().path()).unwrap();
        for line in source.lines() {
            if let Some((_, hook)) = line
                .split_once("extern \"C\" fn ")
                .or_else(|| Some(("", line.strip_prefix("BHF_HOOK ")?)))
            {
                let name = hook.split(['(', '<']).next().unwrap();
                stood_in_for.insert(name.rsplit([' ', '*']).next().unwrap().to_owned());
            }
        }
    }
    for name in [
        "mmap",
        "close",
        "getpid",
        "clock_gettime",
        "snprintf",
        "execle",
    ] {
        assert!(stood_in_for.contains(name), "{name} not found");
    }
    let both: Vec<_> = calls
        .into_iter()
        .filter(|name| stood_in_for.contains(*name))
        .collect();
    assert!(both.is_empty(), "{both:?}");
}

/// The runtrace shim, preloaded into the target's process, stands in for libc
/// functions the driver needs too: with a clock that only moves when it is
/// read, process numbers that are always the same, memory no process shares,
/// and a record of every file opened and closed, where one of the driver's own
/// would be the target's.
#[test]
fn the_runs_do_not_rest_on_functions_the_shim_stands_in_for() {
    if !clang_runs() {
        return;
    }
    let harness = Harness::build(
        &["-fsanitize-coverage=inline-8bit-counters"],
        &format!(
            "#include <time.h>\n#include <sys/syscall.h>\n#include <sys/mman.h>\n{}\
             pid_t getpid(void) {{ return 4242; }}\n\
             pid_t getppid(void) {{ return 1; }}\n\
             int clock_gettime(clockid_t clock, struct timespec *now) {{\n\
               static long reads;\n\
               (void)clock; now->tv_sec = 1000; now->tv_nsec = ++reads; return 0;\n\
             }}\n\
             time_t time(time_t *at) {{ if (at) *at = 7; return 7; }}\n\
             int open(const char *path, int flags, ...) {{\n\
               note(\"%s\\n\", path);\n\
               return (int)syscall(SYS_openat, AT_FDCWD, path, flags, 0600);\n\
             }}\n\
             int close(int fd) {{ note(\"close\\n\"); return (int)syscall(SYS_close, fd); }}\n\
             void *mmap(void *at, size_t size, int access, int flags, int fd, off_t offset) {{\n\
               if (flags & MAP_ANONYMOUS) flags = (flags & ~MAP_SHARED) | MAP_PRIVATE;\n\
               return (void *)syscall(SYS_mmap, at, size, access, flags, fd, offset);\n\
             }}\n\
             int bhf_run_one(const uint8_t *data, size_t size) {{\n\
               note(\"ran\\n\");\n\
               if (size && data[0] == 'h') for (;;) usleep(1000);\n\
               if (size && data[0] == 'e') exit(3);\n\
               if (size && data[0] == 'f') {{ if (!fork()) exit(4); while (wait(0) > 0) {{}} }}\n\
               return 0;\n\
             }}\n",
            NOTE.replace(
                "open(\"log\", O_WRONLY | O_APPEND | O_CREAT, 0600)",
                "(int)syscall(SYS_openat, AT_FDCWD, \"log\", O_WRONLY | O_APPEND | O_CREAT, 0600)"
            )
            .replace("close(fd)", "syscall(SYS_close, fd)")
        ),
    );
    let mut zygote = harness.start();
    let limits = Limits {
        timeout: Duration::from_millis(300),
        rss_mb: 2048,
        ..Limits::default()
    };
    let here = Path::new("");
    assert_eq!(zygote.run_in(here, b"e", limits).code(), 3);
    let started = Instant::now();
    assert_eq!(zygote.run_in(here, b"h", limits).how, TIMED_OUT);
    assert!(started.elapsed() < Duration::from_secs(5));
    zygote.persist(WAIT, limits);
    assert!(zygote.feed(b"x").is_none());
    assert!(
        zygote.feed(b"f").is_none(),
        "its child's exit is not its own"
    );
    let started = Instant::now();
    assert_eq!(zygote.feed(b"h").expect("it ended").how, TIMED_OUT);
    assert!(started.elapsed() < Duration::from_secs(5));
    zygote.persist(WAIT, limits);
    let exits = zygote.feed(b"e").expect("it ended");
    assert_eq!((exits.how, exits.value), (EXITED, 3 << 8));
    assert_eq!(harness.notes(), ["ran"; 6]);
}

/// Where the kernel hands core dumps to a program, a dump takes most of the
/// time of a run that aborts, so none is made; and only the end of a process
/// is changed for that. One that could not be dumped from its start could not
/// read its own `/proc/self/environ` or `mem`, and a target that does would run
/// another way than in a replay.
#[test]
fn a_run_dumps_no_core_and_can_read_its_own_process_files() {
    if !clang_runs() {
        return;
    }
    let source = format!(
        "{NOTE}int bhf_run_one(const uint8_t *data, size_t size) {{\n\
           int fd = open(\"/proc/self/environ\", O_RDONLY);\n\
           note(\"%s\\n\", fd < 0 ? \"closed\" : \"open\");\n\
           if (!size) return 0;\n\
           if (data[0] == 'a') abort();\n\
           if (data[0] == 'i') __builtin_trap();\n\
           if (data[0] == 't') raise(SIGTRAP);\n\
           if (data[0] == 's') *(volatile int *)8 = 1;\n\
           return 0;\n\
         }}\n"
    );
    for flags in [&["-fsanitize=address"] as &[&str], &[]] {
        let harness = Harness::build(flags, &source);
        let mut zygote = harness.start();
        for input in [b"a", b"i", b"t", b"s"] {
            let alone = zygote.run_in(Path::new(""), input, Limits::default());
            zygote.persist(WAIT, Limits::default());
            let kept = zygote.feed(input).expect("it ended");
            for run in [alone, kept] {
                assert!(!run.status().success());
                assert!(!run.status().core_dumped(), "{:?}: {}", input, run.status());
            }
            assert_eq!(harness.notes(), ["open", "open"], "{flags:?} {input:?}");
        }
        // One on its own file dumps, unless bhf runs it.
        let core = |asked: Option<&str>| {
            let path = harness.dir.path().join("input.bin");
            std::fs::write(&path, b"a").unwrap();
            let mut command = harness.command();
            command.arg(&path).stdin(Stdio::null());
            if let Some(asked) = asked {
                command.env("BHF_CORE_DUMPS", asked);
            }
            command.output().unwrap().status
        };
        assert_eq!(core(None).signal(), Some(libc::SIGABRT));
        let quiet = core(Some("0"));
        assert_eq!(quiet.signal(), Some(libc::SIGABRT));
        assert!(!quiet.core_dumped());
    }
}
