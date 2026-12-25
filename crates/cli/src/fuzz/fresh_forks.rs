// SPDX-License-Identifier: Apache-2.0

//! Fresh runs without a process start for each: a harness process that has
//! run no input, kept to fork one for every input that needs one.
//!
//! bhf's driver has the mode (`BHF_FRESH_FORKS=1`, `c_runtime/bhf_driver.c`,
//! which describes the protocol): the process does the target's start-up once,
//! and each child it forks runs one input as a process started on the input's
//! file would, down to the leak check at its exit. Starting that process takes
//! several times as long as the fork, and hundreds of milliseconds inside a
//! sandbox. A harness without the mode, or a target that turns it down (it
//! starts a thread before its first input), gets a process for each input.
//!
//! Linux only: elsewhere every start is turned down.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

/// How one run is bounded, and where it runs.
pub(super) struct ForkedRun<'a> {
    /// The run's working directory and `TMPDIR`; `None` leaves it in the
    /// process's own.
    pub(super) dir: Option<&'a Path>,
    pub(super) timeout: Duration,
    /// In MiB, 0 for none.
    pub(super) rss_limit_mb: usize,
    /// Run it at a lower priority than bhf's.
    pub(super) lowered: bool,
    /// Skip LeakSanitizer's check when the run freed what it allocated.
    pub(super) leak_gate: bool,
    /// Once set, the run is ended, and the process with it.
    pub(super) cancel: Option<&'a AtomicBool>,
}

/// What became of a run.
pub(super) enum Forked {
    /// It ran, and ended or was ended at one of its limits, which its stderr
    /// then says as [`super::run_with_timeout`]'s does.
    Ran(std::process::Output),
    /// `cancel` was set.
    Cancelled,
    /// It did not run: it needs a process of its own.
    NotRun,
}

/// The most processes one user of the mode starts, when they keep ending.
const MAX_STARTS: u32 = 4;

/// The forks one part of a run makes: the process that makes them, started
/// when the first is asked for and again if it ends.
pub(super) struct Forks {
    runner: replay_min::HarnessRunner,
    work_dir: std::path::PathBuf,
    env: Vec<(String, String)>,
    handshake_timeout: Duration,
    process: Option<ForkingHarness>,
    starts_left: u32,
}

impl Forks {
    /// `env` is the environment of the runs.
    pub(super) fn of(
        runner: &replay_min::HarnessRunner,
        work_dir: &Path,
        env: Vec<(String, String)>,
        handshake_timeout: Duration,
    ) -> Self {
        Self {
            runner: runner.clone(),
            work_dir: work_dir.to_path_buf(),
            env,
            handshake_timeout,
            process: None,
            starts_left: if has_the_mode(runner) { MAX_STARTS } else { 0 },
        }
    }

    /// Whether a run can still be forked, as far as is known.
    pub(super) fn available(&self) -> bool {
        self.process.is_some() || self.starts_left > 0
    }

    pub(super) fn run(&mut self, input: &[u8], run: &ForkedRun<'_>) -> Forked {
        if self.process.is_none() {
            if self.starts_left == 0 {
                return Forked::NotRun;
            }
            self.starts_left -= 1;
            match ForkingHarness::start(
                &self.runner,
                &self.work_dir,
                &self.env,
                self.handshake_timeout,
                run.cancel,
            ) {
                Start::Ready(process) => self.process = Some(process),
                Start::Cancelled => return Forked::Cancelled,
                Start::TurnedDown => {
                    self.starts_left = 0;
                    return Forked::NotRun;
                }
            }
        }
        let Some(process) = self.process.as_mut() else {
            return Forked::NotRun;
        };
        match process.run(input, run) {
            Answer::Ran(output) => Forked::Ran(output),
            Answer::NotRun => Forked::NotRun,
            Answer::Cancelled => {
                self.process = None;
                Forked::Cancelled
            }
            Answer::Gone => {
                self.process = None;
                Forked::NotRun
            }
        }
    }
}

/// Whether the harness behind `runner` can fork its fresh runs: a native
/// harness with bhf's driver, on Linux, unless `BHF_FRESH_FORKS=0`.
fn has_the_mode(runner: &replay_min::HarnessRunner) -> bool {
    cfg!(target_os = "linux")
        && std::env::var_os("BHF_FRESH_FORKS").is_none_or(|value| value != "0")
        && runner.qemu_prefix().is_none()
        && runner.launch().is_none()
        && crate::launch_spec::launch_for(runner.harness_path()).is_none()
        && crate::protocol_detect::forks_fresh_runs(runner.harness_path())
}

/// How starting the process went.
enum Start {
    Ready(ForkingHarness),
    Cancelled,
    /// The target cannot be run this way.
    TurnedDown,
}

/// What the process said of a run.
enum Answer {
    Ran(std::process::Output),
    /// The process could not fork, or enter the directory.
    NotRun,
    /// `cancel` was set, and the process was ended.
    Cancelled,
    /// The process ended, or stopped answering and was ended.
    Gone,
}

#[cfg(not(target_os = "linux"))]
struct ForkingHarness(std::convert::Infallible);

#[cfg(not(target_os = "linux"))]
impl ForkingHarness {
    fn start(
        _runner: &replay_min::HarnessRunner,
        _work_dir: &Path,
        _env: &[(String, String)],
        _handshake_timeout: Duration,
        _cancel: Option<&AtomicBool>,
    ) -> Start {
        Start::TurnedDown
    }

    fn run(&mut self, _input: &[u8], _run: &ForkedRun<'_>) -> Answer {
        match self.0 {}
    }
}

#[cfg(target_os = "linux")]
use linux::ForkingHarness;

#[cfg(target_os = "linux")]
mod linux {
    use super::super::{
        apply_runaway_rlimits, kill_process_group, max_captured_stderr_bytes, sandbox_loader_env,
        BoundedText, SCRATCH_TEMP_VARS,
    };
    use super::{Answer, ForkedRun, Start};
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::ExitStatusExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, ExitStatus, Output, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    /// The driver's words, by `c_runtime/bhf_driver.c`'s names for them.
    const READY: u8 = b'F';
    const FLAG_LOWERED: u32 = 1;
    const FLAG_LEAK_GATE: u32 = 2;
    const ENDED: u32 = 0;
    const TIMED_OUT: u32 = 2;
    const TOO_BIG: u32 = 3;

    /// How often a wait looks at whether it was cancelled.
    const CANCEL_CHECK_INTERVAL: Duration = Duration::from_millis(50);
    /// How long past a run's time limit, at which the process ends the run
    /// itself, its answer may take.
    const ANSWER_GRACE: Duration = Duration::from_secs(10);
    /// How long the process gets to end once its requests are closed.
    const EXIT_GRACE: Duration = Duration::from_secs(1);

    /// See the module.
    pub(super) struct ForkingHarness {
        child: Child,
        /// `None` once closed, which ends the process.
        requests: Option<ChildStdin>,
        answers: ChildStdout,
        /// What the target prints, read without waiting.
        diagnostics: ChildStderr,
        request: Vec<u8>,
        /// The directory the process was started in, its own.
        scratch: PathBuf,
        /// A run is under way.
        running: bool,
    }

    /// What there is to read.
    struct Ready {
        answer: bool,
        diagnostics: bool,
    }

    impl ForkingHarness {
        pub(super) fn start(
            runner: &replay_min::HarnessRunner,
            work_dir: &Path,
            env: &[(String, String)],
            handshake_timeout: Duration,
            cancel: Option<&AtomicBool>,
        ) -> Start {
            let Ok(scratch) = super::super::fresh_rerun_scratch(work_dir) else {
                return Start::TurnedDown;
            };
            let Ok(mut process) = Self::spawn(runner, env, &scratch) else {
                let _ = std::fs::remove_dir_all(&scratch);
                return Start::TurnedDown;
            };
            // What the start-up prints is no run's. It is read all the same:
            // a full pipe would hold the start-up up.
            let deadline = Instant::now() + handshake_timeout;
            let mut ready = [0u8];
            loop {
                if cancel.is_some_and(|cancel| cancel.load(Ordering::SeqCst)) {
                    return Start::Cancelled;
                }
                let left = deadline.saturating_duration_since(Instant::now());
                let there = process.wait(left.min(CANCEL_CHECK_INTERVAL));
                if there.diagnostics {
                    process.read_diagnostics(&mut BoundedText::new(0));
                }
                if there.answer {
                    let answered = process.answers.read_exact(&mut ready).is_ok();
                    return if answered && ready[0] == READY {
                        process.read_diagnostics(&mut BoundedText::new(0));
                        Start::Ready(process)
                    } else {
                        Start::TurnedDown
                    };
                }
                if left.is_zero() {
                    return Start::TurnedDown;
                }
            }
        }

        fn spawn(
            runner: &replay_min::HarnessRunner,
            env: &[(String, String)],
            scratch: &Path,
        ) -> std::io::Result<Self> {
            // The runs' directories are beside this process's own.
            let runs = scratch.parent().map(Path::to_path_buf);
            let runner = runner
                .clone()
                .with_sandbox_env(sandbox_loader_env(env))
                .with_rw_binds(runs);
            let mut command = runner
                .command_for_events(&scratch.join("events"))
                .map_err(std::io::Error::other)?;
            command
                .current_dir(scratch)
                .envs(env.iter().map(|(key, value)| (key, value)))
                .env("BHF_FRESH_FORKS", "1")
                .env_remove("BHF_FRAMED")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            for key in SCRATCH_TEMP_VARS {
                command.env(key, scratch);
            }
            apply_runaway_rlimits(&mut command);
            let mut child = command.spawn()?;
            let (Some(requests), Some(answers), Some(diagnostics)) =
                (child.stdin.take(), child.stdout.take(), child.stderr.take())
            else {
                return Err(std::io::Error::other("no pipes to the harness"));
            };
            let process = Self {
                child,
                requests: Some(requests),
                answers,
                diagnostics,
                request: Vec::new(),
                scratch: scratch.to_path_buf(),
                running: false,
            };
            read_without_waiting(process.diagnostics.as_raw_fd())?;
            Ok(process)
        }

        pub(super) fn run(&mut self, input: &[u8], run: &ForkedRun<'_>) -> Answer {
            self.running = true;
            if !self.send(input, run) {
                return Answer::Gone;
            }
            let deadline = Instant::now() + run.timeout + ANSWER_GRACE;
            let mut printed = BoundedText::new(max_captured_stderr_bytes());
            let mut answer = [0u8; 8];
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                let wait = match run.cancel {
                    Some(_) => left.min(CANCEL_CHECK_INTERVAL),
                    None => left,
                };
                let there = self.wait(wait);
                if there.diagnostics {
                    self.read_diagnostics(&mut printed);
                }
                if there.answer {
                    if self.answers.read_exact(&mut answer).is_err() {
                        return Answer::Gone;
                    }
                    break;
                }
                if run
                    .cancel
                    .is_some_and(|cancel| cancel.load(Ordering::SeqCst))
                {
                    return Answer::Cancelled;
                }
                if left.is_zero() {
                    return Answer::Gone;
                }
            }
            self.running = false;
            // All a run prints is in the pipe before its answer.
            self.read_diagnostics(&mut printed);
            let word = |at: usize| {
                u32::from_ne_bytes([answer[at], answer[at + 1], answer[at + 2], answer[at + 3]])
            };
            let (how, value) = (word(0), word(4));
            let mut stderr = printed.into_bytes();
            let status = match how {
                ENDED => ExitStatus::from_raw(value as i32),
                TIMED_OUT => {
                    stderr.extend_from_slice(super::super::timed_out_note(run.timeout).as_bytes());
                    ExitStatus::from_raw(libc::SIGKILL)
                }
                TOO_BIG => {
                    let note = super::super::too_big_note(run.rss_limit_mb, value as usize);
                    stderr.extend_from_slice(note.as_bytes());
                    ExitStatus::from_raw(libc::SIGKILL)
                }
                _ => return Answer::NotRun,
            };
            Answer::Ran(Output {
                status,
                stdout: Vec::new(),
                stderr,
            })
        }

        fn send(&mut self, input: &[u8], run: &ForkedRun<'_>) -> bool {
            let dir = run.dir.map_or(&[][..], |dir| dir.as_os_str().as_bytes());
            let millis = u32::try_from(run.timeout.as_millis()).unwrap_or(u32::MAX);
            let flags = [(run.lowered, FLAG_LOWERED), (run.leak_gate, FLAG_LEAK_GATE)]
                .into_iter()
                .filter(|(set, _)| *set)
                .fold(0, |flags, (_, flag)| flags | flag);
            let (Ok(size), Ok(dir_size)) = (u32::try_from(input.len()), u32::try_from(dir.len()))
            else {
                return false;
            };
            self.request.clear();
            for word in [
                size,
                millis.max(1),
                u32::try_from(run.rss_limit_mb).unwrap_or(u32::MAX),
                flags,
                dir_size,
            ] {
                self.request.extend_from_slice(&word.to_ne_bytes());
            }
            self.request.extend_from_slice(dir);
            self.request.extend_from_slice(input);
            self.requests
                .as_mut()
                .is_some_and(|requests| requests.write_all(&self.request).is_ok())
        }

        /// Wait up to `timeout` for an answer, or for something printed.
        fn wait(&self, timeout: Duration) -> Ready {
            let of = |fd: RawFd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let mut fds = [
                of(self.answers.as_raw_fd()),
                of(self.diagnostics.as_raw_fd()),
            ];
            // Rounded up, so that a wait shorter than a millisecond is one.
            let millis = timeout.as_micros().div_ceil(1000);
            let millis = i32::try_from(millis).unwrap_or(i32::MAX);
            // SAFETY: two initialized pollfds, for the duration of the call.
            let polled = unsafe { libc::poll(fds.as_mut_ptr(), 2, millis) };
            Ready {
                answer: polled > 0 && fds[0].revents != 0,
                diagnostics: polled > 0 && fds[1].revents & libc::POLLIN != 0,
            }
        }

        /// Move what was printed so far to `printed`.
        fn read_diagnostics(&mut self, printed: &mut BoundedText) {
            let mut chunk = [0u8; 16 * 1024];
            // It would wait for more, or its other end is closed.
            while let Ok(read @ 1..) = self.diagnostics.read(&mut chunk) {
                printed.push(&chunk[..read]);
            }
        }
    }

    impl Drop for ForkingHarness {
        fn drop(&mut self) {
            // Closed requests end the process, and before it the run under way
            // with whatever that started, which is in a process group of its
            // own.
            drop(self.requests.take());
            if self.running {
                let _ = replay_min::process::wait_exit_within(&mut self.child, EXIT_GRACE);
            }
            kill_process_group(&mut self.child);
            let _ = self.child.wait();
            let _ = std::fs::remove_dir_all(&self.scratch);
        }
    }

    fn read_without_waiting(fd: RawFd) -> std::io::Result<()> {
        // SAFETY: fcntl(2) on a descriptor the caller holds open.
        let set = unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            flags >= 0 && libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) >= 0
        };
        set.then_some(()).ok_or_else(std::io::Error::last_os_error)
    }
}
