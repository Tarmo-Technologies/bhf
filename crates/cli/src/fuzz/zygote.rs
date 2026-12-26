// SPDX-License-Identifier: Apache-2.0

//! Harness processes without a process start for each: one that has run no
//! input, kept to fork those that run them.
//!
//! bhf's driver has the mode (`BHF_ZYGOTE=1`, `c_runtime/bhf_driver.c`,
//! which describes the protocol): the process does the target's start-up once.
//! What it forks runs either one input, as a process started on the input's
//! file would, down to the leak check at its exit ([`Forks`]), or input after
//! input, as a harness started for the loop does ([`Persistent`]). Starting a
//! process takes several times as long as the fork, and hundreds of
//! milliseconds inside a sandbox. A harness without the mode, or a target that
//! turns it down (it starts a thread before its first input), is started each
//! time.
//!
//! Linux only: elsewhere every start is turned down.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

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

/// How the mode goes with one build of a harness, for all that use it in this
/// process: a target that turns it down once does so every time.
#[derive(Clone)]
struct Standing(Arc<AtomicU32>);

/// How often the process that forks may end by itself, soon after its start,
/// before the harness is taken not to have the mode.
const MAX_ENDS: u32 = 4;

/// After this many runs an end is not soon: starting the process again costs
/// less than the runs did. In a long campaign it reaches its CPU limit now and
/// then.
const ENOUGH_RUNS: u64 = 1000;

impl Standing {
    fn of(runner: &replay_min::HarnessRunner) -> Self {
        /// A harness, and which build of it.
        type Build = (PathBuf, u64, Option<SystemTime>);
        static KNOWN: Mutex<Option<HashMap<Build, Arc<AtomicU32>>>> = Mutex::new(None);
        let new = || {
            let ends = if has_the_mode(runner) { 0 } else { MAX_ENDS };
            Arc::new(AtomicU32::new(ends))
        };
        let path = runner.harness_path();
        let Ok(file) = std::fs::metadata(path) else {
            return Self(new());
        };
        let build = (path.to_path_buf(), file.len(), file.modified().ok());
        let Ok(mut known) = KNOWN.lock() else {
            return Self(new());
        };
        let known = known.get_or_insert_with(HashMap::new);
        Self(Arc::clone(known.entry(build).or_insert_with(new)))
    }

    fn has_the_mode(&self) -> bool {
        self.0.load(Ordering::Relaxed) < MAX_ENDS
    }

    fn turned_down(&self) {
        self.0.store(MAX_ENDS, Ordering::Relaxed);
    }

    /// The process that forks ended by itself, after `runs` runs.
    fn ended(&self, runs: u64) {
        if runs < ENOUGH_RUNS {
            self.0.fetch_add(1, Ordering::Relaxed);
        } else if self.has_the_mode() {
            self.0.store(1, Ordering::Relaxed);
        }
    }
}

/// The forks one part of a run makes: the process that makes them, started
/// when the first is asked for and again if it ends.
pub(super) struct Forks {
    runner: replay_min::HarnessRunner,
    work_dir: PathBuf,
    env: Vec<(String, String)>,
    handshake_timeout: Duration,
    process: Option<Zygote>,
    /// How many runs that process has made.
    runs: u64,
    standing: Standing,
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
            runs: 0,
            standing: Standing::of(runner),
        }
    }

    /// Whether a run can still be forked, as far as is known.
    pub(super) fn available(&self) -> bool {
        self.process.is_some() || self.standing.has_the_mode()
    }

    pub(super) fn run(&mut self, input: &[u8], run: &ForkedRun<'_>) -> Forked {
        if self.process.is_none() {
            if !self.standing.has_the_mode() {
                return Forked::NotRun;
            }
            let started = start_again_when_it_ends(&self.env, |env| {
                let place = Place::of_its_own(&self.work_dir)?;
                let timeout = self.handshake_timeout;
                Ok::<_, String>(Zygote::start(&self.runner, place, env, timeout, run.cancel))
            });
            match started.unwrap_or(Start::TurnedDown) {
                Start::Ready(process) => {
                    self.process = Some(process);
                    self.runs = 0;
                }
                Start::Cancelled => return Forked::Cancelled,
                Start::TurnedDown | Start::Ended | Start::Silent => {
                    self.standing.turned_down();
                    return Forked::NotRun;
                }
            }
        }
        let Some(process) = self.process.as_mut() else {
            return Forked::NotRun;
        };
        match process.run(input, run) {
            Answer::Ran(output) => {
                self.runs += 1;
                Forked::Ran(output)
            }
            Answer::NotRun => Forked::NotRun,
            Answer::Cancelled => {
                self.process = None;
                Forked::Cancelled
            }
            Answer::Gone => {
                self.process = None;
                self.standing.ended(self.runs);
                Forked::NotRun
            }
        }
    }
}

/// The limits of a process that runs one input after another.
#[derive(Debug, Clone, Copy)]
pub(super) struct PersistentLimits {
    /// The time its first input may take, and each later one.
    pub(super) first: Duration,
    pub(super) each: Duration,
    /// In MiB, 0 for none.
    pub(super) rss_limit_mb: usize,
    /// Between two inputs, one that has grown may be replaced by another: of a
    /// target that keeps something of every input, none runs out of memory or
    /// descriptors.
    pub(super) renews: bool,
}

/// What a persistent process is sent to run.
enum Frame<'a> {
    Input(&'a [u8]),
    /// The inputs left for it in a file.
    Ahead,
}

/// What became of an input a persistent process was fed.
pub(super) enum Fed {
    Ran {
        /// It left more blocks on the heap than it found there.
        kept_memory: bool,
    },
    /// It ran, and the target ended the process, with `exit()` or `_exit()`.
    Exited {
        status: ExitStatus,
        /// As for [`Fed::Ran`], known of `exit()` alone: `_exit()` is not where a
        /// process is looked at for leaks.
        kept_memory: bool,
    },
    /// The process ended with a signal, or with an error: its status, and a
    /// sanitizer's report if it wrote one. Nothing else it printed is in it.
    Crashed(std::process::Output),
    /// It was ended at one of its limits: at that of time, with `resident_mb` in
    /// memory, in MiB, 0 where that has no limit.
    TimedOut {
        resident_mb: usize,
    },
    TooBig,
    /// It, and the one it was forked from, are gone: for another reason than the
    /// input, as far as is known.
    Gone,
}

/// A process that runs one input after another, forked from one that has run
/// none, and forked again after each that ends.
pub(super) struct Persistent {
    zygote: Zygote,
    limits: PersistentLimits,
    /// There is one that has not ended, which has been fed nothing yet or
    /// something.
    process: Option<HasRun>,
    /// How many inputs were run.
    runs: u64,
    /// See [`Self::slowest_first`].
    slowest_first: Duration,
    standing: Standing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HasRun {
    Nothing,
    Something,
}

impl Persistent {
    /// Start the harness behind `runner` for it, in `env`. `None` when it cannot
    /// be run this way, and has to be started for the loop.
    pub(super) fn start(
        runner: &replay_min::HarnessRunner,
        work_dir: &Path,
        env: &[(String, String)],
        limits: PersistentLimits,
        handshake_timeout: Duration,
    ) -> Result<Option<Self>, String> {
        let standing = Standing::of(runner);
        if !standing.has_the_mode() {
            return Ok(None);
        }
        let started = start_again_when_it_ends(env, |env| {
            let place = Place::of_the_loop(work_dir)?;
            let started = Zygote::start(runner, place, env, handshake_timeout, None);
            Ok::<_, String>(started)
        })?;
        match started {
            Start::Ready(zygote) => Ok(Some(Self {
                zygote,
                limits,
                process: None,
                runs: 0,
                slowest_first: Duration::ZERO,
                standing,
            })),
            Start::TurnedDown | Start::Ended | Start::Cancelled => {
                standing.turned_down();
                Ok(None)
            }
            Start::Silent => Err(super::no_ready_byte(handshake_timeout)),
        }
    }

    /// From the next process on, its first input may take no longer than `first`,
    /// and a later one no longer than `each`.
    pub(super) fn hold_to(&mut self, first: Duration, each: Duration) {
        self.limits.first = first;
        self.limits.each = each;
    }

    /// The longest that the first input of a process has taken, of those that ran
    /// to an end.
    pub(super) fn slowest_first(&self) -> Duration {
        self.slowest_first
    }

    /// Run `input` in the process, or in a new one if there is none.
    pub(super) fn feed(&mut self, input: &[u8]) -> Fed {
        let limit = match self.process {
            Some(HasRun::Something) => self.limits.each,
            _ => self.limits.first,
        };
        self.send(Frame::Input(input), limit, 1)
    }

    /// The same for the inputs left for it in a file ([`super::ahead`]), `count`
    /// at most.
    pub(super) fn feed_ahead(&mut self, count: usize) -> Fed {
        // The process that forked it holds each of them to its limit.
        let limit =
            self.limits.first + self.limits.each + super::ahead::TIME + super::ahead::TIME_STEP;
        self.send(Frame::Ahead, limit, count)
    }

    /// Send it a frame, that is answered within `limit`, to run `count` inputs.
    fn send(&mut self, frame: Frame<'_>, limit: Duration, count: usize) -> Fed {
        let had = self.process.replace(HasRun::Something);
        let new = had.is_none().then_some(&self.limits);
        let first = (had != Some(HasRun::Something)).then(Instant::now);
        let fed = self.zygote.feed(new, frame, limit);
        if let (Some(began), Fed::Ran { .. } | Fed::Exited { .. }) = (first, &fed) {
            self.slowest_first = self.slowest_first.max(began.elapsed());
        }
        match fed {
            Fed::Ran { .. } => self.runs += count as u64,
            Fed::Gone => {
                self.process = None;
                self.standing.ended(self.runs);
            }
            _ => self.process = None,
        }
        fed
    }

    /// Have a process that has run nothing in place of the one there is, or was.
    /// It is forked while the caller goes on. Whether that can be.
    pub(super) fn start_over(&mut self) -> bool {
        match self.process {
            Some(HasRun::Nothing) => return true,
            Some(HasRun::Something) if !self.zygote.dismiss() => return false,
            _ => {}
        }
        let asked = self.zygote.persist(&self.limits);
        self.process = asked.then_some(HasRun::Nothing);
        asked
    }

    /// Run `input` in a process of its own, forked as this one's are, unless there
    /// is one of these that has run something.
    pub(super) fn run_alone(&mut self, input: &[u8], run: &ForkedRun<'_>) -> Forked {
        match self.process {
            Some(HasRun::Something) => return Forked::NotRun,
            Some(HasRun::Nothing) => {
                self.process = None;
                if !self.zygote.dismiss() {
                    return Forked::NotRun;
                }
            }
            None => {}
        }
        match self.zygote.run(input, run) {
            Answer::Ran(output) => Forked::Ran(output),
            Answer::Cancelled => Forked::Cancelled,
            Answer::NotRun | Answer::Gone => Forked::NotRun,
        }
    }
}

/// Where a zygote runs, and what of the file system a sandbox lets it write.
struct Place {
    /// The directory it starts in.
    dir: PathBuf,
    /// Made for it: its temporary directory too, and removed after it.
    own: bool,
    /// A file, which need not exist, in a directory of the run's.
    events: PathBuf,
    writable: Vec<PathBuf>,
}

impl Place {
    fn of_its_own(work_dir: &Path) -> Result<Self, String> {
        let dir = super::fresh_rerun_scratch(work_dir)?;
        Ok(Self {
            events: dir.join("events"),
            // The runs' directories are beside this one.
            writable: dir.parent().map(Path::to_path_buf).into_iter().collect(),
            own: true,
            dir,
        })
    }

    /// As a harness started for the loop has it.
    fn of_the_loop(work_dir: &Path) -> Result<Self, String> {
        let dir = super::ensure_harness_scratch(work_dir)?;
        Ok(Self {
            events: super::temp_event_path(work_dir)?,
            writable: vec![dir.clone()],
            own: false,
            dir,
        })
    }
}

/// Whether the harness behind `runner` can fork the processes that run its
/// inputs: a native harness with bhf's driver, on Linux, unless `BHF_ZYGOTE=0`.
fn has_the_mode(runner: &replay_min::HarnessRunner) -> bool {
    cfg!(target_os = "linux")
        && std::env::var_os("BHF_ZYGOTE").is_none_or(|value| value != "0")
        && runner.qemu_prefix().is_none()
        && runner.launch().is_none()
        && crate::launch_spec::launch_for(runner.harness_path()).is_none()
        && crate::protocol_detect::has_a_zygote(runner.harness_path())
}

/// How starting the process went.
enum Start {
    Ready(Zygote),
    Cancelled,
    /// The target cannot be run this way.
    TurnedDown,
    /// The process ended before it was ready.
    Ended,
    /// It said nothing for as long as it was given.
    Silent,
}

/// How often a harness is started that ends before it is ready, and within what time.
/// A sandbox can fail to start now and then, and what is started once goes on for the
/// whole run: without it, each input takes a process of its own from there on.
pub(super) const STARTS: usize = 3;
pub(super) const STARTS_WITHIN: Duration = Duration::from_secs(2);

/// The environment for the start number `again` of a harness that ended before it was
/// ready: the second is one for a target whose start-up closes every descriptor that
/// it does not know. The driver has moved bhf's pipes by then, and is to do so after it
/// (`bhf_take_pipes_first` in `c_runtime/bhf_driver.c`).
pub(super) fn env_of_start(env: &[(String, String)], again: usize) -> Vec<(String, String)> {
    let late = (again == 1).then(|| ("BHF_PIPES_LATE".to_owned(), "1".to_owned()));
    env.iter().cloned().chain(late).collect()
}

/// What `start` makes with `env`, made again when it is a process that
/// [`Start::Ended`].
fn start_again_when_it_ends<Error>(
    env: &[(String, String)],
    mut start: impl FnMut(&[(String, String)]) -> Result<Start, Error>,
) -> Result<Start, Error> {
    let began = Instant::now();
    for again in 0..STARTS - 1 {
        match start(&env_of_start(env, again))? {
            Start::Ended if began.elapsed() < STARTS_WITHIN => {}
            started => return Ok(started),
        }
    }
    start(env)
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
struct Zygote(std::convert::Infallible);

#[cfg(not(target_os = "linux"))]
impl Zygote {
    fn start(
        _runner: &replay_min::HarnessRunner,
        _place: Place,
        _env: &[(String, String)],
        _handshake_timeout: Duration,
        _cancel: Option<&AtomicBool>,
    ) -> Start {
        Start::TurnedDown
    }

    fn run(&mut self, _input: &[u8], _run: &ForkedRun<'_>) -> Answer {
        match self.0 {}
    }

    fn feed(
        &mut self,
        _new: Option<&PersistentLimits>,
        _frame: Frame<'_>,
        _limit: Duration,
    ) -> Fed {
        match self.0 {}
    }

    fn persist(&mut self, _limits: &PersistentLimits) -> bool {
        match self.0 {}
    }

    fn dismiss(&mut self) -> bool {
        match self.0 {}
    }
}

#[cfg(target_os = "linux")]
use linux::Zygote;

#[cfg(target_os = "linux")]
mod linux {
    use super::super::{
        ahead, apply_runaway_rlimits, fork_server::RAN_AND_KEPT, kill_process_group,
        max_captured_stderr_bytes, BoundedText, FRAMED_INPUT_CAP, SCRATCH_TEMP_VARS,
    };
    use super::{Answer, Fed, ForkedRun, Frame, PersistentLimits, Place, Start};
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, ExitStatus, Output, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    /// The driver's words, by `c_runtime/bhf_driver.c`'s names for them.
    const READY: u8 = b'Z';
    const FLAG_LOWERED: u32 = 1;
    const FLAG_LEAK_GATE: u32 = 2;
    const FLAG_PERSISTENT: u32 = 4;
    const FLAG_KEPT: u32 = 8;
    const ENDED: u32 = 0;
    const EXITED: u32 = 1;
    const TIMED_OUT: u32 = 2;
    const TOO_BIG: u32 = 3;
    const DISMISSED: u32 = 5;
    const EXITED_KEPT: u32 = 7;
    /// In a frame, in place of its size: no more inputs for the process.
    const NO_MORE: u32 = u32::MAX;
    /// A persistent process's answer to an input: it ran. Any other byte but
    /// [`RAN_AND_KEPT`] is followed by how the process ended.
    const RAN: u8 = 1;

    /// How often a wait looks at whether it was cancelled.
    const CANCEL_CHECK_INTERVAL: Duration = Duration::from_millis(50);
    /// How long past a run's time limit, at which the process ends the run
    /// itself, its answer may take.
    const ANSWER_GRACE: Duration = Duration::from_secs(10);
    /// How long the process gets to end once its requests are closed.
    const EXIT_GRACE: Duration = Duration::from_secs(1);

    /// See the module.
    pub(super) struct Zygote {
        child: Child,
        /// `None` once closed, which ends the process.
        requests: Option<ChildStdin>,
        answers: ChildStdout,
        /// What the target prints, read without waiting.
        diagnostics: ChildStderr,
        request: Vec<u8>,
        place: Place,
        /// Something it forked runs, or may.
        running: bool,
    }

    /// What there is to read.
    struct Ready {
        answer: bool,
        diagnostics: bool,
    }

    impl Zygote {
        pub(super) fn start(
            runner: &replay_min::HarnessRunner,
            place: Place,
            env: &[(String, String)],
            handshake_timeout: Duration,
            cancel: Option<&AtomicBool>,
        ) -> Start {
            let Ok(mut process) = Self::spawn(runner, env, place) else {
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
                    if process.answers.read_exact(&mut ready).is_err() {
                        return Start::Ended;
                    }
                    if ready[0] != READY {
                        return Start::TurnedDown;
                    }
                    process.read_diagnostics(&mut BoundedText::new(0));
                    return Start::Ready(process);
                }
                if left.is_zero() {
                    return Start::Silent;
                }
            }
        }

        fn spawn(
            runner: &replay_min::HarnessRunner,
            env: &[(String, String)],
            place: Place,
        ) -> std::io::Result<Self> {
            let spawned = Self::command(runner, env, &place).and_then(|mut command| {
                let mut child = command.spawn()?;
                match (child.stdin.take(), child.stdout.take(), child.stderr.take()) {
                    (Some(requests), Some(answers), Some(diagnostics)) => {
                        Ok((child, requests, answers, diagnostics))
                    }
                    _ => Err(std::io::Error::other("no pipes to the harness")),
                }
            });
            let (child, requests, answers, diagnostics) = match spawned {
                Ok(spawned) => spawned,
                Err(error) => {
                    place.remove();
                    return Err(error);
                }
            };
            let process = Self {
                child,
                requests: Some(requests),
                answers,
                diagnostics,
                request: Vec::new(),
                place,
                running: false,
            };
            read_without_waiting(process.diagnostics.as_raw_fd())?;
            Ok(process)
        }

        fn command(
            runner: &replay_min::HarnessRunner,
            env: &[(String, String)],
            place: &Place,
        ) -> std::io::Result<std::process::Command> {
            let temp_vars = SCRATCH_TEMP_VARS.iter().filter(|_| place.own);
            let temp_dir = place.dir.display().to_string();
            let mut command = runner
                .clone()
                .with_env(env.iter().cloned())
                .with_env(temp_vars.map(|key| ((*key).to_owned(), temp_dir.clone())))
                .with_rw_binds(place.writable.iter().cloned())
                .command_for_events(&place.events)
                .map_err(std::io::Error::other)?;
            command
                .current_dir(&place.dir)
                .env("BHF_ZYGOTE", "1")
                .env_remove("BHF_FRAMED")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            apply_runaway_rlimits(&mut command);
            Ok(command)
        }

        pub(super) fn run(&mut self, input: &[u8], run: &ForkedRun<'_>) -> Answer {
            self.running = true;
            if !self.send(input, run) {
                return Answer::Gone;
            }
            let deadline = Instant::now() + run.timeout + ANSWER_GRACE;
            let mut printed = BoundedText::new(max_captured_stderr_bytes());
            let answer = loop {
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
                    match self.read_words(deadline) {
                        Some(answer) => break answer,
                        None => return Answer::Gone,
                    }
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
            };
            self.running = false;
            // All a run prints is in the pipe before its answer.
            self.read_diagnostics(&mut printed);
            let (how, value) = answer;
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
            let flags = [(run.lowered, FLAG_LOWERED), (run.leak_gate, FLAG_LEAK_GATE)]
                .into_iter()
                .filter(|(set, _)| *set)
                .fold(0, |flags, (_, flag)| flags | flag);
            let (Ok(size), Ok(dir_size)) = (u32::try_from(input.len()), u32::try_from(dir.len()))
            else {
                return false;
            };
            self.request.clear();
            self.put([
                size,
                millis(run.timeout),
                u32::try_from(run.rss_limit_mb).unwrap_or(u32::MAX),
                flags,
                dir_size,
            ]);
            self.request.extend_from_slice(dir);
            self.request.extend_from_slice(input);
            self.write_request()
        }

        fn put<const N: usize>(&mut self, words: [u32; N]) {
            for word in words {
                self.request.extend_from_slice(&word.to_ne_bytes());
            }
        }

        fn put_persist(&mut self, limits: &PersistentLimits) {
            self.put([
                millis(limits.first),
                millis(limits.each),
                u32::try_from(limits.rss_limit_mb).unwrap_or(u32::MAX),
                FLAG_PERSISTENT | if limits.renews { 0 } else { FLAG_KEPT },
                0,
            ]);
        }

        fn write_request(&mut self) -> bool {
            self.requests
                .as_mut()
                .is_some_and(|requests| requests.write_all(&self.request).is_ok())
        }

        /// Have it fork a process that runs input after input.
        pub(super) fn persist(&mut self, limits: &PersistentLimits) -> bool {
            self.running = true;
            self.request.clear();
            self.put_persist(limits);
            self.write_request()
        }

        /// Run what is in `frame`, which may take `limit`, in that process, or in
        /// one to fork first, with the limits `new`.
        pub(super) fn feed(
            &mut self,
            new: Option<&PersistentLimits>,
            frame: Frame<'_>,
            limit: Duration,
        ) -> Fed {
            self.running = true;
            let (size, input) = match frame {
                Frame::Ahead => (ahead::FRAME, &[][..]),
                // The driver takes no more of one.
                Frame::Input(input) => {
                    let input = &input[..input.len().min(FRAMED_INPUT_CAP)];
                    (input.len() as u32, input)
                }
            };
            self.request.clear();
            if let Some(limits) = new {
                self.put_persist(limits);
            }
            self.put([size]);
            self.request.extend_from_slice(input);
            if !self.write_request() {
                return Fed::Gone;
            }
            match self.process_ended(limit) {
                Ended::NotYet { kept_memory } => Fed::Ran { kept_memory },
                Ended::As(how @ (EXITED | EXITED_KEPT), status, _) => Fed::Exited {
                    status: ExitStatus::from_raw(status as i32),
                    kept_memory: how == EXITED_KEPT,
                },
                Ended::As(ENDED, status, stderr) => {
                    let status = ExitStatus::from_raw(status as i32);
                    // `_exit(0)`, in a harness linked without the driver's own.
                    if status.success() {
                        return Fed::Exited {
                            status,
                            kept_memory: false,
                        };
                    }
                    Fed::Crashed(Output {
                        status,
                        stdout: Vec::new(),
                        stderr,
                    })
                }
                Ended::As(TIMED_OUT, resident_mb, _) => Fed::TimedOut {
                    resident_mb: resident_mb as usize,
                },
                Ended::As(TOO_BIG, ..) => Fed::TooBig,
                Ended::As(..) | Ended::Unknown => Fed::Gone,
            }
        }

        /// End that process, between two inputs.
        pub(super) fn dismiss(&mut self) -> bool {
            self.request.clear();
            self.put([NO_MORE]);
            self.write_request()
                && matches!(self.process_ended(Duration::ZERO), Ended::As(DISMISSED, ..))
        }

        /// What the process that runs input after input answers within `limit`.
        fn process_ended(&mut self, limit: Duration) -> Ended {
            let deadline = Instant::now() + limit + ANSWER_GRACE;
            // Of a report, usually: nothing is printed for most inputs.
            let mut printed: Option<BoundedText> = None;
            let mut read = |process: &mut Self| {
                let printed =
                    printed.get_or_insert_with(|| BoundedText::new(max_captured_stderr_bytes()));
                process.read_diagnostics(printed);
            };
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                let there = self.wait(left.min(CANCEL_CHECK_INTERVAL));
                if there.diagnostics {
                    read(self);
                }
                if there.answer {
                    break;
                }
                // The input may hang, and bhf that is to stop does not wait for it.
                if left.is_zero() || replay_min::interrupt::requested() {
                    return Ended::Unknown;
                }
            }
            let mut first = [0u8];
            if self.answers.read_exact(&mut first).is_err() {
                return Ended::Unknown;
            }
            if let [RAN | RAN_AND_KEPT] = first {
                return Ended::NotYet {
                    kept_memory: first == [RAN_AND_KEPT],
                };
            }
            let Some((how, value)) = self.read_words(deadline) else {
                return Ended::Unknown;
            };
            self.running = false;
            // All of it is in the pipe before the answer.
            read(self);
            Ended::As(
                how,
                value,
                printed.map(BoundedText::into_bytes).unwrap_or_default(),
            )
        }

        /// The two words of an answer. They are written at once, so that they are there
        /// when any of it is. If ever they are not, the two sides are out of step, and
        /// the wait ends at `deadline`.
        fn read_words(&mut self, deadline: Instant) -> Option<(u32, u32)> {
            let mut answer = [0u8; 8];
            let mut have = 0;
            while have < answer.len() {
                let left = deadline.saturating_duration_since(Instant::now());
                let mut answers = [libc::pollfd {
                    fd: self.answers.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                }];
                if replay_min::process::poll(&mut answers, whole_millis(left)) <= 0 {
                    if left.is_zero() {
                        return None;
                    }
                    continue;
                }
                match self.answers.read(&mut answer[have..]) {
                    Ok(read @ 1..) => have += read,
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    _ => return None,
                }
            }
            Some(words(answer))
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
            let polled = replay_min::process::poll(&mut fds, whole_millis(timeout));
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

    /// How a persistent process ended.
    enum Ended {
        NotYet {
            kept_memory: bool,
        },
        /// In the driver's words, with what it wrote to stderr.
        As(u32, u32, Vec<u8>),
        /// The process that would say is gone too.
        Unknown,
    }

    fn words(answer: [u8; 8]) -> (u32, u32) {
        let word = |at: usize| {
            u32::from_ne_bytes([answer[at], answer[at + 1], answer[at + 2], answer[at + 3]])
        };
        (word(0), word(4))
    }

    /// Rounded up, so that a wait shorter than a millisecond is one.
    fn whole_millis(wait: Duration) -> i32 {
        i32::try_from(wait.as_micros().div_ceil(1000)).unwrap_or(i32::MAX)
    }

    fn millis(limit: Duration) -> u32 {
        u32::try_from(limit.as_millis()).unwrap_or(u32::MAX).max(1)
    }

    impl Place {
        fn remove(&self) {
            if self.own {
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        }
    }

    impl Drop for Zygote {
        fn drop(&mut self) {
            // Closed requests end the process, and before it what it forked with
            // whatever that started, which is in a process group of its own.
            drop(self.requests.take());
            if self.running {
                let _ = replay_min::process::wait_exit_within(&mut self.child, EXIT_GRACE);
            }
            kill_process_group(&mut self.child);
            let _ = self.child.wait();
            self.place.remove();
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// A file that has the mode, as far as its bytes say.
    fn harness(dir: &crate::test_support::TestDir, bytes: &[u8]) -> replay_min::HarnessRunner {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.path().join("main");
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        replay_min::HarnessRunner::direct(path)
    }

    const DRIVER: &[u8] = b"\x7fELF BHF_FRAMED\0BHF_ZYGOTE\0";

    /// A target that turned the mode down is not asked again by anything else in
    /// this process that runs it, until it is built again.
    #[test]
    fn a_harness_is_asked_for_the_mode_once_per_build() {
        let dir = crate::test_support::TestDir::new("zygote-standing");
        let runner = harness(&dir, DRIVER);
        let first = Standing::of(&runner);
        assert!(first.has_the_mode());
        first.turned_down();
        assert!(!first.has_the_mode());
        assert!(!Standing::of(&runner).has_the_mode());
        let built_again = harness(&dir, &[DRIVER, b"more"].concat());
        assert!(Standing::of(&built_again).has_the_mode());
        let without = harness(&dir, b"\x7fELF BHF_FRAMED\0");
        assert!(!Standing::of(&without).has_the_mode());
    }

    /// A process that keeps ending by itself is given up. One that forked for a
    /// long time before it did, as one at its CPU limit has, is not.
    #[test]
    fn only_ends_in_short_order_give_the_mode_up() {
        let dir = crate::test_support::TestDir::new("zygote-ends");
        let runner = harness(&dir, DRIVER);
        let standing = Standing::of(&runner);
        for _ in 0..3 * MAX_ENDS {
            standing.ended(ENOUGH_RUNS);
            assert!(standing.has_the_mode());
        }
        for _ in 1..MAX_ENDS - 1 {
            standing.ended(ENOUGH_RUNS - 1);
            assert!(standing.has_the_mode());
        }
        standing.ended(0);
        assert!(!standing.has_the_mode());
        // It stays so.
        standing.ended(ENOUGH_RUNS);
        assert!(!standing.has_the_mode());
    }
}
