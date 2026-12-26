// SPDX-License-Identifier: Apache-2.0

//! The persistent process the builtin loop runs its inputs in, one after
//! another.
//!
//! Where the harness can fork ([`zygote`]), it is a fork of one that has run
//! no input. When it crashes, hangs or grows past `--rss-limit-mb`, the input
//! runs again in another fork, alone, and the process that goes on is one more:
//! none of that takes a start of the harness, which for a target that crashes
//! often was most of the run's time. An input on which the target calls
//! `exit()` has run, and only the process is another one afterwards. So has one
//! that fails an assertion, once a run alone has said that this is what it does.
//!
//! Any other harness is started for the loop ([`StartedHarness`]), and again
//! each time it ends.

use super::stateful_crash::Recent;
use super::{failed_assertion, leak_check_asked_for, outgrown, zygote, HarnessRun, StartedHarness};
use serde::Serialize;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long a persistent process goes on for in a run that has a time. What a
/// target keeps of its inputs is gone with it: a table that has filled up, a
/// setting one of them changed, threads. A fork of the next one takes some
/// milliseconds, a thousandth of that.
const LIFETIME: Duration = Duration::from_secs(10);
/// One that has to be started goes on for so many times what that took: the
/// runtimes of some languages take some seconds more to be as quick as before.
const STARTS_PER_LIFETIME: u32 = 1000;
/// Of its lifetime, how much of it a process that was started goes on for
/// however much it grows. The heap of a managed language can be large and hold
/// next to nothing.
const LEAST_OF_LIFETIME: u32 = 10;

/// How many times what the slowest of the inputs that a run keeps takes any other
/// may take, once the target is known to hang.
const PATIENCE: u32 = 20;

/// The least that is. The host can be busy with something else for that long.
const LEAST_PATIENCE: Duration = Duration::from_millis(200);

/// What bhf's driver answers an input with that left more blocks on the heap
/// than it found there (`BHF_RAN_AND_KEPT` in `c_runtime/bhf_driver.c`). After
/// any other, and from any other harness, the byte is another one.
pub(super) const RAN_AND_KEPT: u8 = 2;

/// What became of an input the persistent process was given. After anything but
/// [`Self::Ran`] it takes a new process ([`ForkServer::start_over`]).
pub(super) enum ForkOutcome {
    /// Boxed: a run result carries the parsed sanitizer report.
    Ran(Box<HarnessRun>),
    /// The process crashed on it: its status, and the sanitizer's report if
    /// there is one. Nothing else the target printed is in it.
    Crashed(std::process::Output),
    /// The process exited, crashed or grew past `--rss-limit-mb`, without a
    /// word on which.
    Died,
    /// The process was still running this input when `--timeout` was up, and
    /// was stopped.
    TimedOut,
}

/// How many inputs ended the persistent process of a run, by how: each took
/// another process.
#[derive(Debug, Default)]
pub(super) struct Ends {
    crashed: AtomicUsize,
    exited: AtomicUsize,
    timed_out: AtomicUsize,
    died: AtomicUsize,
    /// The assertions seen to fail. One that fails again ends the process as an
    /// `exit()` does, but for those that are asked about once more.
    pub(super) assertions: failed_assertion::Known,
    /// What is known of the inputs that end it by the memory they take.
    pub(super) outgrown: outgrown::Known,
}

/// [`Ends`], for the run's summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ProcessEnds {
    crashed: usize,
    exited: usize,
    timed_out: usize,
    /// It outgrew `--rss-limit-mb`, or how it ended was not told: that is known
    /// only of a process that was forked.
    died: usize,
}

impl Ends {
    pub(super) fn so_far(&self) -> ProcessEnds {
        let read = |count: &AtomicUsize| count.load(Ordering::Relaxed);
        ProcessEnds {
            crashed: read(&self.crashed),
            exited: read(&self.exited),
            timed_out: read(&self.timed_out),
            died: read(&self.died),
        }
    }
}

/// What a persistent process is started with.
#[derive(Clone, Copy)]
pub(super) struct ServerPlan<'a> {
    pub(super) runner: &'a replay_min::HarnessRunner,
    pub(super) work_dir: &'a Path,
    pub(super) env: &'a [(String, String)],
    /// Per input, in MiB; 0 for none.
    pub(super) rss_limit_mb: usize,
    /// Per input, inherited from the run's effective timeout, so that the
    /// persistent process is held to no looser one than a run on its own.
    pub(super) run_timeout: Duration,
    /// The same for a process's first input ([`super::FIRST_INPUT_FLOOR`]).
    pub(super) first_input_timeout: Duration,
    /// Another build's process runs the same inputs as this one (#345), and
    /// both are to have run the same: neither is replaced on its own.
    pub(super) in_step: bool,
    /// Where the run counts what ended its processes.
    pub(super) ends: &'a Arc<Ends>,
}

/// See the module.
pub(super) struct ForkServer {
    process: Process,
    /// Which of the run's persistent processes this is: a new one has run
    /// no input yet (#345).
    serial: u64,
    /// When it began, and how long it goes on for.
    began: Instant,
    lifetime: Duration,
    in_step: bool,
    rss_limit_mb: usize,
    /// Its next process is stopped before `--timeout` ([`Self::expect_hangs`]).
    early: bool,
    /// The inputs sent to it since [`Self::take_sent`] last took them, when a
    /// second build's process follows this one
    /// (`bhf fuzz --differential-harness`, [`Self::followed`]); `None`
    /// otherwise.
    sent: Option<Vec<Vec<u8>>>,
    /// What it ran, for a crash that the last of them alone does not repeat.
    recent: Recent,
    ends: Arc<Ends>,
}

enum Process {
    Started(Box<StartedHarness>),
    Forked(Box<zygote::Persistent>),
}

fn next_serial() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

impl ForkServer {
    pub(super) fn start(
        plan: &ServerPlan<'_>,
        handshake_timeout: Duration,
    ) -> Result<Self, String> {
        let limits = zygote::PersistentLimits {
            first: plan.first_input_timeout,
            each: plan.run_timeout,
            rss_limit_mb: plan.rss_limit_mb,
            renews: !plan.in_step,
        };
        let began = Instant::now();
        let forked = zygote::Persistent::start(
            plan.runner,
            plan.work_dir,
            plan.env,
            limits,
            handshake_timeout,
        )?;
        let process = match forked {
            Some(process) => Process::Forked(Box::new(process)),
            None => Process::Started(Box::new(
                StartedHarness::spawn(
                    plan.runner,
                    plan.work_dir,
                    plan.env,
                    plan.rss_limit_mb,
                    plan.run_timeout,
                    handshake_timeout,
                )?
                .first_input_within(plan.first_input_timeout),
            )),
        };
        let start = match &process {
            Process::Started(_) => began.elapsed(),
            Process::Forked(_) => Duration::ZERO,
        };
        Ok(Self {
            process,
            serial: next_serial(),
            began: Instant::now(),
            lifetime: LIFETIME.max(start * STARTS_PER_LIFETIME),
            in_step: plan.in_step,
            rss_limit_mb: plan.rss_limit_mb,
            early: false,
            sent: None,
            recent: Recent::default(),
            ends: Arc::clone(plan.ends),
        })
    }

    /// This server, keeping the inputs it is sent for a second build's
    /// process to run too (#345), when `followed`.
    pub(super) fn followed(mut self, followed: bool) -> Self {
        self.sent = followed.then(Vec::new);
        self
    }

    /// The inputs sent to this process since the last call, in order, when
    /// it is [`Self::followed`].
    pub(super) fn take_sent(&mut self) -> Vec<Vec<u8>> {
        self.sent.as_mut().map(std::mem::take).unwrap_or_default()
    }

    pub(super) fn serial(&self) -> u64 {
        self.serial
    }

    /// This server with a process that has run nothing in place of the one it
    /// had. `None` when that takes a start of the harness.
    pub(super) fn start_over(mut self) -> Option<Self> {
        let Process::Forked(process) = &mut self.process else {
            return None;
        };
        if !process.start_over() {
            return None;
        }
        self.process_is_new();
        if let Some(sent) = self.sent.as_mut() {
            sent.clear();
        }
        Some(self)
    }

    fn process_is_new(&mut self) {
        self.serial = next_serial();
        self.began = Instant::now();
        self.recent.clear();
    }

    /// The target is known to hang, and an input it hangs on takes all the time it
    /// may: `first` as the first of a process, and `each` as another. Where processes
    /// are forked, the next ones are stopped after what one that ends would hardly
    /// take, by the `longest` that takes. The target can load something for its first
    /// input, so what those took counts for the first of the next process.
    pub(super) fn expect_hangs(&mut self, first: Duration, each: Duration, longest: Duration) {
        if let Process::Forked(process) = &mut self.process {
            let to_load = process.slowest_first().max(longest);
            process.hold_to(patience(first, to_load), patience(each, longest));
            self.early = patience(each, longest) < each;
        }
    }

    /// Whether this process has gone on for as long as one does.
    pub(super) fn has_had_its_time(&self) -> bool {
        self.began.elapsed() >= self.lifetime
    }

    /// Whether it takes much more memory than at first, asked between two
    /// inputs. The process that forks the others sees to that by itself.
    pub(super) fn has_grown(&mut self) -> bool {
        let Process::Started(harness) = &mut self.process else {
            return false;
        };
        harness.has_grown() && self.began.elapsed() >= self.lifetime / LEAST_OF_LIFETIME
    }

    pub(super) fn run_one(&mut self, input: &[u8]) -> ForkOutcome {
        if let Some(sent) = self.sent.as_mut() {
            sent.push(input.to_vec());
        }
        self.recent.push(input);
        match &mut self.process {
            Process::Started(harness) => {
                let outcome = harness.run_one(input);
                self.counted(outcome)
            }
            Process::Forked(process) => {
                let fed = process.feed(input);
                self.outcome_of(fed)
            }
        }
    }

    /// Whether it can run the inputs left for it in a file ([`super::ahead`]),
    /// each held to the limits of one.
    pub(super) fn runs_ahead(&self) -> bool {
        match &self.process {
            Process::Started(harness) => harness.runs_ahead(),
            // The process that forked it watches it as it runs.
            Process::Forked(_) => true,
        }
    }

    /// Run those, `count` at most, up to the first that shows something: what
    /// became of that one, or of the last. `ran` is asked after it which have run.
    pub(super) fn run_ahead<'i, Inputs: Iterator<Item = &'i [u8]>>(
        &mut self,
        count: usize,
        ran: impl FnOnce() -> Inputs,
    ) -> ForkOutcome {
        match &mut self.process {
            Process::Started(harness) => {
                let outcome = harness.run_ahead();
                ran().for_each(|input| self.recent.push(input));
                self.counted(outcome)
            }
            Process::Forked(process) => {
                let fed = process.feed_ahead(count);
                ran().for_each(|input| self.recent.push(input));
                self.outcome_of(fed)
            }
        }
    }

    /// The last inputs of the process there is, or of the one that has ended.
    pub(super) fn recent(&self) -> impl Iterator<Item = &[u8]> {
        self.recent.iter()
    }

    /// Have a process that has run nothing run `inputs`, one after another: which
    /// of them it crashed on, and its report. `None` when it did not, when it ended
    /// in another way, and when such a process takes a start of the harness.
    pub(super) fn crashes_on<'i>(
        &mut self,
        inputs: impl Iterator<Item = &'i [u8]>,
    ) -> Option<(usize, std::process::Output)> {
        let Process::Forked(process) = &mut self.process else {
            return None;
        };
        if !process.start_over() {
            return None;
        }
        for (at, input) in inputs.enumerate() {
            match process.feed(input) {
                zygote::Fed::Ran { .. } => {}
                zygote::Fed::Crashed(output) => return Some((at, output)),
                _ => return None,
            }
        }
        None
    }

    fn outcome_of(&mut self, fed: zygote::Fed) -> ForkOutcome {
        let outcome = match fed {
            zygote::Fed::Ran { kept_memory } => ForkOutcome::Ran(Box::new(HarnessRun {
                kept_memory,
                ..HarnessRun::default()
            })),
            zygote::Fed::Exited {
                status,
                kept_memory,
            } => return self.exited(status.success(), kept_memory),
            zygote::Fed::TooBig if self.ends.outgrown.is_known() && !self.in_step => {
                self.ends.died.fetch_add(1, Ordering::Relaxed);
                return self.ended_as(HarnessRun {
                    sanitizer: Some(super::rss_limit_report()),
                    ..HarnessRun::default()
                });
            }
            zygote::Fed::Crashed(output) if self.ends.assertions.left(&output) => {
                return self.exited(false, false)
            }
            // A sanitizer ends the process so, and its report is lost when
            // the target closed the descriptor it goes to.
            zygote::Fed::Crashed(output)
                if output.status.code().is_some() && output.stderr.is_empty() =>
            {
                ForkOutcome::Died
            }
            zygote::Fed::Crashed(output) => ForkOutcome::Crashed(output),
            // It may have been filling the memory, which takes longer than the inputs
            // of the queue do.
            zygote::Fed::TimedOut { resident_mb }
                if self.early && self.ends.outgrown.may_be(resident_mb, self.rss_limit_mb) =>
            {
                ForkOutcome::Died
            }
            zygote::Fed::TimedOut { .. } => ForkOutcome::TimedOut,
            zygote::Fed::TooBig | zygote::Fed::Gone => ForkOutcome::Died,
        };
        self.counted(outcome)
    }

    /// The target ended the process: the input has run, and is rejected unless that
    /// was a `success`.
    fn exited(&mut self, success: bool, kept_memory: bool) -> ForkOutcome {
        self.ends.exited.fetch_add(1, Ordering::Relaxed);
        if self.in_step {
            return ForkOutcome::Died;
        }
        self.ended_as(HarnessRun {
            rejected: !success,
            kept_memory,
            ..HarnessRun::default()
        })
    }

    /// The process ended on an input whose `run` that was. The next one is forked
    /// while the caller looks at it.
    fn ended_as(&mut self, run: HarnessRun) -> ForkOutcome {
        if let Process::Forked(process) = &mut self.process {
            process.start_over();
            self.process_is_new();
        }
        ForkOutcome::Ran(Box::new(run))
    }

    /// `outcome`, with an end of the process counted.
    fn counted(&self, outcome: ForkOutcome) -> ForkOutcome {
        let ended = match &outcome {
            ForkOutcome::Ran(_) => return outcome,
            ForkOutcome::Crashed(_) => &self.ends.crashed,
            ForkOutcome::TimedOut => &self.ends.timed_out,
            ForkOutcome::Died => &self.ends.died,
        };
        ended.fetch_add(1, Ordering::Relaxed);
        outcome
    }

    /// Whether its processes are forks, and one for a single input takes no start
    /// of the harness.
    pub(super) fn forks(&self) -> bool {
        matches!(self.process, Process::Forked(_))
    }

    /// Run `input` in a process that has run nothing and runs nothing else, at
    /// the loop's own priority, in the harness's scratch directory: how it ended,
    /// what it wrote to stderr, and how long it took. `None` when that takes a
    /// start of the harness, as while the persistent process goes on, and once
    /// `cancel` is set.
    pub(super) fn run_alone(
        &mut self,
        input: &[u8],
        timeout: Duration,
        rss_limit_mb: usize,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Option<(std::process::Output, Duration)> {
        let Process::Forked(process) = &mut self.process else {
            return None;
        };
        let asked_for = |options: &str| std::env::var(options).ok();
        let begun = Instant::now();
        let run = process.run_alone(
            input,
            &zygote::ForkedRun {
                dir: None,
                timeout,
                rss_limit_mb,
                lowered: false,
                leak_gate: !leak_check_asked_for(
                    asked_for("ASAN_OPTIONS").as_deref(),
                    asked_for("LSAN_OPTIONS").as_deref(),
                ),
                cancel,
            },
        );
        match run {
            zygote::Forked::Ran(output) => Some((output, begun.elapsed())),
            zygote::Forked::Cancelled | zygote::Forked::NotRun => None,
        }
    }
}

fn patience(timeout: Duration, longest: Duration) -> Duration {
    let enough = longest.saturating_mul(PATIENCE).max(LEAST_PATIENCE);
    enough.min(timeout)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A target whose inputs take long gets all of the time that was asked for.
    #[test]
    fn a_target_that_hangs_is_waited_for_by_how_long_it_takes_otherwise() {
        let millis = Duration::from_millis;
        for (timeout, longest, expected) in [
            (10_000, 1, 200),
            (10_000, 30, 600),
            (10_000, 700, 10_000),
            (100, 1, 100),
        ] {
            let patience = patience(millis(timeout), millis(longest));
            assert_eq!(patience, millis(expected), "{timeout} {longest}");
        }
    }
}
