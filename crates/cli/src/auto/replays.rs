// SPDX-License-Identifier: Apache-2.0

//! The corpus replays after a sweep: every input of a target's queue, each in
//! a process of its own, through the target's sanitizer builds, its memory and
//! capability profiles and its coverage build.
//!
//! As many targets are replayed at a time as `--jobs` allows and there is
//! memory for. The replays of one target run one after another, because an
//! input that hung under MemorySanitizer is not run under ThreadSanitizer.
//! They only look: each lane numbers and writes its findings afterwards, in the
//! order of the targets, so that nothing depends on which target was done
//! first.
//!
//! No target's replays start once the operator has stopped the run or its time
//! is up. The run says how many corpora are left and what they were not
//! measured for, and the next one over the same harnesses takes those first
//! ([`replay_record`]).

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::auto::permits::{Permits, PARKED};
use crate::auto::replay_record::{self, Last};
use crate::auto::rtsan::RtsanCompilers;
use crate::auto::run_status::RunStatus;
#[cfg(all(test, unix))]
use crate::auto::sanitizer_replay;
use crate::auto::sanitizer_replay::{LaneReplay, ReplayBounds};
use crate::auto::{capability, cfi, coverage_replay, layout, memprofile, msan, rtsan, tsan};
use crate::llvm_tools::CoverageToolFinder;

/// A harness whose corpus is replayed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) harness_id: String,
    /// The harness directory, with its Makefile and its builds.
    pub(crate) dir: PathBuf,
    queue: PathBuf,
}

impl Target {
    pub(crate) fn new(work_dir: &Path, harness_id: &str) -> Self {
        Self {
            harness_id: harness_id.to_owned(),
            dir: layout::harness_dir(work_dir, harness_id),
            queue: work_dir.join("corpus").join(harness_id).join("queue"),
        }
    }

    /// The inputs of the target's queue, by name.
    pub(crate) fn inputs(&self) -> Vec<PathBuf> {
        let mut inputs: Vec<PathBuf> = std::fs::read_dir(&self.queue)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.is_file())
            .collect();
        inputs.sort();
        inputs
    }

    /// Whether the build that was fuzzed is there.
    pub(crate) fn is_built(&self) -> bool {
        layout::harness_exe(&self.dir, "main").is_file()
    }

    /// Whether there is something to replay: a harness that was built, and an
    /// input it kept.
    fn has_corpus(&self) -> bool {
        self.is_built() && !self.inputs().is_empty()
    }
}

/// The harnesses under `work_dir`: those `first` names, in its order, then the
/// others by name.
fn targets(work_dir: &Path, first: &[String]) -> Vec<Target> {
    let place: HashMap<&str, usize> = first
        .iter()
        .enumerate()
        .map(|(place, id)| (id.as_str(), place))
        .collect();
    let mut ids: Vec<String> = std::fs::read_dir(layout::harness_root(work_dir))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    ids.sort_by_cached_key(|id| {
        let place = place.get(id.as_str()).copied().unwrap_or(usize::MAX);
        (place, id.clone())
    });
    ids.iter().map(|id| Target::new(work_dir, id)).collect()
}

/// The places of `targets` in the order of their turns, in a run that measures
/// `what`: first those that were never replayed, then those of which something
/// else was, then the others, from the one replayed the longest ago.
fn turns(targets: &[Target], what: &[&str]) -> Vec<usize> {
    let mut turns: Vec<usize> = (0..targets.len()).collect();
    turns.sort_by_cached_key(|&place| replay_record::last(&targets[place], what));
    turns
}

/// Which replays a run does.
#[derive(Debug, Clone, Default)]
pub struct Lanes {
    pub msan: bool,
    pub tsan: bool,
    pub memory: bool,
    /// The compilers of the RealtimeSanitizer builds.
    pub rtsan: Option<RtsanCompilers>,
    pub cfi: bool,
    /// The `LD_PRELOAD` that loads the runtrace shim.
    pub capabilities: Option<String>,
    pub coverage: bool,
}

impl Lanes {
    /// What the replays measure.
    fn measures(&self) -> Vec<&'static str> {
        let lanes = [
            (self.msan, "uninitialized reads"),
            (self.tsan, "data races"),
            (self.memory, "memory consumption"),
            (self.rtsan.is_some(), "real-time unsafe calls"),
            (self.cfi, "control-flow integrity"),
            (self.capabilities.is_some(), "capabilities"),
            (self.coverage, "source coverage"),
        ];
        lanes
            .into_iter()
            .filter_map(|(runs, what)| runs.then_some(what))
            .collect()
    }
}

/// The replays of one run.
pub struct Replays<'a> {
    pub work_dir: &'a Path,
    /// The project's sources, to which the coverage reports are cut.
    pub source_root: Option<&'a Path>,
    pub lanes: Lanes,
    pub bounds: &'a ReplayBounds,
    /// The operator's `--jobs`, pause and stop, which can change meanwhile.
    pub status: &'a RunStatus,
    /// When to start no further target's replays.
    pub start_until: Option<Instant>,
    /// The memory a target may take (`--rss-limit-mb`), in bytes.
    pub target_memory: u64,
}

/// Until when a run that was to end at `deadline` starts replays, when its
/// sweep is over: for as long as work may go on after the deadline, counted
/// from now when that is later. A run that uses its whole budget, or whose last
/// target outlives it, would have nothing replayed otherwise.
pub fn last_start(deadline: Instant) -> Instant {
    deadline.max(Instant::now()) + crate::command_output::campaign_grace()
}

/// What the replays of one target saw.
#[derive(Default)]
pub(crate) struct Seen {
    pub(crate) msan: LaneReplay,
    pub(crate) tsan: LaneReplay<tsan::Races>,
    pub(crate) memory: Option<memprofile::Excess>,
    /// `None` for a target that is not marked nonblocking.
    pub(crate) rtsan: Option<LaneReplay>,
    pub(crate) cfi: LaneReplay,
    pub(crate) capabilities: Option<capability::Profile>,
    pub(crate) coverage: coverage_replay::CoverageTotals,
}

impl Replays<'_> {
    /// Replay every corpus of the work directory in the order of their
    /// [`turns`], and among equals those of the harnesses `first` names before
    /// the others.
    pub fn run(&self, first: &[String]) -> Replayed {
        if self.status.paused() && !self.status.controls_live() {
            // No key is read that would end a pause made during the sweep.
            self.status.toggle_pause();
        }
        let measures = self.lanes.measures();
        let targets = targets(self.work_dir, first);
        let corpora = targets.iter().filter(|target| target.has_corpus()).count();
        if let Some(announcement) = self.announcement(corpora) {
            bhfeprintln!("{announcement}");
        }
        let llvm = CoverageToolFinder::new();
        let outlasts = crate::command_output::outlast_campaign();
        let turns = turns(&targets, &measures);
        let seen = self.on_each(&targets, &turns, |target| self.replay(target, &llvm));
        drop(outlasts);

        let mut replayed = Replayed {
            measures,
            over: self.over(),
            ..Replayed::default()
        };
        for (target, seen) in targets.into_iter().zip(seen) {
            match seen {
                Some(seen) => replayed.targets.push((target, seen)),
                None if self.is_unmeasured(&target) => replayed.left_out.push(target),
                None => {}
            }
        }
        self.bounds
            .drop_earlier_runs(|harness_id| !replayed.keeps_records_of(self.work_dir, harness_id));
        replayed
    }

    /// Whether `target` has a corpus that no run has replayed as it is.
    fn is_unmeasured(&self, target: &Target) -> bool {
        let last = replay_record::last(target, &self.lanes.measures());
        target.has_corpus() && !matches!(last, Last::Same(_))
    }

    /// What to tell the operator before the replays start, when any do.
    fn announcement(&self, corpora: usize) -> Option<String> {
        if corpora == 0 || self.over().is_some() {
            return None;
        }
        let keys = if self.status.controls_live() {
            " ([q] stops, [p] pauses, [+/-] changes the jobs)"
        } else {
            ""
        };
        let paused = if self.status.paused() {
            "\nbhf auto: paused; press [p] to start the replays"
        } else {
            ""
        };
        Some(format!(
            "bhf auto: replaying the corpora of {corpora} target(s), up to {} at a time{keys}, \
             for: {}{paused}",
            self.status.jobs().min(corpora),
            self.lanes.measures().join(", ")
        ))
    }

    /// The replays of one target, one after another.
    fn replay(&self, target: &Target, llvm: &CoverageToolFinder) -> Seen {
        let mut seen = Seen::default();
        // Each sanitizer skips the inputs that hung under one before it.
        if self.lanes.msan {
            seen.msan = msan::replay(target, self.bounds);
        }
        if self.lanes.tsan {
            seen.tsan = tsan::replay(target, self.bounds);
        }
        if self.lanes.memory {
            seen.memory = memprofile::profile(target);
        }
        if let Some(compilers) = &self.lanes.rtsan {
            seen.rtsan = rtsan::replay(target, self.bounds, compilers);
        }
        if self.lanes.cfi {
            seen.cfi = cfi::replay(target, self.bounds);
        }
        if let Some(preload) = &self.lanes.capabilities {
            seen.capabilities = capability::profile(target, preload, self.bounds);
        }
        if self.lanes.coverage {
            seen.coverage = coverage_replay::measure(
                self.work_dir,
                target,
                llvm,
                self.source_root,
                self.bounds,
            );
        }
        seen
    }

    /// `replay` of each target, several at a time, started in the order of
    /// `turns` (places in `targets`): `None` for a target whose turn came after
    /// the run was over.
    fn on_each<T: Send>(
        &self,
        targets: &[Target],
        turns: &[usize],
        replay: impl Fn(&Target) -> T + Sync,
    ) -> Vec<Option<T>> {
        let next = AtomicUsize::new(0);
        let permits = Permits::default();
        let work = || {
            let mut seen = Vec::new();
            while next.load(Ordering::SeqCst) < turns.len() && self.over().is_none() {
                let Some(_permit) = permits.take(self.limit(permits.out())) else {
                    std::thread::sleep(PARKED);
                    continue;
                };
                let turn = next.fetch_add(1, Ordering::SeqCst);
                if let Some(&place) = turns.get(turn) {
                    seen.push((place, replay(&targets[place])));
                }
            }
            seen
        };
        let mut all: Vec<Option<T>> = targets.iter().map(|_| None).collect();
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..self.status.jobs_ceiling().min(targets.len()))
                .map(|_| scope.spawn(work))
                .collect();
            for worker in workers {
                let seen = worker
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
                for (place, one) in seen {
                    all[place] = Some(one);
                }
            }
        });
        all
    }

    /// How many targets may be replayed at a time while `running` are:
    /// `--jobs`, but one after another while there is less memory left than a
    /// target may take.
    fn limit(&self, running: usize) -> usize {
        let jobs = self.status.jobs();
        if self.status.paused() {
            0
        } else if running < jobs && self.is_short_of_memory() {
            1
        } else {
            jobs
        }
    }

    fn is_short_of_memory(&self) -> bool {
        crate::resource_limits::available_memory_bytes()
            .is_some_and(|available| available < self.target_memory)
    }

    /// Why no further target's replays start, once none do.
    fn over(&self) -> Option<&'static str> {
        if self.status.quitting() {
            Some("the run was stopped")
        } else if self.start_until.is_some_and(|end| Instant::now() >= end) {
            Some("the --campaign-time is spent")
        } else {
            None
        }
    }
}

/// What the replays of a run saw.
#[derive(Default)]
pub struct Replayed {
    /// The replayed targets in their order.
    targets: Vec<(Target, Seen)>,
    /// The targets with a corpus that neither this run nor an earlier one
    /// replayed.
    left_out: Vec<Target>,
    /// Why they were left out.
    over: Option<&'static str>,
    /// What the replays measured.
    measures: Vec<&'static str>,
    /// The ids of `targets`, once one was looked up.
    ids: OnceCell<HashSet<String>>,
}

impl Replayed {
    /// The replayed targets in their order, each with what its replays saw.
    pub(crate) fn targets(&self) -> impl Iterator<Item = (&Target, &Seen)> {
        self.targets.iter().map(|(target, seen)| (target, seen))
    }

    /// Replays of `targets` that saw nothing.
    #[cfg(test)]
    pub(crate) fn of(targets: Vec<Target>) -> Self {
        Self {
            targets: targets
                .into_iter()
                .map(|target| (target, Seen::default()))
                .collect(),
            ..Self::default()
        }
    }

    /// The targets whose corpus no run has replayed.
    pub(crate) fn left_out(&self) -> &[Target] {
        &self.left_out
    }

    /// What the run's reports say about the corpora that were left out, when
    /// any were.
    pub fn not_replayed(&self) -> Option<NotReplayed> {
        let because = self.over.filter(|_| !self.left_out.is_empty())?;
        let ids = self.left_out.iter().map(|target| target.harness_id.clone());
        Some(NotReplayed {
            harness_ids: ids.collect(),
            because: because.to_owned(),
            unmeasured_for: self.measures.iter().map(|&what| what.to_owned()).collect(),
        })
    }

    /// Whether this run replayed the harness of that id.
    fn was_replayed(&self, harness_id: &str) -> bool {
        let ids = self.targets().map(|(target, _)| target.harness_id.clone());
        self.ids.get_or_init(|| ids.collect()).contains(harness_id)
    }

    /// Whether what an earlier run recorded about the harness of that id is
    /// still the last there is: the harness is there, and was not replayed.
    pub(crate) fn keeps_records_of(&self, work_dir: &Path, harness_id: &str) -> bool {
        !self.was_replayed(harness_id) && layout::harness_dir(work_dir, harness_id).is_dir()
    }

    /// Record which targets were replayed, for the order of the next run's
    /// replays. To be called once their findings are written: a run that ends
    /// before that has lost what its replays saw.
    pub fn record(&self) {
        for (target, _) in self.targets().filter(|(target, _)| target.has_corpus()) {
            replay_record::record(target, &self.measures);
        }
    }

    /// Numbers for the findings of the lane whose ids start with `prefix`.
    pub(crate) fn numbers<'a>(&'a self, work_dir: &'a Path, prefix: &'a str) -> Numbers<'a> {
        Numbers {
            replayed: self,
            work_dir,
            prefix,
            next: 0,
        }
    }
}

/// The corpora a run left out of its replays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotReplayed {
    pub harness_ids: Vec<String>,
    /// Why no further corpus was replayed.
    pub because: String,
    /// What their replays would have measured.
    pub unmeasured_for: Vec<String>,
}

impl std::fmt::Display for NotReplayed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the corpora of {} target(s) were not replayed after the sweep, because {}; they \
             are UNMEASURED for: {}",
            self.harness_ids.len(),
            self.because,
            self.unmeasured_for.join(", ")
        )
    }
}

/// Numbers the findings of one lane from 0.
///
/// A work directory that is used again has findings of an earlier run. Those
/// of the targets replayed again make way for the new ones; one whose target
/// was left out this time keeps its number.
pub(crate) struct Numbers<'a> {
    replayed: &'a Replayed,
    work_dir: &'a Path,
    prefix: &'a str,
    next: usize,
}

impl Numbers<'_> {
    /// The next free finding id.
    pub(crate) fn next_id(&mut self) -> String {
        loop {
            let id = format!("{}{:04}", self.prefix, self.next);
            self.next += 1;
            if !self.is_kept(&id) {
                return id;
            }
        }
    }

    fn is_kept(&self, id: &str) -> bool {
        let finding = corpus::layout::finding_dir(self.work_dir, id).join("finding.json");
        let Some(finding) = std::fs::read(finding)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        else {
            return false;
        };
        !finding["harness_id"]
            .as_str()
            .is_some_and(|harness_id| self.replayed.was_replayed(harness_id))
    }
}

/// Replay the corpora under `work_dir` through `lanes`, one target after
/// another, as a run does.
#[cfg(all(test, unix))]
pub(crate) fn replay_all(work_dir: &Path, lanes: Lanes, bounds: &ReplayBounds) -> Replayed {
    Replays {
        work_dir,
        source_root: None,
        lanes,
        bounds,
        status: &RunStatus::new(1, 1),
        start_until: None,
        target_memory: 0,
    }
    .run(&[])
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::time::Duration;

    /// A harness with one input in its queue, whose MSan build is the shell
    /// script `replay`.
    fn harness(work: &Path, id: &str, replay: &str) {
        let target = Target::new(work, id);
        std::fs::create_dir_all(&target.dir).unwrap();
        std::fs::create_dir_all(&target.queue).unwrap();
        std::fs::write(target.queue.join("seed"), b"input").unwrap();
        let write = |name: &str, text: &str| std::fs::write(target.dir.join(name), text).unwrap();
        write("main", "");
        write("Makefile", "msan:\n\tchmod +x main_msan\n");
        write(
            "main_msan",
            &format!("#!/bin/sh\ncd '{}'\n{replay}", work.display()),
        );
    }

    /// The shell commands that report a read of uninitialized memory in `file`.
    fn report(file: &str) -> String {
        format!(
            "printf '%s\\n' '==1==WARNING: MemorySanitizer: use-of-uninitialized-value' \
             '    #0 0x55 in f /proj/{file}:8:5' >&2\nexit 86\n"
        )
    }

    /// The shell commands that wait until `file` is there, for at most 20 s.
    fn wait_for(file: &str) -> String {
        format!("for i in $(seq 200); do [ -e {file} ] && break; sleep 0.1; done\n")
    }

    /// A run of the MSan replay with these bounds on it.
    struct Run<'a> {
        work: &'a Path,
        status: &'a RunStatus,
        start_until: Option<Instant>,
        target_memory: u64,
    }

    impl<'a> Run<'a> {
        fn new(work: &'a Path, status: &'a RunStatus) -> Self {
            Self {
                work,
                status,
                start_until: None,
                target_memory: 0,
            }
        }

        fn replay(self, first: &[&str]) -> Replayed {
            let first: Vec<String> = first.iter().map(|id| (*id).to_owned()).collect();
            Replays {
                work_dir: self.work,
                source_root: None,
                lanes: Lanes {
                    msan: true,
                    ..Lanes::default()
                },
                bounds: &ReplayBounds::unbounded(Duration::from_secs(30)),
                status: self.status,
                start_until: self.start_until,
                target_memory: self.target_memory,
            }
            .run(&first)
        }
    }

    fn ids(replayed: &Replayed) -> Vec<&str> {
        let targets = replayed.targets();
        targets.map(|(target, _)| &*target.harness_id).collect()
    }

    fn finding(work: &Path, id: &str) -> serde_json::Value {
        let path = corpus::layout::finding_dir(work, id).join("finding.json");
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    /// Each replay ends only once the other one runs too, and the first target
    /// is the last to end.
    #[test]
    fn targets_are_replayed_at_the_same_time_and_numbered_in_their_order() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path();
        let meet = |own: &str, other: &str| {
            format!("touch {own}\n{}[ -e {other} ] || exit 0\n", wait_for(other))
        };
        let last = wait_for("quick-ended") + &report("slow.c");
        harness(work, "H-slow", &(meet("slow", "quick") + &last));
        let first = String::from("touch quick-ended\n") + &report("quick.c");
        harness(work, "H-quick", &(meet("quick", "slow") + &first));

        let replayed = Run::new(work, &RunStatus::new(2, 2)).replay(&["H-slow", "H-quick"]);
        assert_eq!(ids(&replayed), ["H-slow", "H-quick"]);
        assert_eq!(msan::write_findings(work, &replayed).findings, 2);
        assert_eq!(finding(work, "F-MSAN-0000")["harness_id"], "H-slow");
        assert_eq!(finding(work, "F-MSAN-0001")["harness_id"], "H-quick");
    }

    /// A replay runs another build than the fuzz pass did, or runs it in another
    /// way. The inputs that take no more than they may are measured.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_input_that_takes_all_memory_is_cut_off_in_every_replay() {
        use crate::command_output::{greedy, set_replay_memory};
        if !greedy::in_own_process(
            "auto::replays::tests::an_input_that_takes_all_memory_is_cut_off_in_every_replay",
        ) {
            return;
        }
        set_replay_memory(greedy::LIMIT_MB);
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path();
        let target = Target::new(work, "H-C0001");
        std::fs::create_dir_all(&target.dir).unwrap();
        std::fs::create_dir_all(&target.queue).unwrap();
        for (name, input) in [("1", "less"), ("2", greedy::INPUT), ("3", "less, too")] {
            std::fs::write(target.queue.join(name), input).unwrap();
        }
        greedy::write_target(&target.dir.join("main"));
        let makefile = "msan tsan cfi cov:\n\tcp main main_$@\n";
        std::fs::write(target.dir.join("Makefile"), makefile).unwrap();
        let recipe = r#"{"schema_version":1,"native":true,"extra_sources":[],"extra_includes":[]}"#;
        std::fs::write(target.dir.join("coverage-build-recipe.json"), recipe).unwrap();

        let bounds = ReplayBounds::unbounded(Duration::from_secs(50));
        let lanes = Lanes {
            msan: true,
            tsan: true,
            memory: true,
            cfi: true,
            capabilities: Some(String::new()),
            ..Lanes::default()
        };
        let started = Instant::now();
        let replayed = replay_all(work, lanes, &bounds);
        // Any tools do: it gets no further than the replay.
        let bin = tempfile::tempdir().unwrap();
        for tool in ["llvm-profdata", "llvm-cov"] {
            std::fs::write(bin.path().join(tool), "").unwrap();
        }
        let tools = CoverageToolFinder::in_path(bin.path().into());
        let coverage = coverage_replay::measure(work, &target, &tools, None, &bounds);
        let took = started.elapsed();
        assert!(took < Duration::from_secs(50), "{took:?}");

        let notes = bounds.cut_off_notes();
        let stopped = format!(
            "1 replayed input(s) of H-C0001 took more than {} MiB (--rss-limit-mb) and were \
             stopped: they are UNMEASURED for ",
            greedy::LIMIT_MB
        );
        let unmeasured: Vec<_> = notes.iter().map(|n| n.strip_prefix(&stopped)).collect();
        let expected = [
            "capabilities",
            "control-flow integrity",
            "source coverage",
            "uninitialized reads",
        ];
        assert_eq!(unmeasured, expected.map(Some), "{notes:?}");
        assert_eq!(coverage, coverage_replay::CoverageTotals::default());
        assert_eq!(tsan::write_findings(work, &replayed).unmeasured, 1);
        let (_, seen) = replayed.targets().next().unwrap();
        assert!(seen.capabilities.is_some());
        // The memory profile measured it by then.
        assert_eq!(memprofile::write_findings(work, &replayed), 1);
        assert_eq!(finding(work, "F-MEM-0000")["harness_id"], "H-C0001");
    }

    #[test]
    fn the_named_harnesses_come_first_and_the_others_by_name() {
        let temp = tempfile::tempdir().unwrap();
        for id in ["H-1", "H-2", "H-3", "H-4"] {
            harness(temp.path(), id, "");
        }
        let first = ["H-3", "H-gone", "H-1"].map(str::to_owned);
        let targets = targets(temp.path(), &first);
        let ids: Vec<&str> = targets.iter().map(|target| &*target.harness_id).collect();
        assert_eq!(ids, ["H-3", "H-1", "H-2", "H-4"]);
    }

    /// The operator stops the run while the first target is replayed: that one
    /// ends, and the others with a corpus are counted.
    #[test]
    fn a_stopped_run_starts_no_further_target_and_counts_those_left() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path();
        harness(
            work,
            "H-1",
            &format!("touch started\n{}", wait_for("stopped")),
        );
        for id in ["H-2", "H-3", "H-empty"] {
            harness(work, id, &format!("touch replayed-{id}\n"));
        }
        std::fs::remove_file(Target::new(work, "H-empty").queue.join("seed")).unwrap();

        let status = RunStatus::new(1, 1);
        let replayed = std::thread::scope(|scope| {
            let replays = scope.spawn(|| Run::new(work, &status).replay(&["H-1"]));
            while !work.join("started").exists() && !replays.is_finished() {
                std::thread::sleep(Duration::from_millis(20));
            }
            status.request_quit();
            std::fs::write(work.join("stopped"), "").unwrap();
            replays.join().unwrap()
        });
        assert_eq!(ids(&replayed), ["H-1"]);
        assert!(!work.join("replayed-H-2").exists());
        let left_out = replayed.not_replayed().unwrap();
        assert_eq!(left_out.harness_ids, ["H-2", "H-3"]);
        assert_eq!(
            left_out.to_string(),
            "the corpora of 2 target(s) were not replayed after the sweep, because the run was \
             stopped; they are UNMEASURED for: uninitialized reads"
        );
    }

    /// Each run has time for one target: it stops while that one is replayed.
    #[test]
    fn the_target_that_was_replayed_the_longest_ago_is_the_next() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path();
        for id in ["H-1", "H-2", "H-3"] {
            harness(work, id, &format!("touch started\n{}", wait_for("stopped")));
        }
        let replayed_by_a_run = || {
            let status = RunStatus::new(1, 1);
            let replayed = std::thread::scope(|scope| {
                let replays = scope.spawn(|| Run::new(work, &status).replay(&["H-2"]));
                while !work.join("started").exists() && !replays.is_finished() {
                    std::thread::sleep(Duration::from_millis(5));
                }
                status.request_quit();
                std::fs::write(work.join("stopped"), "").unwrap();
                replays.join().unwrap()
            });
            for file in ["started", "stopped"] {
                std::fs::remove_file(work.join(file)).unwrap();
            }
            replayed.record();
            let left_out = replayed.not_replayed().map(|left| left.harness_ids);
            (ids(&replayed).join(" "), left_out.unwrap_or_default())
        };
        assert_eq!(
            replayed_by_a_run(),
            ("H-2".to_owned(), vec!["H-1".to_owned(), "H-3".to_owned()])
        );
        assert_eq!(
            replayed_by_a_run(),
            ("H-1".to_owned(), vec!["H-3".to_owned()])
        );
        assert_eq!(replayed_by_a_run(), ("H-3".to_owned(), vec![]));
        assert_eq!(replayed_by_a_run(), ("H-2".to_owned(), vec![]));
        // Its corpus grows: what was replayed of it is not all of it.
        let queue = Target::new(work, "H-3").queue;
        std::fs::write(queue.join("another"), b"another").unwrap();
        assert_eq!(replayed_by_a_run(), ("H-3".to_owned(), vec![]));
        assert_eq!(replayed_by_a_run(), ("H-1".to_owned(), vec![]));
    }

    /// A pause made during the sweep holds the replays, which say so. It ends
    /// with the key it was made with, or at once when no key is read.
    #[test]
    fn a_pause_from_the_sweep_is_said_and_can_be_ended() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path();
        harness(work, "H-1", "");
        let status = RunStatus::new(1, 1);
        status.toggle_pause();
        let replayed = std::thread::scope(|scope| {
            let replays = scope.spawn(|| Run::new(work, &status).replay(&[]));
            let started = Instant::now();
            while !replays.is_finished() && started.elapsed() < Duration::from_secs(20) {
                std::thread::sleep(Duration::from_millis(5));
            }
            status.request_quit();
            replays.join().unwrap()
        });
        assert_eq!(ids(&replayed), ["H-1"]);

        let status = RunStatus::new(1, 1);
        status.toggle_pause();
        status.set_controls_live(true);
        let replays = Replays {
            work_dir: work,
            source_root: None,
            lanes: Lanes::default(),
            bounds: &ReplayBounds::unbounded(Duration::from_secs(30)),
            status: &status,
            start_until: None,
            target_memory: 0,
        };
        let says_paused = || {
            let said = replays.announcement(1).unwrap();
            said.ends_with("\nbhf auto: paused; press [p] to start the replays")
        };
        assert!(says_paused());
        assert_eq!(replays.limit(0), 0);
        status.toggle_pause();
        assert!(!says_paused());
    }

    /// The last target of a sweep can outlive the campaign by any time.
    #[test]
    fn replays_start_for_a_while_after_a_sweep_that_outlived_the_campaign() {
        let grace = crate::command_output::campaign_grace();
        let now = Instant::now();
        let in_time = now + Duration::from_secs(3600);
        assert_eq!(last_start(in_time), in_time + grace);
        let long_ago = now.checked_sub(Duration::from_secs(1)).unwrap();
        assert!(last_start(long_ago) >= now + grace);
    }

    #[test]
    fn a_harness_that_does_not_build_is_named() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path();
        harness(work, "H-1", "");
        let makefile = "msan tsan:\n\techo 'm.c:1:1: error: planted' >&2; exit 1\n";
        std::fs::write(Target::new(work, "H-1").dir.join("Makefile"), makefile).unwrap();
        let lanes = Lanes {
            msan: true,
            tsan: true,
            ..Lanes::default()
        };
        let bounds = ReplayBounds::unbounded(Duration::from_secs(30));
        let replayed = replay_all(work, lanes, &bounds);
        assert_eq!(msan::write_findings(work, &replayed).unbuilt, ["H-1"]);
        assert_eq!(tsan::write_findings(work, &replayed).unbuilt, ["H-1"]);
    }

    /// What a run says of the replays that `--sanitizers` asks for, when it
    /// replayed every target, some and none.
    #[test]
    fn a_replay_is_only_said_of_the_targets_that_had_one() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path();
        for id in ["H-1", "H-2"] {
            harness(work, id, "");
            let target = Target::new(work, id);
            std::fs::write(target.dir.join("Makefile"), "cfi rtsan:\n").unwrap();
            let main = "#define BHF_RTSAN_NONBLOCKING 1\n";
            std::fs::write(target.dir.join("main.c"), main).unwrap();
        }
        let replayed = |ran: &[&str], left_out: &[&str]| {
            let seen = || {
                let sites = || {
                    LaneReplay::Ran(sanitizer_replay::Sites {
                        binary: PathBuf::new(),
                        reports: std::collections::BTreeMap::new(),
                    })
                };
                Seen {
                    cfi: sites(),
                    rtsan: Some(sites()),
                    ..Seen::default()
                }
            };
            let target = |id: &&str| Target::new(work, id);
            let replayed = Replayed {
                targets: ran.iter().map(|id| (target(id), seen())).collect(),
                left_out: left_out.iter().map(target).collect(),
                ..Replayed::default()
            };
            (
                cfi::write_findings(work, &replayed).headline(),
                rtsan::write_findings(work, &replayed).headline(),
            )
        };
        let (cfi, rtsan) = replayed(&["H-1", "H-2"], &[]);
        assert_eq!(cfi, "0 violation(s) found by corpus replay of 2 target(s)");
        assert_eq!(
            rtsan,
            "0 real-time unsafe call(s) found by corpus replay of 2 nonblocking target(s)"
        );
        let (cfi, rtsan) = replayed(&["H-1"], &["H-2"]);
        assert_eq!(
            cfi,
            "0 violation(s) found by corpus replay of 1 of 2 target(s)"
        );
        assert_eq!(
            rtsan,
            "0 real-time unsafe call(s) found by corpus replay of 1 of 2 nonblocking target(s)"
        );
        let (cfi, rtsan) = replayed(&[], &["H-1", "H-2"]);
        assert_eq!(cfi, "no corpus was replayed");
        assert_eq!(rtsan, "none of the 2 nonblocking target(s) was replayed");
        let (_, rtsan) = replayed(&[], &[]);
        assert!(
            rtsan.starts_with("no target was marked nonblocking"),
            "{rtsan}"
        );
    }

    #[test]
    fn nothing_is_replayed_once_the_time_is_up() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path();
        harness(work, "H-1", "touch replayed\n");
        let status = RunStatus::new(1, 1);
        let late = Run {
            start_until: Some(Instant::now()),
            ..Run::new(work, &status)
        };
        assert_eq!(late.replay(&[]).left_out.len(), 1);
        assert!(!work.join("replayed").exists());

        let in_time = Run {
            start_until: Some(Instant::now() + Duration::from_secs(3600)),
            ..Run::new(work, &status)
        };
        assert_eq!(in_time.replay(&[]).left_out.len(), 0);
        assert!(work.join("replayed").exists());
    }

    /// Each replay takes a directory for itself, and says so when another one
    /// has it.
    #[test]
    #[cfg(target_os = "linux")]
    fn one_target_after_another_is_replayed_when_memory_is_short() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path();
        for id in ["H-1", "H-2", "H-3"] {
            let alone = "mkdir busy || touch overlapped\nsleep 0.3\nrmdir busy\n";
            harness(work, id, alone);
        }
        let status = RunStatus::new(3, 3);
        let short = Run {
            target_memory: u64::MAX,
            ..Run::new(work, &status)
        };
        assert_eq!(ids(&short.replay(&[])), ["H-1", "H-2", "H-3"]);
        assert!(!work.join("overlapped").exists());
    }

    /// What a target writes to its working directory is neither left where bhf
    /// was started nor found by a target that is replayed at the same time.
    #[test]
    #[cfg(target_os = "linux")]
    fn every_replay_runs_in_the_directory_of_its_harness() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path().canonicalize().unwrap();
        harness(&work, "H-C0001", "");
        let target = Target::new(&work, "H-C0001");
        let runs = work.join("runs");
        for build in ["main", "main_msan", "main_tsan", "main_cfi"] {
            let script = format!(
                "#!/bin/sh\necho \"${{0##*/}}${{BHF_RUNTRACE_LOG:+ traced}} $PWD\" >> '{}'\n",
                runs.display()
            );
            let path = target.dir.join(build);
            std::fs::write(&path, script).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(target.dir.join("Makefile"), "msan tsan cfi:\n\ttrue\n").unwrap();
        let lanes = Lanes {
            msan: true,
            tsan: true,
            memory: true,
            cfi: true,
            capabilities: Some(String::new()),
            ..Lanes::default()
        };
        replay_all(
            &work,
            lanes,
            &ReplayBounds::unbounded(Duration::from_secs(30)),
        );

        let runs = std::fs::read_to_string(runs).unwrap();
        let runs: std::collections::BTreeSet<&str> = runs.lines().collect();
        let expected = ["main", "main traced", "main_cfi", "main_msan", "main_tsan"]
            .map(|run| format!("{run} {}", target.dir.display()));
        assert!(runs.iter().eq(expected.iter()), "{runs:#?}");
    }

    #[test]
    fn a_finding_of_a_target_that_was_left_out_keeps_its_number() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path();
        for (id, harness_id) in [("F-MSAN-0000", "H-left"), ("F-MSAN-0001", "H-1")] {
            let dir = corpus::layout::finding_dir(work, id);
            std::fs::create_dir_all(&dir).unwrap();
            let finding = serde_json::json!({ "harness_id": harness_id }).to_string();
            std::fs::write(dir.join("finding.json"), finding).unwrap();
        }
        let replayed = Replayed {
            targets: vec![(Target::new(work, "H-1"), Seen::default())],
            left_out: vec![Target::new(work, "H-left")],
            ..Replayed::default()
        };
        let mut numbers = replayed.numbers(work, "F-MSAN-");
        assert_eq!(numbers.next_id(), "F-MSAN-0001");
        assert_eq!(numbers.next_id(), "F-MSAN-0002");
        assert_eq!(replayed.numbers(work, "F-TSAN-").next_id(), "F-TSAN-0000");
    }
}
