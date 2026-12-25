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
//! measured for.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use crate::auto::permits::{Permits, PARKED};
use crate::auto::rtsan::RtsanCompilers;
use crate::auto::run_status::RunStatus;
use crate::auto::sanitizer_replay::{LaneReplay, ReplayBounds};
use crate::auto::{capability, cfi, coverage_replay, layout, memprofile, msan, rtsan, tsan};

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

    /// Whether there is something to replay: a harness that was built, and an
    /// input it kept.
    fn has_corpus(&self) -> bool {
        layout::harness_exe(&self.dir, "main").is_file() && !self.inputs().is_empty()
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
    fn measures(&self) -> String {
        let lanes = [
            (self.msan, "uninitialized reads"),
            (self.tsan, "data races"),
            (self.memory, "memory consumption"),
            (self.rtsan.is_some(), "real-time unsafe calls"),
            (self.cfi, "control-flow integrity"),
            (self.capabilities.is_some(), "capabilities"),
            (self.coverage, "source coverage"),
        ];
        let measured: Vec<&str> = lanes
            .into_iter()
            .filter_map(|(runs, what)| runs.then_some(what))
            .collect();
        measured.join(", ")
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

/// What the replays of one target saw.
#[derive(Default)]
pub(crate) struct Seen {
    pub(crate) msan: LaneReplay,
    pub(crate) tsan: tsan::Races,
    pub(crate) memory: Option<memprofile::Excess>,
    /// `None` for a target that is not marked nonblocking.
    pub(crate) rtsan: Option<LaneReplay>,
    pub(crate) cfi: LaneReplay,
    pub(crate) capabilities: Option<capability::Profile>,
    pub(crate) coverage: coverage_replay::CoverageTotals,
}

impl Replays<'_> {
    /// Replay every corpus of the work directory, those of the harnesses
    /// `first` names before the others.
    pub fn run(&self, first: &[String]) -> Replayed {
        let targets = targets(self.work_dir, first);
        self.announce(targets.iter().filter(|target| target.has_corpus()).count());
        let llvm = coverage_replay::llvm_tools();
        let seen = self.on_each(&targets, |target| self.replay(target, llvm.as_ref()));
        let mut replayed = Replayed::default();
        for (target, seen) in targets.into_iter().zip(seen) {
            match seen {
                Some(seen) => replayed.targets.push((target, seen)),
                None => replayed.left_out += usize::from(target.has_corpus()),
            }
        }
        if let Some(why) = self.over().filter(|_| replayed.left_out > 0) {
            bhfeprintln!(
                "bhf auto: the corpora of {} target(s) were not replayed after the sweep, \
                 because {why}; they are UNMEASURED for: {}",
                replayed.left_out,
                self.lanes.measures()
            );
        }
        replayed
    }

    fn announce(&self, corpora: usize) {
        if corpora == 0 || self.over().is_some() {
            return;
        }
        let keys = if self.status.controls_live() {
            " ([q] stops, [p] pauses, [+/-] changes the jobs)"
        } else {
            ""
        };
        bhfeprintln!(
            "bhf auto: replaying the corpora of {corpora} target(s), up to {} at a time{keys}, \
             for: {}",
            self.status.jobs().min(corpora),
            self.lanes.measures()
        );
    }

    /// The replays of one target, one after another.
    fn replay(&self, target: &Target, llvm: Option<&(String, String)>) -> Seen {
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
            seen.capabilities = capability::profile(target, preload);
        }
        if self.lanes.coverage {
            seen.coverage = coverage_replay::measure(self.work_dir, target, llvm, self.source_root);
        }
        seen
    }

    /// `replay` of each target, several at a time, in the order of `targets`:
    /// `None` for a target whose turn came after the run was over.
    fn on_each<T: Send>(
        &self,
        targets: &[Target],
        replay: impl Fn(&Target) -> T + Sync,
    ) -> Vec<Option<T>> {
        let next = AtomicUsize::new(0);
        let permits = Permits::default();
        let work = || {
            let mut seen = Vec::new();
            while next.load(Ordering::SeqCst) < targets.len() && self.over().is_none() {
                let Some(_permit) = permits.take(self.limit(permits.out())) else {
                    std::thread::sleep(PARKED);
                    continue;
                };
                let turn = next.fetch_add(1, Ordering::SeqCst);
                if let Some(target) = targets.get(turn) {
                    seen.push((turn, replay(target)));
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
                for (turn, one) in seen {
                    all[turn] = Some(one);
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
    /// How many targets with a corpus were not replayed.
    left_out: usize,
}

impl Replayed {
    /// The replayed targets in their order, each with what its replays saw.
    pub(crate) fn targets(&self) -> impl Iterator<Item = (&Target, &Seen)> {
        self.targets.iter().map(|(target, seen)| (target, seen))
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
        !self
            .replayed
            .targets()
            .any(|(target, _)| finding["harness_id"] == target.harness_id.as_str())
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
        assert_eq!(msan::write_findings(work, &replayed), 2);
        assert_eq!(finding(work, "F-MSAN-0000")["harness_id"], "H-slow");
        assert_eq!(finding(work, "F-MSAN-0001")["harness_id"], "H-quick");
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
        assert_eq!(replayed.left_out, 2);
        assert!(!work.join("replayed-H-2").exists());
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
        assert_eq!(late.replay(&[]).left_out, 1);
        assert!(!work.join("replayed").exists());

        let in_time = Run {
            start_until: Some(Instant::now() + Duration::from_secs(3600)),
            ..Run::new(work, &status)
        };
        assert_eq!(in_time.replay(&[]).left_out, 0);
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
            left_out: 1,
        };
        let mut numbers = replayed.numbers(work, "F-MSAN-");
        assert_eq!(numbers.next_id(), "F-MSAN-0001");
        assert_eq!(numbers.next_id(), "F-MSAN-0002");
        assert_eq!(replayed.numbers(work, "F-TSAN-").next_id(), "F-TSAN-0000");
    }
}
