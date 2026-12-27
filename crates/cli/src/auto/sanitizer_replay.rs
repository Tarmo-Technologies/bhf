// SPDX-License-Identifier: Apache-2.0

//! What the post-fuzz MemorySanitizer, ThreadSanitizer, control-flow-integrity
//! and RealtimeSanitizer corpus replays share: the build of a harness for a
//! sanitizer, the bounds on its runs, and the sanitizers `bhf auto` runs only
//! as a replay.
//!
//! Each replayed input runs at most `min(--timeout, 30 s)`, and a run that
//! times out is not retried: the input is a hang under that sanitizer, and an
//! input that hung a harness under one is not replayed on it under the other.
//! A harness's replay stops at its per-target budget (`--per-target-time`).
//! Every run is a line of the [`replay_log`](crate::auto::replay_log).

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use crate::auto::coverage_replay::{recorded_build, RecordedBuild};
use crate::auto::lanes::{self, LaneStatus};
use crate::auto::replay_log::ReplayLog;
use crate::auto::replays::Target;
use crate::command_output::{replay_memory_mb, CutOff};

/// A sanitizer `bhf auto --sanitizers` runs only as a corpus replay through a
/// build of its own, never in the fuzzed build (#297): control-flow integrity
/// needs whole-program LTO and hidden visibility, which the fuzzed build does
/// not use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayLane {
    /// `cfi`: `-fsanitize=cfi`, casts to the wrong class and calls through a
    /// function pointer or vtable of the wrong type.
    Cfi,
    /// `realtime`: `-fsanitize=realtime` (clang 20+, #298), allocations, locks
    /// and blocking calls in a target marked nonblocking.
    Realtime,
}

impl ReplayLane {
    /// The lane a `--sanitizers` value names.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "cfi" => Some(ReplayLane::Cfi),
            "realtime" | "rtsan" => Some(ReplayLane::Realtime),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ReplayLane::Cfi => "cfi",
            ReplayLane::Realtime => "realtime",
        }
    }
}

/// `--sanitizers`' values without the replay lanes, and the lanes, each once.
pub fn split_replay_lanes(values: &[String]) -> (Vec<String>, Vec<ReplayLane>) {
    let mut rest = Vec::new();
    let mut lanes = Vec::new();
    for value in values {
        match ReplayLane::parse(value) {
            Some(lane) if !lanes.contains(&lane) => lanes.push(lane),
            Some(_) => {}
            None => rest.push(value.clone()),
        }
    }
    (rest, lanes)
}

/// Refuse replay lanes whose compiler runtimes do not exist on this host.
/// Keeping this check ahead of discovery makes an unsupported request a clear
/// CLI error instead of a long campaign ending with every replay build failed.
pub fn validate_host(lanes: &[ReplayLane], os: &str) -> Result<(), String> {
    if os != "windows" || lanes.is_empty() {
        return Ok(());
    }
    let unavailable = lanes
        .iter()
        .map(|lane| match lane {
            ReplayLane::Cfi => "cfi (bhf's full CFI lane is incompatible with the Microsoft ABI)",
            ReplayLane::Realtime => "realtime (LLVM ships no Windows runtime)",
        })
        .collect::<Vec<_>>()
        .join(", ");
    Err(format!(
        "--sanitizers {unavailable} is not available on native Windows; run this replay lane on \
         Linux"
    ))
}

/// The longest one replayed input may run, whatever `--timeout` says.
pub(crate) const MAX_RUN_TIMEOUT: Duration = Duration::from_secs(30);

/// The command that replays one input on the sanitizer build `bin`, in the
/// build's directory, its symbolizer kept off the network. On stock Ubuntu
/// `DEBUGINFOD_URLS` names a server, and the symbolizer then fetches debug info
/// for every report: that took seconds here and, on a CI runner, longer than
/// the run's timeout, so the report counted as a hang and was no finding. Local
/// symbolization still names the target's frames.
pub(crate) fn replay_command(bin: &Path) -> std::process::Command {
    let mut command = std::process::Command::new(bin);
    command.env("DEBUGINFOD_URLS", "");
    crate::command_output::run_target_beside_binary(&mut command, bin);
    replay_min::fixed_addresses::give_if_needed(&mut command, bin);
    command
}

/// The `llvm-symbolizer` a sanitizer runtime should run: the one on `PATH`,
/// else a versioned one, else one in an LLVM install dir. A runtime built
/// for another LLVM release looks for its own release's symbolizer, which a
/// host with only that release's compiler does not have (Ubuntu's `clang-20`
/// without `llvm-20`): its reports then name no frame. The symbolizer's
/// protocol is the same across releases.
pub(crate) fn llvm_symbolizer() -> Option<PathBuf> {
    if let Ok(path) = which::which("llvm-symbolizer") {
        return Some(path);
    }
    (14..=22).rev().find_map(|major| {
        which::which(format!("llvm-symbolizer-{major}"))
            .ok()
            .or_else(|| {
                let path = PathBuf::from(format!("/usr/lib/llvm-{major}/bin/llvm-symbolizer"));
                path.is_file().then_some(path)
            })
    })
}

/// `options` for a sanitizer runtime with [`llvm_symbolizer`] named, when
/// there is one: `options:external_symbolizer_path=<path>`.
pub(crate) fn with_symbolizer(options: &str) -> String {
    match llvm_symbolizer() {
        Some(path) if options.is_empty() => format!("external_symbolizer_path={}", path.display()),
        Some(path) => format!("{options}:external_symbolizer_path={}", path.display()),
        None => options.to_owned(),
    }
}

/// The per-input run timeout for a replay: `--timeout`, capped at
/// [`MAX_RUN_TIMEOUT`], which is also the default.
pub(crate) fn run_timeout(timeout: Option<Duration>) -> Duration {
    timeout
        .map_or(MAX_RUN_TIMEOUT, |timeout| timeout.min(MAX_RUN_TIMEOUT))
        .max(Duration::from_millis(1))
}

/// What one replayed run did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunOutcome {
    /// It ran to its end: clean, a report, or another exit.
    Completed,
    /// It ran past the run timeout and was killed.
    TimedOut,
    /// It took more memory than a target may and was killed.
    OutOfMemory,
    /// It did not start.
    SpawnFailed,
    /// It was not run: the input hung under another sanitizer.
    SkippedKnownHang,
}

impl RunOutcome {
    fn as_str(self) -> &'static str {
        match self {
            RunOutcome::Completed => "completed",
            RunOutcome::TimedOut => "timeout",
            RunOutcome::OutOfMemory => "memory_limit",
            RunOutcome::SpawnFailed => "spawn_failed",
            RunOutcome::SkippedKnownHang => "skipped_known_hang",
        }
    }
}

impl From<CutOff> for RunOutcome {
    fn from(cut_off: CutOff) -> Self {
        match cut_off {
            CutOff::Time => RunOutcome::TimedOut,
            CutOff::Memory => RunOutcome::OutOfMemory,
        }
    }
}

/// What came of the replay of one target's corpus through a sanitizer build.
#[derive(Default)]
pub(crate) enum LaneReplay<T = Sites> {
    /// The target has no corpus, or no such build.
    #[default]
    Nothing,
    /// The build failed: the corpus was not replayed.
    Unbuilt,
    /// The corpus was replayed, and showed this.
    Ran(T),
}

impl<T> LaneReplay<T> {
    /// What the runs showed, when there were any.
    pub(crate) fn ran(&self) -> Option<&T> {
        match self {
            LaneReplay::Ran(shown) => Some(shown),
            LaneReplay::Nothing | LaneReplay::Unbuilt => None,
        }
    }

    pub(crate) fn is_unbuilt(&self) -> bool {
        matches!(self, LaneReplay::Unbuilt)
    }
}

impl LaneReplay {
    /// The places to write findings for, when the sanitizer reported any.
    pub(crate) fn reported(&self) -> Option<&Sites> {
        self.ran().filter(|sites| !sites.reports.is_empty())
    }
}

/// The places in the target that a sanitizer reported.
pub(crate) struct Sites {
    /// The build that ran the corpus, which `bhf replay` runs again.
    pub(crate) binary: PathBuf,
    /// For each file and line, the first queue entry that showed it and the
    /// sanitizer's report.
    pub(crate) reports: BTreeMap<(String, u64), (PathBuf, String)>,
}

/// The corpus of `target` and its build for the sanitizer `lane`, which `make
/// <lane> <variables>` makes from the sources of the fuzzed build; what came of
/// the replay when there is none to run. The harness's [`lanes`] record whether
/// it built.
///
/// The libraries of the fuzzed build are not built with the lane's sanitizer.
/// It would take what they write for uninitialized (MSan), or their functions
/// for wrong call targets (CFI), so they are left out.
pub(crate) fn build<T>(
    target: &Target,
    lane: &str,
    variables: &[String],
) -> Result<(Vec<PathBuf>, PathBuf), LaneReplay<T>> {
    let inputs = target.inputs();
    if inputs.is_empty() || !target.is_built() || !has_build(&target.dir, lane) {
        return Err(LaneReplay::Nothing);
    }
    let name = format!("main_{lane}");
    let mut recorded = recorded_build(&target.dir);
    let libraries = recorded
        .as_mut()
        .map(RecordedBuild::leave_out_libraries)
        .unwrap_or_default();
    let args: Vec<String> = std::iter::once(lane.to_owned())
        .chain(variables.iter().cloned())
        .collect();
    let made = crate::build::make_lane(
        &target.dir,
        recorded.as_ref(),
        &args,
        Duration::from_secs(600),
    );
    let binary = crate::auto::layout::harness_exe(&target.dir, &name);
    let failure = match made {
        Ok(made) if made.status.success() && binary.is_file() => None,
        Ok(made) => Some(
            [made.stderr, made.stdout]
                .map(|out| String::from_utf8_lossy(&out).into_owned())
                .join("\n"),
        ),
        Err(error) => Some(format!("error: {error}")),
    };
    let status = match &failure {
        None => LaneStatus::built(),
        Some(output) => LaneStatus::failed(&name, output).without(&libraries),
    };
    lanes::record(&target.dir, lane, status);
    match failure {
        None => Ok((inputs, binary)),
        Some(_) => Err(LaneReplay::Unbuilt),
    }
}

/// Whether the harness in `harness_dir` can be built for the sanitizer `lane`
/// on this host. A C++ harness has no ThreadSanitizer build, and one for
/// MemorySanitizer only with an instrumented libc++. The Makefile of a harness
/// that links another language's program with flags of its own passes them to
/// the fuzzed build alone.
pub(crate) fn has_build(harness_dir: &Path, lane: &str) -> bool {
    let makefile = std::fs::read_to_string(harness_dir.join("Makefile")).unwrap_or_default();
    let has_rule = makefile
        .lines()
        .filter(|line| !line.starts_with(['\t', '#']))
        .filter_map(|line| line.split_once(':'))
        .any(|(targets, _)| targets.split_whitespace().any(|target| target == lane));
    let lacks_libcxx = lane == lanes::MSAN
        && harness_dir.join("main.cpp").is_file()
        && !crate::auto::msan::msan_libcxx_available();
    has_rule && !lacks_libcxx && !harness_dir.join(crate::build::LANE_LDFLAGS_FILE).is_file()
}

/// Names the harnesses that did not build with `flag`, when there are any:
/// their corpus was not replayed for `what`.
pub(crate) fn unbuilt_note(unbuilt: &[String], flag: &str, what: &str) -> Option<String> {
    (!unbuilt.is_empty()).then(|| {
        format!(
            "{} harness(es) did not build with {flag}: {}; their corpus is UNMEASURED for {what}",
            unbuilt.len(),
            named(unbuilt)
        )
    })
}

/// The first few of `harnesses`, and how many more there are.
fn named(harnesses: &[String]) -> String {
    const NAMED: usize = 5;
    let (named, more) = harnesses.split_at(harnesses.len().min(NAMED));
    let more = match more.len() {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    named.join(", ") + &more
}

/// How many of `all` targets were replayed: `3`, or `2 of 3`.
pub(crate) fn share(replayed: usize, all: usize) -> String {
    if replayed == all {
        all.to_string()
    } else {
        format!("{replayed} of {all}")
    }
}

/// The bounds of one `bhf auto` run's sanitizer replays.
pub struct ReplayBounds {
    pub(crate) run_timeout: Duration,
    /// How long one harness's replay may take, per sanitizer.
    pub(crate) per_harness: Duration,
    /// The [`digest`] of each input that timed out under a sanitizer.
    hangs: Mutex<HashSet<[u8; 32]>>,
    /// The harness of each run that was cut off, by what the replay looks for.
    cut_off: Mutex<BTreeMap<(&'static str, CutOff), Vec<String>>>,
    log: Option<ReplayLog>,
}

impl ReplayBounds {
    /// Bounds for the replays: runs of `min(timeout, 30 s)`, `per_harness` per
    /// harness and sanitizer, logged under `work_dir` when given.
    pub fn new(timeout: Option<Duration>, per_harness: Duration, work_dir: Option<&Path>) -> Self {
        Self {
            run_timeout: run_timeout(timeout),
            per_harness,
            hangs: Mutex::default(),
            cut_off: Mutex::default(),
            log: work_dir.map(ReplayLog::open),
        }
    }

    /// Bounds with `run_timeout`, no per-harness budget and no log.
    #[cfg(test)]
    pub(crate) fn unbounded(run_timeout: Duration) -> Self {
        Self {
            run_timeout,
            per_harness: Duration::MAX,
            hangs: Mutex::default(),
            cut_off: Mutex::default(),
            log: None,
        }
    }

    /// Whether `input` hung the harness under a sanitizer. What hung another
    /// harness says nothing about this one, and depends on which was replayed
    /// first.
    pub(crate) fn is_known_hang(&self, harness_id: &str, input: &[u8]) -> bool {
        self.hangs
            .lock()
            .is_ok_and(|hangs| hangs.contains(&digest(harness_id, input)))
    }

    pub(crate) fn note_hang(&self, harness_id: &str, input: &[u8]) {
        if let Ok(mut hangs) = self.hangs.lock() {
            hangs.insert(digest(harness_id, input));
        }
    }

    /// A run of the harness that was to tell about its `what` was cut off.
    pub(crate) fn note_cut_off(&self, what: &'static str, harness_id: &str, cut_off: CutOff) {
        if let Ok(mut runs) = self.cut_off.lock() {
            let harnesses = runs.entry((what, cut_off)).or_default();
            harnesses.push(harness_id.to_owned());
        }
    }

    /// What the replays did not measure for that.
    pub(crate) fn cut_off_notes(&self) -> Vec<String> {
        let Ok(runs) = self.cut_off.lock() else {
            return Vec::new();
        };
        let note = |((what, cut_off), harnesses): (&(&str, CutOff), &Vec<String>)| {
            let limit = match cut_off {
                CutOff::Time => "ran past the time limit".to_owned(),
                CutOff::Memory => format!(
                    "took more than {} MiB (--rss-limit-mb)",
                    replay_memory_mb().unwrap_or_default()
                ),
            };
            let runs = harnesses.len();
            let mut harnesses = harnesses.clone();
            harnesses.sort();
            harnesses.dedup();
            format!(
                "{runs} replayed input(s) of {} {limit} and were stopped: they are UNMEASURED for \
                 {what}",
                named(&harnesses)
            )
        };
        runs.iter().map(note).collect()
    }

    /// Drop what an earlier run logged about the harnesses that
    /// `is_superseded` names.
    pub(crate) fn drop_earlier_runs(&self, is_superseded: impl Fn(&str) -> bool) {
        if let Some(log) = &self.log {
            if let Err(error) = log.drop_earlier(is_superseded) {
                bhfeprintln!(
                    "warning: the sanitizer replay log keeps an earlier run's lines: {error}"
                );
            }
        }
    }

    /// Log one replayed run.
    pub(crate) fn log_run(
        &self,
        sanitizer: &str,
        harness_id: &str,
        input: &Path,
        elapsed: Duration,
        outcome: RunOutcome,
    ) {
        let Some(log) = &self.log else {
            return;
        };
        log.append(&serde_json::json!({
            "sanitizer": sanitizer,
            "harness": harness_id,
            "input": input.file_name().map(|name| name.to_string_lossy()),
            "elapsed_ms": elapsed.as_millis() as u64,
            "timeout_ms": self.run_timeout.as_millis() as u64,
            "outcome": outcome.as_str(),
        }));
    }
}

fn digest(harness_id: &str, input: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(harness_id)
        .chain_update([0])
        .chain_update(input)
        .finalize()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_windows_refuses_replay_only_sanitizers() {
        for lane in [ReplayLane::Cfi, ReplayLane::Realtime] {
            let error = validate_host(&[lane], "windows").unwrap_err();
            assert!(error.contains(lane.as_str()), "{error}");
            assert!(error.contains("native Windows"), "{error}");
        }
        assert_eq!(validate_host(&[ReplayLane::Cfi], "linux"), Ok(()));
    }

    #[test]
    fn a_sanitizer_is_told_which_symbolizer_to_run() {
        let options = with_symbolizer("halt_on_error=1");
        match llvm_symbolizer() {
            Some(path) => assert_eq!(
                options,
                format!(
                    "halt_on_error=1:external_symbolizer_path={}",
                    path.display()
                )
            ),
            None => assert_eq!(options, "halt_on_error=1"),
        }
        assert!(!with_symbolizer("").starts_with(':'));
    }

    #[test]
    fn a_replay_does_not_ask_a_debuginfod_server() {
        let command = replay_command(Path::new("/w/main_rtsan"));
        let set: Vec<_> = command.get_envs().collect();
        assert_eq!(
            set,
            [(
                std::ffi::OsStr::new("DEBUGINFOD_URLS"),
                Some(std::ffi::OsStr::new(""))
            )]
        );
    }

    /// #297: `cfi` leaves `--sanitizers` as a replay lane, once, and the rest
    /// stays the fuzzed build's matrix in its order.
    #[test]
    fn the_replay_lanes_are_split_from_the_build_matrix() {
        let values: Vec<String> = ["asan", "CFI", "ubsan", "cfi"].map(String::from).to_vec();
        let (rest, lanes) = split_replay_lanes(&values);
        assert_eq!(rest, ["asan", "ubsan"]);
        assert_eq!(lanes, [ReplayLane::Cfi]);
        assert_eq!(split_replay_lanes(&[]), (Vec::new(), Vec::new()));
    }

    #[test]
    fn the_run_timeout_is_the_timeout_capped_at_30_seconds() {
        assert_eq!(run_timeout(None), Duration::from_secs(30));
        assert_eq!(
            run_timeout(Some(Duration::from_secs(1))),
            Duration::from_secs(1)
        );
        assert_eq!(
            run_timeout(Some(Duration::from_secs(120))),
            Duration::from_secs(30)
        );
        assert_eq!(run_timeout(Some(Duration::ZERO)), Duration::from_millis(1));
    }

    #[test]
    fn an_input_that_hung_once_is_a_known_hang_of_its_harness() {
        let bounds = ReplayBounds::unbounded(Duration::from_secs(1));
        assert!(!bounds.is_known_hang("H-1", b"spin"));
        bounds.note_hang("H-1", b"spin");
        assert!(bounds.is_known_hang("H-1", b"spin"));
        assert!(!bounds.is_known_hang("H-1", b"other"));
        assert!(!bounds.is_known_hang("H-2", b"spin"));
    }

    #[test]
    fn each_run_is_a_line_of_the_replay_log() {
        let dir = crate::test_support::TestDir::new("sanitizer-replay-log");
        let bounds = ReplayBounds::new(
            Some(Duration::from_secs(1)),
            Duration::from_secs(60),
            Some(dir.path()),
        );
        bounds.log_run(
            "tsan",
            "H-1",
            Path::new("queue/id-1"),
            Duration::from_millis(1004),
            RunOutcome::TimedOut,
        );
        let log = dir.join(crate::auto::replay_log::REPLAY_LOG);
        let text = std::fs::read_to_string(log).unwrap();
        let line: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
        assert_eq!(line["sanitizer"], "tsan");
        assert_eq!(line["input"], "id-1");
        assert_eq!(line["elapsed_ms"], 1004);
        assert_eq!(line["timeout_ms"], 1000);
        assert_eq!(line["outcome"], "timeout");
    }

    #[test]
    fn what_a_cut_off_replay_did_not_measure_is_said_once_for_each_limit() {
        let limit = replay_memory_mb().expect("there is one by default");
        let bounds = ReplayBounds::unbounded(Duration::from_secs(1));
        assert!(bounds.cut_off_notes().is_empty());
        for harness in ["H-2", "H-1", "H-2"] {
            bounds.note_cut_off("capabilities", harness, CutOff::Memory);
        }
        bounds.note_cut_off("capabilities", "H-3", CutOff::Time);
        assert_eq!(
            bounds.cut_off_notes(),
            [
                "1 replayed input(s) of H-3 ran past the time limit and were stopped: they are \
                 UNMEASURED for capabilities"
                    .to_owned(),
                format!(
                    "3 replayed input(s) of H-1, H-2 took more than {limit} MiB \
                     (--rss-limit-mb) and were stopped: they are UNMEASURED for capabilities"
                )
            ]
        );
    }

    /// The build of a harness for a sanitizer: which harness has one, and what
    /// its lanes say when it fails.
    #[test]
    #[cfg(unix)]
    fn a_harness_is_built_for_the_sanitizers_its_makefile_has() {
        let temp = tempfile::tempdir().unwrap();
        let target = Target::new(temp.path(), "H-1");
        let queue = temp.path().join("corpus/H-1/queue");
        std::fs::create_dir_all(&target.dir).unwrap();
        std::fs::create_dir_all(&queue).unwrap();
        std::fs::write(queue.join("seed"), "input").unwrap();
        let makefile = ".PHONY: tsan rtsan\n\
                        msan cfi: main_$(LANE)\n\
                        \techo 'm.c:1:1: error: planted' >&2; exit $(FAIL)\n\
                        \ttrue rtsan: no rule\n";
        std::fs::write(target.dir.join("Makefile"), makefile).unwrap();

        let make = |lane: &str, fail: &str| {
            let variables = [format!("LANE={lane}"), format!("FAIL={fail}")];
            build::<Sites>(&target, lane, &variables)
        };
        // The fuzzed build is not there: neither is a corpus of it.
        assert!(matches!(make("msan", "0"), Err(LaneReplay::Nothing)));
        std::fs::write(target.dir.join("main"), "").unwrap();
        std::fs::write(target.dir.join("main_msan"), "").unwrap();
        std::fs::write(target.dir.join("main_cfi"), "").unwrap();
        for lane in ["tsan", "rtsan"] {
            assert!(matches!(make(lane, "0"), Err(LaneReplay::Nothing)));
        }
        let (inputs, binary) = make("msan", "0").ok().unwrap();
        assert_eq!(inputs, [queue.join("seed")]);
        assert_eq!(binary, target.dir.join("main_msan"));
        assert!(make("cfi", "1").err().unwrap().is_unbuilt());
        let recorded = lanes::read(&target.dir);
        assert_eq!(recorded.len(), 2);
        assert!(recorded["msan"].built);
        assert_eq!(
            recorded["cfi"].reason.as_deref(),
            Some("make main_cfi failed: m.c:1:1: error: planted")
        );

        // Its link flags do not reach the other builds.
        std::fs::write(target.dir.join(crate::build::LANE_LDFLAGS_FILE), "-lcob").unwrap();
        assert!(!has_build(&target.dir, "msan"));
    }

    /// The sources that repairs added to the fuzzed build are in the
    /// sanitizer's build too. A library is not: it lacks the sanitizer.
    #[test]
    #[cfg(unix)]
    fn a_sanitizer_build_has_the_sources_of_the_fuzzed_one() {
        let temp = tempfile::tempdir().unwrap();
        let target = Target::new(temp.path(), "H-1");
        let queue = temp.path().join("corpus/H-1/queue");
        let project = temp.path().join("my project");
        for dir in [&target.dir, &queue, &project] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let helper = project.join("helper.c");
        let library = project.join("libparts.a");
        for file in [
            &queue.join("seed"),
            &helper,
            &library,
            &target.dir.join("main"),
            &target.dir.join("main.c"),
            &target.dir.join("main_msan"),
        ] {
            std::fs::write(file, "x").unwrap();
        }
        crate::auto::coverage_replay::record_test_build(
            temp.path(),
            &target.dir,
            &[helper.clone(), library],
        );
        std::fs::write(
            target.dir.join("Makefile"),
            "msan:\n\
             \tprintf '%s\\n' $(C_STD) $(AUTO_EXTRA_SOURCES) > parts\n\
             \t@echo 'main.c: undefined reference to part' >&2; exit $(FAIL)\n",
        )
        .unwrap();

        assert!(build::<Sites>(&target, "msan", &["FAIL=0".to_owned()]).is_ok());
        let parts = std::fs::read_to_string(target.dir.join("parts")).unwrap();
        assert_eq!(parts, format!("gnu89\n{}\n", helper.display()));

        assert!(build::<Sites>(&target, "msan", &["FAIL=1".to_owned()]).is_err());
        assert_eq!(
            lanes::read(&target.dir)["msan"].reason.as_deref(),
            Some(
                "make main_msan failed: main.c: undefined reference to part \
                 (left out, as not built with this sanitizer: libparts.a)"
            )
        );
    }

    #[test]
    fn harnesses_that_did_not_build_are_named() {
        let ids: Vec<String> = (1..=7).map(|id| format!("H-{id}")).collect();
        let note = |unbuilt: usize| unbuilt_note(&ids[..unbuilt], "-fsanitize=x", "races");
        assert_eq!(note(0), None);
        assert_eq!(
            note(2).unwrap(),
            "2 harness(es) did not build with -fsanitize=x: H-1, H-2; their corpus is \
             UNMEASURED for races"
        );
        assert_eq!(
            note(7).unwrap(),
            "7 harness(es) did not build with -fsanitize=x: H-1, H-2, H-3, H-4, H-5 and 2 \
             more; their corpus is UNMEASURED for races"
        );
    }
}
