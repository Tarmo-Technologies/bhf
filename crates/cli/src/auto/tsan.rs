// SPDX-License-Identifier: Apache-2.0

//! ThreadSanitizer corpus replay — data races (CWE-362, BHF-556) that ASan/UBSan do
//! not detect.
//!
//! TSan cannot be combined with ASan, so instead of a second fuzz loop bhf builds
//! a SEPARATE TSan-instrumented binary (`make tsan`, C only — the C++ Makefile has no
//! `tsan` target) and replays the ASan pass's saved corpus through it. An input that
//! drove a data race becomes a BHF-556 runtime finding — so it flows through the same
//! confirmation/attestation path as any fuzz crash.
//!
//! A race only surfaces when the target itself spawns threads while processing one
//! input; a single-threaded target simply reports none, so this is best-effort and,
//! like the MSan replay, FP-gated: only a report whose FAULTING frame lands in a
//! target source (not the bhf driver, the C runtime, or a system library) is
//! emitted. A harness that has no corpus, that is C++ or whose TSan build fails is
//! skipped, and the run names the last.

use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::auto::replays::{Replayed, Target};
use crate::auto::sanitizer_replay::{self, LaneReplay, ReplayBounds, RunOutcome};
use crate::command_output::CutOff;

/// Cap the number of corpus inputs replayed per harness so a huge queue can't stall
/// the run; the coverage-diverse queue front is what matters for race detection.
const MAX_INPUTS: usize = 2000;

/// Extra attempts for an unexplained abnormal exit or a failed spawn. This
/// preserves the existing tolerance for a busy sanitizer host without
/// repeatedly executing a target that is deterministically broken. A run that
/// times out is not retried: the input hangs under TSan.
const TSAN_RUN_RETRIES: usize = 4;

/// Executions per harness that never completed (timeout or spawn failure)
/// before the replay stops: a target that hangs on input after input must not
/// turn the replay into a multi-hour stall.
const TSAN_TIMEOUT_LIMIT: usize = 16;

/// Consecutive explicit shadow-memory initialization failures tolerated across a
/// harness. High-entropy ASLR can make TSan fail many very fast startups in a row,
/// even immediately before the same binary runs successfully. Keep this budget
/// harness-wide so a permanently incompatible host cannot multiply it by every
/// corpus input.
const TSAN_MAPPING_FAILURE_LIMIT: usize = 256;

/// Extra runs for an input whose replay exited cleanly with no race report,
/// before that input counts as race-free.
///
/// A clean run is not proof. TSan checks and updates an address's shadow cells
/// without an atomic step, so when two threads make their first accesses to an
/// address at the same instant, each can find the shadow empty and neither
/// reports. Two unsynchronized writes on either side of a `pthread_create`
/// exited 0 with no report on 26 of 500 runs on an idle host, and on 84 of 300
/// when the writes were released together. Each run is an independent draw, so
/// one more run takes a ~5% miss to ~0.25%. The re-run uses the same per-run
/// timeout and harness-wide timeout budget as every other run.
const TSAN_CLEAN_RECHECKS: usize = 1;

/// What a replay produced, and what it could not measure.
///
/// `unmeasured` exists because a corpus input whose TSan run never completed is
/// NOT evidence that the input is race-free — but the replay used to report it
/// exactly as if it were, by returning only a finding count. A silent
/// "0 races found" that actually means "0 races observed, 200 inputs never ran"
/// is the same false-clean this codebase rejects elsewhere (`stub_only`,
/// `built_not_entered`, budget cut-offs in the blocker histogram).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TsanReplay {
    /// BHF-556 findings written.
    pub findings: usize,
    /// Corpus inputs whose TSan execution never completed (a limit on its time or
    /// memory, or a spawn failure), after retries.
    pub unmeasured: usize,
    /// Inputs where ThreadSanitizer DID report a data race that could not be
    /// attributed to any source location at all, because no frame in the report
    /// carried a `file:line` locator (an unsymbolized report — no usable
    /// `llvm-symbolizer`, a stripped binary, frames that are only
    /// `module+0xoffset`).
    ///
    /// This is deliberately NOT the same as a race whose frames resolve but land
    /// only in the bhf driver, the bundled C runtime, or a system library. That
    /// one is *classified* — it is a race in the scaffolding, not in the target —
    /// and dropping it is correct and intentional (see `first_target_frame`).
    ///
    /// An unsymbolized report is not classified, it is unreadable. Dropping it
    /// silently reports the harness race-free on the strength of evidence that
    /// says the opposite, which is the same false-clean `unmeasured` exists to
    /// prevent.
    pub unattributed: usize,
    /// Inputs whose replay exited cleanly with no report and were run again
    /// (`TSAN_CLEAN_RECHECKS`) before counting as race-free.
    pub rechecked: usize,
    /// Races written as findings that only the re-run of a clean input showed.
    pub found_on_recheck: usize,
    /// Harnesses whose replay stopped at their per-target budget, with corpus
    /// inputs left unreplayed.
    pub budget_stopped: usize,
    /// Harnesses whose TSan build failed: their corpus was not replayed.
    pub unbuilt: Vec<String>,
}

/// What the replay of one target's corpus showed.
#[derive(Default)]
pub(crate) struct Races {
    /// For each file and line of a race, the first queue entry that showed it.
    sites: BTreeMap<(String, u64), PathBuf>,
    /// The sites that only the re-run of a clean input showed.
    shown_on_recheck: BTreeSet<(String, u64)>,
    unmeasured: usize,
    unattributed: usize,
    rechecked: usize,
    budget_stopped: bool,
}

/// Replay a C target's corpus through its TSan build, within `bounds`, for the
/// sites of data races.
pub(crate) fn replay(target: &Target, bounds: &ReplayBounds) -> LaneReplay<Races> {
    let Target {
        harness_id,
        dir: hdir,
        ..
    } = target;
    let (inputs, bin) = match sanitizer_replay::build(target, crate::auto::lanes::TSAN, &[]) {
        Ok(ready) => ready,
        Err(replay) => return replay,
    };

    let mut races = Races::default();
    let mut consecutive_mapping_failures = 0usize;
    let mut harness_timeouts = 0usize;
    let started = Instant::now();
    'inputs: for path in inputs.into_iter().take(MAX_INPUTS) {
        if harness_timeouts >= TSAN_TIMEOUT_LIMIT {
            break;
        }
        if started.elapsed() >= bounds.per_harness {
            races.budget_stopped = true;
            break;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        // It hung under another sanitizer: not examined here either.
        if bounds.is_known_hang(harness_id, &bytes) {
            bounds.log_run(
                "tsan",
                harness_id,
                &path,
                Duration::ZERO,
                RunOutcome::SkippedKnownHang,
            );
            races.unmeasured += 1;
            continue;
        }
        // The bhf C driver replays a single input passed as argv[1]. A clean
        // no-race run (exit 0) is a real result. Retry an unsymbolized race report
        // or unexplained abnormal exit a few times. Explicit shadow-mapping
        // initialization failures do not consume that per-input retry budget;
        // they use a larger harness-wide bound because target code never ran.
        let mut run_retries = 0usize;
        let mut clean_rechecks = 0usize;
        let mut never_completed = false;
        loop {
            let run_started = Instant::now();
            let run = crate::command_output::replay_output(
                sanitizer_replay::replay_command(&bin)
                    .arg(&path)
                    .env("TSAN_OPTIONS", "halt_on_error=1:exitcode=86"),
                bounds.run_timeout,
            );
            let elapsed = run_started.elapsed();
            // A killed-for-timeout run and a spawn failure mean the same thing
            // here: this input was never actually examined for races. A timeout
            // arrives as a normal non-success exit, so without the explicit flag
            // it fell into the generic abnormal-exit path, was retried, and then
            // dropped — leaving the harness reported race-free on evidence that
            // does not exist.
            let out = match run {
                Ok((out, None)) => {
                    bounds.log_run("tsan", harness_id, &path, elapsed, RunOutcome::Completed);
                    out
                }
                // Past the run timeout, or the memory a target may take: running
                // the input again under TSan costs as much for the same answer.
                Ok((_, Some(cut_off))) => {
                    bounds.log_run("tsan", harness_id, &path, elapsed, cut_off.into());
                    harness_timeouts += 1;
                    // A re-run of a clean input that does not complete leaves
                    // the clean run it was checking: the input was measured.
                    if clean_rechecks > 0 {
                        break;
                    }
                    if cut_off == CutOff::Time {
                        bounds.note_hang(harness_id, &bytes);
                    }
                    never_completed = true;
                    break;
                }
                // A spawn that failed may succeed on a second try.
                Err(_) => {
                    bounds.log_run("tsan", harness_id, &path, elapsed, RunOutcome::SpawnFailed);
                    harness_timeouts += 1;
                    if clean_rechecks > 0 {
                        break;
                    }
                    if run_retries < TSAN_RUN_RETRIES && harness_timeouts < TSAN_TIMEOUT_LIMIT {
                        run_retries += 1;
                        continue;
                    }
                    never_completed = true;
                    break;
                }
            };
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.contains("data race") {
                consecutive_mapping_failures = 0;
                match classify_race(&stderr, hdir) {
                    RaceAttribution::Target(file, line_no) => {
                        let site = (file, line_no);
                        if clean_rechecks > 0 && !races.sites.contains_key(&site) {
                            races.shown_on_recheck.insert(site.clone());
                        }
                        races.sites.entry(site).or_insert_with(|| path.clone());
                        break;
                    }
                    // Retry first: a report can come back unsymbolized once and
                    // resolve on the next run, and a non-target classification can
                    // change when a different thread interleaving is caught.
                    _ if run_retries < TSAN_RUN_RETRIES => {
                        run_retries += 1;
                        continue;
                    }
                    // Readable, and it says the race is in bhf's own scaffolding
                    // rather than the target. Dropping it is the intended
                    // precision/recall trade.
                    RaceAttribution::NonTarget => break,
                    // Unreadable. TSan saw a race and we cannot say where — which
                    // is not the same as "no race". Count it so the run cannot
                    // report a clean result on evidence that says otherwise.
                    RaceAttribution::Unresolved => {
                        races.unattributed += 1;
                        break;
                    }
                }
            }
            // No race report and a clean exit. Run it again before calling the
            // input race-free: TSan can miss a race on any single run
            // (`TSAN_CLEAN_RECHECKS`).
            if out.status.success() {
                consecutive_mapping_failures = 0;
                if clean_rechecks < TSAN_CLEAN_RECHECKS {
                    if clean_rechecks == 0 {
                        races.rechecked += 1;
                    }
                    clean_rechecks += 1;
                    continue;
                }
                break;
            }
            if is_tsan_mapping_failure(&stderr) {
                consecutive_mapping_failures += 1;
                if consecutive_mapping_failures >= TSAN_MAPPING_FAILURE_LIMIT {
                    break 'inputs;
                }
                continue;
            }
            consecutive_mapping_failures = 0;
            if run_retries >= TSAN_RUN_RETRIES {
                break;
            }
            run_retries += 1;
        }
        if never_completed {
            races.unmeasured += 1;
            // The timeout budget is harness-wide. Once consumed, no remaining
            // input can produce a measured replay without exceeding that bound;
            // spending another full timeout on each queue entry turns a 16-run
            // ceiling into MAX_INPUTS * timeout in the worst case.
            if harness_timeouts >= TSAN_TIMEOUT_LIMIT {
                break 'inputs;
            }
        }
    }

    LaneReplay::Ran(races)
}

/// Write a BHF-556 finding per target and data-race site, and add up what the
/// replays could not measure.
pub fn write_findings(work_dir: &Path, replayed: &Replayed) -> TsanReplay {
    let mut numbers = replayed.numbers(work_dir, "F-TSAN-");
    let mut total = TsanReplay::default();
    for (target, seen) in replayed.targets() {
        if seen.tsan.is_unbuilt() {
            total.unbuilt.push(target.harness_id.clone());
        }
        let Some(races) = seen.tsan.ran() else {
            continue;
        };
        total.unmeasured += races.unmeasured;
        total.unattributed += races.unattributed;
        total.rechecked += races.rechecked;
        total.budget_stopped += usize::from(races.budget_stopped);
        if races.sites.is_empty() {
            continue;
        }
        let harness_id = &target.harness_id;
        let queue = crate::fuzz_lineage::ReplayedQueue::open(work_dir, harness_id);
        for (site, input) in &races.sites {
            let (file, line) = site;
            let id = numbers.next_id();
            if write_tsan_finding(work_dir, &id, harness_id, file, *line, &queue.entry(input)) {
                total.findings += 1;
                total.found_on_recheck += usize::from(races.shown_on_recheck.contains(site));
            }
        }
    }
    total
}

fn is_tsan_mapping_failure(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("threadsanitizer: unexpected memory mapping")
        || lower.contains("threadsanitizer: failed to mmap")
        || lower.contains("threadsanitizer check failed")
        || lower.contains("threadsanitizer: check failed")
        || (lower.contains("threadsanitizer") && lower.contains("shadow memory"))
}

/// What a TSan data-race report could be pinned to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RaceAttribution {
    /// A frame in the target's own source. The race's real site.
    Target(String, u64),
    /// Frames resolved to source locations, but every one of them is bhf's driver,
    /// the bundled C runtime, or a system library. The report is readable and says
    /// the race is in the scaffolding rather than the target, so it is dropped on
    /// purpose.
    NonTarget,
    /// No frame carried a source locator at all. The report is unsymbolized, so
    /// nothing can be concluded about WHERE the race is — including whether it is
    /// in the target. Not the same as `NonTarget`, and must not be silent.
    Unresolved,
}

/// Classify a TSan report, separating "we know this race is not in the target"
/// from "we cannot read this report".
fn classify_race(stderr: &str, hdir: &Path) -> RaceAttribution {
    let hdir_str = hdir.to_string_lossy();
    let mut saw_locator = false;
    for line in stderr.lines() {
        let line = line.trim();
        if !line.starts_with('#') {
            continue;
        }
        let Some((file, line_no)) = line.split_whitespace().find_map(parse_locator) else {
            continue;
        };
        saw_locator = true;
        if is_noise_frame(&file, &hdir_str) {
            continue;
        }
        return RaceAttribution::Target(file, line_no);
    }
    if saw_locator {
        RaceAttribution::NonTarget
    } else {
        RaceAttribution::Unresolved
    }
}

/// Parse a `file:line:col` (or `file:line`) locator token, rejecting the
/// `(module+0xoffset)` suffix and bare symbol names. The file part must look like a
/// source path (a `/` or a `.` extension) so a module or plain word is dropped.
fn parse_locator(token: &str) -> Option<(String, u64)> {
    let token = token.trim_matches(|c| c == '(' || c == ')');
    // Try `file:line:col`.
    let mut triple = token.rsplitn(3, ':');
    let _col = triple.next();
    if let (Some(line), Some(file)) = (triple.next(), triple.next()) {
        if let Ok(line_no) = line.parse::<u64>() {
            if looks_like_source(file) {
                return Some((file.to_owned(), line_no));
            }
        }
    }
    // Try `file:line`.
    if let Some((file, line)) = token.rsplit_once(':') {
        if let Ok(line_no) = line.parse::<u64>() {
            if looks_like_source(file) {
                return Some((file.to_owned(), line_no));
            }
        }
    }
    None
}

/// Whether a token looks like a source-file path rather than a module name or a
/// bare symbol — it contains a path separator or a filename extension dot.
fn looks_like_source(file: &str) -> bool {
    file.contains('/') || file.contains('.')
}

/// Whether a frame's file is bhf scaffolding, the C runtime, or a system library
/// rather than the analysed target.
fn is_noise_frame(file: &str, hdir: &str) -> bool {
    file.starts_with(hdir)
        || file.contains("/c_runtime/")
        || file.contains("bhf_decode")
        || file.starts_with("/usr/")
        || file.starts_with("/lib")
        || file.starts_with("/build")
        || file.contains("sysdeps")
        || file.contains("csu/")
        || file == "main.c"
}

/// Persist one TSan finding as a runtime crash (`classification: unhandled`) so the
/// confirmation join + attestation treat it like any other fuzz-found defect.
fn write_tsan_finding(
    work: &Path,
    id: &str,
    harness_id: &str,
    file: &str,
    line: u64,
    shown_by: &crate::fuzz_lineage::ReplayedEntry,
) -> bool {
    let dir = corpus::layout::finding_dir(work, id);
    if std::fs::create_dir_all(&dir).is_err() {
        return false;
    }
    let name = Path::new(file)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| file.to_owned());
    // One issue per distinct data-race site (rule + file:line), as a stable 64-hex
    // cluster key so the report collapses repeat inputs into one row.
    let cluster_key_full = hex(&Sha256::digest(format!("BHF-556:{file}:{line}").as_bytes()));
    let mut evidence = vec![json!({ "key": "source", "value": format!("{file}:{line}") })];
    evidence.extend(shown_by.evidence());
    let mut record = json!({
        "id": id,
        "rule_id": "BHF-556",
        "classification": "unhandled",
        "severity": "high",
        "harness_id": harness_id,
        "cluster_key_full": cluster_key_full,
        "target": { "name": name, "source_path": file, "line": line },
        "exception": {
            "name": "ThreadSanitizer",
            "message": "data race (TSan corpus replay)",
            "stack": [ { "function": "", "file": file, "line": line } ],
        },
        "oracle": { "evidence": evidence },
        "analysis": { "engine": "bhf.dynamic.tsan.replay" },
        "actionability": { "cwe": ["CWE-362"], "verdict": "likely_reachable", "confidence": "high" },
    });
    crate::fuzz_lineage::insert(&mut record, &shown_by.lineage);
    corpus::finding::stamp_v1(&mut record, corpus::finding::finding_kind::RUNTIME);
    std::fs::write(
        dir.join("finding.json"),
        serde_json::to_vec_pretty(&record).unwrap_or_default(),
    )
    .is_ok()
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn run_tsan_replay(work: &Path, bounds: &ReplayBounds) -> TsanReplay {
        use crate::auto::replays::{replay_all, Lanes};
        let lanes = Lanes {
            tsan: true,
            ..Lanes::default()
        };
        write_findings(work, &replay_all(work, lanes, bounds))
    }

    #[test]
    #[cfg(unix)]
    fn recovers_after_more_than_legacy_mapping_retry_streak() {
        let tmp = crate::test_support::TestDir::new("tsan-mapping-retry");
        let work = tmp.join("work");
        let hdir = work.join("harnesses").join("H-C0001");
        let queue = work.join("corpus").join("H-C0001").join("queue");
        std::fs::create_dir_all(&hdir).unwrap();
        std::fs::create_dir_all(&queue).unwrap();
        std::fs::write(queue.join("seed"), b"input").unwrap();
        std::fs::write(hdir.join("main"), "").unwrap();
        std::fs::write(hdir.join("Makefile"), "tsan:\n\tchmod +x main_tsan\n").unwrap();
        std::fs::write(
            hdir.join("main_tsan"),
            "#!/bin/sh\n\
             attempts=\"$(dirname \"$0\")/attempts\"\n\
             count=0\n\
             [ ! -f \"$attempts\" ] || count=$(cat \"$attempts\")\n\
             count=$((count + 1))\n\
             printf '%s\\n' \"$count\" > \"$attempts\"\n\
             if [ \"$count\" -le 20 ]; then\n\
               printf '%s\\n' 'FATAL: ThreadSanitizer: unexpected memory mapping 0x1-0x2' >&2\n\
               exit 66\n\
             fi\n\
             printf '%s\\n' 'WARNING: ThreadSanitizer: data race' >&2\n\
             printf '%s\\n' '    #0 worker /project/race.c:12:7 (main_tsan+0x1)' >&2\n\
             exit 86\n",
        )
        .unwrap();

        assert_eq!(
            run_tsan_replay(&work, &ReplayBounds::unbounded(Duration::from_secs(30))).findings,
            1
        );
        assert_eq!(
            std::fs::read_to_string(hdir.join("attempts"))
                .unwrap()
                .trim(),
            "21"
        );
        let finding =
            std::fs::read_to_string(work.join("results/findings/F-TSAN-0000/finding.json"))
                .unwrap();
        assert!(finding.contains("BHF-556"));
        assert!(finding.contains("race.c"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// End-to-end counterpart of `an_unsymbolized_report_is_unresolved_not_non_target`:
    /// proves the counter survives the replay loop, not just the classifier.
    ///
    /// Before this, a TSan run reporting a race with no symbolized frame left
    /// `sites` empty and incremented nothing, so the replay returned an all-zero
    /// result — reporting the harness race-free on the strength of output that
    /// says a race happened.
    #[test]
    #[cfg(unix)]
    fn a_reported_race_with_no_symbolized_frame_is_counted_not_dropped() {
        let tmp = crate::test_support::TestDir::new("tsan-unsym");
        let work = tmp.join("work");
        let hdir = work.join("harnesses").join("H-C0001");
        let queue = work.join("corpus").join("H-C0001").join("queue");
        std::fs::create_dir_all(&hdir).unwrap();
        std::fs::create_dir_all(&queue).unwrap();
        std::fs::write(queue.join("seed"), b"input").unwrap();
        std::fs::write(hdir.join("main"), "").unwrap();
        std::fs::write(hdir.join("Makefile"), "tsan:\n\tchmod +x main_tsan\n").unwrap();
        // A real TSan race report whose frames carry only `module+0xoffset` — the
        // shape produced when no usable llvm-symbolizer is present.
        std::fs::write(
            hdir.join("main_tsan"),
            "#!/bin/sh\ncat >&2 <<'EOF'\n\
==================\n\
WARNING: ThreadSanitizer: data race (pid=1)\n\
  Write of size 4 at 0x7b04 by thread T1:\n\
    #0 <null> (main_tsan+0x4a1b2)\n\
  Previous read of size 4 at 0x7b04 by main thread:\n\
    #0 <null> (main_tsan+0x2000)\n\
==================\n\
EOF\nexit 86\n",
        )
        .unwrap();

        let result = run_tsan_replay(&work, &ReplayBounds::unbounded(Duration::from_secs(30)));
        assert_eq!(
            result.findings, 0,
            "an unsymbolized report cannot yield a LOCATED BHF-556 finding"
        );
        assert_eq!(
            result.unattributed, 1,
            "the reported race must be counted as unattributed, not silently dropped"
        );
        assert_eq!(
            result.unmeasured, 0,
            "the run completed, so this is not an unmeasured input"
        );
        assert_ne!(
            result,
            TsanReplay::default(),
            "an all-zero result is exactly the false-clean this prevents"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[cfg(unix)]
    fn an_input_whose_run_never_completes_is_unmeasured_not_clean() {
        // A binary that hangs past the per-run timeout. Before this, the replay
        // dropped the input and returned a bare 0 — indistinguishable from
        // "ran fine, no race", which is a false clean on a target that was never
        // actually examined.
        let tmp = crate::test_support::TestDir::new("tsan-timeout");
        let work = tmp.join("work");
        let hdir = work.join("harnesses").join("H-C0001");
        let queue = work.join("corpus").join("H-C0001").join("queue");
        std::fs::create_dir_all(&hdir).unwrap();
        std::fs::create_dir_all(&queue).unwrap();
        std::fs::write(queue.join("seed"), b"input").unwrap();
        std::fs::write(hdir.join("main"), "").unwrap();
        std::fs::write(hdir.join("Makefile"), "tsan:\n\tchmod +x main_tsan\n").unwrap();
        // Sleeps past the 30s per-run timeout; every attempt is recorded so the
        // retry bound is observable.
        std::fs::write(
            hdir.join("main_tsan"),
            "#!/bin/sh\n\
             attempts=\"$(dirname \"$0\")/attempts\"\n\
             count=0\n\
             [ ! -f \"$attempts\" ] || count=$(cat \"$attempts\")\n\
             printf '%s\\n' \"$((count + 1))\" > \"$attempts\"\n\
             sleep 5\n",
        )
        .unwrap();

        let result = run_tsan_replay(&work, &ReplayBounds::unbounded(Duration::from_millis(300)));
        assert_eq!(result.findings, 0, "a hung run cannot yield a finding");
        assert_eq!(
            result.unmeasured, 1,
            "the input must be reported as unmeasured, not silently dropped"
        );
        // A run past the timeout is not retried: the input hangs under TSan.
        let attempts: usize = std::fs::read_to_string(hdir.join("attempts"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(attempts, 1, "a timed-out input is run once");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[cfg(unix)]
    fn harness_timeout_budget_stops_the_remaining_corpus() {
        let tmp = crate::test_support::TestDir::new("tsan-harness-timeout-budget");
        let work = tmp.join("work");
        let hdir = work.join("harnesses").join("H-C0001");
        let queue = work.join("corpus").join("H-C0001").join("queue");
        std::fs::create_dir_all(&hdir).unwrap();
        std::fs::create_dir_all(&queue).unwrap();
        for index in 0..(TSAN_TIMEOUT_LIMIT + 10) {
            std::fs::write(
                queue.join(format!("seed-{index:03}")),
                format!("input-{index}"),
            )
            .unwrap();
        }
        std::fs::write(hdir.join("main"), "").unwrap();
        std::fs::write(hdir.join("Makefile"), "tsan:\n\tchmod +x main_tsan\n").unwrap();
        // Every run here is killed for exceeding the timeout, so the attempt
        // must be recorded before the kill lands. The original script forked
        // `dirname` and `cat` to do a read-modify-write inside a 10ms budget,
        // and on a loaded runner the kill won at some point in the middle:
        // CI saw 6 attempts recorded out of 16 actually made.
        //
        // Record with one shell builtin and an append — no forks, nothing to
        // read back — and give the spawn a budget that is not racing process
        // startup. 250ms still times out unmistakably against `sleep 5`, so
        // what the test asserts is unchanged.
        let attempts_path = hdir.join("attempts");
        std::fs::write(
            hdir.join("main_tsan"),
            format!(
                "#!/bin/sh\n\
                 printf 'x\\n' >> '{}'\n\
                 sleep 5\n",
                attempts_path.display()
            ),
        )
        .unwrap();

        let result = run_tsan_replay(&work, &ReplayBounds::unbounded(Duration::from_millis(250)));
        // bhf's count is the check: each input it ran timed out, so a run past
        // the budget would count more. The harness's own record can miss a
        // run whose shell a loaded host killed before its first command.
        assert_eq!(result.unmeasured, TSAN_TIMEOUT_LIMIT);
        let attempts = std::fs::read_to_string(&attempts_path)
            .unwrap()
            .lines()
            .count();
        assert!(
            (1..=TSAN_TIMEOUT_LIMIT).contains(&attempts),
            "{attempts} runs recorded"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// A harness whose TSan build hangs on one input: that input runs once,
    /// stopped at the run timeout, as the replay log shows; an input that hung
    /// under another sanitizer is not run; and the replay stops at the
    /// harness's budget.
    #[test]
    #[cfg(unix)]
    fn a_hanging_input_runs_once_and_a_known_hang_not_at_all() {
        let tmp = crate::test_support::TestDir::new("tsan-hang-bounds");
        let work = tmp.join("work");
        let hdir = work.join("harnesses").join("H-C0001");
        let queue = work.join("corpus").join("H-C0001").join("queue");
        std::fs::create_dir_all(&hdir).unwrap();
        std::fs::create_dir_all(&queue).unwrap();
        std::fs::write(queue.join("a-spin"), b"SPIN").unwrap();
        std::fs::write(queue.join("b-known"), b"KNOWN").unwrap();
        std::fs::write(queue.join("c-clean"), b"ok").unwrap();
        std::fs::write(hdir.join("main"), "").unwrap();
        std::fs::write(hdir.join("Makefile"), "tsan:\n\tchmod +x main_tsan\n").unwrap();
        std::fs::write(
            hdir.join("main_tsan"),
            "#!/bin/sh\ncase \"$(cat \"$1\")\" in SPIN|KNOWN) sleep 30 ;; esac\nexit 0\n",
        )
        .unwrap();
        let bounds = ReplayBounds::new(
            Some(Duration::from_millis(400)),
            Duration::from_secs(600),
            Some(&work),
        );
        bounds.note_hang("H-C0001", b"KNOWN");
        let result = run_tsan_replay(&work, &bounds);
        assert_eq!(result.unmeasured, 2, "{result:?}");
        assert!(bounds.is_known_hang("H-C0001", b"SPIN"));
        let log = std::fs::read_to_string(work.join(crate::auto::replay_log::REPLAY_LOG)).unwrap();
        let runs: Vec<serde_json::Value> = log
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let of = |input: &str| -> Vec<&serde_json::Value> {
            runs.iter().filter(|run| run["input"] == input).collect()
        };
        let spin = of("a-spin");
        assert_eq!(spin.len(), 1, "{log}");
        assert_eq!(spin[0]["outcome"], "timeout");
        let elapsed = spin[0]["elapsed_ms"].as_u64().unwrap();
        assert!((400..5_000).contains(&elapsed), "{log}");
        let known = of("b-known");
        assert_eq!(known.len(), 1, "{log}");
        assert_eq!(known[0]["outcome"], "skipped_known_hang");
        // The clean input runs, and is checked once more.
        assert_eq!(of("c-clean").len(), 1 + TSAN_CLEAN_RECHECKS, "{log}");

        // No budget left: nothing runs.
        let spent = ReplayBounds::new(Some(Duration::from_millis(400)), Duration::ZERO, None);
        let result = run_tsan_replay(&work, &spent);
        assert_eq!(result.budget_stopped, 1, "{result:?}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn classifies_a_target_frame_skipping_scaffolding_and_module_suffix() {
        let hdir = "/w/harnesses/H-C0001";
        // TSan frames carry a trailing `(module+0xoffset)` the parser must skip.
        let report = "\
==================\n\
WARNING: ThreadSanitizer: data race (pid=1)\n\
  Write of size 4 at 0x7b04 by thread T1:\n\
    #0 worker /proj/src/race.c:12:7 (main_tsan+0x4a1b2)\n\
    #1 bhf_run_one /w/harnesses/H-C0001/main.c:44:13 (main_tsan+0x1000)\n\
  Previous read of size 4 at 0x7b04 by main thread:\n\
    #0 main /w/harnesses/H-C0001/main.c:531:5 (main_tsan+0x2000)\n";
        assert_eq!(
            classify_race(report, Path::new(hdir)),
            RaceAttribution::Target("/proj/src/race.c".to_owned(), 12)
        );
    }

    #[test]
    fn drops_report_with_only_system_and_driver_frames() {
        let hdir = "/w/harnesses/H-C0002";
        let report = "\
WARNING: ThreadSanitizer: data race (pid=1)\n\
    #0 memcpy /usr/lib/x86_64-linux-gnu/libc.so (libc.so+0x99)\n\
    #1 bhf_run_one /w/harnesses/H-C0002/main.c:44:13 (main_tsan+0x1000)\n";
        // Readable and classified: the race is in scaffolding, not the target.
        // This drop is the intended precision/recall trade, NOT the silent one.
        assert_eq!(
            classify_race(report, Path::new(hdir)),
            RaceAttribution::NonTarget
        );
    }

    /// The regression this fixes: a report whose frames carry no `file:line` at
    /// all is unreadable, not evidence of a scaffolding race, and must be
    /// distinguishable from the deliberate `NonTarget` drop.
    #[test]
    fn an_unsymbolized_report_is_unresolved_not_non_target() {
        let hdir = "/w/harnesses/H-C0003";
        let report = "\
WARNING: ThreadSanitizer: data race (pid=1)\n\
  Write of size 4 at 0x7b04 by thread T1:\n\
    #0 <null> (main_tsan+0x4a1b2)\n\
    #1 <null> (main_tsan+0x1000)\n\
  Previous read of size 4 at 0x7b04 by main thread:\n\
    #0 <null> (main_tsan+0x2000)\n";
        assert_eq!(
            classify_race(report, Path::new(hdir)),
            RaceAttribution::Unresolved,
            "frames with only module+offset carry no source locator, so nothing \
             can be concluded about where the race is"
        );
    }

    #[test]
    fn locator_rejects_module_offset_and_bare_symbol() {
        assert_eq!(parse_locator("(main_tsan+0x4a1b2)"), None);
        assert_eq!(parse_locator("worker"), None);
        assert_eq!(
            parse_locator("/proj/src/race.c:12:7"),
            Some(("/proj/src/race.c".to_owned(), 12))
        );
        assert_eq!(
            parse_locator("/proj/src/race.c:12"),
            Some(("/proj/src/race.c".to_owned(), 12))
        );
    }

    #[test]
    fn recognizes_only_tsan_runtime_mapping_failures_for_extended_retries() {
        assert!(is_tsan_mapping_failure(
            "FATAL: ThreadSanitizer: unexpected memory mapping 0x123-0x456"
        ));
        assert!(is_tsan_mapping_failure(
            "FATAL: ThreadSanitizer: failed to mmap the shadow memory"
        ));
        assert!(is_tsan_mapping_failure(
            "FATAL: ThreadSanitizer: CHECK failed: sanitizer_allocator_primary64.h"
        ));
        assert!(!is_tsan_mapping_failure(
            "ThreadSanitizer: data race in target.c:12"
        ));
        assert!(!is_tsan_mapping_failure(
            "target process exited with code 2"
        ));
    }

    /// A replay fixture whose runs are recorded one line each in `attempts`.
    /// From run `race_from` on it prints a symbolized race, and from run
    /// `hang_from` on it sleeps past any test timeout (0 means never for
    /// either); otherwise it exits cleanly with no report.
    #[cfg(unix)]
    fn recheck_fixture(
        name: &str,
        race_from: usize,
        hang_from: usize,
    ) -> (tempfile::TempDir, PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::Builder::new().prefix(name).tempdir().unwrap();
        let work = temp.path().to_path_buf();
        let hdir = work.join("harnesses").join("H-C0001");
        let queue = work.join("corpus").join("H-C0001").join("queue");
        std::fs::create_dir_all(&hdir).unwrap();
        std::fs::create_dir_all(&queue).unwrap();
        std::fs::write(queue.join("seed"), b"input").unwrap();
        std::fs::write(hdir.join("main"), "").unwrap();
        std::fs::write(hdir.join("Makefile"), "tsan:\n\tchmod +x main_tsan\n").unwrap();
        let attempts = hdir.join("attempts");
        let bin = hdir.join("main_tsan");
        std::fs::write(
            &bin,
            format!(
                "#!/bin/sh\n\
                 printf 'x\\n' >> '{attempts}'\n\
                 runs=$(wc -l < '{attempts}')\n\
                 if [ {hang_from} -gt 0 ] && [ \"$runs\" -ge {hang_from} ]; then\n\
                   sleep 5\n\
                 fi\n\
                 if [ {race_from} -gt 0 ] && [ \"$runs\" -ge {race_from} ]; then\n\
                   printf '%s\\n' 'WARNING: ThreadSanitizer: data race' >&2\n\
                   printf '%s\\n' '    #0 worker /project/race.c:12:7 (main_tsan+0x1)' >&2\n\
                   exit 86\n\
                 fi\n\
                 exit 0\n",
                attempts = attempts.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        (temp, work, attempts)
    }

    #[cfg(unix)]
    fn runs(attempts: &Path) -> usize {
        std::fs::read_to_string(attempts).unwrap().lines().count()
    }

    /// One clean run does not make an input race-free: TSan can miss a race on
    /// any single run. The input is run once more, and only once more.
    #[test]
    #[cfg(unix)]
    fn a_clean_replay_is_run_once_more_before_it_counts_as_race_free() {
        let (_temp, work, attempts) = recheck_fixture("bhf-tsan-recheck-clean-", 0, 0);
        let replay = run_tsan_replay(&work, &ReplayBounds::unbounded(Duration::from_secs(30)));
        assert_eq!(replay.findings, 0);
        assert_eq!(replay.rechecked, 1, "{replay:?}");
        assert_eq!(replay.found_on_recheck, 0, "{replay:?}");
        assert_eq!(runs(&attempts), 1 + TSAN_CLEAN_RECHECKS);
    }

    /// The miss this re-run exists for: the first run exits cleanly with no
    /// report and the second shows the race. It is a finding, and the summary
    /// says the re-run found it.
    #[test]
    #[cfg(unix)]
    fn a_race_only_the_rerun_of_a_clean_input_shows_is_a_finding() {
        let (_temp, work, attempts) = recheck_fixture("bhf-tsan-recheck-race-", 2, 0);
        let replay = run_tsan_replay(&work, &ReplayBounds::unbounded(Duration::from_secs(30)));
        assert_eq!(replay.findings, 1, "{replay:?}");
        assert_eq!(replay.rechecked, 1, "{replay:?}");
        assert_eq!(replay.found_on_recheck, 1, "{replay:?}");
        assert_eq!(runs(&attempts), 2);
        let finding =
            std::fs::read_to_string(work.join("results/findings/F-TSAN-0000/finding.json"))
                .unwrap();
        assert!(finding.contains("race.c"), "{finding}");
    }

    /// A re-run that never completes takes nothing from the clean run it was
    /// checking: the input ran to completion once, so it is not unmeasured,
    /// and the re-run is not retried.
    #[test]
    #[cfg(unix)]
    fn a_rerun_that_never_completes_leaves_the_clean_run_measured() {
        let (_temp, work, attempts) = recheck_fixture("bhf-tsan-recheck-hang-", 0, 2);
        let replay = run_tsan_replay(&work, &ReplayBounds::unbounded(Duration::from_millis(500)));
        assert_eq!(replay.findings, 0, "{replay:?}");
        assert_eq!(replay.unmeasured, 0, "{replay:?}");
        assert_eq!(replay.rechecked, 1, "{replay:?}");
        assert_eq!(runs(&attempts), 2);
    }

    /// A TSan finding carries the lineage of the queue entry that showed the
    /// race; an entry with no record beside the queue is a corpus root, and
    /// the reason says why nothing earlier is known.
    #[test]
    #[cfg(unix)]
    fn a_tsan_finding_carries_the_lineage_of_the_queue_entry_that_showed_it() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path();
        let hdir = work.join("harnesses").join("H-C0001");
        let queue = work.join("corpus").join("H-C0001").join("queue");
        std::fs::create_dir_all(&hdir).unwrap();
        std::fs::create_dir_all(&queue).unwrap();
        std::fs::write(queue.join("racy.bin"), b"RACY").unwrap();
        std::fs::write(hdir.join("main"), "").unwrap();
        std::fs::write(hdir.join("Makefile"), "tsan:\n\tchmod +x main_tsan\n").unwrap();
        let bin = hdir.join("main_tsan");
        std::fs::write(
            &bin,
            "#!/bin/sh\n\
             printf '%s\\n' 'WARNING: ThreadSanitizer: data race' >&2\n\
             printf '%s\\n' '    #0 worker /project/race.c:12:7 (main_tsan+0x1)' >&2\n\
             exit 86\n",
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let replay = run_tsan_replay(work, &ReplayBounds::unbounded(Duration::from_secs(30)));
        assert_eq!(replay.findings, 1);
        assert_eq!(
            replay.rechecked, 0,
            "a run that showed the race needs no re-run"
        );
        let record: serde_json::Value = serde_json::from_slice(
            &std::fs::read(work.join("results/findings/F-TSAN-0000/finding.json")).unwrap(),
        )
        .unwrap();
        let lineage = &record["lineage"];
        let racy = hex(&Sha256::digest(b"RACY"));
        assert_eq!(lineage["origin"], "corpus", "{record}");
        assert_eq!(lineage["root_sha256"], racy.as_str());
        assert_eq!(lineage["depth"], 0);
        assert!(
            lineage["reason"]
                .as_str()
                .is_some_and(|reason| reason.contains("no lineage record")),
            "{record}"
        );
        assert!(
            record["oracle"]["evidence"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["key"] == "input_sha256" && e["value"] == racy.as_str()),
            "{record}"
        );
    }

    /// A queue entry that cannot be read back names no sha256: the finding
    /// carries no `input_sha256` evidence, and its lineage says why.
    #[test]
    fn a_finding_whose_entry_cannot_be_read_back_names_no_input_sha256() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path();
        let queue = crate::fuzz_lineage::ReplayedQueue::open(work, "H-C0001");
        let shown_by = queue.entry(&work.join("corpus/H-C0001/queue/gone.bin"));
        assert!(write_tsan_finding(
            work,
            "F-TSAN-0009",
            "H-C0001",
            "/proj/src/site.c",
            8,
            &shown_by
        ));
        let record: serde_json::Value = serde_json::from_slice(
            &std::fs::read(work.join("results/findings/F-TSAN-0009/finding.json")).unwrap(),
        )
        .unwrap();
        let evidence = record["oracle"]["evidence"].as_array().unwrap();
        assert_eq!(
            evidence,
            &vec![serde_json::json!({"key": "source", "value": "/proj/src/site.c:8"})],
            "{record}"
        );
        assert_eq!(record["lineage"]["origin"], "unknown", "{record}");
        assert!(record["lineage"]["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("gone.bin")));
    }
}
