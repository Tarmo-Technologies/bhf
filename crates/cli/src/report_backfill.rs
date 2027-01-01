// SPDX-License-Identifier: Apache-2.0

//! `bhf report --backfill`: give C/C++ sanitizer findings that have no
//! `sanitizer.log` (findings migrated from a bhf 0.2.x work dir, or recorded
//! before bhf kept the log) the evidence a current run records. Each one is
//! replayed against its harness the way `bhf replay` replays it, and only when
//! the replay is a `MATCH` as `bhf replay` decides it (same rule, kind and
//! sink or reported site; a finding that records no crash location matches
//! only the build it was recorded with, its `build.binary.sha256`) are its
//! `sanitizer.log`, crash frames and memory access written. A
//! finding without `decoded.json` whose harness has the argument trace gets
//! its decoded arguments too, from one more run with the trace on. The
//! finding's id and signature never change. The caller rebuilds `results/`
//! afterwards.

use crate::crash_identity;
use crate::replay::{run_c_testcase, CInput, REPLAY_TIMEOUT};
use crate::runner::{engine_for, harness_runner_for, HarnessEngine, SandboxModeArg};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// The `history` command name a backfill records.
const COMMAND: &str = "report --backfill";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct BackfillSummary {
    pub(crate) updated: usize,
    /// Of the updated findings, those that got their decoded arguments.
    pub(crate) decoded: usize,
    pub(crate) skipped: usize,
    /// Findings that already had a log, or are not C/C++ sanitizer findings.
    pub(crate) not_needed: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    Updated {
        /// The crash frames written with `sanitizer.log`, when it was.
        frames: Option<usize>,
        /// The decoded arguments written, when they were.
        arguments: Option<usize>,
        harness: PathBuf,
    },
    Skipped(String),
    NotNeeded,
}

/// Backfill every finding under `<work>/results/findings/`, printing one line
/// per finding it tried and a summary.
pub(crate) fn run(work_dir: &Path) -> BackfillSummary {
    let findings_dir = corpus::layout::findings_dir(work_dir);
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(&findings_dir)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path.is_dir())
                .collect()
        })
        .unwrap_or_default();
    dirs.sort();
    let mut summary = BackfillSummary::default();
    for dir in dirs {
        let id = dir
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        match backfill_finding(&dir) {
            Outcome::Updated {
                frames,
                arguments,
                harness,
            } => {
                summary.updated += 1;
                let mut wrote = Vec::new();
                if let Some(frames) = frames {
                    wrote.push(format!("sanitizer.log and {frames} crash frames"));
                }
                if let Some(arguments) = arguments {
                    summary.decoded += 1;
                    wrote.push(format!("decoded.json ({arguments} decoded arguments)"));
                }
                bhfeprintln!(
                    "bhf: backfill {id}: wrote {} from {}",
                    wrote.join(" and "),
                    harness.display()
                );
            }
            Outcome::Skipped(reason) => {
                summary.skipped += 1;
                bhfeprintln!("bhf: backfill {id}: skipped, {reason}");
            }
            Outcome::NotNeeded => summary.not_needed += 1,
        }
    }
    bhfeprintln!(
        "bhf: backfill: {} updated ({} with decoded arguments), {} skipped, {} not needed \
         (already have a sanitizer.log and decoded.json, or are not C/C++ sanitizer findings)",
        summary.updated,
        summary.decoded,
        summary.skipped,
        summary.not_needed
    );
    summary
}

/// Whether `raw` is a finding of a fuzzed harness (not an oracle hit or a
/// runtime finding), whose testcase a C/C++ harness decodes.
fn is_fuzz_finding(raw: &Value) -> bool {
    raw.get("finding_kind")
        .and_then(Value::as_str)
        .is_none_or(|kind| kind == corpus::finding::finding_kind::FUZZ)
        && raw.get("oracle").is_none()
}

/// Whether `raw` is a crash a C/C++ sanitizer (or an undiagnosed fatal
/// signal, or a violated C++ contract) reported, which a backfill can reproduce.
fn is_sanitizer_crash(raw: &Value) -> bool {
    let kind_ok = raw
        .get("finding_kind")
        .and_then(Value::as_str)
        .is_none_or(|kind| kind == corpus::finding::finding_kind::FUZZ);
    let name = raw
        .pointer("/exception/name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let sanitizer_name = corpus::sanitizer::EXCEPTION_NAME_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
        || matches!(name, "FATAL_SIGNAL" | "CONTRACT_VIOLATION");
    kind_ok
        && sanitizer_name
        && raw.get("rule_id").and_then(Value::as_str).is_some()
        && raw.get("oracle").is_none()
}

fn backfill_finding(dir: &Path) -> Outcome {
    if !dir.join("testcase.bin").is_file()
        || (dir.join("sanitizer.log").exists() && dir.join("decoded.json").exists())
    {
        return Outcome::NotNeeded;
    }
    if crate::session_fuzz::is_session_finding(dir)
        || crate::collector_run::is_collector_finding(dir)
        || crate::transport_replay::is_transport_finding(dir)
        || crate::binary_fuzz::is_binary_finding(dir)
    {
        return Outcome::NotNeeded;
    }
    let path = dir.join("finding.json");
    let Some(mut raw) = std::fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
    else {
        return Outcome::Skipped(format!("cannot read {}", path.display()));
    };
    let needs_log = !dir.join("sanitizer.log").exists() && is_sanitizer_crash(&raw);
    let needs_arguments = !dir.join("decoded.json").exists() && is_fuzz_finding(&raw);
    if !needs_log && !needs_arguments {
        return Outcome::NotNeeded;
    }
    let harness = match crate::replay::recorded_harness_or(
        dir,
        "Restore the harness binary, or rebuild it with `bhf build <work-dir> --harness \
         <harness-id>`, and run the backfill again.",
    ) {
        Ok(harness) => harness,
        Err(_) if !needs_log => return Outcome::NotNeeded,
        Err(error) => return Outcome::Skipped(format!("no harness to replay against: {error}")),
    };
    let work = corpus::layout::work_dir_for_finding(dir);
    let work_dirs: Vec<&Path> = work.iter().map(PathBuf::as_path).collect();
    let detection = crate::protocol_detect::detect(&harness, &work_dirs);
    let input = if harness
        .file_name()
        .is_some_and(|name| name == "main_afl" || name == "main_afl.exe")
    {
        CInput::Stdin
    } else {
        match engine_for(detection.protocol) {
            HarnessEngine::CLibFuzzer | HarnessEngine::CAfl => CInput::ArgvFile,
            HarnessEngine::AdaStdin if !needs_log => return Outcome::NotNeeded,
            HarnessEngine::AdaStdin => {
                return Outcome::Skipped(format!(
                    "harness {} is not a C/C++ sanitizer harness ({})",
                    harness.display(),
                    detection.basis.describe()
                ))
            }
        }
    };
    // A cross-built harness runs under the emulator recorded beside it.
    let runner = match harness_runner_for(
        harness.clone(),
        None,
        Vec::new(),
        SandboxModeArg::Auto,
        None,
        false,
    ) {
        Ok(runner) => runner,
        Err(error) if needs_log => return Outcome::Skipped(error),
        Err(_) => return Outcome::NotNeeded,
    };
    let frames = if needs_log {
        match backfill_log(dir, &mut raw, &runner, input, &harness) {
            Ok(frames) => Some(frames),
            Err(reason) => return Outcome::Skipped(reason),
        }
    } else {
        None
    };
    let source_dirs =
        crate::replay::harness_source_dirs(Some(dir), &raw, &harness, Some(&detection));
    let arguments = (needs_arguments
        && crate::fuzz::harness_has_arg_trace(&harness)
        && !crate::replay::is_passthrough_harness(&source_dirs))
    .then(|| backfill_arguments(dir, &raw, &runner, input))
    .flatten();
    if frames.is_none() && arguments.is_none() {
        return Outcome::NotNeeded;
    }
    Outcome::Updated {
        frames,
        arguments,
        harness,
    }
}

/// Run the testcase once with the argument trace on and record the decoded
/// arguments in `decoded.json` and `finding.json`, as the fuzz loop does for
/// a new finding. The number of arguments recorded, or `None` when the run
/// traced none.
fn backfill_arguments(
    dir: &Path,
    raw: &Value,
    runner: &replay_min::HarnessRunner,
    input: CInput,
) -> Option<usize> {
    let testcase = dir.join("testcase.bin");
    let run = crate::replay::run_c_testcase_with_env(
        raw,
        runner,
        input,
        &testcase,
        REPLAY_TIMEOUT,
        &[(
            corpus::decoded_args::TRACE_ARGS_ENV.to_owned(),
            "1".to_owned(),
        )],
    )
    .ok()?;
    let stderr = String::from_utf8_lossy(&run.stderr);
    let traced = corpus::decoded_args::parse_arg_trace(&stderr);
    if traced.is_empty() {
        return None;
    }
    let count = traced.len();
    let bytes = std::fs::read(&testcase).ok()?;
    let outcome = corpus::decoded_args::TraceOutcome::Traced(traced);
    // The traced pointers are addresses in this run: its own report of the
    // same fault names the parameter where the heap moved between runs.
    let run_report = corpus::sanitizer::parse_sanitizer_report(&stderr);
    corpus::decoded_args::record_trace_of_run(dir, &bytes, &outcome, run_report.as_ref()).ok()?;
    // record_trace rewrote finding.json; note what it added.
    let path = dir.join("finding.json");
    let mut record: Value = std::fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())?;
    corpus::finding::append_history(&mut record, COMMAND, &["paths.decoded", "decoded_args"]);
    record["paths"]["decoded"] = json!("decoded.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&record).ok()?).ok()?;
    Some(count)
}

/// Replay the testcase and, when it is the recorded crash, write its
/// `sanitizer.log`, frames and access into the finding. The frames written,
/// or why nothing was.
fn backfill_log(
    dir: &Path,
    raw: &mut Value,
    runner: &replay_min::HarnessRunner,
    input: CInput,
    harness: &Path,
) -> Result<usize, String> {
    let path = dir.join("finding.json");
    let run = match run_c_testcase(
        raw,
        runner,
        input,
        &dir.join("testcase.bin"),
        REPLAY_TIMEOUT,
    ) {
        Ok(run) => run,
        Err(error) => return Err(format!("replay failed: {error}")),
    };
    let Some(report) = run.report_for(raw) else {
        return Err(format!(
            "the testcase no longer crashes harness {} ({})",
            harness.display(),
            if run.timed_out {
                "timed out".to_owned()
            } else {
                exit_text(&run)
            }
        ));
    };
    // Only a MATCH, as `bhf replay` decides it, is the recorded crash.
    let same_binary = crate::replay::recorded_build_matches(raw, harness);
    let comparison = crash_identity::compare_with(raw, &report, same_binary);
    match comparison.verdict() {
        crash_identity::Verdict::Match => {}
        crash_identity::Verdict::Mismatch => {
            return Err(format!(
                "harness {} now reports a different crash ({})",
                harness.display(),
                comparison.difference_lines().join("; ")
            ))
        }
        crash_identity::Verdict::Unverified => {
            return Err(unverified_reason(&comparison, &report, harness))
        }
    }
    if let Err(error) = corpus::finding::write_sanitizer_log(dir, &run.stderr) {
        return Err(format!("cannot write sanitizer.log: {error}"));
    }
    let fields = enrich(raw, &report, &path);
    corpus::finding::append_history(raw, COMMAND, &fields);
    let written = serde_json::to_vec_pretty(&*raw)
        .map_err(std::io::Error::other)
        .and_then(|bytes| std::fs::write(&path, bytes));
    if let Err(error) = written {
        let _ = std::fs::remove_file(dir.join("sanitizer.log"));
        return Err(format!("cannot update {}: {error}", path.display()));
    }
    Ok(report.stack.len())
}

/// Why an UNVERIFIED replay is not backfilled: what the comparison could not
/// check.
fn unverified_reason(
    comparison: &crash_identity::Comparison,
    report: &corpus::SanitizerReport,
    harness: &Path,
) -> String {
    let fields = comparison.not_compared_fields();
    let fields: Vec<&str> = fields.split(',').collect();
    // An unsymbolized report proves neither where the crash is nor gives the
    // frames the backfill is for.
    if fields.iter().any(|field| matches!(*field, "sink" | "site")) {
        return format!(
            "the replay against harness {} is unsymbolized, so it gives no frames and its \
             location cannot be checked; put llvm-symbolizer on PATH or set ASAN_SYMBOLIZER_PATH \
             and run the backfill again",
            harness.display()
        );
    }
    let build = match comparison.same_binary {
        Some(true) => String::new(),
        Some(false) => format!(
            " and harness {}'s sha256 differs from the recorded build",
            harness.display()
        ),
        None => format!(
            " and no build sha256 to check harness {} against",
            harness.display()
        ),
    };
    if fields.contains(&"pc") {
        if report.pc_offset.is_none() {
            return format!(
                "the finding records where it faulted as a pc offset, and the replay against \
                 harness {} printed none, so the replay cannot show it is the recorded crash; \
                 nothing was written",
                harness.display()
            );
        }
        return format!(
            "the finding records where it faulted as a pc offset in the recorded build{build}, \
             so the offsets were not compared and the replay cannot show it is the recorded \
             crash; nothing was written"
        );
    }
    format!(
        "the finding records no crash location (no frames, sink, site or pc){build}, so the \
         replay cannot show it is the recorded crash; nothing was written"
    )
}

fn exit_text(run: &crate::replay::CRun) -> String {
    match run.status.and_then(|status| status.code()) {
        Some(code) => format!("exit status {code}"),
        None => "no crash".to_owned(),
    }
}

/// Write the replayed report's crash frames and structured evidence into the
/// record, and refresh the actionability fields that depend on them. Returns
/// the fields it set.
fn enrich(raw: &mut Value, report: &corpus::SanitizerReport, path: &Path) -> Vec<&'static str> {
    let mut fields = vec!["paths.sanitizer_log"];
    raw["paths"]["sanitizer_log"] = json!("sanitizer.log");
    if !report.stack.is_empty() {
        raw["exception"]["stack"] = json!(report.stack);
        fields.push("exception.stack");
    }
    if let Some(location) = &report.location {
        if raw.pointer("/exception/location").is_none() {
            raw["exception"]["location"] = json!(location);
            fields.push("exception.location");
        }
    }
    if let Some(check) = &report.check {
        if raw.pointer("/exception/check").is_none() {
            raw["exception"]["check"] = json!(check);
            fields.push("exception.check");
        }
    }
    if let Some(access) = &report.access {
        if raw.pointer("/exception/access").is_none() {
            raw["exception"]["access"] = json!(access);
            fields.push("exception.access");
        }
    }
    // The sink, fix location, source and explanation were derived from the
    // frames the finding lacked; recompute them from the new ones.
    if let Some(actionability) = raw.get_mut("actionability").and_then(Value::as_object_mut) {
        for key in ["sink", "fix_location", "source", "explanation"] {
            actionability.remove(key);
        }
    }
    raw["actionability"] =
        actionability::value_for_finding(actionability::RunMode::Reporting, raw, Some(path));
    fields.push("actionability");
    fields
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_sanitizer_crashes_are_backfilled() {
        let asan =
            json!({"rule_id": "BHF-201", "exception": {"name": "ASAN_HEAP_BUFFER_OVERFLOW"}});
        assert!(is_sanitizer_crash(&asan));
        let fatal = json!({"rule_id": "BHF-210", "finding_kind": "fuzz", "exception": {"name": "FATAL_SIGNAL"}});
        assert!(is_sanitizer_crash(&fatal));
        let contract = json!({"rule_id": "BHF-415", "exception": {"name": "CONTRACT_VIOLATION"}});
        assert!(is_sanitizer_crash(&contract));
        let ada = json!({"rule_id": "BHF-101", "exception": {"name": "CONSTRAINT_ERROR"}});
        assert!(!is_sanitizer_crash(&ada));
        let oracle = json!({"rule_id": "BHF-405", "oracle": {}, "exception": {"name": "ASAN_X"}});
        assert!(!is_sanitizer_crash(&oracle));
        let runtime = json!({"rule_id": "BHF-201", "finding_kind": "runtime", "exception": {"name": "ASAN_X"}});
        assert!(!is_sanitizer_crash(&runtime));
    }

    /// The reason an UNVERIFIED replay is not backfilled names what could
    /// not be compared and why.
    #[test]
    fn an_unverified_replay_is_skipped_with_what_was_not_compared() {
        let harness = Path::new("/w/build/H-1/main");
        let signal = |pc_offset: Option<u64>| corpus::SanitizerReport {
            kind: "fatal-signal".to_owned(),
            rule_id: "BHF-210",
            message: "harness crashed with SIGSEGV and no sanitizer report".to_owned(),
            check: Some("SIGSEGV".to_owned()),
            pc_offset,
            ..Default::default()
        };
        let reason = |raw: &Value, report: &corpus::SanitizerReport, same: Option<bool>| {
            let comparison = crash_identity::compare_with(raw, report, same);
            assert_eq!(
                comparison.verdict(),
                crash_identity::Verdict::Unverified,
                "{comparison:?}"
            );
            unverified_reason(&comparison, report, harness)
        };
        let located_nowhere = json!({
            "rule_id": "BHF-210",
            "exception": {"name": "FATAL_SIGNAL", "signal": "SIGSEGV", "stack": []},
        });
        let text = reason(&located_nowhere, &signal(None), None);
        assert!(text.contains("records no crash location"), "{text}");
        assert!(
            text.contains("no build sha256 to check harness /w/build/H-1/main against"),
            "{text}"
        );
        let text = reason(&located_nowhere, &signal(None), Some(false));
        assert!(
            text.contains("harness /w/build/H-1/main's sha256 differs from the recorded build"),
            "{text}"
        );

        let at_pc = json!({
            "rule_id": "BHF-210",
            "exception": {"name": "FATAL_SIGNAL", "signal": "SIGSEGV", "pc_offset": "0x1b3c"},
        });
        let text = reason(&at_pc, &signal(Some(0x2a10)), Some(false));
        assert!(text.contains("pc offset in the recorded build"), "{text}");
        assert!(text.contains("sha256 differs"), "{text}");
        assert!(!text.contains("unsymbolized"), "{text}");
        let text = reason(&at_pc, &signal(None), Some(true));
        assert!(text.contains("printed none"), "{text}");

        let at_sink = json!({
            "rule_id": "BHF-201",
            "exception": {"name": "ASAN_HEAP_BUFFER_OVERFLOW", "stack": [
                {"function": "Widget::copy_at(char const*)", "file": "/src/widget/widget.cc", "line": 12},
            ]},
        });
        let unsymbolized = corpus::parse_sanitizer_report(
            "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1 at pc 0x1 bp 0x2 sp 0x3\n\
             WRITE of size 1 at 0x1 thread T0\n\
             \x20   #0 0x4f5a2b  (/w/build/H-1/main+0x4f5a2b)\n",
        )
        .unwrap();
        let text = reason(&at_sink, &unsymbolized, None);
        assert!(text.contains("unsymbolized"), "{text}");
    }

    /// A finding recorded without frames gains them, its location and access,
    /// and a sink naming the function, without losing its other evidence.
    #[test]
    fn enrich_adds_frames_evidence_and_a_named_sink() {
        let report = corpus::parse_sanitizer_report(
            "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000031 at pc 0x1 bp 0x2 sp 0x3\n\
             WRITE of size 1 at 0x602000000031 thread T0\n\
             \x20   #0 0x1 in Widget::copy_at(char const*) /src/widget/widget.cc:12:5\n\
             \n\
             0x602000000031 is located 0 bytes after 1-byte region [0x602000000030,0x602000000031)\n\
             SUMMARY: AddressSanitizer: heap-buffer-overflow /src/widget/widget.cc:12:5 in Widget::copy_at\n",
        )
        .unwrap();
        let mut raw = json!({
            "rule_id": "BHF-201",
            "exception": {"name": "ASAN_HEAP_BUFFER_OVERFLOW", "stack": []},
            "actionability": {"mode": "reporting", "verdict": "unknown", "impact": "high",
                "confidence": "low", "prosthetics": {"used": false},
                "sink": {"function": ""}},
            "paths": {"testcase": "testcase.bin"},
        });
        let fields = enrich(&mut raw, &report, Path::new("finding.json"));
        assert_eq!(
            fields,
            [
                "paths.sanitizer_log",
                "exception.stack",
                "exception.location",
                "exception.access",
                "actionability"
            ]
        );
        assert_eq!(raw["paths"]["testcase"], "testcase.bin");
        assert_eq!(
            raw["exception"]["stack"][0]["function"],
            "Widget::copy_at(char const*)"
        );
        assert_eq!(raw["actionability"]["sink"]["function"], "Widget::copy_at");
        assert_eq!(raw["actionability"]["verdict"], "unknown", "verdict kept");
    }
}
