// SPDX-License-Identifier: Apache-2.0

//! Fuzz-driven capability profiling — what can attacker input make the program DO?
//!
//! Crash-only fuzzers report where the program *breaks*. bhf's runtrace shim
//! also records what the program *does*: every process exec, filesystem open,
//! network connect, dlopen, and format-string call, with byte-origin taint (#422).
//! This pass turns that stream into a security signal by DIFFING two populations:
//! a set of baseline (empty / unstructured) inputs vs the coverage-guided corpus.
//! A capability the target exercises ONLY once structured input drives its parser
//! deep enough — but never on baseline input — is INPUT-TRIGGERED attack surface
//! (CWE-668, and per-kind CWE-77 exec / CWE-22 path / CWE-134 format): a map of the
//! sphere-of-control an attacker who owns the input can reach, which no crash-only
//! fuzzer produces.
//!
//! Post-campaign and best-effort: it replays each population through the harness's
//! `main` under the shim (fresh process each, so the runtrace log is per-input),
//! folds events into `(kind, operand)` capability sets, and emits ONE clustered
//! BHF-668 finding per `(harness, kind)` whose input-triggered operand set is
//! non-empty, plus an `auto/capabilities.json` profile. Native lanes (C/C++/Rust)
//! only — the interpreted/JVM lanes run without the shim. A missing shim, an empty
//! corpus, or a non-native harness all skip cleanly.

use crate::auto::runtrace::{self, RuntraceEvent};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::cell::LazyCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::auto::replays::{Replayed, Target};
use crate::auto::sanitizer_replay::ReplayBounds;
use crate::auto::shim_path;
use crate::command_output::CutOff;

/// Cap corpus replays per harness so a huge queue can't stall the run.
const MAX_CORPUS: usize = 400;
const PROFILE_BUDGET: Duration = Duration::from_secs(30);

/// The `LD_PRELOAD` that loads the runtrace shim into a replay. `None` without a
/// shim: there is no runtrace then, and nothing to profile.
pub(crate) fn shim_preload() -> Option<String> {
    let shim = shim_path::locate()?;
    let inherited = std::env::var("LD_PRELOAD").ok();
    Some(shim_path::ld_preload_value_with(
        &shim,
        inherited.as_deref(),
    ))
}

/// Write `auto/capabilities.json` and a BHF-668 finding per target and kind of
/// input-triggered capability. Returns the number of findings written.
pub fn write_findings(work_dir: &Path, replayed: &Replayed) -> usize {
    // #22: the runtrace event carries no call-site location, so a capability
    // finding would take the fuzz target's DECLARATION line (from result.json).
    // Run bhf's own static analyzer over the candidate sources once so each finding
    // can adopt the real call line the analyzer resolves for the same function +
    // sink class (the sink surfaces at runtime only as a line-less oracle hit).
    let static_sinks = LazyCell::new(|| scan_candidate_sinks(work_dir));
    let mut numbers = replayed.numbers(work_dir, "F-CAP-");
    let mut profiles = Vec::new();
    let mut written = 0;
    for (target, seen) in replayed.targets() {
        let Some(profile) = &seen.capabilities else {
            continue;
        };
        profiles.push(&profile.json);
        let site = FindingSite {
            hdir: &target.dir,
            harness_id: &target.harness_id,
            bin: &profile.bin,
        };
        for triggered in &profile.triggered {
            let id = numbers.next_id();
            written += usize::from(write_capability_finding(
                work_dir,
                &id,
                &site,
                triggered,
                &static_sinks,
            ));
        }
    }
    if !profiles.is_empty() {
        write_profiles(work_dir, replayed, &profiles);
    }
    written
}

/// Write `profiles` to `auto/capabilities.json`, beside those an earlier run
/// made of the harnesses that this one did not replay.
fn write_profiles(work_dir: &Path, replayed: &Replayed, profiles: &[&Value]) {
    let path = work_dir.join("auto/capabilities.json");
    let earlier: Value = std::fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    let kept = earlier["harnesses"].as_array().into_iter().flatten();
    let kept = kept.filter(|profile| {
        let harness_id = profile["harness_id"].as_str();
        harness_id.is_some_and(|harness_id| replayed.keeps_records_of(work_dir, harness_id))
    });
    let harnesses: Vec<&Value> = profiles.iter().copied().chain(kept).collect();
    let out = json!({ "schema": "bhf.capabilities/v1", "harnesses": harnesses });
    let bytes = serde_json::to_vec_pretty(&out).unwrap_or_default();
    let _ = crate::auto::report::atomic_write(&path, &bytes);
}

/// A capability: an OS action keyed by kind + normalized operand.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Capability {
    kind: &'static str,
    operand: String,
    /// Any input byte offset that flowed into the operand (path taint / controlled
    /// format), when the shim recorded it.
    tainted: bool,
}

/// What a target's corpus made it do.
pub(crate) struct Profile {
    /// The target's entry of `auto/capabilities.json`.
    json: Value,
    /// The `main` that ran the corpus, which `bhf replay` runs.
    bin: PathBuf,
    triggered: Vec<Triggered>,
}

/// The capabilities of one kind that the corpus reached and no baseline input
/// did.
struct Triggered {
    kind: &'static str,
    capabilities: Vec<Capability>,
    /// The queue entry that reached the most of them, with the operands it
    /// reached.
    testcase: Option<(PathBuf, Vec<String>)>,
}

/// Profile what a native target's corpus makes it do, with the runtrace shim
/// that `ld_preload` names. An input whose run is cut off is left out, and `bounds`
/// told.
pub(crate) fn profile(target: &Target, ld_preload: &str, bounds: &ReplayBounds) -> Option<Profile> {
    let Target {
        harness_id,
        dir: hdir,
        ..
    } = target;
    let bin = crate::auto::layout::harness_exe(hdir, "main");
    if !bin.is_file() || !is_native_harness(hdir, harness_id) {
        return None;
    }
    let deadline = Instant::now() + PROFILE_BUDGET;
    let capabilities_of = |input: &Path| {
        let (caps, cut_off) = replay(&bin, input, ld_preload, hdir)?;
        if let Some(cut_off) = cut_off {
            bounds.note_cut_off("capabilities", harness_id, cut_off);
        }
        Some((caps, cut_off.is_none()))
    };
    // Baseline: empty + deterministic unstructured buffers (no magic-gate structure).
    let baseline = baseline_inputs();
    let mut baseline_caps: BTreeSet<Capability> = BTreeSet::new();
    let scratch = hdir.join("cap_scratch");
    let _ = std::fs::create_dir_all(&scratch);
    for (i, input) in baseline.iter().enumerate() {
        if Instant::now() >= deadline {
            let _ = std::fs::remove_dir_all(&scratch);
            return None;
        }
        let path = scratch.join(format!("base_{i}.bin"));
        if std::fs::write(&path, input).is_err() {
            continue;
        }
        // Without all of it, what any input does would be put down to the corpus.
        let Some((caps, true)) = capabilities_of(&path) else {
            let _ = std::fs::remove_dir_all(&scratch);
            return None;
        };
        baseline_caps.extend(caps);
    }

    // Fuzz population: the coverage-guided corpus queue, with what each
    // entry reached, so a finding can ship one that reaches its capability.
    let mut fuzz_caps: BTreeSet<Capability> = BTreeSet::new();
    let mut reached: Vec<(PathBuf, BTreeSet<Capability>)> = Vec::new();
    for input in target.inputs().into_iter().take(MAX_CORPUS) {
        if Instant::now() >= deadline {
            break;
        }
        let Some((caps, completed)) = capabilities_of(&input) else {
            let _ = std::fs::remove_dir_all(&scratch);
            return None;
        };
        if completed {
            fuzz_caps.extend(caps.iter().cloned());
            reached.push((input, caps));
        }
    }
    let _ = std::fs::remove_dir_all(&scratch);

    // Input-triggered = exercised by the corpus, never by any baseline input.
    let baseline_keys: BTreeSet<(&str, &str)> = baseline_caps
        .iter()
        .map(|c| (c.kind, c.operand.as_str()))
        .collect();
    let input_triggered: Vec<&Capability> = fuzz_caps
        .iter()
        .filter(|c| !baseline_keys.contains(&(c.kind, c.operand.as_str())))
        .collect();

    let json = json!({
        "harness_id": harness_id,
        "baseline_inputs": baseline.len(),
        "corpus_inputs": reached.len(),
        "baseline_capabilities": baseline_caps.iter().map(cap_json).collect::<Vec<_>>(),
        "input_triggered_capabilities": input_triggered.iter().map(|c| cap_json(c)).collect::<Vec<_>>(),
    });

    // Group the input-triggered capabilities by kind: one finding per kind.
    let mut by_kind: BTreeMap<&'static str, Vec<Capability>> = BTreeMap::new();
    for cap in input_triggered {
        by_kind.entry(cap.kind).or_default().push(cap.clone());
    }
    let triggered = by_kind
        .into_iter()
        .filter(|(kind, _)| kind_is_reportable(kind))
        .map(|(kind, capabilities)| Triggered {
            kind,
            testcase: representative_input(&reached, &capabilities),
            capabilities,
        })
        .collect();
    Some(Profile {
        json,
        bin,
        triggered,
    })
}

/// The corpus entry that reached the most of `caps` (the first, on a tie), with
/// the operands of `caps` it reached: the testcase a capability finding ships.
fn representative_input(
    reached: &[(PathBuf, BTreeSet<Capability>)],
    caps: &[Capability],
) -> Option<(PathBuf, Vec<String>)> {
    let mut best: Option<(&Path, Vec<String>)> = None;
    for (input, input_caps) in reached {
        let operands: Vec<String> = caps
            .iter()
            .filter(|cap| input_caps.contains(cap))
            .map(|cap| cap.operand.clone())
            .collect();
        if operands.len() > best.as_ref().map_or(0, |(_, best)| best.len()) {
            best = Some((input, operands));
        }
    }
    best.map(|(input, operands)| (input.to_path_buf(), operands))
}

/// The operands of capability `kind` that a run of the harness on `input`
/// reached, from that run's runtrace: what `bhf replay` compares with the
/// operands a capability finding's testcase reached.
pub(crate) fn operands_reached(
    events: &[RuntraceEvent],
    input: &Path,
    kind: &str,
) -> BTreeSet<String> {
    let mut caps = BTreeSet::new();
    fold_capabilities(events, input, &mut caps);
    caps.into_iter()
        .filter(|cap| cap.kind == kind)
        .map(|cap| cap.operand)
        .collect()
}

/// What the harness does on `input` under the shim, by its runtrace, and what cut
/// the run off, if anything did. `None` when it did not run.
fn replay(
    bin: &Path,
    input: &Path,
    ld_preload: &str,
    hdir: &Path,
) -> Option<(BTreeSet<Capability>, Option<CutOff>)> {
    let log = hdir.join("cap_runtrace.jsonl");
    let _ = std::fs::write(&log, "");
    let mut command = replay_command(bin);
    command
        .arg(input)
        .env("LD_PRELOAD", ld_preload)
        .env("BHF_RUNTRACE_LOG", &log)
        .env("BHF_RUNTRACE_MODE", "reporting")
        // Don't let a crashing corpus input abort the profiling replay noisily; ASan
        // still records what ran before the fault. `symbolize=0` is load-bearing: the
        // coverage-instrumented `main` otherwise HANGS in the ASan crash symbolizer
        // (run without the shim's symbolizer scoping in this post-hoc replay), which
        // would wedge the whole capability pass on the first crashing input.
        .env("ASAN_OPTIONS", "abort_on_error=0:exitcode=0:symbolize=0");
    let ran = crate::command_output::bounded_replay_output(
        &mut command,
        std::time::Duration::from_secs(15),
    );
    let mut events = runtrace::parse_log(&log).unwrap_or_default();
    runtrace::dedupe_in_place(&mut events);
    let _ = std::fs::remove_file(&log);
    let mut caps = BTreeSet::new();
    fold_capabilities(&events, input, &mut caps);
    ran.ok().map(|(_, cut_off)| (caps, cut_off))
}

/// Add the capabilities `events` show for a replay of `input` to `caps`. The
/// driver opening `input` itself (its `fopen`, which the shim records) is
/// bhf's own file access, not the target's: a corpus file's path differs for
/// every input, so it would read as an input-triggered path.
fn fold_capabilities(events: &[RuntraceEvent], input: &Path, caps: &mut BTreeSet<Capability>) {
    let input = input.to_string_lossy();
    for ev in events {
        let is_input = matches!(
            ev,
            RuntraceEvent::FileOpened { path, .. }
                | RuntraceEvent::FileMissing { path, .. }
                | RuntraceEvent::PathChecked { path, .. }
                if *path == *input
        );
        if is_input {
            continue;
        }
        if let Some(cap) = classify(ev) {
            caps.insert(cap);
        }
    }
}

/// Build the replay command, killed after 10 s
/// ([`crate::command_output::killed_after`]) where a coreutils `timeout` runs
/// and at the 15 s bound of [`crate::command_output::bounded_replay_output`]
/// everywhere, so a pathological corpus input can never wedge the profiling
/// pass.
fn replay_command(bin: &Path) -> Command {
    crate::command_output::killed_after(bin, 10)
}

/// Map a runtrace event to a security-relevant capability, or `None` for noise.
fn classify(ev: &RuntraceEvent) -> Option<Capability> {
    let cap = match ev {
        RuntraceEvent::CommandExecuted { command, .. } => Capability {
            kind: "process-exec",
            operand: command.clone(),
            tainted: false,
        },
        RuntraceEvent::FileOpened {
            path, taint_offset, ..
        }
        | RuntraceEvent::FileMissing {
            path, taint_offset, ..
        } => {
            if runtrace::is_bhf_owned_resource(path) {
                return None;
            }
            Capability {
                kind: "filesystem-path",
                operand: path.clone(),
                tainted: taint_offset.is_some(),
            }
        }
        RuntraceEvent::PathChecked { path, .. } => {
            if runtrace::is_bhf_owned_resource(path) {
                return None;
            }
            Capability {
                kind: "filesystem-path",
                operand: path.clone(),
                tainted: false,
            }
        }
        RuntraceEvent::FileDeleted { path, .. } => {
            if runtrace::is_bhf_owned_resource(path) {
                return None;
            }
            Capability {
                kind: "filesystem-delete",
                operand: path.clone(),
                tainted: false,
            }
        }
        RuntraceEvent::NetworkUnreachable { address, .. } => Capability {
            kind: "network-connect",
            operand: address.clone(),
            tainted: false,
        },
        RuntraceEvent::DlopenFailed { library } => Capability {
            kind: "dynamic-load",
            operand: library.clone(),
            tainted: false,
        },
        RuntraceEvent::FormatString {
            format, controlled, ..
        } => Capability {
            kind: "format-string",
            operand: format.clone(),
            tainted: *controlled,
        },
        RuntraceEvent::InsecureTempFile { path, .. } => {
            if runtrace::is_bhf_owned_resource(path) {
                return None;
            }
            Capability {
                kind: "insecure-temp",
                operand: path.clone(),
                tainted: false,
            }
        }
        RuntraceEvent::EnvVarAccess { name, .. } | RuntraceEvent::EnvVarMissing { name, .. } => {
            Capability {
                kind: "env-read",
                operand: name.clone(),
                tainted: false,
            }
        }
        _ => return None,
    };
    Some(cap)
}

/// Whether a capability kind is worth a finding (high-signal attack surface). The
/// full set — including `env-read` — is always recorded in the JSON profile.
fn kind_is_reportable(kind: &str) -> bool {
    matches!(
        kind,
        "process-exec"
            | "filesystem-path"
            | "filesystem-delete"
            | "network-connect"
            | "dynamic-load"
            | "format-string"
            | "insecure-temp"
            | "env-read"
    )
}

/// The most-specific CWE for a capability kind.
fn cwe_for(kind: &str) -> &'static str {
    match kind {
        "process-exec" => "CWE-77",
        "filesystem-path" | "filesystem-delete" => "CWE-22",
        "network-connect" => "CWE-668",
        "dynamic-load" => "CWE-114",
        "format-string" => "CWE-134",
        "insecure-temp" => "CWE-377",
        _ => "CWE-668",
    }
}

fn human_kind(kind: &str) -> &'static str {
    match kind {
        "process-exec" => "execute a process",
        "filesystem-path" => "open a filesystem path",
        "filesystem-delete" => "delete a file",
        "network-connect" => "open a network connection",
        "dynamic-load" => "dynamically load a library",
        "format-string" => "evaluate a format string",
        "insecure-temp" => "create an insecure temp file",
        "env-read" => "read an environment variable",
        _ => "exercise an OS capability",
    }
}

/// The harness a capability finding is filed against.
struct FindingSite<'a> {
    hdir: &'a Path,
    harness_id: &'a str,
    /// The `main` that ran the corpus, which `bhf replay` runs.
    bin: &'a Path,
}

/// Write one clustered BHF-668 finding for a `(harness, kind)` with a non-empty
/// input-triggered operand set. Deliberately carries NO `actionability.sink` so the
/// fuzz-confirmation join does not index it as a crash site. The testcase is
/// saved as the finding's `testcase.bin`, so `bhf replay` can show the
/// capability again.
fn write_capability_finding(
    work: &Path,
    id: &str,
    site: &FindingSite<'_>,
    triggered: &Triggered,
    static_sinks: &[StaticSink],
) -> bool {
    let FindingSite {
        hdir,
        harness_id,
        bin,
    } = *site;
    let Triggered {
        kind,
        capabilities: caps,
        testcase,
    } = triggered;
    let dir = corpus::layout::finding_dir(work, id);
    if std::fs::create_dir_all(&dir).is_err() {
        return false;
    }
    let (name, source_path, decl_line) = candidate_site(hdir);
    // #22: `decl_line` is the fuzz target function's DECLARATION line (from
    // result.json), not the sink call site the shim intercepted. Adopt the real
    // call line bhf's own static scan flagged for the same function + sink class
    // when it exists, so the finding lands on the call site and merges with the
    // SAST row for it; keep the enclosing function name in the sink location.
    let basename = Path::new(&source_path)
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let (line, function) = resolve_call_site(static_sinks, &basename, &name, kind, decl_line)
        .unwrap_or((decl_line, name.clone()));
    let source_value = if function.trim().is_empty() {
        format!("{source_path}:{line}")
    } else {
        format!("{source_path}:{line}:{function}")
    };
    let cwe = cwe_for(kind);
    let tainted = caps.iter().any(|c| c.tainted);
    let mut operands: Vec<String> = caps.iter().map(|c| c.operand.clone()).collect();
    operands.sort();
    operands.dedup();
    let examples: Vec<String> = operands.iter().take(8).cloned().collect();
    let cluster_key_full = hex(&Sha256::digest(
        format!("BHF-668:{harness_id}:{kind}").as_bytes(),
    ));
    let taint_note = if tainted {
        " At least one operand is directly controlled by an input byte (byte-origin taint)."
    } else {
        ""
    };
    let message = format!(
        "Attacker input can make {name} {} — this capability is exercised by the fuzz corpus but by no baseline input, so it is input-triggered attack surface.{taint_note}",
        human_kind(kind)
    );
    let mut record = json!({
        "id": id,
        "rule_id": "BHF-668",
        "classification": "capability",
        "severity": if tainted { "high" } else { "medium" },
        "harness_id": harness_id,
        "cluster_key_full": cluster_key_full,
        "target": { "name": name, "source_path": source_path, "line": line },
        "exception": { "name": "INPUT_TRIGGERED_CAPABILITY", "message": message },
        "capability": {
            "kind": kind,
            "input_triggered": true,
            "input_controlled": tainted,
            "operand_count": operands.len(),
            "examples": examples,
        },
        "oracle": { "evidence": [ { "key": "source", "value": source_value } ] },
        "analysis": { "engine": "bhf.dynamic.capability.diff" },
        "actionability": {
            "cwe": [cwe],
            "verdict": "likely_reachable",
            "confidence": if tainted { "high" } else { "medium" }
        },
    });
    // The finding folds what the whole corpus reached; its testcase is one
    // queue entry, whose descent it carries.
    let lineage = match testcase {
        Some((input, _)) => {
            crate::fuzz_lineage::ReplayedQueue::open(work, harness_id)
                .entry(input)
                .lineage
        }
        None => corpus::lineage::FindingLineage::unknown(
            "the capability profile folds the operands the whole corpus reached into one \
             finding, so no single queue entry is its input",
        ),
    };
    crate::fuzz_lineage::insert(&mut record, &lineage);
    record["fixture_path"] = json!(corpus::finding::stored_fixture_path(
        work,
        &bin.display().to_string()
    ));
    if let Some(format) = crate::fuzz::harness_format_for(bin, work, harness_id) {
        record["harness_format_version"] = json!(format.version);
    }
    let mut paths = serde_json::Map::new();
    paths.insert("finding".to_owned(), json!("finding.json"));
    if let Some((input, operands)) = testcase {
        if std::fs::copy(input, dir.join("testcase.bin")).is_ok() {
            paths.insert("testcase".to_owned(), json!("testcase.bin"));
            record["capability"]["testcase_operands"] = json!(operands);
        }
    }
    record["paths"] = Value::Object(paths);
    corpus::finding::stamp_v1(&mut record, corpus::finding::finding_kind::RUNTIME);
    std::fs::write(
        dir.join("finding.json"),
        serde_json::to_vec_pretty(&record).unwrap_or_default(),
    )
    .is_ok()
}

/// The `(name, source_path, line)` of the harness's candidate, from `result.json`.
fn candidate_site(hdir: &Path) -> (String, String, u64) {
    let default = (
        hdir.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("target")
            .to_owned(),
        String::new(),
        0,
    );
    let Some(raw) = read_json(&hdir.join("result.json")) else {
        return default;
    };
    let name = raw
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or(&default.0)
        .to_owned();
    let source_path = raw
        .get("source_path")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    let line = raw.get("line").and_then(|v| v.as_u64()).unwrap_or(0);
    (name, source_path, line)
}

/// A sink bhf's own static scan already flagged. A capability finding borrows its
/// line so it reports the call site, not the fuzz target's declaration line (#22).
#[derive(Debug, Clone)]
struct StaticSink {
    /// Lowercased basename of the flagged source file.
    basename: String,
    /// Enclosing function the analyzer resolved (empty when it recorded only
    /// `file:line`).
    function: String,
    /// The finding's CWE (e.g. `CWE-78`), matched against the capability kind's
    /// class via [`cwe_family_for_kind`].
    cwe: String,
    /// The flagged sink's source line — the call site.
    line: u64,
}

/// Build the sink index by running bhf's static analyzer over each distinct
/// native-candidate source file (#22). The runtrace shim records no call-site
/// location, and at runtime the sink surfaces only as a line-less oracle hit, so the
/// analyzer — which resolves `system(...)` / `open(...)` / … to its call line and
/// enclosing function — is the reliable source of the real line. Best-effort: a
/// scan error contributes nothing, and the caller then keeps the declaration line,
/// so this is purely additive. Bounded by the (few) native candidate files; one
/// `scan()` per file, which returns its report without writing any output.
fn scan_candidate_sinks(work_dir: &Path) -> Vec<StaticSink> {
    let Ok(harnesses) = std::fs::read_dir(work_dir.join("harnesses")) else {
        return Vec::new();
    };
    // Distinct native-candidate sources (one scan per file, not per harness).
    let mut sources: BTreeSet<PathBuf> = BTreeSet::new();
    for entry in harnesses.flatten() {
        let hdir = entry.path();
        let harness_id = hdir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if !is_native_harness(&hdir, harness_id) {
            continue;
        }
        if let Some(raw) = read_json(&hdir.join("result.json")) {
            if let Some(src) = raw.get("source_path").and_then(Value::as_str) {
                let path = PathBuf::from(src);
                if path.is_file() {
                    sources.insert(path);
                }
            }
        }
    }
    let mut sinks = Vec::new();
    for source in sources {
        collect_sinks_from(&source, &mut sinks);
    }
    sinks
}

/// Scan one source file with the static analyzer and append its sinks. `scan()`
/// reads `root` and returns the report without writing, so `out_dir` is inert here.
fn collect_sinks_from(source: &Path, out: &mut Vec<StaticSink>) {
    let options = static_analysis::StaticScanOptions {
        root: source.to_path_buf(),
        out_dir: source
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf(),
        suppressions_path: None,
        baseline_path: None,
        policy_path: None,
        enabled_rules: BTreeSet::new(),
        disabled_rules: BTreeSet::new(),
        emit_sarif: false,
    };
    let Ok(report) = static_analysis::scan(&options) else {
        return;
    };
    for f in report.findings {
        let Some(basename) = Path::new(&f.location.path)
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_ascii_lowercase)
        else {
            continue;
        };
        out.push(StaticSink {
            basename,
            function: f.analysis.enclosing_function.unwrap_or_default(),
            cwe: f.cwe,
            line: u64::from(f.location.line),
        });
    }
}

/// The CWE identifiers a static sink may carry to be treated as the same defect
/// class as a capability `kind`. A capability's per-kind CWE (see [`cwe_for`]) and
/// the static rule's CWE differ — process exec is CWE-77 as a capability but the
/// static command-injection rules (BHF-304/404) report CWE-78 — so match on the
/// class, not the exact id. An empty slice disables relocation for that kind.
fn cwe_family_for_kind(kind: &str) -> &'static [&'static str] {
    match kind {
        "process-exec" => &["CWE-77", "CWE-78"],
        "filesystem-path" => &["CWE-22", "CWE-73", "CWE-59"],
        "filesystem-delete" => &["CWE-22", "CWE-73"],
        "network-connect" => &["CWE-668", "CWE-918"],
        "dynamic-load" => &["CWE-114", "CWE-427"],
        "format-string" => &["CWE-134"],
        "insecure-temp" => &["CWE-377", "CWE-59"],
        _ => &[],
    }
}

/// Relocate a capability finding onto its real call site (#22). Returns
/// `(call_line, enclosing_function)` of the matching static sink, or `None` when
/// there is no confident match (the caller then keeps the declaration line). A
/// match requires the same file basename and a CWE in the kind's class, plus either
/// the same enclosing function as the fuzzed candidate or — when the static scan
/// did not resolve a function — a call at or below the declaration line. Ties break
/// to the lowest line for determinism.
fn resolve_call_site(
    sinks: &[StaticSink],
    basename: &str,
    candidate_fn: &str,
    kind: &str,
    decl_line: u64,
) -> Option<(u64, String)> {
    let family = cwe_family_for_kind(kind);
    if family.is_empty() || basename.is_empty() {
        return None;
    }
    sinks
        .iter()
        .filter(|s| s.basename == basename && family.contains(&s.cwe.as_str()))
        .filter(|s| {
            if s.function.is_empty() {
                // Function unresolved: a call at or below the declaration line.
                s.line >= decl_line
            } else {
                // Same enclosing function as the fuzzed candidate.
                !candidate_fn.is_empty() && s.function == candidate_fn
            }
        })
        .min_by_key(|s| s.line)
        .map(|s| {
            let function = if s.function.is_empty() {
                candidate_fn.to_owned()
            } else {
                s.function.clone()
            };
            (s.line, function)
        })
}

/// Native lanes carry the runtrace shim; the JVM lane and interpreted lanes do not.
/// The harness id prefix encodes the lane (`H-C` C, `H-X` C++, `H-R` Rust).
fn is_native_harness(hdir: &Path, harness_id: &str) -> bool {
    if !(harness_id.starts_with("H-C")
        || harness_id.starts_with("H-X")
        || harness_id.starts_with("H-R"))
    {
        return false;
    }
    // A JVM launcher script masquerades as `main`; never a native ELF.
    !std::fs::read_to_string(hdir.join("main"))
        .map(|s| s.contains("BHF_JVM_LAUNCHER"))
        .unwrap_or(false)
}

/// Deterministic baseline inputs: empty, all-zero, all-one, and a couple of
/// fixed-pattern buffers at several sizes. Deliberately unstructured so a magic /
/// length gate is NOT satisfied by chance.
fn baseline_inputs() -> Vec<Vec<u8>> {
    let mut out = vec![Vec::new()];
    for &size in &[1usize, 4, 16, 64, 256] {
        out.push(vec![0x00; size]);
        out.push(vec![0xff; size]);
        out.push(
            (0..size)
                .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
                .collect(),
        );
    }
    out
}

fn cap_json(c: &Capability) -> serde_json::Value {
    json!({ "kind": c.kind, "operand": c.operand, "input_controlled": c.tainted })
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn read_json(path: &Path) -> Option<serde_json::Value> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The profile of a harness that this run did not replay is still the last
    /// there is of it. Nothing is known of one that is no longer there.
    #[test]
    fn the_profiles_of_harnesses_that_were_left_out_are_kept() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path();
        for id in ["H-1", "H-2"] {
            std::fs::create_dir_all(Target::new(work, id).dir).unwrap();
        }
        let profile = |id: &str, run: usize| json!({ "harness_id": id, "corpus_inputs": run });
        let write = |replayed: &[&str], run: usize| {
            let profiles: Vec<Value> = replayed.iter().map(|id| profile(id, run)).collect();
            let targets = replayed.iter().map(|id| Target::new(work, id)).collect();
            let profiles: Vec<&Value> = profiles.iter().collect();
            write_profiles(work, &Replayed::of(targets), &profiles);
            let path = work.join("auto/capabilities.json");
            let written: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            assert_eq!(written["schema"], "bhf.capabilities/v1");
            written["harnesses"].clone()
        };
        let first = write(&["H-1", "H-2", "H-gone"], 1);
        assert_eq!(first.as_array().unwrap().len(), 3);
        assert_eq!(
            write(&["H-2"], 2),
            json!([profile("H-2", 2), profile("H-1", 1)])
        );
    }

    #[test]
    fn classify_maps_exec_and_taints_path() {
        let exec = classify(&RuntraceEvent::CommandExecuted {
            api: "system".into(),
            command: "/bin/sh -c ls".into(),
            taint_offset: None,
        })
        .unwrap();
        assert_eq!(exec.kind, "process-exec");
        assert_eq!(cwe_for(exec.kind), "CWE-77");

        let open = classify(&RuntraceEvent::FileOpened {
            syscall: "open".into(),
            fd: 3,
            path: "/tmp/../etc/passwd".into(),
            taint_offset: Some(2),
        })
        .unwrap();
        assert_eq!(open.kind, "filesystem-path");
        assert!(open.tainted);
        assert_eq!(cwe_for(open.kind), "CWE-22");
    }

    #[test]
    fn classify_ignores_harness_owned_tempfile_actions() {
        let opened = RuntraceEvent::FileOpened {
            syscall: "open".into(),
            fd: 3,
            path: "/tmp/bhf_inAbC123".into(),
            taint_offset: None,
        };
        let deleted = RuntraceEvent::FileDeleted {
            syscall: "unlink".into(),
            path: "/tmp/bhf_inAbC123".into(),
        };
        assert_eq!(classify(&opened), None);
        assert_eq!(classify(&deleted), None);
    }

    /// The driver's own read of the replayed input is not a capability; a
    /// path the target opens in the same replay still is.
    #[test]
    fn the_replayed_input_file_is_not_an_opened_path() {
        let input = Path::new("/work/corpus/H-C0001/queue/3f2a.bin");
        let events = [
            RuntraceEvent::FileOpened {
                syscall: "fopen".into(),
                fd: 5,
                path: input.to_string_lossy().into_owned(),
                taint_offset: None,
            },
            RuntraceEvent::FileOpened {
                syscall: "fopen".into(),
                fd: 6,
                path: "/etc/widget.cfg".into(),
                taint_offset: None,
            },
        ];
        let mut caps = BTreeSet::new();
        fold_capabilities(&events, input, &mut caps);
        let operands: Vec<&str> = caps.iter().map(|c| c.operand.as_str()).collect();
        assert_eq!(operands, ["/etc/widget.cfg"], "{caps:?}");
    }

    #[test]
    fn baseline_inputs_are_deterministic_and_unstructured() {
        let a = baseline_inputs();
        let b = baseline_inputs();
        assert_eq!(a, b, "baseline generation must be deterministic");
        assert!(a[0].is_empty(), "first baseline is the empty input");
        assert!(a.len() >= 10);
    }

    #[test]
    fn input_triggered_diff_excludes_baseline_capabilities() {
        // Baseline reads env LOCALE; fuzz reads LOCALE + execs a command.
        let baseline: BTreeSet<Capability> = [Capability {
            kind: "env-read",
            operand: "LOCALE".into(),
            tainted: false,
        }]
        .into_iter()
        .collect();
        let fuzz: BTreeSet<Capability> = [
            Capability {
                kind: "env-read",
                operand: "LOCALE".into(),
                tainted: false,
            },
            Capability {
                kind: "process-exec",
                operand: "/bin/sh".into(),
                tainted: false,
            },
        ]
        .into_iter()
        .collect();
        let baseline_keys: BTreeSet<(&str, &str)> = baseline
            .iter()
            .map(|c| (c.kind, c.operand.as_str()))
            .collect();
        let triggered: Vec<&Capability> = fuzz
            .iter()
            .filter(|c| !baseline_keys.contains(&(c.kind, c.operand.as_str())))
            .collect();
        assert_eq!(triggered.len(), 1);
        assert_eq!(triggered[0].kind, "process-exec");
    }

    #[test]
    fn write_finding_has_no_sink_and_carries_cwe() {
        let work = crate::test_support::TestDir::new("cap");
        let hdir = work.join("harnesses").join("H-C0001");
        std::fs::create_dir_all(&hdir).unwrap();
        std::fs::write(
            hdir.join("result.json"),
            serde_json::to_vec(&json!({ "name": "parse", "source_path": "/p/x.c", "line": 12 }))
                .unwrap(),
        )
        .unwrap();
        let cap = Capability {
            kind: "process-exec",
            operand: "/bin/sh -c id".into(),
            tainted: true,
        };
        assert!(write_capability_finding(
            &work,
            "F-CAP-0000",
            &site(&hdir),
            &triggered(cap),
            &[],
        ));
        let raw = read_json(&work.join("results/findings/F-CAP-0000/finding.json")).unwrap();
        assert_eq!(raw["rule_id"], "BHF-668");
        assert_eq!(raw["actionability"]["cwe"][0], "CWE-77");
        assert_eq!(raw["severity"], "high"); // tainted -> high
        assert!(
            raw.pointer("/actionability/sink").is_none(),
            "must not carry a sink"
        );
        assert_eq!(raw["capability"]["kind"], "process-exec");
        let _ = std::fs::remove_dir_all(&work);
    }

    fn sink(basename: &str, function: &str, cwe: &str, line: u64) -> StaticSink {
        StaticSink {
            basename: basename.to_owned(),
            function: function.to_owned(),
            cwe: cwe.to_owned(),
            line,
        }
    }

    #[test]
    fn resolve_call_site_prefers_static_sink_line_in_same_function() {
        // The static command-injection sink (BHF-304/404, CWE-78) sits at the call
        // line (4) inside run_cmd; the capability's declaration line is 3.
        let sinks = [sink("cmd.c", "run_cmd", "CWE-78", 4)];
        assert_eq!(
            resolve_call_site(&sinks, "cmd.c", "run_cmd", "process-exec", 3),
            Some((4, "run_cmd".to_owned())),
        );
    }

    #[test]
    fn resolve_call_site_matches_cwe_class_not_exact_id() {
        // process-exec is CWE-77 as a capability but the static rule reports CWE-78;
        // the class family bridges them.
        let sinks = [sink("x.c", "f", "CWE-78", 9)];
        assert_eq!(
            resolve_call_site(&sinks, "x.c", "f", "process-exec", 2).map(|(l, _)| l),
            Some(9),
        );
    }

    #[test]
    fn resolve_call_site_ignores_wrong_function_and_wrong_class() {
        let sinks = [
            sink("cmd.c", "other_fn", "CWE-78", 4), // right class, wrong function
            sink("cmd.c", "run_cmd", "CWE-22", 5),  // right function, wrong class
        ];
        assert_eq!(
            resolve_call_site(&sinks, "cmd.c", "run_cmd", "process-exec", 3),
            None
        );
    }

    #[test]
    fn resolve_call_site_uses_line_when_function_unresolved() {
        // Analyzer recorded only file:line (no function): take the nearest sink at
        // or below the declaration line, lowest wins.
        let sinks = [
            sink("cmd.c", "", "CWE-78", 2), // above the declaration — ignored
            sink("cmd.c", "", "CWE-78", 7),
            sink("cmd.c", "", "CWE-78", 5),
        ];
        assert_eq!(
            resolve_call_site(&sinks, "cmd.c", "run_cmd", "process-exec", 3),
            Some((5, "run_cmd".to_owned())),
        );
    }

    #[test]
    fn resolve_call_site_none_without_a_match() {
        assert_eq!(
            resolve_call_site(&[], "cmd.c", "run_cmd", "process-exec", 3),
            None
        );
        // env-read has no static sink class -> never relocated.
        let sinks = [sink("cmd.c", "run_cmd", "CWE-78", 4)];
        assert_eq!(
            resolve_call_site(&sinks, "cmd.c", "run_cmd", "env-read", 3),
            None
        );
    }

    #[test]
    fn capability_finding_reports_sink_call_line_not_decl_line() {
        // #22 regression for the emit + actionability chain: given the analyzer's
        // sink at the system() CALL line (4) in run_cmd, a BHF-668 process-exec
        // finding must land on line 4 — the line the SAST scan reports — not
        // run_cmd's declaration line (3, from result.json).
        let work = crate::test_support::TestDir::new("cap-callsite");
        let hdir = work.join("harnesses").join("H-C0001");
        std::fs::create_dir_all(&hdir).unwrap();
        // The fuzz target run_cmd is DECLARED at line 3 (result.json).
        std::fs::write(
            hdir.join("result.json"),
            serde_json::to_vec(
                &json!({ "name": "run_cmd", "source_path": "csrc/cmd.c", "line": 3 }),
            )
            .unwrap(),
        )
        .unwrap();
        // The analyzer resolved the system() sink to line 4 in run_cmd (CWE-78).
        let static_sinks = vec![StaticSink {
            basename: "cmd.c".to_owned(),
            function: "run_cmd".to_owned(),
            cwe: "CWE-78".to_owned(),
            line: 4,
        }];
        let cap = Capability {
            kind: "process-exec",
            operand: "sh -c ${input}".into(),
            tainted: true,
        };
        assert!(write_capability_finding(
            &work,
            "F-CAP-0000",
            &site(&hdir),
            &triggered(cap),
            &static_sinks,
        ));
        let raw = read_json(&work.join("results/findings/F-CAP-0000/finding.json")).unwrap();
        assert_eq!(
            raw.pointer("/oracle/evidence/0/value").unwrap(),
            "csrc/cmd.c:4:run_cmd",
            "sink source must be the call line + enclosing function"
        );
        // The whole chain: actionability resolves the primary fix location (the SARIF
        // startLine consumers read) from that source evidence.
        let fix = actionability::select_fix_location(&raw, None).expect("a fix location");
        assert_eq!(fix.line, Some(4), "SARIF startLine must be the call site");
        let _ = std::fs::remove_dir_all(&work);
    }

    fn site(hdir: &Path) -> FindingSite<'_> {
        FindingSite {
            hdir,
            harness_id: "H-C0001",
            bin: Path::new("main"),
        }
    }

    fn triggered(capability: Capability) -> Triggered {
        Triggered {
            kind: capability.kind,
            capabilities: vec![capability],
            testcase: None,
        }
    }

    /// A capability finding saves the queue entry that reached the most of
    /// its operands as its testcase, names the operands it reached, points
    /// replay at the harness that ran it, and carries the entry's lineage.
    #[test]
    fn a_capability_finding_ships_the_entry_that_reached_it() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path().to_path_buf();
        let hdir = work.join("harnesses").join("H-C0001");
        let queue = work.join("corpus/H-C0001/queue");
        std::fs::create_dir_all(&hdir).unwrap();
        std::fs::create_dir_all(&queue).unwrap();
        let exec = |operand: &str| Capability {
            kind: "process-exec",
            operand: operand.into(),
            tainted: false,
        };
        let (id, ls) = (exec("id"), exec("ls"));
        std::fs::write(queue.join("a"), b"one").unwrap();
        std::fs::write(queue.join("b"), b"both").unwrap();
        let reached = vec![
            (queue.join("a"), BTreeSet::from([id.clone()])),
            (queue.join("b"), BTreeSet::from([id.clone(), ls.clone()])),
        ];
        let capabilities = vec![id, ls];
        let testcase = representative_input(&reached, &capabilities);
        assert_eq!(
            testcase.as_ref().map(|(path, _)| path.clone()),
            Some(queue.join("b"))
        );
        let bin = hdir.join("main");
        let site = FindingSite {
            hdir: &hdir,
            harness_id: "H-C0001",
            bin: &bin,
        };
        assert!(write_capability_finding(
            &work,
            "F-CAP-0000",
            &site,
            &Triggered {
                kind: "process-exec",
                capabilities,
                testcase,
            },
            &[],
        ));
        let finding = work.join("results/findings/F-CAP-0000");
        assert_eq!(
            std::fs::read(finding.join("testcase.bin")).unwrap(),
            b"both"
        );
        let raw = read_json(&finding.join("finding.json")).unwrap();
        assert_eq!(raw["paths"]["testcase"], "testcase.bin");
        assert_eq!(raw["capability"]["testcase_operands"], json!(["id", "ls"]));
        assert_eq!(raw["fixture_path"], "harnesses/H-C0001/main");
        assert_eq!(raw["lineage"]["origin"], "corpus", "{raw}");
    }

    /// A capability is the operand set the whole corpus reached, not one
    /// input's, so its lineage is unknown and the reason says why.
    #[test]
    fn a_capability_finding_says_why_its_lineage_is_unknown() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path().to_path_buf();
        let hdir = work.join("harnesses").join("H-C0001");
        std::fs::create_dir_all(&hdir).unwrap();
        let cap = Capability {
            kind: "process-exec",
            operand: "/bin/sh -c id".into(),
            tainted: false,
        };
        assert!(write_capability_finding(
            &work,
            "F-CAP-0000",
            &site(&hdir),
            &triggered(cap),
            &[],
        ));
        let raw = read_json(&work.join("results/findings/F-CAP-0000/finding.json")).unwrap();
        let lineage = &raw["lineage"];
        assert_eq!(lineage["origin"], "unknown", "{raw}");
        let reason = lineage["reason"].as_str().unwrap();
        assert!(reason.contains("whole corpus"), "{reason}");
        assert!(
            lineage.get("depth").is_none(),
            "nothing is guessed: {lineage}"
        );
    }
}
