// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::str::FromStr;

pub mod fidelity;
pub use fidelity::{
    Endianness, Fidelity, FidelityDimension, FidelityFacts, FidelityStatus, FuzzingBuildMode,
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunMode {
    #[default]
    Reporting,
    Attacking,
}

impl RunMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reporting => "reporting",
            Self::Attacking => "attacking",
        }
    }
}

impl fmt::Display for RunMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for RunMode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "reporting" => Ok(Self::Reporting),
            "attacking" => Ok(Self::Attacking),
            _ => Err("mode must be reporting or attacking".to_owned()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    RealReachable,
    LikelyReachable,
    LabOnly,
    Blocked,
    Unknown,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RealReachable => "real_reachable",
            Self::LikelyReachable => "likely_reachable",
            Self::LabOnly => "lab_only",
            Self::Blocked => "blocked",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Impact {
    Critical,
    High,
    Medium,
    Low,
    /// Informational: not a defect (e.g. the target rejecting malformed input
    /// via its own declared exception). Shown for coverage/visibility, distinct
    /// from `Low` (a minor real defect) and `Unknown` (undetermined).
    Info,
    Unknown,
}

impl Impact {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionabilityConfidence {
    High,
    Medium,
    Low,
}

impl ActionabilityConfidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }

    /// Parse a persisted confidence label back into the enum. `None` for an
    /// unknown/empty string so callers can fall back to a recomputed value.
    pub fn from_label(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "high" => Some(Self::High),
            "medium" => Some(Self::Medium),
            "low" => Some(Self::Low),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryPath {
    pub kind: String,
    pub source: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
    /// Whether the fuzzed entry's parameters are a proven attacker-controlled
    /// input channel:
    /// * `Some(true)`  — attacker-reachable (a read-only untrusted-input buffer);
    ///   a crash here is a candidate vulnerability.
    /// * `Some(false)` — the bhf harness drove this function directly but the
    ///   fuzzed parameters are NOT attacker input (internal helper / output
    ///   serializer); public-API reachability is UNPROVEN.
    /// * `None`        — reachability was not assessed for this entry (Ada targets,
    ///   which are ranked structurally, or legacy findings). Treated as the prior
    ///   behavior, never downgraded on this signal alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attacker_reachable: Option<bool>,
    /// What the entry's reachability was inferred from, as the finding records
    /// it (`input_reachability_basis`): the rule, the parameter, and its type
    /// as spelled and resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reachability_basis: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixLocation {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub col: Option<u64>,
    pub reason: String,
}

/// Where attacker input enters the program: the fuzzed entry point (the harness
/// target subprogram / entry path) plus the reproducer that drives it. Distinct
/// from `fix_location` (where a developer changes code) and from `Sink` (where
/// the fault actually surfaces).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    /// How the input enters, e.g. `harness` for a fuzz target.
    pub kind: String,
    /// The fuzzed entry point the input drives (target subprogram or harness id).
    pub entry: String,
    /// The reproducer file carrying the triggering bytes (e.g. `testcase.bin`).
    pub testcase: String,
}

/// Where execution goes wrong: the top resolved project frame from the crash
/// stack. Carries the source `file`/`line` when the frame resolved to one, plus
/// the faulting `function`. Distinct from `fix_location`, which may point
/// elsewhere (a caller, an allocation site, or a remapped source line).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sink {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    pub function: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayEvidence {
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProstheticItem {
    pub kind: String,
    pub name: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prosthetics {
    pub used: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<ProstheticItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchHint {
    pub rule_id: String,
    pub title: String,
    pub guidance: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionabilityRecord {
    pub mode: RunMode,
    pub verdict: Verdict,
    pub impact: Impact,
    pub confidence: ActionabilityConfidence,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_path: Option<EntryPath>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix_location: Option<FixLocation>,
    /// Where attacker input enters (fuzzed entry point + reproducer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Source>,
    /// Where execution goes wrong (top resolved project frame).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sink: Option<Sink>,
    /// Plain-English, jargon-free description of the bug, the input that
    /// triggers it, and its lay impact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explanation: Option<String>,
    /// CWE identifier(s) for the finding's bug class, primary first
    /// (e.g. `["CWE-416"]` or `["CWE-122", "CWE-787"]`). Empty when the bug
    /// class is unknown.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cwe: Vec<String>,
    /// Human-readable name of the primary CWE (e.g. `"Use After Free"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replay: Option<ReplayEvidence>,
    pub prosthetics: Prosthetics,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub patch_hints: Vec<PatchHint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub next_steps: Vec<String>,
    /// Why the verdict is `lab_only` or `blocked`: one of the codes in
    /// [`VERDICT_REASONS`]. `None` for the other verdicts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ActionabilityCounts {
    pub by_actionability_verdict: BTreeMap<String, usize>,
    pub by_impact: BTreeMap<String, usize>,
}

pub fn backfill_actionability(
    mode: RunMode,
    raw: &Value,
    finding_json_path: Option<&str>,
) -> ActionabilityRecord {
    let prosthetics = prosthetics_from(raw);
    let fix_location = select_fix_location(raw, finding_json_path);
    let entry_path = entry_path_from(raw);
    let sink = sink_from(raw);
    let source = source_from(raw, entry_path.as_ref());
    let explanation = explanation_for(raw, sink.as_ref(), &source);
    let (cwe, cwe_name) = cwe_for_finding(raw);
    let replay = replay_from(raw);
    let impact = impact_from(raw);
    let confidence = confidence_from(
        raw,
        replay.as_ref(),
        fix_location.as_ref(),
        entry_path.as_ref(),
    );
    let (verdict, verdict_reason) = classify_verdict_with_reason(
        raw,
        entry_path.as_ref(),
        fix_location.as_ref(),
        replay.as_ref(),
        &prosthetics,
    );
    let patch_hints = patch_hints_for_finding(raw);
    let mut next_steps = next_steps_for(verdict, fix_location.as_ref(), &prosthetics);
    if let Some(note) = tier_next_step(raw) {
        next_steps.insert(0, note);
    }

    ActionabilityRecord {
        mode,
        verdict,
        impact,
        confidence,
        entry_path,
        fix_location,
        source,
        sink,
        explanation,
        cwe,
        cwe_name,
        replay,
        prosthetics,
        patch_hints,
        next_steps,
        verdict_reason: verdict_reason.map(str::to_owned),
    }
}

pub fn classify_verdict(
    raw: &Value,
    entry_path: Option<&EntryPath>,
    fix_location: Option<&FixLocation>,
    replay: Option<&ReplayEvidence>,
    prosthetics: &Prosthetics,
) -> Verdict {
    classify_verdict_with_reason(raw, entry_path, fix_location, replay, prosthetics).0
}

/// The reason codes [`classify_verdict_with_reason`] gives a `lab_only` or
/// `blocked` verdict, each with what it means.
pub const VERDICT_REASONS: &[(&str, &str)] = &[
    (
        "stubbed_value",
        "the crash needed a value a build-recovery stub, mock or fake supplied",
    ),
    (
        "missing_resource",
        "the run was blocked by a resource it could not find",
    ),
    (
        "allocator_only_leak",
        "a leak report with no frame of the target, only allocator frames",
    ),
    (
        "contract_assertion",
        "a contract assertion the generated harness cannot satisfy",
    ),
    (
        "short_slice_precondition",
        "a fixed-width read of a slice shorter than the entry documents",
    ),
    (
        "harness_cleanup",
        "a fault in the generated harness's own cleanup",
    ),
    (
        "must_panic",
        "a `Must`-style function that panics by design",
    ),
    (
        "enum_domain_precondition",
        "an assertion on an enum value outside its declared domain",
    ),
    (
        "harness_sized_buffer",
        "an overflow of a buffer the generated harness sized for a pointer parameter it \
         passes without a length",
    ),
    (
        "mmio_register",
        "a read of a fixed device-register address, which no device backs on the host",
    ),
    (
        "entry_not_input",
        "the fuzzed entry's signature does not take input (an internal helper or output \
         serializer the harness drove directly)",
    ),
];

/// A rule that demotes a finding to `lab_only`, with its reason code.
type DemotingRule = (fn(&Value) -> bool, &'static str);

/// [`classify_verdict`], with the reason code of a `lab_only` or `blocked`
/// verdict (one of [`VERDICT_REASONS`]); `None` for the other verdicts.
pub fn classify_verdict_with_reason(
    raw: &Value,
    entry_path: Option<&EntryPath>,
    fix_location: Option<&FixLocation>,
    replay: Option<&ReplayEvidence>,
    prosthetics: &Prosthetics,
) -> (Verdict, Option<&'static str>) {
    if prosthetics.used {
        return (Verdict::LabOnly, Some("stubbed_value"));
    }
    if has_blocking_resource_evidence(raw) {
        return (Verdict::Blocked, Some("missing_resource"));
    }
    // Harness-quality false-positive classes: a LeakSanitizer report with no
    // target frame (G5), a relational `assert!` contract panic the auto-harness
    // can't satisfy (G6), or a fixed-width read of a too-short fuzzed slice
    // (byteorder-style documented length precondition, #467). Reproducible in the
    // lab but not an attacker-reachable bug — demote so they don't read as real
    // findings (still surfaced, not dropped).
    let demoting: [DemotingRule; 9] = [
        (is_rust_alloc_only_leak, "allocator_only_leak"),
        (is_relational_contract_panic, "contract_assertion"),
        (is_precondition_of_the_entry, "contract_assertion"),
        (is_fixed_width_slice_read_panic, "short_slice_precondition"),
        (is_harness_cleanup_artifact, "harness_cleanup"),
        (is_go_must_panic, "must_panic"),
        (
            is_native_assertion_enum_domain_precondition,
            "enum_domain_precondition",
        ),
        (is_harness_sized_buffer_overflow, "harness_sized_buffer"),
        (is_device_register_fault, "mmio_register"),
    ];
    if let Some((_, reason)) = demoting.iter().find(|(applies, _)| applies(raw)) {
        return (Verdict::LabOnly, Some(reason));
    }
    let has_failure = string_at(raw, &["rule_id"]).is_some()
        || string_at(raw, &["signature"]).is_some()
        || raw.get("exception").is_some()
        || raw.get("handler").is_some();
    let reproduced = replay.is_some_and(|r| r.status == "reproduced");
    let has_source_fix = fix_location.is_some_and(is_source_fix_location);
    if entry_path.is_some() && has_failure {
        // Positive evidence the fuzzed entry is NOT an attacker-controlled input
        // channel (an internal helper / output serializer the harness drove
        // directly): the crash is reproducible in the lab but public-API
        // reachability is unproven, so it must not read as attacker-reachable.
        // Unknown reachability (`None`, e.g. Ada / legacy findings) keeps the
        // prior behavior — we only downgrade on a definite unproven signal.
        if entry_path.is_some_and(|entry| entry.attacker_reachable == Some(false)) {
            return (Verdict::LabOnly, Some("entry_not_input"));
        }
        if reproduced && has_source_fix {
            return (Verdict::RealReachable, None);
        }
        return (Verdict::LikelyReachable, None);
    }
    (Verdict::Unknown, None)
}

pub fn select_fix_location(raw: &Value, finding_json_path: Option<&str>) -> Option<FixLocation> {
    if let Some(location) =
        location_at(raw, &["oracle", "sink", "location"], "oracle_sink_location")
    {
        return Some(location);
    }
    if let Some(location) = location_at(raw, &["sink", "location"], "oracle_sink_location") {
        return Some(location);
    }
    if let Some(location) = sanitizer_stack_location(raw) {
        return Some(location);
    }
    if let Some(location) = exception_source_location(raw) {
        return Some(location);
    }
    if let Some(location) = exception_message_location(raw) {
        return Some(location);
    }
    if let Some(location) = explicit_raise_location(raw) {
        return Some(location);
    }
    // The exact source site of the escaped exception, recovered by remapping the
    // instrumented-copy `<file>:<line>` in the runtime message back to the
    // original source (`exception.source_file`/`source_line`). This is the line
    // a developer fixes for an unhandled language-runtime check
    // (CONSTRAINT_ERROR etc.), so it outranks the generic handler-site fallback.
    if let Some(location) = exception_source_location(raw) {
        return Some(location);
    }
    if let Some(location) = location_at(raw, &["exception", "handler"], "handler_site")
        .or_else(|| handler_location(raw))
    {
        return Some(location);
    }
    if let Some(location) = location_at(raw, &["exception", "last_breadcrumb"], "last_breadcrumb") {
        return Some(location);
    }
    if let Some(location) = location_at(raw, &["target", "location"], "target_entry") {
        return Some(location);
    }
    // No project source frame resolved. Point at the sink frame's function (the
    // top meaningful non-runtime / non-harness stack frame) even when it carries
    // no source file, so the fix location names the faulting routine instead of
    // the generated `finding.json` path. When the stack has nothing meaningful at
    // all, return `None` — never emit the finding.json path as a fix location.
    //
    // `finding_json_path` is retained in the signature for API compatibility but
    // is no longer used as a fallback target.
    let _ = finding_json_path;
    sink_frame_fix_location(raw)
}

/// A last-resort fix location built from the sink frame's function when no frame
/// resolved to a source file. Reason `sink_frame_no_source` so consumers can
/// surface it as "function only, no source line" rather than a confirmed source
/// fix site.
fn sink_frame_fix_location(raw: &Value) -> Option<FixLocation> {
    let sink = sink_from(raw)?;
    let (path, reason) = match &sink.file {
        Some(file) => (file.clone(), "sanitizer_top_non_runtime_frame".to_owned()),
        None => (sink.function.clone(), "sink_frame_no_source".to_owned()),
    };
    Some(FixLocation {
        path,
        line: sink.line,
        col: None,
        reason,
    })
}

pub fn patch_hints_for_finding(raw: &Value) -> Vec<PatchHint> {
    let rule_id = string_at(raw, &["rule_id"]).unwrap_or_default();
    let oracle_name = string_at(raw, &["oracle", "name"]).unwrap_or_default();
    let rule_hint = match rule_id.as_str() {
        "BHF-302" => Some(PatchHint {
            rule_id: rule_id.clone(),
            title: "Use SQL parameter binding".to_owned(),
            guidance: "Replace string-concatenated SQL with prepared statements and bound parameters for every attacker-controlled value.".to_owned(),
            diff: None,
        }),
        "BHF-304" => Some(PatchHint {
            rule_id: rule_id.clone(),
            title: "Avoid shell command strings".to_owned(),
            guidance: "Pass an argv array or a validated enum command instead of building a shell string from input bytes.".to_owned(),
            diff: None,
        }),
        "BHF-205" => Some(PatchHint {
            rule_id: rule_id.clone(),
            title: "Check bounds before arithmetic or narrowing".to_owned(),
            guidance: "Validate upper and lower bounds before arithmetic, allocation-size calculation, indexing, or narrowing conversion.".to_owned(),
            diff: None,
        }),
        _ if oracle_name.contains("path-traversal") => Some(PatchHint {
            rule_id: rule_id.clone(),
            title: "Constrain paths under an allowed root".to_owned(),
            guidance: "Normalize the requested path, reject parent-directory traversal, and verify the canonical path remains under the configured root.".to_owned(),
            diff: None,
        }),
        _ => None,
    };
    if let Some(hint) = rule_hint {
        return vec![hint];
    }
    // No rule/oracle-specific guidance: derive a bug-class-specific hint from the
    // sanitizer / exception type and the sink frame.
    sanitizer_patch_hint(raw).into_iter().collect()
}

/// Bug-class-specific, advisory fix guidance keyed off the sanitizer / exception
/// type plus the resolved sink frame. References the sink location; never
/// fabricates a diff.
fn sanitizer_patch_hint(raw: &Value) -> Option<PatchHint> {
    let class = classify_bug(raw);
    if matches!(class, BugClass::Unknown) {
        return None;
    }
    let sink = sink_from(raw);
    let at = sink
        .as_ref()
        .map(sink_location_phrase)
        .unwrap_or_else(|| "the faulting location".to_owned());
    // Keep the hint tied to the finding's rule when it has one, else label it by
    // bug class so consumers still get a stable, meaningful id.
    let rule_id = string_at(raw, &["rule_id"]).unwrap_or_else(|| class.slug().to_owned());
    let (title, guidance) = match class {
        BugClass::HeapBufferOverflow
        | BugClass::StackBufferOverflow
        | BugClass::GlobalBufferOverflow => (
            "Bounds-check before the access",
            format!(
                "Bounds-check the index/length before the access at {at}: validate it against the buffer size before reading or writing."
            ),
        ),
        BugClass::UseAfterFree => (
            "Do not use freed memory",
            format!(
                "Do not use the object after it is freed at {at}: reorder the free, take ownership of the lifetime, or null the pointer and re-check before use."
            ),
        ),
        BugClass::StaleStackPointerUse => (
            "Do not use a stack pointer past its object's lifetime",
            format!(
                "Stop the address from outliving its stack object near {at}: do not return or store a pointer/reference to a local, and do not keep a pointer to a variable past the block it was declared in. Copy the value out, or give the object longer-lived (heap or caller-provided) storage."
            ),
        ),
        BugClass::DoubleFree => (
            "Free exactly once",
            format!(
                "Ensure the allocation is freed exactly once near {at}: null the pointer after freeing and guard against a second free on every path."
            ),
        ),
        BugClass::MemoryLeak => (
            "Free the allocation on every exit path",
            format!(
                "Free the allocation from {at} on every exit path, including error and early-return paths."
            ),
        ),
        BugClass::NullDeref => (
            "Guard the pointer for null",
            format!(
                "Guard the pointer for null before the dereference at {at}, or ensure the producer never returns null."
            ),
        ),
        BugClass::WildSegv => (
            "Validate the pointer and offset",
            format!(
                "Validate the pointer and any offset/length before the access at {at}; reject inputs that drive it out of range."
            ),
        ),
        BugClass::UndefinedBehavior(UbCheck::MissingReturn) => {
            missing_return_patch_hint(raw, sink.as_ref())
        }
        BugClass::UndefinedBehavior(check) => ub_patch_hint(check, &at),
        BugClass::Timeout => (
            "Bound the work per input",
            format!(
                "Bound the work near {at}: cap iteration counts and recursion depth, and reject inputs that would cause excessive processing."
            ),
        ),
        BugClass::OutOfMemory => (
            "Cap allocation size",
            format!(
                "Validate and cap allocation sizes near {at} against a sane maximum before allocating; reject oversized or self-amplifying inputs."
            ),
        ),
        BugClass::ReachableAssertion => (
            "Validate input instead of asserting",
            format!(
                "Replace the reachable assertion / abort near {at} with input validation that returns a recoverable error: reject the malformed input gracefully rather than aborting the process."
            ),
        ),
        BugClass::DivideByZero => (
            "Guard the divisor against zero",
            format!(
                "Check the divisor for zero before the division at {at}, and reject or special-case inputs that drive it to zero."
            ),
        ),
        BugClass::StackExhaustion => (
            "Bound the recursion depth",
            format!(
                "Cap the recursion depth near {at} (or convert it to an explicit, bounded iterative loop), and reject inputs that would drive unbounded nesting."
            ),
        ),
        BugClass::UncaughtException => (
            "Handle the exception at the boundary",
            format!(
                "Catch and handle the escaping exception at {at} (or validate the precondition before it can raise), so malformed input yields a recoverable error instead of terminating the runtime."
            ),
        ),
        BugClass::IndexOutOfBounds => (
            "Bounds-check the index/range before the access",
            format!(
                "Validate the index or slice range against the slice length before the access at {at} (use `get`/`get_mut`, `split_at_checked`, or an explicit length check); reject inputs that drive it out of bounds rather than indexing unchecked."
            ),
        ),
        BugClass::CommandInjection => (
            "Run a fixed argument vector, not a shell command string",
            format!(
                "Run the program with a fixed argument vector instead of a shell command string at {at}: pass input-derived values as separate arguments, never as shell syntax, and allow-list the program it runs."
            ),
        ),
        BugClass::InterpreterCrash(_) => (
            "Bound the recursion depth",
            format!(
                "Cap the recursion depth near {at} (or convert it to an explicit, bounded loop), and reject inputs that nest without bound. An interpreter stack limit (PHP's `zend.max_allowed_stack_size`, Python's recursion limit) turns the overflow into an error the program can handle."
            ),
        ),
        BugClass::OverlappingCopy => (
            "Copy overlapping ranges with memmove",
            format!(
                "Use `memmove` (or copy through a separate buffer) at {at} when the source and destination can overlap, or fix the offset or length that makes them overlap."
            ),
        ),
        BugClass::Unknown => return None,
    };
    Some(PatchHint {
        rule_id,
        title: title.to_owned(),
        guidance,
        diff: None,
    })
}

/// The fix hint for a missing return. UBSan reports the function's own line
/// (`util.cpp:2:5`), while frame #0 is the line in its body where the input
/// fell off the end (`util.cpp:4`): the hint names the function, cites the
/// reported line as where it is declared, and frame #0's line only as where the
/// input reached the end of it.
fn missing_return_patch_hint(raw: &Value, sink: Option<&Sink>) -> (&'static str, String) {
    let reported = message_source_location(raw);
    let subject = match sink.map(|sink| sink.function.trim()) {
        Some(function) if !function.is_empty() => format!("`{function}`"),
        _ => "the function".to_owned(),
    };
    let declared = reported
        .as_ref()
        .map(|location| format!(" (declared at `{}:{}`)", location.file, location.line))
        .unwrap_or_default();
    let reached = sink
        .and_then(|sink| Some((sink.file.as_deref()?, sink.line?)))
        .filter(|(file, line)| {
            !reported
                .as_ref()
                .is_some_and(|location| location.file == *file && location.line == *line)
        })
        .map(|(file, line)| {
            format!("; the input reached the end of the function from `{file}:{line}`")
        })
        .unwrap_or_default();
    (
        "Return a value on every path",
        format!(
            "Return a value on every path out of {subject}{declared}: add the missing `return` (or handle the unmatched case explicitly) so no input reaches the end of the function without one{reached}. Find the branch this input takes that has no return."
        ),
    )
}

/// A compact, human-readable reference to the sink location for hint / next-step
/// prose: `` `file:line` (`function`) `` when a source line resolved, else the
/// bare `` `function` ``. A sink with no function name (a report that named
/// only a source position) is referenced by its location alone, never as an
/// empty `` (``) ``.
fn sink_location_phrase(sink: &Sink) -> String {
    let function = sink.function.trim();
    match (&sink.file, sink.line, function.is_empty()) {
        (Some(file), Some(line), false) => format!("`{file}:{line}` (`{function}`)"),
        (Some(file), Some(line), true) => format!("`{file}:{line}`"),
        (Some(file), None, false) => format!("`{file}` (`{function}`)"),
        (Some(file), None, true) => format!("`{file}`"),
        (None, _, false) => format!("`{function}`"),
        (None, _, true) => "the faulting location".to_owned(),
    }
}

/// How the explanation names where the fault surfaced: the sink function, or
/// for a sink with no function name its source position.
fn sink_reference(sink: &Sink) -> String {
    let function = sink.function.trim();
    if !function.is_empty() {
        return format!("`{function}`");
    }
    match (&sink.file, sink.line) {
        (Some(file), Some(line)) => format!("the code at `{file}:{line}`"),
        (Some(file), None) => format!("the code in `{file}`"),
        (None, _) => "the affected code".to_owned(),
    }
}

pub fn aggregate_counts<'a>(
    records: impl IntoIterator<Item = &'a ActionabilityRecord>,
) -> ActionabilityCounts {
    let mut counts = ActionabilityCounts::default();
    for record in records {
        *counts
            .by_actionability_verdict
            .entry(record.verdict.as_str().to_owned())
            .or_insert(0) += 1;
        *counts
            .by_impact
            .entry(record.impact.as_str().to_owned())
            .or_insert(0) += 1;
    }
    counts
}

pub fn finding_sort_key(record: &ActionabilityRecord) -> (u8, u8, u8) {
    (
        verdict_rank(record.verdict),
        impact_rank(record.impact),
        confidence_rank(record.confidence),
    )
}

pub fn attacking_target_score(base_score: i32, source_text: &str, target_name: &str) -> i64 {
    let mut score = i64::from(base_score);
    let lower_name = target_name.to_ascii_lowercase();
    if [
        "parse", "decode", "read", "open", "connect", "spawn", "query", "sql", "load",
    ]
    .iter()
    .any(|needle| lower_name.contains(needle))
    {
        score += 50;
    }
    for oracle in finding_rules::oracle_manifest::ORACLE_MANIFEST {
        if oracle.dangerous_apis.iter().any(|api| {
            source_text.contains(api.rsplit('.').next().unwrap_or(api)) || source_text.contains(api)
        }) {
            score += 100;
        }
    }
    score
}

pub fn existing_actionability_or_backfill(
    mode: RunMode,
    raw: &Value,
    finding_json_path: Option<&Path>,
) -> ActionabilityRecord {
    if let Some(existing) = raw.get("actionability") {
        if let Ok(mut record) = serde_json::from_value::<ActionabilityRecord>(existing.clone()) {
            // Backfill fields added after some on-disk records were written, so a
            // report over an older finding still surfaces source / sink / the
            // plain-English explanation / fix guidance.
            if record.sink.is_none() {
                record.sink = sink_from(raw);
            }
            if record.fix_location.is_none() {
                record.fix_location = select_fix_location(raw, None);
            }
            if record.source.is_none() {
                record.source = source_from(raw, record.entry_path.as_ref());
            }
            if record.explanation.is_none() {
                record.explanation = explanation_for(raw, record.sink.as_ref(), &record.source);
            }
            if record.cwe.is_empty() {
                let (cwe, cwe_name) = cwe_for_finding(raw);
                record.cwe = cwe;
                if record.cwe_name.is_none() {
                    record.cwe_name = cwe_name;
                }
            }
            if record.patch_hints.is_empty() {
                record.patch_hints = patch_hints_for_finding(raw);
            }
            let raw_prosthetics = prosthetics_from(raw);
            if raw_prosthetics.used || record.prosthetics.used {
                if raw_prosthetics.used {
                    record.prosthetics = raw_prosthetics;
                }
                record.verdict = Verdict::LabOnly;
                record.verdict_reason = Some("stubbed_value".to_owned());
                record.next_steps = next_steps_for(
                    record.verdict,
                    record.fix_location.as_ref(),
                    &record.prosthetics,
                );
            }
            // A record stored before the reason was kept: the reason of the
            // recomputed verdict, when that is the stored verdict.
            if record.verdict_reason.is_none() {
                let (verdict, reason) = classify_verdict_with_reason(
                    raw,
                    record.entry_path.as_ref(),
                    record.fix_location.as_ref(),
                    record.replay.as_ref(),
                    &record.prosthetics,
                );
                if verdict == record.verdict {
                    record.verdict_reason = reason.map(str::to_owned);
                }
            }
            return record;
        }
    }
    let path = finding_json_path.map(|path| path.to_string_lossy().into_owned());
    backfill_actionability(mode, raw, path.as_deref())
}

pub fn value_for_finding(mode: RunMode, raw: &Value, finding_json_path: Option<&Path>) -> Value {
    serde_json::to_value(existing_actionability_or_backfill(
        mode,
        raw,
        finding_json_path,
    ))
    .unwrap_or_else(|_| json!({ "mode": mode.as_str(), "verdict": "unknown" }))
}

/// The `kind` of a kernel crash `bhf kernel import` wrote
/// (`results::import_syzkaller::KERNEL_CRASH_KIND`).
const KERNEL_CRASH_KIND: &str = "kernel_crash";

fn entry_path_from(raw: &Value) -> Option<EntryPath> {
    let signal = attacker_reachable_signal(raw);
    let basis = raw
        .get("input_reachability_basis")
        .filter(|basis| basis.is_object())
        .cloned();
    if let Some(entry) = raw
        .get("actionability")
        .and_then(|value| value.get("entry_path"))
    {
        let kind = string_at(entry, &["kind"]).unwrap_or_else(|| "harness".to_owned());
        let source = string_at(entry, &["source"]).unwrap_or_else(|| "testcase.bin".to_owned());
        let target = string_at(entry, &["target"]).unwrap_or_else(|| target_name(raw));
        // A persisted record's own flag wins; otherwise fall back to the raw
        // reachability signal stamped by the auto pipeline.
        let attacker_reachable = entry
            .get("attacker_reachable")
            .and_then(Value::as_bool)
            .map(Some)
            .unwrap_or(signal);
        return Some(EntryPath {
            kind,
            source,
            target,
            evidence: string_array_at(entry, &["evidence"]),
            attacker_reachable,
            reachability_basis: basis.or_else(|| {
                entry
                    .get("reachability_basis")
                    .filter(|basis| basis.is_object())
                    .cloned()
            }),
        });
    }
    // A kernel crash syzkaller found (`bhf kernel import`) was reached
    // through the syscalls its program made in the test VM, not through a
    // harness input: its entry is that program, the reproducer or else the
    // console log of the programs syzkaller ran.
    if raw.get("kind").and_then(Value::as_str) == Some(KERNEL_CRASH_KIND) {
        let source = ["repro_syz", "repro_c", "console_log"]
            .iter()
            .find_map(|key| string_at(raw, &["paths", key]))
            .unwrap_or_else(|| "syzkaller".to_owned());
        let target = string_at(raw, &["target", "subprogram"])
            .or_else(|| string_at(raw, &["kernel", "function"]))
            .unwrap_or_else(|| "kernel".to_owned());
        return Some(EntryPath {
            kind: "syscall".to_owned(),
            source,
            target,
            evidence: Vec::new(),
            attacker_reachable: signal,
            reachability_basis: basis,
        });
    }
    let target = target_name(raw);
    if target != "unknown" {
        return Some(EntryPath {
            kind: "harness".to_owned(),
            source: "testcase.bin".to_owned(),
            target,
            evidence: Vec::new(),
            attacker_reachable: signal,
            reachability_basis: basis,
        });
    }
    None
}

/// The fuzzed entry's attacker-reachability, stamped into the finding as a raw
/// `input_reachability` label by the auto pipeline (the candidate's
/// `target_rank::InputReachability`). `attacker_reachable` → `Some(true)`;
/// `reachability_unproven` / `output_serializer` → `Some(false)`; absent or
/// anything else (Ada / legacy findings) → `None` (not assessed).
fn attacker_reachable_signal(raw: &Value) -> Option<bool> {
    let label = string_at(raw, &["input_reachability"])
        .or_else(|| string_at(raw, &["target", "input_reachability"]))?;
    match label.as_str() {
        "attacker_reachable" => Some(true),
        "reachability_unproven" | "output_serializer" => Some(false),
        // Input-reachable via a virtualized IPC channel (shm / mq / MMIO): the
        // crash IS driven by input, so it must NOT be downgraded to lab_only like
        // `reachability_unproven` — but attacker-control depends on the channel's
        // trust boundary, so we don't assert Some(true) either. None lets the
        // verdict land on likely_reachable (a real, input-driven failure).
        "ipc_channel_reachable" => None,
        // HDF-5 rank-time provenance — a registered ISR/task entry, or a
        // message-queue/pub-sub/MMIO consumer. Same treatment as the IPC channel:
        // input-reachable via the registration/channel, but attacker-control is
        // trust-boundary-dependent, so neither downgrade nor assert.
        "registered_entry_point" | "channel_consumer" => None,
        _ => None,
    }
}

fn replay_from(raw: &Value) -> Option<ReplayEvidence> {
    let replay = raw.get("replay")?;
    let status = string_at(replay, &["status"])
        .or_else(|| string_at(replay, &["command"]).map(|_| "available".to_owned()))?;
    Some(ReplayEvidence { status })
}

fn prosthetics_from(raw: &Value) -> Prosthetics {
    let mut items = Vec::new();
    for name in string_array_at(raw, &["build", "deps", "stubbed"]) {
        items.push(ProstheticItem {
            kind: "stubbed_dependency".to_owned(),
            name,
            evidence: "build.deps.stubbed".to_owned(),
        });
    }
    for name in string_array_at(raw, &["build", "deps", "fake_corba"]) {
        items.push(ProstheticItem {
            kind: "fake_resource".to_owned(),
            name,
            evidence: "build.deps.fake_corba".to_owned(),
        });
    }
    if let Some(obj) = raw
        .pointer("/runtime_mode/env_injected")
        .and_then(Value::as_object)
    {
        for name in obj.keys() {
            items.push(ProstheticItem {
                kind: "missing_env_shim".to_owned(),
                name: name.clone(),
                evidence: "runtime_mode.env_injected".to_owned(),
            });
        }
    }
    for symbol in raw
        .get("mocks")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(name) =
            string_at(symbol, &["symbol"]).or_else(|| symbol.as_str().map(ToOwned::to_owned))
        {
            items.push(ProstheticItem {
                kind: "mock".to_owned(),
                name,
                evidence: "mocks".to_owned(),
            });
        }
    }
    Prosthetics {
        used: !items.is_empty(),
        items,
    }
}

fn has_blocking_resource_evidence(raw: &Value) -> bool {
    raw.get("runtrace_events")
        .and_then(Value::as_array)
        .is_some_and(|events| {
            events
                .iter()
                .filter_map(|event| string_at(event, &["kind"]))
                .any(|kind| is_blocking_resource_kind(&kind))
        })
        || raw
            .get("blocked_resources")
            .and_then(Value::as_array)
            .is_some_and(|events| !events.is_empty())
}

fn impact_from(raw: &Value) -> Impact {
    // A finding's triage tier governs impact for Ada exception findings: a
    // genuine uncaught fault is loud; an exception the target caught itself is
    // quiet regardless of the underlying rule's inherent severity. This is what
    // stops a swallowed Constraint_Error (BHF-102, inherently "high") from
    // masquerading as a confirmed high-impact vulnerability.
    match tier_at(raw) {
        Some("real_fault") => return Impact::High,
        // A swallowed predefined check may be a masked real defect — minor, but
        // worth review. The target rejecting input via its own declared
        // exception is not a defect at all — informational only.
        Some("swallowed_check") => return Impact::Low,
        Some("intended_rejection") => return Impact::Info,
        _ => {}
    }
    if let Some(severity) = string_at(raw, &["severity"]) {
        return impact_from_severity(&severity);
    }
    if let Some(rule_id) = string_at(raw, &["rule_id"]) {
        if let Some(rule) = finding_rules::by_id(&rule_id) {
            return impact_from_severity(rule.default_severity.as_str());
        }
    }
    Impact::Unknown
}

/// The `tier` field set by the corpus finding emitter (`real_fault`,
/// `swallowed_check`, `intended_rejection`), if present.
fn tier_at(raw: &Value) -> Option<&str> {
    raw.get("tier").and_then(Value::as_str)
}

/// A leading triage instruction reflecting the finding's tier, so a reviewer
/// can tell a real crash from a swallowed check worth auditing from the
/// target's own intended input rejection.
fn tier_next_step(raw: &Value) -> Option<String> {
    Some(match tier_at(raw)? {
        "real_fault" => "Uncaught exception escaped the target to the harness top level: triage as a real fault (crash / DoS).".to_owned(),
        "swallowed_check" => "Predefined runtime check caught inside the target: potential masked memory-safety / DoS bug. Review whether it is exploitable with runtime checks suppressed or in a C/C++ port.".to_owned(),
        "intended_rejection" => "Target rejected malformed input via its own declared exception: intended handling, not a finding.".to_owned(),
        _ => return None,
    })
}

fn confidence_from(
    raw: &Value,
    replay: Option<&ReplayEvidence>,
    fix_location: Option<&FixLocation>,
    entry_path: Option<&EntryPath>,
) -> ActionabilityConfidence {
    // Exceptions the target caught itself are low-confidence as vulnerabilities:
    // Ada contained them. They stay visible (especially swallowed checks, which
    // may mask a real bug) but must not read as confirmed.
    match tier_at(raw) {
        Some("swallowed_check") | Some("intended_rejection") => {
            return ActionabilityConfidence::Low
        }
        _ => {}
    }
    let base = if let Some(value) =
        string_at(raw, &["confidence"]).or_else(|| string_at(raw, &["confidence", "label"]))
    {
        match value.as_str() {
            "high" => ActionabilityConfidence::High,
            "medium" => ActionabilityConfidence::Medium,
            _ => ActionabilityConfidence::Low,
        }
    } else {
        let has_source_fix = fix_location.is_some_and(is_source_fix_location);
        if replay.is_some_and(|r| r.status == "reproduced") && has_source_fix {
            ActionabilityConfidence::High
        } else if has_source_fix {
            ActionabilityConfidence::Medium
        } else {
            ActionabilityConfidence::Low
        }
    };
    // An entry the harness drove directly with unproven public-API reachability
    // cannot read as high-confidence — cap it at `medium`.
    if matches!(base, ActionabilityConfidence::High)
        && entry_path.is_some_and(|entry| entry.attacker_reachable == Some(false))
    {
        return ActionabilityConfidence::Medium;
    }
    base
}

fn location_at(raw: &Value, path: &[&str], reason: &str) -> Option<FixLocation> {
    let location = path
        .iter()
        .try_fold(raw, |current, component| current.get(*component))?;
    let path_value = string_at(location, &["path"]).or_else(|| string_at(location, &["file"]))?;
    Some(FixLocation {
        path: path_value,
        line: location.get("line").and_then(Value::as_u64),
        col: location.get("col").and_then(Value::as_u64),
        reason: reason.to_owned(),
    })
}

fn sanitizer_stack_location(raw: &Value) -> Option<FixLocation> {
    let frames = raw.pointer("/exception/stack").and_then(Value::as_array)?;
    // In the C++ standard library, when nothing of the project called it.
    let mut in_library = None;
    for frame in frames {
        let function = string_at(frame, &["function"]).unwrap_or_default();
        if is_runtime_frame(&function) || is_allocator_frame(&function) {
            continue;
        }
        let Some(file) = string_at(frame, &["file"]) else {
            continue;
        };
        if file.starts_with('(') || is_runtime_internal_location(&file) {
            continue;
        }
        // A glibc-internal source file (libio/iofread.c, sysdeps/.../memmove.S)
        // is never the developer's fix site — the project caller above it is.
        if is_libc_frame(&function, Some(&file)) {
            continue;
        }
        // A Rust toolchain stdlib frame (core::ptr::copy_nonoverlapping at
        // library/core) is never the fix site either — the first in-project Rust
        // frame above it is (#32).
        if is_rust_stdlib_frame(&function, Some(&file)) {
            continue;
        }
        // Never resolve the fix to bhf's own generated harness (the
        // `bhf_run_one`/`main` frames in `<work>/auto/<id>/main.c`): that
        // frame is the harness freeing/decoding the fabricated inputs it built,
        // not a target site. Skip it so the location names real target code, or
        // resolves to `None` for a harness-only stack (then the harness-artifact
        // verdict demotion classifies it). Mirrors `sink_from`.
        if is_harness_frame(&function, Some(&file)) {
            continue;
        }
        let of_the_library = is_cpp_stdlib_frame(&function_head(&function), Some(&file));
        let location = FixLocation {
            path: file,
            line: frame.get("line").and_then(Value::as_u64),
            col: None,
            reason: "sanitizer_top_non_runtime_frame".to_owned(),
        };
        if !of_the_library {
            return Some(location);
        }
        in_library.get_or_insert(location);
    }
    in_library
}

/// The original-source fault site of an escaped exception, populated by the
/// finding emitter after remapping the instrumented-copy line back to the
/// developer's source. Absent for findings without a line map (C/sanitizer).
fn exception_source_location(raw: &Value) -> Option<FixLocation> {
    let path = string_at(raw, &["exception", "source_file"])?;
    let line = raw
        .get("exception")
        .and_then(|exception| exception.get("source_line"))
        .and_then(Value::as_u64);
    Some(FixLocation {
        path,
        line,
        col: None,
        reason: "exception_source".to_owned(),
    })
}

fn explicit_raise_location(raw: &Value) -> Option<FixLocation> {
    if let Some(location) =
        location_at(raw, &["exception", "explicit_raise"], "explicit_raise_site")
    {
        return Some(location);
    }
    if string_at(raw, &["classification"]).as_deref() != Some("explicit_raise") {
        return None;
    }
    let handler_seq = raw
        .pointer("/handler/sequence_index")
        .and_then(Value::as_u64);
    let handler_exception = string_at(raw, &["handler", "exception_name"]);
    let raises = raw.get("raises").and_then(Value::as_array)?;
    raises
        .iter()
        .filter(|raise| {
            handler_seq.is_none_or(|seq| {
                raise
                    .get("sequence_index")
                    .and_then(Value::as_u64)
                    .unwrap_or(u64::MAX)
                    < seq
            }) && handler_exception.as_deref().is_none_or(|name| {
                string_at(raise, &["exception_name"])
                    .is_none_or(|raise_name| raise_name.eq_ignore_ascii_case(name))
            })
        })
        .filter_map(|raise| {
            let path = string_at(raise, &["file"])?;
            Some((
                raise.get("sequence_index").and_then(Value::as_u64),
                FixLocation {
                    path,
                    line: raise.get("line").and_then(Value::as_u64),
                    col: None,
                    reason: "explicit_raise_site".to_owned(),
                },
            ))
        })
        .max_by_key(|(sequence_index, _location)| *sequence_index)
        .map(|(_sequence_index, location)| location)
}

fn is_source_fix_location(location: &FixLocation) -> bool {
    // A function-only sink frame (`sink_frame_no_source`) names the faulting
    // routine but resolves no source line, so it is not strong enough to count
    // as a real source-fix site for verdict / confidence purposes. The legacy
    // `finding_json_path` reason (older on-disk records) likewise does not count.
    !matches!(
        location.reason.as_str(),
        "finding_json_path" | "sink_frame_no_source"
    )
}

fn is_blocking_resource_kind(kind: &str) -> bool {
    matches!(
        kind,
        "network_unreachable" | "file_missing" | "env_var_missing" | "dlopen_failed"
    )
}

fn handler_location(raw: &Value) -> Option<FixLocation> {
    let handler = raw.get("handler")?;
    let path = string_at(handler, &["handler_file"])?;
    Some(FixLocation {
        path,
        line: handler.get("handler_line").and_then(Value::as_u64),
        col: None,
        reason: "handler_site".to_owned(),
    })
}

fn next_steps_for(
    verdict: Verdict,
    fix_location: Option<&FixLocation>,
    prosthetics: &Prosthetics,
) -> Vec<String> {
    match verdict {
        Verdict::LabOnly => prosthetics
            .items
            .iter()
            .map(|item| {
                format!(
                    "Replace {} '{}' with the real dependency before claiming attacker reachability.",
                    item.kind, item.name
                )
            })
            .collect(),
        Verdict::Blocked => vec![
            "Provide the missing real resource and rerun in attacking mode to test the path without substitutions."
                .to_owned(),
        ],
        Verdict::Unknown => vec![
            "Replay the testcase and collect source-location evidence before using this as a security gate."
                .to_owned(),
        ],
        Verdict::RealReachable | Verdict::LikelyReachable => fix_location
            .map(|location| vec![format!("Inspect {} as the primary fix location.", location.path)])
            .unwrap_or_default(),
    }
}

fn target_name(raw: &Value) -> String {
    string_at(raw, &["target", "subprogram"])
        .or_else(|| string_at(raw, &["target", "harness_id"]))
        .or_else(|| string_at(raw, &["harness_id"]))
        .unwrap_or_else(|| "unknown".to_owned())
}

fn impact_from_severity(severity: &str) -> Impact {
    match severity.to_ascii_lowercase().as_str() {
        "critical" => Impact::Critical,
        "high" => Impact::High,
        "medium" => Impact::Medium,
        "low" => Impact::Low,
        "info" | "informational" => Impact::Info,
        _ => Impact::Unknown,
    }
}

fn is_runtime_frame(function: &str) -> bool {
    let normalized = function.to_ascii_lowercase();
    if normalized.starts_with("__asan")
        || normalized.starts_with("__ubsan")
        || normalized.starts_with("llvm")
        || normalized.contains("sanitizer")
        || normalized.contains("libc_start")
        || normalized == "main"
        // The CRT entry stub: a harness-only / CRT-only stack must not resolve its
        // sink or fix location to `_start` (aligns with cluster.rs NOISE_EXACT) (#38).
        || normalized == "_start"
    {
        return true;
    }
    is_cpp_runtime_frame(function) || is_libc_runtime_function(&function_head(function))
}

/// libc / system primitives that surface as a stack frame but are never the
/// project's sink — the real call site is the project frame ABOVE them. Covers
/// glibc stdio internals (`_IO_fread`, `_IO_file_xsgetn`), the `__GI_` /
/// `__libc_` aliases, and the mem/str builtins a sanitizer flags an overrun
/// inside (`memcpy`, `strlen`). Allocator primitives are handled separately by
/// [`is_allocator_frame`].
fn is_libc_runtime_function(head: &str) -> bool {
    let f = head.to_ascii_lowercase();
    if f.starts_with("_io_") || f.starts_with("__gi_") || f.starts_with("__libc_") {
        return true;
    }
    if is_libc_string_routine(&f) {
        return true;
    }
    // glibc's per-CPU variants of the string routines (`__memcmp_avx2_movbe`,
    // `__memmove_avx_unaligned_erms`, `__strlen_evex`): `__<routine>_<isa>`.
    if let Some(rest) = f.strip_prefix("__") {
        if let Some((routine, _variant)) = rest.split_once('_') {
            return is_libc_string_routine(routine);
        }
    }
    matches!(
        f.as_str(),
        "fread" | "fwrite" | "fgets" | "fputs" | "fputc" | "fgetc" | "getc" | "putc"
    )
}

/// The `mem*`/`str*`/`wcs*` routines a sanitizer flags an overrun inside; the
/// caller above them is where the bad length or pointer came from.
fn is_libc_string_routine(lower: &str) -> bool {
    matches!(
        lower,
        "memcpy"
            | "memmove"
            | "memset"
            | "memcmp"
            | "bcmp"
            | "memchr"
            | "memrchr"
            | "rawmemchr"
            | "memmem"
            | "mempcpy"
            | "strlen"
            | "strnlen"
            | "strcmp"
            | "strncmp"
            | "strcasecmp"
            | "strncasecmp"
            | "strcpy"
            | "stpcpy"
            | "strncpy"
            | "stpncpy"
            | "strcat"
            | "strncat"
            | "strchr"
            | "strchrnul"
            | "strrchr"
            | "strstr"
            | "strspn"
            | "strcspn"
            | "strpbrk"
            | "strtok"
            | "strdup"
            | "strndup"
            | "wmemcmp"
            | "wmemcpy"
            | "wmemset"
            | "wcslen"
            | "wcscmp"
            | "wcsncmp"
            | "wcscpy"
    )
}

/// A sanitizer-runtime interceptor frame (`__interceptor_memcpy`,
/// `___interceptor_strlen`, `MemcmpInterceptorCommon(...)`): the runtime's
/// wrapper around a libc call, never the project's code.
fn is_sanitizer_interceptor(head: &str) -> bool {
    let f = head.to_ascii_lowercase();
    f.starts_with("__interceptor_")
        || f.starts_with("___interceptor_")
        || f.starts_with("__sanitizer")
        || f.ends_with("interceptorcommon")
}

/// A frame whose source is the sanitizer runtime (`compiler-rt`,
/// `sanitizer_common`).
fn is_sanitizer_runtime_file(file: Option<&str>) -> bool {
    file.is_some_and(|file| {
        let lower = file.to_ascii_lowercase();
        lower.contains("compiler-rt/") || lower.contains("sanitizer_common")
    })
}

/// A libc, sanitizer-runtime or interceptor frame: never the project's root
/// cause, whichever of them the faulting PC landed in. Matches by symbol
/// (`memcmp`, `bcmp`, `__memcmp_avx2_movbe`, `MemcmpInterceptorCommon`) and by
/// source path (glibc's `sysdeps/`, `string/`, `csu/` component paths, the
/// sanitizer runtime's `compiler-rt` sources). Shared by the sink search here
/// and by crash clustering, so both start at the same first project frame.
pub fn is_runtime_noise_frame(function: &str, file: Option<&str>) -> bool {
    let head = function_head(function);
    is_libc_runtime_function(&head)
        || is_cpp_runtime_frame(&head)
        || is_sanitizer_interceptor(&head)
        || is_libc_frame(function, file)
        || is_sanitizer_runtime_file(file)
}

/// Namespaces of the C++ standard library and its runtime: libstdc++'s
/// `std::` and `__gnu_cxx::` (libc++'s `std::__1::` is under `std::`), and
/// the C++ ABI runtime.
const CPP_STDLIB_NAMESPACES: &[&str] = &["std::", "__gnu_cxx::", "__gnu_debug::", "__cxxabiv1::"];

/// Whether a frame (its function with the argument list stripped) is C++
/// standard-library code: a function in one of [`CPP_STDLIB_NAMESPACES`],
/// also when the demangler printed a template's return type first
/// (`void std::vector<...>::_M_realloc_append<...>`), or any frame in a
/// standard-library header (libstdc++'s and libc++'s `include/c++/`, MSVC's
/// `VC/Tools/MSVC/<version>/include/`).
pub fn is_cpp_stdlib_frame(function: &str, file: Option<&str>) -> bool {
    let name = without_return_type(function);
    if CPP_STDLIB_NAMESPACES
        .iter()
        .any(|namespace| name.starts_with(namespace))
    {
        return true;
    }
    file.is_some_and(|file| {
        let path = file.replace('\\', "/").to_ascii_lowercase();
        path.contains("/include/c++/")
            || (path.contains("/vc/tools/msvc/") && path.contains("/include/"))
    })
}

/// A demangled function name without the return type the demangler prints
/// before a template function's name: the text after the last space outside
/// `<...>` and `(...)`.
fn without_return_type(function: &str) -> &str {
    let mut depth = 0_i32;
    let mut start = 0;
    for (index, ch) in function.char_indices() {
        match ch {
            '<' | '(' => depth += 1,
            // `operator->` closes nothing.
            '>' | ')' => depth = (depth - 1).max(0),
            ' ' if depth == 0 => start = index + 1,
            _ => {}
        }
    }
    &function[start..]
}

/// What a C++ compiler or its runtime puts between the code that failed and
/// `std::terminate()`: g++'s contract checks have a wrapper in each file
/// (`__tu_terminate_wrapper`), whose line is the file's last, a `noexcept` function
/// calls `__clang_call_terminate` or is found by the unwinder.
pub fn is_cpp_runtime_frame(function: &str) -> bool {
    let head = function_head(function);
    ["__tu_has_violation", "__cxa_", "_Unwind_", "__cxxabiv1::"]
        .iter()
        .any(|prefix| head.starts_with(prefix))
        || matches!(
            head.as_str(),
            "__tu_terminate_wrapper"
                | "__clang_call_terminate"
                | "__gxx_personality_v0"
                | "__gnu_cxx::__verbose_terminate_handler"
                | "std::terminate"
                | "std::__terminate"
                | "abort_message"
                | "demangling_terminate_handler"
        )
}

/// glibc component dirs no project names its own source dirs after, so a
/// frame path starting with one is libc whatever its function.
const LIBC_COMPONENT_DIRS: &[&str] = &[
    "libio/",
    "sysdeps/",
    "string/",
    "malloc/",
    "stdio-common/",
    "stdlib/",
    "wcsmbs/",
    "time/",
];

/// glibc component dirs whose names projects use for their own sources too
/// (`./io/scaled_reader.cpp` in a build made with `-ffile-prefix-map=<src>=.`), each
/// with the basenames of glibc's own sources there (an entry ending in `*` is
/// a prefix). A frame path under one of these dirs is libc when its file is
/// one of glibc's, whose static helpers (`parse_expression` in
/// `posix/regcomp.c`, `call_init` in `elf/dl-init.c`) carry no reserved
/// prefix, or when its function is libc's own ([`is_libc_internal_function`]).
const SHARED_LIBC_COMPONENT_DIRS: &[(&str, &[&str])] = &[
    // Process start-up: `csu/libc-start.c`, `nptl/libc_start_call_main.h`.
    (
        "csu/",
        &[
            "libc-*",
            "init-first.c",
            "check_fds.c",
            "static-reloc.c",
            "errno.c",
            "errno-loc.c",
            "dso_handle.c",
            "version.c",
        ],
    ),
    (
        "nptl/",
        &[
            "pthread_*",
            "libc_*",
            "libc-*",
            "nptl*",
            "sem_*",
            "thrd_*",
            "mtx_*",
            "cnd_*",
            "tss_*",
            "lowlevellock*",
            "futex-internal.c",
            "elision-*",
            "allocatestack.c",
            "cancellation.c",
            "cleanup*",
            "descr.h",
            "unwind.c",
            "tpp.c",
            "events.c",
            "register-atfork.c",
            "call_once.c",
        ],
    ),
    // `assert()` failures, signal delivery and the dynamic loader.
    ("assert/", &["assert.c", "assert-perr.c", "__assert.c"]),
    (
        "signal/",
        &[
            "sigaction.c",
            "raise.c",
            "sigsetops.c",
            "sigprocmask.c",
            "sigreturn.c",
            "sigsuspend.c",
            "sigwait.c",
            "sigtimedwait.c",
            "sigqueue.c",
            "sigaltstack.c",
            "killpg.c",
            "allocrtsig.c",
        ],
    ),
    (
        "posix/",
        &[
            "regcomp.c",
            "regexec.c",
            "regex.c",
            "regex_internal.*",
            "glob.c",
            "glob64.c",
            "globfree.c",
            "globfree64.c",
            "glob_pattern_p.c",
            "glob-lstat-compat.c",
            "fnmatch.c",
            "fnmatch_loop.c",
            "wordexp.c",
            "getopt.c",
            "getopt1.c",
            "execvp.c",
            "execvpe.c",
            "execl.c",
            "execle.c",
            "execlp.c",
            "spawn.c",
            "spawnp.c",
            "spawni.c",
            "spawn_faction_*",
            "sysconf.c",
            "confstr.c",
        ],
    ),
    ("elf/", &["dl-*", "rtld*", "ldconfig.c"]),
    (
        "misc/",
        &[
            "syslog.c",
            "tsearch.c",
            "hsearch.c",
            "hsearch_r.c",
            "lsearch.c",
            "insremque.c",
            "getpass.c",
            "getusershell.c",
            "mntent.c",
            "mntent_r.c",
            "getttyent.c",
            "init-misc.c",
            "getauxval.c",
            "efgcvt*",
            "qefgcvt*",
        ],
    ),
    (
        "io/",
        &[
            "fts.c",
            "fts64*",
            "ftw.c",
            "ftw64*",
            "lockf.c",
            "lockf64.c",
            "getdirname.c",
        ],
    ),
    ("dlfcn/", &["dl*", "sdl*", "libc_dl*"]),
];

/// For a component-relative path under one of [`SHARED_LIBC_COMPONENT_DIRS`],
/// whether it names one of glibc's own sources there; `None` elsewhere.
fn shared_libc_component(rest: &str) -> Option<bool> {
    SHARED_LIBC_COMPONENT_DIRS
        .iter()
        .find_map(|(dir, sources)| {
            let file = rest.strip_prefix(dir)?;
            Some(
                !file.contains('/')
                    && sources.iter().any(|source| match source.strip_suffix('*') {
                        Some(prefix) => file.starts_with(prefix),
                        None => file == *source,
                    }),
            )
        })
}

/// `file` as glibc's component-relative form: leading `../` and `./` dropped
/// and each `dir/..` pair collapsed (`signal/../sysdeps/posix/raise.c` is
/// `sysdeps/posix/raise.c`).
fn libc_component_path(file: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in file.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    continue;
                }
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

/// A glibc-internal *source file* (not a target source). glibc builds with
/// component-relative paths (`libio/iofread.c`, `../sysdeps/.../memmove.S`), so
/// a frame whose file begins with one of the component dirs no project shares
/// ([`LIBC_COMPONENT_DIRS`], after stripping leading `../`/`./` and collapsing
/// `dir/..`) is libc, never the project sink. Anchored at the path start so a
/// real target path like `/home/u/proj/string/parse.c` does NOT match. Paths
/// under the component dirs projects share (`io/`, `misc/`, `posix/`, ...) need
/// the file's name or the frame's function to decide: see [`is_libc_frame`].
pub fn is_libc_source_file(file: Option<&str>) -> bool {
    let Some(file) = file else {
        return false;
    };
    if file.starts_with('/') {
        return false;
    }
    let rest = libc_component_path(file);
    LIBC_COMPONENT_DIRS.iter().any(|dir| rest.starts_with(dir))
}

/// A glibc frame by its source path, function and module: a path under a
/// component dir no project shares ([`is_libc_source_file`]); a path under one
/// projects share too (`io/`, `misc/`, `posix/`, `elf/`, `signal/`, ...) that
/// names one of glibc's own sources there (`posix/regcomp.c`,
/// `elf/dl-init.c`) or whose function is libc-internal (`__libc_*`, `__GI_*`,
/// `_IO_*`, `_dl_*`, `__*`, `abort`, `raise`, `_start`, ...); or an
/// unsymbolized frame in libc or the dynamic loader
/// (`(/lib/x86_64-linux-gnu/libc.so.6+0x29d90)`).
pub fn is_libc_frame(function: &str, file: Option<&str>) -> bool {
    let Some(file) = file else {
        return false;
    };
    if is_libc_source_file(Some(file)) || is_libc_module(file) {
        return true;
    }
    if file.starts_with('/') {
        return false;
    }
    shared_libc_component(&libc_component_path(file))
        .is_some_and(|glibc_source| glibc_source || is_libc_internal_function(function))
}

/// A glibc or dynamic-loader function: the reserved `__`/`_IO_`/`_dl_`
/// prefixes and the few public entry points that show on crash stacks.
fn is_libc_internal_function(function: &str) -> bool {
    let head = function_head(function);
    // `pthread_cond_wait@@GLIBC_2.3.2`
    let name = head.split('@').next().unwrap_or_default().trim();
    if ["__libc_", "__GI_", "_IO_", "_dl_", "__", "pthread_"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
    {
        return true;
    }
    matches!(
        name,
        "abort"
            | "raise"
            | "_start"
            | "__restore_rt"
            | "start_thread"
            | "clone"
            | "clone3"
            | "dl_main"
            | "dl_iterate_phdr"
            | "dlopen"
            | "dlmopen"
            | "dlsym"
            | "dlvsym"
            | "dlclose"
            | "dlerror"
    )
}

/// An unsymbolized frame's module, as the sanitizer prints it in place of a
/// source position (`(/lib/x86_64-linux-gnu/libc.so.6+0x29d90)`), naming libc
/// or the dynamic loader. On macOS libc is several modules
/// (`(libsystem_c.dylib:arm64e+0x7833c)`).
fn is_libc_module(file: &str) -> bool {
    let Some(module) = file.strip_prefix('(') else {
        return false;
    };
    let path = module.split('+').next().unwrap_or_default();
    let name = path.rsplit('/').next().unwrap_or_default();
    name.starts_with("libc.so")
        || name.starts_with("libc-2.")
        || name.starts_with("ld-linux")
        || name.starts_with("ld.so")
        || name.starts_with("ld-musl")
        || name.starts_with("libc.musl")
        || name.starts_with("libsystem_")
}

/// The bare callable name with any argument list / trailing `()` stripped, so
/// `nsvg__createParser()` becomes `nsvg__createParser` and
/// `bhf_run_one(unsigned char const*, unsigned long)` becomes
/// `bhf_run_one`. The literal `(anonymous namespace)` scope token is NOT an
/// argument list, so `pugi::impl::(anonymous namespace)::strlength_wide(const
/// wchar_t*)` keeps its full qualified name up to the real argument paren.
fn function_head(function: &str) -> String {
    match arg_list_paren_index(function) {
        Some(idx) => function[..idx].trim().to_owned(),
        None => function.trim().to_owned(),
    }
}

/// Byte index of the `(` that opens the trailing argument list, skipping the
/// `(anonymous namespace)` scope token (a non-argument parenthetical embedded
/// in a qualified C++ name) and ignoring `(` nested inside template `<...>`.
/// `None` when the name carries no argument list.
fn arg_list_paren_index(s: &str) -> Option<usize> {
    const ANON: &str = "(anonymous namespace)";
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut angle = 0i32;
    while i < bytes.len() {
        match bytes[i] {
            b'<' => angle += 1,
            b'>' if angle > 0 => angle -= 1,
            b'(' if angle <= 0 => {
                if s[i..].starts_with(ANON) {
                    i += ANON.len();
                    continue;
                }
                return Some(i);
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Allocator / deallocator primitives that are never the project sink — the real
/// project allocation/free site is the caller above them.
fn is_allocator_frame(function: &str) -> bool {
    let normalized = function_head(function).to_ascii_lowercase();
    matches!(
        normalized.as_str(),
        "malloc"
            | "calloc"
            | "realloc"
            | "reallocarray"
            | "free"
            | "cfree"
            | "aligned_alloc"
            | "posix_memalign"
            | "memalign"
            | "valloc"
            | "pvalloc"
    ) || normalized.starts_with("operator new")
        || normalized.starts_with("operator delete")
        || normalized.starts_with("_znw")
        || normalized.starts_with("_zna")
        || normalized.starts_with("_zdl")
        || normalized.starts_with("_zda")
}

/// A Rust standard-library allocation/plumbing frame (`alloc::raw_vec::RawVecInner
/// ::with_capacity_in`, `alloc::alloc::realloc_nonnull`, `__rust_alloc`, …). These
/// are never the project's leak site — a LeakSanitizer report whose entire stack
/// is such frames is a `Vec`/arena allocation the one-shot harness drops, not a
/// real leak (G5).
fn is_rust_std_alloc_frame(function: &str) -> bool {
    let f = function_head(function).to_ascii_lowercase();
    f.contains("alloc::")
        || f.contains("rawvec")
        || f.contains("with_capacity")
        || f.contains("realloc_nonnull")
        || f.starts_with("__rust_alloc")
        || f.starts_with("__rust_realloc")
        || f.starts_with("__rust_dealloc")
        || f.contains("__rdl_")
}

/// A Rust toolchain standard-library frame (`core::ptr::copy_nonoverlapping`,
/// `alloc::vec::Vec::<T>::push`, `std::io::...`) — by function head (`core::`,
/// `alloc::`, `std::`, incl. the trait-impl `<core::...>` form) or by source path
/// (the rustc-shipped `.../library/{core,alloc,std}/...`,
/// `.../rustlib/src/rust/library/...`, `/rustc/<hash>/library/...`). Such a frame
/// is the Rust stdlib, never the project's sink: the real fault site is the first
/// IN-PROJECT frame above it (e.g. `json::short::Short::from_slice`, not
/// `core::ptr::copy_nonoverlapping`). Mirrors `is_libc_source_file`/`is_libc_runtime_function`
/// for the native Rust lane (#32).
fn is_rust_stdlib_frame(function: &str, file: Option<&str>) -> bool {
    let head = function_head(function);
    if head.starts_with("core::")
        || head.starts_with("alloc::")
        || head.starts_with("std::")
        || head.starts_with("<core::")
        || head.starts_with("<alloc::")
        || head.starts_with("<std::")
    {
        return true;
    }
    file.is_some_and(|file| {
        let lower = file.to_ascii_lowercase();
        lower.contains("/rustlib/src/rust/library/")
            || lower.contains("/library/core/")
            || lower.contains("/library/alloc/")
            || lower.contains("/library/std/")
            || (lower.contains("/rustc/") && lower.contains("/library/"))
    })
}

/// A LeakSanitizer finding whose stack has NO target-crate frame — every frame is
/// allocator / sanitizer-runtime / harness / Rust-std-alloc plumbing, or the stack
/// is empty (unattributable). Such a leak is the `Document`/`Vec` arena the
/// auto-harness allocates and drops in one shot, flagged because LSan never sees
/// the free — noise, not an exploitable bug. Demoted to lab-only (G5).
fn is_rust_alloc_only_leak(raw: &Value) -> bool {
    if classify_bug(raw) != BugClass::MemoryLeak {
        return false;
    }
    match raw.pointer("/exception/stack").and_then(Value::as_array) {
        None => false, // no stack recorded — leave normal verdict logic alone
        Some(frames) if frames.is_empty() => true, // leak with no attributable frame
        Some(frames) => frames.iter().all(|frame| {
            let func = string_at(frame, &["function"]).unwrap_or_default();
            let file = string_at(frame, &["file"]);
            func.is_empty()
                || is_runtime_frame(&func)
                || is_allocator_frame(&func)
                || is_rust_std_alloc_frame(&func)
                || is_harness_frame(&func, file.as_deref())
                || is_libc_frame(&func, file.as_deref())
        }),
    }
}

/// A native memory-corruption crash whose FAULTING operation is the generated
/// harness itself, not the target: the crash carries a stack, the top meaningful
/// (non-runtime, non-allocator) frame is a bhf harness frame, and no target
/// frame resolves at all (`sink_from` is `None`). This is the auto-harness
/// freeing the pointer fields it fabricated for a by-pointer struct parameter —
/// e.g. fuzzing a tomlc99 `eat_token(context_t*, …)` internal, where the harness
/// builds the `context_t` with malloc'd `start`/`stop`/`tok.ptr` buffers, the
/// target reassigns or frees one of them, and the harness's own cleanup then
/// double-/invalid-frees. bhf manufactured the fault, so it is NOT an
/// attacker-reachable target vulnerability. Demoted to lab-only — still surfaced,
/// never reported as likely/real-reachable critical.
///
/// Conservative by construction: gated to the native memory-corruption classes
/// (managed-runtime exceptions and oracle findings don't use this stack shape),
/// requires a POSITIVE harness frame (a merely symbol-less stack is left alone),
/// and bails the instant any frame resolves to target code (`sink_from`).
fn is_harness_cleanup_artifact(raw: &Value) -> bool {
    match classify_bug(raw) {
        BugClass::DoubleFree
        | BugClass::UseAfterFree
        | BugClass::HeapBufferOverflow
        | BugClass::StackBufferOverflow
        | BugClass::GlobalBufferOverflow
        | BugClass::NullDeref
        | BugClass::WildSegv
        | BugClass::UndefinedBehavior(_) => {}
        _ => return false,
    }
    let Some(frames) = raw.pointer("/exception/stack").and_then(Value::as_array) else {
        return false;
    };
    if frames.is_empty() {
        return false;
    }
    // A target frame resolved → genuine site, never demote.
    if sink_from(raw).is_some() {
        return false;
    }
    // The fault is positively in the generated harness (not just an
    // unattributable symbol-less stack).
    frames.iter().any(|frame| {
        let func = string_at(frame, &["function"]).unwrap_or_default();
        let file = string_at(frame, &["file"]);
        !func.is_empty() && is_harness_frame(&func, file.as_deref())
    })
}

/// A recovered Go panic raised BY a `Must*` function. By Go convention a `MustX`
/// function is a panic-on-error wrapper around an `X` that returns an error
/// (fastjson `MustParse`, regexp `MustCompile`, template `Must`): panicking on
/// invalid input is its DOCUMENTED contract, not a defect — and the non-panic
/// variant `X` is the meaningful fuzz target, discovered and fuzzed separately.
/// Demoted to lab-only so the by-design panic doesn't read as a real finding.
///
/// Conservative: fires only for a recovered Go panic whose PANICKING frame (the
/// top non-runtime frame, i.e. the function that called `panic`) is itself the
/// `Must*` function. A genuine runtime panic (nil deref / index OOB) raised
/// deeper inside the callee surfaces a non-`Must*` top frame and is left alone,
/// and so is one in the `Must*` function's own body (#399): Go's runtime
/// faults read `runtime error: …`, and only an explicit `panic` is the contract.
fn is_go_must_panic(raw: &Value) -> bool {
    let name = string_at(raw, &["exception", "name"]).unwrap_or_default();
    let message = string_at(raw, &["exception", "message"]).unwrap_or_default();
    let is_go_panic = name.eq_ignore_ascii_case("ASAN_GO_PANIC")
        || name.eq_ignore_ascii_case("go-panic")
        || message.starts_with("Go panic");
    if !is_go_panic {
        return false;
    }
    let raised = message
        .strip_prefix("Go panic:")
        .unwrap_or(&message)
        .trim_start();
    if raised.starts_with("runtime error:") {
        return false;
    }
    let Some(frames) = raw.pointer("/exception/stack").and_then(Value::as_array) else {
        return false;
    };
    frames
        .iter()
        .find_map(|frame| {
            let func = string_at(frame, &["function"])?;
            (!func.is_empty() && !is_runtime_frame(&func)).then_some(func)
        })
        .is_some_and(|func| is_go_must_function(&func))
}

/// Whether a (possibly package-qualified) Go function name follows the `MustX`
/// panic-wrapper convention: `Must` immediately followed by an upper-case letter
/// (or nothing). `github.com/x/y.MustParse` and `(*T).MustCompile` match;
/// `Mustang` / `must_lower` do not.
fn is_go_must_function(qualified: &str) -> bool {
    let simple = qualified.rsplit('.').next().unwrap_or(qualified);
    let simple = simple.trim_matches(|c| matches!(c, '(' | ')' | '*' | ' '));
    simple
        .strip_prefix("Must")
        .is_some_and(|rest| rest.chars().next().is_none_or(|c| c.is_ascii_uppercase()))
}

/// A native C/C++ assertion (BHF-415) whose failed expression is an ENUM-DOMAIN
/// PRECONDITION over a single discriminator — `x == A || x == B || x == C`, every
/// clause comparing the SAME identifier for equality against a NAMED constant (an
/// enum member, not a numeric/null literal). This is the "the discriminator must
/// be one of these enum values" contract (tinycbor `cbor_encode_floating_point`'s
/// `cbor_assert(fpType == CborHalfFloatType || fpType == CborFloatType || fpType
/// == CborDoubleType)`): the auto-harness fuzzes the discriminator parameter out
/// of its declared domain, so any out-of-range byte trips it — a harness-supplied
/// precondition, not a target defect. Demoted to lab-only (still surfaced), never
/// deleted.
///
/// Tightly gated so a GENUINE assertion still surfaces: requires (a) a native
/// assertion oracle, (b) at least TWO `IDENT == CONST` alternatives joined by
/// `||`, (c) the SAME left-hand identifier in every clause, and (d) every
/// right-hand side a named constant carrying an upper-case letter. A relational
/// invariant (`len < cap`, `i < count`, `ptr != NULL`) has no `==`-disjunction
/// shape and keeps its normal verdict.
fn is_native_assertion_enum_domain_precondition(raw: &Value) -> bool {
    let is_native_assert = string_at(raw, &["oracle", "name"]).as_deref()
        == Some("native-assertion-contract")
        || string_at(raw, &["rule_id"]).as_deref() == Some("BHF-415");
    if !is_native_assert {
        return false;
    }
    let Some(expr) = oracle_evidence_value(raw, "expression") else {
        return false;
    };
    is_enum_domain_membership_expr(&expr)
}

fn is_enum_domain_membership_expr(expr: &str) -> bool {
    let clauses: Vec<&str> = expr.split("||").collect();
    if clauses.len() < 2 {
        return false;
    }
    let mut lhs_ident: Option<String> = None;
    for clause in clauses {
        let c = clause.trim_matches(|ch: char| ch.is_whitespace() || ch == '(' || ch == ')');
        let Some((lhs, rhs)) = c.split_once("==") else {
            return false;
        };
        let lhs = lhs.trim();
        let rhs = rhs.trim();
        if !is_simple_c_identifier(lhs) || !is_named_enum_constant(rhs) {
            return false;
        }
        match &lhs_ident {
            None => lhs_ident = Some(lhs.to_owned()),
            Some(prev) if prev != lhs => return false,
            _ => {}
        }
    }
    lhs_ident.is_some()
}

/// A single unqualified C identifier (the discriminator parameter): a letter/`_`
/// head then alnum/`_`. A field access (`e->type`) or compound expression is NOT
/// simple and is left alone (conservative).
fn is_simple_c_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// A NAMED enum constant on the RHS of a domain check: an identifier (optionally
/// `::`/`.`-qualified) carrying at least one upper-case letter (`CborHalfFloatType`,
/// `CBOR_HALF`). Excludes numeric / `null` / lowercase-local operands so the
/// demotion only fires on a true enum-membership contract.
fn is_named_enum_constant(s: &str) -> bool {
    s.chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':' || c == '.')
        && s.chars().any(|c| c.is_ascii_uppercase())
}

/// A precondition (a C++26 `pre`, an Ada `Pre`) of the function that the harness
/// calls. The caller has to meet it, and the harness calls with any value; when the
/// target's own code is the caller, that is a bug of the target.
fn is_precondition_of_the_entry(raw: &Value) -> bool {
    let exception = |field: &str| string_at(raw, &["exception", field]).unwrap_or_default();
    if exception("name") == "CONTRACT_VIOLATION" {
        let frames = raw.pointer("/exception/stack").and_then(Value::as_array);
        let mut frames = frames.into_iter().flatten().filter_map(|frame| {
            let function = string_at(frame, &["function"])?;
            let file = string_at(frame, &["file"]);
            (!is_runtime_frame(&function)).then_some((function, file))
        });
        let mut in_harness = || {
            frames
                .next()
                .map(|(function, file)| is_harness_frame(&function, file.as_deref()))
        };
        return exception("check").starts_with("pre(")
            && in_harness() == Some(false)
            && in_harness() == Some(true);
    }
    // Ada checks one before the first statement, and with it the first breadcrumb.
    let message = exception("message");
    let Some((file, line)) = message
        .strip_prefix("failed precondition from ")
        .and_then(|place| place.split_once(':'))
    else {
        return false;
    };
    let line = line.split(|c: char| !c.is_ascii_digit()).next();
    let line = line.and_then(|line| line.parse::<u64>().ok());
    let declared = raw.pointer("/target/line").and_then(Value::as_u64);
    raw.get("last_breadcrumb").and_then(Value::as_u64) == Some(0)
        && string_at(raw, &["target", "source_path"])
            .is_some_and(|path| path.rsplit(['/', '\\']).next() == Some(file))
        && declared
            .zip(line)
            .is_some_and(|(declared, line)| declared <= line)
}

/// A Rust `assert!`-style RELATIONAL contract panic: the panic message ties two
/// caller-supplied operands together in a containment/ordering precondition
/// (`bytes::Bytes::slice_ref`: "subset is out of bounds: self = …, subset = …";
/// "subset pointer (…) is smaller than self pointer (…)"). The auto-harness builds
/// the receiver and the argument INDEPENDENTLY, so any input trips the contract —
/// a relational-precondition false positive (G6). Conservative: only fires when
/// the bug is NOT a memory-corruption sanitizer class (those classify away from
/// `Unknown`) and the message is NOT a standard-library bounds panic (which can be
/// a genuine OOB). Demoted to lab-only, never deleted.
fn is_relational_contract_panic(raw: &Value) -> bool {
    if classify_bug(raw) != BugClass::Unknown {
        return false;
    }
    let msg = string_at(raw, &["exception", "message"])
        .unwrap_or_default()
        .to_ascii_lowercase();
    if msg.is_empty() {
        return false;
    }
    // Standard-library bounds panics can be real OOB bugs — never demote them.
    if msg.contains("the len is")
        || msg.contains("out of range for slice")
        || msg.contains("but the index is")
        || msg.contains("slice index starts at")
    {
        return false;
    }
    (msg.contains("subset")
        && (msg.contains("out of bounds")
            || msg.contains("smaller than")
            || msg.contains("contained")
            || msg.contains("self")))
        || msg.contains("must be contained")
        || msg.contains("is not contained")
        || msg.contains("must point into")
        || msg.contains("does not point into")
}

/// A fixed-width read of a too-short fuzzed slice — byteorder's documented length
/// precondition (#467). `ByteOrder::read_u32/u64/u128(buf: &[u8])` read a FIXED
/// `&buf[..N]` prefix and panic ("range end index N out of range for slice of
/// length M") when the fuzzed `buf` is shorter than one primitive unit. The
/// language's bounds check caught it safely; it is the same noise as any
/// byte-reader fed a too-short slice, not a memory-safety bug.
///
/// Gated tightly so a genuine over-read is never masked:
///   - the `range end index N` form is a CONSTANT-range slice read (`&buf[..N]`);
///     a real over-index produces the `the len is X but the index is Y` form,
///     which is explicitly left untouched ([`is_relational_contract_panic`] and
///     `stdlib_index_oob_panic_is_not_demoted` both preserve it), and
///   - `N` must be a primitive integer byte-width {1,2,4,8,16}: a parser that
///     reads a length field then over-indexes lands on an arbitrary `N`, never
///     exactly a primitive width, so its findings keep their normal verdict.
fn is_fixed_width_slice_read_panic(raw: &Value) -> bool {
    let msg = string_at(raw, &["exception", "message"])
        .unwrap_or_default()
        .to_ascii_lowercase();
    // "...range end index {n} out of range for slice of length {m}"
    let Some((_, after)) = msg.split_once("range end index ") else {
        return false;
    };
    let Some((n_str, tail)) = after.split_once(" out of range for slice of length ") else {
        return false;
    };
    let Ok(n) = n_str.trim().parse::<u64>() else {
        return false;
    };
    let Some(m) = tail
        .trim()
        .split(|c: char| !c.is_ascii_digit())
        .next()
        .and_then(|s| s.parse::<u64>().ok())
    else {
        return false;
    };
    matches!(n, 1 | 2 | 4 | 8 | 16) && m < n
}

/// A heap buffer bhf's generated harness allocated for a pointer parameter it
/// passes without a length, as [`harness_sized_buffer`] finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessSizedBuffer {
    /// The harness variable holding the buffer, when its allocation statement
    /// names one.
    pub variable: Option<String>,
    /// Where the harness allocated it, `main.c:76`.
    pub site: Option<String>,
}

/// The decode helpers of `bhf_decode.h` that allocate a NUL-terminated string
/// for a parameter that takes no length.
const LENGTHLESS_STRING_DECODERS: &[&str] = &[
    "bhf_c_string",
    "bhf_c_string_out",
    "bhf_c_format_string",
    "bhf_wc_string",
];

/// Whether bhf's generated harness allocated the buffer a memory access hit
/// (`access` is `finding.json` `exception.access`): the first allocation
/// frame that is neither sanitizer runtime nor allocator is harness code (a
/// `bhf_*` decode helper, the generated `bhf_run_one`). `Some(false)` for a
/// project allocation and for the fuzz driver's own copy of the input, which
/// is the target's real input, not state the harness made; `None` when the
/// access records no allocation stack or no frame past the allocator.
pub fn allocated_by_harness(access: &Value) -> Option<bool> {
    let frame = access
        .get("alloc_stack")
        .and_then(Value::as_array)?
        .iter()
        .find(|frame| {
            let function = string_at(frame, &["function"]).unwrap_or_default();
            let file = string_at(frame, &["file"]);
            !function.is_empty()
                && !is_runtime_noise_frame(&function, file.as_deref())
                && !is_allocator_frame(&function)
        })?;
    let function = string_at(frame, &["function"]).unwrap_or_default();
    let file = string_at(frame, &["file"]);
    if file
        .as_deref()
        .is_some_and(|file| file.replace('\\', "/").ends_with("bhf_driver.c"))
    {
        return Some(false);
    }
    Some(is_harness_frame(&function, file.as_deref()))
}

/// Whether `bhf auto` found the crash to be a read of a fixed device-register
/// address (`environment_origin.kind` `mmio_register`): the host has no device
/// there, so the fault is the missing peripheral, not the input.
pub fn is_device_register_fault(raw: &Value) -> bool {
    raw.pointer("/environment_origin/kind")
        .and_then(Value::as_str)
        == Some("mmio_register")
}

/// Whether [`harness_sized_buffer`] finds one.
pub fn is_harness_sized_buffer_overflow(raw: &Value) -> bool {
    harness_sized_buffer(raw).is_some()
}

/// A heap overflow of a buffer the generated harness allocated and sized
/// itself for a pointer parameter that takes no length: a decoded C string
/// (`bhf_c_string` and its relatives), or a copy of the input whose allocating
/// statement in the generated `bhf_run_one` passes no length companion with
/// it. Whether a real caller can pass a buffer that short is the entry's
/// contract, which bhf cannot see, so the crash is precondition-dependent and
/// not read as reachable from input.
///
/// The generated `bhf_run_one` also allocates buffers that it passes WITH a
/// length: the buffer of a `(buf, len)` pair, an output buffer with its
/// capacity, a NUL-terminated copy passed with a length. Every such companion
/// is declared from the buffer as `(buf ? cap : 0)`, so the allocating
/// statement is read from the harness source (the allocation frame's file and
/// line) and a buffer with a companion does not count. Nor does a buffer the
/// project allocated, the driver's input buffer, or an allocation whose source
/// is not a bhf-generated harness or cannot be read.
pub fn harness_sized_buffer(raw: &Value) -> Option<HarnessSizedBuffer> {
    let access = raw.pointer("/exception/access")?;
    if access.pointer("/region/kind").and_then(Value::as_str) != Some("heap")
        || !matches!(
            access.pointer("/region/relation").and_then(Value::as_str),
            Some("after" | "before")
        )
    {
        return None;
    }
    let mut frames = access
        .get("alloc_stack")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|frame| {
            let function = string_at(frame, &["function"]).unwrap_or_default();
            let file = string_at(frame, &["file"]);
            !function.is_empty()
                && !is_runtime_noise_frame(&function, file.as_deref())
                && !is_allocator_frame(&function)
        });
    let frame = frames.next()?;
    let function = function_head(&string_at(frame, &["function"]).unwrap_or_default());
    let file = string_at(frame, &["file"]).unwrap_or_default();
    if file.replace('\\', "/").ends_with("bhf_driver.c") {
        return None;
    }
    let line = frame.get("line").and_then(Value::as_u64);
    if LENGTHLESS_STRING_DECODERS.contains(&function.as_str()) {
        // The statement that called the decoder names the variable.
        let caller = frames.next();
        let statement = caller.and_then(|caller| {
            let file = string_at(caller, &["file"])?;
            generated_harness_line(&file, caller.get("line").and_then(Value::as_u64)?)
        });
        let variable = statement.as_deref().and_then(|statement| {
            assigned_variable(statement, |part| part.contains(&format!("{function}(")))
        });
        let site = caller.and_then(frame_site);
        return Some(HarnessSizedBuffer { variable, site });
    }
    if function != "bhf_run_one" {
        return None;
    }
    let source = generated_harness_source(&file)?;
    let statement = source
        .lines()
        .nth(usize::try_from(line?).ok()?.checked_sub(1)?)?;
    let variable = assigned_variable(statement, is_allocation)?;
    if passes_length_with(&source, &variable) {
        return None;
    }
    Some(HarnessSizedBuffer {
        variable: Some(variable),
        site: frame_site(frame),
    })
}

/// `main.c:76` for a frame with a file and line.
fn frame_site(frame: &Value) -> Option<String> {
    let file = string_at(frame, &["file"])?;
    let line = frame.get("line").and_then(Value::as_u64)?;
    let base = file.rsplit(['/', '\\']).next().unwrap_or(&file).to_owned();
    Some(format!("{base}:{line}"))
}

/// The text of a source file bhf generated as a harness: it carries the
/// `bhf harness format` stamp in its first lines. `None` for any other file,
/// a missing one, or one too large to be a harness.
fn generated_harness_source(file: &str) -> Option<String> {
    const MAX_HARNESS_SOURCE: u64 = 16 * 1024 * 1024;
    let path = Path::new(file);
    if !path.is_absolute() || std::fs::metadata(path).ok()?.len() > MAX_HARNESS_SOURCE {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    text.lines()
        .take(8)
        .any(|line| line.contains("bhf harness format"))
        .then_some(text)
}

fn generated_harness_line(file: &str, line: u64) -> Option<String> {
    let source = generated_harness_source(file)?;
    let index = usize::try_from(line).ok()?.checked_sub(1)?;
    source.lines().nth(index).map(str::to_owned)
}

fn is_allocation(statement: &str) -> bool {
    ["malloc(", "calloc(", "realloc("]
        .iter()
        .any(|call| statement.contains(call))
}

/// The variable a statement of `line` assigns, for the one statement that
/// `matches`: `buf` in `uint8_t * buf = (uint8_t *)malloc(n)`. `None` when no
/// statement or more than one matches, or the assigned name is not a plain
/// identifier (`items[i] = ...`).
fn assigned_variable(line: &str, matches: impl Fn(&str) -> bool) -> Option<String> {
    let mut found = line.split(';').filter(|part| matches(part));
    let statement = found.next()?;
    if found.next().is_some() {
        return None;
    }
    let (target, _) = statement.split_once('=')?;
    let target = target.trim_end();
    let name: String = target
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let starts_well = name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    (starts_well && name.len() < target.len()).then_some(name)
}

/// Whether the harness passes a length with `variable`: the generated
/// companion of a buffer is declared as `(variable ? capacity : 0)`.
fn passes_length_with(source: &str, variable: &str) -> bool {
    source.contains(&format!("({variable} ? "))
}

/// What a finding's reachability verdict (`actionability.verdict`) rests on,
/// in words: the evidence behind it or the lack of it. A verdict inferred from
/// the entry's signature says so; an entry nothing was recorded for reads as
/// not assessed. `entry` names the fuzzed function when the caller knows it
/// (the record itself often names only the harness).
pub fn reachability_statement(raw: &Value, entry: Option<&str>) -> String {
    let verdict = string_at(raw, &["actionability", "verdict"]).unwrap_or_default();
    let reachability = string_at(raw, &["input_reachability"])
        .or_else(|| string_at(raw, &["target", "input_reachability"]));
    let basis = ReachabilityBasisText::of(raw);
    let entry = match entry.map(str::trim).filter(|name| !name.is_empty()) {
        Some(name) => format!("the entry `{name}`"),
        None => match string_at(raw, &["target", "subprogram"]) {
            Some(name) => format!("the entry `{name}`"),
            None => "the fuzzed entry".to_owned(),
        },
    };
    match verdict.as_str() {
        "real_reachable" => "reachable: a replay reproduced the crash and the fix location is in \
                             the project's source"
            .to_owned(),
        "likely_reachable" => match reachability.as_deref() {
            Some("attacker_reachable") => format!(
                "the signature of {entry} matches an input-taking shape{}, so likely reachable \
                 from input; not proven (inferred from its signature; bhf's harness calls it \
                 directly)",
                basis
                    .as_ref()
                    .and_then(ReachabilityBasisText::reason)
                    .map(|reason| format!(" because {reason}"))
                    .unwrap_or_default()
            ),
            Some("ipc_channel_reachable") => format!(
                "input reached {entry} through a virtualized IPC channel, so likely reachable \
                 from input; not proven (attacker control depends on who can write to that channel)"
            ),
            Some("registered_entry_point") => {
                match basis.as_ref().and_then(|basis| basis.via.as_deref()) {
                    Some(via) => format!(
                        "{entry} is passed to `{via}` in its source file, which registers it as a \
                         task, interrupt or callback, so it likely runs on event-supplied data; \
                         not proven (attacker control depends on the event that triggers it)"
                    ),
                    None => format!(
                        "{entry} is registered as a task, interrupt or callback (bhf's call-graph \
                         scan of its source; the call it matched was not recorded), so it likely \
                         runs on event-supplied data; not proven (attacker control depends on the \
                         event that triggers it)"
                    ),
                }
            }
            Some("channel_consumer") => {
                match basis.as_ref().and_then(|basis| basis.via.as_deref()) {
                    Some(via) => {
                        let what = if via == "volatile_pointer" {
                            "memory through a volatile pointer (the memory-mapped register idiom)"
                                .to_owned()
                        } else {
                            format!("a message with `{via}`")
                        };
                        format!(
                            "{entry} reads {what} in its body, so it likely consumes that \
                             channel's data; not proven (attacker control depends on who writes \
                             to it)"
                        )
                    }
                    None => format!(
                        "{entry} reads a message queue, bus or device register (bhf's call-graph \
                         scan of its source; the call it matched was not recorded), so it likely \
                         consumes that channel's data; not proven (attacker control depends on \
                         who writes to it)"
                    ),
                }
            }
            _ => format!(
                "reachability not assessed: nothing records how input reaches {entry}; the \
                 crash reproduces through bhf's harness, which calls it directly"
            ),
        },
        "lab_only" => {
            if let Some(buffer) = harness_sized_buffer(raw) {
                let what = match &buffer.variable {
                    Some(variable) => format!("the overflowed buffer `{variable}`"),
                    None => "the overflowed buffer".to_owned(),
                };
                let at = buffer
                    .site
                    .map(|site| format!(" (allocated at {site})"))
                    .unwrap_or_default();
                format!(
                    "precondition-dependent: {what} was sized by bhf's harness{at} for a \
                     pointer parameter passed without a length; whether a real caller can pass \
                     a buffer this short depends on the entry's contract, which bhf cannot see"
                )
            } else if raw
                .pointer("/actionability/prosthetics/used")
                .and_then(Value::as_bool)
                == Some(true)
            {
                "reproducible in the lab only: the crash needed a value a build-recovery stub \
                 or fake supplied"
                    .to_owned()
            } else {
                match reachability.as_deref() {
                    Some("reachability_unproven")
                        if basis.as_ref().is_some_and(|b| b.rule == "internal_linkage") =>
                    {
                        format!(
                            "reproducible in the lab; {entry} has internal linkage (`static`), so \
                             nothing outside its file calls it directly{}; reachability from \
                             input is unproven",
                            basis
                                .as_ref()
                                .and_then(ReachabilityBasisText::shape)
                                .map(|shape| format!(" although {shape}"))
                                .unwrap_or_default()
                        )
                    }
                    // The classifier reads parameter types with the file's
                    // typedefs resolved when it records doing so.
                    Some("reachability_unproven") => format!(
                        "reproducible in the lab; the signature of {entry}{} does not match an \
                         input-taking shape (a read-only byte buffer, or a parser-named entry \
                         with a length), so reachability from input is unproven",
                        if basis.as_ref().is_some_and(|b| b.typedefs_resolved) {
                            ", with its typedefs resolved,"
                        } else {
                            ""
                        }
                    ),
                    Some("output_serializer") => format!(
                        "reproducible in the lab; {entry} looks like an output serializer, so \
                         reachability from input is unproven"
                    ),
                    _ => "reproducible in the lab; reachability from input is unproven".to_owned(),
                }
            }
        }
        "blocked" => {
            "blocked: the path needed a resource the run did not have, so reachability was not \
             tested"
                .to_owned()
        }
        _ => "not assessed".to_owned(),
    }
}

/// Caveats on a finding's reachability for states bhf's harness made that
/// real callers may never produce: an `input` (the one shown or judged) that is
/// empty or all zero bytes, so every argument decoded from it is zero, and a
/// method that ran on an object the harness built (the receiver entry of
/// `decoded_args`, which says how). Empty for anything else.
pub fn harness_state_caveats(raw: &Value, input: Option<&[u8]>) -> Vec<String> {
    let mut caveats = Vec::new();
    if let Some(input) = input.filter(|input| input.iter().all(|byte| *byte == 0)) {
        let what = if input.is_empty() {
            "the input is empty, so every scalar argument is 0 and every buffer is empty"
        } else {
            "the input is all zero bytes, so every argument decoded from it is zero"
        };
        caveats.push(format!(
            "{what}: a real caller may never pass all-zero arguments; check that one can before \
             treating this as reachable"
        ));
    }
    let receiver = raw
        .get("decoded_args")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|arg| {
            string_at(arg, &["role"]).as_deref() == Some("receiver")
                && string_at(arg, &["name"]).as_deref() == Some("receiver")
        });
    if let Some(receiver) = receiver {
        let how = string_at(receiver, &["decoder"])
            .filter(|how| !how.trim().is_empty())
            .unwrap_or_else(|| "how is not recorded".to_owned());
        caveats.push(format!(
            "the method ran on an object bhf's harness constructed ({how}); real callers may \
             never put the object in that state"
        ));
    }
    caveats
}

/// A finding's `input_reachability_basis`, read for its wording.
struct ReachabilityBasisText {
    rule: String,
    param: Option<String>,
    spelled_type: Option<String>,
    resolved_type: Option<String>,
    typedefs_resolved: bool,
    /// What a `call_graph_provenance` scan matched (a registrar, a receive
    /// call, or `volatile_pointer`).
    via: Option<String>,
}

impl ReachabilityBasisText {
    fn of(raw: &Value) -> Option<Self> {
        let basis = raw
            .get("input_reachability_basis")
            .or_else(|| raw.pointer("/actionability/entry_path/reachability_basis"))
            .filter(|basis| basis.is_object())?;
        Some(Self {
            rule: string_at(basis, &["rule"])?,
            param: string_at(basis, &["param"]),
            spelled_type: string_at(basis, &["spelled_type"]),
            resolved_type: string_at(basis, &["resolved_type"]),
            typedefs_resolved: basis
                .get("typedefs_resolved")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            via: string_at(basis, &["via"]).filter(|via| !via.is_empty()),
        })
    }

    /// `parameter `buf` (`const u8_t *`, resolves to `const uint8_t *`)`.
    fn parameter(&self) -> Option<String> {
        let param = self.param.as_deref()?;
        let types = match (self.spelled_type.as_deref(), self.resolved_type.as_deref()) {
            (Some(spelled), Some(resolved)) => {
                format!(" (`{spelled}`, resolves to `{resolved}`)")
            }
            (Some(spelled), None) => format!(" (`{spelled}`)"),
            _ => String::new(),
        };
        Some(format!("parameter `{param}`{types}"))
    }

    /// What made the signature input-taking, by the rule that decided it.
    fn shape(&self) -> Option<String> {
        let parameter = self.parameter()?;
        let what = match self.rule.as_str() {
            "const_byte_buffer" | "internal_linkage" => "is a read-only byte buffer",
            "parser_name_with_length" => {
                "is a read-only buffer of a parser-named entry that also takes a length"
            }
            "mutable_parser_buffer" => {
                "is a byte buffer of a parser-named entry that also takes a length"
            }
            "byte_scalar_parser" => "is the one input byte of a parser-named entry",
            _ => return None,
        };
        Some(format!("{parameter} {what}"))
    }

    /// The reason a signature verdict of input-reachable rests on.
    fn reason(&self) -> Option<String> {
        (self.rule != "internal_linkage")
            .then(|| self.shape())
            .flatten()
    }
}

/// A frame location a language runtime prints for its own code, which has no
/// source file a developer could fix: V8's builtins (`<anonymous>`, `native`,
/// `node:internal/...`) and the `<...>` pseudo-files of other runtimes
/// (`<frozen importlib._bootstrap>`, `<string>`, `<built-in>`).
fn is_runtime_internal_location(file: &str) -> bool {
    let file = file.trim();
    file == "native" || file.starts_with("node:") || (file.starts_with('<') && file.ends_with('>'))
}

/// The bhf harness scaffolding (entry shims + the generated `main`), which
/// drives the input but is not where the target's bug lives. Shared with the
/// report writeup so the rendered crash Stack can trim these synthetic-driver
/// frames using the SAME predicate the sink computation relies on, instead of
/// duplicating the frame-name knowledge.
pub fn is_harness_frame(function: &str, file: Option<&str>) -> bool {
    let head = function_head(function);
    if head.starts_with("bhf_")
        // The generated decode helpers (`bhf_c_string`, `bhf_take_*`, ...) live in
        // the copied-in runtime header `bhf_decode.h`; a leak/crash whose top
        // frame is one of them is bhf scaffolding, not a target site.
        || head.starts_with("bhf_")
        || head == "LLVMFuzzerTestOneInput"
        || head == "LLVMFuzzerRunDriver"
    {
        return true;
    }
    file.is_some_and(|file| {
        let lower = file.to_ascii_lowercase();
        let name = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
        // The driver's own `main`, by name too: a project can have an
        // `auto/main.c` (or `auto/domain.c`) of its own.
        (head == "main"
            && lower.contains("/auto/")
            && matches!(name, "main.cpp" | "main.cc" | "main.c"))
            // The copied-in decode/runtime headers (`bhf_decode.h`,
            // `bhf_cov.*`) and any `*_runtime/` tree (`c_runtime/`,
            // `rust_runtime/`, `java_runtime/`, ...) are bhf's own code.
            || lower.contains("bhf_decode")
            || lower.contains("bhf_cov")
            || lower.contains("_runtime/")
    })
}

/// The sink of a finding record: the top project frame on its crash stack,
/// chosen as for `actionability.sink`, else its oracle or message location.
/// For callers that compare a reproduced crash with a recorded one using the
/// same selection rules.
pub fn sink_for_finding(raw: &Value) -> Option<Sink> {
    sink_from(raw)
}

/// Where execution goes wrong: the top project frame on the crash stack. Skips
/// sanitizer-runtime frames, allocator primitives, and the bhf harness, and the C++
/// standard library when the project called it.
/// Prefers the topmost frame that resolved to a source file (`Sink.file`/`line`
/// populated); falls back to the topmost meaningful frame even when it carries
/// only a function name.
fn sink_from(raw: &Value) -> Option<Sink> {
    let Some(frames) = raw.pointer("/exception/stack").and_then(Value::as_array) else {
        // Some UBSan/runtime emitters put the only source location at the start
        // of the diagnostic message (`file:line:col: runtime error: ...`). Use it
        // when no structured stack or oracle sink was recorded.
        return oracle_sink(raw)
            .or_else(|| exception_source_sink(raw))
            .or_else(|| exception_message_sink(raw));
    };
    let mut fallback: Option<Sink> = None;
    let mut in_library: Option<Sink> = None;
    for frame in frames {
        let function = string_at(frame, &["function"]).unwrap_or_default();
        if function.is_empty() || is_runtime_frame(&function) || is_allocator_frame(&function) {
            continue;
        }
        let file = string_at(frame, &["file"]).filter(|file| !file.starts_with('('));
        if file.as_deref().is_some_and(is_runtime_internal_location) {
            continue;
        }
        if is_harness_frame(&function, file.as_deref())
            || is_runtime_noise_frame(&function, file.as_deref())
            || is_rust_stdlib_frame(&function, file.as_deref())
        {
            continue;
        }
        let sink = Sink {
            file: file.clone(),
            line: frame.get("line").and_then(Value::as_u64),
            function: function_head(&function),
        };
        if is_cpp_stdlib_frame(&sink.function, sink.file.as_deref()) {
            in_library.get_or_insert(sink);
        } else if sink.file.is_some() {
            return Some(sink);
        } else {
            fallback.get_or_insert(sink);
        }
    }
    fallback
        .or(in_library)
        .or_else(|| oracle_sink(raw))
        .or_else(|| exception_source_sink(raw))
        .or_else(|| exception_message_sink(raw))
}

#[derive(Debug)]
struct MessageSourceLocation {
    file: String,
    line: u64,
    col: Option<u64>,
}

/// Parse the source prefix used by UBSan and several language runtimes:
/// `file:line:col: runtime error: ...` (or `file:line: ...`). The first numeric
/// colon-delimited component is the line, which also preserves Windows drive
/// prefixes such as `C:\\src\\file.c:12:4`.
fn message_source_location(raw: &Value) -> Option<MessageSourceLocation> {
    let message = string_at(raw, &["exception", "message"])?;
    let parts: Vec<&str> = message.split(':').collect();
    let line_idx = parts
        .iter()
        .position(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))?;
    if line_idx == 0 {
        return None;
    }
    let file = parts[..line_idx].join(":").trim().to_owned();
    if file.is_empty() {
        return None;
    }
    let line = parts[line_idx].parse::<u64>().ok()?;
    let col = parts
        .get(line_idx + 1)
        .filter(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|part| part.parse::<u64>().ok());
    Some(MessageSourceLocation { file, line, col })
}

/// The source site an emitter recorded beside the message
/// (`exception.source_file`/`source_line`), as the COBOL attribution records
/// the line libcob named. It goes before the message's own prefix, which
/// names a file only when the message starts with one (#424).
fn exception_source(raw: &Value) -> Option<(String, Option<u64>)> {
    let file =
        string_at(raw, &["exception", "source_file"]).filter(|file| !file.trim().is_empty())?;
    let line = raw.pointer("/exception/source_line").and_then(|line| {
        line.as_u64()
            .or_else(|| line.as_str().and_then(|line| line.trim().parse().ok()))
            .filter(|line| *line > 0)
    });
    Some((file, line))
}

fn exception_source_sink(raw: &Value) -> Option<Sink> {
    let (file, line) = exception_source(raw)?;
    let function = string_at(raw, &["target", "subprogram"])
        .or_else(|| string_at(raw, &["target", "function"]))
        .or_else(|| string_at(raw, &["target", "name"]))
        .unwrap_or_default();
    Some(Sink {
        file: Some(file),
        line,
        function,
    })
}

fn exception_message_sink(raw: &Value) -> Option<Sink> {
    let location = message_source_location(raw)?;
    let function = string_at(raw, &["target", "subprogram"])
        .or_else(|| string_at(raw, &["target", "function"]))
        .or_else(|| string_at(raw, &["target", "name"]))
        .unwrap_or_default();
    Some(Sink {
        file: Some(location.file),
        line: Some(location.line),
        function,
    })
}

fn exception_message_location(raw: &Value) -> Option<FixLocation> {
    let location = message_source_location(raw)?;
    Some(FixLocation {
        path: location.file,
        line: Some(location.line),
        col: location.col,
        reason: "exception_message_source".to_owned(),
    })
}

/// Derive a [`Sink`] for an oracle hit from its declared `source` evidence —
/// the site-stable `file:line:function` location a native-assertion oracle
/// (BHF-415) records — so oracle findings populate the report's sink columns
/// instead of leaving them blank. `None` for oracles that carry no source
/// location (their defect is behavioral; the evidence, not a sink, is the signal).
fn oracle_sink(raw: &Value) -> Option<Sink> {
    let source = oracle_evidence_value(raw, "source")?;
    parse_source_location(&source)
}

/// Read an oracle hit's `evidence[].value` for `key` from `oracle.evidence`.
fn oracle_evidence_value(raw: &Value, key: &str) -> Option<String> {
    raw.get("oracle")?
        .get("evidence")?
        .as_array()?
        .iter()
        .find(|item| item.get("key").and_then(Value::as_str) == Some(key))
        .and_then(|item| item.get("value").and_then(Value::as_str))
        .filter(|value| !value.trim().is_empty())
        .map(ToOwned::to_owned)
}

/// Parse a `file:line:function` (or `file:line`, or bare `file`) assertion
/// source location into a [`Sink`]. The first purely-numeric `:`-delimited
/// component is the line; everything before it is the file, everything after is
/// the function.
fn parse_source_location(source: &str) -> Option<Sink> {
    let source = source.trim();
    if source.is_empty() {
        return None;
    }
    let parts: Vec<&str> = source.split(':').collect();
    let line_idx = parts
        .iter()
        .position(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    match line_idx {
        Some(idx) => {
            let file = parts[..idx].join(":");
            let function = parts[idx + 1..].join(":");
            Some(Sink {
                file: (!file.trim().is_empty()).then_some(file),
                line: parts[idx].parse::<u64>().ok(),
                // A bare `file:line` source carries no function. Leave it BLANK
                // rather than inventing the file basename as the function name — a
                // filename in a `sink_function` column is misleading (the static
                // emitter now supplies the real enclosing function as a third
                // `:function` segment when it knows it).
                function: function.trim().to_owned(),
            })
        }
        // No line component: treat the whole token as a function name.
        None => Some(Sink {
            file: None,
            line: None,
            function: source.to_owned(),
        }),
    }
}

/// Where attacker input enters: the fuzzed entry point (from `entry_path`) plus
/// the reproducer file that drives it.
fn source_from(raw: &Value, entry_path: Option<&EntryPath>) -> Option<Source> {
    let entry = entry_path?;
    let testcase = string_at(raw, &["paths", "testcase"])
        .or_else(|| Some(entry.source.clone()).filter(|source| !source.trim().is_empty()))
        .unwrap_or_else(|| "testcase.bin".to_owned());
    Some(Source {
        kind: entry.kind.clone(),
        entry: entry.target.clone(),
        testcase,
    })
}

/// Coarse memory-safety / fault classification derived from the sanitizer name,
/// exception name, and message. Drives the plain-English explanation and the
/// bug-class fix hint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BugClass {
    HeapBufferOverflow,
    StackBufferOverflow,
    GlobalBufferOverflow,
    UseAfterFree,
    DoubleFree,
    MemoryLeak,
    NullDeref,
    WildSegv,
    /// An UndefinedBehaviorSanitizer check (or the generic undefined-behavior
    /// class), by check family.
    UndefinedBehavior(UbCheck),
    Timeout,
    OutOfMemory,
    /// Reachable assertion / `abort()` / `SIGABRT` with no memory-safety class.
    ReachableAssertion,
    /// Integer or floating-point divide-by-zero (`SIGFPE`).
    DivideByZero,
    /// Stack exhaustion from uncontrolled / unbounded recursion (distinct from a
    /// stack-buffer-overflow, which corrupts a fixed on-stack buffer).
    StackExhaustion,
    /// An uncaught / unhandled exception escaping a managed runtime (e.g. a JVM
    /// `Throwable`), terminating the process.
    UncaughtException,
    /// A Rust bounds-checked panic — an array/slice index or slice-range that ran
    /// past the bounds (`ASAN_RUST_PANIC_INDEX_OUT_OF_BOUNDS`, "index out of
    /// bounds", "range end index N out of range for slice of length M", "slice
    /// index starts at"). The language caught a DETECTED out-of-bounds access
    /// safely; the underlying defect is still an out-of-bounds read/write.
    IndexOutOfBounds,
    /// A TEMPORAL stack error — a stale/expired stack pointer used after its
    /// frame returned (`stack-use-after-return`, CWE-562) or its lexical scope
    /// ended (`stack-use-after-scope`, CWE-825). Distinct from the SPATIAL
    /// [`BugClass::StackBufferOverflow`] (CWE-121): the storage was reused, not
    /// overrun, so the fix is lifetime, not bounds.
    StaleStackPointerUse,
    /// A memory or string copy whose source and destination overlap
    /// (`memcpy-param-overlap`, `strcpy-param-overlap`, ...), which the C
    /// standard leaves undefined (CWE-475).
    OverlappingCopy,
    /// Input-controlled text reached a command a shell or process-execution
    /// API runs (CWE-78): the program misbehaved, nothing crashed.
    CommandInjection,
    /// The interpreter of an interpreted lane (named) died by SIGSEGV with no
    /// report of its own. Code it runs cannot corrupt memory, so this is its
    /// native stack running out under deep recursion (CWE-674), not a
    /// memory-safety bug in the target.
    InterpreterCrash(&'static str),
    Unknown,
}

/// The UndefinedBehaviorSanitizer check families bhf explains and advises on
/// separately. UBSan's NULL and division-by-zero checks map to
/// [`BugClass::NullDeref`] and [`BugClass::DivideByZero`] instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UbCheck {
    IntegerOverflow,
    IndexOutOfBounds,
    VlaBound,
    InvalidShift,
    MissingReturn,
    Unreachable,
    InvalidValueLoad,
    FloatCastOverflow,
    ImplicitConversion,
    PointerOverflow,
    Misaligned,
    ObjectSize,
    TypeMismatch,
    InvalidBuiltin,
    Generic,
}

impl UbCheck {
    fn slug(self) -> &'static str {
        match self {
            Self::IntegerOverflow => "integer-overflow",
            Self::IndexOutOfBounds => "array-index-out-of-bounds",
            Self::VlaBound => "invalid-vla-bound",
            Self::InvalidShift => "invalid-shift",
            Self::MissingReturn => "missing-return",
            Self::Unreachable => "unreachable",
            Self::InvalidValueLoad => "invalid-value-load",
            Self::FloatCastOverflow => "float-cast-overflow",
            Self::ImplicitConversion => "implicit-conversion",
            Self::PointerOverflow => "pointer-overflow",
            Self::Misaligned => "misaligned-access",
            Self::ObjectSize => "insufficient-object-size",
            Self::TypeMismatch => "type-mismatch",
            Self::InvalidBuiltin => "invalid-builtin-use",
            Self::Generic => "undefined-behavior",
        }
    }
}

impl BugClass {
    fn slug(self) -> &'static str {
        match self {
            Self::StaleStackPointerUse => "stale-stack-pointer-use",
            Self::HeapBufferOverflow => "heap-buffer-overflow",
            Self::StackBufferOverflow => "stack-buffer-overflow",
            Self::GlobalBufferOverflow => "global-buffer-overflow",
            Self::UseAfterFree => "use-after-free",
            Self::DoubleFree => "double-free",
            Self::MemoryLeak => "memory-leak",
            Self::NullDeref => "null-deref",
            Self::WildSegv => "segv",
            Self::UndefinedBehavior(check) => check.slug(),
            Self::Timeout => "timeout",
            Self::OutOfMemory => "out-of-memory",
            Self::ReachableAssertion => "reachable-assertion",
            Self::DivideByZero => "divide-by-zero",
            Self::StackExhaustion => "stack-exhaustion",
            Self::UncaughtException => "uncaught-exception",
            Self::IndexOutOfBounds => "index-out-of-bounds",
            Self::OverlappingCopy => "overlapping-copy",
            Self::CommandInjection => "command-injection",
            Self::InterpreterCrash(_) => "interpreter-crash",
            Self::Unknown => "unknown",
        }
    }
}

/// Whether a SEGV report's faulting address is in the first memory page
/// (`< 0x1000`). ASan prints `SEGV on unknown address 0x000000000010 (pc ...)`;
/// `hay` is the lower-cased name+message. A sub-page fault is a near-null
/// dereference (a null base pointer plus a small field/element offset), the
/// CWE-476 class — not a wild pointer (#30).
fn segv_sub_page_fault(hay: &str) -> bool {
    let Some(idx) = hay.find("address 0x") else {
        return false;
    };
    let hex: String = hay[idx + "address 0x".len()..]
        .chars()
        .take_while(char::is_ascii_hexdigit)
        .collect();
    if hex.is_empty() {
        return false;
    }
    u64::from_str_radix(&hex, 16).is_ok_and(|addr| addr < 0x1000)
}

/// The part of a report message classification may read: the text after a
/// UBSan `runtime error:` marker, else after a leading `<file>:<line>[:<col>]:`
/// source prefix or GNAT's `<file>:<line>[:<col>] ` one (`parser.adb:17 range
/// check failed`), else the whole message. The source path is never part of
/// it, so a directory or unit named `zoom`, `timeout`, `oom_check` or
/// `division_by_zero` cannot change the bug class.
fn classification_text(message: &str) -> &str {
    if let Some((_, after)) = message.split_once("runtime error:") {
        return after.trim();
    }
    if let Some(rest) = gnat_location_rest(message) {
        return rest;
    }
    let mut fields = message.splitn(4, ':');
    let file = fields.next().unwrap_or("");
    let numeric = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let rest: Vec<&str> = fields.collect();
    let prefixed = !file.trim().is_empty() && !file.contains(char::is_whitespace);
    match rest.as_slice() {
        [line, col, tail] if prefixed && numeric(line) && numeric(col) => tail.trim(),
        [line, tail @ ..] if prefixed && numeric(line) && !tail.is_empty() => {
            let skip = file.len() + 1 + line.len() + 1;
            message.get(skip..).unwrap_or(message).trim()
        }
        _ => message,
    }
}

/// The message after a GNAT-style location, `<file>:<line> ` or
/// `<file>:<line>:<col> ` (digits then a space, no colon), when `<file>` has no
/// whitespace and names a source file by its extension.
fn gnat_location_rest(message: &str) -> Option<&str> {
    const SOURCE_EXTENSIONS: &[&str] = &[
        "adb", "ads", "ada", "c", "h", "cc", "cpp", "cxx", "c++", "hh", "hpp", "hxx", "inl", "m",
        "mm", "rs", "go", "f", "f77", "f90", "f95", "f03", "f08", "for", "cob", "cbl",
    ];
    let (file, rest) = message.split_once(':')?;
    let (_, extension) = file.rsplit_once('.')?;
    if file.is_empty()
        || file.contains(char::is_whitespace)
        || !SOURCE_EXTENSIONS.contains(&extension.to_ascii_lowercase().as_str())
    {
        return None;
    }
    let digits = |text: &str| text.bytes().take_while(u8::is_ascii_digit).count();
    let line = digits(rest);
    if line == 0 {
        return None;
    }
    let mut tail = &rest[line..];
    if let Some(after) = tail.strip_prefix(':') {
        let column = digits(after);
        if column == 0 {
            return None;
        }
        tail = &after[column..];
    }
    tail.starts_with(' ').then(|| tail.trim())
}

/// Whether `word` occurs in `hay` as a whole word (bounded by non-alphanumeric
/// characters), so `oom` matches `ASAN_OOM` but not `zoom` or `room`.
fn has_word(hay: &str, word: &str) -> bool {
    hay.match_indices(word).any(|(start, _)| {
        let before = hay[..start].chars().next_back();
        let after = hay[start + word.len()..].chars().next();
        !before.is_some_and(char::is_alphanumeric) && !after.is_some_and(char::is_alphanumeric)
    })
}

/// The UBSan check kind of a UBSan finding, from structured fields first: the
/// kind in `exception.name` (`UBSAN_MISSING_RETURN`), then UBSan's check name
/// (`exception.check`), and only then the report text after `runtime error:`.
/// `None` for a finding that is not UBSan's, and for a fatal signal, which its runtime
/// reports as ASan's does.
fn ubsan_kind(raw: &Value, name: &str, sanitizer: &str, message: &str) -> Option<&'static str> {
    let upper = name.to_ascii_uppercase();
    let prefixed = upper.strip_prefix("UBSAN_");
    let is_signal = message.starts_with("ERROR: UndefinedBehaviorSanitizer: ");
    if is_signal || (sanitizer != "ubsan" && prefixed.is_none()) {
        return None;
    }
    // `UBSAN_MISSING_RETURN`, or a bare `missing-return` on a UBSan record.
    let named = prefixed
        .unwrap_or(&upper)
        .to_ascii_lowercase()
        .replace('_', "-");
    let structured = Some(named.as_str())
        .and_then(|kind| {
            finding_rules::ubsan::KINDS
                .iter()
                .copied()
                .find(|known| *known == kind)
        })
        .filter(|kind| *kind != "undefined-behavior");
    if structured.is_some() {
        return structured;
    }
    if let Some(kind) = string_at(raw, &["exception", "check"])
        .and_then(|check| finding_rules::ubsan::kind_for_check_name(&check))
    {
        return Some(kind);
    }
    Some(finding_rules::ubsan::kind_for_message(classification_text(
        message,
    )))
}

/// The bug class of a UBSan kind.
fn class_for_ubsan_kind(kind: &str) -> BugClass {
    let check = match kind {
        "null-pointer-dereference" => return BugClass::NullDeref,
        "division-by-zero" => return BugClass::DivideByZero,
        "signed-integer-overflow" | "unsigned-integer-overflow" => UbCheck::IntegerOverflow,
        "out-of-bounds-access" => UbCheck::IndexOutOfBounds,
        "invalid-vla-bound" => UbCheck::VlaBound,
        "invalid-shift" => UbCheck::InvalidShift,
        "missing-return" => UbCheck::MissingReturn,
        "unreachable" => UbCheck::Unreachable,
        "invalid-value-load" => UbCheck::InvalidValueLoad,
        "float-cast-overflow" => UbCheck::FloatCastOverflow,
        "implicit-conversion" => UbCheck::ImplicitConversion,
        "pointer-overflow" => UbCheck::PointerOverflow,
        "misaligned-access" => UbCheck::Misaligned,
        "insufficient-object-size" => UbCheck::ObjectSize,
        "type-mismatch" => UbCheck::TypeMismatch,
        "invalid-builtin-use" => UbCheck::InvalidBuiltin,
        _ => UbCheck::Generic,
    };
    BugClass::UndefinedBehavior(check)
}

/// The direction of a faulting access: `exception.access.direction` when the
/// finding records it, else ASan's `READ`/`WRITE` token as folded into the
/// message (`(READ of size 4)`, `(WRITE memory access)`), never a substring
/// (`thread` is not a read). A non-canonical ("high value") address faults
/// before any direction is known, whatever ASan printed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Read,
    Write,
    Unknown,
}

fn access_direction(raw: &Value) -> Direction {
    let message = string_at(raw, &["exception", "message"]).unwrap_or_default();
    if let Some(access) = raw.pointer("/exception/access") {
        if string_at(access, &["address_hint"]).as_deref() == Some("high-value-address") {
            return Direction::Unknown;
        }
        return match string_at(access, &["direction"]).as_deref() {
            Some("read") => Direction::Read,
            Some("write") => Direction::Write,
            _ => Direction::Unknown,
        };
    }
    if message.contains("high value address") {
        return Direction::Unknown;
    }
    let tokens: Vec<&str> = message
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    for pair in tokens.windows(2) {
        if matches!(pair[1], "of" | "memory") {
            match pair[0] {
                "READ" => return Direction::Read,
                "WRITE" => return Direction::Write,
                _ => {}
            }
        }
    }
    // UBSan's object-size check names the operation: `load of address` /
    // `store to address ... with insufficient space`.
    let text = classification_text(&message);
    if text.starts_with("load of") {
        return Direction::Read;
    }
    if text.starts_with("store to") {
        return Direction::Write;
    }
    Direction::Unknown
}

/// The interpreter a harness `bhf auto` generated runs its target under, from
/// the language its id encodes (`H-W0003-...` is a PHP harness, as the repro
/// lanes read it). `None` for a native or managed lane and a custom id.
fn interpreter_of(raw: &Value) -> Option<&'static str> {
    const INTERPRETERS: &[(&str, &str)] = &[
        ("H-P", "Python"),
        ("H-L", "Perl"),
        ("H-U", "Ruby"),
        ("H-V", "Lua"),
        ("H-W", "PHP"),
        ("H-N", "Node.js"),
        ("H-T", "Node.js"),
    ];
    let harness = string_at(raw, &["harness_id"])?;
    INTERPRETERS.iter().find_map(|(prefix, interpreter)| {
        let rest = harness.strip_prefix(prefix)?;
        rest.chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit() || ('A'..='F').contains(&c))
            .then_some(*interpreter)
    })
}

fn classify_bug(raw: &Value) -> BugClass {
    let name = string_at(raw, &["exception", "name"]).unwrap_or_default();
    let sanitizer = string_at(raw, &["exception", "sanitizer"])
        .unwrap_or_default()
        .to_ascii_lowercase();
    let message = string_at(raw, &["exception", "message"]).unwrap_or_default();
    // A UBSan finding is classified by its check, before any message needle:
    // its message starts with the source path, which is not evidence.
    if let Some(kind) = ubsan_kind(raw, &name, &sanitizer, &message) {
        return class_for_ubsan_kind(kind);
    }
    let rule_id = string_at(raw, &["rule_id"]).unwrap_or_default();
    // A command-injection finding's message is the injected command, which
    // the input chose: its words (`SEGV`, `abort`) are not evidence. Its rule
    // or kind says what it is.
    if finding_rules::by_id(&rule_id).is_some_and(|rule| rule.cwe == "CWE-78")
        || name
            .to_ascii_lowercase()
            .replace('_', "-")
            .contains("command-injection")
    {
        return BugClass::CommandInjection;
    }
    // Normalize `_`/`-` so `HEAP_BUFFER_OVERFLOW` and `heap-buffer-overflow`
    // both match the same needles. Only the message text after any source
    // location prefix is read.
    let hay = format!("{name} {}", classification_text(&message))
        .to_ascii_lowercase()
        .replace('_', "-");
    let has = |needle: &str| hay.contains(needle);

    if has("use-after-free") {
        return BugClass::UseAfterFree;
    }
    if has("double-free") {
        return BugClass::DoubleFree;
    }
    // Temporal stack errors (stale/expired stack pointer) are a DISTINCT weakness
    // (CWE-825/562) from a spatial stack-buffer-overflow (CWE-121). Catch them
    // before the stack-overflow needles below so they don't fall through to
    // StackBufferOverflow (#29).
    if has("stack-use-after-return") || has("stack-use-after-scope") {
        return BugClass::StaleStackPointerUse;
    }
    if has("heap-buffer-overflow") {
        return BugClass::HeapBufferOverflow;
    }
    // `memcpy-param-overlap`, `strcpy-param-overlap`, ...: the copy's ranges
    // overlap, which is not an out-of-bounds access.
    if has("-param-overlap") {
        return BugClass::OverlappingCopy;
    }
    // Stack exhaustion from uncontrolled recursion is a distinct weakness
    // (CWE-674) from a fixed-buffer stack overflow (CWE-121). Every
    // `stack-overflow` is exhaustion: ASan's (it reports an overrun of a stack
    // buffer as `stack-buffer-overflow`), the language lanes' kinds
    // (`js-stack-overflow`, `go-stack-overflow`, `csharp-stack-overflow`) and
    // Windows' `EXCEPTION_STACK_OVERFLOW`; so are V8's `Maximum call stack
    // size exceeded`, Ruby's `stack level too deep`, Java's
    // `StackOverflowError` and the recursion-limit errors.
    if has("stack-exhaustion")
        || has("stack-overflow")
        || has("stack overflow")
        || has("maximum call stack")
        || has("call stack size exceeded")
        || has("stack level too deep")
        || has("too much recursion")
        || has("stackoverflowerror")
        || has("uncontrolled-recursion")
        || has("infinite-recursion")
        || has("infinite recursion")
        || has("deep-recursion")
        || has("deep recursion")
        || has("recursion-limit")
        || has("recursion limit")
        || has("recursion-depth")
        || has("recursion depth")
    {
        return BugClass::StackExhaustion;
    }
    if has("stack-buffer-overflow")
        || has("dynamic-stack-buffer-overflow")
        || has("stack-buffer-underflow")
    {
        return BugClass::StackBufferOverflow;
    }
    if has("global-buffer-overflow") {
        return BugClass::GlobalBufferOverflow;
    }
    // LeakSanitizer's runtime also reports a fatal signal, as ASan's does.
    let lost = sanitizer == "lsan" && !message.starts_with("ERROR: LeakSanitizer: ");
    if lost || has("memory-leak") || has("detected memory leaks") {
        return BugClass::MemoryLeak;
    }
    // ASan's refused allocations: `calloc parameters overflow` and its
    // reallocarray/pvalloc forms are a size computation that overflowed.
    if has("out-of-memory")
        || has("out of memory")
        || has("allocation-size-too-big")
        || has("requested allocation size")
        || has("calloc-overflow")
        || has("reallocarray-overflow")
        || has("pvalloc-overflow")
        || has("parameters overflow")
        || has("rss-limit")
        || has("rss limit")
        || has_word(&hay, "oom")
    {
        return BugClass::OutOfMemory;
    }
    if has_word(&hay, "timeout") || has("timed out") {
        return BugClass::Timeout;
    }
    // Divide-by-zero is its own weakness (CWE-369), not generic UB. Catch it
    // BEFORE the `sanitizer == "ubsan"` clause below — UBSan reports integer
    // division by zero, but the most defensible leaf is CWE-369.
    // ASan names the arithmetic exception `FPE` (`ASAN_FPE`).
    if has("sigfpe")
        || has_word(&hay, "fpe")
        || has("divide-by-zero")
        || has("division-by-zero")
        || has("division by zero")
        || has("floating-point-exception")
        || has("floating point exception")
        // Ruby's native ZeroDivisionError message reads "divided by 0", Lua's reads
        // "attempt to divide by zero" — neither matches "division by zero".
        || has("zerodivision")
        || has("divided by 0")
        || has("divide by zero")
    {
        return BugClass::DivideByZero;
    }
    // UB named by a non-UBSan lane (UBSan findings returned above).
    if has("signed-integer-overflow") || has("integer-overflow") {
        return BugClass::UndefinedBehavior(UbCheck::IntegerOverflow);
    }
    if has("shift-exponent") || has("invalid-shift") {
        return BugClass::UndefinedBehavior(UbCheck::InvalidShift);
    }
    if has("float-cast-overflow") {
        return BugClass::UndefinedBehavior(UbCheck::FloatCastOverflow);
    }
    if has("misaligned-address") {
        return BugClass::UndefinedBehavior(UbCheck::Misaligned);
    }
    if has("undefined-behavior") {
        return BugClass::UndefinedBehavior(UbCheck::Generic);
    }
    // An uncaught/unhandled exception escaping a managed runtime (Jazzer-style
    // JVM throwable, etc.) terminates the process — CWE-248.
    if has("uncaught exception")
        || has("uncaught-exception")
        || has("unhandled exception")
        || has("unhandled-exception")
        || has("uncaught throwable")
        || has("uncaught-throwable")
        || has("exception in thread")
    {
        return BugClass::UncaughtException;
    }
    // An interpreter killed by SIGSEGV with no report of its own: the code it
    // runs cannot corrupt memory, so its native stack ran out under deep
    // recursion (PHP before 8.3's stack limit, CPython past its recursion
    // limit), not a wild pointer of the target's.
    if sanitizer.is_empty() && has("fatal-signal") && has("sigsegv") {
        if let Some(interpreter) = interpreter_of(raw) {
            return BugClass::InterpreterCrash(interpreter);
        }
    }
    // Windows ASan names the deadly memory-access signal by its exception:
    // `access-violation`, or `in-page-error` for a mapped page that could not
    // be read in.
    if has("segv")
        || has("sigsegv")
        || has("segmentation")
        || has("access-violation")
        || has("in-page-error")
    {
        // The parser already split SEGVs into NULL (BHF-206) and wild-address
        // (BHF-223) rules; a wild-address rule is never a NULL dereference.
        if rule_id == "BHF-223" {
            return BugClass::WildSegv;
        }
        // A non-canonical (high value) address faults before the CPU reports
        // where; some compiler-rt releases then print the address as zero. The
        // hint, not that zero, says what happened, under any stored rule.
        let high_value = raw
            .pointer("/exception/access/address_hint")
            .and_then(Value::as_str)
            == Some("high-value-address");
        if high_value || has("high value address") {
            return BugClass::WildSegv;
        }
        // A near-null fault — a null base pointer plus a small struct-field /
        // array-element offset — lands at a SUB-PAGE address, not exactly zero. The
        // old `0x000000000000` (12-zero) needle missed those; treat any sub-page
        // fault address as a NULL deref (CWE-476) rather than a wild SEGV (#30).
        let zero_page = raw
            .pointer("/exception/access/address_hint")
            .and_then(Value::as_str)
            == Some("zero-page");
        if zero_page || has("0x000000000000") || has("null") || segv_sub_page_fault(&hay) {
            return BugClass::NullDeref;
        }
        return BugClass::WildSegv;
    }
    // A Rust bounds-checked panic — an array/slice index or slice-range past the
    // bounds (`ASAN_RUST_PANIC_INDEX_OUT_OF_BOUNDS`; "index out of bounds"; "range
    // end index N out of range for slice of length M"; "slice index starts at").
    // The language DETECTED the out-of-bounds access and aborted safely, so the
    // underlying defect is an out-of-bounds read/write (CWE-125/787), not a generic
    // reachable assertion. Checked AFTER the sanitizer memory-corruption classes (a
    // real ASan heap/stack/global overflow names itself and returns above) and
    // BEFORE the SIGABRT/abort clause (an aborting panic) so the specific class wins.
    if has("index out of bounds")
        || has("index-out-of-bounds")
        || has("out of range for slice")
        || has("slice index starts at")
    {
        return BugClass::IndexOutOfBounds;
    }
    // Reachable assertion / `abort()` (`SIGABRT`) with no more-specific class —
    // a fuzzer-reachable, deliberately-fatal check (CWE-617). Kept LAST so any
    // sanitizer class above wins (sanitizers also call `abort()` after
    // reporting), and so it never shadows the memory-safety needles.
    if has("sigabrt")
        || has("abort")
        || has("assertion failed")
        || has("assertion `")
        || has("assert(")
        || has("__assert")
    {
        return BugClass::ReachableAssertion;
    }
    BugClass::Unknown
}

/// Map the finding's bug class to its CWE identifier(s) — primary first, with a
/// secondary id where the class spans more than one CWE — plus the primary CWE's
/// human-readable name. Returns `(vec![], None)` for an unknown bug class.
fn cwe_for_finding(raw: &Value) -> (Vec<String>, Option<String>) {
    let class = classify_bug(raw);
    // Read vs write disambiguates the out-of-bounds CWEs; an unknown direction
    // is the general CWE-119, never a guessed write.
    let direction = access_direction(raw);
    let read_write_or_119 = || match direction {
        Direction::Read => ("CWE-125", None),
        Direction::Write => ("CWE-787", None),
        Direction::Unknown => ("CWE-119", None),
    };
    // The bounds-checked-panic class still names a write in its prose
    // (`copy_from_slice`, an explicit "write").
    let hay = format!(
        "{} {}",
        string_at(raw, &["exception", "name"]).unwrap_or_default(),
        classification_text(&string_at(raw, &["exception", "message"]).unwrap_or_default())
    )
    .to_ascii_lowercase()
    .replace('_', "-");
    let is_write = direction == Direction::Write || has_word(&hay, "write");

    let (primary, secondary): (&str, Option<&str>) = match class {
        BugClass::HeapBufferOverflow => (
            "CWE-122",
            match direction {
                Direction::Write => Some("CWE-787"),
                Direction::Read => Some("CWE-125"),
                Direction::Unknown => None,
            },
        ),
        BugClass::StackBufferOverflow => ("CWE-121", None),
        // A temporal stack error: stack-use-after-return is "Return of Stack
        // Variable Address" (CWE-562); stack-use-after-scope is the broader
        // "Expired Pointer Dereference" (CWE-825). Pick the matching primary and
        // carry the other as secondary (#29).
        BugClass::StaleStackPointerUse => {
            if hay.contains("use-after-return") {
                ("CWE-562", Some("CWE-825"))
            } else {
                ("CWE-825", Some("CWE-562"))
            }
        }
        // A global-buffer-overflow is an out-of-bounds access; pick the
        // read/write CWE that matches the sanitizer report.
        BugClass::GlobalBufferOverflow => read_write_or_119(),
        BugClass::UseAfterFree => ("CWE-416", None),
        BugClass::DoubleFree => ("CWE-415", None),
        BugClass::MemoryLeak => ("CWE-401", None),
        BugClass::NullDeref => ("CWE-476", None),
        // A wild (non-null) bad access — model as an out-of-bounds access,
        // matching the read/write direction when the report records one.
        BugClass::WildSegv => read_write_or_119(),
        BugClass::UndefinedBehavior(check) => match check {
            UbCheck::IntegerOverflow => ("CWE-190", None),
            UbCheck::InvalidShift => ("CWE-1335", None),
            UbCheck::FloatCastOverflow => ("CWE-681", None),
            UbCheck::ImplicitConversion => ("CWE-681", Some("CWE-197")),
            UbCheck::PointerOverflow => ("CWE-823", Some("CWE-119")),
            UbCheck::VlaBound => ("CWE-129", None),
            // An unchecked array index, read or write unknown: the index
            // validation weakness plus both out-of-bounds outcomes.
            UbCheck::IndexOutOfBounds => {
                return (
                    vec![
                        "CWE-129".to_owned(),
                        "CWE-125".to_owned(),
                        "CWE-787".to_owned(),
                    ],
                    Some(cwe_name("CWE-129").to_owned()),
                );
            }
            UbCheck::ObjectSize => read_write_or_119(),
            UbCheck::TypeMismatch => ("CWE-843", None),
            UbCheck::MissingReturn
            | UbCheck::Unreachable
            | UbCheck::InvalidValueLoad
            | UbCheck::Misaligned
            | UbCheck::InvalidBuiltin
            | UbCheck::Generic => ("CWE-758", None),
        },
        BugClass::Timeout => ("CWE-834", Some("CWE-400")),
        BugClass::OutOfMemory => ("CWE-789", Some("CWE-400")),
        BugClass::ReachableAssertion => ("CWE-617", None),
        BugClass::DivideByZero => ("CWE-369", None),
        BugClass::StackExhaustion => ("CWE-674", None),
        BugClass::UncaughtException => ("CWE-248", None),
        BugClass::OverlappingCopy => ("CWE-475", None),
        BugClass::CommandInjection => ("CWE-78", None),
        BugClass::InterpreterCrash(_) => ("CWE-674", None),
        // A bounds-checked panic is a DETECTED out-of-bounds access; direction is
        // usually unstated, so default to CWE-125 (read) with CWE-787 (write)
        // secondary, and flip when the message names a write (`copy_from_slice`,
        // `copy_within`, `clone_from_slice`, or an explicit "write").
        BugClass::IndexOutOfBounds => {
            let is_oob_write = is_write
                || hay.contains("copy-from-slice")
                || hay.contains("copy-within")
                || hay.contains("clone-from-slice");
            if is_oob_write {
                ("CWE-787", Some("CWE-125"))
            } else {
                ("CWE-125", Some("CWE-787"))
            }
        }
        // No bug-class CWE (e.g. an ORACLE_* behavioral/assertion finding). Fall
        // back to the matched rule's CWE so the "every finding carries a CWE in
        // every report format" contract holds on the auto path too (campaign fix:
        // BHF-415 oracle hits used to emit a blank CWE in findings.csv). Mirrors
        // report::ensure_finding_cwe's rule_id step.
        BugClass::Unknown => return cwe_from_rule_id(raw),
    };

    let mut ids = vec![primary.to_owned()];
    if let Some(secondary) = secondary {
        ids.push(secondary.to_owned());
    }
    (ids, Some(cwe_name(primary).to_owned()))
}

/// Resolve a finding's CWE from its `rule_id` via the rule catalog, or empty.
fn cwe_from_rule_id(raw: &Value) -> (Vec<String>, Option<String>) {
    let Some(rule) = string_at(raw, &["rule_id"]).and_then(|id| finding_rules::by_id(&id)) else {
        return (Vec::new(), None);
    };
    (vec![rule.cwe.to_owned()], Some(rule.name.to_owned()))
}

/// Canonical short name for a CWE id used by the bug-class mapping.
fn cwe_name(id: &str) -> &'static str {
    match id {
        "CWE-121" => "Stack-based Buffer Overflow",
        "CWE-122" => "Heap-based Buffer Overflow",
        "CWE-125" => "Out-of-bounds Read",
        "CWE-787" => "Out-of-bounds Write",
        "CWE-190" => "Integer Overflow or Wraparound",
        "CWE-401" => "Missing Release of Memory after Effective Lifetime",
        "CWE-415" => "Double Free",
        "CWE-416" => "Use After Free",
        "CWE-476" => "NULL Pointer Dereference",
        "CWE-682" => "Incorrect Calculation",
        "CWE-789" => "Memory Allocation with Excessive Size Value",
        "CWE-834" => "Excessive Iteration",
        "CWE-248" => "Uncaught Exception",
        "CWE-369" => "Divide By Zero",
        "CWE-617" => "Reachable Assertion",
        "CWE-674" => "Uncontrolled Recursion",
        "CWE-562" => "Return of Stack Variable Address",
        "CWE-825" => "Expired Pointer Dereference",
        "CWE-119" => "Improper Restriction of Operations within the Bounds of a Memory Buffer",
        "CWE-129" => "Improper Validation of Array Index",
        "CWE-197" => "Numeric Truncation Error",
        "CWE-681" => "Incorrect Conversion between Numeric Types",
        "CWE-758" => "Reliance on Undefined, Unspecified, or Implementation-Defined Behavior",
        "CWE-823" => "Use of Out-of-range Pointer Offset",
        "CWE-843" => "Access of Resource Using Incompatible Type ('Type Confusion')",
        "CWE-1335" => "Incorrect Bitwise Shift of Integer",
        "CWE-475" => "Undefined Behavior for Input to API",
        "CWE-78" => "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
        _ => "Uncategorized Weakness",
    }
}

/// Plain-English, jargon-free description of the bug: what it is, where it
/// surfaced (the sink function), the impact in lay terms, and that a fuzzed
/// reproducer triggers it.
fn explanation_for(raw: &Value, sink: Option<&Sink>, source: &Option<Source>) -> Option<String> {
    let class = classify_bug(raw);
    let fn_ref = sink
        .map(sink_reference)
        .unwrap_or_else(|| "the affected code".to_owned());
    let testcase = source
        .as_ref()
        .map(|source| source.testcase.clone())
        .or_else(|| string_at(raw, &["paths", "testcase"]))
        .unwrap_or_else(|| "testcase.bin".to_owned());
    let trigger = format!("Triggered by the attached test input (`{testcase}`).");
    let body = match class {
        BugClass::MemoryLeak => format!(
            "This is a memory leak: while processing a crafted input, the code allocated memory in {fn_ref} and never freed it. An attacker who can supply input to this code can exhaust memory by repeating it, which can crash the program or starve the machine."
        ),
        BugClass::HeapBufferOverflow | BugClass::GlobalBufferOverflow => format!(
            "This is a buffer overflow: while processing a crafted input, {fn_ref} read or wrote past the end of a memory buffer. Out-of-bounds access can corrupt memory, leak data, crash the program, and in some cases be steered into running attacker code."
        ),
        BugClass::StackBufferOverflow => format!(
            "This is a stack buffer overflow: while processing a crafted input, {fn_ref} wrote past the end of a buffer on the call stack. Overwriting the stack can crash the program and is a classic path to running attacker-controlled code."
        ),
        BugClass::StaleStackPointerUse => format!(
            "This is a stale stack-pointer use: while processing a crafted input, {fn_ref} used a pointer to a local (stack) variable after that variable's lifetime had ended — its function returned or its block closed — so the memory had already been reused for something else. Reading or writing through such a stale pointer corrupts unrelated data, can crash the program, and is exploitable."
        ),
        BugClass::UseAfterFree => format!(
            "This is a use-after-free: while processing a crafted input, {fn_ref} used memory that had already been freed. Reusing freed memory can corrupt data, crash the program, and is often exploitable for code execution."
        ),
        BugClass::DoubleFree => format!(
            "This is a double free: while processing a crafted input, {fn_ref} freed the same memory twice. That corrupts the memory allocator's bookkeeping and can crash the program or be exploited."
        ),
        BugClass::NullDeref => format!(
            "This is a null-pointer dereference: while processing a crafted input, {fn_ref} followed a pointer that was empty (null), so the program tried to use address zero and crashed. An attacker who can supply this input can reliably crash the program (denial of service)."
        ),
        BugClass::WildSegv => format!(
            "This is an invalid-memory access (segmentation fault): while processing a crafted input, {fn_ref} touched a memory address it should not have, and the program crashed. An attacker who can supply this input can crash the program, and such faults sometimes lead to worse."
        ),
        BugClass::UndefinedBehavior(check) => ub_explanation(check, &fn_ref),
        BugClass::Timeout => format!(
            "This input makes the code run far too long: while processing a crafted input, {fn_ref} got stuck doing excessive work (a hang or near-endless loop). An attacker who can supply this input can make the program unresponsive (denial of service)."
        ),
        BugClass::OutOfMemory => format!(
            "This input makes the code use far too much memory: while processing a crafted input, the program around {fn_ref} requested or held more memory than was available and ran out. An attacker who can supply this input can crash the program or starve the machine (denial of service)."
        ),
        BugClass::ReachableAssertion => format!(
            "This is a reachable assertion / abort: while processing a crafted input, {fn_ref} hit an internal consistency check (an assertion or `abort()`) and the program deliberately killed itself. An attacker who can supply this input can reliably crash the program (denial of service); the check also marks an input the code did not expect to be reachable."
        ),
        BugClass::DivideByZero => format!(
            "This is a divide-by-zero: while processing a crafted input, {fn_ref} divided by zero (or took a remainder by zero), raising a fatal arithmetic exception. An attacker who can supply this input can crash the program (denial of service)."
        ),
        BugClass::StackExhaustion => format!(
            "This is stack exhaustion from runaway recursion: while processing a crafted input, {fn_ref} recursed without an effective depth bound until the call stack was exhausted and the program crashed. An attacker who can supply this input can crash the program (denial of service)."
        ),
        BugClass::UncaughtException => format!(
            "This is an uncaught exception: while processing a crafted input, {fn_ref} raised an exception that nothing handled, so the managed runtime terminated. An attacker who can supply this input can crash the program (denial of service); the missing handler should be reviewed."
        ),
        BugClass::IndexOutOfBounds => format!(
            "This is an out-of-bounds index: while processing a crafted input, {fn_ref} tried to read or write past the end of an array or slice. The language's bounds check caught it and stopped the program (denial of service); in a language without that check the same defect would be an out-of-bounds memory access, so the missing length validation should be fixed."
        ),
        BugClass::OverlappingCopy => format!(
            "This is an overlapping copy: while processing a crafted input, {fn_ref} copied memory with a function such as `memcpy` or `strcpy` whose source and destination overlap. The C standard leaves that copy undefined, so depending on the C library it duplicates, drops or scrambles bytes; an input-controlled offset or length behind it corrupts the destination data."
        ),
        BugClass::CommandInjection => format!(
            "This is OS command injection: while processing a crafted input, {fn_ref} put text derived from the input into a command that a shell or process-execution API runs. An attacker who can supply this input chooses part of that command, so they can run commands of their own with the program's privileges."
        ),
        BugClass::InterpreterCrash(interpreter) => format!(
            "The {interpreter} interpreter itself died with a segmentation fault (SIGSEGV) while running {fn_ref} on a crafted input. Code the interpreter runs cannot corrupt memory on its own, so this is almost always the interpreter's native call stack running out under deep recursion (uncontrolled recursion); a defect in a native extension is the other cause. An attacker who can supply this input can kill the process (denial of service)."
        ),
        // A runtime oracle flags how the program behaved, which is not a crash.
        BugClass::Unknown
            if matches!(
                string_at(raw, &["classification"]).as_deref(),
                Some("oracle" | "oracle_hit")
            ) =>
        {
            let oracle = string_at(raw, &["oracle", "name"])
                .map(|name| format!("the runtime oracle `{name}`"))
                .unwrap_or_else(|| "a runtime oracle".to_owned());
            let call = string_at(raw, &["oracle", "api"])
                .map(|api| format!("how {fn_ref} called `{api}`"))
                .unwrap_or_else(|| format!("what {fn_ref} did"));
            format!(
                "While processing a crafted input, {oracle} flagged {call}; it is not a crash, the behavior itself is the finding."
            )
        }
        BugClass::Unknown => format!(
            "While processing a crafted input, the program hit a fault in {fn_ref} and stopped. At minimum this lets an attacker who can supply this input crash the program; the underlying defect should be reviewed."
        ),
    };
    Some(format!("{body} {trigger}"))
}

/// The plain-English description of one UBSan check family.
fn ub_explanation(check: UbCheck, fn_ref: &str) -> String {
    match check {
        UbCheck::IntegerOverflow => format!(
            "This is an integer overflow: while processing a crafted input, {fn_ref} computed a value too large or too small for its integer type, which C and C++ leave undefined for signed types. The wrapped value can produce wrong sizes, lengths or indexes that lead to memory corruption, or simply wrong answers."
        ),
        UbCheck::InvalidShift => format!(
            "This is an invalid bit shift: while processing a crafted input, {fn_ref} shifted by a negative amount or by at least the width of the type, or shifted a negative value left. The language leaves the result undefined, and common hardware silently masks the shift count, so the code computes a wrong value."
        ),
        UbCheck::MissingReturn => format!(
            "This is a missing return value: while processing a crafted input, execution reached the end of {fn_ref}, a function declared to return a value, without a return statement. The caller then uses an undefined value, and an optimizing compiler may assume the path is impossible and generate arbitrary code for it."
        ),
        UbCheck::Unreachable => format!(
            "This is unreachable code being reached: while processing a crafted input, {fn_ref} reached a point the code marks as impossible (`__builtin_unreachable()` or `std::unreachable()`). The compiler optimizes on that promise, so what happens next is arbitrary; an input case the code assumed could not happen is reachable."
        ),
        UbCheck::InvalidValueLoad => format!(
            "This is an invalid value load: while processing a crafted input, {fn_ref} read a bool or enum whose stored bits are not a valid value of its type, usually memory filled from raw input bytes or never initialized. Code generated for the type can then take impossible branches or index a table out of range."
        ),
        UbCheck::FloatCastOverflow => format!(
            "This is an out-of-range conversion: while processing a crafted input, {fn_ref} converted a floating-point value to an integer type that cannot represent it (too large, too small, infinite or NaN). The language leaves the result undefined, so the converted value is garbage."
        ),
        UbCheck::ImplicitConversion => format!(
            "This is a value-changing conversion: while processing a crafted input, {fn_ref} converted an integer to a narrower or differently signed type and the value changed (truncation or sign change). The changed value can corrupt sizes, lengths or indexes computed from it."
        ),
        UbCheck::PointerOverflow => format!(
            "This is pointer arithmetic overflow: while processing a crafted input, {fn_ref} added an offset to a pointer that wrapped around the address space or turned a valid pointer into null. The resulting pointer is invalid for any object, so using it reads or writes the wrong memory."
        ),
        UbCheck::IndexOutOfBounds => format!(
            "This is an out-of-bounds array index: while processing a crafted input, {fn_ref} used an index outside the declared bounds of a fixed-size array. The access reads or writes the memory next to the array, which can leak data, corrupt state or crash the program."
        ),
        UbCheck::VlaBound => format!(
            "This is an invalid variable-length array size: while processing a crafted input, {fn_ref} declared a variable-length array whose size came out zero or negative. The stack allocation is then meaningless, and later accesses to the array hit memory it does not own."
        ),
        UbCheck::Misaligned => format!(
            "This is a misaligned memory access: while processing a crafted input, {fn_ref} read or wrote through a pointer that is not aligned for its type (typically a byte buffer cast to a wider type). The language leaves this undefined; some processors fault on it and compilers may assume it cannot happen."
        ),
        UbCheck::ObjectSize => format!(
            "This is an access through a pointer to too small an object: while processing a crafted input, {fn_ref} read or wrote an object of a type larger than the memory the pointer refers to. The access runs past the end of the real object, an out-of-bounds read or write."
        ),
        UbCheck::TypeMismatch => format!(
            "This is type confusion: while processing a crafted input, {fn_ref} called a function through a pointer of the wrong type, or used an object as a class it is not. The code then reads, writes or calls memory with the wrong layout, a common path to code execution."
        ),
        UbCheck::InvalidBuiltin => format!(
            "This is an invalid builtin argument: while processing a crafted input, {fn_ref} passed a value a compiler builtin does not accept (for example zero to a count-leading-zeros builtin), so the result is undefined."
        ),
        UbCheck::Generic => format!(
            "This is undefined behavior: while processing a crafted input, {fn_ref} performed an operation the C or C++ language leaves undefined; the sanitizer report names the exact check. The result is unpredictable and can change with the compiler or optimization level."
        ),
    }
}

/// The fix guidance for one UBSan check family, at `at`.
fn ub_patch_hint(check: UbCheck, at: &str) -> (&'static str, String) {
    match check {
        UbCheck::IntegerOverflow => (
            "Check for overflow before the arithmetic",
            format!(
                "Check for overflow before the arithmetic at {at} (or use a wider or unsigned type), and reject inputs that drive the operands out of range."
            ),
        ),
        UbCheck::InvalidShift => (
            "Validate the shift amount",
            format!(
                "Check that the shift amount at {at} is at least 0 and less than the operand's bit width before shifting, and shift an unsigned value instead of a negative signed one."
            ),
        ),
        // Rendered from the report and the stack by `missing_return_patch_hint`.
        UbCheck::MissingReturn => (
            "Return a value on every path",
            format!(
                "Return a value on every path out of the function at {at}: add the missing `return` (or handle the unmatched case explicitly) so no input reaches the end of the function without one. Find the branch this input takes that has no return."
            ),
        ),
        UbCheck::Unreachable => (
            "Handle the case marked unreachable",
            format!(
                "Handle the input case that reaches the unreachable marker at {at} explicitly, for example by returning an error, instead of promising the compiler it cannot happen."
            ),
        ),
        UbCheck::InvalidValueLoad => (
            "Validate the value before storing it as bool or enum",
            format!(
                "Validate the raw value against the type's valid range before storing it into the bool or enum read at {at}; convert input bytes with an explicit range check rather than memcpy or a cast, and initialize the object before use."
            ),
        ),
        UbCheck::FloatCastOverflow => (
            "Range-check before converting",
            format!(
                "Check that the floating-point value at {at} is finite and within the destination integer type's range before converting it."
            ),
        ),
        UbCheck::ImplicitConversion => (
            "Make the narrowing explicit and checked",
            format!(
                "Make the conversion at {at} explicit and range-checked: verify the value fits the destination type, or use a destination wide and signed enough to hold it."
            ),
        ),
        UbCheck::PointerOverflow => (
            "Bound the offset before the pointer arithmetic",
            format!(
                "Validate the offset against the size of the object before adding it to the pointer at {at}; compute with indexes into the object and bounds-check them rather than forming an out-of-range pointer."
            ),
        ),
        UbCheck::IndexOutOfBounds => (
            "Bounds-check the array index",
            format!(
                "Validate the index against the array's length before the access at {at}, and reject inputs that drive it out of range."
            ),
        ),
        UbCheck::VlaBound => (
            "Validate the array size",
            format!(
                "Check that the input-derived length is positive and below a fixed limit before declaring the variable-length array at {at}, or allocate it on the heap with a checked size."
            ),
        ),
        UbCheck::Misaligned => (
            "Copy unaligned data before reading it",
            format!(
                "Copy unaligned input bytes into a properly typed local with memcpy before reading them at {at}, instead of casting a byte pointer to a wider type."
            ),
        ),
        UbCheck::ObjectSize => (
            "Check the object size before the access",
            format!(
                "Make sure the memory at {at} is at least as large as the type it is accessed as: bounds-check the length first and do not cast a short buffer to a larger structure."
            ),
        ),
        UbCheck::TypeMismatch => (
            "Use the object as its real type",
            format!(
                "Call the function at {at} only through a pointer of its exact type, and check an object's dynamic type (or use a checked cast) before using it as a derived class."
            ),
        ),
        UbCheck::InvalidBuiltin => (
            "Guard the builtin's argument",
            format!(
                "Check the argument before the builtin at {at}, for example that it is non-zero for a count-leading- or trailing-zeros builtin."
            ),
        ),
        UbCheck::Generic => (
            "Make the operation well defined",
            format!(
                "Read the sanitizer report for the exact check at {at} and validate the operands before the operation so it is well defined for every input."
            ),
        ),
    }
}

fn verdict_rank(verdict: Verdict) -> u8 {
    match verdict {
        Verdict::RealReachable => 0,
        Verdict::LikelyReachable => 1,
        Verdict::LabOnly => 2,
        Verdict::Blocked => 3,
        Verdict::Unknown => 4,
    }
}

fn impact_rank(impact: Impact) -> u8 {
    match impact {
        Impact::Critical => 0,
        Impact::High => 1,
        Impact::Medium => 2,
        Impact::Low => 3,
        Impact::Info => 4,
        Impact::Unknown => 5,
    }
}

fn confidence_rank(confidence: ActionabilityConfidence) -> u8 {
    match confidence {
        ActionabilityConfidence::High => 0,
        ActionabilityConfidence::Medium => 1,
        ActionabilityConfidence::Low => 2,
    }
}

fn string_at(value: &Value, path: &[&str]) -> Option<String> {
    let current = path
        .iter()
        .try_fold(value, |current, component| current.get(*component))?;
    current
        .as_str()
        .filter(|text| !text.trim().is_empty())
        .map(ToOwned::to_owned)
}

fn string_array_at(value: &Value, path: &[&str]) -> Vec<String> {
    let Some(value) = path
        .iter()
        .try_fold(value, |current, component| current.get(*component))
    else {
        return Vec::new();
    };
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|value| value.as_str().filter(|text| !text.trim().is_empty()))
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}
