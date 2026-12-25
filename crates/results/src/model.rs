// SPDX-License-Identifier: Apache-2.0
//! `bhf.findings.v1`, the results contract. The normative definition is
//! `schemas/bhf.findings.v1.schema.json`; keep the two in lockstep. Every
//! field serializes, including `null`s (no `skip_serializing_if`), because
//! consumers rely on keys being present.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const FINDINGS_SCHEMA_VERSION: &str = "bhf.findings.v1";
pub const FINDING_SCHEMA_VERSION: &str = "bhf.finding.v1";
pub const MANIFEST_SCHEMA_VERSION: &str = "bhf.results-manifest.v1";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingsDocument {
    pub schema_version: String,
    pub generated_at: String,
    pub tool: ToolInfo,
    pub source: SourceInfo,
    /// The most recent producers, oldest first (manifest.json keeps more).
    pub producers: Vec<ProducerRecord>,
    pub counts: Counts,
    pub findings: Vec<Finding>,
    pub groups: Vec<Group>,
    pub errors: Vec<LoadError>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolInfo {
    pub name: String,
    pub version: String,
    pub build: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct SourceInfo {
    pub root: Option<String>,
    pub vcs: Option<Vcs>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vcs {
    pub kind: String,
    pub commit: String,
    pub branch: Option<String>,
    /// Never computed today: it would need `git status`, which can run
    /// repository-controlled config in an untrusted tree.
    pub dirty: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProducerRecord {
    pub command: String,
    pub argv: Vec<String>,
    pub started_at: String,
    pub finished_at: String,
    pub status: ProducerStatus,
    /// The command's real exit code. Exit codes mean different things per
    /// command (`static-scan` uses 1 for both errors and `--fail-on` trips), so
    /// bhf records the number instead of guessing "failed".
    pub exit_code: i32,
    /// Findings in results/ after this producer finished (all kinds).
    pub findings_total: usize,
}

/// `partial` only when the producer itself says so (`auto/run.json` `partial`,
/// a `bhf fuzz` that was told to stop before its time).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProducerStatus {
    Complete,
    Partial,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Counts {
    pub total: usize,
    pub by_kind: BTreeMap<String, usize>,
    pub by_severity: BTreeMap<String, usize>,
    pub by_confirmation: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub key: String,
    pub representative: String,
    pub members: Vec<String>,
    /// For a group of runtime findings at one sink: the call stacks it was
    /// reached through, each with its members. Absent when there is one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observations: Vec<Observation>,
}

/// One call stack a root-cause group's sink was reached through.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub key: String,
    pub members: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoadError {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Fuzz,
    Runtime,
    Static,
    Binary,
    Differential,
    Sca,
}

impl Kind {
    pub const ALL: [Kind; 6] = [
        Kind::Fuzz,
        Kind::Runtime,
        Kind::Static,
        Kind::Binary,
        Kind::Differential,
        Kind::Sca,
    ];

    pub fn as_str(self) -> &'static str {
        use corpus::finding::finding_kind;
        match self {
            Kind::Fuzz => finding_kind::FUZZ,
            Kind::Runtime => finding_kind::RUNTIME,
            Kind::Static => finding_kind::STATIC,
            Kind::Binary => finding_kind::BINARY,
            Kind::Differential => finding_kind::DIFFERENTIAL,
            Kind::Sca => finding_kind::SCA,
        }
    }

    pub fn parse(value: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|kind| kind.as_str() == value)
    }
}

/// Ordered least to most severe so `Ord` reads naturally (`Critical > High`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    /// 0 = most severe; for sorting lists most-severe-first.
    pub fn rank(self) -> u8 {
        4 - self as u8
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfirmationLevel {
    SanitizerCrash,
    RuntimeOracle,
    Capability,
    CrashLead,
    IntendedRejection,
    StaticConfirmed,
    Static,
    Advisory,
}

impl ConfirmationLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            ConfirmationLevel::SanitizerCrash => "sanitizer_crash",
            ConfirmationLevel::RuntimeOracle => "runtime_oracle",
            ConfirmationLevel::Capability => "capability",
            ConfirmationLevel::CrashLead => "crash_lead",
            ConfirmationLevel::IntendedRejection => "intended_rejection",
            ConfirmationLevel::StaticConfirmed => "static_confirmed",
            ConfirmationLevel::Static => "static",
            ConfirmationLevel::Advisory => "advisory",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub id: String,
    pub kind: Kind,
    pub producer: String,
    pub rule: RuleRef,
    pub title: String,
    pub message: String,
    pub explanation: Option<String>,
    pub severity: Severity,
    pub impact: Option<String>,
    pub confidence: Confidence,
    pub cwe: Vec<u32>,
    pub confirmation: Confirmation,
    pub verdict: Option<String>,
    /// Why `verdict` is `lab_only` or `blocked` (`harness_sized_buffer`,
    /// `stubbed_value`, ...), `None` for the other verdicts. Added after the
    /// first v1 release: `#[serde(default)]` keeps documents written before
    /// it readable.
    #[serde(default)]
    pub verdict_reason: Option<String>,
    pub location: Option<Location>,
    pub fix_location: Option<Location>,
    pub stack: Vec<Frame>,
    pub trace: Vec<TraceStep>,
    pub fingerprint: Fingerprint,
    pub group: Option<String>,
    pub occurrences: usize,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub reachability: Option<Value>,
    pub fidelity: Fidelity,
    pub remediation: Option<String>,
    pub patch_hints: Vec<PatchHint>,
    pub reproduce: Option<Reproduce>,
    pub evidence: Option<Evidence>,
    pub fuzz: Option<FuzzBlock>,
    #[serde(rename = "static")]
    pub static_: Option<StaticBlock>,
    pub sca: Option<ScaBlock>,
    pub binary: Option<BinaryBlock>,
    pub raw_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RuleRef {
    pub id: Option<String>,
    pub slug: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Confidence {
    pub level: String,
    pub score: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Confirmation {
    pub level: ConfirmationLevel,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Location {
    pub file: String,
    pub line: Option<u64>,
    pub column: Option<u64>,
    pub function: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Frame {
    pub function: Option<String>,
    pub file: Option<String>,
    pub line: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceStep {
    pub file: String,
    pub line: Option<u64>,
    pub function: Option<String>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fingerprint {
    pub primary: String,
    pub signature: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Fidelity {
    pub stubs_used: bool,
    pub forced: bool,
    pub caveats: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchHint {
    pub title: String,
    pub guidance: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reproduce {
    pub harness_id: Option<String>,
    pub command: Option<String>,
    pub build: BuildInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct BuildInfo {
    pub sanitizers: Vec<String>,
    pub binary_sha256: Option<String>,
    pub build_id: Option<String>,
    /// Present only when the harness compiled with headers, macro values or
    /// types bhf supplied because the project's build context did not (see
    /// [`BuildFidelity`]). Absent for a build from the real context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fidelity: Option<BuildFidelity>,
}

/// What a finding's harness build had to supply itself: the build context
/// (compile database, project import, or none) left a header, a macro value or
/// a type undefined, and the repair loop wrote a placeholder so the target
/// compiled. Code compiled against a placeholder value can take paths the
/// project's real build never does, so the finding may be false or not
/// reproduce against the real build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildFidelity {
    /// `reduced`: at least one input was fabricated.
    pub level: String,
    /// Where the build context came from (the harness Makefile's
    /// `BUILD_CONTEXT_PROVENANCE`: `none`, `exact_tu_compile_database`, ...).
    #[serde(default)]
    pub context: Option<String>,
    pub fabricated: Vec<FabricatedInput>,
}

/// One input bhf fabricated for a harness build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FabricatedInput {
    /// `macro`, `header` or `type`; or `include_dir`, a dir of real headers
    /// found by file name outside the scanned tree (in the rest of the
    /// project a subdir run reads headers from), which may be another
    /// project's.
    pub kind: String,
    pub name: String,
    /// The value given to a macro (`0`, empty), or the type a placeholder
    /// stands for.
    #[serde(default)]
    pub value: Option<String>,
}

impl BuildFidelity {
    /// At most this many fabricated inputs are named in a caveat.
    const NAMED: usize = 6;

    /// The fabricated inputs as `macro NAME=VALUE`, `header NAME`, `type NAME`,
    /// `headers from DIR (outside the scanned tree)`.
    pub fn summary(&self) -> String {
        let mut parts: Vec<String> = self
            .fabricated
            .iter()
            .take(Self::NAMED)
            .map(
                |input| match (input.kind.as_str(), input.value.as_deref()) {
                    ("macro", Some(value)) if !value.is_empty() => {
                        format!("macro {}={value}", input.name)
                    }
                    ("include_dir", _) => {
                        format!("headers from {} (outside the scanned tree)", input.name)
                    }
                    (kind, _) => format!("{kind} {}", input.name),
                },
            )
            .collect();
        if self.fabricated.len() > Self::NAMED {
            parts.push(format!("{} more", self.fabricated.len() - Self::NAMED));
        }
        parts.join(", ")
    }

    /// The one-line caveat every renderer shows for such a finding.
    pub fn caveat(&self) -> String {
        let source = match self.context.as_deref() {
            Some("none") | None => "the build context".to_owned(),
            Some(context) => format!("the build context ({context})"),
        };
        format!(
            "built with inputs bhf supplied because {source} lacked them: {}; the finding \
             may not reproduce against the project's real build",
            self.summary()
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub dir: String,
    pub files: Vec<EvidenceFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceFile {
    pub role: String,
    pub path: String,
    pub sha256: Option<String>,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FuzzBlock {
    pub exception: ExceptionInfo,
    pub classification: Option<String>,
    pub harness_id: Option<String>,
    pub dialect: Option<String>,
    pub oracle: Option<Value>,
    /// The memory access the sanitizer reported (`exception.access` in
    /// `finding.json`), without the raw address. `null` when the report named
    /// none. Added after the first v1 release: `#[serde(default)]` keeps
    /// documents written before it readable.
    #[serde(default)]
    pub access: Option<MemoryAccess>,
    /// Comparison evidence recorded while this finding's input ran: which
    /// input bytes reached which comparison. `null` when no capture ran or it
    /// could not run, `[]` when one ran and found no input bytes feeding a
    /// comparison.
    #[serde(default)]
    pub input_to_state: Option<Vec<InputToState>>,
    /// The finding file the `input_to_state` offsets index
    /// (`min_testcase.bin` or `testcase.bin`), when the capture named it.
    /// Added after the first v1 release, like `input_to_state`.
    #[serde(default)]
    pub input_to_state_input: Option<String>,
    /// What the comparison-evidence capture found (`finding.json`
    /// `gate_capture.status`): `recorded`, `no_input_comparisons`,
    /// `no_comparisons` or `unavailable`. `null` when no capture ran. Added
    /// after the first v1 release, like `input_to_state`.
    #[serde(default)]
    pub input_to_state_status: Option<String>,
    /// Why the capture recorded no evidence (`gate_capture.reason`), when it
    /// did not.
    #[serde(default)]
    pub input_to_state_reason: Option<String>,
    /// How far the capture's search for operands computed from input bytes
    /// (range checks) got. `null` when that search did not run or its state
    /// was not recorded.
    #[serde(default)]
    pub input_to_state_search: Option<InputToStateSearch>,
    /// The values the harness decoded from the input and passed to the target
    /// (`decoded_args` in `finding.json`). `null` when they were not traced.
    #[serde(default)]
    pub arguments: Option<Vec<Argument>>,
    /// Which report a finding UBSan first reported as insufficient-object-size
    /// carries after a re-run with that check suppressed (`finding.json`
    /// `sanitizer_second_opinion`). `null` for every other finding. Added
    /// after the first v1 release, like `access`.
    #[serde(default)]
    pub sanitizer_second_opinion: Option<SanitizerSecondOpinion>,
    /// What the finding's input descends from in the fuzz queue (`lineage` in
    /// `finding.json`). `null` when the finding records none. Added after the
    /// first v1 release, like `arguments`.
    #[serde(default)]
    pub lineage: Option<Lineage>,
}

/// The re-run that decides whether a UBSan object-size finding carries ASan's
/// report of the same access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SanitizerSecondOpinion {
    /// The UBSan check the re-run suppressed: `object-size`.
    pub check: String,
    /// `asan` (the finding carries ASan's report) or `ubsan` (the first report
    /// stands).
    pub used: String,
    /// What the re-run showed, or why it did not run.
    pub reason: String,
}

/// What a fuzz finding's input descends from: the queue entries its
/// mutations started from, back to a root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lineage {
    /// `mined_seed`, `user_seed`, `seed` (a start input no seed list names),
    /// `corpus` (a reseeded entry whose own ancestry was not recorded),
    /// `generated` (no seed) or `unknown`.
    pub origin: String,
    /// The root's sha256: a seed's own, as `auto/seeds.json` lists it.
    pub root_sha256: Option<String>,
    /// The seed file the root was read from, relative to the source root
    /// when under it.
    pub root_path: Option<String>,
    /// The root entry was the seed behind this many zero bytes.
    pub layout_prefix: Option<u64>,
    /// Mutation generations from the root; `0` when the input is the root.
    pub depth: Option<u64>,
    /// The queue entry the input's last mutation started from.
    pub parent_sha256: Option<String>,
    /// The entry a splice took its second part from.
    pub donor_sha256: Option<String>,
    /// Why the lineage is unknown, or stops short of a seed.
    pub reason: Option<String>,
}

/// How far a capture's search for operands computed from input bytes got.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputToStateSearch {
    /// `done`, `partial` (its replay budget ran out) or `too_long` (the input
    /// was too long to search).
    pub state: String,
    /// The input bytes it covered, of `input_len`.
    pub searched_bytes: u64,
    pub input_len: u64,
}

/// A sanitizer-reported memory access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryAccess {
    /// `read`, `write` or `unknown`.
    pub direction: String,
    pub size: Option<u64>,
    /// `zero-page` or `high-value-address`, from the report's `Hint:`.
    pub address_hint: Option<String>,
    pub region: Option<AccessRegion>,
    /// Where the region was allocated (or, for a stack object, its frame),
    /// runtime and allocator frames dropped.
    pub alloc_stack: Vec<Frame>,
    pub free_stack: Vec<Frame>,
    /// The harness parameter whose buffer the access hit (`finding.json`
    /// `exception.access.parameter`), when the argument trace named one.
    /// Added after the first v1 release: `#[serde(default)]` keeps documents
    /// written before it readable.
    #[serde(default)]
    pub parameter: Option<AccessParameter>,
    /// Whether bhf's generated harness allocated the buffer the access hit
    /// (its frames are left out of `alloc_stack`, which keeps project frames
    /// only): `false` for a project allocation or the fuzz driver's copy of
    /// the input, `None` when no allocation stack was recorded. Added after
    /// the first v1 release: `#[serde(default)]` keeps documents written
    /// before it readable.
    #[serde(default)]
    pub allocated_by_harness: Option<bool>,
}

/// The harness parameter a memory access hit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessParameter {
    pub name: String,
    /// Bytes from the parameter's pointer (`region_start`: from the region
    /// start the pointer equals; `region_interior`: from the pointer into the
    /// region; `nearest_pointer`: from the closest traced pointer below the
    /// faulting address).
    pub offset: Option<i64>,
    /// `region_start`, `region_interior` or `nearest_pointer`.
    pub basis: String,
}

/// The object a memory access hit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessRegion {
    /// `heap`, `stack` or `global`.
    pub kind: String,
    pub size: Option<u64>,
    /// Access offset from the start of the object: negative before it,
    /// `>= size` past its end.
    pub offset: Option<i64>,
    /// `after`, `before` or `inside`.
    pub relation: Option<String>,
    pub distance: Option<u64>,
    pub variable: Option<String>,
    pub frame_offset: Option<u64>,
}

/// One comparison operand that came from the input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputToState {
    /// First input byte offset of the span.
    pub offset: u64,
    pub len: u64,
    /// The operand as the comparison saw it.
    pub operand_hex: String,
    /// The other operand.
    pub compared_with_hex: String,
    /// `cmp` (integer), `switch`, `float_cmp`, `double_cmp`, `memcmp`,
    /// `strcmp`, `strncmp`, `strcasecmp` or `strncasecmp`.
    pub cmp_kind: String,
    /// The comparison's offset in the harness executable (`0x...`).
    pub site: String,
    /// The comparison's source position, when it could be symbolized.
    pub site_location: Option<Location>,
    /// `equal`: the operand bytes are the input bytes; `byte_swapped`: the
    /// same in reverse order (a big-endian read); `derived`: the operand is
    /// computed from these bytes and changed when they did.
    pub relation: String,
    /// Whether the two operands were equal when compared.
    pub operands_equal: bool,
}

/// A decoded harness argument.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Argument {
    pub name: String,
    #[serde(rename = "type")]
    pub type_: String,
    pub value: Option<String>,
    pub len: Option<u64>,
    /// `[start, end)` byte offsets of the testcase the argument came from.
    pub span: Option<[u64; 2]>,
    pub preview_hex: Option<String>,
    /// `param`, `receiver` or `out`.
    pub role: String,
    pub after_call_value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ExceptionInfo {
    pub name: Option<String>,
    pub message: Option<String>,
    pub sanitizer: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticBlock {
    pub engine: Option<String>,
    pub precision: Option<Value>,
    pub snippet: Option<String>,
    pub baseline_status: Option<String>,
    pub triage_state: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScaBlock {
    pub vuln_id: String,
    pub aliases: Vec<String>,
    pub component: Component,
    pub fixed_versions: Vec<String>,
    pub cvss: Option<Value>,
    pub kev: Option<Value>,
    pub references: Vec<Value>,
    pub match_confidence: Option<String>,
    pub matching_method: Option<String>,
    pub vex: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Component {
    pub name: String,
    pub version: Option<String>,
    pub ecosystem: Option<String>,
    pub purl: Option<String>,
    pub cpe: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BinaryBlock {
    pub sha256: Option<String>,
    pub build_id: Option<String>,
    pub arch: Option<String>,
    pub crash: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: String,
    pub tool: ToolInfo,
    pub source: SourceInfo,
    /// Producer history, oldest first, bounded; the oldest records drop first.
    pub producers: Vec<ProducerRecord>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../../../schemas/examples/findings.v1.example.json");

    #[test]
    fn example_round_trips_through_the_model() {
        let doc: FindingsDocument = serde_json::from_str(EXAMPLE).expect("example parses");
        assert_eq!(doc.schema_version, FINDINGS_SCHEMA_VERSION);
        assert_eq!(doc.findings[0].kind, Kind::Fuzz);
        assert_eq!(
            doc.findings[1].sca.as_ref().unwrap().vuln_id,
            "CVE-2026-0001"
        );
        let back = serde_json::to_value(&doc).unwrap();
        let original: serde_json::Value = serde_json::from_str(EXAMPLE).unwrap();
        assert_eq!(
            back, original,
            "model must serialize every key, including nulls"
        );
    }

    #[test]
    fn severity_orders_from_info_to_critical() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::Low > Severity::Info);
        assert_eq!(Severity::Critical.rank(), 0);
        assert_eq!(Severity::Info.rank(), 4);
    }

    #[test]
    fn kind_strings_match_corpus_constants() {
        for kind in Kind::ALL {
            assert_eq!(Kind::parse(kind.as_str()), Some(kind));
            // serde serialization must match as_str() so on-disk `finding_kind`
            // and the model stay one vocabulary.
            assert_eq!(serde_json::to_value(kind).unwrap(), kind.as_str());
        }
        assert_eq!(Kind::parse("binary_crash"), None);
    }
}
