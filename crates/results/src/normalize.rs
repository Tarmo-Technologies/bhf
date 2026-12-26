// SPDX-License-Identifier: Apache-2.0
//! Producer records -> `bhf.findings.v1` findings. One function per source:
//! `finding.json` (via `report::FindingReport`), static-scan JSON, SBOM matches.

use crate::confirmation::{self, ConfirmationInput};
use crate::model::{
    AccessParameter, AccessRegion, Argument, BinaryBlock, BuildInfo, Component, Confidence,
    Confirmation, ConfirmationLevel, Evidence, EvidenceFile, ExceptionInfo, Fidelity, Finding,
    Fingerprint, Frame, FuzzBlock, InputToState, InputToStateSearch, Kind, Lineage, Location,
    MemoryAccess, PatchHint, Reproduce, RuleRef, SanitizerSecondOpinion, ScaBlock, StaticBlock,
    TraceStep,
};
use crate::severity;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;

pub struct NormalizeContext<'a> {
    /// Absolute scanned source root, for repo-relative paths.
    pub source_root: Option<&'a Path>,
    /// `<work>/results`, to locate evidence files.
    pub results_dir: &'a Path,
}

const MAX_STACK: usize = 32;
const MAX_HASH_BYTES: u64 = 64 * 1024 * 1024;
const TITLE_MAX: usize = 160;

/// Evidence files we surface, in display order: (role, file name).
const EVIDENCE_FILES: [(&str, &str); 12] = [
    ("finding", "finding.json"),
    ("testcase", "testcase.bin"),
    ("testcase_minimized", "min_testcase.bin"),
    ("sanitizer_log", "sanitizer.log"),
    ("decoded", "decoded.json"),
    ("replay_script", "replay.py"),
    ("repro_ada", "repro.adb"),
    ("byte_control", "byte-control.json"),
    // The runtrace events of the replay that recorded the finding's
    // comparison evidence: this one input's environment use.
    ("runtrace", "runtrace.jsonl"),
    // An imported syzkaller crash: the console log and the reproducers.
    ("console_log", crate::import_syzkaller::CONSOLE_FILE),
    ("repro_syz", crate::import_syzkaller::SYZ_REPRO_FILE),
    ("repro_c", crate::import_syzkaller::C_REPRO_FILE),
];

pub fn kind_for(id: &str, raw: &Value) -> Kind {
    if let Some(kind) = raw
        .get("finding_kind")
        .and_then(Value::as_str)
        .and_then(Kind::parse)
    {
        return kind;
    }
    const RUNTIME: [&str; 5] = ["F-MSAN-", "F-TSAN-", "F-MEM-", "F-JSINK-", "F-CAP-"];
    const STATIC: [&str; 3] = ["F-STATIC-", "F-RO-", "F-EXT-"];
    if id.starts_with("F-DIFF-") {
        Kind::Differential
    } else if id.starts_with("F-SCA-") {
        Kind::Sca
    } else if id.starts_with("BF-") {
        Kind::Binary
    } else if id.starts_with("S-") || STATIC.iter().any(|p| id.starts_with(p)) {
        Kind::Static
    } else if RUNTIME.iter().any(|p| id.starts_with(p)) {
        Kind::Runtime
    } else {
        Kind::Fuzz
    }
}

pub fn producer_for(kind: Kind, id: &str) -> &'static str {
    match kind {
        Kind::Fuzz => "fuzz",
        Kind::Runtime => "auto",
        Kind::Static if id.starts_with("S-") => "static-scan",
        Kind::Static => "auto",
        Kind::Binary => "binary fuzz",
        Kind::Differential => "differential",
        Kind::Sca => "sbom",
    }
}

/// `kind` of a `bhf binary rehost` finding: a fault of firmware run in the
/// rehosting emulator, which only `bhf replay` reproduces.
const REHOST_FAULT_KIND: &str = "rehost_fault";
/// The producer of a [`REHOST_FAULT_KIND`] finding.
const REHOST_PRODUCER: &str = "binary rehost";

/// The interpreter a reproducer command names: Windows' Python installer
/// provides `python` (and `py`), not `python3`.
const REPLAY_PYTHON: &str = if cfg!(windows) { "python" } else { "python3" };

/// One loaded `finding.json`. Errors (as a reason for the index's
/// `errors[]`) when the record cannot be a finding directory: an invalid id,
/// or an SCA kind, since SCA findings exist only as SBOM matches.
pub fn from_finding_report(
    f: &report::FindingReport,
    ctx: &NormalizeContext<'_>,
) -> Result<Finding, String> {
    let raw = &f.raw;
    if !corpus::layout::is_valid_finding_id(&f.id) {
        return Err(format!("{:?} is not a valid finding id", f.id));
    }
    let kind = kind_for(&f.id, raw);
    if kind == Kind::Sca {
        return Err(format!(
            "{}: sca findings come only from sbom/vulnerabilities.json",
            f.id
        ));
    }
    let a = &f.actionability;
    let forced = raw.get("forced").and_then(Value::as_bool).unwrap_or(false);
    // A harness compiled with headers or macro values bhf made up: the finding
    // keeps its severity, but its confidence is floored and it says why.
    let build_fidelity = raw
        .pointer("/build/fidelity")
        .and_then(|value| serde_json::from_value::<crate::model::BuildFidelity>(value.clone()).ok())
        .filter(|fidelity| !fidelity.fabricated.is_empty());
    let rule = rule_ref(f.rule_id.as_deref());

    let exception = ExceptionInfo {
        name: str_at(&f.exception, &["name"])
            .or_else(|| str_at(&f.exception, &["exception_name"]))
            .or_else(|| str_at(&f.exception, &["handler", "exception_name"])),
        message: str_at(&f.exception, &["message"]).map(|m| strip_addresses(&m)),
        sanitizer: str_at(&f.exception, &["sanitizer"]),
    };
    let message = exception
        .message
        .clone()
        .or_else(|| str_at(raw, &["oracle", "message"]).map(|m| strip_addresses(&m)))
        .or_else(|| str_at(raw, &["message"]).map(|m| strip_addresses(&m)))
        .or_else(|| a.explanation.clone())
        .unwrap_or_default();

    let location =
        sink_location(a, ctx.source_root).or_else(|| record_location(raw, ctx.source_root));
    let fix_location = a
        .fix_location
        .as_ref()
        .filter(|fix| !fix.path.trim().is_empty())
        .map(|fix| Location {
            file: relativize(&fix.path, ctx.source_root),
            line: fix.line.filter(|l| *l > 0),
            column: fix.col.filter(|c| *c > 0),
            function: None,
        });

    let level = confirmation::level(&ConfirmationInput {
        kind,
        classification: f.classification.as_deref(),
        confirmation: str_at(raw, &["confirmation"]).as_deref(),
        sanitizer: exception.sanitizer.as_deref(),
        stubs_used: a.prosthetics.used || forced,
        confidence: Some(a.confidence.as_str()),
    });

    let mut caveats = Vec::new();
    for key in ["fidelity_caveat", "forced_note", "fuzzing_build_mode_note"] {
        if let Some(text) = str_at(raw, &[key]) {
            caveats.push(text);
        }
    }
    if str_at(raw, &["minimization_skipped"]).as_deref() == Some("time_budget") {
        caveats.push(crate::UNMINIMIZED_CAVEAT.to_owned());
    }
    if let Some(fidelity) = &build_fidelity {
        caveats.push(fidelity.caveat());
    }

    // A binary crash keeps its signature under `crash` (exit/signal + stderr
    // digest); it is the only per-crash identity such a record has.
    let signature = f
        .signature
        .clone()
        .or_else(|| str_at(raw, &["crash", "signature"]));
    let created_at = timestamp_at(raw, "created_at");
    let primary = stable_primary(
        kind,
        f,
        signature.as_deref(),
        location.as_ref(),
        exception.name.as_deref(),
    );
    let kernel = crate::import_syzkaller::is_kernel_crash(raw);
    // An imported kernel crash goes by syzkaller's title, as its reports and
    // dashboards name it.
    let title = if kernel && !message.trim().is_empty() {
        truncate(message.lines().next().unwrap_or("").trim(), TITLE_MAX)
    } else {
        title_for(
            &message,
            a.cwe_name.as_deref().or(rule.name.as_deref()),
            exception.name.as_deref(),
            location.as_ref(),
            &f.id,
        )
    };
    // The key persisted at emit first (see `persisted_cluster_key_full`),
    // then the loader's. The confirm pass also writes a crash's cluster key
    // onto the static rows it confirms, without frames. Never the run-local
    // id: a finding with no cluster is its own group.
    let group = persisted_cluster_key_full(f)
        .or_else(|| str_at(raw, &["cluster_key"]))
        .or_else(|| f.cluster_key.clone())
        .unwrap_or_else(|| primary.clone());
    let finding_dir = ctx.results_dir.join("findings").join(&f.id);
    let rehost =
        kind == Kind::Binary && raw.get("kind").and_then(Value::as_str) == Some(REHOST_FAULT_KIND);
    // The generic replay.py runs a host harness, which a rehosted firmware
    // image or a kernel crash is not: `bhf replay` or the crash's own
    // reproducer is.
    let evidence = evidence_for(&finding_dir, &f.id).map(|mut evidence| {
        if rehost || kernel {
            evidence.files.retain(|file| file.role != "replay_script");
        }
        evidence
    });
    let has_evidence = |role: &str| {
        evidence
            .as_ref()
            .is_some_and(|e| e.files.iter().any(|file| file.role == role))
    };
    if matches!(kind, Kind::Fuzz | Kind::Runtime) {
        caveats.extend(actionability::harness_state_caveats(
            raw,
            judged_input(&finding_dir).as_deref(),
        ));
    }
    let has_replay = evidence
        .as_ref()
        .is_some_and(|e| e.files.iter().any(|file| file.role == "replay_script"));
    let dynamic = matches!(
        kind,
        Kind::Fuzz | Kind::Runtime | Kind::Differential | Kind::Binary
    );
    let binary_sha256 = sha256_at(raw, &["build", "binary", "sha256"])
        .or_else(|| sha256_at(raw, &["binary", "sha256"]));
    let build_id = str_at(raw, &["build", "binary", "build_id"]).filter(|id| is_lower_hex(id));

    let mut finding = Finding {
        id: f.id.clone(),
        kind,
        producer: if rehost {
            REHOST_PRODUCER.to_owned()
        } else if kernel {
            crate::import_syzkaller::producer(raw).to_owned()
        } else {
            producer_for(kind, &f.id).to_owned()
        },
        severity: severity::resolve(
            Some(a.impact.as_str()),
            raw.get("severity").and_then(Value::as_str),
            f.rule_id.as_deref(),
            forced,
        ),
        rule,
        title,
        message,
        explanation: if kernel {
            crate::import_syzkaller::explanation(raw).or_else(|| a.explanation.clone())
        } else {
            a.explanation.clone()
        },
        impact: Some(a.impact.as_str().to_owned()),
        confidence: Confidence {
            level: if forced || build_fidelity.is_some() {
                "low".to_owned()
            } else {
                a.confidence.as_str().to_owned()
            },
            score: confidence_score(&f.confidence),
        },
        cwe: parse_cwes(a.cwe.iter().map(String::as_str)),
        confirmation: Confirmation {
            level,
            detail: str_at(raw, &["confirmation"]),
        },
        verdict: Some(a.verdict.as_str().to_owned()),
        verdict_reason: a.verdict_reason.clone(),
        location,
        fix_location,
        stack: project_frames(&f.exception, ctx.source_root),
        trace: Vec::new(),
        fingerprint: Fingerprint { primary, signature },
        group: Some(group),
        occurrences: 1,
        first_seen: created_at.clone(),
        last_seen: timestamp_at(raw, "last_seen").or(created_at),
        reachability: a
            .entry_path
            .as_ref()
            .and_then(|entry| serde_json::to_value(entry).ok()),
        fidelity: Fidelity {
            stubs_used: a.prosthetics.used,
            forced,
            caveats,
        },
        remediation: str_at(raw, &["remediation"])
            .or_else(|| a.patch_hints.first().map(|hint| hint.guidance.clone())),
        patch_hints: a
            .patch_hints
            .iter()
            .map(|hint| PatchHint {
                title: hint.title.clone(),
                guidance: hint.guidance.clone(),
            })
            .collect(),
        reproduce: dynamic.then(|| Reproduce {
            harness_id: str_at(raw, &["harness_id"]),
            // Only commands bhf builds: record text (`triage.replay`) may come
            // from an imported directory.
            command: if rehost {
                Some(format!("bhf replay findings/{}", f.id))
            } else if kernel {
                crate::import_syzkaller::reproduce_command(
                    &f.id,
                    raw,
                    has_evidence("repro_c"),
                    has_evidence("repro_syz"),
                )
            } else {
                has_replay.then(|| format!("{REPLAY_PYTHON} findings/{}/replay.py", f.id))
            },
            build: BuildInfo {
                sanitizers: sanitizers(raw, exception.sanitizer.as_deref()),
                binary_sha256: binary_sha256.clone(),
                build_id: build_id.clone(),
                fidelity: build_fidelity.clone(),
            },
        }),
        evidence,
        fuzz: matches!(kind, Kind::Fuzz | Kind::Runtime | Kind::Differential).then(|| FuzzBlock {
            exception: exception.clone(),
            classification: f.classification.clone(),
            harness_id: str_at(raw, &["harness_id"]),
            dialect: str_at(raw, &["dialect"]),
            oracle: raw.get("oracle").filter(|v| v.is_object()).cloned(),
            access: f
                .exception
                .get("access")
                .and_then(|access| memory_access(access, ctx.source_root)),
            input_to_state: comparison_evidence(raw)
                .and_then(|gates| input_to_state(gates, ctx.source_root)),
            input_to_state_input: comparison_evidence(raw)
                .and(str_at(raw, &["gate_capture", "input"])),
            input_to_state_status: str_at(raw, &["gate_capture", "status"]),
            input_to_state_reason: str_at(raw, &["gate_capture", "reason"]).filter(|_| {
                raw.get("gates")
                    .and_then(Value::as_array)
                    .is_none_or(Vec::is_empty)
            }),
            input_to_state_search: input_to_state_search(raw),
            arguments: raw.get("decoded_args").and_then(arguments),
            sanitizer_second_opinion: sanitizer_second_opinion(raw),
            lineage: raw
                .get("lineage")
                .and_then(|lineage| seed_lineage(lineage, ctx.source_root)),
        }),
        static_: (kind == Kind::Static).then(|| StaticBlock {
            engine: str_at(raw, &["analysis", "engine"]).or_else(|| Some("bhf-static".to_owned())),
            precision: None,
            snippet: None,
            baseline_status: None,
            triage_state: None,
        }),
        sca: None,
        binary: (kind == Kind::Binary).then(|| BinaryBlock {
            sha256: binary_sha256,
            build_id,
            arch: None,
            crash: raw.get("crash").filter(|v| v.is_object()).cloned(),
        }),
        raw_ref: Some(format!("findings/{}/finding.json", f.id)),
    };
    strip_root_in_text(&mut finding, ctx.source_root);
    debug_assert_kind_block(&finding);
    Ok(finding)
}

/// Frames of an allocation or free stack kept in `fuzz.access`.
const MAX_ACCESS_FRAMES: usize = 8;

/// `exception.access` as the results model carries it: no raw address (it
/// differs run to run), and only the allocation and free frames that are not
/// sanitizer, allocator or libc runtime.
fn memory_access(access: &Value, root: Option<&Path>) -> Option<MemoryAccess> {
    let direction = match access.get("direction").and_then(Value::as_str) {
        Some(direction @ ("read" | "write")) => direction.to_owned(),
        Some(_) | None if access.is_object() => "unknown".to_owned(),
        _ => return None,
    };
    let region = access
        .get("region")
        .filter(|r| r.is_object())
        .and_then(|r| {
            Some(AccessRegion {
                kind: str_at(r, &["kind"])?,
                size: r.get("size").and_then(Value::as_u64),
                offset: r.get("offset").and_then(Value::as_i64),
                relation: str_at(r, &["relation"]),
                distance: r.get("distance").and_then(Value::as_u64),
                variable: str_at(r, &["variable"]),
                frame_offset: r.get("frame_offset").and_then(Value::as_u64),
            })
        });
    // The crash stack's project filter, plus the allocator and libc frames
    // (`malloc`, `free`) the allocation and free stacks start with.
    let frames = |key: &str| -> Vec<Frame> {
        access
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|frame| {
                let function = frame.get("function").and_then(Value::as_str);
                let file = frame.get("file").and_then(Value::as_str);
                function.is_some_and(|f| !actionability::is_runtime_noise_frame(f, file))
            })
            .filter_map(|frame| project_frame(frame, root))
            .take(MAX_ACCESS_FRAMES)
            .collect()
    };
    Some(MemoryAccess {
        direction,
        size: access.get("size").and_then(Value::as_u64),
        address_hint: str_at(access, &["address_hint"]),
        region,
        alloc_stack: frames("alloc_stack"),
        free_stack: frames("free_stack"),
        parameter: access.get("parameter").and_then(access_parameter),
        allocated_by_harness: actionability::allocated_by_harness(access),
    })
}

/// `exception.access.parameter`: the parameter whose buffer the access hit,
/// dropped when it names no parameter or an unknown basis.
fn access_parameter(parameter: &Value) -> Option<AccessParameter> {
    let name = str_at(parameter, &["name"]).filter(|name| !name.trim().is_empty())?;
    let basis = str_at(parameter, &["basis"])?;
    if !matches!(
        basis.as_str(),
        "region_start" | "region_interior" | "nearest_pointer"
    ) {
        return None;
    }
    Some(AccessParameter {
        name,
        offset: parameter.get("offset").and_then(Value::as_i64),
        basis,
    })
}

/// `finding.json` `gate_capture`'s search for computed operands, when it
/// recorded one.
fn input_to_state_search(raw: &Value) -> Option<InputToStateSearch> {
    let capture = raw.get("gate_capture")?;
    let state = str_at(capture, &["derived_search"])
        .filter(|state| matches!(state.as_str(), "done" | "partial" | "too_long"))?;
    Some(InputToStateSearch {
        state,
        searched_bytes: capture.get("searched_bytes").and_then(Value::as_u64)?,
        input_len: capture.get("input_len").and_then(Value::as_u64)?,
    })
}

/// `finding.json` `sanitizer_second_opinion`, when it is well formed: a
/// known check and report, with a reason.
fn sanitizer_second_opinion(raw: &Value) -> Option<SanitizerSecondOpinion> {
    let opinion = raw.get("sanitizer_second_opinion")?;
    Some(SanitizerSecondOpinion {
        check: str_at(opinion, &["check"]).filter(|check| check == "object-size")?,
        used: str_at(opinion, &["used"])
            .filter(|used| matches!(used.as_str(), "asan" | "ubsan"))?,
        reason: str_at(opinion, &["reason"])?,
    })
}

/// `finding.json` `gates`, unless its `gate_capture` says the capture could
/// not run (then nothing was recorded, which is not "no input bytes fed a
/// comparison").
fn comparison_evidence(raw: &Value) -> Option<&Value> {
    let unavailable =
        raw.pointer("/gate_capture/status").and_then(Value::as_str) == Some("unavailable");
    raw.get("gates").filter(|_| !unavailable)
}

/// The comparison-evidence entries of `finding.json` `gates`. An entry
/// missing a required field, or with operands that are not lowercase hex, is
/// dropped rather than failing the finding.
fn input_to_state(gates: &Value, root: Option<&Path>) -> Option<Vec<InputToState>> {
    let gates = gates.as_array()?;
    let hex = |value: &Value, key: &str| -> Option<String> {
        let text = value.get(key)?.as_str()?;
        (text.len() % 2 == 0 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
            .then(|| text.to_owned())
    };
    Some(
        gates
            .iter()
            .filter_map(|gate| {
                let site = str_at(gate, &["site"])?;
                if !site.starts_with("0x") {
                    return None;
                }
                let relation = str_at(gate, &["relation"])?;
                if !matches!(relation.as_str(), "equal" | "byte_swapped" | "derived") {
                    return None;
                }
                let location = gate.get("location").filter(|l| l.is_object());
                Some(InputToState {
                    offset: gate.get("offset")?.as_u64()?,
                    len: gate.get("len")?.as_u64().filter(|len| *len > 0)?,
                    operand_hex: hex(gate, "operand_hex")?,
                    compared_with_hex: hex(gate, "compared_with_hex").unwrap_or_default(),
                    cmp_kind: str_at(gate, &["cmp_kind"])?,
                    site,
                    site_location: location.and_then(|l| {
                        Some(Location {
                            file: relativize(&str_at(l, &["file"])?, root),
                            line: l.get("line").and_then(Value::as_u64).filter(|n| *n > 0),
                            column: None,
                            function: str_at(l, &["function"]),
                        })
                    }),
                    relation,
                    operands_equal: gate
                        .get("operands_equal")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                })
            })
            .collect(),
    )
}

/// `finding.json` `lineage` origins the contract names.
const LINEAGE_ORIGINS: [&str; 6] = [
    "mined_seed",
    "user_seed",
    "seed",
    "corpus",
    "generated",
    "unknown",
];

/// `finding.json` `lineage`, its seed path relative to the source root. An
/// origin the contract does not name drops the whole block, and a digest
/// that is not a lowercase sha256 is left out, rather than passed on.
fn seed_lineage(raw: &Value, root: Option<&Path>) -> Option<Lineage> {
    let origin =
        str_at(raw, &["origin"]).filter(|origin| LINEAGE_ORIGINS.contains(&origin.as_str()))?;
    let sha256 = |key: &str| {
        str_at(raw, &[key]).filter(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
    };
    Some(Lineage {
        origin,
        root_sha256: sha256("root_sha256"),
        root_path: str_at(raw, &["root_path"]).map(|path| strip_root(&path, root)),
        layout_prefix: raw.get("layout_prefix").and_then(Value::as_u64),
        depth: raw.get("depth").and_then(Value::as_u64),
        parent_sha256: sha256("parent_sha256"),
        donor_sha256: sha256("donor_sha256"),
        reason: str_at(raw, &["reason"]),
    })
}

/// The harness's decoded arguments (`finding.json` `decoded_args`). A scalar
/// `value` or `after_call_value` that is not a string is kept as its JSON
/// text; an entry without a name is dropped.
fn arguments(decoded: &Value) -> Option<Vec<Argument>> {
    let text = |value: Option<&Value>| -> Option<String> {
        match value? {
            Value::String(text) => Some(text.clone()),
            Value::Number(number) => Some(number.to_string()),
            Value::Bool(flag) => Some(flag.to_string()),
            _ => None,
        }
    };
    Some(
        decoded
            .as_array()?
            .iter()
            .filter_map(|arg| {
                let span = arg.get("span").and_then(Value::as_array).and_then(|span| {
                    match span.as_slice() {
                        [start, end] => Some([start.as_u64()?, end.as_u64()?]),
                        _ => None,
                    }
                });
                Some(Argument {
                    name: arg.get("name")?.as_str()?.to_owned(),
                    type_: arg
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    value: text(arg.get("value")),
                    len: arg.get("len").and_then(Value::as_u64),
                    span,
                    preview_hex: str_at(arg, &["preview_hex"]),
                    role: match arg.get("role").and_then(Value::as_str) {
                        Some(role @ ("param" | "receiver" | "out")) => role.to_owned(),
                        _ => "param".to_owned(),
                    },
                    after_call_value: text(arg.get("after_call_value")),
                })
            })
            .collect(),
    )
}

fn sink_location(a: &actionability::ActionabilityRecord, root: Option<&Path>) -> Option<Location> {
    let sink = a.sink.as_ref()?;
    let file = sink.file.as_deref().filter(|f| !f.trim().is_empty())?;
    Some(Location {
        file: relativize(file, root),
        line: sink.line.filter(|l| *l > 0),
        column: None,
        function: non_empty(&sink.function),
    })
}

/// Location for records without a sink (auto static rows, some oracle and
/// capability records): the `source` oracle evidence (`file:line:function`),
/// then `target.location`, then `target.source_path`/`target.line` with
/// `target.subprogram`, then the exception's `source_file`/`source_line`.
fn record_location(raw: &Value, root: Option<&Path>) -> Option<Location> {
    let line_of = |v: Option<&Value>| -> Option<u64> {
        let v = v?;
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
            .filter(|l| *l > 0)
    };
    let evidence = raw
        .pointer("/oracle/evidence")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|e| e.get("key").and_then(Value::as_str) == Some("source"))
        .and_then(|e| e.get("value").and_then(Value::as_str));
    if let Some((file, line, function)) = evidence.and_then(split_source_evidence) {
        return Some(Location {
            file: relativize(file, root),
            line: Some(line).filter(|l| *l > 0),
            column: None,
            function,
        });
    }
    let own = str_at(raw, &["target", "location", "path"]);
    // Without a location of its own, the finding is at its target's line, so
    // the function there is the target.
    let function = str_at(raw, &["target", "subprogram"]).filter(|_| own.is_none());
    if let Some(path) = own.or_else(|| str_at(raw, &["target", "source_path"])) {
        return Some(Location {
            file: relativize(&path, root),
            line: line_of(raw.pointer("/target/location/line"))
                .or_else(|| line_of(raw.pointer("/target/line"))),
            column: None,
            function: function.and_then(|function| non_empty(&function)),
        });
    }
    let file = str_at(raw, &["exception", "source_file"])?;
    Some(Location {
        file: relativize(&file, root),
        line: line_of(raw.pointer("/exception/source_line")),
        column: None,
        function: None,
    })
}

/// `file:line[:function]`, split the way the actionability layer splits it:
/// the first all-digit segment is the line, so a `C:` drive prefix stays in
/// the file and a `ns::fn` function keeps its `::`.
fn split_source_evidence(text: &str) -> Option<(&str, u64, Option<String>)> {
    let mut offset = 0;
    for part in text.split(':') {
        if !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()) {
            let file = text[..offset].strip_suffix(':')?.trim();
            let line = part.parse().ok()?;
            let rest = text[offset + part.len()..].strip_prefix(':').unwrap_or("");
            return (!file.is_empty()).then(|| (file, line, non_empty(rest)));
        }
        offset += part.len() + 1;
    }
    None
}

/// The file of a `source` evidence line (`file:line[:function]`).
pub fn source_evidence_file(text: &str) -> Option<&str> {
    split_source_evidence(text).map(|(file, _, _)| file)
}

/// The record's own `cluster_key_full`, else the loader's. The persisted value
/// is what the emitter wrote and what importers already key on; the loader
/// recomputes from the stack when `cluster_normalized_frames` is absent, and
/// that recompute drifts whenever the clustering algorithm changes. The
/// exceptions are a frame-less sanitizer crash an earlier release keyed on one
/// constant per rule, which made every such finding of the rule one root
/// cause, and an ASan report an earlier release filed under the catch-all
/// heap-overflow rule: each takes the key this release gives its stored report
/// ([`corpus::cluster::legacy_fallback_cluster_key`]).
fn persisted_cluster_key_full(f: &report::FindingReport) -> Option<String> {
    corpus::cluster::legacy_fallback_cluster_key(&f.raw)
        .map(|key| key.full)
        .or_else(|| str_at(&f.raw, &["cluster_key_full"]))
        .or_else(|| f.cluster_key_full.clone())
}

/// Cross-run identity. Static: the static fingerprint, else `rule:file:line`.
/// Binary: `rule:<binary file name>:<crash signature>`. Other dynamic kinds:
/// `cluster_key_full` (persisted, then recomputed), else `signature`, else the
/// `rule:exception:file:line:function` composite. The run-local id only when
/// there is no rule or no file.
fn stable_primary(
    kind: Kind,
    f: &report::FindingReport,
    signature: Option<&str>,
    location: Option<&Location>,
    exception_name: Option<&str>,
) -> String {
    let file = location.map(|l| l.file.clone());
    let line = location.and_then(|l| l.line).map(|l| l.to_string());
    let composite = |parts: Vec<Option<String>>| -> Option<String> {
        (f.rule_id.is_some() && file.is_some())
            .then(|| parts.into_iter().flatten().collect::<Vec<_>>().join(":"))
    };
    let found = if kind == Kind::Static {
        str_at(&f.raw, &["static_fingerprint"])
            .or_else(|| composite(vec![f.rule_id.clone(), file.clone(), line.clone()]))
    } else if let Some(crash) = (kind == Kind::Binary)
        .then(|| str_at(&f.raw, &["crash", "signature"]))
        .flatten()
    {
        // A crash signature only means something for the binary that
        // produced it.
        let binary = str_at(&f.raw, &["binary", "path"])
            .and_then(|path| {
                path.rsplit(['/', '\\'])
                    .next()
                    .filter(|name| !name.is_empty())
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "binary".to_owned());
        Some(
            [f.rule_id.clone(), Some(binary), Some(crash)]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(":"),
        )
    } else {
        persisted_cluster_key_full(f)
            .or_else(|| signature.map(str::to_owned))
            .or_else(|| {
                composite(vec![
                    f.rule_id.clone(),
                    exception_name.map(str::to_owned),
                    file.clone(),
                    line.clone(),
                    location.and_then(|l| l.function.clone()),
                ])
            })
    };
    found.unwrap_or_else(|| f.id.clone())
}

/// The schema ties each `kind` to its block: `fuzz` for fuzz/runtime/
/// differential, `static`, `sca` and `binary` for theirs.
fn kind_block_present(finding: &Finding) -> bool {
    match finding.kind {
        Kind::Fuzz | Kind::Runtime | Kind::Differential => finding.fuzz.is_some(),
        Kind::Static => finding.static_.is_some(),
        Kind::Sca => finding.sca.is_some(),
        Kind::Binary => finding.binary.is_some(),
    }
}

fn debug_assert_kind_block(finding: &Finding) {
    debug_assert!(
        kind_block_present(finding),
        "{} ({:?}) lacks its kind block",
        finding.id,
        finding.kind
    );
}

pub(crate) fn rule_ref(rule_id: Option<&str>) -> RuleRef {
    let rule = rule_id.and_then(finding_rules::by_id);
    RuleRef {
        id: rule_id.map(str::to_owned),
        slug: rule.map(|r| r.slug.to_owned()),
        name: rule.map(|r| r.name.to_owned()),
    }
}

pub(crate) fn str_at(value: &Value, path: &[&str]) -> Option<String> {
    let mut cur = value;
    for key in path {
        cur = cur.get(key)?;
    }
    cur.as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn non_empty(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

/// An RFC 3339 timestamp at `key`, as written; anything else is dropped.
fn timestamp_at(raw: &Value, key: &str) -> Option<String> {
    str_at(raw, &[key]).filter(|ts| ts.parse::<jiff::Timestamp>().is_ok())
}

fn is_lower_hex(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A lowercase hex SHA-256 at `path`; anything else is dropped, never
/// passed through as a digest.
fn sha256_at(value: &Value, path: &[&str]) -> Option<String> {
    str_at(value, path).filter(|digest| digest.len() == 64 && is_lower_hex(digest))
}

/// Repo-relative POSIX path when `path` is under `root`; unchanged otherwise.
pub(crate) fn relativize(path: &str, root: Option<&Path>) -> String {
    let normalized = path.replace('\\', "/");
    if let Some(root) = root {
        let root = root.to_string_lossy().replace('\\', "/");
        let root = root.trim_end_matches('/');
        if let Some(rest) = normalized.strip_prefix(root) {
            // `rest` must start at a separator (`/src/demo2` is not under
            // `/src/demo`), and the root itself is not a relative path.
            let rel = rest.trim_start_matches('/');
            if rest.starts_with('/') && !rel.is_empty() {
                return rel.to_owned();
            }
        }
    }
    normalized
}

/// Drop every `<root>/` (or `<root>\\`) that starts a path in free text, so
/// prose names repo-relative paths only. A match must begin at a path
/// boundary (`/opt/src/demo/a.c` is not under `/src/demo`) and must be
/// followed by a separator (`/src/demo2` is not either). Both separator
/// spellings of the root are matched; an empty or `/` root strips nothing.
pub(crate) fn strip_root(text: &str, root: Option<&Path>) -> String {
    let Some(root) = root else {
        return text.to_owned();
    };
    let root = root.to_string_lossy();
    let root = root.trim_end_matches(['/', '\\']);
    if root.is_empty() {
        return text.to_owned();
    }
    let mut needles: Vec<String> = Vec::new();
    for spelling in [
        root.to_owned(),
        root.replace('\\', "/"),
        root.replace('/', "\\"),
    ] {
        for separator in ['/', '\\'] {
            let needle = format!("{spelling}{separator}");
            if !needles.contains(&needle) {
                needles.push(needle);
            }
        }
    }
    let in_path = |c: char| c.is_alphanumeric() || matches!(c, '/' | '\\' | '.' | '_' | '-' | '~');
    let mut out = String::with_capacity(text.len());
    let mut prev: Option<char> = None;
    let mut at = 0;
    while let Some(c) = text[at..].chars().next() {
        if !prev.is_some_and(in_path) {
            if let Some(needle) = needles.iter().find(|n| text[at..].starts_with(n.as_str())) {
                at += needle.len();
                prev = needle.chars().next_back();
                continue;
            }
        }
        out.push(c);
        prev = Some(c);
        at += c.len_utf8();
    }
    out
}

/// [`strip_root`] over every string in `value`, recursively; object keys are
/// left alone.
pub(crate) fn strip_root_in_value(value: &mut Value, root: Option<&Path>) {
    if root.is_none() {
        return;
    }
    match value {
        Value::String(text) => *text = strip_root(text, root),
        Value::Array(items) => items
            .iter_mut()
            .for_each(|item| strip_root_in_value(item, root)),
        Value::Object(map) => map
            .values_mut()
            .for_each(|item| strip_root_in_value(item, root)),
        _ => {}
    }
}

/// [`strip_root`] over a finding's free text: title, message, explanation,
/// remediation, patch-hint guidance and the exception message.
fn strip_root_in_text(finding: &mut Finding, root: Option<&Path>) {
    if root.is_none() {
        return;
    }
    let strip = |text: &mut String| *text = strip_root(text, root);
    strip(&mut finding.title);
    strip(&mut finding.message);
    for text in [&mut finding.explanation, &mut finding.remediation]
        .into_iter()
        .flatten()
    {
        strip(text);
    }
    for hint in &mut finding.patch_hints {
        strip(&mut hint.guidance);
    }
    if let Some(message) = finding
        .fuzz
        .as_mut()
        .and_then(|fuzz| fuzz.exception.message.as_mut())
    {
        strip(message);
    }
}

/// `C:/…`: absolute on Windows even though it has no leading `/`.
fn is_drive_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/'
}

/// Frames from code under the source root (or, with no root, frames that are
/// not toolchain/runtime/harness/libc code), capped at [`MAX_STACK`]. A
/// relative frame path counts as project code only if it names a file under
/// the root, when the root is on disk; glibc's component paths
/// (`assert/assert.c`) never do.
fn project_frames(exception: &Value, root: Option<&Path>) -> Vec<Frame> {
    exception
        .get("stack")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|frame| project_frame(frame, root))
        .take(MAX_STACK)
        .collect()
}

/// bhf's own runtime on a stack: the driver (`c_runtime/bhf_driver.c`, its
/// `bhf_run_*` entry functions), the decode, coverage and trace helpers it
/// copies into a harness (`bhf_decode.h`, `bhf_cov*`, `bhf_trace.h`,
/// `bhf_asan*.h`) and the program's `_start`. Named precisely, so a project's
/// own `js_runtime/` or `auto/main.c`, or a fuzz entry point in its tree,
/// is not mistaken for it.
fn is_bhf_runtime_frame(function: Option<&str>, file: &str) -> bool {
    let name = function.map(str::trim).unwrap_or_default();
    let base = file.rsplit(['/', '\\']).next().unwrap_or_default();
    name == "_start"
        || name.starts_with("bhf_run_")
        || base == "bhf_driver.c"
        || ["bhf_decode", "bhf_cov", "bhf_trace", "bhf_asan"]
            .iter()
            .any(|prefix| base.starts_with(prefix))
}

/// One stack frame as the results model keeps it, when it is the project's
/// code (see [`project_frames`]): a frame with a source file that is not
/// toolchain, sanitizer, libc, the generated harness or bhf's runtime
/// ([`is_bhf_runtime_frame`]), with its path made relative to the root and,
/// under a root, inside it.
fn project_frame(frame: &Value, root: Option<&Path>) -> Option<Frame> {
    const NOISE: [&str; 6] = [
        "compiler-rt",
        "sanitizer_common",
        "libfuzzer",
        "/harnesses/",
        "generated_harnesses/",
        "/usr/",
    ];
    let file = frame.get("file").and_then(Value::as_str)?;
    let function = frame.get("function").and_then(Value::as_str);
    if is_bhf_runtime_frame(function, file) {
        return None;
    }
    let rel = relativize(file, root);
    let lower = rel.to_ascii_lowercase();
    if NOISE.iter().any(|n| lower.contains(n)) {
        return None;
    }
    // glibc frames carry component-relative paths such as
    // `csu/../csu/libc-start.c` or `assert/assert.c`. They are judged by the
    // path as the symbolizer printed it (a project's `/src/malloc/x.c` made
    // root-relative is not libc), with the `..` resolved first.
    let original = lexically_normalized(&file.replace('\\', "/"));
    if !original.starts_with('/') && !is_drive_path(&original) {
        match root.filter(|root| root.is_dir()) {
            // A relative path names project code only if it resolves under
            // the source root.
            Some(root) if !root.join(&original).is_file() => return None,
            Some(_) => {}
            None if actionability::is_libc_frame(function.unwrap_or_default(), Some(&original)) => {
                return None
            }
            None => {}
        }
    }
    let lexical = lexically_normalized(&rel);
    if root.is_some()
        && (lexical.starts_with('/') || lexical.starts_with("..") || is_drive_path(&lexical))
    {
        return None;
    }
    Some(Frame {
        function: function.map(str::to_owned),
        file: Some(rel),
        line: frame.get("line").and_then(Value::as_u64).filter(|l| *l > 0),
    })
}

/// `path` with `.` components dropped and each `dir/..` pair collapsed,
/// without touching the filesystem. A relative path that climbs above its
/// start keeps its leading `..` components.
fn lexically_normalized(path: &str) -> String {
    let absolute = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => match parts.last() {
                Some(last) if *last != ".." => {
                    parts.pop();
                }
                _ if absolute => {}
                _ => parts.push(".."),
            },
            other => parts.push(other),
        }
    }
    let joined = parts.join("/");
    if absolute {
        format!("/{joined}")
    } else {
        joined
    }
}

/// Replace hex literals of 6+ digits (heap/stack addresses) with `0x…`.
pub(crate) fn strip_addresses(text: &str) -> String {
    strip_hex_literals(text, false)
}

/// Replace hex literals of 6+ digits (absolute pc/heap/stack addresses) with
/// `0x…`, but keep one written right after `+`: a module offset such as
/// `(/bin/target+0x1a2b3c)` is stable across runs, and in a stripped binary
/// it is the only crash-site identity.
pub fn strip_addresses_keep_offsets(text: &str) -> String {
    strip_hex_literals(text, true)
}

fn strip_hex_literals(text: &str, keep_offsets: bool) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        let is_offset = keep_offsets && i > 0 && bytes[i - 1] == b'+';
        if !is_offset && bytes[i] == b'0' && i + 1 < bytes.len() && (bytes[i + 1] | 0x20) == b'x' {
            let digits = bytes[i + 2..]
                .iter()
                .take_while(|b| b.is_ascii_hexdigit())
                .count();
            if digits >= 6 {
                out.push_str("0x…");
                i += 2 + digits;
                continue;
            }
        }
        let ch = text[i..].chars().next().expect("in bounds");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// `CWE-120` / `120` strings -> integers; CWE-20 only if nothing parses
/// (the report layer already guarantees a CWE, and the schema requires one).
pub(crate) fn parse_cwes<'a>(values: impl Iterator<Item = &'a str>) -> Vec<u32> {
    let mut out: Vec<u32> = Vec::new();
    for value in values {
        let digits = value
            .trim()
            .trim_start_matches("CWE-")
            .trim_start_matches("cwe-");
        if let Ok(id) = digits.parse::<u32>() {
            if id > 0 && !out.contains(&id) {
                out.push(id);
            }
        }
    }
    if out.is_empty() {
        out.push(20);
    }
    out
}

fn confidence_score(confidence: &Value) -> Option<f64> {
    confidence
        .get("blend")
        .or_else(|| confidence.get("calibrated"))
        .and_then(Value::as_f64)
        .filter(|s| (0.0..=1.0).contains(s))
}

fn sanitizers(raw: &Value, exception_sanitizer: Option<&str>) -> Vec<String> {
    let mut out: Vec<String> = raw
        .pointer("/build/sanitizers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    if let Some(s) = exception_sanitizer {
        if !out.iter().any(|x| x == s) {
            out.push(s.to_owned());
        }
    }
    out
}

/// Readable list title: the weakness name (CWE name or catalog rule name),
/// else the humanized exception (`ASAN_HEAP_BUFFER_OVERFLOW` -> `Heap Buffer
/// Overflow`), plus ` in <function>` (` (<function>)` when the name already
/// says " in "); only then the first message line.
fn title_for(
    message: &str,
    weakness_name: Option<&str>,
    exception_name: Option<&str>,
    location: Option<&Location>,
    id: &str,
) -> String {
    let base = weakness_name
        .map(str::to_owned)
        .or_else(|| exception_name.map(humanize_exception))
        .filter(|b| !b.is_empty());
    let function = location.and_then(|l| l.function.as_deref());
    if let Some(base) = base {
        return match function {
            Some(function) if contains_identifier(&base, function) => base,
            Some(function) if base.contains(" in ") => format!("{base} ({function})"),
            Some(function) => format!("{base} in {function}"),
            None => base,
        };
    }
    let first_line = message.lines().next().unwrap_or("").trim();
    if !first_line.is_empty() {
        truncate(first_line, TITLE_MAX)
    } else {
        id.to_owned()
    }
}

/// `ident` appears in `text` as a whole identifier, not inside a longer one.
fn contains_identifier(text: &str, ident: &str) -> bool {
    let is_ident = |c: char| c.is_alphanumeric() || c == '_';
    !ident.is_empty()
        && text.match_indices(ident).any(|(at, _)| {
            let before = text[..at].chars().next_back();
            let after = text[at + ident.len()..].chars().next();
            !before.is_some_and(is_ident) && !after.is_some_and(is_ident)
        })
}

fn humanize_exception(name: &str) -> String {
    const PREFIXES: [&str; 6] = ["ASAN_", "UBSAN_", "MSAN_", "TSAN_", "LSAN_", "RTSAN_"];
    let trimmed = PREFIXES
        .iter()
        .find_map(|p| name.strip_prefix(p))
        .unwrap_or(name);
    trimmed
        .split('_')
        .filter(|w| !w.is_empty())
        .map(|w| {
            if w.starts_with("SIG") {
                w.to_owned()
            } else {
                let lower = w.to_ascii_lowercase();
                let mut chars = lower.chars();
                chars
                    .next()
                    .map(|c| c.to_ascii_uppercase().to_string() + chars.as_str())
                    .unwrap_or_default()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(max - 1).collect();
    out.push('…');
    out
}

/// The input a finding is judged on: `min_testcase.bin`, else
/// `testcase.bin` (regular files only, at most [`MAX_JUDGED_INPUT`] bytes).
fn judged_input(finding_dir: &Path) -> Option<Vec<u8>> {
    const MAX_JUDGED_INPUT: u64 = 1 << 20;
    ["min_testcase.bin", "testcase.bin"]
        .iter()
        .find_map(|name| {
            let (file, size) = open_regular(&finding_dir.join(name))?;
            if size > MAX_JUDGED_INPUT {
                return None;
            }
            let mut bytes = Vec::new();
            file.take(MAX_JUDGED_INPUT).read_to_end(&mut bytes).ok()?;
            Some(bytes)
        })
}

fn evidence_for(finding_dir: &Path, id: &str) -> Option<Evidence> {
    let files: Vec<EvidenceFile> = EVIDENCE_FILES
        .iter()
        .filter_map(|(role, name)| {
            let (file, size) = open_regular(&finding_dir.join(name))?;
            Some(EvidenceFile {
                role: (*role).to_owned(),
                path: format!("findings/{id}/{name}"),
                sha256: (size <= MAX_HASH_BYTES)
                    .then(|| sha256_bounded(file))
                    .flatten(),
                size,
            })
        })
        .collect();
    (!files.is_empty()).then(|| Evidence {
        dir: format!("findings/{id}"),
        files,
    })
}

/// A regular file and its size, opened once without following a symlink
/// (on unix, `O_NOFOLLOW`; a FIFO does not block the open). `None` for
/// anything else.
fn open_regular(path: &Path) -> Option<(std::fs::File, u64)> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .ok()?
    };
    #[cfg(not(unix))]
    let file = {
        if std::fs::symlink_metadata(path)
            .ok()?
            .file_type()
            .is_symlink()
        {
            return None;
        }
        std::fs::File::open(path).ok()?
    };
    let meta = file.metadata().ok()?;
    meta.is_file().then_some((file, meta.len()))
}

/// SHA-256 of a regular file at `path` (never through a symlink), or `None`
/// when it is missing, not regular, or larger than 64 MiB.
pub fn sha256_file(path: &Path) -> Option<String> {
    let (file, size) = open_regular(path)?;
    (size <= MAX_HASH_BYTES)
        .then(|| sha256_bounded(file))
        .flatten()
}

/// SHA-256 of a regular file at `path` (never through a symlink), whatever
/// its size, or `None` when it is missing or not regular. For attestation,
/// which must cover every file.
pub fn sha256_file_uncapped(path: &Path) -> Option<String> {
    let (file, _) = open_regular(path)?;
    sha256_reader(file).map(|(digest, _)| digest)
}

/// Hash at most [`MAX_HASH_BYTES`]; a file that grew past it is `None`.
fn sha256_bounded(file: std::fs::File) -> Option<String> {
    let (digest, total) = sha256_reader(file.take(MAX_HASH_BYTES + 1))?;
    (total <= MAX_HASH_BYTES).then_some(digest)
}

/// Stream `reader` to its end: the hex digest and the bytes read.
fn sha256_reader(mut reader: impl Read) -> Option<(String, u64)> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total += n as u64;
        hasher.update(&buf[..n]);
    }
    Some((corpus::hex_lower(&hasher.finalize()), total))
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    corpus::hex_lower(&Sha256::digest(bytes))
}

/// `issue_key` per static finding id, from static-report.json `issues[]`.
pub fn static_issue_keys(report: &Value) -> HashMap<String, String> {
    let mut keys = HashMap::new();
    for issue in report
        .get("issues")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(key) = issue.get("issue_key").and_then(Value::as_str) else {
            continue;
        };
        for id in issue
            .get("finding_ids")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(id) = id.as_str() {
                keys.insert(id.to_owned(), key.to_owned());
            }
        }
    }
    keys
}

/// One `static-report.json` `findings[]` entry. `None` when it has no usable
/// id or location.
pub fn from_static_value(
    v: &Value,
    issue_key: Option<&str>,
    ctx: &NormalizeContext<'_>,
) -> Option<Finding> {
    let id = str_at(v, &["id"]).filter(|id| corpus::layout::is_valid_finding_id(id))?;
    let path = str_at(v, &["location", "path"])?;
    let rule_id = str_at(v, &["rule_id"]);
    let mut rule = rule_ref(rule_id.as_deref());
    rule.slug = rule.slug.or_else(|| str_at(v, &["rule_slug"]));
    let message = str_at(v, &["message"]).unwrap_or_default();
    let location = Location {
        file: relativize(&path, ctx.source_root),
        line: v
            .pointer("/location/line")
            .and_then(Value::as_u64)
            .filter(|l| *l > 0),
        column: v
            .pointer("/location/column")
            .and_then(Value::as_u64)
            .filter(|c| *c > 0),
        function: str_at(v, &["analysis", "enclosing_function"]),
    };
    let trace = v
        .pointer("/analysis/trace")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|step| {
            Some(TraceStep {
                file: relativize(step.get("path")?.as_str()?, ctx.source_root),
                line: step.get("line").and_then(Value::as_u64).filter(|l| *l > 0),
                function: str_at(step, &["callee"]).or_else(|| str_at(step, &["caller"])),
                note: str_at(step, &["kind"]),
            })
        })
        .collect();
    let primary = str_at(v, &["fingerprint"]).unwrap_or_else(|| id.clone());
    let snippet = v
        .get("evidence")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find_map(|e| str_at(e, &["snippet"]));
    // static-report.json writes the reachability tier as a bare string; the
    // contract field is an object.
    let reachability = match v.pointer("/analysis/reachability") {
        Some(Value::String(tier)) if !tier.trim().is_empty() => {
            Some(serde_json::json!({ "tier": tier.trim() }))
        }
        Some(object @ Value::Object(_)) => Some(object.clone()),
        _ => None,
    };
    let title = title_for(&message, rule.name.as_deref(), None, Some(&location), &id);
    let mut finding = Finding {
        producer: producer_for(Kind::Static, &id).to_owned(),
        kind: Kind::Static,
        severity: severity::resolve(
            None,
            str_at(v, &["severity"]).as_deref(),
            rule_id.as_deref(),
            false,
        ),
        rule,
        title,
        message,
        explanation: None,
        impact: None,
        confidence: Confidence {
            level: level_word(str_at(v, &["confidence"]).as_deref()),
            score: None,
        },
        cwe: parse_cwes(str_at(v, &["cwe"]).as_deref().into_iter()),
        confirmation: Confirmation {
            level: ConfirmationLevel::Static,
            detail: None,
        },
        verdict: None,
        verdict_reason: None,
        location: Some(location),
        fix_location: None,
        stack: Vec::new(),
        trace,
        group: Some(issue_key.map_or_else(|| primary.clone(), str::to_owned)),
        fingerprint: Fingerprint {
            primary,
            signature: str_at(v, &["identity"]),
        },
        occurrences: 1,
        first_seen: None,
        last_seen: None,
        reachability,
        fidelity: Fidelity::default(),
        remediation: str_at(v, &["remediation"]),
        patch_hints: Vec::new(),
        reproduce: None,
        evidence: None,
        fuzz: None,
        static_: Some(StaticBlock {
            engine: str_at(v, &["analysis", "engine"]),
            precision: v.pointer("/analysis/precision").cloned(),
            snippet,
            baseline_status: str_at(v, &["baseline_status"]),
            triage_state: str_at(v, &["triage", "state"]),
        }),
        sca: None,
        binary: None,
        raw_ref: Some("static/static-report.json".to_owned()),
        id,
    };
    strip_root_in_text(&mut finding, ctx.source_root);
    debug_assert_kind_block(&finding);
    Some(finding)
}

/// One `sbom/vulnerabilities.json` match. Its id is derived from the
/// versionless identity, so a version bump keeps it. `None` when the match
/// names no advisory or component.
pub fn from_sca_value(m: &Value) -> Option<Finding> {
    let vuln_id = str_at(m, &["id"])?;
    let name = str_at(m, &["component", "name"])?;
    let version = str_at(m, &["component", "version"]);
    let ecosystem = str_at(m, &["component", "ecosystem"]);
    let purl = str_at(m, &["component", "purl"]);
    let package_key = purl
        .as_deref()
        .map(purl_without_version)
        .unwrap_or_else(|| format!("{}:{}", ecosystem.as_deref().unwrap_or("unknown"), name));
    let primary = format!("{vuln_id}|{package_key}");
    let id = format!("F-SCA-{}", &sha256_hex(primary.as_bytes())[..16]);
    let fixed_versions: Vec<String> = m
        .pointer("/vex/advisory_fixed_versions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    let remediation = fixed_versions
        .first()
        .map(|fixed| format!("Upgrade {name} to {fixed} or later."));
    let title = match &version {
        Some(version) => format!("{vuln_id} in {name} {version}"),
        None => format!("{vuln_id} in {name}"),
    };
    // The SBOM layer backfills CWE-1395 (dependency on a vulnerable
    // component) when an advisory has none; mirror it for older records.
    let cwe = m
        .get("cwe")
        .and_then(Value::as_array)
        .map(|list| parse_cwes(list.iter().filter_map(Value::as_str)))
        .unwrap_or_else(|| vec![1395]);
    let finding = Finding {
        id,
        kind: Kind::Sca,
        producer: producer_for(Kind::Sca, "").to_owned(),
        rule: RuleRef {
            id: Some(vuln_id.clone()),
            slug: None,
            name: None,
        },
        title,
        message: str_at(m, &["summary"]).unwrap_or_else(|| vuln_id.clone()),
        explanation: None,
        severity: severity::resolve(None, str_at(m, &["severity"]).as_deref(), None, false),
        impact: None,
        confidence: Confidence {
            level: level_word(str_at(m, &["match_confidence"]).as_deref()),
            score: None,
        },
        cwe,
        confirmation: Confirmation {
            level: ConfirmationLevel::Advisory,
            detail: None,
        },
        verdict: None,
        verdict_reason: None,
        location: None,
        fix_location: None,
        stack: Vec::new(),
        trace: Vec::new(),
        group: Some(primary.clone()),
        fingerprint: Fingerprint {
            primary,
            signature: None,
        },
        occurrences: 1,
        first_seen: None,
        last_seen: None,
        reachability: m.get("reachability").filter(|r| r.is_object()).cloned(),
        fidelity: Fidelity::default(),
        remediation,
        patch_hints: Vec::new(),
        reproduce: None,
        evidence: None,
        fuzz: None,
        static_: None,
        sca: Some(ScaBlock {
            vuln_id,
            aliases: m
                .get("aliases")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            component: Component {
                name,
                version,
                ecosystem,
                purl,
                cpe: str_at(m, &["component", "cpe"]),
            },
            fixed_versions,
            cvss: m.get("cvss").filter(|v| v.is_object()).cloned(),
            kev: m.get("kev").filter(|v| !v.is_null()).cloned(),
            references: m
                .get("references")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
            match_confidence: str_at(m, &["match_confidence"]),
            matching_method: str_at(m, &["matching_method"]),
            vex: m.get("vex").filter(|v| v.is_object()).cloned(),
        }),
        binary: None,
        raw_ref: Some("sbom/vulnerabilities.json".to_owned()),
    };
    debug_assert_kind_block(&finding);
    Some(finding)
}

/// Canonical versionless identity of a purl, used for the SCA fingerprint so
/// the same component fingerprints identically no matter how a scanner spelled
/// it: the `@version` segment is dropped and the qualifiers are sorted by key
/// (purl qualifier order is not significant). The subpath is preserved. Keeps
/// qualifiers' values, so a genuinely distinct artifact (e.g. a different
/// `?type=`) still fingerprints apart.
pub(crate) fn purl_without_version(purl: &str) -> String {
    // Peel off subpath (`#...`) then qualifiers (`?...`) from the coordinate.
    let (before_subpath, subpath) = match purl.split_once('#') {
        Some((head, sub)) => (head, Some(sub)),
        None => (purl, None),
    };
    let (coord, qualifiers) = match before_subpath.split_once('?') {
        Some((head, qual)) => (head, Some(qual)),
        None => (before_subpath, None),
    };
    // Drop `@version`: only an `@` after the last path separator is a version.
    let coord = match coord.rfind('@') {
        Some(at) if at > coord.rfind('/').unwrap_or(0) => &coord[..at],
        _ => coord,
    };
    let mut out = coord.to_owned();
    if let Some(qualifiers) = qualifiers {
        let mut pairs: Vec<&str> = qualifiers.split('&').filter(|p| !p.is_empty()).collect();
        pairs.sort_unstable();
        if !pairs.is_empty() {
            out.push('?');
            out.push_str(&pairs.join("&"));
        }
    }
    if let Some(subpath) = subpath {
        out.push('#');
        out.push_str(subpath);
    }
    out
}

fn level_word(value: Option<&str>) -> String {
    match value.map(str::to_ascii_lowercase).as_deref() {
        Some("high") => "high",
        Some("medium") | Some("moderate") => "medium",
        Some("low") => "low",
        _ => "unknown",
    }
    .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ConfirmationLevel, Kind, Severity};
    use serde_json::json;

    fn load_one(
        raw: serde_json::Value,
        files: &[(&str, &[u8])],
    ) -> (tempfile::TempDir, report::FindingReport) {
        let tmp = tempfile::tempdir().unwrap();
        let id = raw["id"].as_str().unwrap().to_owned();
        let dir = tmp.path().join("results/findings").join(&id);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("finding.json"), serde_json::to_vec(&raw).unwrap()).unwrap();
        for (name, bytes) in files {
            std::fs::write(dir.join(name), bytes).unwrap();
        }
        let (mut found, failed) =
            report::load_findings_tolerant(&tmp.path().join("results/findings"), None, false)
                .unwrap();
        assert!(failed.is_empty(), "{failed:?}");
        (tmp, found.remove(0))
    }

    fn normalize(raw: serde_json::Value, root: Option<&str>) -> Finding {
        normalize_dir(raw, root, |_| {}).1
    }

    /// Normalize `raw` after `setup` has populated its finding directory.
    fn normalize_dir(
        raw: serde_json::Value,
        root: Option<&str>,
        setup: impl FnOnce(&std::path::Path),
    ) -> (tempfile::TempDir, Finding) {
        let tmp = tempfile::tempdir().unwrap();
        let id = raw["id"].as_str().unwrap().to_owned();
        let dir = tmp.path().join("results/findings").join(&id);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("finding.json"), serde_json::to_vec(&raw).unwrap()).unwrap();
        setup(&dir);
        let (mut found, failed) =
            report::load_findings_tolerant(&tmp.path().join("results/findings"), None, false)
                .unwrap();
        assert!(failed.is_empty(), "{failed:?}");
        let results = tmp.path().join("results");
        let ctx = NormalizeContext {
            source_root: root.map(std::path::Path::new),
            results_dir: &results,
        };
        let finding = from_finding_report(&found.remove(0), &ctx).unwrap();
        (tmp, finding)
    }

    /// A complete on-disk actionability record, so explanation and patch
    /// hints are fixed instead of backfilled.
    fn actionability_with_hint() -> serde_json::Value {
        json!({
            "mode": "reporting", "verdict": "unknown", "impact": "medium", "confidence": "medium",
            "prosthetics": {"used": false}, "explanation": "plain words",
            "patch_hints": [{"rule_id": "BHF-201", "title": "Bound the copy", "guidance": "Check the length first."}]
        })
    }

    /// A fuzz crash as the emitter writes it: the cluster key travels with
    /// its normalized frames, so the loader keeps the record's own key.
    fn asan_record() -> serde_json::Value {
        json!({
            "id": "F-0000-1a2b3c4d",
            "signature": "aa11",
            "cluster_key": "c0ffee",
            "cluster_key_full": "c0ffee00c0ffee00",
            "cluster_normalized_frames": ["parse_header"],
            "rule_id": "BHF-201",
            "classification": "unhandled",
            "harness_id": "H-C-parse",
            "dialect": "c11",
            "created_at": "2026-10-01T11:20:00Z",
            "exception": {
                "name": "ASAN_HEAP_BUFFER_OVERFLOW",
                "message": "heap-buffer-overflow on address 0x602000000010 READ of size 4",
                "sanitizer": "asan",
                "stack": [
                    {"function": "__asan_report_load4", "file": "/llvm/compiler-rt/lib/asan/asan_rtl.cpp", "line": 1},
                    {"function": "parse_header", "file": "/src/demo/src/parse.c", "line": 42},
                    {"function": "LLVMFuzzerTestOneInput", "file": "/w/harnesses/H-C-parse/harness.c", "line": 9}
                ]
            }
        })
    }

    #[test]
    fn asan_crash_normalizes_to_a_fuzz_finding() {
        let mut raw = asan_record();
        // A target location must not outrank the crash's own sink frame.
        raw["target"] = json!({"location": {"path": "/src/demo/src/other.c", "line": 7}});
        let (tmp, report) = load_one(raw, &[("testcase.bin", b"AAAA")]);
        let root = std::path::Path::new("/src/demo");
        let results = tmp.path().join("results");
        let ctx = NormalizeContext {
            source_root: Some(root),
            results_dir: &results,
        };
        let f = from_finding_report(&report, &ctx).unwrap();

        assert_eq!(f.kind, Kind::Fuzz);
        let loc = f.location.as_ref().expect("sink location");
        assert_eq!(
            (loc.file.as_str(), loc.line, loc.function.as_deref()),
            ("src/parse.c", Some(42), Some("parse_header"))
        );
        assert_eq!(f.producer, "fuzz");
        assert_eq!(f.rule.id.as_deref(), Some("BHF-201"));
        assert_eq!(f.confirmation.level, ConfirmationLevel::SanitizerCrash);
        assert_eq!(f.fingerprint.primary, "c0ffee00c0ffee00");
        assert_eq!(f.fingerprint.signature.as_deref(), Some("aa11"));
        assert_eq!(f.group.as_deref(), Some("c0ffee00c0ffee00"));
        assert!(
            f.message.contains("0x…"),
            "addresses stripped: {}",
            f.message
        );
        assert!(!f.message.contains("0x602000000010"));
        assert_eq!(f.stack.len(), 1, "only project frames: {:?}", f.stack);
        assert_eq!(f.stack[0].file.as_deref(), Some("src/parse.c"));
        assert_eq!(f.stack[0].function.as_deref(), Some("parse_header"));
        assert_eq!(f.stack[0].line, Some(42));
        assert!(!f.cwe.is_empty());
        assert_ne!(f.severity, Severity::Info);
        assert_eq!(f.first_seen.as_deref(), Some("2026-10-01T11:20:00Z"));
        assert_eq!(f.last_seen.as_deref(), Some("2026-10-01T11:20:00Z"));
        let evidence = f.evidence.as_ref().unwrap();
        assert_eq!(evidence.dir, "findings/F-0000-1a2b3c4d");
        let roles: Vec<_> = evidence.files.iter().map(|e| e.role.as_str()).collect();
        assert_eq!(roles, ["finding", "testcase"]);
        assert_eq!(
            evidence.files[1].path,
            "findings/F-0000-1a2b3c4d/testcase.bin"
        );
        assert_eq!(evidence.files[1].size, 4);
        assert_eq!(
            evidence.files[1].sha256.as_deref(),
            Some("63c1dd951ffedf6f7fd968ad4efa39b8ed584f162f46e715114ee184f8de9201")
        );
        let fuzz = f.fuzz.as_ref().unwrap();
        assert_eq!(fuzz.harness_id.as_deref(), Some("H-C-parse"));
        assert_eq!(fuzz.dialect.as_deref(), Some("c11"));
        assert_eq!(fuzz.exception.sanitizer.as_deref(), Some("asan"));
        let reproduce = f.reproduce.as_ref().unwrap();
        assert_eq!(reproduce.harness_id.as_deref(), Some("H-C-parse"));
        assert_eq!(reproduce.build.sanitizers, ["asan"]);
        assert!(reproduce.command.is_none(), "no replay.py, no command");
        assert_eq!(
            f.raw_ref.as_deref(),
            Some("findings/F-0000-1a2b3c4d/finding.json")
        );
        assert!(
            !f.title.contains("0x"),
            "title is a weakness name, not a raw sanitizer line: {}",
            f.title
        );
        assert!(f.static_.is_none() && f.sca.is_none() && f.binary.is_none());
    }

    /// The memory access, the comparison evidence and the decoded arguments a
    /// finding records reach its fuzz block; raw addresses and runtime frames
    /// do not, and a malformed evidence entry is dropped, not fatal.
    #[test]
    fn fuzz_block_carries_access_comparison_evidence_and_arguments() {
        let mut raw = asan_record();
        raw["exception"]["access"] = json!({
            "direction": "read", "size": 4, "address": "0x602000000010",
            "region": {"kind": "heap", "size": 5, "offset": 5, "relation": "after", "distance": 0},
            "alloc_stack": [
                {"function": "malloc", "file": "/llvm/compiler-rt/lib/asan/asan_malloc_linux.cpp", "line": 68},
                {"function": "copy_at", "file": "/src/demo/src/copy.c", "line": 7}
            ],
            "parameter": {"name": "data", "offset": 5, "basis": "region_start"}
        });
        raw["gates"] = json!([
            {"offset": 0, "len": 4, "operand_hex": "57494447", "compared_with_hex": "57494447",
             "cmp_kind": "memcmp", "site": "0x1a2b", "relation": "equal", "operands_equal": true,
             "location": {"file": "/src/demo/src/parse.c", "line": 31, "function": "parse_header"}},
            {"offset": 9, "len": 1, "operand_hex": "not hex", "cmp_kind": "cmp", "site": "0x10",
             "relation": "equal"}
        ]);
        raw["decoded_args"] = json!([
            {"name": "bit_index", "type": "uint32_t", "value": 7, "span": [0, 4], "role": "param"},
            {"name": "data", "type": "const uint8_t *", "len": 12, "preview_hex": "57494447"}
        ]);
        let f = normalize(raw, Some("/src/demo"));
        let fuzz = f.fuzz.unwrap();

        let access = fuzz.access.expect("access");
        assert_eq!((access.direction.as_str(), access.size), ("read", Some(4)));
        let region = access.region.as_ref().expect("region");
        assert_eq!(
            (region.kind.as_str(), region.size, region.offset),
            ("heap", Some(5), Some(5))
        );
        assert_eq!(access.alloc_stack.len(), 1, "{:?}", access.alloc_stack);
        assert_eq!(access.alloc_stack[0].file.as_deref(), Some("src/copy.c"));
        let serialized = serde_json::to_string(&access).unwrap();
        assert!(!serialized.contains("0x602000000010"), "{serialized}");
        let parameter = access.parameter.as_ref().expect("the accessed parameter");
        assert_eq!(
            (
                parameter.name.as_str(),
                parameter.offset,
                parameter.basis.as_str()
            ),
            ("data", Some(5), "region_start")
        );

        let gates = fuzz.input_to_state.expect("evidence");
        assert_eq!(gates.len(), 1, "{gates:?}");
        assert!(
            fuzz.input_to_state_input.is_none(),
            "no gate_capture, so no input named"
        );
        assert_eq!((gates[0].offset, gates[0].len), (0, 4));
        assert_eq!(gates[0].cmp_kind, "memcmp");
        let site = gates[0].site_location.as_ref().expect("site location");
        assert_eq!((site.file.as_str(), site.line), ("src/parse.c", Some(31)));

        let arguments = fuzz.arguments.expect("arguments");
        assert_eq!(arguments.len(), 2);
        assert_eq!(arguments[0].value.as_deref(), Some("7"));
        assert_eq!(arguments[0].span, Some([0, 4]));
        assert_eq!(arguments[1].role, "param");
        assert_eq!(arguments[1].len, Some(12));
    }

    /// An allocation or free stack is cut to the project's own frames, as the
    /// crash stack is: bhf's driver frames (at the install path of
    /// `c_runtime/bhf_driver.c`), the generated harness, the C runtime's
    /// `_start` and frames outside the source root are not project code.
    #[test]
    fn access_stacks_keep_only_project_frames() {
        let mut raw = asan_record();
        let driver = "/opt/bhf/share/c_runtime/bhf_driver.c";
        raw["exception"]["access"] = json!({
            "direction": "read", "size": 1,
            "alloc_stack": [
                {"function": "malloc", "file": "/llvm/compiler-rt/lib/asan/asan_malloc_linux.cpp", "line": 68},
                {"function": "copy_at", "file": "/src/demo/src/copy.c", "line": 7},
                {"function": "bhf_run_one", "file": "/w/harnesses/H-C0001/main.c", "line": 30},
                {"function": "bhf_run_one_bytes", "file": driver, "line": 761},
                {"function": "bhf_run_file", "file": driver, "line": 778},
                {"function": "main", "file": driver, "line": 840},
                {"function": "__libc_start_call_main", "file": "csu/../sysdeps/nptl/libc_start_call_main.h", "line": 58},
                {"function": "_start", "file": "/build/glibc/csu/../sysdeps/x86_64/start.S", "line": 115}
            ],
            "free_stack": [
                {"function": "free", "file": "/llvm/compiler-rt/lib/asan/asan_malloc_linux.cpp", "line": 52},
                {"function": "release_record", "file": "/src/demo/src/copy.c", "line": 12},
                {"function": "main", "file": driver, "line": 840},
                {"function": "_start"}
            ]
        });
        for root in [Some("/src/demo"), None] {
            let access = normalize(raw.clone(), root).fuzz.unwrap().access.unwrap();
            let names = |frames: &[Frame]| -> Vec<String> {
                frames.iter().filter_map(|f| f.function.clone()).collect()
            };
            assert_eq!(names(&access.alloc_stack), ["copy_at"], "root {root:?}");
            assert_eq!(
                names(&access.free_stack),
                ["release_record"],
                "root {root:?}"
            );
            let text = serde_json::to_string(&access).unwrap();
            assert!(!text.contains("bhf_driver.c"), "{text}");
            if root.is_some() {
                assert_eq!(access.alloc_stack[0].file.as_deref(), Some("src/copy.c"));
            }
        }
    }

    /// Only bhf's own runtime is dropped from the results stacks: project code
    /// in a `*_runtime/` or `auto/` dir, and a fuzz entry point in the
    /// project's tree, stay frames of the crash, allocation and free stacks.
    #[test]
    fn project_frames_in_dirs_named_like_bhf_runtime_dirs_are_kept() {
        let mut raw = asan_record();
        let project = json!([
            {"function": "eval_expr", "file": "/src/demo/js_runtime/eval.c", "line": 14},
            {"function": "parse_cfg", "file": "/src/demo/auto/main.c", "line": 22},
            {"function": "LLVMFuzzerTestOneInput", "file": "/src/demo/fuzz/fuzz_parser.c", "line": 5},
            {"function": "bhf_run_one_bytes", "file": "/opt/bhf/share/c_runtime/bhf_driver.c", "line": 761},
            {"function": "bhf_c_string", "file": "/w/H-1/bhf_decode.h", "line": 195},
            {"function": "_start"}
        ]);
        raw["exception"]["stack"] = project.clone();
        raw["exception"]["access"] = json!({
            "direction": "read", "size": 1,
            "alloc_stack": project.clone(),
            "free_stack": project,
        });
        for root in [Some("/src/demo"), None] {
            let normalized = normalize(raw.clone(), root);
            let fuzz = normalized.fuzz.as_ref().unwrap();
            let access = fuzz.access.as_ref().unwrap();
            let names = |frames: &[Frame]| -> Vec<String> {
                frames.iter().filter_map(|f| f.function.clone()).collect()
            };
            let kept = ["eval_expr", "parse_cfg", "LLVMFuzzerTestOneInput"];
            assert_eq!(names(&normalized.stack), kept, "root {root:?}");
            assert_eq!(names(&access.alloc_stack), kept, "root {root:?}");
            assert_eq!(names(&access.free_stack), kept, "root {root:?}");
        }
    }

    /// An accessed parameter with an unknown basis or no name is dropped, an
    /// access without one serializes it as `null`, and a document written
    /// before the key existed still reads.
    #[test]
    fn access_parameter_is_kept_only_when_well_formed() {
        let access_with = |parameter: Value| {
            let mut raw = asan_record();
            raw["exception"]["access"] = json!({"direction": "write", "size": 1,
                "parameter": parameter});
            normalize(raw, None).fuzz.unwrap().access.unwrap()
        };
        let kept = access_with(json!({"name": "dst", "offset": 3, "basis": "nearest_pointer"}));
        assert_eq!(
            kept.parameter.as_ref().map(|p| p.name.as_str()),
            Some("dst")
        );
        assert!(access_with(json!({"name": "dst", "basis": "guess"}))
            .parameter
            .is_none());
        assert!(access_with(json!({"offset": 1, "basis": "region_start"}))
            .parameter
            .is_none());
        let none = access_with(Value::Null);
        assert!(none.parameter.is_none());
        let text = serde_json::to_string(&none).unwrap();
        assert!(text.contains("\"parameter\":null"), "{text}");
        // A document written before the field existed still reads.
        let old: crate::model::MemoryAccess = serde_json::from_str(
            r#"{"direction":"read","size":null,"address_hint":null,"region":null,
                "alloc_stack":[],"free_stack":[]}"#,
        )
        .unwrap();
        assert!(old.parameter.is_none());
    }

    /// `finding.json` `sanitizer_second_opinion` reaches `fuzz` as
    /// `{check, used, reason}` (its dedupe key stays in the record); a
    /// malformed one, or none, is `null`, and a document written before the
    /// field existed still reads.
    #[test]
    fn the_sanitizer_second_opinion_is_kept_only_when_well_formed() {
        let opinion_of = |opinion: Option<Value>| {
            let mut raw = asan_record();
            if let Some(opinion) = opinion {
                raw["sanitizer_second_opinion"] = opinion;
            }
            normalize(raw, None).fuzz.unwrap().sanitizer_second_opinion
        };
        let kept = opinion_of(Some(json!({
            "check": "object-size", "used": "asan",
            "reason": "AddressSanitizer reported heap-buffer-overflow at the same sink",
            "replaced_cluster_key": "c0ffee"
        })))
        .expect("a well-formed second opinion is kept");
        assert_eq!(
            (kept.check.as_str(), kept.used.as_str()),
            ("object-size", "asan")
        );
        assert!(
            kept.reason.contains("heap-buffer-overflow"),
            "{}",
            kept.reason
        );
        let text = serde_json::to_string(&kept).unwrap();
        assert!(!text.contains("c0ffee"), "{text}");
        for malformed in [
            json!({"check": "object-size", "used": "msan", "reason": "x"}),
            json!({"check": "alignment", "used": "ubsan", "reason": "x"}),
            json!({"check": "object-size", "used": "ubsan", "reason": " "}),
            json!("asan"),
        ] {
            assert!(opinion_of(Some(malformed.clone())).is_none(), "{malformed}");
        }
        assert!(opinion_of(None).is_none());
        let fuzz = normalize(asan_record(), None).fuzz.unwrap();
        let text = serde_json::to_string(&fuzz).unwrap();
        assert!(text.contains("\"sanitizer_second_opinion\":null"), "{text}");
        let mut old = serde_json::to_value(&fuzz).unwrap();
        old.as_object_mut()
            .unwrap()
            .remove("sanitizer_second_opinion");
        let old: FuzzBlock = serde_json::from_value(old).unwrap();
        assert!(old.sanitizer_second_opinion.is_none());
    }

    /// `null` means no capture ran; `[]` means one ran and found nothing.
    #[test]
    fn missing_and_empty_comparison_evidence_stay_distinct() {
        let f = normalize(asan_record(), None);
        let fuzz = f.fuzz.unwrap();
        assert!(fuzz.input_to_state.is_none());
        assert!(fuzz.access.is_none());
        assert!(fuzz.arguments.is_none());
        let mut raw = asan_record();
        raw["gates"] = json!([]);
        raw["gate_capture"] = json!({"input": "min_testcase.bin", "input_len": 6,
            "status": "no_input_comparisons", "reason": "4 comparison(s) recorded"});
        let fuzz = normalize(raw, None).fuzz.unwrap();
        assert_eq!(fuzz.input_to_state, Some(Vec::new()));
        assert_eq!(
            fuzz.input_to_state_input.as_deref(),
            Some("min_testcase.bin"),
            "the offsets index the replayed file"
        );
        // A capture that could not run recorded nothing: not "ran and found
        // no input bytes".
        let mut raw = asan_record();
        raw["gates"] = json!([]);
        raw["gate_capture"] = json!({"input": "testcase.bin", "input_len": 6,
            "status": "unavailable", "reason": "the harness binary was not found"});
        let fuzz = normalize(raw, None).fuzz.unwrap();
        assert!(fuzz.input_to_state.is_none(), "{:?}", fuzz.input_to_state);
        assert!(fuzz.input_to_state_input.is_none());
    }

    /// The basis the entry's reachability was inferred from reaches the
    /// results finding with its entry path.
    #[test]
    fn the_reachability_basis_reaches_the_results_finding() {
        let mut raw = asan_record();
        raw["input_reachability"] = json!("attacker_reachable");
        raw["input_reachability_basis"] = json!({"rule": "const_byte_buffer", "param": "data",
            "spelled_type": "rbuf_t", "resolved_type": "const uint8_t *",
            "typedefs_resolved": true});
        let finding = normalize(raw, None);
        let reachability = finding.reachability.expect("an entry path");
        assert_eq!(reachability["attacker_reachable"], true);
        assert_eq!(reachability["reachability_basis"]["param"], "data");
        assert_eq!(
            reachability["reachability_basis"]["resolved_type"],
            "const uint8_t *"
        );
    }

    /// An overflow of a buffer bhf's harness sized is `lab_only` for a reason
    /// the results finding names, while the entry's own reachability (from
    /// its signature) still says it takes input.
    #[test]
    fn a_lab_only_finding_names_its_verdict_reason() {
        let mut raw = asan_record();
        raw["input_reachability"] = json!("attacker_reachable");
        raw["exception"]["access"] = json!({
            "direction": "read", "size": 4,
            "region": {"kind": "heap", "size": 1, "offset": 1, "relation": "after", "distance": 0},
            "alloc_stack": [
                {"function": "malloc", "file": "/llvm/compiler-rt/lib/asan/asan_malloc_linux.cpp", "line": 68},
                {"function": "bhf_c_string", "file": "/w/harnesses/H-C-parse/bhf_decode.h", "line": 195},
                {"function": "bhf_run_one", "file": "/w/harnesses/H-C-parse/main.c", "line": 106}
            ]
        });
        let finding = normalize(raw, None);
        assert_eq!(finding.verdict.as_deref(), Some("lab_only"));
        assert_eq!(
            finding.verdict_reason.as_deref(),
            Some("harness_sized_buffer")
        );
        let reachability = finding.reachability.expect("an entry path");
        assert_eq!(reachability["attacker_reachable"], true);
        // A verdict with no demoting reason has none.
        let finding = normalize(asan_record(), None);
        assert_ne!(finding.verdict.as_deref(), Some("lab_only"));
        assert_eq!(finding.verdict_reason, None);
    }

    /// An allocation bhf's harness made is flagged without keeping its frames
    /// (they name the work dir), so `alloc_stack` stays project frames only.
    #[test]
    fn a_harness_made_allocation_is_flagged_without_its_frames() {
        let access_with = |alloc_stack: Option<serde_json::Value>| {
            let mut raw = asan_record();
            raw["exception"]["access"] = json!({
                "direction": "read", "size": 4,
                "region": {"kind": "heap", "size": 1, "offset": 1, "relation": "after", "distance": 0},
            });
            if let Some(stack) = alloc_stack {
                raw["exception"]["access"]["alloc_stack"] = stack;
            }
            normalize(raw, Some("/src/demo"))
        };
        let malloc = json!({"function": "malloc",
            "file": "/llvm/compiler-rt/lib/asan/asan_malloc_linux.cpp", "line": 68});
        let harness = access_with(Some(json!([
            malloc,
            {"function": "bhf_c_string", "file": "/w/harnesses/H-X/bhf_decode.h", "line": 198},
            {"function": "bhf_run_one", "file": "/w/harnesses/H-X/main.cpp", "line": 119}
        ])));
        let access = harness.fuzz.as_ref().unwrap().access.as_ref().unwrap();
        assert!(access.alloc_stack.is_empty(), "{:?}", access.alloc_stack);
        assert_eq!(access.allocated_by_harness, Some(true));
        let text = serde_json::to_string(&harness).unwrap();
        assert!(!text.contains("/w/harnesses"), "{text}");

        let project = access_with(Some(json!([
            malloc,
            {"function": "parse", "file": "/src/demo/src/parse.c", "line": 80}
        ])));
        let access = project.fuzz.as_ref().unwrap().access.as_ref().unwrap();
        assert_eq!(access.allocated_by_harness, Some(false));
        assert_eq!(access.alloc_stack.len(), 1, "{:?}", access.alloc_stack);
        assert_eq!(access.alloc_stack[0].function.as_deref(), Some("parse"));

        // The driver's copy of the fuzz input is the target's real input.
        let driver = access_with(Some(json!([
            malloc,
            {"function": "main", "file": "/w/harnesses/H-X/bhf_driver.c", "line": 1140}
        ])));
        let access = driver.fuzz.as_ref().unwrap().access.as_ref().unwrap();
        assert_eq!(access.allocated_by_harness, Some(false));

        let unknown = access_with(None);
        let access = unknown.fuzz.as_ref().unwrap().access.as_ref().unwrap();
        assert_eq!(access.allocated_by_harness, None);
    }

    /// The schema's producer enum holds every producer a finding is given.
    #[test]
    fn the_schema_lists_every_producer() {
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../../../schemas/bhf.findings.v1.schema.json"))
                .unwrap();
        let listed: Vec<&str> = schema["$defs"]["finding"]["properties"]["producer"]["enum"]
            .as_array()
            .expect("an enum of producers")
            .iter()
            .filter_map(serde_json::Value::as_str)
            .collect();
        let kinds = [
            Kind::Fuzz,
            Kind::Runtime,
            Kind::Static,
            Kind::Binary,
            Kind::Differential,
            Kind::Sca,
        ];
        for kind in kinds {
            for id in ["S-0000", "F-0000-1a2b3c4d"] {
                let producer = producer_for(kind, id);
                assert!(listed.contains(&producer), "{producer:?} in {listed:?}");
            }
        }
        assert!(listed.contains(&REHOST_PRODUCER), "{listed:?}");
    }

    /// The schema lists exactly the reason codes the verdict classifier gives.
    #[test]
    fn the_schema_lists_every_verdict_reason() {
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../../../schemas/bhf.findings.v1.schema.json"))
                .unwrap();
        let listed: Vec<&str> = schema["$defs"]["finding"]["properties"]["verdict_reason"]["enum"]
            .as_array()
            .expect("an enum of codes")
            .iter()
            .filter_map(serde_json::Value::as_str)
            .collect();
        let codes: Vec<&str> = actionability::VERDICT_REASONS
            .iter()
            .map(|(code, _)| *code)
            .collect();
        assert_eq!(listed, codes);
    }

    /// A finding whose input is all zero bytes, or whose method ran on an
    /// object the harness built, carries a caveat that real callers may never
    /// produce that state.
    #[test]
    fn constructed_input_states_are_caveated() {
        let mut raw = asan_record();
        raw["decoded_args"] = json!([
            {"name": "receiver", "type": "Widget", "role": "receiver", "decoder": "factory Widget::make()"}
        ]);
        let (_tmp, finding) = normalize_dir(raw, None, |dir| {
            std::fs::write(dir.join("testcase.bin"), [0u8; 8]).unwrap();
        });
        let caveats = finding.fidelity.caveats.join(" | ");
        assert!(
            caveats.contains("a real caller may never pass all-zero arguments"),
            "{caveats}"
        );
        assert!(
            caveats.contains(
                "the method ran on an object bhf's harness constructed (factory Widget::make())"
            ),
            "{caveats}"
        );
        // The minimized input is the one judged, and a plain function has no
        // receiver.
        let (_tmp, finding) = normalize_dir(asan_record(), None, |dir| {
            std::fs::write(dir.join("testcase.bin"), [0u8; 8]).unwrap();
            std::fs::write(dir.join("min_testcase.bin"), [1u8]).unwrap();
        });
        assert!(
            finding.fidelity.caveats.is_empty(),
            "{:?}",
            finding.fidelity.caveats
        );
    }

    /// When a capture found no comparison evidence, the fuzz block says
    /// whether it ran and why it found none, and how far the search for
    /// operands computed from input bytes got.
    #[test]
    fn the_fuzz_block_says_why_a_capture_has_no_evidence() {
        let mut raw = asan_record();
        raw["gates"] = json!([]);
        raw["gate_capture"] = json!({"input": "testcase.bin", "input_len": 64,
            "status": "no_input_comparisons",
            "reason": "4 comparison(s) recorded; no operand followed a change of the input bytes",
            "derived_search": "partial", "searched_bytes": 10});
        let fuzz = normalize(raw, None).fuzz.unwrap();
        assert_eq!(fuzz.input_to_state, Some(Vec::new()));
        assert_eq!(
            fuzz.input_to_state_status.as_deref(),
            Some("no_input_comparisons")
        );
        assert_eq!(
            fuzz.input_to_state_reason.as_deref(),
            Some("4 comparison(s) recorded; no operand followed a change of the input bytes")
        );
        let search = fuzz.input_to_state_search.expect("the search");
        assert_eq!(
            (
                search.state.as_str(),
                search.searched_bytes,
                search.input_len
            ),
            ("partial", 10, 64)
        );

        // A capture that could not run has no evidence, but says why.
        let mut raw = asan_record();
        raw["gate_capture"] = json!({"input": "testcase.bin", "input_len": 6,
            "status": "unavailable", "reason": "the harness binary was not found"});
        let fuzz = normalize(raw, None).fuzz.unwrap();
        assert!(fuzz.input_to_state.is_none());
        assert_eq!(fuzz.input_to_state_status.as_deref(), Some("unavailable"));
        assert_eq!(
            fuzz.input_to_state_reason.as_deref(),
            Some("the harness binary was not found")
        );
        assert!(fuzz.input_to_state_search.is_none());

        // No capture at all: nothing to say.
        let fuzz = normalize(asan_record(), None).fuzz.unwrap();
        assert!(fuzz.input_to_state_status.is_none() && fuzz.input_to_state_reason.is_none());
        // A document written before the fields existed still reads.
        let mut old = serde_json::to_value(&fuzz).unwrap();
        let object = old.as_object_mut().unwrap();
        for key in [
            "input_to_state_status",
            "input_to_state_reason",
            "input_to_state_search",
        ] {
            object.remove(key);
        }
        let back: crate::model::FuzzBlock = serde_json::from_value(old).unwrap();
        assert!(back.input_to_state_status.is_none());
    }

    #[test]
    fn the_seed_lineage_is_carried_with_its_seed_path_under_the_root() {
        let (root, parent) = ("ab".repeat(32), "cd".repeat(32));
        let mut raw = asan_record();
        raw["lineage"] = json!({"origin": "mined_seed", "root_sha256": root,
            "root_path": "/work/proj/tests/data/x.bin", "depth": 7, "parent_sha256": parent});
        let lineage = normalize(raw, Some("/work/proj"))
            .fuzz
            .unwrap()
            .lineage
            .expect("the lineage");
        assert_eq!(lineage.origin, "mined_seed");
        assert_eq!(lineage.root_sha256.as_deref(), Some(root.as_str()));
        assert_eq!(lineage.root_path.as_deref(), Some("tests/data/x.bin"));
        assert_eq!(lineage.depth, Some(7));
        assert_eq!(lineage.parent_sha256.as_deref(), Some(parent.as_str()));
        assert_eq!(
            (lineage.donor_sha256, lineage.layout_prefix, lineage.reason),
            (None, None, None)
        );

        // Unknown lineage keeps its reason and claims nothing else.
        let mut raw = asan_record();
        raw["lineage"] = json!({"origin": "unknown", "reason": "found by AFL++"});
        let lineage = normalize(raw, None).fuzz.unwrap().lineage.unwrap();
        assert_eq!(lineage.origin, "unknown");
        assert_eq!(lineage.reason.as_deref(), Some("found by AFL++"));
        assert_eq!((lineage.depth, lineage.root_sha256), (None, None));

        // An origin the contract does not name, or a malformed digest, is not
        // passed on as if it were known.
        let mut raw = asan_record();
        raw["lineage"] = json!({"origin": "guessed", "depth": 1});
        assert!(normalize(raw, None).fuzz.unwrap().lineage.is_none());
        let mut raw = asan_record();
        raw["lineage"] = json!({"origin": "generated", "root_sha256": "XYZ", "depth": 0});
        let lineage = normalize(raw, None).fuzz.unwrap().lineage.unwrap();
        assert_eq!((lineage.root_sha256, lineage.depth), (None, Some(0)));

        // A finding saved before lineage was kept has none, and a document
        // written before the field existed still reads.
        let fuzz = normalize(asan_record(), None).fuzz.unwrap();
        assert!(fuzz.lineage.is_none());
        let mut old = serde_json::to_value(&fuzz).unwrap();
        old.as_object_mut().unwrap().remove("lineage").unwrap();
        let back: crate::model::FuzzBlock = serde_json::from_value(old).unwrap();
        assert!(back.lineage.is_none());
    }

    #[test]
    fn auto_static_row_without_sink_takes_its_location_from_the_record() {
        let raw = json!({
            "id": "F-STATIC-0000", "rule_id": "BHF-401", "classification": "static_scan",
            "confirmation": "static", "finding_kind": "static",
            "exception": {"message": "Unbounded string copy", "source_file": "", "source_line": ""},
            "oracle": {"evidence": [{"key": "source", "value": "/work/proj/lib/parse.c:6:copy_name"}]},
            "target": {"line": 6, "location": {"line": 6, "path": "/work/proj/lib/parse.c"}, "source_path": "/work/proj/lib/parse.c"}
        });
        let f = normalize(raw, Some("/work/proj"));
        let loc = f.location.as_ref().expect("location");
        assert_eq!((loc.file.as_str(), loc.line), ("lib/parse.c", Some(6)));
        assert_eq!(
            f.fingerprint.primary, "BHF-401:lib/parse.c:6",
            "stable rule:file:line, not the run-local id"
        );
        assert_eq!(f.kind, Kind::Static);
        assert_eq!(f.producer, "auto");
        assert_eq!(f.confirmation.level, ConfirmationLevel::Static);
        assert!(f.reproduce.is_none(), "static findings have no reproducer");
        assert!(f.static_.is_some() && f.fuzz.is_none());
    }

    #[test]
    fn auto_static_row_prefers_its_static_fingerprint() {
        let raw = json!({
            "id": "F-RO-BHF-401-0000AAAA", "rule_id": "BHF-401", "classification": "static_scan",
            "finding_kind": "static", "static_fingerprint": "fp-parse-6",
            "target": {"location": {"line": 6, "path": "/work/proj/lib/parse.c"}}
        });
        let f = normalize(raw, Some("/work/proj"));
        assert_eq!(f.fingerprint.primary, "fp-parse-6");
    }

    #[test]
    fn record_location_falls_back_through_target_then_exception() {
        let target_only = json!({
            "target": {"source_path": "/work/proj/a.c", "line": "12"},
            "exception": {"source_file": "/work/proj/b.c", "source_line": 3}
        });
        let loc = record_location(&target_only, Some(std::path::Path::new("/work/proj"))).unwrap();
        assert_eq!((loc.file.as_str(), loc.line), ("a.c", Some(12)));

        let exception_only =
            json!({"exception": {"source_file": "/work/proj/b.c", "source_line": "3"}});
        let loc =
            record_location(&exception_only, Some(std::path::Path::new("/work/proj"))).unwrap();
        assert_eq!((loc.file.as_str(), loc.line), ("b.c", Some(3)));

        let file_line =
            json!({"oracle": {"evidence": [{"key": "source", "value": "/work/proj/c.c:7"}]}});
        let loc = record_location(&file_line, Some(std::path::Path::new("/work/proj"))).unwrap();
        assert_eq!(
            (loc.file.as_str(), loc.line, loc.function.as_deref()),
            ("c.c", Some(7), None)
        );

        assert!(record_location(&json!({"exception": {"source_file": ""}}), None).is_none());
    }

    /// A runtime-oracle finding has no stack: its location is the fuzzed
    /// target's own line, and its function that target (#470).
    #[test]
    fn a_finding_located_at_its_target_names_the_target() {
        let root = std::path::Path::new("/work/proj");
        let oracle = json!({
            "target": {"harness_id": "H-C0001", "subprogram": "run_cmd",
                       "source_path": "/work/proj/csrc/cmd.c", "line": 3},
            "exception": {"name": "ORACLE_COMMAND_CONTROLLED_RUNTIME"}
        });
        let loc = record_location(&oracle, Some(root)).unwrap();
        assert_eq!(
            (loc.file.as_str(), loc.line, loc.function.as_deref()),
            ("csrc/cmd.c", Some(3), Some("run_cmd"))
        );

        // A location of its own is not the target's: its function is unknown.
        let elsewhere = json!({
            "target": {"subprogram": "run_cmd", "source_path": "/work/proj/csrc/cmd.c", "line": 3,
                       "location": {"path": "/work/proj/csrc/util.c", "line": 9}}
        });
        let loc = record_location(&elsewhere, Some(root)).unwrap();
        assert_eq!(
            (loc.file.as_str(), loc.line, loc.function),
            ("csrc/util.c", Some(9), None)
        );
    }

    #[test]
    fn source_evidence_splits_like_the_actionability_layer() {
        assert_eq!(
            split_source_evidence("/w/a.cpp:10:ns::parse"),
            Some(("/w/a.cpp", 10, Some("ns::parse".to_owned())))
        );
        assert_eq!(
            split_source_evidence("C:\\w\\a.c:7"),
            Some(("C:\\w\\a.c", 7, None))
        );
        assert_eq!(
            split_source_evidence("/w/a.c:7:"),
            Some(("/w/a.c", 7, None))
        );
        assert_eq!(
            split_source_evidence("12:fn"),
            None,
            "no file before the line"
        );
        assert_eq!(split_source_evidence("parse_header"), None);
    }

    #[test]
    fn dynamic_record_without_cluster_or_signature_gets_a_composite_primary() {
        let mut raw = asan_record();
        for key in [
            "signature",
            "cluster_key",
            "cluster_key_full",
            "cluster_normalized_frames",
        ] {
            raw.as_object_mut().unwrap().remove(key);
        }
        // With frames, the loader synthesizes a cluster key from them; drop
        // them so this pins the final fallback.
        raw["exception"]["stack"] = json!([]);
        raw["exception"]["source_file"] = json!("/src/demo/src/parse.c");
        raw["exception"]["source_line"] = json!(42);
        let f = normalize(raw, Some("/src/demo"));
        assert_ne!(f.fingerprint.primary, f.id);
        assert!(
            f.fingerprint
                .primary
                .starts_with("BHF-201:ASAN_HEAP_BUFFER_OVERFLOW:src/parse.c:42"),
            "{}",
            f.fingerprint.primary
        );
    }

    #[test]
    fn dynamic_record_with_frames_but_no_cluster_key_uses_the_synthesized_key() {
        let mut raw = asan_record();
        for key in [
            "cluster_key",
            "cluster_key_full",
            "cluster_normalized_frames",
        ] {
            raw.as_object_mut().unwrap().remove(key);
        }
        let (_tmp, report) = load_one(raw.clone(), &[]);
        let synthesized = report.cluster_key_full.clone().expect("frames give a key");
        let f = normalize(raw, Some("/src/demo"));
        assert_eq!(f.fingerprint.primary, synthesized);
    }

    #[test]
    fn persisted_cluster_key_outranks_the_loaders_recompute() {
        // A stack without `cluster_normalized_frames`: the loader recomputes
        // a key from the frames, but identity stays the one written at emit.
        let mut raw = asan_record();
        raw.as_object_mut()
            .unwrap()
            .remove("cluster_normalized_frames");
        let (_tmp, report) = load_one(raw.clone(), &[]);
        assert_ne!(
            report.cluster_key_full.as_deref(),
            Some("c0ffee00c0ffee00"),
            "precondition: the loader recomputed the key"
        );
        let f = normalize(raw, Some("/src/demo"));
        assert_eq!(f.fingerprint.primary, "c0ffee00c0ffee00");
        assert_eq!(f.group.as_deref(), Some("c0ffee00c0ffee00"));
    }

    #[test]
    fn binary_crash_uses_its_crash_signature_and_fills_the_binary_block() {
        let sha = "ab".repeat(32);
        let raw = json!({
            "id": "BF-0001", "kind": "binary_crash", "rule_id": "BHF-501", "severity": "high",
            "message": "Binary crashed under BHF binary-fuzz",
            "binary": {"path": "/bin/target", "sha256": sha},
            "crash": {"exit_code": null, "timeout": false, "signature": "signal:11:abcd"},
            "triage": {"replay": "bhf replay --harness /bin/target BF-0001"},
            "finding_kind": "binary"
        });
        let f = normalize(raw, None);
        assert_eq!(f.kind, Kind::Binary);
        assert_eq!(f.producer, "binary fuzz");
        assert_eq!(f.fingerprint.primary, "BHF-501:target:signal:11:abcd");
        assert_eq!(f.fingerprint.signature.as_deref(), Some("signal:11:abcd"));
        assert_eq!(f.group.as_deref(), Some("BHF-501:target:signal:11:abcd"));
        let binary = f.binary.as_ref().unwrap();
        assert_eq!(binary.sha256.as_deref(), Some(sha.as_str()));
        assert!(binary.crash.is_some());
        let reproduce = f.reproduce.as_ref().unwrap();
        assert!(
            reproduce.command.is_none(),
            "record text is not a bhf-built command: {:?}",
            reproduce.command
        );
        assert_eq!(reproduce.build.binary_sha256.as_deref(), Some(sha.as_str()));
        assert!(f.fuzz.is_none());
    }

    #[test]
    fn hashes_that_are_not_lowercase_hex_are_dropped() {
        let raw = json!({
            "id": "BF-0002", "rule_id": "BHF-501", "finding_kind": "binary",
            "binary": {"sha256": "not-a-digest"},
            "build": {"binary": {"sha256": "AB".repeat(32), "build_id": "zz"}}
        });
        let f = normalize(raw, None);
        assert!(f.binary.as_ref().unwrap().sha256.is_none());
        let build = &f.reproduce.as_ref().unwrap().build;
        assert!(build.binary_sha256.is_none());
        assert!(build.build_id.is_none());
    }

    #[test]
    fn humanizes_sanitizer_exception_names() {
        assert_eq!(
            humanize_exception("ASAN_HEAP_BUFFER_OVERFLOW"),
            "Heap Buffer Overflow"
        );
        assert_eq!(humanize_exception("SIGSEGV"), "SIGSEGV");
        assert_eq!(
            humanize_exception("RTSAN_UNSAFE_LIBRARY_CALL"),
            "Unsafe Library Call"
        );
    }

    #[test]
    fn title_prefers_the_weakness_name_then_the_message() {
        let loc = Location {
            file: "a.c".to_owned(),
            line: Some(1),
            column: None,
            function: Some("parse".to_owned()),
        };
        assert_eq!(
            title_for("msg", Some("Use After Free"), None, Some(&loc), "F-1"),
            "Use After Free in parse"
        );
        assert_eq!(
            title_for("msg", None, Some("ASAN_DOUBLE_FREE"), None, "F-1"),
            "Double Free"
        );
        let free = Location {
            function: Some("free".to_owned()),
            ..loc.clone()
        };
        assert_eq!(
            title_for("msg", Some("Use of freed memory"), None, Some(&free), "F-1"),
            "Use of freed memory in free",
            "a substring is not the function"
        );
        let parse = Location {
            function: Some("parse".to_owned()),
            ..loc.clone()
        };
        assert_eq!(
            title_for("msg", Some("Overflow in parse"), None, Some(&parse), "F-1"),
            "Overflow in parse"
        );
        let copy = Location {
            function: Some("copy_name".to_owned()),
            ..loc.clone()
        };
        assert_eq!(
            title_for(
                "msg",
                Some("Unsafe string copy call in source"),
                None,
                Some(&copy),
                "F-1"
            ),
            "Unsafe string copy call in source (copy_name)",
            "a name that already says \"in\" takes the function in parentheses"
        );
        assert_eq!(
            title_for("msg", Some("Unsafe string copy"), None, Some(&copy), "F-1"),
            "Unsafe string copy in copy_name"
        );
        assert_eq!(title_for("first\nsecond", None, None, None, "F-1"), "first");
        assert_eq!(title_for("", None, None, None, "F-1"), "F-1");
        let long = "x".repeat(400);
        assert_eq!(
            title_for(&long, None, None, None, "F-1").chars().count(),
            TITLE_MAX
        );
    }

    #[test]
    fn forced_findings_are_floored_and_flagged() {
        let mut raw = asan_record();
        raw["forced"] = json!(true);
        raw["forced_note"] = json!("forced stub build");
        let f = normalize(raw, None);
        assert!(f.severity <= Severity::Low);
        assert_eq!(f.confidence.level, "low");
        assert!(f.fidelity.forced);
        assert_eq!(f.confirmation.level, ConfirmationLevel::CrashLead);
        assert!(f.fidelity.caveats.iter().any(|c| c == "forced stub build"));
    }

    /// A harness that compiled only after bhf supplied headers or macro values
    /// the build context lacked: its findings keep their severity but are
    /// floored to low confidence, carry the caveat naming what was supplied,
    /// and keep the record under `reproduce.build.fidelity`.
    #[test]
    fn findings_from_a_fabricated_build_context_are_floored_and_named() {
        let mut raw = asan_record();
        raw["build"] = json!({
            "fidelity": {
                "level": "reduced",
                "context": "exact_tu_compile_database",
                "fabricated": [
                    {"kind": "macro", "name": "WIDGET_SLOTS", "value": "0"},
                    {"kind": "header", "name": "tables.h"}
                ]
            }
        });
        let f = normalize(raw, None);
        assert_eq!(f.confidence.level, "low");
        assert!(
            f.severity > Severity::Low,
            "severity is not floored: {:?}",
            f.severity
        );
        let caveat = f
            .fidelity
            .caveats
            .iter()
            .find(|c| c.contains("build context"))
            .unwrap_or_else(|| panic!("no build-context caveat: {:?}", f.fidelity.caveats));
        assert!(caveat.contains("macro WIDGET_SLOTS=0"), "{caveat}");
        assert!(caveat.contains("header tables.h"), "{caveat}");
        let fidelity = f
            .reproduce
            .as_ref()
            .and_then(|r| r.build.fidelity.as_ref())
            .expect("reproduce.build.fidelity");
        assert_eq!(fidelity.level, "reduced");
        assert_eq!(fidelity.fabricated.len(), 2);

        let plain = normalize(asan_record(), None);
        assert!(plain.reproduce.as_ref().unwrap().build.fidelity.is_none());
        assert_ne!(plain.confidence.level, "low");
        let json = serde_json::to_value(&plain).unwrap();
        assert!(
            json["reproduce"]["build"].get("fidelity").is_none(),
            "an exact build adds nothing to its record: {json}"
        );
    }

    #[test]
    fn time_budget_skip_becomes_a_caveat() {
        let mut raw = asan_record();
        raw["minimization_skipped"] = json!("time_budget");
        let (tmp, report) = load_one(raw, &[]);
        let results = tmp.path().join("results");
        let f = from_finding_report(
            &report,
            &NormalizeContext {
                source_root: None,
                results_dir: &results,
            },
        )
        .unwrap();
        assert!(f
            .fidelity
            .caveats
            .iter()
            .any(|c| c == crate::UNMINIMIZED_CAVEAT));
    }

    #[test]
    fn without_a_root_toolchain_and_harness_frames_are_still_dropped() {
        let f = normalize(asan_record(), None);
        assert_eq!(f.stack.len(), 1, "{:?}", f.stack);
        assert_eq!(f.stack[0].file.as_deref(), Some("/src/demo/src/parse.c"));
    }

    #[test]
    fn kind_inference_by_envelope_then_id_family() {
        assert_eq!(kind_for("F-TSAN-0000", &json!({})), Kind::Runtime);
        assert_eq!(kind_for("F-RO-BHF-1-0000AAAA", &json!({})), Kind::Static);
        assert_eq!(kind_for("F-EXT-0001", &json!({})), Kind::Static);
        assert_eq!(
            kind_for("BF-0001", &json!({"kind": "binary_crash"})),
            Kind::Binary
        );
        assert_eq!(kind_for("F-DIFF-0000", &json!({})), Kind::Differential);
        assert_eq!(kind_for("F-0003-abcd", &json!({})), Kind::Fuzz);
        assert_eq!(
            kind_for("F-0003-abcd", &json!({"finding_kind": "runtime"})),
            Kind::Runtime
        );
    }

    #[test]
    fn strip_addresses_only_touches_long_hex() {
        assert_eq!(
            strip_addresses("at 0x602000000010 size 0x4"),
            "at 0x… size 0x4"
        );
        assert_eq!(strip_addresses("ünï 0xdeadbeef"), "ünï 0x…");
    }

    fn static_scan_value() -> serde_json::Value {
        json!({
            "id": "S-0001", "rule_id": "BHF-S-120", "rule_slug": "strcpy-overflow", "cwe": "CWE-120",
            "remediation": "Use strlcpy.", "language": "c", "severity": "high", "confidence": "medium",
            "baseline_status": "new", "message": "strcpy into fixed buffer",
            "location": {"path": "/src/demo/weak.c", "line": 9, "column": 5},
            "fingerprint": "fp-weak-9", "identity": "id-weak",
            "evidence": [{"kind": "sink", "detail": "strcpy", "snippet": "strcpy(buf, name);"}],
            "analysis": {
                "engine": "taint", "precision": {"interprocedural_depth": 1, "complete_trace": true},
                "enclosing_function": "greet",
                "trace": [{"kind": "source", "path": "/src/demo/weak.c", "line": 3, "caller": "main", "callee": "greet", "snippet": "greet(argv[1])"}],
                "reachability": "source_reachable"
            },
            "triage": {"state": "open"}
        })
    }

    fn sca_match() -> serde_json::Value {
        json!({
            "id": "CVE-2026-TEST", "severity": "high", "summary": "test advisory",
            "component": {"name": "example", "version": "2.4.2", "ecosystem": "npm",
                          "purl": "pkg:npm/example@2.4.2?arch=x86", "cpe": null},
            "match_confidence": "high", "matching_method": "purl", "cwe": ["CWE-1395"],
            "reachability": {"status": "not_observed", "source": "auto_run"},
            "vex": {"advisory_fixed_versions": ["2.4.3"]}
        })
    }

    #[test]
    fn static_scan_finding_carries_trace_and_fingerprint() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = NormalizeContext {
            source_root: Some(std::path::Path::new("/src/demo")),
            results_dir: tmp.path(),
        };
        let f = from_static_value(&static_scan_value(), Some("issue-1"), &ctx).unwrap();
        assert_eq!(f.kind, Kind::Static);
        assert_eq!(f.producer, "static-scan");
        assert_eq!(f.cwe, vec![120]);
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.confidence.level, "medium");
        assert_eq!(f.confirmation.level, ConfirmationLevel::Static);
        assert_eq!(f.rule.slug.as_deref(), Some("strcpy-overflow"));
        let loc = f.location.as_ref().unwrap();
        assert_eq!(loc.file, "weak.c");
        assert_eq!((loc.line, loc.column), (Some(9), Some(5)));
        assert_eq!(loc.function.as_deref(), Some("greet"));
        assert_eq!(f.trace.len(), 1);
        assert_eq!(f.trace[0].file, "weak.c");
        assert_eq!(f.trace[0].function.as_deref(), Some("greet"));
        assert_eq!(f.trace[0].note.as_deref(), Some("source"));
        assert_eq!(f.fingerprint.primary, "fp-weak-9");
        assert_eq!(f.fingerprint.signature.as_deref(), Some("id-weak"));
        assert_eq!(f.group.as_deref(), Some("issue-1"));
        assert_eq!(f.remediation.as_deref(), Some("Use strlcpy."));
        assert_eq!(f.reachability, Some(json!({"tier": "source_reachable"})));
        let block = f.static_.as_ref().unwrap();
        assert_eq!(block.snippet.as_deref(), Some("strcpy(buf, name);"));
        assert_eq!(block.engine.as_deref(), Some("taint"));
        assert_eq!(block.baseline_status.as_deref(), Some("new"));
        assert_eq!(block.triage_state.as_deref(), Some("open"));
        assert!(block.precision.as_ref().is_some_and(|p| p.is_object()));
        assert!(f.evidence.is_none());
        assert!(f.reproduce.is_none());
        assert_eq!(f.raw_ref.as_deref(), Some("static/static-report.json"));
    }

    #[test]
    fn static_scan_finding_without_an_issue_groups_by_its_fingerprint() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = NormalizeContext {
            source_root: None,
            results_dir: tmp.path(),
        };
        let mut v = static_scan_value();
        v["analysis"]["reachability"] = json!({"tier": "isolated"});
        let f = from_static_value(&v, None, &ctx).unwrap();
        assert_eq!(f.group.as_deref(), Some("fp-weak-9"));
        assert_eq!(f.location.as_ref().unwrap().file, "/src/demo/weak.c");
        assert_eq!(f.reachability, Some(json!({"tier": "isolated"})));
        v.as_object_mut().unwrap().remove("location");
        assert!(
            from_static_value(&v, None, &ctx).is_none(),
            "no location, no finding"
        );
    }

    #[test]
    fn static_issue_keys_map_every_member() {
        let report = json!({"issues": [
            {"issue_key": "k1", "finding_ids": ["S-0001", "S-0002"]},
            {"issue_key": "k2", "finding_ids": ["S-0003"]},
            {"finding_ids": ["S-0004"]}
        ]});
        let keys = static_issue_keys(&report);
        assert_eq!(keys.len(), 3);
        assert_eq!(keys["S-0002"], "k1");
        assert_eq!(keys["S-0003"], "k2");
        assert!(static_issue_keys(&json!({})).is_empty());
    }

    #[test]
    fn sca_match_becomes_a_versionless_identity() {
        let m = sca_match();
        let f = from_sca_value(&m).unwrap();
        assert_eq!(f.kind, Kind::Sca);
        assert_eq!(f.producer, "sbom");
        assert_eq!(
            f.fingerprint.primary,
            "CVE-2026-TEST|pkg:npm/example?arch=x86"
        );
        assert!(f.id.starts_with("F-SCA-") && f.id.len() == "F-SCA-".len() + 16);
        assert_eq!(
            f.id,
            format!(
                "F-SCA-{}",
                &sha256_hex(b"CVE-2026-TEST|pkg:npm/example?arch=x86")[..16]
            )
        );
        assert_eq!(f.title, "CVE-2026-TEST in example 2.4.2");
        assert_eq!(f.message, "test advisory");
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.confidence.level, "high");
        let sca = f.sca.as_ref().unwrap();
        assert_eq!(sca.vuln_id, "CVE-2026-TEST");
        assert_eq!(sca.fixed_versions, ["2.4.3"]);
        assert_eq!(sca.component.version.as_deref(), Some("2.4.2"));
        assert!(sca.component.cpe.is_none());
        assert_eq!(
            f.remediation.as_deref(),
            Some("Upgrade example to 2.4.3 or later.")
        );
        assert_eq!(f.confirmation.level, ConfirmationLevel::Advisory);
        assert_eq!(f.cwe, vec![1395]);
        assert_eq!(f.raw_ref.as_deref(), Some("sbom/vulnerabilities.json"));
        // a version bump keeps the identity
        let mut bumped = m.clone();
        bumped["component"]["purl"] = json!("pkg:npm/example@2.4.9?arch=x86");
        bumped["component"]["version"] = json!("2.4.9");
        assert_eq!(from_sca_value(&bumped).unwrap().id, f.id);
    }

    #[test]
    fn sca_match_without_purl_or_cwe_still_has_an_identity_and_a_cwe() {
        let mut m = sca_match();
        m["component"]["purl"] = json!(null);
        m.as_object_mut().unwrap().remove("cwe");
        m["summary"] = json!(null);
        let f = from_sca_value(&m).unwrap();
        assert_eq!(f.fingerprint.primary, "CVE-2026-TEST|npm:example");
        assert_eq!(f.cwe, vec![1395]);
        assert_eq!(f.message, "CVE-2026-TEST");
        m["component"]["name"] = json!("");
        assert!(from_sca_value(&m).is_none(), "a match names its component");
    }

    #[test]
    fn purl_without_version_handles_qualifiers_and_subpaths() {
        assert_eq!(
            purl_without_version("pkg:npm/%40scope/x@1.0"),
            "pkg:npm/%40scope/x"
        );
        assert_eq!(
            purl_without_version("pkg:golang/a/b@v1#sub"),
            "pkg:golang/a/b#sub"
        );
        assert_eq!(purl_without_version("pkg:cargo/serde"), "pkg:cargo/serde");
        // Qualifier order is not significant: the same component fingerprints
        // identically no matter how a scanner ordered its qualifiers, and a
        // version bump does not change identity.
        assert_eq!(
            purl_without_version("pkg:npm/x@2.0?b=2&a=1"),
            "pkg:npm/x?a=1&b=2"
        );
        assert_eq!(
            purl_without_version("pkg:npm/x@2.1?a=1&b=2"),
            purl_without_version("pkg:npm/x@2.0?b=2&a=1"),
        );
        assert_eq!(
            purl_without_version("pkg:deb/debian/curl@7.0?distro=buster&arch=amd64#usr/bin"),
            "pkg:deb/debian/curl?arch=amd64&distro=buster#usr/bin"
        );
    }

    #[test]
    fn sca_identity_is_stable_across_qualifier_order() {
        let a = from_sca_value(&json!({
            "id": "CVE-2026-1", "summary": "x",
            "component": {"name": "x", "version": "2.0", "ecosystem": "npm",
                          "purl": "pkg:npm/x@2.0?b=2&a=1"},
        }))
        .unwrap();
        let b = from_sca_value(&json!({
            "id": "CVE-2026-1", "summary": "x",
            "component": {"name": "x", "version": "2.1", "ecosystem": "npm",
                          "purl": "pkg:npm/x@2.1?a=1&b=2"},
        }))
        .unwrap();
        assert_eq!(a.id, b.id, "same component, reordered qualifiers → one id");
        assert_eq!(a.fingerprint.primary, b.fingerprint.primary);
    }

    /// The schema requires each kind's block; nothing in the types enforces it.
    #[test]
    fn every_kind_carries_its_block() {
        let mut findings = vec![normalize(asan_record(), None)];
        for (id, kind) in [
            ("F-TSAN-0000", "runtime"),
            ("F-DIFF-0000", "differential"),
            ("BF-0001", "binary"),
            ("F-STATIC-0000", "static"),
        ] {
            findings.push(normalize(
                json!({"id": id, "rule_id": "BHF-201", "finding_kind": kind}),
                None,
            ));
        }
        let tmp = tempfile::tempdir().unwrap();
        let ctx = NormalizeContext {
            source_root: None,
            results_dir: tmp.path(),
        };
        findings.push(from_static_value(&static_scan_value(), None, &ctx).unwrap());
        findings.push(from_sca_value(&sca_match()).unwrap());

        let mut kinds: Vec<Kind> = findings.iter().map(|f| f.kind).collect();
        kinds.sort();
        kinds.dedup();
        assert_eq!(kinds, Kind::ALL.to_vec(), "every kind is exercised");
        for f in &findings {
            assert!(
                kind_block_present(f),
                "{} ({:?}) lacks its block",
                f.id,
                f.kind
            );
            assert!(!f.cwe.is_empty(), "{} has no CWE", f.id);
            assert!(!f.title.is_empty() && !f.fingerprint.primary.is_empty());
        }
    }

    #[test]
    fn confirmed_static_row_groups_under_its_crash_cluster() {
        // The confirm pass writes the crash's cluster key onto the static row
        // without frames, so the loader computes no cluster for it.
        let raw = json!({
            "id": "F-STATIC-0000", "rule_id": "BHF-401", "classification": "static_scan",
            "confirmation": "fuzz_confirmed", "finding_kind": "static",
            "cluster_key_full": "crash-cluster",
            "target": {"location": {"line": 6, "path": "/work/proj/lib/parse.c"}}
        });
        let f = normalize(raw, Some("/work/proj"));
        assert_eq!(f.group.as_deref(), Some("crash-cluster"));
        assert_eq!(f.fingerprint.primary, "BHF-401:lib/parse.c:6");
        assert_eq!(f.confirmation.level, ConfirmationLevel::StaticConfirmed);
    }

    #[test]
    fn group_never_falls_back_to_the_run_local_id() {
        let raw = json!({
            "id": "BF-0003", "rule_id": "BHF-501", "finding_kind": "binary",
            "binary": {"path": "C:\\tools\\demo.exe"},
            "crash": {"signature": "exit:1:ff"}
        });
        let f = normalize(raw, None);
        assert_eq!(f.fingerprint.primary, "BHF-501:demo.exe:exit:1:ff");
        assert_eq!(f.group.as_deref(), Some(f.fingerprint.primary.as_str()));

        let raw = json!({
            "id": "BF-0004", "rule_id": "BHF-501", "finding_kind": "binary",
            "crash": {"signature": "timeout"}
        });
        assert_eq!(
            normalize(raw, None).fingerprint.primary,
            "BHF-501:binary:timeout"
        );
    }

    #[test]
    fn sca_findings_never_come_from_a_finding_record() {
        for raw in [
            json!({"id": "F-SCA-0123456789abcdef"}),
            json!({"id": "F-0000-aaaaaaaa", "finding_kind": "sca"}),
        ] {
            let (tmp, report) = load_one(raw, &[]);
            let results = tmp.path().join("results");
            let ctx = NormalizeContext {
                source_root: None,
                results_dir: &results,
            };
            let error = from_finding_report(&report, &ctx).unwrap_err();
            assert!(
                error.contains("sca findings come only from sbom/vulnerabilities.json"),
                "{error}"
            );
        }
    }

    #[test]
    fn relativize_table() {
        let cases = [
            ("/src/demo2/x.c", Some("/src/demo"), "/src/demo2/x.c"),
            ("/src/demo/x.c", Some("/src/demo/"), "x.c"),
            ("C:\\src\\demo\\x.c", Some("C:\\src\\demo"), "x.c"),
            ("/src/demo//x.c", Some("/src/demo"), "x.c"),
            ("/src/demo/", Some("/src/demo"), "/src/demo/"),
            ("/src/demo", Some("/src/demo"), "/src/demo"),
            ("lib/x.c", Some("/src/demo"), "lib/x.c"),
            ("C:\\a\\b.c", None, "C:/a/b.c"),
        ];
        for (path, root, want) in cases {
            assert_eq!(
                relativize(path, root.map(std::path::Path::new)),
                want,
                "{path} under {root:?}"
            );
        }
    }

    #[test]
    fn dynamic_primary_uses_the_signature_without_a_cluster_key() {
        let mut raw = asan_record();
        for key in [
            "cluster_key",
            "cluster_key_full",
            "cluster_normalized_frames",
        ] {
            raw.as_object_mut().unwrap().remove(key);
        }
        raw["exception"]["stack"] = json!([]);
        let f = normalize(raw, Some("/src/demo"));
        assert_eq!(f.fingerprint.primary, "aa11");
        assert_eq!(f.group.as_deref(), Some("aa11"));
    }

    #[test]
    fn a_rule_without_a_file_keeps_the_run_local_id() {
        let raw =
            json!({"id": "F-0009-abcdabcd", "rule_id": "BHF-201", "exception": {"name": "X"}});
        let f = normalize(raw, None);
        assert!(f.location.is_none(), "{:?}", f.location);
        assert_eq!(f.fingerprint.primary, "F-0009-abcdabcd");
    }

    #[test]
    fn message_falls_back_through_oracle_record_and_explanation() {
        let oracle = json!({
            "id": "F-0001-aaaaaaaa", "exception": {"name": "X"},
            "oracle": {"message": "write past end at 0x7ffd5e8c1234"},
            "message": "not this one"
        });
        assert_eq!(normalize(oracle, None).message, "write past end at 0x…");

        let record = json!({
            "id": "F-0002-aaaaaaaa", "exception": {"name": "X"},
            "message": "fault at 0x602000000010"
        });
        assert_eq!(normalize(record, None).message, "fault at 0x…");

        let explained = json!({
            "id": "F-0003-aaaaaaaa", "exception": {"name": "X"},
            "actionability": actionability_with_hint()
        });
        assert_eq!(normalize(explained, None).message, "plain words");
    }

    #[test]
    fn remediation_falls_back_to_the_first_patch_hint() {
        let raw = json!({"id": "F-0001-aaaaaaaa", "actionability": actionability_with_hint()});
        let f = normalize(raw.clone(), None);
        assert_eq!(f.remediation.as_deref(), Some("Check the length first."));
        assert_eq!(f.patch_hints.len(), 1);
        assert_eq!(f.patch_hints[0].title, "Bound the copy");

        let mut explicit = raw;
        explicit["remediation"] = json!("Use the bounded API.");
        assert_eq!(
            normalize(explicit, None).remediation.as_deref(),
            Some("Use the bounded API.")
        );
    }

    #[test]
    fn strip_root_only_touches_whole_root_prefixes() {
        let root = Some(std::path::Path::new("/src/demo"));
        assert_eq!(
            strip_root("at `/src/demo/src/parse.c:42` and /src/demo/lib/a.c", root),
            "at `src/parse.c:42` and lib/a.c"
        );
        for untouched in [
            "/opt/src/demo/a.c",
            "/src/demo2/a.c",
            "/src/demo",
            "x/src/demo/a.c",
        ] {
            assert_eq!(strip_root(untouched, root), untouched);
        }
        assert_eq!(
            strip_root("/src/demo/a.c", Some(std::path::Path::new("/src/demo/"))),
            "a.c"
        );
        assert_eq!(
            strip_root(
                r"see C:\src\demo\lib\a.c or C:/src/demo/b.c",
                Some(std::path::Path::new(r"C:\src\demo"))
            ),
            r"see lib\a.c or b.c"
        );
        assert_eq!(strip_root("/a.c", Some(std::path::Path::new("/"))), "/a.c");
        assert_eq!(strip_root("/src/demo/a.c", None), "/src/demo/a.c");
    }

    #[test]
    fn free_text_never_carries_the_absolute_source_root() {
        let mut raw = asan_record();
        raw["actionability"] = json!({
            "mode": "reporting", "verdict": "unknown", "impact": "high", "confidence": "medium",
            "prosthetics": {"used": false},
            "explanation": "Overflow at /src/demo/src/parse.c:42.",
            "patch_hints": [{"rule_id": "BHF-201", "title": "Bound the access",
                             "guidance": "Bounds-check the index/length before the access at `/src/demo/src/parse.c:42` (`parse_header`)."}]
        });
        raw["exception"]["message"] = json!("overflow in /src/demo/src/parse.c:42");
        let f = normalize(raw, Some("/src/demo"));
        assert_eq!(f.message, "overflow in src/parse.c:42");
        assert_eq!(
            f.fuzz.as_ref().unwrap().exception.message.as_deref(),
            Some("overflow in src/parse.c:42")
        );
        assert_eq!(
            f.explanation.as_deref(),
            Some("Overflow at src/parse.c:42.")
        );
        let fixed =
            "Bounds-check the index/length before the access at `src/parse.c:42` (`parse_header`).";
        assert_eq!(f.remediation.as_deref(), Some(fixed));
        assert_eq!(f.patch_hints[0].guidance, fixed);

        let mut value = static_scan_value();
        value["message"] = json!("strcpy into buf at /src/demo/weak.c:9");
        value["remediation"] = json!("Bound /src/demo/weak.c:9.");
        let ctx_dir = tempfile::tempdir().unwrap();
        let ctx = NormalizeContext {
            source_root: Some(std::path::Path::new("/src/demo")),
            results_dir: ctx_dir.path(),
        };
        let s = from_static_value(&value, None, &ctx).unwrap();
        assert_eq!(s.message, "strcpy into buf at weak.c:9");
        assert_eq!(s.remediation.as_deref(), Some("Bound weak.c:9."));
    }

    #[test]
    fn title_drops_the_source_root_from_a_message_title() {
        let raw = json!({
            "id": "F-0001-aaaaaaaa",
            "message": "assertion failed in /src/demo/src/a.c:3"
        });
        let f = normalize(raw, Some("/src/demo"));
        assert_eq!(f.title, "assertion failed in src/a.c:3");
    }

    #[test]
    fn confidence_score_reads_blend_then_calibrated_in_range() {
        assert_eq!(
            confidence_score(&json!({"blend": 0.7, "calibrated": 0.2})),
            Some(0.7)
        );
        assert_eq!(confidence_score(&json!({"calibrated": 0.4})), Some(0.4));
        assert_eq!(confidence_score(&json!({"blend": 1.5})), None);
        assert_eq!(confidence_score(&json!({"blend": "high"})), None);
        assert_eq!(confidence_score(&json!("high")), None);
    }

    #[test]
    fn timestamps_that_are_not_rfc3339_are_dropped() {
        let mut raw = asan_record();
        raw["created_at"] = json!("yesterday");
        let f = normalize(raw.clone(), None);
        assert!(f.first_seen.is_none() && f.last_seen.is_none());

        raw["last_seen"] = json!("2026-10-02T08:00:00.123Z");
        let f = normalize(raw, None);
        assert!(f.first_seen.is_none());
        assert_eq!(f.last_seen.as_deref(), Some("2026-10-02T08:00:00.123Z"));
    }

    #[cfg(unix)]
    #[test]
    fn evidence_skips_symlinks_and_caps_hashing() {
        let tmp_outside = tempfile::tempdir().unwrap();
        let secret = tmp_outside.path().join("secret");
        std::fs::write(&secret, b"secret").unwrap();
        let (_tmp, f) = normalize_dir(asan_record(), None, |dir| {
            std::os::unix::fs::symlink(&secret, dir.join("testcase.bin")).unwrap();
            std::fs::write(dir.join("sanitizer.log"), b"log").unwrap();
            let big = std::fs::File::create(dir.join("min_testcase.bin")).unwrap();
            big.set_len(MAX_HASH_BYTES + 1).unwrap();
        });
        let evidence = f.evidence.as_ref().unwrap();
        let roles: Vec<_> = evidence.files.iter().map(|e| e.role.as_str()).collect();
        assert_eq!(roles, ["finding", "testcase_minimized", "sanitizer_log"]);
        let big = &evidence.files[1];
        assert_eq!(big.size, MAX_HASH_BYTES + 1);
        assert!(big.sha256.is_none(), "over the cap: size only");
        assert_eq!(
            evidence.files[2].sha256.as_deref(),
            Some(sha256_hex(b"log").as_str())
        );
    }

    #[cfg(unix)]
    #[test]
    fn sha256_file_hashes_regular_files_only() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("a");
        std::fs::write(&file, b"AAAA").unwrap();
        std::os::unix::fs::symlink(&file, tmp.path().join("link")).unwrap();
        assert_eq!(sha256_file(&file), Some(sha256_hex(b"AAAA")));
        assert_eq!(sha256_file(&tmp.path().join("link")), None);
        assert_eq!(sha256_file(tmp.path()), None, "a directory");
        assert_eq!(sha256_file(&tmp.path().join("missing")), None);
    }

    #[cfg(unix)]
    #[test]
    fn uncapped_hash_covers_files_past_the_evidence_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let big = tmp.path().join("big");
        std::fs::File::create(&big)
            .unwrap()
            .set_len(MAX_HASH_BYTES + 1)
            .unwrap();
        std::os::unix::fs::symlink(&big, tmp.path().join("link")).unwrap();
        assert_eq!(
            sha256_file_uncapped(&big).as_deref(),
            // sha256 of 64 MiB + 1 zero bytes
            Some("91990977345985aaf03af1358f4f989d7eaf985b58529efb72f613c588f6599a")
        );
        assert_eq!(sha256_file(&big), None);
        assert_eq!(sha256_file_uncapped(&tmp.path().join("link")), None);
        assert_eq!(sha256_file(&tmp.path().join("link")), None);
        assert_eq!(sha256_file_uncapped(tmp.path()), None, "a directory");
    }

    #[test]
    fn a_rehost_fault_reproduces_through_bhf_replay() {
        let raw = json!({
            "id": "BF-0000", "kind": "rehost_fault", "rule_id": "BHF-501", "severity": "high",
            "classification": "invalid_access",
            "message": "Rehosted firmware fault: a store to unmapped memory",
            "binary": {"path": "/fw/widget.elf", "sha256": "cd".repeat(32), "format": "elf"},
            "crash": {"exit_code": null, "timeout": false,
                      "signature": "invalid_access:write_unmapped:0x080000c2"},
            "triage": {"replay": "bhf replay /w/results/findings/BF-0000"},
            "finding_kind": "binary"
        });
        // The generic replay.py runs a host harness; a rehosted image is not
        // one, so it is not offered.
        let (_tmp, f) = normalize_dir(raw, None, |dir| {
            std::fs::write(dir.join("testcase.bin"), b"FUZZW").unwrap();
            std::fs::write(dir.join("replay.py"), b"print()").unwrap();
        });
        assert_eq!(f.kind, Kind::Binary);
        assert_eq!(f.producer, "binary rehost");
        assert_eq!(
            f.reproduce.as_ref().unwrap().command.as_deref(),
            Some("bhf replay findings/BF-0000")
        );
        let files = &f.evidence.as_ref().unwrap().files;
        assert!(
            files.iter().all(|file| file.role != "replay_script"),
            "{files:?}"
        );
        assert!(
            files.iter().any(|file| file.role == "testcase"),
            "{files:?}"
        );
    }

    #[test]
    fn replay_script_evidence_sets_the_reproduce_command() {
        let (_tmp, f) = normalize_dir(asan_record(), None, |dir| {
            std::fs::write(dir.join("replay.py"), b"print()").unwrap();
        });
        // Windows' Python launcher is `python`.
        let python = if cfg!(windows) { "python" } else { "python3" };
        assert_eq!(
            f.reproduce.as_ref().unwrap().command.as_deref(),
            Some(format!("{python} findings/F-0000-1a2b3c4d/replay.py").as_str())
        );
    }

    #[test]
    fn drive_paths_outside_the_root_are_not_project_frames() {
        let exception = json!({"stack": [
            {"function": "f", "file": "C:\\lib\\x.c", "line": 3},
            {"function": "g", "file": "D:\\w\\src\\y.c", "line": 4}
        ]});
        let frames = project_frames(&exception, Some(std::path::Path::new("D:/w")));
        assert_eq!(frames.len(), 1, "{frames:?}");
        assert_eq!(frames[0].file.as_deref(), Some("src/y.c"));
    }

    /// glibc's start-up frames carry component-relative paths
    /// (`csu/../csu/libc-start.c`) that no source root can resolve; they are
    /// libc, not project code, with or without a known root.
    #[test]
    fn relative_libc_start_frames_are_not_project_frames() {
        let exception = json!({"stack": [
            {"function": "Widget::parse_record", "file": "/w/src/widget.cc", "line": 8},
            {"function": "__libc_start_call_main", "file": "csu/../sysdeps/nptl/libc_start_call_main.h", "line": 58},
            {"function": "__libc_start_main", "file": "csu/../csu/libc-start.c", "line": 360},
            {"function": "__memcmp_avx2_movbe", "file": "./string/../sysdeps/x86_64/multiarch/memcmp-avx2-movbe.S", "line": 84}
        ]});
        for root in [Some(std::path::Path::new("/w")), None] {
            let frames = project_frames(&exception, root);
            let names: Vec<&str> = frames
                .iter()
                .filter_map(|f| f.function.as_deref())
                .collect();
            assert_eq!(names, ["Widget::parse_record"], "root {root:?}");
        }
    }

    /// An `assert()` abort runs through glibc's `assert/assert.c`; those frames
    /// are libc whether or not a source root is known. With a root on disk, a
    /// relative path that names no file under it is not project code either,
    /// while one that does stays.
    #[test]
    fn relative_frames_that_do_not_resolve_under_the_root_are_not_project_frames() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/widget.c"), "int f(void);\n").unwrap();
        let project = root.join("src/widget.c");
        let exception = json!({"stack": [
            {"function": "__assert_fail_base", "file": "assert/assert.c", "line": 96},
            {"function": "__assert_fail", "file": "assert/assert.c", "line": 105},
            {"function": "check_record", "file": project.to_str().unwrap(), "line": 3},
            {"function": "copy_at", "file": "src/widget.c", "line": 9},
            {"function": "raise", "file": "signal/../sysdeps/posix/raise.c", "line": 26},
            {"function": "unmapped", "file": "build/gen/table.c", "line": 4},
            {"function": "main", "file": project.to_str().unwrap(), "line": 4}
        ]});
        let names = |root: Option<&Path>| -> Vec<String> {
            project_frames(&exception, root)
                .into_iter()
                .filter_map(|f| f.function)
                .collect()
        };
        assert_eq!(names(Some(root)), ["check_record", "copy_at", "main"]);
        // No root to resolve against: the glibc component list decides.
        assert_eq!(names(None), ["check_record", "copy_at", "unmapped", "main"]);
    }

    /// Without a source root, a relative frame under a directory named like a
    /// glibc component (`./io/scaled_reader.cpp`) is project code unless its function
    /// is libc's own.
    #[test]
    fn relative_project_frames_in_glibc_named_dirs_stay_project_frames() {
        let exception = json!({"stack": [
            {"function": "read_scaled(int)", "file": "./io/scaled_reader.cpp", "line": 4},
            {"function": "__GI___libc_read", "file": "io/read.c", "line": 26},
            {"function": "__libc_start_call_main", "file": "../sysdeps/nptl/libc_start_call_main.h", "line": 58}
        ]});
        let names: Vec<String> = project_frames(&exception, None)
            .into_iter()
            .filter_map(|f| f.function)
            .collect();
        assert_eq!(names, ["read_scaled(int)"]);
    }

    /// A project directory that shares a name with a glibc component
    /// (`malloc/`, `string/`) is still project code once made root-relative.
    #[test]
    fn project_dirs_named_like_libc_components_stay_project_frames() {
        let exception = json!({"stack": [
            {"function": "arena_grow", "file": "/w/malloc/arena.c", "line": 12},
            {"function": "str_split", "file": "/w/string/split.c", "line": 7}
        ]});
        let frames = project_frames(&exception, Some(std::path::Path::new("/w")));
        let files: Vec<&str> = frames.iter().filter_map(|f| f.file.as_deref()).collect();
        assert_eq!(files, ["malloc/arena.c", "string/split.c"]);
    }

    #[test]
    fn keep_offsets_variant_spares_only_module_offsets() {
        let frame = "#0 0x55d4c3a1b2c3 (/bin/t+0x1a2b3c)";
        assert_eq!(strip_addresses(frame), "#0 0x… (/bin/t+0x…)");
        assert_eq!(
            strip_addresses_keep_offsets(frame),
            "#0 0x… (/bin/t+0x1a2b3c)"
        );
        assert_eq!(strip_addresses_keep_offsets("size 0x4"), "size 0x4");
    }

    #[test]
    fn parse_cwes_never_returns_empty() {
        assert_eq!(
            parse_cwes(["CWE-120", "cwe-787", "120"].into_iter()),
            [120, 787]
        );
        assert_eq!(parse_cwes(["CWE-noinfo"].into_iter()), [20]);
        assert_eq!(parse_cwes(std::iter::empty()), [20]);
    }
}
