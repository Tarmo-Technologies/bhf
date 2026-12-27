// SPDX-License-Identifier: Apache-2.0

//! `auto --differential A:B` post-pass — two-compiler differential fuzzing.
//!
//! After the normal run builds and fuzzes each C/C++ target, this rebuilds the
//! SAME harness source under a second compiler (e.g. `clang` and `gcc`) via the
//! portable `make diff` target, then replays the fuzz corpus through both
//! binaries and flags any input on which the two builds' exit/crash behavior
//! diverges — a codegen- or UB-dependent bug one compiler exposes and the other
//! hides. Each distinct divergence becomes a BHF-301 finding, so it flows through
//! the same report/confirmation path as any fuzz crash.
//!
//! Comparison is on **exit status** (including crash signals and timeout), not
//! stdout: bhf harnesses suppress the target's stdout under the fork-server
//! driver, so exit divergence is the reliable signal. (The standalone `bhf
//! differential` subcommand compares stdout for arbitrary user harnesses.)
//!
//! Best-effort: a harness whose second-compiler build fails (a flag the other
//! compiler rejects, a dialect mismatch) is logged and skipped. Missing
//! `make`/corpus skips cleanly.

use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

/// Cap corpus inputs replayed per harness so a huge queue can't stall the run.
const MAX_INPUTS: usize = 2000;
/// Cap distinct divergence findings per harness.
const MAX_FINDINGS_PER_HARNESS: usize = 10;
/// Per-input, per-side replay timeout.
const REPLAY_TIMEOUT: Duration = Duration::from_secs(5);

/// Two compilers to build each C/C++ harness under, parsed from `A:B`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DifferentialSpec {
    pub cc_a: String,
    pub cxx_a: String,
    pub cc_b: String,
    pub cxx_b: String,
}

/// Parse a `--differential A:B` spec (two C-compiler names). The C++ counterpart
/// is derived (`clang`→`clang++`, `gcc`→`g++`, `cc`→`c++`, otherwise unchanged).
pub fn parse_spec(spec: &str) -> Result<DifferentialSpec, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 2 || parts[0].trim().is_empty() || parts[1].trim().is_empty() {
        return Err(format!(
            "invalid --differential spec {spec:?}; expected two compilers like `clang:gcc`"
        ));
    }
    let a = parts[0].trim();
    let b = parts[1].trim();
    if a == b {
        return Err(format!(
            "--differential spec {spec:?} names the same compiler twice; use two different ones"
        ));
    }
    Ok(DifferentialSpec {
        cc_a: a.to_owned(),
        cxx_a: cxx_for(a),
        cc_b: b.to_owned(),
        cxx_b: cxx_for(b),
    })
}

fn cxx_for(cc: &str) -> String {
    match cc {
        "clang" => "clang++".to_owned(),
        "gcc" => "g++".to_owned(),
        "cc" => "c++".to_owned(),
        other => other.to_owned(),
    }
}

/// Run the differential post-pass over every C/C++ harness. Returns the number
/// of BHF-301 findings written.
pub fn run_differential(work_dir: &Path, spec: &DifferentialSpec) -> usize {
    let Ok(harnesses) = std::fs::read_dir(work_dir.join("harnesses")) else {
        return 0;
    };
    let findings = corpus::layout::findings_dir(work_dir);
    let mut ids = match corpus::layout::FamilyAllocator::new(&findings, "F-DIFF-") {
        Ok(ids) => ids,
        Err(error) => {
            bhfeprintln!(
                "bhf auto: differential — cannot read {}: {error}; skipping",
                findings.display()
            );
            return 0;
        }
    };
    let mut written = 0usize;
    for entry in harnesses.flatten() {
        let hdir = entry.path();
        let Some(harness_id) = hdir
            .file_name()
            .and_then(|n| n.to_str())
            .map(ToOwned::to_owned)
        else {
            continue;
        };
        written += differential_one(work_dir, &hdir, &harness_id, spec, &mut ids);
    }
    written
}

fn differential_one(
    work_dir: &Path,
    hdir: &Path,
    harness_id: &str,
    spec: &DifferentialSpec,
    ids: &mut corpus::layout::FamilyAllocator,
) -> usize {
    if !hdir.join("Makefile").is_file() {
        return 0;
    }
    let is_cpp = hdir.join("main.cpp").is_file();
    // Only C/C++ harnesses have the `diff` Makefile target.
    if !is_cpp && !hdir.join("main.c").is_file() {
        return 0;
    }

    let bin_a = match build_side(hdir, is_cpp, &spec.cc_a, &spec.cxx_a, "a") {
        Some(bin) => bin,
        None => {
            bhfeprintln!(
                "bhf auto: differential — {harness_id}: build under {} failed; skipping",
                if is_cpp { &spec.cxx_a } else { &spec.cc_a }
            );
            return 0;
        }
    };
    let bin_b = match build_side(hdir, is_cpp, &spec.cc_b, &spec.cxx_b, "b") {
        Some(bin) => bin,
        None => {
            bhfeprintln!(
                "bhf auto: differential — {harness_id}: build under {} failed; skipping",
                if is_cpp { &spec.cxx_b } else { &spec.cc_b }
            );
            return 0;
        }
    };

    let queue = work_dir.join("corpus").join(harness_id).join("queue");
    let Ok(inputs) = std::fs::read_dir(&queue) else {
        return 0;
    };
    // One record per distinct (exit_a, exit_b) divergence; keep the first input
    // that produced it so the finding is reproducible.
    let mut divergences: BTreeMap<(i32, bool, i32, bool), PathBuf> = BTreeMap::new();
    let mut replayed = 0usize;
    for input in inputs.flatten() {
        if replayed >= MAX_INPUTS || divergences.len() >= MAX_FINDINGS_PER_HARNESS {
            break;
        }
        let path = input.path();
        if !path.is_file() {
            continue;
        }
        replayed += 1;
        let a = run_one(&bin_a, &path);
        let b = run_one(&bin_b, &path);
        if a.exit != b.exit || a.timed_out != b.timed_out {
            divergences
                .entry((a.exit, a.timed_out, b.exit, b.timed_out))
                .or_insert(path);
        }
    }

    let mut written = 0usize;
    if divergences.is_empty() {
        return written;
    }
    let queue = crate::fuzz_lineage::ReplayedQueue::open(work_dir, harness_id);
    for ((exit_a, to_a, exit_b, to_b), input) in divergences {
        let (id, dir) = match ids.create() {
            Ok(created) => created,
            Err(error) => {
                bhfeprintln!("bhf auto: differential — {harness_id}: no finding dir: {error}");
                break;
            }
        };
        let side_a = if is_cpp { &spec.cxx_a } else { &spec.cc_a };
        let side_b = if is_cpp { &spec.cxx_b } else { &spec.cc_b };
        let replayed = queue.entry(&input).lineage;
        if write_finding(
            &dir, &id, harness_id, side_a, side_b, exit_a, to_a, exit_b, to_b, &input, &replayed,
        ) {
            written += 1;
        }
    }
    written
}

/// Build the `main_diff` target under a specific compiler and copy it to a
/// side-tagged path (`main_diff.<tag>`). Returns the binary path on success.
fn build_side(hdir: &Path, is_cpp: bool, cc: &str, cxx: &str, tag: &str) -> Option<PathBuf> {
    let compiler = if is_cpp {
        format!("DIFF_CXX={}", diff_compiler_word(cxx))
    } else {
        format!("DIFF_CC={}", diff_compiler_word(cc))
    };
    let ok = crate::build::make_lane(
        hdir,
        crate::auto::coverage_replay::recorded_build(hdir).as_ref(),
        &["-B".to_owned(), "diff".to_owned(), compiler],
        std::time::Duration::from_secs(30 * 60),
    )
    .map(|o| o.status.success())
    .unwrap_or(false);
    let produced = crate::auto::layout::harness_exe(hdir, "main_diff");
    if !ok || !produced.is_file() {
        return None;
    }
    let tagged = hdir.join(format!("main_diff.{tag}{}", std::env::consts::EXE_SUFFIX));
    if std::fs::copy(&produced, &tagged).is_err() {
        return None;
    }
    Some(tagged)
}

/// A `--differential` compiler for the `DIFF_CC=`/`DIFF_CXX=` make argument,
/// which heads the diff recipe as `$(DIFF_CC)`. A path to an installed compiler
/// under a directory with spaces is double-quoted so the recipe shell keeps it
/// one word. Anything else (a bare name, a multi-word command such as
/// `ccache clang`) passes through as given.
fn diff_compiler_word(compiler: &str) -> String {
    if Path::new(compiler).is_file() && harness_gen::build_safety::is_compiler_token(compiler) {
        harness_gen::build_safety::recipe_path(compiler)
    } else {
        compiler.to_owned()
    }
}

struct Run {
    exit: i32,
    timed_out: bool,
}

/// Replay a single input through a harness binary (input path as argv[1]),
/// suppressing stdout/stderr, with a hard timeout. Returns its exit status.
fn run_one(bin: &Path, input: &Path) -> Run {
    let child = Command::new(bin)
        .arg(input)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let mut child = match child {
        Ok(child) => child,
        // A binary that will not even spawn is treated as a hard error exit so a
        // side that cannot run at all still registers as different from one that does.
        Err(_) => {
            return Run {
                exit: -3,
                timed_out: false,
            }
        }
    };
    match replay_min::process::wait_exit_within(&mut child, REPLAY_TIMEOUT) {
        Ok(Some(status)) => Run {
            exit: exit_code(&status),
            timed_out: false,
        },
        Ok(None) => {
            let _ = child.kill();
            let _ = child.wait();
            Run {
                exit: -1,
                timed_out: true,
            }
        }
        Err(_) => Run {
            exit: -2,
            timed_out: false,
        },
    }
}

/// Exit code, mapping a fatal signal to `128 + signo` (so SIGSEGV=139, SIGABRT=134).
fn exit_code(status: &std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    -2
}

#[allow(clippy::too_many_arguments)]
fn write_finding(
    dir: &Path,
    id: &str,
    harness_id: &str,
    side_a: &str,
    side_b: &str,
    exit_a: i32,
    to_a: bool,
    exit_b: i32,
    to_b: bool,
    input: &Path,
    lineage: &corpus::lineage::FindingLineage,
) -> bool {
    // Preserve the reproducing input alongside the finding.
    if let Ok(bytes) = std::fs::read(input) {
        let _ = std::fs::write(dir.join("testcase.bin"), &bytes);
    }
    let a_desc = describe(exit_a, to_a);
    let b_desc = describe(exit_b, to_b);
    let message =
        format!("differential: {side_a} -> {a_desc}, {side_b} -> {b_desc} on the same input");
    // One issue per distinct (harness, divergence shape) so repeat inputs collapse.
    let cluster_key_full = hex(&Sha256::digest(
        format!("BHF-301:{harness_id}:{exit_a}:{to_a}:{exit_b}:{to_b}").as_bytes(),
    ));
    let mut record = json!({
        "id": id,
        "rule_id": "BHF-301",
        "classification": "divergence",
        "severity": "medium",
        "harness_id": harness_id,
        "cluster_key_full": cluster_key_full,
        "target": { "name": harness_id, "source_path": harness_id, "line": 0 },
        "exception": { "name": "OUTPUT_DIVERGENCE", "message": message },
        "differential": {
            "compiler_a": side_a,
            "compiler_b": side_b,
            "exit_a": exit_a,
            "exit_b": exit_b,
            "timed_out_a": to_a,
            "timed_out_b": to_b,
        },
        "oracle": { "evidence": [
            { "key": "compilers", "value": format!("{side_a} vs {side_b}") },
            { "key": "outcome", "value": format!("{a_desc} vs {b_desc}") },
        ] },
        "analysis": { "engine": "bhf.dynamic.differential.replay" },
        "actionability": { "cwe": ["CWE-758"], "verdict": "likely_reachable", "confidence": "medium" },
    });
    // The testcase is the queue entry both builds ran, so its lineage is that
    // entry's.
    crate::fuzz_lineage::insert(&mut record, lineage);
    corpus::finding::stamp_v1(&mut record, corpus::finding::finding_kind::DIFFERENTIAL);
    std::fs::write(
        dir.join("finding.json"),
        serde_json::to_vec_pretty(&record).unwrap_or_default(),
    )
    .is_ok()
}

fn describe(exit: i32, timed_out: bool) -> String {
    if timed_out {
        return "hung (timeout)".to_owned();
    }
    match exit {
        0 => "exit 0".to_owned(),
        139 => "SIGSEGV".to_owned(),
        134 => "SIGABRT".to_owned(),
        132 => "SIGILL".to_owned(),
        133 => "SIGTRAP".to_owned(),
        136 => "SIGFPE".to_owned(),
        c if c > 128 => format!("signal {}", c - 128),
        c => format!("exit {c}"),
    }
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

    /// Each input is compared as soon as the harness exits.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_replay_blocks_until_the_harness_exits() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("input.sh");
        std::fs::write(&input, "sleep 0.4; exit 3\n").unwrap();
        let waits = crate::test_support::waits_during(|| {
            let run = run_one(Path::new("/bin/sh"), &input);
            assert_eq!((run.exit, run.timed_out), (3, false));
        });
        assert!(waits <= 8, "a 400 ms replay took {waits} waits");
    }

    #[test]
    fn parse_spec_splits_and_derives_cxx() {
        let s = parse_spec("clang:gcc").unwrap();
        assert_eq!(s.cc_a, "clang");
        assert_eq!(s.cxx_a, "clang++");
        assert_eq!(s.cc_b, "gcc");
        assert_eq!(s.cxx_b, "g++");
    }

    #[test]
    fn a_spaced_compiler_path_stays_one_recipe_word() {
        let dir = tempfile::tempdir().unwrap();
        let tools = dir.path().join("my tools");
        std::fs::create_dir_all(&tools).unwrap();
        let compiler = tools.join("gcc");
        std::fs::write(&compiler, b"").unwrap();
        let compiler = compiler.display().to_string();
        assert_eq!(diff_compiler_word(&compiler), format!("\"{compiler}\""));
        assert_eq!(diff_compiler_word("clang"), "clang");
        assert_eq!(diff_compiler_word("ccache clang"), "ccache clang");
    }

    #[test]
    fn parse_spec_rejects_malformed_and_identical() {
        assert!(parse_spec("clang").is_err());
        assert!(parse_spec("clang:").is_err());
        assert!(parse_spec(":gcc").is_err());
        assert!(
            parse_spec("gcc:gcc").is_err(),
            "same compiler twice is useless"
        );
    }

    #[test]
    fn cxx_for_maps_known_and_passes_through() {
        assert_eq!(cxx_for("clang"), "clang++");
        assert_eq!(cxx_for("gcc"), "g++");
        assert_eq!(cxx_for("cc"), "c++");
        assert_eq!(cxx_for("clang-17"), "clang-17");
    }

    #[test]
    fn describe_names_signals_and_exits() {
        assert_eq!(describe(0, false), "exit 0");
        assert_eq!(describe(139, false), "SIGSEGV");
        assert_eq!(describe(134, false), "SIGABRT");
        assert_eq!(describe(3, false), "exit 3");
        assert_eq!(describe(0, true), "hung (timeout)");
    }

    /// A divergence's testcase is the queue entry both builds were run on,
    /// and its lineage is that entry's, from the record beside the queue.
    #[test]
    #[cfg(unix)]
    fn a_divergence_carries_the_lineage_of_the_queue_entry_it_replayed() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path();
        let hdir = work.join("harnesses").join("H-C0001");
        let queue = work.join("corpus").join("H-C0001").join("queue");
        std::fs::create_dir_all(&hdir).unwrap();
        std::fs::create_dir_all(&queue).unwrap();
        std::fs::write(queue.join("child.bin"), b"CHILD").unwrap();
        crate::fuzz_lineage::record_child_of_user_seed(
            work,
            "H-C0001",
            b"SEED",
            b"CHILD",
            "/seeds/seed.bin",
        );
        std::fs::write(hdir.join("main.c"), "int main(void) { return 0; }\n").unwrap();
        // A source that a repair of the fuzzed build found, and both sides need.
        let helper = work.join("helper.c");
        std::fs::write(&helper, "").unwrap();
        crate::auto::coverage_replay::record_test_build(work, &hdir, &[helper]);
        // The gcc side exits 3, the clang side 0: every input diverges.
        std::fs::write(
            hdir.join("Makefile"),
            "diff:\n\
             \ttest -f '$(AUTO_EXTRA_SOURCES)'\n\
             \tprintf '#!/bin/sh\\nexit %s\\n' \"$$( [ '$(DIFF_CC)' = gcc ] && echo 3 || echo 0 )\" > main_diff\n\
             \tchmod +x main_diff\n",
        )
        .unwrap();

        let spec = parse_spec("clang:gcc").unwrap();
        assert_eq!(run_differential(work, &spec), 1);
        let findings = corpus::layout::findings_dir(work);
        let dir = std::fs::read_dir(&findings)
            .unwrap()
            .flatten()
            .next()
            .unwrap()
            .path();
        assert_eq!(std::fs::read(dir.join("testcase.bin")).unwrap(), b"CHILD");
        let record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("finding.json")).unwrap()).unwrap();
        let lineage = &record["lineage"];
        assert_eq!(lineage["origin"], "user_seed", "{record}");
        assert_eq!(lineage["root_path"], "/seeds/seed.bin");
        assert_eq!(lineage["depth"], 1);
    }
}
