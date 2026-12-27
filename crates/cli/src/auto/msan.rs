// SPDX-License-Identifier: Apache-2.0

//! MemorySanitizer corpus replay — uninitialized-memory reads (CWE-457/908, BHF-212)
//! that ASan/UBSan do not detect.
//!
//! MSan cannot be combined with ASan, so instead of a second fuzz loop bhf
//! builds a SEPARATE MSan-instrumented binary (`make msan`) and replays the
//! ASan pass's saved corpus through it. An input that drove a read of uninitialized
//! memory becomes a BHF-212 runtime finding — so it flows through the same
//! confirmation/attestation path as any fuzz crash.
//!
//! Best-effort and FP-gated: only a report whose FAULTING frame lands in a target
//! source (not the bhf driver, the C runtime, or a system library) is emitted,
//! so noise from uninstrumented libc paths is dropped. A harness that has no
//! corpus or whose MSan build fails is skipped, and the run names the latter.
//! A C++ harness builds only with an MSan-instrumented libc++
//! (`BHF_MSAN_LIBCXX`, its install prefix, which the full image sets, #323).

use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::auto::replays::{Replayed, Target};
use crate::auto::sanitizer_replay::{self, LaneReplay, ReplayBounds, RunOutcome, Sites};
use crate::command_output::CutOff;

/// Cap the number of corpus inputs replayed per harness so a huge queue can't
/// stall the run; the coverage-diverse queue front is what matters for MSan.
const MAX_INPUTS: usize = 2000;

/// How many times a run whose MSan runtime could not start is retried.
pub(crate) const MSAN_START_ATTEMPTS: usize = 8;

/// Whether `stderr` is an MSan runtime that stopped before the program ran:
/// its address-space layout clashed with the shadow (a kernel with 32 bits of
/// mmap randomization), and it did not run itself again with randomization
/// off. A container's seccomp profile refuses `personality(2)` to turn it
/// off; firejail's also refuses to say whether it is on, and MSan then takes
/// it for off. The layout is random, so another run usually starts.
pub(crate) fn msan_could_not_start(stderr: &[u8]) -> bool {
    let stderr = String::from_utf8_lossy(stderr);
    let could_not_turn_off = stderr.contains("MemorySanitizer: CHECK failed: msan_linux.cpp")
        && stderr.contains("ADDR_NO_RANDOMIZE");
    could_not_turn_off || stderr.contains("MemorySanitizer can not mmap the shadow memory")
}

/// Whether C++ harnesses have an MSan build here: `BHF_MSAN_LIBCXX` names
/// the prefix of an MSan-instrumented libc++.
pub(crate) fn msan_libcxx_available() -> bool {
    std::env::var_os("BHF_MSAN_LIBCXX")
        .map(std::path::PathBuf::from)
        .is_some_and(|prefix| prefix.join("include/c++/v1").is_dir() && prefix.join("lib").is_dir())
}

/// What an MSan replay of a run found and could not do.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MsanReplay {
    /// Findings written.
    pub findings: usize,
    /// Harnesses whose MSan build failed: their corpus was not replayed.
    pub unbuilt: Vec<String>,
}

/// Replay a C or C++ target's corpus through its MSan build, within `bounds`,
/// for the sites that read uninitialized memory.
pub(crate) fn replay(target: &Target, bounds: &ReplayBounds) -> LaneReplay {
    let Target {
        harness_id,
        dir: hdir,
        ..
    } = target;
    let (inputs, bin) = match sanitizer_replay::build(target, crate::auto::lanes::MSAN, &[]) {
        Ok(ready) => ready,
        Err(replay) => return replay,
    };

    let mut reports: BTreeMap<(String, u64), (PathBuf, String)> = BTreeMap::new();
    let started = Instant::now();
    for path in inputs.into_iter().take(MAX_INPUTS) {
        if started.elapsed() >= bounds.per_harness {
            break;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if bounds.is_known_hang(harness_id, &bytes) {
            bounds.log_run(
                "msan",
                harness_id,
                &path,
                Duration::ZERO,
                RunOutcome::SkippedKnownHang,
            );
            continue;
        }
        // The bhf C driver replays a single input passed as argv[1]. One run:
        // an input past the run timeout hangs under MSan, and a hang is no
        // uninitialized read.
        let run_started = Instant::now();
        let mut run = Err(std::io::Error::other("not run"));
        for _ in 0..MSAN_START_ATTEMPTS {
            run = crate::command_output::replay_output(
                sanitizer_replay::replay_command(&bin)
                    .arg(&path)
                    .env("MSAN_OPTIONS", "halt_on_error=1:exitcode=86:print_stats=0"),
                bounds.run_timeout,
            );
            if !matches!(&run, Ok((out, None)) if msan_could_not_start(&out.stderr)) {
                break;
            }
        }
        let elapsed = run_started.elapsed();
        let out = match run {
            Ok((out, None)) => {
                bounds.log_run("msan", harness_id, &path, elapsed, RunOutcome::Completed);
                out
            }
            Ok((_, Some(cut_off))) => {
                bounds.log_run("msan", harness_id, &path, elapsed, cut_off.into());
                bounds.note_cut_off("uninitialized reads", harness_id, cut_off);
                if cut_off == CutOff::Time {
                    bounds.note_hang(harness_id, &bytes);
                }
                continue;
            }
            Err(_) => {
                bounds.log_run("msan", harness_id, &path, elapsed, RunOutcome::SpawnFailed);
                continue;
            }
        };
        let stderr = String::from_utf8_lossy(&out.stderr);
        // Its runtime also reports a fatal signal, as an `ERROR:`.
        if !stderr.contains("WARNING: MemorySanitizer:") {
            continue;
        }
        if let Some(site) = first_target_frame(&stderr, hdir) {
            reports
                .entry(site)
                .or_insert_with(|| (path, stderr.into_owned()));
        }
    }
    LaneReplay::Ran(Sites {
        binary: bin,
        reports,
    })
}

/// Write a BHF-212 finding per target and site that read uninitialized memory.
pub fn write_findings(work_dir: &Path, replayed: &Replayed) -> MsanReplay {
    let mut numbers = replayed.numbers(work_dir, "F-MSAN-");
    let mut total = MsanReplay::default();
    for (target, seen) in replayed.targets() {
        if seen.msan.is_unbuilt() {
            total.unbuilt.push(target.harness_id.clone());
        }
        let Some(sites) = seen.msan.reported() else {
            continue;
        };
        let queue = crate::fuzz_lineage::ReplayedQueue::open(work_dir, &target.harness_id);
        for ((file, line), (input, report)) in &sites.reports {
            let shown_by = queue.entry(input);
            let evidence = MsanEvidence {
                input: Some(input.clone()),
                report: report.clone(),
                binary: Some(sites.binary.clone()),
            };
            total.findings += usize::from(write_msan_finding(
                work_dir,
                &numbers.next_id(),
                &target.harness_id,
                file,
                *line,
                &shown_by,
                &evidence,
            ));
        }
    }
    total
}

/// The first stack frame in an MSan report that lands in a TARGET source — not the
/// bhf driver (`main.c` under the harness dir), the bundled C runtime, or a
/// system library. That frame is the uninitialized read's real site; if there is
/// none (the read is purely inside uninstrumented libc), the report is dropped.
fn first_target_frame(stderr: &str, hdir: &Path) -> Option<(String, u64)> {
    let hdir_str = hdir.to_string_lossy();
    for line in stderr.lines() {
        let line = line.trim();
        if !line.starts_with('#') {
            continue;
        }
        // `#N 0x... in <symbol> <file>:<line>:<col>` — take the last whitespace token
        // as the `file:line:col` locator.
        let Some(locator) = line.split_whitespace().last() else {
            continue;
        };
        let mut parts = locator.rsplitn(3, ':');
        let _col = parts.next();
        let Some(line_no) = parts.next().and_then(|l| l.parse::<u64>().ok()) else {
            continue;
        };
        let Some(file) = parts.next() else {
            continue;
        };
        if is_noise_frame(file, &hdir_str) {
            continue;
        }
        return Some((file.to_owned(), line_no));
    }
    None
}

/// Whether a frame's file is bhf scaffolding, the C runtime, or a system
/// library rather than the analysed target.
pub(crate) fn is_noise_frame(file: &str, hdir: &str) -> bool {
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

/// Persist one MSan finding as a runtime crash (`classification: unhandled`) so the
/// confirmation join + attestation treat it like any other fuzz-found defect.
/// What an MSan replay saw for one uninitialized-read site.
#[derive(Default)]
struct MsanEvidence {
    /// The corpus entry that showed the read, saved as the finding's testcase.
    input: Option<PathBuf>,
    /// MemorySanitizer's report, saved as `sanitizer.log`.
    report: String,
    /// The MSan build that ran it, which replay runs again.
    binary: Option<PathBuf>,
}

fn write_msan_finding(
    work: &Path,
    id: &str,
    harness_id: &str,
    file: &str,
    line: u64,
    shown_by: &crate::fuzz_lineage::ReplayedEntry,
    seen: &MsanEvidence,
) -> bool {
    let dir = corpus::layout::finding_dir(work, id);
    if std::fs::create_dir_all(&dir).is_err() {
        return false;
    }
    // The report as replay will parse it again, and its frame at the site.
    let report = corpus::parse_sanitizer_report(&seen.report)
        .filter(|report| report.sanitizer == Some(corpus::Sanitizer::MemorySanitizer));
    let function = report
        .as_ref()
        .and_then(|report| {
            report.stack.iter().find(|frame| {
                frame.file.as_deref() == Some(file) && frame.line.map(u64::from) == Some(line)
            })
        })
        .map(|frame| frame.function.clone())
        .filter(|function| !function.is_empty());
    let name = function.clone().unwrap_or_else(|| {
        Path::new(file)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| file.to_owned())
    });
    // One issue per distinct uninitialized-read site (rule + file:line), as a stable
    // 64-hex cluster key so the report collapses repeat inputs into one row.
    let cluster_key_full = hex(&Sha256::digest(format!("BHF-212:{file}:{line}").as_bytes()));
    let mut evidence = vec![json!({ "key": "source", "value": format!("{file}:{line}") })];
    evidence.extend(shown_by.evidence());
    let mut record = json!({
        "id": id,
        "rule_id": "BHF-212",
        "classification": "unhandled",
        "severity": "high",
        "harness_id": harness_id,
        "cluster_key_full": cluster_key_full,
        "target": { "name": name, "source_path": file, "line": line },
        "exception": {
            "name": "MemorySanitizer",
            "message": "use of uninitialized memory (MSan corpus replay)",
            "stack": [ { "function": function.clone().unwrap_or_default(), "file": file, "line": line } ],
        },
        "oracle": { "evidence": evidence },
        "analysis": { "engine": "bhf.dynamic.msan.replay" },
        "actionability": { "cwe": ["CWE-457"], "verdict": "likely_reachable", "confidence": "high" },
    });
    // The exception as the emitter writes a sanitizer crash, so `bhf replay`
    // compares the MSan build's report with it.
    if let Some(report) = &report {
        record["exception"] = json!({
            "name": format!("MSAN_{}", report.kind.to_uppercase().replace('-', "_")),
            "sanitizer": "msan",
            "message": report.message,
            "stack": report.stack,
        });
    }
    let mut paths = serde_json::Map::new();
    paths.insert("finding".to_owned(), json!("finding.json"));
    // The corpus entry that showed the read is the finding's testcase.
    if let Some(input) = &seen.input {
        if std::fs::copy(input, dir.join("testcase.bin")).is_ok() {
            paths.insert("testcase".to_owned(), json!("testcase.bin"));
        }
    }
    if !seen.report.is_empty()
        && corpus::finding::write_sanitizer_log(&dir, seen.report.as_bytes()).is_ok()
    {
        paths.insert("sanitizer_log".to_owned(), json!("sanitizer.log"));
    }
    record["paths"] = serde_json::Value::Object(paths);
    // Replay runs the MSan build, not the ASan `main`.
    if let Some(binary) = &seen.binary {
        record["fixture_path"] = json!(corpus::finding::stored_fixture_path(
            work,
            &binary.display().to_string()
        ));
        if let Some(format) = crate::fuzz::harness_format_for(binary, work, harness_id) {
            record["harness_format_version"] = json!(format.version);
        }
    }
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
    use crate::auto::replays::{replay_all, Lanes};

    #[test]
    fn an_msan_runtime_refused_its_aslr_reexec_could_not_start() {
        let refused = b"MemorySanitizer: CHECK failed: msan_linux.cpp:192 \"((personality(old_personality | ADDR_NO_RANDOMIZE))) != ((-1))\" (0xffffffffffffffff, 0xffffffffffffffff) (tid=301)\n    <empty stack>\n";
        assert!(msan_could_not_start(refused));
        let not_tried = b"FATAL: MemorySanitizer can not mmap the shadow memory.\nFATAL: Make sure to compile with -fPIE and to link with -pie.\n";
        assert!(msan_could_not_start(not_tried));
        // A report of the program's own read is a result, not a failed start.
        assert!(!msan_could_not_start(
            b"==7==WARNING: MemorySanitizer: use-of-uninitialized-value\n    #0 0x5 in main m.c:1\n"
        ));
        assert!(!msan_could_not_start(b""));
    }

    /// What it prints where a seccomp profile, such as firejail's own, does
    /// not even let it ask whether randomization is on.
    #[test]
    fn an_msan_runtime_that_may_not_ask_about_aslr_could_not_start() {
        assert!(msan_could_not_start(
            b"FATAL: MemorySanitizer can not mmap the shadow memory.\n\
              FATAL: Make sure to compile with -fPIE and to link with -pie.\n\
              FATAL: Disabling ASLR is known to cause this error.\n\
              ==6==Process memory map follows:\n\t0x56e725095000-0x56e7250c7000\t/w/main_msan\n"
        ));
    }

    #[test]
    fn parses_first_target_frame_skipping_scaffolding() {
        let hdir = "/w/harnesses/H-C0001";
        let report = "\
==1==WARNING: MemorySanitizer: use-of-uninitialized-value\n\
    #0 0x55 in classify /proj/src/uninit.c:8:5\n\
    #1 0x55 in bhf_run_one /w/harnesses/H-C0001/main.c:44:13\n\
    #2 0x55 in main /w/harnesses/H-C0001/main.c:531:5\n\
    #3 0x7f in __libc_start_main csu/../csu/libc-start.c:360:3\n";
        assert_eq!(
            first_target_frame(report, Path::new(hdir)),
            Some(("/proj/src/uninit.c".to_owned(), 8))
        );
    }

    #[test]
    fn drops_report_with_only_system_and_driver_frames() {
        let hdir = "/w/harnesses/H-C0002";
        let report = "\
==1==WARNING: MemorySanitizer: use-of-uninitialized-value\n\
    #0 0x55 in memcpy /usr/lib/x86_64-linux-gnu/libc.so\n\
    #1 0x55 in bhf_run_one /w/harnesses/H-C0002/main.c:44:13\n";
        assert_eq!(first_target_frame(report, Path::new(hdir)), None);
    }

    /// An MSan finding carries the lineage of the queue entry that showed the
    /// read, from that entry's record beside the queue, names the entry, and
    /// saves it as its testcase with MSan's report and the MSan build. An entry that
    /// crashes that build has shown no read.
    #[test]
    #[cfg(unix)]
    fn an_msan_finding_carries_the_lineage_of_the_queue_entry_that_showed_it() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path();
        let hdir = work.join("harnesses").join("H-C0001");
        let queue = work.join("corpus").join("H-C0001").join("queue");
        std::fs::create_dir_all(&hdir).unwrap();
        std::fs::create_dir_all(&queue).unwrap();
        std::fs::write(queue.join("child.bin"), b"CHILD").unwrap();
        std::fs::write(queue.join("other.bin"), b"OTHER").unwrap();
        crate::fuzz_lineage::record_child_of_user_seed(
            work,
            "H-C0001",
            b"SEED",
            b"CHILD",
            "/seeds/seed.bin",
        );
        std::fs::write(hdir.join("main"), "").unwrap();
        std::fs::write(hdir.join("Makefile"), "msan:\n\tchmod +x main_msan\n").unwrap();
        let bin = hdir.join("main_msan");
        std::fs::write(
            &bin,
            "#!/bin/sh\n\
             if grep -q CHILD \"$1\"; then\n\
               printf '%s\\n' '==1==WARNING: MemorySanitizer: use-of-uninitialized-value' \
                 '    #0 0x55 in classify /proj/src/uninit.c:8:5' >&2\n\
               exit 86\n\
             fi\n\
             printf '%s\\n' '==1==ERROR: MemorySanitizer: SEGV on unknown address 0x2' \
               '    #0 0x55 in advance /proj/src/uninit.c:20:5' >&2\n\
             exit 86\n",
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let lanes = Lanes {
            msan: true,
            ..Lanes::default()
        };
        let bounds = ReplayBounds::unbounded(Duration::from_secs(30));
        let replayed = replay_all(work, lanes, &bounds);
        assert_eq!(write_findings(work, &replayed).findings, 1);
        let record: serde_json::Value = serde_json::from_slice(
            &std::fs::read(work.join("results/findings/F-MSAN-0000/finding.json")).unwrap(),
        )
        .unwrap();
        let lineage = &record["lineage"];
        assert_eq!(lineage["origin"], "user_seed", "{record}");
        assert_eq!(lineage["root_path"], "/seeds/seed.bin");
        assert_eq!(lineage["depth"], 1);
        let child = hex(&Sha256::digest(b"CHILD"));
        assert_eq!(lineage["parent_sha256"], hex(&Sha256::digest(b"SEED")));
        assert!(
            record["oracle"]["evidence"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["key"] == "input_sha256" && e["value"] == child.as_str()),
            "{record}"
        );
        let finding = work.join("results/findings/F-MSAN-0000");
        assert_eq!(
            std::fs::read(finding.join("testcase.bin")).unwrap(),
            b"CHILD"
        );
        assert!(finding.join("sanitizer.log").is_file());
        assert_eq!(
            record["fixture_path"], "harnesses/H-C0001/main_msan",
            "{record}"
        );
        assert_eq!(
            record["exception"]["stack"][0]["function"], "classify",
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
        assert!(write_msan_finding(
            work,
            "F-MSAN-0009",
            "H-C0001",
            "/proj/src/site.c",
            8,
            &shown_by,
            &MsanEvidence::default()
        ));
        let record: serde_json::Value = serde_json::from_slice(
            &std::fs::read(work.join("results/findings/F-MSAN-0009/finding.json")).unwrap(),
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
