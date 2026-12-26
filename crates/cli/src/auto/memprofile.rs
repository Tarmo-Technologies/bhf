// SPDX-License-Identifier: Apache-2.0

//! Memory-consumption replay — uncontrolled resource consumption (CWE-400, BHF-558),
//! the MemLock / MemConFuzz idea adapted to bhf's replay path.
//!
//! Crash-only fuzzing finds a memory-consumption bug only when it OOM-kills the
//! process; a target that allocates hundreds of megabytes from a few input bytes but
//! stays under the limit is invisible. This pass replays the coverage-guided corpus
//! (each input in a FRESH process, so `wait4`'s `ru_maxrss` is that input's true peak
//! resident set) and flags an input whose peak memory is both far above the harness
//! baseline AND amplified relative to the input size — the signature of an
//! attacker-controlled allocation (`malloc(n * attacker_count)`, an unbounded
//! accumulation, a decompression bomb). A legitimately large input that holds a
//! proportional amount of memory is not flagged.
//!
//! Linux-only (reads `ru_maxrss` in KiB); a non-Linux host or a missing corpus skips
//! cleanly.

use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;
use std::time::{Duration, Instant};

use crate::auto::replays::{Replayed, Target};

/// Cap the corpus inputs profiled per harness so a huge queue can't stall the run.
const MAX_INPUTS: usize = 512;
/// A candidate input must drive at least this much resident memory ABOVE the harness
/// baseline — filters a parser's normal working set.
const MIN_EXCESS_MB: u64 = 128;
/// ...and the growth must be amplified vs the input: at least this many KiB of
/// resident memory per input byte, so a legitimately large input (which holds a
/// proportional working set) is not flagged.
const MIN_KB_PER_INPUT_BYTE: u64 = 64;
/// A resource-profile replay is diagnostic only. A target that does not terminate
/// is not a useful RSS sample and must not hold the whole auto campaign open.
#[cfg(target_os = "linux")]
const REPLAY_TIMEOUT: Duration = Duration::from_secs(10);
const PROFILE_BUDGET: Duration = Duration::from_secs(30);

struct Sample {
    input: PathBuf,
    input_len: u64,
    peak_kb: u64,
    /// bhf's own peak when the replay had ended. The count of a child process
    /// starts at its parent's, so a peak up to this one is not the input's.
    own_peak_kb: u64,
}

/// The input of a target's corpus that took far more memory than the others.
pub(crate) struct Excess {
    worst: Sample,
    baseline_kb: u64,
}

/// Profile a target's corpus for the input that takes the most memory out of
/// proportion to its size.
pub(crate) fn profile(target: &Target) -> Option<Excess> {
    // The ASan `main` built during fuzzing is the replay binary; the bhf C/Ada
    // driver replays a single input passed as argv[1].
    let bin = crate::auto::layout::harness_exe(&target.dir, "main");
    if !bin.is_file() {
        return None;
    }

    let deadline = Instant::now() + PROFILE_BUDGET;
    let mut samples: Vec<Sample> = Vec::new();
    for input in target.inputs() {
        if samples.len() >= MAX_INPUTS || Instant::now() >= deadline {
            break;
        }
        let Ok(meta) = input.metadata() else {
            continue;
        };
        let Some(peak_kb) = run_and_peak_rss_kb(&bin, &input) else {
            // A timeout or spawn/reap failure makes this best-effort profile
            // incomplete. Do not multiply the delay across the remaining corpus.
            break;
        };
        samples.push(Sample {
            input,
            input_len: meta.len(),
            peak_kb,
            own_peak_kb: own_peak_rss_kb(),
        });
    }

    // Need a baseline (the harness's fixed overhead) to attribute excess to an input.
    if samples.len() < 2 {
        return None;
    }
    let baseline_kb = samples.iter().map(|s| s.peak_kb).min()?;

    // The worst amplifying input, if any, is this harness's one finding.
    let worst = samples
        .into_iter()
        .filter(|s| is_disproportionate(s, baseline_kb))
        .max_by_key(|s| s.peak_kb)?;
    Some(Excess { worst, baseline_kb })
}

/// Write a BHF-558 finding for each target with an input that took memory out of
/// proportion. Returns the number of findings written.
pub fn write_findings(work_dir: &Path, replayed: &Replayed) -> usize {
    let mut numbers = replayed.numbers(work_dir, "F-MEM-");
    let mut written = 0;
    for (target, seen) in replayed.targets() {
        let Some(excess) = &seen.memory else {
            continue;
        };
        written += usize::from(write_mem_finding(
            work_dir,
            &numbers.next_id(),
            &target.harness_id,
            &excess.worst,
            excess.baseline_kb,
        ));
    }
    written
}

/// Whether a sample's peak memory is both far above baseline and amplified relative
/// to the input size.
fn is_disproportionate(sample: &Sample, baseline_kb: u64) -> bool {
    if sample.peak_kb <= sample.own_peak_kb {
        return false;
    }
    let excess_kb = sample.peak_kb.saturating_sub(baseline_kb);
    if excess_kb / 1024 < MIN_EXCESS_MB {
        return false;
    }
    // Empty input driving large memory is maximally amplified; otherwise require the
    // per-byte growth to clear the bar.
    sample.input_len == 0 || excess_kb / sample.input_len.max(1) >= MIN_KB_PER_INPUT_BYTE
}

/// Run `bin input` in a fresh process and return its peak resident set in KiB
/// (`rusage.ru_maxrss`), or `None` if it could not be spawned/reaped. Linux only.
#[cfg(target_os = "linux")]
fn run_and_peak_rss_kb(bin: &Path, input: &Path) -> Option<u64> {
    run_and_peak_rss_kb_with_timeout(bin, input, REPLAY_TIMEOUT)
}

#[cfg(target_os = "linux")]
fn run_and_peak_rss_kb_with_timeout(bin: &Path, input: &Path, timeout: Duration) -> Option<u64> {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;

    let mut command = Command::new(bin);
    crate::command_output::run_target_beside_binary(&mut command, bin);
    let child = command
        .arg(input)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        // A sanitizer symbolizer or another descendant must not outlive a timed-out
        // replay, so isolate the entire invocation in its own process group.
        .process_group(0)
        .spawn()
        .ok()?;
    // One that takes more than a target may is stopped there, which is its peak.
    let stop = crate::command_output::is_over_replay_memory;
    let usage = replay_min::process::wait_for_usage(child, timeout, stop).ok()??;
    Some(usage.ru_maxrss.max(0) as u64)
}

#[cfg(not(target_os = "linux"))]
fn run_and_peak_rss_kb(_bin: &Path, _input: &Path) -> Option<u64> {
    None
}

/// This process's own peak resident set in KiB; 0 where `/proc` does not say.
fn own_peak_rss_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:")?.split_whitespace().next())
        .and_then(|kb| kb.parse().ok())
        .unwrap_or(0)
}

fn write_mem_finding(
    work: &Path,
    id: &str,
    harness_id: &str,
    sample: &Sample,
    baseline_kb: u64,
) -> bool {
    let dir = corpus::layout::finding_dir(work, id);
    if std::fs::create_dir_all(&dir).is_err() {
        return false;
    }
    let peak_mb = sample.peak_kb / 1024;
    let baseline_mb = baseline_kb / 1024;
    let excess_mb = sample.peak_kb.saturating_sub(baseline_kb) / 1024;
    // One issue per harness (rule + harness), stable 64-hex cluster key.
    let cluster_key_full = hex(&Sha256::digest(format!("BHF-558:{harness_id}").as_bytes()));
    // Persist the reproducer so `auto` can minimize / attest it. It is the
    // queue entry itself, so its lineage is that entry's.
    let repro = dir.join("testcase.bin");
    let _ = std::fs::copy(&sample.input, &repro);
    let lineage = crate::fuzz_lineage::ReplayedQueue::open(work, harness_id)
        .entry(&sample.input)
        .lineage;
    let mut record = json!({
        "id": id,
        "rule_id": "BHF-558",
        "severity": "high",
        "harness_id": harness_id,
        "cluster_key_full": cluster_key_full,
        "minimal_reproducer": repro.to_string_lossy(),
        "exception": {
            "name": "MemoryConsumption",
            "message": format!(
                "input of {} bytes drove {peak_mb} MB resident (baseline {baseline_mb} MB, +{excess_mb} MB) — uncontrolled memory consumption",
                sample.input_len
            ),
        },
        "oracle": { "evidence": [
            { "key": "peak_rss_mb", "value": peak_mb.to_string() },
            { "key": "baseline_rss_mb", "value": baseline_mb.to_string() },
            { "key": "excess_rss_mb", "value": excess_mb.to_string() },
            { "key": "input_bytes", "value": sample.input_len.to_string() },
        ] },
        "analysis": { "engine": "bhf.dynamic.memprofile.replay" },
        "actionability": { "cwe": ["CWE-400"], "verdict": "likely_reachable", "confidence": "high" },
    });
    crate::fuzz_lineage::insert(&mut record, &lineage);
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

    fn sample(len: u64, peak_kb: u64) -> Sample {
        Sample {
            input: PathBuf::from("x"),
            input_len: len,
            peak_kb,
            own_peak_kb: 0,
        }
    }

    #[test]
    fn flags_small_input_with_large_amplified_memory() {
        // 4-byte input, baseline 8 MB, peak 300 MB -> +292 MB, hugely amplified.
        let baseline = 8 * 1024;
        assert!(is_disproportionate(
            &sample(4, baseline + 292 * 1024),
            baseline
        ));
    }

    #[test]
    fn does_not_flag_proportional_large_input() {
        // A 300 MB input holding a ~300 MB working set is proportional, not amplified.
        let baseline = 8 * 1024;
        let big = 300 * 1024 * 1024; // bytes
        assert!(!is_disproportionate(
            &sample(big, baseline + 300 * 1024),
            baseline
        ));
    }

    #[test]
    fn does_not_flag_small_excess() {
        // A few MB above baseline is a normal parser working set, not a finding.
        let baseline = 8 * 1024;
        assert!(!is_disproportionate(
            &sample(4, baseline + 16 * 1024),
            baseline
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hanging_replay_is_killed_at_profile_timeout() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::Instant;

        let root = tempfile::tempdir().unwrap();
        let harness = root.path().join("hang.sh");
        std::fs::write(&harness, "#!/bin/sh\nsleep 60\n").unwrap();
        let mut permissions = std::fs::metadata(&harness).unwrap().permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&harness, permissions).unwrap();
        let input = root.path().join("input.bin");
        std::fs::write(&input, b"input").unwrap();

        let started = Instant::now();
        assert_eq!(
            run_and_peak_rss_kb_with_timeout(&harness, &input, Duration::from_millis(100)),
            None
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "profile replay exceeded its wall-clock timeout: {:?}",
            started.elapsed()
        );
    }

    /// bhf takes 300 MB more memory while the first input runs, so the count of
    /// the second one starts 300 MB higher.
    #[cfg(target_os = "linux")]
    #[test]
    fn what_bhf_itself_takes_is_not_an_inputs_memory() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let target = Target::new(temp.path(), "H-C0001");
        let queue = temp.path().join("corpus/H-C0001/queue");
        std::fs::create_dir_all(&target.dir).unwrap();
        std::fs::create_dir_all(&queue).unwrap();
        std::fs::write(queue.join("1"), b"first").unwrap();
        std::fs::write(queue.join("2"), b"second").unwrap();
        let (running, grown) = (temp.path().join("running"), temp.path().join("grown"));
        let main = target.dir.join("main");
        let script = format!(
            "#!/bin/sh\n\
             touch '{}'\n\
             for i in $(seq 200); do [ -e '{}' ] && break; sleep 0.1; done\n",
            running.display(),
            grown.display()
        );
        std::fs::write(&main, script).unwrap();
        std::fs::set_permissions(&main, std::fs::Permissions::from_mode(0o755)).unwrap();
        let excess = std::thread::scope(|scope| {
            let profile = scope.spawn(|| profile(&target));
            while !running.exists() && !profile.is_finished() {
                std::thread::sleep(Duration::from_millis(10));
            }
            let taken = std::hint::black_box(vec![1u8; 300 << 20]);
            std::fs::write(&grown, "").unwrap();
            let excess = profile.join().unwrap();
            drop(taken);
            excess
        });
        assert!(
            excess.is_none(),
            "bhf's own memory was taken for an input's"
        );
    }

    /// A replay is measured as soon as the harness exits. Until then bhf wakes up
    /// for the looks at what it takes, one in 10 ms, and for nothing else.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_profiled_replay_blocks_until_the_harness_exits() {
        let root = tempfile::tempdir().unwrap();
        let input = root.path().join("input.sh");
        std::fs::write(&input, "sleep 0.4\n").unwrap();
        let started = std::time::Instant::now();
        let waits = crate::test_support::waits_during(|| {
            let peak = run_and_peak_rss_kb(Path::new("/bin/sh"), &input);
            assert!(peak.is_some_and(|kb| kb > 0), "{peak:?}");
        });
        let took = started.elapsed();
        let looks = took.as_millis() as u64 / 10;
        assert!(waits <= looks + 8, "{waits} waits in the {took:?} it took");
    }

    /// The memory finding's testcase is the queue entry it profiled, and its
    /// lineage is that entry's, from the record beside the queue.
    #[test]
    fn a_memory_finding_carries_the_lineage_of_the_queue_entry_it_profiled() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path();
        let queue = work.join("corpus").join("H-C0001").join("queue");
        std::fs::create_dir_all(&queue).unwrap();
        let input = queue.join("child.bin");
        std::fs::write(&input, b"CHILD").unwrap();
        crate::fuzz_lineage::record_child_of_user_seed(
            work,
            "H-C0001",
            b"SEED",
            b"CHILD",
            "/seeds/seed.bin",
        );
        let worst = Sample {
            input,
            ..sample(5, 400 * 1024)
        };
        assert!(write_mem_finding(
            work,
            "F-MEM-0000",
            "H-C0001",
            &worst,
            4 * 1024
        ));
        let record: serde_json::Value = serde_json::from_slice(
            &std::fs::read(work.join("results/findings/F-MEM-0000/finding.json")).unwrap(),
        )
        .unwrap();
        let lineage = &record["lineage"];
        assert_eq!(lineage["origin"], "user_seed", "{record}");
        assert_eq!(lineage["root_path"], "/seeds/seed.bin");
        assert_eq!(lineage["depth"], 1);
        assert_eq!(lineage["parent_sha256"], hex(&Sha256::digest(b"SEED")));
    }
}
