// SPDX-License-Identifier: Apache-2.0
//
// End-to-end ThreadSanitizer corpus-replay: the replays of a run build a harness's
// `make tsan` variant, replay its corpus through it, and write a BHF-556 data-race
// finding whose faulting frame lands in a TARGET source (not the bhf driver /
// system libs). Uses a real racy fixture — two unsynchronized writes to a shared
// global across a spawned thread, ordered in time so TSan reports them on every
// run (see `RACE_C`) — compiled as a separate target source so the race frame
// passes the target-frame filter. Skips cleanly when clang lacks a working
// ThreadSanitizer (the GNAT-less rule).

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use cli::auto::replays::{Lanes, Replays};
use cli::auto::run_status::RunStatus;
use cli::auto::sanitizer_replay::ReplayBounds;
use cli::auto::tsan::{self, TsanReplay};

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

/// The racy target: two writes to one global, from two threads, with no
/// happens-before between them.
///
/// The writes are ORDERED IN TIME by TSan's own test-only barrier, which TSan
/// does not treat as synchronization. Without it the fixture missed its race on
/// about one run in twenty (26 of 500 bare runs on an idle host, exit 0 and no
/// stderr; 84 of 300 when the two writes were released at once). TSan checks
/// and updates an address's shadow cells without an atomic step, so two threads
/// that write a never-touched address at the same instant can each find it
/// empty and neither reports. Either fixed order is reported every time.
/// TSan's own race tests order their accesses the same way.
const RACE_C: &str = "#include <pthread.h>\n\
     void __tsan_testonly_barrier_init(unsigned long long *barrier, unsigned count);\n\
     void __tsan_testonly_barrier_wait(unsigned long long *barrier);\n\
     static unsigned long long g_order;\n\
     static int g_shared;\n\
     static void *worker(void *arg) {\n\
         (void)arg;\n\
         g_shared = 1;\n\
         __tsan_testonly_barrier_wait(&g_order);\n\
         return 0;\n\
     }\n\
     void run_race(void) {\n\
         pthread_t t;\n\
         __tsan_testonly_barrier_init(&g_order, 2);\n\
         pthread_create(&t, 0, worker, 0);\n\
         __tsan_testonly_barrier_wait(&g_order);\n\
         g_shared = 2;\n\
         pthread_join(t, 0);\n\
     }\n";

fn run_tsan_replay(work: &Path) -> TsanReplay {
    let replays = Replays {
        work_dir: work,
        source_root: None,
        lanes: Lanes {
            tsan: true,
            ..Lanes::default()
        },
        bounds: &ReplayBounds::new(None, Duration::MAX, None),
        status: &RunStatus::new(1, 1),
        start_until: None,
        target_memory: 0,
    };
    tsan::write_findings(work, &replays.run(&[]))
}

fn clang_has_tsan() -> bool {
    let Ok(probe_dir) = TestDir::try_new("tsan-probe") else {
        return false;
    };
    let probe = probe_dir.join("probe");
    let probe_log = probe.with_extension("log");
    let ok = Command::new("clang")
        .args(["-fsanitize=thread", "-pthread", "-x", "c", "-", "-o"])
        .arg(&probe)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.take().unwrap().write_all(
                format!("{RACE_C}int main(void){{run_race();return 0;}}\n").as_bytes(),
            )?;
            child.wait()
        })
        .map(|status| status.success())
        .unwrap_or(false);
    // Compiling and running a single-threaded binary is not enough. Some hosts'
    // high-entropy ASLR lets that probe exit but makes the runtime hang as soon
    // as instrumented threads touch shared state. Require the canonical race to
    // produce an actual report, with a short wall-clock bound.
    ok && tsan_probe_reports_race(&probe, &probe_log)
}

fn tsan_probe_reports_race(probe: &Path, log: &Path) -> bool {
    let Ok(stderr) = std::fs::File::create(log) else {
        return false;
    };
    let Ok(mut child) = Command::new(probe)
        .env("TSAN_OPTIONS", "halt_on_error=1:exitcode=86")
        .stdout(std::process::Stdio::null())
        .stderr(stderr)
        .spawn()
    else {
        return false;
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    let exited = loop {
        match child.try_wait() {
            Ok(Some(_)) => break true,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };
    if !exited {
        return false;
    }
    let Ok(file) = std::fs::File::open(log) else {
        return false;
    };
    let mut output = Vec::new();
    use std::io::Read;
    let _ = file.take(1024 * 1024).read_to_end(&mut output);
    String::from_utf8_lossy(&output).contains("data race")
}

fn tsan_fixture_report(binary: &Path, input: &Path, log: &Path) -> Option<String> {
    let stderr = std::fs::File::create(log).ok()?;
    let mut child = Command::new(binary)
        .arg(input)
        .env("TSAN_OPTIONS", "halt_on_error=1:exitcode=86")
        .stdout(std::process::Stdio::null())
        .stderr(stderr)
        .spawn()
        .ok()?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    std::fs::read_to_string(log).ok()
}

/// A replay that runs the fixture once must see its race, so the fixture has to
/// report on every run. Forty runs fail about seven times in eight when a single
/// run misses one time in twenty, as the unordered writes did.
#[test]
fn the_fixture_race_is_reported_on_every_run() {
    if !clang_has_tsan() {
        eprintln!("skip: clang has no working ThreadSanitizer");
        return;
    }
    let tmp = TestDir::new("tsan-every-run");
    let source = tmp.join("race_main.c");
    std::fs::write(
        &source,
        format!("{RACE_C}int main(void){{run_race();return 0;}}\n"),
    )
    .unwrap();
    let binary = tmp.join("race_main");
    let built = Command::new("clang")
        .args(["-O0", "-g", "-fsanitize=thread", "-pthread", "-o"])
        .arg(&binary)
        .arg(&source)
        .status()
        .unwrap();
    assert!(
        built.success(),
        "the fixture did not build after the preflight did"
    );
    let log = tmp.join("run.log");
    for run in 1..=40 {
        let Some(report) = tsan_fixture_report(&binary, &source, &log) else {
            eprintln!("skip: ThreadSanitizer stopped completing runs (run {run})");
            let _ = std::fs::remove_dir_all(&tmp);
            return;
        };
        assert!(
            report.contains("data race"),
            "run {run} of the fixture reported no race:\n{report}"
        );
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn tsan_replay_writes_bhf556_for_target_source_data_race() {
    if !clang_has_tsan() {
        eprintln!("skip: clang has no working ThreadSanitizer");
        return;
    }

    let tmp_guard = TestDir::new("tsan-e2e");
    let tmp = tmp_guard.join("tmp");
    let work = tmp.join("work");
    let hdir = work.join("harnesses").join("H-C0001");
    let queue = work.join("corpus").join("H-C0001").join("queue");
    let target_dir = work.join("target");
    for d in [&hdir, &queue, &target_dir] {
        std::fs::create_dir_all(d).unwrap();
    }

    // The race lives in a SEPARATE target source, so its frame is not under the
    // harness dir (which the finding filter treats as bhf scaffolding).
    let race_c = target_dir.join("race.c");
    std::fs::write(&race_c, RACE_C).unwrap();

    // Only a harness that was built is replayed.
    std::fs::write(hdir.join("main"), "").unwrap();
    // The harness "driver" (analog of bhf's generated main.c) just invokes the
    // target; the bhf driver passes the replayed input as argv[1], which this
    // fixture ignores — the race is unconditional.
    std::fs::write(
        hdir.join("main.c"),
        "extern void run_race(void);\n\
         int main(int argc, char **argv) {\n\
             (void)argc;\n\
             (void)argv;\n\
             run_race();\n\
             return 0;\n\
         }\n",
    )
    .unwrap();

    // A minimal Makefile exposing the `tsan` target the replay invokes.
    std::fs::write(
        hdir.join("Makefile"),
        format!(
            "tsan: main_tsan\n\
             main_tsan: main.c\n\
             \tclang -O0 -g -fsanitize=thread -pthread -o main_tsan main.c {race}\n",
            race = race_c.display()
        ),
    )
    .unwrap();

    // Any corpus input drives the (unconditional) race.
    std::fs::write(queue.join("seed"), b"anything").unwrap();

    let replay = run_tsan_replay(&work);
    let written = replay.findings;
    if written == 0 {
        let binary = hdir.join("main_tsan");
        assert!(
            binary.is_file(),
            "the TSan fixture did not build even though the compiler preflight passed"
        );
        // `unmeasured` counts inputs whose TSan run never completed — it timed
        // out or failed to spawn, after retries. That is not "replayed and found
        // no race", it is "never examined", and asserting a finding against it
        // asserts on evidence that does not exist. The runtime really does hang:
        // the preflight's own comment describes it, and a probe binary that
        // exits instantly can stop completing minutes later on the same host,
        // which is exactly how this test failed on CI while a postflight run
        // still reported the race.
        if replay.unmeasured > 0 {
            eprintln!(
                "skip: ThreadSanitizer never completed a replay run \
                 ({} input(s) unmeasured after retries)",
                replay.unmeasured
            );
            let _ = std::fs::remove_dir_all(&tmp);
            return;
        }
        // `unattributed` counts the other way a replay can produce no finding
        // without the harness being race-free: TSan DID report a race, the run DID
        // complete, and no frame carried a `file:line` so bhf could not say where
        // it was. bhf cannot write a located BHF-556 from an unsymbolized report,
        // so on such a host this is an environment limitation like the two skips
        // above — but it is reported, never silent, because the race is real.
        if replay.unattributed > 0 {
            eprintln!(
                "skip: ThreadSanitizer reported {} data race(s) with no symbolized \
                 frame (no usable llvm-symbolizer on this host); bhf counted them as \
                 unattributed rather than reporting the harness clean",
                replay.unattributed
            );
            let _ = std::fs::remove_dir_all(&tmp);
            return;
        }
        let postflight =
            tsan_fixture_report(&binary, &queue.join("seed"), &tmp.join("postflight.log"))
                .unwrap_or_default();
        if !postflight.contains("data race") {
            eprintln!("skip: ThreadSanitizer became unavailable after its preflight: {postflight}");
            let _ = std::fs::remove_dir_all(&tmp);
            return;
        }
        assert!(
            postflight.contains(&race_c.to_string_lossy().into_owned()),
            "TSan emitted a race without a symbolized target frame:\n{postflight}"
        );
        // Every known not-a-finding path is excluded and the race still reproduces
        // out of band. Carry the postflight into the failure so a CI-only
        // occurrence is diagnosable from the log alone — the absence of exactly
        // this is why the 2026-09-14 failure could not be root-caused.
        panic!(
            "replay found no race, yet none of the not-measured paths explain it \
             (unmeasured={}, unattributed={}) and a postflight run reproduced it \
             with a symbolized target frame. TSan output was:\n{postflight}",
            replay.unmeasured, replay.unattributed
        );
    }
    assert_eq!(
        written, 1,
        "expected exactly one BHF-556 data-race finding, got {written} \
         ({} unmeasured, {} unattributed)",
        replay.unmeasured, replay.unattributed
    );
    assert_eq!(
        replay.rechecked, 0,
        "the first run showed the race, so no input needed a re-run: {replay:?}"
    );

    let finding = work
        .join("results")
        .join("findings")
        .join("F-TSAN-0000")
        .join("finding.json");
    let json = std::fs::read_to_string(&finding)
        .unwrap_or_else(|e| panic!("finding.json missing at {}: {e}", finding.display()));
    assert!(
        json.contains("BHF-556"),
        "finding must carry BHF-556:\n{json}"
    );
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["finding_kind"], "runtime");
    assert!(
        json.contains("CWE-362"),
        "finding must carry CWE-362:\n{json}"
    );
    assert!(
        json.contains("race.c"),
        "faulting frame should be the target race.c source:\n{json}"
    );
    assert!(
        !Path::new(&finding)
            .parent()
            .unwrap()
            .join("..")
            .join("F-TSAN-0001")
            .exists(),
        "the two racing writes at one site must collapse to a single finding"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

/// The replay's re-run of a clean input, against a real TSan build. The first
/// run of this fixture returns before it starts the racing thread, which is how
/// a run TSan misses looks to the replay: exit 0, no report. The re-run must
/// still find the race, and the summary must say the re-run found it.
#[test]
fn a_race_tsan_misses_on_the_first_run_is_found_by_the_rerun() {
    if !clang_has_tsan() {
        eprintln!("skip: clang has no working ThreadSanitizer");
        return;
    }
    let tmp_guard = TestDir::new("tsan-rerun");
    let tmp = tmp_guard.join("tmp");
    let work = tmp.join("work");
    let hdir = work.join("harnesses").join("H-C0001");
    let queue = work.join("corpus").join("H-C0001").join("queue");
    let target_dir = work.join("target");
    for d in [&hdir, &queue, &target_dir] {
        std::fs::create_dir_all(d).unwrap();
    }
    let race_c = target_dir.join("race.c");
    std::fs::write(&race_c, RACE_C).unwrap();
    std::fs::write(hdir.join("main"), "").unwrap();
    let marker = tmp.join("ran-once");
    std::fs::write(
        hdir.join("main.c"),
        format!(
            "#include <stdio.h>\n\
             extern void run_race(void);\n\
             int main(void) {{\n\
                 FILE *seen = fopen(\"{marker}\", \"r\");\n\
                 if (!seen) {{\n\
                     FILE *mark = fopen(\"{marker}\", \"w\");\n\
                     if (mark) fclose(mark);\n\
                     return 0;\n\
                 }}\n\
                 fclose(seen);\n\
                 run_race();\n\
                 return 0;\n\
             }}\n",
            marker = marker.display()
        ),
    )
    .unwrap();
    std::fs::write(
        hdir.join("Makefile"),
        format!(
            "tsan: main_tsan\n\
             main_tsan: main.c\n\
             \tclang -O0 -g -fsanitize=thread -pthread -o main_tsan main.c {race}\n",
            race = race_c.display()
        ),
    )
    .unwrap();
    std::fs::write(queue.join("seed"), b"anything").unwrap();

    let replay = run_tsan_replay(&work);
    if replay.unmeasured > 0 {
        eprintln!("skip: ThreadSanitizer never completed a replay run: {replay:?}");
        let _ = std::fs::remove_dir_all(&tmp);
        return;
    }
    assert!(
        marker.is_file(),
        "the fixture's first run did not run: {replay:?}"
    );
    assert_eq!(replay.rechecked, 1, "{replay:?}");
    assert_eq!(replay.found_on_recheck, 1, "{replay:?}");
    assert_eq!(replay.findings, 1, "{replay:?}");
    let finding = std::fs::read_to_string(
        work.join("results")
            .join("findings")
            .join("F-TSAN-0000")
            .join("finding.json"),
    )
    .unwrap();
    assert!(finding.contains("race.c"), "{finding}");
    let _ = std::fs::remove_dir_all(&tmp);
}
