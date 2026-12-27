// SPDX-License-Identifier: Apache-2.0
//
// End-to-end memory-consumption replay: the replays of a run run a harness's corpus
// in fresh processes, measure each input's peak resident set (wait4 ru_maxrss), and
// write a BHF-558 finding for an input whose memory is far above baseline AND
// amplified vs its size. The fixture allocates+touches N MB where N is the first
// input byte, so a 4-byte "large" input balloons memory while a "small" one does not.
// Skips cleanly without clang. Peak resident memory is read from Linux's
// rusage, so this runs on Linux only.
#![cfg(target_os = "linux")]

use std::process::Command;
use std::time::Duration;

use cli::auto::memprofile;
use cli::auto::replays::{Lanes, Replays};
use cli::auto::run_status::RunStatus;
use cli::auto::sanitizer_replay::ReplayBounds;

mod support;

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

fn have_clang() -> bool {
    let present = { Command::new("clang").arg("--version").output().is_ok() };
    support::require_tool(present, "clang")
}

#[test]
fn mem_profile_flags_amplified_allocation_input() {
    if !have_clang() {
        eprintln!("skip: clang unavailable");
        return;
    }

    let tmp_guard = TestDir::new("mem-e2e");
    let tmp = tmp_guard.join("tmp");
    let work = tmp.join("work");
    let hdir = work.join("harnesses").join("H-C0001");
    let queue = work.join("corpus").join("H-C0001").join("queue");
    for d in [&hdir, &queue] {
        std::fs::create_dir_all(d).unwrap();
    }

    // The replay binary: reads argv[1] (the input file, as the bhf driver passes
    // it), takes the first byte as a megabyte count, and allocates+touches that many
    // MB so it shows up in the resident set. Capped so the test can't OOM the host.
    let src = hdir.join("alloc.c");
    std::fs::write(
        &src,
        "#include <stdlib.h>\n\
         #include <string.h>\n\
         #include <stdio.h>\n\
         int main(int argc, char **argv) {\n\
             if (argc < 2) return 0;\n\
             FILE *f = fopen(argv[1], \"rb\");\n\
             if (!f) return 0;\n\
             int c = fgetc(f);\n\
             fclose(f);\n\
             unsigned long mb = c > 0 ? (unsigned long)c : 1UL;\n\
             if (mb > 300) mb = 300;\n\
             size_t n = mb * 1024UL * 1024UL;\n\
             char *p = (char *)malloc(n);\n\
             if (p) { memset(p, 1, n); }\n\
             return p ? (int)p[0] : 0;\n\
         }\n",
    )
    .unwrap();
    let build = Command::new("clang")
        .args(["-O1", "-o"])
        .arg(hdir.join("main"))
        .arg(&src)
        .output()
        .expect("clang");
    assert!(
        build.status.success(),
        "fixture build failed:\n{}",
        String::from_utf8_lossy(&build.stderr)
    );

    // Corpus: a small input (1 MB) and a large one (200 MB) — the large is a 4-byte
    // input driving ~200 MB, hugely amplified.
    std::fs::write(queue.join("small"), [1u8, 0, 0, 0]).unwrap();
    std::fs::write(queue.join("large"), [200u8, 0, 0, 0]).unwrap();

    let replays = Replays {
        work_dir: &work,
        source_root: None,
        lanes: Lanes {
            memory: true,
            ..Lanes::default()
        },
        bounds: &ReplayBounds::new(None, Duration::MAX, None),
        status: &RunStatus::new(1, 1),
        start_until: None,
        target_memory: 0,
    };
    let written = memprofile::write_findings(&work, &replays.run(&[]));
    assert_eq!(
        written, 1,
        "expected exactly one BHF-558 uncontrolled-consumption finding, got {written}"
    );

    let finding = work
        .join("results")
        .join("findings")
        .join("F-MEM-0000")
        .join("finding.json");
    let json = std::fs::read_to_string(&finding)
        .unwrap_or_else(|e| panic!("finding.json missing at {}: {e}", finding.display()));
    assert!(
        json.contains("BHF-558"),
        "finding must carry BHF-558:\n{json}"
    );
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["finding_kind"], "runtime");
    assert!(
        json.contains("CWE-400"),
        "finding must carry CWE-400:\n{json}"
    );
    // The reproducer is the large input (first byte 200).
    let repro = work
        .join("results")
        .join("findings")
        .join("F-MEM-0000")
        .join("testcase.bin");
    assert_eq!(
        std::fs::read(&repro).ok().and_then(|b| b.first().copied()),
        Some(200u8),
        "reproducer should be the amplifying (large) input"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
