// SPDX-License-Identifier: Apache-2.0
//
// M3.2 native Perl lane: the `perl_lane` fixture is discovered + ranked, built into
// a framed `perl -d:BhfCov` launcher, fuzzed by the builtin engine, and the
// planted divide-by-zero surfaces as a CWE-369 finding. The end-to-end portion
// skips cleanly when no `perl` is installed (the GNAT-less rule).

use std::path::{Path, PathBuf};
use std::process::Command;

use cli::auto::candidate::Lang;
use cli::auto::discovery::discover;

mod support;

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/perl_lane")
        .canonicalize()
        .expect("canonicalize perl_lane fixture")
}

/// The `bhf` binary cargo built for these tests (`bhf.exe` on Windows).
fn bhf_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_bhf"))
}

fn have_perl() -> bool {
    let present = {
        Command::new("perl")
            .arg("-e")
            .arg("1")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    };
    support::require_tool(present, "perl")
}

#[test]
fn discovers_and_ranks_perl_subs() {
    let candidates = discover(&fixture()).expect("discover perl_lane fixture");
    let names: Vec<&str> = candidates.iter().map(|c| c.name.as_str()).collect();
    assert!(
        candidates.iter().all(|c| c.lang == Lang::Perl),
        "every candidate is Lang::Perl: {names:?}"
    );
    assert!(
        names.contains(&"RecordParser::parse_record"),
        "public sub discovered with package qualification: {names:?}"
    );
    let p = candidates
        .iter()
        .find(|c| c.name == "RecordParser::parse_record")
        .expect("parse_record discovered");
    assert!(
        p.harness_id.starts_with("H-L"),
        "Perl id prefix H-L: {}",
        p.harness_id
    );
}

#[test]
fn auto_builds_fuzzes_and_finds_divide_by_zero_cwe369() {
    if !have_perl() {
        eprintln!("skipping: no perl on PATH (GNAT-less rule)");
        return;
    }
    let src = TestDir::new("perllane_it");
    std::fs::copy(
        fixture().join("RecordParser.pm"),
        src.join("RecordParser.pm"),
    )
    .unwrap();
    let work_guard = TestDir::new("perllane_w");
    let work = work_guard.join("work");

    let out = Command::new(bhf_bin())
        .args([
            "auto",
            "--per-target-time",
            "12",
            "--work-dir",
            work.to_str().unwrap(),
            src.to_str().unwrap(),
        ])
        .output()
        .expect("run bhf auto");
    assert!(
        out.status.success(),
        "bhf auto exited non-zero: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc = results_doc(&work);
    assert!(
        has_cwe(&doc, 369),
        "expected a CWE-369 arithmetic finding in results/findings.json:\n{doc:#}"
    );
    let _ = std::fs::remove_dir_all(&src);
    let _ = std::fs::remove_dir_all(&work);
}

fn results_doc(work: &std::path::Path) -> serde_json::Value {
    let bytes = std::fs::read(work.join("results/findings.json")).unwrap_or_default();
    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
}

fn has_cwe(doc: &serde_json::Value, cwe: u64) -> bool {
    doc["findings"].as_array().into_iter().flatten().any(|f| {
        f["cwe"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|c| c.as_u64() == Some(cwe))
    })
}

/// The coverage agent given line events itself, in place of the debugger hook
/// that gives it a statement's: what it writes to its map and to the
/// covered-line list.
fn run_agent_on_lines(
    events: &[(&str, u32)],
    prefix: &str,
    dir: &Path,
    framed: bool,
) -> (Vec<u8>, std::collections::BTreeSet<String>) {
    let runtime = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../perl_runtime");
    let sequence = dir.join("lines.txt");
    let listed: String = events
        .iter()
        .map(|(file, line)| format!("{file}\t{line}\n"))
        .collect();
    std::fs::write(&sequence, listed).unwrap();
    let map = dir.join("coverage.shm");
    let covered = dir.join("covered-lines.txt");
    let mut command = Command::new("perl");
    command
        .arg("-I")
        .arg(&runtime)
        .arg("-MDevel::BhfCov")
        .arg("-e")
        .arg(
            "Devel::BhfCov::begin_input(); \
             open(my $in, '<', $ARGV[0]) or die; \
             while (my $event = <$in>) { chomp $event; \
               my ($file, $line) = split /\\t/, $event; \
               Devel::BhfCov::record($file, $line); } \
             Devel::BhfCov::flush(); Devel::BhfCov::dump_covered_lines(); \
             print Devel::BhfCov::files_kept(), qq{\n};",
        )
        .arg(&sequence)
        .env("BHF_TRACE_PREFIX", prefix)
        .env("BHF_COV_SHM", &map)
        .env("BHF_COVERED_LINES", &covered)
        .env_remove("BHF_FRAMED");
    if framed {
        command.env("BHF_FRAMED", "1");
    }
    let output = command.output().expect("run the Perl coverage agent");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // Only the traced files are kept: a file outside the prefix leaves
    // nothing behind, however many of them there are.
    let traced: std::collections::BTreeSet<&str> = events
        .iter()
        .map(|(file, _)| *file)
        .filter(|file| file.starts_with(prefix))
        .collect();
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        traced.len().to_string(),
        "files kept"
    );
    (
        std::fs::read(&map).unwrap(),
        support::covered_lines(&covered),
    )
}

/// The agent's map is the edges of the lines it is given, by the hash its
/// lanes share: a line an edge from the line before it, a count that stays at
/// 255, nothing for a file outside the traced prefix, and each line listed as
/// covered once however often it runs.
#[test]
fn the_coverage_agent_records_the_edges_of_the_lines_it_is_given() {
    if !have_perl() {
        eprintln!("skipping: no perl");
        return;
    }
    let dir = TestDir::new("perl-coverage-agent");
    let (target, other, vendor) = ("/t/in/Target.pm", "/t/in/Other.pm", "/t/vendor/Dep.pm");
    let mut events = vec![
        (target, 3),
        (target, 4),
        (vendor, 9),
        (other, 300),
        (target, 4),
    ];
    // A loop of two lines, long enough that its edges pass 255.
    for _ in 0..300 {
        events.extend([(target, 7), (vendor, 2), (target, 8)]);
    }
    events.extend([(other, 300), (target, 3)]);
    // Evaluated strings: each a "file" of its own, none of them traced.
    let evals: Vec<String> = (0..500).map(|n| format!("(eval {n})")).collect();
    events.extend(evals.iter().map(|name| (name.as_str(), 1)));

    let (map, covered) = run_agent_on_lines(&events, "/t/in", dir.path(), false);

    let traced = events.iter().filter(|(file, _)| file.starts_with("/t/in"));
    let expected = support::edge_map_of_lines(
        traced
            .clone()
            .map(|(file, line)| support::line_block_fnv32(file, *line)),
    );
    assert_eq!(expected.iter().copied().max(), Some(255));
    assert_eq!(support::map_differences(&map, &expected), Vec::new());
    let expected_covered: std::collections::BTreeSet<String> = traced
        .map(|(file, line)| format!("{file}:{line}"))
        .collect();
    assert_eq!(covered, expected_covered);
}

/// A process that runs one input adds its lines to the covered-line list that
/// is there (it is the engine's re-run of a queue entry while the campaign's
/// own process keeps the list); the campaign's process writes its own.
#[test]
fn a_single_input_process_adds_to_the_covered_line_list() {
    if !have_perl() {
        eprintln!("skipping: no perl");
        return;
    }
    let dir = TestDir::new("perl-covered-lines");
    let listed = dir.path().join("covered-lines.txt");
    std::fs::write(&listed, "/t/in/Earlier.pm:7\n/t/in/Target.pm:3").unwrap();

    let (_, one_input) = run_agent_on_lines(&[("/t/in/Target.pm", 5)], "/t/in", dir.path(), false);
    assert_eq!(
        one_input.into_iter().collect::<Vec<_>>(),
        [
            "/t/in/Earlier.pm:7",
            "/t/in/Target.pm:3",
            "/t/in/Target.pm:5"
        ]
    );

    let (_, campaign) = run_agent_on_lines(&[("/t/in/Target.pm", 9)], "/t/in", dir.path(), true);
    assert_eq!(
        campaign.into_iter().collect::<Vec<_>>(),
        ["/t/in/Target.pm:9"]
    );
}
