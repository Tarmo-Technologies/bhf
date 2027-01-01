// SPDX-License-Identifier: Apache-2.0
//
// M3.9 native Ruby lane: the `ruby_lane` fixture is discovered, built into a framed
// `ruby` launcher (TracePoint edge coverage), fuzzed by the builtin engine, and the
// planted divide-by-zero surfaces as a CWE-369 finding. The end-to-end portion skips
// cleanly when no `ruby` is installed (the GNAT-less rule).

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
        .join("../../tests/fixtures/ruby_lane")
        .canonicalize()
        .expect("canonicalize ruby_lane fixture")
}

/// The `bhf` binary cargo built for these tests (`bhf.exe` on Windows).
fn bhf_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_bhf"))
}

fn have_ruby() -> bool {
    let present = {
        Command::new("ruby")
            .arg("-e")
            .arg("1")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    };
    support::require_tool(present, "ruby")
}

#[test]
fn discovers_ruby_methods() {
    let candidates = discover(&fixture()).expect("discover ruby_lane fixture");
    let names: Vec<&str> = candidates.iter().map(|c| c.name.as_str()).collect();
    assert!(
        candidates.iter().all(|c| c.lang == Lang::Ruby),
        "every candidate is Lang::Ruby: {names:?}"
    );
    assert!(
        names.contains(&"RecordParser.parse_record"),
        "module self-method discovered with receiver qualification: {names:?}"
    );
    let p = candidates
        .iter()
        .find(|c| c.name == "RecordParser.parse_record")
        .expect("parse_record discovered");
    assert!(
        p.harness_id.starts_with("H-U"),
        "Ruby id prefix H-U: {}",
        p.harness_id
    );
}

#[test]
fn auto_builds_fuzzes_and_finds_divide_by_zero_cwe369() {
    if !have_ruby() {
        eprintln!("skipping: no ruby on PATH (GNAT-less rule)");
        return;
    }
    let src = TestDir::new("rubylane_it");
    std::fs::copy(
        fixture().join("record_parser.rb"),
        src.join("record_parser.rb"),
    )
    .unwrap();
    let work_guard = TestDir::new("rubylane_w");
    let work = work_guard.join("work");

    let out = Command::new(bhf_bin())
        .args([
            "auto",
            "--per-target-time",
            "20",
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

/// Ruby looks for a library in each directory of its load path, and takes the
/// first that has it. The shim faked the first file that was not there, so a
/// target that requires one was not entered, or ended where it does.
#[test]
fn a_target_that_requires_a_standard_library_is_fuzzed() {
    if !have_ruby() {
        eprintln!("skipping: no ruby on PATH (GNAT-less rule)");
        return;
    }
    let parser = std::fs::read_to_string(fixture().join("record_parser.rb")).unwrap();
    let signature = "  def self.parse_record(text)\n";
    assert!(parser.contains(signature));
    for (at, source) in [
        ("the start of the file", format!("require 'json'\n{parser}")),
        (
            "the target's first call",
            parser.replace(
                signature,
                &format!("{signature}    require 'json'\n    JSON.generate([])\n"),
            ),
        ),
    ] {
        let src = TestDir::new("rubylane_require");
        let file = src.join("record_parser.rb");
        std::fs::write(&file, source).unwrap();
        let work = src.join("work");
        let out = Command::new(bhf_bin())
            .args(["auto", "--per-target-time", "10", "--work-dir"])
            .arg(&work)
            .arg(&file)
            .output()
            .expect("run bhf auto");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(has_cwe(&results_doc(&work), 369), "at {at}: {stderr}");
    }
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

/// The harness the coverage agent is checked through: it runs the target, and
/// from its first call takes the target's line events with a `TracePoint` of
/// its own, which it writes out as the process ends.
#[cfg(unix)]
const AGENT_CHECK_HARNESS: &str = r##"
require File.join(ENV['BHF_TEST_ROOT'], 'traced', 'tgt.rb')
$reference_lines = []
$reference = nil

def bhf_run_one(data)
  if $reference.nil?
    traced = File.join(ENV['BHF_TEST_ROOT'], 'traced')
    $reference = TracePoint.new(:line) do |tp|
      $reference_lines << "#{tp.path}\t#{tp.lineno}" if tp.path.start_with?(traced)
    end
    $reference.enable
  end
  total = Tgt.work(data)
  # Evaluated strings, each under a name of its own: none is the target's.
  300.times { |n| eval("x = 1\ny = x + 1", binding, "(generated #{n})", 1) }
  total
end

at_exit do
  File.write(ENV['BHF_TEST_LINES'], $reference_lines.join("\n"))
  traced = File.join(ENV['BHF_TEST_ROOT'], 'traced')
  File.write(ENV['BHF_TEST_KEPT'], $cov_files.keys.reject { |path| path.start_with?(traced) }.join("\n"))
end
"##;

/// The agent's map and its covered-line list are those of the lines that ran:
/// each traced line an edge from the line before it by the hash the lanes
/// share, nothing from a file outside the traced prefix, and a traced method
/// still recorded when a file outside the prefix calls it. The process runs one
/// input, so its lines join the list that was there.
///
/// On Unix: the check holds the agent's file names to the ones the test
/// wrote, and on Windows Ruby spells a required file's path its own way
/// (forward slashes, long names).
#[cfg(unix)]
#[test]
fn the_coverage_agent_records_the_edges_of_the_lines_that_ran() {
    if !have_ruby() {
        eprintln!("skipping: no ruby");
        return;
    }
    let dir = TestDir::new("ruby-coverage-agent");
    let root = dir.path();
    std::fs::create_dir_all(root.join("traced")).unwrap();
    std::fs::create_dir_all(root.join("untraced")).unwrap();
    std::fs::write(
        root.join("traced/tgt.rb"),
        "require File.join(ENV['BHF_TEST_ROOT'], 'untraced', 'helper_other.rb')\n\
         \n\
         module Tgt\n\
         \x20 def self.called_back(value)\n\
         \x20   value + 1\n\
         \x20 end\n\
         \n\
         \x20 def self.work(data)\n\
         \x20   total = 0\n\
         \x20   data.each_byte do |byte|\n\
         \x20     if byte % 3 == 0\n\
         \x20       total += HelperOther.twice(byte) { |value| called_back(value) }\n\
         \x20     elsif byte % 3 == 1\n\
         \x20       total -= 1\n\
         \x20     else\n\
         \x20       total ^= byte\n\
         \x20     end\n\
         \x20   end\n\
         \x20   total\n\
         \x20 end\n\
         end\n",
    )
    .unwrap();
    std::fs::write(
        root.join("untraced/helper_other.rb"),
        "module HelperOther\n\
         \x20 def self.twice(value)\n\
         \x20   doubled = value * 2\n\
         \x20   yield doubled\n\
         \x20 end\n\
         end\n",
    )
    .unwrap();
    let harness = root.join("harness.rb");
    std::fs::write(&harness, AGENT_CHECK_HARNESS).unwrap();
    let input = root.join("input.bin");
    std::fs::write(
        &input,
        (0..600u32).map(|i| (i % 251) as u8).collect::<Vec<_>>(),
    )
    .unwrap();
    let map = root.join("coverage.shm");
    let covered = root.join("covered-lines.txt");
    std::fs::write(&covered, "/elsewhere/earlier.rb:7").unwrap();
    let reference = root.join("reference-lines.txt");

    let output = Command::new("ruby")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ruby_runtime/bhf_driver.rb"))
        .arg(&input)
        .env("BHF_HARNESS", &harness)
        .env("BHF_TEST_ROOT", root)
        .env("BHF_TEST_LINES", &reference)
        .env("BHF_TEST_KEPT", root.join("kept-untraced.txt"))
        .env("BHF_TRACE_PREFIX", root.join("traced"))
        .env("BHF_COV_SHM", &map)
        .env("BHF_COVERED_LINES", &covered)
        .env_remove("BHF_FRAMED")
        .output()
        .expect("run the Ruby driver");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Only the traced files are kept: code evaluated under other names
    // leaves nothing behind, however many names there are.
    assert_eq!(
        std::fs::read_to_string(root.join("kept-untraced.txt")).unwrap(),
        "",
        "files kept that are not the target's"
    );
    let lines: Vec<(String, u32)> = std::fs::read_to_string(&reference)
        .unwrap()
        .lines()
        .map(|event| {
            let (path, line) = event.split_once('\t').expect("path and line");
            (path.to_owned(), line.parse().expect("a line number"))
        })
        .collect();
    let called_back = format!("{}:5", root.join("traced/tgt.rb").display());
    let mut expected = support::edge_map_of_lines(
        lines
            .iter()
            .map(|(path, line)| support::line_block_fnv32(path, *line)),
    );
    for hits in &mut expected {
        *hits = (*hits).min(1);
    }
    assert_eq!(
        support::map_differences(&std::fs::read(&map).unwrap(), &expected),
        Vec::new()
    );
    let mut expected_covered: std::collections::BTreeSet<String> = lines
        .iter()
        .map(|(path, line)| format!("{path}:{line}"))
        .collect();
    assert!(
        expected_covered.contains(&called_back),
        "{expected_covered:?}"
    );
    expected_covered.insert("/elsewhere/earlier.rb:7".to_owned());
    assert_eq!(support::covered_lines(&covered), expected_covered);
}
