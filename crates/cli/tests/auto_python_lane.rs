// SPDX-License-Identifier: Apache-2.0
//
// M3.1 native Python lane: the `python_lane` fixture is discovered + ranked by
// `bhf auto`, built into a framed CPython launcher, fuzzed by the builtin
// engine, and the planted uncontrolled-recursion bug surfaces as a CWE-674
// finding. The end-to-end portion skips cleanly when no `python3` is installed
// (the GNAT-less rule).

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
        .join("../../tests/fixtures/python_lane")
        .canonicalize()
        .expect("canonicalize python_lane fixture")
}

/// The `bhf` binary cargo built for these tests (`bhf.exe` on Windows).
fn bhf_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_bhf"))
}

fn have_python() -> bool {
    // As the lane looks for one: `python3`, else `python` (Windows' name).
    let present = ["python3", "python"].iter().any(|python| {
        Command::new(python)
            .arg("--version")
            .output()
            .is_ok_and(|output| {
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout)
                        .trim_start()
                        .starts_with("Python 3")
            })
    });
    support::require_tool(present, "python")
}

#[test]
fn discovers_and_ranks_python_targets() {
    let candidates = discover(&fixture()).expect("discover python_lane fixture");
    let names: Vec<&str> = candidates.iter().map(|c| c.name.as_str()).collect();

    assert!(
        candidates.iter().all(|c| c.lang == Lang::Python),
        "every candidate from the Python fixture is tagged Lang::Python: {names:?}"
    );
    assert!(
        names.contains(&"parse_record"),
        "public byte-channel entry `parse_record` discovered: {names:?}"
    );
    assert!(
        !names.contains(&"_walk"),
        "private helper `_walk` must be dropped by the ranker: {names:?}"
    );

    let parse = candidates
        .iter()
        .find(|c| c.name == "parse_record")
        .expect("parse_record discovered");
    assert!(
        parse.harness_id.starts_with("H-P"),
        "Python harness id prefix is H-P: {}",
        parse.harness_id
    );
}

#[test]
fn auto_builds_fuzzes_and_finds_recursion_cwe674() {
    if !have_python() {
        eprintln!("skipping: no python3 on PATH (GNAT-less rule)");
        return;
    }
    // Run from a temp copy OUTSIDE the repo so project-root detection doesn't
    // escape upward into the workspace.
    let src = TestDir::new("pylane_it");
    std::fs::copy(
        fixture().join("recordparser.py"),
        src.join("recordparser.py"),
    )
    .unwrap();
    let work_guard = TestDir::new("pylane_itwork");
    let work = work_guard.join("work");

    let out = Command::new(bhf_bin())
        .args([
            "auto",
            "--per-target-time",
            "10",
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
        has_cwe(&doc, 674),
        "expected a CWE-674 uncontrolled-recursion finding in results/findings.json:\n{doc:#}"
    );
    assert!(
        doc.to_string().contains("parse_record"),
        "the finding should point at parse_record:\n{doc:#}"
    );
    let _ = std::fs::remove_dir_all(&src);
    let _ = std::fs::remove_dir_all(&work);
}

/// #286: an instance method whose class takes constructor arguments is
/// fuzzed: `Parser(limit)` is built from a decoded `int`, and the
/// out-of-range index the limit reaches is found. Such a method was skipped
/// ("only no-arg-constructible receivers").
#[test]
fn auto_builds_a_receiver_from_its_init_arguments_and_finds_the_bug() {
    if !have_python() {
        eprintln!("skipping: no python3 on PATH (GNAT-less rule)");
        return;
    }
    let src = TestDir::new("pylane_ctor");
    std::fs::write(
        src.join("fieldparser.py"),
        "class Parser:\n\
         \x20   def __init__(self, limit: int):\n\
         \x20       self.limit = limit\n\
         \n\
         \x20   def parse(self, data: bytes):\n\
         \x20       fields = data.split(b\",\")\n\
         \x20       if self.limit >= 16:\n\
         \x20           return fields[0]\n\
         \x20       return fields[self.limit]\n",
    )
    .unwrap();
    let work_guard = TestDir::new("pylane_ctorwork");
    let work = work_guard.join("work");
    let out = Command::new(bhf_bin())
        .args([
            "auto",
            "--target",
            "Parser.parse",
            "--per-target-time",
            "10",
        ])
        .args(["--work-dir", work.to_str().unwrap(), src.to_str().unwrap()])
        .output()
        .expect("run bhf auto");
    let log = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{log}");
    assert!(log.contains("1 built+fuzzed"), "{log}");
    let harness = std::fs::read_dir(work.join("harnesses"))
        .unwrap()
        .map(|entry| entry.unwrap().path().join("bhfgen/harness.py"))
        .find(|path| path.exists())
        .unwrap_or_else(|| panic!("no generated harness:\n{log}"));
    let harness = std::fs::read_to_string(harness).unwrap();
    assert!(harness.contains("_recv = _t.Parser(r0)"), "{harness}");
    let doc = results_doc(&work);
    assert!(
        has_cwe(&doc, 125) && doc.to_string().contains("Parser.parse"),
        "expected an out-of-bounds read in Parser.parse:\n{doc:#}\n{log}"
    );
}

/// A magic, a keyword and a number, each behind the one before it and none of them
/// in the source as it is: only what the target compares tells of them.
#[test]
fn auto_finds_the_values_a_target_compares_its_input_with() {
    if !have_python() {
        eprintln!("skipping: no python3 on PATH");
        return;
    }
    let src = TestDir::new("pylane_gates");
    std::fs::write(
        src.join("gates.py"),
        "\
import struct

MAGIC = bytes(n ^ 0x55 for n in (0xDC, 0x13, 0x07, 0x18))
KINDS = {''.join(chr(ord(c) - 1) for c in word) for word in ('mjhiuxbz', 'tobqtipu')}
SIZE = 7919 * 61297 + 11


def open_frame(data: bytes) -> int:
    if data[:4] != MAGIC:
        raise ValueError('no frame')
    if data[4:12].decode('latin-1') not in KINDS:
        return 1
    if len(data) < 16:
        return 2
    size, = struct.unpack('>I', data[12:16])
    if size == SIZE:
        raise RuntimeError('the frame is open')
    return 3
",
    )
    .unwrap();
    let work_guard = TestDir::new("pylane_gateswork");
    let work = work_guard.join("work");
    let out = Command::new(bhf_bin())
        .args([
            "auto",
            "--single-pass",
            "--per-target-time",
            "10",
            "--work-dir",
            work.to_str().unwrap(),
            src.to_str().unwrap(),
        ])
        .output()
        .expect("run bhf auto");
    let findings = std::fs::read_to_string(work.join("results/findings.json"));
    assert!(
        findings.is_ok_and(|findings| findings.contains("RuntimeError: the frame is open")),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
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

/// The interpreter the lane would use: `python3`, else `python`.
fn python_command() -> &'static str {
    let works = |python: &str| {
        Command::new(python)
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success())
    };
    if works("python3") {
        "python3"
    } else {
        "python"
    }
}

/// What the coverage agent is checked against: the lines of the traced files
/// in the order they ran, taken by a tracer of the test's own, and the edge map
/// those lines give by the hash the agent's header documents.
const COVERAGE_AGENT_CHECK: &str = r#"
import os, sys

runtime, root, backend = sys.argv[1], sys.argv[2], sys.argv[3]
traced = os.path.join(root, "traced")
sys.path.insert(0, runtime)
sys.path.insert(0, traced)
sys.path.insert(0, os.path.join(root, "untraced"))
import tgt

INPUTS = [bytearray([i, (i * 7) % 256, 3, 4, 5, i % 5]) * (1 + i % 4) for i in range(40)]
# One input long enough that its loop's edges pass 255 hits: a count stays there.
INPUTS.append(bytearray(range(256)) * 2)

MASK64 = 0xFFFFFFFFFFFFFFFF
PRIME = 0x100000001B3


def block_id(filename, lineno):
    h = 0xCBF29CE484222325
    for byte in bytearray(filename.encode("utf-8")):
        h = ((h ^ byte) * PRIME) & MASK64
    h = ((h ^ (lineno & 0xFF)) * PRIME) & MASK64
    h = ((h ^ ((lineno >> 8) & 0xFF)) * PRIME) & MASK64
    return h & 0xFFFF


# The reference: every line of a traced file, in order, for each input.
expected = bytearray(1 << 16)
blocks_run = set()
lines_run = set()
prev = [0]


def reference(frame, event, arg):
    if event == "line":
        filename = frame.f_code.co_filename
        if filename.startswith(traced):
            block = block_id(filename, frame.f_lineno)
            index = (prev[0] ^ block) & 0xFFFF
            if expected[index] != 0xFF:
                expected[index] += 1
            prev[0] = block >> 1
            blocks_run.add(block)
            lines_run.add("{0}:{1}".format(filename, frame.f_lineno))
    return reference


for data in INPUTS:
    prev[0] = 0
    sys.settrace(reference)
    tgt.work(data)
    sys.settrace(None)

import bhf_cov

if backend == "settrace":
    bhf_cov._map = bhf_cov._open()
    bhf_cov._install_settrace(traced)
else:
    assert bhf_cov.install(traced)
for data in INPUTS:
    bhf_cov.begin_input()
    tgt.work(data)
# Code compiled from strings, each under a file name of its own: none is the
# target's, and the agent keeps nothing of them.
for generated in range(300):
    exec(compile("x = 1\ny = x + 1\n", "<generated {0}>".format(generated), "exec"), {})
sys.settrace(None)
kept = sorted(bhf_cov._file_blocks)
assert kept and all(name.startswith(traced) for name in kept), kept
bhf_cov.dump_covered_lines()

# The map as the agent's own mapping holds it: on Windows a read of the file
# need not show what a mapped view of it has written.
recorded = bytearray(bhf_cov._map[:])
with open(os.environ["BHF_COVERED_LINES"]) as fh:
    covered = set(fh.read().split("\n"))

edges = sum(1 for count in expected if count)
assert edges >= 8, edges
assert max(expected) == 0xFF, max(expected)
assert any(name.endswith("tgt.py:{0}".format(tgt.CALLED_BACK_LINE)) for name in lines_run), lines_run
if backend == "settrace":
    wrong = [i for i in range(1 << 16) if recorded[i] != expected[i]]
else:
    # The byte of each line, and one for each way of its three branches: the
    # `if`, the `elif` and the loop, which ends or goes on.
    wrong = [i for i in blocks_run if recorded[i] != 1]
    ways = sum(1 for count in recorded if count) - len(blocks_run)
    assert ways == 6, ways
assert not wrong, "map differs at {0}".format(wrong[:8])
# The process runs inputs of its own accord, not a campaign's (no BHF_FRAMED):
# its lines join the list that was there.
assert covered == lines_run | {"/elsewhere/earlier.py:7"}, (sorted(covered), sorted(lines_run))
print("edges={0} lines={1}".format(edges, len(lines_run)))
"#;

/// The agent's map and its covered-line list are those of the lines that ran,
/// with nothing from a file outside the traced prefix, and a traced function
/// still recorded when a file outside the prefix calls it. Under the line tracer
/// every interpreter has, each traced line is an edge from the line before it by
/// the documented hash, with a count that stays at 255. Under `sys.monitoring`,
/// where the interpreter has it, it is a byte of its own, and so is each way of a
/// branch.
#[test]
fn the_coverage_agent_records_the_documented_edges_of_the_lines_that_ran() {
    if !have_python() {
        eprintln!("skipping: no python3");
        return;
    }
    let dir = TestDir::new("python-coverage-agent");
    let root = dir.path();
    std::fs::create_dir_all(root.join("traced")).unwrap();
    std::fs::create_dir_all(root.join("untraced")).unwrap();
    std::fs::write(
        root.join("traced/tgt.py"),
        "import helper_other\n\
         \n\
         CALLED_BACK_LINE = 6\n\
         \n\
         def called_back(value):\n\
         \x20   return value + 1\n\
         \n\
         def work(data):\n\
         \x20   total = 0\n\
         \x20   for byte in data:\n\
         \x20       if byte % 3 == 0:\n\
         \x20           total += helper_other.twice(byte, called_back)\n\
         \x20       elif byte % 3 == 1:\n\
         \x20           total -= 1\n\
         \x20       else:\n\
         \x20           total ^= byte\n\
         \x20   return total\n",
    )
    .unwrap();
    std::fs::write(
        root.join("untraced/helper_other.py"),
        "def twice(value, then):\n\
         \x20   doubled = value * 2\n\
         \x20   return then(doubled)\n",
    )
    .unwrap();
    let script = root.join("check.py");
    std::fs::write(&script, COVERAGE_AGENT_CHECK).unwrap();
    let runtime = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../python_runtime")
        .canonicalize()
        .expect("canonicalize python_runtime");

    let python = python_command();
    let has_monitoring = Command::new(python)
        .args([
            "-c",
            "import sys; sys.exit(0 if hasattr(sys, 'monitoring') else 1)",
        ])
        .status()
        .is_ok_and(|status| status.success());
    let backends: &[&str] = if has_monitoring {
        &["settrace", "monitoring"]
    } else {
        &["settrace"]
    };
    for backend in backends {
        let map = root.join(format!("coverage-{backend}.shm"));
        let covered = root.join(format!("covered-{backend}.txt"));
        std::fs::write(&covered, "/elsewhere/earlier.py:7").unwrap();
        let output = Command::new(python)
            .arg(&script)
            .arg(&runtime)
            .arg(root)
            .arg(backend)
            .env("BHF_COV_SHM", &map)
            .env("BHF_COVERED_LINES", &covered)
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .env_remove("BHF_FRAMED")
            .output()
            .expect("run the coverage agent check");
        assert!(
            output.status.success(),
            "{backend}: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
