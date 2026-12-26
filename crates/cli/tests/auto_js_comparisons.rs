// SPDX-License-Identifier: Apache-2.0

//! `bhf auto` on a JavaScript target whose values only its comparisons tell of.

#![cfg(unix)]

use std::process::Command;

mod support;

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

/// A magic, a keyword and a number, each behind the one before it and none of them
/// in the source as it is.
const GATES: &str = "\
'use strict';
const MAGIC = Buffer.from([0xdc, 0x13, 0x07, 0x18].map((n) => n ^ 0x55));
const KINDS = ['mjhiuxbz', 'tobqtipu'].map((word) =>
  [...word].map((c) => String.fromCharCode(c.charCodeAt(0) - 1)).join(''));
const SIZE = 7919 * 61297 + 11;

function parseFrame(data) {
  if (!data.subarray(0, 4).equals(MAGIC)) return 0;
  switch (data.toString('latin1', 4, 12)) {
    case KINDS[0]:
      return 1;
    case KINDS[1]:
      if (data.length < 16) return 2;
      if (data.readUInt32BE(12) === SIZE) throw new Error('the frame is open');
      return 3;
    default:
      return 4;
  }
}

module.exports = { parseFrame };
";

#[test]
fn auto_finds_the_values_a_target_compares_its_input_with() {
    let node = Command::new("node").arg("--version").output().is_ok();
    if !support::require_tool(node, "node") {
        eprintln!("skipping: no node on PATH");
        return;
    }
    let source = TestDir::new("js-gates");
    std::fs::write(source.join("gates.js"), GATES).unwrap();
    let scratch = TestDir::new("js-gates-work");
    let work = scratch.join("work");
    let out = Command::new(env!("CARGO_BIN_EXE_bhf"))
        .args([
            "auto",
            "--single-pass",
            "--per-target-time",
            "10",
            "--work-dir",
        ])
        .args([&work, &source.to_path_buf()])
        .output()
        .expect("run bhf auto");
    let findings = std::fs::read_to_string(work.join("results/findings.json"));
    assert!(
        findings.is_ok_and(|findings| findings.contains("Error: the frame is open")),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
