// SPDX-License-Identifier: Apache-2.0
//
// M3.11 native PHP lane: the `php_lane` fixture is discovered, built into a framed
// `php` launcher (pcov coverage), fuzzed by the builtin engine, and the planted
// divide-by-zero surfaces as a CWE-369 finding. The end-to-end portion skips cleanly
// when no `php` is installed (the GNAT-less rule).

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
        .join("../../tests/fixtures/php_lane")
        .canonicalize()
        .expect("canonicalize php_lane fixture")
}

/// The `bhf` binary cargo built for these tests (`bhf.exe` on Windows).
fn bhf_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_bhf"))
}

fn have_php() -> bool {
    let present = {
        Command::new("php")
            .arg("-r")
            .arg("echo 1;")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    };
    support::require_tool(present, "php")
}

#[test]
fn discovers_php_functions() {
    let candidates = discover(&fixture()).expect("discover php_lane fixture");
    let names: Vec<&str> = candidates.iter().map(|c| c.name.as_str()).collect();
    assert!(
        candidates.iter().all(|c| c.lang == Lang::Php),
        "every candidate is Lang::Php: {names:?}"
    );
    assert!(
        names.contains(&"Demo\\Parser::parse_record"),
        "namespaced static method discovered: {names:?}"
    );
    let p = candidates
        .iter()
        .find(|c| c.name == "Demo\\Parser::parse_record")
        .expect("parse_record discovered");
    assert!(
        p.harness_id.starts_with("H-W"),
        "PHP id prefix H-W: {}",
        p.harness_id
    );
}

#[test]
fn auto_builds_fuzzes_and_finds_divide_by_zero_cwe369() {
    if !have_php() {
        eprintln!("skipping: no php on PATH (GNAT-less rule)");
        return;
    }
    let src = TestDir::new("phplane_it");
    std::fs::copy(fixture().join("parser.php"), src.join("parser.php")).unwrap();
    let work_guard = TestDir::new("phplane_w");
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

/// The configuration of Fedora and RHEL names extensions without `.so`, and PHP
/// tries the name as a file first. The shim gave it a library that was not
/// there, and PHP died before the target in every process, also in the one an
/// input is run again in.
#[cfg(target_os = "linux")]
#[test]
fn a_php_that_names_its_extensions_without_a_suffix_is_fuzzed() {
    if !have_php() {
        eprintln!("skipping: no php on PATH (GNAT-less rule)");
        return;
    }
    let root = TestDir::new("phplane_extension");
    let (src, ini) = (root.join("src"), root.join("ini"));
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&ini).unwrap();
    std::fs::copy(fixture().join("parser.php"), src.join("parser.php")).unwrap();
    std::fs::write(ini.join("99-probe.ini"), "extension=bhf_probe\n").unwrap();
    let work = root.join("work");
    let out = Command::new(bhf_bin())
        .args(["auto", "--per-target-time", "10", "--work-dir"])
        .arg(&work)
        .arg(&src)
        // The directory PHP was built with, and this one.
        .env("PHP_INI_SCAN_DIR", format!(":{}", ini.display()))
        .output()
        .expect("run bhf auto");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let doc = results_doc(&work);
    assert!(has_cwe(&doc, 369), "{stderr}");
    let mut findings = doc["findings"].as_array().into_iter().flatten();
    assert!(findings.all(|f| f["rule"]["id"] != "BHF-210"), "{doc:#}");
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

/// The agent's map is the lines pcov reports as run, one block a line by the
/// hash the lanes share: a line that did not run (pcov's -1) is none, a count
/// stays at 255, a file outside the traced prefix gives nothing, and each line
/// is listed as covered once. The process runs one input, so its lines join
/// the list that was there.
#[test]
fn the_coverage_agent_folds_the_lines_pcov_reports() {
    if !have_php() {
        eprintln!("skipping: no php");
        return;
    }
    let dir = TestDir::new("php-coverage-agent");
    let root = dir.path();
    // What pcov collects after an input: file => line => hits.
    let fold = serde_json::json!({
        "/t/in/target.php": {"3": 1, "4": -1, "5": 2, "300": 1, "9": 0},
        "/t/vendor/dep.php": {"3": 1, "8": 4},
        "/t/in/other.php": {"3": 1},
    });
    let later = serde_json::json!({"/t/in/target.php": {"4": 1}});
    let mut folds = vec![fold; 300];
    folds.push(later);
    let folds_path = root.join("folds.json");
    std::fs::write(&folds_path, serde_json::to_vec(&folds).unwrap()).unwrap();
    let harness = root.join("harness.php");
    std::fs::write(
        &harness,
        "<?php\n\
         return function (string $data): void {\n\
         \x20   $folds = json_decode(file_get_contents(getenv('BHF_TEST_FOLDS')), true);\n\
         \x20   foreach ($folds as $fold) {\n\
         \x20       bhf_fold_lines($fold);\n\
         \x20   }\n\
         };\n",
    )
    .unwrap();
    let input = root.join("input.bin");
    std::fs::write(&input, b"x").unwrap();
    let map = root.join("coverage.shm");
    let covered = root.join("covered-lines.txt");
    std::fs::write(&covered, "/elsewhere/earlier.php:7").unwrap();

    let output = Command::new("php")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../php_runtime/bhf_driver.php"))
        .arg(&input)
        .env("BHF_HARNESS", &harness)
        .env("BHF_TEST_FOLDS", &folds_path)
        .env("BHF_TRACE_PREFIX", "/t/in")
        .env("BHF_COV_SHM", &map)
        .env("BHF_COVERED_LINES", &covered)
        .env_remove("BHF_FRAMED")
        .output()
        .expect("run the PHP driver");
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let mut expected = vec![0u8; 1 << 16];
    let mut bump = |file: &str, line: u32, times: usize| {
        let index = support::line_block_fnv32(file, line);
        for _ in 0..times {
            expected[index] = expected[index].saturating_add(1);
        }
    };
    bump("/t/in/target.php", 3, 300);
    bump("/t/in/target.php", 5, 300);
    bump("/t/in/target.php", 300, 300);
    bump("/t/in/other.php", 3, 300);
    bump("/t/in/target.php", 4, 1);
    assert_eq!(expected.iter().copied().max(), Some(255));
    assert_eq!(
        support::map_differences(&std::fs::read(&map).unwrap(), &expected),
        Vec::new()
    );
    assert_eq!(
        support::covered_lines(&covered)
            .into_iter()
            .collect::<Vec<_>>(),
        [
            "/elsewhere/earlier.php:7",
            "/t/in/other.php:3",
            "/t/in/target.php:3",
            "/t/in/target.php:300",
            "/t/in/target.php:4",
            "/t/in/target.php:5",
        ]
    );
}
