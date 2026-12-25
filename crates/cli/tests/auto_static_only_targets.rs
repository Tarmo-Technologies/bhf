// SPDX-License-Identifier: Apache-2.0

//! The targets of a sweep that are only analyzed statically share one scan of
//! their directory, and each reports the weaknesses of its own file.

use std::collections::BTreeSet;
use std::fs;

mod support;

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

/// Two files whose functions return a type of an SDK that is not there: bhf
/// cannot build a harness for any of the four.
const FILES: [(&str, &str); 2] = [
    (
        "window.cpp",
        "#include \"vendor_sdk.h\"\n\
         #include <cstring>\n\
         VendorString load_title(const char *name) {\n\
             char title[8];\n\
             strcpy(title, name);\n\
             return VendorString(title);\n\
         }\n\
         VendorString load_label(const char *name) {\n\
             char label[16];\n\
             strcpy(label, name);\n\
             return VendorString(label);\n\
         }\n\
         VendorString load_hint(const char *name) {\n\
             char hint[32];\n\
             strcpy(hint, name);\n\
             return VendorString(hint);\n\
         }\n",
    ),
    (
        "tool.cpp",
        "#include \"vendor_sdk.h\"\n\
         #include <cstdlib>\n\
         VendorString run_tool(const char *command) {\n\
             system(command);\n\
             return VendorString(command);\n\
         }\n",
    ),
];

#[test]
fn targets_that_are_only_analyzed_share_one_scan_of_their_directory() {
    if !support::libfuzzer_toolchain_available("static-only") {
        eprintln!("skipping: clang+libfuzzer toolchain unavailable");
        return;
    }
    let root = TestDir::new("auto-static-only");
    let src = root.join("src");
    fs::create_dir_all(&src).unwrap();
    for (name, source) in FILES {
        fs::write(src.join(name), source).unwrap();
    }
    let out = support::bhf_cargo_command()
        .current_dir(&*root)
        .env("BHF_PROFILE", "1")
        .args(["auto", "src", "--jobs", "2", "--per-target-time", "1"])
        .output()
        .expect("run bhf auto");
    let log = String::from_utf8_lossy(&out.stderr);
    let run: serde_json::Value = serde_json::from_slice(
        &fs::read(root.join("bhf_work/auto/run.json")).unwrap_or_else(|e| panic!("{e}\n{log}")),
    )
    .unwrap();
    let mut findings = BTreeSet::new();
    let mut counts: Vec<(&str, u64)> = Vec::new();
    for target in run["targets"].as_array().unwrap() {
        let outcome = &target["outcome"];
        assert_eq!(outcome["outcome"], "report_only", "{target}");
        let ids = outcome["finding_ids"].as_array().unwrap();
        findings.extend(ids.iter().map(|id| id.as_str().unwrap()));
        counts.push((
            target["name"].as_str().unwrap(),
            outcome["static_findings"].as_u64().unwrap(),
        ));
    }
    counts.sort_unstable();
    assert_eq!(
        counts,
        [
            ("load_hint", 3),
            ("load_label", 3),
            ("load_title", 3),
            ("run_tool", 1),
        ]
    );
    assert_eq!(findings.len(), 4, "{findings:?}");

    let (sweep, _) = log
        .split_once("auto:sweep_phase1")
        .unwrap_or_else(|| panic!("no timing of the sweep:\n{log}"));
    assert_eq!(sweep.matches("phaseA:per_file").count(), 1, "{sweep}");
}
