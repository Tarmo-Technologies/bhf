// SPDX-License-Identifier: Apache-2.0

use serde_json::json;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

#[test]
fn binary_fuzz_refuses_unsupported_sandbox_modes_before_creating_results() {
    let root = temp_dir("unsupported-sandbox");
    let binary = root.join("unopened-target");
    let work = root.join("work");

    for command in [&["binary", "fuzz"][..], &["binary-fuzz"][..]] {
        for mode in ["auto", "firejail", "bubblewrap"] {
            let output = Command::new(bhf_bin())
                .args(command)
                .arg(&binary)
                .arg("--work-dir")
                .arg(&work)
                .args(["--sandbox", mode])
                .output()
                .expect("run bhf");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(2), "{stderr}");
            assert!(
                stderr.contains("binary fuzz does not support sandboxing"),
                "{stderr}"
            );
            assert!(!work.exists(), "{command:?} accepted sandbox mode {mode}");
        }
    }
}

/// A hook finds the case directory by the name it is given, also when the work
/// dir is named from where bhf is, and `bhf replay` and `bhf minimize` run the
/// target and the hooks again for what the hook found.
#[cfg(unix)]
#[test]
fn a_postcondition_finding_is_found_replayed_and_minimized() {
    let root = temp_dir("postcondition");
    write_executable(
        &root.join("target.sh"),
        "#!/bin/sh\ncase \"$(cat)\" in *LEAK*) echo out > \"$BHF_CASE_DIR/leaked\";; esac\n",
    );
    let bhf = |args: &[&str]| {
        Command::new(bhf_bin())
            .args(args)
            .current_dir(&*root)
            .output()
            .unwrap()
    };
    let hook = "if [ -e \"$BHF_CASE_DIR/leaked\" ] && [ -s \"$1\" ]; then echo leaked; exit 1; fi";
    let run = ["binary", "fuzz", "./target.sh", "--engine", "builtin"];
    let seed = ["--seed-input", "a LEAK here", "--iterations", "1"];
    let output = bhf(&[&run[..], &seed, &["--oracle-command", hook]].concat());
    assert_success(output);
    let dir = "bhf_work/results/findings/BF-0001";
    let finding = read_json(&root.join(dir).join("finding.json"));
    assert_eq!(finding["kind"], "binary_postcondition");
    assert_eq!(finding["postcondition"]["signature"], "leaked");

    let output = bhf(&["replay", dir, "--harness", "./target.sh"]);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(stdout.contains("MATCH"), "{stdout}");
    assert_success(output);
    assert_success(bhf(&["minimize", dir, "--harness", "./target.sh"]));
    let minimized = fs::read(root.join(dir).join("min_testcase.bin")).unwrap();
    assert_eq!(minimized, b"LEAK");
}

#[cfg(unix)]
#[test]
fn binary_fuzz_finds_replayable_stdin_and_file_crashes() {
    let root = temp_dir("stdin-file");
    let stdin_bin = root.join("crash-stdin.sh");
    write_executable(
        &stdin_bin,
        "#!/bin/sh\ninput=$(cat)\nif [ \"$input\" = \"CRASH\" ]; then echo binary-crash >&2; exit 42; fi\nexit 0\n",
    );
    let file_bin = root.join("crash-file.sh");
    write_executable(
        &file_bin,
        "#!/bin/sh\nif [ -n \"$1\" ] && grep -q CRASH \"$1\"; then echo file-crash >&2; exit 43; fi\nexit 0\n",
    );

    let work = root.join("work");
    assert_success(
        Command::new(bhf_bin())
            .args([
                "binary-fuzz",
                stdin_bin.to_str().unwrap(),
                "--work-dir",
                work.to_str().unwrap(),
                "--input-mode",
                "stdin",
                "--seed-input",
                "CRASH",
                "--env",
                "BHF_TEST_ENV=1",
                "--timeout-ms",
                "1000",
            ])
            .output()
            .unwrap(),
    );
    let stdin_finding_dir = work.join("results/findings/BF-0001");
    let stdin_finding = read_json(&stdin_finding_dir.join("finding.json"));
    assert_eq!(stdin_finding["kind"], "binary_crash");
    assert_eq!(stdin_finding["finding_kind"], "binary");
    assert_eq!(stdin_finding["input"]["mode"], "stdin");
    assert_eq!(stdin_finding["crash"]["exit_code"], 42);
    assert_eq!(stdin_finding["env"]["BHF_TEST_ENV"], "1");
    assert_eq!(
        stdin_finding["binary"]["sha256"].as_str().unwrap().len(),
        64
    );

    assert_success(
        Command::new(bhf_bin())
            .args([
                "replay",
                stdin_finding_dir.to_str().unwrap(),
                "--harness",
                stdin_bin.to_str().unwrap(),
            ])
            .output()
            .unwrap(),
    );
    assert_success(
        Command::new(bhf_bin())
            .args([
                "minimize",
                stdin_finding_dir.to_str().unwrap(),
                "--harness",
                stdin_bin.to_str().unwrap(),
            ])
            .output()
            .unwrap(),
    );
    let minimized = read_json(&stdin_finding_dir.join("finding.json"));
    assert_eq!(minimized["minimal_reproducer"], "min_testcase.bin");
    // `replay` stamped last_seen (one history entry) before `minimize` ran, so
    // minimize is the latest history entry rather than the first.
    let history = minimized["history"].as_array().expect("history array");
    assert_eq!(history.last().unwrap()["command"], "minimize");
    assert!(
        history.iter().any(|h| h["command"] == "replay"),
        "replay should have recorded last_seen in history: {history:?}"
    );

    assert_success(
        Command::new(bhf_bin())
            .args([
                "binary-fuzz",
                file_bin.to_str().unwrap(),
                "--work-dir",
                work.to_str().unwrap(),
                "--input-mode",
                "file",
                "--seed-input",
                "CRASH",
                "--timeout-ms",
                "1000",
            ])
            .output()
            .unwrap(),
    );
    let file_finding = read_json(&work.join("results/findings/BF-0002/finding.json"));
    assert_eq!(file_finding["input"]["mode"], "file");
    assert_eq!(file_finding["crash"]["exit_code"], 43);
}

/// The seed-replay engine runs the operator's seeds as they are: a crash's
/// lineage is that user seed, 0 generations down, named by its file when it
/// was read from one, and the empty input bhf runs when given none is
/// generated.
#[cfg(unix)]
#[test]
fn a_seed_replay_crash_names_the_seed_it_ran_as_a_user_seed() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let target = root.join("crash-file.sh");
    write_executable(
        &target,
        "#!/bin/sh\nif [ ! -s \"$1\" ] || grep -q CRASH \"$1\"; then echo file-crash >&2; exit 43; fi\nexit 0\n",
    );
    let seed = root.join("seeds").join("crash.txt");
    fs::create_dir_all(seed.parent().unwrap()).unwrap();
    fs::write(&seed, b"CRASH").unwrap();
    let run = |work: &Path, seeds: &[&str]| {
        let mut args = vec![
            "binary-fuzz",
            target.to_str().unwrap(),
            "--work-dir",
            work.to_str().unwrap(),
            "--input-mode",
            "file",
            "--timeout-ms",
            "1000",
        ];
        args.extend_from_slice(seeds);
        assert_success(Command::new(bhf_bin()).args(&args).output().unwrap());
        read_json(&work.join("results/findings/BF-0001/finding.json"))["lineage"].clone()
    };

    let from_file = run(
        &root.join("work-file"),
        &[
            "--seed-input",
            "fine",
            "--seed-file",
            seed.to_str().unwrap(),
        ],
    );
    assert_eq!(from_file["origin"], "user_seed", "{from_file}");
    assert_eq!(from_file["root_path"], seed.to_str().unwrap());
    assert_eq!(from_file["depth"], 0);
    assert_eq!(
        from_file["root_sha256"].as_str().unwrap().len(),
        64,
        "{from_file}"
    );

    let literal = run(&root.join("work-literal"), &["--seed-input", "CRASH"]);
    assert_eq!(literal["origin"], "user_seed", "{literal}");
    assert!(literal.get("root_path").is_none(), "{literal}");
    assert_eq!(literal["depth"], 0);

    let none = run(&root.join("work-none"), &[]);
    assert_eq!(none["origin"], "generated", "{none}");
    assert_eq!(none["depth"], 0);
}

#[test]
fn ci_fails_on_binary_crash_findings() {
    let root = temp_dir("ci");
    let work = root.join("work");
    let finding = work.join("results/findings/BF-0001");
    fs::create_dir_all(&finding).unwrap();
    fs::write(
        finding.join("finding.json"),
        serde_json::to_vec_pretty(&json!({
            "id": "BF-0001",
            "kind": "binary_crash",
            "severity": "high",
            "rule_id": "BHF-501"
        }))
        .unwrap(),
    )
    .unwrap();

    let output = Command::new(bhf_bin())
        .args([
            "ci",
            root.to_str().unwrap(),
            "--work-dir",
            work.to_str().unwrap(),
            "--per-target-time",
            "1",
            "--fail-on",
            "high",
        ])
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(1),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Aborts when its stdin starts with `FU`.
#[cfg(unix)]
const ABORT_ON_FU: &str = "#include <stdio.h>\n#include <stdlib.h>\n\
                           int main(void) {\n  char b[2] = {0};\n  \
                           if (fread(b, 1, 2, stdin) == 2 && b[0] == 'F' && b[1] == 'U') abort();\n  \
                           return 0;\n}\n";

/// Without afl-qemu, the builtin engine mutates the seeds blindly up to
/// `--iterations`, and its run JSON says it is the degraded engine. It used
/// to run each seed once and write a run JSON that read as a clean pass.
#[cfg(unix)]
#[test]
fn the_builtin_engine_mutates_its_seeds_and_says_it_is_degraded() {
    if Command::new("cc").arg("--version").output().is_err() {
        eprintln!("skipping: no C compiler on PATH");
        return;
    }
    let root = temp_dir("blind-havoc");
    fs::write(root.join("fu.c"), ABORT_ON_FU).unwrap();
    let elf = root.join("fu");
    assert_success(
        Command::new("cc")
            .arg(root.join("fu.c"))
            .arg("-o")
            .arg(&elf)
            .output()
            .unwrap(),
    );
    let fuzz = |work: &str, iterations: &str| {
        let out = Command::new(bhf_bin())
            .arg("binary-fuzz")
            .arg(&elf)
            .args(["--work-dir", root.join(work).to_str().unwrap()])
            .args(["--engine", "builtin", "--input-mode", "stdin"])
            // One arithmetic mutation of the first byte from the abort.
            .args(["--seed-input", "AU", "--rng-seed", "1"])
            .args(["--iterations", iterations])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            out.status.success(),
            "{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_str::<serde_json::Value>(&stdout).unwrap()
    };

    // The seed alone does not abort.
    let seed_only = fuzz("work-seed", "1");
    assert_eq!(seed_only["findings"], json!([]), "{seed_only:#}");
    assert_eq!(seed_only["fidelity"]["mutated_inputs"], 0);

    let run = fuzz("work-havoc", "2000");
    assert_eq!(run["engine"], "builtin", "{run:#}");
    assert_eq!(run["degraded"], true);
    assert!(run["degraded_reason"]
        .as_str()
        .unwrap()
        .contains("no coverage feedback"));
    assert_eq!(run["fidelity"]["coverage"], "none");
    assert_eq!(run["findings"].as_array().unwrap().len(), 1, "{run:#}");
    assert!(run["executions"].as_u64().unwrap() <= 2000);
    let finding = read_json(&root.join("work-havoc/results/findings/BF-0001/finding.json"));
    let testcase = fs::read(root.join("work-havoc/results/findings/BF-0001/testcase.bin")).unwrap();
    assert!(testcase.starts_with(b"FU"), "{testcase:?}");
    assert_eq!(finding["lineage"]["depth"], 1, "{finding:#}");
    assert_eq!(finding["lineage"]["origin"], "user_seed");
}

#[cfg(unix)]
fn write_executable(path: &Path, source: &str) {
    fs::write(path, source).unwrap();
    let mut permissions = fs::metadata(path).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(path, permissions).unwrap();
}

#[cfg(unix)]
fn assert_success(output: std::process::Output) {
    assert!(
        output.status.success(),
        "exit={:?}\nstdout={}\nstderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
fn read_json(path: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn bhf_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_bhf"))
}

fn temp_dir(name: &str) -> TestDir {
    TestDir::new(&format!("binary-fuzz-{name}"))
}
