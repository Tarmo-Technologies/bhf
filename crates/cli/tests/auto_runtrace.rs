// SPDX-License-Identifier: Apache-2.0

//! End-to-end test for Slice B: target's getenv + open hits get
//! audited and injected.

use std::fs;

mod support;

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

fn tmpdir(prefix: &str) -> TestDir {
    TestDir::new(&format!("auto-rt-{prefix}"))
}

/// The run-time names `bhf auto` reports for a tree of the one C file `probe`,
/// with the run's work directory. `None` where the shim cannot run.
fn sweep(prefix: &str, probe: &str) -> Option<(TestDir, serde_json::Value)> {
    if !support::libfuzzer_toolchain_available("runtrace") {
        eprintln!("skipping: clang+libfuzzer toolchain unavailable");
        return None;
    }
    // The getenv/open hooks are the LD_PRELOAD runtrace shim, which is Linux's.
    if !cfg!(target_os = "linux") {
        eprintln!("skipping: the runtrace shim is Linux-only");
        return None;
    }

    let root = tmpdir(prefix);
    let src = root.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("probe.c"), probe).unwrap();
    let status = support::bhf_cargo_command()
        .current_dir(&root)
        .args(["auto", root.to_str().unwrap(), "--per-target-time", "3"])
        .status()
        .expect("run bhf auto");
    assert!(status.success() || status.code() == Some(1));
    let run_json: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("bhf_work/auto/run.json")).unwrap()).unwrap();
    Some((root, run_json))
}

fn names<'a>(run_json: &'a serde_json::Value, list: &str) -> Vec<&'a str> {
    run_json["needed_for_build"][list]
        .as_array()
        .map(|a| a.iter().filter_map(|e| e["name"].as_str()).collect())
        .unwrap_or_default()
}

#[test]
fn auto_sweep_captures_runtime_resources() {
    let Some((_root, run_json)) = sweep(
        "root",
        "#include <stdlib.h>\n\
         #include <fcntl.h>\n\
         int parse_input(const unsigned char *d, unsigned long n) {\n\
             const char *cfg = getenv(\"ACME_RT_CONFIG\");\n\
             (void)cfg;\n\
             int fd = open(\"/etc/acme_rt_missing.conf\", 0);\n\
             (void)fd;\n\
             return (int)n;\n\
         }\n",
    ) else {
        return;
    };
    let env_names = names(&run_json, "environment_variables_faked");
    assert!(
        env_names.contains(&"ACME_RT_CONFIG"),
        "expected ACME_RT_CONFIG in env_faked, got {env_names:?}"
    );
    let file_names = names(&run_json, "missing_files");
    assert!(
        file_names.contains(&"/etc/acme_rt_missing.conf"),
        "expected /etc/acme_rt_missing.conf in missing_files, got {file_names:?}"
    );
    assert!(run_json["needed_for_build"].get("left_out").is_none());
}

/// A target that makes the names of files and variables out of its input asks
/// for a new one with almost every execution. The reports list the names the
/// program asks for by itself among a hundred of a kind and say how many more
/// there are, and few enough variables are faked for the later passes that the
/// sandbox still starts.
#[test]
fn names_made_out_of_the_input_are_counted_and_not_listed() {
    let Some((root, run_json)) = sweep(
        "made-up",
        "#include <fcntl.h>\n\
         #include <stdio.h>\n\
         #include <stdlib.h>\n\
         int load_profile(const char *name) {\n\
             char path[128];\n\
             int found = getenv(\"ACME_PROFILE_DIR\") != 0;\n\
             found += open(\"/etc/acme_profiles.conf\", 0) >= 0;\n\
             snprintf(path, sizeof path, \"/nonexistent-acme/%s\", name);\n\
             found += open(path, 0) >= 0;\n\
             snprintf(path, sizeof path, \"ACME_%02X%02X\", name[0] & 0xff,\n\
                      name[0] ? name[1] & 0xff : 0);\n\
             return found + (getenv(path) != 0);\n\
         }\n",
    ) else {
        return;
    };
    let left_out = &run_json["needed_for_build"]["left_out"];
    for (list, fixed) in [
        ("missing_files", "/etc/acme_profiles.conf"),
        ("environment_variables_faked", "ACME_PROFILE_DIR"),
    ] {
        let names = names(&run_json, list);
        assert!(names.contains(&fixed), "{list}: {names:?}");
        assert_eq!(names.len(), 100, "{list}");
        assert!(left_out[list].as_u64() > Some(0), "{list}: {left_out}");
    }
    let repairs = run_json["targets"][0]["outcome"]["repairs"].as_array();
    let faked = repairs
        .into_iter()
        .flatten()
        .filter(|repair| repair["kind"] == "env_var_injection")
        .count();
    assert!((1..=50).contains(&faked), "{faked}");

    let missing = fs::read_to_string(root.join("bhf_work/auto/missing-deps.txt")).unwrap();
    assert!(
        missing.contains("more names that targets asked for while they ran are not listed"),
        "{missing}"
    );
    let size = |file: &str| {
        fs::metadata(root.join("bhf_work").join(file))
            .unwrap()
            .len()
    };
    for report in ["auto/run.json", "auto/run.md", "auto/missing-deps.json"] {
        assert!(size(report) < 1 << 20, "{report}: {}", size(report));
    }
}
