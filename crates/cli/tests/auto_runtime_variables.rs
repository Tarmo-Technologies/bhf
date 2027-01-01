// SPDX-License-Identifier: Apache-2.0
//
// The runtimes of Ada, Fortran, COBOL and PHP ask for variables of their own. None of
// them is something the target misses: bhf set them all to a made-up path for the later
// passes, and each finding of those was `lab_only` for it.

#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::process::Command;

mod support;

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

fn have(tool: &str) -> bool {
    let present = Command::new(tool)
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success());
    support::require_tool(present, tool)
}

/// The variables that `bhf auto` on `files` (name, text) says are missing.
fn missing_variables(tag: &str, files: &[(&str, &str)]) -> Vec<String> {
    fn collect(value: &serde_json::Value, into: &mut std::collections::BTreeSet<String>) {
        if value["kind"] == "env_var_missing" {
            into.insert(value["name"].as_str().expect("a name").to_owned());
        }
        match value {
            serde_json::Value::Array(values) => values.iter().for_each(|v| collect(v, into)),
            serde_json::Value::Object(fields) => fields.values().for_each(|v| collect(v, into)),
            _ => {}
        }
    }
    let src = TestDir::new(&format!("runtime-variables-{tag}-src"));
    for (name, text) in files {
        std::fs::write(src.join(name), text).unwrap();
    }
    let work = TestDir::new(&format!("runtime-variables-{tag}-work"));
    let mut bhf = Command::new(PathBuf::from(env!("CARGO_BIN_EXE_bhf")));
    bhf.args(["auto", src.to_str().unwrap(), "--per-target-time", "4"])
        .args(["--work-dir", work.to_str().unwrap()]);
    // What a login session sets, and a service or a CI job does not: a runtime that
    // asks for one of these finds it here, and finds nothing there.
    for name in ["TERM", "LOGNAME", "USER", "USERNAME", "SHELL", "TMPDIR"] {
        bhf.env_remove(name);
    }
    let output = bhf.output().expect("run bhf auto");
    let log = String::from_utf8_lossy(&output.stdout).into_owned()
        + &String::from_utf8_lossy(&output.stderr);
    assert!(log.contains("built+fuzzed"), "{log}");
    let run = std::fs::read(work.join("auto/run.json")).expect("run.json");
    let mut names = std::collections::BTreeSet::new();
    collect(&serde_json::from_slice(&run).unwrap(), &mut names);
    names.into_iter().collect()
}

/// What the target asks for itself is still said.
#[test]
fn a_fortran_target_misses_only_what_it_asks_for() {
    if !have("gfortran") || !have("clang") || !have("make") {
        eprintln!("skip: gfortran/clang/make unavailable");
        return;
    }
    let source = "module calc\n\
        contains\n\
        \x20 subroutine parse_line(buf, n)\n\
        \x20   character(len=1), intent(in) :: buf(*)\n\
        \x20   integer, intent(in) :: n\n\
        \x20   character(len=64) :: home\n\
        \x20   call get_environment_variable(\"ACME_HOME\", home)\n\
        \x20   if (n > 0) print *, buf(1), home\n\
        \x20 end subroutine parse_line\n\
        end module calc\n";
    assert_eq!(
        missing_variables("fortran", &[("calc.f90", source)]),
        ["ACME_HOME"]
    );
}

#[test]
fn a_cobol_target_misses_only_what_it_asks_for() {
    if !have("cobc") || !have("clang") || !have("make") {
        eprintln!("skip: cobc/clang/make unavailable");
        return;
    }
    let source = "       IDENTIFICATION DIVISION.\n\
        \x20      PROGRAM-ID. CALCX.\n\
        \x20      DATA DIVISION.\n\
        \x20      WORKING-STORAGE SECTION.\n\
        \x20      01 HOME PIC X(64).\n\
        \x20      LINKAGE SECTION.\n\
        \x20      01 BUF PIC X(8).\n\
        \x20      PROCEDURE DIVISION USING BUF.\n\
        \x20          ACCEPT HOME FROM ENVIRONMENT \"ACME_HOME\"\n\
        \x20          DISPLAY BUF HOME.\n\
        \x20          GOBACK.\n";
    assert_eq!(
        missing_variables("cobol", &[("calc.cob", source)]),
        ["ACME_HOME"]
    );
}

#[test]
fn an_ada_target_misses_only_what_it_asks_for() {
    if !have("gnatmake") {
        eprintln!("skip: gnatmake unavailable");
        return;
    }
    let spec = "package Calc is\n   function Grade (X : Integer) return Integer;\nend Calc;\n";
    let body = "with Ada.Environment_Variables;\n\
        package body Calc is\n\
        \x20  function Grade (X : Integer) return Integer is\n\
        \x20  begin\n\
        \x20     if Ada.Environment_Variables.Exists (\"ACME_HOME\") then\n\
        \x20        return 0;\n\
        \x20     end if;\n\
        \x20     return X / 2;\n\
        \x20  end Grade;\n\
        end Calc;\n";
    let files = [("calc.ads", spec), ("calc.adb", body)];
    assert_eq!(missing_variables("ada", &files), ["ACME_HOME"]);
}

#[test]
fn a_php_target_misses_only_what_it_asks_for() {
    if !have("php") {
        eprintln!("skip: php unavailable");
        return;
    }
    let source = "<?php\n\
        function parse_len(string $data): int {\n\
        \x20   if (getenv('ACME_HOME') !== false) { return 0; }\n\
        \x20   return strlen($data) > 3 ? ord($data[0]) : 1;\n\
        }\n";
    assert_eq!(
        missing_variables("php", &[("calc.php", source)]),
        ["ACME_HOME"]
    );
}
